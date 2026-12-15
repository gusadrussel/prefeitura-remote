"""Periodic, non-privileged checking and staging of authenticated updates.

This monitor deliberately does not install packages. Applying an update needs
an independently authenticated elevated helper and a tested recovery path.
Its state file is presentation data, never a security or rollback authority.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import threading

from agent.update_client import check_for_update, download_update


class UpdateMonitor:
    def __init__(self, server_url, public_key, platform, channel, installed_version,
                 state_path, *, interval_seconds=6 * 60 * 60, minimum_version=None,
                 trust_provider=None):
        if type(interval_seconds) is not int or interval_seconds < 60:
            raise ValueError("Intervalo mínimo de atualização: 60 segundos")
        self.server_url = server_url
        self.public_key = public_key
        self.platform = platform
        self.channel = channel
        self.installed_version = installed_version
        self.minimum_version = minimum_version
        self.trust_provider = trust_provider
        self.state_path = Path(state_path)
        self.interval_seconds = interval_seconds
        self._lock = threading.RLock()
        self._check_lock = threading.Lock()
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread = None
        self._staged_policy = None
        self._state = {"automatic": True, "installed_version": installed_version,
                       "latest_version": None, "status": "unknown", "history": []}
        self._load_settings()

    def _load_settings(self):
        try:
            if self.state_path.stat().st_size > 64 * 1024:
                return
            value = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(value, dict):
                if type(value.get("automatic")) is bool:
                    self._state["automatic"] = value["automatic"]
                if isinstance(value.get("history"), list):
                    self._state["history"] = [item for item in value["history"][-50:]
                                              if isinstance(item, dict)]
        except (OSError, ValueError, UnicodeError):
            pass

    def _save(self):
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix=".update-state-", dir=self.state_path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as target:
                json.dump(self._state, target, ensure_ascii=True)
                target.flush()
                os.fsync(target.fileno())
            os.replace(name, self.state_path)
        finally:
            Path(name).unlink(missing_ok=True)

    def snapshot(self):
        with self._lock:
            return deepcopy(self._state)

    def handoff_ready(self):
        """Recheck the signing policy before asking an agent to exit.

        This is a liveness/user-experience guard, not an authorization for
        elevated execution: the privileged worker verifies independently.
        """
        with self._lock:
            if not self._state["automatic"] or self._state["status"] != "staged":
                return False
            staged_policy = self._staged_policy
        try:
            current_policy = self.trust_provider() if self.trust_provider else None
        except (OSError, RuntimeError, ValueError):
            self._wake.set()
            return False
        if current_policy != staged_policy:
            self._wake.set()
            return False
        with self._lock:
            return (self._state["automatic"] and self._state["status"] == "staged"
                    and self._staged_policy == staged_policy)

    def set_automatic(self, enabled):
        if type(enabled) is not bool:
            raise ValueError("Configuração automática deve ser booleana")
        with self._lock:
            self._state["automatic"] = enabled
            self._save()
        self._wake.set()

    def check_now(self):
        """Perform a manual check; network errors are reflected in the snapshot."""
        if not self._check_lock.acquire(blocking=False):
            return self.snapshot()
        try:
            with self._lock:
                self._state["status"] = "checking"
            try:
                policy = self.trust_provider() if self.trust_provider else None
                key = policy.active_key if policy is not None else self.public_key
                manifest = check_for_update(self.server_url, public_key=key,
                                            platform=self.platform, channel=self.channel,
                                            installed_version=self.installed_version,
                                            minimum_version=self.minimum_version)
                if manifest is None:
                    status, version = "current", self.installed_version
                else:
                    version = ".".join(map(str, manifest.version))
                    if policy is not None and version in policy.revoked_versions:
                        raise ValueError("Versão revogada pela política")
                    staging = self.state_path.parent / "staged-updates"
                    staging.mkdir(parents=True, exist_ok=True)
                    downloaded = download_update(self.server_url, manifest, staging)
                    try:
                        # Rotation or revocation can happen while bytes are in
                        # flight. Never signal a ready handoff using a release
                        # authenticated under an obsolete view of the policy.
                        if self.trust_provider and self.trust_provider() != policy:
                            raise ValueError("Política de atualização mudou durante o download")
                        os.replace(downloaded, staging / "staged-package.tmp")
                    finally:
                        downloaded.unlink(missing_ok=True)
                    status = "staged"
            except Exception as error:
                # Avoid storing URLs, tokens or arbitrary server text in UI history.
                status, version = "error", None
                detail = type(error).__name__
            else:
                detail = None
            with self._lock:
                self._state.update(status=status, latest_version=version)
                self._staged_policy = policy if status == "staged" else None
                record = {"at": datetime.now(timezone.utc).isoformat(), "status": status,
                          "version": version}
                if detail:
                    record["error"] = detail
                self._state["history"] = (self._state["history"] + [record])[-50:]
                self._save()
                return deepcopy(self._state)
        finally:
            self._check_lock.release()

    def _run(self):
        while not self._stop.is_set():
            if self.snapshot()["automatic"]:
                try:
                    self.check_now()
                except OSError:
                    pass
            self._wake.wait(self.interval_seconds)
            self._wake.clear()

    def start(self):
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name="vyntra-update-monitor", daemon=True)
            self._thread.start()

    def stop(self):
        self._stop.set()
        self._wake.set()
