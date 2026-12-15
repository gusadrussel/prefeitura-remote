"""Verify a public, non-secret release trust profile before a Windows build."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re


_HASH = re.compile(r"[0-9a-f]{64}\Z")
_FIELDS = {"schema", "release_public_key_sha256", "root_public_key_sha256",
           "policy_sha256", "signer_certificate_sha256"}


def verify_profile(path, *, release_key, root_key, policy, certificate_sha256=None):
    """Return the profile hash after matching every supplied trust artifact."""
    path = Path(path)
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or set(value) != _FIELDS or value.get("schema") != 1:
        raise ValueError("Trust profile schema is invalid")
    for name in _FIELDS - {"schema"}:
        if not isinstance(value[name], str) or not _HASH.fullmatch(value[name]):
            raise ValueError("Trust profile digest is invalid")
    actual = {
        "release_public_key_sha256": hashlib.sha256(release_key).hexdigest(),
        "root_public_key_sha256": hashlib.sha256(root_key).hexdigest(),
        "policy_sha256": hashlib.sha256(policy).hexdigest(),
        "signer_certificate_sha256": certificate_sha256 or value["signer_certificate_sha256"],
    }
    if actual != {name: value[name] for name in _FIELDS - {"schema"}}:
        raise ValueError("Trust profile does not match build inputs")
    return hashlib.sha256(path.read_bytes()).hexdigest()
