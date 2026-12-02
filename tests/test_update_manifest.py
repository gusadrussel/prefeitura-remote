import base64
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import sys
import unittest
from unittest.mock import patch

from agent.update_manifest import (MAX_MANIFEST_BYTES, MAX_PACKAGE_BYTES, ManifestError,
                                   canonical_bytes, verify_manifest)

NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
KEY = b"k" * 32


def fields(**changes):
    value = {"version": "1.5.1", "platform": "windows-x64", "channel": "stable",
             "size": 12345, "sha256": "a" * 64, "issued_at": "2026-12-01T11:00:00Z",
             "expires_at": "2026-12-02T12:00:00Z"}
    value.update(changes)
    return value


def fake_signature(key, signed):
    return hashlib.sha512(key + canonical_bytes(signed)).digest()


def envelope(signed, signature=None):
    signature = fake_signature(KEY, signed) if signature is None else signature
    return json.dumps({"signed": signed, "signature": base64.b64encode(signature).decode()},
                      indent=2).encode()


def verify_fake(key, signature, data):
    if signature != hashlib.sha512(key + data).digest():
        raise ManifestError("Assinatura inválida")


def verify(raw, **changes):
    options = dict(public_key=KEY, expected_platform="windows-x64", expected_channel="stable", now=NOW)
    options.update(changes)
    return verify_manifest(raw, **options)


class ManifestParsingTests(unittest.TestCase):
    def setUp(self):
        self.verifier = patch("agent.update_manifest._verify_signature", side_effect=verify_fake)
        self.verifier.start()
        self.addCleanup(self.verifier.stop)

    def test_valid_metadata_and_version_ordering(self):
        result = verify(envelope(fields()))
        self.assertEqual(result.version, (1, 5, 1))
        self.assertGreater(result.version, (1, 5, 0))
        self.assertEqual(result.sha256, "a" * 64)
        self.assertEqual(result.size, 12345)

    def test_rejects_tampering_wrong_key_and_platform_channel(self):
        raw = envelope(fields())
        changed = json.loads(raw)
        changed["signed"]["size"] += 1
        for data, options in ((json.dumps(changed).encode(), {}), (raw, {"public_key": b"x" * 32}),
                              (raw, {"expected_platform": "linux-x64"}),
                              (raw, {"expected_channel": "beta"})):
            with self.subTest(options=options), self.assertRaises(ManifestError):
                verify(data, **options)

    def test_rejects_bad_fields_and_types(self):
        cases = [dict(version="01.2.3"), dict(version="1.2"), dict(version="1.2.3-rc1"),
                 dict(version="1000000.2.3"), dict(size=True), dict(size=0),
                 dict(size=MAX_PACKAGE_BYTES + 1), dict(sha256="A" * 64),
                 dict(sha256="g" * 64), dict(issued_at="2026-12-01"),
                 dict(expires_at="2026-12-01T12:00:00Z"), dict(platform=["windows-x64"]),
                 dict(extra="unexpected")]
        for changes in cases:
            with self.subTest(changes=changes), self.assertRaises(ManifestError):
                verify(envelope(fields(**changes)))
        missing = fields()
        del missing["channel"]
        with self.assertRaises(ManifestError):
            verify(envelope(missing))

    def test_expiry_start_and_timezone_boundaries(self):
        raw = envelope(fields())
        self.assertEqual(verify(raw, now=NOW - timedelta(hours=1)).version, (1, 5, 1))
        for now in (NOW - timedelta(hours=1, seconds=1), NOW + timedelta(days=1)):
            with self.subTest(now=now), self.assertRaises(ManifestError):
                verify(raw, now=now)
        with self.assertRaises(ValueError):
            verify(raw, now=NOW.replace(tzinfo=None))

    def test_rejects_duplicate_keys_malformed_json_and_oversized_input(self):
        raw = envelope(fields())
        duplicate = raw.replace(b'"version": "1.5.1"', b'"version": "1.5.1", "version": "1.5.1"')
        duplicate_envelope = raw.replace(b'"signed":', b'"signed": {}, "signed":', 1)
        for bad in (duplicate, duplicate_envelope, b'{}', b'\xff', b'{' , b' ' * (MAX_MANIFEST_BYTES + 1)):
            with self.subTest(data=bad[:40]), self.assertRaises(ManifestError):
                verify(bad)

    def test_rejects_invalid_signature_encoding_and_keys(self):
        raw = json.loads(envelope(fields()))
        for value in ("!", "a" * 20, None, 42, base64.b64encode(b"x" * 64).decode() + "\n"):
            raw["signature"] = value
            with self.subTest(value=value), self.assertRaises(ManifestError):
                verify(json.dumps(raw).encode())
        with self.assertRaises(ManifestError):
            verify(envelope(fields()), public_key=b"short")


class BackendAvailabilityTests(unittest.TestCase):
    def test_missing_backend_fails_closed(self):
        with patch.dict(sys.modules, {"cryptography": None, "cryptography.exceptions": None,
                                      "cryptography.hazmat.primitives.asymmetric.ed25519": None}):
            with self.assertRaisesRegex(ManifestError, "indisponível"):
                verify(envelope(fields()))


@unittest.skipUnless(importlib.util.find_spec("cryptography"), "cryptography não instalado")
class RealEd25519Tests(unittest.TestCase):
    def test_real_ed25519_signature_and_tampering(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        signed = fields()
        raw = envelope(signed, private.sign(canonical_bytes(signed)))
        self.assertEqual(verify(raw, public_key=public).version, (1, 5, 1))
        changed = json.loads(raw)
        changed["signed"]["sha256"] = "b" * 64
        with self.assertRaises(ManifestError):
            verify(json.dumps(changed).encode(), public_key=public)
        other = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        with self.assertRaises(ManifestError):
            verify(raw, public_key=other)


if __name__ == "__main__":
    unittest.main()
