import base64
import json
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent.update_key_policy import _DOMAIN, key_id, verify_policy, verify_transition
from agent.update_manifest import canonical_bytes


def public(private):
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def signed_policy(root, key, generation, *, revoked_keys=(), revoked_versions=()):
    fields = {"generation": generation, "active_key": base64.b64encode(key).decode("ascii"),
              "revoked_keys": list(revoked_keys), "revoked_versions": list(revoked_versions)}
    signature = root.sign(_DOMAIN + canonical_bytes(fields))
    return json.dumps({"signed": fields, "signature": base64.b64encode(signature).decode("ascii")}).encode()


class KeyPolicyTests(unittest.TestCase):
    def setUp(self):
        self.root = Ed25519PrivateKey.generate()
        self.root_key = public(self.root)
        self.first = public(Ed25519PrivateKey.generate())
        self.second = public(Ed25519PrivateKey.generate())
        self.first_raw = signed_policy(self.root, self.first, 1)
        self.first_policy = verify_transition(self.first_raw, root_key=self.root_key, previous=None)

    def test_rotation_and_irreversible_revocation(self):
        updated = signed_policy(self.root, self.second, 2, revoked_keys=[key_id(self.first)],
                                revoked_versions=["1.4.0"])
        policy = verify_transition(updated, root_key=self.root_key, previous=self.first_policy)
        self.assertEqual(policy.active_key, self.second)
        self.assertIn("1.4.0", policy.revoked_versions)
        with self.assertRaises(ValueError):
            verify_transition(self.first_raw, root_key=self.root_key, previous=policy)
        with self.assertRaises(ValueError):
            verify_transition(signed_policy(self.root, self.first, 3, revoked_keys=[key_id(self.first)],
                                            revoked_versions=["1.4.0"]), root_key=self.root_key, previous=policy)
        with self.assertRaises(ValueError):
            verify_transition(signed_policy(self.root, self.second, 3), root_key=self.root_key, previous=policy)

    def test_different_root_and_modified_policy_rejected(self):
        with self.assertRaises(ValueError):
            verify_policy(self.first_raw, root_key=public(Ed25519PrivateKey.generate()))
        envelope = json.loads(self.first_raw)
        envelope["signed"]["generation"] = 2
        with self.assertRaises(ValueError):
            verify_policy(json.dumps(envelope).encode(), root_key=self.root_key)

    def test_no_skips_or_unrevoked_replaced_key(self):
        for raw in (signed_policy(self.root, self.second, 2),
                    signed_policy(self.root, self.second, 3, revoked_keys=[key_id(self.first)])):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                verify_transition(raw, root_key=self.root_key, previous=self.first_policy)

    def test_root_cannot_be_used_as_release_key(self):
        with self.assertRaises(ValueError):
            verify_policy(signed_policy(self.root, self.root_key, 1), root_key=self.root_key)

    def test_duplicate_json_and_revocations_rejected(self):
        bad = self.first_raw.replace(b'"signature":', b'"signature": "bad", "signature":', 1)
        with self.assertRaises(ValueError):
            verify_policy(bad, root_key=self.root_key)
        duplicate = signed_policy(self.root, self.second, 2, revoked_keys=[key_id(self.first)] * 2)
        with self.assertRaises(ValueError):
            verify_policy(duplicate, root_key=self.root_key)


if __name__ == "__main__":
    unittest.main()
