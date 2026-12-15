import base64
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from agent.update_key_policy import key_id, verify_policy
from tools.sign_update_policy import main, sign_policy


class SignPolicyTests(unittest.TestCase):
    def test_command_creates_new_policy_without_overwriting(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Ed25519PrivateKey.generate()
            key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            folder = Path(directory)
            (folder / 'root.pem').write_bytes(root.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
            (folder / 'release.pub').write_bytes(key)
            arguments = ['--root-private-key', str(folder / 'root.pem'), '--active-public-key', str(folder / 'release.pub'),
                         '--generation', '1', '--output', str(folder / 'policy.json')]
            self.assertEqual(main(arguments), 0)
            saved = (folder / 'policy.json').read_bytes()
            with self.assertRaises(SystemExit):
                main(arguments)
            self.assertEqual((folder / 'policy.json').read_bytes(), saved)

    def test_signed_rotation_and_transition_are_verified(self):
        root = Ed25519PrivateKey.generate()
        root_pem = root.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        root_public = root.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        first = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        second = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        fields = {'generation': 1, 'active_key': base64.b64encode(first).decode(),
                  'revoked_keys': [], 'revoked_versions': []}
        previous = sign_policy(fields, root_pem)
        self.assertEqual(verify_policy(previous, root_key=root_public).active_key, first)
        fields.update(generation=2, active_key=base64.b64encode(second).decode())
        with self.assertRaises(ValueError):
            sign_policy(fields, root_pem, previous_raw=previous)
        fields['revoked_keys'] = [key_id(first)]
        updated = sign_policy(fields, root_pem, previous_raw=previous)
        self.assertEqual(verify_policy(updated, root_key=root_public).active_key, second)
        with self.assertRaises(ValueError):
            sign_policy(fields, root_pem)


if __name__ == '__main__':
    unittest.main()
