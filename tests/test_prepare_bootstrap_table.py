from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from tools.prepare_bootstrap_table import _authenticode_signer_sha256, _local_input_path, prepare_table


class PrepareBootstrapTableTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.bundle = Path(self.temporary.name) / 'bundle'
        (self.bundle / '_internal').mkdir(parents=True)
        (self.bundle / 'VyntraUpdater.exe').write_bytes(b'helper fixture')
        (self.bundle / '_internal' / 'engine.dll').write_bytes(b'dll fixture')
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'test only')])
        now = datetime.now(timezone.utc)
        self.der = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
                    .sign(key, hashes.SHA256()).public_bytes(Encoding.DER))
        self.pin = hashlib.sha256(self.der).hexdigest()

    def test_header_contains_exact_hashes_paths_and_independent_pin(self):
        with patch('tools.prepare_bootstrap_table._authenticode_signer_sha256', return_value=self.pin):
            raw = prepare_table(self.bundle, self.der, self.pin)
            self.assertEqual(raw, prepare_table(self.bundle, self.der, self.pin))
        text = raw.decode('ascii')
        self.assertIn('L"_internal\\\\engine.dll"', text)
        self.assertIn('L"VyntraUpdater.exe"', text)
        self.assertIn('vyntra_compiled_files_count', text)
        self.assertIn('vyntra_signer_cert_sha256[32]', text)
        digest = hashlib.sha256(b'dll fixture').hexdigest()
        self.assertIn(', '.join('0x' + digest[i:i+2] for i in range(0, 64, 2)), text)
        self.assertIn(', '.join('0x' + self.pin[i:i+2] for i in range(0, 64, 2)), text)

    def test_wrong_pin_or_signer_is_rejected(self):
        with patch('tools.prepare_bootstrap_table._authenticode_signer_sha256', return_value='0' * 64) as check:
            with self.assertRaises(ValueError):
                prepare_table(self.bundle, self.der, '0' * 64)
            check.assert_not_called()
            with self.assertRaises(ValueError):
                prepare_table(self.bundle, self.der, self.pin)
        with self.assertRaises(ValueError):
            prepare_table(self.bundle, b'not DER', self.pin)

    def test_tampering_during_authenticode_verification_is_rejected(self):
        def modified(_path):
            (self.bundle / '_internal' / 'engine.dll').write_bytes(b'changed')
            return self.pin
        with patch('tools.prepare_bootstrap_table._authenticode_signer_sha256', side_effect=modified):
            with self.assertRaises(ValueError):
                prepare_table(self.bundle, self.der, self.pin)

    def test_unsupported_non_ascii_native_path_is_rejected(self):
        (self.bundle / '_internal' / 'à.dll').write_bytes(b'dll')
        with patch('tools.prepare_bootstrap_table._authenticode_signer_sha256', return_value=self.pin):
            with self.assertRaises(ValueError):
                prepare_table(self.bundle, self.der, self.pin)

    def test_parent_traversal_is_rejected_before_read(self):
        with self.assertRaises(ValueError):
            _local_input_path(self.bundle / '..' / 'bundle', directory=True)

    def test_reparse_point_is_rejected_in_an_ancestor(self):
        linked = Path(self.temporary.name) / 'linked'
        try:
            linked.symlink_to(self.bundle, target_is_directory=True)
        except OSError:
            self.skipTest('Criação de links indisponível neste Windows')
        with self.assertRaises(ValueError):
            _local_input_path(linked / '_internal', directory=True)

    @unittest.skipUnless(os.name == 'nt', 'Validação Authenticode exige Windows')
    def test_windows_rejects_unsigned_fixture(self):
        with self.assertRaises(ValueError):
            _authenticode_signer_sha256(self.bundle / 'VyntraUpdater.exe')


if __name__ == '__main__':
    unittest.main()
