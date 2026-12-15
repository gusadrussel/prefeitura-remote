"""Temporary package lifecycle around the privileged transaction runner."""
from contextlib import contextmanager
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agent.binary_updater import run_binary_update


class Security:
    def context(self):
        return {'elevated': True}

    @contextmanager
    def mutex(self, sid):
        yield


class RunnerCleanupTests(unittest.TestCase):
    def test_staged_package_removed_on_success_and_transaction_failure(self):
        for failure in (False, True):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                package = Path(directory) / ('package-' + 'a' * 32 + '.tmp')
                package.write_bytes(b'signed package fixture')
                manifest = SimpleNamespace(version=(1, 5, 1), sha256='a' * 64)
                prepared = SimpleNamespace(path=package, manifest=manifest, signer_key_id='c' * 64)
                backend = SimpleNamespace(installed_version=lambda: '1.5.0')
                with patch('agent.binary_updater.verify_install', return_value={'authorized_sid': 'user'}), \
                     patch('agent.binary_updater.ProtectedJournal'), \
                     patch('agent.binary_updater.WindowsBinaryBackend', return_value=backend), \
                     patch('agent.binary_updater.recover_transaction', return_value=None), \
                     patch('agent.binary_updater.prepare_privileged_update', return_value=prepared), \
                     patch('agent.binary_updater.apply_transaction',
                           side_effect=OSError('simulated write failure') if failure else None,
                           return_value={'phase': 'complete'}):
                    if failure:
                        with self.assertRaises(OSError):
                            run_binary_update(security=Security(), health_probe=lambda path: True)
                    else:
                        self.assertEqual(run_binary_update(security=Security(), health_probe=lambda path: True),
                                         {'phase': 'complete'})
                self.assertFalse(package.exists())

    def test_cleanup_error_does_not_report_a_successful_update_as_failed(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / ('package-' + 'b' * 32 + '.tmp')
            package.write_bytes(b'fixture')
            prepared = SimpleNamespace(path=package, manifest=SimpleNamespace(version=(1, 5, 1), sha256='b' * 64), signer_key_id='c' * 64)
            backend = SimpleNamespace(installed_version=lambda: '1.5.0')
            with patch('agent.binary_updater.verify_install', return_value={'authorized_sid': 'user'}), \
                 patch('agent.binary_updater.ProtectedJournal'), \
                 patch('agent.binary_updater.WindowsBinaryBackend', return_value=backend), \
                 patch('agent.binary_updater.recover_transaction', return_value=None), \
                 patch('agent.binary_updater.prepare_privileged_update', return_value=prepared), \
                 patch('agent.binary_updater.apply_transaction', return_value={'phase': 'complete'}), \
                 patch.object(Path, 'unlink', side_effect=PermissionError('simulated')):
                self.assertEqual(run_binary_update(security=Security(), health_probe=lambda path: True),
                                 {'phase': 'complete'})


if __name__ == '__main__':
    unittest.main()
