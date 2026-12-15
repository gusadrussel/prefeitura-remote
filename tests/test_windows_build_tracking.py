from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from tools.build_windows import inspect_authenticode, sign_authenticode, source_files, source_version, sources_match, stage_sources


class BuildSourceTrackingTests(unittest.TestCase):
    def test_signing_requires_https_timestamp_and_verified_signature(self):
        with tempfile.TemporaryDirectory() as directory:
            signer = Path(directory) / 'signtool.exe'
            signer.write_bytes(b'test placeholder')
            target = Path(directory) / 'client.exe'
            with patch('tools.build_windows.subprocess.run', return_value=SimpleNamespace(returncode=0)) as run, \
                 patch('tools.build_windows.inspect_authenticode', return_value='Valid'):
                sign_authenticode(target, signtool=str(signer), thumbprint='a' * 40,
                                  timestamp_url='https://timestamp.example.test')
                self.assertEqual(run.call_args_list[0].args[0][-1], str(target))
                self.assertIn('sha256', run.call_args_list[0].args[0])
                self.assertIn('/tw', run.call_args_list[1].args[0])
                with self.assertRaises(ValueError):
                    sign_authenticode(target, signtool=str(signer), thumbprint='a' * 40,
                                      timestamp_url='http://timestamp.example.test')
                self.assertEqual(run.call_count, 2)
            with patch('tools.build_windows.subprocess.run', return_value=SimpleNamespace(returncode=0)), \
                 patch('tools.build_windows.inspect_authenticode', return_value='NotSigned'):
                with self.assertRaises(RuntimeError):
                    sign_authenticode(target, signtool=str(signer), thumbprint='a' * 40,
                                      timestamp_url='https://timestamp.example.test')

    def test_authenticode_verdict_is_verified_and_path_is_not_command_text(self):
        target = Path('candidate with spaces.exe')
        with patch('tools.build_windows.subprocess.run', return_value=SimpleNamespace(returncode=0, stdout='NotSigned\n')) as run:
            self.assertEqual(inspect_authenticode(target), 'NotSigned')
            self.assertNotIn(str(target), ' '.join(run.call_args.args[0]))
            self.assertEqual(run.call_args.kwargs['env']['VYNTRA_BUILD_INSPECT_PATH'], str(target))
        with patch('tools.build_windows.subprocess.run', return_value=SimpleNamespace(returncode=0, stdout='Valid\n')):
            self.assertEqual(inspect_authenticode(target), 'Valid')
        with patch('tools.build_windows.subprocess.run', return_value=SimpleNamespace(returncode=1, stdout='Valid\n')):
            self.assertEqual(inspect_authenticode(target), 'CheckUnavailable')

    def test_release_versions_must_agree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'agent').mkdir()
            (root / 'installer/cliente').mkdir(parents=True)
            (root / 'agent/__init__.py').write_text('__version__ = "1.5.0"\n', encoding='utf-8')
            inno = root / 'installer/cliente/PrefeituraRemoteCliente.iss'
            inno.write_text('#define MyAppVersion "1.5.0"\n', encoding='utf-8')
            metadata = root / 'installer/cliente/vyntra-version.txt'
            metadata.write_text('VSVersionInfo(ffi=FixedFileInfo(filevers=(1,5,0,0), prodvers=(1,5,0,0)))', encoding='utf-8')
            self.assertEqual(source_version(root), '1.5.0')
            inno.write_text('#define MyAppVersion "1.6.0"\n', encoding='utf-8')
            with self.assertRaises(ValueError):
                source_version(root)
            inno.write_text('#define MyAppVersion "1.5.0"\n', encoding='utf-8')
            metadata.write_text('VSVersionInfo(ffi=FixedFileInfo(filevers=(1,5,0,0), prodvers=(1,6,0,0)))', encoding='utf-8')
            with self.assertRaises(ValueError):
                source_version(root)

    def test_snapshot_detects_edits_and_new_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            stage = Path(directory) / "stage"
            (root / "agent").mkdir(parents=True)
            (root / "agent/first.py").write_text("first", encoding="utf-8")
            for source in source_files(root):
                source.parent.mkdir(parents=True, exist_ok=True)
                if not source.exists():
                    source.write_bytes(b"synthetic source")
            hashes = stage_sources(root, stage)
            self.assertTrue(sources_match(root, hashes))
            (root / "agent/first.py").write_text("changed", encoding="utf-8")
            self.assertFalse(sources_match(root, hashes))
            (root / "agent/first.py").write_text("first", encoding="utf-8")
            (root / "agent/added.py").write_text("new", encoding="utf-8")
            self.assertFalse(sources_match(root, hashes))


if __name__ == "__main__":
    unittest.main()
