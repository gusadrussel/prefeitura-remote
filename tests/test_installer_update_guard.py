"""Static contract checks; actual setup execution requires an isolated Windows PC."""
from pathlib import Path
import unittest


class InstallerUpdateStateGuardTests(unittest.TestCase):
    def test_in_place_install_rejects_existing_update_state_before_version_checks(self):
        source = (Path(__file__).resolve().parents[1] /
                  'installer/cliente/PrefeituraRemoteCliente.iss').read_text(encoding='utf-8')
        prepare = source.split('function PrepareToInstall', 1)[1].split(
            'procedure ProvisionManagedProfile', 1)[0]
        updates = "{commonappdata}\\PrefeituraRemoteManaged\\updates\\"
        for name in ('version-floor.json', 'trusted-ed25519.pub'):
            self.assertIn("DirExists(ExpandConstant('" + updates + name + "'))", prepare)
            self.assertIn("FileExists(ExpandConstant('" + updates + name + "'))", prepare)
        self.assertLess(prepare.index("FileExists(ExpandConstant('" + updates), prepare.index('GetVersionNumbers('))
        self.assertIn('proteção contra regressão', prepare)

    def test_incomplete_policy_or_recovery_state_blocks_reinstallation(self):
        source = (Path(__file__).resolve().parents[1] /
                  'installer/cliente/PrefeituraRemoteCliente.iss').read_text(encoding='utf-8')
        prepare = source.split('function PrepareToInstall', 1)[1].split(
            'procedure ProvisionManagedProfile', 1)[0]
        updates = "{commonappdata}\\PrefeituraRemoteManaged\\updates\\"
        for name in ('trust-policy.json', 'transaction.json', 'recovery-state.json'):
            with self.subTest(name=name):
                self.assertIn("DirExists(ExpandConstant('" + updates + name + "'))", prepare)
                self.assertIn("FileExists(ExpandConstant('" + updates + name + "'))", prepare)
        root = "{commonappdata}\\PrefeituraRemoteManaged\\"
        for name in ('update-public-key.bin', 'update-trust-policy.json'):
            with self.subTest(name=name):
                self.assertIn("DirExists(ExpandConstant('" + root + name + "'))", prepare)
                self.assertIn("FileExists(ExpandConstant('" + root + name + "'))", prepare)


if __name__ == '__main__':
    unittest.main()
