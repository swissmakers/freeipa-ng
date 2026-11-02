"""Public export boundaries, using disposable local Git repositories."""
import base64
from contextlib import redirect_stderr
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    'public_tree', Path(__file__).resolve().parents[1] / 'public-tree.py')
public_tree = importlib.util.module_from_spec(spec)
spec.loader.exec_module(public_tree)


class PublicTreeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'source'
        self.root.mkdir()
        self.git('init', '-q')

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args])

    def write(self, name, data=b'public\n'):
        target = self.root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target

    def checked(self, names):
        with redirect_stderr(io.StringIO()):
            return public_tree.check(self.root, names)

    def test_excludes_private_files_even_when_tracked(self):
        self.write('README.md')
        self.write('_internal/runbook.md')
        self.write('.codex/settings.json')
        self.write('node_modules/library/index.js')
        self.git('add', '.')
        self.write('new-public.py')
        self.assertEqual(list(public_tree.files(self.root)),
                         ['README.md', 'new-public.py'])

    def test_export_preserves_files_modes_and_relative_links_without_history(self):
        script = self.write('tool.sh', b'#!/bin/sh\nexit 0\n')
        script.chmod(0o755)
        self.write('README.md')
        (self.root / 'guide.md').symlink_to('README.md')
        names = list(public_tree.files(self.root))
        self.assertTrue(self.checked(names))
        output = Path(self.temp.name) / 'public'
        public_tree.export(self.root, names, output)
        self.assertEqual((output / 'tool.sh').read_bytes(), script.read_bytes())
        self.assertEqual((output / 'tool.sh').stat().st_mode & 0o777, 0o755)
        self.assertTrue((output / 'guide.md').is_symlink())
        self.assertFalse((output / '.git').exists())
        with self.assertRaises(ValueError):
            public_tree.export(self.root, names, output)

    def test_rejects_source_ignored_after_fresh_git_init(self):
        self.write('source.py')
        self.git('add', 'source.py')
        self.write('.gitignore', b'source.py\n')
        self.assertFalse(self.checked(list(public_tree.files(self.root))))

    def test_rejects_private_external_absolute_and_ignored_link_targets(self):
        private = self.write('_internal/record')
        self.write('README.md')
        self.write('.gitignore', b'ignored\n')
        self.write('ignored')
        for target in ('_internal/record', str(private), '/etc/passwd', 'ignored'):
            with self.subTest(target=target):
                link = self.root / 'alias'
                link.symlink_to(target)
                self.assertFalse(self.checked(list(public_tree.files(self.root))))
                link.unlink()

    def test_detects_private_domain_in_plain_pem_and_ldif_data(self):
        domain = b'customer' + b'.internal'
        self.write('_internal/publication-deny.txt', domain)
        value = b'CN=host.' + domain
        for data in (value, b'-----BEGIN CERTIFICATE-----\n' +
                     base64.b64encode(value) + b'\n-----END CERTIFICATE-----',
                     b'cn:: ' + base64.b64encode(value)):
            self.write('record.ldif', data)
            self.assertFalse(self.checked(['record.ldif']))

    def test_test_keys_are_preserved_but_deployment_credentials_are_rejected(self):
        self.write('ipatests/data/test-only.p12')
        self.assertTrue(self.checked(['ipatests/data/test-only.p12']))
        self.write('deployment.p12')
        self.assertFalse(self.checked(['deployment.p12']))

    def test_rejects_destination_inside_source_through_parent_symlink(self):
        link = Path(self.temp.name) / 'alias'
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            public_tree.export(self.root, [], link / 'export')


if __name__ == '__main__':
    unittest.main()
