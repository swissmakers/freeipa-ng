#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""File checks on the native CA files (doc/ng/ca-design.md 8.15):
TomcatFileCheck keeps its name, IPAFileNSSDBCheck and IPAFileCheck cover
the token and the audit log instead of the Dogtag instance."""

import os

from base import BaseTest
from unittest.mock import Mock, patch
from util import capture_results, CAInstance

from ipahealthcheck.core import config, constants
from ipahealthcheck.ipa.plugin import registry
from ipahealthcheck.ipa.files import (
    IPAFileCheck, IPAFileNSSDBCheck, TomcatFileCheck)

from ipaplatform.constants import constants as platform_constants
from ipaplatform.paths import paths
from ipapython.certdb import NSS_SQL_FILES

IPACA = str(platform_constants.IPA_CA_USER)


def file_entries(files):
    """{path: (owner, group, mode)} with names as plain strings"""
    return {path: (str(owner), str(group), mode)
            for (path, owner, group, mode) in files}


class FileTest(BaseTest):
    patches = {
        'ipaserver.install.cainstance.CAInstance':
        Mock(return_value=CAInstance()),
        'ipaserver.install.krbinstance.is_pkinit_enabled':
        Mock(return_value=False),
    }

    def run_check(self, cls):
        registry.initialize(object(), config.Config)
        f = cls(registry)
        f.dns_container_exists = Mock(return_value=False)
        self.results = capture_results(f)
        return f


class TestTomcatFileCheck(FileTest):

    def test_native_ca_files(self):
        f = self.run_check(TomcatFileCheck)
        files = file_entries(f.files)
        assert files[paths.IPA_CA_CONF] == ('root', IPACA, '0640')
        assert files[paths.IPA_CA_PASSWORD_CONF] == (IPACA, IPACA, '0600')
        assert files[paths.IPA_CA_KEYTAB] == (IPACA, IPACA, '0600')
        assert files[paths.IPA_CA_CUSTODIA_KEYS] == (IPACA, IPACA, '0600')
        assert files[paths.IPA_CA_TOKEN_GENERATION] == \
            ('root', IPACA, '0664')
        assert files[paths.IPA_CA_CONF_DIR] == ('root', IPACA, '0750')
        assert files[paths.IPA_CA_STATE_DIR] == (IPACA, IPACA, '0750')
        assert files[paths.PKI_CA_PUBLISH_DIR] == ('root', IPACA, '0775')
        assert files[paths.HTTPD_IPA_CA_CONF] == ('root', 'root', '0640')
        assert files[os.path.join(paths.IPA_CA_STATE_DIR, 'crl.state')] == \
            (IPACA, IPACA, '0600')
        assert not any(path.startswith('/etc/pki/pki-tomcat') or
                       path.startswith('/var/lib/pki')
                       for path in files)
        # the files of the builder do not exist: reported as SUCCESS
        for result in self.results.results:
            assert result.result == constants.SUCCESS
            assert result.source == 'ipahealthcheck.ipa.files'
            assert result.check == 'TomcatFileCheck'

    def test_wrong_mode(self):
        """A world-readable password.conf is reported"""
        registry.initialize(object(), config.Config)
        f = TomcatFileCheck(registry)
        with patch('ipahealthcheck.core.files.os.path.exists',
                   Mock(side_effect=lambda p:
                        p == paths.IPA_CA_PASSWORD_CONF)), \
                patch('ipahealthcheck.core.files.os.stat',
                      Mock(return_value=Mock(st_mode=0o100644, st_uid=0,
                                             st_gid=0))):
            self.results = capture_results(f)
        key = '%s_mode' % paths.IPA_CA_PASSWORD_CONF.replace('/', '_')
        results = [r for r in self.results.results
                   if r.kw.get('key') == key]
        assert len(results) == 1
        assert results[0].result == constants.WARNING
        assert results[0].kw.get('got') == '0644'
        assert results[0].kw.get('expected') == '0600'

    @patch('ipaserver.install.cainstance.CAInstance')
    def test_ca_not_configured(self, mock_ca):
        mock_ca.return_value = CAInstance(False)
        f = self.run_check(TomcatFileCheck)
        assert f.files == []


class TestNSSDBFileCheck(FileTest):

    def test_ca_token(self):
        f = self.run_check(IPAFileNSSDBCheck)
        files = file_entries(f.files)
        for name in NSS_SQL_FILES:
            path = os.path.join(paths.IPA_CA_TOKEN_DIR, name)
            assert files[path] == (IPACA, IPACA, '0600')
        assert not any(p.startswith('/etc/pki/pki-tomcat') for p in files)

    @patch('ipaserver.install.cainstance.CAInstance')
    def test_ca_not_configured(self, mock_ca):
        mock_ca.return_value = CAInstance(False)
        f = self.run_check(IPAFileNSSDBCheck)
        assert not any(p.startswith(paths.IPA_CA_TOKEN_DIR)
                       for p in file_entries(f.files))


class TestIPAFileCheck(FileTest):

    def test_ca_logs(self):
        audit = os.path.join(paths.IPA_CA_LOG_DIR, 'audit.log')
        rotated = audit + '-20261022'

        def fake_glob(pattern):
            if pattern == os.path.join(paths.IPA_CA_LOG_DIR, '*.log*'):
                return [audit, rotated]
            return []

        with patch('ipahealthcheck.ipa.files.glob.glob',
                   Mock(side_effect=fake_glob)):
            f = self.run_check(IPAFileCheck)
        files = file_entries(f.files)
        assert files[audit] == (IPACA, IPACA, ('0640', '0600'))
        assert files[rotated] == (IPACA, IPACA, ('0640', '0600'))
        assert files[paths.RA_AGENT_PEM] == \
            ('root', str(platform_constants.IPAAPI_GROUP), '0440')
        assert not any('/var/log/pki' in p for p in files)
