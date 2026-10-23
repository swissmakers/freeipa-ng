#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ipahealthcheck.ca.lwca: lightweight CA keys in the local token."""

from base import BaseTest
from unittest.mock import Mock, patch
from util import capture_results, CAInstance
from ca_util import FakeConfig, FakeTool

from ipahealthcheck.core import config, constants
from ipahealthcheck.ca.plugin import ToolResult, registry
from ipahealthcheck.ca.lwca import LWCAKeysPresentCheck

HOST_CA = {'id': '8bd0b8a4-0000-4000-8000-000000000001',
           'dn': 'CN=Certificate Authority,O=IPA.EXAMPLE',
           'host_ca': True, 'enabled': True, 'key_present': True,
           'key_hosts': []}


def lwca(name, **changes):
    row = {'id': name, 'dn': 'CN=%s,O=IPA.EXAMPLE' % name,
           'host_ca': False, 'enabled': True, 'key_present': True,
           'key_hosts': ['server.ipa.example:443']}
    row.update(changes)
    return row


class TestLWCAKeys(BaseTest):
    patches = {
        'ipaserver.install.cainstance.CAInstance':
        Mock(return_value=CAInstance()),
    }

    def run_keys(self, report):
        registry.initialize(object(), config.Config())
        with patch('ipahealthcheck.ca.plugin.run_ipa_ca',
                   FakeTool({('lwca', 'key-status', '--json'): report})), \
                patch.object(registry, 'ca_config',
                             Mock(return_value=FakeConfig())):
            self.results = capture_results(LWCAKeysPresentCheck(registry))
        for result in self.results.results:
            if 'msg' in result.kw:
                result.kw['msg'].format(**result.kw)
        return self.results.results

    def test_all_present(self):
        results = self.run_keys({'authorities': [HOST_CA, lwca('sub1'),
                                                 lwca('sub2')],
                                 'lwca_renewer': True})
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].source == 'ipahealthcheck.ca.lwca'
        assert results[0].check == 'LWCAKeysPresentCheck'
        assert results[0].kw.get('count') == 2

    def test_no_lwca(self):
        results = self.run_keys({'authorities': [HOST_CA]})
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].kw.get('count') == 0

    def test_missing_key(self):
        results = self.run_keys({'authorities': [
            HOST_CA, lwca('sub1', key_present=False), lwca('sub2')]})
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('key') == 'sub1'
        assert results[0].kw.get('key_hosts') == ['server.ipa.example:443']

    def test_missing_key_disabled(self):
        results = self.run_keys({'authorities': [
            HOST_CA, lwca('sub1', key_present=False, enabled=False)]})
        assert len(results) == 1
        assert results[0].result == constants.WARNING

    def test_note(self):
        results = self.run_keys({'authorities': [
            HOST_CA,
            lwca('sub1', note='key present but this host is not listed')]})
        assert len(results) == 1
        assert results[0].result == constants.WARNING
        assert results[0].kw.get('note') == \
            'key present but this host is not listed'

    def test_tool_fails(self):
        results = self.run_keys(ToolResult(1, None, '',
                                           'ipa-ca: error: LDAP down'))
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('key') == 'lwca_keys'

    @patch('ipaserver.install.cainstance.CAInstance')
    def test_ca_not_configured(self, mock_ca):
        mock_ca.return_value = CAInstance(False)
        assert self.run_keys({'authorities': []}) == []
