#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ipahealthcheck.ca.crl: CRL generation role (ADR-0001 4.10), foreign
writer guard R-C3, staleness alarm R-C4 and consistency (R-C1 step 5)."""

from base import BaseTest
from unittest.mock import Mock, patch
from util import capture_results, CAInstance, m_api
from ca_util import FakeConfig, FakeTool

from ipahealthcheck.core import config, constants
from ipahealthcheck.ca.plugin import ToolResult, registry
from ipahealthcheck.ca.crl import (
    CRLConsistencyCheck,
    CRLForeignWriterCheck,
    CRLFreshnessCheck,
    CRLGenerationMasterCheck,
    format_serials,
)

STATUS = {
    'crl_number': 42,
    'this_update': '2026-10-23T08:00:00Z',
    'next_update': '2026-10-23T12:00:00Z',
    'crl_size': 3,
    'last_writer': 'krbprincipalname=ipa-ca/server.ipa.example@IPA.EXAMPLE,'
                   'cn=services,cn=accounts,dc=ipa,dc=example',
    'generation_master': True,
    'foreign_writer': None,
    'stale': False,
    'published_path': '/var/lib/ipa/pki-ca/publish/'
                      'MasterCRL-20261023-080000.der',
}


class CRLTest(BaseTest):
    patches = {
        'ipaserver.install.cainstance.CAInstance':
        Mock(return_value=CAInstance()),
    }

    def run_check(self, cls, tool_results=None):
        registry.initialize(object(), config.Config())
        with patch('ipahealthcheck.ca.plugin.run_ipa_ca',
                   FakeTool(tool_results or {})), \
                patch.object(registry, 'ca_config',
                             Mock(return_value=FakeConfig())):
            self.results = capture_results(cls(registry))
        for result in self.results.results:
            if 'msg' in result.kw:
                result.kw['msg'].format(**result.kw)
        return self.results.results

    def status(self, **changes):
        status = dict(STATUS, **changes)
        return {('crl-status', '--json'): status}


@patch('ipaserver.masters.find_dogtag_ca_servers', Mock(return_value=[]))
class TestCRLGenerationMaster(CRLTest):

    def run_master(self, flagged):
        with patch('ipaserver.masters.find_crl_generation_masters',
                   Mock(return_value=flagged)):
            return self.run_check(CRLGenerationMasterCheck)

    def test_one_master(self):
        results = self.run_master([m_api.env.host])
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].source == 'ipahealthcheck.ca.crl'
        assert results[0].check == 'CRLGenerationMasterCheck'
        assert results[0].kw.get('master') == m_api.env.host
        assert results[0].kw.get('local') is True

    def test_other_master(self):
        results = self.run_master(['other.ipa.example'])
        assert results[0].result == constants.SUCCESS
        assert results[0].kw.get('local') is False

    def test_several_masters(self):
        results = self.run_master(['a.ipa.example', 'b.ipa.example'])
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('masters') == ['a.ipa.example',
                                                'b.ipa.example']

    def test_no_master(self):
        results = self.run_master([])
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert 'ipa-crlgen-manage enable' in results[0].kw.get('msg')

    def test_no_master_with_dogtag(self):
        """A Dogtag server may generate the CRL (its CS.cfg decides)"""
        with patch('ipaserver.masters.find_dogtag_ca_servers',
                   Mock(return_value=['dogtag.ipa.example'])):
            results = self.run_master([])
        assert len(results) == 1
        assert results[0].result == constants.WARNING
        assert results[0].kw.get('servers') == ['dogtag.ipa.example']

    @patch('ipaserver.install.cainstance.CAInstance')
    def test_ca_not_configured(self, mock_ca):
        mock_ca.return_value = CAInstance(False)
        assert self.run_master([]) == []


class TestCRLForeignWriter(CRLTest):

    def test_no_foreign_writer(self):
        results = self.run_check(CRLForeignWriterCheck, self.status())
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].kw.get('generation_master') is True

    def test_foreign_writer_on_master(self):
        reason = ('CRL #42 (thisUpdate 2026-10-23T08:00:00+00:00) was '
                  'written by uid=pkidbuser,ou=People,o=ipaca, not by an '
                  'ng CA server')
        results = self.run_check(CRLForeignWriterCheck, self.status(
            foreign_writer=reason,
            last_writer='uid=pkidbuser,ou=People,o=ipaca'))
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('reason') == reason

    def test_foreign_writer_on_replica(self):
        """A Dogtag generator next to ng replicas is the mixed topology"""
        results = self.run_check(CRLForeignWriterCheck, self.status(
            generation_master=False,
            foreign_writer='written by uid=pkidbuser,ou=People,o=ipaca',
            last_writer='uid=pkidbuser,ou=People,o=ipaca'))
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].kw.get('generation_master') is False

    def test_tool_fails(self):
        results = self.run_check(CRLForeignWriterCheck, {
            ('crl-status', '--json'): ToolResult(
                1, None, '', 'ipa-ca: error: LDAP down')})
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('error') == 'ipa-ca: error: LDAP down'


class TestCRLFreshness(CRLTest):

    def by_key(self):
        return {r.kw.get('key'): r for r in self.results.results}

    def test_fresh(self):
        results = self.run_check(CRLFreshnessCheck, self.status())
        assert len(results) == 2
        for result in results:
            assert result.result == constants.SUCCESS
        assert self.by_key()['crl_freshness'].kw.get('crl_number') == 42

    def test_stale(self):
        self.run_check(CRLFreshnessCheck, self.status(stale=True))
        result = self.by_key()['crl_freshness']
        assert result.result == constants.ERROR
        assert result.kw.get('next_update') == '2026-10-23T12:00:00Z'

    def test_replica_does_not_publish(self):
        results = self.run_check(CRLFreshnessCheck, self.status(
            generation_master=False, published_path=None))
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS

    def test_master_not_published(self):
        self.run_check(CRLFreshnessCheck, self.status(published_path=None))
        result = self.by_key()['crl_published']
        assert result.result == constants.ERROR

    def test_no_crl_yet(self):
        results = self.run_check(CRLFreshnessCheck, self.status(
            crl_number=None, this_update=None, next_update=None))
        assert len(results) == 1
        assert results[0].result == constants.WARNING


class TestCRLConsistency(CRLTest):

    def verify(self, **changes):
        report = {'ok': True, 'crl_number': 42,
                  'this_update': '2026-10-23T08:00:00Z', 'checked': 3,
                  'missing': [], 'reason_mismatch': [], 'unexpected': [],
                  'pending': [], 'expired': [], 'unknown': []}
        report.update(changes)
        return {('crl-verify', '--json'): report}

    def test_consistent(self):
        results = self.run_check(CRLConsistencyCheck, self.verify(
            pending=[7]))
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].kw.get('pending') == 1

    def test_missing(self):
        results = self.run_check(CRLConsistencyCheck, self.verify(
            ok=False, missing=[0x1234, 0xabcd], reason_mismatch=[5]))
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('missing') == ['0x1234', '0xabcd']
        assert results[0].kw.get('missing_count') == 2
        assert results[0].kw.get('reason_mismatch') == ['0x5']
        assert 'crl-release --mark-new' in results[0].kw.get('msg')

    def test_no_crl(self):
        results = self.run_check(CRLConsistencyCheck, self.verify(
            ok=False, error='no CRL is stored'))
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('error') == 'no CRL is stored'


def test_format_serials():
    assert format_serials(range(20)) == ['0x%x' % i for i in range(10)]
    assert format_serials(['x']) == ['x']
