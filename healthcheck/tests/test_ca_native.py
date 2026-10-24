#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ipahealthcheck.ca.native: service, token, configuration, markers,
time zone, audit log and HSM checks of the native CA."""

from datetime import timedelta
import os
import tempfile

from base import BaseTest
from unittest.mock import Mock, patch
from util import capture_results, CAInstance, KRAInstance, m_api
from ca_util import FakeConfig, FakeTool, PKI, tool_time, utcnow

from ipahealthcheck.core import config, constants
from ipahealthcheck.ca.plugin import ToolResult, registry
from ipahealthcheck.ca.native import (
    AuditLogSigningCheck,
    CAConfigCheck,
    CAServiceStatusCheck,
    CASystemCertCheck,
    HSMTokenCheck,
    NGCAMarkerCheck,
    TimezoneCheck,
)

from ipalib import errors
from ipaplatform.paths import paths
from ipapython.dn import DN
from ipapython.ipaldap import LDAPClient, LDAPEntry

HEALTHY_STATUS = {
    'healthy': True,
    'config': {'token': 'nss'},
    'ldap': {'reachable': True},
    'host_ca': {'nickname': 'caSigningCert cert-pki-ca',
                'key_present': True, 'valid': True},
    'timezone': {'ok': True},
    'acme': {'enabled': False},
}


def make_config(days=28):
    cfg = config.Config()
    cfg.cert_expiration_days = days
    return cfg


class CACheckTest(BaseTest):
    patches = {
        'ipaserver.install.cainstance.CAInstance':
        Mock(return_value=CAInstance()),
        'ipaserver.install.krainstance.KRAInstance':
        Mock(return_value=KRAInstance(False)),
    }

    def run_check(self, cls, tool_results=None, ca_config=None, conn=None):
        registry.initialize(object(), make_config())
        tool = FakeTool(tool_results or {})
        with patch('ipahealthcheck.ca.plugin.run_ipa_ca', tool), \
                patch.object(registry, 'ca_config',
                             Mock(return_value=ca_config or FakeConfig())):
            f = cls(registry)
            if conn is not None:
                f.conn = conn
            self.results = capture_results(f)
        for result in self.results.results:
            # every message renders with the keywords of its result
            if 'msg' in result.kw:
                result.kw['msg'].format(**result.kw)
        return self.results.results

    def by_key(self):
        return {r.kw.get('key'): r for r in self.results.results}


def health(age=timedelta(seconds=30), jobs=None):
    return {'pid': 4711, 'updated': tool_time(utcnow() - age),
            'current_job': None, 'jobs': jobs or {}}


@patch('ipapython.dogtag.ca_status', Mock(return_value='running'))
class TestCAServiceStatus(CACheckTest):

    def run_status(self, running=True, report=None, status=HEALTHY_STATUS):
        with patch('ipahealthcheck.ca.native.read_worker_health',
                   Mock(return_value=(running, report or health()))):
            return self.run_check(CAServiceStatusCheck,
                                  {('status', '--json'): status})

    def test_healthy(self):
        results = self.run_status()
        assert len(results) == 3
        for result in results:
            assert result.result == constants.SUCCESS
            assert result.source == 'ipahealthcheck.ca.native'
            assert result.check == 'CAServiceStatusCheck'
        assert set(self.by_key()) == {'ca_status', 'worker',
                                      'ipa_ca_status'}

    def test_status_starting(self):
        with patch('ipapython.dogtag.ca_status',
                   Mock(return_value='starting')):
            self.run_status()
        result = self.by_key()['ca_status']
        assert result.result == constants.CRITICAL
        assert result.kw.get('status') == 'starting'

    def test_status_unreachable(self):
        with patch('ipapython.dogtag.ca_status',
                   Mock(side_effect=errors.NetworkError(uri='x',
                                                        error='refused'))):
            self.run_status()
        result = self.by_key()['ca_status']
        assert result.result == constants.CRITICAL
        assert 'refused' in result.kw.get('error')

    def test_worker_not_running(self):
        self.run_status(running=False)
        result = self.by_key()['worker']
        assert result.result == constants.CRITICAL
        assert 'not running' in result.kw.get('msg')

    def test_worker_no_health(self):
        with patch('ipahealthcheck.ca.native.read_worker_health',
                   Mock(return_value=(True, None))):
            self.run_check(CAServiceStatusCheck,
                           {('status', '--json'): HEALTHY_STATUS})
        result = self.by_key()['worker']
        assert result.result == constants.CRITICAL
        assert result.kw.get('path') == '/run/ipa-ca/worker.health'

    def test_worker_late(self):
        self.run_status(report=health(age=timedelta(minutes=30)))
        result = self.by_key()['worker']
        assert result.result == constants.WARNING
        assert result.kw.get('minutes') == 30

    def test_worker_hung(self):
        self.run_status(report=health(age=timedelta(hours=2)))
        result = self.by_key()['worker']
        assert result.result == constants.CRITICAL
        assert 'hangs' in result.kw.get('msg')

    def test_failing_job(self):
        jobs = {
            'crl': {'failures': 3, 'last_error': 'LDAP down',
                    'last_success': None},
            'cert_status': {'failures': 0},
        }
        self.run_status(report=health(jobs=jobs))
        result = self.by_key()['worker_job_crl']
        assert result.result == constants.WARNING
        assert result.kw.get('failures') == 3
        assert result.kw.get('error') == 'LDAP down'
        assert 'worker_job_cert_status' not in self.by_key()

    def test_unhealthy_tool_status(self):
        status = dict(HEALTHY_STATUS, healthy=False,
                      ldap={'error': "can't contact LDAP server"},
                      host_ca={'key_present': False, 'valid': True})
        self.run_status(status=status)
        result = self.by_key()['ipa_ca_status']
        assert result.result == constants.CRITICAL
        assert "ldap: can't contact LDAP server" in result.kw['problems']
        assert 'host_ca: the CA signing key is missing' in \
            result.kw['problems']

    def test_host_ca_problems(self):
        """T8-R2-F1: host_ca.problems (bundle/LDAP mismatch) is reported"""
        bundle = ('/etc/ipa/ca.crt does not contain the token\'s CA '
                  'certificate 0x1')
        status = dict(HEALTHY_STATUS, healthy=False,
                      host_ca=dict(HEALTHY_STATUS['host_ca'],
                                   bundle_match=False, problems=[bundle]))
        self.run_status(status=status)
        result = self.by_key()['ipa_ca_status']
        assert result.result == constants.CRITICAL
        assert result.kw['problems'] == ['host_ca: ' + bundle]
        assert bundle in result.kw['msg'].format(**result.kw)

    def test_ra_agent_problem(self):
        """T8-R2-F1: ra_agent.problem (unmapped RA certificate)"""
        problem = ('no agent in ou=people,o=ipaca holds the RA '
                   'certificate 0x7: the framework cannot log in to the '
                   'CA; run ipa-cert-fix')
        status = dict(HEALTHY_STATUS, healthy=False,
                      ra_agent={'checked': True, 'serial': '0x7',
                                'user': None, 'problem': problem})
        self.run_status(status=status)
        result = self.by_key()['ipa_ca_status']
        assert result.result == constants.CRITICAL
        assert result.kw['problems'] == ['ra_agent: ' + problem]

    def test_ra_agent_probe_error(self):
        status = dict(HEALTHY_STATUS, healthy=False,
                      ra_agent={'error': 'LDAP timeout'})
        self.run_status(status=status)
        result = self.by_key()['ipa_ca_status']
        assert result.kw['problems'] == ['ra_agent: LDAP timeout']

    def test_unknown_probe_problems(self):
        """Probes added later are covered by the generic walk"""
        status = dict(HEALTHY_STATUS, healthy=False,
                      future={'problems': ['one', 'two']})
        self.run_status(status=status)
        result = self.by_key()['ipa_ca_status']
        assert result.kw['problems'] == ['future: one', 'future: two']

    def test_unhealthy_without_reason(self):
        """Not the last stdout line of the JSON ('}')"""
        status = dict(HEALTHY_STATUS, healthy=False)
        self.run_status(status=status)
        result = self.by_key()['ipa_ca_status']
        assert result.result == constants.CRITICAL
        assert result.kw['problems'] == [
            'ipa-ca status reports healthy=false; run ipa-ca status for '
            'details']
        assert '}' not in result.kw['problems']

    def test_tool_missing(self):
        self.run_status(status=None)
        result = self.by_key()['ipa_ca_status']
        assert result.result == constants.CRITICAL
        assert 'No such file' in result.kw.get('error')

    @patch('ipaserver.install.cainstance.CAInstance')
    def test_ca_not_configured(self, mock_ca):
        mock_ca.return_value = CAInstance(False)
        assert self.run_status() == []


class TestCASystemCert(CACheckTest):
    pki = PKI()
    ca_nicknames = ('caSigningCert cert-pki-ca',
                    'ocspSigningCert cert-pki-ca',
                    'subsystemCert cert-pki-ca',
                    'auditSigningCert cert-pki-ca')
    kra_nicknames = ('transportCert cert-pki-kra',
                     'storageCert cert-pki-kra',
                     'auditSigningCert cert-pki-kra')

    def run_certs(self, pki=None, listing=None, extra=(), ca_crt=None):
        pki = pki or self.pki
        if listing is None:
            listing = pki.token_list(self.ca_nicknames)
        with tempfile.TemporaryDirectory() as tmp:
            ca_crt_path = os.path.join(tmp, 'ca.crt')
            (ca_crt or pki).ca_crt(ca_crt_path, extra)
            with patch.object(paths, 'IPA_CA_CRT', ca_crt_path), \
                    patch('ipahealthcheck.ca.plugin.CAPlugin.'
                          'token_certificate',
                          Mock(side_effect=pki.ipa_certificate)):
                return self.run_check(CASystemCertCheck,
                                      {('token', 'list', '--json'): listing})

    def test_all_ok(self):
        results = self.run_certs()
        assert len(results) == 4
        for result in results:
            assert result.result == constants.SUCCESS
            assert result.source == 'ipahealthcheck.ca.native'
            assert result.check == 'CASystemCertCheck'
        assert set(self.by_key()) == set(self.ca_nicknames)

    @patch('ipaserver.install.krainstance.KRAInstance',
           Mock(return_value=KRAInstance(True)))
    def test_kra_ok(self):
        nicknames = self.ca_nicknames + self.kra_nicknames
        results = self.run_certs(listing=self.pki.token_list(nicknames))
        assert len(results) == 7
        for result in results:
            assert result.result == constants.SUCCESS
        assert set(self.by_key()) == set(nicknames)

    @patch('ipaserver.install.krainstance.KRAInstance',
           Mock(return_value=KRAInstance(True)))
    def test_kra_cert_missing(self):
        nicknames = self.ca_nicknames + self.kra_nicknames[1:]
        self.run_certs(listing=self.pki.token_list(nicknames))
        result = self.by_key()['transportCert cert-pki-kra']
        assert result.result == constants.ERROR
        assert 'missing from the CA token' in result.kw.get('msg')

    def test_ca_cert_missing(self):
        self.run_certs(listing=self.pki.token_list(self.ca_nicknames[1:]))
        result = self.by_key()['caSigningCert cert-pki-ca']
        assert result.result == constants.CRITICAL

    def test_key_missing(self):
        listing = self.pki.token_list(self.ca_nicknames)
        listing['certificates'][2]['key'] = False
        self.run_certs(listing=listing)
        result = self.by_key()['subsystemCert cert-pki-ca']
        assert result.result == constants.ERROR
        assert 'private key' in result.kw.get('msg')

    def test_hsm_prefix(self):
        """Token listings of an HSM carry the token prefix"""
        listing = self.pki.token_list(self.ca_nicknames)
        for row in listing['certificates']:
            row['nickname'] = 'hsm:' + row['nickname']
        with patch('ipaserver.install.cainstance.CAInstance',
                   Mock(return_value=CAInstance(hsm_enabled=True,
                                                token='hsm'))):
            results = self.run_certs(listing=listing)
        assert len(results) == 4
        for result in results:
            assert result.result == constants.SUCCESS

    def expiring_pki(self, **kw):
        pki = PKI()
        pki.issue('auditSigningCert cert-pki-ca', 'CA Audit', **kw)
        return pki

    def test_expiring_soon(self):
        pki = self.expiring_pki(not_before=utcnow() - timedelta(days=355),
                                days=365)
        self.run_certs(pki=pki, listing=pki.token_list(self.ca_nicknames))
        result = self.by_key()['auditSigningCert cert-pki-ca']
        assert result.result == constants.WARNING
        assert result.kw.get('days') in (9, 10)

    def test_expiring_within_a_day(self):
        pki = self.expiring_pki(
            not_before=utcnow() - timedelta(days=365) + timedelta(hours=12),
            days=365)
        self.run_certs(pki=pki, listing=pki.token_list(self.ca_nicknames))
        result = self.by_key()['auditSigningCert cert-pki-ca']
        assert result.result == constants.CRITICAL
        assert '24 hours' in result.kw.get('msg')

    def test_expired(self):
        pki = self.expiring_pki(not_before=utcnow() - timedelta(days=400),
                                days=365)
        self.run_certs(pki=pki, listing=pki.token_list(self.ca_nicknames))
        result = self.by_key()['auditSigningCert cert-pki-ca']
        assert result.result == constants.CRITICAL
        assert 'expired' in result.kw.get('msg')

    def test_not_yet_valid(self):
        pki = self.expiring_pki(not_before=utcnow() + timedelta(days=2))
        self.run_certs(pki=pki, listing=pki.token_list(self.ca_nicknames))
        result = self.by_key()['auditSigningCert cert-pki-ca']
        assert result.result == constants.ERROR

    def test_ca_cert_not_in_ca_crt(self):
        """The token's CA certificate must be distributed in ca.crt"""
        self.run_certs(ca_crt=PKI())
        result = self.by_key()['caSigningCert cert-pki-ca']
        assert result.result == constants.ERROR
        assert 'is not in' in result.kw.get('msg')

    def test_issued_by_another_ca(self):
        pki = PKI()
        other = PKI()
        pki.certs['ocspSigningCert cert-pki-ca'] = \
            other.certs['ocspSigningCert cert-pki-ca']
        self.run_certs(pki=pki, listing=pki.token_list(self.ca_nicknames))
        result = self.by_key()['ocspSigningCert cert-pki-ca']
        assert result.result == constants.ERROR
        assert 'not issued by the CA certificate' in result.kw.get('msg')
        assert self.by_key()['subsystemCert cert-pki-ca'].result == \
            constants.SUCCESS

    def test_unreadable_token_certificate(self):
        def token_certificate(nickname):
            raise RuntimeError('Failed to get %s' % nickname)

        with tempfile.TemporaryDirectory() as tmp:
            ca_crt_path = self.pki.ca_crt(os.path.join(tmp, 'ca.crt'))
            with patch.object(paths, 'IPA_CA_CRT', ca_crt_path), \
                    patch('ipahealthcheck.ca.plugin.CAPlugin.'
                          'token_certificate',
                          Mock(side_effect=token_certificate)):
                self.run_check(CASystemCertCheck, {
                    ('token', 'list', '--json'):
                    self.pki.token_list(self.ca_nicknames)})
        for result in self.results.results:
            assert result.result == constants.ERROR
            assert 'Unable to read' in result.kw.get('msg')

    def test_token_list_fails(self):
        self.run_certs(listing=ToolResult(
            1, None, '', 'ipa-ca: error: token login failed'))
        assert len(self.results) == 1
        result = self.results.results[0]
        assert result.result == constants.CRITICAL
        assert result.kw.get('key') == 'token'
        assert result.kw.get('error') == 'ipa-ca: error: token login failed'

    @patch('ipaserver.install.cainstance.CAInstance')
    def test_ca_not_configured(self, mock_ca):
        mock_ca.return_value = CAInstance(False)
        assert self.run_certs() == []


@patch('ipapython.dogtag.ca_status', Mock(return_value='running'))
class TestCAConfig(CACheckTest):

    def test_valid(self):
        results = self.run_check(CAConfigCheck, {
            ('config-check',): ToolResult(
                0, None, '/etc/ipa/ca/ipa-ca.conf: OK', '')})
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].kw.get('key') == 'ipa_ca_conf'

    def test_invalid(self):
        results = self.run_check(CAConfigCheck, {
            ('config-check',): ToolResult(
                1, None, '',
                'ipa-ca: error: invalid configuration: [token] type\n')})
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('error') == \
            'ipa-ca: error: invalid configuration: [token] type'


class mock_ldap:
    SCOPE_SUBTREE = 2

    def __init__(self, entries):
        self.entries = {entry.dn: entry for entry in entries}

    def get_entry(self, dn, attrs_list=None):
        if dn not in self.entries:
            raise errors.NotFound(reason='test')
        return self.entries[dn]


def role_entry(role, *values):
    fake_conn = LDAPClient('ldap://localhost', no_schema=True)
    dn = DN(('cn', role), ('cn', m_api.env.host), m_api.env.container_masters,
            m_api.env.basedn)
    entry = LDAPEntry(fake_conn, dn)
    entry['ipaConfigString'] = list(values)
    return entry


@patch('ipahealthcheck.ca.native.dogtag_ca_configured',
       Mock(return_value=False))
@patch('ipaserver.masters.find_dogtag_ca_servers', Mock(return_value=[]))
class TestNGCAMarker(CACheckTest):

    def test_marker_present(self):
        conn = mock_ldap([role_entry('CA', 'enabledService', 'ngca',
                                     'caRenewalMaster')])
        results = self.run_check(NGCAMarkerCheck, conn=conn)
        assert len(results) == 2
        for result in results:
            assert result.result == constants.SUCCESS
            assert result.check == 'NGCAMarkerCheck'
        assert set(self.by_key()) == {'ngca_marker_CA', 'dogtag_ca_servers'}

    def test_marker_missing(self):
        conn = mock_ldap([role_entry('CA', 'enabledService')])
        self.run_check(NGCAMarkerCheck, conn=conn)
        result = self.by_key()['ngca_marker_CA']
        assert result.result == constants.ERROR
        assert result.kw.get('marker') == 'ngCA'

    def test_role_entry_missing(self):
        self.run_check(NGCAMarkerCheck, conn=mock_ldap([]))
        result = self.by_key()['ngca_marker_CA']
        assert result.result == constants.ERROR
        assert 'does not exist' in result.kw.get('msg')

    @patch('ipaserver.install.krainstance.KRAInstance',
           Mock(return_value=KRAInstance(True)))
    def test_kra_marker_missing(self):
        conn = mock_ldap([role_entry('CA', 'ngCA'),
                          role_entry('KRA', 'enabledService')])
        self.run_check(NGCAMarkerCheck, conn=conn)
        assert self.by_key()['ngca_marker_CA'].result == constants.SUCCESS
        assert self.by_key()['ngca_marker_KRA'].result == constants.ERROR

    def test_dogtag_peers(self):
        conn = mock_ldap([role_entry('CA', 'ngCA')])
        with patch('ipaserver.masters.find_dogtag_ca_servers',
                   Mock(return_value=['dogtag.ipa.example',
                                      m_api.env.host])):
            self.run_check(NGCAMarkerCheck, conn=conn)
        result = self.by_key()['dogtag_ca_servers']
        assert result.result == constants.WARNING
        assert result.kw.get('servers') == ['dogtag.ipa.example']

    @patch('ipaserver.install.cainstance.CAInstance')
    def test_dogtag_not_converted(self, mock_ca):
        """An unconverted Dogtag CA is reported, nothing else is checked"""
        mock_ca.return_value = CAInstance(False)
        with patch('ipahealthcheck.ca.native.dogtag_ca_configured',
                   Mock(return_value=True)):
            results = self.run_check(NGCAMarkerCheck, conn=mock_ldap([]))
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('key') == 'dogtag_not_converted'
        assert '--check-dogtag-conversion' in results[0].kw.get('msg')


class TestTimezone(CACheckTest):

    def run_tz(self, report):
        return self.run_check(TimezoneCheck,
                              {('timezone-check', '--json'): report})

    def test_ok(self):
        results = self.run_tz({'ok': True, 'mode': 'enforce', 'checked': 10,
                               'offsets': [], 'warnings': [],
                               'evidence': 'dogtag'})
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].kw.get('zone') == 'Europe/Zurich'
        assert results[0].kw.get('evidence') == 'dogtag'

    def test_mismatch(self):
        results = self.run_tz({'ok': False, 'mode': 'enforce', 'checked': 10,
                               'offsets': [-7200], 'warnings': [],
                               'evidence': 'dogtag'})
        assert len(results) == 1
        assert results[0].result == constants.CRITICAL
        assert results[0].kw.get('offsets') == [-7200]

    def test_warnings(self):
        self.run_tz({'ok': True, 'mode': 'enforce', 'checked': 10,
                     'offsets': [3600],
                     'warnings': ['1 of 10 stored dates differ'],
                     'evidence': 'dogtag'})
        assert len(self.results) == 2
        assert self.results.results[0].result == constants.WARNING
        assert self.results.results[0].kw.get('key') == 'timezone_warning'
        assert self.results.results[1].result == constants.SUCCESS

    def test_disabled(self):
        results = self.run_tz({'ok': True, 'mode': 'off', 'checked': 0,
                               'offsets': [], 'warnings': [],
                               'evidence': 'disabled'})
        assert len(results) == 1
        assert results[0].result == constants.WARNING
        assert 'disabled' in results[0].kw.get('msg')

    def test_tool_fails(self):
        results = self.run_tz(ToolResult(1, None, '',
                                         'ipa-ca: error: LDAP down'))
        assert len(results) == 1
        assert results[0].result == constants.ERROR


class TestAuditLog(CACheckTest):

    def run_audit(self, report=None, exists=True, **config_kw):
        with patch('ipahealthcheck.ca.native.os.path.exists',
                   Mock(return_value=exists)):
            return self.run_check(
                AuditLogSigningCheck,
                {('audit-verify', '--json'): report},
                ca_config=FakeConfig(**config_kw))

    def test_ok(self):
        results = self.run_audit({'records': 120, 'errors': [],
                                  'gseq_gaps': [], 'warnings': []})
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].kw.get('records') == 120

    def test_errors(self):
        results = self.run_audit({'records': 120,
                                  'errors': ['line 7: bad signature'],
                                  'gseq_gaps': [[40, 42]]})
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('errors') == [
            'line 7: bad signature', '1 gap(s) in the record sequence']

    def test_unsigned(self):
        results = self.run_audit(audit_signed=False)
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].kw.get('signed') is False

    def test_missing_log(self):
        results = self.run_audit(exists=False)
        assert len(results) == 1
        assert results[0].result == constants.WARNING
        assert results[0].kw.get('path') == '/var/log/ipa-ca/audit.log'

    def test_tool_fails(self):
        results = self.run_audit(None)
        assert len(results) == 1
        assert results[0].result == constants.ERROR


@patch('ipaserver.install.cainstance.CAInstance',
       Mock(return_value=CAInstance(hsm_enabled=True, token='hsm')))
class TestHSMToken(CACheckTest):
    hsm_config = FakeConfig(token_type='pkcs11', token_name='hsm',
                            module='/usr/lib64/pkcs11/libsofthsm2.so')

    def run_hsm(self, status, module_exists=True):
        with patch('ipahealthcheck.ca.native.os.path.exists',
                   Mock(return_value=module_exists)):
            return self.run_check(HSMTokenCheck,
                                  {('status', '--json'): status},
                                  ca_config=self.hsm_config)

    def test_ok(self):
        results = self.run_hsm(HEALTHY_STATUS)
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].kw.get('token') == 'hsm'

    def test_module_missing(self):
        results = self.run_hsm(HEALTHY_STATUS, module_exists=False)
        assert len(results) == 1
        assert results[0].result == constants.CRITICAL
        assert results[0].kw.get('key') == 'hsm_module'

    def test_token_unreachable(self):
        status = dict(HEALTHY_STATUS, healthy=False,
                      host_ca={'error': 'CKR_TOKEN_NOT_PRESENT'})
        results = self.run_hsm(status)
        assert len(results) == 1
        assert results[0].result == constants.CRITICAL
        assert results[0].kw.get('error') == 'CKR_TOKEN_NOT_PRESENT'

    def test_key_missing(self):
        status = dict(HEALTHY_STATUS, healthy=False,
                      host_ca={'nickname': 'hsm:caSigningCert cert-pki-ca',
                               'key_present': False, 'valid': True})
        results = self.run_hsm(status)
        assert len(results) == 1
        assert results[0].result == constants.CRITICAL
        assert results[0].kw.get('key') == 'hsm_ca_key'

    def test_softoken(self):
        """Nothing to check without an HSM"""
        # a with block: method decorators are entered before the class
        # decorator, which would win
        with patch('ipaserver.install.cainstance.CAInstance',
                   Mock(return_value=CAInstance())):
            assert self.run_hsm(HEALTHY_STATUS) == []
