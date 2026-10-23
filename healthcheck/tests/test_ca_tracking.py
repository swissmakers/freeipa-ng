#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Expected certmonger tracking of a freeipa-ng server (integration plan
3.4, D-INT-4): the CA rows come from cainstance.ca_tracking_requests()
and krainstance.kra_tracking_requests()."""

import copy

from base import BaseTest
from unittest.mock import Mock, patch
from util import capture_results, CAInstance, KRAInstance, m_api
import mock_certmonger
from mock_certmonger import create_mock_dbus, _certmonger

from ipahealthcheck.core import config, constants
from ipahealthcheck.ipa import certs as hc_certs
from ipahealthcheck.ipa.plugin import registry
from ipahealthcheck.ipa.certs import (
    IPACertTracking, get_expected_requests, tracking_criteria)

from ipaplatform.paths import paths

TEMPLATE = paths.CERTMONGER_COMMAND_TEMPLATE
RENEW_AGENT = 'dogtag-ipa-ca-renew-agent'

CA_ROWS = {
    'auditSigningCert cert-pki-ca': 'caSignedLogCert',
    'ocspSigningCert cert-pki-ca': 'caOCSPCert',
    'subsystemCert cert-pki-ca': 'caSubsystemCert',
    'caSigningCert cert-pki-ca': 'caCACert',
}
KRA_ROWS = {
    'auditSigningCert cert-pki-kra': 'caAuditSigningCert',
    'transportCert cert-pki-kra': 'caTransportCert',
    'storageCert cert-pki-kra': 'caStorageCert',
}

RA_CRITERIA = {
    'cert-file': paths.RA_AGENT_PEM,
    'key-file': paths.RA_AGENT_KEY,
    'ca-name': RENEW_AGENT,
    'cert-presave-command': TEMPLATE % 'renew_ra_cert_pre',
    'cert-postsave-command': TEMPLATE % 'renew_ra_cert',
    'template-profile': 'caSubsystemCert',
}


def token_criteria(nickname, profile, token=None):
    criteria = {
        'cert-database': paths.IPA_CA_TOKEN_DIR,
        'cert-nickname': nickname,
        'ca-name': RENEW_AGENT,
        'cert-presave-command': TEMPLATE % 'stop_ipaca',
        'cert-postsave-command': TEMPLATE % ('renew_ca_cert "%s"' % nickname),
        'template-profile': profile,
    }
    if token:
        criteria['key-token'] = token
    return criteria


def test_tracking_criteria_file():
    request = dict(certpath=(paths.RA_AGENT_PEM, paths.RA_AGENT_KEY),
                   ca=RENEW_AGENT, profile='caSubsystemCert',
                   pre_command='renew_ra_cert_pre',
                   post_command='renew_ra_cert', storage='FILE')
    assert tracking_criteria(request) == RA_CRITERIA


def test_tracking_criteria_nssdb():
    nickname = 'auditSigningCert cert-pki-ca'
    request = dict(certpath=paths.IPA_CA_TOKEN_DIR, ca=RENEW_AGENT,
                   nickname=nickname, token_name='internal', pin='secret',
                   pre_command='stop_ipaca',
                   post_command='renew_ca_cert "%s"' % nickname,
                   profile='caSignedLogCert', storage='NSSDB',
                   nss_user=None)
    criteria = tracking_criteria(request)
    assert criteria == token_criteria(nickname, 'caSignedLogCert')
    # the PIN is never a search criterion
    assert 'secret' not in criteria.values()


def test_tracking_criteria_hsm_and_absolute_command():
    request = dict(certpath=paths.IPA_CA_TOKEN_DIR, ca=RENEW_AGENT,
                   nickname='caSigningCert cert-pki-ca', token_name='hsm',
                   pre_command='/usr/bin/true', profile='caCACert')
    criteria = tracking_criteria(request)
    assert criteria['key-token'] == 'hsm'
    assert criteria['cert-presave-command'] == '/usr/bin/true'
    assert 'cert-postsave-command' not in criteria


class DsInstance:
    def get_server_cert_nickname(self, serverid):
        return 'Server-Cert'


class ExpectedRequestsTest(BaseTest):
    """get_expected_requests with the real tracking tables of the
       installer (cainstance/krainstance) and the other certificates
       mocked."""
    patches = {
        'ipahealthcheck.ipa.certs.is_ipa_issued_cert':
        Mock(return_value=True),
        'ipaserver.install.certs.CertDB':
        Mock(),
        'ipapython.certdb.NSSDatabase':
        Mock(),
        'ipalib.x509.load_certificate_from_file':
        Mock(return_value=object()),
        'ipaserver.install.krbinstance.get_pkinit_request_ca':
        Mock(return_value='IPA'),
    }

    def expected(self, ca, kra=False, ca_enabled=True, existing=()):
        hc_certs.expected_requests = []
        m_api.Command.ca_is_enabled.return_value = {'result': ca_enabled}
        existing = set(existing) | {paths.KDC_CERT}
        with patch('ipahealthcheck.ipa.certs.os.path.exists',
                   Mock(side_effect=lambda p: p in existing)), \
                patch('ipaserver.install.krainstance.KRAInstance',
                      Mock(return_value=KRAInstance(kra))), \
                patch('ipapython.certdb.NSSDatabase') as nssdb:
            nssdb.return_value.has_nickname.return_value = False
            try:
                return get_expected_requests(ca, DsInstance(),
                                             'IPA-EXAMPLE', None)
            finally:
                hc_certs.expected_requests = []

    def tearDown(self):
        # no check result to inspect
        pass


class TestExpectedRequests(ExpectedRequestsTest):

    def test_ca_server(self):
        requests = self.expected(CAInstance())
        assert requests[0] == RA_CRITERIA
        token_rows = [r for r in requests if 'cert-database' in r and
                      r['cert-database'] == paths.IPA_CA_TOKEN_DIR]
        assert token_rows == [token_criteria(n, p)
                              for n, p in CA_ROWS.items()]
        # never Server-Cert cert-pki-ca (D-INT-5), never an LWCA (D-INT-6)
        nicknames = [r.get('cert-nickname') for r in requests]
        assert 'Server-Cert cert-pki-ca' not in nicknames
        assert not any(n and n.startswith('caSigningCert cert-pki-ca ')
                       for n in nicknames)
        assert not any(paths.PKI_TOMCAT_ALIAS_DIR == r.get('cert-database')
                       for r in requests)
        # HTTP, LDAP, KDC
        assert {'cert-file': paths.HTTPD_CERT_FILE,
                'key-file': paths.HTTPD_KEY_FILE, 'ca-name': 'IPA',
                'cert-postsave-command': TEMPLATE % 'restart_httpd'} \
            in requests
        assert any(r.get('cert-nickname') == 'Server-Cert'
                   for r in requests)
        assert any(r.get('cert-file') == paths.KDC_CERT for r in requests)
        assert len(requests) == 8

    def test_kra_server(self):
        requests = self.expected(CAInstance(), kra=True)
        token_rows = [r for r in requests
                      if r.get('cert-database') == paths.IPA_CA_TOKEN_DIR]
        expected = dict(CA_ROWS)
        expected.update(KRA_ROWS)
        assert token_rows == [token_criteria(n, p)
                              for n, p in expected.items()]
        assert len(requests) == 11

    def test_hsm(self):
        with patch('ipaserver.install.cainstance.token_settings',
                   Mock(return_value=Mock(hsm=True, token_name='hsm'))), \
                patch('ipaserver.install.cainstance.token_pin',
                      Mock(return_value='secret')):
            requests = self.expected(CAInstance(hsm_enabled=True,
                                                token='hsm'))
        token_rows = [r for r in requests
                      if r.get('cert-database') == paths.IPA_CA_TOKEN_DIR]
        assert token_rows == [token_criteria(n, p, token='hsm')
                              for n, p in CA_ROWS.items()]

    def test_replica_without_ca(self):
        """The RA certificate is on every server of a realm with a CA"""
        requests = self.expected(CAInstance(False))
        assert requests[0] == RA_CRITERIA
        assert not any('cert-database' in r and
                       r['cert-database'] == paths.IPA_CA_TOKEN_DIR
                       for r in requests)
        assert len(requests) == 4

    def test_ca_less(self):
        requests = self.expected(CAInstance(False), ca_enabled=False)
        assert RA_CRITERIA not in requests
        assert len(requests) == 3

    def test_dns_over_tls_ipa_issued(self):
        requests = self.expected(
            CAInstance(), existing={paths.BIND_DNS_OVER_TLS_CRT})
        assert {'cert-file': paths.BIND_DNS_OVER_TLS_CRT,
                'key-file': paths.BIND_DNS_OVER_TLS_KEY,
                'ca-name': 'IPA'} in requests

    def test_dns_over_tls_user_provided(self):
        def issued(api, cert):
            return cert != 'dot'

        with patch('ipahealthcheck.ipa.certs.is_ipa_issued_cert',
                   Mock(side_effect=issued)), \
                patch('ipalib.x509.load_certificate_from_file',
                      Mock(side_effect=lambda p: 'dot'
                           if p == paths.BIND_DNS_OVER_TLS_CRT
                           else 'other')):
            requests = self.expected(
                CAInstance(), existing={paths.BIND_DNS_OVER_TLS_CRT})
        assert not any(r.get('cert-file') == paths.BIND_DNS_OVER_TLS_CRT
                       for r in requests)


def cm_request(request_id, criteria, ca_name=None):
    """A fake certmonger request carrying the expected properties"""
    request = dict(criteria)
    request['nickname'] = request_id
    if ca_name:
        request['ca-name'] = ca_name
    return request


class TestNativeTracking(BaseTest):
    """IPACertTracking against certmonger requests of a converted or
       freshly installed freeipa-ng CA server"""
    expected = [RA_CRITERIA] + [token_criteria(n, p)
                                for n, p in CA_ROWS.items()]
    patches = {
        'ipahealthcheck.ipa.certs.get_expected_requests':
        Mock(return_value=copy.deepcopy(expected)),
        'ipalib.install.certmonger._cm_dbus_object':
        Mock(side_effect=create_mock_dbus),
        'ipalib.install.certmonger._certmonger':
        Mock(return_value=_certmonger()),
    }

    def set_requests(self, requests):
        mock_certmonger.cm_requests = requests

    def run_tracking(self):
        framework = object()
        registry.initialize(framework, config.Config)
        self.results = capture_results(IPACertTracking(registry))
        return self.results.results

    def test_all_tracked(self):
        self.set_requests([cm_request(str(i), c)
                           for i, c in enumerate(self.expected)])
        results = self.run_tracking()
        assert len(results) == 5
        for result in results:
            assert result.result == constants.SUCCESS

    def test_lwca_request_is_unexpected(self):
        """certmonger no longer renews lightweight CAs (D-INT-6)"""
        lwca = token_criteria('caSigningCert cert-pki-ca 1234-5678',
                              'caCACert')
        requests = [cm_request(str(i), c)
                    for i, c in enumerate(self.expected)]
        requests.append(cm_request('99', lwca))
        self.set_requests(requests)
        results = self.run_tracking()
        assert len(results) == 6
        assert results[-1].result == constants.WARNING
        assert results[-1].kw.get('key') == '99'

    def test_dogtag_presave_is_missing(self):
        """A request still running stop_pkicad does not match"""
        requests = [cm_request(str(i), c)
                    for i, c in enumerate(self.expected)]
        requests[1]['cert-presave-command'] = TEMPLATE % 'stop_pkicad'
        self.set_requests(requests)
        results = self.run_tracking()
        errors = [r for r in results if r.result == constants.ERROR]
        warnings = [r for r in results if r.result == constants.WARNING]
        assert len(errors) == 1
        assert 'stop_ipaca' in errors[0].kw.get('key')
        assert len(warnings) == 1
        assert warnings[0].kw.get('key') == '1'
