#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Backends of ``ipaserver/plugins/dogtag.py`` against 4.13.4 captures.

Every scenario replays the Dogtag 11.9 answers recorded while FreeIPA
4.13.4 ran the same backend call (``data/golden/ipa-wire``) and checks that
the rewritten backend sends the same significant requests (paths, query
strings and JSON bodies; the per-call info/login/logout overhead is not
compared) and returns the same dictionaries or raises the same
``ipalib.errors`` with the same messages. Deliberate fixes are asserted
explicitly: issuer DN search, UTC dates, profile paging, hex request ids.

The scenarios run in a server-context subprocess with ``pki`` blocked
(:func:`test_client.run_scenarios`).
"""

import base64
import json

import pytest

from ipapython.dn import DN

from ipatests.test_ipaserver.test_ca.test_client import (
    HOST, HOST_AID, SUB1_AID, execute_scenarios, golden_calls, golden_json,
    ng_calls, run_scenarios, unjson)

SUB3_AID = '59c87fd5-a119-4cf7-bbba-6bda611c9f59'
SUB4_AID = '093bbe22-52a2-41e6-8a0e-1aec7c2a368a'

SCENARIOS = {}


def scenario(golden, *routes):
    """Register ``function(api, golden, fake)`` as a scenario."""
    def decorator(function):
        SCENARIOS[function.__name__] = (golden, routes, function)
        return function
    return decorator


def subprocess_main(confdir, out):
    """Entry point of the scenario subprocess."""
    execute_scenarios(SCENARIOS, confdir, out)


def _post_body(golden, prefix):
    for exchange in golden['exchanges']:
        request = exchange['request']
        if request['method'] in ('POST', 'PUT') and \
                request['path'].startswith(prefix):
            return request['body']
    raise KeyError(prefix)


def _csr(golden):
    body = _post_body(golden, '/ca/v2/certrequests')
    return [a['Value'] for a in body['Input'][0]['Attribute']
            if a['name'] == 'cert_request'][0]


# ---------------------------------------------------------------------------
# ra
# ---------------------------------------------------------------------------

@scenario('ipa-wire/01-cert_show.json')
def get_certificate(api, golden, fake):
    return api.Backend.ra.get_certificate(
        178176232527011324646062943920681584691)


@scenario('ipa-wire/03-cert_show-revoked-keycompromise.json')
def get_certificate_revoked(api, golden, fake):
    return api.Backend.ra.get_certificate(
        '148095764540935972491978162080974586163')


@scenario('ipa-wire/04-cert_show-on-hold.json')
def get_certificate_on_hold(api, golden, fake):
    return api.Backend.ra.get_certificate(
        291146271872511554440578196613593161903)


@scenario('ipa-wire/07-cert_show-unknown.json')
def get_certificate_unknown(api, golden, fake):
    return api.Backend.ra.get_certificate('0x1f')


@scenario(None, 'info/03-pki-rest-info.json', 'certs/10-v1-get.json',
          lambda fake: fake.add('GET', '/pki/v2/info', status=404,
                                body=b'Not Found'))
def get_certificate_v1(api, golden, fake):
    return api.Backend.ra.get_certificate(
        178176232527011324646062943920681584691)


@scenario('ipa-wire/20-cert_request.json')
def request_certificate(api, golden, fake):
    return api.Backend.ra.request_certificate(
        _csr(golden), 'caIPAserviceCert', HOST_AID)


@scenario('ipa-wire/21-cert_request-subca-chain.json')
def request_certificate_subca(api, golden, fake):
    return api.Backend.ra.request_certificate(
        _csr(golden), 'caIPAserviceCert', SUB1_AID)


@scenario('ipa-wire/22-cert_request-disabled-ca.json')
def request_certificate_disabled_ca(api, golden, fake):
    return api.Backend.ra.request_certificate(
        _csr(golden), 'caIPAserviceCert', SUB3_AID)


@scenario('ipa-wire/23-cert_request-ec-key-rejected.json')
def request_certificate_rejected(api, golden, fake):
    return api.Backend.ra.request_certificate(
        _csr(golden), 'caIPAserviceCert', HOST_AID)


@scenario('ipa-wire/24-cert_status.json')
def check_request_status(api, golden, fake):
    return api.Backend.ra.check_request_status(
        '0x77b12aeaf770d56f88fc0bac682c7480')


@scenario('ipa-wire/29-cert_status-unknown.json')
def check_request_status_unknown(api, golden, fake):
    return api.Backend.ra.check_request_status(str(0x7fffffff))


@scenario(None, 'info/01-pki-v2-info.json',
          lambda fake: fake.add('GET', '/ca/v2/certrequests/31', status=500,
                                body=b'<html>boom</html>', reason='Error'))
def check_request_status_http_error(api, golden, fake):
    return api.Backend.ra.check_request_status('31')


@scenario('ipa-wire/26-cert_revoke-superseded.json')
def revoke_certificate(api, golden, fake):
    return api.Backend.ra.revoke_certificate(
        210002685229116498870573527000795424917, revocation_reason=4)


@scenario('ipa-wire/27-cert_revoke-already-revoked.json')
def revoke_certificate_already_revoked(api, golden, fake):
    return api.Backend.ra.revoke_certificate(
        210002685229116498870573527000795424917, revocation_reason=1)


@scenario('ipa-wire/31-cert_revoke-hold.json')
def revoke_certificate_hold(api, golden, fake):
    return api.Backend.ra.revoke_certificate(
        214253868357597563575860353635233145148, revocation_reason=6)


@scenario('ipa-wire/32-cert_revoke-hold-change-reason.json')
def revoke_certificate_hold_change_reason(api, golden, fake):
    return api.Backend.ra.revoke_certificate(
        214253868357597563575860353635233145148, revocation_reason=1)


@scenario(None)
def revoke_certificate_reason_7(api, golden, fake):
    return api.Backend.ra.revoke_certificate(1, revocation_reason=7)


@scenario('ipa-wire/33-cert_remove_hold.json')
def take_certificate_off_hold(api, golden, fake):
    return api.Backend.ra.take_certificate_off_hold(
        '214253868357597563575860353635233145148')


@scenario('ipa-wire/28-cert_remove_hold-not-on-hold.json')
def take_certificate_off_hold_not_on_hold(api, golden, fake):
    return api.Backend.ra.take_certificate_off_hold(
        '210002685229116498870573527000795424917')


@scenario(None, 'info/01-pki-v2-info.json', 'certs/33-unrevoke-unknown.json')
def take_certificate_off_hold_unknown(api, golden, fake):
    return api.Backend.ra.take_certificate_off_hold('0x1f')


FIND_OPTIONS = {
    'find_all': ('ipa-wire/08-cert_find-all.json', {'sizelimit': 3}),
    'find_revocation_reason': (
        'ipa-wire/09-cert_find-revocation_reason.json',
        {'revocation_reason': 1}),
    'find_subject': ('ipa-wire/10-cert_find-subject.json',
                     {'subject': 'web1.ipa.test'}),
    'find_subject_exactly': ('ipa-wire/11-cert_find-subject-exactly.json',
                             {'subject': 'web1.ipa.test', 'exactly': True}),
    'find_status': ('ipa-wire/14-cert_find-status-revoked.json',
                    {'status': 'REVOKED'}),
    'find_serial_range': (
        'ipa-wire/15-cert_find-serial-range.json',
        {'min_serial_number': '148095764540935972491978162080974586163',
         'max_serial_number': '178176232527011324646062943920681584691'}),
    # cert.py passes dates as YYYY-MM-DD; the subprocess runs with
    # TZ=Europe/Zurich, so equal bodies prove the UTC conversion
    'find_validnotafter': ('ipa-wire/16-cert_find-validnotafter.json',
                           {'validnotafter_from': '2027-01-01',
                            'validnotafter_to': '2030-01-01'}),
    'find_issuedon': ('ipa-wire/17-cert_find-issuedon.json',
                      {'issuedon_from': '2026-10-01'}),
    'find_revokedon': ('ipa-wire/18-cert_find-revokedon.json',
                       {'revokedon_from': '2026-10-01',
                        'revokedon_to': '2026-12-31'}),
    'find_sizelimit': ('ipa-wire/19-cert_find-sizelimit.json',
                       {'sizelimit': 2}),
}


def _find_scenario(name, golden_name, options):
    def function(api, golden, fake):
        return api.Backend.ra.find(dict(options))
    function.__name__ = name
    scenario(golden_name)(function)


for _name, (_golden, _options) in FIND_OPTIONS.items():
    _find_scenario(_name, _golden, _options)


def _issuer_dn_route(fake):
    data = golden_json('rest/certs/18-search-issuer-dn.json')
    fake.routes.pop(('POST', '/ca/v2/certs/search?size=2147483647'), None)
    fake.add('POST', '/ca/v2/certs/search?size=2147483647',
             json_body=data['response']['body'])


@scenario('ipa-wire/13-cert_find-issuer.json', _issuer_dn_route)
def find_issuer(api, golden, fake):
    return api.Backend.ra.find({'issuer': DN('CN=Sub One,O=IPA.TEST')})


@scenario(None, 'info/01-pki-v2-info.json')
def get_pki_version(api, golden, fake):
    return api.Backend.ra.get_pki_version()


def _update_crl(name, golden_name, wait, port):
    def function(api, golden, fake):
        ra = api.Backend.ra
        object.__setattr__(ra, 'override_port', port)
        try:
            return ra.updateCRL(wait=wait)
        finally:
            object.__setattr__(ra, 'override_port', None)
    function.__name__ = name
    scenario(None, golden_name)(function)


_update_crl('update_crl', 'legacy/11-updateCRL-8443.json', 'true', 8443)
_update_crl('update_crl_nowait', 'legacy/12-updateCRL-nowait-8443.json',
            'false', 8443)
_update_crl('update_crl_failure', 'legacy/14-updateCRL-anonymous-8443.json',
            'true', 8443)
_update_crl('update_crl_not_proxied',
            'legacy/15-updateCRL-443-not-proxied.json', 'true', None)


# ---------------------------------------------------------------------------
# ra_lightweight_ca
# ---------------------------------------------------------------------------

@scenario('ipa-wire/39-ca_add.json')
def create_ca(api, golden, fake):
    with api.Backend.ra_lightweight_ca as ca_api:
        return ca_api.create_ca(DN('CN=Sub Four,O=IPA.TEST'))


@scenario('ipa-wire/46-backend-read_ca-host-authority.json')
def read_ca_host_authority(api, golden, fake):
    with api.Backend.ra_lightweight_ca as ca_api:
        return ca_api.read_ca('host-authority')


@scenario('ipa-wire/47-backend-read_ca-unknown.json')
def read_ca_unknown(api, golden, fake):
    with api.Backend.ra_lightweight_ca as ca_api:
        return ca_api.read_ca('00000000-0000-0000-0000-000000000000')


@scenario('ipa-wire/48-backend-read_ca-bad-id.json')
def read_ca_bad_id(api, golden, fake):
    with api.Backend.ra_lightweight_ca as ca_api:
        return ca_api.read_ca('not-a-uuid')


@scenario('ipa-wire/37-ca_show-sub1.json')
def read_ca_cert_and_chain(api, golden, fake):
    with api.Backend.ra_lightweight_ca as ca_api:
        return {'cert': ca_api.read_ca_cert(SUB1_AID),
                'chain': ca_api.read_ca_chain(SUB1_AID)}


@scenario('ipa-wire/51-backend-read_ca_chain-sub1.json')
def read_ca_chain(api, golden, fake):
    with api.Backend.ra_lightweight_ca as ca_api:
        return ca_api.read_ca_chain(SUB1_AID)


@scenario('ipa-wire/49-backend-disable_ca-host.json')
def disable_ca_host(api, golden, fake):
    with api.Backend.ra_lightweight_ca as ca_api:
        return ca_api.disable_ca(HOST_AID)


@scenario('ipa-wire/50-backend-delete_ca-enabled.json')
def delete_ca_enabled(api, golden, fake):
    with api.Backend.ra_lightweight_ca as ca_api:
        return ca_api.delete_ca(SUB1_AID)


@scenario('ipa-wire/41-ca_disable.json')
def disable_ca(api, golden, fake):
    with api.Backend.ra_lightweight_ca as ca_api:
        return ca_api.disable_ca(SUB4_AID)


@scenario('ipa-wire/43-ca_enable.json')
def enable_ca(api, golden, fake):
    with api.Backend.ra_lightweight_ca as ca_api:
        return ca_api.enable_ca(SUB4_AID)


@scenario('ipa-wire/45-ca_del.json')
def delete_ca(api, golden, fake):
    with api.Backend.ra_lightweight_ca as ca_api:
        return ca_api.delete_ca(SUB4_AID)


@scenario(None, 'info/01-pki-v2-info.json',
          'account/09-ca-v2-login-anonymous.json')
def login_failure(api, golden, fake):
    with api.Backend.ra_lightweight_ca as ca_api:
        return ca_api.read_ca(HOST_AID)


# ---------------------------------------------------------------------------
# ra_certprofile
# ---------------------------------------------------------------------------

@scenario('ipa-wire/52-certprofile_import.json')
def certprofile_import(api, golden, fake):
    with api.Backend.ra_certprofile as profile_api:
        profile_api.create_profile(_post_body(golden, '/ca/v2/profiles/raw'))
        profile_api.enable_profile('goldenWire')


@scenario('ipa-wire/53-certprofile_show-out.json')
def read_profile(api, golden, fake):
    with api.Backend.ra_certprofile as profile_api:
        return profile_api.read_profile('goldenWire')


@scenario('ipa-wire/54-certprofile_mod-file.json')
def certprofile_mod(api, golden, fake):
    data = _post_body(golden, '/ca/v2/profiles/goldenWire/raw')
    with api.Backend.ra_certprofile as profile_api:
        profile_api.disable_profile('goldenWire')
        try:
            profile_api.update_profile('goldenWire', data)
        finally:
            profile_api.enable_profile('goldenWire')


@scenario('ipa-wire/55-certprofile_import-xml-rejected.json')
def create_profile_xml(api, golden, fake):
    with api.Backend.ra_certprofile as profile_api:
        profile_api.create_profile(_post_body(golden, '/ca/v2/profiles/raw'))


@scenario('ipa-wire/56-certprofile_del.json')
def certprofile_del(api, golden, fake):
    with api.Backend.ra_certprofile as profile_api:
        profile_api.disable_profile('goldenWire')
        profile_api.delete_profile('goldenWire')


def _profile_pages(fake):
    page = golden_json('rest/profiles/02-list-start0-size100.json')
    fake.add('GET', '/ca/v2/profiles?start=0&size=100',
             json_body=page['response']['body'])
    extra = [{'profileId': 'ngExtra%d' % i, 'profileName': 'Extra %d' % i,
              'profileEnable': i == 0} for i in range(2)]
    fake.add('GET', '/ca/v2/profiles?start=100&size=100',
             json_body={'entries': extra, 'total': 102})


@scenario('ipa-wire/57-backend-list_profiles.json', _profile_pages)
def list_profiles(api, golden, fake):
    with api.Backend.ra_certprofile as profile_api:
        return profile_api.list_profiles()


@scenario('ipa-wire/58-backend-create_profile-existing.json')
def create_profile_existing(api, golden, fake):
    with api.Backend.ra_certprofile as profile_api:
        profile_api.create_profile(_post_body(golden, '/ca/v2/profiles/raw'))


@scenario('ipa-wire/59-backend-enable_profile-already-enabled.json')
def enable_profile_already_enabled(api, golden, fake):
    with api.Backend.ra_certprofile as profile_api:
        profile_api.enable_profile('caIPAserviceCert')


@scenario('ipa-wire/60-backend-read_profile-unknown.json')
def read_profile_unknown(api, golden, fake):
    with api.Backend.ra_certprofile as profile_api:
        profile_api.read_profile('noSuchProfile')


@scenario('ipa-wire/61-backend-delete_profile-unknown.json')
def delete_profile_unknown(api, golden, fake):
    with api.Backend.ra_certprofile as profile_api:
        profile_api.delete_profile('noSuchProfile')


@scenario('ipa-wire/62-backend-disable_profile-unknown.json')
def disable_profile_unknown(api, golden, fake):
    with api.Backend.ra_certprofile as profile_api:
        profile_api.disable_profile('noSuchProfile')


# ---------------------------------------------------------------------------
# ra_securitydomain
# ---------------------------------------------------------------------------

@scenario('ipa-wire/73-backend-delete_domain-unknown-host.json')
def delete_domain(api, golden, fake):
    with api.Backend.ra_securitydomain as domain_api:
        domain_api.delete_domain('web9.ipa.test', 'KRA')


@scenario(None, 'info/01-pki-v2-info.json', 'account/01-ca-v2-login.json',
          'account/02-ca-v2-logout.json',
          lambda fake: fake.add(
              'DELETE', '/ca/v2/securityDomain/hosts/ca%20ng1.ipa.test%20443',
              status=204))
def delete_domain_ng(api, golden, fake):
    with api.Backend.ra_securitydomain as domain_api:
        domain_api.delete_domain('ng1.ipa.test', 'CA')


# ---------------------------------------------------------------------------
# ipaserver/install/certs.py (installer issuance through the client)
# ---------------------------------------------------------------------------

def _issue_routes(fake):
    fake.add_golden('certrequests/01-enrollment-template.json')
    submit = fake.add_golden('certrequests/16-enroll-no-issuer-id.json')
    info = submit['response']['body']['entries'][0]
    fake.add('GET', '/ca/v2/certrequests/' + info['requestID'],
             json_body=info)
    cert = golden_json('rest/certs/01-get-decimal.json')['response']['body']
    fake.add('GET', '/ca/v2/certs/' + info['certId'],
             json_body=dict(cert, id=info['certId']))


@scenario(None, _issue_routes)
def pki_issue_certificate(api, golden, fake):
    import os
    import tempfile
    from ipaplatform.paths import paths
    from ipaserver.install import certs
    certs.find_providing_server = lambda *args, **kwargs: HOST
    here = os.path.dirname(os.path.abspath(__file__))
    tree = os.path.dirname(os.path.dirname(os.path.dirname(here)))
    # the in-tree template (the builder has no /usr/share/ipa)
    object.__setattr__(paths, 'USR_SHARE_IPA_DIR',
                       os.path.join(tree, 'install', 'share'))
    with tempfile.TemporaryDirectory() as tmpdir:
        db = certs.CertDB(api.env.realm, nssdir=tmpdir)
        keyfile = os.path.join(tmpdir, 'key.pem')
        certfile = os.path.join(tmpdir, 'cert.pem')
        db.pki_issue_certificate('HTTP', 'caIPAserviceCert', keyfile,
                                 certfile)
        with open(certfile, 'r', newline='') as f:
            return f.read()


# ---------------------------------------------------------------------------
# tests (parent process)
# ---------------------------------------------------------------------------

@pytest.fixture(scope='module')
def results(tmp_path_factory):
    """Run all scenarios once in a server-context subprocess."""
    return run_scenarios(__name__, tmp_path_factory.mktemp('dogtag'))


def ok(results, name):
    record = results[name]
    assert 'error' not in record, record.get('error')
    return unjson(record['result'])


def failed(results, name):
    record = results[name]
    assert 'error' in record, record.get('result')
    return record['error']


def assert_golden_error(results, name, golden_name, cls=None):
    """The scenario raised the class and message 4.13.4 raised."""
    error = failed(results, name)
    expected = golden_json(golden_name)['error']
    assert error['class'] == (cls or expected['class'])
    assert error['message'] == expected['message']
    if 'errno' in expected:
        assert error['errno'] == expected['errno']


def assert_wire(results, name, golden_name, prefixes):
    """Significant requests equal those 4.13.4 sent for the same call."""
    golden = golden_json(golden_name)
    assert ng_calls(results[name]) == golden_calls(golden, prefixes)


def _pem_body(encoded):
    return ''.join(encoded.split('-----')[2].split())


class TestRa:

    @pytest.mark.parametrize('name,golden_name', [
        ('get_certificate', 'ipa-wire/01-cert_show.json'),
        ('get_certificate_revoked',
         'ipa-wire/03-cert_show-revoked-keycompromise.json'),
        ('get_certificate_on_hold', 'ipa-wire/04-cert_show-on-hold.json'),
    ])
    def test_get_certificate(self, results, name, golden_name):
        result = ok(results, name)
        golden = golden_json(golden_name)
        expected = golden['result']['result']
        assert ''.join(result['certificate'].split()) == \
            expected['certificate']
        assert result['serial_number'] == int(expected['serial_number'])
        assert result['serial_number_hex'] == \
            '0x%x' % int(expected['serial_number'])
        if 'revocation_reason' in expected:
            assert result['revocation_reason'] == \
                expected['revocation_reason']
        else:
            assert 'revocation_reason' not in result
        assert_wire(results, name, golden_name, ['/ca/v2/certs/'])

    def test_get_certificate_unknown(self, results):
        assert_golden_error(results, 'get_certificate_unknown',
                            'ipa-wire/07-cert_show-unknown.json')
        assert ng_calls(results['get_certificate_unknown']) == [
            ('GET', '/ca/v2/certs/31', None)]

    def test_v1_fallback(self, results):
        result = ok(results, 'get_certificate_v1')
        assert result['serial_number'] == \
            178176232527011324646062943920681584691
        assert [c['path'] for c in results['get_certificate_v1']['calls']] \
            == ['/pki/v2/info',
                '/ca/rest/certs/178176232527011324646062943920681584691']

    def test_request_certificate(self, results):
        result = ok(results, 'request_certificate')
        golden = golden_json('ipa-wire/20-cert_request.json')
        expected = golden['result']['result']
        assert result == {
            'certificate': expected['certificate'],
            'request_id': expected['request_id'],
            'cert_request_status': expected['cert_request_status']}
        assert_wire(results, 'request_certificate',
                    'ipa-wire/20-cert_request.json',
                    ['/ca/v2/certrequests', '/ca/v2/certs/'])

    def test_request_certificate_subca(self, results):
        result = ok(results, 'request_certificate_subca')
        golden = golden_json('ipa-wire/21-cert_request-subca-chain.json')
        assert result['certificate'] == golden['result']['result'][
            'certificate']
        calls = ng_calls(results['request_certificate_subca'])
        assert calls[1][1] == '/ca/v2/certrequests?issuer-id=' + SUB1_AID
        assert_wire(results, 'request_certificate_subca',
                    'ipa-wire/21-cert_request-subca-chain.json',
                    ['/ca/v2/certrequests', '/ca/v2/certs/'])

    def test_request_certificate_errors(self, results):
        assert_golden_error(results, 'request_certificate_disabled_ca',
                            'ipa-wire/22-cert_request-disabled-ca.json')
        assert_golden_error(results, 'request_certificate_rejected',
                            'ipa-wire/23-cert_request-ec-key-rejected.json')

    def test_check_request_status(self, results):
        # 4.13.4 crashed here with ValueError (int('0x...')); the backend
        # now converts the hex request id of the v2 API
        assert ok(results, 'check_request_status') == {
            'serial_number': 0x9dfd0bc5e6213e136f99e4646c99a895,
            'request_id': 0x77b12aeaf770d56f88fc0bac682c7480,
            'cert_request_status': 'complete',
            'request_type': 'enrollment'}
        assert ng_calls(results['check_request_status']) == [
            ('GET', '/ca/v2/certrequests/'
             '159098038519538240113005031874649420928', None)]

    def test_check_request_status_errors(self, results):
        assert_golden_error(results, 'check_request_status_unknown',
                            'ipa-wire/29-cert_status-unknown.json')
        error = failed(results, 'check_request_status_http_error')
        assert error['class'] == 'CertificateOperationError'
        assert error['message'] == (
            'Certificate operation cannot be completed: 500 Server Error: '
            'Error for url: https://dogtag1.ipa.test:443/ca/v2/'
            'certrequests/31 (500)')

    def test_revoke(self, results):
        assert ok(results, 'revoke_certificate') == {'revoked': True}
        assert_wire(results, 'revoke_certificate',
                    'ipa-wire/26-cert_revoke-superseded.json',
                    ['/ca/v2/agent/certs/'])
        assert ok(results, 'revoke_certificate_hold') == {'revoked': True}
        assert ng_calls(results['revoke_certificate_hold'])[-1][2] == {
            'Nonce': None, 'Reason': 'Certificate_Hold'}

    def test_revoke_errors(self, results):
        assert_golden_error(results, 'revoke_certificate_already_revoked',
                            'ipa-wire/27-cert_revoke-already-revoked.json')
        assert_wire(results, 'revoke_certificate_already_revoked',
                    'ipa-wire/27-cert_revoke-already-revoked.json',
                    ['/ca/v2/agent/certs/'])
        assert_golden_error(
            results, 'revoke_certificate_hold_change_reason',
            'ipa-wire/32-cert_revoke-hold-change-reason.json')
        error = failed(results, 'revoke_certificate_reason_7')
        assert error['message'] == (
            'Certificate operation cannot be completed: Unable to '
            'communicate with CMS (7 is not a valid revocation reason)')
        assert results['revoke_certificate_reason_7']['calls'] == []

    def test_take_certificate_off_hold(self, results):
        assert ok(results, 'take_certificate_off_hold') == {
            'unrevoked': True}
        assert_wire(results, 'take_certificate_off_hold',
                    'ipa-wire/33-cert_remove_hold.json',
                    ['/ca/v2/agent/certs/'])
        assert_golden_error(
            results, 'take_certificate_off_hold_not_on_hold',
            'ipa-wire/28-cert_remove_hold-not-on-hold.json')
        error = failed(results, 'take_certificate_off_hold_unknown')
        assert (error['class'], error['message']) == (
            'NotFound', 'Certificate ID 0x1f not found')

    @pytest.mark.parametrize('name', sorted(FIND_OPTIONS))
    def test_find(self, results, name):
        golden_name, _options = FIND_OPTIONS[name]
        golden = golden_json(golden_name)
        assert_wire(results, name, golden_name, ['/ca/v2/certs/search'])
        search = [e for e in golden['exchanges']
                  if e['request']['path'].startswith('/ca/v2/certs/search')]
        entries = search[0]['response']['body']['entries']
        expected = [{
            'serial_number': int(e['id'], 16),
            'serial_number_hex': e['id'],
            'subject': e['SubjectDN'],
            'issuer': e['IssuerDN'],
            'valid_not_before': e['NotValidBefore'],
            'valid_not_after': e['NotValidAfter'],
            'status': e['Status']} for e in entries]
        assert ok(results, name) == expected

    def test_find_issuer_uses_issuer_dn(self, results):
        """Fix of contract 11.1-1: --ca/--issuer searches the issuer DN."""
        assert ng_calls(results['find_issuer']) == [
            ('POST', '/ca/v2/certs/search?size=2147483647',
             {'issuerDN': 'CN=Sub One,O=IPA.TEST'})]
        result = ok(results, 'find_issuer')
        assert result and all(r['issuer'] == 'CN=Sub One,O=IPA.TEST'
                              for r in result)

    def test_get_pki_version(self, results):
        assert ok(results, 'get_pki_version') == '11.9.0'
        call = results['get_pki_version']['calls'][0]
        assert call['path'] == '/pki/v2/info'

    def test_update_crl(self, results):
        assert ok(results, 'update_crl') == {'crlIssuingPoint': 'MasterCRL'}
        call = results['update_crl']['calls'][0]
        assert (call['port'], call['path'], call['body']) == (
            8443, '/ca/agent/ca/updateCRL',
            'crlIssuingPoint=MasterCRL&waitForUpdate=true&xml=true')
        assert ok(results, 'update_crl_nowait') == {
            'crlIssuingPoint': 'MasterCRL', 'crlUpdate': 'Scheduled'}
        error = failed(results, 'update_crl_failure')
        assert error['message'] == (
            'Certificate operation cannot be completed: EXCEPTION (You did '
            'not provide a valid certificate for this operation)')
        error = failed(results, 'update_crl_not_proxied')
        assert (error['class'], error['message']) == (
            'NotFound', 'Unable to communicate with CMS (404)')


class TestLightweightCA:

    def test_create_ca(self, results):
        assert ok(results, 'create_ca') == {
            'id': SUB4_AID,
            'issuerDN': 'CN=Certificate Authority,O=IPA.TEST',
            'dn': 'CN=Sub Four,O=IPA.TEST'}
        golden = golden_json('ipa-wire/39-ca_add.json')
        calls = ng_calls(results['create_ca'])
        expected = golden_calls(golden, ['/ca/v2/authorities'])
        assert calls == expected[:len(calls)]
        assert calls[1][0] == 'POST'

    def test_read_ca(self, results):
        golden = golden_json('ipa-wire/46-backend-read_ca-host-authority.json')
        assert ok(results, 'read_ca_host_authority') == golden['result']
        assert_wire(results, 'read_ca_host_authority',
                    'ipa-wire/46-backend-read_ca-host-authority.json',
                    ['/ca/v2/authorities'])

    @pytest.mark.parametrize('name,golden_name', [
        ('read_ca_unknown', 'ipa-wire/47-backend-read_ca-unknown.json'),
        ('read_ca_bad_id', 'ipa-wire/48-backend-read_ca-bad-id.json'),
        ('disable_ca_host', 'ipa-wire/49-backend-disable_ca-host.json'),
        ('delete_ca_enabled', 'ipa-wire/50-backend-delete_ca-enabled.json'),
    ])
    def test_errors(self, results, name, golden_name):
        assert_golden_error(results, name, golden_name)
        assert_wire(results, name, golden_name, ['/ca/v2/authorities'])

    def test_cert_and_chain(self, results):
        golden = golden_json('ipa-wire/37-ca_show-sub1.json')
        expected = unjson(golden['result']['result'])
        result = ok(results, 'read_ca_cert_and_chain')
        assert base64.b64encode(result['cert']).decode() == \
            expected['certificate']
        chain = golden_json('ipa-wire/51-backend-read_ca_chain-sub1.json')
        assert ok(results, 'read_ca_chain') == unjson(chain['result'])
        assert_wire(results, 'read_ca_chain',
                    'ipa-wire/51-backend-read_ca_chain-sub1.json',
                    ['/ca/v2/authorities'])

    @pytest.mark.parametrize('name,golden_name,method', [
        ('disable_ca', 'ipa-wire/41-ca_disable.json', 'disable'),
        ('enable_ca', 'ipa-wire/43-ca_enable.json', 'enable'),
    ])
    def test_enable_disable(self, results, name, golden_name, method):
        assert ok(results, name) is None
        calls = ng_calls(results[name])
        assert calls == [
            ('GET', '/ca/v2/authorities/' + SUB4_AID, None),
            ('POST', '/ca/v2/authorities/%s/%s' % (SUB4_AID, method), None)]
        golden = golden_calls(golden_json(golden_name),
                              ['/ca/v2/authorities'])
        assert calls[-1] in golden

    def test_delete(self, results):
        assert ok(results, 'delete_ca') is None
        assert ng_calls(results['delete_ca'])[-1] == (
            'DELETE', '/ca/v2/authorities/' + SUB4_AID, None)

    def test_login_failure(self, results):
        error = failed(results, 'login_failure')
        assert (error['class'], error['message']) == (
            'RemoteRetrieveError',
            'PKI API login failed: invalid authentication')


class TestCertProfile:

    def test_import(self, results):
        assert ok(results, 'certprofile_import') is None
        assert_wire(results, 'certprofile_import',
                    'ipa-wire/52-certprofile_import.json',
                    ['/ca/v2/profiles'])
        upload = [c for c in results['certprofile_import']['calls']
                  if c['method'] == 'POST'][0]
        assert upload['content_type'] == 'application/json'

    def test_read(self, results):
        golden = golden_json('ipa-wire/53-certprofile_show-out.json')
        raw = [e for e in golden['exchanges']
               if e['request']['path'].endswith('/raw')][0]
        assert ok(results, 'read_profile') == \
            raw['response']['body'].encode('utf-8')

    def test_mod_and_del(self, results):
        assert ok(results, 'certprofile_mod') is None
        assert_wire(results, 'certprofile_mod',
                    'ipa-wire/54-certprofile_mod-file.json',
                    ['/ca/v2/profiles'])
        assert ok(results, 'certprofile_del') is None
        assert_wire(results, 'certprofile_del',
                    'ipa-wire/56-certprofile_del.json',
                    ['/ca/v2/profiles'])

    @pytest.mark.parametrize('name,golden_name', [
        ('create_profile_xml',
         'ipa-wire/55-certprofile_import-xml-rejected.json'),
        ('create_profile_existing',
         'ipa-wire/58-backend-create_profile-existing.json'),
        ('enable_profile_already_enabled',
         'ipa-wire/59-backend-enable_profile-already-enabled.json'),
        ('read_profile_unknown',
         'ipa-wire/60-backend-read_profile-unknown.json'),
        ('delete_profile_unknown',
         'ipa-wire/61-backend-delete_profile-unknown.json'),
        ('disable_profile_unknown',
         'ipa-wire/62-backend-disable_profile-unknown.json'),
    ])
    def test_errors(self, results, name, golden_name):
        assert_golden_error(results, name, golden_name)

    def test_list_profiles_pages(self, results):
        """Fix of contract 11.1-2: every profile, not only the first 20."""
        result = ok(results, 'list_profiles')
        golden = golden_json('ipa-wire/57-backend-list_profiles.json')
        assert len(golden['result']) == 20
        assert len(result) == 102
        assert result[:20] == golden['result']
        assert result[100:] == [
            {'profile_id': 'ngExtra0', 'profile_name': 'Extra 0',
             'profile_enabled': 'True'},
            {'profile_id': 'ngExtra1', 'profile_name': 'Extra 1',
             'profile_enabled': 'False'}]
        assert [c[1] for c in ng_calls(results['list_profiles'])] == [
            '/ca/v2/profiles?start=0&size=100',
            '/ca/v2/profiles?start=100&size=100']


class TestSecurityDomain:

    def test_delete_domain(self, results):
        error = failed(results, 'delete_domain')
        golden = golden_json(
            'ipa-wire/73-backend-delete_domain-unknown-host.json')
        # 4.13.4 let the requests.HTTPError escape; server_del turned it
        # into a warning with this text, which stays the same
        assert error['class'] == 'RemoteRetrieveError'
        assert error['message'] == golden['error']['message']
        assert_wire(results, 'delete_domain',
                    'ipa-wire/73-backend-delete_domain-unknown-host.json',
                    ['/ca/v2/securityDomain'])

    def test_delete_domain_ng(self, results):
        assert ok(results, 'delete_domain_ng') is None
        assert ng_calls(results['delete_domain_ng']) == [
            ('DELETE', '/ca/v2/securityDomain/hosts/ca%20ng1.ipa.test%20443',
             None)]


class TestInstallerIssuance:

    def test_pki_issue_certificate(self, results):
        """``CertDB.pki_issue_certificate`` enrolls through the client."""
        pem = ok(results, 'pki_issue_certificate')
        cert = golden_json('rest/certs/01-get-decimal.json')['response'][
            'body']
        assert pem == cert['Encoded']
        calls = results['pki_issue_certificate']['calls']
        assert calls[0]['path'] == '/pki/v2/info'
        post = [c for c in calls if c['method'] == 'POST'][0]
        assert post['path'] == '/ca/v2/certrequests'
        attrs = {a['name']: a['Value'] for a in post['body']['Input'][0][
            'Attribute']}
        assert attrs['cert_request_type'] == 'pkcs10'
        assert attrs['cert_request'].startswith(
            '-----BEGIN CERTIFICATE REQUEST-----')
        # remote CA: port 443 (8443 is used only towards the local Dogtag)
        assert {c['port'] for c in calls} == {443}


def test_every_scenario_ran(results):
    assert sorted(results) == sorted(SCENARIOS)
    for name, record in results.items():
        assert 'traceback' not in record.get('error', {}), (
            name, record['error'].get('traceback'))


def test_scenarios_json_roundtrip(results):
    # guards the runner itself: results are plain JSON
    assert json.loads(json.dumps(results)) == results
