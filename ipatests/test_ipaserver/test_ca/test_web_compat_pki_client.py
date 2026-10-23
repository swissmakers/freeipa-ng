#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Clients against the WSGI application (design 20.3 layer 4).

1. The ng framework client :class:`ipaserver.ca.client.DogtagClient`
   (what ``ipaserver/plugins/dogtag.py`` and ``vault.py`` use) runs every
   flow over an in-process ``requests`` adapter, on both API flavours.
2. The request sequences and the JSON member accesses of the 4.13.4
   framework with ``python3-idm-pki`` 11.9 (``AN/dogtag-api-contract.md``
   2.3-2.6, 3, 5; ``PY/cert.py``, ``PY/profile.py``, ``PY/key.py``) are
   reproduced with plain ``requests`` calls: ``support_v2``, login,
   ``enroll_cert`` with review and approval of a pending request
   (``CertReviewResponse.from_json`` indexes ``ProfilePolicySet``,
   ``policies``, ``id``, ``Attribute`` and ``ConfigAttribute`` directly),
   v1 request ids taken from ``requestURL``, revocation after
   ``review_cert``, and the vault calls on ``/kra/rest``. The 11.9 client
   code is GPL-2.0-only and is not vendored; these functions are written
   from the contract analysis.
3. Every error body uses a ``ClassName`` the 11.9 client maps (an
   unmapped name makes its decorated methods return ``None``, D-CA-3).
"""

import base64
import json
import os
import re

import pytest
import requests

from cryptography import x509 as crypto_x509

from ipalib import errors as ipa_errors

from ipaserver.ca import client as client_mod
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.asn1 import pkcs7

from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca import test_kra_support as kra_sup
from ipatests.test_ipaserver.test_ca import test_web_support as web
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory)

pytestmark = pytest.mark.ldapserver


@pytest.fixture
def env(ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair):
    config = sup.make_config(ipaca_config_factory)
    return web.make_web_env(ldap_server, ipaca_conn, config, ca_keypair)


def _csr(make_csr, cn='web1.ipa.test'):
    csr_der, _key = make_csr('CN=%s,O=IPA.TEST' % cn, dns_names=(cn,))
    return sup.csr_pem(csr_der)


def _second_agent(env, uid='agent2'):
    cert_der = env.add_agent_certificate(subject='CN=%s,O=IPA.TEST' % uid,
                                         key=web.rsa_key(6))
    users = env.runtime.repositories.users
    user = users.add_user(uid, constants.USER_TYPE_AGENT, cert_der=cert_der)
    users.add_member(constants.GROUP_REGISTRATION_MANAGER_AGENTS, user.dn)
    return cert_der


# ---------------------------------------------------------------------------
# 1. the ng client
# ---------------------------------------------------------------------------

def test_detect_api(env):
    dc = env.client()
    assert dc.detect_api() == 'v2'
    assert dc.get_info()['Version'] == constants.DOGTAG_COMPAT_VERSION
    assert dc.login()['id'] == 'ipara'
    assert dc.login('kra')['id'] == 'ipakra'
    dc.close()
    calls = dc.adapter.calls
    assert ('GET', '/ca/v2/account/logout') in calls
    assert ('GET', '/kra/v2/account/logout') in calls


@pytest.mark.parametrize('api', ['v2', 'rest'])
def test_certificate_lifecycle(env, make_csr, api):
    dc = env.client(api_version=api)
    results = dc.enroll('caIPAserviceCert',
                        {'cert_request_type': 'pkcs10',
                         'cert_request': _csr(make_csr)})
    assert len(results) == 1
    result = results[0]
    assert result.request['requestStatus'] == 'complete'
    cert = result.certificate
    assert cert['Status'] == 'VALID'
    serial = int(cert['id'], 16)
    assert client_mod.request_id_from_info(result.request) == \
        result.request_id
    der = client_mod.pem_to_der(cert['Encoded'])
    assert crypto_x509.load_der_x509_certificate(der).serial_number == \
        serial
    assert dc.review_cert(serial)['id'] == cert['id']
    found = dc.search_certs(client_mod.build_cert_search_request(
        common_name='web1.ipa.test'))
    assert [e['id'] for e in found] == [cert['id']]
    info = dc.revoke_cert(serial, 'Certificate_Hold')
    assert info['requestType'] == 'revocation'
    assert dc.get_cert(serial)['Status'] == 'REVOKED'
    info = dc.unrevoke_cert(serial)
    assert info['operationResult'] == 'success'
    dc.revoke_cert(serial, 1, comments='compromised')
    with pytest.raises(errors.BadRequestException) as e:
        dc.revoke_cert(serial, 1)
    error = client_mod.ipa_error(e.value, 'revoke_certificate')
    assert isinstance(error, ipa_errors.CertificateOperationError)
    assert '0x%x has already been revoked' % serial in str(error)
    with pytest.raises(errors.CertNotFoundException) as e:
        dc.get_cert(31)
    assert isinstance(client_mod.ipa_error(e.value, 'get_certificate'),
                      ipa_errors.NotFound)
    dc.close()


def test_pending_request_approval(env, make_csr):
    """``enroll_cert`` reviews and approves pending requests."""
    agent2 = _second_agent(env)
    submitter = web.make_client(env.app, agent2, api_version='v2')
    results = submitter.enroll('caServerCert',
                               {'cert_request_type': 'pkcs10',
                                'cert_request': _csr(make_csr,
                                                     'web3.ipa.test')},
                               auto_approve=False)
    request_id = results[0].request_id
    assert results[0].request['requestStatus'] == 'pending'
    approver = env.client(api_version='v2')
    review = approver.review_request(request_id)
    assert review['ProfilePolicySet']
    approver.approve_request(request_id, review)
    info = approver.get_request(request_id)
    assert info['requestStatus'] == 'complete'
    assert approver.get_cert(info['certId'])['Status'] == 'VALID'
    # an RA agent's own auto-approval fails with Authorization Error
    with pytest.raises(errors.ForbiddenException):
        submitter.enroll('caServerCert', {
            'cert_request_type': 'pkcs10',
            'cert_request': _csr(make_csr, 'web3.ipa.test')})


@pytest.mark.parametrize('api', ['v2', 'rest'])
def test_profiles(env, api):
    dc = env.client(api_version=api)
    profiles = dc.list_profiles()
    assert {p['profileId'] for p in profiles} == set(sup.PROFILE_IDS)
    raw = dc.get_profile_raw('caIPAserviceCert')
    assert b'profileId=caIPAserviceCert\n' in raw
    exchange = web.golden_exchange('profiles/09-create-raw.json')
    data = web.golden_body(exchange, 'request')
    stored = dc.create_profile_raw(data)
    assert stored == web.golden_body(exchange)
    with pytest.raises(errors.ConflictingOperationException) as e:
        dc.create_profile_raw(data)
    assert isinstance(client_mod.ipa_error(e.value, 'create_profile'),
                      ipa_errors.RemoteRetrieveError)
    dc.update_profile_raw('goldenRest', data)
    dc.enable_profile('goldenRest')
    with pytest.raises(errors.ConflictingOperationException):
        dc.enable_profile('goldenRest')
    dc.disable_profile('goldenRest')
    dc.delete_profile('goldenRest')
    with pytest.raises(errors.ProfileNotFoundException):
        dc.delete_profile('goldenRest')
    dc.close()


def test_authorities(env, make_csr):
    dc = env.client(api_version='v2')
    host = dc.get_authority('host-authority')
    assert host['isHostAuthority'] is True
    assert dc.list_authorities() == [host]
    assert dc.get_authority_cert('host-authority') == env.keypair.der
    chain = dc.get_authority_chain('host-authority')
    assert pkcs7.parse_certs_only(chain) == [env.keypair.der]
    sub = dc.create_authority('CN=Sub Client,O=IPA.TEST', host['id'],
                              description='client test')
    assert sub['parentID'] == host['id'] and sub['enabled'] is True
    cert = crypto_x509.load_der_x509_certificate(
        dc.get_authority_cert(sub['id']))
    # DER order O, CN like the oracle's sub-CA certificates (Dogtag parses
    # the LDAP-order subject string and encodes the RDNs reversed)
    assert [a.rfc4514_string() for a in cert.subject] == [
        'O=IPA.TEST', 'CN=Sub Client']
    assert cert.subject.rfc4514_string() == 'CN=Sub Client,O=IPA.TEST'
    results = dc.enroll('caIPAserviceCert',
                        {'cert_request_type': 'pkcs10',
                         'cert_request': _csr(make_csr)},
                        issuer_id=sub['id'])
    assert results[0].certificate['IssuerDN'] == 'CN=Sub Client,O=IPA.TEST'
    assert dc.disable_authority(sub['id'])['enabled'] is False
    with pytest.raises(errors.ConflictingOperationException) as e:
        dc.enroll('caIPAserviceCert', {'cert_request_type': 'pkcs10',
                                       'cert_request': _csr(make_csr)},
                  issuer_id=sub['id'])
    assert e.value.message == 'CA not enabled: %s' % sub['id']
    dc.delete_authority(sub['id'])
    with pytest.raises(errors.ResourceNotFoundException) as e:
        dc.get_authority(sub['id'])
    assert isinstance(client_mod.ipa_error(e.value, 'read_ca'),
                      ipa_errors.NotFound)


def test_security_domain(env):
    dc = env.client(client_cert=False, api_version='v2')
    info = dc.get_security_domain_info()
    hosts = dc.security_domain_hosts(info, 'CA')
    assert [h['Hostname'] for h in hosts] == ['ca1.ipa.test']
    agent = env.client(api_version='v2')
    agent.remove_security_domain_host('kra', 'web9.ipa.test')
    agent.remove_security_domain_host('CA', 'ca1.ipa.test')
    assert dc.security_domain_hosts(dc.get_security_domain_info(),
                                    'CA') == []


@pytest.mark.parametrize('api', ['v2', 'rest'])
def test_vault(env, api, monkeypatch):
    monkeypatch.setenv('KEY_WRAP_PARAMETER_SET', '1')
    dc = env.client(api_version=api)
    transport = dc.get_transport_cert()
    assert transport == env.runtime.kra.transport_certificate()
    assert dc.kra_keyset() == 1
    data = kra_sup.vault_json(os.urandom(64))
    client_key_id = 'ipa:/shared/vault-%s' % api
    dc.archive_data(client_key_id, data)
    keys = dc.list_keys(client_key_id=client_key_id, status='active')
    assert len(keys) == 1
    key_id = client_mod.key_id_from_info(keys[0])
    assert dc.retrieve_data(key_id) == data
    dc.modify_key_status(key_id, 'inactive')
    assert dc.list_keys(client_key_id=client_key_id,
                        status='active') == []
    with pytest.raises(errors.KeyNotFoundException):
        dc.retrieve_data(0x7fffffff)
    dc.close()


def test_legacy(env):
    dc = env.client(client_cert=False)
    assert dc.get_status('ca') == 'running'
    assert dc.get_status('kra') == 'running'
    assert dc.get_cert_chain() == [env.keypair.der]
    agent = env.client()
    assert agent.update_crl(wait=False)['crlUpdate'] == 'Scheduled'
    assert dc.acme_status() is False
    with pytest.raises(client_mod.CMSError):
        dc.update_crl(wait=True)


# ---------------------------------------------------------------------------
# 2. the 4.13.4 / python3-idm-pki 11.9 call sequences
# ---------------------------------------------------------------------------

_VERSION_RE = re.compile(r'^\d+(\.\d+){0,2}$')
BASE = 'https://ca1.ipa.test'


class PKISession:
    """``requests`` session as ``pki.client.PKIConnection`` sets it up."""

    def __init__(self, env, cert_der=None):
        self.session = requests.Session()
        self.session.trust_env = False
        self.adapter = web.WSGIAdapter(env.app, cert_der or env.agent_der)
        self.session.mount('https://', self.adapter)
        self.session.cert = ('/nonexistent/ra.pem', '/nonexistent/ra.key')
        self.session.headers.update({'Accept': 'application/json',
                                     'Content-Type': 'application/json'})

    def get(self, path, **kwargs):
        return self.session.get(BASE + path, **kwargs)

    def post(self, path, body=None, **kwargs):
        data = json.dumps(body) if body is not None else None
        return self.session.post(BASE + path, data=data, **kwargs)


def handle_exceptions(response):
    """``pki.handle_exceptions``: JSON errors must carry a mapped class."""
    if response.ok:
        return response
    try:
        body = response.json()
    except ValueError:
        raise requests.HTTPError(response.status_code)
    assert body['ClassName'] in errors.MAPPED_CLASS_NAMES, body
    raise errors.pki_exception_from_body(response.status_code, body)


def support_v2(pki):
    """``ipaserver/plugins/dogtag.py`` ``support_v2`` (4.13.4)."""
    response = handle_exceptions(pki.get('/pki/v2/info'))
    version = response.json()['Version']
    assert _VERSION_RE.match(version)
    assert tuple(int(p) for p in version.split('.')) >= (11, 6)
    return 'v2'


def request_id_of(info):
    """``CertRequestInfo.from_json``: id from ``requestURL`` (v1) or
    ``requestID`` (v2)."""
    url = info.get('requestURL')
    if url:
        return url[url.rfind('/') + 1:]
    return info.get('requestID')


def parse_review(review):
    """The member accesses of ``CertReviewResponse.from_json`` and the
    profile classes it uses (they raise ``KeyError`` when missing)."""
    for item in review['Input']:
        item['Attribute']
        item['ConfigAttribute']
        for attribute in item['Attribute']:
            attribute['name']
    sets = review['ProfilePolicySet']
    if not isinstance(sets, list):
        sets = [sets]
    ids = []
    for policy_set in sets:
        policies = policy_set['policies']
        if not isinstance(policies, list):
            policies = [policies]
        for policy in policies:
            ids.append(policy['id'])
            for attribute in policy.get('def', {}).get('policyAttribute',
                                                       []) or []:
                attribute['name']
    return ids


def enroll_cert(pki, api, profile_id, csr_pem):
    """``CertClient.enroll_cert`` of 11.9 (template, submit, review +
    approve of pending requests, fetch request and certificate)."""
    template = handle_exceptions(pki.get(
        '/ca/%s/certrequests/profiles/%s' % (api, profile_id))).json()
    template['Input']
    template['Output']
    for item in template['Input']:
        for attribute in item['Attribute']:
            if attribute['name'] == 'cert_request_type':
                attribute['Value'] = 'pkcs10'
            elif attribute['name'] == 'cert_request':
                attribute['Value'] = csr_pem
    template['SerialNumber'] = None
    infos = handle_exceptions(pki.post('/ca/%s/certrequests' % api,
                                       template)).json()['entries']
    results = []
    for info in infos:
        request_id = request_id_of(info)
        if info['requestStatus'] == 'pending':
            review = handle_exceptions(pki.get(
                '/ca/%s/agent/certrequests/%s' % (api, request_id))).json()
            assert parse_review(review)
            response = handle_exceptions(pki.post(
                '/ca/%s/agent/certrequests/%s/approve' % (api, request_id),
                review))
            assert response.status_code == 204
        info = handle_exceptions(pki.get('/ca/%s/certrequests/%s'
                                         % (api, request_id))).json()
        cert = handle_exceptions(pki.get('/ca/%s/certs/%s'
                                         % (api, info['certId']))).json()
        results.append((info, cert))
    return results


@pytest.mark.parametrize('api', ['v2', 'rest'])
def test_pki_enroll_review_approve(env, make_csr, api):
    agent2 = _second_agent(env)
    pki = PKISession(env)
    assert support_v2(pki) == 'v2'
    account = handle_exceptions(pki.get('/ca/%s/account/login' % api))
    assert isinstance(account.json(), dict)
    # a pending request submitted by another agent, reviewed and approved
    # by the RA agent as the 11.9 client does it
    submitter = PKISession(env, agent2)
    template = handle_exceptions(submitter.get(
        '/ca/%s/certrequests/profiles/caServerCert' % api)).json()
    for item in template['Input']:
        for attribute in item['Attribute']:
            if attribute['name'] == 'cert_request':
                attribute['Value'] = _csr(make_csr, 'web3.ipa.test')
            elif attribute['name'] == 'cert_request_type':
                attribute['Value'] = 'pkcs10'
    infos = handle_exceptions(submitter.post('/ca/%s/certrequests' % api,
                                             template)).json()['entries']
    assert infos[0]['requestStatus'] == 'pending'
    request_id = request_id_of(infos[0])
    if api == 'rest':
        assert request_id.isdigit()
    review = handle_exceptions(pki.get('/ca/%s/agent/certrequests/%s'
                                       % (api, request_id))).json()
    assert parse_review(review)
    assert review['nonce'] if 'nonce' in review else True
    response = handle_exceptions(pki.post(
        '/ca/%s/agent/certrequests/%s/approve' % (api, request_id), review))
    assert response.status_code == 204
    # the RA agent's own enrollments complete at once (raCertAuth)
    results = enroll_cert(pki, api, 'caIPAserviceCert', _csr(make_csr))
    info, cert = results[0]
    assert info['requestStatus'] == 'complete'
    assert cert['Status'] == 'VALID'
    handle_exceptions(pki.get('/ca/%s/account/logout' % api))


def test_pki_revocation_sequence(env, make_csr):
    """``ra.revoke_certificate``: review_cert (nonce) then revoke."""
    pki = PKISession(env)
    info, cert = enroll_cert(pki, 'v2', 'caIPAserviceCert',
                             _csr(make_csr))[0]
    review = handle_exceptions(pki.get('/ca/v2/agent/certs/%s'
                                       % cert['id'])).json()
    assert review.get('Nonce') is None
    body = {'Reason': 'Key_Compromise', 'Nonce': review.get('Nonce')}
    response = handle_exceptions(pki.post('/ca/v2/agent/certs/%s/revoke'
                                          % cert['id'], body))
    assert response.json()['requestType'] == 'revocation'
    with pytest.raises(errors.BadRequestException):
        handle_exceptions(pki.post('/ca/v2/agent/certs/%s/revoke'
                                   % cert['id'], body))


def test_pki_vault_sequence(env):
    """4.13.4 sends every vault call to ``/kra/rest`` (MANIFEST 6.11-1)."""
    pki = PKISession(env)
    # KeyClient.set_crypto_algorithms: server keyset from the version
    version = handle_exceptions(pki.get('/pki/v2/info')).json()['Version']
    assert tuple(int(p) for p in version.split('.')) >= (10, 4)
    cert_data = handle_exceptions(pki.get(
        '/kra/v2/config/cert/transport')).json()
    transport = crypto_x509.load_pem_x509_certificate(
        cert_data['Encoded'].encode('ascii'))
    plaintext = kra_sup.vault_json(b'4.13.4 vault data')
    session, data, iv, _algo = kra_sup.client_archive_parts(
        transport.public_key(), plaintext)
    request = {'ClassName': constants.CLASS_KEY_ARCHIVAL_REQUEST,
               'Attributes': {'Attribute': [
                   {'name': 'clientKeyID', 'value': 'ipa:/users/admin/v'},
                   {'name': 'dataType', 'value': 'passPhrase'},
                   {'name': 'keyAlgorithm', 'value': None},
                   {'name': 'keySize', 'value': None},
                   {'name': 'algorithmOID',
                    'value': '{2 16 840 1 101 3 4 1 2}'},
                   {'name': 'symmetricAlgorithmParams',
                    'value': kra_sup.b64(iv)},
                   {'name': 'wrappedPrivateData', 'value': kra_sup.b64(data)},
                   {'name': 'transWrappedSessionKey',
                    'value': kra_sup.b64(session)},
                   {'name': 'pkiArchiveOptions', 'value': None},
                   {'name': 'realm', 'value': None}]}}
    response = handle_exceptions(pki.post('/kra/rest/agent/keyrequests',
                                          request))
    assert response.status_code == 201
    listing = handle_exceptions(pki.get(
        '/kra/rest/agent/keys', params={'clientKeyID': 'ipa:/users/admin/v',
                                        'status': 'active'})).json()
    infos = listing['entries']
    assert len(infos) == 1
    key_url = infos[0]['keyURL']
    key_id = key_url[key_url.rfind('/') + 1:]
    assert key_url.startswith(BASE + '/kra/v1/agent/keys/0x')
    algo = kra_sup.client_algorithm(kra_sup.AES_OID)
    wrapped = kra_sup.wrap_session_key(transport.public_key(), algo.key)
    recovery = {'ClassName': constants.CLASS_KEY_RECOVERY_REQUEST,
                'Attributes': {'Attribute': [
                    {'name': 'requestId', 'value': None},
                    {'name': 'transWrappedSessionKey',
                     'value': kra_sup.b64(wrapped)},
                    {'name': 'keyId', 'value': key_id},
                    {'name': 'payloadWrappingName',
                     'value': 'AES/CBC/PKCS5Padding'},
                    {'name': 'payloadEncryptionOID',
                     'value': '{2 16 840 1 101 3 4 1 2}'}]}}
    key_data = handle_exceptions(pki.post('/kra/rest/agent/keys/retrieve',
                                          recovery)).json()
    assert kra_sup.cbc_decrypt(algo, base64.b64decode(key_data['nonceData']),
                               base64.b64decode(
                                   key_data['wrappedPrivateData'])) == \
        plaintext
    response = handle_exceptions(pki.post(
        '/kra/rest/agent/keys/%s' % key_id, params={'status': 'inactive'}))
    assert response.status_code == 204


def test_error_class_names_are_mapped(env, make_csr):
    """D-CA-3: no answer makes the 11.9 client return None silently."""
    pki = PKISession(env)
    anonymous = PKISession(env)
    anonymous.adapter.client_cert_der = None
    requests_to_try = [
        (pki, 'GET', '/ca/v2/certs/31', None),
        (pki, 'GET', '/ca/v2/certs/zz', None),
        (pki, 'GET', '/ca/v2/agent/certrequests/31', None),
        (pki, 'POST', '/ca/v2/certrequests', {'ProfileID': 'nope'}),
        (pki, 'GET', '/ca/v2/authorities/host-authority/cert', None),
        (pki, 'POST', '/ca/v2/agent/certs/%d/revoke'
         % env.keypair.certificate.serial_number, {'Reason': 'Superseded'}),
        (pki, 'GET', '/ca/v2/profiles/x/raw', None),
        (pki, 'POST', '/ca/v2/profiles', {}),
        (pki, 'GET', '/kra/v2/agent/keys/0x10', None),
        (pki, 'GET', '/ca/v2/securityDomain/installToken', None),
        (anonymous, 'POST', '/ca/v2/certrequests', {}),
    ]
    env.runtime.repositories.certs.add(env.keypair.der, 'system', None,
                                       'caCACert')
    for session, method, path, body in requests_to_try:
        if method == 'GET':
            response = session.get(path, headers={'Accept':
                                                  'application/json'})
        else:
            response = session.post(path, body)
        assert not response.ok, path
        payload = response.json()
        assert payload['ClassName'] in errors.MAPPED_CLASS_NAMES, \
            (path, payload)
        assert payload['Code'] == response.status_code
