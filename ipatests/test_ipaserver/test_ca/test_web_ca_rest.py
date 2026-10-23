#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""CA REST resources through the WSGI application (design 9.3 rows 1-37).

Runs the real services on the throwaway 389-ds with a SoftToken; every
response is compared with the corresponding oracle capture
(``GOLD/rest``): status, ``Content-Type``, member names and types, and the
exact ``ClassName``/``Message`` of every error.
"""

import base64
import json

import pytest

from cryptography import x509 as crypto_x509

from ipaserver.ca import constants
from ipaserver.ca.asn1 import pkcs7

from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca import test_web_support as web
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory)

pytestmark = pytest.mark.ldapserver

PKIEXC = 'com.netscape.certsrv.base.PKIException'
BADREQ = 'com.netscape.certsrv.base.BadRequestException'
CONFLICT = 'com.netscape.certsrv.base.ConflictingOperationException'
NOTFOUND = 'com.netscape.certsrv.base.ResourceNotFoundException'
FORBIDDEN = 'com.netscape.certsrv.base.ForbiddenException'


@pytest.fixture
def env(ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair):
    config = sup.make_config(ipaca_config_factory)
    return web.make_web_env(ldap_server, ipaca_conn, config, ca_keypair)


def _csr_pem(make_csr, subject='CN=web1.ipa.test,O=IPA.TEST',
             dns=('web1.ipa.test',), key=None):
    csr_der, _key = make_csr(subject, dns_names=dns, key=key)
    return sup.csr_pem(csr_der)


def enrollment_body(csr_pem, profile_id='caIPAserviceCert'):
    """The CertEnrollmentRequest the 11.9 client sends (golden shape)."""
    body = json.loads(json.dumps(web.golden_exchange(
        'certrequests/04-enroll-revoke-superseded.json')['request']['body']))
    body['ProfileID'] = profile_id
    for group in body['Input']:
        for attribute in group['Attribute']:
            if attribute['name'] == 'cert_request':
                attribute['Value'] = csr_pem
    return body


def enroll(env, make_csr, profile_id='caIPAserviceCert', cert=web.DEFAULT,
           query='', api='v2', **csr_kwargs):
    response = env.call('POST', '/ca/%s/certrequests' % api, query=query,
                        json_body=enrollment_body(
                            _csr_pem(make_csr, **csr_kwargs), profile_id),
                        cert=cert)
    return response


def issued_serial(response):
    assert response.status == 200, response
    entry = response.json()['entries'][0]
    assert entry['requestStatus'] == 'complete', entry
    return int(entry['certId'], 16)


# ---------------------------------------------------------------------------
# rows 1-3
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('path,golden', [
    ('/pki/v2/info', 'info/01-pki-v2-info.json'),
    ('/pki/rest/info', 'info/03-pki-rest-info.json'),
    ('/pki/v1/info', 'info/04-pki-v1-info.json'),
])
def test_info(env, path, golden):
    for cert in (None, env.agent_der):
        response = env.call('GET', path, cert=cert)
        assert response.status == 200
        assert response.content_type == 'application/json'
        assert response.json() == web.golden_exchange(golden)['response'][
            'body']


@pytest.mark.parametrize('path,golden', [
    ('/ca/v2/account/login', 'account/01-ca-v2-login.json'),
    ('/ca/rest/account/login', 'account/03-ca-rest-login.json'),
    ('/kra/v2/account/login', 'account/05-kra-v2-login.json'),
    ('/kra/rest/account/login', 'account/07-kra-rest-login.json'),
])
def test_login(env, path, golden):
    response = env.call('GET', path)
    exchange = web.golden_exchange(golden)
    assert response.status == 200
    assert response.json() == exchange['response']['body']
    cookie = response.header('Set-Cookie')
    name, rest = cookie.split('=', 1)
    value, attributes = rest.split(';', 1)
    assert name == 'JSESSIONID' and len(value) == 32
    expected = dict(exchange['response']['headers'])['Set-Cookie']
    assert attributes == expected.split(';', 1)[1]
    assert response.header('Cache-Control') == 'no-store'
    assert response.header('X-Content-Type-Options') == 'nosniff'
    logout = env.call('GET', path.replace('login', 'logout'), cert=None)
    assert logout.status == 204 and logout.body == b''


def test_login_failures(env):
    golden = web.golden_exchange('account/09-ca-v2-login-anonymous.json')
    for path in ('/ca/v2/account/login', '/kra/v2/account/login'):
        response = env.call('GET', path, cert=None)
        assert response.status == golden['response']['status'] == 401
        assert response.content_type == 'text/plain'
        assert response.body == b'Unauthorized'
    other = env.add_agent_certificate(subject='CN=web1.ipa.test,O=IPA.TEST',
                                      key=web.rsa_key(5))
    response = env.call('GET', '/ca/v2/account/login', cert=other)
    assert response.status == 401


# ---------------------------------------------------------------------------
# rows 4-9: certificates
# ---------------------------------------------------------------------------

def test_enroll_and_get(env, make_csr):
    response = enroll(env, make_csr,
                      query='issuer-id=%s' % env.runtime.authorities.
                      host_authority().authority_id)
    golden = web.golden_exchange('certrequests/04-enroll-revoke-'
                                 'superseded.json')['response']['body']
    assert web.shape(response.json()) == web.shape(golden)
    serial = issued_serial(response)
    request_id = int(response.json()['entries'][0]['requestID'], 16)
    for path in ('/ca/v2/certs/%d' % serial, '/ca/v2/certs/0x%x' % serial,
                 '/ca/v2/agent/certs/%d' % serial):
        response = env.call('GET', path)
        assert response.status == 200, response
        body = response.json()
        golden = web.golden_exchange('certs/01-get-decimal.json')[
            'response']['body']
        assert list(body) == list(golden)
        assert body['id'] == '0x%x' % serial
        assert body['Status'] == 'VALID'
        assert body['SubjectDN'] == 'CN=web1.ipa.test,O=IPA.TEST'
        der = pkcs7.pem_unarmor(body['Encoded'], 'CERTIFICATE')
        assert crypto_x509.load_der_x509_certificate(der).serial_number \
            == serial
        chain = pkcs7.parse_certs_only(base64.b64decode(
            body['PKCS7CertChain']))
        assert chain == [der, env.keypair.der]
        assert body['NotBefore'].endswith(' +0000')
    v1 = env.call('GET', '/ca/rest/certs/%d' % serial).json()
    assert v1['NotBefore'].endswith(' UTC 2026')
    assert 'PrettyPrint' not in v1
    status = env.call('GET', '/ca/v2/certrequests/0x%x' % request_id)
    assert status.status == 200
    golden = web.golden_exchange('certrequests/27-status-decimal.json')[
        'response']['body']
    assert web.shape(status.json()) == web.shape(golden)
    assert status.json()['certId'] == '0x%x' % serial
    v1 = env.call('GET', '/ca/rest/certrequests/%d' % request_id).json()
    assert v1['requestURL'] == 'https://ca1.ipa.test/ca/v1/%d' % request_id
    assert v1['certURL'] == 'https://ca1.ipa.test/ca/v1/%d' % serial
    assert v1['requestId'] == '0x%x' % request_id


@pytest.mark.parametrize('method,path,golden', [
    ('GET', '/ca/v2/certs/31', 'certs/07-get-unknown.json'),
    ('GET', '/ca/v2/certs/notanumber', 'certs/08-get-bad-id.json'),
    ('GET', '/ca/rest/certs/31', 'certs/12-v1-get-unknown.json'),
    ('GET', '/ca/v2/agent/certs/31', 'certs/27-agent-get-unknown.json'),
    ('POST', '/ca/v2/agent/certs/31/revoke', 'certs/30-revoke-unknown.json'),
    ('POST', '/ca/v2/agent/certs/31/unrevoke',
     'certs/33-unrevoke-unknown.json'),
    ('GET', '/ca/v2/certrequests/profiles/noSuchProfile',
     'certrequests/02-enrollment-template-unknown-profile.json'),
    ('GET', '/ca/v2/agent/certrequests/31',
     'certrequests/26-agent-review-unknown.json'),
    ('GET', '/ca/v2/certrequests/31', 'certrequests/29-status-unknown.json'),
    ('GET', '/ca/v2/certrequests/xyz', 'certrequests/30-status-bad-id.json'),
    ('GET', '/ca/v2/profiles/noSuch/raw', 'profiles/07-get-raw-unknown.json'),
    ('GET', '/ca/v2/profiles/noSuch', 'profiles/08-get-json-unknown.json'),
    ('POST', '/ca/v2/profiles/noSuch', 'profiles/27-enable-unknown.json'),
    ('GET', '/ca/v2/authorities/e31c12f7-b3ec-42fb-9db0-1467151aef1b',
     'authorities/07-get-deleted-sub2.json'),
    ('GET', '/ca/v2/authorities/not-a-uuid', 'authorities/08-get-bad-id.json'),
    ('GET', '/ca/v2/authorities/e31c12f7-b3ec-42fb-9db0-1467151aef1b/cert',
     'authorities/18-cert-deleted-sub2.json'),
    ('POST', '/ca/v2/authorities/host-authority/disable',
     'authorities/35-disable-host.json'),
])
def test_golden_errors(env, method, path, golden):
    exchange = web.golden_exchange(golden)
    request = exchange['request']
    query = request['path'].split('?', 1)[1] if '?' in request['path'] \
        else ''
    headers = {k: v for k, v in request['headers']
               if k.lower() == 'accept'}
    body = web.golden_body(exchange, 'request')
    response = env.call(method, path, query=query, body=body,
                        headers=headers,
                        content_type='application/json' if body else None)
    web.assert_golden_error(response, exchange)


@pytest.mark.parametrize('name,query', [
    ('certrequests/10-enroll-unknown-ca.json',
     'issuer-id=00000000-0000-0000-0000-000000000000'),
    ('certrequests/11-enroll-bad-ca-id.json', 'issuer-id=not-a-uuid'),
    ('certrequests/12-enroll-unknown-profile.json', ''),
    ('certrequests/13-enroll-garbage-csr.json', ''),
])
def test_golden_enrollment_errors(env, name, query):
    exchange = web.golden_exchange(name)
    response = env.call('POST', '/ca/v2/certrequests', query=query,
                        json_body=exchange['request']['body'])
    web.assert_golden_error(response, exchange)


def test_enroll_rejected_and_anonymous(env, make_csr):
    from cryptography.hazmat.primitives.asymmetric import ec
    response = enroll(env, make_csr,
                      key=ec.generate_private_key(ec.SECP256R1()))
    golden = web.golden_exchange('certrequests/14-enroll-ec-key-'
                                 'rejected.json')['response']['body']
    assert response.status == 200
    entry = response.json()['entries'][0]
    assert set(entry) == set(golden['entries'][0])
    assert entry['requestStatus'] == 'rejected'
    assert entry['operationResult'] == 'success'
    assert entry['errorMessage'] == golden['entries'][0]['errorMessage']
    exchange = web.golden_exchange('certrequests/17-enroll-anonymous.json')
    response = enroll(env, make_csr, cert=None)
    body = web.assert_error(response, 401, PKIEXC,
                            'Authentication failed: Invalid Credential.')
    assert exchange['response']['body']['Message'] == body['Message']


def test_search(env, make_csr):
    serials = [issued_serial(enroll(env, make_csr,
                                    subject='CN=web%d.ipa.test,O=IPA.TEST'
                                    % i, dns=('web%d.ipa.test' % i,)))
               for i in range(3)]
    response = env.call('POST', '/ca/v2/certs/search', query='size=5',
                        json_body={'commonName': 'web1.ipa.test',
                                   'subjectInUse': True})
    golden = web.golden_exchange('certs/19-search-common-name.json')[
        'response']['body']
    assert response.status == 200
    body = response.json()
    assert web.shape(body) == web.shape(golden)
    assert [e['id'] for e in body['entries']] == ['0x%x' % serials[1]]
    entry = body['entries'][0]
    assert entry['IssuedBy'] == 'ipara' and entry['KeyLength'] == 2048
    assert entry['Version'] == 2 and entry['Type'] == 'X.509'
    v1 = env.call('POST', '/ca/rest/certs/search', query='size=2',
                  json_body={}).json()
    assert v1['total'] == len(v1['entries']) == 2
    ids = [int(e['id'], 16) for e in v1['entries']]
    assert ids == sorted(ids)
    response = env.call('POST', '/ca/v2/certs/search', body=b'')
    assert response.status == 200
    response = env.call('POST', '/ca/v2/certs/search',
                        json_body={'serialFrom': 'x',
                                   'serialNumberRangeInUse': True})
    web.assert_error(response, 400, BADREQ)
    response = env.call('POST', '/ca/v2/certs/search', query='size=abc',
                        json_body={})
    web.assert_error(response, 400, BADREQ, 'Invalid size: abc')


def test_revocation_flow(env, make_csr):
    serial = issued_serial(enroll(env, make_csr))
    path = '/ca/v2/agent/certs/0x%x' % serial
    response = env.call('POST', path + '/revoke',
                        json_body={'Reason': 'Superseded', 'Nonce': 1})
    golden = web.golden_exchange('revocation/01-revoke-superseded.json')
    assert response.status == 200
    assert web.shape(response.json()) == web.shape(golden['response']['body'])
    assert response.json()['certId'] == '0x%x' % serial
    assert response.json()['requestType'] == 'revocation'
    body = env.call('GET', '/ca/v2/certs/0x%x' % serial).json()
    golden = web.golden_exchange('revocation/02-get-after-revoke.json')[
        'response']['body']
    assert list(body) == list(golden)
    assert body['Status'] == 'REVOKED' and body['RevocationReason'] == 4
    assert body['RevokedBy'] == 'ipara'
    assert body['RevokedOn'] == web.NOW.timestamp() * 1000
    response = env.call('POST', path + '/revoke',
                        json_body={'Reason': 'Key_Compromise'})
    web.assert_error(response, 400, BADREQ,
                     'certificate #%x has already been revoked' % serial)
    response = env.call('POST', path + '/unrevoke')
    golden = web.golden_exchange('revocation/03-unrevoke-revoked-not-'
                                 'hold.json')['response']['body']
    assert response.status == 200
    assert {k: v for k, v in response.json().items()
            if k not in ('requestID', 'creationTime', 'modificationTime')} \
        == {k: v for k, v in golden.items()
            if k not in ('requestID', 'creationTime', 'modificationTime')}


def test_hold_and_release(env, make_csr):
    serial = issued_serial(enroll(env, make_csr))
    path = '/ca/v2/agent/certs/%d' % serial
    assert env.call('POST', path + '/revoke',
                    json_body={'Reason': 'Certificate_Hold'}).status == 200
    assert env.call('GET', path).json()['RevocationReason'] == 6
    response = env.call('POST', path + '/unrevoke')
    assert response.json()['operationResult'] == 'success'
    body = env.call('GET', path).json()
    assert body['Status'] == 'VALID' and 'RevokedOn' not in body
    response = env.call('POST', path + '/revoke',
                        json_body={'Reason': 'Certificate_Hold'})
    assert response.status == 200
    response = env.call('POST', path + '/revoke',
                        json_body={'Reason': 'Remove_from_CRL'})
    assert response.status == 200
    assert response.json()['requestType'] == 'unrevocation'
    assert env.call('GET', path).json()['Status'] == 'VALID'
    response = env.call('POST', path + '/revoke',
                        json_body={'Reason': 'Bogus'})
    assert response.status == 200
    assert env.call('GET', path).json()['RevocationReason'] == 0


def test_revoke_v1_with_invalidity_date(env, make_csr):
    serial = issued_serial(enroll(env, make_csr))
    exchange = web.golden_exchange('revocation/14-v1-revoke-with-invalidity-'
                                   'date-and-comment.json')
    response = env.call('POST', '/ca/rest/agent/certs/0x%x/revoke' % serial,
                        json_body=exchange['request']['body'])
    assert response.status == 200
    body = response.json()
    assert list(body) == list(exchange['response']['body'])
    request_id = int(body['requestID'], 16)
    assert body['requestURL'] == 'https://ca1.ipa.test/ca/v1/%d' % request_id
    body = env.call('GET', '/ca/rest/certs/0x%x' % serial).json()
    assert body['RevocationReason'] == 3


def test_revoke_host_ca_certificate(env):
    serial = env.keypair.certificate.serial_number
    env.runtime.repositories.certs.add(env.keypair.der, 'system', None,
                                       'caCACert')
    response = env.call('POST', '/ca/v2/agent/certs/%d/revoke' % serial,
                        json_body={'Reason': 'Superseded'})
    web.assert_error(response, 401, PKIEXC,
                     'Certificate 0x%x is a CA signing certificate' % serial)
    response = env.call('POST', '/ca/v2/agent/certs/%d/revoke-ca' % serial,
                        json_body={'Reason': 'Key_Compromise'})
    assert response.status == 200
    events = [r for r in env.audit.events(
        'CERT_STATUS_CHANGE_REQUEST_PROCESSED') if r[3] == 'high']
    assert events and events[0][4]['Endpoint'] == 'revoke-ca'


def _second_agent(env, groups=(constants.GROUP_REGISTRATION_MANAGER_AGENTS,),
                  uid='agent2', key_index=6):
    cert_der = env.add_agent_certificate(subject='CN=%s,O=IPA.TEST' % uid,
                                         key=web.rsa_key(key_index))
    users = env.runtime.repositories.users
    user = users.add_user(uid, constants.USER_TYPE_AGENT, cert_der=cert_der)
    for group in groups:
        users.add_member(group, user.dn)
    return cert_der


def test_pending_review_approve(env, make_csr):
    agent2 = _second_agent(env)
    response = enroll(env, make_csr, profile_id='caServerCert', cert=agent2,
                      subject='CN=web3.ipa.test,O=IPA.TEST',
                      dns=('web3.ipa.test',))
    golden = web.golden_exchange('certrequests/19-enroll-pending-'
                                 'caServerCert.json')['response']['body']
    assert response.status == 200
    entry = response.json()['entries'][0]
    assert set(entry) == set(golden['entries'][0])
    assert entry['requestStatus'] == 'pending'
    request_id = int(entry['requestID'], 16)
    # agent2 is no Certificate Manager Agent
    response = env.call('GET', '/ca/v2/agent/certrequests/%d' % request_id,
                        cert=agent2)
    web.assert_error(response, 403, FORBIDDEN, 'Authorization Error')
    review = env.call('GET', '/ca/v2/agent/certrequests/%d' % request_id)
    assert review.status == 200
    body = review.json()
    golden = web.golden_exchange('certrequests/21-agent-review-pending.json')[
        'response']['body']
    assert list(body) == list(golden)
    # v1 looks the request up first (404 for unknown ids), then reviews
    v1_review = env.call('GET', '/ca/rest/agent/certrequests/0x%x'
                         % request_id)
    assert v1_review.status == 200, v1_review
    assert list(v1_review.json()) == list(golden)
    assert v1_review.json()['requestId'] == body['requestId']
    assert body['requestId'] == '0x%x' % request_id
    assert body['requestStatus'] == 'pending'
    assert body['requestCreationTime'].endswith('UTC 2026')
    assert body['ProfilePolicySet'][0]['policies'][0]['id']
    assert [i['ClassID'] for i in body['Input']] == \
        [i['ClassID'] for i in golden['Input']]
    listing = env.call('GET', '/ca/v2/agent/certrequests',
                       query='requestState=pending').json()
    assert ['0x%x' % request_id] == [e['requestID']
                                     for e in listing['entries']]
    # oracle: v2 CertRequestInfos carry "total" too ({"total": 178, ...})
    assert listing['total'] == 1
    assert list(listing) == ['total', 'entries']
    v1 = env.call('GET', '/ca/rest/agent/certrequests',
                  query='requestState=pending&pageSize=5').json()
    assert v1['total'] == 1
    response = env.call('POST', '/ca/v2/agent/certrequests/%d/approve'
                        % request_id, json_body=body)
    assert response.status == 204 and response.body == b''
    status = env.call('GET', '/ca/v2/certrequests/%d' % request_id).json()
    assert status['requestStatus'] == 'complete' and 'certId' in status
    response = env.call('POST', '/ca/v2/agent/certrequests/%d/approve'
                        % request_id, json_body=body)
    web.assert_golden_error(response, web.golden_exchange(
        'certrequests/24-agent-approve-again.json'))
    response = env.call('POST', '/ca/v2/agent/certrequests/%d/update'
                        % request_id)
    web.assert_error(response, 400, BADREQ, 'Operation not supported: update')
    assert env.call('POST', '/ca/v2/agent/certrequests/%d/frobnicate'
                    % request_id).status == 404


def test_reject_and_cancel(env, make_csr):
    agent2 = _second_agent(env)
    ids = []
    for _i in range(2):
        response = enroll(env, make_csr, profile_id='caServerCert',
                          cert=agent2, subject='CN=web3.ipa.test,O=IPA.TEST',
                          dns=('web3.ipa.test',))
        ids.append(int(response.json()['entries'][0]['requestID'], 16))
    for request_id, action, state in ((ids[0], 'reject', 'rejected'),
                                      (ids[1], 'cancel', 'canceled')):
        response = env.call('POST', '/ca/v2/agent/certrequests/%d/%s'
                            % (request_id, action))
        assert response.status == 204
        status = env.call('GET', '/ca/v2/certrequests/%d'
                          % request_id).json()
        assert status['requestStatus'] == state


def test_body_cannot_grant_privileges(env, make_csr):
    """Design 10.3: request members never change the AuthToken."""
    agent2 = _second_agent(env)
    body = enrollment_body(_csr_pem(make_csr, 'CN=web3.ipa.test,O=IPA.TEST',
                                    ('web3.ipa.test',)), 'caServerCert')
    body.update({
        'AuthToken': {'uid': 'ipara', 'groups': [
            constants.GROUP_CERT_MANAGER_AGENTS]},
        'groups': [constants.GROUP_CERT_MANAGER_AGENTS],
        'bypassCAnotafter': True, 'flags': ['bypassCAnotafter'],
        'requestOwner': 'ipara', 'profileApprovedBy': 'ipara',
    })
    body['Input'][0]['Attribute'].append(
        {'name': 'auth_token.groups', 'Value': 'Certificate Manager Agents'})
    response = env.call('POST', '/ca/v2/certrequests', json_body=body,
                        cert=agent2)
    assert response.status == 200
    entry = response.json()['entries'][0]
    assert entry['requestStatus'] == 'pending'
    record = env.runtime.repositories.requests.get(
        int(entry['requestID'], 16))
    assert record.ext.get('auth_token.uid') in (None, 'agent2')
    assert 'bypassCAnotafter' not in str(record.ext.get('profile'))


# ---------------------------------------------------------------------------
# rows 17-24: profiles
# ---------------------------------------------------------------------------

def test_profile_listing(env):
    response = env.call('GET', '/ca/v2/profiles')
    golden = web.golden_exchange('profiles/01-list-default.json')[
        'response']['body']
    assert response.status == 200
    body = response.json()
    assert web.shape(body) == web.shape(golden)
    assert body['total'] == len(sup.PROFILE_IDS)
    for entry in body['entries']:
        assert entry['profileURL'] == \
            'https://ca1.ipa.test/ca/v2/profiles/%s' % entry['profileId']
    v1 = env.call('GET', '/ca/rest/profiles', query='start=2&size=3').json()
    assert len(v1['entries']) == 3 and v1['total'] == body['total']
    assert v1['entries'][0]['profileURL'].startswith(
        'https://ca1.ipa.test/ca/v1/profiles/')
    visible = env.call('GET', '/ca/v2/profiles', query='visible=false')
    assert all(not e['profileVisible'] for e in visible.json()['entries'])
    response = env.call('GET', '/ca/v2/profiles', query='visible=maybe')
    web.assert_error(response, 400, BADREQ)
    response = env.call('GET', '/ca/v2/profiles', cert=None)
    assert response.status == 401
    response = env.call('GET', '/ca/v2/profiles/caIPAserviceCert')
    golden = web.golden_exchange('profiles/04-get-json.json')['response'][
        'body']
    assert response.status == 200
    assert set(golden) <= set(response.json())
    raw = env.call('GET', '/ca/v2/profiles/caIPAserviceCert/raw')
    assert raw.status == 200 and raw.content_type == \
        'application/octet-stream'
    lines = raw.text.splitlines()
    assert 'profileId=caIPAserviceCert' in lines
    assert 'classId=caEnrollImpl' in lines


def test_profile_lifecycle(env):
    create = web.golden_exchange('profiles/09-create-raw.json')
    data = web.golden_body(create, 'request')
    response = env.call('POST', '/ca/v2/profiles/raw', body=data,
                        content_type='application/json')
    assert response.status == 201, response
    assert response.content_type == 'application/octet-stream'
    assert response.header('Location') == \
        'https://ca1.ipa.test/ca/v2/profiles/raw/goldenRest'
    assert response.body == web.golden_body(create)
    response = env.call('POST', '/ca/v2/profiles/raw', body=data,
                        content_type='application/json')
    web.assert_golden_error(response, web.golden_exchange(
        'profiles/10-create-raw-existing.json'))
    for name in ('profiles/11-create-raw-no-profileid.json',
                 'profiles/12-create-raw-no-classid.json',
                 'profiles/13-create-raw-xml.json'):
        exchange = web.golden_exchange(name)
        response = env.call('POST', '/ca/v2/profiles/raw',
                            body=web.golden_body(exchange, 'request'))
        web.assert_golden_error(response, exchange)
    exchange = web.golden_exchange('profiles/14-create-raw-bad-class.json')
    response = env.call('POST', '/ca/v2/profiles/raw',
                        body=web.golden_body(exchange, 'request'))
    body = web.assert_error(response, 400, BADREQ)
    assert body['Message'].startswith('Unable to create profile: ')
    raw = env.call('GET', '/ca/v2/profiles/goldenRest/raw')
    assert raw.body == web.golden_body(web.golden_exchange(
        'profiles/15-get-raw-created-disabled.json'))
    update = web.golden_exchange('profiles/16-update-raw-disabled.json')
    response = env.call('PUT', '/ca/v2/profiles/goldenRest/raw',
                        body=web.golden_body(update, 'request'))
    assert response.status == 200
    assert response.content_type == 'application/octet-stream'
    path = '/ca/v2/profiles/goldenRest'
    response = env.call('POST', path, query='action=enable')
    assert response.status == 204
    for method, sub, query, golden in (
            ('POST', '', 'action=enable', 'profiles/18-enable-again.json'),
            ('PUT', '/raw', '', 'profiles/20-update-raw-enabled.json'),
            ('DELETE', '', '', 'profiles/21-delete-enabled.json'),
            ('POST', '', 'action=bogus', 'profiles/22-action-bogus.json')):
        exchange = web.golden_exchange(golden)
        response = env.call(method, path + sub, query=query,
                            body=web.golden_body(exchange, 'request'))
        web.assert_golden_error(response, exchange)
    assert env.call('POST', path, query='action=disable').status == 204
    web.assert_golden_error(
        env.call('POST', path, query='action=disable'),
        web.golden_exchange('profiles/24-disable-again.json'))
    assert env.call('DELETE', path).status == 204
    web.assert_golden_error(env.call('DELETE', path), web.golden_exchange(
        'profiles/26-delete-again.json'))
    response = env.call('PUT', '/ca/v2/profiles/noSuch/raw', body=data)
    web.assert_error(response, 404,
                     'com.netscape.certsrv.profile.ProfileNotFoundException',
                     'Profile ID noSuch not found')
    ops = [(r[2], r[4].get('Op')) for r in env.audit.records
           if r[0] in ('CONFIG_CERT_PROFILE', 'CERT_PROFILE_APPROVAL')]
    assert ('Success', 'create') in ops and ('Success', 'delete') in ops
    assert ('Success', 'enable') in ops and ('Failure', 'enable') in ops


@pytest.mark.parametrize('method,path', [
    ('POST', '/ca/v2/profiles'), ('PUT', '/ca/v2/profiles/caIPAserviceCert'),
])
def test_profile_json_formats_refused(env, method, path):
    response = env.call(method, path, json_body={'id': 'x'})
    web.assert_error(response, 400, BADREQ,
                     'Profile format not supported, use the raw format')


# ---------------------------------------------------------------------------
# rows 25-33: authorities
# ---------------------------------------------------------------------------

def test_host_authority(env):
    host = env.runtime.authorities.host_authority()
    listing = env.call('GET', '/ca/v2/authorities')
    assert listing.status == 200
    golden = web.golden_exchange('authorities/01-list.json')['response'][
        'body']
    assert [web.shape(a) for a in listing.json()] == [web.shape(golden[0])]
    for aid in ('host-authority', host.authority_id):
        body = env.call('GET', '/ca/v2/authorities/%s' % aid).json()
        assert body == {
            'isHostAuthority': True, 'id': host.authority_id,
            'issuerDN': 'CN=Certificate Authority,O=IPA.TEST',
            'serial': env.keypair.certificate.serial_number,
            'dn': 'CN=Certificate Authority,O=IPA.TEST', 'enabled': True,
            'description': 'Host authority', 'ready': True}
    path = '/ca/v2/authorities/host-authority/cert'
    for accept, ctype in ((None, 'application/pkix-cert'),
                          ('*/*', 'application/pkix-cert'),
                          ('application/pkix-cert', 'application/pkix-cert'),
                          ('application/x-pem-file',
                           'application/x-pem-file')):
        response = env.call('GET', path, headers={'Accept': accept}
                            if accept else None)
        assert response.status == 200 and response.content_type == ctype
    pem_body = env.call('GET', path,
                        headers={'Accept': 'application/x-pem-file'}).text
    assert pem_body.endswith('\r\n-----END CERTIFICATE-----\n\n')
    assert pkcs7.pem_unarmor(pem_body, 'CERTIFICATE') == env.keypair.der
    v1 = env.call('GET', '/ca/rest/authorities/host-authority/cert',
                  headers={'Accept': 'application/x-pem-file'}).text
    assert v1.endswith('\r\n-----END CERTIFICATE-----\n')
    der = env.call('GET', path).body
    assert der == env.keypair.der
    exchange = web.golden_exchange('authorities/17-cert-json-accept-'
                                   'sub1.json')
    response = env.call('GET', path, headers={'Accept': 'application/json'})
    web.assert_error(response, 406, PKIEXC,
                     exchange['response']['body']['Message'])
    chain = env.call('GET', '/ca/v2/authorities/host-authority/chain')
    assert chain.content_type == 'application/pkcs7-mime'
    assert pkcs7.parse_certs_only(chain.body) == [env.keypair.der]
    chain = env.call('GET', '/ca/v2/authorities/host-authority/chain',
                     headers={'Accept': 'application/x-pem-file'})
    assert chain.text.startswith('-----BEGIN PKCS7-----\n')
    response = env.call('DELETE', '/ca/v2/authorities/%s'
                        % host.authority_id)
    web.assert_golden_error(response, web.golden_exchange(
        'authorities/36-delete-host.json'))


def test_lwca_lifecycle(env, make_csr):
    host = env.runtime.authorities.host_authority()
    create = web.golden_exchange('authorities/23-create.json')
    body = dict(create['request']['body'], parentID=host.authority_id)
    response = env.call('POST', '/ca/v2/authorities', json_body=body)
    assert response.status == 201, response
    created = response.json()
    golden = create['response']['body']
    assert list(created) == list(golden)
    aid = created['id']
    assert response.header('Location') == \
        'https://ca1.ipa.test/ca/v2/authorities/%s' % aid
    assert created['enabled'] is True and created['dn'] == \
        'CN=Sub Rest,O=IPA.TEST'
    assert created['ready'] is True
    for name in ('authorities/22-create-duplicate-dn.json',):
        exchange = web.golden_exchange(name)
        dup = dict(exchange['request']['body'], parentID=host.authority_id,
                   dn='CN=Sub Rest,O=IPA.TEST')
        response = env.call('POST', '/ca/v2/authorities', json_body=dup)
        web.assert_error(response, 409, CONFLICT,
                         "DN 'CN=Sub Rest,O=IPA.TEST' is used by an "
                         "existing authority")
    for name in ('authorities/19-create-unknown-parent.json',
                 'authorities/20-create-bad-parent.json'):
        exchange = web.golden_exchange(name)
        response = env.call('POST', '/ca/v2/authorities',
                            json_body=exchange['request']['body'])
        web.assert_golden_error(response, exchange)
    # issue from the LWCA, then check the chain
    serial = issued_serial(enroll(env, make_csr, query='issuer-id=%s' % aid))
    body = env.call('GET', '/ca/v2/certs/%d' % serial).json()
    assert body['IssuerDN'] == 'CN=Sub Rest,O=IPA.TEST'
    chain = pkcs7.parse_certs_only(base64.b64decode(body['PKCS7CertChain']))
    assert len(chain) == 3 and chain[-1] == env.keypair.der
    response = env.call('GET', '/ca/v2/authorities/%s/chain' % aid)
    assert sorted(pkcs7.parse_certs_only(response.body)) == \
        pkcs7.parse_certs_only(response.body)
    path = '/ca/v2/authorities/%s' % aid
    web.assert_error(env.call('DELETE', path), 409, CONFLICT,
                     'Must disable CA before deletion')
    for _i in range(2):
        response = env.call('POST', path + '/disable')
        assert response.status == 200 and response.json()['enabled'] is False
    response = enroll(env, make_csr, query='issuer-id=%s' % aid)
    web.assert_error(response, 409, CONFLICT, 'CA not enabled: %s' % aid)
    response = env.call('POST', '/ca/v2/authorities', json_body=dict(
        body, dn='CN=Sub Child,O=IPA.TEST', parentID=aid))
    web.assert_error(response, 409, CONFLICT, 'Authority is disabled')
    response = env.call('PUT', path, json_body={'description': 'renamed',
                                                'enabled': False})
    assert response.status == 200
    assert response.json()['description'] == 'renamed'
    assert env.call('DELETE', path).status == 204
    web.assert_error(env.call('GET', path), 404, NOTFOUND,
                     'CA "%s" not found' % aid)
    web.assert_error(env.call('DELETE', path), 404, NOTFOUND)
    events = [r[4].get('Op') for r in env.audit.events('AUTHORITY_CONFIG')]
    assert 'delete' in events


def test_issuer_dn_enrollment(env, make_csr):
    response = enroll(env, make_csr, query='issuer-dn=CN%3DCertificate%20'
                      'Authority%2CO%3DIPA.TEST')
    assert issued_serial(response)
    response = enroll(env, make_csr, query='issuer-dn=CN%3DNone%2CO%3DX')
    web.assert_error(response, 404, NOTFOUND, 'CA not found: CN=None,O=X')
    response = enroll(env, make_csr, query='issuer-dn=CN%3DNone&issuer-id=x')
    web.assert_error(response, 400, BADREQ,
                     'Cannot provide both issuer ID and issuer DN')


# Answers of the oracle to requests the golden captures do not contain
# (dogtag1, Dogtag 11.9, queried with the RA certificate, 2026-10-23).

def test_enrollment_parameter_errors_like_the_oracle(env, make_csr):
    response = enroll(env, make_csr, query='issuer-dn=garbage')
    web.assert_error(response, 400, BADREQ, 'Invalid DN: garbage')
    # a present but empty parameter counts (Dogtag tests != null)
    response = enroll(env, make_csr, query='issuer-id=')
    web.assert_error(response, 400, BADREQ, 'Invalid authority ID: ')
    response = enroll(env, make_csr, query='issuer-id=&issuer-dn=')
    web.assert_error(response, 400, BADREQ,
                     'Cannot provide both issuer ID and issuer DN')
    response = env.call('POST', '/ca/v2/certrequests', json_body={})
    web.assert_error(response, 400, BADREQ,
                     'Bad request data: Profile null Not Found')
    # Dogtag fails with an HTML 500 here; ng sends the message it means
    for body in (b'', b'null'):
        response = env.call('POST', '/ca/v2/certrequests', body=body,
                            content_type='application/json')
        web.assert_error(response, 400, BADREQ,
                         'Unable to create enrollment request: Missing '
                         'input data')


def test_not_found_attributes_are_decimal(env):
    """``CertNotFoundException(CertId)``/``RequestNotFoundException``
    carry ``id.toString()`` (decimal) also for hex paths (oracle)."""
    cert_not_found = 'com.netscape.certsrv.cert.CertNotFoundException'
    request_not_found = \
        'com.netscape.certsrv.request.RequestNotFoundException'
    for method, path, body in (
            ('GET', '/ca/v2/certs/0x1f', None),
            ('GET', '/ca/v2/agent/certs/0x1f', None),
            ('POST', '/ca/v2/agent/certs/0x1f/unrevoke', None),
            ('POST', '/ca/v2/agent/certs/0x1f/revoke',
             {'Reason': 'Superseded'}),
            ('GET', '/ca/rest/certs/0x1f', None)):
        response = env.call(method, path, json_body=body)
        web.assert_error(response, 404, cert_not_found,
                         'Certificate ID 0x1f not found', [('certId', '31')])
    web.assert_error(env.call('GET', '/ca/v2/certs/0'), 404, cert_not_found,
                     'Certificate ID 0x0 not found', [('certId', '0')])
    for method, path in (('GET', '/ca/v2/certrequests/0x1f'),
                         ('POST', '/ca/v2/agent/certrequests/0x1f/approve'),
                         ('POST', '/ca/v2/agent/certrequests/31/reject'),
                         ('POST', '/ca/v2/agent/certrequests/31/update')):
        response = env.call(method, path, json_body={})
        web.assert_error(response, 404, request_not_found,
                         'Request ID 0x1f not found', [('requestId', '31')])
    response = env.call('POST', '/ca/v2/agent/certrequests/0/approve',
                        json_body={})
    web.assert_error(response, 404, request_not_found,
                     'Request ID 0x0 not found', [('requestId', '0')])
    # v2 review of any unknown id, 0 included, is the generic 500
    for request_id in ('0', '31'):
        response = env.call('GET', '/ca/v2/agent/certrequests/'
                            + request_id)
        web.assert_error(response, 500, PKIEXC, 'Unable to review cert '
                         'request: error retrieving the request')


def test_v1_review_of_unknown_request_like_the_oracle(env):
    """v1 ``AgentCertRequestService.reviewRequest`` throws
    ``RequestNotFoundException`` (404) where the v2 servlet answers 500
    (oracle: ``/ca/rest/agent/certrequests/31``, ``/0x7fffffff``, ``/0``).
    """
    request_not_found = \
        'com.netscape.certsrv.request.RequestNotFoundException'
    for segment in ('rest', 'v1'):
        for raw, hex_id, decimal in (
                ('31', '0x1f', '31'), ('0x1f', '0x1f', '31'),
                ('0x7fffffff', '0x7fffffff', '2147483647'),
                ('0', '0x0', '0'),
                ('0x%x' % (1 << 127), '0x%x' % (1 << 127),
                 str(1 << 127))):
            response = env.call('GET', '/ca/%s/agent/certrequests/%s'
                                % (segment, raw))
            web.assert_error(response, 404, request_not_found,
                             'Request ID %s not found' % hex_id,
                             [('requestId', decimal)])


def test_agent_request_paths_reject_bad_ids_like_the_oracle(env, make_csr):
    """``AgentCertRequestServlet``: ``Invalid request ID: <raw>``."""
    for method, path in (('GET', '/ca/v2/agent/certrequests/xyz'),
                         ('GET', '/ca/v2/agent/certrequests/0X1g'),
                         ('POST', '/ca/v2/agent/certrequests/xyz/approve'),
                         ('POST', '/ca/v2/agent/certrequests/xyz/update')):
        response = env.call(method, path, json_body={})
        web.assert_error(response, 400, BADREQ, 'Invalid request ID: %s'
                         % path.split('/')[5])
    # the non-agent resource keeps CertRequestServlet's text (golden 30)
    web.assert_error(env.call('GET', '/ca/v2/certrequests/xyz'), 400,
                     BADREQ, 'Id not valid: xyz')
    # an existing request: the unsupported operation is refused
    agent2 = env.add_agent_certificate(subject='CN=agent2,O=IPA.TEST',
                                       key=web.rsa_key(6))
    users = env.runtime.repositories.users
    user = users.add_user('agent2', constants.USER_TYPE_AGENT,
                          cert_der=agent2)
    users.add_member(constants.GROUP_REGISTRATION_MANAGER_AGENTS, user.dn)
    response = enroll(env, make_csr, profile_id='caServerCert',
                      cert=agent2)
    entry = response.json()['entries'][0]
    assert entry['requestStatus'] == 'pending'
    response = env.call('POST', '/ca/v2/agent/certrequests/%s/assign'
                        % entry['requestID'], json_body={})
    web.assert_error(response, 400, BADREQ, 'Operation not supported: '
                     'assign')


@pytest.mark.parametrize('method,path', [
    ('GET', '/ca/rest/agent/certrequests/0X1g'),
    ('GET', '/ca/rest/agent/certrequests/xyz'),
    ('POST', '/ca/rest/agent/certrequests/xyz/approve'),
    ('POST', '/ca/rest/agent/certrequests/xyz/update'),
    ('GET', '/ca/rest/certs/xyz'),
    ('GET', '/ca/rest/agent/certs/xyz'),
    ('POST', '/ca/rest/agent/certs/xyz/revoke'),
    ('POST', '/ca/rest/agent/certs/xyz/unrevoke'),
    ('GET', '/ca/rest/certrequests/xyz'),
    ('GET', '/ca/v1/certs/0x1g'),
])
def test_v1_bad_path_ids_like_the_oracle(env, method, path):
    """v1 path ids are ``@PathParam CertId|RequestId``: RESTEasy answers
    a failed conversion with 404 and an empty body (oracle), not the v2
    JSON 400 (design 9.5)."""
    response = env.call(method, path, json_body={'Reason': 'Superseded'})
    assert response.status == 404, response
    assert response.body == b''
    assert response.header('Cache-Control') == 'no-store'
    v2 = env.call(method, path.replace('/rest/', '/v2/').replace(
        '/v1/', '/v2/'), json_body={'Reason': 'Superseded'})
    assert v2.status == 400 and v2.json()['ClassName'] == BADREQ


def test_revocation_body_like_the_oracle(env, make_csr):
    """``AgentCertServlet.revoke``: a ``null`` body is refused, ``{}``
    is a revocation with reason Unspecified (``RevocationReason.valueOf
    (null)``; the oracle answers ``{}`` for an unknown serial with 404)."""
    response = env.call('POST', '/ca/v2/agent/certs/31/revoke', json_body={})
    web.assert_error(response, 404,
                     'com.netscape.certsrv.cert.CertNotFoundException',
                     'Certificate ID 0x1f not found')
    for body in (b'null', b''):
        response = env.call('POST', '/ca/v2/agent/certs/31/revoke',
                            body=body, content_type='application/json')
        web.assert_error(response, 400, BADREQ,
                         'Unable to revoke cert: invalid request')
    serial = issued_serial(enroll(env, make_csr))
    response = env.call('POST', '/ca/v2/agent/certs/%d/revoke' % serial,
                        json_body={})
    assert response.status == 200, response
    assert response.json()['operationResult'] == 'success'
    record = env.runtime.repositories.certs.get(serial)
    assert record.status == constants.CERT_STATUS_REVOKED
    assert record.revocation_reason == constants.REASON_UNSPECIFIED


# ---------------------------------------------------------------------------
# rows 34-37: security domain
# ---------------------------------------------------------------------------

def test_security_domain(env):
    response = env.call('GET', '/ca/v2/securityDomain/domainInfo', cert=None)
    golden = web.golden_exchange('securitydomain/02-domaininfo-443.json')[
        'response']['body']
    assert response.status == 200
    body = response.json()
    assert set(body) == set(golden)
    host = body['subsystems']['CA']['hostArray'][0]
    assert list(host) == list(golden['subsystems']['CA']['hostArray'][0])
    assert host['id'] == 'CA ca1.ipa.test 443'
    assert host['SubsystemName'] == 'CA ca1.ipa.test 443'
    assert body['subsystemArray'][0]['id'] == 'CA'
    hosts = env.call('GET', '/ca/v2/securityDomain/hosts').json()
    assert [h['id'] for h in hosts] == ['CA ca1.ipa.test 443']
    one = env.call('GET', '/ca/v2/securityDomain/hosts/CA ca1.ipa.test 443')
    assert one.json() == hosts[0]
    # oracle: unknown and malformed ids alike
    for host_id in ('CA nohost.ipa.test 443', 'garbage', 'CA x.test 99999'):
        response = env.call('GET', '/ca/v2/securityDomain/hosts/'
                            + host_id)
        web.assert_error(response, 404, NOTFOUND,
                         'Security domain host not found: ' + host_id)
    response = env.call('DELETE', '/ca/v2/securityDomain/hosts/'
                        'kra web9.ipa.test 443')
    assert response.status == 204
    response = env.call('DELETE', '/ca/v2/securityDomain/hosts/'
                        'CA ca1.ipa.test 443')
    assert response.status == 204
    assert env.call('GET', '/ca/v2/securityDomain/hosts').json() == []
    response = env.call('DELETE', '/ca/v2/securityDomain/hosts/bad')
    web.assert_error(response, 400, BADREQ)
    response = env.call('DELETE', '/ca/v2/securityDomain/hosts/'
                        'kra web9.ipa.test 443', cert=None)
    assert response.status == 401
    ops = [r[4] for r in env.audit.events('SECURITY_DOMAIN_UPDATE')]
    assert {'Op': 'remove', 'HostID': 'CA ca1.ipa.test 443',
            'ClientAddress': web.CLIENT_ADDR} in ops


def test_clone_protocol_refused(env):
    for method, path in (('GET', '/ca/v2/securityDomain/installToken'),
                         ('PUT', '/ca/rest/securityDomain/hosts')):
        response = env.call(method, path)
        body = web.assert_error(response, 501, PKIEXC)
        assert 'clone protocol' in body['Message']


# ---------------------------------------------------------------------------
# dispatcher behaviour
# ---------------------------------------------------------------------------

def test_plain_http_refused(env):
    for path in ('/ca/v2/certs/1', '/pki/v2/info', '/kra/v2/agent/keys'):
        response = env.call('GET', path, scheme='http', cert=None)
        web.assert_error(response, 403, FORBIDDEN, 'HTTPS required')


def test_unknown_routes(env):
    response = env.call('GET', '/ca/ee/ca/profileSubmit', cert=None)
    assert response.status == 404 and response.body == b'Not Found'
    assert response.content_type == 'text/plain'
    response = env.call('DELETE', '/ca/v2/certs/1')
    assert response.status == 405 and response.body == b''
    assert response.header('Allow') == 'GET, HEAD'
    response = env.call('HEAD', '/pki/v2/info', cert=None)
    assert response.status == 200 and response.body == b''
    assert int(response.header('Content-Length')) > 0


def test_request_body_limit(env):
    response = env.call('POST', '/ca/v2/certs/search',
                        body=b' ' * (256 * 1024 + 1),
                        content_type='application/json')
    web.assert_error(response, 413, BADREQ, 'Request entity too large')


def test_timezone_gate(ldap_server, ipaca_conn, ipaca_config_factory,
                       ca_keypair, monkeypatch):
    """R-T1 mismatch in ``enforce`` mode: everything but getStatus is a
    503 (design 4.4, 19.1)."""
    config = sup.make_config(ipaca_config_factory, check='enforce')
    env = web.make_web_env(ldap_server, ipaca_conn, config, ca_keypair)
    assert env.call('GET', '/pki/v2/info').status == 200
    monkeypatch.setattr(env.runtime.ca, 'check_timezone',
                        lambda force=False: {'ok': False})
    for path in ('/pki/v2/info', '/ca/v2/certs/1', '/ca/ee/ca/getCRL'):
        response = env.call('GET', path)
        web.assert_error(
            response, 503, PKIEXC,
            'CA time zone does not match the stored Dogtag dates')
    response = env.call('GET', '/ca/admin/ca/getStatus', cert=None)
    assert response.status == 200
    assert response.json()['Response']['Status'] == 'starting'


def test_runtime_unavailable(env):
    from ipaserver.ca.web.app import CAApplication

    def broken():
        raise OSError('ipa-ca.conf is missing')

    app = CAApplication(runtime_factory=broken)
    response = web.call_app(app, 'GET', '/ca/admin/ca/getStatus',
                            scheme='http')
    assert response.status == 200
    assert response.json()['Response']['Status'] == 'starting'
    response = web.call_app(app, 'GET', '/ca/v2/certs/1',
                            cert=env.agent_der)
    web.assert_error(response, 503, PKIEXC,
                     'Service temporarily unavailable')
    assert web.call_app(app, 'GET', '/nothing').status == 404


def test_internal_errors(env, monkeypatch):
    from ipaserver.ca import errors

    def boom(*args, **kwargs):
        raise RuntimeError('secret internal detail')

    monkeypatch.setattr(env.runtime.ca, 'get_certificate', boom)
    response = env.call('GET', '/ca/v2/certs/1')
    body = web.assert_error(response, 500, PKIEXC, 'Internal server error')
    assert 'secret' not in json.dumps(body)

    def down(*args, **kwargs):
        raise errors.StorageUnavailable('ldap down')

    monkeypatch.setattr(env.runtime.ca, 'get_certificate', down)
    response = env.call('GET', '/ca/v2/certs/1')
    web.assert_error(response, 503, PKIEXC,
                     'Service temporarily unavailable')


def test_list_requests_like_the_oracle(env):
    """W2-6 (oracle ``/ca/{v2,rest}/agent/certrequests``): v2 pages the
    directory order by offset and ignores ``maxResults``; v1 takes
    ``start`` as the first request id of a VLV filter and returns every
    other match up to ``maxResults``; ``total`` counts the matches;
    ``pageSize=0`` is an empty page; unconvertible v1 parameters are
    RESTEasy's empty 404."""
    from ipaserver.ca.storage.requests import ExtData
    repos = env.runtime.repositories
    added = [(0x50, 'complete', 'enrollment'),
             (0x10, 'pending', 'enrollment'),
             (0x30, 'complete', 'revocation'),
             (0x20, 'complete', 'enrollment')]
    for request_id, state, request_type in added:
        repos.requests.create(request_type, state, ExtData(),
                              request_id=request_id)

    def listing(api, query):
        response = env.call('GET', '/ca/%s/agent/certrequests' % api,
                            query=query)
        assert response.status == 200, response
        body = response.json()
        assert list(body) == ['total', 'entries']
        return [int(e['requestID'], 16) for e in body['entries']], \
            body['total']

    assert listing('v2', 'pageSize=2') == ([0x50, 0x10], 4)
    assert listing('v2', 'pageSize=2&start=2') == ([0x30, 0x20], 4)
    assert listing('v2', 'pageSize=2&maxResults=1') == ([0x50, 0x10], 4)
    assert listing('v2', 'pageSize=0') == ([], 4)
    assert listing('v2', 'pageSize=-1') == ([r[0] for r in added], 4)
    assert listing('v2', 'requestState=COMPLETE&pageSize=1&start=1') == \
        ([0x30], 3)
    assert listing('rest', 'pageSize=2') == ([0x10, 0x20], 4)
    for start in ('0x11', '17', '%200x11', '%2B17'):
        assert listing('rest', 'pageSize=2&start=%s' % start) == \
            ([0x20, 0x30], 4), start
    assert listing('rest', 'start=99999999999999999999999999999999999999'
                           '999999') == ([0x50], 4)
    assert listing('rest', 'pageSize=0') == ([], 4)
    assert listing('rest', 'pageSize=2&maxResults=1') == ([0x10, 0x20], 4)
    # not a VLV filter: every match up to maxResults, start ignored
    assert listing('rest', 'requestType=revocation&pageSize=1&start=99') \
        == ([0x30], 1)
    assert listing('rest', 'requestState=pending&maxResults=0') == \
        ([0x10], 1)
    for api in ('v2', 'rest'):
        assert listing(api, 'requestState=bogus') == ([], 0)
        assert listing(api, 'requestType=bogus') == ([], 0)
    for query in ('start=abc', 'start=0X11', 'start=0x', 'pageSize=abc',
                  'maxResults=abc', 'maxTime=1x', 'pageSize=2147483648'):
        response = env.call('GET', '/ca/rest/agent/certrequests',
                            query=query)
        assert response.status == 404, (query, response)
        assert response.body == b''
    response = env.call('GET', '/ca/v2/agent/certrequests',
                        query='start=abc')
    assert response.status == 400 and response.json()['ClassName'] == BADREQ
