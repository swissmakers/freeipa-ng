#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""KRA REST resources through the WSGI application (design 9.3 rows
38-45, 9.4.9).

Vault archival and retrieval run end to end with the client-side crypto
of the IPA vault plugin (python-cryptography): the session key is
wrapped to the transport certificate served by
``/kra/{v2,rest}/config/cert/transport``. Both API flavours are
exercised; 4.13.4 sends every vault call to ``/kra/rest`` with v1 URLs in
the answers. Errors are compared with the oracle captures
(``GOLD/rest/kra``).
"""

import base64
import os

import pytest

from cryptography import x509 as crypto_x509

from ipaserver.ca import constants
from ipaserver.ca.asn1 import pkcs7
from ipaserver.ca.web import serializers as ser

from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca import test_kra_support as kra_sup
from ipatests.test_ipaserver.test_ca import test_web_support as web
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory)

pytestmark = pytest.mark.ldapserver

BADREQ = 'com.netscape.certsrv.base.BadRequestException'
KEYNF = 'com.netscape.certsrv.key.KeyNotFoundException'
REQNF = 'com.netscape.certsrv.request.RequestNotFoundException'
CLIENT_KEY_ID = 'ipa:/users/admin/vweb'


@pytest.fixture
def env(ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair):
    config = sup.make_config(ipaca_config_factory)
    return web.make_web_env(ldap_server, ipaca_conn, config, ca_keypair)


def transport_key(env):
    response = env.call('GET', '/kra/v2/config/cert/transport', cert=None)
    der = pkcs7.pem_unarmor(response.json()['Encoded'], 'CERTIFICATE')
    return crypto_x509.load_der_x509_certificate(der).public_key()


def archival_body(env, plaintext, client_key_id=CLIENT_KEY_ID,
                  oid=kra_sup.AES_OID, wrap='pkcs1v15'):
    session, data, iv, algo = kra_sup.client_archive_parts(
        transport_key(env), plaintext, oid=oid, wrap=wrap)
    brace = constants.oid_to_brace(oid)
    return {'Attributes': {'Attribute': [
        {'name': 'clientKeyID', 'value': client_key_id},
        {'name': 'dataType', 'value': 'passPhrase'},
        {'name': 'wrappedPrivateData', 'value': kra_sup.b64(data)},
        {'name': 'transWrappedSessionKey', 'value': kra_sup.b64(session)},
        {'name': 'algorithmOID', 'value': brace},
        {'name': 'symmetricAlgorithmParams', 'value': kra_sup.b64(iv)},
    ]}, 'ClassName': constants.CLASS_KEY_ARCHIVAL_REQUEST}


def archive(env, plaintext, api='rest', **kwargs):
    response = env.call('POST', '/kra/%s/agent/keyrequests' % api,
                        json_body=archival_body(env, plaintext, **kwargs))
    assert response.status == 201, response
    return response


def retrieval_body(env, key_id, oid=kra_sup.AES_OID, wrap='pkcs1v15'):
    algo = kra_sup.client_algorithm(oid)
    session = kra_sup.wrap_session_key(transport_key(env), algo.key, wrap)
    body = {'Attributes': {'Attribute': [
        {'name': 'transWrappedSessionKey', 'value': kra_sup.b64(session)},
        {'name': 'keyId', 'value': key_id},
        {'name': 'payloadWrappingName', 'value': 'AES/CBC/PKCS5Padding'},
        {'name': 'payloadEncryptionOID',
         'value': constants.oid_to_brace(oid)},
    ]}, 'ClassName': constants.CLASS_KEY_RECOVERY_REQUEST}
    return body, algo


@pytest.mark.parametrize('api,golden', [
    ('v2', 'kra/01-transport-v2.json'), ('rest', 'kra/02-transport-rest.json'),
])
def test_transport_certificate(env, api, golden):
    response = env.call('GET', '/kra/%s/config/cert/transport' % api,
                        cert=None)
    exchange = web.golden_exchange(golden)
    assert response.status == 200
    body = response.json()
    assert list(body) == list(exchange['response']['body'])
    assert body['SubjectDN'] == 'CN=KRA Transport Certificate,O=IPA.TEST'
    assert body['NotBefore'].endswith('UTC 2026')
    assert '\r' not in body['PKCS7CertChain'] and \
        '\n' not in body['PKCS7CertChain']
    chain = pkcs7.parse_certs_only(base64.b64decode(body['PKCS7CertChain']))
    assert chain[1] == env.keypair.der and len(chain) == 2
    assert body['Encoded'].endswith('\r\n-----END CERTIFICATE-----\n')
    assert response.header('Cache-Control') == 'no-transform, max-age=1000'


@pytest.mark.parametrize('api', ['rest', 'v2'])
def test_archive_list_retrieve(env, api):
    plaintext = kra_sup.vault_json(os.urandom(40))
    response = archive(env, plaintext, api=api)
    body = response.json()
    golden = web.golden_exchange('kra/26-archive-rest.json' if api == 'rest'
                                 else 'kra/14-archive-v2.json')
    assert web.shape(body) == web.shape(golden['response']['body'])
    key_id = int(body['keyId'], 16)
    request_id = int(body['requestId'], 16)
    segment = 'v1' if api == 'rest' else 'v2'
    info = body['requestInfo']
    assert info['keyURL'] == 'https://ca1.ipa.test/kra/%s/agent/keys/%d' % (
        segment, key_id)
    assert info['requestURL'] == \
        'https://ca1.ipa.test/kra/%s/agent/keyrequests/%d' % (segment,
                                                             request_id)
    assert info['requestStatus'] == 'begin'
    assert info['requestType'] == 'securityDataEnrollment'
    location = response.header('Location')
    if api == 'rest':
        assert location == info['requestURL']
    else:
        assert location.endswith('/keyrequests/0x%x' % request_id)
    # RSNv3 key ids have the top bit set: KeyId.toHexString adds 00
    assert body['keyId'] == ser.key_id_hex(key_id)
    assert body['keyId'].startswith('0x00')
    # listing as the vault plugin does it
    response = env.call('GET', '/kra/%s/agent/keys' % api,
                        query='clientKeyID=%s&status=active'
                        % CLIENT_KEY_ID.replace(':', '%3A').replace(
                            '/', '%2F'))
    assert response.status == 200
    listing = response.json()
    golden = web.golden_exchange('kra/05-keys-rest-vstd-active.json')[
        'response']['body']
    assert web.shape(listing) == web.shape(golden)
    assert listing['total'] == 1
    entry = listing['entries'][0]
    assert entry == {
        'keyId': body['keyId'],
        'keyURL': 'https://ca1.ipa.test/kra/%s/agent/keys/%s'
                  % (segment, body['keyId']),
        'clientKeyID': CLIENT_KEY_ID, 'status': 'active',
        'ownerName': 'ipakra'}
    # the owner filter is "owner" (KeyResource/KeyServlet, oracle);
    # "ownerName" is no parameter and is ignored
    everything = env.call('GET', '/kra/%s/agent/keys' % api).json()['total']
    assert everything >= 1
    for query, total in (('owner=nobody', 0), ('owner=ipakra', everything),
                         ('ownerName=nobody', everything)):
        response = env.call('GET', '/kra/%s/agent/keys' % api, query=query)
        assert response.status == 200, response
        assert response.json()['total'] == total, query
    # duplicate active archival refused (GOLD/rest/kra/15)
    response = env.call('POST', '/kra/%s/agent/keyrequests' % api,
                        json_body=archival_body(env, plaintext))
    web.assert_golden_error(response, web.golden_exchange(
        'kra/15-archive-v2-duplicate-active.json'))
    # retrieval
    request, algo = retrieval_body(env, body['keyId'])
    response = env.call('POST', '/kra/%s/agent/keys/retrieve' % api,
                        json_body=request)
    assert response.status == 200, response
    data = response.json()
    golden = web.golden_exchange('kra/17-retrieve-v2.json')['response'][
        'body']
    assert list(data) == list(golden)
    assert data['encryptAlgorithmOID'] == 'AES/CBC/PKCS5Padding/128'
    assert data['type'] == 'passPhrase'
    assert kra_sup.cbc_decrypt(algo, kra_sup.unb64(data['nonceData']),
                               kra_sup.unb64(data['wrappedPrivateData'])) \
        == plaintext
    # key info and status
    path = '/kra/%s/agent/keys/%s' % (api, body['keyId'])
    assert env.call('GET', path).json() == entry
    decimal = env.call('GET', '/kra/%s/agent/keys/%d' % (api, key_id))
    assert decimal.json() == entry
    active = env.call('GET', '/kra/%s/agent/keys/active/%s'
                      % (api, CLIENT_KEY_ID))
    assert active.status == 200 and active.json() == entry
    for _i in range(2):
        response = env.call('POST', path, query='status=inactive')
        assert response.status == 204 and response.body == b''
    assert env.call('GET', path).json()['status'] == 'inactive'
    response = env.call('POST', path, query='status=bogus')
    web.assert_error(response, 400, BADREQ, 'Invalid key status: bogus')
    # an existing key without status
    for query in ('', 'status='):
        response = env.call('POST', path, query=query)
        web.assert_error(response, 400, BADREQ, 'Missing key status')
    assert env.call('GET', path).json()['status'] == 'inactive'
    events = {r[0] for r in env.audit.records}
    assert {'SECURITY_DATA_ARCHIVAL_REQUEST',
            'SECURITY_DATA_RECOVERY_REQUEST', 'KEY_STATUS_CHANGE'} <= events


def test_des3_retrieval(env):
    plaintext = b'legacy client'
    response = archive(env, plaintext, oid=kra_sup.DES3_OID)
    key_id = response.json()['keyId']
    request, algo = retrieval_body(env, key_id, oid=kra_sup.DES3_OID)
    data = env.call('POST', '/kra/rest/agent/keys/retrieve',
                    json_body=request).json()
    assert data['encryptAlgorithmOID'] == 'DESede/CBC/PKCS5Padding/168'
    assert kra_sup.cbc_decrypt(algo, kra_sup.unb64(data['nonceData']),
                               kra_sup.unb64(data['wrappedPrivateData'])) \
        == plaintext


@pytest.mark.parametrize('method,path,query,golden,body', [
    ('GET', '/kra/v2/agent/keys/0x7fffffff', '',
     'kra/21-key-info-unknown.json', None),
    ('POST', '/kra/v2/agent/keys/0x7fffffff', 'status=inactive',
     'kra/25-key-set-unknown.json', None),
    ('POST', '/kra/v2/agent/keys/retrieve', '',
     'kra/19-retrieve-unknown-key.json', 'golden'),
    ('GET', '/kra/v2/agent/keyrequests/0x3fb0ad593f3857', '',
     'kra/28-keyrequest-info.json', None),
])
def test_golden_kra_errors(env, method, path, query, golden, body):
    exchange = web.golden_exchange(golden)
    kwargs = {}
    if body == 'golden':
        kwargs['json_body'] = exchange['request']['body']
    response = env.call(method, path, query=query, **kwargs)
    web.assert_golden_error(response, exchange)


def test_key_requests_are_ephemeral(env):
    for api in ('v2', 'rest'):
        listing = env.call('GET', '/kra/%s/agent/keyrequests' % api)
        assert listing.status == 200
        assert listing.json() == {'entries': [], 'total': 0}
        for action in ('approve', 'reject', 'cancel'):
            response = env.call('POST', '/kra/%s/agent/keyrequests/12/%s'
                                % (api, action))
            web.assert_error(response, 404, REQNF, 'Request ID 0xc not found',
                             [('requestId', '12')])
        assert env.call('POST', '/kra/%s/agent/keyrequests/12/frob'
                        % api).status == 404


def test_kra_request_validation(env):
    for class_name in (constants.CLASS_SYMKEY_GENERATION_REQUEST,
                       constants.CLASS_ASYMKEY_GENERATION_REQUEST,
                       constants.CLASS_KEY_RECOVERY_REQUEST, 'x.y.Z', None):
        response = env.call('POST', '/kra/rest/agent/keyrequests',
                            json_body={'ClassName': class_name,
                                       'Attributes': {'Attribute': []}})
        body = web.assert_error(response, 400, BADREQ)
        assert body['Message'].startswith('Unsupported request type')
    request = archival_body(env, b'x')
    request['Attributes']['Attribute'].append(
        {'name': 'pkiArchiveOptions', 'value': 'AAAA'})
    response = env.call('POST', '/kra/rest/agent/keyrequests',
                        json_body=request)
    web.assert_error(response, 400, BADREQ,
                     'Unsupported archival attribute: pkiArchiveOptions')
    request = archival_body(env, b'x')
    request['Attributes']['Attribute'][2]['value'] = '***'
    response = env.call('POST', '/kra/rest/agent/keyrequests',
                        json_body=request)
    web.assert_error(response, 400, BADREQ,
                     'Invalid base64 in wrappedPrivateData')
    # oracle: a KRA without realms answers every realm like this
    response = env.call('GET', '/kra/v2/agent/keys', query='realm=x')
    web.assert_error(response, 400, BADREQ, 'Unknown realm: Realm not found')
    request = archival_body(env, b'x')
    request['Attributes']['Attribute'].append({'name': 'realm',
                                               'value': 'R1'})
    response = env.call('POST', '/kra/rest/agent/keyrequests',
                        json_body=request)
    web.assert_error(response, 400, BADREQ, 'Unknown realm: R1')
    response = env.call('GET', '/kra/v2/agent/keys/notakey')
    web.assert_error(response, 400, BADREQ, 'Id not valid: notakey')
    # oracle (KeyProcessor.retrieveKey), also without ClassName
    for body in ({'ClassName': constants.CLASS_KEY_RECOVERY_REQUEST,
                  'Attributes': {'Attribute': []}}, {}):
        response = env.call('POST', '/kra/v2/agent/keys/retrieve',
                            json_body=body)
        web.assert_error(response, 400, BADREQ,
                         'Missing recovery request ID and key ID')
    # recovery requests are ephemeral: Dogtag's unknown-request answer
    response = env.call('POST', '/kra/v2/agent/keys/retrieve',
                        json_body={'ClassName':
                                   constants.CLASS_KEY_RECOVERY_REQUEST,
                                   'Attributes': {'Attribute': [
                                       {'name': 'requestId',
                                        'value': '0x1f'}]}})
    web.assert_error(response, 400, BADREQ, 'Request not found: 31')
    # garbage session key: uniform failure, no oracle (design 10.5)
    request = archival_body(env, b'x', client_key_id='ipa:/shared/bad')
    request['Attributes']['Attribute'][3]['value'] = kra_sup.b64(
        os.urandom(256))
    response = env.call('POST', '/kra/rest/agent/keyrequests',
                        json_body=request)
    web.assert_error(response, 400, BADREQ, 'Unable to unwrap session key')


@pytest.mark.parametrize('api', ['v2', 'rest'])
@pytest.mark.parametrize('query', ['', 'status=', 'status=bogus'])
def test_modify_status_of_unknown_key_like_the_oracle(env, api, query):
    """``modifyKeyStatus`` reads the record before it looks at the
    status: an unknown key is a 404 also without a status (oracle
    ``POST /kra/v2/agent/keys/0x7fffffff`` with an empty body)."""
    for raw, decimal in (('0x7fffffff', '2147483647'), ('16', '16'),
                         ('0', '0')):
        response = env.call('POST', '/kra/%s/agent/keys/%s' % (api, raw),
                            query=query, body=b'',
                            content_type='application/json')
        web.assert_error(response, 404, KEYNF, 'key not found to modify',
                         [('KeyId', decimal)])


@pytest.mark.parametrize('method,path', [
    ('GET', '/kra/rest/agent/keys/xyz'),
    ('GET', '/kra/v1/agent/keys/0x1g'),
    ('POST', '/kra/rest/agent/keys/xyz'),
    ('GET', '/kra/rest/agent/keyrequests/xyz'),
    ('POST', '/kra/rest/agent/keyrequests/xyz/approve'),
])
def test_v1_bad_path_ids_like_the_oracle(env, method, path):
    """v1 ``@PathParam KeyId|RequestId``: a failed conversion is a 404
    with an empty body (RESTEasy, oracle ``/kra/rest/agent/keys/xyz``);
    v2 keeps ``Id not valid: <raw>`` (design 9.5)."""
    response = env.call(method, path, query='status=active')
    assert response.status == 404, response
    assert response.body == b''
    raw = path.split('/')[5]
    v2 = env.call(method, path.replace('/rest/', '/v2/').replace(
        '/v1/', '/v2/'), query='status=active')
    web.assert_error(v2, 400, BADREQ, 'Id not valid: %s' % raw)


def test_kra_body_limit(env):
    response = env.call('POST', '/kra/rest/agent/keyrequests',
                        body=b' ' * (4 * 1024 * 1024 + 1),
                        content_type='application/json')
    web.assert_error(response, 413, BADREQ, 'Request entity too large')
    response = env.call('POST', '/kra/rest/agent/keyrequests',
                        body=b' ' * (1024 * 1024),
                        content_type='application/json')
    web.assert_error(response, 400, BADREQ)


def test_kra_anonymous(env):
    for method, path in (('GET', '/kra/v2/agent/keys'),
                         ('POST', '/kra/v2/agent/keyrequests'),
                         ('POST', '/kra/rest/agent/keys/retrieve')):
        response = env.call(method, path, cert=None, json_body={})
        assert response.status == 401 and response.body == b'Unauthorized'
