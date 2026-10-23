#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Replay of the oracle's REST captures against ng on the oracle's data.

The oracle's ``o=ipaca`` (``GOLD/ldif``) is loaded into the throwaway
389-ds and the runtime holds the oracle's CA and KRA keys
(``GOLD/private-TEST-ONLY``) plus the sub1 LWCA key imported from the
golden Custodia export. Every captured read request whose answer does
not depend on later state changes of the capture is sent through the
WSGI application with the captured method, path, query, headers and
body; status, ``Content-Type`` and body must equal Dogtag's answer.
Documented deviations are normalised per case only:

* v1 ``CertData.PrettyPrint`` is omitted (design 9.4.3);
* ``PKCS7CertChain`` of LWCA-issued certificates carries the real chain
  (D-CA-24);
* 204 responses carry no ``Content-Type``; authentication failures are
  plain text instead of Tomcat's HTML page (D-CA-23);
* profile listings list only the profiles ng can load (in Dogtag's
  order, the directory's entry order);
* ``ready`` is false for authorities whose key is not in the test token.
"""

import base64
import json
import os

import pytest

from cryptography import x509 as crypto_x509
from cryptography.x509 import ocsp as crypto_ocsp

from ipaserver.ca import constants
from ipaserver.ca.asn1 import pkcs7
from ipaserver.ca.token.softtoken import SoftToken

from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca import test_kra_support as kra_sup
from ipatests.test_ipaserver.test_ca import test_web_support as web
from ipatests.test_ipaserver.test_ca.ldapserver import make_leaf_certificate

pytestmark = pytest.mark.ldapserver

GOLDEN_HOST = web.GOLDEN_HOST
SUB3_AID = sup.SUB3_AID


@pytest.fixture(scope='module')
def golden_env(ldap_server, tmp_path_factory):
    base = str(tmp_path_factory.mktemp('web-golden'))
    os.chmod(base, 0o700)
    config = web.module_config(
        base, ldap_server,
        acme={'base_url': 'https://%s/acme' % GOLDEN_HOST,
              'dogtag_compatible_keys': 'false'})
    env = web.make_golden_env(ldap_server, config)
    # an OCSP signing certificate of the oracle's CA for OCSP answers
    token = env.runtime.token
    assert isinstance(token, SoftToken)
    ocsp_key = web.rsa_key(13)
    ocsp_der = make_leaf_certificate(
        env.keypair, subject='CN=OCSP Subsystem,O=IPA.TEST', key=ocsp_key,
        extensions=[(crypto_x509.ExtendedKeyUsage(
            [crypto_x509.oid.ExtendedKeyUsageOID.OCSP_SIGNING]), False)])
    token.add_key(constants.OCSP_SIGNING_NICKNAME, ocsp_key, ocsp_der)
    try:
        yield env
    finally:
        env.pool.close()
        ldap_server.reset()


def replay(env, name, cert=web.DEFAULT):
    """Send the captured request of ``rest/<name>``; returns
    ``(response, exchange)``."""
    exchange = web.golden_exchange(name)
    request = exchange['request']
    path, _sep, query = request['path'].partition('?')
    headers = {'Host': GOLDEN_HOST}
    content_type = None
    for key, value in request['headers']:
        if key.lower() == 'accept':
            headers['Accept'] = value
        elif key.lower() == 'content-type':
            content_type = value
    if cert is web.DEFAULT:
        cert = None if 'anonymous' in name else env.agent_der
    body = web.golden_body(exchange, 'request')
    response = env.call(request['method'], path, query=query, body=body,
                        headers=headers, content_type=content_type,
                        scheme=request['scheme'], cert=cert,
                        request_uri=request['path'])
    return response, exchange


def check(response, exchange, normalize=None):
    """Status, Content-Type and body equal the capture."""
    golden = exchange['response']
    assert response.status == golden['status'], response
    if golden['status'] not in (204, 401):
        assert response.content_type == web.golden_content_type(exchange)
    encoding = golden.get('body_encoding')
    if encoding == 'json':
        body = response.json()
        expected = golden['body']
        if normalize is not None:
            body, expected = normalize(body), normalize(expected)
        assert body == expected
    elif golden['status'] == 204:
        assert response.body == b''
    elif golden['status'] != 401:
        assert response.body == web.golden_body(exchange)
    return response


def _without(*names):
    def normalize(value):
        if isinstance(value, dict):
            return {k: _without(*names)(v) for k, v in value.items()
                    if k not in names}
        if isinstance(value, list):
            return [_without(*names)(v) for v in value]
        return value
    return normalize


EXACT = [
    'info/01-pki-v2-info.json', 'info/02-pki-v2-info-anonymous.json',
    'info/03-pki-rest-info.json', 'info/04-pki-v1-info.json',
    'account/01-ca-v2-login.json', 'account/02-ca-v2-logout.json',
    'account/03-ca-rest-login.json', 'account/04-ca-rest-logout.json',
    'account/05-kra-v2-login.json', 'account/06-kra-v2-logout.json',
    'account/07-kra-rest-login.json', 'account/08-kra-rest-logout.json',
    'account/09-ca-v2-login-anonymous.json',
    'account/11-kra-v2-login-anonymous.json',
    'certs/01-get-decimal.json', 'certs/02-get-hex.json',
    'certs/03-get-revoked-keycompromise.json', 'certs/04-get-on-hold.json',
    'certs/06-get-hold-removed.json', 'certs/07-get-unknown.json',
    'certs/08-get-bad-id.json', 'certs/12-v1-get-unknown.json',
    'certs/25-agent-get.json', 'certs/26-agent-get-anonymous.json',
    'certs/27-agent-get-unknown.json', 'certs/30-revoke-unknown.json',
    'certs/33-unrevoke-unknown.json', 'certs/34-revoke-anonymous.json',
    'certrequests/01-enrollment-template.json',
    'certrequests/02-enrollment-template-unknown-profile.json',
    'certrequests/03-v1-enrollment-template.json',
    'certrequests/18-enrollment-template-caServerCert.json',
    'certrequests/23-status-approved.json',
    'certrequests/26-agent-review-unknown.json',
    'certrequests/27-status-decimal.json', 'certrequests/28-status-hex.json',
    'certrequests/29-status-unknown.json',
    'certrequests/30-status-bad-id.json', 'certrequests/31-v1-status.json',
    'revocation/02-get-after-revoke.json',
    'revocation/07-get-after-unrevoke.json',
    'revocation/10-get-after-bogus-reason.json',
    'revocation/13-get-after-remove-from-crl.json',
    'profiles/05-get-raw.json', 'profiles/06-get-raw-custom.json',
    'profiles/07-get-raw-unknown.json', 'profiles/08-get-json-unknown.json',
    'profiles/27-enable-unknown.json',
    'authorities/03-get-host-authority.json',
    'authorities/04-get-host-by-id.json', 'authorities/05-get-sub1.json',
    'authorities/07-get-deleted-sub2.json', 'authorities/08-get-bad-id.json',
    'authorities/09-cert-pem-sub1.json', 'authorities/10-cert-der-sub1.json',
    'authorities/11-chain-pem-sub1.json',
    'authorities/12-chain-der-sub1.json',
    'authorities/13-cert-pem-host.json', 'authorities/14-cert-der-host.json',
    'authorities/15-chain-pem-host.json',
    'authorities/16-chain-der-host.json',
    'authorities/18-cert-deleted-sub2.json',
    'authorities/33-get-after-delete.json',
    'authorities/34-delete-again.json', 'authorities/35-disable-host.json',
    'authorities/36-delete-host.json', 'authorities/39-v1-get.json',
    'authorities/40-v1-cert-pem.json', 'authorities/41-v1-chain-pem.json',
    'securitydomain/01-domaininfo-8443.json',
    'securitydomain/02-domaininfo-443.json',
    'securitydomain/03-v1-domaininfo.json',
    'kra/01-transport-v2.json', 'kra/02-transport-rest.json',
    'kra/03-transport-anonymous.json',
    'kra/04-keys-v2-vstd-active.json', 'kra/05-keys-rest-vstd-active.json',
    'kra/07-keys-v2-service-vault.json',
    'kra/08-keys-v2-unknown-client-id.json',
    'kra/10-keys-v2-anonymous.json', 'kra/19-retrieve-unknown-key.json',
    'kra/21-key-info-unknown.json', 'kra/25-key-set-unknown.json',
    'kra/28-keyrequest-info.json', 'kra/29-archive-anonymous.json',
    'legacy/01-getStatus-post-8080.json', 'legacy/02-getStatus-get-8080.json',
    'legacy/03-getStatus-xml-8080.json',
    'legacy/04-getStatus-json-accept-8080.json',
    'legacy/05-kra-getStatus-8080.json', 'legacy/06-getStatus-443.json',
    'legacy/07-getCertChain-8080.json',
    'legacy/08-getCertChain-xml-8080.json',
    'legacy/09-getCertChain-443.json',
    'legacy/10-getCertChain-admin-443.json',
    'legacy/14-updateCRL-anonymous-8443.json',
    'acme-admin/01-directory-https.json',
    'acme-admin/09-directory-after-enable.json',
]


@pytest.mark.parametrize('name', EXACT)
def test_replay_exact(golden_env, name):
    check(*replay(golden_env, name))


def test_replay_documented_deviations(golden_env):
    """D-CA-3: ``RequestNotAcceptable`` is not mapped by the 11.9 client
    and goes out as ``PKIException`` (status and message kept); raw
    profile text is ``application/octet-stream`` on v1 too (Dogtag's v1
    says ``application/json``)."""
    response, exchange = replay(golden_env,
                                'authorities/17-cert-json-accept-sub1.json')
    golden = exchange['response']['body']
    web.assert_error(response, 406, 'com.netscape.certsrv.base.PKIException',
                     golden['Message'])
    assert golden['ClassName'] == \
        'com.netscape.certsrv.base.RequestNotAcceptable'
    response, exchange = replay(golden_env, 'profiles/31-v1-get-raw.json')
    assert response.status == 200
    assert response.content_type == 'application/octet-stream'
    assert web.golden_content_type(exchange) == 'application/json'
    assert response.body == web.golden_body(exchange)


@pytest.mark.parametrize('name', [
    'certs/10-v1-get.json', 'certs/28-v1-agent-get.json',
    'revocation/15-v1-get-after-revoke.json',
])
def test_replay_v1_cert_data(golden_env, name):
    """v1 CertData without the (unused) ``PrettyPrint``."""
    response, exchange = replay(golden_env, name)
    check(response, exchange, normalize=_without('PrettyPrint'))
    assert 'PrettyPrint' not in response.json()


def test_replay_lwca_issued_chain(golden_env):
    """D-CA-24: the real issuer chain [leaf, sub1, host CA]."""
    response, exchange = replay(golden_env,
                                'certs/05-get-subca-issued.json')
    check(response, exchange, normalize=_without('PKCS7CertChain'))
    body = response.json()
    chain = pkcs7.parse_certs_only(base64.b64decode(body['PKCS7CertChain']))
    sub1 = golden_env.runtime.authorities.get(sup.SUB1_AID).certificate
    assert chain[1:] == [sub1, golden_env.keypair.der]
    golden_chain = pkcs7.parse_certs_only(base64.b64decode(
        exchange['response']['body']['PKCS7CertChain']))
    assert golden_chain[0] == chain[0]


@pytest.mark.parametrize('name', [
    'authorities/01-list.json', 'authorities/02-list-anonymous.json',
    'authorities/06-get-sub3-disabled.json', 'authorities/38-v1-list.json',
])
def test_replay_authorities(golden_env, name):
    """Only ``ready`` of sub3 differs (its key is not in the test token)."""
    response, exchange = replay(golden_env, name,
                                cert=golden_env.agent_der)

    def normalize(value):
        items = value if isinstance(value, list) else [value]
        result = {}
        for item in items:
            item = dict(item)
            if item['id'] == SUB3_AID:
                assert item.pop('ready') in (True, False)
            result[item['id']] = item
        return result
    check(response, exchange, normalize=normalize)
    if isinstance(response.json(), list):
        assert response.json()[0]['isHostAuthority'] is True


@pytest.mark.parametrize('name', [
    'profiles/01-list-default.json', 'profiles/02-list-start0-size100.json',
    'profiles/03-list-start20-size20.json', 'profiles/30-v1-list.json',
])
def test_replay_profile_listing(golden_env, name):
    response, exchange = replay(golden_env, name)
    golden = exchange['response']['body']
    assert response.status == 200
    body = response.json()
    assert set(body) == set(golden)
    ours = {e['profileId']: e for e in body['entries']}
    full = web.golden_exchange('profiles/02-list-start0-size100.json')[
        'response']['body']['entries'] + web.golden_exchange(
        'profiles/03-list-start20-size20.json')['response']['body'][
        'entries']
    theirs = {e['profileId']: e for e in full}
    if '/rest/' in exchange['request']['path']:
        theirs = {k: dict(v, profileURL=v['profileURL'].replace(
            '/ca/v2/', '/ca/v1/')) for k, v in theirs.items()}
    compared = 0
    for profile_id, entry in ours.items():
        if profile_id in theirs:
            assert entry == theirs[profile_id]
            compared += 1
    assert compared == len(ours) == len(golden['entries'])
    # every stored profile can be loaded by ng: the LDIF was captured
    # after the REST phase, when the time-zone probe had added tzProbe7d
    records, total = golden_env.runtime.profiles.list(size=1000)
    assert total == body['total'] == golden['total'] + 1
    assert 'tzProbe7d' in [r.profile_id for r in records]
    # Dogtag pages the profiles in LDAP load order, so each page lists
    # the same profiles as the oracle's (W2-1: the unmodified IPA
    # 4.13.4 certprofile-find shows only the default first page)
    assert [e['profileId'] for e in body['entries']] == \
        [e['profileId'] for e in golden['entries']]


def test_replay_profile_json(golden_env):
    response, exchange = replay(golden_env, 'profiles/04-get-json.json')
    golden = exchange['response']['body']
    assert response.status == 200
    body = response.json()
    for key in ('id', 'classId', 'name', 'description', 'enabled',
                'visible', 'enabledBy', 'authenticatorId', 'authzAcl',
                'renewal', 'inputs', 'outputs'):
        assert body[key] == golden[key], key
    assert set(body['policySets']) == set(golden['policySets'])


@pytest.mark.parametrize('name', ['certrequests/25-agent-review-'
                                  'completed.json',
                                  'certrequests/33-v1-agent-review.json'])
def test_replay_review(golden_env, name):
    response, exchange = replay(golden_env, name)
    golden = exchange['response']['body']
    assert response.status == 200
    body = response.json()
    assert list(body) == list(golden)
    for key, value in golden.items():
        if key != 'ProfilePolicySet':
            assert body[key] == value, key
    ours = body['ProfilePolicySet'][0]['policies']
    theirs = golden['ProfilePolicySet'][0]['policies']
    assert [p['id'] for p in ours] == [p['id'] for p in theirs]
    for mine, dogtag in zip(ours, theirs):
        assert mine['def']['name'] == dogtag['def']['name']
        assert mine['constraint']['classId'] == \
            dogtag['constraint']['classId']


def test_replay_key_listing_order_independent(golden_env):
    response, exchange = replay(golden_env,
                                'kra/06-keys-v2-vstd-inactive.json')
    golden = exchange['response']['body']
    body = response.json()
    assert body['total'] == golden['total']
    key = (lambda e: e['keyId'])
    assert sorted(body['entries'], key=key) == \
        sorted(golden['entries'], key=key)


def test_replay_vault_retrieval_of_dogtag_record(golden_env):
    """A record Dogtag archived is recovered by ng with the request the
    11.9 client sent (``GOLD/rest/kra/17``) and decrypts with the golden
    client session key."""
    exchange = web.golden_exchange('kra/17-retrieve-v2.json')
    attributes = {a['name']: a['value'] for a in
                  exchange['request']['body']['Attributes']['Attribute']}
    key_id = int(attributes['keyId'], 16)
    golden_env.runtime.repositories.kra_keys.set_status(key_id, 'active')
    for name in ('kra/17-retrieve-v2.json', 'kra/18-retrieve-rest.json'):
        response, golden = replay(golden_env, name)
        assert response.status == 200, response
        body = response.json()
        assert list(body) == list(golden['response']['body'])
        assert body['encryptAlgorithmOID'] == 'AES/CBC/PKCS5Padding/128'
        with open(os.path.join(web.GOLDEN_DIR, 'rest', 'kra',
                               'secrets-TEST-ONLY.json')) as f:
            secrets = json.load(f)
        session_key = bytes.fromhex(secrets['retrieve_v2']['session_key'])
        algo = kra_sup.client_algorithm(kra_sup.AES_OID, session_key)
        plaintext = kra_sup.cbc_decrypt(
            algo, base64.b64decode(body['nonceData']),
            base64.b64decode(body['wrappedPrivateData']))
        # the vault plugin archives {"data": <base64>}
        assert base64.b64decode(json.loads(plaintext)['data']) == \
            secrets['archive_v2']['plaintext'].encode()


def test_replay_crl(golden_env):
    """getCRL serves the stored MasterCRL of the oracle."""
    record = golden_env.runtime.crl.current()
    for name in ('legacy/16-getCRL-http.json', 'legacy/18-getCRL-https.json'):
        response, exchange = replay(golden_env, name)
        assert response.status == 200
        assert response.content_type == web.golden_content_type(exchange)
        assert response.body == record.crl_der
        crl = crypto_x509.load_der_x509_crl(response.body)
        assert crl.is_signature_valid(golden_env.keypair.public_key)
        assert dict(exchange['response']['headers'])[
            'Content-disposition'] == response.header('Content-Disposition')


OCSP_CASES = [
    'good-svc-web1', 'good-svc-web1-no-nonce', 'good-svc-web1-sha256-certid',
    'good-hold-removed', 'revoked-keycompromise', 'revoked-on-hold',
    'revoked-privwithdrawn', 'revoked-superseded', 'revoked-unspecified',
    'multi-good-revoked', 'unknown-serial', 'unknown-issuer',
    'subca-good', 'subca-revoked-cessation', 'lwca-signing-cert-sub1',
    'lwca-signing-cert-sub3-revoked', 'lwca-signing-cert-sub2-deleted',
]


@pytest.mark.parametrize('name', OCSP_CASES)
def test_replay_ocsp(golden_env, name):
    """Same certificate statuses as the oracle for its own requests."""
    directory = os.path.join(web.GOLDEN_DIR, 'ocsp')
    with open(os.path.join(directory, name + '.req.der'), 'rb') as f:
        request = f.read()
    with open(os.path.join(directory, name + '.resp.der'), 'rb') as f:
        golden = crypto_ocsp.load_der_ocsp_response(f.read())
    response = golden_env.call('POST', '/ca/ocsp', body=request, cert=None,
                               scheme='http',
                               content_type='application/ocsp-request')
    assert response.status == 200
    ours = crypto_ocsp.load_der_ocsp_response(response.body)
    assert ours.response_status == golden.response_status
    if golden.response_status != crypto_ocsp.OCSPResponseStatus.SUCCESSFUL:
        return
    mine = sorted(ours.responses, key=lambda r: r.serial_number)
    theirs = sorted(golden.responses, key=lambda r: r.serial_number)
    assert [(r.serial_number, r.certificate_status) for r in mine] == \
        [(r.serial_number, r.certificate_status) for r in theirs]
    for a, b in zip(mine, theirs):
        if b.certificate_status == crypto_ocsp.OCSPCertStatus.REVOKED:
            assert a.revocation_time_utc == b.revocation_time_utc
        assert a.issuer_key_hash == b.issuer_key_hash
    assert ours.responder_key_hash is not None
    golden_nonce = [e for e in golden.extensions
                    if isinstance(e.value, crypto_x509.OCSPNonce)]
    our_nonce = [e for e in ours.extensions
                 if isinstance(e.value, crypto_x509.OCSPNonce)]
    assert [e.value.nonce for e in our_nonce] == \
        [e.value.nonce for e in golden_nonce]


def test_replay_ocsp_get(golden_env):
    directory = os.path.join(web.GOLDEN_DIR, 'ocsp')
    with open(os.path.join(directory, 'get-good-svc-web1.request')) as f:
        line = f.read().strip()
    method, url = line.split()[:2]
    assert method == 'GET'
    uri = '/' + url.split('/', 3)[3]
    assert '/' in uri[len('/ca/ocsp/'):]
    merged = uri.replace('//', '/')
    response = golden_env.call('GET', merged, scheme='http', cert=None,
                               request_uri=uri)
    ours = crypto_ocsp.load_der_ocsp_response(response.body)
    assert ours.response_status == crypto_ocsp.OCSPResponseStatus.SUCCESSFUL
    assert ours.certificate_status == crypto_ocsp.OCSPCertStatus.GOOD
