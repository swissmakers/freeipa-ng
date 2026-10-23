#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Legacy servlets through the WSGI application (design 9.6, rows 46-53).

getStatus and getCertChain are compared with the oracle's JSON
(``GOLD/rest/legacy``), updateCRL with its single-line XML, getCRL and
``/ipa/crl/MasterCRL.bin`` serve the generated CRL over HTTP and HTTPS,
OCSP is answered for POST and GET (raw ``REQUEST_URI``, so base64 with
``//`` survives httpd's slash merging) on port 80 and 443.
"""

import base64
import logging
import os

import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp as crypto_ocsp

from ipaserver.ca import constants
from ipaserver.ca.x509 import ocsp as x509_ocsp

from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca import test_web_support as web
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory, make_leaf_certificate)
from ipatests.test_ipaserver.test_ca.test_x509_ocsp import HOSTILE_REQUESTS

pytestmark = pytest.mark.ldapserver


@pytest.fixture
def env(ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair):
    config = sup.make_config(ipaca_config_factory)
    return web.make_web_env(ldap_server, ipaca_conn, config, ca_keypair)


@pytest.mark.parametrize('method,path,query,golden,scheme', [
    ('POST', '/ca/admin/ca/getStatus', '',
     'legacy/01-getStatus-post-8080.json', 'http'),
    ('GET', '/ca/admin/ca/getStatus', '',
     'legacy/02-getStatus-get-8080.json', 'http'),
    ('GET', '/ca/admin/ca/getStatus', 'xml=true',
     'legacy/03-getStatus-xml-8080.json', 'http'),
    ('GET', '/kra/admin/kra/getStatus', '',
     'legacy/05-kra-getStatus-8080.json', 'http'),
    ('GET', '/ca/admin/ca/getStatus', '', 'legacy/06-getStatus-443.json',
     'https'),
])
def test_get_status(env, method, path, query, golden, scheme):
    exchange = web.golden_exchange(golden)
    headers = {k: v for k, v in exchange['request']['headers']
               if k.lower() == 'accept'}
    response = env.call(method, path, query=query, scheme=scheme, cert=None,
                        headers=headers,
                        content_type='application/x-www-form-urlencoded'
                        if method == 'POST' else None)
    assert response.status == 200
    assert response.content_type == 'application/json'
    assert response.json() == exchange['response']['body']


def test_get_status_starting(env, monkeypatch):
    monkeypatch.setattr(env.runtime.ca, 'is_ready', lambda: False)
    body = env.call('GET', '/ca/admin/ca/getStatus', cert=None).json()
    assert body['Response']['Status'] == 'starting'


@pytest.mark.parametrize('path,query,scheme,golden', [
    ('/ca/ee/ca/getCertChain', '', 'http', 'legacy/07-getCertChain-8080.json'),
    ('/ca/ee/ca/getCertChain', 'xml=true', 'http',
     'legacy/08-getCertChain-xml-8080.json'),
    ('/ca/ee/ca/getCertChain', '', 'https', 'legacy/09-getCertChain-443.json'),
    ('/ca/admin/ca/getCertChain', '', 'https',
     'legacy/10-getCertChain-admin-443.json'),
])
def test_get_cert_chain(env, path, query, scheme, golden):
    from ipaserver.ca.asn1 import pkcs7
    response = env.call('GET', path, query=query, scheme=scheme, cert=None)
    golden = web.golden_exchange(golden)['response']['body']
    assert response.status == 200
    body = response.json()
    assert web.shape(body) == web.shape(golden)
    assert body['Response']['Status'] == '0'
    der = base64.b64decode(body['Response']['ChainBase64'])
    assert pkcs7.parse_certs_only(der) == [env.keypair.der]
    # the ng client parses it like ipapython/dogtag.py
    client = env.client(client_cert=False)
    assert client.get_cert_chain() == [env.keypair.der]


def test_crl_lifecycle(env):
    # no CRL yet
    response = env.call('GET', '/ca/ee/ca/getCRL', scheme='http', cert=None,
                        query='op=getCRL&crlIssuingPoint=MasterCRL')
    assert response.status == 503 and response.content_type == 'text/plain'
    # updateCRL on the CRL generation master (form body, XML reply)
    exchange = web.golden_exchange('legacy/11-updateCRL-8443.json')
    response = env.call('POST', '/ca/agent/ca/updateCRL',
                        body=web.golden_body(exchange, 'request'),
                        content_type='application/x-www-form-urlencoded')
    assert response.status == 200
    assert response.content_type == 'application/xml'
    text = response.text
    assert text.startswith('<?xml version="1.0" encoding="UTF-8" '
                           'standalone="no"?><xml><header><crlIssuingPoint>'
                           'MasterCRL</crlIssuingPoint><crlUpdate>Success'
                           '</crlUpdate><crlPublished>Success</crlPublished>'
                           '<time>')
    assert text.endswith('</time></header><fixed/><records/></xml>')
    for scheme in ('http', 'https'):
        response = env.call('GET', '/ca/ee/ca/getCRL', scheme=scheme,
                            cert=None,
                            query='op=getCRL&crlIssuingPoint=MasterCRL')
        assert response.status == 200
        assert response.content_type == 'application/octet-stream'
        assert response.header('Content-Disposition') == \
            'attachment; filename=MasterCRL.crl'
        crl = crypto_x509.load_der_x509_crl(response.body)
        assert crl.is_signature_valid(env.keypair.public_key)
        assert crl.issuer == env.keypair.certificate.subject
    response = env.call('GET', '/ipa/crl/MasterCRL.bin', scheme='http',
                        cert=None)
    assert response.status == 200
    assert crypto_x509.load_der_x509_crl(response.body).issuer == \
        env.keypair.certificate.subject
    # Dogtag answers HTML for these; ng plain text
    response = env.call('GET', '/ca/ee/ca/getCRL', cert=None,
                        query='op=displayCRL&crlIssuingPoint=MasterCRL'
                        '&crlDisplayType=cachedCRL')
    assert response.status == 400 and response.content_type == 'text/plain'
    response = env.call('GET', '/ca/ee/ca/getCRL', cert=None,
                        query='op=getCRL&crlIssuingPoint=NoSuch')
    assert response.status == 404
    # asynchronous update (golden 12) and the ng client parser
    exchange = web.golden_exchange('legacy/12-updateCRL-nowait-8443.json')
    response = env.call('POST', '/ca/agent/ca/updateCRL',
                        body=web.golden_body(exchange, 'request'),
                        content_type='application/x-www-form-urlencoded')
    assert response.text == exchange['response']['body']
    assert os.path.exists(os.path.join(env.runtime.config.paths.run_dir,
                                       'crl.update'))
    client = env.client()
    result = client.update_crl(wait=True)
    assert result['crlUpdate'] == 'Success'
    assert result['crlPublished'] == 'Success'
    # unknown issuing points select MasterCRL (golden 13)
    exchange = web.golden_exchange('legacy/13-updateCRL-bad-ip-8443.json')
    response = env.call('POST', '/ca/agent/ca/updateCRL',
                        body=web.golden_body(exchange, 'request'),
                        content_type='application/x-www-form-urlencoded')
    assert '<crlIssuingPoint>MasterCRL</crlIssuingPoint>' in response.text


def test_update_crl_denied(env):
    exchange = web.golden_exchange('legacy/14-updateCRL-anonymous-8443.json')
    response = env.call('POST', '/ca/agent/ca/updateCRL', cert=None,
                        body=web.golden_body(exchange, 'request'),
                        content_type='application/x-www-form-urlencoded')
    assert response.status == 200
    assert response.text == exchange['response']['body']
    # mapped agent without Certificate Manager Agents
    cert_der = env.add_agent_certificate(subject='CN=agent8,O=IPA.TEST',
                                         key=web.rsa_key(9))
    users = env.runtime.repositories.users
    user = users.add_user('agent8', constants.USER_TYPE_AGENT,
                          cert_der=cert_der)
    users.add_member(constants.GROUP_REGISTRATION_MANAGER_AGENTS, user.dn)
    response = env.call('POST', '/ca/agent/ca/updateCRL', cert=cert_der,
                        body=web.golden_body(exchange, 'request'),
                        content_type='application/x-www-form-urlencoded')
    assert response.status == 200
    assert '<unexpectedError>Authorization Error</unexpectedError>' in \
        response.text
    response = env.call('POST', '/ca/agent/ca/updateCRL', scheme='http',
                        body=b'crlIssuingPoint=MasterCRL')
    assert response.status == 403


def test_update_crl_not_master(ldap_server, ipaca_conn, ipaca_config_factory,
                               ca_keypair):
    config = sup.make_config(ipaca_config_factory)
    env = web.make_web_env(ldap_server, ipaca_conn, config, ca_keypair,
                           crl_master=False)
    response = env.call('POST', '/ca/agent/ca/updateCRL',
                        body=b'crlIssuingPoint=MasterCRL&waitForUpdate=true'
                        b'&xml=true',
                        content_type='application/x-www-form-urlencoded')
    assert response.text == ('<?xml version="1.0" encoding="UTF-8" '
                             'standalone="no"?><xml><header>'
                             '<crlIssuingPoint>MasterCRL</crlIssuingPoint>'
                             '<crlUpdate>Disabled</crlUpdate></header>'
                             '<fixed/><records/></xml>')


# ---------------------------------------------------------------------------
# OCSP
# ---------------------------------------------------------------------------

def _issue(env, make_csr):
    csr_der, _key = make_csr('CN=web1.ipa.test,O=IPA.TEST',
                             dns_names=('web1.ipa.test',))
    results = env.runtime.ca.enroll(
        'caIPAserviceCert', {'cert_request_type': 'pkcs10',
                             'cert_request': sup.csr_pem(csr_der)},
        sup.agent_token(env.agent_der))
    return results[0].certificate.x509


def _ocsp_request(cert, issuer, nonce=None):
    builder = crypto_ocsp.OCSPRequestBuilder().add_certificate(
        cert, issuer, hashes.SHA1())
    if nonce is not None:
        builder = builder.add_extension(crypto_x509.OCSPNonce(nonce),
                                        critical=False)
    return builder.build().public_bytes(serialization.Encoding.DER)


def _parse(response):
    assert response.status == 200, response
    assert response.content_type == 'application/ocsp-response'
    return crypto_ocsp.load_der_ocsp_response(response.body)


@pytest.mark.parametrize('scheme', ['http', 'https'])
def test_ocsp_post(env, make_csr, scheme):
    cert = _issue(env, make_csr)
    issuer = env.keypair.certificate
    request = _ocsp_request(cert, issuer, nonce=os.urandom(16))
    response = env.call('POST', '/ca/ocsp', body=request, scheme=scheme,
                        cert=None, content_type='application/ocsp-request')
    answer = _parse(response)
    assert answer.response_status == \
        crypto_ocsp.OCSPResponseStatus.SUCCESSFUL
    assert answer.certificate_status == crypto_ocsp.OCSPCertStatus.GOOD
    assert answer.serial_number == cert.serial_number
    assert response.header('Cache-Control') is None
    env.runtime.ca.revoke_certificate(cert.serial_number, 'Key_Compromise',
                                      'ipara')
    answer = _parse(env.call('POST', '/ca/ocsp', body=request, cert=None,
                             scheme=scheme))
    assert answer.certificate_status == crypto_ocsp.OCSPCertStatus.REVOKED


def test_ocsp_get_raw_uri(env, make_csr):
    """The GET payload comes from the raw ``REQUEST_URI``: httpd merges
    ``//`` in ``PATH_INFO`` and base64 contains ``/`` (design 9.6.5)."""
    cert = _issue(env, make_csr)
    issuer = env.keypair.certificate
    for _attempt in range(20000):
        request = _ocsp_request(cert, issuer, nonce=os.urandom(16))
        text = base64.b64encode(request).decode('ascii')
        if '//' in text:
            break
    else:
        pytest.fail("no request with '//' in its base64 form")
    merged = '/ca/ocsp/' + text.replace('//', '/')
    response = env.call('GET', merged, scheme='http', cert=None,
                        request_uri='/ca/ocsp/' + text)
    answer = _parse(response)
    assert answer.response_status == \
        crypto_ocsp.OCSPResponseStatus.SUCCESSFUL
    assert answer.certificate_status == crypto_ocsp.OCSPCertStatus.GOOD
    # percent-encoded once (curl --data-urlencode style)
    quoted = text.replace('+', '%2B').replace('=', '%3D')
    response = env.call('GET', '/ca/ocsp/' + text.replace('//', '/'),
                        scheme='https', cert=None,
                        request_uri='/ca/ocsp/' + quoted)
    assert _parse(response).certificate_status == \
        crypto_ocsp.OCSPCertStatus.GOOD


def test_ocsp_malformed(env):
    for body in (b'', b'garbage', os.urandom(100)):
        response = env.call('POST', '/ca/ocsp', body=body, cert=None,
                            scheme='http')
        assert _parse(response).response_status == \
            crypto_ocsp.OCSPResponseStatus.MALFORMED_REQUEST
    response = env.call('POST', '/ca/ocsp', body=b'0' * 5001, cert=None,
                        scheme='http')
    assert _parse(response).response_status == \
        crypto_ocsp.OCSPResponseStatus.MALFORMED_REQUEST
    response = env.call('GET', '/ca/ocsp/' + 'A' * 7000, cert=None,
                        scheme='http')
    assert _parse(response).response_status == \
        crypto_ocsp.OCSPResponseStatus.MALFORMED_REQUEST


@pytest.mark.parametrize('name', sorted(HOSTILE_REQUESTS))
def test_ocsp_hostile_requests(env, caplog, name):
    """Unauthenticated hostile BER on port 80 (POST and GET) gets
    malformedRequest with no warning, error or traceback in the log;
    it used to get internalError plus a traceback 37 to 87 times its own
    size (SEC2-2)."""
    request = HOSTILE_REQUESTS[name]
    text = base64.b64encode(request).decode('ascii')
    caplog.set_level(logging.DEBUG)
    responses = [
        env.call('POST', '/ca/ocsp', body=request, cert=None, scheme='http',
                 content_type='application/ocsp-request'),
        env.call('GET', '/ca/ocsp/' + text.replace('//', '/'), cert=None,
                 scheme='http', request_uri='/ca/ocsp/' + text),
    ]
    for response in responses:
        assert _parse(response).response_status == \
            crypto_ocsp.OCSPResponseStatus.MALFORMED_REQUEST
        assert response.body == x509_ocsp.build_error_response(
            x509_ocsp.RESPONSE_MALFORMED_REQUEST)
    loud = [(r.levelname, r.getMessage()) for r in caplog.records
            if r.levelno >= logging.WARNING or r.exc_info]
    assert loud == []


def test_ocsp_out_of_range_serial(env, caplog):
    """A negative CertID serial is answered ``unknown`` like Dogtag does,
    not internalError (SEC2-2)."""
    caplog.set_level(logging.DEBUG)
    cert_id = x509_ocsp.make_cert_id(env.keypair.der, -1)
    response = env.call('POST', '/ca/ocsp',
                        body=x509_ocsp.build_request([cert_id]), cert=None,
                        scheme='http', content_type='application/ocsp-request')
    answer = _parse(response)
    assert answer.response_status == \
        crypto_ocsp.OCSPResponseStatus.SUCCESSFUL
    assert answer.certificate_status == crypto_ocsp.OCSPCertStatus.UNKNOWN
    assert cert_id in answer.tbs_response_bytes
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_ocsp_golden_requests(env):
    """The oracle's OCSP requests are answered (unknown: other CA keys)."""
    path = os.path.join(web.GOLDEN_DIR, 'ocsp', 'good-svc-web1.req.der')
    with open(path, 'rb') as f:
        request = f.read()
    answer = _parse(env.call('POST', '/ca/ocsp', body=request, cert=None,
                             scheme='http'))
    assert answer.response_status == \
        crypto_ocsp.OCSPResponseStatus.SUCCESSFUL
    assert answer.certificate_status == crypto_ocsp.OCSPCertStatus.UNKNOWN


@pytest.mark.parametrize('method,path', [
    ('GET', '/ca/admin/ca/getConfigEntries'),
    ('POST', '/ca/admin/ca/updateNumberRange'),
    ('POST', '/ca/ee/ca/updateNumberRange'),
    ('GET', '/kra/admin/kra/getConfigEntries'),
    ('POST', '/ca/agent/ca/doRevoke'),
    ('GET', '/kra/agent/kra/connector'),
])
def test_clone_servlets(env, method, path):
    response = env.call(method, path, cert=None)
    assert response.status == 501
    assert response.content_type == 'application/xml'
    assert response.text == (
        '<XMLResponse><Status>1</Status><Error>The freeipa-ng CA does not '
        'implement this Dogtag servlet</Error></XMLResponse>')


def test_unauthenticated_enrollment_not_served(env):
    for path in ('/ca/ee/ca/profileSubmit',
                 '/ca/eeca/ca/profileSubmitSSLClient'):
        response = env.call('POST', path, cert=None,
                            body=b'profileId=caIPAserviceCert')
        assert response.status == 404
