#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Unit tests of the web building blocks (no LDAP, no token).

Routing table (design 9.3), request parsing and bounds (10.8), response
helpers (9.1, 9.2) and the Dogtag JSON serializers, the latter compared
byte for byte with the oracle's REST captures (``GOLD/rest``).
"""

import base64
import datetime
import io
import json
import zoneinfo

import pytest

from cryptography import x509 as crypto_x509

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.asn1 import pkcs7
from ipaserver.ca.storage.securitydomain import SecurityDomainHost
from ipaserver.ca.web import app as app_mod
from ipaserver.ca.web import ca_rest, kra_rest, legacy, acme_routes
from ipaserver.ca.web import response as resp
from ipaserver.ca.web import routing
from ipaserver.ca.web import serializers as ser
from ipaserver.ca.web.request import Request, log_text, split_host

from ipatests.test_ipaserver.test_ca import conftest
from ipatests.test_ipaserver.test_ca import test_web_support as web

UTC = datetime.timezone.utc


@pytest.fixture(scope='module')
def router():
    return routing.Router(routing.build_routes(None))


# ---------------------------------------------------------------------------
# routing
# ---------------------------------------------------------------------------

#: (method, path, handler, auth, params subset) for every row of 9.3
TABLE = [
    ('GET', '/pki/v2/info', ca_rest.handle_info, 'none', {'api': 'v2'}),
    ('GET', '/pki/rest/info', ca_rest.handle_info, 'none', {'api': 'rest'}),
    ('GET', '/pki/v1/info', ca_rest.handle_info, 'none', {'api': 'rest'}),
    ('GET', '/ca/v2/account/login', ca_rest.handle_account_login, 'agent',
     {'subsystem': 'ca'}),
    ('GET', '/kra/rest/account/login', ca_rest.handle_account_login, 'drm',
     {'subsystem': 'kra', 'api': 'rest'}),
    ('GET', '/kra/v2/account/logout', ca_rest.handle_account_logout, 'none',
     {}),
    ('GET', '/ca/v2/certs/0x1f', ca_rest.handle_get_cert, 'agent',
     {'id': '0x1f'}),
    ('POST', '/ca/v2/certs/search', ca_rest.handle_search_certs, 'agent',
     {}),
    ('GET', '/ca/rest/agent/certs/31', ca_rest.handle_get_cert, 'cma',
     {'id': '31', 'api': 'rest'}),
    ('POST', '/ca/v2/agent/certs/31/revoke', ca_rest.handle_revoke_cert,
     'cma', {'id': '31'}),
    ('POST', '/ca/v2/agent/certs/31/revoke-ca', ca_rest.handle_revoke_cert,
     'cma', {'revoke_ca': True}),
    ('POST', '/ca/v1/agent/certs/31/unrevoke', ca_rest.handle_unrevoke_cert,
     'cma', {'api': 'rest'}),
    ('GET', '/ca/v2/certrequests/profiles/caIPAserviceCert',
     ca_rest.handle_enrollment_template, 'agent',
     {'profile_id': 'caIPAserviceCert'}),
    ('POST', '/ca/v2/certrequests', ca_rest.handle_enroll, 'agent', {}),
    ('GET', '/ca/v2/certrequests/0x1', ca_rest.handle_get_request, 'agent',
     {'id': '0x1'}),
    ('GET', '/ca/v2/agent/certrequests', ca_rest.handle_list_requests,
     'cma', {}),
    ('GET', '/ca/v2/agent/certrequests/7', ca_rest.handle_review_request,
     'cma', {'id': '7'}),
    ('POST', '/ca/v2/agent/certrequests/7/approve',
     ca_rest.handle_request_action, 'cma', {'action': 'approve'}),
    ('GET', '/ca/v2/profiles', ca_rest.handle_list_profiles, 'agent', {}),
    ('POST', '/ca/v2/profiles', ca_rest.handle_profile_unsupported_format,
     'cma', {}),
    ('GET', '/ca/v2/profiles/caIPAserviceCert', ca_rest.handle_get_profile,
     'agent', {'profile_id': 'caIPAserviceCert'}),
    ('GET', '/ca/v2/profiles/raw', ca_rest.handle_get_profile, 'agent',
     {'profile_id': 'raw'}),
    ('POST', '/ca/v2/profiles/raw', ca_rest.handle_create_profile_raw,
     'cma', {}),
    ('GET', '/ca/v2/profiles/x/raw', ca_rest.handle_get_profile_raw, 'cma',
     {'profile_id': 'x'}),
    ('PUT', '/ca/v2/profiles/x/raw', ca_rest.handle_update_profile_raw,
     'cma', {}),
    ('POST', '/ca/v2/profiles/x', ca_rest.handle_profile_action, 'cma', {}),
    ('PUT', '/ca/v2/profiles/x', ca_rest.handle_profile_unsupported_format,
     'cma', {}),
    ('DELETE', '/ca/v2/profiles/x', ca_rest.handle_delete_profile, 'cma',
     {}),
    # authority reads are anonymous as on Dogtag 11.9 (T7-R2-F1)
    ('GET', '/ca/v2/authorities', ca_rest.handle_list_authorities, 'none',
     {}),
    ('POST', '/ca/v2/authorities', ca_rest.handle_create_authority, 'cma',
     {}),
    ('GET', '/ca/v2/authorities/host-authority',
     ca_rest.handle_get_authority, 'none', {'aid': 'host-authority'}),
    ('PUT', '/ca/v2/authorities/a', ca_rest.handle_modify_authority, 'cma',
     {}),
    ('DELETE', '/ca/v2/authorities/a', ca_rest.handle_delete_authority,
     'cma', {}),
    ('GET', '/ca/v2/authorities/a/cert', ca_rest.handle_authority_cert,
     'none', {}),
    ('GET', '/ca/v2/authorities/a/chain', ca_rest.handle_authority_chain,
     'none', {}),
    ('POST', '/ca/v2/authorities/a/enable', ca_rest.handle_authority_enable,
     'cma', {'enabled': True}),
    ('POST', '/ca/v2/authorities/a/disable',
     ca_rest.handle_authority_enable, 'cma', {'enabled': False}),
    ('POST', '/ca/v2/authorities/a/renew', ca_rest.handle_authority_renew,
     'cma', {}),
    ('GET', '/ca/v2/securityDomain/domainInfo', ca_rest.handle_domain_info,
     'none', {}),
    ('GET', '/ca/v2/securityDomain/hosts',
     ca_rest.handle_security_domain_hosts, 'agent', {}),
    ('DELETE', '/ca/v2/securityDomain/hosts/KRA web9.ipa.test 443',
     ca_rest.handle_remove_security_domain_host, 'sda',
     {'host_id': 'KRA web9.ipa.test 443'}),
    ('GET', '/ca/v2/securityDomain/installToken',
     ca_rest.handle_clone_protocol, 'none', {}),
    ('PUT', '/ca/rest/securityDomain/hosts', ca_rest.handle_clone_protocol,
     'none', {}),
    ('GET', '/kra/v2/config/cert/transport', kra_rest.handle_transport_cert,
     'none', {}),
    ('GET', '/kra/rest/agent/keys', kra_rest.handle_list_keys, 'drm',
     {'api': 'rest'}),
    ('GET', '/kra/rest/agent/keys/0x1', kra_rest.handle_get_key, 'drm',
     {'key_id': '0x1'}),
    ('GET', '/kra/rest/agent/keys/active/ipa:/users/admin/v',
     kra_rest.handle_get_key, 'drm',
     {'client_key_id': 'ipa:/users/admin/v'}),
    ('POST', '/kra/v2/agent/keys/0x1', kra_rest.handle_modify_key_status,
     'drm', {}),
    ('POST', '/kra/rest/agent/keys/retrieve', kra_rest.handle_retrieve_key,
     'drm', {}),
    ('POST', '/kra/rest/agent/keyrequests', kra_rest.handle_key_request,
     'drm', {}),
    ('GET', '/kra/v2/agent/keyrequests', kra_rest.handle_list_key_requests,
     'drm', {}),
    ('GET', '/kra/v2/agent/keyrequests/0x1',
     kra_rest.handle_list_key_requests, 'drm', {'request_id': '0x1'}),
    ('POST', '/kra/v2/agent/keyrequests/0x1/approve',
     kra_rest.handle_key_request_action, 'drm', {'action': 'approve'}),
    ('POST', '/ca/admin/ca/getStatus', legacy.handle_get_status, 'none',
     {'subsystem': 'ca'}),
    ('GET', '/kra/admin/kra/getStatus', legacy.handle_get_status, 'none',
     {'subsystem': 'kra'}),
    ('GET', '/ca/ee/ca/getCertChain', legacy.handle_get_cert_chain, 'none',
     {}),
    ('POST', '/ca/admin/ca/getCertChain', legacy.handle_get_cert_chain,
     'none', {}),
    ('GET', '/ca/ee/ca/getCRL', legacy.handle_get_crl, 'none', {}),
    ('GET', '/ipa/crl/MasterCRL.bin', legacy.handle_get_crl, 'none',
     {'file': True}),
    ('POST', '/ca/agent/ca/updateCRL', legacy.handle_update_crl, 'cma', {}),
    ('GET', '/ca/ocsp/MEIwQDA+MDwwOjAJBgUrDgMCGgUABBT/abc==',
     legacy.handle_ocsp_get, 'none',
     {'request': 'MEIwQDA+MDwwOjAJBgUrDgMCGgUABBT/abc=='}),
    ('POST', '/ca/ocsp', legacy.handle_ocsp_post, 'none', {}),
    ('GET', '/ca/admin/ca/getConfigEntries', legacy.handle_not_implemented,
     'none', {}),
    ('POST', '/ca/ee/ca/checkRequest', legacy.handle_not_implemented,
     'none', {}),
    ('GET', '/kra/agent/kra/connector', legacy.handle_not_implemented,
     'none', {}),
    ('GET', '/acme/directory', acme_routes.handle_directory, 'none', {}),
    ('POST', '/acme/directory', acme_routes.handle_directory, 'none', {}),
    ('HEAD', '/acme/new-nonce', acme_routes.handle_new_nonce, 'none', {}),
    ('GET', '/acme/new-nonce', acme_routes.handle_new_nonce, 'none', {}),
    ('POST', '/acme/new-nonce', acme_routes.handle_new_nonce, 'none', {}),
    ('POST', '/acme/new-account', acme_routes.handle_jws_post, 'none',
     {'operation': 'new_account'}),
    ('POST', '/acme/acct/abc/orders', acme_routes.handle_jws_post, 'none',
     {'operation': 'account_orders', 'object_id': 'abc'}),
    ('POST', '/acme/order/o1/finalize', acme_routes.handle_jws_post, 'none',
     {'operation': 'finalize_order', 'object_id': 'o1'}),
    ('POST', '/acme/enable', acme_routes.handle_admin, 'acme-admin',
     {'operation': 'enable'}),
    ('GET', '/acme/login', acme_routes.handle_admin, 'acme-admin',
     {'operation': 'login'}),
    ('POST', '/acme/logout', acme_routes.handle_admin, 'acme-admin',
     {'operation': 'logout'}),
]


@pytest.mark.parametrize('method,path,handler,auth,expected', TABLE,
                         ids=['%s %s' % (m, p) for m, p, *_r in TABLE])
def test_route_table(router, method, path, handler, auth, expected):
    route, params = router.match(method, path)
    assert route.handler is handler
    assert route.auth == auth
    for key, value in expected.items():
        assert params[key] == value, params


@pytest.mark.parametrize('segment', ['v2', 'rest', 'v1'])
def test_authority_reads_anonymous(router, segment):
    """T7-R2-F1: Dogtag 11.9 serves the authority reads (metadata,
    certificate, chain) to anonymous EE clients; they are public data, so
    ng does too, in every API flavour.  The ACME side effects of
    ``AUTH_NONE`` (``FLAG_ACME``) do not apply and the routes stay
    TLS-only like the rest of the REST API; every write stays CMA."""
    base = '/ca/%s/authorities' % segment
    for path in (base, base + '/host-authority', base + '/a/cert',
                 base + '/a/chain'):
        route, _params = router.match('GET', path)
        assert route.auth == routing.AUTH_NONE, path
        assert route.flags == frozenset(), path
        assert route.tls_only, path
    for method, path in (('POST', base), ('PUT', base + '/a'),
                         ('DELETE', base + '/a'),
                         ('POST', base + '/a/enable'),
                         ('POST', base + '/a/disable'),
                         ('POST', base + '/a/renew')):
        assert router.match(method, path)[0].auth == routing.AUTH_CMA, \
            (method, path)


@pytest.mark.parametrize('path', [
    '/ca/ee/ca/profileSubmit', '/ca/eeca/ca/profileSubmitSSLClient',
    '/ca/v2/certs', '/ca/v2/certs/', '/ca/v3/certs/1', '/nothing', '/',
    '/ca/v2/agent/certs/1/revoke/x',
    '/kra/v2/agent/keys/active/', '/ca/ocsp/',
])
def test_route_not_found(router, path):
    with pytest.raises(routing.NotFound):
        router.match('GET', path)
    with pytest.raises((routing.NotFound, routing.MethodNotAllowed)):
        router.match('POST', path)


def test_route_method_not_allowed(router):
    with pytest.raises(routing.MethodNotAllowed) as e:
        router.match('DELETE', '/ca/v2/certs/1')
    assert e.value.allowed == {'GET', 'HEAD'}
    with pytest.raises(routing.MethodNotAllowed) as e:
        router.match('GET', '/acme/logout')
    assert e.value.allowed == {'POST'}
    with pytest.raises(routing.MethodNotAllowed) as e:
        router.match('PATCH', '/ca/v2/profiles/raw')
    assert e.value.allowed == {'GET', 'HEAD', 'POST', 'DELETE', 'PUT'}
    assert e.value.flags == frozenset()
    route, _params = router.match('HEAD', '/ca/v2/certs/1')
    assert route.method == 'GET'


def test_route_method_not_allowed_acme(router):
    """The 405 of an ACME protocol resource carries ``FLAG_ACME`` (the
    application answers a problem document, RFC 8555 6.3); the
    administration resources keep the plain 405."""
    for method, path, allowed in (
            ('GET', '/acme/cert/abc', {'POST'}),
            ('GET', '/acme/order/abc', {'POST'}),
            ('GET', '/acme/new-account', {'POST'}),
            ('PUT', '/acme/directory', {'GET', 'HEAD', 'POST'}),
            ('DELETE', '/acme/new-nonce', {'GET', 'HEAD', 'POST'})):
        with pytest.raises(routing.MethodNotAllowed) as e:
            router.match(method, path)
        assert e.value.allowed == allowed
        assert routing.FLAG_ACME in e.value.flags
    for path in ('/acme/logout', '/acme/enable'):
        with pytest.raises(routing.MethodNotAllowed) as e:
            router.match('GET', path)
        assert routing.FLAG_ACME not in e.value.flags


@pytest.mark.parametrize('api', ['v2', 'rest'])
def test_path_id(api):
    """Malformed path ids: 400 on v2, RESTEasy's 404 on v1."""
    assert ca_rest.path_id({'id': '0x1f', 'api': api}) == 31
    assert ca_rest.path_id({'key_id': '31', 'api': api}, 'key_id') == 31
    if api == 'rest':
        with pytest.raises(routing.ParamNotFound) as e:
            ca_rest.path_id({'id': 'xyz', 'api': api})
        assert e.value.name == 'id'
        with pytest.raises(routing.ParamNotFound):
            ca_rest.path_id({'id': '0X1g', 'api': api},
                            invalid=ca_rest.MSG_INVALID_REQUEST_ID)
        return
    with pytest.raises(errors.BadRequestException) as e:
        ca_rest.path_id({'id': 'xyz', 'api': api})
    assert e.value.message == 'Id not valid: xyz'
    with pytest.raises(errors.BadRequestException) as e:
        ca_rest.path_id({'id': '0X1g', 'api': api},
                        invalid=ca_rest.MSG_INVALID_REQUEST_ID)
    assert e.value.message == 'Invalid request ID: 0X1g'


def test_route_flags_and_limits(router):
    route, _p = router.match('POST', '/ca/v2/certrequests')
    assert routing.FLAG_JSON_AUTH_ERROR in route.flags
    route, _p = router.match('POST', '/ca/agent/ca/updateCRL')
    assert routing.FLAG_XML_AUTH_ERROR in route.flags
    assert route.tls_only
    route, _p = router.match('GET', '/ca/admin/ca/getStatus')
    assert routing.FLAG_STATUS in route.flags and not route.tls_only
    for method, path in (('GET', '/ca/ocsp/AAAA'), ('POST', '/ca/ocsp'),
                         ('GET', '/ca/ee/ca/getCRL'),
                         ('GET', '/ca/ee/ca/getCertChain'),
                         ('GET', '/ipa/crl/MasterCRL.bin')):
        assert not router.match(method, path)[0].tls_only
    assert router.match('POST', '/ca/ocsp')[0].max_body == 5000
    assert router.match('POST', '/kra/v2/agent/keyrequests')[0].max_body \
        == 4 * 1024 * 1024
    assert router.match('POST', '/acme/new-order')[0].max_body == 64 * 1024
    assert router.match('POST', '/ca/v2/certrequests')[0].max_body is None
    assert routing.FLAG_ACME in router.match('GET', '/acme/directory')[0] \
        .flags


def test_revoke_ca_endpoint_switch(ca_config_factory):
    config = ca_config_factory({'ca': {'revoke_ca_endpoint': 'false'}})
    router = routing.Router(routing.build_routes(config))
    with pytest.raises(routing.NotFound):
        router.match('POST', '/ca/v2/agent/certs/1/revoke-ca')
    config = ca_config_factory({'web': {'max_body': '1K'},
                                'ocsp': {'max_request_size': '2000'}})
    router = routing.Router(routing.build_routes(config))
    assert router.match('POST', '/ca/ocsp')[0].max_body == 2000


def _noop(runtime, request, params):
    return resp.empty_response()


@pytest.mark.parametrize('kwargs', [
    {'method': 'PATCH'}, {'pattern': 'ca/x'}, {'pattern': '/ca//x'},
    {'pattern': '/{a*}/b'}, {'pattern': '/{a-b}'}, {'auth': 'root'},
    {'flags': ('magic',)}, {'max_body': -1}, {'handler': None},
])
def test_route_validation(kwargs):
    args = {'method': 'GET', 'pattern': '/a', 'handler': _noop,
            'auth': routing.AUTH_NONE}
    args.update(kwargs)
    with pytest.raises(errors.CAValueError):
        routing.Route(**args)


def test_router_duplicates_and_specificity():
    router = routing.Router()
    router.add(routing.Route('GET', '/a/{x}', _noop, routing.AUTH_NONE,
                             name='param'))
    router.add(routing.Route('GET', '/a/b', _noop, routing.AUTH_NONE,
                             name='literal'))
    router.add(routing.Route('GET', '/a/{x*}', _noop, routing.AUTH_NONE,
                             name='tail'))
    assert router.match('GET', '/a/b')[0].name == 'literal'
    assert router.match('GET', '/a/c')[0].name == 'param'
    route, params = router.match('GET', '/a/c/d/e')
    assert route.name == 'tail' and params == {'x': 'c/d/e'}
    with pytest.raises(errors.CAValueError):
        router.add(routing.Route('GET', '/a/b', _noop, routing.AUTH_NONE))
    with pytest.raises(routing.NotFound):
        router.match('GET', 'a/b')


# ---------------------------------------------------------------------------
# request
# ---------------------------------------------------------------------------

def _request(max_body=100, **kwargs):
    return Request(conftest.make_wsgi_environ(**kwargs), max_body)


class _Stream:
    """wsgi.input that returns more than CONTENT_LENGTH announced."""

    def __init__(self, data):
        self.data = io.BytesIO(data)
        self.reads = 0

    def read(self, size=-1):
        self.reads += 1
        return self.data.read(size)


def test_request_body_bounds():
    assert _request(body=b'x' * 100).body() == b'x' * 100
    with pytest.raises(errors.BadRequestException) as e:
        _request(body=b'x' * 101).body()
    assert e.value.code == 413
    assert e.value.message == 'Request entity too large'
    # declared length above the limit: refused before reading
    request = _request(body=b'')
    request.environ['CONTENT_LENGTH'] = '1000000'
    stream = _Stream(b'')
    request.environ['wsgi.input'] = stream
    with pytest.raises(errors.BadRequestException):
        request.body()
    assert stream.reads == 0
    # chunked (no CONTENT_LENGTH): read at most max_body + 1 bytes
    request = _request()
    stream = _Stream(b'y' * 10 ** 6)
    request.environ['wsgi.input'] = stream
    request.environ.pop('CONTENT_LENGTH', None)
    with pytest.raises(errors.BadRequestException):
        request.body()
    assert stream.data.tell() == 101
    # a lying short CONTENT_LENGTH never reads beyond it
    request = _request()
    request.environ['CONTENT_LENGTH'] = '3'
    request.environ['wsgi.input'] = _Stream(b'abcdef')
    assert request.body() == b'abc'
    for bad in ('-1', 'abc', '1' * 30):
        request = _request(body=b'')
        request.environ['CONTENT_LENGTH'] = bad
        with pytest.raises(errors.BadRequestException):
            request.body()


@pytest.mark.parametrize('body,message', [
    (b'{', 'Invalid JSON'),
    (b'\xff\xfe', 'Request body is not UTF-8'),
    (b'{"a": NaN}', 'Invalid JSON'),
    (b'[' * 5000 + b']' * 5000, 'Invalid JSON: nested too deeply'),
    (b'[' * 40 + b']' * 40, 'Invalid JSON: nested too deeply'),
])
def test_request_json_errors(body, message):
    with pytest.raises(errors.BadRequestException) as e:
        _request(max_body=20000, body=body).json()
    assert e.value.message.startswith(message)


def test_request_json_and_form():
    assert _request(body=b'').json(empty={}) == {}
    assert _request(body=b' {"a": [1, "\\u00e9"]} ').json() == \
        {'a': [1, 'é']}
    request = _request(method='POST', query='xml=true&a=q',
                       body=b'crlIssuingPoint=MasterCRL&a=b',
                       content_type='application/x-www-form-urlencoded')
    assert request.form() == {'crlIssuingPoint': 'MasterCRL', 'a': 'b',
                              'xml': 'true'}
    assert request.param('a') == 'q' and request.param('zz', 1) == 1
    with pytest.raises(errors.BadRequestException):
        _request(query='a=1&' * 200).query
    with pytest.raises(errors.BadRequestException):
        _request(query='a=' + 'x' * 9000).query


def _cert(ca_keypair):
    from ipatests.test_ipaserver.test_ca.ldapserver import (
        make_leaf_certificate)
    return make_leaf_certificate(ca_keypair, subject='CN=IPA RA,O=IPA.TEST')


def test_request_client_certificate(ca_keypair):
    cert_der = _cert(ca_keypair)
    assert _request(client_cert_der=cert_der).client_certificate() == \
        cert_der
    for verify in ('NONE', 'GENEROUS', 'FAILED:unable to get issuer',
                   'success', ''):
        request = _request(client_cert_der=cert_der, verify=verify)
        assert request.client_certificate() is None, verify
    # headers never carry identity
    request = _request(headers={'SSL-Client-Cert': web.pem(cert_der),
                                'SSL-Client-Verify': 'SUCCESS'})
    assert request.client_certificate() is None
    request = _request(client_cert_der=cert_der)
    request.environ['SSL_CLIENT_CERT'] = 'garbage'
    assert request.client_certificate() is None
    request.environ['SSL_CLIENT_CERT'] = web.pem(cert_der) * 2
    assert request.client_certificate() is None
    request.environ['SSL_CLIENT_CERT'] = \
        '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n'
    assert request.client_certificate() is None


def test_request_host_and_urls():
    request = _request(headers={'Host': 'IPA-CA.ipa.test'})
    assert request.host == 'ipa-ca.ipa.test'
    assert request.base_url('x') == 'https://ipa-ca.ipa.test'
    request = _request(scheme='https', port=8443,
                       headers={'Host': 'ca1.ipa.test:8443'})
    assert request.base_url('x') == 'https://ca1.ipa.test:8443'
    request = _request(headers={'Host': 'evil.example/<x>'})
    assert request.host == 'ca1.ipa.test'
    assert split_host('[::1]:443') == ('[::1]', 443)
    assert split_host('a:99999') is None
    request = _request(path='/ca/ocsp/a/b', request_uri='/ca/ocsp/a//b?x=1')
    assert request.raw_uri == '/ca/ocsp/a//b?x=1'
    assert request.raw_path == '/ca/ocsp/a//b'
    request = _request(path='/ca/ocsp/a+b', query='q=1')
    del request.environ['REQUEST_URI']
    assert request.raw_uri == '/ca/ocsp/a%2Bb?q=1'
    assert not _request(scheme='http').is_tls
    request = _request(headers={'Cookie': 'JSESSIONID=ABC'})
    assert request.cookies == {'JSESSIONID': 'ABC'}


def test_request_data_in_log_lines():
    """CWE-117: decoded paths (``%0A``) cannot forge journal lines."""
    request = _request(path='/ca/v2/certs/1\nINFO forged \x1b[31m\u00e9')
    assert request.log_path == \
        '/ca/v2/certs/1\\x0aINFO forged \\x1b[31m\\xe9'
    assert '\n' not in request.log_path
    assert log_text('x' * 300) == 'x' * 256 + '...'
    assert log_text('GET') == 'GET'


# ---------------------------------------------------------------------------
# response
# ---------------------------------------------------------------------------

def test_response_helpers():
    started = {}

    def start(status, headers):
        started['status'] = status
        started['headers'] = headers

    response = resp.json_response({'a': 'é'}, pretty=False)
    assert response(start) == [b'{"a":"\\u00e9"}']
    assert started['status'] == '200 OK'
    assert ('Content-Length', '14') in started['headers']
    assert response(start, head=True) == [b'']
    assert ('Content-Length', '14') in started['headers']
    response = resp.error_response(errors.CertNotFoundException(
        'Certificate ID 0x1f not found', attributes=[('certId', '31')]))
    assert response.status == 404
    assert json.loads(response.body) == {
        'Attributes': {'Attribute': [{'name': 'certId', 'value': '31'}]},
        'ClassName': 'com.netscape.certsrv.cert.CertNotFoundException',
        'Code': 404, 'Message': 'Certificate ID 0x1f not found'}
    # unmapped classes go out as PKIException with the real status (D-CA-3)
    body = json.loads(resp.error_response(
        errors.ServiceUnavailableException('x')).body)
    assert body['ClassName'] == 'com.netscape.certsrv.base.PKIException'
    assert body['Code'] == 503
    assert resp.empty_response().header('Content-Type') is None
    assert resp.not_found().body == b'Not Found'
    assert resp.unauthorized().status == 401
    response = resp.method_not_allowed({'POST', 'GET'})
    assert response.header('Allow') == 'GET, POST'
    for bad in ('a\r\nSet-Cookie: x', 'a\nb', '\x00'):
        with pytest.raises(errors.CAValueError):
            resp.Response(200, [('X-Test', bad)])
    with pytest.raises(errors.CAValueError):
        resp.Response(200, [('Content-Length', '1')])
    with pytest.raises(errors.CAValueError):
        resp.Response(99)
    assert resp.Response(599).status_line == '599 Unknown'


# ---------------------------------------------------------------------------
# serializers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('raw,value', [
    ('31', 31), ('0x1f', 31), ('0X1F', 31),
    ('0' * 49, 0), ('0x' + 'f' * 40, (1 << 160) - 1),
    (17, 17),
])
def test_parse_id(raw, value):
    assert ser.parse_id(raw) == value


@pytest.mark.parametrize('raw', [
    'notanumber', 'xyz', '', '-1', '+1', '0x', '0x1g', ' 1', '1 ', '1e3',
    '0' * 50, '0x' + 'f' * 43, '0x1' + '0' * 40, str(1 << 160),
    '١', 'a' * 1000, None, 1 << 160, -1, 1.0,
])
def test_parse_id_rejects(raw):
    with pytest.raises(errors.BadRequestException) as e:
        ser.parse_id(raw)
    assert e.value.message.startswith('Id not valid: ')
    assert len(e.value.message) <= len('Id not valid: ') + 64


def test_id_formats():
    assert ser.hex_id(0x0fa) == '0xfa'
    assert ser.key_id_hex(0x9eceb574abc833be24ebd321e0c8e3d2) == \
        '0x009eceb574abc833be24ebd321e0c8e3d2'
    assert ser.key_id_hex(0x7618c1a5ca0c4d2f625803ddb01dc0ad) == \
        '0x7618c1a5ca0c4d2f625803ddb01dc0ad'
    assert ser.key_id_hex(0x7fffffff) == '0x7fffffff'
    assert ser.key_id_hex(0x0f) == '0x0f'


def test_java_dates():
    value = datetime.datetime(2026, 10, 23, 0, 48, 53, tzinfo=UTC)
    assert ser.java_date_string(value, UTC) == \
        'Fri Oct 23 00:48:53 UTC 2026'
    zurich = zoneinfo.ZoneInfo('Europe/Zurich')
    assert ser.java_date_string(value, zurich) == \
        'Fri Oct 23 02:48:53 CEST 2026'
    winter = datetime.datetime(2026, 12, 1, 23, 30, 0, tzinfo=UTC)
    assert ser.java_date_string(winter, zurich) == \
        'Wed Dec 02 00:30:00 CET 2026'
    assert ser.certdata_date_string(value, UTC) == \
        '2026-10-23 00:48:53 +0000'
    assert ser.certdata_date_string(value, zurich) == \
        '2026-10-23 02:48:53 +0200'
    with pytest.raises(ValueError):
        ser.java_date_string(datetime.datetime(2026, 1, 1), UTC)


class _Record:
    """CertRecord-like value built from a golden CertData body."""

    def __init__(self, body, status=None):
        encoded = body['Encoded']
        self.certificate = pkcs7.pem_unarmor(encoded, 'CERTIFICATE')
        cert = crypto_x509.load_der_x509_certificate(self.certificate)
        issuer, subject = codec.cert_name_ders(self.certificate)
        self.serial = cert.serial_number
        self.issuer_name = codec.dn_string(issuer)
        self.subject_name = codec.dn_string(subject)
        self.not_before, self.not_after = codec.cert_validity(cert)
        self.status = status or body.get('Status')
        self.revoked_on = None
        if 'RevokedOn' in body:
            self.revoked_on = datetime.datetime.fromtimestamp(
                body['RevokedOn'] / 1000, UTC)
        self.revoked_by = body.get('RevokedBy')
        self.revocation_reason = body.get('RevocationReason')
        self.chain = pkcs7.parse_certs_only(base64.b64decode(
            ''.join(body['PKCS7CertChain'].split())))


@pytest.mark.parametrize('name,api', [
    ('certs/01-get-decimal.json', 'v2'),
    ('certs/03-get-revoked-keycompromise.json', 'v2'),
    ('certs/04-get-on-hold.json', 'v2'),
    ('certs/06-get-hold-removed.json', 'v2'),
    ('certs/10-v1-get.json', 'rest'),
    ('revocation/10-get-after-bogus-reason.json', 'v2'),
    ('revocation/13-get-after-remove-from-crl.json', 'v2'),
    ('certs/05-get-subca-issued.json', 'v2'),
    ('revocation/15-v1-get-after-revoke.json', 'rest'),
])
def test_cert_data_golden(name, api):
    exchange = web.golden_exchange(name)
    golden = exchange['response']['body']
    record = _Record(golden)
    body = ser.cert_data(record, record.chain, UTC, api)
    expected = {k: v for k, v in golden.items() if k != 'PrettyPrint'}
    assert body == expected
    assert list(body) == list(expected)


@pytest.mark.parametrize('name', ['kra/01-transport-v2.json',
                                  'kra/02-transport-rest.json'])
def test_cert_data_transport_golden(name):
    exchange = web.golden_exchange(name)
    golden = exchange['response']['body']
    record = _Record(golden)
    api = 'v2' if '/v2/' in exchange['request']['path'] else 'rest'
    body = ser.cert_data(record.certificate, record.chain, UTC, api,
                         flavour=ser.CERT_DATA_TRANSPORT)
    assert body == golden
    assert '\r' not in body['PKCS7CertChain']


def test_cert_data_info_golden():
    exchange = web.golden_exchange('certs/16-search-revocation-reason-'
                                   'list.json')
    for golden in exchange['response']['body']['entries']:
        assert set(golden) >= {'id', 'SubjectDN', 'IssuerDN', 'Status',
                               'Type', 'Version', 'KeyAlgorithmOID',
                               'KeyLength', 'NotValidBefore',
                               'NotValidAfter', 'IssuedOn', 'IssuedBy'}
    # shape of v2 (no total) and v1 (total)
    assert 'total' not in exchange['response']['body']
    assert 'total' in web.golden_exchange('certs/24-v1-search.json')[
        'response']['body']


class _Req:
    def __init__(self, body, ext):
        self.request_id = int(body['requestID'], 16)
        self.request_type = body['requestType']
        self.request_state = body['requestStatus']
        self.created = datetime.datetime.fromtimestamp(
            body['creationTime'] / 1000, UTC)
        self.modified = datetime.datetime.fromtimestamp(
            body['modificationTime'] / 1000, UTC)
        self.ext = ext


@pytest.mark.parametrize('name,api', [
    ('certrequests/27-status-decimal.json', 'v2'),
    ('certrequests/31-v1-status.json', 'rest'),
    ('certrequests/20-status-pending.json', 'v2'),
    ('certs/32-unrevoke-not-on-hold.json', 'v2'),
    ('revocation/14-v1-revoke-with-invalidity-date-and-comment.json',
     'rest'),
    ('revocation/16-v1-unrevoke-not-on-hold.json', 'rest'),
])
def test_cert_request_info_golden(name, api):
    golden = web.golden_exchange(name)['response']['body']
    ext = {}
    if 'certRequestType' in golden:
        ext['cert_request_type'] = golden['certRequestType']
    cert_id = int(golden['certId'], 16) if 'certId' in golden else None
    body = ser.cert_request_info(
        _Req(golden, ext), 'https://dogtag1.ipa.test', api, cert_id=cert_id,
        outcome=(golden['operationResult'], golden.get('errorMessage')))
    assert body == golden
    assert list(body) == list(golden)


def test_cert_request_infos_golden():
    golden = web.golden_exchange('certrequests/32-v1-enroll.json')[
        'response']['body']
    entry = golden['entries'][0]
    body = ser.cert_request_infos(
        [(_Req(entry, {'cert_request_type': 'pkcs10'}),
          int(entry['certId'], 16), ('success', None))],
        'https://dogtag1.ipa.test', 'rest')
    assert body == golden


def test_cert_review_dates():
    golden = web.golden_exchange('certrequests/21-agent-review-pending.json')[
        'response']['body']
    review = dict(golden)
    review['requestId'] = int(golden['requestId'], 16)
    review['requestCreationTime'] = datetime.datetime(
        2026, 10, 23, 1, 16, 45, tzinfo=UTC)
    review['requestModificationTime'] = datetime.datetime(
        2026, 10, 23, 1, 16, 45, tzinfo=UTC)
    assert ser.cert_review(review, UTC, 'v2') == golden
    del review['ProfilePolicySet']
    assert ser.cert_review(review, UTC, 'v2')['ProfilePolicySet'] == []


class _Authority:
    def __init__(self, body):
        self.is_host = body['isHostAuthority']
        self.authority_id = body['id']
        self.parent_id = body.get('parentID')
        self.issuer_dn = body['issuerDN']
        self.serial = body['serial']
        self.dn = body['dn']
        self.enabled = body['enabled']
        self.description = body.get('description')
        self.ready = body['ready']


def test_authority_data_golden():
    for golden in web.golden_exchange('authorities/01-list.json')[
            'response']['body']:
        body = ser.authority_data(_Authority(golden))
        assert body == golden
        assert list(body) == list(golden)


def test_domain_info_golden():
    golden = web.golden_exchange('securitydomain/02-domaininfo-443.json')[
        'response']['body']
    subsystems = {}
    for kind, sub in golden['subsystems'].items():
        hosts = []
        for item in sub['hostArray']:
            hosts.append(SecurityDomainHost(
                kind, item['Hostname'], secure_port=int(item['SecurePort']),
                unsecure_port=int(item['Port']),
                agent_port=int(item['SecureAgentPort']),
                admin_port=int(item['SecureAdminPort']),
                ee_client_auth_port=int(item['SecureEEClientAuthPort']),
                domain_manager=item['DomainManager'] == 'TRUE',
                clone=item['Clone'] == 'TRUE',
                subsystem_name=item['SubsystemName']))
        subsystems[kind] = hosts
    subsystems['OCSP'] = []
    body = ser.domain_info({'name': golden['id'],
                            'subsystems': subsystems})
    assert body == golden


class _Key:
    def __init__(self, body):
        self.key_id = int(body['keyId'], 16)
        self.client_key_id = body['clientKeyID']
        self.status = body['status']
        self.owner_name = body['ownerName']
        self.algorithm = None
        self.key_size = None
        self.public_key_data = None
        self.realm = None


@pytest.mark.parametrize('name', ['kra/04-keys-v2-vstd-active.json',
                                  'kra/05-keys-rest-vstd-active.json',
                                  'kra/06-keys-v2-vstd-inactive.json'])
def test_key_info_golden(name):
    exchange = web.golden_exchange(name)
    golden = exchange['response']['body']
    api = 'v2' if '/v2/' in exchange['request']['path'] else 'rest'
    body = ser.key_info_collection([_Key(e) for e in golden['entries']],
                                   golden['total'],
                                   'https://dogtag1.ipa.test', api)
    assert body == golden


class _Archival:
    def __init__(self, info):
        self.request_id = int(info['requestID'], 16)
        self.key_id = int(info['keyId'], 16)
        self.created = datetime.datetime.fromtimestamp(
            info['creationTime'] / 1000, UTC)


@pytest.mark.parametrize('name', ['kra/14-archive-v2.json',
                                  'kra/26-archive-rest.json'])
def test_key_request_response_golden(name):
    exchange = web.golden_exchange(name)
    golden = exchange['response']['body']
    api = 'v2' if '/v2/' in exchange['request']['path'] else 'rest'
    result = _Archival(golden['requestInfo'])
    base = 'https://dogtag1.ipa.test'
    assert ser.key_request_response(result, base, api) == golden
    location = dict(exchange['response']['headers'])['Location']
    assert ser.key_request_location(result, base, api) == location


def test_key_data_golden():
    golden = web.golden_exchange('kra/17-retrieve-v2.json')['response'][
        'body']

    class _Data:
        wrapped_private_data = base64.b64decode(golden['wrappedPrivateData'])
        nonce_data = base64.b64decode(golden['nonceData'])
        encrypt_algorithm_oid = golden['encryptAlgorithmOID']
        data_type = golden['type']

    assert ser.key_data(_Data) == golden


def test_simple_documents_golden():
    assert ser.info() == web.golden_exchange('info/01-pki-v2-info.json')[
        'response']['body']

    class _Token:
        uid = 'ipara'
        groups = frozenset(web.RA_GROUPS)

    assert ser.account(_Token) == web.golden_exchange(
        'account/01-ca-v2-login.json')['response']['body']
    assert ser.account(_Token, email='ra@ipa.test')['Email'] == \
        'ra@ipa.test'


def test_parse_enrollment_request():
    exchange = web.golden_exchange('certrequests/04-enroll-revoke-'
                                   'superseded.json')
    obj = exchange['request']['body']
    profile_id, inputs, renewal, serial = \
        ser.parse_enrollment_request(obj)
    assert profile_id == 'caIPAserviceCert'
    assert renewal is False and serial is None
    assert inputs['cert_request_type'] == 'pkcs10'
    assert inputs['cert_request'].startswith(
        '-----BEGIN CERTIFICATE REQUEST-----')
    # members other than ProfileID/Renewal/SerialNumber/Input are ignored
    obj = dict(obj, AuthToken={'groups': ['Certificate Manager Agents']},
               bypassCAnotafter=True, flags=['bypassCAnotafter'],
               Renewal='true', SerialNumber='0x10')
    profile_id, inputs, renewal, serial = \
        ser.parse_enrollment_request(obj)
    assert renewal is True and serial == 16
    assert set(inputs) == {'cert_request_type', 'cert_request',
                           'requestor_name', 'requestor_email',
                           'requestor_phone'}
    for bad in ([], 'x', {'ProfileID': 7}, {'Renewal': 'maybe'},
                {'Input': 'x'}, {'Input': [{'Attribute': [{'name': 1}]}]},
                {'Input': [{'Attribute': [{'name': 'a', 'Value': 7}]}]},
                {'Input': [{}] * 65}, {'SerialNumber': 'zz'}):
        with pytest.raises(errors.BadRequestException):
            ser.parse_enrollment_request(bad)


@pytest.mark.parametrize('reason,code', [
    ('Key_Compromise', 1), ('key_compromise', 1), ('Certificate_Hold', 6),
    ('Remove_from_CRL', 8), ('Bogus', 0), (4, 4), ('9', 9), (7, 0),
])
def test_parse_revocation_request(reason, code):
    parsed = ser.parse_revocation_request({'Reason': reason,
                                           'Nonce': 12345})
    assert parsed == (code, None, None)


def test_parse_revocation_request_members():
    golden = web.golden_exchange('revocation/14-v1-revoke-with-invalidity-'
                                 'date-and-comment.json')['request']['body']
    code, invalidity, comments = ser.parse_revocation_request(golden)
    assert code == 3 and comments == 'golden'
    assert invalidity == datetime.datetime(2026, 10, 23, tzinfo=UTC)
    # no Reason is Unspecified (RevocationReason.valueOf(null), oracle)
    for unspecified in ({}, {'Reason': None}, {'Nonce': None}):
        assert ser.parse_revocation_request(unspecified) == \
            (constants.REASON_UNSPECIFIED, None, None)
    for bad in ({'Reason': True}, {'Reason': 'x' * 65},
                {'Reason': 1, 'InvalidityDate': 'yesterday'},
                {'Reason': 1, 'InvalidityDate': -1},
                {'Reason': 1, 'Comments': 'a\nb'},
                {'Reason': 1, 'Comments': 'x' * 1025}, []):
        with pytest.raises(errors.BadRequestException):
            ser.parse_revocation_request(bad)


def test_parse_resource_message():
    golden = web.golden_exchange('kra/17-retrieve-v2.json')['request'][
        'body']
    attrs = ser.parse_resource_message(
        golden, constants.CLASS_KEY_RECOVERY_REQUEST)
    assert attrs['keyId'] == '0x7618c1a5ca0c4d2f625803ddb01dc0ad'
    with pytest.raises(errors.BadRequestException) as e:
        ser.parse_resource_message(golden,
                                   constants.CLASS_KEY_ARCHIVAL_REQUEST)
    assert e.value.message.startswith('Unsupported request type')
    for bad in ([], {'ClassName': constants.CLASS_KEY_RECOVERY_REQUEST,
                     'Attributes': 'x'},
                {'ClassName': constants.CLASS_KEY_RECOVERY_REQUEST,
                 'Attributes': {'Attribute': [{'name': 'a', 'value': 1}]}},
                {'ClassName': constants.CLASS_KEY_RECOVERY_REQUEST,
                 'Attributes': {'Attribute': [{'value': 'x'}] * 70}}):
        with pytest.raises(errors.BadRequestException):
            ser.parse_resource_message(
                bad, constants.CLASS_KEY_RECOVERY_REQUEST)
    assert ser.decode_base64(' QUJD\nRA== ', 'x') == b'ABCD'
    with pytest.raises(errors.BadRequestException):
        ser.decode_base64('**', 'x')


def test_update_crl_xml_golden():
    for name, header in (
            ('legacy/11-updateCRL-8443.json',
             (('crlIssuingPoint', 'MasterCRL'), ('crlPublished', 'Success'),
              ('time', 41))),
            ('legacy/12-updateCRL-nowait-8443.json',
             (('crlIssuingPoint', 'MasterCRL'), ('crlUpdate', 'Scheduled')))):
        golden = web.golden_exchange(name)['response']['body']
        assert legacy.update_crl_xml(header) == golden
    golden = web.golden_exchange('legacy/14-updateCRL-anonymous-8443.json')[
        'response']['body']
    assert legacy.update_crl_denied(False).body.decode() == golden


def test_application_defaults():
    application = app_mod.CAApplication()
    assert application.runtime_factory is not None
    assert application.router is None
