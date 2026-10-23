#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.client` against golden Dogtag 11.9 data.

The transport is replaced by :class:`FakeCA`, a ``requests`` adapter that
answers from golden REST captures (``data/golden/rest``, recorded from the
oracle ``dogtag1``) or from test handlers, and records every request so the
wire (paths, query strings, headers, JSON bodies) can be compared with what
the 4.13.4 ``pki`` client sent.

:class:`FakeCA`, :func:`golden_json`, :func:`fake_from_exchanges` and
:func:`install_fake` are shared with ``test_client_dogtag_plugin.py`` and
``test_client_vault.py``.
"""

import base64
import io
import json
import os
import ssl
import urllib.parse

import pytest
import requests
import requests.adapters
from requests.structures import CaseInsensitiveDict

from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import pkcs12

from ipalib import errors as ipa_errors
from ipalib import x509

from ipaserver.ca import client
from ipaserver.ca import constants
from ipaserver.ca import errors

HERE = os.path.dirname(os.path.abspath(__file__))
GOLDEN_DIR = os.path.join(HERE, 'data', 'golden')
HOST = 'dogtag1.ipa.test'
HOST_AID = '8f3d9fa3-6364-40ba-bc42-d0e7e5aef3a5'
SUB1_AID = '6aff87d0-0743-4dce-8e34-a0985fe8b468'
SKIP_HEADERS = ('content-encoding', 'content-length', 'transfer-encoding',
                'connection', 'keep-alive')


# ---------------------------------------------------------------------------
# golden data and the fake transport (shared helpers)
# ---------------------------------------------------------------------------

def golden_path(name):
    """Absolute path of a golden file; skips when it is missing."""
    path = os.path.join(GOLDEN_DIR, name)
    if not os.path.exists(path):
        pytest.skip('golden file %s not available' % name)
    return path


def golden_json(name):
    """Load a golden JSON file."""
    with open(golden_path(name), 'r', encoding='utf-8') as f:
        return json.load(f)


def golden_bytes(name):
    """Load a golden file as bytes."""
    with open(golden_path(name), 'rb') as f:
        return f.read()


def unjson(value):
    """Undo the ``{"__base64__": ...}`` encoding of the golden captures."""
    if isinstance(value, dict):
        if set(value) == {'__base64__'}:
            return base64.b64decode(value['__base64__'])
        return {k: unjson(v) for k, v in value.items()}
    if isinstance(value, list):
        return [unjson(v) for v in value]
    return value


def body_bytes(message):
    """Body of a golden request/response record as bytes."""
    encoding = message.get('body_encoding')
    body = message.get('body')
    if encoding in (None, 'empty') or body is None:
        return b''
    if encoding == 'json':
        return json.dumps(body).encode('utf-8')
    if encoding == 'text':
        return body.encode('utf-8')
    if encoding == 'base64':
        return base64.b64decode(body)
    raise ValueError(encoding)


class Call:
    """One request received by :class:`FakeCA`."""

    def __init__(self, request):
        split = urllib.parse.urlsplit(request.url)
        self.method = request.method
        self.url = request.url
        self.host = split.hostname
        self.port = split.port
        self.path = split.path + ('?' + split.query if split.query else '')
        self.headers = CaseInsensitiveDict(request.headers)
        body = request.body
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.body = body or b''

    def json(self):
        """Decoded JSON body."""
        return json.loads(self.body.decode('utf-8'))

    @property
    def significant(self):
        """False for info/login/logout, the per-call session overhead."""
        return not (self.path.startswith('/pki/') or
                    '/account/log' in self.path)

    def __repr__(self):
        return '<Call %s %s>' % (self.method, self.path)


class FakeCA(requests.adapters.BaseAdapter):
    """``requests`` adapter answering from a route table.

    Routes are ``(method, path with query)``; each route holds a queue of
    responses, the last one is repeated. A response is a dict with
    ``status``, ``body`` (bytes), ``headers`` and ``reason``, an exception
    instance (raised) or a callable taking the :class:`Call`.
    """

    def __init__(self):
        super().__init__()
        self.calls = []
        self.routes = {}
        self.handler = None

    def add(self, method, path, status=200, body=b'', headers=None,
            reason=None, json_body=None):
        """Queue one response for ``method path``."""
        if json_body is not None:
            body = json.dumps(json_body).encode('utf-8')
            headers = dict(headers or {})
            headers.setdefault('Content-Type', 'application/json')
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.routes.setdefault((method, path), []).append({
            'status': status, 'body': body, 'headers': headers or {},
            'reason': reason or str(status)})

    def add_response(self, method, path, response):
        """Queue an exception or callable for ``method path``."""
        self.routes.setdefault((method, path), []).append(response)

    def add_exchange(self, exchange):
        """Queue the response of one golden ``{"request","response"}``."""
        request = exchange['request']
        response = exchange['response']
        headers = {k: v for k, v in response['headers']
                   if k.lower() not in SKIP_HEADERS}
        self.add(request['method'], request['path'], response['status'],
                 body_bytes(response), headers, response.get('reason'))

    def add_golden(self, name):
        """Queue the response of a golden REST capture (``rest/...``)."""
        data = golden_json('rest/' + name)
        self.add_exchange(data)
        return data

    def send(self, request, stream=False, timeout=None, verify=True,
             cert=None, proxies=None):
        call = Call(request)
        self.calls.append(call)
        queue = self.routes.get((call.method, call.path))
        if queue:
            answer = queue.pop(0) if len(queue) > 1 else queue[0]
        elif self.handler is not None:
            answer = self.handler(call)
        else:
            raise AssertionError('unexpected request %s %s'
                                 % (call.method, call.path))
        if callable(answer) and not isinstance(answer, dict):
            answer = answer(call)
        if isinstance(answer, BaseException):
            raise answer
        response = requests.Response()
        response.status_code = answer['status']
        response.reason = answer.get('reason') or str(answer['status'])
        response.headers = CaseInsensitiveDict(answer.get('headers') or {})
        response.raw = io.BytesIO(answer.get('body') or b'')
        response.url = request.url
        response.request = request
        response.encoding = None
        return response

    def close(self):
        pass

    def significant(self):
        """Recorded calls without the info/login/logout overhead."""
        return [c for c in self.calls if c.significant]


_SESSION_GOLDEN = {
    ('GET', '/pki/v2/info'): 'info/01-pki-v2-info.json',
    ('GET', '/pki/rest/info'): 'info/03-pki-rest-info.json',
    ('GET', '/ca/v2/account/login'): 'account/01-ca-v2-login.json',
    ('GET', '/ca/v2/account/logout'): 'account/02-ca-v2-logout.json',
    ('GET', '/ca/rest/account/login'): 'account/03-ca-rest-login.json',
    ('GET', '/ca/rest/account/logout'): 'account/04-ca-rest-logout.json',
    ('GET', '/kra/v2/account/login'): 'account/05-kra-v2-login.json',
    ('GET', '/kra/v2/account/logout'): 'account/06-kra-v2-logout.json',
    ('GET', '/kra/rest/account/login'): 'account/07-kra-rest-login.json',
    ('GET', '/kra/rest/account/logout'): 'account/08-kra-rest-logout.json',
}


def session_handler(call):
    """Fallback answering info/login/logout from the golden captures."""
    name = _SESSION_GOLDEN.get((call.method, call.path))
    if name is None:
        raise AssertionError('unexpected request %s %s'
                             % (call.method, call.path))
    response = golden_json('rest/' + name)['response']
    return {'status': response['status'], 'body': body_bytes(response),
            'headers': {k: v for k, v in response['headers']
                        if k.lower() not in SKIP_HEADERS}}


def fake_from_exchanges(exchanges):
    """FakeCA answering every request of a golden ipa-wire capture."""
    fake = FakeCA()
    for exchange in exchanges:
        fake.add_exchange(exchange)
    return fake


def install_fake(monkeypatch, fake):
    """Make every :class:`DogtagClient` use *fake* as transport."""
    monkeypatch.setattr(client.DogtagClient, '_make_adapter',
                        lambda self: fake)


@pytest.fixture
def fake(monkeypatch):
    """A FakeCA installed for all clients created by the test.

    Unrouted info/login/logout requests are answered from the golden
    captures (:func:`session_handler`).
    """
    ca = FakeCA()
    ca.handler = session_handler
    install_fake(monkeypatch, ca)
    return ca


@pytest.fixture
def dc(fake):
    """A v2 client of ``dogtag1.ipa.test:443`` (no detection request)."""
    c = client.DogtagClient(HOST, ca_bundle='/nonexistent/ca.crt',
                            client_cert='/nonexistent/ra.pem',
                            client_key='/nonexistent/ra.key',
                            api_version='v2')
    yield c
    c.close()


def transport_key():
    """Private key and certificate of the golden KRA transport cert."""
    data = golden_bytes('private-TEST-ONLY/kra-transport.p12')
    key, cert, _extra = pkcs12.load_key_and_certificates(data, b'Secret123')
    return key, cert


# ---------------------------------------------------------------------------
# construction, session and transport
# ---------------------------------------------------------------------------

class TestConstruction:

    @pytest.mark.parametrize('host', ['', 'a/b', 'a b', 'h@x', None, 1,
                                      'x' * 300])
    def test_bad_host(self, host):
        with pytest.raises(errors.CAValueError):
            client.DogtagClient(host)

    @pytest.mark.parametrize('port', [0, 65536, -1, True, 'abc', 1.5])
    def test_bad_port(self, port):
        with pytest.raises(errors.CAValueError):
            client.DogtagClient(HOST, port=port)

    @pytest.mark.parametrize('timeout', [0, -1, 3601, True, 'x'])
    def test_bad_timeout(self, timeout):
        with pytest.raises(errors.CAValueError):
            client.DogtagClient(HOST, timeout=timeout)

    def test_bad_api(self):
        with pytest.raises(errors.CAValueError):
            client.DogtagClient(HOST, api_version='v3')

    def test_defaults(self):
        c = client.DogtagClient(HOST)
        assert c.base_url == 'https://dogtag1.ipa.test:443'
        assert c.client_cert.endswith('ra-agent.pem')
        assert c.client_key.endswith('ra-agent.key')
        assert c.ca_bundle.endswith('ca.crt')
        assert client.DogtagClient(HOST, port='8443').port == 8443
        assert client.DogtagClient(HOST, api_version='v1').api_path == \
            'rest'

    def test_ipv6_netloc(self):
        c = client.DogtagClient('::1', port=8443)
        assert c.base_url == 'https://[::1]:8443'

    def test_anonymous(self):
        c = client.DogtagClient(HOST, client_cert=False)
        assert c.client_cert is None and c.client_key is None
        assert c.session.cert is None

    def test_session(self):
        c = client.DogtagClient(HOST, ca_bundle='/x/ca.crt',
                                client_cert='/x/ra.pem',
                                client_key='/x/ra.key')
        s = c.session
        assert s.trust_env is False
        assert s.verify == '/x/ca.crt'
        assert s.cert == ('/x/ra.pem', '/x/ra.key')
        assert isinstance(s.get_adapter('https://h/'), client.TLSAdapter)
        with pytest.raises(requests.exceptions.InvalidSchema):
            s.get_adapter('http://h/')
        c.close()
        c.close()

    def test_ssl_context(self):
        ctx = client._make_ssl_context()
        assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
        assert ctx.verify_mode == ssl.CERT_REQUIRED
        assert ctx.check_hostname
        if hasattr(ctx, 'post_handshake_auth'):
            assert ctx.post_handshake_auth
        # no system trust store
        assert ctx.cert_store_stats()['x509_ca'] == 0

    def test_tls_adapter_context(self):
        adapter = client.TLSAdapter()
        ctx = adapter.poolmanager.connection_pool_kw['ssl_context']
        assert isinstance(ctx, ssl.SSLContext)
        assert adapter.max_retries.total == 0

    def test_context_manager(self, fake):
        fake.add('GET', '/ca/v2/certs/1', json_body={'id': '0x1'})
        with client.DogtagClient(HOST, api_version='v2') as c:
            c.get_cert(1)
        assert c._session is None

    def test_missing_files_are_connection_errors(self):
        c = client.DogtagClient(HOST, ca_bundle='/nonexistent/ca.crt',
                                api_version='v2')
        with pytest.raises(errors.CAConnectionError):
            c.get_cert(1)


class TestTransport:

    def test_connection_error(self, fake, dc):
        fake.add_response('GET', '/ca/v2/certs/1',
                          requests.exceptions.ConnectionError('refused'))
        with pytest.raises(errors.CAConnectionError) as e:
            dc.get_cert(1)
        assert 'refused' in str(e.value)
        assert e.value.url == 'https://dogtag1.ipa.test:443/ca/v2/certs/1'

    def test_timeout_and_tls_errors(self, fake, dc):
        fake.add_response('GET', '/ca/v2/certs/1',
                          requests.exceptions.ReadTimeout('slow'))
        fake.add_response('GET', '/ca/v2/certs/2',
                          requests.exceptions.SSLError('bad cert'))
        with pytest.raises(errors.CAConnectionError):
            dc.get_cert(1)
        with pytest.raises(errors.CAConnectionError):
            dc.get_cert(2)

    def test_headers_and_redirects(self, fake, dc):
        fake.add('GET', '/ca/v2/certs/1', status=302,
                 headers={'Location': 'https://evil/'})
        with pytest.raises(client.HTTPStatusError) as e:
            dc.get_cert(1)
        assert e.value.code == 302
        call = fake.calls[0]
        assert call.headers['Accept'] == 'application/json'
        assert call.headers['Content-Type'] == 'application/json'

    def test_response_size_limit(self, fake, dc):
        dc.max_response_size = 100
        fake.add('GET', '/ca/v2/certs/1', body=b'{"id": "%s"}' % (
            b'0' * 200))
        with pytest.raises(client.ResponseError):
            dc.get_cert(1)

    def test_invalid_json(self, fake, dc):
        fake.add('GET', '/ca/v2/certs/1', body=b'<html>')
        fake.add('GET', '/ca/v2/certs/2', body=b'[1, 2]')
        with pytest.raises(client.ResponseError):
            dc.get_cert(1)
        with pytest.raises(client.ResponseError):
            dc.get_cert(2)

    def test_json_error_body(self, fake, dc):
        fake.add_golden('certs/07-get-unknown.json')
        with pytest.raises(errors.CertNotFoundException) as e:
            dc.get_cert(31)
        exc = e.value
        assert exc.message == 'Certificate ID 0x1f not found'
        assert exc.code == 404 and exc.status == 404
        assert exc.json_error is True
        assert exc.attributes == [('certId', '31')]
        assert exc.http_message == (
            '404 Client Error: 404 for url: '
            'https://dogtag1.ipa.test:443/ca/v2/certs/31')

    def test_unknown_class_name_is_not_none(self, fake, dc):
        fake.add('GET', '/ca/v2/certs/1', status=503, json_body={
            'ClassName': 'com.example.Unknown', 'Code': 503,
            'Message': 'nope', 'Attributes': {'Attribute': []}})
        with pytest.raises(errors.PKIException) as e:
            dc.get_cert(1)
        assert type(e.value) is errors.PKIException
        assert e.value.class_name == 'com.example.Unknown'
        assert e.value.code == 503

    def test_non_json_error(self, fake, dc):
        fake.add_golden('account/09-ca-v2-login-anonymous.json')
        with pytest.raises(client.HTTPStatusError) as e:
            dc.login()
        exc = e.value
        assert exc.code == 401 and exc.json_error is False
        assert str(exc) == exc.http_message == (
            '401 Client Error: 401 for url: '
            'https://dogtag1.ipa.test:443/ca/v2/account/login')


# ---------------------------------------------------------------------------
# discovery and sessions
# ---------------------------------------------------------------------------

class TestDiscovery:

    def test_detect_v2(self, fake):
        fake.add_golden('info/01-pki-v2-info.json')
        c = client.DogtagClient(HOST)
        assert c.api_path == 'v2'
        assert c.api_path == 'v2'
        assert [x.path for x in fake.calls] == ['/pki/v2/info']
        # the cached info serves the KRA keyset
        assert c.kra_keyset() in (0, 1)
        assert len(fake.calls) == 1

    @pytest.mark.parametrize('answer', [
        {'status': 404, 'body': b'Not Found'},
        {'status': 500, 'body': b'{}'},
        requests.exceptions.ConnectionError('down'),
    ])
    def test_detect_falls_back_to_v1(self, fake, answer):
        fake.add_response('GET', '/pki/v2/info', answer)
        c = client.DogtagClient(HOST)
        assert c.detect_api() == 'rest'
        assert c.api_path == 'rest'

    def test_explicit_api_is_not_probed(self, fake):
        c = client.DogtagClient(HOST, api_version='rest')
        assert c.detect_api() == 'rest'
        assert fake.calls == []

    def test_get_info_falls_back_on_404(self, fake):
        fake.add('GET', '/pki/v2/info', status=404, body=b'Not Found')
        fake.add_golden('info/03-pki-rest-info.json')
        c = client.DogtagClient(HOST)
        assert c.get_info()['Version'] == '11.9.0'
        assert [x.path for x in fake.calls] == ['/pki/v2/info',
                                                '/pki/rest/info']

    def test_get_info_other_error(self, fake):
        fake.add('GET', '/pki/v2/info', status=500, body=b'oops')
        with pytest.raises(client.HTTPStatusError):
            client.DogtagClient(HOST).get_info()

    def test_login_logout(self, fake, dc):
        account = fake.add_golden('account/01-ca-v2-login.json')
        fake.add_golden('account/02-ca-v2-logout.json')
        fake.add_golden('account/05-kra-v2-login.json')
        assert dc.login() == account['response']['body']
        assert 'Content-Type' not in fake.calls[0].headers
        dc.logout()
        assert dc.login('kra')['id'] == 'ipakra'
        # logout errors are ignored
        fake.add('GET', '/kra/v2/account/logout', status=500)
        dc.logout('kra')
        with pytest.raises(errors.CAValueError):
            dc.login('tks')

    def test_login_must_be_json(self, fake, dc):
        fake.add('GET', '/ca/v2/account/login', body=b'')
        with pytest.raises(client.ResponseError):
            dc.login()


# ---------------------------------------------------------------------------
# certificates
# ---------------------------------------------------------------------------

class TestCertificates:

    def test_get_cert(self, fake, dc):
        data = fake.add_golden('certs/01-get-decimal.json')
        serial = 178176232527011324646062943920681584691
        assert dc.get_cert(serial) == data['response']['body']
        assert dc.get_cert(str(serial)) == data['response']['body']
        fake.add_golden('certs/02-get-hex.json')
        assert dc.get_cert('0x860b7e814833ebf0d2c22ed13cd70833')['id'] == \
            '0x860b7e814833ebf0d2c22ed13cd70833'

    @pytest.mark.parametrize('serial', [-1, True, 'abc', '0x', 1.0,
                                        2 ** 200, '1' * 120, None])
    def test_bad_serial(self, dc, serial):
        with pytest.raises(errors.CAValueError):
            dc.get_cert(serial)

    def test_get_cert_errors(self, fake, dc):
        fake.add_golden('certs/08-get-bad-id.json')
        fake.add('GET', '/ca/v2/certs/31', status=404,
                 body=golden_json('rest/certs/07-get-unknown.json')[
                     'response']['body'] and json.dumps(
                     golden_json('rest/certs/07-get-unknown.json')[
                         'response']['body']).encode())
        with pytest.raises(errors.CertNotFoundException):
            dc.get_cert(31)

    def test_review_cert(self, fake, dc):
        data = fake.add_golden('certs/25-agent-get.json')
        assert dc.review_cert(
            178176232527011324646062943920681584691) == \
            data['response']['body']
        assert 'Nonce' not in data['response']['body']

    def test_revoke(self, fake, dc):
        data = golden_json('rest/revocation/01-revoke-superseded.json')
        fake.add('POST', '/ca/v2/agent/certs/31/revoke',
                 json_body=data['response']['body'])
        info = dc.revoke_cert(31, 4)
        assert info['requestType'] == 'revocation'
        assert fake.calls[0].json() == {'Nonce': None,
                                        'Reason': 'Superseded'}
        dc.revoke_cert(31, 'key_compromise', nonce=12345)
        assert fake.calls[1].json() == {'Nonce': 12345,
                                        'Reason': 'Key_Compromise'}

    def test_revoke_with_options(self, fake, dc):
        data = golden_json(
            'rest/revocation/14-v1-revoke-with-invalidity-date-and-'
            'comment.json')
        fake.add('POST', '/ca/v2/agent/certs/31/revoke',
                 json_body=data['response']['body'])
        dc.revoke_cert(31, 'Affiliation_Changed',
                       invalidity_date=1792713600000, comments='golden')
        expected = dict(data['request']['body'], Nonce=None)
        assert fake.calls[0].json() == expected

    @pytest.mark.parametrize('kwargs', [
        dict(reason=7), dict(reason='Bogus'), dict(reason=None),
        dict(reason=0, invalidity_date=-1),
        dict(reason=0, comments='x' * 2000), dict(reason=0, nonce=[1]),
    ])
    def test_revoke_validation(self, dc, kwargs):
        with pytest.raises(errors.CAValueError):
            dc.revoke_cert(31, **kwargs)

    @pytest.mark.parametrize('name,cls', [
        ('certs/29-revoke-already-revoked.json',
         errors.BadRequestException),
        ('certs/30-revoke-unknown.json', errors.CertNotFoundException),
    ])
    def test_revoke_errors(self, fake, dc, name, cls):
        data = fake.add_golden(name)
        serial = int(data['request']['path'].split('/')[-2])
        with pytest.raises(cls) as e:
            dc.revoke_cert(serial, 'Key_Compromise')
        assert e.value.message == data['response']['body']['Message']

    def test_unrevoke(self, fake, dc):
        data = fake.add_golden('certs/32-unrevoke-not-on-hold.json')
        info = dc.unrevoke_cert(178176232527011324646062943920681584691)
        assert info == data['response']['body']
        assert info['operationResult'] == 'error'
        assert fake.calls[0].body == b''
        fake.add_golden('certs/33-unrevoke-unknown.json')
        with pytest.raises(errors.CertNotFoundException):
            dc.unrevoke_cert(31)

    @pytest.mark.parametrize('name,kwargs', [
        ('certs/14-search-all-statuses.json', {}),
        ('certs/15-search-revocation-reason.json',
         {'revocation_reason': '1'}),
        ('certs/17-search-issued-by.json',
         {'issued_by': 'CN=Sub One,O=IPA.TEST'}),
        ('certs/19-search-common-name.json',
         {'common_name': 'web1.ipa.test'}),
        ('certs/20-search-status-revoked.json', {'status': 'REVOKED'}),
        ('certs/21-search-serial-range.json', {
            'serial_from': '148095764540935972491978162080974586163',
            'serial_to': '178176232527011324646062943920681584691'}),
        ('certs/22-search-valid-not-after.json',
         {'valid_not_after_from': '1798761600000'}),
    ])
    def test_search_request_like_pki(self, name, kwargs):
        data = golden_json('rest/' + name)
        assert client.build_cert_search_request(**kwargs) == \
            data['request']['body']

    def test_search_request_issuer_dn(self):
        # pki CertSearchRequest sets no flag for issuerDN (FilterBuilder
        # builds the issuer filter whenever the member is present)
        assert client.build_cert_search_request(
            issuer_dn='CN=Sub One,O=IPA.TEST') == {
                'issuerDN': 'CN=Sub One,O=IPA.TEST'}
        with pytest.raises(errors.CAValueError):
            client.build_cert_search_request(issuer='x')
        with pytest.raises(errors.CAValueError):
            client.build_cert_search_request(common_name='a\x00b')

    def test_search(self, fake, dc):
        data = fake.add_golden('certs/18-search-issuer-dn.json')
        # the capture also sent "issuerInUse", a member Dogtag does not
        # have (Jackson ignored it); the client refuses unknown members
        criteria = client.build_cert_search_request(
            issuer_dn=data['request']['body']['issuerDN'])
        entries = dc.search_certs(criteria, size=5)
        assert entries == data['response']['body']['entries']
        assert all(e['IssuerDN'] == 'CN=Sub One,O=IPA.TEST'
                   for e in entries)
        assert fake.calls[0].path == '/ca/v2/certs/search?size=5'
        assert fake.calls[0].json() == {'issuerDN': 'CN=Sub One,O=IPA.TEST'}
        with pytest.raises(errors.CAValueError):
            dc.search_certs(data['request']['body'])

    def test_search_paging_and_v1(self, fake):
        data = fake.add_golden('certs/23-search-start-size.json')
        dc = client.DogtagClient(HOST, api_version='v2')
        assert len(dc.search_certs({}, start=2, size=2)) == 2
        assert fake.calls[0].path == data['request']['path']
        data = fake.add_golden('certs/24-v1-search.json')
        v1 = client.DogtagClient(HOST, api_version='rest')
        assert len(v1.search_certs({}, size=3)) == 3

    def test_search_single_entry_and_validation(self, fake, dc):
        fake.add('POST', '/ca/v2/certs/search',
                 json_body={'entries': {'id': '0x1'}})
        assert dc.search_certs({}) == [{'id': '0x1'}]
        fake.add('POST', '/ca/v2/certs/search?size=1',
                 json_body={'entries': 'bogus'})
        with pytest.raises(client.ResponseError):
            dc.search_certs({}, size=1)
        with pytest.raises(errors.CAValueError):
            dc.search_certs({'bogus': 1})
        with pytest.raises(errors.CAValueError):
            dc.search_certs({}, size=-1)
        with pytest.raises(errors.CAValueError):
            dc.search_certs([])


# ---------------------------------------------------------------------------
# enrollment
# ---------------------------------------------------------------------------

def _wire_exchange(name, method, prefix):
    data = golden_json('ipa-wire/' + name)
    return [e for e in data['exchanges']
            if e['request']['method'] == method and
            e['request']['path'].startswith(prefix)]


class TestEnrollment:

    def test_enroll_like_pki(self, fake, dc):
        """POST body is byte-for-byte the 4.13.4 one (ipa-wire/20)."""
        data = golden_json('ipa-wire/20-cert_request.json')
        for e in data['exchanges']:
            if e['request']['path'].startswith(('/ca/v2/certrequests',
                                                '/ca/v2/certs/')):
                fake.add_exchange(e)
        post = _wire_exchange('20-cert_request.json', 'POST',
                              '/ca/v2/certrequests')[0]['request']
        csr = [a['Value'] for a in post['body']['Input'][0]['Attribute']
               if a['name'] == 'cert_request'][0]
        results = dc.enroll('caIPAserviceCert',
                            {'cert_request_type': 'pkcs10',
                             'cert_request': csr},
                            issuer_id=HOST_AID)
        assert len(results) == 1
        result = results[0]
        assert result.request_id == '0x77b12aeaf770d56f88fc0bac682c7480'
        assert result.request['requestStatus'] == 'complete'
        assert result.certificate['id'] == \
            '0x9dfd0bc5e6213e136f99e4646c99a895'
        sent = [c for c in fake.calls if c.method == 'POST'][0]
        assert sent.path == post['path']
        assert sent.json() == post['body']
        assert [c.path for c in fake.calls] == [
            '/ca/v2/certrequests/profiles/caIPAserviceCert',
            post['path'],
            '/ca/v2/certrequests/0x77b12aeaf770d56f88fc0bac682c7480',
            '/ca/v2/certs/0x9dfd0bc5e6213e136f99e4646c99a895']
        # templates are cached per client
        dc.enroll('caIPAserviceCert', {'cert_request': csr},
                  issuer_id=HOST_AID)
        assert [c.path for c in fake.calls].count(
            '/ca/v2/certrequests/profiles/caIPAserviceCert') == 1

    def test_pending_is_reviewed_and_approved(self, fake, dc):
        """System profiles leave requests pending; the client approves."""
        template = fake.add_golden(
            'certrequests/18-enrollment-template-caServerCert.json')
        submit = golden_json(
            'rest/certrequests/19-enroll-pending-caServerCert.json')
        fake.add('POST', '/ca/v2/certrequests',
                 json_body=submit['response']['body'])
        review = golden_json('rest/certrequests/21-agent-review-pending.json')
        rid = '0xa0294945c394930b2d80726bf888dca0'
        fake.add('GET', '/ca/v2/agent/certrequests/' + rid,
                 json_body=review['response']['body'])
        fake.add('POST', '/ca/v2/agent/certrequests/%s/approve' % rid,
                 status=204)
        status = golden_json('rest/certrequests/23-status-approved.json')
        fake.add('GET', '/ca/v2/certrequests/' + rid,
                 json_body=status['response']['body'])
        cert_id = status['response']['body']['certId']
        fake.add('GET', '/ca/v2/certs/' + cert_id,
                 json_body={'id': cert_id, 'Encoded': 'x'})
        csr = submit['request']['body']['Input'][0]['Attribute'][1]['Value']
        [result] = dc.enroll('caServerCert', {'cert_request_type': 'pkcs10',
                                              'cert_request': csr})
        assert result.request['requestStatus'] == 'complete'
        assert result.certificate['id'] == cert_id
        approve = [c for c in fake.calls if c.path.endswith('/approve')][0]
        # the review is echoed back unchanged (it carries the nonce)
        assert approve.json() == review['response']['body']
        assert template['request']['path'] == fake.calls[0].path

    def test_pending_without_auto_approve(self, fake, dc):
        fake.add_golden(
            'certrequests/18-enrollment-template-caServerCert.json')
        submit = golden_json(
            'rest/certrequests/19-enroll-pending-caServerCert.json')
        fake.add('POST', '/ca/v2/certrequests',
                 json_body=submit['response']['body'])
        [result] = dc.enroll('caServerCert', {'cert_request': 'x'},
                             auto_approve=False)
        assert result.certificate is None
        assert result.request['requestStatus'] == 'pending'

    def test_rejected(self, fake, dc):
        data = golden_json('ipa-wire/23-cert_request-ec-key-rejected.json')
        for e in data['exchanges']:
            if e['request']['path'].startswith('/ca/v2/certrequests'):
                fake.add_exchange(e)
        [result] = dc.enroll('caIPAserviceCert', {'cert_request': 'x'},
                             issuer_id=HOST_AID)
        assert result.certificate is None
        assert result.request['errorMessage'] == 'Key Type RSA Not Matched'

    @pytest.mark.parametrize('name,cls', [
        ('certrequests/09-enroll-disabled-ca.json',
         errors.ConflictingOperationException),
        ('certrequests/10-enroll-unknown-ca.json',
         errors.ResourceNotFoundException),
        ('certrequests/11-enroll-bad-ca-id.json',
         errors.BadRequestException),
        ('certrequests/13-enroll-garbage-csr.json', errors.PKIException),
    ])
    def test_enroll_errors(self, fake, dc, name, cls):
        fake.add_golden('certrequests/01-enrollment-template.json')
        data = fake.add_golden(name)
        issuer = urllib.parse.parse_qs(urllib.parse.urlsplit(
            data['request']['path']).query)['issuer-id'][0]
        with pytest.raises(cls) as e:
            dc.enroll('caIPAserviceCert', {'cert_request': 'x'},
                      issuer_id=issuer)
        assert e.value.message == data['response']['body']['Message']

    def test_template_errors(self, fake, dc):
        data = fake.add_golden(
            'certrequests/02-enrollment-template-unknown-profile.json')
        with pytest.raises(errors.BadRequestException) as e:
            dc.get_enrollment_template('noSuchProfile')
        assert e.value.message == data['response']['body']['Message']

    @pytest.mark.parametrize('inputs', [None, {}, {'a': 1}, {1: 'a'}])
    def test_enroll_validation(self, dc, inputs):
        with pytest.raises(errors.CAValueError):
            dc.enroll('caIPAserviceCert', inputs)

    def test_requests(self, fake, dc):
        data = fake.add_golden('certrequests/28-status-hex.json')
        assert dc.get_request('0xfb9b02903a46235efe5031b8c92109aa') == \
            data['response']['body']
        fake.add_golden('certrequests/29-status-unknown.json')
        with pytest.raises(errors.RequestNotFoundException):
            dc.get_request(31)
        fake.add_golden('certrequests/26-agent-review-unknown.json')
        with pytest.raises(errors.PKIException) as e:
            dc.review_request(31)
        assert e.value.code == 500
        fake.add_golden('certrequests/24-agent-approve-again.json')
        rid = 212890849639959939984090288602852416672
        with pytest.raises(errors.BadRequestException):
            dc.approve_request(rid, review={'requestId': hex(rid)})

    def test_request_id_from_info(self):
        assert client.request_id_from_info(
            {'requestID': '0x1f'}) == '0x1f'
        v1 = golden_json('rest/certrequests/32-v1-enroll.json')
        info = v1['response']['body']['entries'][0]
        assert client.request_id_from_info(info) == \
            '248536372291781213889800690970138543698'
        assert client.parse_id(info['requestID']) == \
            248536372291781213889800690970138543698


# ---------------------------------------------------------------------------
# profiles
# ---------------------------------------------------------------------------

class TestProfiles:

    def test_list_single_page(self, fake, dc):
        data = fake.add_golden('profiles/02-list-start0-size100.json')
        entries = dc.list_profiles(start=0, size=100)
        assert entries == data['response']['body']['entries']

    def test_list_pages_through_everything(self, fake, dc):
        page = golden_json('rest/profiles/02-list-start0-size100.json')
        body = page['response']['body']
        assert body['total'] == 102 and len(body['entries']) == 100
        fake.add('GET', '/ca/v2/profiles?start=0&size=100', json_body=body)
        rest = [{'profileId': 'p%d' % i, 'profileName': 'P', 'profileEnable':
                 False} for i in range(2)]
        fake.add('GET', '/ca/v2/profiles?start=100&size=100',
                 json_body={'entries': rest, 'total': 102})
        entries = dc.list_profiles()
        assert len(entries) == 102
        assert entries[:100] == body['entries'] and entries[100:] == rest
        assert len(fake.significant()) == 2

    def test_list_stops_without_total(self, fake, dc):
        fake.add('GET', '/ca/v2/profiles?start=0&size=100',
                 json_body={'entries': [{'profileId': 'a'}]})
        assert len(dc.list_profiles()) == 1

    def test_list_is_bounded(self, fake, dc, monkeypatch):
        monkeypatch.setattr(client, 'MAX_PROFILE_PAGES', 3)
        monkeypatch.setattr(client, 'PROFILE_PAGE_SIZE', 1)
        fake.handler = lambda call: {
            'status': 200, 'body': b'{"entries": [{"profileId": "x"}]}'}
        with pytest.raises(client.ResponseError):
            dc.list_profiles()
        assert len(fake.significant()) == 3

    def test_raw_get(self, fake, dc):
        data = fake.add_golden('profiles/05-get-raw.json')
        assert dc.get_profile_raw('caIPAserviceCert') == \
            data['response']['body'].encode('utf-8')
        fake.add_golden('profiles/07-get-raw-unknown.json')
        with pytest.raises(errors.ProfileNotFoundException):
            dc.get_profile_raw('noSuch')

    def test_raw_create_and_update(self, fake, dc):
        data = fake.add_golden('profiles/09-create-raw.json')
        stored = dc.create_profile_raw(data['request']['body'])
        assert stored == data['response']['body'].encode('utf-8')
        call = fake.significant()[0]
        assert call.body == data['request']['body'].encode('utf-8')
        # the 11.9 client labels raw text as JSON
        assert call.headers['Content-Type'] == 'application/json'
        upd = fake.add_golden('profiles/16-update-raw-disabled.json')
        dc.update_profile_raw('goldenRest', upd['request']['body'])
        assert fake.significant()[1].method == 'PUT'
        fake.routes.clear()
        fake.add_golden('profiles/10-create-raw-existing.json')
        with pytest.raises(errors.ConflictingOperationException):
            dc.create_profile_raw(data['request']['body'])

    def test_profile_text_encoding(self, fake, dc):
        fake.add('POST', '/ca/v2/profiles/raw', status=201, body=b'ok')
        dc.create_profile_raw('desc=caf\u00e9 \u20ac\n')
        assert fake.significant()[0].body == b'desc=caf\xe9 \\u20ac\n'
        dc.create_profile_raw(b'raw=1\n')
        assert fake.significant()[1].body == b'raw=1\n'
        with pytest.raises(errors.CAValueError):
            dc.create_profile_raw('')
        with pytest.raises(errors.CAValueError):
            dc.create_profile_raw(b'x' * (client.MAX_PROFILE_SIZE + 1))

    @pytest.mark.parametrize('name,method,cls', [
        ('profiles/17-enable.json', 'enable_profile', None),
        ('profiles/18-enable-again.json', 'enable_profile',
         errors.ConflictingOperationException),
        ('profiles/23-disable.json', 'disable_profile', None),
        ('profiles/24-disable-again.json', 'disable_profile',
         errors.ConflictingOperationException),
        ('profiles/21-delete-enabled.json', 'delete_profile',
         errors.ConflictingOperationException),
        ('profiles/25-delete.json', 'delete_profile', None),
        ('profiles/26-delete-again.json', 'delete_profile',
         errors.ProfileNotFoundException),
        ('profiles/27-enable-unknown.json', 'enable_profile',
         errors.ProfileNotFoundException),
    ])
    def test_state_changes(self, fake, dc, name, method, cls):
        data = fake.add_golden(name)
        profile_id = urllib.parse.urlsplit(
            data['request']['path']).path.split('/')[4]
        if cls is None:
            assert getattr(dc, method)(profile_id) is None
        else:
            with pytest.raises(cls) as e:
                getattr(dc, method)(profile_id)
            assert e.value.message == data['response']['body']['Message']
        assert fake.significant()[0].path == data['request']['path']

    def test_session_is_established_once(self, fake, dc):
        """Dogtag needs a session for profiles (no principal otherwise)."""
        fake.add_golden('profiles/05-get-raw.json')
        fake.add_golden('profiles/17-enable.json')
        dc.get_profile_raw('caIPAserviceCert')
        dc.enable_profile('goldenRest')
        assert [c.path for c in fake.calls] == [
            '/ca/v2/account/login', '/ca/v2/profiles/caIPAserviceCert/raw',
            '/ca/v2/profiles/goldenRest?action=enable']
        dc.close()
        assert fake.calls[-1].path == '/ca/v2/account/logout'
        dc.close()
        assert len(fake.calls) == 4

    def test_explicit_login_is_reused(self, fake, dc):
        fake.add_golden('profiles/05-get-raw.json')
        dc.login('ca')
        dc.get_profile_raw('caIPAserviceCert')
        dc.logout('ca')
        assert [c.path for c in fake.calls] == [
            '/ca/v2/account/login', '/ca/v2/profiles/caIPAserviceCert/raw',
            '/ca/v2/account/logout']
        dc.close()
        assert len(fake.calls) == 3

    def test_session_failure(self, fake, dc):
        fake.add('GET', '/ca/v2/account/login', status=401, body=b'no')
        with pytest.raises(client.HTTPStatusError):
            dc.list_profiles()

    def test_profile_id_is_one_segment(self, fake, dc):
        fake.add('GET', '/ca/v2/profiles/a%2F..%2Fb/raw', status=404,
                 body=b'Not Found')
        with pytest.raises(client.HTTPStatusError):
            dc.get_profile_raw('a/../b')
        with pytest.raises(errors.CAValueError):
            dc.get_profile_raw('a\nb')


# ---------------------------------------------------------------------------
# authorities and security domain
# ---------------------------------------------------------------------------

class TestAuthorities:

    def test_list_and_get(self, fake, dc):
        data = fake.add_golden('authorities/01-list.json')
        assert dc.list_authorities() == data['response']['body']
        data = fake.add_golden('authorities/03-get-host-authority.json')
        assert dc.get_authority('host-authority') == \
            data['response']['body']
        fake.add('GET', '/ca/v2/authorities', json_body={'id': 'x'})

    @pytest.mark.parametrize('name,cls', [
        ('authorities/07-get-deleted-sub2.json',
         errors.ResourceNotFoundException),
        ('authorities/08-get-bad-id.json', errors.BadRequestException),
    ])
    def test_get_errors(self, fake, dc, name, cls):
        data = fake.add_golden(name)
        with pytest.raises(cls) as e:
            dc.get_authority(data['request']['path'].rsplit('/', 1)[-1])
        assert e.value.message == data['response']['body']['Message']

    def test_create_like_pki(self, fake, dc):
        data = fake.add_golden('authorities/23-create.json')
        body = data['request']['body']
        result = dc.create_authority(body['dn'], body['parentID'],
                                     description=body['description'])
        assert result == data['response']['body']
        assert fake.significant()[0].json() == body

    @pytest.mark.parametrize('name,cls', [
        ('authorities/19-create-unknown-parent.json',
         errors.ResourceNotFoundException),
        ('authorities/20-create-bad-parent.json',
         errors.BadRequestException),
        ('authorities/21-create-disabled-parent.json',
         errors.ConflictingOperationException),
        ('authorities/22-create-duplicate-dn.json',
         errors.ConflictingOperationException),
    ])
    def test_create_errors(self, fake, dc, name, cls):
        data = fake.add_golden(name)
        body = data['request']['body']
        with pytest.raises(cls):
            dc.create_authority(body['dn'], body['parentID'],
                                description=body['description'])

    def test_cert_and_chain(self, fake, dc):
        pem = fake.add_golden('authorities/09-cert-pem-sub1.json')
        der = dc.get_authority_cert(SUB1_AID)
        assert der == x509.load_pem_x509_certificate(
            pem['response']['body'].encode()).public_bytes(
                x509.Encoding.DER)
        assert fake.significant()[0].headers['Accept'] == \
            'application/x-pem-file'
        chain = fake.add_golden('authorities/11-chain-pem-sub1.json')
        der_chain = golden_json('rest/authorities/12-chain-der-sub1.json')
        pkcs7 = dc.get_authority_chain(SUB1_AID)
        assert pkcs7 == body_bytes(der_chain['response'])
        certs = x509.pkcs7_to_certs(pkcs7, x509.DER)
        assert len(certs) == 2
        assert chain['request']['path'].endswith('/chain')

    def test_cert_der_passthrough(self, fake, dc):
        der = golden_json('rest/authorities/10-cert-der-sub1.json')
        fake.add('GET', '/ca/v2/authorities/%s/cert' % SUB1_AID,
                 body=body_bytes(der['response']))
        assert dc.get_authority_cert(SUB1_AID) == body_bytes(der['response'])

    def test_cert_not_available(self, fake, dc):
        fake.add_golden('authorities/18-cert-deleted-sub2.json')
        with pytest.raises(errors.ResourceNotFoundException):
            dc.get_authority_cert('e31c12f7-b3ec-42fb-9db0-1467151aef1b')

    def test_enable_disable_delete(self, fake, dc):
        aid = 'fab6a189-8820-4668-b56b-d80fd5cfe3e2'
        data = fake.add_golden('authorities/26-disable.json')
        assert dc.disable_authority(aid) == data['response']['body']
        data = fake.add_golden('authorities/29-enable.json')
        assert dc.enable_authority(aid)['enabled'] is True
        fake.add_golden('authorities/25-delete-enabled.json')
        with pytest.raises(errors.ConflictingOperationException) as e:
            dc.delete_authority(aid)
        assert e.value.message == 'Must disable CA before deletion'
        fake.add_golden('authorities/36-delete-host.json')
        with pytest.raises(errors.ForbiddenException):
            dc.delete_authority(HOST_AID)
        assert [c.method for c in fake.significant()] == [
            'POST', 'POST', 'DELETE', 'DELETE']
        # Dogtag needs a session for authority changes (oracle verified)
        assert fake.calls[0].path == '/ca/v2/account/login'

    def test_security_domain_info(self, fake, dc):
        data = fake.add_golden('securitydomain/02-domaininfo-443.json')
        info = dc.get_security_domain_info()
        assert info == data['response']['body']
        hosts = dc.security_domain_hosts(info, 'CA')
        assert [h['Hostname'] for h in hosts] == ['dogtag1.ipa.test']
        assert dc.security_domain_hosts(info, 'kra')
        assert dc.security_domain_hosts(info, 'TPS') == []
        assert dc.security_domain_hosts(
            {'subsystemArray': [{'id': 'CA', 'hosts': {'x': {'id': 'x'}}}]},
            'CA') == [{'id': 'x'}]
        with pytest.raises(errors.CAValueError):
            dc.security_domain_hosts(None, 'CA')
        # no session needed (the 4.x installer reads it anonymously)
        assert [c.path for c in fake.calls] == [data['request']['path']]

    def test_security_domain(self, fake, dc):
        data = fake.add_golden('securitydomain/04-delete-unknown-host.json')
        with pytest.raises(errors.ForbiddenException) as e:
            dc.remove_security_domain_host('kra', 'web9.ipa.test', 443)
        assert fake.significant()[0].path == data['request']['path']
        assert e.value.http_message == (
            '403 Client Error: 403 for url: https://dogtag1.ipa.test:443'
            '/ca/v2/securityDomain/hosts/kra%20web9.ipa.test%20443')
        fake.add('DELETE', '/ca/v2/securityDomain/hosts/CA%20h.ipa.test%20443',
                 status=204)
        dc.remove_security_domain_host('CA', 'h.ipa.test', '443')
        for args in (('XX', 'h', 443), ('ca', 'h/x', 443), ('ca', 'h', 0)):
            with pytest.raises(errors.CAValueError):
                dc.remove_security_domain_host(*args)


# ---------------------------------------------------------------------------
# KRA
# ---------------------------------------------------------------------------

class TestKRA:

    def test_transport_cert(self, fake, dc):
        fake.add_golden('kra/01-transport-v2.json')
        der = dc.get_transport_cert()
        # vault/transport.pem holds the DER written by vaultconfig-show
        assert der == golden_bytes('vault/transport.pem')
        assert x509.load_der_x509_certificate(der).subject.rfc4514_string() \
            == 'CN=KRA Transport Certificate,O=IPA.TEST'
        fake.add_golden('kra/02-transport-rest.json')
        v1 = client.DogtagClient(HOST, api_version='rest')
        assert v1.get_transport_cert() == der

    @pytest.mark.parametrize('env,files,server,expected', [
        (None, None, '11.9.0', 1),
        ('0', None, '11.9.0', 0),
        ('1', None, '10.3.0', 0),
        ('7', None, '11.9.0', 1),
        ('bogus', None, '11.9.0', 1),
        (None, 'KEY_WRAP_PARAMETER_SET=0\n', '11.9.0', 0),
        (None, 'export KEY_WRAP_PARAMETER_SET="1"\n', '11.9.0', 1),
        (None, None, 'garbage', 0),
    ])
    def test_keyset(self, monkeypatch, tmp_path, env, files, server,
                    expected):
        monkeypatch.delenv('KEY_WRAP_PARAMETER_SET', raising=False)
        if env is not None:
            monkeypatch.setenv('KEY_WRAP_PARAMETER_SET', env)
        conf = tmp_path / 'pki.conf'
        if files is not None:
            conf.write_text(files)
        monkeypatch.setattr(client, 'PKI_ENV_FILES',
                            (str(tmp_path / 'missing'), str(conf)))
        c = client.DogtagClient(HOST, api_version='v2')
        c._info = {'Version': server}
        assert c.kra_keyset() == expected

    def test_keyset_without_info(self, fake, monkeypatch):
        monkeypatch.setenv('KEY_WRAP_PARAMETER_SET', '1')
        fake.add('GET', '/pki/v2/info', status=500, body=b'x')
        fake.add('GET', '/pki/rest/info', status=500, body=b'x')
        c = client.DogtagClient(HOST, api_version='v2')
        assert c.kra_keyset() == 0

    def test_list_keys(self, fake, dc):
        data = fake.add_golden('kra/04-keys-v2-vstd-active.json')
        keys = dc.list_keys('ipa:/users/admin/vstd', 'active')
        assert keys == data['response']['body']['entries']
        assert client.key_id_from_info(keys[0]) == \
            '0x009eceb574abc833be24ebd321e0c8e3d2'
        data = fake.add_golden('kra/08-keys-v2-unknown-client-id.json')
        assert dc.list_keys('ipa:/shared/nosuch', 'active') == []
        fake.add_golden('kra/09-keys-v2-all.json')
        assert dc.list_keys()
        with pytest.raises(errors.CAValueError):
            dc.list_keys(status='bogus')
        with pytest.raises(errors.CAValueError):
            dc.list_keys('a\nb')

    def test_list_keys_v1_urls(self, fake):
        data = fake.add_golden('kra/05-keys-rest-vstd-active.json')
        v1 = client.DogtagClient(HOST, api_version='rest')
        [info] = v1.list_keys('ipa:/users/admin/vstd', 'active')
        assert info['keyURL'].startswith('https://dogtag1.ipa.test/kra/v1/')
        assert client.key_id_from_info(info) == \
            '0x009eceb574abc833be24ebd321e0c8e3d2'
        assert fake.calls[0].path == data['request']['path']

    def test_modify_key_status(self, fake, dc):
        data = fake.add_golden('kra/22-key-set-inactive.json')
        dc.modify_key_status('0x7618c1a5ca0c4d2f625803ddb01dc0ad',
                             'inactive')
        assert fake.calls[0].path == data['request']['path']
        assert fake.calls[0].body == b''
        fake.add_golden('kra/25-key-set-unknown.json')
        with pytest.raises(errors.KeyNotFoundException) as e:
            dc.modify_key_status('0x7fffffff', 'inactive')
        assert e.value.message == 'key not found to modify'
        with pytest.raises(errors.CAValueError):
            dc.modify_key_status('0x1', 'bogus')

    def test_archive_like_pki(self, fake, dc):
        """The archival ResourceMessage equals the 4.13.4 one."""
        wire = golden_json(
            'ipa-wire/66-vault_archive_internal-aes-pkcs1.json')
        secrets = unjson(wire['secrets_TEST_ONLY'])
        post = [e for e in wire['exchanges']
                if e['request']['path'].endswith('/agent/keyrequests')][0]
        attrs = {a['name']: a['value'] for a in
                 post['request']['body']['Attributes']['Attribute']}
        fake.add('POST', '/kra/v2/agent/keyrequests', status=201,
                 body=body_bytes(post['response']))
        result = dc.archive_encrypted_data(
            'ipa:/users/admin/vwire', 'passPhrase',
            base64.b64decode(attrs['wrappedPrivateData']),
            secrets['wrapped_session_key'],
            '{2 16 840 1 101 3 4 1 2}', secrets['nonce'])
        assert result['keyId'] == '0x00c43f87bb597be90451a768170bd8be8b'
        assert fake.calls[0].json() == post['request']['body']
        # dotted OIDs are converted to the brace notation
        dc.archive_encrypted_data(
            'ipa:/users/admin/vwire', 'passPhrase', b'x', b'k',
            constants.OID_AES128_CBC, b'0' * 16)
        sent = {a['name']: a['value'] for a in
                fake.calls[1].json()['Attributes']['Attribute']}
        assert sent['algorithmOID'] == '{2 16 840 1 101 3 4 1 2}'

    @pytest.mark.parametrize('kwargs', [
        dict(client_key_id=''), dict(data_type='symmetricKey'),
        dict(wrapped_data=b''), dict(trans_wrapped_session_key=None),
        dict(algorithm_oid='aes'), dict(nonce_iv=b''),
        dict(wrapped_data=b'x' * (client.MAX_KRA_PAYLOAD + 1)),
    ])
    def test_archive_validation(self, dc, kwargs):
        args = dict(client_key_id='ipa:/shared/x', data_type='passPhrase',
                    wrapped_data=b'x', trans_wrapped_session_key=b'k',
                    algorithm_oid=client.AES_128_CBC_OID, nonce_iv=b'n')
        args.update(kwargs)
        with pytest.raises(errors.CAValueError):
            dc.archive_encrypted_data(**args)

    def test_archive_duplicate(self, fake, dc):
        data = fake.add_golden('kra/15-archive-v2-duplicate-active.json')
        attrs = {a['name']: a['value'] for a in
                 data['request']['body']['Attributes']['Attribute']}
        with pytest.raises(errors.BadRequestException) as e:
            dc.archive_encrypted_data(
                attrs['clientKeyID'], 'passPhrase',
                base64.b64decode(attrs['wrappedPrivateData']),
                base64.b64decode(attrs['transWrappedSessionKey']),
                attrs['algorithmOID'],
                base64.b64decode(attrs['symmetricAlgorithmParams']))
        assert e.value.message == \
            'Can not archive already active existing key!'
        assert fake.calls[0].json() == data['request']['body']

    def test_retrieve_like_pki(self, fake, dc):
        wire = golden_json(
            'ipa-wire/71-vault_retrieve_internal-3des-pkcs1.json')
        secrets = unjson(wire['secrets_TEST_ONLY'])
        post = [e for e in wire['exchanges']
                if e['request']['path'].endswith('/agent/keys/retrieve')][0]
        fake.add('POST', '/kra/v2/agent/keys/retrieve',
                 body=body_bytes(post['response']))
        key_data = dc.retrieve_key(
            '0x3374b4bf465b78585b5a78220d9a97cc',
            secrets['wrapped_session_key'],
            payload_wrapping_name='AES/CBC/PKCS5Padding',
            payload_encryption_oid=client.DES_EDE3_CBC_OID)
        assert fake.calls[0].json() == post['request']['body']
        # the KRA encrypted with the requested payload OID (3DES)
        plain = client.decrypt_payload(
            base64.b64decode(key_data['wrappedPrivateData']),
            secrets['session_key'],
            base64.b64decode(key_data['nonceData']),
            client.DES_EDE3_CBC_OID)
        assert json.loads(plain)['data']

    def test_retrieve_defaults_from_keyset(self, fake, dc, monkeypatch):
        monkeypatch.setenv('KEY_WRAP_PARAMETER_SET', '0')
        dc._info = {'Version': '11.9.0'}
        fake.add('POST', '/kra/v2/agent/keys/retrieve',
                 json_body={'wrappedPrivateData': 'AA==', 'nonceData': 'AA=='})
        dc.retrieve_key('0x1', b'k')
        sent = {a['name']: a['value'] for a in
                fake.calls[0].json()['Attributes']['Attribute']}
        assert sent == {'transWrappedSessionKey': 'aw==', 'keyId': '0x1',
                        'payloadWrappingName': 'DES3/CBC/Pad',
                        'payloadEncryptionOID': '{1 2 840 113549 3 7}'}
        with pytest.raises(errors.CAValueError):
            dc.retrieve_key('0x1', b'k', payload_wrapping_name='RC4')

    def test_retrieve_errors(self, fake, dc):
        fake.add_golden('kra/19-retrieve-unknown-key.json')
        with pytest.raises(errors.KeyNotFoundException) as e:
            dc.retrieve_key('0x7fffffff', b'k', client.WRAP_AES_CBC_PAD,
                            client.AES_128_CBC_OID)
        assert e.value.message == 'key not found to recover'


class TestKRACrypto:

    def test_golden_retrieve_decrypts(self):
        """KeyData of the oracle decrypts with the recorded session key."""
        secrets = golden_json('rest/kra/secrets-TEST-ONLY.json')
        data = golden_json('rest/kra/17-retrieve-v2.json')
        body = data['response']['body']
        plain = client.decrypt_payload(
            base64.b64decode(body['wrappedPrivateData']),
            bytes.fromhex(secrets['retrieve_v2']['session_key']),
            base64.b64decode(body['nonceData']), client.AES_128_CBC_OID)
        # the KRA stores the IPA vault blob {"data": base64(secret)}
        assert base64.b64decode(json.loads(plain)['data']) == \
            secrets['archive_v2']['plaintext'].encode()
        assert client._oid_from_jss_algorithm(
            body['encryptAlgorithmOID'], None) == client.AES_128_CBC_OID

    def test_golden_archive_matches_our_encryption(self):
        secrets = golden_json('rest/kra/secrets-TEST-ONLY.json')
        data = golden_json('rest/kra/14-archive-v2.json')
        attrs = {a['name']: a['value'] for a in
                 data['request']['body']['Attributes']['Attribute']}
        archive = secrets['archive_v2']
        blob = json.dumps({'data': base64.b64encode(
            archive['plaintext'].encode()).decode()}).encode()
        encrypted = client.encrypt_payload(
            blob,
            bytes.fromhex(archive['session_key']),
            bytes.fromhex(archive['iv']), client.AES_128_CBC_OID)
        assert base64.b64encode(encrypted).decode() == \
            attrs['wrappedPrivateData']
        # the session key was PKCS#1 v1.5 wrapped with the transport key
        key, _cert = transport_key()
        session = key.decrypt(
            base64.b64decode(attrs['transWrappedSessionKey']),
            asym_padding.PKCS1v15())
        assert session.hex() == archive['session_key']

    @pytest.mark.parametrize('scheme', ['pkcs1', 'oaep'])
    def test_wrap_session_key(self, scheme):
        key, cert = transport_key()
        session = client.generate_session_key()
        assert len(session) == 16
        wrapped = client.wrap_session_key(
            cert.public_bytes(x509.Encoding.DER), session, scheme)
        if scheme == 'pkcs1':
            pad = asym_padding.PKCS1v15()
        else:
            pad = asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(), label=None)
        assert key.decrypt(wrapped, pad) == session
        with pytest.raises(errors.CAValueError):
            client.wrap_session_key(cert, session, 'rsa-raw')

    def test_des3_parameters(self):
        assert len(client.generate_session_key(
            client.DES_EDE3_CBC_OID)) == 24
        assert len(client.generate_nonce_iv(client.DES_EDE3_CBC_OID)) == 8
        assert client.keyset_parameters(0) == (
            '{1 2 840 113549 3 7}', 'DES3/CBC/Pad')
        assert client.keyset_parameters(1) == (
            '{2 16 840 1 101 3 4 1 2}', 'AES/CBC/PKCS5Padding')
        with pytest.raises(errors.CAValueError):
            client.keyset_parameters(2)
        with pytest.raises(errors.CAValueError):
            client.generate_session_key('{1 2 3}')

    def test_payload_roundtrip_and_errors(self):
        key = client.generate_session_key()
        iv = client.generate_nonce_iv()
        ct = client.encrypt_payload(b'secret', key, iv)
        assert client.decrypt_payload(ct, key, iv) == b'secret'
        with pytest.raises(errors.DecryptionError):
            client.decrypt_payload(ct, os.urandom(16), iv)
        with pytest.raises(errors.DecryptionError):
            client.decrypt_payload(ct[:-1], key, iv)
        with pytest.raises(errors.CAValueError):
            client.encrypt_payload(b'x', b'short', iv)
        with pytest.raises(errors.CAValueError):
            client.encrypt_payload('text', key, iv)


class FakeKRA:
    """Minimal KRA: unwraps session keys with the golden transport key."""

    def __init__(self, fake, accept=('pkcs1', 'oaep')):
        self.key, self.cert = transport_key()
        self.accept = accept
        self.records = {}
        self.attempts = []
        transport = golden_json('rest/kra/01-transport-v2.json')
        fake.add('GET', '/kra/v2/config/cert/transport',
                 json_body=transport['response']['body'])
        fake.add_response('POST', '/kra/v2/agent/keyrequests', self.archive)
        fake.add_response('POST', '/kra/v2/agent/keys/retrieve',
                          self.retrieve)

    def _unwrap(self, b64):
        # OAEP first: PKCS#1 v1.5 decryption uses implicit rejection on
        # current OpenSSL and "succeeds" with random data for OAEP input
        wrapped = base64.b64decode(b64)
        oaep = asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(), label=None)
        try:
            session = self.key.decrypt(wrapped, oaep)
            scheme = 'oaep'
        except ValueError:
            session = self.key.decrypt(wrapped, asym_padding.PKCS1v15())
            scheme = 'pkcs1'
        self.attempts.append(scheme)
        if scheme in self.accept and len(session) in (16, 24):
            return session
        return None

    @staticmethod
    def _error(message):
        return {'status': 500, 'body': json.dumps({
            'Attributes': {'Attribute': []},
            'ClassName': 'com.netscape.certsrv.base.PKIException',
            'Code': 500, 'Message': message}).encode()}

    def archive(self, call):
        attrs = {a['name']: a['value'] for a in
                 call.json()['Attributes']['Attribute']}
        session = self._unwrap(attrs['transWrappedSessionKey'])
        if session is None:
            return self._error('Unable to decrypt passphrase')
        oid = attrs['algorithmOID']
        self.records[attrs['clientKeyID']] = client.decrypt_payload(
            base64.b64decode(attrs['wrappedPrivateData']), session,
            base64.b64decode(attrs['symmetricAlgorithmParams']), oid)
        return {'status': 201, 'body': json.dumps(
            {'requestId': '0x1', 'keyId': '0x01'}).encode()}

    def retrieve(self, call):
        attrs = {a['name']: a['value'] for a in
                 call.json()['Attributes']['Attribute']}
        session = self._unwrap(attrs['transWrappedSessionKey'])
        if session is None:
            return self._error('Unable to unwrap session key')
        oid = attrs['payloadEncryptionOID']
        iv = client.generate_nonce_iv(oid)
        data = client.encrypt_payload(self.records[attrs['keyId']],
                                      session, iv, oid)
        return {'status': 200, 'body': json.dumps({
            'wrappedPrivateData': base64.b64encode(data).decode(),
            'nonceData': base64.b64encode(iv).decode(),
            'encryptAlgorithmOID': 'AES/CBC/PKCS5Padding/128',
            'type': 'passPhrase'}).encode()}


class TestKRARoundTrip:

    @pytest.fixture(autouse=True)
    def _keyset(self, monkeypatch, dc):
        monkeypatch.setenv('KEY_WRAP_PARAMETER_SET', '1')
        dc._info = {'Version': '11.9.0'}

    def test_roundtrip_pkcs1(self, fake, dc):
        kra = FakeKRA(fake)
        dc.archive_data('ipa:/shared/x', b'payload')
        kra.records['0x01'] = kra.records['ipa:/shared/x']
        assert dc.retrieve_data('0x01') == b'payload'
        assert kra.attempts == ['pkcs1', 'pkcs1']

    def test_oaep_fallback_like_dogtag_with_oaep(self, fake, dc):
        """A KRA that only accepts OAEP: one PKCS#1 failure, then OAEP."""
        kra = FakeKRA(fake, accept=('oaep',))
        dc.archive_data('ipa:/shared/x', b'payload')
        assert kra.attempts == ['pkcs1', 'oaep']
        kra.records['0x01'] = b'payload'
        assert dc.retrieve_data('0x01') == b'payload'

    def test_explicit_scheme_has_no_retry(self, fake, dc):
        FakeKRA(fake, accept=('oaep',))
        with pytest.raises(errors.PKIException):
            dc.archive_data('ipa:/shared/x', b'payload', use_oaep=False)
        dc.archive_data('ipa:/shared/x', b'payload', use_oaep=True)

    def test_des3(self, fake, dc, monkeypatch):
        monkeypatch.setenv('KEY_WRAP_PARAMETER_SET', '0')
        kra = FakeKRA(fake)
        dc.archive_data('ipa:/shared/x', b'payload')
        sent = {a['name']: a['value'] for a in
                [c for c in fake.calls if c.method == 'POST'][0].json()[
                    'Attributes']['Attribute']}
        assert sent['algorithmOID'] == '{1 2 840 113549 3 7}'
        assert len(base64.b64decode(sent['symmetricAlgorithmParams'])) == 8
        assert kra.records['ipa:/shared/x'] == b'payload'

    def test_retrieve_rejects_other_payload_algorithm(self, fake, dc):
        FakeKRA(fake)
        fake.routes[('POST', '/kra/v2/agent/keys/retrieve')] = [{
            'status': 200, 'body': json.dumps({
                'wrappedPrivateData': 'AAAAAAAAAAAAAAAAAAAAAA==',
                'nonceData': 'AAAAAAAAAAA=',
                'encryptAlgorithmOID': 'DESede/CBC/PKCS5Padding/168'}
            ).encode()}]
        with pytest.raises(client.ResponseError):
            dc.retrieve_data('0x01')


# ---------------------------------------------------------------------------
# ACME and legacy servlets
# ---------------------------------------------------------------------------

class TestLegacy:

    def test_acme(self, fake, dc):
        data = fake.add_golden('acme-admin/04-disable.json')
        fake.add_golden('acme-admin/07-enable.json')
        dc.acme_disable()
        dc.acme_enable()
        assert [c.path for c in fake.calls] == ['/acme/disable',
                                                '/acme/enable']
        assert fake.calls[0].headers['Content-Type'] == \
            data['request']['headers'][4][1]

    def test_acme_status(self, fake, dc):
        fake.add_golden('acme-admin/01-directory-https.json')
        assert dc.acme_status() is True
        fake.routes.clear()
        fake.add_golden('acme-admin/05-directory-while-disabled.json')
        assert dc.acme_status() is False
        fake.routes.clear()
        fake.add('GET', '/acme/directory', status=500, body=b'x')
        assert dc.acme_status() is False
        fake.routes.clear()
        fake.add_response('GET', '/acme/directory',
                          requests.exceptions.ConnectionError('x'))
        with pytest.raises(errors.CAConnectionError):
            dc.acme_status()

    def test_update_crl(self, fake, monkeypatch):
        c = client.DogtagClient(HOST, port=8443, api_version='v2')
        data = fake.add_golden('legacy/11-updateCRL-8443.json')
        assert c.update_crl(wait=True) == {'crlIssuingPoint': 'MasterCRL',
                                           'crlPublished': 'Success'}
        call = fake.calls[0]
        assert call.port == 8443
        assert call.body.decode() == data['request']['body']
        assert call.headers['Content-Type'] == \
            'application/x-www-form-urlencoded'
        fake.routes.clear()
        fake.add_golden('legacy/12-updateCRL-nowait-8443.json')
        assert c.update_crl(wait='false') == {
            'crlIssuingPoint': 'MasterCRL', 'crlUpdate': 'Scheduled'}
        with pytest.raises(errors.CAValueError):
            c.update_crl(wait='maybe')

    def test_update_crl_failure(self, fake):
        c = client.DogtagClient(HOST, port=8443, api_version='v2')
        fake.add_golden('legacy/14-updateCRL-anonymous-8443.json')
        with pytest.raises(client.CMSError) as e:
            c.update_crl()
        assert e.value.request_status == client.CMS_STATUS_EXCEPTION
        assert str(e.value) == ('EXCEPTION (You did not provide a valid '
                                'certificate for this operation)')
        assert e.value.authority == 'Certificate Manager'

    def test_update_crl_not_proxied(self, fake):
        fake.add_golden('legacy/15-updateCRL-443-not-proxied.json')
        with pytest.raises(client.HTTPStatusError) as e:
            client.DogtagClient(HOST).update_crl()
        assert e.value.code == 404

    @pytest.mark.parametrize('body', [
        b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><xml/>',
        b'<xml><header>',
        b'<xml><fixed><requestStatus>x</requestStatus></fixed></xml>',
    ])
    def test_update_crl_bad_xml(self, fake, body):
        fake.add('POST', '/ca/agent/ca/updateCRL', body=body)
        with pytest.raises(client.ResponseError):
            client.DogtagClient(HOST).update_crl()

    def test_update_crl_error_details(self, fake):
        fake.add('POST', '/ca/agent/ca/updateCRL', body=(
            b'<xml><header/><fixed><errorDetails>bad</errorDetails>'
            b'</fixed><records><record><errorDescription>d1'
            b'</errorDescription></record></records></xml>'))
        with pytest.raises(client.CMSError) as e:
            client.DogtagClient(HOST).update_crl()
        assert e.value.request_status == client.CMS_STATUS_ERROR
        assert e.value.descriptions == ['d1']
        assert str(e.value) == 'ERROR (bad)'

    def test_get_status(self, fake):
        fake.add_golden('legacy/06-getStatus-443.json')
        assert client.DogtagClient(HOST).get_status() == 'running'
        fake.add('GET', '/kra/admin/kra/getStatus', body=(
            b'<?xml version="1.0"?><XMLResponse><State>1</State>'
            b'<Status>starting</Status></XMLResponse>'))
        assert client.DogtagClient(HOST).get_status('kra') == 'starting'
        fake.add('GET', '/ca/admin/ca/getStatus', body=b'{"x": 1}')
        fake.routes[('GET', '/ca/admin/ca/getStatus')] = [
            {'status': 200, 'body': b'{"x": 1}'}]
        with pytest.raises(client.ResponseError):
            client.DogtagClient(HOST).get_status()

    def test_get_cert_chain(self, fake):
        fake.add_golden('legacy/09-getCertChain-443.json')
        chain = client.DogtagClient(HOST).get_cert_chain()
        with open(golden_path('certs/ipa-ca.pem'), 'rb') as f:
            ca = x509.load_pem_x509_certificate(f.read())
        assert chain == [ca.public_bytes(x509.Encoding.DER)]

    def test_get_cert_chain_xml(self, fake):
        data = golden_json('rest/legacy/08-getCertChain-xml-8080.json')
        fake.add('GET', '/ca/ee/ca/getCertChain',
                 body=body_bytes(data['response']))
        assert len(client.DogtagClient(HOST).get_cert_chain()) == 1


# ---------------------------------------------------------------------------
# error mapping (4.13.4 parity)
# ---------------------------------------------------------------------------

def _pki(cls, message, code=None, http_message=None):
    exc = cls(message, code=code)
    exc.http_message = http_message
    return exc


HTTP_404 = '404 Client Error: 404 for url: https://h:443/x'


class TestIpaError:

    @pytest.mark.parametrize('exc,operation,cls,text', [
        (_pki(errors.CertNotFoundException, 'Certificate ID 0x1f not found'),
         'get_certificate', ipa_errors.NotFound,
         'Certificate ID 0x1f not found'),
        (_pki(errors.PKIException, 'boom'), 'get_certificate',
         ipa_errors.CertificateOperationError,
         'Certificate operation cannot be completed: Unable to communicate '
         'with CMS (Failed to retrieve certificate: boom)'),
        (_pki(errors.BadRequestException,
              'certificate #9dfd has already been revoked'),
         'revoke_certificate', ipa_errors.CertificateOperationError,
         'Certificate operation cannot be completed: Unable to communicate '
         'with CMS (certificate 0x9dfd has already been revoked)'),
        (_pki(errors.ConflictingOperationException, 'CA not enabled: x'),
         'request_certificate', ipa_errors.CertificateOperationError,
         'Certificate operation cannot be completed: CA not enabled: x'),
        (_pki(errors.CertNotFoundException, 'Certificate ID 0x1f not found'),
         'take_certificate_off_hold', ipa_errors.NotFound,
         'Certificate ID 0x1f not found'),
        (_pki(errors.RequestNotFoundException, 'Request ID 0x1 not found'),
         'check_request_status', ipa_errors.NotFound,
         'Request ID 0x1 not found'),
        (client.HTTPStatusError('500 Server Error: x for url: u', code=500),
         'check_request_status', ipa_errors.CertificateOperationError,
         'Certificate operation cannot be completed: 500 Server Error: x '
         'for url: u (500)'),
        (_pki(client.HTTPStatusError, HTTP_404, code=401,
              http_message=HTTP_404), 'login',
         ipa_errors.RemoteRetrieveError,
         'PKI API login failed: invalid authentication'),
        (_pki(errors.ForbiddenException, 'Authorization Error',
              http_message='403 Client Error: 403 for url: u'), 'login',
         ipa_errors.RemoteRetrieveError, '403 Client Error: 403 for url: u'),
        (errors.CAConnectionError('refused'), 'login',
         ipa_errors.RemoteRetrieveError, 'refused'),
        (_pki(errors.ConflictingOperationException, 'Profile already '
              'enabled'), 'enable_profile', ipa_errors.RemoteRetrieveError,
         'Profile already enabled'),
        (_pki(errors.ProfileNotFoundException, 'Profile ID x not found'),
         'disable_profile', ipa_errors.NotFound, 'Profile ID x not found'),
        (_pki(errors.BadRequestException, 'Unable to create profile: '
              'Missing class ID'), 'create_profile', ipa_errors.NotFound,
         'Unable to create profile: Missing class ID'),
        (_pki(errors.ResourceNotFoundException, 'CA "x" not found'),
         'read_ca', ipa_errors.NotFound, 'CA "x" not found'),
        (_pki(errors.BadRequestException, 'Bad AuthorityID: x'), 'read_ca',
         ipa_errors.NotFound, 'Bad AuthorityID: x'),
        (_pki(errors.ForbiddenException, 'Cannot disable the host CA'),
         'disable_ca', ipa_errors.CertificateOperationError,
         'Certificate operation cannot be completed: Cannot disable the '
         'host CA'),
        # subclasses of the not-found classes are no NotFound (4.13.4
        # compared exact types)
        (_pki(errors.CertNotFoundException, 'nope'), 'read_ca',
         ipa_errors.CertificateOperationError,
         'Certificate operation cannot be completed: nope'),
        (_pki(errors.ForbiddenException, 'Authorization Error',
              http_message='403 Client Error: 403 for url: u'),
         'delete_domain', ipa_errors.RemoteRetrieveError,
         '403 Client Error: 403 for url: u'),
        (_pki(errors.PKIException, 'Unable to decrypt passphrase'),
         'archive_key', ipa_errors.EncodingError,
         'Unable to archive key: Unable to decrypt passphrase'),
        (_pki(errors.KeyNotFoundException, 'key not found to recover'),
         'retrieve_key', ipa_errors.EncodingError,
         'Unable to retrieve key: key not found to recover'),
        (errors.CAConnectionError('down'), 'archive_key',
         ipa_errors.NetworkError, None),
        (_pki(errors.PKIException, 'x'), 'list_keys',
         ipa_errors.RemoteRetrieveError, 'x'),
        (_pki(client.HTTPStatusError, HTTP_404, code=404), 'updateCRL',
         ipa_errors.NotFound, 'Unable to communicate with CMS (404)'),
        (client.CMSError(7, 'no cert'), 'updateCRL',
         ipa_errors.CertificateOperationError,
         'Certificate operation cannot be completed: EXCEPTION (no cert)'),
        (errors.CAConnectionError('down'), 'updateCRL',
         ipa_errors.NetworkError, None),
        (_pki(errors.ResourceNotFoundException, 'gone'), 'whatever',
         ipa_errors.NotFound, 'gone'),
        (errors.CAConnectionError('down'), 'whatever',
         ipa_errors.NetworkError, None),
        (ValueError('odd'), 'whatever', ipa_errors.CertificateOperationError,
         'Certificate operation cannot be completed: odd'),
    ])
    def test_mapping(self, exc, operation, cls, text):
        error = client.ipa_error(exc, operation)
        assert type(error) is cls
        if text is not None:
            assert str(error) == text

    def test_public_errors_pass_through(self):
        error = ipa_errors.NotFound(reason='x')
        assert client.ipa_error(error, 'read_ca') is error

    def test_bad_operation(self):
        with pytest.raises(errors.CAValueError):
            client.ipa_error(ValueError('x'), '')

    def test_cms_error(self):
        assert isinstance(client.cms_error(detail=404), ipa_errors.NotFound)
        assert str(client.cms_error()) == (
            'Certificate operation cannot be completed: Unable to '
            'communicate with CMS')
        assert client.cms_request_status_to_string(9) == 'unknown(9)'


# ---------------------------------------------------------------------------
# server-context scenario runner (shared with the plugin tests)
# ---------------------------------------------------------------------------
#
# Server plugins read the global ``api.env`` (realm, basedn) at import time,
# so the backends are exercised in a subprocess that bootstraps a server
# context API with ``pki`` blocked; the results come back as JSON.

TREE_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))


def jsonable(value):
    """JSON form of IPA results (bytes -> ``{"__base64__"}``, DN -> str)."""
    if isinstance(value, bytes):
        return {'__base64__': base64.b64encode(value).decode('ascii')}
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


def call_record(call):
    """JSON form of a recorded :class:`Call`."""
    body = None
    if call.body:
        try:
            body = json.loads(call.body.decode('utf-8'))
        except ValueError:
            body = call.body.decode('utf-8', 'replace')
    return {'method': call.method, 'path': call.path, 'port': call.port,
            'host': call.host, 'body': body,
            'accept': call.headers.get('Accept'),
            'content_type': call.headers.get('Content-Type')}


def bootstrap_server_api(confdir, ra_plugin='dogtag'):
    """Bootstrap and finalize the global API in server context."""
    from ipalib import api
    api.bootstrap(in_server=True, context='server', confdir=confdir,
                  ra_plugin=ra_plugin, realm='IPA.TEST', domain='ipa.test',
                  basedn='dc=ipa,dc=test', host='ipa1.ipa.test',
                  ca_host=HOST, log=None)
    api.finalize()
    return api


def execute_scenarios(scenarios, confdir, out, setup=None):
    """Run ``{name: (golden, routes, function)}`` and write JSON to *out*.

    Each scenario gets a fresh :class:`FakeCA` loaded with the exchanges of
    its golden capture and the extra ``routes`` (golden REST names or
    callables taking the fake); ``function(api, golden, fake)`` calls the
    backend. ``setup(api)`` runs once after the API is finalized.
    """
    import traceback
    from ipalib import errors as public_errors
    api = bootstrap_server_api(confdir)
    if setup is not None:
        setup(api)
    from ipaserver.plugins import dogtag
    dogtag.find_providing_server = lambda *args, **kwargs: HOST
    results = {}
    for name, (golden_name, routes, function) in scenarios.items():
        golden = golden_json(golden_name) if golden_name else None
        fake = FakeCA()
        fake.handler = session_handler
        if golden and 'exchanges' in golden:
            for exchange in golden['exchanges']:
                fake.add_exchange(exchange)
        elif golden and 'request' in golden:
            fake.add_exchange(golden)
        for route in routes:
            if callable(route):
                route(fake)
            else:
                fake.add_golden(route)
        client.DogtagClient._make_adapter = lambda self, fake=fake: fake
        record = {}
        try:
            record['result'] = jsonable(function(api, golden, fake))
        except Exception as e:
            record['error'] = {'class': type(e).__name__,
                               'errno': getattr(e, 'errno', None),
                               'message': str(e)}
            if not isinstance(e, public_errors.PublicError):
                record['error']['traceback'] = traceback.format_exc()
        record['calls'] = [call_record(c) for c in fake.calls]
        results[name] = record
    with open(out, 'w', encoding='utf-8') as f:
        json.dump(results, f)


def run_scenarios(module_name, tmpdir):
    """Run ``<module>.subprocess_main`` in a server-context subprocess."""
    import subprocess
    import sys
    confdir = os.path.join(str(tmpdir), 'etc')
    os.mkdir(confdir)
    out = os.path.join(str(tmpdir), 'results.json')
    code = ("import sys\n"
            "sys.modules['pki'] = None\n"
            "import importlib\n"
            "importlib.import_module(sys.argv[1]).subprocess_main(\n"
            "    sys.argv[2], sys.argv[3])\n")
    env = dict(os.environ)
    env['PYTHONPATH'] = os.pathsep.join(
        p for p in (TREE_ROOT, env.get('PYTHONPATH')) if p)
    env['KEY_WRAP_PARAMETER_SET'] = '1'
    env['TZ'] = 'Europe/Zurich'
    proc = subprocess.run(
        [sys.executable, '-c', code, module_name, confdir, out],
        env=env, cwd=str(tmpdir), capture_output=True, timeout=600,
        check=False)
    if proc.returncode != 0:
        pytest.fail('scenario runner failed:\n%s\n%s' % (
            proc.stdout.decode('utf-8', 'replace')[-4000:],
            proc.stderr.decode('utf-8', 'replace')[-8000:]))
    with open(out, 'r', encoding='utf-8') as f:
        return json.load(f)


def golden_calls(golden, prefixes):
    """Significant golden requests whose path starts with *prefixes*."""
    calls = []
    for exchange in golden['exchanges']:
        request = exchange['request']
        path = request['path']
        if path.startswith('/pki/') or '/account/log' in path:
            continue
        if not path.startswith(tuple(prefixes)):
            continue
        calls.append((request['method'], path, request.get('body')))
    return calls


def ng_calls(record):
    """Significant requests a scenario sent (method, path, body)."""
    return [(c['method'], c['path'], c['body']) for c in record['calls']
            if not (c['path'].startswith('/pki/') or
                    '/account/log' in c['path'])]
