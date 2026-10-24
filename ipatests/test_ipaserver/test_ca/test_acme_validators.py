#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of ``ipaserver.ca.acme.validators`` (http-01, dns-01, SSRF;
``doc/ng/ca-design.md`` 10.6, 17.3).

Everything runs offline: a raw HTTP(S) server on 127.0.0.1, fake
resolvers and connectors, and a tiny UDP DNS server built with dnspython.
"""

import base64
import datetime
import hashlib
import ipaddress
import os
import socket
import ssl
import threading
import time

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset
import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from ipaserver.ca import errors
from ipaserver.ca.acme import validators

TOKEN = 'L93HW1s8dn6u3ylhcq8QIw'
THUMBPRINT = '4EcEl0HBhX4kAC4BqBBlMG57OwsGRocmJegjRPaj3Ag'
KEY_AUTHORIZATION = TOKEN + '.' + THUMBPRINT
CHALLENGE_PATH = '/.well-known/acme-challenge/' + TOKEN
IDENTIFIER = 'web1.ipa.test'
PUBLIC_V4 = '192.0.2.10'
PUBLIC_V6 = '2001:db8::10'


def dns01_value(key_authorization=KEY_AUTHORIZATION):
    return base64.urlsafe_b64encode(hashlib.sha256(
        key_authorization.encode()).digest()).rstrip(b'=')


@pytest.fixture(autouse=True)
def no_system_resolver(monkeypatch):
    """Tests must never query the resolvers of /etc/resolv.conf (the test
    container inherits non-test name servers)."""
    def forbidden(*args, **kwargs):
        raise AssertionError("system resolver used in a test")
    monkeypatch.setattr(validators, '_system_resolver', forbidden)
    monkeypatch.setattr(dns.resolver.Resolver, 'read_resolv_conf',
                        forbidden)


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------

@pytest.fixture
def acme_config(ca_config_factory):
    """``make(**acme_options)`` -> CAConfig with ``[acme]`` overrides."""
    def make(**options):
        return ca_config_factory({'acme': {k: str(v)
                                           for k, v in options.items()}})
    return make


LOCAL_ALLOWED = {'validation_allow_networks': '127.0.0.0/8'}


# ---------------------------------------------------------------------------
# fakes
# ---------------------------------------------------------------------------

class FakeResolver:
    """``callable(name) -> [addresses]``; a list of lists is consumed one
    answer per call (DNS rebinding), unknown names raise KeyError."""

    def __init__(self, mapping):
        self.mapping = {k: list(v) for k, v in mapping.items()}
        self.calls = []

    def __call__(self, name):
        self.calls.append(name)
        answers = self.mapping[name]
        if answers and isinstance(answers[0], (list, tuple)):
            if len(answers) > 1:
                return list(answers.pop(0))
            return list(answers[0])
        return list(answers)

    def count(self, name):
        return self.calls.count(name)


class FakeConnector:
    """Records calls and answers from a script of responses."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, address, port, host, path, tls, timeout, max_body):
        self.calls.append({'address': address, 'port': port, 'host': host,
                           'path': path, 'tls': tls, 'timeout': timeout,
                           'max_body': max_body})
        response = self.responses.pop(0) if len(self.responses) > 1 \
            else self.responses[0]
        if isinstance(response, BaseException):
            raise response
        if callable(response):
            return response(address, port, host, path)
        return response


def ok_response(body=KEY_AUTHORIZATION.encode()):
    return (200, [('content-type', 'text/plain')], body)


def redirect(location, status=302):
    return (status, [('location', location)], b'')


def http01(config, resolver, connector, **kwargs):
    return validators.HTTP01Validator(config, resolver=resolver,
                                      connector=connector, **kwargs)


# ---------------------------------------------------------------------------
# raw HTTP(S) test server
# ---------------------------------------------------------------------------

class RawServer:
    """Accepts connections on 127.0.0.1 and runs ``responder(conn,
    request_bytes)`` for each; records requests and TLS SNI names."""

    def __init__(self, responder, tls_context=None, family=socket.AF_INET,
                 host='127.0.0.1'):
        self.responder = responder
        self.tls_context = tls_context
        self.requests = []
        self.sni = []
        self.sock = socket.socket(family, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        if tls_context is not None:
            tls_context.sni_callback = self._sni
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _sni(self, sslobj, name, context):
        self.sni.append(name)

    def _run(self):
        while not self.stop.is_set():
            try:
                conn, _addr = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(5)
            if self.tls_context is not None:
                conn = self.tls_context.wrap_socket(conn, server_side=True)
            data = b''
            while b'\r\n\r\n' not in data and len(data) < 65536:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            self.requests.append(data)
            self.responder(conn, data)
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stop.set()
        self.thread.join(2)
        self.sock.close()

    def header(self, index, name):
        lines = self.requests[index].decode('latin-1').split('\r\n')
        for line in lines[1:]:
            key, _sep, value = line.partition(':')
            if key.lower() == name.lower():
                return value.strip()
        return None

    def request_line(self, index):
        return self.requests[index].decode('latin-1').split('\r\n')[0]


def static(status_line, headers=(), body=b''):
    def respond(conn, request):
        head = status_line + '\r\n' + ''.join(
            '%s: %s\r\n' % h for h in headers) + '\r\n'
        conn.sendall(head.encode('latin-1') + body)
    return respond


def text_200(body=KEY_AUTHORIZATION.encode()):
    return static('HTTP/1.1 200 OK', [('Content-Length', len(body))],
                  body)


@pytest.fixture
def server_factory():
    servers = []

    def make(responder, **kwargs):
        server = RawServer(responder, **kwargs)
        servers.append(server)
        return server
    yield make
    for server in servers:
        server.close()


def port_mapper(mapping):
    """Default connector with the http-01 port 80 mapped to a test port."""
    def connector(address, port, host, path, tls, timeout, max_body):
        return validators.fetch(address, mapping.get(port, port), host,
                                path, tls, timeout, max_body)
    return connector


@pytest.fixture(scope='module')
def tls_server_context():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                         'web1.ipa.test')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        cert_path = os.path.join(tmp, 'cert.pem')
        key_path = os.path.join(tmp, 'key.pem')
        with open(cert_path, 'wb') as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(key_path, 'wb') as f:
            f.write(key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))

        def make():
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert_path, key_path)
            return context
        contexts = [make() for _i in range(4)]
    return contexts


# ---------------------------------------------------------------------------
# AddressPolicy
# ---------------------------------------------------------------------------

class TestAddressPolicy:
    @pytest.mark.parametrize('address', [
        '127.0.0.1', '127.255.0.9', '0.0.0.0', '0.1.2.3', '169.254.169.254',
        '224.0.0.1', '239.255.255.250', '240.0.0.1', '255.255.255.255',
        '::', '::1', 'fe80::1', 'ff02::1', '::ffff:127.0.0.1',
        '::ffff:169.254.169.254', ipaddress.ip_address('127.0.0.2')])
    def test_default_deny(self, ca_config, address):
        policy = validators.AddressPolicy.from_config(ca_config)
        assert not policy.is_allowed(address)

    @pytest.mark.parametrize('address', [
        PUBLIC_V4, PUBLIC_V6, '10.1.2.3', '172.16.0.1', '192.168.1.1',
        '::ffff:192.0.2.10', 'fd00::1'])
    def test_default_allow(self, ca_config, address):
        policy = validators.AddressPolicy.from_config(ca_config)
        assert policy.is_allowed(address)

    def test_allow_overrides_deny(self, acme_config):
        policy = validators.AddressPolicy.from_config(
            acme_config(validation_allow_networks='127.0.0.0/8,::1/128'))
        assert policy.is_allowed('127.0.0.1')
        assert policy.is_allowed('::ffff:127.0.0.1')
        assert policy.is_allowed('::1')
        assert not policy.is_allowed('169.254.1.1')
        assert policy.is_explicitly_allowed('127.0.0.5')
        assert not policy.is_explicitly_allowed('192.0.2.1')

    def test_custom_deny(self, acme_config):
        policy = validators.AddressPolicy.from_config(
            acme_config(validation_deny_networks='10.0.0.0/8'))
        assert not policy.is_allowed('10.9.9.9')
        # replacing the list also drops the defaults
        assert policy.deny_networks == (ipaddress.ip_network('10.0.0.0/8'),)

    @pytest.mark.parametrize('value', ['not-an-ip', '', '1.2.3.4.5',
                                       'fe80::1%eth0', None, '256.1.1.1'])
    def test_invalid_addresses_refused(self, value):
        policy = validators.AddressPolicy((), (), deny_local=False)
        assert not policy.is_allowed(value)
        assert not policy.is_explicitly_allowed(value)

    def test_deny_local_bind_test(self):
        policy = validators.AddressPolicy((), (), deny_local=True)
        assert not policy.is_allowed('127.0.0.1')
        assert policy.is_allowed(PUBLIC_V4)
        assert validators.AddressPolicy((), (), deny_local=False) \
            .is_allowed('127.0.0.1')

    def test_deny_local_own_interface(self):
        """An address of this host (not loopback) is refused."""
        try:
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            probe.connect(('192.0.2.1', 9))
            own = probe.getsockname()[0]
            probe.close()
        except OSError:
            pytest.skip('no IPv4 route in the test container')
        if own.startswith('127.'):
            pytest.skip('only loopback available')
        assert validators.is_local_address(own)
        policy = validators.AddressPolicy((), (), deny_local=True)
        assert not policy.is_allowed(own)
        allowed = validators.AddressPolicy(
            (), ['%s/32' % own], deny_local=True)
        assert allowed.is_allowed(own)

    def test_local_addresses(self):
        policy = validators.AddressPolicy((), (), deny_local=True,
                                          local_addresses=[PUBLIC_V4])
        assert not policy.is_allowed(PUBLIC_V4)
        assert not policy.is_allowed('::ffff:192.0.2.10')
        assert not policy.is_allowed(
            '192.0.2.11',
            local_addresses={ipaddress.ip_address('192.0.2.11')})
        assert policy.is_allowed('192.0.2.12')

    def test_is_local_address(self):
        assert validators.is_local_address('127.0.0.1')
        assert not validators.is_local_address(PUBLIC_V4)
        assert not validators.is_local_address(PUBLIC_V6)


# ---------------------------------------------------------------------------
# http-01 against a real local server
# ---------------------------------------------------------------------------

def resolver_local():
    return FakeResolver({IDENTIFIER: ['127.0.0.1']})


class TestHTTP01LocalServer:
    def validate(self, config, server, resolver=None, **extra):
        validator = http01(config, resolver or resolver_local(),
                           port_mapper({80: server.port}), **extra)
        return validator.validate(IDENTIFIER, TOKEN, KEY_AUTHORIZATION)

    def test_valid(self, acme_config, server_factory):
        server = server_factory(text_200())
        result = self.validate(acme_config(**LOCAL_ALLOWED), server)
        assert result.valid, result.error and result.error.detail
        assert result.error is None
        assert server.request_line(0) == 'GET %s HTTP/1.1' % CHALLENGE_PATH
        # the test maps port 80 to the server port, hence the port suffix
        assert server.header(0, 'Host') == '%s:%d' % (IDENTIFIER,
                                                      server.port)
        assert server.header(0, 'Connection') == 'close'
        assert server.header(0, 'Accept-Encoding') == 'identity'

    @pytest.mark.parametrize('body', [
        KEY_AUTHORIZATION + '\n', KEY_AUTHORIZATION + '\r\n',
        '  ' + KEY_AUTHORIZATION + ' \t\n', '\x00' + KEY_AUTHORIZATION])
    def test_whitespace_trimmed_like_dogtag(self, acme_config,
                                            server_factory, body):
        server = server_factory(text_200(body.encode()))
        assert self.validate(acme_config(**LOCAL_ALLOWED), server).valid

    def test_wrong_body(self, acme_config, server_factory):
        server = server_factory(text_200(b'secret-internal-data'))
        result = self.validate(acme_config(**LOCAL_ALLOWED), server)
        assert not result.valid
        assert isinstance(result.error, errors.IncorrectResponse)
        assert result.error.detail.startswith(
            'Unable to validate HTTP-01 challenge at http://%s%s\n'
            % (IDENTIFIER, CHALLENGE_PATH))
        # the body is never echoed (no SSRF read-back channel)
        assert 'secret' not in result.error.detail

    def test_not_found(self, acme_config, server_factory):
        server = server_factory(static('HTTP/1.1 404 Not Found',
                                       [('Content-Length', '9')],
                                       b'not found'))
        result = self.validate(acme_config(**LOCAL_ALLOWED), server)
        assert isinstance(result.error, errors.IncorrectResponse)
        assert 'HTTP status 404' in result.error.detail

    def test_content_length_too_large(self, acme_config, server_factory):
        server = server_factory(static('HTTP/1.1 200 OK',
                                       [('Content-Length', '100000')],
                                       b'x' * 1000))
        result = self.validate(
            acme_config(http01_max_body=128, **LOCAL_ALLOWED), server)
        assert isinstance(result.error, errors.IncorrectResponse)
        assert 'exceeds 128 bytes' in result.error.detail

    def test_close_delimited_body(self, acme_config, server_factory):
        server = server_factory(static('HTTP/1.0 200 OK', [],
                                       KEY_AUTHORIZATION.encode()))
        assert self.validate(acme_config(**LOCAL_ALLOWED), server).valid

    def test_close_delimited_too_large(self, acme_config, server_factory):
        server = server_factory(static('HTTP/1.0 200 OK', [],
                                       b'x' * 20000))
        result = self.validate(
            acme_config(http01_max_body=128, **LOCAL_ALLOWED), server)
        assert isinstance(result.error, errors.IncorrectResponse)

    def test_chunked(self, acme_config, server_factory):
        ka = KEY_AUTHORIZATION.encode()
        body = (b'%x;ext=1\r\n%s\r\n%x\r\n%s\r\n0\r\nX-Trailer: y\r\n\r\n'
                % (10, ka[:10], len(ka) - 10, ka[10:]))
        server = server_factory(static('HTTP/1.1 200 OK',
                                       [('Transfer-Encoding', 'chunked')],
                                       body))
        assert self.validate(acme_config(**LOCAL_ALLOWED), server).valid

    def test_chunked_too_large(self, acme_config, server_factory):
        body = b'%x\r\n%s\r\n0\r\n\r\n' % (4096, b'x' * 4096)
        server = server_factory(static('HTTP/1.1 200 OK',
                                       [('Transfer-Encoding', 'chunked')],
                                       body))
        result = self.validate(
            acme_config(http01_max_body=128, **LOCAL_ALLOWED), server)
        assert isinstance(result.error, errors.IncorrectResponse)

    @pytest.mark.parametrize('head', [
        'garbage', 'HTTP/2 200', 'HTTP/1.1 2000 OK', 'ICY 200 OK',
        'HTTP/1.1 200 OK\r\n folded: header',
        'HTTP/1.1 200 OK\r\nbad header line',
        'HTTP/1.1 200 OK\r\nContent-Length: 1, 2',
        'HTTP/1.1 200 OK\r\nContent-Length: -1',
        'HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked',
    ])
    def test_protocol_errors(self, acme_config, server_factory, head):
        def respond(conn, request):
            conn.sendall(head.encode() + b'\r\n\r\n' + b'x' * 10)
        server = server_factory(respond)
        result = self.validate(acme_config(**LOCAL_ALLOWED), server)
        assert isinstance(result.error, errors.ConnectionProblem), \
            result.error

    def test_header_too_large(self, acme_config, server_factory):
        def respond(conn, request):
            conn.sendall(b'HTTP/1.1 200 OK\r\n')
            for i in range(2000):
                conn.sendall(b'X-Pad-%d: %s\r\n' % (i, b'a' * 64))
        server = server_factory(respond)
        result = self.validate(acme_config(**LOCAL_ALLOWED), server)
        assert isinstance(result.error, errors.ConnectionProblem)

    def test_informational_response_skipped(self, acme_config,
                                            server_factory):
        ka = KEY_AUTHORIZATION.encode()

        def respond(conn, request):
            conn.sendall(b'HTTP/1.1 100 Continue\r\n\r\n'
                         b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s'
                         % (len(ka), ka))
        server = server_factory(respond)
        assert self.validate(acme_config(**LOCAL_ALLOWED), server).valid

    def test_redirect_chain(self, acme_config, server_factory):
        ka = KEY_AUTHORIZATION.encode()
        holder = {}

        def respond(conn, request):
            line = request.split(b'\r\n', 1)[0]
            if line.startswith(b'GET /.well-known'):
                conn.sendall(b'HTTP/1.1 302 Found\r\nLocation: /step2?a=1'
                             b'\r\nContent-Length: 0\r\n\r\n')
            elif line.startswith(b'GET /step2?a=1 '):
                conn.sendall(b'HTTP/1.1 301 Moved\r\nLocation: http://'
                             b'web1.ipa.test:%d/final\r\n\r\n'
                             % holder['port'])
            elif line.startswith(b'GET /final '):
                conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n'
                             b'\r\n%s' % (len(ka), ka))
        server = server_factory(respond)
        holder['port'] = server.port
        config = acme_config(http01_redirect_ports='80,443,%d'
                             % server.port, **LOCAL_ALLOWED)
        resolver = resolver_local()
        result = self.validate(config, server, resolver=resolver)
        assert result.valid, result.error and result.error.detail
        assert len(server.requests) == 3
        assert server.header(2, 'Host') == '%s:%d' % (IDENTIFIER,
                                                      server.port)
        # every hop to a host name resolves it again
        assert resolver.count(IDENTIFIER) == 3

    def test_too_many_redirects(self, acme_config, server_factory):
        server = server_factory(static('HTTP/1.1 302 Found',
                                       [('Location', '/again')]))
        config = acme_config(http01_max_redirects=2, **LOCAL_ALLOWED)
        result = self.validate(config, server)
        assert isinstance(result.error, errors.ConnectionProblem)
        assert 'too many redirects' in result.error.detail
        assert len(server.requests) == 3

    def test_no_redirects_allowed(self, acme_config, server_factory):
        server = server_factory(static('HTTP/1.1 302 Found',
                                       [('Location', '/again')]))
        config = acme_config(http01_max_redirects=0, **LOCAL_ALLOWED)
        result = self.validate(config, server)
        assert isinstance(result.error, errors.ConnectionProblem)
        assert len(server.requests) == 1

    @pytest.mark.parametrize('location, reason', [
        ('http://web1.ipa.test:8080/x', 'port 8080'),
        ('https://web1.ipa.test:8443/x', 'port 8443'),
        ('ftp://web1.ipa.test/x', 'scheme'),
        ('file:///etc/passwd', 'scheme'),
        ('gopher://web1.ipa.test:80/x', 'scheme'),
        ('http://user:pw@web1.ipa.test/x', 'user'),
        ('http://bad_host.ipa.test/x', 'host'),
        ('http://[fe80::1%25eth0]/x', 'host'),
        ('http://web1.ipa.test:99999/x', 'invalid URL'),
        ('http://web 1/', 'invalid Location'),
        ('http://wéb.ipa.test/', 'invalid Location'),
    ])
    def test_refused_redirects(self, acme_config, server_factory, location,
                               reason):
        def respond(conn, request):
            conn.sendall(b'HTTP/1.1 302 Found\r\nLocation: ' +
                         location.encode('utf-8') + b'\r\n\r\n')
        server = server_factory(respond)
        resolver = resolver_local()
        result = self.validate(acme_config(**LOCAL_ALLOWED), server,
                               resolver=resolver)
        assert isinstance(result.error, errors.ConnectionProblem), \
            result.error
        assert reason in result.error.detail
        assert len(server.requests) == 1
        assert resolver.count(IDENTIFIER) == 1

    def test_redirect_without_location(self, acme_config, server_factory):
        server = server_factory(static('HTTP/1.1 302 Found'))
        result = self.validate(acme_config(**LOCAL_ALLOWED), server)
        assert isinstance(result.error, errors.ConnectionProblem)
        assert 'Location' in result.error.detail

    def test_https_redirect(self, acme_config, server_factory,
                            tls_server_context):
        tls = server_factory(text_200(), tls_context=tls_server_context[0])
        plain = server_factory(static(
            'HTTP/1.1 307 Temporary Redirect',
            [('Location', 'https://web1.ipa.test:%d/tls' % tls.port)]))
        config = acme_config(http01_redirect_ports='80,%d' % tls.port,
                             **LOCAL_ALLOWED)
        result = self.validate(config, plain)
        assert result.valid, result.error and result.error.detail
        # no certificate verification, SNI = the host name
        assert tls.sni == ['web1.ipa.test']
        assert tls.request_line(0) == 'GET /tls HTTP/1.1'
        assert tls.header(0, 'Host') == 'web1.ipa.test:%d' % tls.port

    def test_https_redirect_to_ip_literal(self, acme_config, server_factory,
                                          tls_server_context):
        tls = server_factory(text_200(), tls_context=tls_server_context[1])
        plain = server_factory(static(
            'HTTP/1.1 308 Permanent Redirect',
            [('Location', 'https://127.0.0.1:%d/ip' % tls.port)]))
        config = acme_config(http01_redirect_ports='80,%d' % tls.port,
                             **LOCAL_ALLOWED)
        result = self.validate(config, plain)
        assert result.valid, result.error and result.error.detail
        assert tls.sni == [None]
        assert tls.header(0, 'Host') == '127.0.0.1:%d' % tls.port

    def test_tls_failure(self, acme_config, server_factory):
        """A plain-text server behind an https redirect."""
        target = server_factory(text_200())
        plain = server_factory(static(
            'HTTP/1.1 302 Found',
            [('Location', 'https://web1.ipa.test:%d/' % target.port)]))
        config = acme_config(http01_redirect_ports='80,%d' % target.port,
                             http01_timeout=1, **LOCAL_ALLOWED)
        result = self.validate(config, plain)
        assert isinstance(result.error, errors.ConnectionProblem)

    def test_slow_header_drip(self, acme_config, server_factory):
        stop = threading.Event()

        def respond(conn, request):
            conn.sendall(b'HTTP/1.1 200 OK\r\n')
            while not stop.is_set():
                conn.sendall(b'X')
                time.sleep(0.2)
        server = server_factory(respond)
        start = time.monotonic()
        try:
            result = self.validate(
                acme_config(http01_timeout=1, **LOCAL_ALLOWED), server)
        finally:
            stop.set()
        elapsed = time.monotonic() - start
        assert isinstance(result.error, errors.ConnectionProblem)
        assert elapsed < 3, elapsed

    def test_slow_body_drip(self, acme_config, server_factory):
        stop = threading.Event()

        def respond(conn, request):
            conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n')
            while not stop.is_set():
                conn.sendall(b'X')
                time.sleep(0.2)
        server = server_factory(respond)
        start = time.monotonic()
        try:
            result = self.validate(
                acme_config(http01_timeout=1, **LOCAL_ALLOWED), server)
        finally:
            stop.set()
        assert not result.valid
        assert time.monotonic() - start < 3

    def test_silent_server(self, acme_config, server_factory):
        stop = threading.Event()
        server = server_factory(lambda conn, request: stop.wait(5))
        start = time.monotonic()
        try:
            result = self.validate(
                acme_config(http01_timeout=1, **LOCAL_ALLOWED), server)
        finally:
            stop.set()
        assert isinstance(result.error, errors.ConnectionProblem)
        assert 'timeout' in result.error.detail
        assert time.monotonic() - start < 3

    def test_connection_refused(self, acme_config):
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
        sock.close()
        validator = http01(acme_config(**LOCAL_ALLOWED), resolver_local(),
                           port_mapper({80: port}))
        result = validator.validate(IDENTIFIER, TOKEN, KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.ConnectionProblem)
        assert 'failed' in result.error.detail

    def test_ipv6_loopback(self, acme_config, server_factory):
        try:
            server = server_factory(text_200(), family=socket.AF_INET6,
                                    host='::1')
        except OSError:
            pytest.skip('IPv6 loopback not available')
        config = acme_config(validation_allow_networks='::1/128')
        validator = http01(config, FakeResolver({IDENTIFIER: ['::1']}),
                           port_mapper({80: server.port}))
        result = validator.validate(IDENTIFIER, TOKEN, KEY_AUTHORIZATION)
        assert result.valid, result.error and result.error.detail

    def test_fetch_argument_checks(self):
        address = ipaddress.ip_address('127.0.0.1')
        bad_calls = [
            ('127.0.0.1', 80, 'h', '/', False),
            (address, 0, 'h', '/', False),
            (address, 80, 'h\r\nX: y', '/', False),
            (address, 80, 'h', 'relative', False),
            (address, 80, 'h', '/a b', False),
        ]
        for addr, port, host, path, tls in bad_calls:
            with pytest.raises(errors.CAValueError):
                validators.fetch(addr, port, host, path, tls, 1, 100)


# ---------------------------------------------------------------------------
# http-01 SSRF rules with fake resolver/connector
# ---------------------------------------------------------------------------

class TestHTTP01SSRF:
    def test_connector_gets_vetted_address(self, ca_config):
        connector = FakeConnector(ok_response())
        result = http01(ca_config, FakeResolver({IDENTIFIER: [PUBLIC_V4]}),
                        connector).validate(IDENTIFIER, TOKEN,
                                            KEY_AUTHORIZATION)
        assert result.valid
        call = connector.calls[0]
        assert call['address'] == ipaddress.ip_address(PUBLIC_V4)
        assert isinstance(call['address'], ipaddress.IPv4Address)
        assert call['port'] == 80
        assert call['host'] == IDENTIFIER
        assert call['path'] == CHALLENGE_PATH
        assert call['tls'] is False
        assert 0 < call['timeout'] <= 10
        assert call['max_body'] == 8192

    @pytest.mark.parametrize('answers', [
        ['127.0.0.1'], ['::1'], ['169.254.169.254'], ['0.0.0.0'],
        ['fe80::1'], ['::ffff:127.0.0.1'], ['224.0.0.251'],
        [PUBLIC_V4, '127.0.0.1'], ['127.0.0.1', PUBLIC_V4],
        [PUBLIC_V6, '::1']])
    def test_denied_addresses(self, ca_config, answers):
        connector = FakeConnector(ok_response())
        result = http01(ca_config, FakeResolver({IDENTIFIER: answers}),
                        connector).validate(IDENTIFIER, TOKEN,
                                            KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.Unauthorized)
        assert 'not allowed' in result.error.detail
        assert connector.calls == []

    def test_mapped_address_is_connected_as_ipv4(self, ca_config):
        connector = FakeConnector(ok_response())
        result = http01(ca_config,
                        FakeResolver({IDENTIFIER: ['::ffff:192.0.2.10']}),
                        connector).validate(IDENTIFIER, TOKEN,
                                            KEY_AUTHORIZATION)
        assert result.valid
        assert connector.calls[0]['address'] == \
            ipaddress.IPv4Address(PUBLIC_V4)

    def test_redirect_to_loopback(self, ca_config):
        connector = FakeConnector(redirect('http://127.0.0.1/x'),
                                  ok_response())
        result = http01(ca_config, FakeResolver({IDENTIFIER: [PUBLIC_V4]}),
                        connector).validate(IDENTIFIER, TOKEN,
                                            KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.Unauthorized)
        assert len(connector.calls) == 1

    @pytest.mark.parametrize('location', [
        'http://[::1]/x', 'http://[::ffff:127.0.0.1]/x',
        'http://169.254.169.254/latest/meta-data/', 'http://0.0.0.0/'])
    def test_redirect_to_denied_literals(self, ca_config, location):
        connector = FakeConnector(redirect(location), ok_response())
        result = http01(ca_config, FakeResolver({IDENTIFIER: [PUBLIC_V4]}),
                        connector).validate(IDENTIFIER, TOKEN,
                                            KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.Unauthorized)
        assert len(connector.calls) == 1

    def test_redirect_to_internal_port(self, ca_config):
        connector = FakeConnector(redirect('http://internal.example:8080/'),
                                  ok_response())
        resolver = FakeResolver({IDENTIFIER: [PUBLIC_V4],
                                 'internal.example': ['10.0.0.1']})
        result = http01(ca_config, resolver, connector).validate(
            IDENTIFIER, TOKEN, KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.ConnectionProblem)
        assert 'port 8080 is not allowed' in result.error.detail
        assert len(connector.calls) == 1
        assert resolver.count('internal.example') == 0

    def test_redirect_to_name_resolving_internally(self, ca_config):
        connector = FakeConnector(redirect('http://evil.example/'),
                                  ok_response())
        resolver = FakeResolver({IDENTIFIER: [PUBLIC_V4],
                                 'evil.example': ['127.0.0.1']})
        result = http01(ca_config, resolver, connector).validate(
            IDENTIFIER, TOKEN, KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.Unauthorized)
        assert resolver.count('evil.example') == 1
        assert len(connector.calls) == 1

    def test_dns_rebinding(self, ca_config):
        """The second answer for the same name points to loopback; the
        connector never sees it."""
        resolver = FakeResolver({IDENTIFIER: [[PUBLIC_V4], ['127.0.0.1']]})
        connector = FakeConnector(redirect('/next'), ok_response())
        result = http01(ca_config, resolver, connector).validate(
            IDENTIFIER, TOKEN, KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.Unauthorized)
        assert [c['address'] for c in connector.calls] == \
            [ipaddress.ip_address(PUBLIC_V4)]
        assert resolver.count(IDENTIFIER) == 2

    def test_redirect_to_public_address_followed(self, ca_config):
        connector = FakeConnector(redirect('http://192.0.2.20/a?b=c'),
                                  ok_response())
        result = http01(ca_config, FakeResolver({IDENTIFIER: [PUBLIC_V4]}),
                        connector).validate(IDENTIFIER, TOKEN,
                                            KEY_AUTHORIZATION)
        assert result.valid
        second = connector.calls[1]
        assert second['address'] == ipaddress.ip_address('192.0.2.20')
        assert second['host'] == '192.0.2.20'
        assert second['path'] == '/a?b=c'

    def test_redirect_to_https_default_port(self, ca_config):
        connector = FakeConnector(redirect('https://WEB2.ipa.test./p#frag'),
                                  ok_response())
        resolver = FakeResolver({IDENTIFIER: [PUBLIC_V4],
                                 'web2.ipa.test': [PUBLIC_V6]})
        result = http01(ca_config, resolver, connector).validate(
            IDENTIFIER, TOKEN, KEY_AUTHORIZATION)
        assert result.valid
        second = connector.calls[1]
        assert second['tls'] is True
        assert second['port'] == 443
        assert second['host'] == 'web2.ipa.test'
        assert second['path'] == '/p'
        assert second['address'] == ipaddress.ip_address(PUBLIC_V6)

    def test_server_itself_refused(self, acme_config):
        """validation_deny_self (opt-in) refuses this server's own
        addresses: its [global] host and the locally assigned ones."""
        config = acme_config(validation_deny_self='true')
        resolver = FakeResolver({IDENTIFIER: ['192.0.2.99'],
                                 'ca1.ipa.test': ['192.0.2.99'],
                                 'ipa-ca.ipa.test': ['192.0.2.98']})
        connector = FakeConnector(ok_response())
        result = http01(config, resolver, connector).validate(
            IDENTIFIER, TOKEN, KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.Unauthorized)
        assert connector.calls == []
        # ... a redirect to this server's name as well
        resolver = FakeResolver({IDENTIFIER: [PUBLIC_V4],
                                 'ca1.ipa.test': ['192.0.2.99']})
        connector = FakeConnector(redirect('http://ca1.ipa.test/'),
                                  ok_response())
        result = http01(config, resolver, connector).validate(
            IDENTIFIER, TOKEN, KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.Unauthorized)
        assert len(connector.calls) == 1

    def test_other_ca_servers_allowed_with_deny_self(self, acme_config):
        """T3-F2: <ca_record>.<domain> resolves to every CA server; the
        other servers' addresses (and names) must stay valid targets."""
        config = acme_config(validation_deny_self='true')
        resolver = FakeResolver({'ca2.ipa.test': ['192.0.2.98'],
                                 'ca1.ipa.test': ['192.0.2.99'],
                                 'ipa-ca.ipa.test': ['192.0.2.98',
                                                     '192.0.2.99']})
        connector = FakeConnector(ok_response())
        validator = http01(config, resolver, connector)
        assert validator.validate('ca2.ipa.test', TOKEN,
                                  KEY_AUTHORIZATION).valid
        assert resolver.count('ipa-ca.ipa.test') == 0
        assert validator.server_names == ('ca1.ipa.test',)

    def test_server_itself_allowed_by_default(self, acme_config):
        """T4-F2: Dogtag validated http-01 against itself (certbot on an
        IPA server); loopback stays refused by validation_deny_networks."""
        resolver = FakeResolver({'ca1.ipa.test': ['192.0.2.99'],
                                 'loop.ipa.test': ['127.0.0.1']})
        connector = FakeConnector(ok_response())
        config = acme_config()
        assert config.acme.validation_deny_self is False
        assert http01(config, resolver, connector).validate(
            'ca1.ipa.test', TOKEN, KEY_AUTHORIZATION).valid
        result = http01(config, resolver, connector).validate(
            'loop.ipa.test', TOKEN, KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.Unauthorized)
        assert not validators.AddressPolicy.from_config(config).deny_local

    def test_server_itself_allowed_when_configured(self, acme_config):
        resolver = FakeResolver({IDENTIFIER: ['192.0.2.99'],
                                 'ca1.ipa.test': ['192.0.2.99']})
        connector = FakeConnector(ok_response())
        config = acme_config(validation_allow_networks='192.0.2.99/32')
        assert http01(config, resolver, connector).validate(
            IDENTIFIER, TOKEN, KEY_AUTHORIZATION).valid
        policy = validators.AddressPolicy.from_config(acme_config())
        no_self = validators.AddressPolicy(policy.deny_networks,
                                           policy.allow_networks,
                                           deny_local=False)
        assert http01(acme_config(), resolver, connector,
                      policy=no_self).validate(
            IDENTIFIER, TOKEN, KEY_AUTHORIZATION).valid

    def test_server_addresses_cached(self, acme_config):
        resolver = FakeResolver({IDENTIFIER: [PUBLIC_V4],
                                 'ca1.ipa.test': ['192.0.2.99'],
                                 'ipa-ca.ipa.test': ['192.0.2.99']})
        validator = http01(acme_config(validation_deny_self='true'),
                           resolver, FakeConnector(ok_response()))
        for _i in range(3):
            assert validator.validate(IDENTIFIER, TOKEN,
                                      KEY_AUTHORIZATION).valid
        assert resolver.count('ca1.ipa.test') == 1
        assert resolver.count(IDENTIFIER) == 3

    def test_ipv4_first_and_fallback(self, ca_config):
        def respond(address, port, host, path):
            if address.version == 4:
                raise ConnectionRefusedError(111, 'Connection refused')
            return ok_response()
        connector = FakeConnector(respond)
        result = http01(ca_config,
                        FakeResolver({IDENTIFIER: [PUBLIC_V6, PUBLIC_V4]}),
                        connector).validate(IDENTIFIER, TOKEN,
                                            KEY_AUTHORIZATION)
        assert result.valid
        assert [c['address'].version for c in connector.calls] == [4, 6]

    def test_all_addresses_fail(self, ca_config):
        connector = FakeConnector(TimeoutError('timed out'))
        result = http01(ca_config,
                        FakeResolver({IDENTIFIER: [PUBLIC_V4, PUBLIC_V6]}),
                        connector).validate(IDENTIFIER, TOKEN,
                                            KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.ConnectionProblem)
        assert 'timeout' in result.error.detail
        assert len(connector.calls) == 2

    def test_connection_attempts_bounded(self, ca_config):
        answers = ['192.0.2.%d' % i for i in range(1, 40)]
        connector = FakeConnector(ConnectionRefusedError(111, 'refused'))
        result = http01(ca_config, FakeResolver({IDENTIFIER: answers}),
                        connector).validate(IDENTIFIER, TOKEN,
                                            KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.ConnectionProblem)
        assert len(connector.calls) == validators.MAX_CONNECT_ATTEMPTS

    @pytest.mark.parametrize('answers', [[], ['not-an-address'],
                                         KeyError('x')])
    def test_dns_failures(self, ca_config, answers):
        class Resolver:
            def __call__(self, name):
                if isinstance(answers, Exception):
                    raise answers
                return answers
        connector = FakeConnector(ok_response())
        result = http01(ca_config, Resolver(), connector).validate(
            IDENTIFIER, TOKEN, KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.DNSProblem)
        assert connector.calls == []

    @pytest.mark.parametrize('identifier', [
        '*.ipa.test', '192.0.2.10', '::1', 'bad_name.ipa.test', '',
        'a..b', None, 'x' * 300, 'web1.ipa.test.'])
    def test_invalid_identifiers(self, ca_config, identifier):
        connector = FakeConnector(ok_response())
        result = http01(ca_config, FakeResolver({}), connector).validate(
            identifier, TOKEN, KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.RejectedIdentifier)
        assert connector.calls == []

    @pytest.mark.parametrize('token, ka', [
        ('short', KEY_AUTHORIZATION), ('../../etc/passwd' + 'A' * 10,
                                       KEY_AUTHORIZATION),
        (TOKEN, ''), (TOKEN, None), (TOKEN, 'kä'), (TOKEN, 'x' * 600)])
    def test_invalid_internal_values(self, ca_config, token, ka):
        connector = FakeConnector(ok_response())
        result = http01(ca_config, FakeResolver({IDENTIFIER: [PUBLIC_V4]}),
                        connector).validate(IDENTIFIER, token, ka)
        assert isinstance(result.error, errors.ServerInternal)
        assert connector.calls == []

    @pytest.mark.parametrize('response', [
        RuntimeError('boom'), 'junk', (200, [], 'text'), (99, [], b''),
        (True, [], b'')])
    def test_never_raises(self, ca_config, response):
        connector = FakeConnector(response)
        result = http01(ca_config, FakeResolver({IDENTIFIER: [PUBLIC_V4]}),
                        connector).validate(IDENTIFIER, TOKEN,
                                            KEY_AUTHORIZATION)
        assert not result.valid
        assert isinstance(result.error, errors.ACMEProblem)

    def test_protocol_errors_from_connector(self, ca_config):
        for exc, expected in (
                (validators.HTTPProtocolError('bad'),
                 errors.ConnectionProblem),
                (validators.ResponseTooLarge('big'),
                 errors.IncorrectResponse)):
            result = http01(ca_config,
                            FakeResolver({IDENTIFIER: [PUBLIC_V4]}),
                            FakeConnector(exc)).validate(
                IDENTIFIER, TOKEN, KEY_AUTHORIZATION)
            assert isinstance(result.error, expected)

    def test_mapping_headers_and_large_body(self, ca_config):
        connector = FakeConnector((302, {'Location': 'http://192.0.2.5/'},
                                   None),
                                  (200, {}, bytearray(b'x' * 9000)))
        result = http01(ca_config, FakeResolver({IDENTIFIER: [PUBLIC_V4]}),
                        connector).validate(IDENTIFIER, TOKEN,
                                            KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.IncorrectResponse)
        assert len(connector.calls) == 2

    def test_dnspython_resolver_object(self, ca_config):
        """A dnspython-like resolver object is queried for A and AAAA."""
        class Rdata:
            def __init__(self, address):
                self.address = address

        class Answer:
            def __init__(self, rrset):
                self.rrset = rrset

        class Resolver:
            def __init__(self):
                self.queries = []

            def resolve(self, qname, rdtype, **kwargs):
                self.queries.append((str(qname), rdtype, kwargs))
                if str(qname) != IDENTIFIER + '.':
                    raise dns.resolver.NXDOMAIN()
                if rdtype == 'A':
                    return Answer([Rdata(PUBLIC_V4)])
                return Answer(None)

        resolver = Resolver()
        connector = FakeConnector(ok_response())
        assert http01(ca_config, resolver, connector).validate(
            IDENTIFIER, TOKEN, KEY_AUTHORIZATION).valid
        mine = [q for q in resolver.queries if q[0] == IDENTIFIER + '.']
        assert [q[1] for q in mine] == ['A', 'AAAA']
        for _name, _rdtype, kwargs in mine:
            assert kwargs['search'] is False
            assert 0 < kwargs['lifetime'] <= 10

    def test_default_resolver_path(self, ca_config, monkeypatch):
        """Without an injected resolver the system configuration is used
        through dnspython (here replaced by a fake)."""
        class Rdata:
            address = PUBLIC_V4

        class Answer:
            rrset = [Rdata()]

        class Resolver:
            def resolve(self, qname, rdtype, **kwargs):
                if rdtype == 'A' and str(qname) == IDENTIFIER + '.':
                    return Answer()
                raise dns.resolver.NXDOMAIN()

        monkeypatch.setattr(validators, '_system_resolver', Resolver)
        connector = FakeConnector(ok_response())
        validator = validators.HTTP01Validator(ca_config,
                                               connector=connector)
        assert validator.validate(IDENTIFIER, TOKEN,
                                  KEY_AUTHORIZATION).valid
        assert connector.calls[0]['address'] == \
            ipaddress.ip_address(PUBLIC_V4)

    def test_no_resolver_configuration(self, ca_config, monkeypatch):
        def unconfigured():
            raise validators._ResolveError("no DNS resolver is configured")
        monkeypatch.setattr(validators, '_system_resolver', unconfigured)
        result = validators.HTTP01Validator(
            ca_config, connector=FakeConnector(ok_response())).validate(
            IDENTIFIER, TOKEN, KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.DNSProblem)
        assert 'no DNS resolver' in result.error.detail

    def test_get_validator(self, ca_config):
        assert isinstance(validators.get_validator('http-01', ca_config),
                          validators.HTTP01Validator)
        assert isinstance(validators.get_validator('dns-01', ca_config),
                          validators.DNS01Validator)
        with pytest.raises(errors.CAValueError):
            validators.get_validator('tls-alpn-01', ca_config)
        with pytest.raises(errors.CAValueError):
            validators.HTTP01Validator(object())

    def test_validation_result(self):
        assert validators.ValidationResult(True).valid
        assert 'invalid' in repr(validators.ValidationResult(
            False, errors.DNSProblem('x')))
        with pytest.raises(errors.CAValueError):
            validators.ValidationResult(False, 'error')


# ---------------------------------------------------------------------------
# dns-01
# ---------------------------------------------------------------------------

class TxtRdata:
    def __init__(self, *strings):
        self.strings = strings


class FakeDNSResolver:
    """dnspython-like resolver serving TXT records or raising."""

    def __init__(self, records=None, error=None):
        self.records = records or {}
        self.error = error
        self.queries = []

    def resolve(self, qname, rdtype, search=None, raise_on_no_answer=True,
                lifetime=None):
        self.queries.append((str(qname), rdtype, search, raise_on_no_answer,
                             lifetime))
        if self.error is not None:
            raise self.error
        name = str(qname)
        if name not in self.records:
            raise dns.resolver.NXDOMAIN()

        class Answer:
            rrset = self.records[name]
        return Answer()


class TestDNS01:
    NAME = '_acme-challenge.acme1.ipa.test.'

    def validate(self, config, resolver, identifier='acme1.ipa.test',
                 ka=KEY_AUTHORIZATION):
        return validators.DNS01Validator(config, resolver=resolver) \
            .validate(identifier, ka)

    def test_valid(self, ca_config):
        resolver = FakeDNSResolver({self.NAME: [TxtRdata(dns01_value())]})
        result = self.validate(ca_config, resolver)
        assert result.valid, result.error and result.error.detail
        assert resolver.queries == [(self.NAME, 'TXT', False, False, 10.0)]

    def test_any_record_matches(self, ca_config):
        records = [TxtRdata(b'stale-value'), TxtRdata(b'other'),
                   TxtRdata(dns01_value())]
        resolver = FakeDNSResolver({self.NAME: records})
        assert self.validate(ca_config, resolver).valid

    def test_multi_string_record(self, ca_config):
        value = dns01_value()
        resolver = FakeDNSResolver({self.NAME: [TxtRdata(value[:10],
                                                         value[10:])]})
        assert self.validate(ca_config, resolver).valid

    def test_case_insensitive_identifier(self, ca_config):
        resolver = FakeDNSResolver({self.NAME: [TxtRdata(dns01_value())]})
        assert self.validate(ca_config, resolver, 'ACME1.ipa.TEST').valid

    def test_mismatch(self, ca_config):
        resolver = FakeDNSResolver({self.NAME: [TxtRdata(b'wrong')]})
        result = self.validate(ca_config, resolver)
        assert isinstance(result.error, errors.IncorrectResponse)
        assert result.error.detail.startswith(
            'Unable to validate DNS-01 challenge at '
            '_acme-challenge.acme1.ipa.test\n')

    def test_value_is_compared_exactly(self, ca_config):
        resolver = FakeDNSResolver({self.NAME: [
            TxtRdata(dns01_value() + b' '), TxtRdata(b'"' + dns01_value() +
                                                     b'"')]})
        assert not self.validate(ca_config, resolver).valid

    def test_max_records(self, acme_config):
        records = [TxtRdata(b'a'), TxtRdata(b'b'), TxtRdata(dns01_value())]
        resolver = FakeDNSResolver({self.NAME: records})
        result = self.validate(acme_config(dns01_max_records=2), resolver)
        assert isinstance(result.error, errors.IncorrectResponse)
        assert self.validate(acme_config(dns01_max_records=3),
                             resolver).valid

    @pytest.mark.parametrize('error, text', [
        (dns.resolver.NXDOMAIN(), 'no TXT record'),
        (dns.exception.Timeout(), 'timed out'),
        (dns.resolver.NoNameservers(), 'no DNS server'),
        (dns.resolver.NoAnswer(), 'DNS query failed'),
        (dns.exception.SyntaxError(), 'DNS query failed'),
    ])
    def test_dns_errors(self, ca_config, error, text):
        result = self.validate(ca_config, FakeDNSResolver(error=error))
        assert isinstance(result.error, errors.DNSProblem)
        assert text in result.error.detail

    def test_no_answer(self, ca_config):
        resolver = FakeDNSResolver({self.NAME: None})
        result = self.validate(ca_config, resolver)
        assert isinstance(result.error, errors.DNSProblem)
        resolver = FakeDNSResolver({self.NAME: []})
        assert isinstance(self.validate(ca_config, resolver).error,
                          errors.DNSProblem)

    def test_never_raises(self, ca_config):
        result = self.validate(ca_config,
                               FakeDNSResolver(error=RuntimeError('x')))
        assert isinstance(result.error, errors.ServerInternal)

    @pytest.mark.parametrize('identifier', ['*.ipa.test', '10.0.0.1',
                                            'a_b.ipa.test', '', None])
    def test_invalid_identifiers(self, ca_config, identifier):
        resolver = FakeDNSResolver()
        result = self.validate(ca_config, resolver, identifier)
        assert isinstance(result.error, errors.RejectedIdentifier)
        assert resolver.queries == []

    def test_make_resolver(self, acme_config):
        validator = validators.DNS01Validator(acme_config(
            dns01_nameservers='192.0.2.53, 2001:db8::53', dns01_timeout=7))
        resolver = validator.make_resolver()
        assert list(resolver.nameservers) == ['192.0.2.53', '2001:db8::53']
        assert resolver.lifetime == 7.0
        assert resolver.cache is None

    def test_make_resolver_system(self, ca_config, monkeypatch):
        calls = []

        def read_resolv_conf(self, f):
            calls.append(f)
            self.nameservers = ['192.0.2.53']
        monkeypatch.setattr(dns.resolver.Resolver, 'read_resolv_conf',
                            read_resolv_conf)
        resolver = validators.DNS01Validator(ca_config).make_resolver()
        assert calls
        assert list(resolver.nameservers) == ['192.0.2.53']
        assert resolver.lifetime == 10.0

    def test_golden_dns01(self, ca_config, golden):
        """Dogtag validated this TXT value (run1 ec-csr, acme2)."""
        flows = golden.json('acme/run1/acme-flows.json')
        ka = '8EakVIyFhLt4WyLU8Vt2VA.' + flows['account']['thumbprint']
        records = dict(golden.ldif('ldif/dns-ipa-ca.ldif'))
        dn = [d for d in records
              if d.startswith('idnsname=_acme-challenge.acme2,')][0]
        txt = records[dn]['tXTRecord'][0]
        resolver = FakeDNSResolver({'_acme-challenge.acme2.ipa.test.':
                                    [TxtRdata(txt)]})
        assert self.validate(ca_config, resolver, 'acme2.ipa.test',
                             ka).valid


# ---------------------------------------------------------------------------
# real dnspython against a local UDP DNS server
# ---------------------------------------------------------------------------

class UDPDNSServer:
    """Answers A, AAAA and TXT from *zone*; NXDOMAIN for unknown names;
    never answers names in *silent*."""

    def __init__(self, zone, silent=()):
        self.zone = zone
        self.silent = set(silent)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.queries = []
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while not self.stop.is_set():
            try:
                data, peer = self.sock.recvfrom(4096)
            except (socket.timeout, OSError):
                continue
            try:
                query = dns.message.from_wire(data)
            except dns.exception.DNSException:
                continue
            question = query.question[0]
            name = question.name.to_text()
            rdtype = dns.rdatatype.to_text(question.rdtype)
            self.queries.append((name, rdtype))
            if name in self.silent:
                continue
            response = dns.message.make_response(query)
            response.flags |= dns.flags.RA
            records = self.zone.get(name)
            if records is None:
                response.set_rcode(dns.rcode.NXDOMAIN)
            else:
                values = records.get(rdtype, [])
                if values:
                    response.answer.append(dns.rrset.from_text_list(
                        question.name, 60, dns.rdataclass.IN,
                        question.rdtype, values))
            self.sock.sendto(response.to_wire(), peer)

    def resolver(self):
        resolver = dns.resolver.Resolver(configure=False)
        resolver.port = self.port
        resolver.nameservers = ['127.0.0.1']
        resolver.cache = None
        return resolver

    def close(self):
        self.stop.set()
        self.thread.join(2)
        self.sock.close()


@pytest.fixture
def dns_server():
    servers = []

    def make(zone, silent=()):
        server = UDPDNSServer(zone, silent)
        servers.append(server)
        return server
    yield make
    for server in servers:
        server.close()


class TestRealResolver:
    def test_dns01(self, ca_config, dns_server):
        server = dns_server({'_acme-challenge.acme1.ipa.test.': {
            'TXT': ['"unrelated"', '"%s"' % dns01_value().decode()]}})
        validator = validators.DNS01Validator(ca_config,
                                              resolver=server.resolver())
        result = validator.validate('acme1.ipa.test', KEY_AUTHORIZATION)
        assert result.valid, result.error and result.error.detail
        assert server.queries == [('_acme-challenge.acme1.ipa.test.',
                                   'TXT')]

    def test_dns01_nxdomain(self, ca_config, dns_server):
        server = dns_server({})
        validator = validators.DNS01Validator(ca_config,
                                              resolver=server.resolver())
        result = validator.validate('acme1.ipa.test', KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.DNSProblem)

    def test_dns01_timeout(self, acme_config, dns_server):
        name = '_acme-challenge.acme1.ipa.test.'
        server = dns_server({name: {'TXT': ['"x"']}}, silent=[name])
        validator = validators.DNS01Validator(acme_config(dns01_timeout=1),
                                              resolver=server.resolver())
        start = time.monotonic()
        result = validator.validate('acme1.ipa.test', KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.DNSProblem)
        assert 'timed out' in result.error.detail
        assert time.monotonic() - start < 3

    def test_http01_with_dnspython(self, acme_config, dns_server,
                                   server_factory):
        http = server_factory(text_200())
        server = dns_server({IDENTIFIER + '.': {'A': ['127.0.0.1']},
                             'ca1.ipa.test.': {'A': ['192.0.2.99']}})
        validator = validators.HTTP01Validator(
            acme_config(**LOCAL_ALLOWED), resolver=server.resolver(),
            connector=port_mapper({80: http.port}))
        result = validator.validate(IDENTIFIER, TOKEN, KEY_AUTHORIZATION)
        assert result.valid, result.error and result.error.detail
        assert (IDENTIFIER + '.', 'A') in server.queries
        assert (IDENTIFIER + '.', 'AAAA') in server.queries

    def test_http01_dnspython_rebinding_to_loopback(self, ca_config,
                                                    dns_server):
        server = dns_server({IDENTIFIER + '.': {'A': ['127.0.0.1'],
                                                'AAAA': ['::1']}})
        connector = FakeConnector(ok_response())
        validator = validators.HTTP01Validator(
            ca_config, resolver=server.resolver(), connector=connector)
        result = validator.validate(IDENTIFIER, TOKEN, KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.Unauthorized)
        assert connector.calls == []

    def test_http01_dnspython_nxdomain(self, ca_config, dns_server):
        server = dns_server({})
        validator = validators.HTTP01Validator(
            ca_config, resolver=server.resolver(),
            connector=FakeConnector(ok_response()))
        result = validator.validate(IDENTIFIER, TOKEN, KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.DNSProblem)
        assert 'does not exist' in result.error.detail

    def test_http01_dnspython_timeout(self, acme_config, dns_server):
        server = dns_server({IDENTIFIER + '.': {'A': ['192.0.2.10']}},
                            silent=[IDENTIFIER + '.'])
        validator = validators.HTTP01Validator(
            acme_config(http01_timeout=1), resolver=server.resolver(),
            connector=FakeConnector(ok_response()))
        start = time.monotonic()
        result = validator.validate(IDENTIFIER, TOKEN, KEY_AUTHORIZATION)
        assert isinstance(result.error, errors.DNSProblem)
        assert time.monotonic() - start < 3
