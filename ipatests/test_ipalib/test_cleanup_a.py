#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Regression tests for the removal of Python 2 and old-library compatibility
code from ipalib: the public names and the observable behaviour must stay.
"""

import datetime
import http.client
import inspect
import pickle
import warnings
import xmlrpc.client

import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ipalib import cli, constants, errors, ipajson, rpc, sysrestore, util
from ipalib import x509
from ipalib.parameters import CertificateSigningRequest, Int
from ipalib.text import Gettext, NGettext

pytestmark = pytest.mark.tier0

UTC = datetime.timezone.utc
NOT_BEFORE = datetime.datetime(2020, 1, 2, 3, 4, 5)
NOT_AFTER = datetime.datetime(2040, 6, 7, 8, 9, 10)


@pytest.fixture(scope='module')
def key():
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture(scope='module')
def cert_der(key):
    name = crypto_x509.Name([
        crypto_x509.NameAttribute(NameOID.COMMON_NAME, 'ipa.example.test'),
    ])
    cert = crypto_x509.CertificateBuilder(
    ).subject_name(name).issuer_name(name).public_key(
        key.public_key()
    ).serial_number(4242).not_valid_before(
        NOT_BEFORE
    ).not_valid_after(
        NOT_AFTER
    ).add_extension(
        crypto_x509.SubjectAlternativeName(
            [crypto_x509.DNSName('ipa.example.test')]),
        critical=False,
    ).add_extension(
        crypto_x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
        critical=False,
    ).sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


class TestModuleNames:
    def test_x509_names(self):
        # used by ipaserver/install code and by ansible-freeipa/healthcheck
        assert callable(x509.default_backend)
        assert callable(x509.ssl_match_hostname.match_hostname)
        params = inspect.signature(x509.IPACertificate.__init__).parameters
        assert list(params) == ['self', 'cert', 'backend']
        assert params['backend'].default is None

    def test_rpc_names(self):
        for name in ('Binary', 'Fault', 'DateTime', 'dumps', 'loads',
                     'ServerProxy', 'Transport', 'ProtocolError', 'MININT',
                     'MAXINT'):
            assert getattr(rpc, name) is getattr(xmlrpc.client, name)
        assert rpc.RemoteDisconnected is http.client.RemoteDisconnected

    def test_util_names(self):
        assert util.HTTPSConnection is http.client.HTTPSConnection

    def test_triple_des(self):
        assert constants.TripleDES is TripleDES


class TestAPIRepr:
    """apirepr() output is written to API.txt and must not change"""
    @pytest.mark.parametrize('value,expected', [
        (u'abc', "u'abc'"),
        (str, "<type 'unicode'>"),
        (int, "<type 'int'>"),
        (bytes, "<type 'bytes'>"),
        (type(None), "<type 'NoneType'>"),
        ((str, type(None)), "(<type 'unicode'>, <type 'NoneType'>)"),
        ([u'a', 1], "[u'a', 1]"),
    ])
    def test_apirepr(self, value, expected):
        assert util.apirepr(value) == expected

    def test_apirepr_class(self):
        assert isinstance(util.APIRepr(), util.reprlib.Repr)


class TestIPACertificate:
    def test_validity_no_deprecation_warning(self, cert_der):
        cert = x509.load_der_x509_certificate(cert_der)
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            not_before = cert.not_valid_before
            not_after = cert.not_valid_after
        assert not_before == NOT_BEFORE.replace(tzinfo=UTC)
        assert not_after == NOT_AFTER.replace(tzinfo=UTC)
        assert not_before.tzinfo is UTC
        assert not_after.tzinfo is UTC
        assert cert.not_valid_before_utc == not_before
        assert cert.not_valid_after_utc == not_after

    def test_cryptography_properties(self, cert_der):
        cert = x509.load_der_x509_certificate(cert_der)
        raw = crypto_x509.load_der_x509_certificate(cert_der)
        params = cert.signature_algorithm_parameters
        assert isinstance(params, ec.ECDSA)
        assert params.algorithm.name == 'sha256'
        assert cert.public_key_algorithm_oid == raw.public_key_algorithm_oid
        # self-signed: issued by itself
        cert.verify_directly_issued_by(raw)

    def test_pyasn1_paths(self, cert_der):
        cert = x509.load_der_x509_certificate(cert_der)
        assert cert.san_a_label_dns_names == ['ipa.example.test']
        assert cert.extended_key_usage == {
            ExtendedKeyUsageOID.SERVER_AUTH.dotted_string}
        assert cert.extended_key_usage_bytes == (
            b'0\x16\x06\x03U\x1d%\x01\x01\xff\x04\x0c0\n\x06\x08+\x06\x01'
            b'\x05\x05\x07\x03\x01')

    def test_load_pem_and_pickle(self, cert_der):
        cert = x509.load_der_x509_certificate(cert_der)
        pem = cert.public_bytes(x509.Encoding.PEM)
        assert x509.load_pem_x509_certificate(pem) == cert
        assert pickle.loads(pickle.dumps(cert)) == cert

    def test_load_private_key_list(self, key):
        plain = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())
        encrypted = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b'Secret123'))
        keys = x509.load_private_key_list(plain + encrypted, b'Secret123')
        assert len(keys) == 2
        for k in keys:
            assert k.private_numbers() == key.private_numbers()

    def test_chunk(self):
        assert list(x509.chunk(2, u'abcdef')) == [u'ab', u'cd', u'ef']


class TestParameters:
    def test_csr_from_der(self, key):
        csr = crypto_x509.CertificateSigningRequestBuilder().subject_name(
            crypto_x509.Name([
                crypto_x509.NameAttribute(NameOID.COMMON_NAME, 'csr.test'),
            ])
        ).sign(key, hashes.SHA256())
        der = csr.public_bytes(serialization.Encoding.DER)
        value = CertificateSigningRequest('csr').convert(der)
        assert isinstance(value, crypto_x509.CertificateSigningRequest)
        assert value.public_bytes(serialization.Encoding.DER) == der

    @pytest.mark.parametrize('value,expected', [
        (u'010', 8),
        (u'0x10', 16),
        (u'10', 10),
        (u'1.5', 1),
    ])
    def test_int_text(self, value, expected):
        assert Int('num').convert(value) == expected


class FakeHTTPResponse:
    reason = 'OK'

    def __init__(self, status, body, cookies=()):
        self.status = status
        self.msg = http.client.HTTPMessage()
        for cookie in cookies:
            self.msg['Set-Cookie'] = cookie
        self._body = body

    def getheader(self, name, default=None):
        return self.msg.get(name, default)

    def read(self, amt=None):
        data, self._body = self._body, b''
        return data


class FakeHTTPConnection:
    def __init__(self, response):
        self.calls = []
        self.response = response

    def set_debuglevel(self, level):
        self.calls.append(('set_debuglevel', level))

    def putrequest(self, method, url, skip_accept_encoding=False):
        self.calls.append(('putrequest', method, url, skip_accept_encoding))

    def putheader(self, header, *values):
        self.calls.append(('putheader', header) + values)

    def endheaders(self, message_body=None):
        self.calls.append(('endheaders', message_body))

    def getresponse(self):
        return self.response


class TestKerbTransport:
    """KerbTransport.single_request() on Python 3 code paths only"""
    body = (
        b"<?xml version='1.0'?>\n<methodResponse><params><param>"
        b"<value><string>pong</string></value>"
        b"</param></params></methodResponse>\n"
    )

    def transport(self, conn, cookies):
        t = rpc.KerbTransport(protocol='xml')
        t.make_connection = lambda host: conn
        t.get_auth_info = lambda use_cookie=True: None
        t.store_session_cookie = cookies.append
        return t

    @pytest.mark.parametrize('set_cookie,expected', [
        ((), None),
        (('ipa_session=a; Path=/ipa', 'other=b'),
         ['ipa_session=a; Path=/ipa', 'other=b']),
    ])
    def test_single_request(self, set_cookie, expected):
        conn = FakeHTTPConnection(FakeHTTPResponse(200, self.body, set_cookie))
        cookies = []
        t = self.transport(conn, cookies)
        result = t.single_request('ipa.example.test', '/ipa/xml', b'<x/>',
                                  verbose=1)
        assert result == ('pong',)
        assert cookies == [expected]
        assert conn.calls == [
            ('set_debuglevel', 1),
            ('set_debuglevel', 1),
            ('putrequest', 'POST', '/ipa/xml', True),
            ('putheader', 'Accept-Encoding', 'gzip'),
            ('putheader', 'Accept-Encoding', 'gzip'),
            ('putheader', 'User-Agent', t.user_agent),
            ('putheader', 'Content-Type', 'text/xml'),
            ('putheader', 'Content-Length', '4'),
            ('endheaders', b'<x/>'),
        ]

    def test_single_request_error(self):
        conn = FakeHTTPConnection(FakeHTTPResponse(500, b''))
        t = self.transport(conn, [])
        with pytest.raises(rpc.ProtocolError) as e:
            t.single_request('ipa.example.test', '/ipa/xml', b'<x/>')
        assert e.value.errcode == 500


class TestJSON:
    def test_roundtrip(self):
        data = {
            'bin': b'\x00\xff',
            'list': [1, u'x', None],
            'nested': {'a': [True]},
        }
        encoded = ipajson.json_encode_binary(data, '2.255')
        assert '"__base64__": "AP8="' in encoded
        assert ipajson.json_decode_binary(encoded) == {
            'bin': b'\x00\xff',
            'list': (1, u'x', None),
            'nested': {'a': (True,)},
        }


class TestSysrestore:
    def test_statefile_roundtrip(self, tmpdir):
        path = str(tmpdir)
        sf = sysrestore.StateFile(path=path)
        sf.backup_state('mod', 'percent', '100%')
        sf.backup_state('mod', 'flag', True)
        with pytest.raises(ValueError):
            sf.backup_state('mod', 'number', 1)
        sf = sysrestore.StateFile(path=path)
        assert sf.get_state('mod', 'percent') == '100%'
        assert sf.get_state('mod', 'flag') is True


class TestErrorsAndText:
    def test_message_property(self):
        e = errors.ValidationError(name='foo', error='bar')
        assert e.message == str(e) == "invalid 'foo': bar"
        e = errors.SubprocessError(returncode=1, argv=('false',))
        assert e.message == str(e)

    def test_gettext(self):
        msg = Gettext('Hello, %(name)s.')
        assert str(msg) == 'Hello, %(name)s.'
        assert msg % dict(name='Joe') == 'Hello, Joe.'
        plural = NGettext('%(count)d bar', '%(count)d bars')
        assert plural(1) == '%(count)d bar'
        assert plural(2) == '%(count)d bars'


class TestCLI:
    def test_textui_encode_decode(self):
        assert cli.textui.encode(None, u'x') == u'x'
        assert cli.textui.decode(None, b'x') == b'x'

    def test_console_script(self, tmpdir):
        # 'ipa console FILE' compiles the script with the print_function
        # future flag
        out = tmpdir.join('out.txt')
        script = tmpdir.join('script.py')
        script.write(
            'with open({!r}, "w") as f:\n'
            '    print("ok", file=f)\n'.format(str(out)))

        class FakeConsole:
            api = None

        cli.console.run(FakeConsole(), filename=str(script))
        assert out.read() == 'ok\n'

    def test_console_script_legacy_names(self, tmpdir):
        # 'ipa console FILE' scripts could always use 'unicode' and 'six'
        # without importing them, at top level and in their functions
        out = tmpdir.join('out.txt')
        script = tmpdir.join('script.py')
        script.write(
            'def conv(value):\n'
            '    return unicode(value), six.text_type(value)\n'
            'with open({!r}, "w") as f:\n'
            '    print(unicode(1), conv(2), file=f)\n'.format(str(out)))

        class FakeConsole:
            api = None

        cli.console.run(FakeConsole(), filename=str(script))
        assert out.read() == "1 ('2', '2')\n"
        # the names are not defined in the module itself
        assert not hasattr(cli, 'unicode')
        assert not hasattr(cli, 'six')
