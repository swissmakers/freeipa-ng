#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Shared fixtures of the native CA tests (``doc/ng/ca-design.md`` 20.1).

Every fixture is offline and deterministic. Tests that need the reference
oracle ``dogtag1`` are marked ``@pytest.mark.oracle`` and skipped unless
``IPA_NG_ORACLE=1``; tests that need the throwaway 389-ds are marked
``@pytest.mark.ldapserver`` (fixture provided by ``ldapserver.py``).
"""

import datetime
import functools
import io
import json
import os
import stat
import tempfile

import ldif
import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import config as config_mod
from ipaserver.ca import constants

try:
    # W1-storage provides the 389-ds fixtures (design section 20.1.3)
    from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
        ldap_server, ipaca_conn, ipaca_config_factory, golden_ipaca)
except ImportError:
    ldap_server = ipaca_conn = ipaca_config_factory = golden_ipaca = None

# W1-token provides real PKCS#11 tokens (NSS softoken, SoftHSM2) inside the
# builder container (design section 20.1); the dependent ``*_config``
# fixtures are exported with them so the tokens resolve in every module.
from ipatests.test_ipaserver.test_ca.test_token_helpers import (  # noqa: F401
    any_token, hsm_config, hsm_token, make_nss_config, make_softhsm_config,
    nss_config, nss_token)

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HERE, 'data')
GOLDEN_DIR = os.path.join(DATA_DIR, 'golden')

ORACLE_ENV = 'IPA_NG_ORACLE'
ORACLE_URL_ENV = 'IPA_NG_ORACLE_URL'
DEFAULT_ORACLE_URL = 'https://dogtag1.ipa.test'

TEST_REALM = 'IPA.TEST'
TEST_DOMAIN = 'ipa.test'
TEST_HOST = 'ca1.ipa.test'
TEST_BASEDN = 'dc=ipa,dc=test'
TEST_SUBJECT_BASE = 'O=IPA.TEST'
TEST_CA_SUBJECT = 'CN=Certificate Authority,O=IPA.TEST'
FIXED_NOW = datetime.datetime(2026, 10, 23, 12, 0, 0,
                              tzinfo=datetime.timezone.utc)


def pytest_configure(config):
    """Register the markers of this test package."""
    config.addinivalue_line(
        'markers',
        'oracle: needs the Dogtag 11.9 reference oracle dogtag1 '
        '(set IPA_NG_ORACLE=1)')
    config.addinivalue_line(
        'markers',
        'ldapserver: needs the throwaway 389-ds fixture (ldapserver.py)')


def oracle_enabled():
    """True when oracle comparisons were requested."""
    return os.environ.get(ORACLE_ENV) == '1'


def pytest_collection_modifyitems(config, items):
    """Skip oracle tests unless enabled and ldapserver tests if absent."""
    skip_oracle = pytest.mark.skip(
        reason='oracle tests need %s=1' % ORACLE_ENV)
    skip_ldap = pytest.mark.skip(
        reason='389-ds fixture (ldapserver.py) not available')
    for item in items:
        if 'oracle' in item.keywords and not oracle_enabled():
            item.add_marker(skip_oracle)
        if 'ldapserver' in item.keywords and ldap_server is None:
            item.add_marker(skip_ldap)


@pytest.fixture
def oracle_url():
    """Base URL of the reference oracle."""
    if not oracle_enabled():
        pytest.skip('oracle tests need %s=1' % ORACLE_ENV)
    return os.environ.get(ORACLE_URL_ENV, DEFAULT_ORACLE_URL).rstrip('/')


@pytest.fixture
def ca_tmpdir():
    """Private temporary directory (mode 0700), removed afterwards."""
    with tempfile.TemporaryDirectory(prefix='ipa-ca-test-') as path:
        os.chmod(path, stat.S_IRWXU)
        yield path


@pytest.fixture
def fixed_clock():
    """FixedClock at 2026-10-23T12:00:00Z."""
    return clock_mod.FixedClock(FIXED_NOW)


def ca_config_values(base):
    """Settings of a test ``ipa-ca.conf`` whose paths all lie below *base*
    (``{section: {key: text}}``, realm IPA.TEST, host ca1.ipa.test, UTC).

    Public for tests that need a configuration outside the function-scoped
    :func:`ca_config_factory` (module fixtures, subprocesses).
    """
    paths = {
        'config_dir': os.path.join(base, 'etc'),
        'state_dir': os.path.join(base, 'state'),
        'token_dir': os.path.join(base, 'state', 'alias'),
        'password_file': os.path.join(base, 'state', 'password.conf'),
        'token_generation_file': os.path.join(base, 'state',
                                              'token.generation'),
        'run_dir': os.path.join(base, 'run'),
        'log_dir': os.path.join(base, 'log'),
        'audit_log': os.path.join(base, 'log', 'audit.log'),
        'publish_dir': os.path.join(base, 'publish'),
        'ca_bundle': os.path.join(base, 'ca.crt'),
        'ra_agent_cert': os.path.join(base, 'ra-agent.pem'),
        'ra_agent_key': os.path.join(base, 'ra-agent.key'),
        'keytab': os.path.join(base, 'state', 'ipa-ca.keytab'),
        'custodia_keys': os.path.join(base, 'state', 'ipa-ca.keys'),
    }
    return {
        'global': {
            'realm': TEST_REALM,
            'domain': TEST_DOMAIN,
            'host': TEST_HOST,
            'basedn': TEST_BASEDN,
            'subject_base': TEST_SUBJECT_BASE,
            'dogtag_timezone': 'UTC',
            'ldap_uri': 'ldapi://%2Frun%2Fslapd-IPA-TEST.socket',
        },
        'paths': paths,
    }


@pytest.fixture
def ca_config_factory(ca_tmpdir):
    """Return ``make(overrides=None, text=None)`` building a CAConfig.

    The configuration file lives in :func:`ca_tmpdir`; all paths point
    below it. *overrides* (``{section: {key: text}}``) are written into
    the file; *text* is appended verbatim.
    """
    def make(overrides=None, text=None):
        path = write_ca_config(ca_tmpdir, overrides=overrides, text=text)
        return config_mod.load_config(path, default_conf=None)
    return make


def write_ca_config(base, overrides=None, text=None, name='ipa-ca.conf'):
    """Write a test ``ipa-ca.conf`` below *base* and return its path.

    Creates the directories the configuration points to;
    *overrides* (``{section: {key: text}}``) update
    :func:`ca_config_values`, *text* is appended verbatim.
    """
    values = ca_config_values(base)
    for section, items in (overrides or {}).items():
        values.setdefault(section, {}).update(items)
    for subdir in ('etc', 'state', 'run', 'log', 'publish'):
        os.makedirs(os.path.join(base, subdir), exist_ok=True)
    path = os.path.join(base, 'etc', name)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(config_mod.render_config(values))
        if text:
            f.write(text)
    return path


@pytest.fixture
def ca_config(ca_config_factory):
    """Default test CAConfig (realm IPA.TEST, host ca1.ipa.test, UTC)."""
    return ca_config_factory()


class TestKeyPair:
    """CA key pair and self-signed certificate created with cryptography.

    :ivar private_key: cryptography private key
    :ivar certificate: cryptography ``x509.Certificate``
    :ivar der: DER of the certificate
    :ivar nickname: token nickname to use
    """

    __test__ = False  # not a pytest test class

    def __init__(self, private_key, certificate, nickname):
        self.private_key = private_key
        self.certificate = certificate
        self.der = certificate.public_bytes(serialization.Encoding.DER)
        self.nickname = nickname

    @property
    def public_key(self):
        """Public key of the pair."""
        return self.private_key.public_key()

    def private_key_pem(self):
        """Unencrypted PKCS#8 PEM (tests only)."""
        return self.private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())


@functools.lru_cache(maxsize=16)
def _private_key(key_type, key_size, curve):
    if key_type == 'rsa':
        return rsa.generate_private_key(public_exponent=65537,
                                        key_size=key_size)
    if key_type == 'ec':
        curves = {'secp256r1': ec.SECP256R1, 'secp384r1': ec.SECP384R1,
                  'secp521r1': ec.SECP521R1}
        return ec.generate_private_key(curves[curve]())
    raise ValueError("unsupported key type %r" % (key_type,))


def _hash_for(key):
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return {256: hashes.SHA256(), 384: hashes.SHA384(),
                521: hashes.SHA512()}[key.curve.key_size]
    return hashes.SHA256()


def make_ca_certificate(private_key, subject, serial=None, not_before=None,
                        days=7305, issuer_key=None, issuer_cert=None,
                        path_length=None):
    """Create a CA certificate shaped like Dogtag ``caCACert`` output."""
    subject_name = x509.Name.from_rfc4514_string(subject)
    if not_before is None:
        not_before = FIXED_NOW - datetime.timedelta(days=1)
    if serial is None:
        serial = (1 << 127) | 0x1234
    signer = issuer_key or private_key
    issuer_name = issuer_cert.subject if issuer_cert is not None \
        else subject_name
    ski = x509.SubjectKeyIdentifier.from_public_key(private_key.public_key())
    if issuer_cert is not None:
        aki = x509.AuthorityKeyIdentifier(
            issuer_cert.extensions.get_extension_for_class(
                x509.SubjectKeyIdentifier).value.digest, None, None)
    else:
        aki = x509.AuthorityKeyIdentifier(ski.digest, None, None)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject_name)
        .issuer_name(issuer_name)
        .public_key(private_key.public_key())
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_before + datetime.timedelta(days=days))
        .add_extension(aki, critical=False)
        .add_extension(x509.BasicConstraints(ca=True,
                                             path_length=path_length),
                       critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=True,
            key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False), critical=True)
        .add_extension(ski, critical=False)
    )
    return builder.sign(signer, _hash_for(signer))


@pytest.fixture(scope='session')
def ca_keypair_factory():
    """Return ``make(key_type='rsa', key_size=2048, curve='secp256r1',
    subject=TEST_CA_SUBJECT, nickname=CA_SIGNING_NICKNAME)``.

    Keys are cached per (type, size, curve) for the session; each call
    returns a fresh self-signed CA certificate for the given subject.
    """
    def make(key_type='rsa', key_size=2048, curve='secp256r1',
             subject=TEST_CA_SUBJECT,
             nickname=constants.CA_SIGNING_NICKNAME, **cert_kwargs):
        key = _private_key(key_type, key_size,
                           curve if key_type == 'ec' else None)
        cert = make_ca_certificate(key, subject, **cert_kwargs)
        return TestKeyPair(key, cert, nickname)
    return make


@pytest.fixture(scope='session')
def ca_keypair(ca_keypair_factory):
    """RSA-2048 host CA key pair (``CN=Certificate Authority,O=IPA.TEST``)."""
    return ca_keypair_factory()


@pytest.fixture
def soft_token(ca_keypair):
    """SoftToken holding the host CA key and certificate."""
    from ipaserver.ca.token.softtoken import SoftToken
    return SoftToken.from_keys({
        ca_keypair.nickname: (ca_keypair.private_key, ca_keypair.der),
    })


@pytest.fixture
def make_csr():
    """Return ``make(subject, dns_names=(), key=None, extensions=())``.

    Returns ``(csr_der, private_key)``; the key defaults to a cached
    RSA-2048 key. *extensions* is a list of ``(ExtensionType, critical)``.
    """
    def make(subject='CN=host1.ipa.test,O=IPA.TEST', dns_names=(),
             key=None, extensions=()):
        if key is None:
            key = _private_key('rsa', 2048, None)
        builder = x509.CertificateSigningRequestBuilder().subject_name(
            x509.Name.from_rfc4514_string(subject))
        if dns_names:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(
                    [x509.DNSName(n) for n in dns_names]), critical=False)
        for ext, critical in extensions:
            builder = builder.add_extension(ext, critical=critical)
        csr = builder.sign(key, _hash_for(key))
        return csr.public_bytes(serialization.Encoding.DER), key
    return make


class GoldenData:
    """Read-only access to ``data/golden`` (see its MANIFEST.md).

    Missing files skip the calling test instead of failing it.
    """

    def __init__(self, base=GOLDEN_DIR):
        self.base = base

    def path(self, name):
        """Absolute path of a golden file; skips the test if missing."""
        path = os.path.normpath(os.path.join(self.base, name))
        if not path.startswith(os.path.normpath(self.base) + os.sep):
            raise ValueError("golden name escapes the data dir: %r"
                             % (name,))
        if not os.path.exists(path):
            pytest.skip('golden file %s not captured yet' % name)
        return path

    def read_bytes(self, name):
        """Return the bytes of a golden file."""
        with open(self.path(name), 'rb') as f:
            return f.read()

    def read_text(self, name):
        """Return the text of a golden file (UTF-8)."""
        with open(self.path(name), encoding='utf-8') as f:
            return f.read()

    def json(self, name):
        """Return a decoded JSON golden file."""
        return json.loads(self.read_text(name))

    def ldif(self, name):
        """Parse an LDIF golden file into ``[(dn, {attr: [bytes]})]``."""
        parser = ldif.LDIFRecordList(io.BytesIO(self.read_bytes(name)))
        parser.parse()
        return parser.all_records


@pytest.fixture(scope='session')
def golden():
    """:class:`GoldenData` loader for ``data/golden``."""
    return GoldenData()


def make_wsgi_environ(method='GET', path='/', query='', body=b'',
                      content_type=None, client_cert_der=None,
                      verify='SUCCESS', scheme='https', port=None,
                      remote_addr='10.89.150.10', headers=None,
                      request_uri=None):
    """Build a WSGI environ as httpd + mod_ssl + mod_wsgi deliver it.

    The client certificate is exported the way mod_ssl does with
    ``SSLOptions +StdEnvVars +ExportCertData``: ``SSL_CLIENT_CERT`` (PEM)
    and ``SSL_CLIENT_VERIFY`` (design 9.9). mod_wsgi provides no
    ``mod_ssl.var_lookup`` to applications and removes ``HTTPS``, so
    neither appears here. *headers* become ``HTTP_*`` keys, which the CA
    must never use for identity. *request_uri* defaults to the
    unmerged path plus query (``REQUEST_URI``).
    """
    if port is None:
        port = 443 if scheme == 'https' else 80
    environ = {
        'REQUEST_METHOD': method,
        'SCRIPT_NAME': '',
        'PATH_INFO': path,
        'QUERY_STRING': query,
        'REQUEST_URI': request_uri if request_uri is not None else (
            path + ('?' + query if query else '')),
        'SERVER_NAME': 'ca1.ipa.test',
        'SERVER_PORT': str(port),
        'SERVER_PROTOCOL': 'HTTP/1.1',
        'REMOTE_ADDR': remote_addr,
        'wsgi.version': (1, 0),
        'wsgi.url_scheme': scheme,
        'wsgi.input': io.BytesIO(body),
        'wsgi.errors': io.StringIO(),
        'wsgi.multithread': True,
        'wsgi.multiprocess': True,
        'wsgi.run_once': False,
        'HTTP_HOST': 'ca1.ipa.test',
    }
    if body:
        environ['CONTENT_LENGTH'] = str(len(body))
    if content_type:
        environ['CONTENT_TYPE'] = content_type
    if client_cert_der is not None:
        cert = x509.load_der_x509_certificate(client_cert_der)
        environ['SSL_CLIENT_CERT'] = cert.public_bytes(
            serialization.Encoding.PEM).decode('ascii')
        environ['SSL_CLIENT_VERIFY'] = verify
    elif scheme == 'https':
        environ['SSL_CLIENT_VERIFY'] = 'NONE'
    for name, value in (headers or {}).items():
        key = 'HTTP_' + name.upper().replace('-', '_')
        environ[key] = value
    return environ


@pytest.fixture
def wsgi_environ():
    """Factory fixture for :func:`make_wsgi_environ`."""
    return make_wsgi_environ
