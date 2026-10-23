#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Shared fixtures and helpers of the token and x509 tests (W1-token).

The module holds no tests itself. It provides real PKCS#11 tokens inside
the builder container: an NSS softoken sql: database created with
``certutil`` and a SoftHSM2 token initialised with ``softhsm2-util`` in a
private directory (``SOFTHSM2_CONF``). Keys of the oracle's lab realm
(``data/golden/private-TEST-ONLY``) are loaded for byte comparisons with
Dogtag-signed objects.
"""

import os
import shutil
import subprocess

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from ipaserver.ca.token import nss
from ipaserver.ca.token import pkcs11 as p11
from ipaserver.ca.token.token import key_id_for_public_key

HERE = os.path.dirname(os.path.abspath(__file__))
GOLDEN = os.path.join(HERE, 'data', 'golden')
PRIVATE = os.path.join(GOLDEN, 'private-TEST-ONLY')
P12_PASSWORD = b'Secret123'
NSS_PIN = 'NssPin.1234'
HSM_LABEL = 'ipa-ng-test'
HSM_PIN = '7531'
HSM_SO_PIN = '86420'
SOFTHSM_LIBRARY = '/usr/lib64/pkcs11/libsofthsm2.so'
OPENSSL = shutil.which('openssl') or '/usr/bin/openssl'


def golden_path(*parts):
    """Absolute path below ``data/golden`` (skips when missing)."""
    path = os.path.join(GOLDEN, *parts)
    if not os.path.exists(path):
        pytest.skip('golden file %s missing' % os.path.join(*parts))
    return path


def read_golden(*parts):
    """Bytes of a golden file."""
    with open(golden_path(*parts), 'rb') as f:
        return f.read()


def load_p12(name):
    """Return ``(private_key, certificate)`` of a golden PKCS#12 file."""
    key, cert, _extra = pkcs12.load_key_and_certificates(
        read_golden('private-TEST-ONLY', name), P12_PASSWORD)
    return key, cert


def der(cert):
    """DER of a cryptography certificate."""
    return cert.public_bytes(serialization.Encoding.DER)


def pem_file(directory, name, cert_der):
    """Write a PEM certificate file and return its path."""
    from cryptography import x509
    path = os.path.join(directory, name)
    cert = x509.load_der_x509_certificate(cert_der)
    with open(path, 'wb') as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    return path


def openssl(*args, data=None):
    """Run the openssl CLI; returns the CompletedProcess."""
    return subprocess.run([OPENSSL] + list(args), input=data,
                          capture_output=True, check=False)


def require_nss():
    """Skip unless the NSS softoken and certutil are available."""
    if not os.path.exists(nss.NSS_SOFTOKEN_LIBRARY) or \
            shutil.which('certutil') is None:
        pytest.skip('NSS softoken or certutil not available')


def require_softhsm():
    """Skip unless SoftHSM2 is available."""
    if not os.path.exists(SOFTHSM_LIBRARY) or \
            shutil.which('softhsm2-util') is None:
        pytest.skip('SoftHSM2 not available')


def make_nss_config(ca_config_factory, overrides=None):
    """Create password.conf and an NSS database for a test CAConfig."""
    require_nss()
    config = ca_config_factory(overrides)
    nss.write_password_conf(config.paths.password_file,
                            {'internal': NSS_PIN})
    nss.create_nss_database(config.paths.token_dir,
                            config.paths.password_file)
    return config


def make_softhsm_config(ca_config_factory, monkeypatch, base_dir,
                        label=HSM_LABEL, pin=HSM_PIN):
    """Initialise a private SoftHSM2 token and return a pkcs11 CAConfig."""
    require_softhsm()
    tokens = os.path.join(base_dir, 'softhsm-tokens')
    os.makedirs(tokens, exist_ok=True)
    conf = os.path.join(base_dir, 'softhsm2.conf')
    with open(conf, 'w', encoding='utf-8') as f:
        f.write('directories.tokendir = %s\nobjectstore.backend = file\n'
                'log.level = ERROR\nslots.removable = false\n' % tokens)
    monkeypatch.setenv('SOFTHSM2_CONF', conf)
    subprocess.run(['softhsm2-util', '--init-token', '--free', '--label',
                    label, '--pin', pin, '--so-pin', HSM_SO_PIN],
                   check=True, capture_output=True)
    config = ca_config_factory({'token': {
        'type': 'pkcs11', 'module': SOFTHSM_LIBRARY, 'token_name': label}})
    nss.write_password_conf(config.paths.password_file,
                            {'internal': NSS_PIN,
                             'hardware-%s' % label: pin})
    return config


@pytest.fixture
def nss_config(ca_config_factory):
    """CAConfig with a fresh NSS sql: database and password.conf."""
    return make_nss_config(ca_config_factory)


@pytest.fixture
def nss_token(nss_config):
    """Open :class:`NSSSoftToken` (closed after the test)."""
    token = nss.NSSSoftToken(nss_config)
    try:
        yield token
    finally:
        token.close()


@pytest.fixture
def hsm_config(ca_config_factory, monkeypatch, ca_tmpdir):
    """CAConfig of type pkcs11 on a private SoftHSM2 token."""
    return make_softhsm_config(ca_config_factory, monkeypatch, ca_tmpdir)


@pytest.fixture
def hsm_token(hsm_config):
    """Open :class:`HSMToken` on SoftHSM2 (closed after the test)."""
    from ipaserver.ca.token.hsm import HSMToken
    token = HSMToken(hsm_config)
    try:
        yield token
    finally:
        token.close()


@pytest.fixture(params=['nss', 'softhsm'])
def any_token(request, ca_config_factory, monkeypatch, ca_tmpdir):
    """Each real PKCS#11 token in turn."""
    from ipaserver.ca.token import open_token
    if request.param == 'nss':
        config = make_nss_config(ca_config_factory)
    else:
        config = make_softhsm_config(ca_config_factory, monkeypatch,
                                     ca_tmpdir)
    token = open_token(config)
    try:
        yield token
    finally:
        token.close()


def import_private_key(token, nickname, private_key, extractable=False):
    """Store an existing key on a PKCS#11 token (test helper only).

    Creates a sensitive private key object (non-extractable by default)
    and its public key object with the NSS key id, like an HSM key
    imported by the administrator.
    """
    public_key = private_key.public_key()
    key_id = key_id_for_public_key(public_key)
    label = nickname

    def intb(value):
        return value.to_bytes((value.bit_length() + 7) // 8 or 1, 'big')

    common = {p11.CKA_TOKEN: True, p11.CKA_LABEL: label,
              p11.CKA_ID: key_id}
    if isinstance(private_key, rsa.RSAPrivateKey):
        numbers = private_key.private_numbers()
        pub = numbers.public_numbers
        private = {
            p11.CKA_CLASS: p11.CKO_PRIVATE_KEY,
            p11.CKA_KEY_TYPE: p11.CKK_RSA,
            p11.CKA_PRIVATE: True, p11.CKA_SENSITIVE: True,
            p11.CKA_EXTRACTABLE: extractable, p11.CKA_SIGN: True,
            p11.CKA_DECRYPT: True, p11.CKA_UNWRAP: True,
            p11.CKA_MODULUS: intb(pub.n),
            p11.CKA_PUBLIC_EXPONENT: intb(pub.e),
            p11.CKA_PRIVATE_EXPONENT: intb(numbers.d),
            p11.CKA_PRIME_1: intb(numbers.p),
            p11.CKA_PRIME_2: intb(numbers.q),
            p11.CKA_EXPONENT_1: intb(numbers.dmp1),
            p11.CKA_EXPONENT_2: intb(numbers.dmq1),
            p11.CKA_COEFFICIENT: intb(numbers.iqmp),
        }
        public = {
            p11.CKA_CLASS: p11.CKO_PUBLIC_KEY, p11.CKA_KEY_TYPE: p11.CKK_RSA,
            p11.CKA_PRIVATE: False, p11.CKA_VERIFY: True,
            p11.CKA_ENCRYPT: True, p11.CKA_WRAP: True,
            p11.CKA_MODULUS: intb(pub.n),
            p11.CKA_PUBLIC_EXPONENT: intb(pub.e),
        }
    elif isinstance(private_key, ec.EllipticCurvePrivateKey):
        from ipaserver.ca.x509 import algorithms, der as der_mod
        params = der_mod.encode_oid(algorithms.curve_oid(private_key.curve))
        size = (private_key.curve.key_size + 7) // 8
        private = {
            p11.CKA_CLASS: p11.CKO_PRIVATE_KEY, p11.CKA_KEY_TYPE: p11.CKK_EC,
            p11.CKA_PRIVATE: True, p11.CKA_SENSITIVE: True,
            p11.CKA_EXTRACTABLE: extractable, p11.CKA_SIGN: True,
            p11.CKA_EC_PARAMS: params,
            p11.CKA_VALUE: private_key.private_numbers().private_value
            .to_bytes(size, 'big'),
        }
        point = public_key.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint)
        public = {
            p11.CKA_CLASS: p11.CKO_PUBLIC_KEY, p11.CKA_KEY_TYPE: p11.CKK_EC,
            p11.CKA_PRIVATE: False, p11.CKA_VERIFY: True,
            p11.CKA_EC_PARAMS: params,
            p11.CKA_EC_POINT: der_mod.encode_octet_string(point),
        }
    else:
        raise TypeError(type(private_key))
    private.update(common)
    public.update(common)

    def op(session):
        session.create_object(private)
        session.create_object(public)
    token._run(op, read_write=True)
    return token.get_private_key(nickname)
