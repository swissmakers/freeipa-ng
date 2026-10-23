#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""SoftToken: the in-memory test token implements the Token interface."""

import os

import pytest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from ipaserver.ca import constants, errors
from ipaserver.ca.token import nss, open_token
from ipaserver.ca.token.softtoken import SoftToken
from ipaserver.ca.token.token import (
    DECRYPTION_FAILED, KeyHandle, Signer, Token, key_id_for_public_key)
from ipaserver.ca.x509 import verify

from ipatests.test_ipaserver.test_ca.test_token_helpers import (
    load_p12, make_nss_config, read_golden)

CA_NICK = constants.CA_SIGNING_NICKNAME
DATA = b'soft token data'


def test_testing_flag_required():
    with pytest.raises(errors.CAValueError):
        SoftToken()
    with pytest.raises(errors.CAValueError):
        SoftToken(testing=1)
    assert isinstance(SoftToken(testing=True), Token)


def test_conftest_fixture(soft_token, ca_keypair):
    key = soft_token.get_private_key(CA_NICK)
    assert isinstance(key, KeyHandle)
    assert key.key_id == key_id_for_public_key(ca_keypair.public_key)
    assert soft_token.get_certificate(CA_NICK) == ca_keypair.der
    assert soft_token.list_certificates() == [(CA_NICK, ca_keypair.der)]
    assert soft_token.list_private_keys() == [CA_NICK]
    signer = soft_token.signer(CA_NICK, 'SHA256withRSA')
    verify.verify_signature(ca_keypair.public_key, signer.sign(DATA), DATA,
                            'SHA256withRSA')
    assert soft_token.sign_count == 1


def test_key_certificate_mismatch(ca_keypair, ca_keypair_factory):
    other = ca_keypair_factory(key_type='ec')
    with pytest.raises(errors.TokenError, match='does not match'):
        SoftToken.from_keys({CA_NICK: (ca_keypair.private_key, other.der)})


@pytest.mark.parametrize('key_type, size, curve, algs', [
    ('RSA', 2048, None, ('SHA256withRSA', 'SHA384withRSA', 'SHA512withRSA',
                         'SHA256withRSA/PSS', 'SHA512withRSA/PSS')),
    ('EC', None, 'P-256', ('SHA256withEC', 'SHA384withEC')),
    ('EC', None, 'P-521', ('SHA512withEC',)),
])
def test_generate_and_sign(key_type, size, curve, algs):
    tok = SoftToken(testing=True)
    key = tok.generate_key_pair('k', key_type, size, curve=curve)
    assert key.key_type == key_type
    for alg in algs:
        verify.verify_signature(key.public_key, tok.sign(key, alg, DATA),
                                DATA, alg)
    with pytest.raises(errors.CAValueError):
        tok.generate_key_pair('k', key_type, size, curve=curve)
    assert tok.delete_private_key('k') == 1
    assert tok.delete_private_key('k') == 0
    with pytest.raises(errors.KeyNotFound):
        tok.get_private_key('k')
    with pytest.raises(errors.KeyNotFound):
        tok.sign(key, algs[0], DATA)
    tok.close()
    with pytest.raises(errors.TokenNotReady):
        tok.list_certificates()


def test_validation():
    tok = SoftToken(testing=True)
    key = tok.generate_key_pair('k', 'RSA', 2048)
    with pytest.raises(errors.CAValueError):
        tok.sign(key, 'SHA256withEC', DATA)
    with pytest.raises(errors.CAValueError):
        tok.sign(key, 'SHA256withRSA', 'text')
    with pytest.raises(errors.CAValueError):
        Signer(key, 'MD5withRSA')
    with pytest.raises(errors.CAValueError):
        tok.add_key('dsa', object())
    with pytest.raises(errors.CAValueError):
        tok.import_certificate('x', b'junk')
    with pytest.raises(errors.KeyNotFound):
        tok.get_certificate('x')
    with pytest.raises(errors.KeyNotFound):
        tok.get_private_key('other:k')
    assert tok.get_private_key('SoftToken:k').nickname == 'k'
    with pytest.raises(errors.CAValueError):
        tok.random(0)
    assert len(tok.random(7)) == 7
    assert tok.reload_if_changed() is False


def test_secrets_round_trip():
    tok = SoftToken(testing=True)
    key = tok.generate_key_pair('transport', 'RSA', 2048)
    for key_type, length, mech, iv_len in (
            ('AES', 16, 'AES-CBC-PAD', 16), ('AES', 32, 'AES-CBC-PAD', 16),
            ('DES3', 24, 'DES3-CBC-PAD', 8)):
        secret = tok.generate_secret(key_type, length, extractable=True)
        iv = os.urandom(iv_len)
        ciphertext = tok.encrypt(secret, mech, iv, b'abc' * 50)
        assert tok.decrypt(secret, mech, iv, ciphertext) == b'abc' * 50
        for pad, h in (('pkcs1v15', 'sha256'), ('oaep', 'sha1'),
                       ('oaep', 'sha256')):
            wrapped = tok.rsa_wrap_secret(key, secret, pad, oaep_hash=h)
            with tok.rsa_unwrap_secret(key, wrapped, pad, oaep_hash=h,
                                       key_type=key_type,
                                       length=length) as unwrapped:
                assert tok.decrypt(unwrapped, mech, iv, ciphertext) == \
                    b'abc' * 50
        secret.destroy()
        with pytest.raises(errors.CAValueError):
            tok.encrypt(secret, mech, iv, b'x')
    not_extractable = tok.generate_secret('AES', 16)
    with pytest.raises(errors.TokenError):
        tok.rsa_wrap_secret(key, not_extractable, 'pkcs1v15')


def test_uniform_failures():
    tok = SoftToken(testing=True)
    key = tok.generate_key_pair('t', 'RSA', 2048)
    secret = tok.generate_secret('AES', 16, extractable=True)
    iv = b'\x00' * 16
    # one block whose padding byte is 0x01; flipping the last IV bit makes
    # it decrypt to 0x00, which is never valid padding (a fixed ciphertext
    # under a random key had valid padding with probability ~1/256)
    one_block = tok.encrypt(secret, 'AES-CBC-PAD', iv, b'a' * 15)
    bad_iv = iv[:-1] + bytes([iv[-1] ^ 1])
    bad = []
    for call in (
            lambda: tok.decrypt(secret, 'AES-CBC-PAD', bad_iv, one_block),
            lambda: tok.decrypt(secret, 'AES-CBC-PAD', iv, b'\x00' * 5),
            lambda: tok.rsa_unwrap_secret(key, os.urandom(256), 'oaep'),
            lambda: tok.rsa_unwrap_secret(
                key, key.public_key.encrypt(b'x' * 24, _pkcs1()),
                'pkcs1v15', length=16)):
        with pytest.raises(errors.DecryptionError) as exc:
            call()
        bad.append(str(exc.value))
    assert set(bad) == {DECRYPTION_FAILED}


def _pkcs1():
    return padding.PKCS1v15()


def test_private_key_wrap():
    tok = SoftToken(testing=True)
    for key in (tok.generate_key_pair('r', 'RSA', 2048),
                tok.generate_key_pair('e', 'EC', curve='P-384')):
        secret = tok.generate_secret('AES', 16, extractable=True)
        iv = os.urandom(16)
        for mech, use_iv in (('AES-CBC-PAD', iv), ('AES-KWP', None)):
            blob = tok.wrap_private_key(secret, mech, use_iv, key)
            other = SoftToken(testing=True)
            other_secret = other.generate_secret('AES', 16)
            other_secret.handle.value = secret.handle.value
            copy = other.unwrap_private_key(other_secret, mech, use_iv,
                                            blob, 'copy', key.public_key)
            assert copy.key_id == key.key_id
            with pytest.raises(errors.DecryptionError):
                other.unwrap_private_key(
                    other_secret, mech, use_iv, blob, 'wrong',
                    rsa.generate_private_key(
                        public_exponent=65537,
                        key_size=2048).public_key())
            with pytest.raises(errors.DecryptionError):
                other.unwrap_private_key(other_secret, mech, use_iv,
                                         b'\x00' * 48, 'junk',
                                         key.public_key)


def test_matches_nss_softoken(ca_config_factory):
    """PKCS#1 v1.5 signatures of SoftToken and the NSS softoken agree."""
    key, cert = load_p12('ca-signing.p12')
    soft = SoftToken.from_keys({CA_NICK: (key, cert.public_bytes(
        serialization.Encoding.DER))})
    config = make_nss_config(ca_config_factory)
    nss.import_pkcs12(config.paths.token_dir,
                      read_golden('private-TEST-ONLY', 'ca-signing.p12'),
                      'Secret123', config.paths.password_file)
    token = open_token(config)
    try:
        for alg in ('SHA256withRSA', 'SHA384withRSA', 'SHA512withRSA'):
            assert soft.signer(CA_NICK, alg).sign(DATA) == \
                token.signer(CA_NICK, alg).sign(DATA)
        assert soft.get_private_key(CA_NICK).key_id == \
            token.get_private_key(CA_NICK).key_id
    finally:
        token.close()


def test_ec_add_key(ca_keypair_factory):
    pair = ca_keypair_factory(key_type='ec', curve='secp384r1')
    tok = SoftToken.from_keys({'ec': (pair.private_key, pair.der)})
    key = tok.get_private_key('ec')
    assert (key.key_type, key.key_size) == ('EC', 384)
    sig = tok.sign(key, 'SHA384withEC', DATA)
    pair.public_key.verify(sig, DATA, ec.ECDSA(hashes.SHA384()))
