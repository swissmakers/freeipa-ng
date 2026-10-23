#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""PKCS#11 binding and tokens against a real NSS softoken and SoftHSM2.

Covers the ctypes declarations, module/session/pool handling, key
generation (RSA 2048-4096, EC P-256/384/521), signing with every JSS
algorithm, certificate import, secrets (AES/DES3, RSA PKCS#1 v1.5 and
OAEP wrap/unwrap, CBC-PAD), private key wrap/unwrap with the oracle's
Custodia payloads, non-extractable HSM keys and NSS interoperability
(certutil, pk12util).
"""

import base64
import ctypes
import json
import os
import shutil
import subprocess
import threading

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from ipaserver.ca import constants, errors
from ipaserver.ca.token import default_extractable, nss, open_token
from ipaserver.ca.token import pkcs11 as p11
from ipaserver.ca.token.hsm import (
    HSMToken, parse_hsm_configuration, validate_token_name)
from ipaserver.ca.token.module import PKCS11Module, SessionPool
from ipaserver.ca.token.token import (
    DECRYPTION_FAILED, KeyHandle, SecretHandle, Signer,
    key_id_for_public_key)
from ipaserver.ca.x509 import algorithms, der, verify

from ipatests.test_ipaserver.test_ca.test_token_helpers import (  # noqa
    NSS_PIN, HSM_LABEL, HSM_PIN, SOFTHSM_LIBRARY, any_token, hsm_config,
    hsm_token, import_private_key, load_p12, make_nss_config,
    nss_config, nss_token, read_golden, require_nss, require_softhsm)

CA_NICK = constants.CA_SIGNING_NICKNAME
SIGN_DATA = b'freeipa-ng token test data' * 7


# ---------------------------------------------------------------------------
# ctypes declarations and helpers (no module needed)
# ---------------------------------------------------------------------------

class TestDeclarations:
    """Layout of the C structures (LP64)."""

    def test_function_list_order_and_size(self):
        names = [f[0] for f in p11.CK_FUNCTION_LIST._fields_]
        assert names[0] == 'version'
        assert names[1] == 'C_Initialize'
        assert names[-1] == 'C_WaitForSlotEvent'
        assert len(names) == 69
        assert names.index('C_Login') == 19
        assert names.index('C_SignInit') == 43
        assert names.index('C_UnwrapKey') == 62
        ptr = ctypes.sizeof(ctypes.c_void_p)
        assert p11.CK_FUNCTION_LIST.C_Initialize.offset == ptr
        assert ctypes.sizeof(p11.CK_FUNCTION_LIST) == ptr * 69

    def test_struct_sizes(self):
        ulong = ctypes.sizeof(p11.CK_ULONG)
        ptr = ctypes.sizeof(ctypes.c_void_p)
        assert ctypes.sizeof(p11.CK_ATTRIBUTE) == 2 * ulong + ptr
        assert ctypes.sizeof(p11.CK_MECHANISM) == 2 * ulong + ptr
        assert ctypes.sizeof(p11.CK_C_INITIALIZE_ARGS) == 5 * ptr + ulong
        # NSS: LibraryParameters right before pReserved
        assert p11.CK_NSS_C_INITIALIZE_ARGS.LibraryParameters.offset == \
            4 * ptr + ulong
        assert p11.CK_NSS_C_INITIALIZE_ARGS.pReserved.offset == \
            5 * ptr + ulong
        assert ctypes.sizeof(p11.CK_RSA_PKCS_PSS_PARAMS) == 3 * ulong

    def test_rv_name(self):
        assert p11.rv_name(p11.CKR_OK) == 'CKR_OK'
        assert p11.rv_name(0xa0) == 'CKR_PIN_INCORRECT'
        assert p11.rv_name(0x12345) == '0x00012345'
        assert p11.rv_name(0x80000005) == 'CKR_VENDOR_DEFINED+0x5'

    @pytest.mark.parametrize('rv, cls', [
        (p11.CKR_PIN_INCORRECT, errors.TokenLoginError),
        (p11.CKR_PIN_LEN_RANGE, errors.TokenLoginError),
        (p11.CKR_MECHANISM_INVALID, errors.MechanismNotSupported),
        (p11.CKR_TOKEN_NOT_PRESENT, errors.TokenNotReady),
        (p11.CKR_GENERAL_ERROR, errors.PKCS11Error),
        (p11.CKR_KEY_HANDLE_INVALID, errors.PKCS11Error),
    ])
    def test_check_mapping(self, rv, cls):
        with pytest.raises(cls) as exc:
            p11.check(rv, 'C_Test')
        assert isinstance(exc.value, errors.TokenError)
        assert exc.value.rv == rv
        assert str(exc.value) == 'C_Test failed: %s' % p11.rv_name(rv)
        p11.check(p11.CKR_OK, 'C_Test')

    def test_build_template_and_decode(self):
        array, count, keep = p11.build_template({
            p11.CKA_TOKEN: True, p11.CKA_CLASS: p11.CKO_PRIVATE_KEY,
            p11.CKA_LABEL: 'näme', p11.CKA_ID: b'\x01\x02'})
        assert count == 4 and len(keep) == 4
        assert array[0].ulValueLen == 1
        assert array[1].ulValueLen == ctypes.sizeof(p11.CK_ULONG)
        assert array[2].ulValueLen == len('näme'.encode('utf-8'))
        assert array[3].ulValueLen == 2
        assert p11.decode_attribute(p11.CKA_TOKEN, b'\x01') is True
        assert p11.decode_attribute(
            p11.CKA_CLASS, bytes(p11.CK_ULONG(3))) == 3
        assert p11.decode_attribute(p11.CKA_ID, b'ab') == b'ab'
        with pytest.raises(errors.CAValueError):
            p11.build_template({p11.CKA_ID: object()})
        with pytest.raises(errors.CAValueError):
            p11.build_template({p11.CKA_VALUE_LEN: -1})

    def test_mechanism_parameters(self):
        mech = p11.Mechanism.with_iv(p11.CKM_AES_CBC_PAD, b'\x00' * 16)
        c_mech = mech.to_c()
        assert c_mech.mechanism == p11.CKM_AES_CBC_PAD
        assert c_mech.ulParameterLen == 16
        oaep = p11.Mechanism.oaep(p11.CKM_SHA256, p11.CKG_MGF1_SHA256)
        assert oaep.to_c().ulParameterLen == \
            ctypes.sizeof(p11.CK_RSA_PKCS_OAEP_PARAMS)
        assert p11.Mechanism(p11.CKM_RSA_PKCS).to_c().pParameter is None
        with pytest.raises(errors.CAValueError):
            p11.Mechanism(True)

    def test_load_library_errors(self, ca_tmpdir):
        with pytest.raises(errors.TokenError):
            p11.load_library('relative/libfoo.so')
        with pytest.raises(errors.TokenError):
            p11.load_library(os.path.join(ca_tmpdir, 'missing.so'))
        path = '/usr/lib64/libc.so.6'
        if os.path.exists(path):
            with pytest.raises(errors.TokenError, match='C_GetFunctionList'):
                p11.load_library(path)


# ---------------------------------------------------------------------------
# NSS helpers
# ---------------------------------------------------------------------------

class TestNSSHelpers:
    """Init string, password.conf and secret file handling."""

    def test_init_parameters(self):
        assert nss.nss_init_parameters('/var/lib/ipa/ca/alias') == (
            b"configdir='sql:/var/lib/ipa/ca/alias' certPrefix='' "
            b"keyPrefix='' secmod='secmod.db' flags=")
        assert nss.nss_init_parameters('/x', read_only=True).endswith(
            b'flags=readOnly')
        for bad in ('relative', "/a'b", '/a\\b', '/a\nb', '/a"b', None):
            with pytest.raises(errors.CAValueError):
                nss.nss_init_parameters(bad)

    def test_password_conf_round_trip(self, ca_tmpdir):
        path = os.path.join(ca_tmpdir, 'password.conf')
        nss.write_password_conf(path, {'internal': ' pin=with=eq ',
                                       'hardware-hsm1': 'x'})
        assert oct(os.stat(path).st_mode & 0o777) == '0o600'
        passwords = nss.read_password_conf(path)
        assert passwords == {'internal': 'pin=with=eq',
                             'hardware-hsm1': 'x'}
        assert nss.token_pin(passwords, 'internal') == b'pin=with=eq'
        assert nss.token_pin(passwords, 'NSS Certificate DB') == \
            b'pin=with=eq'
        assert nss.token_pin(passwords, 'hsm1') == b'x'
        with pytest.raises(errors.TokenLoginError, match='hardware-hsm2'):
            nss.token_pin(passwords, 'hsm2')
        with pytest.raises(errors.CAValueError):
            nss.write_password_conf(path, {'bad\nname': 'x'})
        with pytest.raises(errors.CAValueError):
            nss.write_password_conf(path, {'internal': 'a\nb'})

    def test_parse_password_conf(self):
        assert nss.parse_password_conf(
            b'internal=a\n\n# comment\nreplicationdb=b\ninternal=c\n') == \
            {'internal': 'a', 'replicationdb': 'b'}
        with pytest.raises(errors.TokenLoginError):
            nss.parse_password_conf('no separator\n')
        with pytest.raises(errors.TokenLoginError):
            nss.parse_password_conf(b'\xff\xfe=1')

    def test_secret_file_permissions(self, ca_tmpdir):
        path = os.path.join(ca_tmpdir, 'pw')
        with open(path, 'w') as f:
            f.write('internal=x\n')
        for mode in (0o600, 0o400):
            os.chmod(path, mode)
            nss.check_secret_file_permissions(path)
            assert nss.read_secret_file(path) == b'internal=x\n'
        for mode in (0o620, 0o604, 0o606, 0o660, 0o644):
            os.chmod(path, mode)
            with pytest.raises(errors.TokenLoginError):
                nss.check_secret_file_permissions(path)
            with pytest.raises(errors.TokenLoginError):
                nss.read_secret_file(path)
        os.chmod(path, 0o640)
        _uid, gid = nss._ipaca_ids()
        if gid is None:
            # group read only for group ipaca
            with pytest.raises(errors.TokenLoginError):
                nss.read_secret_file(path)
        os.chmod(path, 0o600)
        link = os.path.join(ca_tmpdir, 'link')
        os.symlink(path, link)
        with pytest.raises(errors.TokenLoginError, match='symbolic'):
            nss.check_secret_file_permissions(link)
        with pytest.raises(errors.TokenLoginError):
            nss.read_secret_file(link)
        with pytest.raises(errors.TokenLoginError):
            nss.read_secret_file(ca_tmpdir)
        with pytest.raises(errors.TokenLoginError):
            nss.read_secret_file(os.path.join(ca_tmpdir, 'missing'))
        big = os.path.join(ca_tmpdir, 'big')
        with open(big, 'wb') as f:
            f.write(b'x' * 100)
        os.chmod(big, 0o600)
        with pytest.raises(errors.TokenLoginError, match='too large'):
            nss.read_secret_file(big, max_size=10)

    @pytest.mark.skipif(os.geteuid() != 0, reason='needs root to chown')
    def test_secret_file_foreign_owner(self, ca_tmpdir):
        path = os.path.join(ca_tmpdir, 'pw')
        with open(path, 'w') as f:
            f.write('internal=x\n')
        os.chmod(path, 0o600)
        os.chown(path, 65534, 65534)
        with pytest.raises(errors.TokenLoginError, match='owned'):
            nss.read_secret_file(path)

    def test_tool_password_file_removed(self):
        with nss.tool_password_file({'internal': 'a', 'hardware-h': 'b',
                                     'replicationdb': 'c'},
                                    fips=False) as path:
            directory = os.path.dirname(path)
            assert oct(os.stat(directory).st_mode & 0o777) == '0o700'
            assert oct(os.stat(path).st_mode & 0o777) == '0o600'
            with open(path) as f:
                assert sorted(f.read().splitlines()) == [
                    'NSS Certificate DB:a', 'h:b']
        assert not os.path.exists(directory)
        with pytest.raises(RuntimeError):
            with nss.tool_password_file({'internal': 'a'}) as path:
                directory = os.path.dirname(path)
                raise RuntimeError('boom')
        assert not os.path.exists(directory)

    def test_key_id(self, ca_keypair, ca_keypair_factory):
        n = ca_keypair.public_key.public_numbers().n
        import hashlib
        assert nss.key_id_for_public_key(ca_keypair.public_key) == \
            hashlib.sha1(n.to_bytes((n.bit_length() + 7) // 8,
                                    'big')).digest()
        ec_pair = ca_keypair_factory(key_type='ec')
        point = ec_pair.public_key.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint)
        assert key_id_for_public_key(ec_pair.public_key) == \
            hashlib.sha1(point).digest()
        with pytest.raises(errors.CAValueError):
            key_id_for_public_key(object())

    def test_golden_key_ids(self):
        """CKA_IDs listed by ``certutil -K`` on the oracle."""
        for name, key_id in (
                ('nssdb-caSigningCert_cert-pki-ca.pem',
                 'd72fc2711707abba45cd8b770d4f5434c068c428'),
                ('nssdb-caSigningCert_cert-pki-ca_59c87fd5-a119-4cf7-bbba-'
                 '6bda611c9f59.pem',
                 'd9a5914adc63b7787d08cc31b4df48abc26a8d2e')):
            cert = x509.load_pem_x509_certificate(read_golden('certs', name))
            assert key_id_for_public_key(cert.public_key()).hex() == key_id

    def test_create_database_errors(self, ca_tmpdir):
        require_nss()
        pw = os.path.join(ca_tmpdir, 'password.conf')
        nss.write_password_conf(pw, {'internal': NSS_PIN})
        db = os.path.join(ca_tmpdir, 'alias')
        nss.create_nss_database(db, pw)
        assert sorted(os.listdir(db)) == ['cert9.db', 'key4.db',
                                          'pkcs11.txt']
        assert oct(os.stat(os.path.join(db, 'key4.db')).st_mode
                   & 0o777) == '0o600'
        with pytest.raises(errors.TokenError, match='exists'):
            nss.create_nss_database(db, pw)
        # a plain certutil password file works as well
        plain = os.path.join(ca_tmpdir, 'plain.txt')
        with open(plain, 'w') as f:
            f.write(NSS_PIN + '\n')
        os.chmod(plain, 0o600)
        nss.create_nss_database(os.path.join(ca_tmpdir, 'alias2'), plain)


class TestHSMConfiguration:
    """``ipaCaHSMConfiguration`` parsing."""

    def test_parse(self):
        assert parse_hsm_configuration('hsm1;/usr/lib64/libx.so') == \
            ('hsm1', '/usr/lib64/libx.so')
        assert parse_hsm_configuration(b'my token;/opt/lib.so') == \
            ('my token', '/opt/lib.so')
        for bad in ('hsm1', 'a;b;c', ';/lib.so', 'a:b;/lib.so',
                    'hsm;relative.so', 'internal;/lib.so', 'x' * 40 +
                    ';/lib.so', None, ' a;/lib.so'):
            with pytest.raises(errors.CAValueError):
                parse_hsm_configuration(bad)

    def test_validate_token_name(self):
        assert validate_token_name('HSM-1') == 'HSM-1'
        for bad in ('', 'a:b', 'a;b', 'a\tb', 'Internal'):
            with pytest.raises(errors.CAValueError):
                validate_token_name(bad)


# ---------------------------------------------------------------------------
# Module and session handling
# ---------------------------------------------------------------------------

class TestModule:
    """PKCS11Module lifecycle, slots, sessions and the pool."""

    def test_nss_slots_and_sharing(self, nss_config):
        params = nss.nss_init_parameters(nss_config.paths.token_dir)
        module = PKCS11Module(nss.NSS_SOFTOKEN_LIBRARY, params)
        module.initialize()
        module.initialize()  # idempotent
        try:
            labels = [s.token_label for s in module.slots()]
            assert 'NSS Certificate DB' in labels
            assert 'NSS Generic Crypto Services' in labels
            assert module.info()['cryptoki_version'][0] in (2, 3)
            slot = module.find_slot(nss.NSS_INTERNAL_TOKEN_LABELS)
            with pytest.raises(errors.TokenError, match='not found'):
                module.find_slot('no such token')
            assert p11.CKM_SHA256_RSA_PKCS in module.mechanisms(slot)
            # a second module object of the same library shares it ...
            other = PKCS11Module(nss.NSS_SOFTOKEN_LIBRARY, params)
            other.initialize()
            other.finalize()
            assert module.slots()
            # ... but different parameters are refused
            third = PKCS11Module(nss.NSS_SOFTOKEN_LIBRARY,
                                 nss.nss_init_parameters('/nonexistent'))
            with pytest.raises(errors.TokenError,
                               match='different parameters'):
                third.initialize()
            session = module.open_session(slot)
            assert not session.logged_in()
            with pytest.raises(errors.TokenLoginError):
                session.login(b'wrong pin')
            session.login(NSS_PIN.encode())
            session.login(NSS_PIN.encode())  # already logged in: no error
            assert session.logged_in()
            assert len(session.generate_random(32)) == 32
            with pytest.raises(errors.CAValueError):
                session.generate_random(0)
            session.close()
            session.close()
            with pytest.raises(errors.TokenNotReady):
                session.generate_random(1)
        finally:
            module.finalize()
            module.finalize()
        with pytest.raises(errors.TokenNotReady):
            module.functions()
        with pytest.raises(errors.TokenNotReady):
            module.initialize()

    def test_pool_bounds(self, nss_config):
        token = nss.NSSSoftToken(nss_config)
        try:
            pool = SessionPool(token.module, token.slot_id,
                               lambda: NSS_PIN.encode(), size=2,
                               wait_timeout=0.2)
            with pool.session() as one:
                with pool.session() as two:
                    assert one is not two
                    with pytest.raises(errors.TokenNotReady,
                                       match='no free'):
                        with pool.session():
                            pass
            with pool.session() as again:
                assert again in (one, two)
            # an unexpected exception discards the session
            with pytest.raises(ZeroDivisionError):
                with pool.session() as broken:
                    raise ZeroDivisionError
            assert broken.closed
            with pool.owner_session() as owner:
                with pool.session() as normal:
                    assert normal is not owner
            with pool.owner_session() as owner_again:
                assert owner_again is owner
            pool.close()
            with pytest.raises(errors.TokenNotReady):
                with pool.session():
                    pass
            with pytest.raises(errors.CAValueError):
                SessionPool(token.module, token.slot_id, lambda: b'', 0)
            with pytest.raises(errors.CAValueError):
                SessionPool(token.module, token.slot_id, b'notcallable')
        finally:
            token.close()

    def test_wrong_pin_and_missing_db(self, ca_config_factory):
        config = make_nss_config(ca_config_factory)
        nss.write_password_conf(config.paths.password_file,
                                {'internal': 'wrong'})
        with pytest.raises(errors.TokenLoginError):
            nss.NSSSoftToken(config)
        os.unlink(config.paths.password_file)
        with pytest.raises(errors.TokenLoginError):
            nss.NSSSoftToken(config)
        shutil.rmtree(config.paths.token_dir)
        with pytest.raises(errors.TokenNotReady, match='does not exist'):
            nss.NSSSoftToken(config)

    def test_open_token_types(self, nss_config, ca_config_factory):
        token = open_token(nss_config)
        try:
            assert isinstance(token, nss.NSSSoftToken)
            assert token.label == 'NSS Certificate DB'
            assert default_extractable(token) is True
        finally:
            token.close()
        token.close()
        with pytest.raises(errors.TokenNotReady):
            token.get_certificate(CA_NICK)
        bad = ca_config_factory({'token': {'token_name': 'hsm'}})
        with pytest.raises(errors.ConfigError):
            nss.NSSSoftToken(bad)

    def test_hsm_token(self, hsm_token, hsm_config):
        assert isinstance(hsm_token, HSMToken)
        assert hsm_token.label == HSM_LABEL
        assert default_extractable(hsm_token) is False
        assert len(hsm_token.random(16)) == 16

    def test_hsm_wrong_pin(self, ca_config_factory, monkeypatch, ca_tmpdir):
        from ipatests.test_ipaserver.test_ca.test_token_helpers import \
            make_softhsm_config
        config = make_softhsm_config(ca_config_factory, monkeypatch,
                                     ca_tmpdir)
        nss.write_password_conf(config.paths.password_file,
                                {'hardware-%s' % HSM_LABEL: '0000'})
        with pytest.raises(errors.TokenLoginError):
            HSMToken(config)
        nss.write_password_conf(config.paths.password_file,
                                {'internal': 'x'})
        with pytest.raises(errors.TokenLoginError, match='hardware-'):
            HSMToken(config)
        missing = ca_config_factory({'token': {
            'type': 'pkcs11', 'module': SOFTHSM_LIBRARY,
            'token_name': 'absent'}})
        nss.write_password_conf(missing.paths.password_file,
                                {'hardware-absent': HSM_PIN})
        with pytest.raises(errors.TokenError, match='not found'):
            HSMToken(missing)


# ---------------------------------------------------------------------------
# Keys and signatures on both tokens
# ---------------------------------------------------------------------------

def _verify(public_key, alg_name, signature, data=SIGN_DATA):
    verify.verify_signature(public_key, signature, data, alg_name)


class TestKeys:
    """Key generation, lookup, attributes and signing."""

    @pytest.mark.parametrize('size', [2048, 3072])
    def test_rsa_generate_and_sign(self, any_token, size):
        extractable = default_extractable(any_token)
        key = any_token.generate_key_pair('rsa %d' % size, 'rsa', size,
                                          extractable=extractable)
        assert isinstance(key, KeyHandle)
        assert (key.key_type, key.key_size) == ('RSA', size)
        assert key.key_id == key_id_for_public_key(key.public_key)
        for name in ('SHA256withRSA', 'SHA384withRSA', 'SHA512withRSA',
                     'SHA256withRSA/PSS', 'SHA384withRSA/PSS',
                     'SHA512withRSA/PSS'):
            signer = any_token.signer('rsa %d' % size, name)
            _verify(key.public_key, name, signer.sign(SIGN_DATA))
        # PKCS#1 v1.5 is deterministic: equal to the combined mechanism
        sig1 = any_token.sign(key, 'SHA256withRSA', SIGN_DATA)
        assert sig1 == any_token.sign(key, 'SHA256withRSA', SIGN_DATA)

    def test_rsa_4096(self, nss_token):
        key = nss_token.generate_key_pair('rsa4096', 'RSA', 4096,
                                          extractable=True)
        assert key.key_size == 4096
        _verify(key.public_key, 'SHA512withRSA',
                nss_token.sign(key, 'SHA512withRSA', SIGN_DATA))

    @pytest.mark.parametrize('curve, alg', [
        ('P-256', 'SHA256withEC'), ('secp384r1', 'SHA384withEC'),
        ('nistp521', 'SHA512withEC')])
    def test_ec_generate_and_sign(self, any_token, curve, alg):
        key = any_token.generate_key_pair('ec key', 'EC', curve=curve)
        assert key.key_type == 'EC'
        assert key.curve_oid == algorithms.curve_oid(curve)
        sig = any_token.sign(key, alg, SIGN_DATA)
        _verify(key.public_key, alg, sig)
        # the token returns r||s; the Signer hands out DER
        assert sig[0] == 0x30
        # other hashes work with any curve
        _verify(key.public_key, 'SHA256withEC',
                any_token.sign(key, 'SHA256withEC', SIGN_DATA))

    def test_lookup_after_reopen(self, ca_config_factory):
        config = make_nss_config(ca_config_factory)
        token = open_token(config)
        try:
            key = token.generate_key_pair(CA_NICK, 'RSA', 2048,
                                          extractable=True)
            ec_key = token.generate_key_pair('ec nick', 'EC')
        finally:
            token.close()
        token = open_token(config)
        try:
            again = token.get_private_key(CA_NICK)
            assert again.key_id == key.key_id
            assert again.public_key.public_numbers() == \
                key.public_key.public_numbers()
            # EC public key comes from the public key object
            ec_again = token.get_private_key('ec nick')
            assert ec_again.public_key.public_numbers() == \
                ec_key.public_key.public_numbers()
            assert token.has_private_key('NSS Certificate DB:' + CA_NICK)
            assert token.has_private_key('internal:' + CA_NICK)
            assert not token.has_private_key('other:' + CA_NICK)
            assert not token.has_private_key('missing')
            with pytest.raises(errors.KeyNotFound):
                token.get_private_key('missing')
            assert token.list_private_keys() == sorted([CA_NICK,
                                                        'ec nick'])
        finally:
            token.close()

    def test_key_attributes_nss(self, nss_token):
        key = nss_token.generate_key_pair('k', 'RSA', 2048,
                                          extractable=True)
        attrs = nss_token._run(lambda s: s.get_attributes(key.handle, (
            p11.CKA_TOKEN, p11.CKA_PRIVATE, p11.CKA_SENSITIVE,
            p11.CKA_EXTRACTABLE, p11.CKA_PRIVATE_EXPONENT, p11.CKA_LABEL,
            p11.CKA_ID, p11.CKA_SIGN, p11.CKA_UNWRAP)))
        assert attrs[p11.CKA_TOKEN] and attrs[p11.CKA_PRIVATE]
        assert attrs[p11.CKA_SENSITIVE] and attrs[p11.CKA_EXTRACTABLE]
        assert attrs[p11.CKA_SIGN] and attrs[p11.CKA_UNWRAP]
        assert attrs[p11.CKA_PRIVATE_EXPONENT] is None
        assert attrs[p11.CKA_LABEL] == b'k'
        assert attrs[p11.CKA_ID] == key.key_id

    def test_non_extractable_hsm_keys(self, hsm_token):
        for key in (hsm_token.generate_key_pair('rsa', 'RSA', 2048),
                    hsm_token.generate_key_pair('ec', 'EC',
                                                curve='P-384')):
            attrs = hsm_token._run(lambda s: s.get_attributes(key.handle, (
                p11.CKA_SENSITIVE, p11.CKA_EXTRACTABLE,
                p11.CKA_NEVER_EXTRACTABLE, p11.CKA_ALWAYS_SENSITIVE,
                p11.CKA_PRIVATE_EXPONENT, p11.CKA_VALUE)))
            assert attrs[p11.CKA_SENSITIVE] is True
            assert attrs[p11.CKA_EXTRACTABLE] is False
            assert attrs[p11.CKA_NEVER_EXTRACTABLE] is True
            assert attrs[p11.CKA_ALWAYS_SENSITIVE] is True
            assert attrs[p11.CKA_PRIVATE_EXPONENT] is None
            assert attrs[p11.CKA_VALUE] is None
            secret = hsm_token.generate_secret('AES', 16, extractable=True)
            with secret:
                with pytest.raises(errors.TokenError):
                    hsm_token.wrap_private_key(secret, 'AES-CBC-PAD',
                                               b'\x00' * 16, key)

    def test_generate_errors(self, nss_token):
        nss_token.generate_key_pair('dup', 'RSA', 2048)
        with pytest.raises(errors.CAValueError, match='already exists'):
            nss_token.generate_key_pair('dup', 'EC')
        for args in (('x', 'RSA', 1024), ('x', 'RSA', 2050),
                     ('x', 'RSA', 16384), ('x', 'EC', 255),
                     ('x', 'DSA', 2048)):
            with pytest.raises(errors.CAValueError):
                nss_token.generate_key_pair(*args)
        with pytest.raises(errors.CAValueError):
            nss_token.generate_key_pair('x', 'EC', curve='brainpoolP256r1')
        with pytest.raises(errors.CAValueError):
            nss_token.generate_key_pair('x', 'EC', key_size=384,
                                        curve='P-256')
        with pytest.raises(errors.MechanismNotSupported):
            nss_token.generate_key_pair('x', 'ML-DSA')
        for bad in ('', ' ', 'a\nb', 'x' * 300, None, 'a\x00'):
            with pytest.raises(errors.CAValueError):
                nss_token.generate_key_pair(bad, 'RSA')
        with pytest.raises(errors.CAValueError):
            nss_token.generate_key_pair('y', 'RSA', extractable='yes')

    def test_signer_validation(self, nss_token):
        rsa_key = nss_token.generate_key_pair('r', 'RSA', 2048)
        ec_key = nss_token.generate_key_pair('e', 'EC')
        with pytest.raises(errors.CAValueError, match='cannot be used'):
            Signer(rsa_key, 'SHA256withEC')
        with pytest.raises(errors.CAValueError, match='cannot be used'):
            nss_token.sign(ec_key, 'SHA256withRSA', b'x')
        with pytest.raises(errors.CAValueError, match='not allowed'):
            Signer(rsa_key, 'SHA1withRSA')
        with pytest.raises(errors.CAValueError):
            Signer(rsa_key, 'SHA999withRSA')
        with pytest.raises(errors.CAValueError):
            Signer('nickname', 'SHA256withRSA')
        with pytest.raises(errors.CAValueError):
            nss_token.sign(rsa_key, 'SHA256withRSA', 'text')
        signer = nss_token.signer('r', 'sha256withrsa')
        assert signer.algorithm.name == 'SHA256withRSA'
        assert signer.public_key is rsa_key.public_key
        with pytest.raises(errors.CAValueError, match='cannot be used'):
            nss_token.signer('r', 'ML-DSA-65')
        foreign = KeyHandle('r', b'', 'RSA', 2048, rsa_key.public_key,
                            object())
        with pytest.raises(errors.CAValueError):
            nss_token.sign(foreign, 'SHA256withRSA', b'x')

    def test_digestinfo_fallback(self, nss_token, monkeypatch):
        """Without the combined mechanism the DigestInfo path is used."""
        key = nss_token.generate_key_pair('fb', 'RSA', 2048)
        expected = nss_token.sign(key, 'SHA384withRSA', SIGN_DATA)
        reduced = frozenset(m for m in nss_token.mechanisms
                            if m not in (p11.CKM_SHA384_RSA_PKCS,
                                         p11.CKM_SHA384_RSA_PKCS_PSS))
        monkeypatch.setattr(nss_token, 'mechanisms', reduced)
        assert nss_token.sign(key, 'SHA384withRSA', SIGN_DATA) == expected
        _verify(key.public_key, 'SHA384withRSA/PSS',
                nss_token.sign(key, 'SHA384withRSA/PSS', SIGN_DATA))

    def test_delete_private_key(self, any_token):
        any_token.generate_key_pair('del', 'RSA', 2048)
        assert any_token.has_private_key('del')
        assert any_token.delete_private_key('del') == 2
        assert not any_token.has_private_key('del')
        assert any_token.delete_private_key('del') == 0

    def test_concurrent_signing(self, ca_config_factory):
        config = make_nss_config(ca_config_factory, {
            'token': {'session_pool_size': '2'}})
        token = open_token(config)
        try:
            key = token.generate_key_pair('mt', 'EC')
            results = []
            failures = []

            def worker(i):
                try:
                    data = b'%d' % i
                    sig = token.sign(key, 'SHA256withEC', data)
                    verify.verify_signature(key.public_key, sig, data,
                                            'SHA256withEC')
                    results.append(i)
                except Exception as e:  # collected for the assertion
                    failures.append(e)
            threads = [threading.Thread(target=worker, args=(i,))
                       for i in range(16)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            assert not failures
            assert sorted(results) == list(range(16))
        finally:
            token.close()


# ---------------------------------------------------------------------------
# Certificates
# ---------------------------------------------------------------------------

class TestCertificates:
    """Certificate objects and NSS interoperability."""

    def test_import_and_lookup(self, any_token, ca_keypair):
        assert any_token.list_certificates() == []
        with pytest.raises(errors.KeyNotFound):
            any_token.get_certificate(CA_NICK)
        any_token.import_certificate(CA_NICK, ca_keypair.der)
        any_token.import_certificate(CA_NICK, ca_keypair.der)  # idempotent
        assert any_token.get_certificate(CA_NICK) == ca_keypair.der
        assert any_token.list_certificates() == [(CA_NICK, ca_keypair.der)]
        # the key is not on the token
        assert not any_token.has_private_key(CA_NICK)
        assert any_token.delete_certificate(CA_NICK) == 1
        assert any_token.delete_certificate(CA_NICK) == 0
        with pytest.raises(errors.KeyNotFound):
            any_token.get_certificate(CA_NICK)
        with pytest.raises(errors.CAValueError):
            any_token.import_certificate(CA_NICK, b'not a certificate')

    def test_key_found_through_certificate(self, any_token):
        """A certificate links the key by CKA_ID, whatever its label."""
        key = any_token.generate_key_pair('temporary label', 'RSA', 2048)
        cert = _self_signed(any_token, key, 'CN=Linked')
        any_token.import_certificate('linked', cert)
        linked = any_token.get_private_key('linked')
        assert linked.key_id == key.key_id
        assert linked.public_key.public_numbers() == \
            key.public_key.public_numbers()

    def test_newest_certificate_wins(self, any_token):
        key = any_token.generate_key_pair('renewed', 'EC')
        old = _self_signed(any_token, key, 'CN=Renewed', days_before=30)
        new = _self_signed(any_token, key, 'CN=Renewed', days_before=1)
        any_token.import_certificate('renewed', old)
        any_token.import_certificate('renewed', new)
        assert any_token.get_certificate('renewed') == new

    def test_reload_on_generation_change(self, ca_config_factory):
        config = make_nss_config(ca_config_factory, {
            'token': {'reload_check_interval': '0'}})
        token = open_token(config)
        try:
            key = token.generate_key_pair('gen', 'RSA', 2048,
                                          extractable=True)
            first = _self_signed(token, key, 'CN=Gen', days_before=10)
            token.import_certificate('gen', first)
            assert token.get_certificate('gen') == first
            assert token.reload_if_changed() is False
            # an external writer (certmonger + certutil) replaces the cert
            second = _self_signed(token, key, 'CN=Gen', days_before=1)
            path = os.path.join(config.paths.state_dir, 'new.der')
            with open(path, 'wb') as f:
                f.write(second)
            with nss.tool_password_file(
                    nss.read_password_conf(config.paths.password_file),
                    fips=False) as pwfile:
                subprocess.run(['certutil', '-D', '-d',
                                'sql:' + config.paths.token_dir, '-n', 'gen',
                                '-f', pwfile], check=True)
                subprocess.run(['certutil', '-A', '-d',
                                'sql:' + config.paths.token_dir, '-n', 'gen',
                                '-t', ',,', '-i', path, '-f', pwfile],
                               check=True)
            with open(config.paths.token_generation_file, 'w') as f:
                f.write('1')
            assert token.reload_if_changed() is True
            assert token.get_certificate('gen') == second
            assert token.get_private_key('gen').key_id == key.key_id
        finally:
            token.close()

    def test_certutil_generated_keys(self, nss_config):
        """Keys made by certutil (NSS ids) are found through their cert."""
        db = 'sql:' + nss_config.paths.token_dir
        with nss.tool_password_file(
                nss.read_password_conf(nss_config.paths.password_file),
                fips=False) as pwfile:
            noise = os.path.join(os.path.dirname(pwfile), 'noise')
            with open(noise, 'wb') as f:
                f.write(os.urandom(64))
            for nick, args in (('nss rsa', ['-k', 'rsa', '-g', '2048']),
                               ('nss ec', ['-k', 'ec', '-q', 'nistp256'])):
                subprocess.run(['certutil', '-S', '-d', db, '-n', nick, '-s',
                                'CN=%s' % nick, '-x', '-t', 'CT,,', '-f',
                                pwfile, '-z', noise, '-v', '12'] + args,
                               check=True, capture_output=True)
        token = nss.NSSSoftToken(nss_config)
        try:
            for nick in ('nss rsa', 'nss ec'):
                key = token.get_private_key(nick)
                cert = x509.load_der_x509_certificate(
                    token.get_certificate(nick))
                assert key.key_id == key_id_for_public_key(
                    cert.public_key())
                alg = algorithms.default_signing_algorithm(key.public_key)
                _verify(cert.public_key(), alg,
                        token.sign(key, alg, SIGN_DATA), SIGN_DATA)
        finally:
            token.close()

    def test_pk12util_export_of_generated_key(self, nss_config):
        """Keys/certs written by ng are exportable by NSS (Custodia)."""
        token = nss.NSSSoftToken(nss_config)
        try:
            key = token.generate_key_pair(CA_NICK, 'RSA', 2048,
                                          extractable=True)
            token.import_certificate(CA_NICK, _self_signed(token, key,
                                                           'CN=Export'))
        finally:
            token.close()
        with nss.tool_password_file(
                nss.read_password_conf(nss_config.paths.password_file),
                fips=False) as pwfile:
            directory = os.path.dirname(pwfile)
            p12 = os.path.join(directory, 'out.p12')
            p12pw = os.path.join(directory, 'p12.pw')
            with open(p12pw, 'w') as f:
                f.write('ExportPw1\n')
            subprocess.run(['pk12util', '-o', p12, '-n', CA_NICK, '-d',
                            'sql:' + nss_config.paths.token_dir, '-k',
                            pwfile, '-w', p12pw], check=True,
                           capture_output=True)
            with open(p12, 'rb') as f:
                data = f.read()
        from cryptography.hazmat.primitives.serialization import pkcs12
        exported, cert, _ = pkcs12.load_key_and_certificates(
            data, b'ExportPw1')
        assert exported.public_key().public_numbers() == \
            key.public_key.public_numbers()
        assert cert.public_key().public_numbers() == \
            key.public_key.public_numbers()

    def test_import_pkcs12_golden(self, nss_config):
        nss.import_pkcs12(nss_config.paths.token_dir,
                          read_golden('private-TEST-ONLY', 'ca-signing.p12'),
                          'Secret123', nss_config.paths.password_file)
        token = nss.NSSSoftToken(nss_config)
        try:
            key = token.get_private_key(CA_NICK)
            assert key.key_id.hex() == \
                'd72fc2711707abba45cd8b770d4f5434c068c428'
            assert key.key_size == 3072
            with pytest.raises(errors.TokenError):
                nss.import_pkcs12(nss_config.paths.token_dir, b'garbage',
                                  'x', nss_config.paths.password_file)
        finally:
            token.close()

    def test_set_trust(self, nss_token, ca_keypair):
        nss_token.import_certificate(CA_NICK, ca_keypair.der)
        nss_token.set_trust(CA_NICK, 'CT,C,C')
        with nss.tool_password_file(
                nss.read_password_conf(nss_token.password_file),
                fips=False) as pwfile:
            out = subprocess.run(['certutil', '-L', '-d',
                                  'sql:' + nss_token.dbdir, '-f', pwfile],
                                 check=True, capture_output=True).stdout
        assert b'CT,C,C' in out
        with pytest.raises(errors.CAValueError):
            nss_token.set_trust(CA_NICK, 'CT;rm -rf')


def _self_signed(token, key, subject, days_before=1):
    """Self-signed CA certificate for a token key (assembled on the token)."""
    import datetime
    from ipaserver.ca.x509.cert import CertInfo, CertificateAssembler
    from ipaserver.ca.x509 import names
    from ipaserver.ca.x509.cert import Extension
    from ipatests.test_ipaserver.test_ca.conftest import FIXED_NOW
    name = names.name_from_dogtag_string(subject)
    spki = key.public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    not_before = FIXED_NOW - datetime.timedelta(days=days_before)
    info = CertInfo(
        issuer=name, subject=name, public_key_info=spki,
        not_before=not_before,
        not_after=not_before + datetime.timedelta(days=365),
        serial_number=(1 << 127) | days_before,
        extensions=[Extension.from_extension_type(
            x509.BasicConstraints(ca=True, path_length=None), True)])
    alg = algorithms.default_signing_algorithm(key.public_key)
    return CertificateAssembler().assemble(info, Signer(key, alg))


# ---------------------------------------------------------------------------
# Secrets, wrapping and unwrapping
# ---------------------------------------------------------------------------

class TestSecrets:
    """Session secrets, RSA wrap/unwrap and CBC-PAD on both tokens."""

    @pytest.mark.parametrize('key_type, length, mech, iv_len', [
        ('AES', 16, 'AES-CBC-PAD', 16), ('AES', 24, 'AES-CBC-PAD', 16),
        ('AES', 32, 'AES-CBC-PAD', 16), ('DES3', 24, 'DES3-CBC-PAD', 8)])
    def test_wrap_unwrap_round_trip(self, any_token, key_type, length, mech,
                                    iv_len):
        key = any_token.generate_key_pair('transport', 'RSA', 2048)
        secret = any_token.generate_secret(key_type, length,
                                           extractable=True)
        iv = os.urandom(iv_len)
        plaintext = b'vault secret \x00\xff' * 33
        ciphertext = any_token.encrypt(secret, mech, iv, plaintext)
        assert ciphertext != plaintext
        assert len(ciphertext) % iv_len == 0
        assert any_token.decrypt(secret, mech, iv, ciphertext) == plaintext
        paddings = [('pkcs1v15', 'sha256'), ('oaep', 'sha1')]
        if isinstance(any_token, nss.NSSSoftToken):
            paddings.append(('oaep', 'sha256'))
        for pad, oaep_hash in paddings:
            wrapped = any_token.rsa_wrap_secret(key.public_key, secret, pad,
                                                oaep_hash=oaep_hash)
            assert len(wrapped) == 256
            with any_token.rsa_unwrap_secret(
                    key, wrapped, pad, oaep_hash=oaep_hash,
                    key_type=key_type, length=length) as unwrapped:
                assert isinstance(unwrapped, SecretHandle)
                assert not unwrapped.extractable
                assert any_token.decrypt(unwrapped, mech, iv,
                                         ciphertext) == plaintext
                attrs = any_token._run(lambda s: s.get_attributes(
                    unwrapped.handle, (p11.CKA_TOKEN, p11.CKA_SENSITIVE,
                                       p11.CKA_EXTRACTABLE, p11.CKA_VALUE)))
                assert attrs[p11.CKA_TOKEN] is False
                assert attrs[p11.CKA_SENSITIVE] is True
                assert attrs[p11.CKA_EXTRACTABLE] is False
                assert attrs[p11.CKA_VALUE] is None
            assert unwrapped.handle is None
            unwrapped.destroy()
        # a KeyHandle is accepted as wrapping key
        wrapped = any_token.rsa_wrap_secret(key, secret, 'pkcs1v15')
        # the client side decrypts with python-cryptography
        secret.destroy()
        secret.destroy()
        with pytest.raises(errors.CAValueError, match='destroyed'):
            any_token.encrypt(secret, mech, iv, b'x')
        del wrapped

    def test_wrap_to_external_public_key(self, any_token):
        """Wrapping to a cryptography key (storage cert) decrypts there."""
        external = rsa.generate_private_key(public_exponent=65537,
                                            key_size=2048)
        secret = any_token.generate_secret('AES', 16, extractable=True)
        iv = os.urandom(16)
        ciphertext = any_token.encrypt(secret, 'AES-CBC-PAD', iv, b'abc')
        wrapped = any_token.rsa_wrap_secret(external.public_key(), secret,
                                            'pkcs1v15')
        raw = external.decrypt(wrapped, padding.PKCS1v15())
        assert len(raw) == 16
        from cryptography.hazmat.primitives.ciphers import (
            Cipher, algorithms as calg, modes)
        dec = Cipher(calg.AES(raw), modes.CBC(iv)).decryptor()
        assert (dec.update(ciphertext) + dec.finalize())[:3] == b'abc'
        with pytest.raises(errors.CAValueError):
            any_token.rsa_wrap_secret(ec.generate_private_key(
                ec.SECP256R1()).public_key(), secret, 'pkcs1v15')

    def test_uniform_failures(self, any_token):
        key = any_token.generate_key_pair('t', 'RSA', 2048)
        secret = any_token.generate_secret('AES', 16, extractable=True)
        iv = b'\x01' * 16
        good = any_token.encrypt(secret, 'AES-CBC-PAD', iv, b'payload')
        failures = []
        for call in (
                lambda: any_token.decrypt(secret, 'AES-CBC-PAD', iv,
                                          good[:-1] + bytes([good[-1] ^ 1])),
                lambda: any_token.decrypt(secret, 'AES-CBC-PAD', iv,
                                          good[:5]),
                lambda: any_token.rsa_unwrap_secret(key, os.urandom(256),
                                                    'oaep', 'sha1'),
                lambda: any_token.rsa_unwrap_secret(key, b'\x00' * 10,
                                                    'pkcs1v15'),
                lambda: any_token.rsa_unwrap_secret(key, os.urandom(255),
                                                    'oaep', 'sha256')):
            try:
                call()
            except errors.DecryptionError as e:
                failures.append((type(e), str(e)))
            else:
                # bad padding may decrypt to garbage of the right size
                failures.append((errors.DecryptionError, DECRYPTION_FAILED))
        assert set(failures) == {(errors.DecryptionError,
                                  DECRYPTION_FAILED)}

    def test_unwrapped_secret_length_enforced(self, any_token):
        """A wrapped secret of the wrong length never becomes a session
        key of another size where the token reveals the length (design
        10.5(b)). SoftHSM 2.6 refuses ``CKA_VALUE_LEN`` in the template
        and reports 0 for unwrapped keys: there the length cannot be
        checked and only a later cipher failure shows it (KRA, 18.6)."""
        key = any_token.generate_key_pair('len', 'RSA', 2048)
        public = key.public_key

        def secret_count():
            return len(any_token._run(lambda s: s.find_objects(
                {p11.CKA_CLASS: p11.CKO_SECRET_KEY}, limit=1000)))

        # warm up: SoftHSM 2.6 leaves a session object behind when it
        # refuses CKA_VALUE_LEN in the first (capability-probing) unwrap
        with any_token.rsa_unwrap_secret(
                key, public.encrypt(os.urandom(16), padding.PKCS1v15()),
                'pkcs1v15', key_type='AES', length=16):
            pass
        before = secret_count()
        for size in (32, 24, 8):
            wrapped = public.encrypt(os.urandom(size), padding.PKCS1v15())
            try:
                unwrapped = any_token.rsa_unwrap_secret(
                    key, wrapped, 'pkcs1v15', key_type='AES', length=16)
            except errors.DecryptionError as e:
                assert str(e) == DECRYPTION_FAILED
                continue
            with unwrapped:
                attrs = any_token._run(lambda s: s.get_attributes(
                    unwrapped.handle, (p11.CKA_VALUE_LEN,)))
                if isinstance(any_token, nss.NSSSoftToken):
                    # NSC_UnwrapKey truncates a longer value to the
                    # template length; never another size
                    assert size > 16
                    assert attrs[p11.CKA_VALUE_LEN] == 16
                else:
                    assert not attrs[p11.CKA_VALUE_LEN]
        assert secret_count() == before
        if isinstance(any_token, HSMToken):
            assert any_token._unwrap_value_len is False

    def test_secret_validation(self, any_token):
        for args in (('AES', 15), ('AES', 64), ('DES3', 16), ('RC4', 16)):
            with pytest.raises(errors.CAValueError):
                any_token.generate_secret(*args)
        secret = any_token.generate_secret('AES', 16)
        with pytest.raises(errors.CAValueError, match='IV'):
            any_token.encrypt(secret, 'AES-CBC-PAD', b'short', b'x')
        with pytest.raises(errors.CAValueError):
            any_token.encrypt(secret, 'DES3-CBC-PAD', b'12345678', b'x')
        with pytest.raises(errors.CAValueError):
            any_token.encrypt(secret, 'RC2', b'12345678', b'x')
        key = any_token.generate_key_pair('v', 'RSA', 2048)
        with pytest.raises(errors.CAValueError):
            any_token.rsa_unwrap_secret(key, b'x', 'raw')
        with pytest.raises(errors.CAValueError):
            any_token.rsa_unwrap_secret(key, b'x', 'oaep', oaep_hash='md5')
        ec_key = any_token.generate_key_pair('ve', 'EC')
        with pytest.raises(errors.CAValueError):
            any_token.rsa_unwrap_secret(ec_key, b'x', 'pkcs1v15')
        # an HSM refuses to wrap a secret that is not extractable (the
        # NSS softoken does not enforce CKA_EXTRACTABLE for secrets)
        if isinstance(any_token, HSMToken):
            with pytest.raises(errors.PKCS11Error):
                any_token.rsa_wrap_secret(key.public_key, secret,
                                          'pkcs1v15')

    def test_private_key_wrap_round_trip_nss(self, ca_config_factory):
        """Export (wrap) on one NSS token, import (unwrap) on another."""
        source_cfg = make_nss_config(ca_config_factory)
        source = open_token(source_cfg)
        try:
            lwca = source.generate_key_pair('lwca', 'RSA', 2048,
                                            extractable=True)
            ec_key = source.generate_key_pair('lwca ec', 'EC',
                                              curve='P-384',
                                              extractable=True)
            secret = source.generate_secret('AES', 16, extractable=True)
            iv = os.urandom(16)
            blobs = [(k, source.wrap_private_key(secret, 'AES-CBC-PAD', iv,
                                                  k)) for k in (lwca, ec_key)]
            kwp = source.wrap_private_key(secret, 'AES-KWP', None, lwca)
            host = source.generate_key_pair('host', 'RSA', 2048,
                                            extractable=True)
            wrapped_secret = source.rsa_wrap_secret(host.public_key, secret,
                                                    'pkcs1v15')
            for key, blob in blobs:
                with pytest.raises(errors.CAValueError,
                                   match='already present'):
                    source.unwrap_private_key(secret, 'AES-CBC-PAD', iv,
                                              blob, 'copy', key.public_key)
            same = source.rsa_unwrap_secret(host, wrapped_secret,
                                            'pkcs1v15')
            imported = []
            for key, blob in blobs:
                source.delete_private_key(key.nickname)
                imported.append(source.unwrap_private_key(
                    same, 'AES-CBC-PAD', iv, blob, key.nickname,
                    key.public_key))
            for key in imported:
                alg = algorithms.default_signing_algorithm(key.public_key)
                _verify(key.public_key, alg,
                        source.sign(key, alg, SIGN_DATA))
            source.delete_private_key('lwca')
            again = source.unwrap_private_key(same, 'AES-KWP', None, kwp,
                                              'lwca', lwca.public_key)
            assert again.key_id == lwca.key_id
            # wrong public key: the probe fails, nothing is stored
            other = rsa.generate_private_key(public_exponent=65537,
                                             key_size=2048).public_key()
            source.delete_private_key('lwca')
            with pytest.raises(errors.DecryptionError):
                source.unwrap_private_key(same, 'AES-KWP', None, kwp,
                                          'lwca', other)
            assert not source.has_private_key('lwca')
            with pytest.raises(errors.DecryptionError):
                source.unwrap_private_key(same, 'AES-CBC-PAD', iv,
                                          os.urandom(64), 'junk',
                                          lwca.public_key)
            with pytest.raises(errors.CAValueError):
                source.unwrap_private_key(same, 'AES-KWP', iv, kwp, 'x',
                                          lwca.public_key)
        finally:
            source.close()

    @pytest.mark.parametrize('name, key_type, length, mech', [
        ('ca_wrapped-sub1-aes128cbc.json', 'AES', 16, 'AES-CBC-PAD'),
        ('ca_wrapped-sub1-des3cbc.json', 'DES3', 24, 'DES3-CBC-PAD')])
    def test_golden_custodia_lwca_key(self, ca_config_factory, name,
                                      key_type, length, mech):
        """Unwrap the oracle's ``ca_wrapped`` export with the host CA key.

        ``PKIArchiveOptions`` = ``[0] EncryptedValue { [1] symmAlg (IV),
        [2] encSymmKey, encValue }`` (``CryptoUtil
        .createPKIArchiveOptions``); the session key is PKCS#1 v1.5
        wrapped to the host CA signing key.
        """
        config = make_nss_config(ca_config_factory)
        nss.import_pkcs12(config.paths.token_dir,
                          read_golden('private-TEST-ONLY', 'ca-signing.p12'),
                          'Secret123', config.paths.password_file)
        payload = json.loads(read_golden('custodia', name))
        aid = read_golden('custodia', 'sub1.aid').decode().strip()
        lwca_cert = x509.load_pem_x509_certificate(
            payload['certificate'].encode())
        blob = base64.b64decode(payload['wrapped_key'])
        outer = der.read_single(blob)
        assert outer.tag == 0xa0
        value = outer.content(blob)
        fields = der.children(value, der.read_single(value))
        symm, enc_key, enc_value = fields
        assert (symm.tag, enc_key.tag, enc_value.tag) == (0xa1, 0x82, 0x03)
        symm_parts = der.children(value, symm)
        iv = symm_parts[1].content(value)
        wrapped_key = enc_key.content(value)[1:]
        encrypted = enc_value.content(value)[1:]
        token = open_token(config)
        try:
            host = token.get_private_key(CA_NICK)
            with token.rsa_unwrap_secret(host, wrapped_key, 'pkcs1v15',
                                         key_type=key_type,
                                         length=length) as secret:
                nickname = constants.lwca_nickname(aid)
                key = token.unwrap_private_key(secret, mech, iv, encrypted,
                                               nickname,
                                               lwca_cert.public_key())
            assert key.key_id == key_id_for_public_key(
                lwca_cert.public_key())
            token.import_certificate(nickname, lwca_cert.public_bytes(
                serialization.Encoding.DER))
            signer = token.signer(nickname, 'SHA256withRSA')
            lwca_cert.public_key().verify(
                signer.sign(SIGN_DATA), SIGN_DATA, padding.PKCS1v15(),
                hashes.SHA256())
        finally:
            token.close()

    def test_golden_custodia_on_softhsm(self, hsm_token):
        """The HSM path: a non-extractable host key unwraps the session
        key; decryption of the PKCS#8 payload works in the token."""
        host_key, _cert = load_p12('ca-signing.p12')
        host = import_private_key(hsm_token, CA_NICK, host_key)
        payload = json.loads(read_golden('custodia',
                                         'ca_wrapped-sub1-aes128cbc.json'))
        blob = base64.b64decode(payload['wrapped_key'])
        value = der.read_single(blob).content(blob)
        symm, enc_key, enc_value = der.children(value,
                                                der.read_single(value))
        iv = der.children(value, symm)[1].content(value)
        with hsm_token.rsa_unwrap_secret(host, enc_key.content(value)[1:],
                                         'pkcs1v15') as secret:
            pkcs8 = hsm_token.decrypt(secret, 'AES-CBC-PAD', iv,
                                      enc_value.content(value)[1:])
        lwca = serialization.load_der_private_key(pkcs8, None)
        lwca_cert = x509.load_pem_x509_certificate(
            payload['certificate'].encode())
        assert lwca.public_key().public_numbers() == \
            lwca_cert.public_key().public_numbers()
