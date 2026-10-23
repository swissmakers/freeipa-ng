#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""KRA ``StorageData`` and wrapping parameters (design 8.11, 16.3).

Every ``keyRecord`` the oracle's Dogtag 11.9 wrote
(``GOLD/ldif/o=ipaca.ldif``) is decoded, its ``metaInfo`` round-tripped
and its payload decrypted with the TEST-ONLY storage key
(``GOLD/private-TEST-ONLY/kra-storage.p12``, MANIFEST 6.7). The oracle has
no legacy DES3 record; those are built here exactly as
``StorageKeyUnit.encryptInternalPrivate`` with the parameters of
``EncryptionUnit.getOldWrappingParams`` would.
"""

import base64
import json
import os

import pytest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import pkcs12
from pyasn1.type import univ

from ipaserver.ca import constants, errors
from ipaserver.ca import asn1
from ipaserver.ca.asn1 import kra

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:  # cryptography < 43
    TripleDES = algorithms.TripleDES

P12_PASSWORD = b'Secret123'
KEY_REPOSITORY = 'ou=keyRepository,ou=kra,o=kra,o=ipaca'

#: (clientId, status) -> golden plaintext file of the vault payload
KNOWN_PAYLOADS = {
    ('ipa:/users/admin/vstd', 'active'): 'vault/vstd-v2.txt',
    ('ipa:/shared/vshared', 'active'): 'vault/vshared.txt',
    ('ipa:/services/HTTP/web1.ipa.test@IPA.TEST/vsvc', 'active'):
        'vault/vsvc.txt',
    ('ipa:/users/alice/valice', 'active'): 'vault/valice.txt',
}

#: metaInfo of a record Dogtag writes with kra.storageUnit.wrapping.choice=0
DES3_CHOICE0_METAINFO = {
    'sessionKeyWrapAlgorithm': 'RSA',
    'payloadEncrypted': 'true',
    'sessionKeyKeyGenAlgorithm': 'DESede',
    'sessionKeyType': 'DESede',
    'sessionKeyLength': '168',
    'payloadEncryptionOID': '1.2.840.113549.3.7',
    'payloadEncryptionIV': 'AQEBAQEBAQE=',
    'payloadWrapAlgorithm': 'DES3/CBC/Pad',
    'payloadWrapIV': 'AQEBAQEBAQE=',
}


def _metainfo(values):
    """``name:value`` LDAP values -> dict, like ``codec.metainfo_from_db``."""
    result = {}
    for raw in values:
        name, _sep, value = raw.decode('utf-8').partition(':')
        result[name] = value.split(':', 1)[0]
    return result


def _text(entry, name):
    return entry[name][0].decode('utf-8')


def _cipher(name, key):
    return algorithms.AES(key) if name == 'AES' else TripleDES(key)


def _cbc(name, key, iv, data, encrypt):
    algorithm = _cipher(name, key)
    cipher = Cipher(algorithm, modes.CBC(iv))
    if encrypt:
        padder = sym_padding.PKCS7(algorithm.block_size).padder()
        data = padder.update(data) + padder.finalize()
        ctx = cipher.encryptor()
        return ctx.update(data) + ctx.finalize()
    ctx = cipher.decryptor()
    padded = ctx.update(data) + ctx.finalize()
    unpadder = sym_padding.PKCS7(algorithm.block_size).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def _rsa_padding(params):
    if params.session_key_oaep:
        return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                            algorithm=hashes.SHA256(), label=None)
    return padding.PKCS1v15()


def decrypt_record(private_key_data, params, storage_key):
    """``StorageKeyUnit.decryptInternalPrivate`` (tests only)."""
    session, payload = kra.decode_storage_data(private_key_data)
    session_key = storage_key.decrypt(session, _rsa_padding(params))
    assert len(session_key) == params.session_key_size
    return _cbc(params.payload_cipher, session_key,
                params.payload_encryption_iv, payload, encrypt=False)


def encrypt_record(plaintext, params, storage_public_key):
    """``StorageKeyUnit.encryptInternalPrivate`` (tests only)."""
    session_key = os.urandom(params.session_key_size)
    payload = _cbc(params.payload_cipher, session_key,
                   params.payload_encryption_iv, plaintext, encrypt=True)
    session = storage_public_key.encrypt(session_key, _rsa_padding(params))
    return kra.encode_storage_data(session, payload)


@pytest.fixture(scope='module')
def storage_key(golden):
    """TEST-ONLY ``storageCert cert-pki-kra`` key and certificate."""
    key, cert, _extra = pkcs12.load_key_and_certificates(
        golden.read_bytes('private-TEST-ONLY/kra-storage.p12'), P12_PASSWORD)
    return key, cert


@pytest.fixture(scope='module')
def key_records(golden):
    """All ``keyRecord`` entries of the oracle dump."""
    records = [entry for dn, entry in golden.ldif('ldif/o=ipaca.ldif')
               if dn.lower().endswith(KEY_REPOSITORY.lower()) and
               dn.lower().startswith('cn=')]
    assert len(records) == 26  # MANIFEST 6.6 entry statistics
    return records


class TestGoldenRecords:
    """Dogtag 11.9 ``keyRecord`` values."""

    def test_storage_data_round_trip(self, key_records):
        for entry in key_records:
            der = entry['privateKeyData'][0]
            session, payload = kra.decode_storage_data(der)
            assert len(session) == 256  # RSA-2048 storage key
            assert len(payload) % 16 == 0
            assert kra.encode_storage_data(session, payload) == der
            assert 'publicKeyData' not in entry

    def test_metainfo_round_trip(self, key_records):
        for entry in key_records:
            meta = _metainfo(entry['metaInfo'])
            params = kra.WrappingParams.from_metainfo(meta)
            assert not params.legacy_record
            out = params.to_metainfo()
            assert out == meta
            # same value order as the oracle stores them
            assert list(out) == list(meta)
            assert [('%s:%s' % kv).encode('utf-8') for kv in out.items()] \
                == entry['metaInfo']

    def test_golden_parameters(self, key_records):
        params = kra.WrappingParams.from_metainfo(
            _metainfo(key_records[0]['metaInfo']))
        assert params.session_key_type == 'AES'
        assert params.session_key_length == 128
        assert params.session_key_keygen_algorithm == 'AES'
        assert params.session_key_wrap_algorithm == 'RSA'
        assert params.payload_encryption_oid == constants.OID_AES128_CBC
        assert len(params.payload_encryption_iv) == 16
        assert params.payload_wrap_algorithm == 'AES KeyWrap/Padding'
        assert params.payload_wrap_iv is None
        assert params.payload_encrypted is True
        assert params.storage_key_algorithm is None
        assert params.session_key_token_type == 'AES'
        assert params.session_key_size == 16
        assert params.session_key_oaep is False
        assert params.payload_cipher == 'AES'
        # default_aes() reproduces what Dogtag stores
        assert kra.WrappingParams.default_aes(
            params.payload_encryption_iv) == params

    def test_decrypt_every_record(self, golden, key_records, storage_key):
        seen = set()
        for entry in key_records:
            params = kra.WrappingParams.from_metainfo(
                _metainfo(entry['metaInfo']))
            plaintext = decrypt_record(entry['privateKeyData'][0], params,
                                       storage_key[0])
            document = json.loads(plaintext.decode('utf-8'))
            assert 'data' in document
            data = base64.b64decode(document['data'])
            key = (_text(entry, 'clientId'), _text(entry, 'status'))
            if 'vasym' in key[0]:
                assert 'encrypted_key' in document
            if key in KNOWN_PAYLOADS:
                assert data == golden.read_bytes(KNOWN_PAYLOADS[key])
                seen.add(key)
        assert seen == set(KNOWN_PAYLOADS)

    def test_inactive_and_bogus_status_records(self, key_records,
                                               storage_key):
        """Records with ``status: bogus`` (rest/kra/24) decrypt as well."""
        statuses = {_text(e, 'status') for e in key_records}
        assert statuses == {'active', 'inactive', 'bogus'}
        bogus = [e for e in key_records if _text(e, 'status') == 'bogus']
        params = kra.WrappingParams.from_metainfo(
            _metainfo(bogus[0]['metaInfo']))
        document = json.loads(decrypt_record(
            bogus[0]['privateKeyData'][0], params, storage_key[0]))
        assert base64.b64decode(document['data']) == \
            b'golden REST vault payload\n'

    def test_reencrypt_with_ng_parameters(self, key_records, storage_key):
        """ng archives under default_aes(); the record decrypts again."""
        entry = key_records[0]
        params = kra.WrappingParams.from_metainfo(
            _metainfo(entry['metaInfo']))
        plaintext = decrypt_record(entry['privateKeyData'][0], params,
                                   storage_key[0])
        for oaep in (False, True):
            new = kra.WrappingParams.default_aes(os.urandom(16), oaep=oaep)
            der = encrypt_record(plaintext, new,
                                 storage_key[1].public_key())
            meta = new.to_metainfo()
            assert meta['sessionKeyWrapAlgorithm'] == (
                'RSAES-OAEP' if oaep else 'RSA')
            again = kra.WrappingParams.from_metainfo(meta)
            assert again == new
            assert decrypt_record(der, again, storage_key[0]) == plaintext


class TestLegacyRecords:
    """Pre-metaInfo DES3 records (``EncryptionUnit.getOldWrappingParams``)."""

    def test_legacy_parameters(self):
        params = kra.WrappingParams.legacy()
        assert params.session_key_type == 'DESede'
        assert params.session_key_length == 168
        assert params.session_key_keygen_algorithm == 'DESede'
        assert params.session_key_wrap_algorithm == 'RSA'
        assert params.payload_encryption_oid == constants.OID_DES_EDE3_CBC
        assert params.payload_encryption_iv == b'\x01' * 8
        assert params.payload_wrap_algorithm == 'DES3/CBC/Pad'
        assert params.payload_wrap_iv == b'\x01' * 8
        assert params.payload_encrypted is None
        assert params.session_key_token_type == 'DES3'
        assert params.session_key_size == 24
        assert params.payload_cipher == 'DES3'
        assert not params.legacy_record

    @pytest.mark.parametrize('meta', [None, {}, {'requestId': '0117'}])
    def test_records_without_session_key_type(self, meta):
        params = kra.WrappingParams.from_metainfo(meta)
        assert params == kra.WrappingParams.legacy()
        assert params.legacy_record
        assert params.payload_encrypted is None

    @pytest.mark.parametrize('value, expected', [
        ('true', True), ('TRUE', True), ('false', False), ('yes', False),
    ])
    def test_payload_encrypted_without_session_key_type(self, value,
                                                        expected):
        # KeyRecord.isEncrypted reads the flag independently
        params = kra.WrappingParams.from_metainfo(
            {'payloadEncrypted': value})
        assert params.legacy_record
        assert params.payload_encrypted is expected

    def test_decrypt_synthetic_legacy_record(self, storage_key):
        plaintext = json.dumps(
            {'data': base64.b64encode(b'legacy DES3 secret\n').decode()}
        ).encode()
        params = kra.WrappingParams.from_metainfo({})
        der = encrypt_record(plaintext, params, storage_key[1].public_key())
        session, payload = kra.decode_storage_data(der)
        assert len(session) == 256 and len(payload) % 8 == 0
        # decryption with the fixed IV 01 x 8 and a 24-octet DES3 key
        session_key = storage_key[0].decrypt(session, padding.PKCS1v15())
        assert len(session_key) == 24
        assert _cbc('DES3', session_key, b'\x01' * 8, payload,
                    encrypt=False) == plaintext
        assert decrypt_record(der, params, storage_key[0]) == plaintext

    def test_des3_choice0_record(self, storage_key):
        params = kra.WrappingParams.from_metainfo(DES3_CHOICE0_METAINFO)
        assert not params.legacy_record
        assert params == kra.WrappingParams(
            'DESede', 168, 'DESede', 'RSA',
            payload_encryption_oid=constants.OID_DES_EDE3_CBC,
            payload_encryption_iv=b'\x01' * 8,
            payload_wrap_algorithm='DES3/CBC/Pad',
            payload_wrap_iv=b'\x01' * 8, payload_encrypted=True)
        assert params.to_metainfo() == DES3_CHOICE0_METAINFO
        der = encrypt_record(b'x' * 100, params, storage_key[1].public_key())
        assert decrypt_record(der, params, storage_key[0]) == b'x' * 100

    def test_legacy_to_metainfo(self):
        meta = kra.WrappingParams.legacy().to_metainfo()
        expected = dict(DES3_CHOICE0_METAINFO)
        del expected['payloadEncrypted']
        assert meta == expected


class TestFromMetaInfo:
    """Parsing rules of ``KeyRecord.getWrappingParams``."""

    BASE = {
        'sessionKeyType': 'AES', 'sessionKeyLength': '128',
        'sessionKeyKeyGenAlgorithm': 'AES', 'sessionKeyWrapAlgorithm': 'RSA',
        'payloadEncryptionOID': '2.16.840.1.101.3.4.1.2',
        'payloadEncryptionIV': 'OZJT++tg/KMC5t+IRpmg7A==',
        'payloadWrapAlgorithm': 'AES KeyWrap/Padding',
        'payloadEncrypted': 'true',
    }

    def _parse(self, **changes):
        meta = dict(self.BASE)
        for name, value in changes.items():
            if value is None:
                meta.pop(name, None)
            else:
                meta[name] = value
        return kra.WrappingParams.from_metainfo(meta)

    @pytest.mark.parametrize('name, value, attr, expected', [
        ('sessionKeyType', 'aes', 'session_key_type', 'AES'),
        ('sessionKeyType', 'DES3', 'session_key_type', 'DESede'),
        ('sessionKeyType', '3des', 'session_key_type', 'DESede'),
        ('sessionKeyWrapAlgorithm', 'rsa', 'session_key_wrap_algorithm',
         'RSA'),
        ('sessionKeyWrapAlgorithm', 'RSA_OAEP',
         'session_key_wrap_algorithm', 'RSAES-OAEP'),
        ('payloadWrapAlgorithm', 'aes/cbc/pkcs5padding',
         'payload_wrap_algorithm', 'AES/CBC/PKCS5Padding'),
        ('payloadEncryptionIV', 'OZJT--tg_KMC5t-IRpmg7A',
         'payload_encryption_iv',
         base64.b64decode('OZJT++tg/KMC5t+IRpmg7A==')),
    ])
    def test_aliases(self, name, value, attr, expected):
        assert getattr(self._parse(**{name: value}), attr) == expected

    def test_bytes_values(self):
        meta = {k: v.encode('ascii') for k, v in self.BASE.items()}
        assert kra.WrappingParams.from_metainfo(meta) == self._parse()

    def test_algorithm_triple_instead_of_oid(self):
        params = self._parse(payloadEncryptionOID=None,
                             payloadEncryptionAlgorithm='AES',
                             payloadEncryptionMode='CBC',
                             payloadEncryptionPadding='PKCS5Padding')
        assert params.payload_encryption_oid == constants.OID_AES128_CBC

    def test_ml_kem_record(self):
        """11.10 ML-KEM records omit the RSA wrap and keygen names."""
        params = self._parse(sessionKeyWrapAlgorithm=None,
                             sessionKeyKeyGenAlgorithm=None,
                             storageKeyAlgorithm='ML-KEM-1024',
                             payloadEncrypted='false')
        assert params.session_key_wrap_algorithm is None
        assert params.storage_key_algorithm == 'ML-KEM-1024'
        assert params.payload_encrypted is False
        with pytest.raises(errors.NotSupported):
            params.session_key_oaep
        meta = params.to_metainfo()
        assert meta['storageKeyAlgorithm'] == 'ML-KEM-1024'
        assert kra.WrappingParams.from_metainfo(meta) == params

    def test_unknown_names_are_kept_but_unusable(self):
        params = self._parse(sessionKeyType='RC4')
        assert params.session_key_type == 'RC4'
        with pytest.raises(errors.NotSupported):
            params.session_key_size
        params = self._parse(sessionKeyWrapAlgorithm='AES/ECB')
        with pytest.raises(errors.NotSupported):
            params.session_key_oaep
        params = self._parse(sessionKeyLength='64')
        with pytest.raises(errors.NotSupported):
            params.session_key_size
        params = self._parse(payloadEncryptionOID=constants.OID_AES256_CBC)
        with pytest.raises(errors.NotSupported, match='does not match'):
            params.payload_cipher
        params = self._parse(payloadEncryptionOID='1.2.3.4')
        with pytest.raises(errors.NotSupported):
            params.payload_cipher
        params = self._parse(payloadEncryptionIV='AQEBAQEBAQE=')
        with pytest.raises(errors.NotSupported, match='IV'):
            params.payload_cipher
        params = self._parse(payloadEncryptionIV=None)
        with pytest.raises(errors.NotSupported, match='IV'):
            params.payload_cipher

    @pytest.mark.parametrize('changes', [
        {'sessionKeyLength': None},
        {'sessionKeyLength': 'abc'},
        {'sessionKeyLength': '-128'},
        {'sessionKeyLength': '0'},
        {'sessionKeyType': ''},
        {'payloadEncryptionIV': '!!!!'},
        {'payloadEncryptionIV': ''},
        {'payloadEncryptionIV': 'A'},
        {'payloadEncryptionIV': base64.b64encode(b'\x00' * 65).decode()},
        {'payloadWrapIV': '%%%'},
        {'payloadEncryptionOID': 'aes'},
        {'payloadEncryptionOID': None, 'payloadEncryptionAlgorithm': 'AES'},
        {'payloadEncryptionOID': None, 'payloadEncryptionAlgorithm': 'RC2',
         'payloadEncryptionMode': 'CBC',
         'payloadEncryptionPadding': 'PKCS5Padding'},
        {'storageKeyAlgorithm': 'x' * 300},
        {'sessionKeyType': b'\xff'},
    ])
    def test_malformed(self, changes):
        with pytest.raises(errors.CodecError):
            self._parse(**changes)

    def test_non_mapping(self):
        with pytest.raises(errors.CAValueError):
            kra.WrappingParams.from_metainfo(['sessionKeyType:AES'])
        with pytest.raises(errors.CodecError):
            kra.WrappingParams.from_metainfo({'sessionKeyType': 7})


class TestWrappingParamsArguments:
    """Constructor and helper validation."""

    def test_default_aes_iv(self):
        with pytest.raises(errors.CAValueError):
            kra.WrappingParams.default_aes(b'\x00' * 8)
        with pytest.raises(errors.CAValueError):
            kra.WrappingParams.default_aes('0' * 16)
        params = kra.WrappingParams.default_aes(bytearray(16))
        assert params.payload_encryption_iv == b'\x00' * 16

    @pytest.mark.parametrize('kwargs', [
        {'session_key_type': None},
        {'session_key_type': 'A:B'},
        {'session_key_length': '128'},
        {'session_key_length': 0},
        {'session_key_length': True},
        {'session_key_wrap_algorithm': ''},
        {'payload_encryption_oid': 'aes'},
        {'payload_encryption_iv': 'iv'},
        {'payload_encryption_iv': b''},
        {'payload_wrap_algorithm': 'x\ny'},
        {'payload_encrypted': 'true'},
        {'storage_key_algorithm': 1},
    ])
    def test_invalid(self, kwargs):
        values = dict(session_key_type='AES', session_key_length=128,
                      session_key_keygen_algorithm='AES',
                      session_key_wrap_algorithm='RSA')
        values.update(kwargs)
        with pytest.raises(errors.CAValueError):
            kra.WrappingParams(**values)

    def test_to_metainfo_values_never_contain_colon(self):
        params = kra.WrappingParams.default_aes(b'\xff' * 16)
        for name, value in params.to_metainfo().items():
            assert ':' not in name and ':' not in value

    def test_equality_and_repr(self):
        a = kra.WrappingParams.default_aes(b'\x00' * 16)
        b = kra.WrappingParams.default_aes(b'\x00' * 16)
        assert a == b and hash(a) == hash(b)
        assert a != kra.WrappingParams.default_aes(b'\x01' * 16)
        assert a != 'x'
        assert 'AES' in repr(a)


def _storage(*elements):
    return asn1.encode_tlv(0x30, b''.join(elements))


def _octets(data):
    return asn1.encode_tlv(0x04, data)


class TestStorageDataErrors:
    """``StorageData`` is strict DER."""

    @pytest.mark.parametrize('der', [
        b'',
        _octets(b'abc'),
        _storage(_octets(b'a')),
        _storage(_octets(b'a'), _octets(b'b'), _octets(b'c')),
        _storage(asn1.encode_tlv(0x02, b'\x01'), _octets(b'b')),
        _storage(_octets(b'a'), _octets(b'b')) + b'\x00',
        b'\x30\x81\x06' + _octets(b'a') + _octets(b'b'),
        _storage(asn1.encode_tlv(0x24, _octets(b'a')), _octets(b'b')),
        _storage(_octets(b''), _octets(b'b')),
        _storage(_octets(b'a'), _octets(b'')),
        _storage(_octets(b'a' * (kra.MAX_ENCRYPTED_SESSION_SIZE + 1)),
                 _octets(b'b')),
    ])
    def test_malformed(self, der):
        with pytest.raises(errors.ASN1Error):
            kra.decode_storage_data(der)

    def test_size_limit(self):
        der = kra.encode_storage_data(b'a', b'b' * 100)
        assert kra.decode_storage_data(der, max_size=100) == (
            b'a', b'b' * 100)
        with pytest.raises(errors.ASN1Error):
            kra.decode_storage_data(der, max_size=99)

    def test_bounds(self):
        session = b'\x01' * kra.MAX_ENCRYPTED_SESSION_SIZE
        payload = b'\x02' * 4096
        der = kra.encode_storage_data(session, payload, max_size=4096)
        assert kra.decode_storage_data(der, max_size=4096) == (
            session, payload)
        for bad in (0, -1, True, '1'):
            with pytest.raises(errors.CAValueError):
                kra.decode_storage_data(der, max_size=bad)
            with pytest.raises(errors.CAValueError):
                kra.encode_storage_data(session, payload, max_size=bad)
        with pytest.raises(errors.CAValueError):
            kra.encode_storage_data(session, payload, max_size=4095)

    @pytest.mark.parametrize('args', [
        (b'', b'b'), (b'a', b''), ('a', b'b'), (b'a', None),
        (b'a' * (kra.MAX_ENCRYPTED_SESSION_SIZE + 1), b'b'),
    ])
    def test_encode_invalid(self, args):
        with pytest.raises(errors.CAValueError):
            kra.encode_storage_data(*args)

    def test_layout(self):
        der = kra.encode_storage_data(b'\x01\x02', b'\x03')
        assert der == bytes.fromhex('3007 04020102 040103')


class TestPublicKeyData:
    """``publicKeyData`` is a DER SubjectPublicKeyInfo."""

    @pytest.mark.parametrize('make, oid', [
        (lambda: rsa.generate_private_key(65537, 2048),
         constants.OID_RSA_ENCRYPTION),
        (lambda: ec.generate_private_key(ec.SECP256R1()),
         constants.OID_EC_PUBLIC_KEY),
    ])
    def test_round_trip(self, make, oid):
        public_key = make().public_key()
        der = kra.encode_public_key_data(public_key)
        assert der == public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        assert kra.decode_public_key_data(der) == (oid, der)
        assert kra.encode_public_key_data(der) == der

    def test_malformed(self):
        with pytest.raises(errors.ASN1Error):
            kra.decode_public_key_data(b'\x30\x00')
        spki = kra.SubjectPublicKeyInfo()
        spki['algorithm']['algorithm'] = univ.ObjectIdentifier('1.2.3')
        spki['subjectPublicKey'] = univ.BitString(binValue='1' * 9)
        with pytest.raises(errors.ASN1Error, match='aligned'):
            kra.decode_public_key_data(asn1.der_encode(spki))
        with pytest.raises(errors.CAValueError):
            kra.encode_public_key_data(b'\x04\x00')
        with pytest.raises(errors.CAValueError):
            kra.encode_public_key_data('key')
