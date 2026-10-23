#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""CRMF ``PKIArchiveOptions`` (design 16.2, 18.3).

The golden vectors are the ``ca_wrapped`` exports of LWCA ``sub1`` made by
Dogtag 11.9 on the oracle (``GOLD/custodia/``, MANIFEST 6.8). They are
unwrapped with the TEST-ONLY host CA signing key
(``GOLD/private-TEST-ONLY/ca-signing.p12``) and must yield the sub1
private key; new structures built by ng must unwrap the same way.
"""

import base64
import os

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import pkcs12
from pyasn1.codec.der import decoder as pyasn1_decoder
from pyasn1.type import univ
from pyasn1_modules import rfc4211

from ipaserver.ca import constants, errors
from ipaserver.ca import asn1
from ipaserver.ca.asn1 import crmf

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:  # cryptography < 43
    TripleDES = algorithms.TripleDES

P12_PASSWORD = b'Secret123'
AES = constants.OID_AES128_CBC
DES3 = constants.OID_DES_EDE3_CBC

#: (golden file, symmAlg OID); JSON payloads carry base64 DER
GOLDEN_EXPORTS = (
    ('custodia/ca_wrapped-sub1-aes128cbc.json', AES),
    ('custodia/ca_wrapped-sub1-des3cbc.json', DES3),
    ('custodia/ca_wrapped-sub1-ipa-pki-retrieve-key.json', AES),
)
RAW_EXPORT = 'custodia/sub1-wrapped-key-aes128cbc.der'


def _spki(public_key):
    return public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)


def _cipher(oid, key):
    return algorithms.AES(key) if oid == AES else TripleDES(key)


def cbc_decrypt(oid, key, iv, data):
    """CBC-PAD decryption as ``CKM_*_CBC_PAD`` does (tests only)."""
    algorithm = _cipher(oid, key)
    decryptor = Cipher(algorithm, modes.CBC(iv)).decryptor()
    padded = decryptor.update(data) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(algorithm.block_size).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def cbc_encrypt(oid, key, iv, data):
    """CBC-PAD encryption (tests only)."""
    algorithm = _cipher(oid, key)
    padder = sym_padding.PKCS7(algorithm.block_size).padder()
    padded = padder.update(data) + padder.finalize()
    encryptor = Cipher(algorithm, modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                        algorithm=hashes.SHA256(), label=None)


def unwrap_private_key(parts, unwrapping_key, oaep=False):
    """Unwrap like ``CryptoUtil.importPKIArchiveOptions`` (tests only)."""
    session_key = unwrapping_key.decrypt(
        parts.enc_symm_key, _oaep() if oaep else padding.PKCS1v15())
    assert len(session_key) == parts.session_key_length
    return cbc_decrypt(parts.symm_alg_oid, session_key, parts.iv,
                       parts.enc_value)


def wrap_private_key(private_key, wrapping_public_key, oid, oaep=False):
    """Export like ``AuthorityKeyExportCLI`` (tests only)."""
    cipher = crmf.SYMMETRIC_CIPHERS[oid]
    session_key = os.urandom(cipher.key_length)
    iv = os.urandom(cipher.block_size)
    pkcs8 = private_key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    enc_value = cbc_encrypt(oid, session_key, iv, pkcs8)
    enc_symm_key = wrapping_public_key.encrypt(
        session_key, _oaep() if oaep else padding.PKCS1v15())
    return crmf.EncryptedValueParts(oid, iv, enc_symm_key, enc_value), pkcs8


@pytest.fixture(scope='module')
def ca_signing(golden):
    """TEST-ONLY host CA signing key and certificate of the oracle."""
    key, cert, _extra = pkcs12.load_key_and_certificates(
        golden.read_bytes('private-TEST-ONLY/ca-signing.p12'), P12_PASSWORD)
    return key, cert


@pytest.fixture(scope='module')
def sub1_certificate(golden):
    """Certificate of LWCA sub1 as stored in the oracle's NSS DB."""
    aid = golden.read_text('custodia/sub1.aid').strip()
    return x509.load_pem_x509_certificate(golden.read_bytes(
        'certs/nssdb-caSigningCert_cert-pki-ca_%s.pem' % aid))


def _golden_der(golden, name):
    if name.endswith('.der'):
        return golden.read_bytes(name)
    return base64.b64decode(golden.json(name)['wrapped_key'])


class TestGoldenExports:
    """Dogtag 11.9 exports decode, unwrap and re-encode byte-identically."""

    @pytest.mark.parametrize('name, oid', GOLDEN_EXPORTS + (
        (RAW_EXPORT, AES),))
    def test_decode(self, golden, ca_signing, name, oid):
        parts = crmf.decode_pki_archive_options(_golden_der(golden, name))
        cipher = crmf.SYMMETRIC_CIPHERS[oid]
        assert parts.symm_alg_oid == oid
        assert len(parts.iv) == cipher.block_size
        assert parts.key_type == cipher.name
        assert parts.session_key_length == cipher.key_length
        assert parts.intended_alg_oid is None
        # RSA-3072 host CA key: the wrapped session key has 384 octets
        assert len(parts.enc_symm_key) == ca_signing[0].key_size // 8
        assert len(parts.enc_value) % cipher.block_size == 0

    @pytest.mark.parametrize('name, oid', GOLDEN_EXPORTS + (
        (RAW_EXPORT, AES),))
    def test_unwrap_yields_sub1_key(self, golden, ca_signing,
                                    sub1_certificate, name, oid):
        parts = crmf.decode_pki_archive_options(_golden_der(golden, name))
        pkcs8 = unwrap_private_key(parts, ca_signing[0])
        key = serialization.load_der_private_key(pkcs8, password=None)
        # the plaintext is a canonical PKCS#8 PrivateKeyInfo
        assert key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()) == pkcs8
        assert _spki(key.public_key()) == _spki(
            sub1_certificate.public_key())
        if not name.endswith('.der'):
            exported = x509.load_pem_x509_certificate(
                golden.json(name)['certificate'].encode('ascii'))
            assert exported == sub1_certificate
        assert sub1_certificate.subject.rfc4514_string() == \
            'CN=Sub One,O=IPA.TEST'

    @pytest.mark.parametrize('name, oid', GOLDEN_EXPORTS + (
        (RAW_EXPORT, AES),))
    def test_round_trip_is_byte_identical(self, golden, name, oid):
        der = _golden_der(golden, name)
        parts = crmf.decode_pki_archive_options(der)
        assert crmf.encode_pki_archive_options(parts) == der
        again = crmf.decode_pki_archive_options(
            crmf.encode_pki_archive_options(parts))
        assert again == parts
        assert hash(again) == hash(parts)

    def test_matches_rfc4211_reference_decoder(self, golden):
        """pyasn1-modules (independent spec) sees the same fields."""
        for name, oid in GOLDEN_EXPORTS:
            der = _golden_der(golden, name)
            parts = crmf.decode_pki_archive_options(der)
            ref, rest = pyasn1_decoder.decode(
                der, asn1Spec=rfc4211.PKIArchiveOptions())
            assert not rest
            value = ref['encryptedPrivKey']['encryptedValue']
            assert str(value['symmAlg']['algorithm']) == oid
            assert value['encSymmKey'].asOctets() == parts.enc_symm_key
            assert value['encValue'].asOctets() == parts.enc_value


class TestEncode:
    """ng-built PKIArchiveOptions (Custodia export by an ng server)."""

    @pytest.mark.parametrize('oid', [AES, DES3])
    @pytest.mark.parametrize('oaep', [False, True])
    @pytest.mark.parametrize('key_type', ['rsa', 'ec'])
    def test_export_import(self, ca_signing, oid, oaep, key_type):
        if key_type == 'rsa':
            lwca_key = rsa.generate_private_key(65537, 2048)
        else:
            lwca_key = ec.generate_private_key(ec.SECP256R1())
        parts, pkcs8 = wrap_private_key(
            lwca_key, ca_signing[1].public_key(), oid, oaep=oaep)
        der = crmf.encode_pki_archive_options(parts)
        decoded = crmf.decode_pki_archive_options(der)
        assert decoded == parts
        assert unwrap_private_key(decoded, ca_signing[0], oaep) == pkcs8
        # Dogtag layout: [0] { SEQUENCE { [1] symmAlg, [2] encSymmKey,
        # BIT STRING encValue } }
        outer = asn1.read_tlv(der)
        assert outer.tag == 0xa0 and outer.end == len(der)
        sequence = asn1.read_tlv(der, outer.content_offset, outer.end)
        assert sequence.tag == 0x30 and sequence.end == outer.end
        tags = [t.tag for t in asn1.iter_elements(
            der, sequence.content_offset, sequence.end)]
        assert tags == [0xa1, 0x82, 0x03]

    def test_matches_dogtag_layout_of_golden(self, golden):
        """Rebuilding the golden fields from scratch gives its octets."""
        der = _golden_der(golden, GOLDEN_EXPORTS[1][0])
        golden_parts = crmf.decode_pki_archive_options(der)
        parts = crmf.EncryptedValueParts(
            golden_parts.symm_alg_oid, golden_parts.iv,
            golden_parts.enc_symm_key, golden_parts.enc_value)
        assert crmf.encode_pki_archive_options(parts) == der

    def test_intended_alg(self, ca_signing):
        parts, _pkcs8 = wrap_private_key(
            ec.generate_private_key(ec.SECP256R1()),
            ca_signing[1].public_key(), AES)
        parts = crmf.EncryptedValueParts(
            parts.symm_alg_oid, parts.iv, parts.enc_symm_key,
            parts.enc_value, intended_alg_oid=constants.OID_EC_PUBLIC_KEY)
        der = crmf.encode_pki_archive_options(parts)
        decoded = crmf.decode_pki_archive_options(der)
        assert decoded.intended_alg_oid == constants.OID_EC_PUBLIC_KEY
        assert decoded == parts

    def test_encode_rejects_other_types(self):
        with pytest.raises(errors.CAValueError):
            crmf.encode_pki_archive_options(b'\x00')


class TestParts:
    """:class:`crmf.EncryptedValueParts` validation."""

    def _make(self, **kwargs):
        values = dict(symm_alg_oid=AES, iv=b'\x00' * 16,
                      enc_symm_key=b'\x01' * 256, enc_value=b'\x02' * 32)
        values.update(kwargs)
        return crmf.EncryptedValueParts(**values)

    def test_valid(self):
        parts = self._make()
        assert parts.cipher == crmf.SymmetricCipher('AES', 16, 16)
        des3 = self._make(symm_alg_oid=DES3, iv=b'\x00' * 8,
                          enc_value=b'\x02' * 8)
        assert des3.key_type == 'DES3'
        assert des3.session_key_length == 24
        assert parts != des3
        assert parts == self._make(iv=bytearray(16))

    def test_repr_hides_ciphertext(self):
        text = repr(self._make())
        assert '0101' not in text and '\\x01' not in text
        assert 'enc_symm_key_len=256' in text

    @pytest.mark.parametrize('kwargs', [
        {'symm_alg_oid': constants.OID_AES256_CBC},
        {'symm_alg_oid': 'not an oid'},
        {'symm_alg_oid': None},
        {'iv': b'\x00' * 8},
        {'iv': 'text'},
        {'enc_symm_key': b''},
        {'enc_symm_key': b'\x00' * (crmf.MAX_ENC_SYMM_KEY_SIZE + 1)},
        {'enc_value': b''},
        {'enc_value': b'\x00' * 17},
        {'enc_value': None},
        {'intended_alg_oid': 'x.y'},
        {'intended_alg_oid': 7},
    ])
    def test_invalid(self, kwargs):
        with pytest.raises(errors.CAValueError):
            self._make(**kwargs)


def _encrypted_value(oid=AES, iv=b'\x00' * 16, params=None,
                     enc_symm_key=b'\x01' * 256, enc_value=b'\x02' * 32,
                     symm_alg=True, unused_bits=False):
    """Build an EncryptedValue with pyasn1, allowing invalid fields."""
    value = crmf.EncryptedValue()
    if symm_alg:
        alg = value['symmAlg']
        alg['algorithm'] = univ.ObjectIdentifier(oid)
        if params is None:
            params = asn1.der_encode(univ.OctetString(iv))
        if params is not False:
            alg['parameters'] = univ.Any(params)
    if enc_symm_key is not None:
        value['encSymmKey'] = crmf._ENC_SYMM_KEY.clone(
            univ.BitString.fromOctetString(enc_symm_key))
    if unused_bits:
        value['encValue'] = univ.BitString(binValue='1' * 9)
    else:
        value['encValue'] = univ.BitString.fromOctetString(enc_value)
    return asn1.der_encode(value)


def _options(encrypted_value_der):
    return asn1.encode_tlv(0xa0, encrypted_value_der)


class TestDecodeErrors:
    """Malformed and unsupported PKIArchiveOptions raise ASN1Error."""

    def test_valid_baseline(self):
        parts = crmf.decode_pki_archive_options(_options(_encrypted_value()))
        assert parts.symm_alg_oid == AES

    @pytest.mark.parametrize('der, message', [
        (bytes.fromhex('81020000'), 'keyGenParameters'),
        (bytes.fromhex('8201ff'), 'archiveRemGenPrivKey'),
        (bytes.fromhex('a0'), 'truncated'),
        (bytes.fromhex('a000'), 'empty'),
        (bytes.fromhex('a004a0020500'), 'envelopedData'),
        (bytes.fromhex('a0020500'), 'encryptedValue'),
        (bytes.fromhex('300603010004010a'), 'not a PKIArchiveOptions'),
        (b'', 'empty'),
    ])
    def test_choices_and_framing(self, der, message):
        with pytest.raises(errors.ASN1Error, match=message):
            crmf.decode_pki_archive_options(der)

    @pytest.mark.parametrize('kwargs, message', [
        ({'oid': constants.OID_AES256_CBC}, 'unsupported'),
        ({'oid': constants.OID_RSA_ENCRYPTION}, 'unsupported'),
        ({'iv': b'\x00' * 8}, 'IV must be 16'),
        ({'oid': DES3, 'iv': b'\x00' * 16, 'enc_value': b'\x00' * 8},
         'IV must be 8'),
        ({'params': bytes.fromhex('0500')}, 'OCTET STRING'),
        ({'params': False}, 'IV is missing'),
        ({'symm_alg': False}, 'symmAlg is missing'),
        ({'enc_symm_key': None}, 'encSymmKey is missing'),
        ({'enc_symm_key': b''}, 'encSymmKey is empty'),
        ({'enc_value': b'\x00' * 15}, 'block size'),
        ({'enc_value': b''}, 'block size'),
        ({'unused_bits': True}, 'octet aligned'),
    ])
    def test_invalid_fields(self, kwargs, message):
        with pytest.raises(errors.ASN1Error, match=message):
            crmf.decode_pki_archive_options(
                _options(_encrypted_value(**kwargs)))

    def test_non_der_iv(self):
        # IV OCTET STRING with a long-form length
        params = bytes.fromhex('048110') + b'\x00' * 16
        with pytest.raises(errors.ASN1Error):
            crmf.decode_pki_archive_options(
                _options(_encrypted_value(params=params)))

    def test_trailing_and_non_canonical(self, golden):
        der = _golden_der(golden, GOLDEN_EXPORTS[0][0])
        with pytest.raises(errors.ASN1Error, match='trailing'):
            crmf.decode_pki_archive_options(der + b'\x00')
        with pytest.raises(errors.ASN1Error):
            crmf.decode_pki_archive_options(der[:-1])
        # same structure with a five-octet (non-minimal) outer length
        content = der[asn1.read_tlv(der).content_offset:]
        long_form = b'\xa0\x84' + len(content).to_bytes(4, 'big') + content
        with pytest.raises(errors.ASN1Error, match='non-minimal'):
            crmf.decode_pki_archive_options(long_form)

    def test_size_limit(self, golden):
        der = _golden_der(golden, GOLDEN_EXPORTS[0][0])
        with pytest.raises(errors.ASN1Error, match='too large'):
            crmf.decode_pki_archive_options(der, max_size=len(der) - 1)

    def test_argument_type(self):
        with pytest.raises(errors.CAValueError):
            crmf.decode_pki_archive_options('oIIIvTCC')
        with pytest.raises(errors.CAValueError):
            crmf.decode_pki_archive_options(
                _options(_encrypted_value()), max_size='1')
