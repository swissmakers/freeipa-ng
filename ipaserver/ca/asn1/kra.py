#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Dogtag KRA storage format: ``StorageData`` and wrapping parameters.

``StorageKeyUnit.java:111-146,1113-1340``, ``EncryptionUnit.java:46-91``,
``KeyRecord.java:460-598`` (``doc/ng/ca-design.md`` 8.11, 16.3).
Owner: W1-asn1.

``keyRecord`` ``privateKeyData`` holds Dogtag's private structure (all
storage modes, ``StorageKeyUnit.encryptInternalPrivate`` and ``_wrap``)::

    StorageData ::= SEQUENCE {
        encryptedSession OCTET STRING,  -- session key wrapped to the
                                        -- storage public key (RSA)
        encryptedPrivate OCTET STRING } -- payload encrypted (passphrase)
                                        -- or wrapped (keys) with it

``publicKeyData`` (asymmetric keys only, never written for IPA vaults)
is the DER ``SubjectPublicKeyInfo`` of the archived key pair.

The record's ``metaInfo`` carries the wrapping parameters
(:class:`WrappingParams`, keys ``KeyRecordParser.OUT_*``). A record
without ``sessionKeyType`` predates them and uses the legacy parameters
of ``EncryptionUnit.getOldWrappingParams``: DES3 (168 bit) session key,
RSA PKCS#1 v1.5 key wrap, ``DES3/CBC/Pad`` with the fixed IV ``01`` x 8
for both encryption and wrapping.

Only structures are handled here; the session key is unwrapped and the
payload decrypted in the token (``ipaserver.ca.kra``, design 18.6).
"""

import base64
import binascii
import logging
import re

from cryptography.hazmat.primitives import serialization
from pyasn1.type import namedtype, univ

from ipaserver.ca import constants, errors
from ipaserver.ca.asn1 import (
    AlgorithmIdentifier, der_decode, der_encode, ensure_bytes)

logger = logging.getLogger(__name__)

__all__ = [
    'MAX_STORAGE_DATA_SIZE', 'MAX_PUBLIC_KEY_DATA_SIZE', 'StorageData',
    'SubjectPublicKeyInfo', 'encode_storage_data', 'decode_storage_data',
    'encode_public_key_data', 'decode_public_key_data', 'WrappingParams',
    'SESSION_KEY_AES', 'SESSION_KEY_DES3', 'META_KEYS',
]

#: bound of ``privateKeyData`` (``[kra] max_data_size`` is 2 MiB by
#: default, 389-ds ``nsslapd-maxbersize`` limits entries further)
MAX_STORAGE_DATA_SIZE = 8 * 1048576
#: bound of ``publicKeyData``
MAX_PUBLIC_KEY_DATA_SIZE = 65536
#: bound of the encrypted session key (RSA-16384 / KEM ciphertexts fit)
MAX_ENCRYPTED_SESSION_SIZE = 4096
#: bound of IVs found in metaInfo
_MAX_IV_SIZE = 64

#: canonical JSS ``SymmetricKey.Type`` names (``Type.toString()``)
SESSION_KEY_AES = 'AES'
SESSION_KEY_DES3 = 'DESede'

# JSS SymmetricKey.Type.fromName aliases (case-insensitive)
_SESSION_KEY_TYPES = {
    'aes': SESSION_KEY_AES,
    'desede': SESSION_KEY_DES3, 'tdes': SESSION_KEY_DES3,
    '3des': SESSION_KEY_DES3, 'des3': SESSION_KEY_DES3,
}
# JSS KeyGenAlgorithm names
_KEYGEN_ALGORITHMS = {
    'aes': 'AES', 'desede': 'DESede', 'des3': 'DESede',
}
# JSS KeyWrapAlgorithm.fromString names (case-insensitive) -> canonical
_WRAP_ALGORITHMS = {
    'rsa': constants.KRA_SESSION_WRAP_RSA,
    'rsaes-oaep': constants.KRA_SESSION_WRAP_RSA_OAEP,
    'rsa_oaep': constants.KRA_SESSION_WRAP_RSA_OAEP,
    'aes keywrap/padding': constants.KRA_WRAP_AES_KWP,
    'aes_key_wrap_pad': constants.KRA_WRAP_AES_KWP,
    'aes keywrap/nopadding': 'AES KeyWrap/NoPadding',
    'aes_key_wrap': 'AES KeyWrap/NoPadding',
    'aes/cbc/pkcs5padding': constants.KRA_WRAP_AES_CBC_PAD,
    'aes_cbc_pad': constants.KRA_WRAP_AES_CBC_PAD,
    'des3/cbc/pad': constants.KRA_WRAP_DES3_CBC_PAD,
    'des3_cbc_pad': constants.KRA_WRAP_DES3_CBC_PAD,
    'aes/ecb': 'AES/ECB', 'aes_ecb': 'AES/ECB',
}
_SESSION_WRAP_ALGORITHMS = (constants.KRA_SESSION_WRAP_RSA,
                            constants.KRA_SESSION_WRAP_RSA_OAEP)
# payload encryption OID -> (token cipher, block size, key bytes or None)
_PAYLOAD_CIPHERS = {
    constants.OID_AES128_CBC: ('AES', 16, 16),
    constants.OID_AES192_CBC: ('AES', 16, 24),
    constants.OID_AES256_CBC: ('AES', 16, 32),
    constants.OID_DES_EDE3_CBC: ('DES3', 8, 24),
}
# KeyRecordParser.OUT_PL_ENCRYPTION_{ALGORITHM,MODE,PADDING}: written
# instead of payloadEncryptionOID when JSS has no OID for the algorithm
_META_PL_ENCRYPTION_ALGORITHM = 'payloadEncryptionAlgorithm'
_META_PL_ENCRYPTION_MODE = 'payloadEncryptionMode'
_META_PL_ENCRYPTION_PADDING = 'payloadEncryptionPadding'
_PAYLOAD_ALGORITHM_OIDS = {
    ('aes', 'cbc', 'pkcs5padding', 128): constants.OID_AES128_CBC,
    ('aes', 'cbc', 'pkcs5padding', 192): constants.OID_AES192_CBC,
    ('aes', 'cbc', 'pkcs5padding', 256): constants.OID_AES256_CBC,
    ('desede', 'cbc', 'pkcs5padding', 168): constants.OID_DES_EDE3_CBC,
    ('desede', 'cbc', 'pkcs5padding', 192): constants.OID_DES_EDE3_CBC,
}

#: metaInfo keys written by :meth:`WrappingParams.to_metainfo`, in the
#: order the oracle's Dogtag 11.9 stores them (``GOLD/ldif/o=ipaca.ldif``)
META_KEYS = (
    constants.KRA_META_STORAGE_KEY_ALG,
    constants.KRA_META_SESSION_KEY_WRAP_ALG,
    constants.KRA_META_PAYLOAD_ENCRYPTED,
    constants.KRA_META_SESSION_KEY_KEYGEN_ALG,
    constants.KRA_META_SESSION_KEY_TYPE,
    constants.KRA_META_SESSION_KEY_LENGTH,
    constants.KRA_META_PAYLOAD_ENCRYPTION_OID,
    constants.KRA_META_PAYLOAD_ENCRYPTION_IV,
    constants.KRA_META_PAYLOAD_WRAP_ALG,
    constants.KRA_META_PAYLOAD_WRAP_IV,
)

_OID_RE = re.compile(r'^[0-2](?:\.(?:0|[1-9][0-9]*))+$')
_DIGITS_RE = re.compile(r'^[0-9]{1,6}$')
_B64_STRIP_RE = re.compile(r'[\s]+')
_META_TEXT_RE = re.compile(r'^[^:\r\n]{1,256}$')


class StorageData(univ.Sequence):
    """Dogtag ``StorageKeyUnit`` private ``SEQUENCE``."""

    componentType = namedtype.NamedTypes(
        namedtype.NamedType('encryptedSession', univ.OctetString()),
        namedtype.NamedType('encryptedPrivate', univ.OctetString()),
    )


class SubjectPublicKeyInfo(univ.Sequence):
    """RFC 5280 ``SubjectPublicKeyInfo`` (``keyRecord`` publicKeyData)."""

    componentType = namedtype.NamedTypes(
        namedtype.NamedType('algorithm', AlgorithmIdentifier()),
        namedtype.NamedType('subjectPublicKey', univ.BitString()),
    )


def _check_max_size(max_size):
    if isinstance(max_size, bool) or not isinstance(max_size, int) or \
            max_size <= 0:
        raise errors.CAValueError("max_size must be a positive integer")


def _check_storage_parts(encrypted_session, encrypted_private, max_size,
                         exc_class):
    if not encrypted_session:
        raise exc_class("KRA storage data: empty encrypted session key")
    if len(encrypted_session) > MAX_ENCRYPTED_SESSION_SIZE:
        raise exc_class("KRA storage data: encrypted session key too large")
    if not encrypted_private:
        raise exc_class("KRA storage data: empty encrypted payload")
    if len(encrypted_private) > max_size:
        raise exc_class("KRA storage data: encrypted payload too large")


def encode_storage_data(encrypted_session, encrypted_private,
                        max_size=MAX_STORAGE_DATA_SIZE):
    """Return ``SEQUENCE { OCTET STRING, OCTET STRING }`` DER.

    :param encrypted_session: session key wrapped to the storage key
    :param encrypted_private: payload encrypted/wrapped with the session
        key
    :param max_size: bound of *encrypted_private* in octets
    :raises CAValueError: on empty, oversized or non-bytes arguments
    """
    encrypted_session = ensure_bytes(encrypted_session, 'encrypted_session')
    encrypted_private = ensure_bytes(encrypted_private, 'encrypted_private')
    _check_max_size(max_size)
    _check_storage_parts(encrypted_session, encrypted_private, max_size,
                         errors.CAValueError)
    value = StorageData()
    value['encryptedSession'] = univ.OctetString(encrypted_session)
    value['encryptedPrivate'] = univ.OctetString(encrypted_private)
    return der_encode(value)


def decode_storage_data(der, max_size=MAX_STORAGE_DATA_SIZE):
    """Return ``(encrypted_session, encrypted_private)``.

    :param der: ``privateKeyData`` value
    :param max_size: bound of the encrypted payload in octets
    :raises ASN1Error: on malformed, non-DER, empty or oversized input
    """
    der = ensure_bytes(der, 'der')
    _check_max_size(max_size)
    # session key bound plus at most 16 octets of DER headers
    value = der_decode(
        der, StorageData(),
        max_size=max_size + MAX_ENCRYPTED_SESSION_SIZE + 16)
    encrypted_session = bytes(value['encryptedSession'])
    encrypted_private = bytes(value['encryptedPrivate'])
    _check_storage_parts(encrypted_session, encrypted_private, max_size,
                         errors.ASN1Error)
    return encrypted_session, encrypted_private


def _public_key_der(public_key):
    if hasattr(public_key, 'public_bytes'):
        # cryptography public key
        try:
            return public_key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo)
        except (TypeError, ValueError) as e:
            raise errors.CAValueError(
                "cannot encode the public key: %s" % e) from None
    return ensure_bytes(public_key, 'public_key')


def decode_public_key_data(der, max_size=MAX_PUBLIC_KEY_DATA_SIZE):
    """Validate a ``publicKeyData`` value.

    :returns: ``(algorithm_oid, der)``, *der* being the canonical
        ``SubjectPublicKeyInfo``
    :raises ASN1Error: on malformed or non-DER input
    """
    der = ensure_bytes(der, 'der')
    value = der_decode(der, SubjectPublicKeyInfo(), max_size=max_size)
    if len(value['subjectPublicKey']) % 8:
        raise errors.ASN1Error("publicKeyData key is not octet aligned")
    return str(value['algorithm']['algorithm']), der


def encode_public_key_data(public_key):
    """Return the ``publicKeyData`` DER of *public_key*.

    :param public_key: cryptography public key or SPKI DER bytes
    :raises CAValueError: if the key cannot be encoded or is malformed
    """
    der = _public_key_der(public_key)
    try:
        decode_public_key_data(der)
    except errors.ASN1Error as e:
        raise errors.CAValueError("invalid public key: %s" % e) from None
    return der


def _meta_text(meta_info, name):
    """Return the metaInfo value *name* as str, or None when absent."""
    value = meta_info.get(name)
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        try:
            value = bytes(value).decode('utf-8')
        except UnicodeDecodeError:
            raise errors.CodecError(
                "metaInfo %s is not UTF-8" % name) from None
    if not isinstance(value, str):
        raise errors.CodecError("metaInfo %s has an invalid type" % name)
    return value.strip()


def _canonical(value, table, name):
    """Canonical JSS name of *value*; unknown names are kept verbatim."""
    if value is None:
        return None
    if not _META_TEXT_RE.match(value):
        raise errors.CodecError("metaInfo %s is malformed" % name)
    return table.get(value.lower(), value)


def _parse_iv(text, name):
    """Decode a base64 IV like commons-codec ``Base64.decodeBase64``."""
    if text is None:
        return None
    compact = _B64_STRIP_RE.sub('', text)
    if not compact:
        raise errors.CodecError("metaInfo %s is empty" % name)
    compact = compact.replace('-', '+').replace('_', '/')
    compact += '=' * (-len(compact) % 4)
    try:
        iv = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError):
        raise errors.CodecError("metaInfo %s is not base64" % name) from None
    if not iv or len(iv) > _MAX_IV_SIZE:
        raise errors.CodecError("metaInfo %s has an invalid length" % name)
    return iv


def _parse_length(text):
    if text is None:
        raise errors.CodecError(
            "metaInfo %s is missing" % constants.KRA_META_SESSION_KEY_LENGTH)
    if not _DIGITS_RE.match(text):
        raise errors.CodecError(
            "metaInfo %s is not a number"
            % constants.KRA_META_SESSION_KEY_LENGTH)
    return int(text)


def _check_iv(iv, name):
    if iv is None:
        return None
    iv = ensure_bytes(iv, name)
    if not iv or len(iv) > _MAX_IV_SIZE:
        raise errors.CAValueError("%s has an invalid length" % name)
    return iv


def _check_name(value, name, required=False):
    if value is None:
        if required:
            raise errors.CAValueError("%s is required" % name)
        return None
    if not isinstance(value, str) or not _META_TEXT_RE.match(value):
        raise errors.CAValueError(
            "%s must be a non-empty string without ':'" % name)
    return value


class WrappingParams:
    """KRA record wrapping parameters (metaInfo).

    Attribute values use the JSS names Dogtag stores (``AES``/``DESede``,
    ``RSA``/``RSAES-OAEP``, ``AES KeyWrap/Padding``, ...); IVs are bytes.

    :param session_key_type: ``'AES'`` or ``'DESede'`` (other stored JSS
        names are kept and rejected when used)
    :param session_key_length: session key length in bits (128, 168, ...)
    :param session_key_keygen_algorithm: JSS key generation algorithm or
        None (ML-KEM records)
    :param session_key_wrap_algorithm: ``'RSA'`` (PKCS#1 v1.5),
        ``'RSAES-OAEP'`` or None (ML-KEM records)
    :param payload_encryption_oid: dotted OID of the payload cipher
        (``2.16.840.1.101.3.4.1.2`` AES-128-CBC, ``1.2.840.113549.3.7``
        DES-EDE3-CBC) or None
    :param payload_encryption_iv: IV of the payload encryption or None
    :param payload_wrap_algorithm: JSS key wrap name used in wrap mode
    :param payload_wrap_iv: IV of the payload wrapping or None
    :param payload_encrypted: True (encrypt mode, passphrases), False
        (wrap mode, keys) or None (not recorded)
    :param storage_key_algorithm: storage key algorithm (only recorded
        for ML-KEM storage keys) or None
    :raises CAValueError: on invalid argument types or values
    """

    __slots__ = ('session_key_type', 'session_key_length',
                 'session_key_keygen_algorithm', 'session_key_wrap_algorithm',
                 'payload_encryption_oid', 'payload_encryption_iv',
                 'payload_wrap_algorithm', 'payload_wrap_iv',
                 'payload_encrypted', 'storage_key_algorithm', 'legacy_record')

    def __init__(self, session_key_type, session_key_length,
                 session_key_keygen_algorithm, session_key_wrap_algorithm,
                 payload_encryption_oid=None, payload_encryption_iv=None,
                 payload_wrap_algorithm=None, payload_wrap_iv=None,
                 payload_encrypted=None, storage_key_algorithm=None):
        _check_name(session_key_type, 'session_key_type', required=True)
        if isinstance(session_key_length, bool) or \
                not isinstance(session_key_length, int) or \
                not 0 < session_key_length <= 65536:
            raise errors.CAValueError(
                "session_key_length must be a positive number of bits")
        _check_name(session_key_keygen_algorithm,
                    'session_key_keygen_algorithm')
        _check_name(session_key_wrap_algorithm, 'session_key_wrap_algorithm')
        if payload_encryption_oid is not None and (
                not isinstance(payload_encryption_oid, str) or
                not _OID_RE.match(payload_encryption_oid)):
            raise errors.CAValueError(
                "payload_encryption_oid must be a dotted OID")
        _check_name(payload_wrap_algorithm, 'payload_wrap_algorithm')
        if payload_encrypted is not None and \
                not isinstance(payload_encrypted, bool):
            raise errors.CAValueError(
                "payload_encrypted must be True, False or None")
        _check_name(storage_key_algorithm, 'storage_key_algorithm')
        self.session_key_type = session_key_type
        self.session_key_length = session_key_length
        self.session_key_keygen_algorithm = session_key_keygen_algorithm
        self.session_key_wrap_algorithm = session_key_wrap_algorithm
        self.payload_encryption_oid = payload_encryption_oid
        self.payload_encryption_iv = _check_iv(payload_encryption_iv,
                                               'payload_encryption_iv')
        self.payload_wrap_algorithm = payload_wrap_algorithm
        self.payload_wrap_iv = _check_iv(payload_wrap_iv, 'payload_wrap_iv')
        self.payload_encrypted = payload_encrypted
        self.storage_key_algorithm = storage_key_algorithm
        #: True when :meth:`from_metainfo` found no ``sessionKeyType``,
        #: i.e. a pre-10.4 (legacy DES3) record
        self.legacy_record = False

    # -- constructors ------------------------------------------------------

    @classmethod
    def from_metainfo(cls, meta_info):
        """Decode metaInfo; records without ``sessionKeyType`` are legacy.

        Mirrors ``KeyRecord.getWrappingParams``: when ``sessionKeyType`` is
        absent the legacy parameters are returned (``payloadEncrypted`` is
        still honoured, like ``KeyRecord.isEncrypted``). JSS name aliases
        are canonicalised; unknown algorithm names are kept and rejected
        by the properties that need them.

        :param meta_info: dict name -> value (``codec.metainfo_from_db``)
            or None
        :returns: :class:`WrappingParams`
        :raises CodecError: on malformed values
        """
        if meta_info is None:
            meta_info = {}
        if not hasattr(meta_info, 'get'):
            raise errors.CAValueError("meta_info must be a mapping")
        encrypted = _meta_text(meta_info, constants.KRA_META_PAYLOAD_ENCRYPTED)
        if encrypted is not None:
            # Boolean.valueOf: true iff equalsIgnoreCase("true")
            encrypted = encrypted.lower() == 'true'
        sk_type = _meta_text(meta_info, constants.KRA_META_SESSION_KEY_TYPE)
        if sk_type is None:
            params = cls.legacy()
            params.payload_encrypted = encrypted
            params.legacy_record = True
            return params

        sk_type = _canonical(sk_type, _SESSION_KEY_TYPES,
                             constants.KRA_META_SESSION_KEY_TYPE)
        sk_length = _parse_length(_meta_text(
            meta_info, constants.KRA_META_SESSION_KEY_LENGTH))
        keygen = _canonical(
            _meta_text(meta_info, constants.KRA_META_SESSION_KEY_KEYGEN_ALG),
            _KEYGEN_ALGORITHMS, constants.KRA_META_SESSION_KEY_KEYGEN_ALG)
        sk_wrap = _canonical(
            _meta_text(meta_info, constants.KRA_META_SESSION_KEY_WRAP_ALG),
            _WRAP_ALGORITHMS, constants.KRA_META_SESSION_KEY_WRAP_ALG)
        pl_wrap = _canonical(
            _meta_text(meta_info, constants.KRA_META_PAYLOAD_WRAP_ALG),
            _WRAP_ALGORITHMS, constants.KRA_META_PAYLOAD_WRAP_ALG)

        oid = _meta_text(meta_info, constants.KRA_META_PAYLOAD_ENCRYPTION_OID)
        if oid is not None:
            if not _OID_RE.match(oid):
                raise errors.CodecError(
                    "metaInfo %s is not an OID"
                    % constants.KRA_META_PAYLOAD_ENCRYPTION_OID)
        else:
            oid = cls._oid_from_triple(meta_info, sk_length)

        storage_alg = _meta_text(meta_info, constants.KRA_META_STORAGE_KEY_ALG)
        if storage_alg is not None and not _META_TEXT_RE.match(storage_alg):
            raise errors.CodecError(
                "metaInfo %s is malformed"
                % constants.KRA_META_STORAGE_KEY_ALG)

        try:
            return cls(
                sk_type, sk_length, keygen, sk_wrap,
                payload_encryption_oid=oid,
                payload_encryption_iv=_parse_iv(
                    _meta_text(meta_info,
                               constants.KRA_META_PAYLOAD_ENCRYPTION_IV),
                    constants.KRA_META_PAYLOAD_ENCRYPTION_IV),
                payload_wrap_algorithm=pl_wrap,
                payload_wrap_iv=_parse_iv(
                    _meta_text(meta_info, constants.KRA_META_PAYLOAD_WRAP_IV),
                    constants.KRA_META_PAYLOAD_WRAP_IV),
                payload_encrypted=encrypted,
                storage_key_algorithm=storage_alg)
        except errors.CAValueError as e:
            raise errors.CodecError("invalid KRA metaInfo: %s" % e) from None

    @staticmethod
    def _oid_from_triple(meta_info, sk_length):
        """``payloadEncryptionAlgorithm/Mode/Padding`` -> OID (or None)."""
        names = [_meta_text(meta_info, key) for key in (
            _META_PL_ENCRYPTION_ALGORITHM, _META_PL_ENCRYPTION_MODE,
            _META_PL_ENCRYPTION_PADDING)]
        if all(name is None for name in names):
            return None
        if any(name is None for name in names):
            raise errors.CodecError(
                "metaInfo payload encryption algorithm is incomplete")
        key = tuple(name.lower() for name in names) + (sk_length,)
        try:
            return _PAYLOAD_ALGORITHM_OIDS[key]
        except KeyError:
            raise errors.CodecError(
                "unsupported KRA payload encryption algorithm %s/%s/%s"
                % tuple(names)) from None

    @classmethod
    def legacy(cls):
        """DES3 session key, RSA PKCS#1, DES3/CBC/Pad, IV ``01`` x 8.

        ``EncryptionUnit.getOldWrappingParams`` (also what a KRA without
        ``kra.storageUnit.wrapping.choice`` uses for new records).
        """
        return cls(
            SESSION_KEY_DES3, 168, 'DESede', constants.KRA_SESSION_WRAP_RSA,
            payload_encryption_oid=constants.OID_DES_EDE3_CBC,
            payload_encryption_iv=constants.KRA_LEGACY_IV,
            payload_wrap_algorithm=constants.KRA_WRAP_DES3_CBC_PAD,
            payload_wrap_iv=constants.KRA_LEGACY_IV)

    @classmethod
    def default_aes(cls, iv, oaep=False):
        """Parameters of ``kra.storageUnit.wrapping.choice=1`` (AES-128).

        As stored by Dogtag 11.9 for passphrase archival
        (``getWrappingParams(false)``): no ``payloadWrapIV``,
        ``payloadEncrypted:true``.

        :param iv: 16-octet random IV of the payload encryption
        :param oaep: store ``RSAES-OAEP`` instead of ``RSA`` (Dogtag
            ``keyWrap.useOAEP=true``)
        :raises CAValueError: if *iv* is not 16 octets
        """
        iv = ensure_bytes(iv, 'iv')
        if len(iv) != 16:
            raise errors.CAValueError("AES payload IV must be 16 octets")
        return cls(
            SESSION_KEY_AES, 128, 'AES',
            constants.KRA_SESSION_WRAP_RSA_OAEP if oaep
            else constants.KRA_SESSION_WRAP_RSA,
            payload_encryption_oid=constants.OID_AES128_CBC,
            payload_encryption_iv=iv,
            payload_wrap_algorithm=constants.KRA_WRAP_AES_KWP,
            payload_wrap_iv=None,
            payload_encrypted=True)

    # -- serialisation -----------------------------------------------------

    def to_metainfo(self):
        """Return the metaInfo dict (IVs base64 encoded).

        Same keys as ``KeyRecord.setWrappingParams`` writes for these
        parameters, in :data:`META_KEYS` order; absent (None) fields are
        omitted. Values never contain ``:`` (metaInfo value rule, 8.2).

        :raises CodecError: if a value cannot be stored in metaInfo
        """
        items = {
            constants.KRA_META_STORAGE_KEY_ALG: self.storage_key_algorithm,
            constants.KRA_META_SESSION_KEY_WRAP_ALG:
                self.session_key_wrap_algorithm,
            constants.KRA_META_PAYLOAD_ENCRYPTED:
                None if self.payload_encrypted is None
                else ('true' if self.payload_encrypted else 'false'),
            constants.KRA_META_SESSION_KEY_KEYGEN_ALG:
                self.session_key_keygen_algorithm,
            constants.KRA_META_SESSION_KEY_TYPE: self.session_key_type,
            constants.KRA_META_SESSION_KEY_LENGTH:
                str(self.session_key_length),
            constants.KRA_META_PAYLOAD_ENCRYPTION_OID:
                self.payload_encryption_oid,
            constants.KRA_META_PAYLOAD_ENCRYPTION_IV:
                _b64(self.payload_encryption_iv),
            constants.KRA_META_PAYLOAD_WRAP_ALG: self.payload_wrap_algorithm,
            constants.KRA_META_PAYLOAD_WRAP_IV: _b64(self.payload_wrap_iv),
        }
        result = {}
        for key in META_KEYS:
            value = items[key]
            if value is None:
                continue
            if not _META_TEXT_RE.match(value):
                raise errors.CodecError(
                    "metaInfo %s cannot be stored: %r" % (key, value))
            result[key] = value
        return result

    # -- derived values used by the KRA ------------------------------------

    @property
    def session_key_token_type(self):
        """Token key type of the session key (``'AES'`` or ``'DES3'``).

        :raises NotSupported: for other session key types
        """
        if self.session_key_type == SESSION_KEY_AES:
            return 'AES'
        if self.session_key_type == SESSION_KEY_DES3:
            return 'DES3'
        raise errors.NotSupported(
            "KRA session key type %s is not supported"
            % self.session_key_type)

    @property
    def session_key_size(self):
        """Session key length in octets (16/24/32 for AES, 24 for DES3).

        :raises NotSupported: for unsupported types or lengths
        """
        key_type = self.session_key_token_type
        if key_type == 'AES' and self.session_key_length in (128, 192, 256):
            return self.session_key_length // 8
        if key_type == 'DES3' and self.session_key_length in (168, 192):
            return 24
        raise errors.NotSupported(
            "KRA session key length %d is not supported for %s"
            % (self.session_key_length, self.session_key_type))

    @property
    def session_key_oaep(self):
        """True for RSA-OAEP, False for RSA PKCS#1 v1.5 session key wrap.

        :raises NotSupported: for other (or missing) wrap algorithms
        """
        if self.session_key_wrap_algorithm == constants.KRA_SESSION_WRAP_RSA:
            return False
        if self.session_key_wrap_algorithm == \
                constants.KRA_SESSION_WRAP_RSA_OAEP:
            return True
        raise errors.NotSupported(
            "KRA session key wrap algorithm %s is not supported"
            % self.session_key_wrap_algorithm)

    @property
    def payload_cipher(self):
        """Token cipher of the payload encryption (``'AES'``/``'DES3'``).

        Also checks that the IV and session key fit the cipher.

        :raises NotSupported: for unsupported ciphers or inconsistent
            parameters
        """
        try:
            name, block_size, key_size = _PAYLOAD_CIPHERS[
                self.payload_encryption_oid]
        except KeyError:
            raise errors.NotSupported(
                "KRA payload encryption %s is not supported"
                % self.payload_encryption_oid) from None
        if name != self.session_key_token_type or \
                key_size != self.session_key_size:
            raise errors.NotSupported(
                "KRA payload encryption %s does not match the session key"
                % self.payload_encryption_oid)
        if self.payload_encryption_iv is None or \
                len(self.payload_encryption_iv) != block_size:
            raise errors.NotSupported(
                "KRA payload encryption IV is missing or has a wrong length")
        return name

    def __eq__(self, other):
        if not isinstance(other, WrappingParams):
            return NotImplemented
        return all(getattr(self, name) == getattr(other, name)
                   for name in self.__slots__ if name != 'legacy_record')

    def __hash__(self):
        return hash(tuple(getattr(self, name) for name in self.__slots__
                          if name != 'legacy_record'))

    def __repr__(self):
        return 'WrappingParams(%s)' % ', '.join(
            '%s=%r' % (name, getattr(self, name)) for name in self.__slots__)


def _b64(data):
    if data is None:
        return None
    return base64.b64encode(data).decode('ascii')
