#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""CRMF ``PKIArchiveOptions``/``EncryptedValue`` (RFC 4211).

Format of LWCA key transport through Custodia ``ca_wrapped`` and of KRA
archive options: ``CryptoUtil.createPKIArchiveOptions`` and
``importPKIArchiveOptions`` (``CryptoUtil.java:1987-2180``,
``base/common/src/main/java/com/netscape/cmsutil/crypto``),
``AuthorityKeyExportCLI.java``; ``doc/ng/ca-design.md`` 16.2.
Owner: W1-asn1.

Dogtag ``pki ca-authority-key-export`` produces::

    PKIArchiveOptions ::= CHOICE {
        encryptedPrivKey     [0] EncryptedKey,       -- the only one used
        keyGenParameters     [1] KeyGenParameters,
        archiveRemGenPrivKey [2] BOOLEAN }
    EncryptedKey ::= CHOICE {
        encryptedValue        EncryptedValue,        -- the only one used
        envelopedData     [0] EnvelopedData }
    EncryptedValue ::= SEQUENCE {
        intendedAlg   [0] AlgorithmIdentifier OPTIONAL,   -- absent
        symmAlg       [1] AlgorithmIdentifier OPTIONAL,   -- AES-128-CBC or
                                                          -- DES-EDE3-CBC,
                                                          -- parameters =
                                                          -- OCTET STRING IV
        encSymmKey    [2] BIT STRING OPTIONAL,  -- RSA-wrapped session key
        keyAlg        [3] AlgorithmIdentifier OPTIONAL,   -- absent
        valueHint     [4] OCTET STRING OPTIONAL,          -- absent
        encValue          BIT STRING }          -- CBC-PAD(PKCS#8 key)

The module (RFC 4211 appendix B) uses IMPLICIT TAGS; ``[0]`` in front of
the ``EncryptedKey`` CHOICE is necessarily explicit. Only structures are
handled here: wrapping and unwrapping happen in the token
(``ipaserver.ca.custodia``, design 18.3), so no key material passes
through this module.
"""

import collections
import logging

from pyasn1 import error as pyasn1_error
from pyasn1.type import namedtype, tag, univ

from ipaserver.ca import constants, errors
from ipaserver.ca.asn1 import (
    MAX_DER_SIZE, TAG_OCTET_STRING, TAG_SEQUENCE, AlgorithmIdentifier,
    check_size, der_decode, der_encode, ensure_bytes, read_tlv)

logger = logging.getLogger(__name__)

__all__ = [
    'SymmetricCipher', 'SYMMETRIC_CIPHERS', 'MAX_ENC_SYMM_KEY_SIZE',
    'EncryptedValue', 'EncryptedKey', 'PKIArchiveOptions',
    'EncryptedValueParts', 'encode_pki_archive_options',
    'decode_pki_archive_options',
]

#: name: token key type and cipher (``'AES'``/``'DES3'``); block_size:
#: CBC block and IV length; key_length: session key length in octets
SymmetricCipher = collections.namedtuple(
    'SymmetricCipher', ('name', 'block_size', 'key_length'))

#: symmAlg OIDs accepted by Dogtag ``importPKIArchiveOptions`` and
#: produced by ``AuthorityKeyExportCLI``
SYMMETRIC_CIPHERS = {
    constants.OID_AES128_CBC: SymmetricCipher('AES', 16, 16),
    constants.OID_DES_EDE3_CBC: SymmetricCipher('DES3', 8, 24),
}

#: upper bound of ``encSymmKey`` (RSA-16384 or a KEM ciphertext fit)
MAX_ENC_SYMM_KEY_SIZE = 4096

_TAG_CHOICE_ENCRYPTED_PRIV_KEY = 0xa0
_CHOICE_NAMES = {
    0x81: 'keyGenParameters', 0xa1: 'keyGenParameters',
    0x82: 'archiveRemGenPrivKey', 0xa2: 'archiveRemGenPrivKey',
}
_TAG_ENVELOPED_DATA = 0xa0


def _implicit(number, constructed):
    return tag.Tag(tag.tagClassContext,
                   tag.tagFormatConstructed if constructed
                   else tag.tagFormatSimple, number)


#: schema of ``encSymmKey`` (also the template used when encoding)
_ENC_SYMM_KEY = univ.BitString().subtype(implicitTag=_implicit(2, False))


class EncryptedValue(univ.Sequence):
    """RFC 4211 ``EncryptedValue``."""

    componentType = namedtype.NamedTypes(
        namedtype.OptionalNamedType(
            'intendedAlg', AlgorithmIdentifier().subtype(
                implicitTag=_implicit(0, True))),
        namedtype.OptionalNamedType(
            'symmAlg', AlgorithmIdentifier().subtype(
                implicitTag=_implicit(1, True))),
        namedtype.OptionalNamedType('encSymmKey', _ENC_SYMM_KEY),
        namedtype.OptionalNamedType(
            'keyAlg', AlgorithmIdentifier().subtype(
                implicitTag=_implicit(3, True))),
        namedtype.OptionalNamedType(
            'valueHint', univ.OctetString().subtype(
                implicitTag=_implicit(4, False))),
        namedtype.NamedType('encValue', univ.BitString()),
    )


class EncryptedKey(univ.Choice):
    """RFC 4211 ``EncryptedKey`` restricted to ``encryptedValue``."""

    componentType = namedtype.NamedTypes(
        namedtype.NamedType('encryptedValue', EncryptedValue()),
    )


class PKIArchiveOptions(univ.Choice):
    """RFC 4211 ``PKIArchiveOptions`` restricted to ``encryptedPrivKey``."""

    componentType = namedtype.NamedTypes(
        namedtype.NamedType(
            'encryptedPrivKey', EncryptedKey().subtype(
                explicitTag=tag.Tag(tag.tagClassContext,
                                    tag.tagFormatConstructed, 0))),
    )


def _cipher(oid, exc_class):
    try:
        return SYMMETRIC_CIPHERS[oid]
    except KeyError:
        raise exc_class(
            "unsupported PKIArchiveOptions symmetric algorithm %s"
            % (oid,)) from None


def _check_parts(symm_alg_oid, iv, enc_symm_key, enc_value,
                 intended_alg_oid, exc_class):
    """Validate the fields of an EncryptedValue; raise *exc_class*."""
    if not isinstance(symm_alg_oid, str):
        raise errors.CAValueError("symm_alg_oid must be a dotted string")
    cipher = _cipher(symm_alg_oid, exc_class)
    if len(iv) != cipher.block_size:
        raise exc_class(
            "PKIArchiveOptions IV must be %d octets for %s, not %d"
            % (cipher.block_size, cipher.name, len(iv)))
    if not enc_symm_key:
        raise exc_class("PKIArchiveOptions encSymmKey is empty")
    if len(enc_symm_key) > MAX_ENC_SYMM_KEY_SIZE:
        raise exc_class("PKIArchiveOptions encSymmKey is too large")
    if not enc_value or len(enc_value) % cipher.block_size:
        raise exc_class(
            "PKIArchiveOptions encValue length is not a positive "
            "multiple of the %s block size" % cipher.name)
    if len(enc_value) > MAX_DER_SIZE:
        raise exc_class("PKIArchiveOptions encValue is too large")
    if intended_alg_oid is not None:
        if not isinstance(intended_alg_oid, str):
            raise errors.CAValueError(
                "intended_alg_oid must be a dotted string")
        try:
            univ.ObjectIdentifier(intended_alg_oid)
        except (pyasn1_error.PyAsn1Error, ValueError, TypeError):
            raise exc_class("invalid intendedAlg OID") from None
    return cipher


class EncryptedValueParts:
    """Fields of an ``EncryptedValue``.

    :param symm_alg_oid: AES-128-CBC or DES-EDE3-CBC OID (dotted string)
    :param iv: IV bytes (16 or 8)
    :param enc_symm_key: RSA-wrapped session key
    :param enc_value: CBC-PAD encrypted PKCS#8 private key
    :param intended_alg_oid: OID of ``intendedAlg`` or None (Dogtag never
        writes it; decoded for information only)
    :raises CAValueError: on invalid fields
    """

    __slots__ = ('symm_alg_oid', 'iv', 'enc_symm_key', 'enc_value',
                 'intended_alg_oid')

    def __init__(self, symm_alg_oid, iv, enc_symm_key, enc_value,
                 intended_alg_oid=None):
        iv = ensure_bytes(iv, 'iv')
        enc_symm_key = ensure_bytes(enc_symm_key, 'enc_symm_key')
        enc_value = ensure_bytes(enc_value, 'enc_value')
        _check_parts(symm_alg_oid, iv, enc_symm_key, enc_value,
                     intended_alg_oid, errors.CAValueError)
        self.symm_alg_oid = symm_alg_oid
        self.iv = iv
        self.enc_symm_key = enc_symm_key
        self.enc_value = enc_value
        self.intended_alg_oid = intended_alg_oid

    @property
    def cipher(self):
        """:class:`SymmetricCipher` of ``symmAlg``."""
        return SYMMETRIC_CIPHERS[self.symm_alg_oid]

    @property
    def key_type(self):
        """Token secret key type of the session key (``AES``/``DES3``)."""
        return self.cipher.name

    @property
    def session_key_length(self):
        """Length of the session key in octets (16 or 24)."""
        return self.cipher.key_length

    def __eq__(self, other):
        if not isinstance(other, EncryptedValueParts):
            return NotImplemented
        return (self.symm_alg_oid == other.symm_alg_oid and
                self.iv == other.iv and
                self.enc_symm_key == other.enc_symm_key and
                self.enc_value == other.enc_value and
                self.intended_alg_oid == other.intended_alg_oid)

    def __hash__(self):
        return hash((self.symm_alg_oid, self.iv, self.enc_symm_key,
                     self.enc_value, self.intended_alg_oid))

    def __repr__(self):
        return ('EncryptedValueParts(symm_alg_oid=%r, iv_len=%d, '
                'enc_symm_key_len=%d, enc_value_len=%d)' % (
                    self.symm_alg_oid, len(self.iv),
                    len(self.enc_symm_key), len(self.enc_value)))


def _bit_string(template, data):
    """Return *template* (a schema BIT STRING) holding *data* octets."""
    return template.clone(univ.BitString.fromOctetString(data))


def _component(sequence, name):
    """Return the component *name* of *sequence*, or None when absent."""
    value = sequence.getComponentByName(name, default=None,
                                        instantiate=False)
    if value is None or not value.isValue:
        return None
    return value


def _octets_of_bit_string(value, field):
    if len(value) % 8:
        raise errors.ASN1Error(
            "PKIArchiveOptions %s is not octet aligned" % field)
    return value.asOctets()


def encode_pki_archive_options(parts):
    """Return DER ``PKIArchiveOptions`` (encryptedPrivKey/encryptedValue).

    The encoding is byte-identical to ``CryptoUtil.encodePKIArchiveOptions``
    of Dogtag for the same fields (``intendedAlg``, ``keyAlg`` and
    ``valueHint`` absent unless *parts* carries an ``intended_alg_oid``).

    :param parts: :class:`EncryptedValueParts`
    :raises CAValueError: if *parts* has the wrong type
    """
    if not isinstance(parts, EncryptedValueParts):
        raise errors.CAValueError("parts must be EncryptedValueParts")
    params = der_encode(univ.OctetString(parts.iv))

    value = EncryptedValue()
    if parts.intended_alg_oid is not None:
        intended = value['intendedAlg']
        intended['algorithm'] = univ.ObjectIdentifier(
            parts.intended_alg_oid)
    symm_alg = value['symmAlg']
    symm_alg['algorithm'] = univ.ObjectIdentifier(parts.symm_alg_oid)
    symm_alg['parameters'] = univ.Any(params)
    value['encSymmKey'] = _bit_string(_ENC_SYMM_KEY, parts.enc_symm_key)
    value['encValue'] = _bit_string(univ.BitString(), parts.enc_value)

    options = PKIArchiveOptions()
    options['encryptedPrivKey']['encryptedValue'] = value
    return der_encode(options)


def _check_choices(der):
    """Reject the CHOICE alternatives ng does not implement, by tag."""
    outer = read_tlv(der, 0)
    if outer.tag != _TAG_CHOICE_ENCRYPTED_PRIV_KEY:
        name = _CHOICE_NAMES.get(outer.tag)
        if name is not None:
            raise errors.ASN1Error(
                "PKIArchiveOptions %s is not supported" % name)
        raise errors.ASN1Error("not a PKIArchiveOptions encryptedPrivKey")
    if outer.length == 0:
        raise errors.ASN1Error("empty PKIArchiveOptions encryptedPrivKey")
    inner = read_tlv(der, outer.content_offset, outer.end)
    if inner.tag == _TAG_ENVELOPED_DATA:
        raise errors.ASN1Error(
            "PKIArchiveOptions envelopedData is not supported")
    if inner.tag != TAG_SEQUENCE:
        raise errors.ASN1Error("not a PKIArchiveOptions encryptedValue")


def decode_pki_archive_options(der, max_size=MAX_DER_SIZE):
    """Decode DER ``PKIArchiveOptions``.

    Only ``encryptedPrivKey``/``encryptedValue`` with ``symmAlg`` AES-128-CBC
    (16-octet IV) or DES-EDE3-CBC (8-octet IV), ``encSymmKey`` and
    ``encValue`` is accepted; ``keyAlg`` and ``valueHint`` are ignored.

    :param der: DER bytes (Custodia ``wrapped_key`` after base64 decoding)
    :returns: :class:`EncryptedValueParts`
    :raises ASN1Error: for unsupported choices or malformed input
    """
    der = ensure_bytes(der, 'der')
    check_size(der, max_size, 'PKIArchiveOptions')
    _check_choices(der)
    options = der_decode(der, PKIArchiveOptions(), max_size=max_size)
    if options.getName() != 'encryptedPrivKey':
        raise errors.ASN1Error("not a PKIArchiveOptions encryptedPrivKey")
    encrypted_key = options['encryptedPrivKey']
    if encrypted_key.getName() != 'encryptedValue':
        raise errors.ASN1Error("not a PKIArchiveOptions encryptedValue")
    value = encrypted_key['encryptedValue']

    symm_alg = _component(value, 'symmAlg')
    if symm_alg is None:
        raise errors.ASN1Error("PKIArchiveOptions symmAlg is missing")
    enc_symm_key = _component(value, 'encSymmKey')
    if enc_symm_key is None:
        raise errors.ASN1Error("PKIArchiveOptions encSymmKey is missing")

    oid = str(symm_alg['algorithm'])
    _cipher(oid, errors.ASN1Error)
    params = _component(symm_alg, 'parameters')
    if params is None:
        raise errors.ASN1Error("PKIArchiveOptions symmAlg IV is missing")
    params = bytes(params)
    if not params or params[0] != TAG_OCTET_STRING:
        raise errors.ASN1Error(
            "PKIArchiveOptions symmAlg IV must be an OCTET STRING")
    iv = bytes(der_decode(params, univ.OctetString()))

    intended_alg_oid = None
    intended = _component(value, 'intendedAlg')
    if intended is not None:
        intended_alg_oid = str(intended['algorithm'])

    enc_symm_key = _octets_of_bit_string(enc_symm_key, 'encSymmKey')
    enc_value = _octets_of_bit_string(value['encValue'], 'encValue')
    _check_parts(oid, iv, enc_symm_key, enc_value, intended_alg_oid,
                 errors.ASN1Error)
    return EncryptedValueParts(oid, iv, enc_symm_key, enc_value,
                               intended_alg_oid)
