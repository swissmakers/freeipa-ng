#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Extension value encoders/decoders with the JSS 5.9 encodings.

Private helper module of :mod:`ipaserver.ca.profile` (W1-profile). Each
encoder reproduces the ``encodeThis``/``encode`` method of the JSS class
the Dogtag default instantiates (checked against the classes of the
oracle's ``jss.jar``); each decoder reproduces what a Dogtag constraint
sees after Dogtag re-decodes the certificate template from DER (Dogtag
stores ``req_x509info`` after every default, so constraints always see
decoded extensions).
"""

import logging

from ipaserver.ca import constants, errors
from ipaserver.ca.x509 import der

logger = logging.getLogger(__name__)

KEY_USAGE_BITS = 9
NS_CERT_TYPE_BITS = 8

#: ``CRLDistributionPointsExtension.Reason`` names -> bit mask (one byte)
CRL_REASON_MASKS = {
    'unused': 0x80,
    'keyCompromise': 0x40,
    'cACompromise': 0x20,
    'affiliationChanged': 0x10,
    'superseded': 0x08,
    'cessationOfOperation': 0x04,
    'certificateHold': 0x02,
}


def bits_to_bit_string(bits):
    """``DerOutputStream.putUnalignedBitString(boolean[])``.

    Trailing false bits are removed first (``toBitArray``), which gives
    the DER named-bit-list form (``KeyUsageExtension``).
    """
    bits = list(bits)
    while bits and not bits[-1]:
        bits.pop()
    data = bytearray((len(bits) + 7) // 8)
    for index, bit in enumerate(bits):
        if bit:
            data[index // 8] |= 0x80 >> (index % 8)
    unused = (8 - len(bits) % 8) % 8
    return der.encode_bit_string(bytes(data), unused)


def bytes_to_bit_string(data):
    """``DerOutputStream.putUnalignedBitString(byte[])`` (``NSCertType``).

    The bit length ends at the last set bit (``toBitArray(byte[])``).
    """
    data = bytes(data)
    last = 0
    for index, octet in enumerate(data):
        if octet:
            last = index
    if not data:
        return der.encode_bit_string(b'', 0)
    bits = (last + 1) * 8
    octet = data[last]
    mask = 1
    while mask <= 0x80 and not octet & mask:
        bits -= 1
        mask <<= 1
    length = (bits + 7) // 8
    out = data[:length]
    unused = (8 - bits % 8) % 8
    return der.encode_bit_string(out, unused)


def decode_bit_string_bits(value):
    """Return the booleans of a DER BIT STRING (length = coded bits)."""
    tlv = der.read_single(value, der.TAG_BIT_STRING)
    data, unused = der.decode_bit_string(tlv.content(value))
    count = len(data) * 8 - unused
    return [bool(data[i // 8] & (0x80 >> (i % 8))) for i in range(count)]


def key_usage(bits):
    """``KeyUsageExtension(critical, boolean[9])`` value."""
    if len(bits) != KEY_USAGE_BITS:
        raise errors.CAValueError("key usage needs 9 bits")
    return bits_to_bit_string(bits)


def decode_key_usage(value):
    """``KeyUsageExtension.getBits()`` of a DER value."""
    return decode_bit_string_bits(value)


def ns_cert_type(bits):
    """``NSCertTypeExtension(critical, boolean[8])`` value."""
    if len(bits) != NS_CERT_TYPE_BITS:
        raise errors.CAValueError("netscape cert type needs 8 bits")
    data = bytearray(1)
    for index, bit in enumerate(bits):
        if bit:
            data[0] |= 1 << (7 - index)
    if not data[0]:
        # mBitString stays empty: BIT STRING with no content bits
        return der.encode_bit_string(b'', 0)
    return bytes_to_bit_string(bytes(data))


def basic_constraints(is_ca, path_len):
    """``BasicConstraintsExtension.encodeThis``.

    ``cA`` is written only when true, ``pathLenConstraint`` only when
    ``path_len >= 0``.
    """
    parts = []
    if is_ca:
        parts.append(der.encode_boolean(True))
    if path_len >= 0:
        parts.append(der.encode_integer(path_len))
    return der.encode_sequence(parts)


def decode_basic_constraints(value):
    """``BasicConstraintsExtension(Boolean, Object)``: ``(is_ca, path_len)``.

    Like JSS, a BOOLEAN element sets ``cA`` regardless of its value and an
    absent ``pathLenConstraint`` reads as -1.

    :raises ASN1Error: for an invalid encoding
    """
    tlv = der.read_single(value)
    if tlv.tag != der.TAG_SEQUENCE:
        raise errors.ASN1Error("Invalid encoding of BasicConstraints")
    items = der.children(value, tlv)
    if not items:
        return False, -1
    index = 0
    is_ca = False
    if items[0].tag == der.TAG_BOOLEAN:
        is_ca = True
        index = 1
        if len(items) == 1:
            return True, -1
    element = items[index]
    if element.tag != der.TAG_INTEGER:
        raise errors.ASN1Error("Invalid encoding of BasicConstraints")
    return is_ca, der.decode_integer(element.content(value))


def extended_key_usage(oids):
    """``ExtendedKeyUsageExtension``: SEQUENCE OF OID (duplicates skipped)."""
    seen = []
    for oid in oids:
        if oid not in seen:
            seen.append(oid)
    return der.encode_sequence([der.encode_oid(o) for o in seen])


def decode_oid_sequence(value):
    """Return the dotted OIDs of a SEQUENCE OF OBJECT IDENTIFIER."""
    oids = []
    for element in der.split_sequence(value):
        oids.append(der.read_oid(element))
    return oids


def access_description(method_oid, gn_der):
    """``AccessDescription ::= SEQUENCE { accessMethod, accessLocation }``."""
    return der.encode_sequence([der.encode_oid(method_oid), gn_der])


def info_access(descriptions):
    """``AuthInfoAccessExtension``/``SubjectInfoAccessExtension`` value."""
    return der.encode_sequence(list(descriptions))


def distribution_point(full_name=None, relative_name=None, reasons=None,
                       crl_issuer=None):
    """``CRLDistributionPoint.encode`` (JSS ASN.1 classes).

    :param full_name: list of DER GeneralNames or None
    :param relative_name: DER RDN (SET) or None
    :param reasons: one-byte reason mask or None
    :param crl_issuer: list of DER GeneralNames or None
    """
    parts = []
    if full_name is not None:
        # EXPLICIT [0] { GeneralNames with the tag replaced by [0] }
        names = der.encode_implicit(0, b''.join(full_name), constructed=True)
        parts.append(der.encode_explicit(0, names))
    elif relative_name is not None:
        # JSS wraps the RDN in EXPLICIT [1] inside EXPLICIT [0]
        parts.append(der.encode_explicit(0, der.encode_explicit(
            1, relative_name)))
    if reasons is not None:
        # putUnalignedBitString(BitArray(8, {reasons})) re-tagged [1]
        parts.append(der.encode_implicit(1, b'\x00' + bytes((reasons,))))
    if crl_issuer is not None:
        parts.append(der.encode_implicit(2, b''.join(crl_issuer),
                                         constructed=True))
    return der.encode_sequence(parts)


def crl_distribution_points(points):
    """``CRLDistributionPointsExtension``/``FreshestCRLExtension`` value."""
    return der.encode_sequence(list(points))


def policy_information(policy_oid, qualifiers=None):
    """``CertificatePolicyInfo.encode``."""
    parts = [der.encode_oid(policy_oid)]
    if qualifiers:
        parts.append(der.encode_sequence(list(qualifiers)))
    return der.encode_sequence(parts)


OID_QT_CPS = '1.3.6.1.5.5.7.2.1'
OID_QT_UNOTICE = '1.3.6.1.5.5.7.2.2'
TAG_VISIBLE_STRING = 0x1a


def _visible(text, what):
    if not all(0x20 <= ord(c) <= 0x7e for c in text):
        raise errors.ProfileError("%s is not a VisibleString" % what)
    return der.encode_tlv(TAG_VISIBLE_STRING, text.encode('ascii'))


def cps_qualifier(uri):
    """``PolicyQualifierInfo(QT_CPS, CPSuri)``."""
    if not uri.isascii():
        raise errors.ProfileError("CPS URI is not an IA5String")
    return der.encode_sequence([der.encode_oid(OID_QT_CPS),
                                der.encode_tlv(der.TAG_IA5_STRING,
                                               uri.encode('ascii'))])


def user_notice_qualifier(organization, numbers, text):
    """``PolicyQualifierInfo(QT_UNOTICE, UserNotice)``.

    JSS cannot encode a notice reference without notice numbers
    (``NoticeReference.encode`` dereferences the array).
    """
    parts = []
    if organization is not None:
        if numbers is None:
            raise errors.ProfileError(
                "Unable to create CertificatePoliciesExtension: notice "
                "reference without notice numbers")
        parts.append(der.encode_sequence([
            _visible(organization, 'notice organization'),
            der.encode_sequence([der.encode_integer(n) for n in numbers]),
        ]))
    if text is not None:
        parts.append(_visible(text, 'explicit text'))
    return der.encode_sequence([der.encode_oid(OID_QT_UNOTICE),
                                der.encode_sequence(parts)])


def certificate_policies(infos):
    """``CertificatePoliciesExtension`` value."""
    return der.encode_sequence(list(infos))


def policy_constraints(require, inhibit):
    """``PolicyConstraintsExtension`` (-1 omits a field)."""
    parts = []
    if require != -1:
        parts.append(der.encode_implicit(0, _int_content(require)))
    if inhibit != -1:
        parts.append(der.encode_implicit(1, _int_content(inhibit)))
    return der.encode_sequence(parts)


def _int_content(value):
    encoded = der.encode_integer(value)
    return der.read_single(encoded).content(encoded)


def policy_mappings(pairs):
    """``PolicyMappingsExtension``: SEQUENCE OF {issuer, subject}."""
    return der.encode_sequence([
        der.encode_sequence([der.encode_oid(i), der.encode_oid(s)])
        for i, s in pairs])


def general_subtree(gn_der, minimum, maximum):
    """``GeneralSubtree.encode`` (min 0 and max -1 omitted)."""
    parts = [gn_der]
    if minimum != 0:
        parts.append(der.encode_implicit(0, _int_content(minimum)))
    if maximum != -1:
        parts.append(der.encode_implicit(1, _int_content(maximum)))
    return der.encode_sequence(parts)


def name_constraints(permitted, excluded):
    """``NameConstraintsExtension`` (empty subtree lists omitted)."""
    parts = []
    if permitted:
        parts.append(der.encode_implicit(0, b''.join(permitted),
                                         constructed=True))
    if excluded:
        parts.append(der.encode_implicit(1, b''.join(excluded),
                                         constructed=True))
    return der.encode_sequence(parts)


def inhibit_any_policy(skip_certs):
    """``InhibitAnyPolicyExtension``: INTEGER."""
    return der.encode_integer(skip_certs)


def private_key_usage_period(not_before, not_after):
    """``PrivateKeyUsageExtension``: ``[0]``/``[1]`` IMPLICIT
    GeneralizedTime."""
    parts = []
    for tag, value in ((0, not_before), (1, not_after)):
        if value is None:
            continue
        encoded = der.encode_generalized_time(value)
        parts.append(der.encode_implicit(
            tag, der.read_single(encoded).content(encoded)))
    return der.encode_sequence(parts)


def ia5_string(text, what):
    """IA5String TLV (``putIA5String``)."""
    if not text.isascii():
        raise errors.ProfileError("%s is not an IA5String" % what)
    return der.encode_tlv(der.TAG_IA5_STRING, text.encode('ascii'))


def ocsp_no_check():
    """``OCSPNoCheckExtension``: NULL."""
    return der.encode_null()


def attribute(oid, value_ders):
    """JSS ``Attribute.encode``: SEQUENCE { OID, SET { values } }.

    Values are kept in configuration order (JSS does not sort them).
    """
    return der.encode_sequence([
        der.encode_oid(oid),
        der.encode_tlv(der.TAG_SET, b''.join(value_ders))])


def subject_directory_attributes(attributes):
    """``SubjectDirAttributesExtension``: SEQUENCE OF Attribute."""
    return der.encode_sequence(list(attributes))


def extension_der(oid, critical, value):
    """DER ``Extension ::= SEQUENCE { extnID, critical, extnValue }``."""
    parts = [der.encode_oid(oid)]
    if critical:
        parts.append(der.encode_boolean(True))
    parts.append(der.encode_octet_string(value))
    return der.encode_sequence(parts)


def parse_extension_der(ext_der):
    """Return ``(oid, critical, value)`` of a DER Extension.

    :raises ASN1Error: for malformed input
    """
    items = der.children(ext_der)
    if not 2 <= len(items) <= 3 or items[0].tag != der.TAG_OID:
        raise errors.ASN1Error("invalid Extension")
    oid = der.decode_oid(items[0].content(ext_der))
    critical = False
    value_item = items[-1]
    if len(items) == 3:
        if items[1].tag != der.TAG_BOOLEAN:
            raise errors.ASN1Error("invalid Extension critical flag")
        critical = items[1].content(ext_der) != b'\x00'
    if value_item.tag != der.TAG_OCTET_STRING:
        raise errors.ASN1Error("invalid Extension value")
    return oid, critical, value_item.content(ext_der)


#: OIDs used by the defaults (re-exported for readability)
OID_AKI = constants.OID_AUTHORITY_KEY_IDENTIFIER
OID_SKI = constants.OID_SUBJECT_KEY_IDENTIFIER
