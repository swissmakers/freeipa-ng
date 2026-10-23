#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Dogtag general-name strings (``<Type>:<value>``) to DER GeneralName.

Syntax of ``EnrollDefault.parseGeneralName:467-650``
(``P/ca/src/main/java/com/netscape/cms/profile/def/EnrollDefault.java``)
with the JSS 5.9 encodings (verified against the classes of the oracle's
``jss.jar``):

* ``RFC822Name``, ``DNSName``, ``URIName``: IA5String, no further
  validation (``[1]``/``[2]``/``[6]`` IMPLICIT); non-ASCII fails;
* ``DirectoryName``: ``X500Name(String)`` (JSS ``DirStrConverter``
  encodings, :func:`ipaserver.ca.x509.names.name_from_dogtag_string`),
  ``[4]`` EXPLICIT;
* ``IPAddress``: ``addr``, ``addr/cidr`` or ``addr,netmask``
  (``[7]`` IMPLICIT OCTET STRING of 4/16 or 8/32 octets);
* ``OIDName``: ``[8]`` IMPLICIT OID (an invalid OID yields no name);
* ``EDIPartyName``: JSS writes ``[5] { [1] PrintableString }`` with the
  ``[1]`` tag *wrapping* the PrintableString TLV (reproduced);
* ``OtherName`` (case sensitive): ``(PrintableString)oid,value``,
  ``(IA5String)``, ``(UTF8String)``, ``(BMPString)``, ``(Any)oid,hexDER``,
  ``(KerberosName)REALM|nameType|comp1,comp2`` (KRB5PrincipalName
  ``1.3.6.1.5.2.2``);
* every other type (also ``x400``) yields no name.

Where Dogtag returns ``null`` the non-strict parser returns ``None``;
where JSS throws ``IOException`` :class:`GeneralNameError` is raised.

``doc/ng/ca-design.md`` 15.5. Owner: W1-profile.
"""

import ipaddress
import logging
import re

from ipaserver.ca import constants, errors
from ipaserver.ca.profile import _java, pattern
from ipaserver.ca.x509 import der, names

logger = logging.getLogger(__name__)

GENERAL_NAME_TYPES = ('RFC822Name', 'DNSName', 'DirectoryName',
                      'EDIPartyName', 'URIName', 'IPAddress', 'OIDName',
                      'OtherName')
#: names ``EnrollDefault.isGeneralNameType`` accepts (case-insensitive)
_KNOWN_TYPES = frozenset(t.lower() for t in GENERAL_NAME_TYPES) | {'x400'}

TAG_OTHER_NAME = 0xa0
TAG_RFC822_NAME = 0x81
TAG_DNS_NAME = 0x82
TAG_DIRECTORY_NAME = 0xa4
TAG_EDI_PARTY_NAME = 0xa5
TAG_URI_NAME = 0x86
TAG_IP_ADDRESS = 0x87
TAG_OID_NAME = 0x88

#: GeneralName tag -> Dogtag type name (``EnrollDefault.getGeneralNameType``)
TYPE_BY_TAG = {
    TAG_OTHER_NAME: 'OtherName',
    TAG_RFC822_NAME: 'RFC822Name',
    TAG_DNS_NAME: 'DNSName',
    0xa3: 'x400',
    TAG_DIRECTORY_NAME: 'DirectoryName',
    TAG_EDI_PARTY_NAME: 'EDIPartyName',
    TAG_URI_NAME: 'URIName',
    TAG_IP_ADDRESS: 'IPAddress',
    TAG_OID_NAME: 'OIDName',
}

_OID_RE = re.compile(r'^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))+$')
_PRINTABLE_RE = re.compile(r"^[A-Za-z0-9 '()+,\-./:=?]*$")
_GENERAL_STRING_RE = re.compile(r'^[\x20-\x7e]*$')
_MAX_NAME_LENGTH = 4096
TAG_GENERAL_STRING = 0x1b


class GeneralNameError(errors.PolicyRejected):
    """A general name cannot be built (JSS ``IOException``)."""


def java_trim(text):
    """``String.trim()``: strip code points <= U+0020 on both ends."""
    start = 0
    end = len(text)
    while start < end and ord(text[start]) <= 0x20:
        start += 1
    while end > start and ord(text[end - 1]) <= 0x20:
        end -= 1
    return text[start:end]


def is_valid_oid(text):
    """``EnrollDefault.isValidOID``: dotted OID that DER-encodes."""
    if not isinstance(text, str) or not _OID_RE.match(text):
        return False
    arcs = text.split('.')
    first, second = int(arcs[0]), int(arcs[1])
    return first <= 2 and (first == 2 or second < 40)


def is_valid_dns_name(name, allow_wildcard=False):
    """``CommonNameToSANDefault.isValidDNSName`` semantics.

    At least two labels, each 1-63 characters ``[A-Za-z0-9-]`` that start
    and end with a letter or digit, at most 255 characters. As in Java
    (``String.split("\\\\.")``) trailing empty labels are ignored, so a
    single trailing dot is accepted. With *allow_wildcard* the leftmost
    label may be ``*``.
    """
    if not isinstance(name, str):
        return False
    if not 1 <= len(name) <= 255:
        return False
    parts = name.split('.')
    while parts and parts[-1] == '':
        parts.pop()
    if len(parts) < 2:
        return False
    for index, part in enumerate(parts):
        if allow_wildcard and index == 0 and part == '*':
            continue
        if not 1 <= len(part) <= 63:
            return False
        if not (_is_let_dig(part[0]) and _is_let_dig(part[-1])):
            return False
        if not all(_is_let_dig(c) or c == '-' for c in part):
            return False
    return True


def _is_let_dig(char):
    return ('A' <= char <= 'Z') or ('a' <= char <= 'z') or \
        ('0' <= char <= '9')


def _ia5(value, what):
    if not value.isascii():
        raise GeneralNameError("%s is not an IA5String: %s"
                               % (what, value[:128]))
    return value.encode('ascii')


def _printable(value, what):
    if not _PRINTABLE_RE.match(value):
        raise GeneralNameError("%s is not a PrintableString: %s"
                               % (what, value[:128]))
    return value.encode('ascii')


def _bmp(value):
    return value.encode('utf-16-be', 'surrogatepass')


def _general_string(value, what):
    if not _GENERAL_STRING_RE.match(value):
        raise GeneralNameError("%s is not a GeneralString: %s"
                               % (what, value[:128]))
    return value.encode('ascii')


def _ip_bytes(text):
    """Parse one IPv4 or IPv6 address (``IPAddressName.parseAddress``)."""
    if '%' in text:
        raise GeneralNameError("Invalid IP address: %s" % text[:64])
    try:
        return ipaddress.ip_address(text).packed
    except ValueError:
        raise GeneralNameError("Invalid IP address: %s" % text[:64])


def _ip_name(value):
    """``IPAddress`` value: ``addr``, ``addr/cidr``, ``addr,netmask``."""
    if '/' in value:
        tokens = [t for t in value.split('/') if t]
        if len(tokens) < 2:
            raise GeneralNameError("Invalid IP address: %s" % value[:64])
        address = _ip_bytes(tokens[0])
        try:
            bits = _java.parse_int(tokens[1])
        except ValueError:
            raise GeneralNameError("Invalid CIDR netmask: %s" % value[:64])
        width = len(address) * 8
        if not 0 <= bits <= width:
            raise GeneralNameError("Invalid CIDR netmask: %s" % value[:64])
        mask = ((1 << width) - 1) ^ ((1 << (width - bits)) - 1)
        return address + mask.to_bytes(len(address), 'big')
    if ',' in value:
        tokens = [t for t in value.split(',') if t]
        if len(tokens) < 2:
            raise GeneralNameError("Invalid IP address: %s" % value[:64])
        address = _ip_bytes(tokens[0])
        mask = _ip_bytes(tokens[1])
        if len(mask) != len(address):
            raise GeneralNameError("IP netmask family mismatch: %s"
                                   % value[:64])
        return address + mask
    return _ip_bytes(value)


def _other_name(value, strict):
    """Parse the ``OtherName`` sub-syntaxes."""
    if not value:
        value = ' '
    prefixes = ('(PrintableString)', '(IA5String)', '(UTF8String)',
                '(BMPString)', '(Any)')
    if value.startswith('(KerberosName)'):
        pos0 = value.find(')')
        pos1 = value.find('|')
        pos2 = value.rfind('|')
        if pos1 == -1 or pos1 == pos2:
            raise GeneralNameError("Invalid KerberosName: %s" % value[:128])
        realm = java_trim(value[pos0 + 1:pos1])
        name_type = java_trim(value[pos1 + 1:pos2])
        components = [c for c in java_trim(value[pos2 + 1:]).split(',')
                      if c]
        try:
            name_type_value = _java.parse_int(name_type)
        except ValueError:
            raise GeneralNameError("Invalid KerberosName name type: %s"
                                   % name_type[:32])
        principal = der.encode_sequence([
            der.encode_explicit(0, der.encode_tlv(
                TAG_GENERAL_STRING, _general_string(realm, 'realm'))),
            der.encode_explicit(1, der.encode_sequence([
                der.encode_explicit(0, der.encode_integer(name_type_value)),
                der.encode_explicit(1, der.encode_sequence([
                    der.encode_tlv(TAG_GENERAL_STRING,
                                   _general_string(c, 'principal name'))
                    for c in components])),
            ])),
        ])
        return _encode_other_name(constants.OID_KRB5_PRINCIPAL_NAME,
                                  principal)
    for prefix in prefixes:
        if not value.startswith(prefix):
            continue
        pos0 = value.find(')')
        pos1 = value.find(',')
        if pos1 == -1:
            return _null(strict, "OtherName without ',': %s" % value[:128])
        oid = java_trim(value[pos0 + 1:pos1])
        content = java_trim(value[pos1 + 1:])
        if not is_valid_oid(oid):
            return _null(strict, "Invalid OtherName OID: %s" % oid[:64])
        if prefix == '(PrintableString)':
            inner = der.encode_tlv(der.TAG_PRINTABLE_STRING,
                                   _printable(content, 'OtherName value'))
        elif prefix == '(IA5String)':
            inner = der.encode_tlv(der.TAG_IA5_STRING,
                                   _ia5(content, 'OtherName value'))
        elif prefix == '(UTF8String)':
            try:
                data = content.encode('utf-8')
            except UnicodeEncodeError:
                raise GeneralNameError("OtherName value is not valid "
                                       "Unicode")
            inner = der.encode_tlv(der.TAG_UTF8_STRING, data)
        elif prefix == '(BMPString)':
            inner = der.encode_tlv(der.TAG_BMP_STRING, _bmp(content))
        else:
            data = _hex_bytes(content)
            if data is None:
                raise GeneralNameError("Invalid OtherName (Any) data")
            inner = data
        return _encode_other_name(oid, inner)
    return _null(strict, "Unsupported OtherName syntax: %s" % value[:128])


def _encode_other_name(oid, inner):
    return der.encode_tlv(TAG_OTHER_NAME, der.encode_oid(oid) +
                          der.encode_explicit(0, inner))


def _hex_bytes(text):
    """``EnrollDefault.getBytes``: pairs of hex digits or None."""
    if not text or len(text) % 2:
        return None
    out = bytearray()
    for i in range(0, len(text), 2):
        try:
            out.append(_java.parse_hex_byte(text[i:i + 2]))
        except ValueError:
            return None
    return bytes(out)


def _null(strict, message):
    if strict:
        raise errors.PolicyRejected("Invalid general name: %s" % message)
    logger.debug("general name not created: %s", message)
    return None


def parse_general_name_typed(name_type, value, strict=True):
    """Parse *value* of the Dogtag type *name_type* into DER.

    :param strict: raise instead of returning None where Dogtag returns
        ``null`` (unknown type, invalid OID, unsupported syntax)
    :raises GeneralNameError: where JSS throws ``IOException``
    :raises PolicyRejected: (strict) where Dogtag returns no name
    """
    if not isinstance(name_type, str) or not isinstance(value, str):
        raise errors.CAValueError("general name type and value must be "
                                  "strings")
    if len(value) > _MAX_NAME_LENGTH:
        raise GeneralNameError("general name too long")
    kind = name_type.lower()
    if kind == 'rfc822name':
        return der.encode_tlv(TAG_RFC822_NAME, _ia5(value, 'RFC822Name'))
    if kind == 'dnsname':
        return der.encode_tlv(TAG_DNS_NAME, _ia5(value, 'DNSName'))
    if kind == 'directoryname':
        try:
            name = names.name_from_dogtag_string(value)
        except errors.CAValueError as e:
            raise GeneralNameError("Invalid DirectoryName %s: %s"
                                   % (value[:128], e))
        return der.encode_explicit(4, name)
    if kind == 'edipartyname':
        party = der.encode_tlv(der.TAG_PRINTABLE_STRING,
                               _printable(value, 'EDIPartyName'))
        return der.encode_tlv(TAG_EDI_PARTY_NAME,
                              der.encode_tlv(0x81, party))
    if kind == 'uriname':
        return der.encode_tlv(TAG_URI_NAME, _ia5(value, 'URIName'))
    if kind == 'ipaddress':
        return der.encode_tlv(TAG_IP_ADDRESS, _ip_name(value))
    if kind == 'oidname':
        if not is_valid_oid(value):
            return _null(strict, "Invalid OIDName: %s" % value[:64])
        oid_der = der.encode_oid(value)
        return der.encode_tlv(TAG_OID_NAME,
                              der.read_single(oid_der).content(oid_der))
    if name_type == 'OtherName':
        return _other_name(value, strict)
    return _null(strict, "Unknown general name type %s" % name_type[:32])


def parse_general_name(text, strict=True):
    """Parse ``<Type>:<value>`` into a DER GeneralName.

    Type and value are trimmed (``String.trim``).

    :raises PolicyRejected: for invalid names (see
        :func:`parse_general_name_typed`)
    """
    if not isinstance(text, str):
        raise errors.CAValueError("general name must be a string")
    pos = text.find(':')
    if pos == -1:
        return _null(strict, "missing ':' in %s" % text[:128])
    return parse_general_name_typed(java_trim(text[:pos]),
                                    java_trim(text[pos + 1:]),
                                    strict=strict)


def is_general_name_type(name_type):
    """``EnrollDefault.isGeneralNameType`` (case-insensitive)."""
    return isinstance(name_type, str) and name_type.lower() in _KNOWN_TYPES


def is_general_name_valid(text):
    """``EnrollDefault.isGeneralNameValid``: ``<type>:<non-empty>``."""
    if not isinstance(text, str):
        return False
    pos = text.find(':')
    return pos != -1 and java_trim(text[pos + 1:]) != ''


def name_tag(gn_der):
    """Return the identifier octet of a DER GeneralName."""
    return der.read_single(gn_der).tag


def valid_single(gn_der):
    """``GeneralNameInterface.validSingle`` (IP: no netmask)."""
    tlv = der.read_single(gn_der)
    if tlv.tag == TAG_IP_ADDRESS:
        return tlv.length in (4, 16)
    return True


def valid_subtree(gn_der):
    """``GeneralNameInterface.validSubtree`` (IP: with netmask)."""
    tlv = der.read_single(gn_der)
    if tlv.tag == TAG_IP_ADDRESS:
        return tlv.length in (8, 32)
    return True


def encode_general_names(gn_ders):
    """``GeneralNames``: SEQUENCE of already encoded names."""
    return der.encode_sequence(list(gn_ders))


def split_general_names(value):
    """Return the raw GeneralName TLVs of a GeneralNames SEQUENCE.

    :raises ASN1Error: for malformed input
    """
    return der.split_sequence(value)


def dns_name_value(gn_der):
    """Return the text of a dNSName GeneralName or None."""
    tlv = der.read_single(gn_der)
    if tlv.tag != TAG_DNS_NAME:
        return None
    return tlv.content(gn_der).decode('ascii')


# ---------------------------------------------------------------------------
# Context-bound substitution of general-name patterns (D-CA-7)
# ---------------------------------------------------------------------------

_CONTEXT_BY_TYPE = {
    'dnsname': pattern.CONTEXT_DNS,
    'rfc822name': pattern.CONTEXT_EMAIL,
    'uriname': pattern.CONTEXT_URI,
    'ipaddress': pattern.CONTEXT_IP,
    'directoryname': pattern.CONTEXT_DN,
    'oidname': pattern.CONTEXT_TEXT,
    'edipartyname': pattern.CONTEXT_TEXT,
}
_EMAIL_FINAL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~\-]+@[A-Za-z0-9](?:[A-Za-z0-9\-]*"
    r"[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)*$")
_URI_FINAL_RE = re.compile(r'^[A-Za-z][A-Za-z0-9+.\-]*:\S+$')


def _substitute_checked(text, values, context, forbidden=''):
    """Substitute *text*; values must not contain *forbidden* chars."""
    if forbidden:
        for scope, key in pattern.tokens(text):
            value = values.get(key.lower()) if scope == \
                pattern.SCOPE_REQUEST else None
            if isinstance(value, str) and \
                    any(c in forbidden for c in value):
                raise errors.PolicyRejected(
                    "Invalid request value for general name: %s"
                    % value[:128])
    return pattern.substitute(text, values, context)


def _substitute_other_name(text, values):
    """Substitute an ``OtherName`` pattern component by component.

    In ``(KerberosName)REALM|nameType|comp1,comp2`` a request value fills
    at most one principal component: ``,`` (the component separator of
    :func:`_other_name`) is forbidden in it like ``|``, so request data
    cannot add components (``host`` + ``,evil.test``); a profile that
    needs several components writes the ``,`` literally in the pattern.
    """
    if text.startswith('(KerberosName)'):
        pos0 = text.find(')')
        pos1 = text.find('|')
        pos2 = text.rfind('|')
        if pos1 == -1 or pos1 == pos2:
            return _substitute_checked(text, values, pattern.CONTEXT_TEXT,
                                       '|,')
        head = text[:pos0 + 1]
        realm = _substitute_checked(text[pos0 + 1:pos1], values,
                                    pattern.CONTEXT_TEXT, '|')
        name_type = _substitute_checked(text[pos1 + 1:pos2], values,
                                        pattern.CONTEXT_TEXT, '|,')
        components = _substitute_checked(text[pos2 + 1:], values,
                                         pattern.CONTEXT_TEXT, '|,')
        return '%s%s|%s|%s' % (head, realm, name_type, components)
    if text.startswith('(') and ')' in text and ',' in text:
        pos0 = text.find(')')
        pos1 = text.find(',')
        if pos1 > pos0:
            head = text[:pos0 + 1]
            oid = _substitute_checked(text[pos0 + 1:pos1], values,
                                      pattern.CONTEXT_TEXT, ',')
            context = pattern.CONTEXT_HEX if head == '(Any)' else \
                pattern.CONTEXT_TEXT
            content = _substitute_checked(text[pos1 + 1:], values, context)
            return '%s%s,%s' % (head, oid, content)
    return _substitute_checked(text, values, pattern.CONTEXT_TEXT, ',|')


def substitute_value(name_type, value_pattern, values):
    """Substitute ``$request.x$`` in a general-name value pattern.

    The context follows the (already substituted) *name_type*; for
    ``OtherName`` every structural component is substituted on its own
    and request values cannot contain the separators of their component.
    When at least one value was substituted, ``DNSName``, ``RFC822Name``
    and ``URIName`` results must be well formed.

    :raises PolicyRejected: for values that do not fit
    """
    kind = name_type.lower() if isinstance(name_type, str) else ''
    if name_type == 'OtherName':
        result = _substitute_other_name(value_pattern, values)
    else:
        context = _CONTEXT_BY_TYPE.get(kind, pattern.CONTEXT_TEXT)
        result = pattern.substitute(value_pattern, values, context)
    if pattern.substituted(value_pattern, values):
        final = java_trim(result)
        if kind == 'dnsname' and not is_valid_dns_name(final):
            raise errors.PolicyRejected("Invalid DNS name: %s"
                                        % final[:128])
        if kind == 'rfc822name' and not _EMAIL_FINAL_RE.match(final):
            raise errors.PolicyRejected("Invalid e-mail address: %s"
                                        % final[:128])
        if kind == 'uriname' and not _URI_FINAL_RE.match(final):
            raise errors.PolicyRejected("Invalid URI: %s" % final[:128])
    return result
