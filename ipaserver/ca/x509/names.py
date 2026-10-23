#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""X.500 names in the Dogtag/JSS string form and template encodings.

``doc/ng/ca-design.md`` 8.2 (``dn_string``) and 14.8. The behaviour of
JSS 5.9 ``X500Name.toString()`` (``LdapV3DNStrConverter``) and
``new X500Name(String)`` (``DirStrConverter`` and the per-attribute value
converters of ``X500NameAttrMap``) was measured on the oracle JVM; the
test vectors are in ``test_x509_names.py``:

* output: RDNs most specific first, ``,`` without blanks, ``+`` between
  AVAs in DER order, JSS keywords or the dotted OID, ``,+=<>#;"\\``
  escaped anywhere, leading and trailing blanks escaped, string types
  decoded (T61String as ISO-8859-1), other value types as ``#`` + upper
  case hex of the DER value;
* input: ``,`` and ``;`` separate RDNs, ``+`` AVAs; keywords are case
  insensitive, ``OID.`` prefixes and dotted OIDs are accepted; values are
  trimmed like Java ``String.trim()`` (also after unescaping), may be
  quoted at their start, may use ``\\`` escapes and ``\\XX`` UTF-8 hex
  pairs or be ``#`` + hex DER; AVAs keep the string order inside an RDN.
  ``C``, ``SERIALNUMBER`` and ``UNSTRUCTUREDADDRESS`` are PrintableString,
  ``DC``, ``E``, ``MAIL`` and ``UNSTRUCTUREDNAME`` IA5String, every other
  keyword UTF8String; attribute types without a keyword use
  PrintableString, else IA5String, else UTF8String (JSS falls back to a
  BMPString with a byte order mark, which ng does not reproduce).

Owner: W1-token.
"""

import logging
import re
import unicodedata

from cryptography import x509 as crypto_x509

from ipaserver.ca import errors
from ipaserver.ca.x509 import der

logger = logging.getLogger(__name__)

OID_CN = '2.5.4.3'
OID_SURNAME = '2.5.4.4'
OID_SERIAL_NUMBER = '2.5.4.5'
OID_C = '2.5.4.6'
OID_L = '2.5.4.7'
OID_ST = '2.5.4.8'
OID_STREET = '2.5.4.9'
OID_O = '2.5.4.10'
OID_OU = '2.5.4.11'
OID_TITLE = '2.5.4.12'
OID_GIVEN_NAME = '2.5.4.42'
OID_INITIALS = '2.5.4.43'
OID_GENERATION_QUALIFIER = '2.5.4.44'
OID_DN_QUALIFIER = '2.5.4.46'
OID_UID = '0.9.2342.19200300.100.1.1'
OID_MAIL = '0.9.2342.19200300.100.1.3'
OID_DC = '0.9.2342.19200300.100.1.25'
OID_EMAIL = '1.2.840.113549.1.9.1'
OID_UNSTRUCTURED_NAME = '1.2.840.113549.1.9.2'
OID_UNSTRUCTURED_ADDRESS = '1.2.840.113549.1.9.8'

#: OID -> JSS keyword (X500NameAttrMap default map)
KEYWORDS = {
    OID_CN: 'CN',
    OID_OU: 'OU',
    OID_O: 'O',
    OID_C: 'C',
    OID_L: 'L',
    OID_ST: 'ST',
    OID_STREET: 'STREET',
    OID_TITLE: 'TITLE',
    OID_UID: 'UID',
    OID_MAIL: 'MAIL',
    OID_EMAIL: 'E',
    OID_DC: 'DC',
    OID_SURNAME: 'SN',
    OID_GIVEN_NAME: 'GIVENNAME',
    OID_INITIALS: 'INITIALS',
    OID_GENERATION_QUALIFIER: 'GENERATIONQUALIFIER',
    OID_DN_QUALIFIER: 'DNQUALIFIER',
    OID_SERIAL_NUMBER: 'SERIALNUMBER',
    OID_UNSTRUCTURED_NAME: 'UNSTRUCTUREDNAME',
    OID_UNSTRUCTURED_ADDRESS: 'UNSTRUCTUREDADDRESS',
}
#: JSS keyword -> OID
KEYWORD_OIDS = {v: k for k, v in KEYWORDS.items()}

_PRINTABLE_OIDS = frozenset((OID_C, OID_SERIAL_NUMBER,
                             OID_UNSTRUCTURED_ADDRESS))
_IA5_OIDS = frozenset((OID_DC, OID_EMAIL, OID_MAIL, OID_UNSTRUCTURED_NAME))

#: characters JSS escapes with a backslash anywhere in a value
_OUTPUT_SPECIALS = frozenset(',+=<>#;"\\')
#: characters accepted after a backslash on input
_INPUT_ESCAPABLE = frozenset(',=+<>#;"\\ ')
#: RFC 4514 characters escaped by escape_rdn_value()
_RFC4514_SPECIALS = frozenset(',+=<>#;"\\')
_HEX = frozenset('0123456789abcdefABCDEF')
_PRINTABLE_RE = re.compile(r"^[A-Za-z0-9 '()+,\-./:=?]*$")
_DOTTED_RE = re.compile(r'^[0-9]+(\.[0-9]+)+$')
_DIRECTORY_STRING_TAGS = frozenset((
    der.TAG_UTF8_STRING, der.TAG_PRINTABLE_STRING, der.TAG_T61_STRING,
    der.TAG_IA5_STRING, der.TAG_BMP_STRING, der.TAG_UNIVERSAL_STRING,
    der.TAG_VISIBLE_STRING))
MAX_DN_STRING = 65536


class AVA:
    """One decoded AttributeTypeAndValue."""

    __slots__ = ('oid', 'tag', 'value', 'raw')

    def __init__(self, oid, tag, value, raw):
        self.oid = oid
        self.tag = tag
        #: decoded text for string types, else None
        self.value = value
        #: DER of the attribute value
        self.raw = raw

    def __repr__(self):
        return 'AVA(%s=%r)' % (KEYWORDS.get(self.oid, self.oid), self.value)


def _decode_string(tag, content):
    """Decode a string value like JSS ``DerValue.getAsString``."""
    if tag in (der.TAG_UTF8_STRING,):
        return content.decode('utf-8', 'replace')
    if tag in (der.TAG_PRINTABLE_STRING, der.TAG_IA5_STRING,
               der.TAG_VISIBLE_STRING):
        return content.decode('latin-1')
    if tag == der.TAG_T61_STRING:
        return content.decode('latin-1')
    if tag == der.TAG_BMP_STRING:
        if len(content) % 2:
            return None
        return content.decode('utf-16-be', 'replace')
    if tag == der.TAG_UNIVERSAL_STRING:
        if len(content) % 4:
            return None
        try:
            return content.decode('utf-32-be')
        except UnicodeDecodeError:
            return None
    return None


def parse_name(name):
    """Decode a Name into ``[[AVA, ...], ...]`` in DER order.

    :param name: DER bytes or cryptography ``x509.Name``
    :raises CAValueError: for malformed names
    """
    data = name_der(name)
    try:
        outer = der.read_single(data, der.TAG_SEQUENCE)
        rdns = []
        for rdn_tlv in der.iter_children(data, outer):
            if rdn_tlv.tag != der.TAG_SET:
                raise errors.ASN1Error("RDN is not a SET")
            avas = []
            for ava_tlv in der.iter_children(data, rdn_tlv):
                if ava_tlv.tag != der.TAG_SEQUENCE:
                    raise errors.ASN1Error("AVA is not a SEQUENCE")
                parts = list(der.iter_children(data, ava_tlv))
                if len(parts) != 2 or parts[0].tag != der.TAG_OID:
                    raise errors.ASN1Error("invalid AVA")
                oid = der.decode_oid(parts[0].content(data))
                value_tlv = parts[1]
                value = _decode_string(value_tlv.tag,
                                       value_tlv.content(data)) \
                    if value_tlv.tag in _DIRECTORY_STRING_TAGS else None
                avas.append(AVA(oid, value_tlv.tag, value,
                                value_tlv.raw(data)))
            if not avas:
                raise errors.ASN1Error("empty RDN")
            rdns.append(avas)
        return rdns
    except errors.ASN1Error as e:
        raise errors.CAValueError("invalid X.500 name: %s" % e)


def _jss_escape(text):
    length = len(text)
    lead = length - len(text.lstrip(' '))
    trail = (length - len(text.rstrip(' '))) if lead < length else 0
    out = []
    for i, char in enumerate(text):
        if char in _OUTPUT_SPECIALS or (
                char == ' ' and (i < lead or i >= length - trail)):
            out.append('\\')
        out.append(char)
    return ''.join(out)


def name_to_dogtag_string(name):
    """Return the JSS ``LdapV3DNStrConverter`` string of a Name.

    :param name: DER bytes or cryptography ``x509.Name``
    """
    rdns = parse_name(name)
    parts = []
    for avas in reversed(rdns):
        items = []
        for ava in avas:
            keyword = KEYWORDS.get(ava.oid, ava.oid)
            if ava.value is None:
                value = '#' + ava.raw.hex().upper()
            else:
                value = _jss_escape(ava.value)
            items.append('%s=%s' % (keyword, value))
        parts.append('+'.join(items))
    return ','.join(parts)


def _java_trim(text):
    """Java ``String.trim()``: strip characters <= U+0020."""
    start = 0
    end = len(text)
    while start < end and ord(text[start]) <= 0x20:
        start += 1
    while end > start and ord(text[end - 1]) <= 0x20:
        end -= 1
    return text[start:end]


def _keyword_oid(keyword):
    upper = keyword.upper()
    if upper.startswith('OID.'):
        candidate = keyword[4:]
        if not _DOTTED_RE.match(candidate):
            raise errors.CAValueError("Unknown AVA keyword '%s'."
                                      % keyword[:64])
        der.encode_oid(candidate)
        return candidate
    if _DOTTED_RE.match(keyword):
        try:
            der.encode_oid(keyword)
        except errors.ASN1Error:
            raise errors.CAValueError("invalid OID %s" % keyword[:64])
        return keyword
    oid = KEYWORD_OIDS.get(upper)
    if oid is None:
        raise errors.CAValueError("Unknown AVA keyword '%s'."
                                  % upper[:64])
    return oid


class _Parser:
    """Single pass parser reproducing JSS ``X500Name(String)``."""

    def __init__(self, text):
        self.text = text
        self.pos = 0

    def error(self, message):
        raise errors.CAValueError("Bad DN string %r: %s"
                                  % (self.text[:128], message))

    def at_end(self):
        return self.pos >= len(self.text)

    def skip_blanks(self):
        while not self.at_end() and ord(self.text[self.pos]) <= 0x20:
            self.pos += 1

    def keyword(self):
        start = self.pos
        while not self.at_end():
            char = self.text[self.pos]
            if char == '=':
                break
            if char in ',;+':
                self.error("Missing '='")
            self.pos += 1
        if self.at_end():
            self.error("Missing '='")
        keyword = self.text[start:self.pos].strip()
        self.pos += 1
        if not keyword:
            self.error("Missing attribute keyword")
        return keyword

    def escape(self, buf):
        """Consume a backslash escape into the byte buffer *buf*."""
        text = self.text
        if self.pos + 1 >= len(text):
            self.error("expecting escaped char")
        char = text[self.pos + 1]
        if char in _HEX:
            if self.pos + 2 >= len(text) or text[self.pos + 2] not in _HEX:
                self.error("invalid escaped hex pair")
            buf.append(int(text[self.pos + 1:self.pos + 3], 16))
            self.pos += 3
            return
        if char not in _INPUT_ESCAPABLE:
            self.error("invalid escaping")
        buf.extend(char.encode('utf-8'))
        self.pos += 2

    def decode(self, buf):
        try:
            return bytes(buf).decode('utf-8')
        except UnicodeDecodeError:
            self.error("Invalid hex pair in LDAP DN String.")
        return None

    def quoted(self):
        self.pos += 1
        buf = bytearray()
        while True:
            if self.at_end():
                self.error("Missing attrValue")
            char = self.text[self.pos]
            if char == '\\':
                self.escape(buf)
            elif char == '"':
                self.pos += 1
                break
            else:
                buf.extend(char.encode('utf-8'))
                self.pos += 1
        self.skip_blanks()
        if not self.at_end() and self.text[self.pos] not in ',;+':
            self.error("separator expected at end of ava")
        return _java_trim(self.decode(buf))

    def hex_value(self):
        start = self.pos + 1
        end = start
        while end < len(self.text) and self.text[end] not in ',;+':
            end += 1
        digits = self.text[start:end]
        if not digits or len(digits) % 2 or \
                any(c not in _HEX for c in digits):
            self.error("bad hex value")
        raw = bytes.fromhex(digits)
        try:
            der.read_single(raw)
        except errors.ASN1Error as e:
            self.error("bad hex value (%s)" % e)
        self.pos = end
        return raw

    def plain(self):
        buf = bytearray()
        start = self.pos
        while not self.at_end():
            char = self.text[self.pos]
            if char in ',;+':
                break
            if char == '\\':
                self.escape(buf)
            else:
                buf.extend(char.encode('utf-8'))
                self.pos += 1
        if not _java_trim(self.text[start:self.pos]):
            self.error("Missing attribute value")
        return _java_trim(self.decode(buf))

    def value(self):
        self.skip_blanks()
        if self.at_end():
            self.error("Missing attribute value")
        char = self.text[self.pos]
        if char == '"':
            return self.quoted(), None
        if char == '#':
            return None, self.hex_value()
        return self.plain(), None

    def parse(self):
        rdns = []
        avas = []
        if not _java_trim(self.text):
            return rdns
        while True:
            oid = _keyword_oid(self.keyword())
            text, raw = self.value()
            avas.append((oid, text, raw))
            if self.at_end():
                rdns.append(avas)
                return rdns
            sep = self.text[self.pos]
            self.pos += 1
            if sep in ',;':
                rdns.append(avas)
                avas = []
            if self.at_end():
                self.error("Missing '='")


def _encode_value(oid, text):
    if oid in _PRINTABLE_OIDS:
        if not _PRINTABLE_RE.match(text):
            raise errors.CAValueError("Invalid Printable String AVA Value "
                                      "for %s" % KEYWORDS.get(oid, oid))
        return der.encode_tlv(der.TAG_PRINTABLE_STRING,
                              text.encode('ascii'))
    if oid in _IA5_OIDS:
        if any(ord(c) > 0x7f for c in text):
            raise errors.CAValueError("Invalid IA5String AVA Value string "
                                      "for %s" % KEYWORDS.get(oid, oid))
        return der.encode_tlv(der.TAG_IA5_STRING, text.encode('ascii'))
    if oid in KEYWORDS:
        return der.encode_tlv(der.TAG_UTF8_STRING, text.encode('utf-8'))
    if _PRINTABLE_RE.match(text):
        return der.encode_tlv(der.TAG_PRINTABLE_STRING,
                              text.encode('ascii'))
    if all(ord(c) <= 0x7f for c in text):
        return der.encode_tlv(der.TAG_IA5_STRING, text.encode('ascii'))
    return der.encode_tlv(der.TAG_UTF8_STRING, text.encode('utf-8'))


def name_from_dogtag_string(text):
    """Parse a Dogtag DN string into DER (JSS DirStrConverter encodings).

    :raises CAValueError: for unparsable strings
    """
    if not isinstance(text, str):
        raise errors.CAValueError("DN string must be str")
    if len(text) > MAX_DN_STRING:
        raise errors.CAValueError("DN string too long")
    rdns = _Parser(text).parse()
    encoded = []
    for avas in reversed(rdns):
        items = []
        for oid, value, raw in avas:
            if raw is None:
                raw = _encode_value(oid, value)
            items.append(der.encode_sequence([der.encode_oid(oid), raw]))
        encoded.append(der.encode_set(items, sort=False))
    return der.encode_sequence(encoded)


def escape_rdn_value(value):
    """Escape an attribute value per RFC 4514.

    The result parses back with :func:`name_from_dogtag_string`. Control
    characters are written as ``\\XX`` UTF-8 hex pairs; note that, like
    JSS, the parser trims leading and trailing blanks and control
    characters of the unescaped value.
    """
    if not isinstance(value, str):
        raise errors.CAValueError("RDN value must be str")
    out = []
    last = len(value) - 1
    for i, char in enumerate(value):
        code = ord(char)
        if char in _RFC4514_SPECIALS:
            out.append('\\' + char)
        elif char == ' ' and (i == 0 or i == last):
            out.append('\\ ')
        elif code < 0x20 or code == 0x7f or 0x80 <= code <= 0x9f:
            out.append(''.join('\\%02X' % b for b in char.encode('utf-8')))
        else:
            out.append(char)
    return ''.join(out)


def _dummy_certificate(name_bytes):
    """Minimal certificate carrying *name_bytes* as issuer and subject.

    Used only to make python-cryptography parse a Name; the signature is
    not valid and the result never leaves this module.
    """
    algid = der.encode_sequence([der.encode_oid('1.2.840.113549.1.1.11'),
                                 der.encode_null()])
    spki = der.encode_sequence([
        der.encode_sequence([der.encode_oid('1.2.840.113549.1.1.1'),
                             der.encode_null()]),
        der.encode_bit_string(b'')])
    time = der.encode_tlv(der.TAG_UTC_TIME, b'260101000000Z')
    tbs = der.encode_sequence([
        der.encode_explicit(0, der.encode_integer(2)),
        der.encode_integer(1), algid, name_bytes,
        der.encode_sequence([time, time]), name_bytes, spki])
    return der.encode_sequence([tbs, algid, der.encode_bit_string(b'\x00')])


def to_cryptography_name(name):
    """Return a cryptography ``x509.Name`` for DER bytes (or a Name).

    :raises CAValueError: when cryptography cannot parse the name
    """
    if isinstance(name, crypto_x509.Name):
        return name
    data = name_der(name)
    try:
        cert = crypto_x509.load_der_x509_certificate(
            _dummy_certificate(data))
        return cert.subject
    except (ValueError, KeyError, TypeError) as e:
        # cryptography 43 raises KeyError for non-string attribute values
        raise errors.CAValueError("unsupported X.500 name: %r" % (e,))


def common_names(name):
    """Return the CN values in DER order (last is most specific)."""
    result = []
    for avas in parse_name(name):
        for ava in avas:
            if ava.oid != OID_CN:
                continue
            if ava.value is None:
                raise errors.CAValueError("CN value is not a string")
            result.append(ava.value)
    return result


def name_der(name):
    """Return DER bytes of a cryptography Name (DER passes through).

    :raises CAValueError: for anything that is not a DER Name
    """
    if isinstance(name, crypto_x509.Name):
        return name.public_bytes()
    if isinstance(name, (bytes, bytearray, memoryview)):
        data = bytes(name)
        try:
            der.read_single(data, der.TAG_SEQUENCE)
        except errors.ASN1Error as e:
            raise errors.CAValueError("invalid DER name: %s" % e)
        return data
    raise errors.CAValueError("expected a Name, got %s"
                              % type(name).__name__)


def _normalize(text):
    """RFC 4518 style caseIgnoreMatch preparation (simplified)."""
    text = unicodedata.normalize('NFKC', text).casefold()
    return ' '.join(text.split())


def _ava_key(ava):
    if ava.value is not None:
        return (ava.oid, 's', _normalize(ava.value))
    return (ava.oid, 'r', ava.raw)


def names_equal(a, b):
    """RFC 5280 section 7.1 name comparison.

    String values compare case-insensitively after Unicode NFKC
    normalisation and blank compression (independent of the string
    type); other values compare as exact DER. Multi-valued RDNs compare
    as sets.
    """
    try:
        left = parse_name(a)
        right = parse_name(b)
    except errors.CAValueError:
        return False
    if len(left) != len(right):
        return False
    for rdn_a, rdn_b in zip(left, right):
        keys_a = sorted(_ava_key(ava) for ava in rdn_a)
        keys_b = sorted(_ava_key(ava) for ava in rdn_b)
        if keys_a != keys_b:
            return False
    return True
