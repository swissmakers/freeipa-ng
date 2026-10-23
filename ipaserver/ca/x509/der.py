#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Minimal DER TLV reader/writer used to splice TBS structures.

Only definite lengths and single-octet identifiers are supported; lengths
above 16 MiB are rejected (``doc/ng/ca-design.md`` 14.6). The reader is
strict: non-minimal length encodings, indefinite lengths and truncated
input raise :class:`~ipaserver.ca.errors.ASN1Error`. Owner: W1-token.
"""

import datetime
import logging
import re

from ipaserver.ca import errors

logger = logging.getLogger(__name__)

TAG_BOOLEAN = 0x01
TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_ENUMERATED = 0x0a
TAG_UTF8_STRING = 0x0c
TAG_NUMERIC_STRING = 0x12
TAG_PRINTABLE_STRING = 0x13
TAG_T61_STRING = 0x14
TAG_IA5_STRING = 0x16
TAG_UTC_TIME = 0x17
TAG_GENERALIZED_TIME = 0x18
TAG_VISIBLE_STRING = 0x1a
TAG_UNIVERSAL_STRING = 0x1c
TAG_BMP_STRING = 0x1e
TAG_SEQUENCE = 0x30
TAG_SET = 0x31
MAX_LENGTH = 1 << 24

#: constructed bit of the identifier octet
CONSTRUCTED = 0x20
#: class bits of a context-specific tag
CONTEXT = 0x80

_DOTTED_RE = re.compile(r'^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))+$')
_UTC = datetime.timezone.utc


class TLV:
    """Position of one TLV inside a buffer."""

    __slots__ = ('tag', 'header_length', 'length', 'offset')

    def __init__(self, tag, header_length, length, offset):
        self.tag = tag
        self.header_length = header_length
        self.length = length
        self.offset = offset

    @property
    def end(self):
        """Offset just after the value."""
        return self.offset + self.header_length + self.length

    @property
    def value_offset(self):
        """Offset of the first content octet."""
        return self.offset + self.header_length

    @property
    def constructed(self):
        """True for a constructed encoding."""
        return bool(self.tag & CONSTRUCTED)

    def raw(self, data):
        """Return the complete TLV bytes from *data*."""
        return bytes(data[self.offset:self.end])

    def content(self, data):
        """Return the content octets from *data*."""
        return bytes(data[self.value_offset:self.end])

    def __repr__(self):
        return 'TLV(tag=0x%02x, offset=%d, length=%d)' % (
            self.tag, self.offset, self.length)


def _as_bytes(data):
    if isinstance(data, (bytes, bytearray, memoryview)):
        return data
    raise errors.ASN1Error("DER input must be bytes, not %s"
                           % type(data).__name__)


def read_tlv(data, offset=0):
    """Read the TLV at *offset*.

    :raises ASN1Error: on truncation, indefinite or oversized lengths,
        multi-octet identifiers and non-minimal length encodings
    """
    data = _as_bytes(data)
    if isinstance(offset, bool) or not isinstance(offset, int) or \
            offset < 0:
        raise errors.ASN1Error("invalid DER offset %r" % (offset,))
    size = len(data)
    if offset + 2 > size:
        raise errors.ASN1Error("truncated DER element at offset %d"
                               % offset)
    tag = data[offset]
    if tag & 0x1f == 0x1f:
        raise errors.ASN1Error("multi-octet DER tags are not supported")
    first = data[offset + 1]
    if first < 0x80:
        length = first
        header = 2
    elif first == 0x80:
        raise errors.ASN1Error("indefinite length is not allowed in DER")
    else:
        count = first & 0x7f
        if count > 3:
            raise errors.ASN1Error("DER length too large")
        if offset + 2 + count > size:
            raise errors.ASN1Error("truncated DER length at offset %d"
                                   % offset)
        octets = data[offset + 2:offset + 2 + count]
        if octets[0] == 0:
            raise errors.ASN1Error("non-minimal DER length encoding")
        length = int.from_bytes(octets, 'big')
        if length < 0x80:
            raise errors.ASN1Error("non-minimal DER length encoding")
        header = 2 + count
    if length > MAX_LENGTH:
        raise errors.ASN1Error("DER element longer than %d octets"
                               % MAX_LENGTH)
    if offset + header + length > size:
        raise errors.ASN1Error("truncated DER element at offset %d"
                               % offset)
    return TLV(tag, header, length, offset)


def read_single(data, tag=None):
    """Read exactly one TLV that spans the whole of *data*.

    :param tag: expected identifier octet or None
    :raises ASN1Error: for trailing data or an unexpected tag
    """
    data = _as_bytes(data)
    tlv = read_tlv(data, 0)
    if tlv.end != len(data):
        raise errors.ASN1Error("trailing data after DER element")
    if tag is not None and tlv.tag != tag:
        raise errors.ASN1Error("expected DER tag 0x%02x, got 0x%02x"
                               % (tag, tlv.tag))
    return tlv


def iter_children(data, tlv):
    """Yield the child TLVs of the constructed element *tlv*."""
    if not tlv.constructed:
        raise errors.ASN1Error("DER element 0x%02x is not constructed"
                               % tlv.tag)
    pos = tlv.value_offset
    end = tlv.end
    while pos < end:
        child = read_tlv(data, pos)
        if child.end > end:
            raise errors.ASN1Error("DER child exceeds its parent")
        yield child
        pos = child.end


def children(data, tlv=None):
    """Return the child TLVs of *tlv* (default: the single element)."""
    data = _as_bytes(data)
    if tlv is None:
        tlv = read_single(data)
    return list(iter_children(data, tlv))


def split_sequence(der):
    """Return the raw DER of every element of a SEQUENCE.

    :raises ASN1Error: if *der* is not exactly one SEQUENCE
    """
    der = _as_bytes(der)
    tlv = read_single(der, TAG_SEQUENCE)
    return [bytes(child.raw(der)) for child in iter_children(der, tlv)]


def encode_length(length):
    """DER length octets."""
    if isinstance(length, bool) or not isinstance(length, int) or \
            length < 0:
        raise errors.ASN1Error("invalid DER length %r" % (length,))
    if length > MAX_LENGTH:
        raise errors.ASN1Error("DER element longer than %d octets"
                               % MAX_LENGTH)
    if length < 0x80:
        return bytes((length,))
    octets = length.to_bytes((length.bit_length() + 7) // 8, 'big')
    return bytes((0x80 | len(octets),)) + octets


def encode_tlv(tag, content):
    """Return ``tag || length || content``."""
    if isinstance(tag, bool) or not isinstance(tag, int) or \
            not 0 <= tag <= 0xff or tag & 0x1f == 0x1f:
        raise errors.ASN1Error("invalid single-octet DER tag %r" % (tag,))
    content = bytes(_as_bytes(content))
    return bytes((tag,)) + encode_length(len(content)) + content


def encode_sequence(elements):
    """SEQUENCE of already encoded elements."""
    return encode_tlv(TAG_SEQUENCE, b''.join(
        bytes(_as_bytes(e)) for e in elements))


def encode_set(elements, sort=True):
    """SET (OF) of already encoded elements, sorted as DER requires."""
    items = [bytes(_as_bytes(e)) for e in elements]
    if sort:
        items.sort()
    return encode_tlv(TAG_SET, b''.join(items))


def encode_integer(value):
    """DER INTEGER (two's complement, minimal).

    A positive value with the top bit set gets a leading ``0x00`` octet
    (an RSNv3 serial has 17 content octets).
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise errors.ASN1Error("INTEGER value must be int, not %s"
                               % type(value).__name__)
    if value >= 0:
        length = value.bit_length() // 8 + 1
    else:
        length = (-value - 1).bit_length() // 8 + 1
    return encode_tlv(TAG_INTEGER, value.to_bytes(length, 'big',
                                                  signed=True))


def decode_integer(content):
    """Decode INTEGER content octets (strict minimal encoding)."""
    content = bytes(_as_bytes(content))
    if not content:
        raise errors.ASN1Error("empty INTEGER")
    if len(content) > 1 and (
            (content[0] == 0 and content[1] < 0x80) or
            (content[0] == 0xff and content[1] >= 0x80)):
        raise errors.ASN1Error("non-minimal INTEGER encoding")
    return int.from_bytes(content, 'big', signed=True)


def encode_enumerated(value):
    """DER ENUMERATED."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise errors.ASN1Error("invalid ENUMERATED value %r" % (value,))
    return encode_tlv(TAG_ENUMERATED,
                      value.to_bytes(value.bit_length() // 8 + 1, 'big'))


def encode_boolean(value):
    """DER BOOLEAN (``0xff`` for TRUE)."""
    if not isinstance(value, bool):
        raise errors.ASN1Error("BOOLEAN value must be bool")
    return encode_tlv(TAG_BOOLEAN, b'\xff' if value else b'\x00')


def encode_bit_string(data, unused_bits=0):
    """DER BIT STRING."""
    data = bytes(_as_bytes(data))
    if isinstance(unused_bits, bool) or not isinstance(unused_bits, int) \
            or not 0 <= unused_bits <= 7:
        raise errors.ASN1Error("invalid unused bit count %r"
                               % (unused_bits,))
    if unused_bits and not data:
        raise errors.ASN1Error("empty BIT STRING with unused bits")
    if unused_bits and data[-1] & ((1 << unused_bits) - 1):
        raise errors.ASN1Error("unused BIT STRING bits must be zero")
    return encode_tlv(TAG_BIT_STRING, bytes((unused_bits,)) + data)


def decode_bit_string(content):
    """Return ``(data, unused_bits)`` from BIT STRING content octets."""
    content = bytes(_as_bytes(content))
    if not content:
        raise errors.ASN1Error("empty BIT STRING")
    unused = content[0]
    if unused > 7 or (unused and len(content) == 1):
        raise errors.ASN1Error("invalid BIT STRING")
    return content[1:], unused


def encode_octet_string(data):
    """DER OCTET STRING."""
    return encode_tlv(TAG_OCTET_STRING, data)


def encode_oid(dotted):
    """DER OBJECT IDENTIFIER from a dotted string."""
    if not isinstance(dotted, str) or not _DOTTED_RE.match(dotted):
        raise errors.ASN1Error("invalid OID %r" % (dotted,))
    arcs = [int(a) for a in dotted.split('.')]
    if arcs[0] > 2 or (arcs[0] < 2 and arcs[1] >= 40):
        raise errors.ASN1Error("invalid OID %r" % (dotted,))
    out = bytearray()
    for arc in [arcs[0] * 40 + arcs[1]] + arcs[2:]:
        chunk = [arc & 0x7f]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7f))
            arc >>= 7
        out.extend(reversed(chunk))
    return encode_tlv(TAG_OID, bytes(out))


def decode_oid(content):
    """Return the dotted string of OBJECT IDENTIFIER content octets."""
    content = bytes(_as_bytes(content))
    if not content or content[-1] & 0x80:
        raise errors.ASN1Error("invalid OID encoding")
    arcs = []
    value = 0
    start = True
    for octet in content:
        if start and octet == 0x80:
            raise errors.ASN1Error("non-minimal OID arc")
        value = (value << 7) | (octet & 0x7f)
        start = False
        if not octet & 0x80:
            arcs.append(value)
            value = 0
            start = True
    first = arcs[0]
    if first < 40:
        head = [0, first]
    elif first < 80:
        head = [1, first - 40]
    else:
        head = [2, first - 80]
    return '.'.join(str(a) for a in head + arcs[1:])


def read_oid(der):
    """Return the dotted string of a complete OID TLV."""
    der = _as_bytes(der)
    tlv = read_single(der, TAG_OID)
    return decode_oid(tlv.content(der))


def encode_null():
    """DER NULL."""
    return b'\x05\x00'


def encode_explicit(tag_number, content):
    """Context-specific constructed ``[tag_number]`` wrapper."""
    if isinstance(tag_number, bool) or not isinstance(tag_number, int) or \
            not 0 <= tag_number <= 30:
        raise errors.ASN1Error("invalid context tag number %r"
                               % (tag_number,))
    return encode_tlv(CONTEXT | CONSTRUCTED | tag_number, content)


def encode_implicit(tag_number, content, constructed=False):
    """Context-specific ``[tag_number] IMPLICIT`` with *content* octets."""
    if isinstance(tag_number, bool) or not isinstance(tag_number, int) or \
            not 0 <= tag_number <= 30:
        raise errors.ASN1Error("invalid context tag number %r"
                               % (tag_number,))
    tag = CONTEXT | tag_number
    if constructed:
        tag |= CONSTRUCTED
    return encode_tlv(tag, content)


def _check_time(value):
    if not isinstance(value, datetime.datetime):
        raise errors.CAValueError("expected datetime, got %s"
                                  % type(value).__name__)
    if value.tzinfo is None or value.utcoffset() is None:
        raise errors.CAValueError("naive datetime is not allowed: %r"
                                  % (value,))
    return value.astimezone(_UTC).replace(microsecond=0)


def encode_generalized_time(value):
    """DER GeneralizedTime ``YYYYMMDDHHMMSSZ`` (seconds precision)."""
    value = _check_time(value)
    return encode_tlv(TAG_GENERALIZED_TIME,
                      ('%04d%s' % (value.year, value.strftime(
                          '%m%d%H%M%SZ'))).encode('ascii'))


def encode_utc_time(value):
    """DER UTCTime ``YYMMDDHHMMSSZ`` (1950 <= year < 2050)."""
    value = _check_time(value)
    if not 1950 <= value.year < 2050:
        raise errors.CAValueError("UTCTime cannot encode year %d"
                                  % value.year)
    return encode_tlv(TAG_UTC_TIME,
                      value.strftime('%y%m%d%H%M%SZ').encode('ascii'))


def encode_time(value):
    """RFC 5280 Time: UTCTime before 2050, GeneralizedTime afterwards."""
    value = _check_time(value)
    if 1950 <= value.year < 2050:
        return encode_utc_time(value)
    return encode_generalized_time(value)


def decode_time(der):
    """Decode a complete UTCTime or GeneralizedTime TLV (aware UTC)."""
    der = _as_bytes(der)
    tlv = read_single(der)
    text = tlv.content(der).decode('ascii', 'replace')
    try:
        if tlv.tag == TAG_UTC_TIME:
            if not re.match(r'^\d{12}Z$', text):
                raise ValueError(text)
            year = int(text[:2])
            year += 1900 if year >= 50 else 2000
            value = datetime.datetime.strptime(
                '%04d%s' % (year, text[2:12]), '%Y%m%d%H%M%S')
        elif tlv.tag == TAG_GENERALIZED_TIME:
            if not re.match(r'^\d{14}Z$', text):
                raise ValueError(text)
            value = datetime.datetime.strptime(text[:14], '%Y%m%d%H%M%S')
        else:
            raise errors.ASN1Error("DER element 0x%02x is not a time"
                                   % tlv.tag)
    except ValueError:
        raise errors.ASN1Error("invalid DER time value")
    return value.replace(tzinfo=_UTC)


def replace_element(sequence_der, index, element_der):
    """Return *sequence_der* with element *index* replaced.

    The outer tag of *sequence_der* is kept (SEQUENCE, SET or a
    context-specific constructed tag).
    """
    sequence_der = _as_bytes(sequence_der)
    outer = read_single(sequence_der)
    items = [child.raw(sequence_der)
             for child in iter_children(sequence_der, outer)]
    if isinstance(index, bool) or not isinstance(index, int) or \
            not -len(items) <= index < len(items):
        raise errors.ASN1Error("element index %r out of range" % (index,))
    read_single(element_der)
    items[index] = bytes(element_der)
    return encode_tlv(outer.tag, b''.join(items))
