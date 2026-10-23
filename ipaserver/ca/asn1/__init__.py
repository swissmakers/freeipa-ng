#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""pyasn1 structures and strict DER helpers for Dogtag formats.

``doc/ng/ca-design.md`` section 16. Owner: W1-asn1.

:func:`der_decode` is the only entry point the CA uses to turn untrusted
DER into pyasn1 values. It rejects, before pyasn1 sees the data,
indefinite lengths, non-minimal length octets, multi-octet identifiers,
lengths running past the buffer and nesting deeper than
:data:`MAX_DEPTH`; after decoding it rejects trailing data and any
encoding that does not re-encode to the identical octets (BER forms,
unsorted ``SET OF``, non-canonical booleans, ...).

The small TLV helpers (:func:`read_tlv`, :func:`iter_elements`,
:func:`encode_tlv`) serve the structures that must keep an exact,
possibly non-DER element order, such as Dogtag's certs-only PKCS#7
(``asn1.pkcs7``). They are deliberately independent of
``ipaserver.ca.x509.der`` (same layer, design 4.2).
"""

import logging

from pyasn1 import error as pyasn1_error
from pyasn1.codec.der import decoder as der_decoder
from pyasn1.codec.der import encoder as der_encoder
from pyasn1.type import base as pyasn1_base
from pyasn1.type import namedtype, univ

from ipaserver.ca import errors

logger = logging.getLogger(__name__)

__all__ = [
    'MAX_DER_SIZE', 'MAX_DEPTH', 'TLV', 'AlgorithmIdentifier',
    'der_decode', 'der_encode', 'read_tlv', 'iter_elements', 'encode_tlv',
    'encode_length', 'ensure_bytes', 'check_size',
]

#: default upper bound of DER input accepted by :func:`der_decode`
MAX_DER_SIZE = 1048576
#: maximum nesting of constructed encodings
MAX_DEPTH = 64

TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQUENCE = 0x30
TAG_SET = 0x31

_CONSTRUCTED = 0x20
_HIGH_TAG = 0x1f
# exceptions pyasn1 is known to raise on hostile input besides PyAsn1Error
_DECODE_ERRORS = (pyasn1_error.PyAsn1Error, ValueError, TypeError,
                  IndexError, KeyError, AttributeError, OverflowError,
                  RecursionError)


class AlgorithmIdentifier(univ.Sequence):
    """RFC 5280 ``AlgorithmIdentifier`` with raw ``ANY`` parameters."""

    componentType = namedtype.NamedTypes(
        namedtype.NamedType('algorithm', univ.ObjectIdentifier()),
        namedtype.OptionalNamedType('parameters', univ.Any()),
    )


class TLV:
    """Position of one DER element inside a buffer.

    :ivar tag: identifier octet (single-octet tags only)
    :ivar offset: offset of the identifier octet
    :ivar header_length: identifier plus length octets
    :ivar length: number of content octets
    """

    __slots__ = ('tag', 'offset', 'header_length', 'length')

    def __init__(self, tag, offset, header_length, length):
        self.tag = tag
        self.offset = offset
        self.header_length = header_length
        self.length = length

    @property
    def constructed(self):
        """True for a constructed encoding."""
        return bool(self.tag & _CONSTRUCTED)

    @property
    def content_offset(self):
        """Offset of the first content octet."""
        return self.offset + self.header_length

    @property
    def end(self):
        """Offset just after the content."""
        return self.offset + self.header_length + self.length

    def content(self, data):
        """Return the content octets of this element in *data*."""
        return bytes(data[self.content_offset:self.end])

    def raw(self, data):
        """Return the complete encoding (identifier to end) in *data*."""
        return bytes(data[self.offset:self.end])

    def __repr__(self):
        return 'TLV(tag=0x%02x, offset=%d, header_length=%d, length=%d)' % (
            self.tag, self.offset, self.header_length, self.length)


def ensure_bytes(data, what='data'):
    """Return *data* as :class:`bytes`.

    :param data: bytes, bytearray or memoryview
    :raises CAValueError: for any other type
    """
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise errors.CAValueError(
        "%s must be bytes, not %s" % (what, type(data).__name__))


def check_size(data, max_size, what='DER input'):
    """Reject empty *data* or data longer than *max_size* octets.

    :raises CAValueError: if *max_size* is not a positive integer
    :raises ASN1Error: if *data* is empty or too large
    """
    if isinstance(max_size, bool) or not isinstance(max_size, int) or \
            max_size <= 0:
        raise errors.CAValueError("max_size must be a positive integer")
    if not data:
        raise errors.ASN1Error("empty %s" % what)
    if len(data) > max_size:
        raise errors.ASN1Error(
            "%s too large (%d > %d octets)" % (what, len(data), max_size))


def read_tlv(data, offset=0, limit=None):
    """Read the DER element starting at *offset*.

    Only definite, minimally encoded lengths and single-octet identifiers
    are accepted.

    :param data: bytes-like buffer
    :param offset: offset of the identifier octet
    :param limit: end of the enclosing region (default: end of *data*)
    :returns: :class:`TLV`
    :raises ASN1Error: on truncation, indefinite or non-minimal lengths,
        multi-octet identifiers or an element exceeding *limit*
    """
    if limit is None:
        limit = len(data)
    if not isinstance(offset, int) or not isinstance(limit, int) or \
            offset < 0 or limit > len(data) or offset > limit:
        raise errors.CAValueError("invalid DER offsets")
    if offset >= limit:
        raise errors.ASN1Error("truncated DER: missing identifier octet")
    tag = data[offset]
    if tag & _HIGH_TAG == _HIGH_TAG:
        raise errors.ASN1Error("multi-octet DER identifiers are not supported")
    pos = offset + 1
    if pos >= limit:
        raise errors.ASN1Error("truncated DER: missing length octet")
    first = data[pos]
    pos += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise errors.ASN1Error("indefinite length is not allowed in DER")
    else:
        count = first & 0x7f
        if count > 4:
            raise errors.ASN1Error("DER length field too long")
        if pos + count > limit:
            raise errors.ASN1Error("truncated DER: incomplete length")
        length_octets = data[pos:pos + count]
        if length_octets[0] == 0:
            raise errors.ASN1Error("non-minimal DER length encoding")
        length = int.from_bytes(length_octets, 'big')
        if length < 0x80:
            raise errors.ASN1Error("non-minimal DER length encoding")
        pos += count
    if length > limit - pos:
        raise errors.ASN1Error("truncated DER: content exceeds the buffer")
    return TLV(tag, offset, pos - offset, length)


def iter_elements(data, offset=0, end=None):
    """Yield the consecutive elements in ``data[offset:end]``.

    Typically used on the content of a SEQUENCE or SET. The region must
    be filled exactly by complete elements.

    :raises ASN1Error: on malformed or truncated elements
    """
    if end is None:
        end = len(data)
    pos = offset
    while pos < end:
        tlv = read_tlv(data, pos, end)
        yield tlv
        pos = tlv.end


def _check_structure(data, max_depth=MAX_DEPTH):
    """Validate the TLV framing of *data* recursively (iterative walk).

    :raises ASN1Error: on any framing violation, trailing data or nesting
        deeper than *max_depth*
    """
    top = read_tlv(data, 0)
    if top.end != len(data):
        raise errors.ASN1Error("trailing data after DER value")
    # stack of (position, end of the enclosing constructed element)
    stack = []
    if top.constructed:
        stack.append((top.content_offset, top.end))
    while stack:
        if len(stack) > max_depth:
            raise errors.ASN1Error("DER nesting too deep")
        pos, end = stack[-1]
        if pos >= end:
            stack.pop()
            continue
        tlv = read_tlv(data, pos, end)
        stack[-1] = (tlv.end, end)
        if tlv.constructed and tlv.length:
            stack.append((tlv.content_offset, tlv.end))


def der_decode(data, spec, max_size=MAX_DER_SIZE):
    """Decode DER strictly (no trailing data, canonical encoding).

    :param data: bytes-like DER
    :param spec: pyasn1 schema object (``asn1Spec``)
    :param max_size: maximum accepted input length in octets
    :returns: decoded pyasn1 value
    :raises ASN1Error: on oversize, malformed, trailing or non-DER input
    :raises CAValueError: on wrong argument types
    """
    data = ensure_bytes(data)
    if not isinstance(spec, pyasn1_base.Asn1Item):
        raise errors.CAValueError("spec must be a pyasn1 schema object")
    check_size(data, max_size)
    _check_structure(data)
    try:
        value, rest = der_decoder.decode(data, asn1Spec=spec)
    except _DECODE_ERRORS as e:
        logger.debug("DER decoding of %s failed: %s", type(spec).__name__,
                     type(e).__name__)
        raise errors.ASN1Error(
            "malformed DER for %s" % type(spec).__name__) from None
    if rest:
        raise errors.ASN1Error("trailing data after DER value")
    try:
        encoded = der_encoder.encode(value)
    except _DECODE_ERRORS as e:
        logger.debug("DER re-encoding of %s failed: %s",
                     type(spec).__name__, type(e).__name__)
        raise errors.ASN1Error(
            "incomplete DER for %s" % type(spec).__name__) from None
    if encoded != data:
        raise errors.ASN1Error(
            "non-canonical DER for %s" % type(spec).__name__)
    return value


def der_encode(value):
    """Encode a pyasn1 value as DER.

    :raises CAValueError: if *value* is not a pyasn1 value
    :raises ASN1Error: if the value is incomplete or inconsistent
    """
    if not isinstance(value, pyasn1_base.Asn1Item):
        raise errors.CAValueError("value must be a pyasn1 object")
    try:
        return der_encoder.encode(value)
    except _DECODE_ERRORS as e:
        logger.debug("DER encoding of %s failed: %s",
                     type(value).__name__, type(e).__name__)
        raise errors.ASN1Error(
            "cannot encode %s as DER" % type(value).__name__) from None


def encode_length(length):
    """Return the DER length octets of *length*."""
    if isinstance(length, bool) or not isinstance(length, int) or \
            length < 0:
        raise errors.CAValueError("invalid DER length")
    if length < 0x80:
        return bytes((length,))
    octets = length.to_bytes((length.bit_length() + 7) // 8, 'big')
    if len(octets) > 4:
        raise errors.CAValueError("DER length too large")
    return bytes((0x80 | len(octets),)) + octets


def encode_tlv(tag, content):
    """Return ``tag || length || content`` (single-octet *tag*)."""
    if isinstance(tag, bool) or not isinstance(tag, int) or \
            not 0 <= tag <= 0xff or tag & _HIGH_TAG == _HIGH_TAG:
        raise errors.CAValueError("invalid DER tag")
    content = ensure_bytes(content, 'content')
    return bytes((tag,)) + encode_length(len(content)) + content
