#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Dogtag 11.9 LDAP value encodings (pure functions, no I/O).

Every value ng writes into ``o=ipaca`` goes through this module so that
Dogtag peers can read it (``doc/ng/ca-design.md`` sections 8.2-8.4, 13.1).
Reproduced Dogtag code (``S/`` = ``_reference/pki-11.9/base/server/src/
main/java/com/netscape/cmscore``):

* ``S/dbs/BigIntegerMapper.java:115-132``
* ``S/dbs/DBSUtil.java:30-55``
* ``S/dbs/DateMapper.java:48-140``
* ``S/dbs/RevocationInfoMapper.java:68-180``
* ``S/dbs/MetaInfoMapper.java:76-128``
* ``S/request/ExtAttrDynMapper.java:88-330``
* ``S/usrgrp/UGSubsystem.java:233,848``
* ``S/dbs/X509CertImplMapper.java:79-292``
* ``base/acme/src/main/java/org/dogtagpki/acme/database/LDAPDatabase.java``
  line 122

Owner: W1-storage. All functions are thread-safe.
"""

import base64
import binascii
import datetime
import logging
import re

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.x509 import names

logger = logging.getLogger(__name__)

UTC = datetime.timezone.utc

#: Largest number of digits the 2-digit length prefix can describe
_MAX_PREFIXED_DIGITS = 99
_JAVA_LONG_MIN = -(1 << 63)
_JAVA_LONG_MAX = (1 << 63) - 1
#: Upper bound of certificate DER accepted by the record builders
_MAX_CERT_DER = 1024 * 1024
#: Upper bound of LDAP values decoded by the text helpers
_MAX_TEXT = 16 * 1024 * 1024
#: Java MIME base64 line length (``Utils.base64encode(data, true)``)
_MIME_LINE = 76

_BIGINT_DB_RE = re.compile(r'([0-9]{2})([0-9]+)', re.ASCII)
_LONG_DB_RE = re.compile(r'([0-9]{2})(-?[0-9]+)', re.ASCII)
_DATE_DB_RE = re.compile(
    r'([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})Z',
    re.ASCII)
_ACME_TIME_RE = re.compile(
    r'([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})'
    r'(?:[.,]([0-9]{1,9}))?(Z|[+-][0-9]{4})', re.ASCII)
_HEX4_RE = re.compile(r'[0-9a-fA-F]{4}', re.ASCII)
_B64_RE = re.compile(r'[A-Za-z0-9+/]*={0,2}', re.ASCII)
_WHITESPACE = re.compile(r'\s+')

_REASON_EXT = 'CRLReasonExtension='
_INVALIDITY_EXT = 'InvalidityDateExtension='
_VALID_REASONS = frozenset(constants.REVOCATION_REASONS)

#: Netscape certificate type bit names in the Dogtag ``extension`` value
#: order (``X509CertImplMapper.getCertTypeExtensionInfo``); the number is
#: the BIT STRING bit position (``NSCertTypeExtension``)
_NS_CERT_TYPE_BITS = (
    ('SSLServer', 1),
    ('SSLClient', 0),
    ('Email', 2),
    ('SSLCA', 5),
    ('EmailCA', 6),
    ('objectSigning', 3),
)

__all__ = [
    'bigint_to_db', 'bigint_from_db', 'long_to_db', 'long_from_db',
    'date_to_db', 'date_from_db', 'acme_time_to_db', 'acme_time_from_db',
    'bool_to_db', 'bool_from_db', 'RevocationInfo', 'revinfo_to_db',
    'revinfo_from_db', 'metainfo_to_db', 'metainfo_from_db',
    'extdata_key_encode', 'extdata_key_decode', 'extdata_bytes_encode',
    'extdata_bytes_decode', 'request_extensions_to_db',
    'request_extensions_from_db', 'cms_user_description', 'dn_string',
    'cert_record_extension_values', 'cert_record_attributes',
    'generalized_time_from_db', 'cert_validity', 'cert_name_ders',
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _require_int(value, what):
    if isinstance(value, bool) or not isinstance(value, int):
        raise errors.CAValueError("%s must be an integer, got %s"
                                  % (what, type(value).__name__))


def _db_text(text, what):
    """Return an LDAP value as str (bytes are decoded as UTF-8)."""
    if isinstance(text, (bytes, bytearray)):
        if len(text) > _MAX_TEXT:
            raise errors.CodecError("%s value too long" % what)
        try:
            return bytes(text).decode('utf-8')
        except UnicodeDecodeError:
            raise errors.CodecError("%s value is not valid UTF-8" % what)
    if not isinstance(text, str):
        raise errors.CodecError("%s value must be str or bytes, got %s"
                                % (what, type(text).__name__))
    return text


def _require_aware(value, what):
    if not isinstance(value, datetime.datetime):
        raise errors.CAValueError("%s must be a datetime, got %s"
                                  % (what, type(value).__name__))
    if value.tzinfo is None or value.utcoffset() is None:
        raise errors.CAValueError("%s must be timezone-aware" % what)


def _require_tz(tz):
    if not isinstance(tz, datetime.tzinfo):
        raise errors.CAValueError("tz must be a tzinfo, got %s"
                                  % type(tz).__name__)


def _prefixed(digits):
    if len(digits) > _MAX_PREFIXED_DIGITS:
        raise errors.CAValueError(
            "number has more than %d digits" % _MAX_PREFIXED_DIGITS)
    return '%02d%s' % (len(digits), digits)


# ---------------------------------------------------------------------------
# Numbers (BigIntegerMapper, DBSUtil)
# ---------------------------------------------------------------------------

def bigint_to_db(value):
    """Encode a non-negative int as Dogtag length-prefixed decimal.

    ``1`` -> ``'011'``, ``31`` -> ``'0231'``.

    :raises CAValueError: for negative or non-int values or > 99 digits
    """
    _require_int(value, 'value')
    if value < 0:
        raise errors.CAValueError("negative value cannot be encoded")
    return _prefixed(str(value))


def bigint_from_db(text):
    """Decode a length-prefixed decimal (``BigIntegerFromDB``).

    :raises CodecError: when the prefix does not match the digit count
    """
    text = _db_text(text, 'number').strip()
    match = _BIGINT_DB_RE.fullmatch(text)
    if match is None:
        raise errors.CodecError("malformed length-prefixed number %r"
                                % text[:64])
    if int(match.group(1)) != len(match.group(2)):
        raise errors.CodecError("length prefix of %r does not match"
                                % text[:64])
    return int(match.group(2))


def long_to_db(value):
    """Encode a Java long with the length prefix (``-1`` -> ``'02-1'``)."""
    _require_int(value, 'value')
    if not _JAVA_LONG_MIN <= value <= _JAVA_LONG_MAX:
        raise errors.CAValueError("value outside the Java long range")
    return _prefixed(str(value))


def long_from_db(text):
    """Decode :func:`long_to_db` output.

    :raises CodecError: on malformed input
    """
    text = _db_text(text, 'number').strip()
    match = _LONG_DB_RE.fullmatch(text)
    if match is None:
        raise errors.CodecError("malformed length-prefixed long %r"
                                % text[:64])
    if int(match.group(1)) != len(match.group(2)):
        raise errors.CodecError("length prefix of %r does not match"
                                % text[:64])
    value = int(match.group(2))
    if not _JAVA_LONG_MIN <= value <= _JAVA_LONG_MAX:
        raise errors.CodecError("value outside the Java long range")
    return value


# ---------------------------------------------------------------------------
# Dates (DateMapper; ACME LDAPDatabase)
# ---------------------------------------------------------------------------

def _format_wall(dt):
    return '%04d%02d%02d%02d%02d%02d' % (
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second)


def date_to_db(value, tz):
    """Encode an aware datetime as ``yyyyMMddHHmmss'Z'`` wall time in *tz*.

    The literal ``Z`` does not mean UTC (Dogtag DateMapper quirk).
    """
    _require_aware(value, 'value')
    _require_tz(tz)
    return _format_wall(value.astimezone(tz)) + 'Z'


def _lenient_wall_time(year, month, day, hour, minute, second):
    """Fields of a lenient ``GregorianCalendar``: overflow rolls over."""
    month0 = month - 1
    year += month0 // 12
    month0 %= 12
    if not datetime.MINYEAR <= year <= datetime.MAXYEAR:
        raise OverflowError("year out of range")
    base = datetime.datetime(year, month0 + 1, 1)
    return base + datetime.timedelta(days=day - 1, hours=hour,
                                     minutes=minute, seconds=second)


def _wall_to_utc(wall, tz):
    """Resolve a naive wall time in *tz* like Java (design 4.4, R-T2).

    A wall time that exists twice or not at all is resolved with the
    smaller of the two candidate UTC offsets (the later instant).
    """
    off0 = wall.replace(tzinfo=tz, fold=0).utcoffset()
    off1 = wall.replace(tzinfo=tz, fold=1).utcoffset()
    if off0 is None or off1 is None:
        raise errors.CAValueError("time zone without UTC offset")
    offset = min(off0, off1)
    return (wall - offset).replace(tzinfo=UTC)


def date_from_db(text, tz):
    """Decode a DateMapper value as wall time in *tz*.

    Ambiguous (DST end) and non-existent (DST start) wall times are
    resolved like Java's lenient ``GregorianCalendar``: the smaller of the
    two candidate UTC offsets wins, i.e. the later instant (design 4.4,
    R-T2; vectors verified on the oracle JVM).

    :returns: aware UTC datetime, or None for unparsable values (Dogtag
        returns null)
    """
    _require_tz(tz)
    if text is None:
        return None
    try:
        text = _db_text(text, 'date')
    except errors.CodecError:
        return None
    match = _DATE_DB_RE.fullmatch(text.strip())
    if match is None:
        return None
    try:
        wall = _lenient_wall_time(*(int(g) for g in match.groups()))
        return _wall_to_utc(wall, tz)
    except (OverflowError, ValueError):
        return None


def acme_time_to_db(value):
    """Encode an aware datetime as ACME LDAP time ``yyyyMMddHHmmss+0000``."""
    _require_aware(value, 'value')
    return _format_wall(value.astimezone(UTC)) + '+0000'


def acme_time_from_db(text):
    """Decode ACME LDAP time (``+0000`` or ``Z`` suffix) to aware UTC.

    :raises CodecError: on malformed input
    """
    text = _db_text(text, 'ACME time').strip()
    match = _ACME_TIME_RE.fullmatch(text)
    if match is None:
        raise errors.CodecError("malformed ACME time %r" % text[:64])
    fields = [int(g) for g in match.groups()[:6]]
    fraction = match.group(7) or ''
    microsecond = int((fraction + '000000')[:6]) if fraction else 0
    zone = match.group(8)
    try:
        value = datetime.datetime(*fields, microsecond=microsecond)
    except ValueError:
        raise errors.CodecError("invalid ACME time %r" % text[:64])
    if zone == 'Z':
        offset = datetime.timedelta(0)
    else:
        hours, minutes = int(zone[1:3]), int(zone[3:5])
        if hours > 23 or minutes > 59:
            raise errors.CodecError("invalid ACME time zone %r" % zone)
        offset = datetime.timedelta(hours=hours, minutes=minutes)
        if zone[0] == '-':
            offset = -offset
    try:
        return (value - offset).replace(tzinfo=UTC)
    except OverflowError:
        raise errors.CodecError("ACME time out of range %r" % text[:64])


def generalized_time_from_db(text):
    """Decode a 389-ds operational GeneralizedTime (real UTC).

    Used for ``createTimestamp``/``modifyTimestamp`` (``YYYYmmddHHMMSSZ``,
    optional fraction or numeric offset).

    :raises CodecError: on malformed input
    """
    return acme_time_from_db(text)


# ---------------------------------------------------------------------------
# Booleans
# ---------------------------------------------------------------------------

def bool_to_db(value):
    """Encode a bool as ``TRUE``/``FALSE``."""
    if not isinstance(value, bool):
        raise errors.CAValueError("value must be a bool, got %s"
                                  % type(value).__name__)
    return 'TRUE' if value else 'FALSE'


def bool_from_db(text):
    """Decode ``TRUE``/``FALSE`` case-insensitively.

    :raises CodecError: for other values
    """
    value = _db_text(text, 'boolean').strip().lower()
    if value == 'true':
        return True
    if value == 'false':
        return False
    raise errors.CodecError("invalid boolean %r" % value[:32])


# ---------------------------------------------------------------------------
# Revocation information (RevocationInfoMapper)
# ---------------------------------------------------------------------------

class RevocationInfo:
    """Decoded ``revInfo`` value.

    :param revocation_date: aware UTC datetime
    :param reason: RFC 5280 reason code or None
    :param invalidity_date: aware UTC datetime or None
    """

    __slots__ = ('revocation_date', 'reason', 'invalidity_date')

    def __init__(self, revocation_date, reason=None, invalidity_date=None):
        self.revocation_date = revocation_date
        self.reason = reason
        self.invalidity_date = invalidity_date

    def __eq__(self, other):
        if not isinstance(other, RevocationInfo):
            return NotImplemented
        return (self.revocation_date, self.reason, self.invalidity_date) == \
            (other.revocation_date, other.reason, other.invalidity_date)

    def __hash__(self):
        return hash((self.revocation_date, self.reason,
                     self.invalidity_date))

    def __repr__(self):
        return 'RevocationInfo(%r, reason=%r, invalidity_date=%r)' % (
            self.revocation_date, self.reason, self.invalidity_date)


def _check_reason(reason):
    _require_int(reason, 'revocation reason')
    if reason not in _VALID_REASONS:
        raise errors.CAValueError("invalid revocation reason %d" % reason)


def revinfo_to_db(info, tz):
    """Encode :class:`RevocationInfo` (RevocationInfoMapper format).

    ``<date>[;CRLReasonExtension=<code>][;InvalidityDateExtension=<date>]``
    """
    if not isinstance(info, RevocationInfo):
        raise errors.CAValueError("info must be a RevocationInfo")
    parts = [date_to_db(info.revocation_date, tz)]
    if info.reason is not None:
        _check_reason(info.reason)
        parts.append(_REASON_EXT + str(info.reason))
    if info.invalidity_date is not None:
        parts.append(_INVALIDITY_EXT + date_to_db(info.invalidity_date, tz))
    return ';'.join(parts)


def revinfo_from_db(text, tz):
    """Decode a ``revInfo`` value; unknown extensions are ignored.

    :raises CodecError: on a malformed date part
    """
    text = _db_text(text, 'revInfo').strip()
    parts = text.split(';')
    revocation_date = date_from_db(parts[0], tz)
    if revocation_date is None:
        raise errors.CodecError("malformed revInfo date %r" % parts[0][:32])
    reason = None
    invalidity_date = None
    for part in parts[1:]:
        if part.startswith(_REASON_EXT):
            value = part[len(_REASON_EXT):]
            if not re.fullmatch(r'[0-9]{1,3}', value, re.ASCII):
                raise errors.CodecError("malformed revInfo reason %r"
                                        % value[:16])
            reason = int(value)
            if reason not in _VALID_REASONS:
                raise errors.CodecError("unknown revInfo reason %d"
                                        % reason)
        elif part.startswith(_INVALIDITY_EXT):
            value = part[len(_INVALIDITY_EXT):]
            invalidity_date = date_from_db(value, tz)
            if invalidity_date is None:
                raise errors.CodecError("malformed revInfo invalidity "
                                        "date %r" % value[:32])
        elif part:
            logger.debug("revInfo: ignoring unknown part %r", part[:64])
    return RevocationInfo(revocation_date, reason, invalidity_date)


# ---------------------------------------------------------------------------
# metaInfo (MetaInfoMapper)
# ---------------------------------------------------------------------------

def metainfo_to_db(items):
    """Encode metaInfo pairs as ``name:value`` strings.

    :param items: dict or iterable of ``(name, value)``
    :raises CodecError: if a name or value contains ``:``
    :returns: list of str
    """
    if isinstance(items, dict):
        pairs = list(items.items())
    else:
        try:
            pairs = [tuple(p) for p in items]
        except TypeError:
            raise errors.CAValueError("metaInfo items must be a dict or "
                                      "an iterable of pairs")
    result = []
    seen = set()
    for pair in pairs:
        if len(pair) != 2:
            raise errors.CAValueError("metaInfo item is not a pair")
        name, value = pair
        if isinstance(value, int) and not isinstance(value, bool):
            value = str(value)
        if not isinstance(name, str) or not isinstance(value, str):
            raise errors.CodecError("metaInfo names and values must be "
                                    "strings")
        if not name or not value:
            raise errors.CodecError("empty metaInfo name or value")
        if ':' in name or ':' in value:
            raise errors.CodecError("metaInfo %r contains ':'" % name[:64])
        if any(c in name + value for c in '\r\n\x00'):
            raise errors.CodecError("metaInfo %r contains control "
                                    "characters" % name[:64])
        if name in seen:
            raise errors.CodecError("duplicate metaInfo name %r" % name)
        seen.add(name)
        result.append('%s:%s' % (name, value))
    return result


def metainfo_from_db(values):
    """Decode metaInfo values emulating ``StringTokenizer(s, ":")``.

    Like ``MetaInfoMapper.mapLDAPAttributeSetToObject`` (``MetaInfo.set``
    is a ``Hashtable.put``), a later value of the same name replaces an
    earlier one.

    :returns: dict name -> value (last occurrence wins)
    """
    result = {}
    for raw in values or ():
        text = _db_text(raw, 'metaInfo')
        tokens = [t for t in text.split(':') if t]
        if len(tokens) < 2:
            # Dogtag fails on such a value; ng ignores it
            logger.warning("ignoring malformed metaInfo value %r",
                           text[:64])
            continue
        result[tokens[0]] = tokens[1]
    return result


# ---------------------------------------------------------------------------
# Request ExtData (ExtAttrDynMapper)
# ---------------------------------------------------------------------------

def _is_alnum_unit(unit):
    return (0x30 <= unit <= 0x39 or 0x41 <= unit <= 0x5a
            or 0x61 <= unit <= 0x7a)


def _utf16_units(text):
    data = text.encode('utf-16-be', 'surrogatepass')
    return [int.from_bytes(data[i:i + 2], 'big')
            for i in range(0, len(data), 2)]


def extdata_key_encode(key):
    """Encode a request ExtData key (lowercased, ``--XXXX`` escapes).

    ``req_subject_name.cn`` -> ``req--005fsubject--005fname--002ecn``.
    The ``extdata-`` prefix is not included.
    """
    if not isinstance(key, str) or not key:
        raise errors.CAValueError("ExtData key must be a non-empty string")
    units = _utf16_units(key.lower())
    out = []
    index = 0
    count = len(units)
    while index < count:
        unit = units[index]
        if _is_alnum_unit(unit):
            out.append(chr(unit))
            index += 1
        elif (unit == 0x2d and index + 1 < count
              and _is_alnum_unit(units[index + 1])):
            out.append('-')
            out.append(chr(units[index + 1]))
            index += 2
        elif unit == 0x2d and index + 1 == count:
            out.append('-')
            index += 1
        else:
            while index < count and not _is_alnum_unit(units[index]):
                out.append('--%04x' % units[index])
                index += 1
    return ''.join(out)


def extdata_key_decode(text):
    """Reverse :func:`extdata_key_encode`.

    :raises CodecError: on malformed escapes
    """
    text = _db_text(text, 'ExtData key')
    if not text:
        raise errors.CodecError("empty ExtData key")
    units = []
    index = 0
    count = len(text)
    while index < count:
        char = text[index]
        if char == '-' and index + 1 < count and text[index + 1] == '-':
            digits = text[index + 2:index + 6]
            if not _HEX4_RE.fullmatch(digits):
                raise errors.CodecError("malformed ExtData key escape in "
                                        "%r" % text[:64])
            units.append(int(digits, 16))
            index += 6
        else:
            units.extend(_utf16_units(char))
            index += 1
    data = b''.join(u.to_bytes(2, 'big') for u in units)
    try:
        return data.decode('utf-16-be', 'strict')
    except UnicodeDecodeError:
        raise errors.CodecError("ExtData key %r is not valid UTF-16"
                                % text[:64])


def extdata_bytes_encode(data):
    """Encode bytes like Java ``Utils.base64encode(data, true)``.

    76-character base64 lines joined with CRLF, **no** trailing line
    break (oracle: every byte-valued extdata, including ``cert_info``).
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise errors.CAValueError("data must be bytes, got %s"
                                  % type(data).__name__)
    encoded = base64.b64encode(bytes(data)).decode('ascii')
    return '\r\n'.join(encoded[i:i + _MIME_LINE]
                       for i in range(0, len(encoded), _MIME_LINE))


def extdata_bytes_decode(text):
    """Leniently decode :func:`extdata_bytes_encode` output.

    Whitespace is ignored and the URL-safe alphabet accepted.

    :raises CodecError: for undecodable input
    """
    text = _WHITESPACE.sub('', _db_text(text, 'base64'))
    if '-' in text or '_' in text:
        if '+' in text or '/' in text:
            raise errors.CodecError("mixed base64 alphabets")
        text = text.replace('-', '+').replace('_', '/')
    if '=' not in text:
        text += '=' * (-len(text) % 4)
    if len(text) % 4 or not _B64_RE.fullmatch(text):
        raise errors.CodecError("malformed base64 value")
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise errors.CodecError("malformed base64 value")


# ---------------------------------------------------------------------------
# Minimal DER reader (structure checks of stored DER values)
# ---------------------------------------------------------------------------

def _read_tlv(data, offset, end=None):
    """Return ``(tag, content_start, content_end)`` of one DER TLV.

    Single-octet tags and definite lengths only (all that the stored
    certificate and extension structures use).
    """
    if end is None:
        end = len(data)
    if offset + 2 > end:
        raise errors.CodecError("truncated DER")
    tag = data[offset]
    if tag & 0x1f == 0x1f:
        raise errors.CodecError("multi-octet DER tags are not supported")
    first = data[offset + 1]
    pos = offset + 2
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise errors.CodecError("indefinite DER length")
    else:
        nbytes = first & 0x7f
        if nbytes > 4 or pos + nbytes > end:
            raise errors.CodecError("invalid DER length")
        length = int.from_bytes(data[pos:pos + nbytes], 'big')
        if length < 0x80 or (nbytes > 1 and data[pos] == 0):
            raise errors.CodecError("non-minimal DER length")
        pos += nbytes
    if pos + length > end:
        raise errors.CodecError("truncated DER")
    return tag, pos, pos + length


def _children(data, start, end):
    """Yield ``(tag, content_start, content_end, element_start)``."""
    pos = start
    while pos < end:
        tag, cstart, cend = _read_tlv(data, pos, end)
        yield tag, cstart, cend, pos
        pos = cend


def _encode_length(length):
    if length < 0x80:
        return bytes([length])
    octets = length.to_bytes((length.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(octets)]) + octets


def _decode_oid(content):
    if not content or content[-1] & 0x80:
        raise errors.CodecError("malformed OID")
    arcs = []
    value = 0
    for octet in content:
        if value == 0 and octet == 0x80:
            raise errors.CodecError("non-minimal OID arc")
        value = (value << 7) | (octet & 0x7f)
        if not octet & 0x80:
            arcs.append(value)
            value = 0
    first = arcs[0]
    if first < 40:
        head = [0, first]
    elif first < 80:
        head = [1, first - 40]
    else:
        head = [2, first - 80]
    return '.'.join(str(a) for a in head + arcs[1:])


def _parse_extensions_der(data, start, end):
    """Return ``[(oid, critical, value_bytes)]`` of a SEQUENCE OF Extension.

    *start*/*end* delimit the SEQUENCE contents.
    """
    result = []
    for tag, cstart, cend, _pos in _children(data, start, end):
        if tag != 0x30:
            raise errors.CodecError("Extension is not a SEQUENCE")
        parts = list(_children(data, cstart, cend))
        if len(parts) not in (2, 3) or parts[0][0] != 0x06:
            raise errors.CodecError("malformed Extension")
        oid = _decode_oid(data[parts[0][1]:parts[0][2]])
        critical = False
        value_part = parts[1]
        if len(parts) == 3:
            if parts[1][0] != 0x01 or parts[1][2] - parts[1][1] != 1:
                raise errors.CodecError("malformed Extension critical flag")
            critical = data[parts[1][1]] != 0
            value_part = parts[2]
        if value_part[0] != 0x04:
            raise errors.CodecError("Extension value is not an OCTET "
                                    "STRING")
        result.append((oid, critical,
                       bytes(data[value_part[1]:value_part[2]])))
    return result


def request_extensions_to_db(extensions):
    """Encode the ``req_extensions`` value (JSS ``CertificateExtensions``).

    :param extensions: iterable of DER ``Extension`` values (may be empty)
    :returns: bytes of ``[3] EXPLICIT { SEQUENCE OF Extension }``; an empty
        set is ``A3 02 30 00`` (oracle ``owIwAA==``)
    """
    body = []
    for ext in extensions:
        if not isinstance(ext, (bytes, bytearray)):
            raise errors.CAValueError("extension must be DER bytes")
        ext = bytes(ext)
        tag, _cstart, cend = _read_tlv(ext, 0)
        if tag != 0x30 or cend != len(ext):
            raise errors.CAValueError("extension is not one DER SEQUENCE")
        _parse_extensions_der(ext, 0, len(ext))
        body.append(ext)
    content = b''.join(body)
    sequence = b'\x30' + _encode_length(len(content)) + content
    return b'\xa3' + _encode_length(len(sequence)) + sequence


def request_extensions_from_db(data):
    """Decode ``req_extensions``; the ``[3]`` wrapper is optional.

    :returns: list of DER ``Extension`` values
    :raises CodecError: on malformed input
    """
    if not isinstance(data, (bytes, bytearray)):
        raise errors.CodecError("req_extensions must be bytes")
    data = bytes(data)
    tag, cstart, cend = _read_tlv(data, 0)
    if cend != len(data):
        raise errors.CodecError("trailing data after req_extensions")
    if tag == 0xa3:
        inner_tag, istart, iend = _read_tlv(data, cstart, cend)
        if inner_tag != 0x30 or iend != cend:
            raise errors.CodecError("malformed req_extensions wrapper")
        cstart, cend = istart, iend
    elif tag != 0x30:
        raise errors.CodecError("req_extensions is not a SEQUENCE")
    _parse_extensions_der(data, cstart, cend)
    return [data[pos:ecend]
            for _tag, _cs, ecend, pos in _children(data, cstart, cend)]


# ---------------------------------------------------------------------------
# Users and DN strings
# ---------------------------------------------------------------------------

def cms_user_description(serial, issuer_dn, subject_dn):
    """Return ``2;<decimal serial>;<issuer>;<subject>``.

    :param issuer_dn: Dogtag DN string (see :func:`dn_string`)
    :param subject_dn: Dogtag DN string
    """
    _require_int(serial, 'serial')
    if serial < 0:
        raise errors.CAValueError("negative serial")
    for what, value in (('issuer_dn', issuer_dn), ('subject_dn', subject_dn)):
        if not isinstance(value, str):
            raise errors.CAValueError("%s must be a string" % what)
    return '2;%d;%s;%s' % (serial, issuer_dn, subject_dn)


def dn_string(name):
    """Return the Dogtag (JSS LdapV3DNStrConverter) string of a name.

    :param name: DER bytes of a Name or a cryptography ``x509.Name``
    """
    if isinstance(name, bytearray):
        name = bytes(name)
    if not isinstance(name, (bytes, crypto_x509.Name)):
        raise errors.CAValueError("name must be DER bytes or x509.Name, "
                                  "got %s" % type(name).__name__)
    return names.name_to_dogtag_string(name)


# ---------------------------------------------------------------------------
# Certificate records (X509CertImplMapper)
# ---------------------------------------------------------------------------

def _cert_der(cert):
    if isinstance(cert, crypto_x509.Certificate):
        return cert.public_bytes(serialization.Encoding.DER)
    if isinstance(cert, (bytes, bytearray)):
        return bytes(cert)
    raise errors.CAValueError("cert must be a cryptography Certificate or "
                              "DER bytes")


def _tbs_fields(der):
    """Return the raw TLVs of TBSCertificate as ``[(tag, cs, ce, pos)]``."""
    tag, cstart, cend = _read_tlv(der, 0)
    if tag != 0x30 or cend != len(der):
        raise errors.CodecError("certificate is not one DER SEQUENCE")
    tbs_tag, tstart, tend = _read_tlv(der, cstart, cend)
    if tbs_tag != 0x30:
        raise errors.CodecError("malformed TBSCertificate")
    return list(_children(der, tstart, tend))


def _tbs_extensions(der):
    """``[(oid, critical, value)]`` of a certificate (DER order)."""
    for tag, cstart, cend, _pos in _tbs_fields(der):
        if tag == 0xa3:
            inner_tag, istart, iend = _read_tlv(der, cstart, cend)
            if inner_tag != 0x30 or iend != cend:
                raise errors.CodecError("malformed extensions field")
            return _parse_extensions_der(der, istart, iend)
    return []


def _basic_constraints_info(value):
    """``isCA=<b>,pathLen=<n>`` (JSS BasicConstraintsExtension)."""
    tag, cstart, cend = _read_tlv(value, 0)
    if tag != 0x30 or cend != len(value):
        raise errors.CodecError("malformed BasicConstraints")
    is_ca = False
    path_len = -1
    for etag, estart, eend, _pos in _children(value, cstart, cend):
        if etag == 0x01 and eend - estart == 1:
            is_ca = value[estart] != 0
        elif etag == 0x02 and eend > estart:
            path_len = int.from_bytes(value[estart:eend], 'big',
                                      signed=True)
        else:
            raise errors.CodecError("malformed BasicConstraints")
    return 'isCA=%s,pathLen=%d' % ('true' if is_ca else 'false', path_len)


def _ns_cert_type_info(value):
    """``SSLServer=<b>,...`` (JSS NSCertTypeExtension)."""
    tag, cstart, cend = _read_tlv(value, 0)
    if tag != 0x03 or cend != len(value) or cend == cstart:
        raise errors.CodecError("malformed Netscape certificate type")
    unused = value[cstart]
    bits = value[cstart + 1:cend]
    if unused > 7 or (not bits and unused):
        raise errors.CodecError("malformed Netscape certificate type")

    def bit(position):
        octet = position // 8
        if octet >= len(bits):
            return False
        return bool(bits[octet] & (0x80 >> (position % 8)))

    return ','.join('%s=%s' % (label, 'true' if bit(pos) else 'false')
                    for label, pos in _NS_CERT_TYPE_BITS)


def _extension_value(oid, value):
    try:
        if oid == constants.OID_NS_CERT_TYPE:
            return '%s;%s' % (oid, _ns_cert_type_info(value))
        if oid == constants.OID_BASIC_CONSTRAINTS:
            return '%s;%s' % (oid, _basic_constraints_info(value))
    except errors.CodecError as e:
        # Dogtag writes the bare OID when the value cannot be decoded
        logger.debug("extension %s not decorated: %s", oid, e)
    return oid


def cert_record_extension_values(cert):
    """Return the ``extension`` attribute values of a certificate record.

    Non-critical OIDs first, then critical; NS cert type and basic
    constraints carry the Dogtag decorations.

    :param cert: cryptography ``x509.Certificate`` (DER bytes accepted)
    :returns: list of str
    """
    der = _cert_der(cert)
    extensions = _tbs_extensions(der)
    non_critical = [_extension_value(oid, value)
                    for oid, critical, value in extensions if not critical]
    critical = [_extension_value(oid, value)
                for oid, critical, value in extensions if critical]
    return non_critical + critical


def cert_validity(cert):
    """Return ``(notBefore, notAfter)`` of a cryptography Certificate as
    aware UTC datetimes (feature-detects cryptography >= 42)."""
    if hasattr(cert, 'not_valid_before_utc'):
        return cert.not_valid_before_utc, cert.not_valid_after_utc
    # python-cryptography < 42 returns naive UTC values
    return (cert.not_valid_before.replace(tzinfo=UTC),
            cert.not_valid_after.replace(tzinfo=UTC))


def cert_name_ders(cert_der):
    """Return ``(issuer_der, subject_der)``: the exact DER of the issuer
    and subject Names of a certificate.

    :raises CodecError: for malformed certificates
    """
    issuer, subject, _spki, _oid = _spki_and_names(bytes(cert_der))
    return issuer, subject


def _spki_and_names(der):
    """Return ``(issuer_der, subject_der, spki_der, key_algorithm_oid)``."""
    fields = _tbs_fields(der)
    if fields and fields[0][0] == 0xa0:
        fields = fields[1:]
    if len(fields) < 6:
        raise errors.CodecError("malformed TBSCertificate")

    def raw(field):
        return bytes(der[field[3]:field[2]])

    issuer, subject, spki = fields[2], fields[4], fields[5]
    if issuer[0] != 0x30 or subject[0] != 0x30 or spki[0] != 0x30:
        raise errors.CodecError("malformed TBSCertificate")
    spki_der = raw(spki)
    alg_tag, astart, aend = _read_tlv(spki_der, _read_tlv(spki_der, 0)[1])
    if alg_tag != 0x30:
        raise errors.CodecError("malformed SubjectPublicKeyInfo")
    oid_tag, ostart, oend = _read_tlv(spki_der, astart, aend)
    if oid_tag != 0x06:
        raise errors.CodecError("malformed SubjectPublicKeyInfo")
    return raw(issuer), raw(subject), spki_der, \
        _decode_oid(spki_der[ostart:oend])


def cert_record_attributes(cert_der, tz, now, issued_by, request_id,
                           profile_id, extra_meta=None):
    """Build the raw attributes of a new certificate record (section 8.3).

    :param cert_der: DER certificate
    :param tz: DateMapper tzinfo
    :param now: aware datetime of the record creation
    :param issued_by: uid of the requester (``ipara``, ``system``, ...)
    :param request_id: int request id or None
    :param profile_id: issuing profile id or None
    :param extra_meta: further metaInfo pairs (e.g. ``oldCertSerialNo``)
    :returns: dict attribute name -> list of bytes (objectClass included)
    """
    if not isinstance(cert_der, (bytes, bytearray)):
        raise errors.CAValueError("cert_der must be bytes")
    cert_der = bytes(cert_der)
    if not cert_der or len(cert_der) > _MAX_CERT_DER:
        raise errors.CAValueError("certificate DER size out of range")
    _require_aware(now, 'now')
    _require_tz(tz)
    if not isinstance(issued_by, str) or not issued_by:
        raise errors.CAValueError("issued_by must be a non-empty string")
    meta = []
    if request_id is not None:
        _require_int(request_id, 'request_id')
        if request_id < 0:
            raise errors.CAValueError("negative request id")
        meta.append((constants.META_REQUEST_ID, str(request_id)))
    if profile_id is not None:
        if not isinstance(profile_id, str) or not profile_id:
            raise errors.CAValueError("profile_id must be a string")
        meta.append((constants.META_PROFILE_ID, profile_id))
    if extra_meta:
        items = extra_meta.items() if isinstance(extra_meta, dict) \
            else extra_meta
        meta.extend(tuple(p) for p in items)

    try:
        cert = crypto_x509.load_der_x509_certificate(cert_der)
    except ValueError as e:
        raise errors.CodecError("cannot parse certificate: %s" % e)
    not_before, not_after = cert_validity(cert)
    issuer_der, subject_der, spki_der, key_oid = _spki_and_names(cert_der)
    serial = cert.serial_number
    if serial < 0:
        raise errors.CodecError("negative certificate serial number")
    duration = clock_mod.to_epoch_ms(not_after) - \
        clock_mod.to_epoch_ms(not_before)
    status = constants.CERT_STATUS_INVALID if not_before > now \
        else constants.CERT_STATUS_VALID
    created = date_to_db(now, tz)

    def enc(*values):
        return [v.encode('utf-8') if isinstance(v, str) else v
                for v in values]

    attrs = {
        'objectClass': enc(*constants.OC_CERT_RECORD),
        'cn': enc(str(serial)),
        'serialno': enc(bigint_to_db(serial)),
    }
    if meta:
        attrs['metaInfo'] = enc(*metainfo_to_db(meta))
    attrs.update({
        'notBefore': enc(date_to_db(not_before, tz)),
        'notAfter': enc(date_to_db(not_after, tz)),
        'duration': enc(long_to_db(duration)),
        'subjectName': enc(dn_string(subject_der)),
        'issuerName': enc(dn_string(issuer_der)),
    })
    extensions = cert_record_extension_values(cert_der)
    if extensions:
        attrs['extension'] = enc(*extensions)
    attrs.update({
        'version': enc(str(cert.version.value)),
        'algorithmId': enc(key_oid),
        'signingAlgorithmId': enc(cert.signature_algorithm_oid.dotted_string),
        'dateOfCreate': enc(created),
        'dateOfModify': enc(created),
        'certStatus': enc(status),
        'autoRenew': enc(constants.AUTO_RENEW_ENABLED),
        'issuedBy': enc(issued_by),
        'userCertificate;binary': [cert_der],
        'publicKeyData': [spki_der],
    })
    return attrs
