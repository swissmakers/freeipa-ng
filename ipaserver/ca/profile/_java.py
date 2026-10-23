#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Small emulations of Java library behaviour the profile engine depends on.

Private helper module of :mod:`ipaserver.ca.profile` (W1-profile):

* :class:`HashtableOrder`: key enumeration order of ``java.util.Hashtable``
  (Dogtag selects the policy set of request *n* by enumerating the
  ``Hashtable`` of policy sets, ``EnrollProfile.getPolicySetId``);
* :func:`calendar_add`: ``GregorianCalendar.add`` for the units of the
  validity defaults, in the ``DateMapper`` time zone (design 4.4, 15.7);
* :func:`java_date_string`: ``java.util.Date.toString()``;
* :func:`parse_int`, :func:`parse_boolean`: ``Integer.parseInt`` and
  ``Boolean.parseBoolean``;
* :func:`message`: ``MessageFormat`` substitution of the Dogtag resource
  strings;
* :func:`compile_java_regex`: ``String.matches`` with Java regex
  semantics for the common syntax subset (unsupported constructs fail
  closed);
* :func:`utf16_len`: ``String.length()``.
"""

import datetime
import logging
import re

from ipaserver.ca import errors

logger = logging.getLogger(__name__)

_UTC = datetime.timezone.utc
_INT_MIN = -(1 << 31)
_INT_MAX = (1 << 31) - 1
_LONG_MIN = -(1 << 63)
_LONG_MAX = (1 << 63) - 1


# ---------------------------------------------------------------------------
# java.lang.String / Integer / Boolean
# ---------------------------------------------------------------------------

def utf16_len(text):
    """``String.length()``: number of UTF-16 code units."""
    return len(text.encode('utf-16-le', 'surrogatepass')) // 2


def string_hash(text):
    """``String.hashCode()`` as a signed 32 bit int."""
    value = 0
    data = text.encode('utf-16-be', 'surrogatepass')
    for i in range(0, len(data), 2):
        unit = (data[i] << 8) | data[i + 1]
        value = (31 * value + unit) & 0xffffffff
    if value >= 1 << 31:
        value -= 1 << 32
    return value


_INT_RE = re.compile(r'^[+-]?[0-9]+$')


def parse_int(text, bits=32):
    """``Integer.parseInt`` / ``Long.parseLong`` (decimal, no blanks).

    :raises ValueError: like ``NumberFormatException``
    """
    if not isinstance(text, str) or not _INT_RE.match(text) or \
            not text.isascii():
        raise ValueError("For input string: \"%s\"" % (text,))
    value = int(text, 10)
    low, high = (_INT_MIN, _INT_MAX) if bits == 32 else (_LONG_MIN,
                                                         _LONG_MAX)
    if not low <= value <= high:
        raise ValueError("For input string: \"%s\"" % (text,))
    return value


def parse_hex_byte(text):
    """``(byte) Integer.parseInt(text, 16)`` for a 2-character window."""
    if not isinstance(text, str) or not re.match(
            r'^[+-]?[0-9a-fA-F]+$', text) or not text.isascii():
        raise ValueError("For input string: \"%s\"" % (text,))
    return int(text, 16) & 0xff


def parse_boolean(text):
    """``Boolean.parseBoolean``/``Boolean.valueOf``: only "true" (any case)."""
    return isinstance(text, str) and text.lower() == 'true'


def message(template, *args):
    """Substitute ``{0}``, ``{1}``, ... like ``MessageFormat.format``.

    Dogtag passes strings only; a single quote pair ``''`` is a literal
    quote and other quoted sections are copied verbatim.
    """
    out = []
    i = 0
    length = len(template)
    while i < length:
        char = template[i]
        if char == "'":
            if i + 1 < length and template[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            end = template.find("'", i + 1)
            if end == -1:
                out.append(template[i + 1:])
                break
            out.append(template[i + 1:end])
            i = end + 1
            continue
        if char == '{':
            end = template.find('}', i)
            if end != -1 and template[i + 1:end].isdigit():
                index = int(template[i + 1:end])
                if index < len(args):
                    value = args[index]
                    out.append('null' if value is None else str(value))
                else:
                    out.append(template[i:end + 1])
                i = end + 1
                continue
        out.append(char)
        i += 1
    return ''.join(out)


# ---------------------------------------------------------------------------
# java.util.Hashtable key order
# ---------------------------------------------------------------------------

class HashtableOrder:
    """Reproduce the ``keys()`` order of a default ``java.util.Hashtable``.

    Only insertion of String keys is modelled (no removal), which is all
    Dogtag does with the policy set table of a profile.
    """

    def __init__(self, capacity=11, load_factor=0.75):
        self._table = [[] for _ in range(capacity)]
        self._load_factor = load_factor
        self._threshold = int(capacity * load_factor)
        self._count = 0
        self._keys = set()

    @staticmethod
    def _index(key, capacity):
        return (string_hash(key) & 0x7fffffff) % capacity

    def _rehash(self):
        old = self._table
        new_capacity = (len(old) << 1) + 1
        new = [[] for _ in range(new_capacity)]
        self._threshold = int(new_capacity * self._load_factor)
        for i in range(len(old) - 1, -1, -1):
            for key in old[i]:
                new[self._index(key, new_capacity)].insert(0, key)
        self._table = new

    def put(self, key):
        """Insert *key* (a no-op for an existing key)."""
        if key in self._keys:
            return
        if self._count >= self._threshold:
            self._rehash()
        self._table[self._index(key, len(self._table))].insert(0, key)
        self._keys.add(key)
        self._count += 1

    def keys(self):
        """Return the keys in ``Hashtable.keys()`` enumeration order."""
        result = []
        for i in range(len(self._table) - 1, -1, -1):
            result.extend(self._table[i])
        return result


# ---------------------------------------------------------------------------
# java.util.GregorianCalendar
# ---------------------------------------------------------------------------

UNIT_YEAR = 'year'
UNIT_MONTH = 'month'
UNIT_DAY = 'day'
UNIT_HOUR = 'hour'
UNIT_MINUTE = 'minute'

_MS = datetime.timedelta(milliseconds=1)


def _offset_ms(instant, tz):
    """Total UTC offset (ms) of *tz* at the aware *instant*."""
    local = instant.astimezone(tz)
    return int(local.utcoffset() / _MS)


def resolve_wall_time(wall, tz):
    """Lenient ``GregorianCalendar`` resolution of a naive wall time.

    Times that do not exist (DST gap) or exist twice (DST overlap) use
    the smaller of the two candidate offsets, i.e. the later instant
    (design 4.4, R-T2). Returns an aware UTC datetime.
    """
    first = wall.replace(fold=0, tzinfo=tz).utcoffset()
    second = wall.replace(fold=1, tzinfo=tz).utcoffset()
    offset = min(first, second)
    return (wall - offset).replace(tzinfo=_UTC)


def _days_in_month(year, month):
    if month == 12:
        following = datetime.date(year + 1, 1, 1)
    else:
        following = datetime.date(year, month + 1, 1)
    return (following - datetime.date(year, month, 1)).days


def _add_fields(instant, tz, years=0, months=0):
    """``add(YEAR|MONTH)``: shift the wall date, pin the day, re-resolve."""
    local = instant.astimezone(tz)
    total = local.year * 12 + (local.month - 1) + years * 12 + months
    year, month = divmod(total, 12)
    month += 1
    if not 1 <= year <= 9999:
        raise OverflowError("date out of range")
    day = min(local.day, _days_in_month(year, month))
    wall = local.replace(tzinfo=None, year=year, month=month, day=day,
                         fold=0)
    return resolve_wall_time(wall, tz)


def _add_days(instant, tz, days):
    """``add(DAY_OF_YEAR)`` with Java's zone offset change adjustment."""
    old_offset = _offset_ms(instant, tz)
    local = instant.astimezone(tz)
    target = local.replace(tzinfo=None) + datetime.timedelta(days=days)
    # wall time of the target day interpreted with the old offset
    first = (target - datetime.timedelta(milliseconds=old_offset)).replace(
        tzinfo=_UTC)
    new_offset = _offset_ms(first, tz)
    delta = old_offset - new_offset
    if delta == 0:
        return first
    adjusted = first + datetime.timedelta(milliseconds=delta)
    if adjusted.astimezone(tz).date() != target.date():
        return first
    return adjusted


def calendar_add(instant, unit, amount, tz):
    """``Calendar.setTime(instant); add(unit, amount); getTime()``.

    :param instant: aware datetime
    :param unit: one of ``year``, ``month``, ``day``, ``hour``,
        ``minute``
    :param amount: int (may be negative)
    :param tz: tzinfo of the JVM default zone (``dogtag_timezone``)
    :returns: aware UTC datetime
    :raises OverflowError: when the result is out of range
    """
    if instant.tzinfo is None:
        raise errors.CAValueError("naive datetime is not allowed")
    instant = instant.astimezone(_UTC)
    if amount == 0:
        return instant
    if unit == UNIT_YEAR:
        return _add_fields(instant, tz, years=amount)
    if unit == UNIT_MONTH:
        return _add_fields(instant, tz, months=amount)
    if unit == UNIT_DAY:
        return _add_days(instant, tz, amount)
    if unit == UNIT_HOUR:
        return instant + datetime.timedelta(hours=amount)
    if unit == UNIT_MINUTE:
        return instant + datetime.timedelta(minutes=amount)
    raise errors.CAValueError("invalid calendar unit %r" % (unit,))


def range_unit(text):
    """``ValidityDefault.convertRangeUnit``: return the unit or None."""
    if text in ('day', ''):
        return UNIT_DAY
    if text in (UNIT_YEAR, UNIT_MONTH, UNIT_HOUR, UNIT_MINUTE):
        return text
    return None


def truncate_ms(value):
    """Truncate an aware datetime to milliseconds (``java.util.Date``)."""
    return value.replace(microsecond=value.microsecond // 1000 * 1000)


def truncate_seconds(value):
    """Truncate an aware datetime to seconds (X.509 Time encoding)."""
    return value.replace(microsecond=0)


_DAYS = ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')
_MONTHS = ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep',
           'Oct', 'Nov', 'Dec')


def java_date_string(value, tz):
    """``java.util.Date.toString()``: ``EEE MMM dd HH:mm:ss zzz yyyy``."""
    local = value.astimezone(tz)
    zone = local.tzname() or 'UTC'
    return '%s %s %02d %02d:%02d:%02d %s %d' % (
        _DAYS[local.weekday()], _MONTHS[local.month - 1], local.day,
        local.hour, local.minute, local.second, zone, local.year)


def simple_date_string(value, tz):
    """``SimpleDateFormat("yyyy-MM-dd HH:mm:ss")`` in *tz*."""
    return value.astimezone(tz).strftime('%Y-%m-%d %H:%M:%S')


# ---------------------------------------------------------------------------
# java.util.regex for String.matches
# ---------------------------------------------------------------------------

#: Java ``.`` excludes these line terminators (``Pattern.DOTALL`` unset)
_JAVA_DOT = '[^\\n\\r\\u0085\\u2028\\u2029]'
#: letter escapes with the same meaning in Java and Python ``re``
_SAME_ESCAPES = 'dDsSwWbBtnrf'
_MAX_PATTERN = 4096


def _translate_escape(pattern, i):
    """Translate the escape at ``pattern[i]``; return ``(text, next)``."""
    if i + 1 >= len(pattern):
        raise ValueError("trailing backslash")
    nxt = pattern[i + 1]
    if nxt in _SAME_ESCAPES:
        return pattern[i:i + 2], i + 2
    if nxt == 'a':
        return '\\x07', i + 2
    if nxt == 'e':
        return '\\x1b', i + 2
    if nxt == 'x':
        digits = pattern[i + 2:i + 4]
        if len(digits) != 2 or not all(c in '0123456789abcdefABCDEF'
                                       for c in digits):
            raise ValueError("unsupported \\x escape")
        return pattern[i:i + 4], i + 4
    if nxt == 'u':
        digits = pattern[i + 2:i + 6]
        if len(digits) != 4 or not all(c in '0123456789abcdefABCDEF'
                                       for c in digits):
            raise ValueError("unsupported \\u escape")
        return pattern[i:i + 6], i + 6
    if nxt in '123456789':
        return pattern[i:i + 2], i + 2
    if nxt.isalnum() or ord(nxt) > 0x7e:
        # \Q..\E, \p{..}, \G, \Z, \z, \R, \h, \0nn, \cX, ...: different
        # or missing semantics in Python; fail closed
        raise ValueError("unsupported escape \\%s" % nxt)
    # escaped punctuation is a literal in both dialects
    return re.escape(nxt), i + 2


def _translate_java_regex(pattern):
    """Translate a Java regex to Python ``re`` syntax.

    Fails closed (:class:`ValueError`) for constructs whose semantics
    differ: ``\\Q..\\E``, ``\\p{..}``, ``\\G``, ``\\Z``/``\\z``, nested
    classes and class intersections (``&&``), named groups ``(?<name>``,
    embedded flag groups other than ``(?i)``.
    """
    out = []
    i = 0
    length = len(pattern)
    in_class = False
    while i < length:
        char = pattern[i]
        if char == '\\':
            text, i = _translate_escape(pattern, i)
            out.append(text)
            continue
        if in_class:
            if char == '&' and pattern.startswith('&&', i):
                raise ValueError("character class intersection")
            if char == '[':
                raise ValueError("nested character class")
            if char == ']':
                in_class = False
            out.append(char)
            i += 1
            continue
        if char == '[':
            in_class = True
            out.append(char)
            i += 1
            # a leading ']' or '^]' is a literal in both dialects
            if pattern.startswith('^', i):
                out.append('^')
                i += 1
            if pattern.startswith(']', i):
                out.append('\\]')
                i += 1
            continue
        if char == '.':
            out.append(_JAVA_DOT)
            i += 1
            continue
        if char == '(' and pattern.startswith('(?', i):
            rest = pattern[i + 2:i + 4]
            if rest[:1] in (':', '=', '!', '>') or rest in ('<=', '<!'):
                out.append('(?')
                i += 2
                continue
            if pattern.startswith('(?i)', i):
                out.append('(?i)')
                i += 4
                continue
            raise ValueError("unsupported group construct")
        out.append(char)
        i += 1
    if in_class:
        raise ValueError("unterminated character class")
    return ''.join(out)


def compile_java_regex(pattern):
    """Compile a Java regex for full-string matching.

    :raises ValueError: for unsupported or invalid patterns
    """
    if not isinstance(pattern, str):
        raise ValueError("pattern must be a string")
    if len(pattern) > _MAX_PATTERN:
        raise ValueError("pattern too long")
    translated = _translate_java_regex(pattern)
    try:
        return re.compile(translated, re.ASCII | re.DOTALL)
    except re.error as e:
        raise ValueError(str(e))
