#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Dogtag profile properties parser and serializer.

Reading follows ``SimpleProperties.load``
(``P/server/src/main/java/com/netscape/cmscore/base/SimpleProperties.java``):

* lines end at ``\\n``, ``\\r`` or ``\\r\\n`` (``BufferedReader.readLine``);
* a line whose **first** character is ``#`` or ``!`` is a comment (no
  leading blanks are skipped, unlike ``java.util.Properties``);
* a non-comment line ending in an odd number of backslashes continues on
  the next line, whose leading blanks are dropped;
* the key starts after leading blanks and ends at the first unescaped
  ``=``, ``:``, blank, tab or form feed; one ``=``/``:`` separator and
  the blanks around it are skipped; the rest of the line is the value
  (trailing blanks kept);
* backslash escapes are **not** interpreted (``NETSCAPE: no need to
  convert escape characters``); keys and values are kept as text.

Writing follows ``ConfigStore.store``
(``P/server/src/main/java/com/netscape/cmscore/base/ConfigStore.java:312``):
keys sorted like a Java ``TreeMap`` (UTF-16 code unit order), one
``key=value`` line each, ``\\n`` line ends, no escaping.

Raw REST import semantics: ``ProfileBase.createProfile(byte[])`` and
``modifyProfile(String, byte[])`` (``ProfileBase.java:240-545``).
``doc/ng/ca-design.md`` 8.7, 15.2. Owner: W1-profile.
"""

import logging
import re

from ipaserver.ca import constants, errors

logger = logging.getLogger(__name__)

MAX_PROFILE_SIZE = 262144
MAX_PROFILE_LINES = 4096

#: keys that live in the entry (RDN and ``classId`` attribute), never in
#: the stored properties text
PROFILE_ID_KEY = 'profileId'
CLASS_ID_KEY = 'classId'
VIRTUAL_KEYS = (PROFILE_ID_KEY, CLASS_ID_KEY)

_KEY_VALUE_SEPARATORS = '=: \t\r\n\f'
_STRICT_SEPARATORS = '=:'
_WHITESPACE = ' \t\r\n\f'
_LINE_SPLIT_RE = re.compile(r'\r\n|\r|\n')

# Dogtag messages (ProfileBase.java) reproduced verbatim (design 9.3)
MSG_MISSING_PROFILE_ID = 'Unable to create profile: Missing profile ID'
MSG_MISSING_CLASS_ID = 'Unable to create profile: Missing class ID'
MSG_MISSING_DATA = 'Unable to create profile: Missing profile data'


def _decode(data):
    """Return *data* as text, enforcing the size and encoding bounds."""
    if isinstance(data, (bytes, bytearray, memoryview)):
        data = bytes(data)
        if len(data) > MAX_PROFILE_SIZE:
            raise errors.ProfileSyntaxError(
                "profile text exceeds %d bytes" % MAX_PROFILE_SIZE)
        try:
            return data.decode('utf-8')
        except UnicodeDecodeError as e:
            raise errors.ProfileSyntaxError(
                "profile text is not valid UTF-8 (offset %d)" % e.start)
    if isinstance(data, str):
        if len(data.encode('utf-8', 'surrogatepass')) > MAX_PROFILE_SIZE:
            raise errors.ProfileSyntaxError(
                "profile text exceeds %d bytes" % MAX_PROFILE_SIZE)
        return data
    raise errors.ProfileSyntaxError(
        "profile text must be bytes or str, not %s" % type(data).__name__)


def _split_lines(text):
    """``BufferedReader.readLine`` line splitting (bounded)."""
    lines = _LINE_SPLIT_RE.split(text)
    if lines and lines[-1] == '':
        # a final line terminator does not start another line
        lines.pop()
    if len(lines) > MAX_PROFILE_LINES:
        raise errors.ProfileSyntaxError(
            "profile text exceeds %d lines" % MAX_PROFILE_LINES)
    return lines


def _continues(line):
    """True if *line* ends in an odd number of backslashes."""
    count = 0
    index = len(line) - 1
    while index >= 0 and line[index] == '\\':
        count += 1
        index -= 1
    return count % 2 == 1


def _lstrip_java(text):
    """Strip the ``SimpleProperties`` whitespace set from the left."""
    index = 0
    while index < len(text) and text[index] in _WHITESPACE:
        index += 1
    return text[index:]


def _split_key_value(line):
    """Split one logical line into ``(key, value)`` like Dogtag."""
    length = len(line)
    key_start = 0
    while key_start < length and line[key_start] in _WHITESPACE:
        key_start += 1
    separator = key_start
    while separator < length:
        char = line[separator]
        if char == '\\':
            separator += 1
        elif char in _KEY_VALUE_SEPARATORS:
            break
        separator += 1
    separator = min(separator, length)
    value_index = separator
    while value_index < length and line[value_index] in _WHITESPACE:
        value_index += 1
    if value_index < length and line[value_index] in _STRICT_SEPARATORS:
        value_index += 1
    while value_index < length and line[value_index] in _WHITESPACE:
        value_index += 1
    key = line[key_start:separator]
    value = line[value_index:] if separator < length else ''
    return key, value


def parse_properties(data):
    """Parse properties text into an ordered list of ``(key, value)``.

    Duplicate keys are kept in the list in input order; use
    :func:`properties_dict` for the Dogtag view (last value wins). XML
    input gets no special treatment: it is parsed like Dogtag does.

    :param data: bytes (UTF-8) or str
    :raises ProfileSyntaxError: for oversized or non UTF-8 input
    """
    text = _decode(data)
    lines = _split_lines(text)
    pairs = []
    index = 0
    count = len(lines)
    while index < count:
        line = lines[index]
        index += 1
        if not line:
            continue
        if line[0] in '#!':
            continue
        while _continues(line):
            if index < count:
                next_line = lines[index]
                index += 1
            else:
                next_line = ''
            line = line[:-1] + _lstrip_java(next_line)
        pairs.append(_split_key_value(line))
    return pairs


def properties_dict(pairs):
    """Return a dict of *pairs* (last value of a key wins)."""
    result = {}
    for key, value in pairs:
        if not isinstance(key, str) or not isinstance(value, str):
            raise errors.CAValueError("profile properties must be text")
        result[key] = value
    return result


def java_sort_key(key):
    """Sort key reproducing ``String.compareTo`` (UTF-16 code units)."""
    return key.encode('utf-16-be', 'surrogatepass')


def _check_storable(key, value):
    for what, text in (('key', key), ('value', value)):
        if not isinstance(text, str):
            raise errors.CAValueError(
                "profile property %s must be text, not %s"
                % (what, type(text).__name__))
        if '\n' in text or '\r' in text:
            raise errors.CAValueError(
                "profile property %s %r contains a line break"
                % (what, key[:64] if isinstance(key, str) else key))


def serialize_properties(mapping):
    """Return UTF-8 bytes with one sorted ``key=value`` line per item.

    :param mapping: dict or iterable of ``(key, value)`` (last wins)
    :raises CAValueError: for non-text items or embedded line breaks
    """
    if isinstance(mapping, dict):
        items = mapping.items()
    else:
        items = properties_dict(mapping).items()
    lines = []
    for key, value in sorted(items, key=lambda kv: java_sort_key(kv[0])):
        _check_storable(key, value)
        lines.append('%s=%s\n' % (key, value))
    data = ''.join(lines).encode('utf-8', 'surrogatepass')
    if len(data) > MAX_PROFILE_SIZE:
        raise errors.ProfileSyntaxError(
            "profile text exceeds %d bytes" % MAX_PROFILE_SIZE)
    return data


def strip_virtual_keys(properties):
    """Return a copy of *properties* without ``profileId``/``classId``.

    Stored ``certProfileConfig`` text may carry these lines (Dogtag
    persists them after a raw GET, design 8.7); the entry's RDN and
    ``classId`` attribute are authoritative.
    """
    return {k: v for k, v in properties.items() if k not in VIRTUAL_KEYS}


def parse_stored_profile(data):
    """Parse stored ``certProfileConfig`` text into a properties dict.

    ``profileId``/``classId`` lines are dropped (design 8.7, 15.2).
    """
    return strip_virtual_keys(properties_dict(parse_properties(data)))


def validate_profile_id(profile_id):
    """Check the profile id syntax ``^[a-zA-Z]\\w*$`` (ASCII).

    :raises BadRequestException:
    """
    if not isinstance(profile_id, str) or len(profile_id) > 255 or \
            not constants.PROFILE_ID_PATTERN.match(profile_id) or \
            not profile_id.isascii():
        raise errors.BadRequestException(
            "Unable to create profile: Invalid profile ID: %s"
            % str(profile_id)[:64])
    return profile_id


class RawProfile:
    """Result of :func:`parse_raw_profile`.

    :ivar profile_id: id from the text (or the expected id for updates)
    :ivar class_id: profile class from the text (None for updates
        without one)
    :ivar properties: dict without ``profileId``/``classId``
    """

    __slots__ = ('profile_id', 'class_id', 'properties')

    def __init__(self, profile_id, class_id, properties):
        self.profile_id = profile_id
        self.class_id = class_id
        self.properties = properties

    def stored_text(self):
        """Return the bytes Dogtag stores (sorted, no virtual keys)."""
        return serialize_properties(self.properties)

    def __repr__(self):
        return 'RawProfile(%r, %r)' % (self.profile_id, self.class_id)


def parse_raw_profile(data, profile_id=None):
    """Parse raw profile text as sent to ``POST/PUT /profiles/raw``.

    Without *profile_id* (create) ``profileId`` and ``classId`` are
    required (``ProfileBase.createProfile(byte[])``). With *profile_id*
    (update) both are optional and simply removed, as Dogtag
    ``modifyProfile`` does; the class of an existing profile never
    changes.

    :raises BadRequestException: with the Dogtag messages of design 9.3
    """
    if data is None:
        raise errors.BadRequestException(MSG_MISSING_DATA)
    try:
        properties = properties_dict(parse_properties(data))
    except errors.ProfileSyntaxError as e:
        raise errors.BadRequestException(
            "Unable to create profile: %s" % e)
    text_id = properties.pop(PROFILE_ID_KEY, None)
    class_id = properties.pop(CLASS_ID_KEY, None)
    if profile_id is None:
        if text_id is None:
            raise errors.BadRequestException(MSG_MISSING_PROFILE_ID)
        if class_id is None:
            raise errors.BadRequestException(MSG_MISSING_CLASS_ID)
        validate_profile_id(text_id)
        return RawProfile(text_id, class_id, properties)
    if text_id is not None and text_id != profile_id:
        logger.warning("Ignoring profileId=%s in the update of profile %s",
                       text_id[:64], profile_id)
    return RawProfile(profile_id, class_id, properties)


def render_raw_profile(profile_id, class_id, properties):
    """Return raw text including ``profileId=`` and ``classId=`` lines.

    Reproduces ``ProfileBase.retrieveRawProfile``: the authoritative id
    and class are put into the (sorted) properties, replacing any stored
    copies.
    """
    if not isinstance(profile_id, str) or not profile_id:
        raise errors.CAValueError("profile id required")
    if not isinstance(class_id, str) or not class_id:
        raise errors.CAValueError("profile class id required")
    if isinstance(properties, (bytes, bytearray, str)):
        properties = parse_stored_profile(properties)
    merged = strip_virtual_keys(dict(properties))
    merged[PROFILE_ID_KEY] = profile_id
    merged[CLASS_ID_KEY] = class_id
    return serialize_properties(merged)
