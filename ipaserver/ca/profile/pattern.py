#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``$request.<key>$`` substitution with injection-safe escaping.

Token semantics of Dogtag ``Pattern.substitute2``
(``P/ca/src/main/java/com/netscape/certsrv/pattern/Pattern.java:98``):

* a token is ``$<scope>.<key>$``; text without ``$`` is returned as is;
* only tokens of the requested scope (``request``) are substituted, all
  others are copied verbatim;
* the value is the request ExtData value of ``<key>`` (keys are
  case-insensitive); a missing or non-string value leaves the token
  verbatim;
* substituted values are not rescanned;
* a ``$`` without a closing ``$`` (or a token without ``.``) is an error.

Unlike Dogtag, every substituted value passes the escaper/validator of a
mandatory context first (D-CA-7, ``doc/ng/ca-design.md`` 10.4, 15.4), so
request data can never add RDNs, general names or extension structure.
Owner: W1-profile.
"""

import logging
import re

from ipaserver.ca import errors
from ipaserver.ca.x509 import names

logger = logging.getLogger(__name__)

#: substitution contexts (design 10.4); there is no raw context
CONTEXT_DN = 'dn'            # subject names, DirectoryName: RFC 4514 escape
CONTEXT_DNS = 'dns'          # dNSName: LDH labels only
CONTEXT_EMAIL = 'email'      # rfc822Name: one local@domain, IA5
CONTEXT_URI = 'uri'          # URI: no whitespace/control/non-ASCII chars
CONTEXT_IP = 'ip'            # iPAddress: address characters only
CONTEXT_HEX = 'hex'          # genericExtData: even number of hex digits
CONTEXT_TEXT = 'text'        # comments, qualifiers: printable text only
CONTEXTS = frozenset((CONTEXT_DN, CONTEXT_DNS, CONTEXT_EMAIL, CONTEXT_URI,
                      CONTEXT_IP, CONTEXT_HEX, CONTEXT_TEXT))

SCOPE_REQUEST = 'request'
SCOPE_SERVER = 'server'

#: longest value accepted for substitution
MAX_VALUE_LENGTH = 8192
#: longest pattern processed
MAX_PATTERN_LENGTH = 16384

_DNS_VALUE_RE = re.compile(r'^[A-Za-z0-9.\-]+$')
_EMAIL_VALUE_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~@\-]+$")
_URI_FORBIDDEN = frozenset(' <>"{}|\\^`')
_IP_VALUE_RE = re.compile(r'^[0-9A-Fa-f:.]+$')
_HEX_VALUE_RE = re.compile(r'^(?:[0-9A-Fa-f]{2})+$')


def _reject(value, context, reason):
    raise errors.PolicyRejected(
        "Invalid request value for %s substitution: %s"
        % (context, reason))


def _check_controls(value, context):
    """Reject NUL, CR, LF and every other C0/C1 control character."""
    for char in value:
        code = ord(char)
        if code < 0x20 or 0x7f <= code <= 0x9f:
            _reject(value, context, "control character U+%04X" % code)
        if 0xd800 <= code <= 0xdfff:
            _reject(value, context, "unpaired surrogate")


def escape_value(value, context):
    """Escape or validate one substituted value for *context*.

    Every context rejects NUL, CR, LF and other C0/C1 control characters.

    :raises PolicyRejected: when the value does not fit the context
    :raises CAValueError: for an unknown context
    """
    if context not in CONTEXTS:
        raise errors.CAValueError("unknown substitution context %r"
                                  % (context,))
    if not isinstance(value, str):
        raise errors.CAValueError("substitution value must be a string")
    if len(value) > MAX_VALUE_LENGTH:
        _reject(value, context, "value too long")
    _check_controls(value, context)
    if context == CONTEXT_DN:
        return names.escape_rdn_value(value)
    if context == CONTEXT_TEXT:
        return value
    if not value:
        _reject(value, context, "empty value")
    if context == CONTEXT_DNS:
        if not _DNS_VALUE_RE.match(value):
            _reject(value, context, "not a DNS name")
        return value
    if context == CONTEXT_EMAIL:
        if not _EMAIL_VALUE_RE.match(value) or value.count('@') > 1:
            _reject(value, context, "not an e-mail address")
        return value
    if context == CONTEXT_URI:
        if not value.isascii() or any(c in _URI_FORBIDDEN for c in value):
            _reject(value, context, "not a URI")
        return value
    if context == CONTEXT_IP:
        if not _IP_VALUE_RE.match(value):
            _reject(value, context, "not an IP address")
        return value
    # CONTEXT_HEX
    if not _HEX_VALUE_RE.match(value):
        _reject(value, context, "not an even number of hex digits")
    return value


def tokens(pattern):
    """Return the ``(scope, key)`` tokens of *pattern*.

    :raises ProfileError: for an unterminated or malformed token
    """
    result = []
    for piece in _scan(pattern):
        if isinstance(piece, tuple):
            result.append(piece)
    return result


def _scan(pattern):
    """Split *pattern* into literal strings and ``(scope, key)`` tuples."""
    if not isinstance(pattern, str):
        raise errors.CAValueError("pattern must be a string")
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise errors.ProfileError("pattern too long")
    if '$' not in pattern:
        return [pattern]
    pieces = []
    start = 0
    while True:
        first = pattern.find('$', start)
        if first == -1:
            pieces.append(pattern[start:])
            return pieces
        if first > start:
            pieces.append(pattern[start:first])
        end = pattern.find('$', first + 1)
        if end == -1:
            raise errors.ProfileError(
                "Unterminated $ token in pattern: %s" % pattern[:128])
        token = pattern[first + 1:end]
        dot = token.find('.')
        if dot == -1:
            raise errors.ProfileError(
                "Invalid $ token %r in pattern: %s"
                % (token[:64], pattern[:128]))
        pieces.append((token[:dot], token[dot + 1:]))
        start = end + 1


def check_pattern(pattern):
    """Validate *pattern* syntax at profile import.

    :raises ProfileSyntaxError: for unterminated or malformed tokens
    """
    try:
        tokens(pattern)
    except errors.ProfileError as e:
        raise errors.ProfileSyntaxError(str(e))


def substitute(pattern, values, context, scope=SCOPE_REQUEST):
    """Replace ``$<scope>.<key>$`` tokens in *pattern*.

    Unknown keys stay verbatim; substituted values are not rescanned and
    always pass through :func:`escape_value` with the mandatory *context*.

    :param values: mapping of lowercased request keys to strings
    :raises ProfileError: for an unterminated token
    :raises PolicyRejected: when a value does not fit the context
    """
    if context not in CONTEXTS:
        raise errors.CAValueError("unknown substitution context %r"
                                  % (context,))
    pieces = _scan(pattern)
    if len(pieces) == 1 and isinstance(pieces[0], str):
        return pieces[0]
    out = []
    for piece in pieces:
        if isinstance(piece, str):
            out.append(piece)
            continue
        token_scope, key = piece
        verbatim = '$%s.%s$' % (token_scope, key)
        if token_scope != scope:
            out.append(verbatim)
            continue
        value = values.get(key.lower()) if values is not None else None
        if not isinstance(value, str):
            out.append(verbatim)
            continue
        out.append(escape_value(value, context))
    return ''.join(out)


def substituted(pattern, values, scope=SCOPE_REQUEST):
    """True if :func:`substitute` would replace at least one token."""
    for piece in _scan(pattern):
        if isinstance(piece, tuple) and piece[0] == scope and \
                values is not None and \
                isinstance(values.get(piece[1].lower()), str):
            return True
    return False


def has_unresolved(text, prefix='$request.'):
    """True if *text* still contains an unresolved token."""
    if not isinstance(text, str):
        return False
    index = text.find(prefix)
    return index != -1 and text.find('$', index + len(prefix)) != -1
