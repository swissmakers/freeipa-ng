#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""LDAP filter builder and Dogtag certificate search semantics.

Reproduces Dogtag 11.9 ``FilterBuilder.java``
(``base/server/src/main/java/com/netscape/cms/servlet/cert``) and the
virtual attribute mapping of ``X509CertImplMapper.mapSearchFilter``
(``doc/ng/ca-design.md`` 13.3).

Binding: every assertion value is escaped here; callers never format
filter strings around raw values (design 10.8).

Owner: W1-storage.
"""

import logging
import re

import ldap.filter

from ipapython.dn import DN

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors

logger = logging.getLogger(__name__)

__all__ = ['escape', 'f_eq', 'f_ge', 'f_le', 'f_present', 'f_substr',
           'f_and', 'f_or', 'f_not', 'CertSearchCriteria',
           'cert_search_filter', 'key_search_filter',
           'request_search_filter', 'parse_serial']

_ATTR_RE = re.compile(
    r'(?:[A-Za-z][A-Za-z0-9-]*|[0-9]+(?:\.[0-9]+)+)(?:;[A-Za-z0-9-]+)*',
    re.ASCII)
_SERIAL_DEC_RE = re.compile(r'[0-9]{1,49}', re.ASCII)
_SERIAL_HEX_RE = re.compile(r'0[xX][0-9a-fA-F]{1,42}', re.ASCII)
_EPOCH_MS_RE = re.compile(r'-?[0-9]{1,18}', re.ASCII)
_REASON_TOKEN_RE = re.compile(r'[0-9]{1,2}', re.ASCII)

#: one day minus one millisecond (``FilterBuilder.buildDateFilter``)
END_OF_DAY_MS = 86399999
#: bound of any criteria string (DNs, names, dates)
MAX_CRITERION_LENGTH = 4096
#: bound of the number of keys in a search body
MAX_CRITERIA_KEYS = 128
MAX_SERIAL = (1 << 160) - 1

#: characters ``LDAPUtil.escapeRDNValue`` escapes
_RDN_SPECIALS = ',=+<>#;\r\n\\"'


def _check_attr(attr):
    if not isinstance(attr, str) or not _ATTR_RE.fullmatch(attr):
        raise errors.CAValueError("invalid LDAP attribute name %r"
                                  % (attr,))
    return attr


def escape(value):
    """Escape an assertion value (RFC 4515).

    ``str`` values are escaped with ``ldap.filter.escape_filter_chars``;
    ``bytes`` values have every octet escaped (binary assertions).
    """
    if isinstance(value, (bytes, bytearray)):
        return ''.join('\\%02x' % octet for octet in bytes(value))
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    if not isinstance(value, str):
        raise errors.CAValueError("filter value must be str or bytes, "
                                  "got %s" % type(value).__name__)
    return ldap.filter.escape_filter_chars(value, 0)


def f_eq(attr, value):
    """Return ``(attr=value)`` with *value* escaped."""
    return '(%s=%s)' % (_check_attr(attr), escape(value))


def f_ge(attr, value):
    """Return ``(attr>=value)``."""
    return '(%s>=%s)' % (_check_attr(attr), escape(value))


def f_le(attr, value):
    """Return ``(attr<=value)``."""
    return '(%s<=%s)' % (_check_attr(attr), escape(value))


def f_present(attr):
    """Return ``(attr=*)``."""
    return '(%s=*)' % _check_attr(attr)


def f_substr(attr, initial=None, any_=(), final=None):
    """Return a substring filter with escaped components."""
    any_ = tuple(any_)
    if not initial and not final and not any_:
        raise errors.CAValueError("substring filter without components")
    parts = [escape(initial) if initial else '']
    for item in any_:
        if not item:
            raise errors.CAValueError("empty substring component")
        parts.append(escape(item))
    parts.append(escape(final) if final else '')
    return '(%s=%s)' % (_check_attr(attr), '*'.join(parts))


def _check_filters(filters):
    if not filters:
        raise errors.CAValueError("no filters to combine")
    for item in filters:
        if not isinstance(item, str) or not (
                item.startswith('(') and item.endswith(')')):
            raise errors.CAValueError("invalid filter component %r"
                                      % (item,))
    return filters


def f_and(*filters):
    """Combine filters with ``&`` (a single filter is returned as is)."""
    _check_filters(filters)
    if len(filters) == 1:
        return filters[0]
    return '(&%s)' % ''.join(filters)


def f_or(*filters):
    """Combine filters with ``|``."""
    _check_filters(filters)
    if len(filters) == 1:
        return filters[0]
    return '(|%s)' % ''.join(filters)


def f_not(ldap_filter):
    """Negate a filter."""
    _check_filters((ldap_filter,))
    return '(!%s)' % ldap_filter


def parse_serial(value, what='serial number'):
    """Parse a decimal or ``0x`` hex serial (at most 160 bits).

    The syntax and a length gate are checked before ``int()`` is called
    (design 4.5).

    :raises BadRequestException: for invalid values
    """
    if isinstance(value, int) and not isinstance(value, bool):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if _SERIAL_DEC_RE.fullmatch(text):
            number = int(text, 10)
        elif _SERIAL_HEX_RE.fullmatch(text):
            number = int(text[2:], 16)
        else:
            raise errors.BadRequestException(
                "Invalid %s: %s" % (what, value[:64]))
    else:
        raise errors.BadRequestException("Invalid %s" % what)
    if not 0 <= number <= MAX_SERIAL:
        raise errors.BadRequestException("Invalid %s: %s"
                                         % (what, str(value)[:64]))
    return number


def _escape_rdn_value(value):
    """``LDAPUtil.escapeRDNValue(value, false)`` (Dogtag 11.9)."""
    out = []
    count = len(value)
    for index, char in enumerate(value):
        if char in _RDN_SPECIALS:
            if char == '\\' and index + 1 < count:
                if value[index + 1] not in _RDN_SPECIALS:
                    out.append('\\')
            else:
                out.append('\\')
        if char == '\r':
            out.append('0D')
        elif char == '\n':
            out.append('0A')
        else:
            out.append(char)
    return ''.join(out)


# ---------------------------------------------------------------------------
# Certificate search (CertSearchRequest / FilterBuilder)
# ---------------------------------------------------------------------------

_STRING_FIELDS = (
    'issuerDN', 'serialFrom', 'serialTo', 'eMail', 'commonName', 'userID',
    'orgUnit', 'org', 'locality', 'state', 'country', 'status',
    'revokedBy', 'revokedOnFrom', 'revokedOnTo', 'revocationReason',
    'issuedBy', 'issuedOnFrom', 'issuedOnTo', 'validNotBeforeFrom',
    'validNotBeforeTo', 'validNotAfterFrom', 'validNotAfterTo',
    'validityOperation', 'certTypeSubEmailCA', 'certTypeSubSSLCA',
    'certTypeSecureEmail', 'certTypeSSLClient', 'certTypeSSLServer',
)
_BOOL_FIELDS = (
    'serialNumberRangeInUse', 'subjectInUse', 'matchExactly',
    'revokedByInUse', 'revokedOnInUse', 'revocationReasonInUse',
    'issuedByInUse', 'issuedOnInUse', 'validNotBeforeInUse',
    'validNotAfterInUse', 'validityLengthInUse', 'certTypeInUse',
)
#: Java Integer / Long fields
_INT_FIELDS = {
    'validityCount': (-(1 << 31), (1 << 31) - 1),
    'validityUnit': (-(1 << 63), (1 << 63) - 1),
}
_ALL_FIELDS = frozenset(_STRING_FIELDS + _BOOL_FIELDS + tuple(_INT_FIELDS))

#: subject AVA criteria in FilterBuilder order
_SUBJECT_AVAS = (
    ('eMail', 'E'), ('commonName', 'CN'), ('userID', 'UID'),
    ('orgUnit', 'OU'), ('org', 'O'), ('locality', 'L'), ('state', 'ST'),
    ('country', 'C'),
)
#: certType criterion -> NS cert type label (X509CertImplMapper)
_CERT_TYPES = (
    ('certTypeSSLClient', 'SSLClient'),
    ('certTypeSSLServer', 'SSLServer'),
    ('certTypeSecureEmail', 'Email'),
    ('certTypeSubSSLCA', 'SSLCA'),
    ('certTypeSubEmailCA', 'EmailCA'),
)
_VALIDITY_OPERATIONS = ('<=', '>=', '=')


def _bad(field, value=None):
    if value is None:
        return errors.BadRequestException("Invalid search criterion: %s"
                                          % field)
    return errors.BadRequestException("Invalid search criterion %s: %s"
                                      % (field, str(value)[:64]))


def _coerce_string(field, value):
    if value is None:
        return None
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, int):
        return str(value)
    if not isinstance(value, str):
        raise _bad(field)
    if len(value) > MAX_CRITERION_LENGTH or '\x00' in value:
        raise _bad(field)
    return value


def _coerce_bool(field, value):
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ('true',
                                                             'false'):
        return value.strip().lower() == 'true'
    raise _bad(field, value)


def _coerce_int(field, value):
    if value is None:
        return None
    low, high = _INT_FIELDS[field]
    if isinstance(value, bool):
        raise _bad(field, value)
    if isinstance(value, str):
        if not re.fullmatch(r'-?[0-9]{1,19}', value.strip(), re.ASCII):
            raise _bad(field, value)
        value = int(value.strip())
    if not isinstance(value, int) or not low <= value <= high:
        raise _bad(field, value)
    return value


class CertSearchCriteria:
    """Validated Dogtag ``CertSearchRequest`` (section 9.4.4 keys).

    Keyword arguments use the camelCase JSON names. String fields accept
    str or int, flags accept bool or ``"true"``/``"false"``.
    """

    __slots__ = ('_values',)

    def __init__(self, **criteria):
        values = {}
        for key, value in criteria.items():
            if key not in _ALL_FIELDS:
                raise errors.CAValueError("unknown search criterion %r"
                                          % key)
            if key in _BOOL_FIELDS:
                values[key] = _coerce_bool(key, value)
            elif key in _INT_FIELDS:
                values[key] = _coerce_int(key, value)
            else:
                values[key] = _coerce_string(key, value)
        object.__setattr__(self, '_values', values)

    @classmethod
    def from_json(cls, obj):
        """Build criteria from the JSON body of ``POST /certs/search``.

        Unknown keys are ignored (Dogtag/Jackson behaviour; IPA 4.12
        sends ``issuerInUse``).

        :raises BadRequestException: for invalid types or values
        """
        if obj is None:
            obj = {}
        if not isinstance(obj, dict):
            raise errors.BadRequestException("Invalid search request")
        if len(obj) > MAX_CRITERIA_KEYS:
            raise errors.BadRequestException("Too many search criteria")
        known = {}
        for key, value in obj.items():
            if not isinstance(key, str):
                raise errors.BadRequestException("Invalid search request")
            if key in _ALL_FIELDS:
                known[key] = value
            else:
                logger.debug("ignoring unknown search criterion %r",
                             key[:64])
        try:
            criteria = cls(**known)
        except errors.CAValueError as e:
            raise errors.BadRequestException(str(e))
        # syntax checks of every value used in a filter (fail early)
        cert_search_filter(criteria, codec.UTC)
        return criteria

    def __getattr__(self, name):
        if name in _BOOL_FIELDS:
            return self._values.get(name, False)
        if name in _ALL_FIELDS:
            return self._values.get(name)
        raise AttributeError(name)

    def __setattr__(self, name, value):
        raise AttributeError("CertSearchCriteria is read-only")

    def as_dict(self):
        """Return the criteria that were set (camelCase keys)."""
        return dict(self._values)

    def __repr__(self):
        return 'CertSearchCriteria(%r)' % (self._values,)

    def is_empty(self):
        """True when no criterion is in use."""
        return not _cert_filter_parts(self, codec.UTC, ())


def _date_bound(field, value, adjustment, tz):
    if value is None or value == '':
        return None
    text = value.strip()
    if not _EPOCH_MS_RE.fullmatch(text):
        raise _bad(field, value)
    try:
        moment = clock_mod.from_epoch_ms(int(text) + adjustment)
        return codec.date_to_db(moment, tz)
    except (OverflowError, ValueError, errors.CAValueError):
        raise _bad(field, value)


def _date_filters(attr, criteria, from_field, to_field, tz):
    parts = []
    lower = _date_bound(from_field, getattr(criteria, from_field), 0, tz)
    if lower is not None:
        parts.append('(%s>=%s)' % (attr, escape(lower)))
    upper = _date_bound(to_field, getattr(criteria, to_field),
                        END_OF_DAY_MS, tz)
    if upper is not None:
        parts.append('(%s<=%s)' % (attr, escape(upper)))
    return parts


def _reason_filter(reason):
    """Exact reason match, with or without a following extension.

    Dogtag maps ``x509cert.certRevoInfo=<n>`` to the final-substring
    filter ``revInfo=*;CRLReasonExtension=<n>``, which misses records with
    an ``InvalidityDateExtension``; ng also matches those.
    """
    token = ';CRLReasonExtension=%d' % reason
    return f_or('(revInfo=*%s)' % escape(token),
                '(revInfo=*%s;*)' % escape(token))


def _known_issuer(issued_by, known_issuer_dns):
    if not known_issuer_dns:
        return None
    try:
        wanted = DN(issued_by)
    except (ValueError, TypeError):
        return None
    if not len(wanted):
        return None
    for candidate in known_issuer_dns:
        try:
            if DN(candidate) == wanted:
                return candidate
        except (ValueError, TypeError):
            continue
    return None


def _cert_filter_parts(criteria, tz, known_issuer_dns):
    parts = []
    # issuer DN
    if criteria.issuerDN:
        parts.append(f_eq('issuerName', criteria.issuerDN))
    # serial number range (applied whenever present, like FilterBuilder)
    if criteria.serialFrom:
        parts.append(f_ge('serialno', codec.bigint_to_db(
            parse_serial(criteria.serialFrom, 'serialFrom'))))
    if criteria.serialTo:
        parts.append(f_le('serialno', codec.bigint_to_db(
            parse_serial(criteria.serialTo, 'serialTo'))))
    # subject
    if criteria.subjectInUse:
        avas = []
        for field, keyword in _SUBJECT_AVAS:
            value = getattr(criteria, field)
            if not value:
                continue
            ava = escape(_escape_rdn_value(value))
            if criteria.matchExactly:
                avas.append('(|(subjectName=*%s=%s,*)(subjectName=*%s=%s))'
                            % (keyword, ava, keyword, ava))
            else:
                avas.append('(subjectName=*%s=*%s*)' % (keyword, ava))
        if not avas:
            parts.append(f_present('subjectName'))
        elif criteria.matchExactly:
            parts.append('(&%s)' % ''.join(avas))
        else:
            parts.append('(|%s)' % ''.join(avas))
    # status
    if criteria.status:
        parts.append(f_eq('certStatus', criteria.status))
    # revoked by
    if criteria.revokedByInUse:
        if criteria.revokedBy:
            parts.append(f_eq('revokedBy', criteria.revokedBy))
        else:
            parts.append(f_present('revokedBy'))
    # revoked on
    if criteria.revokedOnInUse:
        parts.extend(_date_filters('revokedOn', criteria, 'revokedOnFrom',
                                   'revokedOnTo', tz))
    # revocation reason
    if criteria.revocationReasonInUse and \
            criteria.revocationReason is not None:
        tokens = [t.strip() for t in criteria.revocationReason.split(',')
                  if t.strip()]
        reasons = []
        for token in tokens:
            if not _REASON_TOKEN_RE.fullmatch(token) or \
                    int(token) not in constants.REVOCATION_REASONS:
                raise _bad('revocationReason', criteria.revocationReason)
            reasons.append(_reason_filter(int(token)))
        if reasons:
            parts.append(f_or(*reasons))
    # issued by (with the issuer DN compatibility rule, design 9.4.4)
    if criteria.issuedByInUse:
        if criteria.issuedBy:
            issuer = _known_issuer(criteria.issuedBy, known_issuer_dns)
            if issuer is not None:
                parts.append(f_eq('issuerName', issuer))
            else:
                parts.append(f_eq('issuedBy', criteria.issuedBy))
        else:
            parts.append(f_present('issuedBy'))
    # issued on
    if criteria.issuedOnInUse:
        parts.extend(_date_filters('dateOfCreate', criteria, 'issuedOnFrom',
                                   'issuedOnTo', tz))
    # validity
    if criteria.validNotBeforeInUse:
        parts.extend(_date_filters('notBefore', criteria,
                                   'validNotBeforeFrom', 'validNotBeforeTo',
                                   tz))
    if criteria.validNotAfterInUse:
        parts.extend(_date_filters('notAfter', criteria,
                                   'validNotAfterFrom', 'validNotAfterTo',
                                   tz))
    # validity length
    if criteria.validityLengthInUse:
        operation = criteria.validityOperation
        count = criteria.validityCount
        unit = criteria.validityUnit
        if operation not in _VALIDITY_OPERATIONS:
            raise _bad('validityOperation', operation)
        if count is None or unit is None:
            raise _bad('validityCount')
        try:
            length = codec.long_to_db(count * unit)
        except errors.CAValueError:
            raise _bad('validityCount')
        parts.append('(duration%s%s)' % (operation, escape(length)))
    # certificate type (Netscape cert type extension)
    if criteria.certTypeInUse:
        for field, label in _CERT_TYPES:
            value = getattr(criteria, field)
            if value not in ('on', 'off'):
                continue
            parts.append('(extension=%s;*%s=%s*)' % (
                escape(constants.OID_NS_CERT_TYPE), label,
                'true' if value == 'on' else 'false'))
    return parts


def cert_search_filter(criteria, tz, known_issuer_dns=()):
    """Translate :class:`CertSearchCriteria` to an LDAP filter string.

    :param tz: tzinfo for DateMapper comparisons
    :param known_issuer_dns: Dogtag DN strings of known authorities; an
        ``issuedBy`` equal to one of them is treated as ``issuerDN``
    :raises BadRequestException: for invalid criteria values
    """
    if not isinstance(criteria, CertSearchCriteria):
        raise errors.CAValueError("criteria must be CertSearchCriteria")
    parts = _cert_filter_parts(criteria, tz, tuple(known_issuer_dns))
    if not parts:
        return '(certstatus=*)'
    return f_and(*parts)


def key_search_filter(client_key_id=None, status=None, owner=None,
                      realm=None):
    """KRA key search filter (``KeyProcessor.createSearchFilter``).

    Without *realm*, records carrying a realm are excluded.
    """
    for what, value in (('client_key_id', client_key_id),
                        ('status', status), ('owner', owner),
                        ('realm', realm)):
        if value is not None and (not isinstance(value, str) or not value
                                  or len(value) > MAX_CRITERION_LENGTH):
            raise errors.CAValueError("invalid %s" % what)
    parts = []
    if client_key_id is None and status is None and owner is None:
        parts.append(f_present('serialno'))
    if owner is not None:
        parts.append(f_eq('ownerName', owner))
    if status is not None:
        parts.append(f_eq('status', status))
    if client_key_id is not None:
        parts.append(f_eq('clientId', client_key_id))
    if realm is not None:
        parts.append(f_eq('realm', realm))
    else:
        parts.append(f_not(f_present('realm')))
    return f_and(*parts)


def request_search_filter(state=None, request_type=None):
    """Filter for request records by state and type."""
    parts = []
    if state is not None:
        if state not in constants.REQUEST_STATES:
            raise errors.CAValueError("invalid request state %r" % (state,))
        parts.append(f_eq('requestState', state))
    if request_type is not None:
        if not isinstance(request_type, str) or not request_type or \
                len(request_type) > 64:
            raise errors.CAValueError("invalid request type")
        parts.append(f_eq('requestType', request_type))
    if not parts:
        return f_present('requestState')
    return f_and(*parts)
