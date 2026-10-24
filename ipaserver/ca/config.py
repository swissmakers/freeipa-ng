#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Configuration of the native CA (``/etc/ipa/ca/ipa-ca.conf``).

The file is an INI file read without interpolation. Every section and key
is declared in :data:`SCHEMA`; unknown sections or keys are rejected so
that typos never go unnoticed. ``[global] realm``, ``domain``, ``host`` and
``basedn`` default to ``/etc/ipa/default.conf``. See
``doc/ng/ca-design.md`` section 6 for the meaning of every option.

The configuration object is immutable and safe to share between threads.
"""

import configparser
import datetime
import io
import ipaddress
import logging
import os
import re
import zoneinfo

from ipapython.dn import DN
from ipapython import ipaldap

from ipaserver.ca import constants
from ipaserver.ca.errors import ConfigError

logger = logging.getLogger(__name__)

DEFAULT_CONFIG_PATH = '/etc/ipa/ca/ipa-ca.conf'
DEFAULT_IPA_CONF = '/etc/ipa/default.conf'

_FALSE = frozenset(('false', 'no', 'off', '0'))
_TRUE = frozenset(('true', 'yes', 'on', '1'))
_DURATION_RE = re.compile(r'^\s*(\d+)\s*([smhd]?)\s*$', re.IGNORECASE)
_SIZE_RE = re.compile(r'^\s*(\d+)\s*(|k|kib|m|mib)\s*$', re.IGNORECASE)
_DAILY_RE = re.compile(r'^([01]?\d|2[0-3]):([0-5]\d)$')
_FQDN_RE = re.compile(
    r'^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+'
    r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$', re.IGNORECASE)
_DURATION_UNITS = {'': 1, 's': 1, 'm': 60, 'h': 3600, 'd': 86400}
_SIZE_UNITS = {'': 1, 'k': 1024, 'kib': 1024, 'm': 1048576, 'mib': 1048576}


# ---------------------------------------------------------------------------
# Value parsers (public: used by the CLI and installer)
# ---------------------------------------------------------------------------

def parse_bool(text):
    """Parse ``true|false|yes|no|on|off|1|0`` (case-insensitive)."""
    if isinstance(text, bool):
        return text
    value = str(text).strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise ValueError("invalid boolean %r" % (text,))


def parse_duration(text):
    """Parse a duration: integer seconds or a number with s/m/h/d suffix.

    :returns: int seconds (>= 0)
    """
    if isinstance(text, bool):
        raise ValueError("invalid duration %r" % (text,))
    if isinstance(text, int):
        if text < 0:
            raise ValueError("negative duration %r" % (text,))
        return text
    match = _DURATION_RE.match(str(text))
    if not match:
        raise ValueError("invalid duration %r" % (text,))
    return int(match.group(1)) * _DURATION_UNITS[match.group(2).lower()]


def parse_size(text):
    """Parse a size: integer bytes or a number with K/KiB/M/MiB suffix."""
    if isinstance(text, bool):
        raise ValueError("invalid size %r" % (text,))
    if isinstance(text, int):
        if text < 0:
            raise ValueError("negative size %r" % (text,))
        return text
    match = _SIZE_RE.match(str(text))
    if not match:
        raise ValueError("invalid size %r" % (text,))
    return int(match.group(1)) * _SIZE_UNITS[match.group(2).lower()]


def parse_list(text):
    """Parse a comma separated list; blanks stripped, empty items dropped.

    :returns: tuple of str
    """
    if isinstance(text, (list, tuple)):
        items = text
    else:
        items = str(text).split(',')
    return tuple(i.strip() for i in items if str(i).strip())


def parse_networks(text):
    """Parse a comma separated list of CIDR networks.

    :returns: tuple of :class:`ipaddress.IPv4Network`/``IPv6Network``
    """
    result = []
    for item in parse_list(text):
        try:
            result.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            raise ValueError("invalid network %r" % (item,))
    return tuple(result)


def parse_timezone(text):
    """Parse ``local``, ``UTC`` or an IANA time zone name.

    ``local`` resolves to the host zone (``/etc/localtime``), the zone the
    JVM of a Dogtag server uses for its ``DateMapper`` values.
    """
    value = str(text).strip()
    if not value:
        raise ValueError("empty time zone")
    if value.lower() == 'utc':
        return datetime.timezone.utc
    if value.lower() == 'local':
        tzname = os.environ.get('TZ', '').lstrip(':')
        if tzname:
            try:
                return zoneinfo.ZoneInfo(tzname)
            except (zoneinfo.ZoneInfoNotFoundError, ValueError):
                raise ValueError("invalid TZ environment value %r"
                                 % (tzname,))
        try:
            with open('/etc/localtime', 'rb') as f:
                return zoneinfo.ZoneInfo.from_file(f, key='localtime')
        except (OSError, ValueError):
            logger.debug("no /etc/localtime, assuming UTC")
            return datetime.timezone.utc
    try:
        return zoneinfo.ZoneInfo(value)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        raise ValueError("unknown time zone %r" % (text,))


def parse_daily_times(text):
    """Parse Dogtag ``dailyUpdates`` (``H:MM`` list, empty disables).

    :returns: sorted tuple of ``(hour, minute)``
    """
    result = set()
    for item in parse_list(text):
        match = _DAILY_RE.match(item)
        if not match:
            raise ValueError("invalid daily time %r" % (item,))
        result.add((int(match.group(1)), int(match.group(2))))
    return tuple(sorted(result))


def parse_cron(text):
    """Validate a 5-field cron expression of the Dogtag subset.

    Fields are ``*`` or comma separated integers: minute (0-59), hour
    (0-23), day of month (1-31), month (1-12), day of week (0-6, 0 is
    Sunday). An empty value means "no schedule".

    :returns: tuple of five tuples (``None`` for ``*``) or ``None``
    """
    value = str(text).strip()
    if not value:
        return None
    fields = value.split()
    if len(fields) != 5:
        raise ValueError("cron needs 5 fields: %r" % (text,))
    limits = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 6))
    result = []
    for field, (low, high) in zip(fields, limits):
        if field == '*':
            result.append(None)
            continue
        numbers = []
        for part in field.split(','):
            if not part.isdigit():
                raise ValueError("invalid cron field %r" % (field,))
            number = int(part)
            if not low <= number <= high:
                raise ValueError("cron value %d out of range" % number)
            numbers.append(number)
        result.append(tuple(sorted(set(numbers))))
    return tuple(result)


def _parse_str(text):
    return str(text).strip()


def _parse_path(text):
    value = str(text).strip()
    if value and not os.path.isabs(value):
        raise ValueError("path must be absolute: %r" % (text,))
    return value


def _parse_dn(text):
    value = str(text).strip()
    if not value:
        return None
    try:
        return DN(value)
    except ValueError:
        raise ValueError("invalid DN %r" % (text,))


def _parse_fqdn(text):
    value = str(text).strip().rstrip('.').lower()
    if not value:
        return ''
    if not _FQDN_RE.match(value):
        raise ValueError("invalid host name %r" % (text,))
    return value


def _parse_url(text):
    value = str(text).strip()
    if value and not re.match(r'^https?://[^\s/]+(/\S*)?$', value):
        raise ValueError("invalid URL %r" % (text,))
    return value.rstrip('/')


def _parse_addresses(text):
    result = []
    for item in parse_list(text):
        try:
            result.append(ipaddress.ip_address(item))
        except ValueError:
            raise ValueError("invalid IP address %r" % (item,))
    return tuple(result)


def _parse_ports(text):
    result = []
    for item in parse_list(text):
        if not item.isdigit() or not 1 <= int(item) <= 65535:
            raise ValueError("invalid port %r" % (item,))
        result.append(int(item))
    return tuple(result)


def _int_range(low, high):
    def parse(text):
        if isinstance(text, bool):
            raise ValueError("invalid integer %r" % (text,))
        try:
            value = int(str(text).strip())
        except ValueError:
            raise ValueError("invalid integer %r" % (text,))
        if not low <= value <= high:
            raise ValueError("%d not in [%d, %d]" % (value, low, high))
        return value
    return parse


def _duration_range(low, high):
    def parse(text):
        value = parse_duration(text)
        if not low <= value <= high:
            raise ValueError("duration %d s not in [%d, %d]"
                             % (value, low, high))
        return value
    return parse


def _choice(*choices):
    def parse(text):
        value = str(text).strip().lower()
        if value not in choices:
            raise ValueError("%r not one of %s" % (text, ', '.join(choices)))
        return value
    return parse


def _true_only(text):
    """A boolean that only accepts true (kept for configuration files
    translated from Dogtag; the alternative is not implemented)."""
    if not parse_bool(text):
        raise ValueError("only true is supported")
    return True


def _choice_list(*choices):
    def parse(text):
        values = tuple(v.lower() for v in parse_list(text))
        for value in values:
            if value not in choices:
                raise ValueError("%r not one of %s"
                                 % (value, ', '.join(choices)))
        if len(set(values)) != len(values):
            raise ValueError("duplicate values in %r" % (text,))
        return values
    return parse


def _signing_alg(text):
    value = str(text).strip()
    if value and not re.match(r'^[A-Za-z0-9/-]+$', value):
        raise ValueError("invalid signing algorithm %r" % (text,))
    return value


def _nickname(text):
    value = str(text).strip()
    if not value or '\n' in value:
        raise ValueError("invalid nickname %r" % (text,))
    return value


def _token_name(text):
    value = str(text).strip()
    if not value or ':' in value or ';' in value:
        raise ValueError("invalid token name %r" % (text,))
    return value


def _uid(text):
    value = str(text).strip()
    if not re.match(r'^[A-Za-z0-9._-]+$', value):
        raise ValueError("invalid uid %r" % (text,))
    return value


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

class Option:
    """Declaration of one configuration option.

    :param parser: callable converting the text value
    :param default: default text (parsed like a configured value), or
        ``None`` for options that must come from default.conf or the file
    """

    __slots__ = ('parser', 'default')

    def __init__(self, parser, default):
        self.parser = parser
        self.default = default

    def __setattr__(self, name, value):
        if hasattr(self, name):
            raise AttributeError("Option is immutable")
        object.__setattr__(self, name, value)


_O = Option

_DENY_NETWORKS = ('0.0.0.0/8,127.0.0.0/8,169.254.0.0/16,224.0.0.0/4,'
                  '240.0.0.0/4,255.255.255.255/32,::/128,::1/128,'
                  'fe80::/10,ff00::/8')

#: section -> key -> Option (``doc/ng/ca-design.md`` section 6)
SCHEMA = {
    'global': {
        'realm': _O(_parse_str, None),
        'domain': _O(_parse_fqdn, None),
        'host': _O(_parse_fqdn, None),
        'basedn': _O(_parse_dn, None),
        'subject_base': _O(_parse_dn, ''),
        'ca_record': _O(_parse_str, constants.IPA_CA_RECORD),
        'dogtag_timezone': _O(parse_timezone, 'local'),
        'timezone_check': _O(_choice('enforce', 'warn', 'off'), 'enforce'),
        'ldap_uri': _O(_parse_str, ''),
        'ldap_pool_size': _O(_int_range(1, 64), '8'),
        'ldap_timeout': _O(_duration_range(1, 600), '30'),
        'debug': _O(parse_bool, 'false'),
    },
    'paths': {
        'config_dir': _O(_parse_path, '/etc/ipa/ca'),
        'state_dir': _O(_parse_path, '/var/lib/ipa/ca'),
        'token_dir': _O(_parse_path, '/var/lib/ipa/ca/alias'),
        'password_file': _O(_parse_path, '/var/lib/ipa/ca/password.conf'),
        'token_generation_file': _O(_parse_path,
                                    '/var/lib/ipa/ca/token.generation'),
        'run_dir': _O(_parse_path, '/run/ipa-ca'),
        'log_dir': _O(_parse_path, '/var/log/ipa-ca'),
        'audit_log': _O(_parse_path, '/var/log/ipa-ca/audit.log'),
        'publish_dir': _O(_parse_path, '/var/lib/ipa/pki-ca/publish'),
        'ca_bundle': _O(_parse_path, '/etc/ipa/ca.crt'),
        'ra_agent_cert': _O(_parse_path, '/var/lib/ipa/ra-agent.pem'),
        'ra_agent_key': _O(_parse_path, '/var/lib/ipa/ra-agent.key'),
        'keytab': _O(_parse_path, '/var/lib/ipa/ca/ipa-ca.keytab'),
        'custodia_keys': _O(_parse_path, '/var/lib/ipa/ca/ipa-ca.keys'),
    },
    'token': {
        'type': _O(_choice('nss', 'pkcs11'), 'nss'),
        'module': _O(_parse_path, ''),
        'token_name': _O(_token_name, 'internal'),
        'session_pool_size': _O(_int_range(1, 64), '8'),
        'reload_check_interval': _O(_duration_range(0, 3600), '5'),
    },
    'ca': {
        'signing_algorithm': _O(_signing_alg, 'SHA256withRSA'),
        'id_collision_retries': _O(_int_range(1, 100), '10'),
        'enable_past_ca_time': _O(parse_bool, 'false'),
        'enable_past_ca_time_ca_cert': _O(parse_bool, 'false'),
        'request_verify': _O(parse_bool, 'true'),
        'default_ocsp_uri': _O(_parse_url, ''),
        'cert_status_update_interval': _O(_duration_range(0, 86400 * 30),
                                          '600'),
        'transit_max_records': _O(_int_range(1, 100000000), '1000000'),
        'transit_page_size': _O(_int_range(1, 10000), '200'),
        'search_size_limit': _O(_int_range(1, 10000000), '100000'),
        'search_time_limit': _O(_duration_range(1, 3600), '30'),
        # 0: the agent's user entry and groups are read on every request
        # like Dogtag, so userstate and group changes made by another
        # process or server apply at once (T1-R3-01 review)
        'agent_cache_ttl': _O(_duration_range(0, 3600), '0'),
        # accepted for existing configurations, unused: every profile
        # lookup reads the entry (T1-R3-01)
        'profile_cache_ttl': _O(_duration_range(0, 3600), '10'),
        'authority_cache_ttl': _O(_duration_range(0, 3600), '10'),
        'revoke_ca_endpoint': _O(parse_bool, 'true'),
    },
    'crl': {
        'allow_generation': _O(parse_bool, 'true'),
        'signing_algorithm': _O(_signing_alg, ''),
        'daily_updates': _O(parse_daily_times, '1:00'),
        'update_interval': _O(_duration_range(0, 86400 * 31), '240m'),
        'next_update_grace_period': _O(_duration_range(0, 86400 * 31), '0'),
        'include_expired_certs': _O(parse_bool, 'false'),
        'page_size': _O(_int_range(1, 10000), '100'),
        'publish': _O(parse_bool, 'true'),
        'latest_link': _O(parse_bool, 'true'),
        'link_extension': _O(_choice('bin', 'crl', 'der'), 'bin'),
        'timestamp': _O(_choice('local', 'utc'), 'local'),
        'max_published': _O(_int_range(0, 1000000), '0'),
        'check_interval': _O(_duration_range(1, 86400), '60'),
        'takeover_quiet_period': _O(_duration_range(0, 86400 * 30), '24h'),
        'ext_authority_key_identifier': _O(parse_bool, 'true'),
        'ext_crl_number': _O(parse_bool, 'true'),
        'ext_crl_reason': _O(parse_bool, 'true'),
        'ext_invalidity_date': _O(parse_bool, 'true'),
        'ext_issuing_distribution_point': _O(parse_bool, 'false'),
    },
    'ocsp': {
        'enabled': _O(parse_bool, 'true'),
        'max_request_size': _O(parse_size, '5000'),
        'max_cert_ids': _O(_int_range(1, 1000), '64'),
        'responder_id': _O(_choice('by_key', 'by_name'), 'by_key'),
        'signing_algorithm': _O(_signing_alg, ''),
        'include_next_update': _O(parse_bool, 'false'),
        'next_update': _O(_duration_range(0, 86400 * 31), '0'),
        'cache_ttl': _O(_duration_range(0, 86400), '0'),
        'cache_size': _O(_int_range(1, 1000000), '10000'),
        # one slot per mod_wsgi thread of the ipa-ca daemon (16, design
        # 9.9): a burst waits up to queue_timeout for a slot before the
        # answer is tryLater (T9-F1: 8 slots answered tryLater at once)
        'max_concurrent': _O(_int_range(1, 256), '16'),
        'queue_timeout': _O(_duration_range(0, 60), '2'),
        'reject_algorithms': _O(parse_list, ''),
        'http_cache_headers': _O(parse_bool, 'false'),
    },
    'acme': {
        'base_url': _O(_parse_url, ''),
        'profile': _O(_parse_str, constants.PROFILE_ACME_SERVER_CERT),
        'wildcard': _O(parse_bool, 'false'),
        'nonce_retention': _O(_duration_range(1, 86400), '30m'),
        'max_nonces': _O(_int_range(100, 10000000), '100000'),
        'dogtag_compatible_keys': _O(_choice('auto', 'true', 'false'),
                                     'auto'),
        'dns01_nameservers': _O(_parse_addresses, ''),
        'authorization_retention': _O(_duration_range(1, 86400 * 365),
                                      '30m'),
        'valid_authorization_retention': _O(
            _duration_range(1, 86400 * 365), '30m'),
        'order_retention': _O(_duration_range(1, 86400 * 365), '30m'),
        'certificate_retention': _O(_duration_range(1, 86400 * 3650),
                                    '30d'),
        'max_jws_size': _O(parse_size, '64K'),
        'http01_timeout': _O(_duration_range(1, 120), '10'),
        'http01_max_redirects': _O(_int_range(0, 10), '5'),
        'http01_max_body': _O(parse_size, '8192'),
        'http01_redirect_ports': _O(_parse_ports, '80,443'),
        'dns01_timeout': _O(_duration_range(1, 120), '10'),
        'dns01_max_records': _O(_int_range(1, 1000), '100'),
        # validations hold a request thread (D-CA-21); keep it well
        # below the mod_wsgi threads of the ipa-ca daemon (16, design 9.9)
        'max_concurrent_validations': _O(_int_range(1, 64), '4'),
        'validation_deny_networks': _O(parse_networks, _DENY_NETWORKS),
        'validation_allow_networks': _O(parse_networks, ''),
        # Dogtag validated http-01 against the CA server itself (certbot
        # on an IPA server); loopback, link-local and unspecified
        # addresses stay refused by validation_deny_networks (T4-F2)
        'validation_deny_self': _O(parse_bool, 'false'),
        'maintenance_interval': _O(_duration_range(10, 86400), '5m'),
    },
    'kra': {
        'storage_session_key_wrap': _O(_choice('rsa', 'rsa-oaep'), 'rsa'),
        'transport_padding': _O(_choice_list('oaep', 'pkcs1v15'),
                                'oaep,pkcs1v15'),
        'oaep_hashes': _O(_choice_list('sha256', 'sha1'), 'sha256,sha1'),
        'allow_des3': _O(parse_bool, 'true'),
        'max_data_size': _O(parse_size, '2M'),
        # kra.ephemeralRequests: the native KRA writes no request records
        'ephemeral_requests': _O(_true_only, 'true'),
    },
    'worker': {
        'lwca_renewal_check_interval': _O(_duration_range(60, 86400 * 7),
                                          '1h'),
        'lwca_renewal_threshold': _O(_duration_range(86400, 86400 * 365),
                                     '28d'),
        'lwca_key_sync_interval': _O(_duration_range(5, 86400), '60'),
        'lwca_key_sync_max_backoff': _O(_duration_range(5, 86400), '1h'),
        'jitter': _O(_duration_range(0, 3600), '30'),
        'orphan_key_grace': _O(_duration_range(60, 86400 * 30), '10m'),
    },
    'pruning': {
        'enabled': _O(parse_bool, 'false'),
        'schedule': _O(parse_cron, ''),
        'cert_retention': _O(_duration_range(86400, 86400 * 36500), '30d'),
        'request_retention': _O(_duration_range(86400, 86400 * 36500),
                                '30d'),
        'cert_search_size_limit': _O(_int_range(1, 1000000), '1000'),
        'cert_search_time_limit': _O(_duration_range(0, 86400), '0'),
        'request_search_size_limit': _O(_int_range(1, 1000000), '1000'),
        'request_search_time_limit': _O(_duration_range(0, 86400), '0'),
        'owner': _O(_uid, constants.RA_AGENT_UID),
    },
    'web': {
        'max_body': _O(parse_size, '256K'),
        'max_body_kra': _O(parse_size, '4M'),
        'max_body_acme': _O(parse_size, '64K'),
        'session_cookie': _O(_uid, 'JSESSIONID'),
        'pretty_json': _O(parse_bool, 'true'),
    },
    'audit': {
        'enabled': _O(parse_bool, 'true'),
        'signed': _O(parse_bool, 'true'),
        'signing_nickname': _O(_nickname,
                               constants.CA_AUDIT_SIGNING_NICKNAME),
        'sign_interval': _O(_duration_range(1, 86400), '60'),
        'sign_every': _O(_int_range(1, 100000), '100'),
    },
}

#: attribute name used for each section on :class:`CAConfig`
SECTION_ATTRIBUTES = {'global': 'general'}

_DEFAULT_CONF_KEYS = ('realm', 'domain', 'host', 'basedn')


class Section:
    """Read-only view of one configuration section.

    Values are accessible as attributes and items.
    """

    __slots__ = ('_name', '_values')

    def __init__(self, name, values):
        object.__setattr__(self, '_name', name)
        object.__setattr__(self, '_values', dict(values))

    @property
    def name(self):
        """Section name as used in the INI file."""
        return self._name

    def __getattr__(self, key):
        try:
            return self._values[key]
        except KeyError:
            raise AttributeError("[%s] has no option %r" % (self._name, key))

    def __getitem__(self, key):
        return self._values[key]

    def __contains__(self, key):
        return key in self._values

    def __iter__(self):
        return iter(sorted(self._values))

    def __setattr__(self, key, value):
        raise AttributeError("configuration is read-only")

    def __delattr__(self, key):
        raise AttributeError("configuration is read-only")

    def get(self, key, default=None):
        """Return the value of *key* or *default*."""
        return self._values.get(key, default)

    def as_dict(self):
        """Return a copy of the values."""
        return dict(self._values)

    def __repr__(self):
        return 'Section(%r)' % self._name


class CAConfig:
    """Validated, immutable CA configuration.

    Sections are attributes named like the INI sections, except
    ``[global]`` which is available as :attr:`general`.
    """

    def __init__(self, sections, source_path=None):
        """
        :param sections: dict section name -> dict of parsed values
        :param source_path: file the values were read from (or None)
        """
        missing = set(SCHEMA) - set(sections)
        if missing:
            raise ConfigError("missing sections: %s"
                              % ', '.join(sorted(missing)))
        values = {}
        for name, items in sections.items():
            if name not in SCHEMA:
                raise ConfigError("unknown section [%s]" % name,
                                  section=name)
            values[name] = Section(name, items)
        object.__setattr__(self, '_sections', values)
        object.__setattr__(self, 'source_path', source_path)

    def __getattr__(self, name):
        sections = object.__getattribute__(self, '_sections')
        if name == 'general':
            return sections['global']
        if name in sections and name != 'global':
            return sections[name]
        raise AttributeError("no configuration section %r" % name)

    def __setattr__(self, name, value):
        raise AttributeError("configuration is read-only")

    def section(self, name):
        """Return the :class:`Section` called *name* (INI name)."""
        try:
            return self._sections[name]
        except KeyError:
            raise ConfigError("unknown section [%s]" % name, section=name)

    @property
    def timezone(self):
        """tzinfo used for Dogtag ``DateMapper`` values."""
        return self._sections['global'].dogtag_timezone

    @property
    def ldap_uri(self):
        """LDAP URI (LDAPI socket of the realm unless configured)."""
        general = self._sections['global']
        if general.ldap_uri:
            return general.ldap_uri
        return ipaldap.realm_to_ldapi_uri(general.realm)

    @property
    def ocsp_url(self):
        """Default OCSP URL (``ca.defaultOcspUri``)."""
        ca = self._sections['ca']
        if ca.default_ocsp_uri:
            return ca.default_ocsp_uri
        general = self._sections['global']
        return constants.OCSP_URL_TEMPLATE.format(
            record=general.ca_record, domain=general.domain)

    @property
    def crl_url(self):
        """CRL distribution point URL of the IPA profiles."""
        general = self._sections['global']
        return constants.CRL_URL_TEMPLATE.format(
            record=general.ca_record, domain=general.domain)

    @property
    def acme_base_url(self):
        """Base URL of the ACME service (Dogtag engine.conf baseURL)."""
        acme = self._sections['acme']
        if acme.base_url:
            return acme.base_url
        return constants.ACME_URL_TEMPLATE.format(
            host=self._sections['global'].host)

    def as_dict(self):
        """Return ``{section: {key: value}}`` (parsed values)."""
        return {name: section.as_dict()
                for name, section in self._sections.items()}

    def __repr__(self):
        return 'CAConfig(%r)' % (self.source_path,)


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def _read_ini(text, origin):
    parser = configparser.RawConfigParser(
        interpolation=None, strict=True, empty_lines_in_values=False,
        default_section='__ipa_ca_no_default__')
    parser.optionxform = str.lower
    try:
        parser.read_string(text, source=origin)
    except configparser.Error as e:
        raise ConfigError("cannot parse %s: %s" % (origin, e))
    return parser


def _read_default_conf(path):
    if path is None:
        return {}
    try:
        with open(path, encoding='utf-8') as f:
            text = f.read()
    except FileNotFoundError:
        return {}
    except OSError as e:
        logger.debug("cannot read %s: %s", path, e)
        return {}
    parser = configparser.RawConfigParser(interpolation=None, strict=False)
    parser.optionxform = str.lower
    try:
        parser.read_string(text, source=path)
    except configparser.Error as e:
        logger.debug("cannot parse %s: %s", path, e)
        return {}
    if not parser.has_section('global'):
        return {}
    return {key: parser.get('global', key)
            for key in _DEFAULT_CONF_KEYS
            if parser.has_option('global', key)}


def _parse_option(section, key, text):
    option = SCHEMA[section][key]
    try:
        return option.parser(text)
    except ValueError as e:
        raise ConfigError("[%s] %s: %s" % (section, key, e),
                          section=section, key=key)


def load_config(path=DEFAULT_CONFIG_PATH, default_conf=DEFAULT_IPA_CONF,
                overrides=None, require_file=True):
    """Load, validate and return the CA configuration.

    :param path: ``ipa-ca.conf`` path, or None to use only defaults
    :param default_conf: ``/etc/ipa/default.conf`` path (realm, domain,
        host, basedn defaults) or None
    :param overrides: ``{section: {key: text}}`` applied last (tests,
        installer)
    :param require_file: raise when *path* does not exist
    :raises ConfigError: on any invalid, unknown or missing value
    """
    raw = {name: {} for name in SCHEMA}
    for key, value in _read_default_conf(default_conf).items():
        raw['global'][key] = value

    source = None
    if path is not None:
        try:
            with open(path, encoding='utf-8') as f:
                text = f.read()
            source = path
        except FileNotFoundError:
            if require_file:
                raise ConfigError("configuration file %s not found" % path)
            text = ''
        except (OSError, UnicodeDecodeError) as e:
            raise ConfigError("cannot read %s: %s" % (path, e))
        parser = _read_ini(text, path)
        for section in parser.sections():
            if section not in SCHEMA:
                raise ConfigError("unknown section [%s] in %s"
                                  % (section, path), section=section)
            for key, value in parser.items(section):
                if key not in SCHEMA[section]:
                    raise ConfigError("unknown option %s in [%s] of %s"
                                      % (key, section, path),
                                      section=section, key=key)
                raw[section][key] = value

    for section, items in (overrides or {}).items():
        if section not in SCHEMA:
            raise ConfigError("unknown section [%s]" % section,
                              section=section)
        for key, value in items.items():
            if key not in SCHEMA[section]:
                raise ConfigError("unknown option %s in [%s]"
                                  % (key, section), section=section,
                                  key=key)
            raw[section][key] = value

    parsed = {}
    for section, options in SCHEMA.items():
        values = {}
        for key, option in options.items():
            if key in raw[section]:
                values[key] = _parse_option(section, key,
                                            raw[section][key])
            elif option.default is None:
                raise ConfigError(
                    "[%s] %s is required (not in %s nor %s)"
                    % (section, key, path, default_conf),
                    section=section, key=key)
            else:
                values[key] = _parse_option(section, key, option.default)
        parsed[section] = values

    general = parsed['global']
    if not general['realm'] or not general['domain'] or \
            not general['host'] or general['basedn'] is None:
        raise ConfigError("[global] realm, domain, host and basedn are "
                          "required", section='global')
    if general['realm'] != general['realm'].upper():
        raise ConfigError("[global] realm must be upper case",
                          section='global', key='realm')
    token = parsed['token']
    if token['type'] == 'pkcs11' and not token['module']:
        raise ConfigError("[token] module is required for type pkcs11",
                          section='token', key='module')
    return CAConfig(parsed, source_path=source)


def _format_value(value):
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, (list, tuple)):
        return ','.join(_format_value(v) for v in value)
    if isinstance(value, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return str(value)
    if value is None:
        return ''
    text = str(value)
    if '\n' in text or '\r' in text:
        raise ConfigError("value must be a single line: %r" % (text,))
    return text


def _format_option(section, key, value):
    parser = SCHEMA[section][key].parser
    if isinstance(value, str):
        return _format_value(value)
    if parser is parse_daily_times:
        return ','.join('%d:%02d' % (h, m) for h, m in value)
    if parser is parse_cron:
        if value is None:
            return ''
        return ' '.join('*' if f is None else ','.join(str(n) for n in f)
                        for f in value)
    if parser is parse_timezone:
        if value is datetime.timezone.utc:
            return 'UTC'
        name = getattr(value, 'key', None)
        if name == 'localtime':
            return 'local'
        if not name:
            raise ConfigError("cannot render time zone %r" % (value,),
                              section=section, key=key)
        return name
    return _format_value(value)


def render_config(values):
    """Render ``{section: {key: value}}`` as INI text (sorted, validated).

    Values may be text or Python values (bool, int, tuples). Keys and
    sections are validated against :data:`SCHEMA`; the result parses with
    :func:`load_config`.
    """
    out = io.StringIO()
    out.write('# ipa-ca.conf, written by the freeipa-ng installer\n')
    for section in sorted(values):
        if section not in SCHEMA:
            raise ConfigError("unknown section [%s]" % section,
                              section=section)
        items = values[section]
        out.write('\n[%s]\n' % section)
        for key in sorted(items):
            if key not in SCHEMA[section]:
                raise ConfigError("unknown option %s in [%s]"
                                  % (key, section), section=section,
                                  key=key)
            text = _format_option(section, key, items[key])
            _parse_option(section, key, text)
            out.write('%s = %s\n' % (key, text))
    return out.getvalue()
