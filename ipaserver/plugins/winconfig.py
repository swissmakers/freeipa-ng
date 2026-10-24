#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

import datetime
import logging
import re
from urllib.parse import urlparse

from ipalib import api, errors
from ipalib import Bool, Flag, Int, Str, StrEnum
from ipalib import _
from ipalib.plugable import Registry
from ipalib.request import context
from ipalib.util import validate_hostname
from ipapython.dn import DN

from . import winbase
from . import wincrypto
from .baseldap import LDAPObject, LDAPRetrieve, LDAPUpdate

__doc__ = _("""
Windows integration configuration

Realm-wide settings for Windows hosts: KDCs and KDC proxy, NTP, Kerberos
enctypes, the check-in interval, Windows HBAC enforcement, local account
limits, LAPS, BitLocker escrow, escrow key handling, enrollment token
lifetimes, DNS registration and the agent update channel.

EXAMPLES:

 Show the configuration:
   ipa winconfig-show

 Switch Windows HBAC at the KDC to audit-only mode:
   ipa winconfig-mod --hbac-enforce=FALSE

 Rotate the LAPS password every 14 days and 4 hours after a reveal:
   ipa winconfig-mod --laps-max-age=14 --laps-post-reveal-rotation=4

 Keep the escrow private key offline:
   ipa winconfig-mod --escrow-mode=offline --escrow-public-key="$(cat pub.pem)"

 Rotate the escrow key:
   ipa winconfig-mod --rotate-escrow-key
""")

logger = logging.getLogger(__name__)

register = Registry()

topic = 'windows'

#: Selected key IDs: written only by the key operations of winconfig_mod
KEY_ID_ATTRS = ('fngwinescrowkeyid', 'fngwinenrollkeyid')

_SEMVER_RE = re.compile(r'^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$')
_UPDATE_SHA_RE = re.compile(r'^(x64|arm64):[0-9a-f]{64}$')

_CONFIG_PERMISSION_ATTRS = set(winbase.CONFIG_ATTRS)


def validate_https_url(ugettext, value):
    parsed = urlparse(value)
    if parsed.scheme != 'https' or not parsed.hostname:
        return _('must be an https:// URL')
    return None


def validate_fqdn(ugettext, value):
    try:
        validate_hostname(value, check_fqdn=True)
    except ValueError as e:
        return str(e)
    return None


def validate_laps_account(ugettext, value):
    if not winbase.is_valid_local_name(value):
        return _('is not a valid local account name')
    if value.lower() in winbase.RESERVED_LOCAL_NAMES - {'administrator'}:
        return _('must not be a built-in account or group name')
    return None


def validate_semver(ugettext, value):
    if not _SEMVER_RE.match(value):
        return _('must be a version number like 1.0.3')
    return None


def validate_update_sha(ugettext, value):
    if not _UPDATE_SHA_RE.match(value):
        return _('must be <x64|arm64>:<64 lowercase hex digits>')
    return None


# ---------------------------------------------------------------------------
# Key entries (cn=keys,cn=windows,cn=etc)
# ---------------------------------------------------------------------------

def keys_base():
    return DN(winbase.CONTAINER_WINKEYS, api.env.basedn)


def key_dn(kid):
    return DN(('cn', kid), keys_base())


def get_public_key(conn, kid, purpose):
    """Public JWK (jwcrypto) of key *kid*; raises NotFound/CryptoError."""
    entry = conn.get_entry(key_dn(kid), ['fngwinkeypurpose',
                                         'fngwinkeypublic'])
    if winbase.single(entry, 'fngwinkeypurpose') != purpose:
        raise errors.NotFound(reason=_('key %s has another purpose') % kid)
    return wincrypto.load_public_key(
        winbase.single(entry, 'fngwinkeypublic'), purpose)


def get_private_key(conn, kid, purpose):
    """Private key *kid* (only readable by fng-winenroll, ACI A1).

    Returns None for a public-only (offline) key.
    """
    entry = conn.get_entry(key_dn(kid), ['fngwinkeypurpose',
                                         'fngwinkeyprivate'])
    if winbase.single(entry, 'fngwinkeypurpose') != purpose:
        raise errors.NotFound(reason=_('key %s has another purpose') % kid)
    der = winbase.single(entry, 'fngwinkeyprivate')
    if not der:
        return None
    key = wincrypto.load_private_key(der, purpose)
    if wincrypto.key_id(key) != kid:
        raise wincrypto.CryptoError('stored key does not match its kid')
    return key


def known_key_ids(conn, purpose):
    try:
        entries, _truncated = conn.find_entries(
            conn.make_filter({'objectclass': 'fngwinkey',
                              'fngwinkeypurpose': purpose},
                             rules=conn.MATCH_ALL),
            ['cn'], keys_base(), scope=conn.SCOPE_ONELEVEL)
    except errors.NotFound:
        return set()
    return {str(winbase.single(e, 'cn')) for e in entries}


def store_key(client, key, purpose, with_private=True):
    """Add a key entry as fng-winenroll (A2 allows only that identity)."""
    attrs = wincrypto.key_entry_attrs(key, purpose,
                                      with_private=with_private)
    kid = wincrypto.key_id(key)
    entry = client.make_entry(key_dn(kid), attrs)
    try:
        client.add_entry(entry)
    except errors.DuplicateEntry:
        pass
    return kid


def select_key(client, purpose, kid):
    attr = ('fngWinEscrowKeyId' if purpose == wincrypto.KEY_PURPOSE_ESCROW
            else 'fngWinEnrollKeyId')
    winbase.replace(client, winbase.config_dn(), {attr: [kid]})


def prune_enrollment_keys(client, current_kid, max_lifetime_hours):
    """Delete signing keys that are not current and older than the token
    lifetime limit plus one day."""
    cutoff = wincrypto.utcnow() - datetime.timedelta(
        hours=max_lifetime_hours + 24)
    try:
        entries, _truncated = client.find_entries(
            client.make_filter({'objectclass': 'fngwinkey',
                                'fngwinkeypurpose':
                                    wincrypto.KEY_PURPOSE_ENROLL},
                               rules=client.MATCH_ALL),
            ['cn', 'fngwinkeycreated'], keys_base(),
            scope=client.SCOPE_ONELEVEL)
    except errors.NotFound:
        return []
    deleted = []
    for entry in entries:
        kid = str(winbase.single(entry, 'cn'))
        created = winbase.single(entry, 'fngwinkeycreated')
        if kid == current_kid or not isinstance(created, datetime.datetime):
            continue
        if wincrypto.to_naive_utc(created) < cutoff:
            try:
                client.delete_entry(entry.dn)
                deleted.append(kid)
            except errors.NotFound:
                pass
    return deleted


# ---------------------------------------------------------------------------
# Plugins
# ---------------------------------------------------------------------------

@register()
class winconfig(LDAPObject):
    """
    Windows integration configuration object.
    """
    object_name = _('Windows configuration')
    container_dn = winbase.CONTAINER_WINDOWS
    permission_filter_objectclasses = ['fngwindowsconfig']
    default_attributes = list(winbase.CONFIG_ATTRS)
    managed_permissions = {
        'System: Read Windows Configuration': {
            'ipapermbindruletype': 'all',
            'ipapermright': {'read', 'search', 'compare'},
            'ipapermdefaultattr': _CONFIG_PERMISSION_ATTRS | {
                'cn', 'objectclass'},
        },
        'System: Modify Windows Configuration': {
            'ipapermright': {'write'},
            'ipapermdefaultattr': _CONFIG_PERMISSION_ATTRS - {
                'fngwinescrowkeyid', 'fngwinenrollkeyid'},
            'default_privileges': {'Windows Configuration Administrators'},
        },
        'System: Manage Windows Key Selection': {
            'ipapermright': {'write'},
            'ipapermdefaultattr': {'fngwinescrowkeyid', 'fngwinenrollkeyid'},
            'default_privileges': {'Windows Enrollment Agent'},
        },
        # The realm data computed for agents (servers and KDCs with the
        # freeipa-ng capability markers) is read by fng-winenroll.
        'System: Read IPA Masters for Windows Enrollment': {
            'non_object': True,
            'ipapermlocation': DN(api.env.container_masters,
                                  api.env.basedn),
            'ipapermtargetfilter': {'(objectclass=nscontainer)'},
            'ipapermright': {'read', 'search', 'compare'},
            'ipapermdefaultattr': {'cn', 'objectclass', 'ipaconfigstring'},
            'default_privileges': {'Windows Enrollment Agent'},
        },
        # winjoin/rotation refuse realms that do not allow aes-sha1 keys
        # (design 7.3.6); winconfig-show reports the realm defaults.
        'System: Read Kerberos Realm Enctypes for Windows': {
            'non_object': True,
            'ipapermlocation': DN(('cn', 'kerberos'), api.env.basedn),
            'ipapermtargetfilter': {'(objectclass=krbrealmcontainer)'},
            'ipapermright': {'read', 'search', 'compare'},
            'ipapermdefaultattr': {'krbsupportedencsalttypes',
                                   'krbdefaultencsalttypes'},
            'default_privileges': {
                'Windows Enrollment Agent',
                'Windows Configuration Administrators',
                'Windows Host Administrators',
            },
        },
    }

    label = _('Windows Configuration')
    label_singular = _('Windows Configuration')

    takes_params = (
        Str('fngwinkdclist*', validate_fqdn,
            cli_name='kdc',
            label=_('KDCs'),
            doc=_('Explicit KDC host names for Windows hosts (default: all '
                  'freeipa-ng KDCs)'),
            normalizer=lambda value: value.lower(),
        ),
        Str('fngwinkdcproxyurl?', validate_https_url,
            cli_name='kdc_proxy_url',
            label=_('KDC proxy URL'),
            doc=_('MS-KKDCP URL, e.g. https://ipa.example.com/KdcProxy'),
        ),
        Str('fngwinntpservers*', validate_fqdn,
            cli_name='ntp_server',
            label=_('NTP servers'),
            doc=_('NTP peers for w32time (empty: w32time is not managed)'),
            normalizer=lambda value: value.lower(),
        ),
        StrEnum('fngwinenctypes*',
                cli_name='enctypes',
                label=_('Encryption types'),
                doc=_('Kerberos encryption types of Windows host keys'),
                values=winbase.AES_SHA1_ENCTYPES,
        ),
        Int('fngwinmachinepwdmaxage?',
            cli_name='machine_password_max_age',
            label=_('Machine password maximum age (days)'),
            minvalue=1,
            maxvalue=365,
        ),
        Int('fngwincheckininterval?',
            cli_name='checkin_interval',
            label=_('Check-in interval (seconds)'),
            minvalue=300,
            maxvalue=86400,
        ),
        Bool('fngwinhbacenforce?',
             cli_name='hbac_enforce',
             label=_('Enforce Windows HBAC'),
             doc=_('TRUE: the KDC denies tickets HBAC does not allow; '
                   'FALSE: audit only'),
        ),
        Str('fngwindefaultlogondomain?',
            cli_name='default_logon_domain',
            label=_('Default logon domain'),
        ),
        Int('fngwinmaxlocalaccounts?',
            cli_name='max_local_accounts',
            label=_('Maximum local accounts per host'),
            minvalue=1,
            maxvalue=5000,
        ),
        Int('fngwinaccountgracedays?',
            cli_name='account_grace_days',
            label=_('Account grace period (days)'),
            doc=_('Days a disabled managed account is kept (0: never '
                  'delete)'),
            minvalue=0,
            maxvalue=3650,
        ),
        Bool('fngwinlapsenabled?',
             cli_name='laps_enabled',
             label=_('LAPS enabled'),
        ),
        Str('fngwinlapsaccountname?', validate_laps_account,
            cli_name='laps_account',
            label=_('LAPS account'),
            doc=_('Local account managed by LAPS (default: the built-in '
                  'Administrator)'),
        ),
        Int('fngwinlapsmaxage?',
            cli_name='laps_max_age',
            label=_('LAPS password maximum age (days)'),
            minvalue=1,
            maxvalue=365,
        ),
        Int('fngwinlapspostrevealrotation?',
            cli_name='laps_post_reveal_rotation',
            label=_('LAPS rotation after reveal (hours)'),
            doc=_('Hours after a reveal until the password is rotated '
                  '(0: off)'),
            minvalue=0,
            maxvalue=720,
        ),
        Bool('fngwinbitlockerescrow?',
             cli_name='bitlocker_escrow',
             label=_('BitLocker escrow'),
        ),
        StrEnum('fngwinescrowmode?',
                cli_name='escrow_mode',
                label=_('Escrow mode'),
                doc=_('server: the server can decrypt escrowed secrets; '
                      'offline: only the holder of the offline private key '
                      'can'),
                values=(u'server', u'offline'),
        ),
        # Key IDs are output only: they change only through
        # --rotate-escrow-key, --rotate-enrollment-key and
        # --escrow-public-key, which also create the key entries.
        Str('fngwinescrowkeyid?',
            label=_('Escrow key ID'),
            flags={'no_option', 'no_create', 'no_update', 'no_search'},
        ),
        Str('fngwinenrollkeyid?',
            label=_('Enrollment signing key ID'),
            flags={'no_option', 'no_create', 'no_update', 'no_search'},
        ),
        Int('fngwintokenmaxlifetime?',
            cli_name='token_max_lifetime',
            label=_('Maximum enrollment token lifetime (hours)'),
            minvalue=1,
            maxvalue=2160,
        ),
        Bool('fngwinupdatedns?',
             cli_name='update_dns',
             label=_('Update DNS'),
             doc=_('Register the addresses reported by Windows hosts in IPA '
                   'DNS'),
        ),
        Str('fngwinagentminversion?', validate_semver,
            cli_name='agent_min_version',
            label=_('Minimum agent version'),
        ),
        Str('fngwinagentupdateversion?', validate_semver,
            cli_name='agent_update_version',
            label=_('Offered agent version'),
        ),
        Str('fngwinagentupdateurl?', validate_https_url,
            cli_name='agent_update_url',
            label=_('Agent update URL'),
            doc=_('HTTPS URL of the agent MSI; {arch} is replaced with x64 '
                  'or arm64'),
        ),
        Str('fngwinagentupdatesha256*', validate_update_sha,
            cli_name='agent_update_sha256',
            label=_('Agent update SHA-256'),
            doc=_('<arch>:<hex> SHA-256 of the MSI per architecture'),
            normalizer=lambda value: value.lower(),
        ),
    )

    def get_dn(self, *keys, **kwargs):
        return DN(self.container_dn, api.env.basedn)


winconfig_output_params = (
    Str('effective_kdcs', label=_('Effective KDCs')),
    Str('api_servers', label=_('Windows API servers')),
    Str('noncapable_kdcs',
        label=_('KDCs that do not enforce Windows HBAC')),
    Bool('realm_aes_sha1_supported',
         label=_('Realm supports AES-SHA1 keys')),
    Bool('realm_aes_sha1_default',
         label=_('Realm default includes AES-SHA1 keys')),
    Str('escrow_key', label=_('Escrow public key')),
    Str('enroll_key_kid', label=_('Enrollment key ID')),
)


def add_computed_fields(ldap, entry_attrs):
    """Computed fields, read as the caller (masters may be unreadable)."""
    cfg = winbase.load_config(ldap)
    if cfg.get('fngwinkdclist'):
        entry_attrs['effective_kdcs'] = sorted(cfg['fngwinkdclist'])
    else:
        capable = winbase.capable_servers(ldap, 'KDC', winbase.MARKER_KDC)
        if capable:
            entry_attrs['effective_kdcs'] = capable
    capable_kdcs = set(winbase.capable_servers(ldap, 'KDC',
                                               winbase.MARKER_KDC))
    api_servers = winbase.capable_servers(ldap, 'HTTP', winbase.MARKER_HTTP)
    if api_servers:
        entry_attrs['api_servers'] = api_servers
    noncapable = sorted(set(winbase.all_role_servers(ldap, 'KDC')) -
                        capable_kdcs)
    if noncapable:
        entry_attrs['noncapable_kdcs'] = noncapable
    supported, default = winbase.realm_enctype_status(ldap)
    if supported is not None:
        entry_attrs['realm_aes_sha1_supported'] = supported
    if default is not None:
        entry_attrs['realm_aes_sha1_default'] = default
    kid = cfg.get('fngwinescrowkeyid')
    if kid:
        try:
            key = get_public_key(ldap, kid, wincrypto.KEY_PURPOSE_ESCROW)
            entry_attrs['escrow_key'] = wincrypto.public_jwk_json(key)
        except (errors.NotFound, wincrypto.CryptoError):
            pass
    if cfg.get('fngwinenrollkeyid'):
        entry_attrs['enroll_key_kid'] = cfg['fngwinenrollkeyid']


@register()
class winconfig_show(LDAPRetrieve):
    __doc__ = _('Show the Windows integration configuration.')

    has_output_params = LDAPRetrieve.has_output_params + \
        winconfig_output_params

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        add_computed_fields(ldap, entry_attrs)
        return dn


@register()
class winconfig_mod(LDAPUpdate):
    __doc__ = _('Modify the Windows integration configuration.')

    has_output_params = LDAPUpdate.has_output_params + \
        winconfig_output_params
    takes_options = LDAPUpdate.takes_options + (
        Str('escrow_public_key?',
            label=_('Escrow public key'),
            doc=_('Offline escrow public key (PEM SPKI or JWK, EC P-384); '
                  'offline mode only'),
            # a PEM file ends with a newline
            noextrawhitespace=False,
        ),
        Flag('rotate_escrow_key',
             label=_('Rotate escrow key'),
             doc=_('Create a new escrow key and use it for new envelopes'),
        ),
        Flag('rotate_enrollment_key',
             label=_('Rotate enrollment key'),
             doc=_('Create a new enrollment token signing key (requires '
                   'Windows Enrollment Administrators rights as well)'),
        ),
    )

    def pre_callback(self, ldap, dn, entry_attrs, attrs_list, *keys,
                     **options):
        assert isinstance(dn, DN)
        for attr in KEY_ID_ATTRS:
            # no_update already keeps them out of the options and of
            # --setattr/--addattr/--delattr; refuse any other way in
            if attr in entry_attrs:
                raise errors.ValidationError(
                    name=attr,
                    error=_('use --rotate-escrow-key, '
                            '--rotate-enrollment-key or --escrow-public-key'))
        if 'fngwinenctypes' in entry_attrs and not entry_attrs[
                'fngwinenctypes']:
            raise errors.ValidationError(
                name='enctypes', error=_('at least one encryption type is '
                                         'required'))
        old = winbase.load_config(ldap)
        new_mode = winbase.single(entry_attrs, 'fngwinescrowmode') if \
            'fngwinescrowmode' in entry_attrs else old['fngwinescrowmode']
        public_key = options.get('escrow_public_key')
        if public_key:
            if new_mode != 'offline':
                raise errors.ValidationError(
                    name='escrow_public_key',
                    error=_('an escrow public key can only be set in '
                            'offline mode'))
            try:
                wincrypto.parse_escrow_public_key(public_key)
            except wincrypto.CryptoError as e:
                raise errors.ValidationError(name='escrow_public_key',
                                             error=str(e))
        if (new_mode == 'offline' and old['fngwinescrowmode'] != 'offline'
                and not public_key):
            raise errors.ValidationError(
                name='escrow_public_key',
                error=_('switching to offline mode requires '
                        '--escrow-public-key'))
        if options.get('rotate_escrow_key') and new_mode == 'offline':
            raise errors.ValidationError(
                name='rotate_escrow_key',
                error=_('in offline mode use --escrow-public-key to change '
                        'the escrow key'))
        key_change = (options.get('rotate_escrow_key') or
                      options.get('rotate_enrollment_key') or public_key or
                      (new_mode == 'server' and
                       old['fngwinescrowmode'] == 'offline'))
        if key_change:
            # Authorization as the caller; the key entries themselves are
            # written by fng-winenroll (ACI A2).
            if not ldap.can_write(dn, 'fngwinescrowmode'):
                raise errors.ACIError(info=_(
                    'key operations require the Windows Configuration '
                    'Administrators privilege'))
        if options.get('rotate_enrollment_key'):
            tokens = DN(winbase.CONTAINER_WINENROLLTOKEN, api.env.basedn)
            if not ldap.can_add(tokens, winbase.OC_ENROLL_TOKEN):
                raise errors.ACIError(info=_(
                    'rotating the enrollment key also requires the Windows '
                    'Enrollment Administrators privilege'))
        # callbacks receive copies of the options: keep the state on the
        # per-request context
        context.fng_winconfig_mod = dict(
            key_change=bool(key_change),
            modes=(new_mode, old['fngwinescrowmode']))
        return dn

    def exc_callback(self, keys, options, exc, call_func, *call_args,
                     **call_kwargs):
        state = getattr(context, 'fng_winconfig_mod', {})
        if isinstance(exc, errors.EmptyModlist) and state.get('key_change'):
            return None
        raise exc

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        state = context.__dict__.pop('fng_winconfig_mod', {})
        new_mode, old_mode = state.get('modes', (None, None))
        public_key = options.get('escrow_public_key')
        changed = []
        if state.get('key_change'):
            cfg = winbase.load_config(ldap)
            with winbase.privileged_ldap() as client:
                if public_key:
                    key = wincrypto.parse_escrow_public_key(public_key)
                    kid = store_key(client, key, wincrypto.KEY_PURPOSE_ESCROW,
                                    with_private=False)
                    select_key(client, wincrypto.KEY_PURPOSE_ESCROW, kid)
                    changed.append('escrow:%s' % kid)
                elif options.get('rotate_escrow_key') or (
                        new_mode == 'server' and old_mode == 'offline'):
                    key = wincrypto.generate_key(
                        wincrypto.KEY_PURPOSE_ESCROW)
                    kid = store_key(client, key, wincrypto.KEY_PURPOSE_ESCROW)
                    select_key(client, wincrypto.KEY_PURPOSE_ESCROW, kid)
                    changed.append('escrow:%s' % kid)
                if options.get('rotate_enrollment_key'):
                    key = wincrypto.generate_key(
                        wincrypto.KEY_PURPOSE_ENROLL)
                    kid = store_key(client, key, wincrypto.KEY_PURPOSE_ENROLL)
                    select_key(client, wincrypto.KEY_PURPOSE_ENROLL, kid)
                    changed.append('enroll-signing:%s' % kid)
                    pruned = prune_enrollment_keys(
                        client, kid, cfg['fngwintokenmaxlifetime'])
                    if pruned:
                        logger.info('winconfig: pruned enrollment signing '
                                    'keys %s', ', '.join(pruned))
            logger.info('winconfig: key change by %s: %s',
                        winbase.caller_principal(), ', '.join(changed))
            # The key IDs were written through the fng-winenroll
            # connection: drop the caller connection's cached copy of the
            # entry (read by LDAPUpdate before this callback), or the
            # result and the computed fields show the old key IDs.
            if hasattr(ldap, 'remove_cache_entry'):
                ldap.remove_cache_entry(dn)
            refreshed = ldap.get_entry(dn, list(KEY_ID_ATTRS))
            for attr in KEY_ID_ATTRS:
                if attr in refreshed:
                    entry_attrs[attr] = refreshed[attr]
                elif attr in entry_attrs:
                    del entry_attrs[attr]
        add_computed_fields(ldap, entry_attrs)
        return dn


@register()
class winkey(LDAPObject):
    """
    Windows integration keys (internal object without commands).
    """
    object_name = _('Windows integration key')
    object_name_plural = _('Windows integration keys')
    container_dn = winbase.CONTAINER_WINKEYS
    object_class = ['top', 'fngwinkey']
    permission_filter_objectclasses = ['fngwinkey']
    default_attributes = ['cn', 'fngwinkeypurpose', 'fngwinkeypublic',
                          'fngwinkeycreated']
    managed_permissions = {
        'System: Read Windows Public Keys': {
            'ipapermbindruletype': 'all',
            'ipapermright': {'read', 'search', 'compare'},
            'ipapermdefaultattr': {'cn', 'objectclass', 'fngwinkeypurpose',
                                   'fngwinkeypublic', 'fngwinkeycreated'},
        },
        'System: Manage Windows Keys': {
            'ipapermright': {'read', 'search', 'compare', 'write', 'add',
                             'delete'},
            'ipapermdefaultattr': {'cn', 'objectclass', 'description',
                                   'fngwinkeypurpose', 'fngwinkeypublic',
                                   'fngwinkeyprivate', 'fngwinkeycreated'},
            'default_privileges': {'Windows Enrollment Agent'},
        },
    }
    label = _('Windows Keys')
    label_singular = _('Windows Key')

    takes_params = (
        Str('cn',
            cli_name='kid',
            label=_('Key ID'),
            primary_key=True,
        ),
        Str('fngwinkeypurpose',
            label=_('Purpose'),
        ),
        Str('fngwinkeypublic?',
            label=_('Public key'),
        ),
    )
