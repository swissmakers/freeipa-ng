#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

import datetime
import logging

from ipalib import api, errors
from ipalib import Bool, DateTime, Flag, Int, Str, StrEnum
from ipalib import _, ngettext
from ipalib.plugable import Registry
from ipapython.dn import DN

from . import winbase
from .host import (
    NOT_MEMBEROF_IPASERVERS,
    host,
    host_add,
    host_del,
    host_disable,
    host_find,
    host_mod,
    host_show,
)

__doc__ = _("""
Windows hosts

A Windows host is an IPA host entry with the auxiliary object class
fngWindowsHost.  It carries the Windows service principal aliases
(RestrictedKrbHost, TERMSRV, cifs, HTTP, WSMAN and the short NetBIOS
forms), the NetBIOS name, inventory reported by fng-agent and the escrowed
LAPS and BitLocker secrets (which winhost commands never display).

Windows host keys are always aes256/aes128-cts-hmac-sha1-96 and are set
only by enrollment (winjoin) and machine password rotation.  Running
ipa-getkeytab or kadmin ktadd on a Windows host is not supported; to
re-key a host, disable it, set a new one-time password and enroll again.

EXAMPLES:

 Add a Windows host with a one-time enrollment password:
   ipa winhost-add ws042.example.com --random

 Ask the agent to re-synchronize and rotate its machine password:
   ipa winhost-mod ws042.example.com --agent-action=resync \\
       --agent-action=rotate-password

 Find Windows hosts that did not check in for a day:
   ipa winhost-find --stale-checkin=24

 Show the check-in and policy state of a host:
   ipa winhost-show ws042.example.com --policy-status

 Disable a host (keys removed, escrowed secrets kept):
   ipa winhost-disable ws042.example.com
""")

logger = logging.getLogger(__name__)

register = Registry()

topic = 'windows'

#: attributes that are never returned by winhost commands
SECRET_ATTRS = ('fngwinlapsblob', 'fngwinbitlockerblob', 'fngwinkeyprivate',
                'userpassword', 'krbprincipalkey')

INVENTORY_ATTRS = [
    'fngwindeviceid', 'fngwinnetbiosname', 'fngwinjoinmode',
    'fngwinosbuild', 'fngwinedition', 'fngwinagentversion',
    'fngwinenrolledvia', 'fngwinmachinepwdlastset',
    'fngwinmachinepwdmaxage', 'fngwinlastcheckin', 'fngwinagentaction',
]
CHECKIN_ATTRS = [
    'fngwincheckindata', 'fngwinlapsaccount', 'fngwinlapslastrotation',
    'fngwinlapsappliedseq', 'fngwinlapsrotaterequested',
    'fngwinescrowaudit',
]


def validate_netbios(ugettext, value):
    try:
        winbase.validate_netbios_name(value)
    except ValueError as e:
        return str(e)
    return None


winhost_params = (
    Str('fngwinnetbiosname?', validate_netbios,
        cli_name='netbios_name',
        label=_('NetBIOS name'),
        doc=_('NetBIOS computer name (default: the first label of the host '
              'name in uppercase)'),
        normalizer=lambda value: value.upper(),
    ),
    Str('fngwindeviceid?',
        cli_name='device_id',
        label=_('Device ID'),
        flags=['no_create', 'no_update'],
    ),
    Str('fngwinjoinmode?',
        label=_('Join mode'),
        flags=['no_create', 'no_update', 'no_search'],
    ),
    Str('fngwinosbuild?',
        label=_('OS build'),
        flags=['no_create', 'no_update'],
    ),
    Str('fngwinedition?',
        label=_('Windows edition'),
        flags=['no_create', 'no_update'],
    ),
    Str('fngwinagentversion?',
        label=_('Agent version'),
        flags=['no_create', 'no_update'],
    ),
    Str('fngwinenrolledvia?',
        label=_('Enrolled via'),
        flags=['no_create', 'no_update', 'no_search'],
    ),
    DateTime('fngwinmachinepwdlastset?',
             label=_('Machine password last set'),
             flags=['no_create', 'no_update', 'no_search'],
    ),
    Int('fngwinmachinepwdmaxage?',
        cli_name='machine_password_max_age',
        label=_('Machine password maximum age (days)'),
        minvalue=1,
        maxvalue=365,
    ),
    DateTime('fngwinlastcheckin?',
             label=_('Last check-in'),
             flags=['no_create', 'no_update', 'no_search'],
    ),
    StrEnum('fngwinagentaction*',
            cli_name='agent_action',
            label=_('Pending agent actions'),
            values=winbase.AGENT_ACTIONS,
            flags=['no_create'],
    ),
    Str('fngwinlapsaccount?',
        label=_('LAPS account'),
        flags=['no_create', 'no_update', 'no_search'],
    ),
    DateTime('fngwinlapslastrotation?',
             label=_('LAPS last rotation'),
             flags=['no_create', 'no_update', 'no_search'],
    ),
    Int('fngwinlapsappliedseq?',
        label=_('LAPS applied sequence'),
        flags=['no_create', 'no_update', 'no_search'],
    ),
    DateTime('fngwinlapsrotaterequested?',
             label=_('LAPS rotation requested'),
             flags=['no_create', 'no_update', 'no_search'],
    ),
    Str('fngwincheckindata?',
        label=_('Check-in data'),
        flags=['no_create', 'no_update', 'no_search', 'no_option'],
    ),
    Str('fngwinescrowaudit*',
        label=_('Escrow audit'),
        flags=['no_create', 'no_update', 'no_search', 'no_option'],
    ),
)

winhost_output_params = (
    Str('enrollment_state', label=_('Enrollment state')),
    Bool('laps_escrowed', label=_('LAPS password escrowed')),
    Int('bitlocker_protectors', label=_('BitLocker protectors escrowed')),
    Str('checkin_state', label=_('Agent state')),
    Str('checkin_ips', label=_('Reported IP addresses')),
    Str('checkin_users', label=_('Logged-on users')),
    Str('applied_policy_digest', label=_('Applied policy digest')),
    Int('policy_failures', label=_('Policy items failing')),
    Str('expected_policy_digest', label=_('Expected policy digest')),
    Bool('policy_in_sync', label=_('Policy in sync')),
)

_HOST_FILTER = ['(objectclass=fngwindowshost)']
_HOST_FILTER_NOT_SERVERS = ['(objectclass=fngwindowshost)',
                            NOT_MEMBEROF_IPASERVERS]


@register()
class winhost(host):
    """
    Windows host object.
    """
    object_name = _('Windows host')
    object_name_plural = _('Windows hosts')
    object_class = host.object_class + ['fngwindowshost']
    permission_filter_objectclasses = ['fngwindowshost']
    search_attributes = host.search_attributes + [
        'fngwinnetbiosname', 'fngwindeviceid']
    default_attributes = host.default_attributes + INVENTORY_ATTRS + [
        'fngwinlapsaccount', 'fngwinlapslastrotation',
        'fngwinlapsappliedseq', 'fngwinlapsrotaterequested',
    ]
    managed_permissions = {
        'System: Read Windows Host Inventory': {
            'ipapermbindruletype': 'all',
            'ipapermright': {'read', 'search', 'compare'},
            'ipapermdefaultattr': {'objectclass'} | set(INVENTORY_ATTRS),
        },
        'System: Read Windows Host Check-in Data': {
            'ipapermright': {'read', 'search', 'compare'},
            'ipapermdefaultattr': set(CHECKIN_ATTRS),
            'default_privileges': {
                'Windows Host Administrators', 'Windows LAPS Readers',
                'Windows BitLocker Recovery Readers',
                'Windows Enrollment Agent',
            },
        },
        'System: Read Windows LAPS Password': {
            'ipapermright': {'read', 'search', 'compare'},
            'ipapermdefaultattr': {'fngwinlapsblob'},
            'default_privileges': {'Windows LAPS Readers',
                                   'Windows Enrollment Agent'},
        },
        'System: Read Windows BitLocker Recovery': {
            'ipapermright': {'read', 'search', 'compare'},
            'ipapermdefaultattr': {'fngwinbitlockerblob'},
            'default_privileges': {'Windows BitLocker Recovery Readers',
                                   'Windows Enrollment Agent'},
        },
        'System: Request Windows LAPS Rotation': {
            'ipapermright': {'write'},
            'ipapermdefaultattr': {'fngwinlapsrotaterequested'},
            'default_privileges': {'Windows LAPS Readers',
                                   'Windows Host Administrators',
                                   'Windows Enrollment Agent'},
        },
        'System: Add Windows Hosts': {
            'ipapermright': {'add'},
            'default_privileges': {'Windows Host Administrators',
                                   'Windows Enrollment Agent'},
        },
        'System: Remove Windows Hosts': {
            'ipapermright': {'delete'},
            'default_privileges': {'Windows Host Administrators'},
        },
        # lets winjoin remove a half-created host after a failed token
        # enrollment (design 7.3.4 step 8); never an enrolled host
        'System: Remove Unenrolled Windows Hosts': {
            'ipapermright': {'delete'},
            'ipapermtargetfilter': ['(objectclass=fngwindowshost)',
                                    '(!(krblastpwdchange=*))',
                                    NOT_MEMBEROF_IPASERVERS],
            'default_privileges': {'Windows Enrollment Agent'},
        },
        'System: Modify Windows Hosts': {
            'ipapermright': {'write'},
            'ipapermtargetfilter': _HOST_FILTER_NOT_SERVERS,
            'ipapermdefaultattr': {'fngwinnetbiosname',
                                   'fngwinmachinepwdmaxage',
                                   'fngwinagentaction', 'krbprincipalname'},
            'default_privileges': {'Windows Host Administrators'},
        },
        'System: Manage Windows Host Keytab': {
            'ipapermright': {'write'},
            'ipapermtargetfilter': _HOST_FILTER_NOT_SERVERS,
            'ipapermdefaultattr': {'krbprincipalkey', 'krblastpwdchange',
                                   'ipaprotectedoperation;write_keys'},
            'default_privileges': {'Windows Host Administrators',
                                   'Windows Enrollment Agent'},
        },
        'System: Manage Windows Host Enrollment Password': {
            'ipapermright': {'write'},
            'ipapermtargetfilter': _HOST_FILTER_NOT_SERVERS,
            'ipapermdefaultattr': {'userpassword'},
            'default_privileges': {'Windows Host Administrators'},
        },
        'System: Windows Host Self-Service': {
            'ipapermbindruletype': 'self',
            'ipapermright': {'write'},
            'ipapermdefaultattr': {
                'fngwindeviceid', 'fngwinosbuild', 'fngwinedition',
                'fngwinagentversion', 'fngwinmachinepwdlastset',
                'fngwinlastcheckin', 'fngwincheckindata',
                'fngwinagentaction', 'fngwinlapsaccount',
                'fngwinlapslastrotation', 'fngwinlapsappliedseq',
                'fngwinlapsrotaterequested', 'fngwinlapsblob',
                'fngwinbitlockerblob', 'macaddress',
            },
        },
        'System: Modify Windows Hosts (Enrollment Agent)': {
            'ipapermright': {'write'},
            'ipapermtargetfilter': _HOST_FILTER_NOT_SERVERS,
            'ipapermdefaultattr': {
                'fngwindeviceid', 'fngwinnetbiosname', 'fngwinjoinmode',
                'fngwinosbuild', 'fngwinedition', 'fngwinagentversion',
                'fngwinenrolledvia', 'fngwinmachinepwdlastset',
                'nsosversion', 'nshardwareplatform', 'macaddress',
                'userclass',
            },
            'default_privileges': {'Windows Enrollment Agent'},
        },
        'System: Manage Windows Escrow Audit': {
            'ipapermright': {'write'},
            'ipapermdefaultattr': {'fngwinescrowaudit'},
            'default_privileges': {'Windows Enrollment Agent'},
        },
        'System: Read User SMB Attributes for Windows': {
            'non_object': True,
            'ipapermlocation': DN(api.env.container_user, api.env.basedn),
            'ipapermtargetfilter': {'(objectclass=ipantuserattrs)'},
            'ipapermright': {'read', 'search', 'compare'},
            'ipapermdefaultattr': {
                'ipanthomedirectory', 'ipanthomedirectorydrive',
                'ipantlogonscript', 'ipantprofilepath',
            },
            'default_privileges': {'Windows Enrollment Agent'},
        },
        'System: Update Windows Host Address Records': {
            'non_object': True,
            # on the suffix with a target below cn=dns, like the DNS
            # plugin's permissions: cn=dns exists only once DNS is
            # configured, after the LDAP updates of ipa-server-install
            'ipapermlocation': api.env.basedn,
            'ipapermtarget': DN(('idnsname', '*'), api.env.container_dns,
                                api.env.basedn),
            'ipapermtargetfilter': {'(objectclass=idnsrecord)'},
            'ipapermright': {'read', 'search', 'compare', 'write', 'add'},
            'ipapermdefaultattr': {'arecord', 'aaaarecord', 'idnsname',
                                   'objectclass'},
            'default_privileges': {'Windows Enrollment Agent'},
        },
        # update_dns picks the longest active zone that allows dynamic
        # updates: fng-winenroll must search and read those zone
        # attributes (read only: the zone itself is never changed).  The
        # permission above does not cover them, so without this one the
        # zone search finds nothing and the update is silently skipped.
        'System: Read DNS Zones for Windows Host Address Records': {
            'non_object': True,
            'ipapermlocation': api.env.basedn,
            'ipapermtarget': DN(('idnsname', '*'), api.env.container_dns,
                                api.env.basedn),
            'ipapermtargetfilter': {'(objectclass=idnszone)'},
            'ipapermright': {'read', 'search', 'compare'},
            'ipapermdefaultattr': {'idnsname', 'idnszoneactive',
                                   'idnsallowdynupdate', 'objectclass'},
            'default_privileges': {'Windows Enrollment Agent'},
        },
    }

    label = _('Windows Hosts')
    label_singular = _('Windows Host')

    takes_params = host.takes_params + winhost_params

    def handle_duplicate_entry(self, *keys):
        try:
            self.backend.get_entry(winbase.host_dn(keys[-1]), [''])
        except errors.NotFound:
            raise errors.DuplicateEntry(message=_(
                'NetBIOS name or service principal already in use'))
        except errors.PublicError:
            pass
        super(winhost, self).handle_duplicate_entry(*keys)

    def get_windows_entry(self, ldap, dn, keys, attrs=None):
        """Return the entry; NotFound unless it is a Windows host."""
        try:
            entry = ldap.get_entry(dn, ['objectclass'] + list(attrs or []))
        except errors.NotFound:
            raise self.handle_not_found(*keys)
        ocs = {oc.lower() for oc in entry.get('objectclass', [])}
        if winbase.OC_WINDOWS_HOST not in ocs:
            raise self.handle_not_found(*keys)
        return entry

    def add_windows_fields(self, ldap, dn, entry_attrs, options):
        """Computed fields of winhost-show (design 7.2); no secrets."""
        for attr in SECRET_ATTRS:
            entry_attrs.pop(attr, None)
        if 'has_password' not in entry_attrs:
            self.get_password_attributes(ldap, dn, entry_attrs)
            if entry_attrs['has_password']:
                entry_attrs['has_keytab'] = False
        data = None
        try:
            extra = ldap.get_entry(dn, ['fngwincheckindata',
                                        'fngwinlapsblob',
                                        'fngwinbitlockerblob',
                                        'fngwinmachinepwdlastset',
                                        'krblastpwdchange'])
        except errors.PublicError:
            extra = {}
        raw = winbase.single(extra, 'fngwincheckindata')
        if raw is not None:
            data = winbase.json_loads_or_none(raw)
        # Only callers that may read the envelopes learn whether any exist
        if 'fngwinlapsblob' in extra:
            entry_attrs['laps_escrowed'] = bool(extra.get('fngwinlapsblob'))
        if 'fngwinbitlockerblob' in extra:
            entry_attrs['bitlocker_protectors'] = len(
                extra.get('fngwinbitlockerblob') or [])
        state = None
        if isinstance(data, dict):
            state = data.get('state')
            report = data.get('report') or {}
            if state:
                entry_attrs['checkin_state'] = state
            ips = report.get('ip_addresses')
            if ips:
                entry_attrs['checkin_ips'] = [str(i) for i in ips][:32]
            users = report.get('logged_on_users')
            if users:
                entry_attrs['checkin_users'] = [str(u) for u in users][:64]
            applied = report.get('applied') or {}
            if applied.get('policy_digest'):
                entry_attrs['applied_policy_digest'] = str(
                    applied['policy_digest'])
            entry_attrs['policy_failures'] = len(applied.get('failures')
                                                 or [])
        # has_keytab needs read access to krbPrincipalKey; krbLastPwdChange
        # is set and removed with the keys and readable by all
        if entry_attrs.get('has_keytab') or extra.get('krblastpwdchange'):
            entry_attrs['enrollment_state'] = (
                'unjoined' if state == 'unjoined' else 'joined')
        elif entry_attrs.get('has_password'):
            entry_attrs['enrollment_state'] = 'pending'
        elif extra.get('fngwinmachinepwdlastset') or entry_attrs.get(
                'fngwinmachinepwdlastset'):
            entry_attrs['enrollment_state'] = 'disabled'
        else:
            entry_attrs['enrollment_state'] = 'pending'
        if not options.get('all'):
            entry_attrs.pop('fngwincheckindata', None)
            entry_attrs.pop('fngwinescrowaudit', None)


@register()
class winhost_add(host_add):
    __doc__ = _('Add a new Windows host.')

    has_output_params = host_add.has_output_params + winhost_output_params
    msg_summary = _('Added Windows host "%(value)s"')

    def pre_callback(self, ldap, dn, entry_attrs, attrs_list, *keys,
                     **options):
        fqdn = keys[-1]
        if '.' not in fqdn:
            raise errors.ValidationError(
                name='hostname',
                error=_('Windows hosts need a fully qualified host name'))
        if winbase.is_reserved_host_name(fqdn):
            raise errors.ValidationError(
                name='hostname',
                error=_('%s is reserved for IPA services') % fqdn)
        netbios = winbase.single(entry_attrs, 'fngwinnetbiosname')
        if netbios is None:
            netbios = winbase.default_netbios_name(fqdn)
            if netbios is None:
                raise errors.ValidationError(
                    name='netbios_name',
                    error=_('the first label of %s is not a valid NetBIOS '
                            'name; --netbios-name is required') % fqdn)
        dn = super(winhost_add, self).pre_callback(
            ldap, dn, entry_attrs, attrs_list, *keys, **options)
        canonical, principals = winbase.windows_principals(
            fqdn, netbios, self.api.env.realm)
        ocs = entry_attrs['objectclass']
        for oc in ('krbprincipalaux', 'krbprincipal'):
            if oc not in [o.lower() for o in ocs]:
                ocs.append(oc)
        entry_attrs['krbprincipalname'] = principals
        entry_attrs['krbcanonicalname'] = [canonical]
        entry_attrs['fngwinnetbiosname'] = [netbios]
        entry_attrs['fngwinjoinmode'] = ['realm']
        return dn

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        dn = super(winhost_add, self).post_callback(
            ldap, dn, entry_attrs, *keys, **options)
        self.obj.add_windows_fields(ldap, dn, entry_attrs, options)
        return dn


@register()
class winhost_del(host_del):
    __doc__ = _('Delete a Windows host.')

    msg_summary = _('Deleted Windows host "%(value)s"')
    takes_options = host_del.takes_options + (
        Flag('purge_escrow?',
             label=_('Purge escrow'),
             doc=_('Also delete escrowed LAPS and BitLocker secrets '
                   '(required when the host has any)'),
             default=False,
        ),
    )

    def pre_callback(self, ldap, dn, *keys, **options):
        self.obj.get_windows_entry(ldap, dn, keys)
        from .winescrow import escrow_present
        if escrow_present(dn) and not options.get('purge_escrow'):
            raise errors.ValidationError(
                name='purge_escrow',
                error=_('the host has escrowed LAPS or BitLocker secrets; '
                        'use --purge-escrow to delete them as well'))
        dn = super(winhost_del, self).pre_callback(ldap, dn, *keys,
                                                   **options)
        if options.get('purge_escrow'):
            logger.info('FNG-AUDIT event=escrow-purge host=%s by=%s',
                        keys[-1], winbase.caller_principal())
        return dn


@register()
class winhost_mod(host_mod):
    __doc__ = _('Modify a Windows host.')

    has_output_params = host_mod.has_output_params + winhost_output_params
    msg_summary = _('Modified Windows host "%(value)s"')

    def pre_callback(self, ldap, dn, entry_attrs, attrs_list, *keys,
                     **options):
        old = self.obj.get_windows_entry(
            ldap, dn, keys, ['fngwinnetbiosname', 'krbprincipalname',
                             'fqdn', 'krblastpwdchange'])
        new_netbios = None
        if 'fngwinnetbiosname' in entry_attrs:
            new_netbios = winbase.single(entry_attrs, 'fngwinnetbiosname')
            if not new_netbios:
                raise errors.ValidationError(
                    name='netbios_name',
                    error=_('a Windows host needs a NetBIOS name'))
            # krbLastPwdChange comes and goes with the keys and, unlike
            # krbPrincipalKey, is readable by delegated administrators
            if old.get('krblastpwdchange'):
                raise errors.ValidationError(
                    name='netbios_name',
                    error=_('the NetBIOS name of an enrolled host cannot be '
                            'changed; disable the host first'))
        dn = super(winhost_mod, self).pre_callback(
            ldap, dn, entry_attrs, attrs_list, *keys, **options)
        old_netbios = winbase.single(old, 'fngwinnetbiosname')
        if new_netbios and old_netbios and new_netbios != old_netbios:
            realm = self.api.env.realm
            old_short = {p.lower() for p in winbase.short_alias_principals(
                old_netbios, realm)}
            principals = [str(p) for p in old.get('krbprincipalname', [])
                          if str(p).lower() not in old_short]
            principals.extend(winbase.short_alias_principals(new_netbios,
                                                             realm))
            entry_attrs['krbprincipalname'] = principals
        return dn

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        dn = super(winhost_mod, self).post_callback(
            ldap, dn, entry_attrs, *keys, **options)
        self.obj.add_windows_fields(ldap, dn, entry_attrs, options)
        return dn


@register()
class winhost_find(host_find):
    __doc__ = _('Search for Windows hosts.')

    msg_summary = ngettext(
        '%(count)d Windows host matched', '%(count)d Windows hosts matched',
        0
    )
    takes_options = host_find.takes_options + (
        Int('stale_checkin?',
            label=_('Stale check-in (hours)'),
            doc=_('Only hosts without a check-in for this many hours'),
            minvalue=1,
        ),
        Int('stale_password?',
            label=_('Stale machine password (days)'),
            doc=_('Only hosts whose machine password is older than this '
                  'many days'),
            minvalue=1,
        ),
    )

    def pre_callback(self, ldap, filter, attrs_list, base_dn, scope, *args,
                     **options):
        filter, base_dn, scope = super(winhost_find, self).pre_callback(
            ldap, filter, attrs_list, base_dn, scope, *args, **options)
        now = winbase.utcnow()
        extra = []
        for option, attr, delta in (
                ('stale_checkin', 'fngwinlastcheckin', 'hours'),
                ('stale_password', 'fngwinmachinepwdlastset', 'days')):
            value = options.get(option)
            if value:
                cutoff = now - datetime.timedelta(**{delta: value})
                stamp = cutoff.strftime('%Y%m%d%H%M%SZ')
                extra.append('(|(!(%s=*))(%s<=%s))' % (attr, attr, stamp))
        if extra:
            filter = ldap.combine_filters([filter] + extra, ldap.MATCH_ALL)
        return (filter, base_dn, scope)

    def post_callback(self, ldap, entries, truncated, *args, **options):
        truncated = super(winhost_find, self).post_callback(
            ldap, entries, truncated, *args, **options)
        for entry in entries:
            for attr in SECRET_ATTRS + ('fngwincheckindata',):
                entry.pop(attr, None)
        return truncated


@register()
class winhost_show(host_show):
    __doc__ = _('Display information about a Windows host.')

    has_output_params = host_show.has_output_params + winhost_output_params
    takes_options = host_show.takes_options + (
        Flag('policy_status',
             label=_('Policy status'),
             doc=_('Compute the expected policy digest and compare it with '
                   'the digest the agent applied'),
        ),
    )

    def pre_callback(self, ldap, dn, attrs_list, *keys, **options):
        self.obj.get_windows_entry(ldap, dn, keys)
        return super(winhost_show, self).pre_callback(
            ldap, dn, attrs_list, *keys, **options)

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        dn = super(winhost_show, self).post_callback(
            ldap, dn, entry_attrs, *keys, **options)
        self.obj.add_windows_fields(ldap, dn, entry_attrs, options)
        if options.get('policy_status'):
            from .wincheckin import expected_policy_digest
            expected = expected_policy_digest(ldap, dn)
            if expected:
                entry_attrs['expected_policy_digest'] = expected
                applied = entry_attrs.get('applied_policy_digest')
                entry_attrs['policy_in_sync'] = bool(
                    applied and applied == expected)
        return dn


@register()
class winhost_disable(host_disable):
    __doc__ = _('Disable the Kerberos keys, certificates and services of a '
                'Windows host.  Escrowed secrets are kept.')

    msg_summary = _('Disabled Windows host "%(value)s"')

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys, **options)
        self.obj.get_windows_entry(ldap, dn, keys)
        return super(winhost_disable, self).execute(*keys, **options)
