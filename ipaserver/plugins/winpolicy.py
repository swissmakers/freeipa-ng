#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

import json
import logging
import secrets
from urllib.parse import urlparse

from ipalib import api, errors, output, Command
from ipalib import Bool, Bytes, Flag, Int, Str, StrEnum
from ipalib import _, ngettext
from ipalib.plugable import Registry
from ipapython.dn import DN

from . import winbase
from . import winbundle
from .baseldap import (
    pkey_to_value,
    LDAPObject,
    LDAPCreate,
    LDAPDelete,
    LDAPRetrieve,
    LDAPUpdate,
    LDAPSearch,
    LDAPQuery,
    LDAPAddMember,
    LDAPRemoveMember,
    entry_to_dict,
)
from .winbundle import BundleError

__doc__ = _("""
Windows policies

Windows policies are agent-applied, GPO-like settings for Windows hosts
managed by freeipa-ng.  A policy applies to hosts and host groups (or all
hosts) and, for user-scope items, to users and groups (or all users).
When several policies set the same thing, the lower priority number wins.

Items are normalized JSON objects of these types: registry, secedit, audit,
firewall, service, certificate-trust, drive-map and the presets
browser-sso, ntlm-restrict and inactivity-lock.  Registry items outside
the Policies keys, privilege rights, services and certificates are
"unrestricted" and need a policy flagged with --unrestricted=TRUE, which
only Windows Policy Administrators (Unrestricted) can set.

Registry.pol, GptTmpl.inf and audit.csv files, or a GPMC/LGPO backup ZIP of
them, can be imported and exported.

EXAMPLES:

 Create a policy for all workstations:
   ipa winpolicy-add workstations --priority=100
   ipa winpolicy-add-host workstations --hostgroups=windows-workstations

 Lock the screen after 10 minutes:
   ipa winpolicy-add-item workstations \\
       --item='{"type":"inactivity-lock","seconds":600}'

 Import a GPO backup and show the effective policy of a host:
   ipa winpolicy-import-bundle workstations --in=backup.zip
   ipa winpolicy-resultant ws042.example.com --user=jdoe
""")

logger = logging.getLogger(__name__)

register = Registry()

topic = 'windows'

BASELINE_CN = '__baseline__'
BASELINE_PRIORITY = -1

_POLICY_ATTRS = ['cn', 'ipauniqueid', 'ipaenabledflag', 'usercategory',
                 'hostcategory', 'memberuser', 'memberhost',
                 'fngwinpolicypriority', 'fngwinpolicyrevision',
                 'fngwinpolicyunrestricted', 'fngwinpolicyitem']

# ---------------------------------------------------------------------------
# Presets (section 8.3)
# ---------------------------------------------------------------------------


def _reg(key, name, vtype, data):
    return {'type': 'registry', 'scope': 'machine', 'key': key,
            'name': name, 'action': 'set', 'vtype': vtype, 'data': data}


def _default_sso_domains(realm_domains):
    out = []
    for d in realm_domains:
        out.extend(['*.%s' % d, d])
    return out


def preset_expansion(item, realm_domains=()):
    """Expand one preset item into registry items (without ids)."""
    typ = item['type']
    out = []
    if typ == 'browser-sso':
        domains = item.get('domains') or _default_sso_domains(realm_domains)
        joined = ','.join(domains)
        for browser, key in (('edge', 'SOFTWARE\\Policies\\Microsoft\\Edge'),
                             ('chrome', 'SOFTWARE\\Policies\\Google\\Chrome')):
            if browser in item['browsers']:
                out.append(_reg(key, 'AuthServerAllowlist', 'REG_SZ', joined))
                if item['delegate']:
                    out.append(_reg(key, 'AuthNegotiateDelegateAllowlist',
                                    'REG_SZ', joined))
        if 'firefox' in item['browsers']:
            # Firefox matches suffixes: '*.example.com' becomes '.example.com'
            ff = []
            for d in domains:
                d = d[1:] if d.startswith('*.') else d
                if d not in ff:
                    ff.append(d)
            base = 'SOFTWARE\\Policies\\Mozilla\\Firefox\\Authentication'
            for n, d in enumerate(ff, 1):
                out.append(_reg(base + '\\SPNEGO', str(n), 'REG_SZ', d))
            if item['delegate']:
                for n, d in enumerate(ff, 1):
                    out.append(_reg(base + '\\Delegated', str(n), 'REG_SZ',
                                    d))
    elif typ == 'ntlm-restrict':
        key = 'SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0'
        out.append(_reg(key, 'RestrictSendingNTLMTraffic', 'REG_DWORD',
                        1 if item['mode'] == 'audit' else 2))
        if item['exceptions']:
            out.append(_reg(key, 'ClientAllowedNTLMServers', 'REG_MULTI_SZ',
                            list(item['exceptions'])))
    elif typ == 'inactivity-lock':
        out.append(_reg(
            'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System',
            'InactivityTimeoutSecs', 'REG_DWORD', item['seconds']))
    return out


def expand_presets(items, realm_domains=()):
    """Replace presets by their registry items (``<id>.<n>``,
    ``origin: preset:<type>``)."""
    out = []
    for item in items:
        if item['type'] not in winbundle.PRESET_TYPES:
            out.append(item)
            continue
        base_id = item.get('id', 'preset')
        for n, raw in enumerate(preset_expansion(item, realm_domains), 1):
            raw['id'] = ('%s.%d' % (base_id, n))[:64]
            expanded = winbundle.normalize_item(
                raw, origin='preset:%s' % item['type'])
            out.append(expanded)
    return out


# ---------------------------------------------------------------------------
# Baseline virtual policy (section 8.5)
# ---------------------------------------------------------------------------

AUDIT_BASELINE_ITEM = {
    'id': 'baseline.audit', 'type': 'secedit', 'scope': 'machine',
    'section': 'Registry Values', 'origin': 'baseline',
    'name': 'MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\'
            'SCENoApplyLegacyAuditPolicy',
    'value': '4,1',
}


def kdc_proxy_value(url):
    """``<https host:port:path />`` for the KdcProxy ProxyServers value."""
    parsed = urlparse(url)
    if parsed.scheme != 'https' or not parsed.hostname:
        raise ValueError('the KDC proxy URL must be https://host/path')
    port = parsed.port or 443
    path = (parsed.path or '/KdcProxy').lstrip('/') or 'KdcProxy'
    return '<https %s:%d:%s />' % (parsed.hostname, port, path)


def baseline_items(cfg, realm, ca_pems=()):
    """Items of the ``__baseline__`` virtual policy (without the audit
    item, which is added only when the resultant has audit items)."""
    items = []

    def add(item_id, raw):
        raw['id'] = item_id
        items.append(winbundle.normalize_item(raw, origin='baseline'))

    add('baseline.enctypes', _reg(
        'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\'
        'Kerberos\\Parameters', 'SupportedEncryptionTypes', 'REG_DWORD',
        winbase.supported_encryption_types(cfg['fngwinenctypes'])))
    if cfg.get('fngwindefaultlogondomain'):
        add('baseline.logondomain', _reg(
            'SOFTWARE\\Policies\\Microsoft\\Windows\\System',
            'DefaultLogonDomain', 'REG_SZ', cfg['fngwindefaultlogondomain']))
    if cfg.get('fngwinkdcproxyurl'):
        try:
            value = kdc_proxy_value(cfg['fngwinkdcproxyurl'])
        except ValueError:
            value = None
        if value:
            add('baseline.kdcproxy', _reg(
                'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\'
                'System\\Kerberos\\KdcProxy\\ProxyServers', realm, 'REG_SZ',
                value))
    ntp = sorted(cfg.get('fngwinntpservers') or [])
    if ntp:
        add('baseline.ntp-server', _reg(
            'SOFTWARE\\Policies\\Microsoft\\W32Time\\Parameters', 'NtpServer',
            'REG_SZ', ' '.join('%s,0x8' % s for s in ntp)))
        add('baseline.ntp-type', _reg(
            'SOFTWARE\\Policies\\Microsoft\\W32Time\\Parameters', 'Type',
            'REG_SZ', 'NTP'))
        add('baseline.ntp-client', _reg(
            'SOFTWARE\\Policies\\Microsoft\\W32Time\\TimeProviders\\'
            'NtpClient', 'Enabled', 'REG_DWORD', 1))
    for n, pem in enumerate(ca_pems, 1):
        try:
            add('baseline.ca%d' % n, {'type': 'certificate-trust',
                                      'scope': 'machine', 'store': 'Root',
                                      'pem': pem})
        except BundleError as e:
            logger.warning('IPA CA certificate %d skipped in the Windows '
                           'baseline: %s', n, e)
    return items


# ---------------------------------------------------------------------------
# Resultant (section 8.6, normative; shared with wincheckin)
# ---------------------------------------------------------------------------

def policy_from_entry(entry, warnings=None):
    """Plain dict of a policy entry; invalid stored items are skipped."""
    if warnings is None:
        warnings = []

    def first(attr, default=None):
        values = entry.get(attr) or []
        return values[0] if values else default

    cn = str(first('cn', ''))
    items = []
    for raw in entry.get('fngwinpolicyitem', []):
        try:
            items.append(winbundle.normalize_item(json.loads(raw)))
        except (ValueError, BundleError) as e:
            warnings.append('policy %s: stored item skipped: %s' % (cn, e))
    return {
        'cn': cn,
        'ipauniqueid': str(first('ipauniqueid', '')),
        'enabled': winbase.as_bool(first('ipaenabledflag'), False),
        'priority': winbase.as_int(first('fngwinpolicypriority'), 1000),
        'revision': winbase.as_int(first('fngwinpolicyrevision'), 0),
        'unrestricted': winbase.as_bool(first('fngwinpolicyunrestricted'),
                                        False),
        'hostcategory': first('hostcategory'),
        'usercategory': first('usercategory'),
        'memberhost': [DN(v) for v in entry.get('memberhost', [])],
        'memberuser': [DN(v) for v in entry.get('memberuser', [])],
        'items': items,
    }


def _matches(category, members, subject_dn, memberof):
    if isinstance(category, str) and category.lower() == 'all':
        return True
    if subject_dn is None:
        return False
    subjects = winbase._dn_set([subject_dn]) | winbase._dn_set(memberof)
    return bool(subjects & winbase._dn_set(members))


def applicable(policy, host):
    """Policy applies to host H (section 8.1)."""
    return policy['enabled'] and _matches(
        policy['hostcategory'], policy['memberhost'], host['dn'],
        host.get('memberof', ()))


def user_applies(policy, user):
    return user is not None and _matches(
        policy['usercategory'], policy['memberuser'], user['dn'],
        user.get('memberof', ()))


def entries_digest(entries):
    ordered = sorted(entries, key=lambda e: winbundle.sort_key(
        e['item'], e['key']))
    return winbase.digest([[e['key'], winbundle.strip_for_digest(e['item'])]
                           for e in ordered])


def order_entries(entries):
    return sorted(entries, key=lambda e: winbundle.sort_key(
        e['item'], e['key']))


def _baseline_policy(items):
    return {'cn': BASELINE_CN, 'ipauniqueid': None,
            'priority': BASELINE_PRIORITY, 'revision': 0, 'enabled': True,
            'hostcategory': 'all', 'usercategory': None, 'memberhost': [],
            'memberuser': [], 'items': list(items), 'baseline': True}


def sorted_applicable(policies, host):
    applic = [p for p in policies if applicable(p, host)]
    applic.sort(key=lambda p: (p['priority'], p['cn'].casefold()))
    return applic


def restricted_items(policy, realm_domains, warnings):
    """The items of a policy without the unrestricted flag, minus every
    unrestricted item (section 8.4).

    The API refuses to store such items, but "System: Modify Windows
    Policies" lets a restricted policy administrator write
    fngWinPolicyItem with plain LDAP, bypassing that check.  The class is
    therefore enforced again whenever items are read for a resultant, so
    the agent never receives them.
    """
    kept = []
    for item in policy['items']:
        if (item['type'] not in winbundle.PRESET_TYPES and
                winbundle.item_class(item, realm_domains) == 'unrestricted'):
            warnings.append(
                'policy %s: unrestricted item %s (%s) ignored; the policy '
                'does not have --unrestricted=TRUE' % (
                    policy['cn'], item.get('id', '?'),
                    winbundle.precedence_key(item)))
            continue
        kept.append(item)
    return kept


def compute_resultant(policies, host, user=None, baseline=(),
                      realm_domains=(), applic=None):
    """Effective policy of *host* (and optionally *user*).

    *policies* are dicts from ``policy_from_entry``; *host* and *user* are
    ``{'dn': DN, 'memberof': [DN, ...]}``.  Returns a dict with
    ``policies``, ``machine``, ``user``, ``overridden``, ``warnings`` and
    ``digest`` ({'machine', 'user'}).
    """
    warnings = []
    if applic is None:
        applic = sorted_applicable(policies, host)
    expanded = []
    has_audit = False
    for p in applic:
        stored = p['items']
        if not p.get('unrestricted'):
            stored = restricted_items(p, realm_domains, warnings)
        try:
            items = expand_presets(stored, realm_domains)
        except BundleError as e:
            warnings.append('policy %s: preset expansion failed: %s' % (
                p['cn'], e))
            items = []
        expanded.append((p, items))
        has_audit = has_audit or any(i['type'] == 'audit' for i in items)
    base_items = list(baseline)
    if has_audit:
        base_items.append(winbundle.normalize_item(AUDIT_BASELINE_ITEM))
    ordered = [(_baseline_policy(base_items), base_items)] + expanded

    machine, users, overridden = {}, {}, []
    summary = []
    for p, items in ordered:
        applies_user = bool(p.get('baseline') is None and
                            user_applies(p, user))
        info = {'cn': p['cn'], 'priority': p['priority'],
                'revision': p['revision'], 'applies_machine': True,
                'applies_user': applies_user}
        if p.get('ipauniqueid'):
            info['ipauniqueid'] = p['ipauniqueid']
        summary.append(info)
        for item in items:
            if item['scope'] == 'machine':
                target = machine
            elif applies_user:
                target = users
            else:
                continue
            key = winbundle.precedence_key(item)
            if key in target:
                winner = target[key]['policy']
                overridden.append({'key': key, 'policy': p['cn'],
                                   'winner': winner, 'item': item})
                if winner == BASELINE_CN:
                    warnings.append(
                        'item %s of policy %s sets %s, which the baseline '
                        'owns; it is ignored' % (item.get('id', '?'),
                                                 p['cn'], key))
                continue
            target[key] = {'key': key, 'policy': p['cn'], 'item': item}
            if (item['type'] == 'firewall' and
                    'domain' in item.get('profiles', ())):
                warnings.append(
                    'firewall item %s of policy %s includes the domain '
                    'profile, which is inert on realm members' % (
                        item.get('id', '?'), p['cn']))
    machine_list = order_entries(machine.values())
    user_list = order_entries(users.values())
    return {
        'policies': summary,
        'machine': machine_list,
        'user': user_list,
        'overridden': overridden,
        'warnings': warnings,
        'digest': {'machine': entries_digest(machine_list),
                   'user': entries_digest(user_list)},
    }


def policy_section(policies, host, users, baseline=(), realm_domains=()):
    """The ``policy`` section of a check-in response (section 7.6.3).

    *users* maps uid -> ``{'dn', 'memberof'}`` of the provisioned users.
    Identical per-user resultants are deduplicated in ``user_sets``.
    """
    applic = sorted_applicable(policies, host)
    machine = compute_resultant(policies, host, None, baseline,
                                realm_domains, applic=applic)
    user_sets, user_map, warnings = {}, {}, list(machine['warnings'])
    for uid in sorted(users):
        res = compute_resultant(policies, host, users[uid], baseline,
                                realm_domains, applic=applic)
        d = res['digest']['user']
        user_sets.setdefault(d, res['user'])
        user_map[uid] = d
    section = {
        'machine': machine['machine'],
        'user_sets': user_sets,
        'user_map': user_map,
    }
    section['digest'] = winbase.digest({
        'machine': machine['digest']['machine'],
        'user_sets': sorted(user_sets),
        'user_map': user_map,
    })
    return section, warnings


# ---------------------------------------------------------------------------
# LDAP helpers shared with winhost and wincheckin
# ---------------------------------------------------------------------------

def load_policies(conn, warnings=None):
    base = DN(winbase.CONTAINER_WINPOLICY, api.env.basedn)
    try:
        entries, _truncated = conn.find_entries(
            '(objectclass=fngwinpolicy)', _POLICY_ATTRS, base,
            scope=conn.SCOPE_ONELEVEL)
    except errors.NotFound:
        return []
    return [policy_from_entry(e, warnings) for e in entries]


def compute_baseline(conn, cfg, certs=None):
    if certs is None:
        certs = winbase.ca_certificates(conn)
    pem = winbase.ca_chain_pem(certs)
    pems = [p + '-----END CERTIFICATE-----\n'
            for p in pem.split('-----END CERTIFICATE-----\n') if p.strip()]
    return baseline_items(cfg, api.env.realm, pems)


def host_context(entry):
    return {'dn': entry.dn, 'memberof': list(entry.get('memberof', []))}


def check_items_class(items, unrestricted, realm_domains):
    """Raise ValidationError if an unrestricted item is stored in a
    restricted policy (section 8.4)."""
    if unrestricted:
        return
    for item in items:
        if item['type'] in winbundle.PRESET_TYPES:
            continue
        if winbundle.item_class(item, realm_domains) == 'unrestricted':
            raise errors.ValidationError(
                name='item',
                error=_('item %(id)s (%(key)s) is unrestricted; the policy '
                        'must have --unrestricted=TRUE') % dict(
                    id=item.get('id', '?'),
                    key=winbundle.precedence_key(item)))


def new_item_id(existing):
    while True:
        candidate = 'i' + secrets.token_hex(4)
        if candidate not in existing:
            return candidate


def is_all(options, attribute):
    value = options.get(attribute)
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    return isinstance(value, str) and value.lower() == 'all'


# ---------------------------------------------------------------------------
# Plugins
# ---------------------------------------------------------------------------

_READ_ATTRS = {
    'cn', 'description', 'ipaenabledflag', 'ipauniqueid', 'usercategory',
    'hostcategory', 'memberuser', 'memberhost', 'member', 'objectclass',
    'externalhost', 'fngwinpolicypriority', 'fngwinpolicyitem',
    'fngwinpolicybundle', 'fngwinpolicybundledigest', 'fngwinpolicyrevision',
    'fngwinpolicyunrestricted',
}
_WRITE_ATTRS = {
    'cn', 'description', 'ipaenabledflag', 'fngwinpolicypriority',
    'fngwinpolicyitem', 'fngwinpolicybundle', 'fngwinpolicybundledigest',
    'fngwinpolicyrevision', 'usercategory', 'hostcategory', 'memberuser',
    'memberhost',
}
_RESTRICTED_FILTER = ['(objectclass=fngwinpolicy)',
                      '(!(fngwinpolicyunrestricted=TRUE))']


@register()
class winpolicy(LDAPObject):
    """
    Windows policy object.
    """
    container_dn = winbase.CONTAINER_WINPOLICY
    object_name = _('Windows policy')
    object_name_plural = _('Windows policies')
    object_class = ['ipaassociation', 'fngwinpolicy']
    permission_filter_objectclasses = ['fngwinpolicy']
    default_attributes = [
        'cn', 'description', 'ipaenabledflag', 'usercategory',
        'hostcategory', 'memberuser', 'memberhost', 'fngwinpolicypriority',
        'fngwinpolicyrevision', 'fngwinpolicyunrestricted',
        'fngwinpolicybundledigest',
    ]
    search_attributes = ['cn', 'description', 'fngwinpolicypriority',
                         'fngwinpolicyunrestricted', 'ipaenabledflag']
    uuid_attribute = 'ipauniqueid'
    rdn_attribute = 'ipauniqueid'
    allow_rename = True
    attribute_members = {
        'memberuser': ['user', 'group'],
        'memberhost': ['host', 'hostgroup'],
    }
    managed_permissions = {
        'System: Read Windows Policies': {
            'ipapermbindruletype': 'all',
            'ipapermright': {'read', 'search', 'compare'},
            'ipapermdefaultattr': _READ_ATTRS,
        },
        'System: Add Windows Policies': {
            'ipapermright': {'add'},
            'ipapermtargetfilter': _RESTRICTED_FILTER,
            'default_privileges': {
                'Windows Policy Administrators',
                'Windows Policy Administrators (Unrestricted)',
            },
        },
        'System: Delete Windows Policies': {
            'ipapermright': {'delete'},
            'ipapermtargetfilter': _RESTRICTED_FILTER,
            'default_privileges': {'Windows Policy Administrators'},
        },
        'System: Modify Windows Policies': {
            'ipapermright': {'write'},
            'ipapermtargetfilter': _RESTRICTED_FILTER,
            'ipapermdefaultattr': _WRITE_ATTRS,
            'default_privileges': {'Windows Policy Administrators'},
        },
        'System: Manage Unrestricted Windows Policies': {
            'ipapermright': {'write', 'delete'},
            'ipapermtargetfilter': ['(objectclass=fngwinpolicy)'],
            'ipapermdefaultattr': _WRITE_ATTRS | {'fngwinpolicyunrestricted'},
            'default_privileges': {
                'Windows Policy Administrators (Unrestricted)',
            },
        },
    }

    label = _('Windows Policies')
    label_singular = _('Windows Policy')

    takes_params = (
        Str('cn',
            cli_name='name',
            label=_('Policy name'),
            primary_key=True,
        ),
        Str('description?',
            cli_name='desc',
            label=_('Description'),
        ),
        Int('fngwinpolicypriority?',
            cli_name='priority',
            label=_('Priority'),
            doc=_('Precedence of the policy: the lower number wins '
                  '(0-65535, default 1000)'),
            minvalue=0,
            maxvalue=65535,
        ),
        StrEnum('usercategory?',
            cli_name='usercat',
            label=_('User category'),
            doc=_('User category the policy applies to'),
            values=(u'all', ),
        ),
        StrEnum('hostcategory?',
            cli_name='hostcat',
            label=_('Host category'),
            doc=_('Host category the policy applies to'),
            values=(u'all', ),
        ),
        Bool('ipaenabledflag?',
             label=_('Enabled'),
             flags=['no_option'],
        ),
        Bool('fngwinpolicyunrestricted?',
             cli_name='unrestricted',
             label=_('Unrestricted'),
             doc=_('Allow unrestricted item types (requires the Windows '
                   'Policy Administrators (Unrestricted) privilege)'),
             flags=['no_create'],
        ),
        Int('fngwinpolicyrevision?',
            label=_('Revision'),
            flags=['no_create', 'no_update', 'no_search'],
        ),
        Str('fngwinpolicybundledigest?',
            label=_('Bundle digest'),
            flags=['no_create', 'no_update', 'no_search'],
        ),
        Str('fngwinpolicyitem*',
            label=_('Items'),
            flags=['no_create', 'no_update', 'no_search', 'no_option'],
        ),
        Bytes('fngwinpolicybundle?',
              label=_('Bundle'),
              flags=['no_create', 'no_update', 'no_search', 'no_option',
                     'no_output'],
        ),
        Int('item_count?',
            label=_('Number of items'),
            flags=['no_create', 'no_update', 'no_search',
                   'virtual_attribute'],
        ),
        Str('memberuser_user?',
            label=_('Users'),
            flags=['no_create', 'no_update', 'no_search'],
        ),
        Str('memberuser_group?',
            label=_('User Groups'),
            flags=['no_create', 'no_update', 'no_search'],
        ),
        Str('memberhost_host?',
            label=_('Hosts'),
            flags=['no_create', 'no_update', 'no_search'],
        ),
        Str('memberhost_hostgroup?',
            label=_('Host Groups'),
            flags=['no_create', 'no_update', 'no_search'],
        ),
    )

    def get_entry_attrs(self, ldap, dn, keys, attrs=None):
        try:
            return ldap.get_entry(dn, attrs or _POLICY_ATTRS)
        except errors.NotFound:
            raise self.handle_not_found(*keys)

    def stored_items(self, entry):
        items = []
        for raw in entry.get('fngwinpolicyitem', []):
            try:
                items.append(winbundle.normalize_item(json.loads(raw)))
            except (ValueError, BundleError) as e:
                raise errors.ValidationError(
                    name='item',
                    error=_('a stored item is invalid (%(error)s); remove it '
                            'with winpolicy-remove-item') % dict(error=e))
        return items

    def write_items(self, ldap, entry, items, extra=None):
        """Re-validate and store all items of a policy (section 8.4)."""
        if len(items) > winbundle.MAX_ITEMS_PER_POLICY:
            raise errors.ValidationError(
                name='item', error=_('a policy holds at most %d items') %
                winbundle.MAX_ITEMS_PER_POLICY)
        domains = winbase.realm_domains(ldap)
        try:
            expanded = expand_presets(items, domains)
        except BundleError as e:
            raise errors.ValidationError(name='item', error=str(e))
        if len(expanded) > winbundle.MAX_EXPANDED_ITEMS:
            raise errors.ValidationError(
                name='item', error=_('a policy holds at most %d items after '
                                     'preset expansion') %
                winbundle.MAX_EXPANDED_ITEMS)
        unrestricted = winbase.as_bool(
            winbase.single(entry, 'fngwinpolicyunrestricted'), False)
        check_items_class(items, unrestricted, domains)
        ids = [i['id'] for i in items]
        if len(set(ids)) != len(ids):
            raise errors.ValidationError(name='item',
                                         error=_('item ids must be unique'))
        entry['fngwinpolicyitem'] = [
            winbundle.canonical_json(i).decode('utf-8') for i in items]
        revision = winbase.as_int(
            winbase.single(entry, 'fngwinpolicyrevision'), 0)
        entry['fngwinpolicyrevision'] = [revision + 1]
        for attr, value in (extra or {}).items():
            entry[attr] = value
        try:
            ldap.update_entry(entry)
        except errors.EmptyModlist:
            pass

    def baseline_warnings(self, ldap, items):
        """Warnings for items that collide with baseline keys."""
        try:
            cfg = winbase.load_config(ldap)
            base = {winbundle.precedence_key(i)
                    for i in compute_baseline(ldap, cfg)}
            base.add(winbundle.precedence_key(
                winbundle.normalize_item(AUDIT_BASELINE_ITEM)))
            domains = winbase.realm_domains(ldap)
            expanded = expand_presets(items, domains)
        except (errors.PublicError, BundleError):
            return []
        return ['item %s sets %s, which the baseline owns; it will always '
                'lose' % (i.get('id', '?'), winbundle.precedence_key(i))
                for i in expanded
                if i['scope'] == 'machine' and
                winbundle.precedence_key(i) in base]

    def add_item_count(self, entry_attrs):
        entry_attrs['item_count'] = len(
            entry_attrs.get('fngwinpolicyitem', []))


def _strip_items(entry_attrs, options):
    if not options.get('all'):
        entry_attrs.pop('fngwinpolicyitem', None)
    entry_attrs.pop('fngwinpolicybundle', None)


@register()
class winpolicy_add(LDAPCreate):
    __doc__ = _('Create a new Windows policy.')

    msg_summary = _('Added Windows policy "%(value)s"')

    def pre_callback(self, ldap, dn, entry_attrs, attrs_list, *keys,
                     **options):
        assert isinstance(dn, DN)
        entry_attrs['ipaenabledflag'] = True
        entry_attrs.setdefault('fngwinpolicypriority', 1000)
        entry_attrs['fngwinpolicyrevision'] = 0
        entry_attrs.pop('fngwinpolicyunrestricted', None)
        return dn

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        self.obj.add_item_count(entry_attrs)
        _strip_items(entry_attrs, options)
        return dn


@register()
class winpolicy_del(LDAPDelete):
    __doc__ = _('Delete a Windows policy.')

    msg_summary = _('Deleted Windows policy "%(value)s"')


@register()
class winpolicy_mod(LDAPUpdate):
    __doc__ = _('Modify a Windows policy.')

    msg_summary = _('Modified Windows policy "%(value)s"')

    def pre_callback(self, ldap, dn, entry_attrs, attrs_list, *keys,
                     **options):
        assert isinstance(dn, DN)
        old = self.obj.get_entry_attrs(ldap, dn, keys)
        dn = old.dn
        if is_all(options, 'usercategory') and 'memberuser' in old:
            raise errors.MutuallyExclusiveError(
                reason=_("user category cannot be set to 'all' while there "
                         "are allowed users"))
        if is_all(options, 'hostcategory') and 'memberhost' in old:
            raise errors.MutuallyExclusiveError(
                reason=_("host category cannot be set to 'all' while there "
                         "are allowed hosts"))
        for attr in ('fngwinpolicyitem', 'fngwinpolicyrevision',
                     'fngwinpolicybundle', 'fngwinpolicybundledigest'):
            if attr in entry_attrs:
                raise errors.ValidationError(
                    name=attr, error=_('use winpolicy-add-item, '
                                       'winpolicy-remove-item or '
                                       'winpolicy-import-bundle'))
        revision = winbase.as_int(
            winbase.single(old, 'fngwinpolicyrevision'), 0)
        if 'fngwinpolicypriority' in entry_attrs:
            new = winbase.as_int(winbase.single(
                entry_attrs, 'fngwinpolicypriority'))
            if new != winbase.as_int(winbase.single(
                    old, 'fngwinpolicypriority'), 1000):
                entry_attrs['fngwinpolicyrevision'] = revision + 1
        if 'fngwinpolicyunrestricted' in entry_attrs:
            flag = winbase.as_bool(winbase.single(
                entry_attrs, 'fngwinpolicyunrestricted'), False)
            if not flag:
                items = self.obj.stored_items(old)
                check_items_class(items, False, winbase.realm_domains(ldap))
        attrs_list.append('fngwinpolicyitem')
        return dn

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        self.obj.add_item_count(entry_attrs)
        _strip_items(entry_attrs, options)
        return dn


@register()
class winpolicy_find(LDAPSearch):
    __doc__ = _('Search for Windows policies.')

    msg_summary = ngettext(
        '%(count)d Windows policy matched',
        '%(count)d Windows policies matched', 0
    )

    def pre_callback(self, ldap, filter, attrs_list, base_dn, scope, *args,
                     **options):
        if not options.get('pkey_only'):
            attrs_list.append('fngwinpolicyitem')
        return (filter, base_dn, scope)

    def post_callback(self, ldap, entries, truncated, *args, **options):
        if options.get('pkey_only', False):
            return truncated
        for entry in entries:
            self.obj.add_item_count(entry)
            _strip_items(entry, options)
        return truncated


@register()
class winpolicy_show(LDAPRetrieve):
    __doc__ = _('Display the properties of a Windows policy.')

    takes_options = LDAPRetrieve.takes_options + (
        Flag('items',
             label=_('Items'),
             doc=_('Show all items, including the expansion of presets'),
        ),
    )

    has_output_params = LDAPRetrieve.has_output_params + (
        Str('items', label=_('Items')),
        Str('expanded_items', label=_('Expanded preset items')),
    )

    def pre_callback(self, ldap, dn, attrs_list, *keys, **options):
        attrs_list.append('fngwinpolicyitem')
        return dn

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        self.obj.add_item_count(entry_attrs)
        if options.get('items'):
            stored = []
            for raw in entry_attrs.get('fngwinpolicyitem', []):
                try:
                    stored.append(winbundle.normalize_item(json.loads(raw)))
                except (ValueError, BundleError):
                    stored.append({'invalid': raw})
            entry_attrs['items'] = [
                winbundle.canonical_json(i).decode('utf-8') for i in stored]
            valid = [i for i in stored if 'invalid' not in i]
            presets = [i for i in valid
                       if i['type'] in winbundle.PRESET_TYPES]
            if presets:
                expanded = expand_presets(presets, winbase.realm_domains(ldap))
                entry_attrs['expanded_items'] = [
                    winbundle.canonical_json(i).decode('utf-8')
                    for i in expanded]
        _strip_items(entry_attrs, options)
        return dn


class _winpolicy_toggle(LDAPQuery):
    has_output = output.standard_value
    enabled = None

    def execute(self, cn, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(cn)
        try:
            entry_attrs = ldap.get_entry(dn, ['ipaenabledflag'])
        except errors.NotFound:
            raise self.obj.handle_not_found(cn)
        entry_attrs['ipaenabledflag'] = [self.enabled]
        try:
            ldap.update_entry(entry_attrs)
        except errors.EmptyModlist:
            pass
        return dict(result=True, value=pkey_to_value(cn, options))


@register()
class winpolicy_enable(_winpolicy_toggle):
    __doc__ = _('Enable a Windows policy.')

    msg_summary = _('Enabled Windows policy "%(value)s"')
    enabled = True


@register()
class winpolicy_disable(_winpolicy_toggle):
    __doc__ = _('Disable a Windows policy.')

    msg_summary = _('Disabled Windows policy "%(value)s"')
    enabled = False


def _category_guard(obj, ldap, dn, keys, category, what):
    entry = obj.get_entry_attrs(ldap, dn, keys, [category])
    if is_all({category: winbase.single(entry, category)}, category):
        raise errors.MutuallyExclusiveError(
            reason=_("%(what)s cannot be added when %(cat)s='all'") % dict(
                what=what, cat=category))
    return entry.dn


@register()
class winpolicy_add_user(LDAPAddMember):
    __doc__ = _('Add users and groups to a Windows policy.')

    member_attributes = ['memberuser']
    member_count_out = ('%i object added.', '%i objects added.')

    def pre_callback(self, ldap, dn, found, not_found, *keys, **options):
        return _category_guard(self.obj, ldap, dn, keys, 'usercategory',
                               _('users'))


@register()
class winpolicy_remove_user(LDAPRemoveMember):
    __doc__ = _('Remove users and groups from a Windows policy.')

    member_attributes = ['memberuser']
    member_count_out = ('%i object removed.', '%i objects removed.')


@register()
class winpolicy_add_host(LDAPAddMember):
    __doc__ = _('Add hosts and host groups to a Windows policy.')

    member_attributes = ['memberhost']
    member_count_out = ('%i object added.', '%i objects added.')

    def pre_callback(self, ldap, dn, found, not_found, *keys, **options):
        return _category_guard(self.obj, ldap, dn, keys, 'hostcategory',
                               _('hosts'))


@register()
class winpolicy_remove_host(LDAPRemoveMember):
    __doc__ = _('Remove hosts and host groups from a Windows policy.')

    member_attributes = ['memberhost']
    member_count_out = ('%i object removed.', '%i objects removed.')


def _entry_output(obj, ldap, dn, keys, options):
    entry = ldap.get_entry(dn, obj.default_attributes + ['fngwinpolicyitem'])
    obj.add_item_count(entry)
    obj.convert_attribute_members(entry, *keys, **options)
    _strip_items(entry, options)
    result = entry_to_dict(entry, **options)
    result['dn'] = entry.dn
    return result


@register()
class winpolicy_add_item(LDAPQuery):
    __doc__ = _('Add items to a Windows policy.')

    msg_summary = _('Added items to Windows policy "%(value)s"')
    has_output = output.standard_entry + (
        output.Output('item_ids', (list, tuple), _('Item IDs')),
        output.Output('warnings', (list, tuple), _('Warnings')),
    )
    takes_options = LDAPQuery.takes_options + (
        Str('item+',
            cli_name='item',
            label=_('Item'),
            doc=_('Policy item as a JSON object'),
        ),
    )

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys)
        entry = self.obj.get_entry_attrs(ldap, dn, keys)
        items = self.obj.stored_items(entry)
        existing = {i['id'] for i in items if 'id' in i}
        added = []
        for text in options['item']:
            try:
                raw = json.loads(text)
            except ValueError as e:
                raise errors.ValidationError(name='item',
                                             error=_('invalid JSON: %s') % e)
            if isinstance(raw, dict):
                raw.pop('origin', None)
            try:
                item = winbundle.normalize_item(raw, origin='manual')
            except BundleError as e:
                raise errors.ValidationError(name='item', error=str(e))
            if 'id' in item:
                if item['id'] in existing:
                    raise errors.DuplicateEntry(
                        message=_('item id %s already exists') % item['id'])
            else:
                item['id'] = new_item_id(existing)
            existing.add(item['id'])
            items.append(item)
            added.append(item)
        self.obj.write_items(ldap, entry, items)
        return dict(
            result=_entry_output(self.obj, ldap, entry.dn, keys, options),
            value=pkey_to_value(keys[-1], options),
            item_ids=[i['id'] for i in added],
            warnings=self.obj.baseline_warnings(ldap, added),
        )


@register()
class winpolicy_remove_item(LDAPQuery):
    __doc__ = _('Remove items from a Windows policy.')

    msg_summary = _('Removed items from Windows policy "%(value)s"')
    has_output = output.standard_entry
    takes_options = LDAPQuery.takes_options + (
        Str('item_id+',
            cli_name='item_id',
            label=_('Item ID'),
        ),
    )

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys)
        entry = self.obj.get_entry_attrs(ldap, dn, keys)
        stored = entry.get('fngwinpolicyitem', [])
        remove = set(options['item_id'])
        keep, found = [], set()
        for raw in stored:
            try:
                item_id = json.loads(raw).get('id')
            except (ValueError, AttributeError):
                item_id = None
            if item_id in remove:
                found.add(item_id)
            else:
                keep.append(raw)
        missing = remove - found
        if missing:
            raise errors.AttrValueNotFound(
                attr='item', value=', '.join(sorted(missing)))
        items = []
        for raw in keep:
            try:
                items.append(winbundle.normalize_item(json.loads(raw)))
            except (ValueError, BundleError) as e:
                raise errors.ValidationError(
                    name='item', error=_('a stored item is invalid: %s') % e)
        self.obj.write_items(ldap, entry, items)
        return dict(
            result=_entry_output(self.obj, ldap, entry.dn, keys, options),
            value=pkey_to_value(keys[-1], options),
        )


@register()
class winpolicy_import_bundle(LDAPQuery):
    __doc__ = _('Import Registry.pol, GptTmpl.inf and audit.csv settings '
                'into a Windows policy.')

    msg_summary = _('Imported a bundle into Windows policy "%(value)s"')
    has_output = output.standard_entry + (
        output.Output('items_added', int, _('Number of items added')),
        output.Output('warnings', (list, tuple), _('Warnings')),
        output.Output('bundle_digest', str, _('Bundle digest')),
    )
    takes_options = LDAPQuery.takes_options + (
        # never logged: log lines and the API audit record show the size
        # and the SHA-256 digest, which equals the stored bundle digest
        Bytes('bundle',
              label=_('Bundle'),
              doc=_('GPO bundle: a ZIP (GPMC or LGPO backup layout), a '
                    'Registry.pol, a GptTmpl.inf or an audit.csv'),
              maxlength=winbundle.MAX_BUNDLE_SIZE,
              flags=['no_log'],
        ),
        Flag('replace',
             label=_('Replace'),
             doc=_('Remove items imported from a bundle before importing'),
        ),
        Flag('ignore_unsupported',
             label=_('Ignore unsupported content'),
             doc=_('Skip unsupported files, sections and settings with a '
                   'warning instead of failing'),
        ),
        StrEnum('scope?',
                label=_('Scope'),
                doc=_('Scope of a bare Registry.pol file'),
                values=(u'machine', u'user'),
        ),
    )

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys)
        # read the stored bundle too: the LDAPEntry modlist deletes an
        # attribute set to None only if it was read (a bare Registry.pol
        # import after a ZIP import kept the old original ZIP)
        entry = self.obj.get_entry_attrs(
            ldap, dn, keys, _POLICY_ATTRS + ['fngwinpolicybundle',
                                             'fngwinpolicybundledigest'])
        data = options['bundle']
        try:
            parsed = winbundle.import_bundle(
                data, scope=options.get('scope'),
                ignore_unsupported=options.get('ignore_unsupported', False))
        except BundleError as e:
            raise errors.ValidationError(name='bundle', error=str(e))
        items = self.obj.stored_items(entry)
        if options.get('replace'):
            items = [i for i in items
                     if not i.get('origin', '').startswith('bundle:')]
        existing = {i['id'] for i in items if 'id' in i}
        incoming = {winbundle.precedence_key(i): i for i in parsed['items']}
        # an imported setting replaces a previously imported one with the
        # same precedence key; manual items are never touched
        items = [i for i in items
                 if not (i.get('origin', '').startswith('bundle:') and
                         winbundle.precedence_key(i) in incoming)]
        existing = {i['id'] for i in items}
        added = []
        for item in parsed['items']:
            item = dict(item)
            item['id'] = new_item_id(existing)
            existing.add(item['id'])
            items.append(item)
            added.append(item)
        extra = {'fngwinpolicybundledigest': [parsed['digest']]}
        if parsed['is_zip'] and len(data) <= winbundle.MAX_BUNDLE_SIZE:
            extra['fngwinpolicybundle'] = [data]
        else:
            extra['fngwinpolicybundle'] = None
        self.obj.write_items(ldap, entry, items, extra)
        warnings = list(parsed['warnings']) + self.obj.baseline_warnings(
            ldap, added)
        logger.info('winpolicy %s: imported %d items from %s (%s)',
                    keys[-1], len(added), ', '.join(parsed['files']),
                    parsed['digest'])
        return dict(
            result=_entry_output(self.obj, ldap, entry.dn, keys, options),
            value=pkey_to_value(keys[-1], options),
            items_added=len(added),
            warnings=warnings,
            bundle_digest=parsed['digest'],
        )


@register()
class winpolicy_export_bundle(LDAPQuery):
    __doc__ = _('Export a Windows policy as a GPO bundle (ZIP).')

    msg_summary = _('Exported Windows policy "%(value)s"')
    has_output = (
        output.summary,
        output.Output('result', dict, _('Bundle')),
        output.value,
    )
    has_output_params = (
        Bytes('bundle', label=_('Bundle')),
        Str('bundle_digest', label=_('Bundle digest')),
        Str('warnings', label=_('Warnings')),
    )
    takes_options = LDAPQuery.takes_options + (
        Flag('original',
             label=_('Original'),
             doc=_('Return the stored original ZIP instead of a bundle '
                   'generated from the items'),
        ),
    )

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys)
        entry = self.obj.get_entry_attrs(
            ldap, dn, keys, _POLICY_ATTRS + ['fngwinpolicybundle',
                                             'fngwinpolicybundledigest'])
        warnings = []
        if options.get('original'):
            data = winbase.single(entry, 'fngwinpolicybundle')
            if not data:
                raise errors.NotFound(
                    reason=_('policy %s has no stored original bundle') %
                    keys[-1])
            data = bytes(data)
        else:
            items = self.obj.stored_items(entry)
            revision = winbase.as_int(
                winbase.single(entry, 'fngwinpolicyrevision'), 0)
            data, warnings = winbundle.export_bundle(items, revision)
        return dict(
            result=dict(bundle=data,
                        bundle_digest=winbase.sha256_tag(data),
                        warnings=warnings),
            value=pkey_to_value(keys[-1], options),
        )


@register()
class winpolicy_resultant(Command):
    __doc__ = _('Compute the effective Windows policy of a host (and user).')

    has_output = (
        output.Output('result', dict, _('Resultant policy')),
    )
    takes_options = (
        Str('user?',
            cli_name='user',
            label=_('User'),
            doc=_('Also compute the user-scope items of this user'),
        ),
        Flag('all',
             cli_name='all',
             doc=_('Include overridden items in full'),
             exclude='webui',
        ),
    )

    takes_args = (
        Str('host',
            cli_name='hostname',
            label=_('Host name'),
            normalizer=lambda value: value.lower(),
        ),
    )

    def execute(self, host, **options):
        ldap = self.api.Backend.ldap2
        warnings = []
        try:
            host_entry = ldap.get_entry(
                winbase.host_dn(host),
                ['objectclass', 'fqdn', 'memberof', 'fngwincheckindata'])
        except errors.NotFound:
            raise errors.NotFound(reason=_('%s: Windows host not found') %
                                  host)
        if winbase.OC_WINDOWS_HOST not in {
                oc.lower() for oc in host_entry.get('objectclass', [])}:
            raise errors.NotFound(reason=_('%s: Windows host not found') %
                                  host)
        user_ctx = None
        uid = options.get('user')
        if uid:
            user_dn = DN(('uid', uid), api.env.container_user,
                         api.env.basedn)
            try:
                user_entry = ldap.get_entry(user_dn, ['memberof'])
            except errors.NotFound:
                raise errors.NotFound(reason=_('%s: user not found') % uid)
            user_ctx = {'dn': user_entry.dn,
                        'memberof': list(user_entry.get('memberof', []))}
        cfg = winbase.load_config(ldap)
        domains = winbase.realm_domains(ldap)
        policies = load_policies(ldap, warnings)
        res = compute_resultant(policies, host_context(host_entry), user_ctx,
                                compute_baseline(ldap, cfg), domains)
        report = winbase.json_loads_or_none(
            winbase.single(host_entry, 'fngwincheckindata'))
        agent = None
        if isinstance(report, dict):
            applied = (report.get('report') or {}).get('applied') or {}
            agent = {'reported_digest': applied.get('policy_digest'),
                     'reported_at': report.get('received_at'),
                     'failures': applied.get('failures') or []}
        overridden = res['overridden']
        if not options.get('all'):
            overridden = [{k: v for k, v in o.items() if k != 'item'}
                          for o in overridden]
        return dict(result={
            'host': str(host_entry.single_value['fqdn']),
            'user': uid,
            'digest': res['digest'],
            'policies': res['policies'],
            'machine': res['machine'],
            'user_items': res['user'],
            'overridden': overridden,
            'warnings': warnings + res['warnings'],
            'agent': agent,
        })
