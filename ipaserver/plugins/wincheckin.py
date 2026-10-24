#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

import datetime
import ipaddress
import logging
import re

from ipalib import api, errors, output
from ipalib import Command, Method, Password, Str, StrEnum
from ipalib import _
from ipalib.parameters import Dict
from ipalib.plugable import Registry
from ipapython.dn import DN

from . import winbase
from . import wincrypto
from . import winpolicy
from .winconfig import get_public_key
from .winescrow import intake_bitlocker, intake_laps, parse_stored
from .winlocalgroupmap import USERS_SID

__doc__ = _("""
Windows agent check-in

Commands used by fng-agent with the host's own Kerberos identity: the
periodic check-in, which returns the realm data, the local accounts and
groups, the effective policy and the LAPS, BitLocker and update directives
computed for the calling host, and the machine password rotation.  They are
not available on the command line.
""")

logger = logging.getLogger(__name__)

register = Registry()

topic = 'windows'

MAX_REPORT_SIZE = 32 * 1024
MAX_RESPONSE_SIZE = 8 * 1024 * 1024
CHECKIN_WRITE_INTERVAL = datetime.timedelta(minutes=30)
ROTATION_GUARD = datetime.timedelta(minutes=10)
SEARCH_BATCH = 100

_HBAC_RULE_ATTRS = ['cn', 'ipauniqueid', 'ipaenabledflag', 'accessruletype',
                    'usercategory', 'hostcategory', 'servicecategory',
                    'memberuser', 'memberhost', 'memberservice']
_USER_ATTRS = ['uid', 'cn', 'krbcanonicalname', 'krbprincipalname',
               'ipauniqueid', 'nsaccountlock', 'memberof',
               'ipanthomedirectory', 'ipanthomedirectorydrive',
               'ipantlogonscript', 'ipantprofilepath']
_MAP_ATTRS = ['cn', 'ipaenabledflag', 'usercategory', 'hostcategory',
              'memberuser', 'memberhost', 'fngwinlocalgroupsid',
              'fngwinlocalgroupname', 'fngwinlocalgroupauthoritative']
_SEMVER_RE = re.compile(r'^(\d+)\.(\d+)\.(\d+)')


# ---------------------------------------------------------------------------
# Report validation (design 7.6.1)
# ---------------------------------------------------------------------------

#: JSON arrays arrive as tuples: ipalib.ipajson's object hook converts the
#: lists inside JSON objects to tuples (XML-RPC gives lists)
_ARRAY_TYPES = (list, tuple)


def _str_list(value, what, maxlen, itemlen=256):
    if value is None:
        return []
    if not isinstance(value, _ARRAY_TYPES) or len(value) > maxlen:
        raise errors.ValidationError(
            name='report',
            error=_('%(what)s must be a list of at most %(n)d strings') %
            dict(what=what, n=maxlen))
    out = []
    for v in value:
        if not isinstance(v, str) or len(v) > itemlen:
            raise errors.ValidationError(
                name='report', error=_('%s contains an invalid value') % what)
        out.append(v)
    return out


def validate_report(report):
    """Normalize an agent report; unknown members are dropped."""
    if report is None:
        return {}
    if not isinstance(report, dict):
        raise errors.ValidationError(name='report',
                                     error=_('must be a dictionary'))
    if len(winbase.canonical_json(report)) > MAX_REPORT_SIZE:
        raise errors.ValidationError(name='report',
                                     error=_('is larger than 32 KiB'))
    out = {}
    uptime = report.get('uptime_s')
    if uptime is not None:
        if not isinstance(uptime, int) or isinstance(uptime, bool) or \
                uptime < 0:
            raise errors.ValidationError(name='report',
                                         error=_('uptime_s is invalid'))
        out['uptime_s'] = uptime
    out['ip_addresses'] = _str_list(report.get('ip_addresses'),
                                    'ip_addresses', 32, 64)
    out['logged_on_users'] = _str_list(report.get('logged_on_users'),
                                       'logged_on_users', 64)
    out['errors'] = _str_list(report.get('errors'), 'errors', 20, 512)
    applied = report.get('applied')
    if applied is not None:
        if not isinstance(applied, dict):
            raise errors.ValidationError(name='report',
                                         error=_('applied is invalid'))
        a = {}
        for key in ('policy_digest', 'accounts_digest', 'groups_digest',
                    'applied_at'):
            if applied.get(key) is not None:
                if not isinstance(applied[key], str) or len(
                        applied[key]) > 128:
                    raise errors.ValidationError(
                        name='report', error=_('applied.%s is invalid') % key)
                a[key] = applied[key]
        failures = applied.get('failures') or []
        if not isinstance(failures, _ARRAY_TYPES) or len(failures) > 100:
            raise errors.ValidationError(
                name='report', error=_('applied.failures is invalid'))
        a['failures'] = []
        for f in failures:
            if not isinstance(f, dict):
                raise errors.ValidationError(
                    name='report', error=_('applied.failures is invalid'))
            a['failures'].append({
                'key': str(f.get('key', ''))[:1024],
                'id': str(f.get('id', ''))[:64],
                'error': str(f.get('error', ''))[:512]})
        a['actions'] = [x for x in _str_list(applied.get('actions'),
                                             'applied.actions', 8, 32)
                        if x in winbase.AGENT_ACTIONS]
        out['applied'] = a
    laps = report.get('laps')
    if laps is not None:
        if not isinstance(laps, dict):
            raise errors.ValidationError(name='report',
                                         error=_('laps is invalid'))
        seq = laps.get('applied_seq')
        if seq is not None and (not isinstance(seq, int) or
                                isinstance(seq, bool) or seq < 0):
            raise errors.ValidationError(
                name='report', error=_('laps.applied_seq is invalid'))
        out['laps'] = {'applied_seq': seq}
    mpls = report.get('machine_password_last_set')
    if mpls is not None:
        if not isinstance(mpls, str) or len(mpls) > 64:
            raise errors.ValidationError(
                name='report', error=_('machine_password_last_set is '
                                       'invalid'))
        out['machine_password_last_set'] = mpls
    return out


def _version_tuple(text):
    m = _SEMVER_RE.match(text or '')
    if not m:
        return None
    return tuple(int(x) for x in m.groups())


# ---------------------------------------------------------------------------
# Accounts, local groups and policy for one host (design 12.1-12.3, 8.6)
# ---------------------------------------------------------------------------

def load_hbac_rules(conn):
    base = DN(api.env.container_hbac, api.env.basedn)
    try:
        entries, _truncated = conn.find_entries(
            '(&(objectclass=ipahbacrule)(ipaenabledflag=TRUE)'
            '(accessruletype=allow))', _HBAC_RULE_ATTRS, base)
    except errors.NotFound:
        return []
    return [winbase.hbac_rule_from_entry(e) for e in entries]


def service_groups(conn, names):
    out = {}
    for name in names:
        dn = winbase.hbacsvc_dn(name)
        try:
            entry = conn.get_entry(dn, ['memberof'])
        except errors.NotFound:
            continue
        out[dn] = [DN(v) for v in entry.get('memberof', [])]
    return out


def _search_users(conn, user_dns, group_dns):
    base = DN(api.env.container_user, api.env.basedn)
    clauses = []
    for dn in sorted(user_dns, key=str):
        if DN(*dn[1:]) == base and dn[0].attr.lower() == 'uid':
            clauses.append(conn.make_filter({'uid': dn[0].value}))
    for dn in sorted(group_dns, key=str):
        clauses.append(conn.make_filter({'memberof': dn}))
    found = {}
    for i in range(0, len(clauses), SEARCH_BATCH):
        flt = conn.combine_filters(clauses[i:i + SEARCH_BATCH],
                                   conn.MATCH_ANY)
        flt = conn.combine_filters(['(objectclass=posixaccount)', flt],
                                   conn.MATCH_ALL)
        try:
            entries, _truncated = conn.find_entries(
                flt, _USER_ATTRS, base, scope=conn.SCOPE_ONELEVEL)
        except errors.NotFound:
            continue
        for entry in entries:
            found[winbase.normalize_dn(entry.dn)] = entry
    return list(found.values())


def _names_under(dns, container):
    base = winbase.normalize_dn(DN(container, api.env.basedn))
    out = []
    for dn in dns or ():
        dn = DN(dn)
        if winbase.normalize_dn(DN(*dn[1:])) == base:
            out.append(str(dn[0].value).lower())
    return sorted(set(out))


def pyhbac_allowed(rules, uid, user_memberof, fqdn, host_memberof, service,
                   service_memberof):
    """Evaluate *rules* with pyhbac (libipa_hbac), the SSSD engine.

    Returns None if pyhbac is not installed.
    """
    try:
        import pyhbac
    except ImportError:
        return None
    request = pyhbac.HbacRequest()
    request.user.name = uid.lower()
    request.user.groups = _names_under(user_memberof,
                                       api.env.container_group)
    request.targethost.name = fqdn.lower()
    request.targethost.groups = _names_under(host_memberof,
                                             api.env.container_hostgroup)
    request.service.name = service.lower()
    request.service.groups = _names_under(service_memberof,
                                          api.env.container_hbacservicegroup)
    request.srchost.name = fqdn.lower()
    hbac_rules = []
    for rule in rules:
        r = pyhbac.HbacRule(rule['cn'] or 'rule')
        r.enabled = bool(rule.get('enabled'))
        r.srchosts.category = {pyhbac.HBAC_CATEGORY_ALL}
        for element, cat, attr, containers in (
                (r.users, 'usercategory', 'memberuser',
                 (api.env.container_user, api.env.container_group)),
                (r.targethosts, 'hostcategory', 'memberhost',
                 (api.env.container_host, api.env.container_hostgroup)),
                (r.services, 'servicecategory', 'memberservice',
                 (api.env.container_hbacservice,
                  api.env.container_hbacservicegroup))):
            if winbase._is_all(rule.get(cat)):
                element.category = {pyhbac.HBAC_CATEGORY_ALL}
            else:
                element.names = _names_under(rule.get(attr), containers[0])
                element.groups = _names_under(rule.get(attr), containers[1])
        hbac_rules.append(r)
    try:
        return request.evaluate(hbac_rules) == pyhbac.HBAC_EVAL_ALLOW
    except pyhbac.HbacError as e:
        logger.error('pyhbac evaluation failed: %s', e)
        return False


def compute_accounts(conn, host_entry, cfg, rules=None):
    """Provisioned users P(H) (design 12.1).

    Returns ``(section_without_digest, {uid: {'dn', 'memberof'}})``.
    """
    host_dn = host_entry.dn
    host_memberof = list(host_entry.get('memberof', []))
    fqdn = str(winbase.single(host_entry, 'fqdn'))
    if rules is None:
        rules = load_hbac_rules(conn)
    services = service_groups(conn, winbase.PROVISIONING_SERVICES)
    prov = winbase.provisioning_rules(rules, host_dn, host_memberof,
                                      services)
    user_dns, group_dns = winbase.split_user_members(prov)
    candidates = _search_users(conn, user_dns, group_dns) if (
        user_dns or group_dns) else []
    laps_account = cfg.get('fngwinlapsaccountname')
    users, contexts = [], {}
    for entry in candidates:
        uid = str(winbase.single(entry, 'uid'))
        memberof = list(entry.get('memberof', []))
        # parity guard with the KDC: the user must pass HBAC (pyhbac, the
        # SSSD engine) for windows-logon or windows-rdp
        verdicts = [pyhbac_allowed(rules, uid, memberof, fqdn, host_memberof,
                                   str(svc_dn[0].value), svc_groups)
                    for svc_dn, svc_groups in services.items()]
        if verdicts and None not in verdicts and not any(verdicts):
            logger.warning('wincheckin: %s dropped by the HBAC parity '
                           'guard for %s', uid, fqdn)
            continue
        if not any(winbase.hbac_rule_matches(
                r, False, entry.dn, memberof, host_dn, host_memberof, svc,
                groups) for r in prov for svc, groups in services.items()):
            continue
        huid = str(winbase.single(entry, 'ipauniqueid', ''))
        principal = winbase.single(entry, 'krbcanonicalname') or \
            winbase.single(entry, 'krbprincipalname')
        users.append({
            'uid': uid,
            'local_name': winbase.local_name_for(uid, huid, laps_account),
            'principal': str(principal) if principal else
            '%s@%s' % (uid, api.env.realm),
            'cn': str(winbase.single(entry, 'cn', uid)),
            'ipauniqueid': huid,
            'disabled': winbase.as_bool(
                winbase.single(entry, 'nsaccountlock'), False),
            'home_dir': winbase.single(entry, 'ipanthomedirectory'),
            'home_drive': winbase.single(entry, 'ipanthomedirectorydrive'),
            'logon_script': winbase.single(entry, 'ipantlogonscript'),
            'profile_path': winbase.single(entry, 'ipantprofilepath'),
        })
        contexts[uid] = {'dn': entry.dn, 'memberof': memberof}
    for u in users:
        for key in ('home_dir', 'home_drive', 'logon_script',
                    'profile_path'):
            if u[key] is not None:
                u[key] = str(u[key])
    users.sort(key=lambda u: u['uid'])
    limit = cfg['fngwinmaxlocalaccounts']
    truncated = len(users) > limit
    if truncated:
        dropped = users[limit:]
        users = users[:limit]
        for u in dropped:
            contexts.pop(u['uid'], None)
    section = {'truncated': truncated,
               'grace_days': cfg['fngwinaccountgracedays'],
               'users': users}
    return section, contexts


def compute_local_groups(conn, host_entry, users, contexts):
    """Local groups G(H) (design 12.3)."""
    base = DN(winbase.CONTAINER_WINLOCALGROUPMAP, api.env.basedn)
    try:
        entries, _truncated = conn.find_entries(
            '(&(objectclass=fngwinlocalgroupmap)(ipaenabledflag=TRUE))',
            _MAP_ATTRS, base, scope=conn.SCOPE_ONELEVEL)
    except errors.NotFound:
        entries = []
    host = winpolicy.host_context(host_entry)
    merged = {}
    for entry in entries:
        m = {
            'enabled': True,
            'hostcategory': winbase.single(entry, 'hostcategory'),
            'usercategory': winbase.single(entry, 'usercategory'),
            'memberhost': [DN(v) for v in entry.get('memberhost', [])],
            'memberuser': [DN(v) for v in entry.get('memberuser', [])],
        }
        if not winpolicy.applicable(m, host):
            continue
        sid = winbase.single(entry, 'fngwinlocalgroupsid')
        name = winbase.single(entry, 'fngwinlocalgroupname')
        if bool(sid) == bool(name):
            continue
        authoritative = winbase.as_bool(winbase.single(
            entry, 'fngwinlocalgroupauthoritative'), False)
        if sid and str(sid).upper() == USERS_SID:
            authoritative = False
        members = set()
        for u in users:
            if winpolicy.user_applies(m, contexts.get(u['uid'])):
                members.add(u['uid'])
        key = ('sid', str(sid).upper()) if sid else ('name',
                                                     str(name).lower())
        group = merged.setdefault(key, {
            'maps': [], 'sid': str(sid).upper() if sid else None,
            'name': None if sid else str(name), 'authoritative': False,
            'members': set()})
        group['maps'].append(str(winbase.single(entry, 'cn')))
        group['authoritative'] = group['authoritative'] or authoritative
        group['members'] |= members
    groups = []
    for key in sorted(merged):
        g = merged[key]
        groups.append({'map': ','.join(sorted(g['maps'])), 'sid': g['sid'],
                       'name': g['name'],
                       'authoritative': g['authoritative'],
                       'members': sorted(g['members'])})
    return {'groups': groups}


def compute_policy(conn, host_entry, cfg, contexts, certs=None,
                   domains=None):
    warnings = []
    policies = winpolicy.load_policies(conn, warnings)
    if domains is None:
        domains = winbase.realm_domains(conn)
    section, more = winpolicy.policy_section(
        policies, winpolicy.host_context(host_entry), contexts,
        winpolicy.compute_baseline(conn, cfg, certs), domains)
    for w in warnings + more:
        logger.debug('wincheckin policy warning for %s: %s',
                     host_entry.dn, w)
    return section


def expected_policy_digest(conn, dn):
    """Policy section digest for host *dn*, computed with *conn* (the
    caller of winhost-show --policy-status); None if unavailable."""
    try:
        host_entry = conn.get_entry(dn, ['fqdn', 'memberof'])
        cfg = winbase.load_config(conn)
        _accounts, contexts = compute_accounts(conn, host_entry, cfg)
        return compute_policy(conn, host_entry, cfg, contexts)['digest']
    except errors.PublicError as e:
        logger.debug('expected policy digest unavailable: %s', e)
        return None


# ---------------------------------------------------------------------------
# Optional DNS registration (design 7.6.5)
# ---------------------------------------------------------------------------

def _usable_addresses(addresses):
    v4, v6 = [], []
    for text in addresses:
        try:
            ip = ipaddress.ip_address(text.split('%', 1)[0])
        except ValueError:
            continue
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or \
                ip.is_unspecified or ip.is_reserved:
            continue
        if ip.version == 4:
            if ip.is_private or ip.is_global:
                if str(ip) not in v4:
                    v4.append(str(ip))
        else:
            if ip in ipaddress.ip_network('fc00::/7') or ip.is_global:
                if str(ip) not in v6:
                    v6.append(str(ip))
    return sorted(v4)[:8], sorted(v6)[:8]


def record_belongs_to_host(priv, fqdn, record):
    """True if the DNS record entry was created no earlier than the host
    entry (by host-add --ip-address or by an earlier update_dns).  Unknown
    timestamps count as foreign (fail closed)."""
    try:
        host = priv.get_entry(winbase.host_dn(fqdn), ['createtimestamp'])
    except errors.NotFound:
        return False
    host_created = _naive(winbase.single(host, 'createtimestamp'))
    record_created = _naive(winbase.single(record, 'createtimestamp'))
    if host_created is None or record_created is None:
        return False
    return record_created >= host_created


def update_dns(priv, fqdn, addresses):
    """Replace the A/AAAA records of the host's own name (fng-winenroll)."""
    v4, v6 = _usable_addresses(addresses)
    if not v4 and not v6:
        return
    dns_base = DN(api.env.container_dns, api.env.basedn)
    try:
        zones, _truncated = priv.find_entries(
            '(&(objectclass=idnszone)(idnszoneactive=TRUE))',
            ['idnsname', 'idnsallowdynupdate'], dns_base,
            scope=priv.SCOPE_ONELEVEL)
    except errors.NotFound:
        logger.debug('wincheckin: no active DNS zone is readable; not '
                     'updating the DNS records of %s', fqdn)
        return
    best = None
    for zone in zones:
        name = str(winbase.single(zone, 'idnsname', '')).rstrip('.').lower()
        if name and (fqdn == name or fqdn.endswith('.' + name)):
            if best is None or len(name) > len(best[0]):
                best = (name, zone)
    if best is None or fqdn == best[0]:
        logger.debug('wincheckin: no DNS zone below which %s can be '
                     'registered', fqdn)
        return
    zone_name, zone = best
    if not winbase.as_bool(winbase.single(zone, 'idnsallowdynupdate'),
                           False):
        logger.debug('wincheckin: zone %s does not allow dynamic updates; '
                     'not updating the DNS records of %s', zone_name, fqdn)
        return
    relative = fqdn[:-len(zone_name) - 1]
    dn = DN(('idnsname', relative), zone.dn)
    try:
        record = priv.get_entry(dn, ['*', 'createtimestamp'])
    except errors.NotFound:
        record = None
    if record is not None:
        others = [a for a in record if a.lower().endswith('record') and
                  a.lower() not in ('arecord', 'aaaarecord')]
        if others:
            return
        # A record that already existed when the host entry was created
        # belongs to something else (for example a web server's A record
        # under a name that a wildcard enrollment token allowed); a Windows
        # host must never take it over.
        if not record_belongs_to_host(priv, fqdn, record):
            logger.warning('wincheckin: not updating the DNS records of %s: '
                           'the record predates the host entry', fqdn)
            return
        if (sorted(str(v) for v in record.get('arecord', [])) == v4 and
                sorted(str(v) for v in record.get('aaaarecord', [])) == v6):
            return
        winbase.replace(priv, dn, {'aRecord': v4 or None,
                                   'aAAARecord': v6 or None})
    else:
        attrs = {'objectclass': ['top', 'idnsrecord'],
                 'idnsname': [relative]}
        if v4:
            attrs['arecord'] = v4
        if v6:
            attrs['aaaarecord'] = v6
        priv.add_entry(priv.make_entry(dn, attrs))
    logger.info('wincheckin: updated DNS records of %s', fqdn)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

_HOST_ATTRS = ['fngwinnetbiosname', 'memberof', 'fngwinagentversion',
               'fngwinosbuild', 'fngwinedition', 'nsosversion',
               'nshardwareplatform', 'fngwinmachinepwdlastset',
               'fngwinmachinepwdmaxage', 'fngwinlastcheckin',
               'fngwinagentaction', 'ipauniqueid']
_PRIV_ATTRS = ['fngwincheckindata', 'fngwinlapsblob', 'fngwinbitlockerblob',
               'fngwinlapsappliedseq', 'fngwinlapslastrotation',
               'fngwinlapsrotaterequested', 'fngwinlapsaccount',
               'fngwinagentaction', 'fngwinlastcheckin']


def _section(name, section, have):
    if have.get(name) and have[name] == section['digest']:
        return {'digest': section['digest'], 'unchanged': True}
    return section


def _naive(value):
    if isinstance(value, datetime.datetime):
        return wincrypto.to_naive_utc(value)
    return None


@register()
class wincheckin(Command):
    __doc__ = _('Windows agent check-in (host-authenticated).')

    NO_CLI = True

    takes_options = (
        Str('agent_version?', label=_('Agent version'), maxlength=64),
        Str('os_version?', label=_('OS version'), maxlength=256),
        Str('os_build?', label=_('OS build'), maxlength=64),
        Str('edition?', label=_('Edition'), maxlength=64),
        StrEnum('arch?', label=_('Architecture'),
                values=winbase.ARCHITECTURES),
        StrEnum('state', label=_('Agent state'),
                values=winbase.CHECKIN_STATES),
        winbase.ReportDict('report?', label=_('Report')),
        Dict('have?', label=_('Section digests the agent has')),
        winbase.OpaqueStr('laps_envelope?', label=_('LAPS envelope'),
                          maxlength=wincrypto.ENVELOPE_MAX_LENGTH),
        winbase.OpaqueStr('bitlocker_envelopes*',
                          label=_('BitLocker envelopes'),
                          maxlength=wincrypto.ENVELOPE_MAX_LENGTH),
    )
    has_output = (
        output.Output('result', dict, _('Check-in response')),
    )

    def execute(self, **options):
        ldap = self.api.Backend.ldap2
        host = winbase.caller_windows_host(ldap, _HOST_ATTRS)
        dn = host.dn
        fqdn = str(host.single_value['fqdn']).lower()
        huid = str(winbase.single(host, 'ipauniqueid', ''))
        netbios = winbase.single(host, 'fngwinnetbiosname')
        netbios = str(netbios) if netbios else (
            winbase.default_netbios_name(fqdn) or '')
        now = wincrypto.utcnow()
        for opt in winbase.IA5_INVENTORY_OPTIONS:
            try:
                winbase.validate_ia5(options.get(opt), opt)
            except ValueError as e:
                raise errors.ValidationError(name=opt, error=str(e))
        report = validate_report(options.get('report'))
        have = options.get('have') or {}
        if not isinstance(have, dict):
            have = {}
        envelopes = options.get('bitlocker_envelopes') or []
        if len(envelopes) > 64:
            raise errors.ValidationError(name='bitlocker_envelopes',
                                         error=_('at most 64 envelopes'))

        with winbase.privileged_ldap() as priv:
            pentry = priv.get_entry(dn, _PRIV_ATTRS)
            max_seq = intake_laps(priv, ldap, dn, fqdn, huid,
                                  options.get('laps_envelope'),
                                  pentry.get('fngwinlapsblob', []), now)
            escrowed, bl_warnings = intake_bitlocker(
                priv, ldap, dn, fqdn, huid, envelopes,
                pentry.get('fngwinbitlockerblob', []), now)
            for w in bl_warnings:
                logger.warning('wincheckin %s: %s', fqdn, w)
            cfg = winbase.load_config(priv)
            certs = winbase.ca_certificates(priv)
            realm = winbase.realm_section(priv, fqdn, netbios, cfg, certs,
                                          huid=huid)
            accounts, contexts = compute_accounts(priv, host, cfg)
            accounts['digest'] = winbase.digest(accounts)
            groups = compute_local_groups(priv, host, accounts['users'],
                                          contexts)
            groups['digest'] = winbase.digest(groups)
            policy = compute_policy(priv, host, cfg, contexts, certs,
                                    realm['realm_domains'])
            escrow_key = None
            kid = cfg.get('fngwinescrowkeyid')
            if kid:
                try:
                    escrow_key = wincrypto.public_jwk(get_public_key(
                        priv, kid, wincrypto.KEY_PURPOSE_ESCROW))
                except (errors.NotFound, wincrypto.CryptoError):
                    logger.error('wincheckin: escrow key %s is unusable', kid)
                    kid = None

            # report processing and self-writes (as the host)
            actions = [str(a) for a in pentry.get('fngwinagentaction', [])]
            writes = self._report_writes(pentry, report, now, actions)
            stored = winbase.json_loads_or_none(
                winbase.single(pentry, 'fngwincheckindata'))
            data = {
                'state': options['state'],
                'agent_version': options.get('agent_version'),
                'os_version': options.get('os_version'),
                'os_build': options.get('os_build'),
                'edition': options.get('edition'),
                'arch': options.get('arch'),
                'report': report,
            }
            inventory = {}
            for attr, value in (
                    ('fngWinAgentVersion', options.get('agent_version')),
                    ('fngWinOSBuild', options.get('os_build')),
                    ('fngWinEdition', options.get('edition')),
                    ('nsOsVersion', options.get('os_version')),
                    ('nsHardwarePlatform', options.get('arch'))):
                if value and str(winbase.single(host, attr.lower(),
                                                '')) != value:
                    inventory[attr] = [value]
            previous = None
            if isinstance(stored, dict):
                previous = {k: v for k, v in stored.items()
                            if k not in ('received_at', 'server')}
            last = _naive(winbase.single(pentry, 'fngwinlastcheckin'))
            if (previous != data or inventory or writes or last is None or
                    now - last >= CHECKIN_WRITE_INTERVAL):
                stored_data = dict(data, received_at=wincrypto.rfc3339(now),
                                   server=api.env.host)
                text = winbase.canonical_json(stored_data).decode('utf-8')
                if len(text.encode('utf-8')) > MAX_REPORT_SIZE:
                    stored_data['report'] = {
                        k: v for k, v in report.items()
                        if k in ('applied', 'laps', 'uptime_s')}
                    text = winbase.canonical_json(stored_data).decode(
                        'utf-8')
                attrs = {'fngWinCheckinData': [text],
                         'fngWinLastCheckin': [now]}
                attrs.update(inventory)
                attrs.update(writes)
                winbase.replace(ldap, dn, attrs)
            if 'fngWinAgentAction' in writes:
                actions = [str(a) for a in writes['fngWinAgentAction'] or []]
            applied_seq = winbase.as_int(winbase.single(
                pentry, 'fngwinlapsappliedseq'), 0)
            if 'fngWinLapsAppliedSeq' in writes:
                applied_seq = writes['fngWinLapsAppliedSeq'][0]
            if cfg['fngwinupdatedns'] and report.get('ip_addresses'):
                try:
                    update_dns(priv, fqdn, report['ip_addresses'])
                except errors.PublicError as e:
                    logger.warning('wincheckin: DNS update for %s failed: '
                                   '%s', fqdn, e.__class__.__name__)

        # directives
        max_age = winbase.as_int(winbase.single(
            host, 'fngwinmachinepwdmaxage'), cfg['fngwinmachinepwdmaxage'])
        pwd_set = _naive(winbase.single(host, 'fngwinmachinepwdlastset'))
        rotate_pw = ('rotate-password' in actions or pwd_set is None or
                     now - pwd_set >= datetime.timedelta(days=max_age))
        requested = _naive(winbase.single(pentry,
                                          'fngwinlapsrotaterequested'))
        last_rot = _naive(winbase.single(pentry, 'fngwinlapslastrotation'))
        if 'fngWinLapsLastRotation' in writes:
            last_rot = writes['fngWinLapsLastRotation'][0]
        if 'fngWinLapsRotateRequested' in writes:
            requested = None
        rotate_laps = bool(requested is not None and requested <= now and
                           (last_rot is None or requested > last_rot))
        agent = {'min_version': cfg.get('fngwinagentminversion'),
                 'update': None, 'update_required': False}
        current = _version_tuple(options.get('agent_version'))
        minimum = _version_tuple(cfg.get('fngwinagentminversion'))
        if current and minimum:
            agent['update_required'] = current < minimum
        offered = cfg.get('fngwinagentupdateversion')
        if offered and cfg.get('fngwinagentupdateurl'):
            arch = options.get('arch') or 'x64'
            shas = dict(s.split(':', 1) for s in
                        cfg.get('fngwinagentupdatesha256') or [] if ':' in s)
            agent['update'] = {
                'version': offered,
                'url': cfg['fngwinagentupdateurl'].replace('{arch}', arch),
                'sha256': shas.get(arch),
            }
        response = {
            'server_time': wincrypto.rfc3339(now),
            'server': api.env.host,
            'realm': _section('realm', realm, have),
            'accounts': _section('accounts', accounts, have),
            'local_groups': _section('local_groups', groups, have),
            'policy': _section('policy', policy, have),
            'machine_password': {'max_age_days': max_age,
                                 'rotate_now': rotate_pw},
            'laps': {
                'enabled': cfg['fngwinlapsenabled'],
                'account': cfg.get('fngwinlapsaccountname'),
                'max_age_days': cfg['fngwinlapsmaxage'],
                'rotate_now': rotate_laps or 'rotate-laps' in actions,
                'escrow_kid': kid,
                'escrow_key': escrow_key,
                'max_seq': max_seq,
                'applied_seq': applied_seq,
            },
            'bitlocker': {
                'escrow': cfg['fngwinbitlockerescrow'],
                'escrow_kid': kid,
                'escrow_key': escrow_key,
                'escrowed': escrowed,
            },
            'agent': agent,
            'actions': sorted(set(actions)),
        }
        if len(winbase.canonical_json(response)) > MAX_RESPONSE_SIZE:
            logger.error('wincheckin: response for %s exceeds 8 MiB', fqdn)
            raise errors.LimitsExceeded()
        logger.info('wincheckin: %s state=%s policy=%s', fqdn,
                    options['state'], policy['digest'])
        return dict(result=response)

    def _report_writes(self, pentry, report, now, actions):
        """Self-writes derived from the report (LAPS ack, done actions)."""
        writes = {}
        laps = report.get('laps') or {}
        seq = laps.get('applied_seq')
        current = winbase.as_int(winbase.single(pentry,
                                                'fngwinlapsappliedseq'), 0)
        if seq and seq > current:
            match = [h for _e, h in parse_stored(
                pentry.get('fngwinlapsblob', []), 'laps')
                if h['fng']['seq'] == seq]
            if match:
                fng = match[0]['fng']
                ts = wincrypto.parse_rfc3339(fng['ts'])
                writes['fngWinLapsAppliedSeq'] = [seq]
                writes['fngWinLapsLastRotation'] = [ts]
                writes['fngWinLapsAccount'] = [fng['acct']]
                requested = _naive(winbase.single(
                    pentry, 'fngwinlapsrotaterequested'))
                if requested is not None and requested <= ts:
                    writes['fngWinLapsRotateRequested'] = None
                if 'rotate-laps' in actions:
                    actions = [a for a in actions if a != 'rotate-laps']
                    writes['fngWinAgentAction'] = actions or None
        done = set((report.get('applied') or {}).get('actions') or [])
        if done & set(actions):
            remaining = [a for a in actions if a not in done]
            writes['fngWinAgentAction'] = remaining or None
        return writes


@register()
class winhost_rotate_password(Method):
    __doc__ = _('Rotate the machine password of the calling Windows host '
                '(host-authenticated).')

    NO_CLI = True

    takes_options = (
        Password('machine_password',
                 label=_('Machine password'),
                 doc=_('New machine password (64-256 characters '
                       '[A-Za-z0-9])'),
        ),
    )
    has_output = (
        output.Output('result', dict, _('Rotation result')),
    )

    def execute(self, **options):
        ldap = self.api.Backend.ldap2
        host = winbase.caller_windows_host(
            ldap, ['fngwinmachinepwdlastset', 'fngwinagentaction'])
        now = wincrypto.utcnow()
        last = _naive(winbase.single(host, 'fngwinmachinepwdlastset'))
        if last is not None and now - last < ROTATION_GUARD:
            raise errors.ValidationError(
                name='machine_password',
                error=_('the machine password was set less than 10 minutes '
                        'ago'))
        password = options['machine_password']
        try:
            winbase.validate_machine_password(password)
        except ValueError as e:
            raise errors.ValidationError(name='machine_password',
                                         error=str(e))
        fqdn = str(host.single_value['fqdn']).lower()
        principal = 'host/%s@%s' % (fqdn, api.env.realm)
        with winbase.privileged_ldap() as priv:
            cfg = winbase.load_config(priv)
            check_realm_enctypes(priv, cfg['fngwinenctypes'])
        kvno, enctypes = winbase.set_keys_from_password(
            ldap, principal, password, cfg['fngwinenctypes'])
        password = None
        attrs = {'fngWinMachinePwdLastSet': [now]}
        actions = [str(a) for a in host.get('fngwinagentaction', [])]
        if 'rotate-password' in actions:
            remaining = [a for a in actions if a != 'rotate-password']
            attrs['fngWinAgentAction'] = remaining or None
        winbase.replace(ldap, host.dn, attrs)
        logger.info('winhost_rotate_password: %s kvno=%d', fqdn, kvno)
        return dict(result={
            'kvno': kvno,
            'enctypes': enctypes,
            'machine_password_last_set': wincrypto.rfc3339(now),
        })


def check_realm_enctypes(conn, enctypes):
    """Refuse key sets the realm does not permit (design 7.3.6 step 1)."""
    dn = DN(('cn', api.env.realm), ('cn', 'kerberos'), api.env.basedn)
    try:
        entry = conn.get_entry(dn, ['krbsupportedencsalttypes'])
    except (errors.NotFound, errors.ACIError):
        logger.debug('realm enctypes are not readable; relying on the '
                     'getkeytab enctype filter')
        return
    values = entry.get('krbsupportedencsalttypes', [])
    if not values:
        return
    # the realm stores krb5 aliases ("aes256-cts:normal"): compare by
    # enctype number
    supported = winbase.normal_salt_enctypes(values)
    missing = [e for e in enctypes
               if winbase.ENCTYPE_NUMBERS.get(e) not in supported]
    if missing:
        raise errors.ValidationError(
            name='enctypes',
            error=_('realm does not allow AES-SHA1 keys required by Windows '
                    '(%s)') % ', '.join(missing))
