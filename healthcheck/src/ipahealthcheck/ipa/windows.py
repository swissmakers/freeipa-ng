#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Windows integration of freeipa-ng (doc/ng/windows-design.md 17.3 IR-5).

The checks verify the realm-wide data that the update files and the
update plugin update_fng_windows create on every freeipa-ng server
(configuration, HBAC services, keys, deny ACIs), the per-server setup
(capability markers, LDAPI autobind map) and the Windows hosts (stale
check-ins and machine passwords, KDCs that do not enforce Windows HBAC).
"""

from datetime import datetime, timedelta, timezone
import logging
import re

from ipahealthcheck.ipa.plugin import IPAPlugin, registry
from ipahealthcheck.core.plugin import Result, duration
from ipahealthcheck.core import constants

from ipalib import api, errors
from ipalib.constants import IPAAPI_USER, IPAAPI_GROUP
from ipapython.dn import DN

logger = logging.getLogger()

#: configuration singleton and its containers (design 5.1)
WINDOWS_CONTAINER = DN(('cn', 'windows'), ('cn', 'etc'))
WINDOWS_SUBCONTAINERS = ('policies', 'localgroupmaps', 'enrolltokens',
                         'keys')
OC_WINDOWS_CONFIG = 'fngwindowsconfig'
OC_WINDOWS_HOST = 'fngWindowsHost'
OC_WINDOWS_KEY = 'fngWinKey'

#: HBAC services and service group (design 5.2)
HBAC_SERVICES = ('windows-logon', 'windows-rdp', 'windows-smb',
                 'windows-http', 'windows-winrm')
HBAC_SERVICE_GROUP = 'windows'

#: capability markers in cn=masters (design 5.4)
MARKER_KDC = 'fngWindowsHbac'
MARKER_HTTP = 'fngWindowsApi'

#: enrollment service identity and its LDAPI autobind map (design 5.3)
WINENROLL_UID = 'fng-winenroll'
AUTOBIND_DN = DN(('cn', 'fng-winenroll'), ('cn', 'auto_bind'),
                 ('cn', 'config'))

#: key purposes and the configuration attributes selecting them (10.1)
KEY_PURPOSE_ESCROW = 'escrow'
KEY_PURPOSE_ENROLL = 'enroll-signing'
ESCROW_MODE_SERVER = 'server'

#: raw deny ACIs on $SUFFIX (design 5.7); $SUFFIX is substituted
DENY_ACIS = {
    'A1': '(targetattr = "fngWinKeyPrivate")(version 3.0; acl "Only the '
          'Windows enrollment service can access Windows private keys"; '
          'deny (read, search, compare, write) userdn != '
          '"ldap:///uid=fng-winenroll,cn=sysaccounts,cn=etc,$SUFFIX";)',
    'A2': '(target = "ldap:///cn=*,cn=keys,cn=windows,cn=etc,$SUFFIX")'
          '(version 3.0; acl "Only the Windows enrollment service can create '
          'or delete Windows keys"; deny (add, delete) userdn != '
          '"ldap:///uid=fng-winenroll,cn=sysaccounts,cn=etc,$SUFFIX";)',
    'A3': '(targetattr = "fngWinEscrowAudit")(version 3.0; acl "Only the '
          'Windows enrollment service can write the Windows escrow audit '
          'trail"; deny (write) userdn != '
          '"ldap:///uid=fng-winenroll,cn=sysaccounts,cn=etc,$SUFFIX";)',
    'A4': '(targetattr = "fngWinCheckinData || fngWinLapsBlob || '
          'fngWinBitLockerBlob || fngWinEscrowAudit || '
          'fngWinEnrollTokenDigest || fngWinKeyPrivate || fngWinPolicyItem '
          '|| fngWinPolicyBundle")(version 3.0; acl "Deny read of Windows '
          'integration data for anonymous binds"; deny absolute (read, '
          'search, compare) userdn != "ldap:///all";)',
}

#: a host that did not check in for this long is reported (the agent
#: checks in every fngWinCheckinInterval seconds, the server records it
#: at most every 30 minutes)
STALE_CHECKIN = timedelta(days=7)
#: realm default of fngWinMachinePwdMaxAge (days)
DEFAULT_MACHINE_PWD_MAX_AGE = 30
#: rotation is due at the maximum age; allow an offline week on top
MACHINE_PWD_GRACE = timedelta(days=7)
#: enrolled hosts that never checked in are reported after this delay
FIRST_CHECKIN_GRACE = timedelta(days=1)

GENERALIZED_TIME_FORMAT = '%Y%m%d%H%M%SZ'

_ACL_NAME_RE = re.compile(r'acl\s+"([^"]*)"', re.IGNORECASE)


def now_utc():
    """The current time, split out to make it easier to mock"""
    return datetime.now(tz=timezone.utc)


def normalize_aci(text):
    """Compare ACIs independent of case and white space"""
    return ' '.join(text.split()).lower()


def aci_name(text):
    """The acl name of an ACI or None"""
    match = _ACL_NAME_RE.search(text)
    return match.group(1) if match else None


def as_utc(value):
    """A GeneralizedTime attribute value as aware UTC datetime or None"""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, bytes):
        value = value.decode('utf-8', 'replace')
    try:
        return datetime.strptime(str(value)[:14] + 'Z',
                                 GENERALIZED_TIME_FORMAT).replace(
            tzinfo=timezone.utc)
    except ValueError:
        logger.debug('Invalid GeneralizedTime %r', value)
        return None


def single(entry, attr):
    """The first value of an attribute or None"""
    values = entry.get(attr)
    if not values:
        return None
    return values[0]


def as_int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def realm_enctype_status(conn):
    """``(supported, default)`` aes-sha1 state of the realm entry

       See ipaserver.plugins.winbase.realm_enctype_status (read-only);
       split out to make it easier to mock.
    """
    # deferred import for mock
    # pylint: disable=import-outside-toplevel
    from ipaserver.plugins import winbase
    # pylint: enable=import-outside-toplevel
    return winbase.realm_enctype_status(conn)


class WindowsPlugin(IPAPlugin):
    """Base class of the Windows integration checks"""
    requires = ('dirsrv',)

    @property
    def config_dn(self):
        return DN(WINDOWS_CONTAINER, api.env.basedn)

    def get_config(self, attrs=('*',)):
        """The Windows configuration entry or None"""
        try:
            return self.conn.get_entry(self.config_dn, list(attrs))
        except errors.NotFound:
            return None

    def windows_hosts(self, attrs):
        """Enrolled Windows hosts (entries with Kerberos keys)"""
        base = DN(api.env.container_host, api.env.basedn)
        ldap_filter = '(&(objectClass=%s)(krbPrincipalKey=*))' % \
            OC_WINDOWS_HOST
        try:
            entries, _truncated = self.conn.find_entries(
                base_dn=base, filter=ldap_filter, attrs_list=list(attrs),
                scope=self.conn.SCOPE_SUBTREE, paged_search=True)
        except errors.NotFound:
            # also errors.EmptyResult
            return []
        return entries


@registry
class WindowsConfigCheck(WindowsPlugin):
    """The Windows configuration entry and its containers exist."""

    @duration
    def check(self):
        entry = self.get_config(('objectClass',))
        if entry is None:
            yield Result(self, constants.ERROR,
                         key='windows_config',
                         dn=str(self.config_dn),
                         msg='The Windows configuration {dn} does not '
                             'exist. Run ipa-server-upgrade.')
            return
        classes = [c.lower() for c in entry.get('objectClass', [])]
        if OC_WINDOWS_CONFIG not in classes:
            yield Result(self, constants.ERROR,
                         key='windows_config',
                         dn=str(self.config_dn),
                         msg='{dn} is not a Windows configuration entry '
                             '(objectClass fngWindowsConfig)')
            return
        missing = []
        for name in WINDOWS_SUBCONTAINERS:
            dn = DN(('cn', name), self.config_dn)
            try:
                self.conn.get_entry(dn, ['cn'])
            except errors.NotFound:
                missing.append(str(dn))
        if missing:
            yield Result(self, constants.ERROR,
                         key='windows_config',
                         missing=missing,
                         msg='Windows containers are missing: {missing}. '
                             'Run ipa-server-upgrade.')
        else:
            yield Result(self, constants.SUCCESS,
                         key='windows_config')


@registry
class WindowsHBACServicesCheck(WindowsPlugin):
    """The Windows HBAC services and the windows service group exist."""

    @duration
    def check(self):
        hbac = DN(('cn', 'hbac'), api.env.basedn)
        failed = False
        service_dns = []
        for name in HBAC_SERVICES:
            dn = DN(('cn', name), ('cn', 'hbacservices'), hbac)
            service_dns.append(dn)
            try:
                self.conn.get_entry(dn, ['cn'])
            except errors.NotFound:
                failed = True
                yield Result(self, constants.ERROR,
                             key=name,
                             dn=str(dn),
                             msg='The Windows HBAC service {key} does not '
                                 'exist ({dn})')
        group_dn = DN(('cn', HBAC_SERVICE_GROUP), ('cn', 'hbacservicegroups'),
                      hbac)
        try:
            group = self.conn.get_entry(group_dn, ['member'])
        except errors.NotFound:
            failed = True
            yield Result(self, constants.ERROR,
                         key=HBAC_SERVICE_GROUP,
                         dn=str(group_dn),
                         msg='The Windows HBAC service group {dn} does not '
                             'exist')
        else:
            members = {DN(m) for m in group.get('member', [])}
            missing = [str(dn) for dn in service_dns if dn not in members]
            if missing:
                failed = True
                yield Result(self, constants.WARNING,
                             key=HBAC_SERVICE_GROUP,
                             dn=str(group_dn),
                             missing=missing,
                             msg='The Windows HBAC service group {dn} does '
                                 'not contain {missing}')
        if not failed:
            yield Result(self, constants.SUCCESS,
                         key='windows_hbac_services')


@registry
class WindowsCapabilityMarkerCheck(WindowsPlugin):
    """This server announces the Windows KDC and API capabilities."""

    @duration
    def check(self):
        failed = False
        for role, marker in (('KDC', MARKER_KDC), ('HTTP', MARKER_HTTP)):
            dn = DN(('cn', role), ('cn', api.env.host),
                    api.env.container_masters, api.env.basedn)
            try:
                entry = self.conn.get_entry(dn, ['ipaConfigString'])
            except errors.NotFound:
                logger.debug('%s does not exist, skipping', dn)
                continue
            values = [v.lower() for v in entry.get('ipaConfigString', [])]
            if marker.lower() not in values:
                failed = True
                yield Result(self, constants.ERROR,
                             key=marker,
                             dn=str(dn),
                             msg='{dn} lacks the {key} marker. Run '
                                 'ipa-server-upgrade.')
        if not failed:
            yield Result(self, constants.SUCCESS,
                         key='windows_markers')


@registry
class WindowsAutobindCheck(WindowsPlugin):
    """The ipaapi account binds over LDAPI as the enrollment service."""

    @duration
    def check(self):
        try:
            entry = self.conn.get_entry(
                AUTOBIND_DN,
                ['uidNumber', 'gidNumber', 'nsslapd-authenticateAsDN'])
        except errors.NotFound:
            yield Result(self, constants.ERROR,
                         key='windows_autobind',
                         dn=str(AUTOBIND_DN),
                         msg='The LDAPI autobind map {dn} of the Windows '
                             'enrollment service does not exist. Run '
                             'ipa-server-upgrade.')
            return
        expected = {
            'uidNumber': str(IPAAPI_USER.uid),
            'gidNumber': str(IPAAPI_GROUP.gid),
            'nsslapd-authenticateAsDN': str(DN(
                ('uid', WINENROLL_UID), api.env.container_sysaccounts,
                api.env.basedn)),
        }
        wrong = []
        for attr, value in expected.items():
            got = single(entry, attr)
            if attr == 'nsslapd-authenticateAsDN':
                matched = got is not None and DN(got) == DN(value)
            else:
                matched = got is not None and str(got) == value
            if not matched:
                wrong.append('%s=%s (expected %s)' % (attr, got, value))
        if wrong:
            yield Result(self, constants.ERROR,
                         key='windows_autobind',
                         dn=str(AUTOBIND_DN),
                         wrong=wrong,
                         msg='The LDAPI autobind map {dn} is wrong: '
                             '{wrong}. Run ipa-server-upgrade.')
        else:
            yield Result(self, constants.SUCCESS,
                         key='windows_autobind')


@registry
class WindowsKeysCheck(WindowsPlugin):
    """The current enrollment signing and escrow keys exist."""

    @duration
    def check(self):
        config = self.get_config(('fngWinEscrowMode', 'fngWinEscrowKeyId',
                                  'fngWinEnrollKeyId'))
        if config is None:
            logger.debug('No Windows configuration, see WindowsConfigCheck')
            return
        keys_dn = DN(('cn', 'keys'), self.config_dn)
        try:
            entries = self.conn.get_entries(
                keys_dn, self.conn.SCOPE_ONELEVEL,
                '(objectClass=%s)' % OC_WINDOWS_KEY,
                ['cn', 'fngWinKeyPurpose'])
        except errors.NotFound:
            entries = []
        try:
            # presence filter: the private keys themselves are not read
            private = self.conn.get_entries(
                keys_dn, self.conn.SCOPE_ONELEVEL,
                '(&(objectClass=%s)(fngWinKeyPrivate=*))' % OC_WINDOWS_KEY,
                ['cn'])
        except errors.NotFound:
            private = []
        purposes = {single(e, 'cn'): single(e, 'fngWinKeyPurpose')
                    for e in entries}
        with_private = {single(e, 'cn') for e in private}

        escrow_mode = single(config, 'fngWinEscrowMode') or \
            ESCROW_MODE_SERVER
        wanted = (
            ('fngWinEnrollKeyId', KEY_PURPOSE_ENROLL, True),
            ('fngWinEscrowKeyId', KEY_PURPOSE_ESCROW,
             escrow_mode == ESCROW_MODE_SERVER),
        )
        failed = False
        for attr, purpose, needs_private in wanted:
            kid = single(config, attr)
            if not kid:
                failed = True
                yield Result(self, constants.ERROR,
                             key=purpose,
                             attr=attr,
                             msg='No {key} key is selected ({attr} is not '
                                 'set). Run ipa-server-upgrade.')
                continue
            if purposes.get(kid) != purpose:
                failed = True
                yield Result(self, constants.ERROR,
                             key=purpose,
                             kid=kid,
                             msg='The {key} key {kid} does not exist')
                continue
            if needs_private and kid not in with_private:
                failed = True
                yield Result(self, constants.ERROR,
                             key=purpose,
                             kid=kid,
                             msg='The {key} key {kid} has no private key')
        if not failed:
            yield Result(self, constants.SUCCESS,
                         key='windows_keys',
                         escrow_mode=escrow_mode)


@registry
class WindowsDenyACICheck(WindowsPlugin):
    """The deny ACIs protecting the Windows data are in place."""

    @duration
    def check(self):
        entry = self.conn.get_entry(DN(api.env.basedn), ['aci'])
        present = {}
        for aci in entry.get('aci', []):
            name = aci_name(aci)
            if name:
                present.setdefault(name.lower(), []).append(
                    normalize_aci(aci))
        failed = False
        for label in sorted(DENY_ACIS):
            expected = DENY_ACIS[label].replace('$SUFFIX',
                                                str(api.env.basedn))
            name = aci_name(expected)
            found = present.get(name.lower())
            if not found:
                failed = True
                yield Result(self, constants.ERROR,
                             key=label,
                             acl=name,
                             msg='The deny ACI "{acl}" is missing from the '
                                 'suffix. Run ipa-server-upgrade.')
            elif normalize_aci(expected) not in found:
                failed = True
                yield Result(self, constants.ERROR,
                             key=label,
                             acl=name,
                             msg='The deny ACI "{acl}" was modified')
        if not failed:
            yield Result(self, constants.SUCCESS,
                         key='windows_deny_acis')


@registry
class WindowsCheckinCheck(WindowsPlugin):
    """Enrolled Windows hosts check in regularly."""

    @duration
    def check(self):
        now = now_utc()
        count = 0
        stale = False
        for entry in self.windows_hosts(('fqdn', 'fngWinLastCheckin',
                                         'fngWinMachinePwdLastSet')):
            count += 1
            fqdn = single(entry, 'fqdn')
            last = as_utc(single(entry, 'fngWinLastCheckin'))
            if last is None:
                joined = as_utc(single(entry, 'fngWinMachinePwdLastSet'))
                if joined is None or now - joined > FIRST_CHECKIN_GRACE:
                    stale = True
                    yield Result(self, constants.WARNING,
                                 key=fqdn,
                                 msg='The Windows host {key} never checked '
                                     'in')
                continue
            if now - last > STALE_CHECKIN:
                stale = True
                yield Result(self, constants.WARNING,
                             key=fqdn,
                             last_checkin=last.strftime(
                                 GENERALIZED_TIME_FORMAT),
                             days=(now - last).days,
                             msg='The Windows host {key} has not checked in '
                                 'for {days} days')
        if not stale:
            yield Result(self, constants.SUCCESS,
                         key='windows_checkin',
                         hosts=count)


@registry
class WindowsMachinePasswordCheck(WindowsPlugin):
    """Enrolled Windows hosts rotate their machine password."""

    @duration
    def check(self):
        config = self.get_config(('fngWinMachinePwdMaxAge',))
        default_age = DEFAULT_MACHINE_PWD_MAX_AGE
        if config is not None:
            default_age = as_int(single(config, 'fngWinMachinePwdMaxAge'),
                                 DEFAULT_MACHINE_PWD_MAX_AGE)
        now = now_utc()
        count = 0
        stale = False
        for entry in self.windows_hosts(('fqdn', 'fngWinMachinePwdLastSet',
                                         'fngWinMachinePwdMaxAge')):
            count += 1
            fqdn = single(entry, 'fqdn')
            last_set = as_utc(single(entry, 'fngWinMachinePwdLastSet'))
            max_age = as_int(single(entry, 'fngWinMachinePwdMaxAge'),
                             default_age)
            if last_set is None:
                stale = True
                yield Result(self, constants.WARNING,
                             key=fqdn,
                             msg='The machine password of the Windows host '
                                 '{key} has no last change time')
                continue
            if now - last_set > timedelta(days=max_age) + MACHINE_PWD_GRACE:
                stale = True
                yield Result(self, constants.WARNING,
                             key=fqdn,
                             days=(now - last_set).days,
                             max_age=max_age,
                             msg='The machine password of the Windows host '
                                 '{key} is {days} days old (maximum age '
                                 '{max_age} days)')
        if not stale:
            yield Result(self, constants.SUCCESS,
                         key='windows_machine_passwords',
                         hosts=count)


@registry
class WindowsKDCCapabilityCheck(WindowsPlugin):
    """Every KDC enforces Windows HBAC while Windows hosts exist.

       A KDC without the fngWindowsHbac marker (a 4.x server) issues
       service tickets for Windows hosts without evaluating Windows HBAC
       rules.
    """

    @duration
    def check(self):
        if not self.windows_hosts(('fqdn',)):
            yield Result(self, constants.SUCCESS,
                         key='windows_kdcs',
                         windows_hosts=False)
            return
        base = DN(api.env.container_masters, api.env.basedn)
        try:
            entries = self.conn.get_entries(
                base, self.conn.SCOPE_SUBTREE, '(cn=KDC)',
                ['ipaConfigString'])
        except errors.NotFound:
            entries = []
        incapable = []
        for entry in entries:
            dn = entry.dn
            if len(dn) != len(base) + 2:
                continue
            values = [v.lower() for v in entry.get('ipaConfigString', [])]
            if MARKER_KDC.lower() not in values:
                incapable.append(dn[1].value)
        if incapable:
            yield Result(self, constants.WARNING,
                         key='windows_kdcs',
                         servers=sorted(incapable),
                         msg='The KDCs of {servers} do not enforce Windows '
                             'HBAC rules; users reaching them get tickets '
                             'for Windows hosts without HBAC. Upgrade or '
                             'replace these servers.')
        else:
            yield Result(self, constants.SUCCESS,
                         key='windows_kdcs',
                         windows_hosts=True)


@registry
class WindowsRealmEnctypeCheck(WindowsPlugin):
    """The realm allows the aes-sha1 keys Windows needs.

       winjoin and the machine password rotation of the check-in set
       aes256/aes128-cts-hmac-sha1-96 keys with the normal salt, so both
       must be in krbSupportedEncSaltTypes of cn=<REALM>,cn=kerberos with
       that salt. Windows logon of users needs aes-sha1 user keys, so both
       must be in krbDefaultEncSaltTypes (any salt).
    """

    @duration
    def check(self):
        if self.get_config(('objectClass',)) is None:
            logger.debug('No Windows configuration, see WindowsConfigCheck')
            return
        dn = str(DN(('cn', api.env.realm), ('cn', 'kerberos'),
                    api.env.basedn))
        supported, default = realm_enctype_status(self.conn)
        if supported is None and default is None:
            yield Result(self, constants.WARNING,
                         key='realm_enctypes',
                         dn=dn,
                         msg='Cannot read the realm entry {dn} '
                             '(krbSupportedEncSaltTypes, '
                             'krbDefaultEncSaltTypes); the aes-sha1 '
                             'enctypes Windows needs are not verified')
            return
        failed = False
        if supported is False:
            failed = True
            yield Result(self, constants.ERROR,
                         key='krbSupportedEncSaltTypes',
                         dn=dn,
                         msg='krbSupportedEncSaltTypes lacks '
                             'aes256/aes128-cts-hmac-sha1-96:normal; '
                             'winjoin and machine check-in fail. Add '
                             'aes256-cts:normal and aes128-cts:normal back '
                             'to krbSupportedEncSaltTypes of {dn}.')
        elif supported is None:
            failed = True
            yield Result(self, constants.WARNING,
                         key='krbSupportedEncSaltTypes',
                         dn=dn,
                         msg='{dn} has no krbSupportedEncSaltTypes; '
                             'cannot verify that '
                             'aes256/aes128-cts-hmac-sha1-96:normal, '
                             'which winjoin and machine check-in need, '
                             'are allowed')
        if default is False:
            failed = True
            yield Result(self, constants.WARNING,
                         key='krbDefaultEncSaltTypes',
                         dn=dn,
                         msg='krbDefaultEncSaltTypes of {dn} lacks '
                             'aes256/aes128-cts-hmac-sha1-96; new user keys '
                             'have no aes-sha1, so Windows logon fails for '
                             'them. Add aes256-cts:special and '
                             'aes128-cts:special back; affected users must '
                             'then reset their password.')
        elif default is None:
            failed = True
            yield Result(self, constants.WARNING,
                         key='krbDefaultEncSaltTypes',
                         dn=dn,
                         msg='{dn} has no krbDefaultEncSaltTypes; cannot '
                             'verify that new user keys include '
                             'aes256/aes128-cts-hmac-sha1-96 for Windows '
                             'logon')
        if not failed:
            yield Result(self, constants.SUCCESS,
                         key='realm_enctypes')
