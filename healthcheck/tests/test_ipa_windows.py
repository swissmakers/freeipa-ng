#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ipahealthcheck.ipa.windows: Windows integration (WD 17.3 IR-5)."""

from datetime import datetime, timedelta, timezone

from base import BaseTest
from unittest.mock import Mock, patch
from util import capture_results, m_api

from ipahealthcheck.core import config, constants
from ipahealthcheck.ipa.plugin import registry
from ipahealthcheck.ipa import windows
from ipahealthcheck.ipa.windows import (
    WindowsAutobindCheck,
    WindowsCapabilityMarkerCheck,
    WindowsCheckinCheck,
    WindowsConfigCheck,
    WindowsDenyACICheck,
    WindowsHBACServicesCheck,
    WindowsKDCCapabilityCheck,
    WindowsKeysCheck,
    WindowsMachinePasswordCheck,
    WindowsRealmEnctypeCheck,
    as_utc,
)

from ipalib import errors
from ipapython.dn import DN
from ipapython.ipaldap import LDAPClient, LDAPEntry

BASEDN = DN(m_api.env.basedn)
NOW = datetime(2026, 10, 23, 12, 0, 0, tzinfo=timezone.utc)
ENROLL_KID = 'enrollKid'
ESCROW_KID = 'escrowKid'


def split_filters(text):
    """Split '(a)(b)' into ['(a)', '(b)']"""
    parts, depth, start = [], 0, 0
    for i, char in enumerate(text):
        if char == '(':
            if depth == 0:
                start = i
            depth += 1
        elif char == ')':
            depth -= 1
            if depth == 0:
                parts.append(text[start:i + 1])
    return parts


def ldap_filter(text):
    """Predicate of the small LDAP filter subset the checks use"""
    inner = text.strip()[1:-1]
    if inner.startswith('&'):
        predicates = [ldap_filter(p) for p in split_filters(inner[1:])]
        return lambda entry: all(p(entry) for p in predicates)
    attr, value = inner.split('=', 1)
    if value == '*':
        return lambda entry: bool(entry.get(attr))
    return lambda entry: any(str(v).lower() == value.lower()
                             for v in entry.get(attr, []))


class FakeDirectory:
    SCOPE_BASE = 0
    SCOPE_ONELEVEL = 1
    SCOPE_SUBTREE = 2

    def __init__(self):
        self.client = LDAPClient('ldap://localhost', no_schema=True)
        self.entries = {}

    def add(self, dn, **attrs):
        dn = DN(dn)
        entry = LDAPEntry(self.client, dn)
        for attr, values in attrs.items():
            entry[attr.replace('_', '-')] = list(values)
        self.entries[dn] = entry
        return entry

    def remove(self, dn):
        del self.entries[DN(dn)]

    def get_entry(self, dn, attrs_list=None):
        try:
            return self.entries[DN(dn)]
        except KeyError:
            raise errors.NotFound(reason='%s not found' % dn)

    def search(self, base, scope, filter):
        base = DN(base)
        predicate = ldap_filter(filter)
        found = []
        for dn, entry in self.entries.items():
            if not dn.endswith(base):
                continue
            if scope == self.SCOPE_ONELEVEL and len(dn) != len(base) + 1:
                continue
            if predicate(entry):
                found.append(entry)
        return found

    def get_entries(self, base_dn, scope=SCOPE_SUBTREE, filter=None,
                    attrs_list=None, **kwargs):
        found = self.search(base_dn, scope, filter)
        if not found:
            raise errors.EmptyResult(reason='no entries')
        return found

    def find_entries(self, filter=None, attrs_list=None, base_dn=None,
                     scope=SCOPE_SUBTREE, paged_search=False, **kwargs):
        found = self.search(base_dn, scope, filter)
        if not found:
            raise errors.EmptyResult(reason='no entries')
        return found, False


def gtime(value):
    return value.strftime('%Y%m%d%H%M%SZ')


def realm():
    """A freeipa-ng realm with a complete Windows integration"""
    d = FakeDirectory()
    config_dn = DN(('cn', 'windows'), ('cn', 'etc'), BASEDN)
    d.add(config_dn, objectClass=['top', 'nsContainer', 'fngWindowsConfig'],
          fngWinEscrowMode=['server'], fngWinEscrowKeyId=[ESCROW_KID],
          fngWinEnrollKeyId=[ENROLL_KID], fngWinMachinePwdMaxAge=['30'])
    for name in windows.WINDOWS_SUBCONTAINERS:
        d.add(DN(('cn', name), config_dn), cn=[name])
    keys = DN(('cn', 'keys'), config_dn)
    d.add(DN(('cn', ENROLL_KID), keys), cn=[ENROLL_KID],
          objectClass=['fngWinKey'], fngWinKeyPurpose=['enroll-signing'],
          fngWinKeyPrivate=[b'der'])
    d.add(DN(('cn', ESCROW_KID), keys), cn=[ESCROW_KID],
          objectClass=['fngWinKey'], fngWinKeyPurpose=['escrow'],
          fngWinKeyPrivate=[b'der'])
    hbac = DN(('cn', 'hbac'), BASEDN)
    members = []
    for name in windows.HBAC_SERVICES:
        dn = DN(('cn', name), ('cn', 'hbacservices'), hbac)
        d.add(dn, cn=[name])
        members.append(str(dn))
    d.add(DN(('cn', 'windows'), ('cn', 'hbacservicegroups'), hbac),
          member=members)
    masters = DN(m_api.env.container_masters, BASEDN)
    for host, capable in ((m_api.env.host, True),
                          ('replica.ipa.example', True)):
        d.add(DN(('cn', host), masters), cn=[host])
        d.add(DN(('cn', 'KDC'), ('cn', host), masters), cn=['KDC'],
              ipaConfigString=(['enabledService', 'fngWindowsHbac']
                               if capable else ['enabledService']))
        d.add(DN(('cn', 'HTTP'), ('cn', host), masters), cn=['HTTP'],
              ipaConfigString=['enabledService', 'fngWindowsApi'])
    d.add(windows.AUTOBIND_DN, uidNumber=['289'], gidNumber=['289'],
          nsslapd_authenticateAsDN=[
              'uid=fng-winenroll,cn=sysaccounts,cn=etc,%s' % BASEDN])
    d.add(BASEDN, aci=[
        windows.DENY_ACIS[label].replace('$SUFFIX', str(BASEDN))
        for label in sorted(windows.DENY_ACIS)
    ] + ['(targetattr = "*")(version 3.0; acl "Admin can manage any '
         'entry"; allow (all) groupdn = "ldap:///cn=admins";)'])
    return d


def add_host(d, fqdn, checkin=NOW - timedelta(hours=1),
             pwd_set=NOW - timedelta(days=3), max_age=None, keys=True):
    attrs = dict(objectClass=['ipaHost', 'fngWindowsHost'], fqdn=[fqdn])
    if keys:
        attrs['krbPrincipalKey'] = [b'keys']
    if checkin is not None:
        attrs['fngWinLastCheckin'] = [gtime(checkin)]
    if pwd_set is not None:
        attrs['fngWinMachinePwdLastSet'] = [gtime(pwd_set)]
    if max_age is not None:
        attrs['fngWinMachinePwdMaxAge'] = [str(max_age)]
    d.add(DN(('fqdn', fqdn), m_api.env.container_host, BASEDN), **attrs)


class WindowsTest(BaseTest):

    def run_check(self, cls, directory):
        registry.initialize(object(), config.Config)
        f = cls(registry)
        f.conn = directory
        # a fixed clock and the ipaapi ids of the test server
        with patch('ipahealthcheck.ipa.windows.now_utc',
                   Mock(return_value=NOW)), \
                patch('ipahealthcheck.ipa.windows.IPAAPI_USER',
                      Mock(uid=289)), \
                patch('ipahealthcheck.ipa.windows.IPAAPI_GROUP',
                      Mock(gid=289)):
            self.results = capture_results(f)
        for result in self.results.results:
            assert result.source == 'ipahealthcheck.ipa.windows'
            assert result.check == cls.__name__
            if 'msg' in result.kw:
                result.kw['msg'].format(**result.kw)
        return self.results.results

    def assert_success(self, results, key):
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].kw.get('key') == key


class TestWindowsConfig(WindowsTest):

    def test_ok(self):
        self.assert_success(self.run_check(WindowsConfigCheck, realm()),
                            'windows_config')

    def test_config_missing(self):
        d = realm()
        d.remove(DN(('cn', 'windows'), ('cn', 'etc'), BASEDN))
        results = self.run_check(WindowsConfigCheck, d)
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert 'ipa-server-upgrade' in results[0].kw.get('msg')

    def test_not_a_config_entry(self):
        d = realm()
        d.get_entry(DN(('cn', 'windows'), ('cn', 'etc'), BASEDN))[
            'objectClass'] = ['top', 'nsContainer']
        results = self.run_check(WindowsConfigCheck, d)
        assert results[0].result == constants.ERROR

    def test_container_missing(self):
        d = realm()
        d.remove(DN(('cn', 'keys'), ('cn', 'windows'), ('cn', 'etc'),
                    BASEDN))
        results = self.run_check(WindowsConfigCheck, d)
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('missing') == [
            'cn=keys,cn=windows,cn=etc,%s' % BASEDN]


class TestWindowsHBACServices(WindowsTest):

    def test_ok(self):
        self.assert_success(self.run_check(WindowsHBACServicesCheck,
                                           realm()),
                            'windows_hbac_services')

    def test_service_missing(self):
        d = realm()
        d.remove(DN(('cn', 'windows-rdp'), ('cn', 'hbacservices'),
                    ('cn', 'hbac'), BASEDN))
        results = self.run_check(WindowsHBACServicesCheck, d)
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('key') == 'windows-rdp'

    def test_group_member_removed(self):
        d = realm()
        group = d.get_entry(DN(('cn', 'windows'), ('cn', 'hbacservicegroups'),
                               ('cn', 'hbac'), BASEDN))
        group['member'] = group['member'][1:]
        results = self.run_check(WindowsHBACServicesCheck, d)
        assert len(results) == 1
        assert results[0].result == constants.WARNING
        assert len(results[0].kw.get('missing')) == 1


class TestWindowsMarkers(WindowsTest):

    def test_ok(self):
        self.assert_success(self.run_check(WindowsCapabilityMarkerCheck,
                                           realm()),
                            'windows_markers')

    def test_kdc_marker_missing(self):
        d = realm()
        d.get_entry(DN(('cn', 'KDC'), ('cn', m_api.env.host),
                       m_api.env.container_masters, BASEDN))[
            'ipaConfigString'] = ['enabledService']
        results = self.run_check(WindowsCapabilityMarkerCheck, d)
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('key') == 'fngWindowsHbac'


class TestWindowsAutobind(WindowsTest):

    def test_ok(self):
        self.assert_success(self.run_check(WindowsAutobindCheck, realm()),
                            'windows_autobind')

    def test_missing(self):
        d = realm()
        d.remove(windows.AUTOBIND_DN)
        results = self.run_check(WindowsAutobindCheck, d)
        assert len(results) == 1
        assert results[0].result == constants.ERROR

    def test_wrong_uid(self):
        d = realm()
        d.get_entry(windows.AUTOBIND_DN)['uidNumber'] = ['1000']
        results = self.run_check(WindowsAutobindCheck, d)
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('wrong') == [
            'uidNumber=1000 (expected 289)']


class TestWindowsKeys(WindowsTest):

    def keys_dn(self, kid):
        return DN(('cn', kid), ('cn', 'keys'), ('cn', 'windows'),
                  ('cn', 'etc'), BASEDN)

    def test_ok(self):
        results = self.run_check(WindowsKeysCheck, realm())
        self.assert_success(results, 'windows_keys')
        assert results[0].kw.get('escrow_mode') == 'server'

    def test_key_id_not_set(self):
        d = realm()
        del d.get_entry(DN(('cn', 'windows'), ('cn', 'etc'), BASEDN))[
            'fngWinEnrollKeyId']
        results = self.run_check(WindowsKeysCheck, d)
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('key') == 'enroll-signing'

    def test_key_missing(self):
        d = realm()
        d.remove(self.keys_dn(ESCROW_KID))
        results = self.run_check(WindowsKeysCheck, d)
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('kid') == ESCROW_KID

    def test_private_key_missing(self):
        d = realm()
        del d.get_entry(self.keys_dn(ENROLL_KID))['fngWinKeyPrivate']
        results = self.run_check(WindowsKeysCheck, d)
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert 'no private key' in results[0].kw.get('msg')

    def test_offline_escrow(self):
        """offline escrow keys are public only"""
        d = realm()
        d.get_entry(DN(('cn', 'windows'), ('cn', 'etc'), BASEDN))[
            'fngWinEscrowMode'] = ['offline']
        del d.get_entry(self.keys_dn(ESCROW_KID))['fngWinKeyPrivate']
        results = self.run_check(WindowsKeysCheck, d)
        self.assert_success(results, 'windows_keys')


class TestWindowsDenyACIs(WindowsTest):

    def test_ok(self):
        self.assert_success(self.run_check(WindowsDenyACICheck, realm()),
                            'windows_deny_acis')

    def test_whitespace_and_case(self):
        d = realm()
        entry = d.get_entry(BASEDN)
        entry['aci'] = [' '.join(aci.upper().split()).replace('; ', ';  ')
                        for aci in entry['aci']]
        self.assert_success(self.run_check(WindowsDenyACICheck, d),
                            'windows_deny_acis')

    def test_missing(self):
        d = realm()
        entry = d.get_entry(BASEDN)
        entry['aci'] = [aci for aci in entry['aci']
                        if 'anonymous binds' not in aci]
        results = self.run_check(WindowsDenyACICheck, d)
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('key') == 'A4'

    def test_modified(self):
        d = realm()
        entry = d.get_entry(BASEDN)
        entry['aci'] = [aci.replace('deny (add, delete)', 'deny (add)')
                        for aci in entry['aci']]
        results = self.run_check(WindowsDenyACICheck, d)
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('key') == 'A2'
        assert 'modified' in results[0].kw.get('msg')


class TestWindowsHosts(WindowsTest):

    def test_no_hosts(self):
        results = self.run_check(WindowsCheckinCheck, realm())
        self.assert_success(results, 'windows_checkin')
        assert results[0].kw.get('hosts') == 0

    def test_checkin_ok(self):
        d = realm()
        add_host(d, 'ws1.ipa.example')
        add_host(d, 'ws2.ipa.example', checkin=NOW - timedelta(days=6))
        results = self.run_check(WindowsCheckinCheck, d)
        self.assert_success(results, 'windows_checkin')
        assert results[0].kw.get('hosts') == 2

    def test_checkin_stale(self):
        d = realm()
        add_host(d, 'ws1.ipa.example')
        add_host(d, 'ws2.ipa.example', checkin=NOW - timedelta(days=10))
        results = self.run_check(WindowsCheckinCheck, d)
        assert len(results) == 1
        assert results[0].result == constants.WARNING
        assert results[0].kw.get('key') == 'ws2.ipa.example'
        assert results[0].kw.get('days') == 10

    def test_never_checked_in(self):
        d = realm()
        add_host(d, 'new.ipa.example', checkin=None,
                 pwd_set=NOW - timedelta(hours=2))
        add_host(d, 'old.ipa.example', checkin=None,
                 pwd_set=NOW - timedelta(days=2))
        results = self.run_check(WindowsCheckinCheck, d)
        assert len(results) == 1
        assert results[0].result == constants.WARNING
        assert results[0].kw.get('key') == 'old.ipa.example'

    def test_unenrolled_host_ignored(self):
        """A pre-created host without keys has not joined yet"""
        d = realm()
        add_host(d, 'precreated.ipa.example', checkin=None, pwd_set=None,
                 keys=False)
        results = self.run_check(WindowsCheckinCheck, d)
        self.assert_success(results, 'windows_checkin')
        assert results[0].kw.get('hosts') == 0

    def test_machine_password_ok(self):
        d = realm()
        add_host(d, 'ws1.ipa.example', pwd_set=NOW - timedelta(days=36))
        results = self.run_check(WindowsMachinePasswordCheck, d)
        self.assert_success(results, 'windows_machine_passwords')

    def test_machine_password_stale(self):
        d = realm()
        add_host(d, 'ws1.ipa.example', pwd_set=NOW - timedelta(days=38))
        add_host(d, 'ws2.ipa.example', pwd_set=NOW - timedelta(days=20),
                 max_age=10)
        results = self.run_check(WindowsMachinePasswordCheck, d)
        assert len(results) == 2
        by_key = {r.kw.get('key'): r for r in results}
        assert by_key['ws1.ipa.example'].result == constants.WARNING
        assert by_key['ws1.ipa.example'].kw.get('max_age') == 30
        assert by_key['ws2.ipa.example'].kw.get('max_age') == 10

    def test_machine_password_realm_default(self):
        d = realm()
        d.get_entry(DN(('cn', 'windows'), ('cn', 'etc'), BASEDN))[
            'fngWinMachinePwdMaxAge'] = ['90']
        add_host(d, 'ws1.ipa.example', pwd_set=NOW - timedelta(days=60))
        results = self.run_check(WindowsMachinePasswordCheck, d)
        self.assert_success(results, 'windows_machine_passwords')

    def test_machine_password_never_set(self):
        d = realm()
        add_host(d, 'ws1.ipa.example', pwd_set=None)
        results = self.run_check(WindowsMachinePasswordCheck, d)
        assert len(results) == 1
        assert results[0].result == constants.WARNING


class TestWindowsKDCs(WindowsTest):

    def test_no_windows_hosts(self):
        d = realm()
        d.get_entry(DN(('cn', 'KDC'), ('cn', 'replica.ipa.example'),
                       m_api.env.container_masters, BASEDN))[
            'ipaConfigString'] = ['enabledService']
        results = self.run_check(WindowsKDCCapabilityCheck, d)
        self.assert_success(results, 'windows_kdcs')
        assert results[0].kw.get('windows_hosts') is False

    def test_all_capable(self):
        d = realm()
        add_host(d, 'ws1.ipa.example')
        results = self.run_check(WindowsKDCCapabilityCheck, d)
        self.assert_success(results, 'windows_kdcs')

    def test_4x_kdc(self):
        """A 4.x KDC does not enforce Windows HBAC"""
        d = realm()
        add_host(d, 'ws1.ipa.example')
        d.get_entry(DN(('cn', 'KDC'), ('cn', 'replica.ipa.example'),
                       m_api.env.container_masters, BASEDN))[
            'ipaConfigString'] = ['enabledService']
        results = self.run_check(WindowsKDCCapabilityCheck, d)
        assert len(results) == 1
        assert results[0].result == constants.WARNING
        assert results[0].kw.get('servers') == ['replica.ipa.example']


class TestWindowsRealmEnctypes(WindowsTest):
    """T1-R2-02: a realm without aes-sha1 normal salt cannot join Windows
    hosts; realm_enctype_status (winbase) is mocked so the tests do not
    depend on how it parses cn=<REALM>,cn=kerberos."""

    def run_enctypes(self, status, directory=None):
        mock = Mock(return_value=status)
        with patch('ipahealthcheck.ipa.windows.realm_enctype_status', mock):
            results = self.run_check(WindowsRealmEnctypeCheck,
                                     directory or realm())
        return results, mock

    def test_ok(self):
        results, mock = self.run_enctypes((True, True))
        self.assert_success(results, 'realm_enctypes')
        assert mock.call_count == 1

    def test_supported_lacks_normal_salt(self):
        results, _mock = self.run_enctypes((False, True))
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('key') == 'krbSupportedEncSaltTypes'
        msg = results[0].kw['msg'].format(**results[0].kw)
        assert 'aes256/aes128-cts-hmac-sha1-96:normal' in msg
        assert 'winjoin and machine check-in fail' in msg
        assert 'aes256-cts:normal and aes128-cts:normal' in msg
        assert 'cn=%s,cn=kerberos,%s' % (m_api.env.realm, BASEDN) in msg

    def test_default_lacks_aes_sha1(self):
        results, _mock = self.run_enctypes((True, False))
        assert len(results) == 1
        assert results[0].result == constants.WARNING
        assert results[0].kw.get('key') == 'krbDefaultEncSaltTypes'
        assert 'reset their password' in results[0].kw['msg']

    def test_both_missing(self):
        results, _mock = self.run_enctypes((False, False))
        assert sorted(r.result for r in results) == sorted(
            [constants.ERROR, constants.WARNING])

    def test_unreadable(self):
        results, _mock = self.run_enctypes((None, None))
        assert len(results) == 1
        assert results[0].result == constants.WARNING
        assert results[0].kw.get('key') == 'realm_enctypes'
        assert 'Cannot read the realm entry' in results[0].kw['msg']

    def test_supported_attribute_empty(self):
        results, _mock = self.run_enctypes((None, True))
        assert len(results) == 1
        assert results[0].result == constants.WARNING
        assert results[0].kw.get('key') == 'krbSupportedEncSaltTypes'

    def test_windows_not_configured(self):
        """No Windows configuration: skipped, see WindowsConfigCheck"""
        d = realm()
        d.remove(DN(('cn', 'windows'), ('cn', 'etc'), BASEDN))
        results, mock = self.run_enctypes((False, False), d)
        assert results == []
        mock.assert_not_called()


def test_as_utc():
    assert as_utc('20261023120000Z') == NOW
    assert as_utc(b'20261023120000Z') == NOW
    assert as_utc(datetime(2026, 10, 23, 12, 0, 0)) == NOW
    assert as_utc('garbage') is None
    assert as_utc(None) is None
