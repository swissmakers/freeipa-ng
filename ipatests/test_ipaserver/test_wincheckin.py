#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Unit tests of the host-authenticated Windows agent commands and of the
escrow reveal commands, run against the in-memory FakeLDAP directory:

* wincheckin (design 7.6): report validation, escrow intake, sections and
  digests, write throttling, actions and directives;
* winhost_rotate_password (design 7.4);
* winjoin (design 7.3.6) for the OTP, token and admin paths;
* winlaps-show / winlaps-rotate / winbitlocker-show (design 10.5).

The privileged connection is replaced by the directory double; the host's
own connection is a restricted view of the same data.  No server is needed.
"""

import datetime
import json
import types

import pytest

from ipalib import api, errors
from ipalib.request import context
from ipapython.dn import DN

from ipatests.test_ipaserver.test_winbase import (
    FakeLDAP, GOLDEN_REPLY, ensure_test_env, masters)

ensure_test_env()

from ipaserver.plugins import winbase  # noqa: E402
from ipaserver.plugins import wincheckin as wck  # noqa: E402
from ipaserver.plugins import wincrypto as wc  # noqa: E402
from ipaserver.plugins import winescrow  # noqa: E402
from ipaserver.plugins import winjoin  # noqa: E402
from ipaserver.plugins.winconfig import key_dn  # noqa: E402

pytestmark = pytest.mark.tier0

B = api.env.basedn
REALM = api.env.realm
FQDN = 'ws1.%s' % api.env.domain
HOST_DN = winbase.host_dn(FQDN)
HUID = 'host-uid-1'
PRINCIPAL = 'host/%s@%s' % (FQDN, REALM)
HG = DN(('cn', 'wks'), api.env.container_hostgroup, B)
U = DN(('uid', 'jdoe'), api.env.container_user, B)
STAFF = DN(('cn', 'staff'), api.env.container_group, B)
NOW = wc.utcnow()

#: attributes the host itself may read (no check-in data, no escrow)
HOST_READABLE = {
    'objectclass', 'fqdn', 'krbcanonicalname', 'krbprincipalname',
    'ipauniqueid', 'memberof', 'fngwinnetbiosname', 'fngwinagentversion',
    'fngwinosbuild', 'fngwinedition', 'nsosversion', 'nshardwareplatform',
    'fngwinmachinepwdlastset', 'fngwinmachinepwdmaxage', 'fngwinlastcheckin',
    'fngwinagentaction', 'krblastpwdchange', 'cn', 'uid', 'ipaenabledflag',
    'accessruletype', 'usercategory', 'hostcategory', 'servicecategory',
    'memberuser', 'memberhost', 'memberservice', 'associateddomain',
    'ipaconfigstring', 'fngwinkeypurpose', 'fngwinkeypublic',
    'fngwinescrowkeyid', 'fngwinenrollkeyid', 'fngwinenctypes',
    'fngwinescrowmode', 'fngwinlapspostrevealrotation',
} | set(winbase.CONFIG_ATTRS)


@pytest.fixture
def escrow_key():
    return wc.generate_key(wc.KEY_PURPOSE_ESCROW)


@pytest.fixture
def world(monkeypatch, escrow_key):
    conn = FakeLDAP()
    conn.extop_reply = GOLDEN_REPLY
    kid = wc.key_id(escrow_key)
    conn.add(winbase.config_dn(), objectclass=['fngWindowsConfig'],
             fngWinEscrowKeyId=kid, fngWinEscrowMode='server',
             fngWinDefaultLogonDomain=REALM,
             fngWinAgentMinVersion='1.0.0',
             fngWinAgentUpdateVersion='1.0.3',
             fngWinAgentUpdateUrl='https://repo.x/fng-agent-{arch}.msi',
             fngWinAgentUpdateSha256=['x64:' + 'a' * 64])
    conn.add(key_dn(kid), cn=kid, objectclass=['fngwinkey'],
             fngwinkeypurpose='escrow',
             fngwinkeypublic=wc.public_jwk_json(escrow_key),
             fngwinkeyprivate=wc.private_key_der(escrow_key))
    masters(conn, {'ipa1.x': {
        'KDC': ['enabledService', 'fngWindowsHbac'],
        'HTTP': ['enabledService', 'fngWindowsApi']}})
    conn.add(DN(api.env.container_realm_domains, B),
             associateddomain=[api.env.domain])
    conn.add(HOST_DN, fqdn=FQDN, cn=FQDN, ipauniqueid=HUID,
             objectclass=['ipahost', 'fngwindowshost', 'krbprincipalaux'],
             krbprincipalname=[PRINCIPAL], krbcanonicalname=PRINCIPAL,
             fngwinnetbiosname='WS1', memberof=[HG],
             fngwinmachinepwdlastset=NOW - datetime.timedelta(days=1),
             krblastpwdchange=NOW - datetime.timedelta(days=1))
    for name in winbase.HBAC_SERVICES:
        conn.add(winbase.hbacsvc_dn(name), cn=name)
    conn.add(U, uid='jdoe', cn='John Doe', ipauniqueid='u-jdoe',
             objectclass=['posixaccount'], memberof=[STAFF])
    conn.add(DN(('ipauniqueid', 'r1'), api.env.container_hbac, B),
             cn='logon', objectclass=['ipahbacrule'], ipaenabledflag=True,
             accessruletype='allow', memberuser=[STAFF], memberhost=[HG],
             servicecategory='all')
    monkeypatch.setattr(winbase, '_open_privileged', lambda: conn)
    host = conn.view(HOST_READABLE)
    fake_api = types.SimpleNamespace(
        Backend=types.SimpleNamespace(ldap2=host), env=api.env,
        Command=types.SimpleNamespace())
    context.principal = PRINCIPAL
    yield types.SimpleNamespace(conn=conn, host=host, api=fake_api, kid=kid,
                                key=escrow_key)
    context.__dict__.pop('principal', None)
    context.__dict__.pop('fng_winjoin_auth', None)


def laps_envelope(key, seq, password='Pw-%d', ts=None, host=FQDN, huid=HUID):
    fng = {'v': 1, 'typ': 'laps', 'host': host, 'huid': huid,
           'ts': ts or wc.rfc3339(NOW), 'acct': 'fngadmin', 'seq': seq}
    return wc.encrypt_envelope(key, fng, {'acct': 'fngadmin',
                                          'password': password % seq})


def bl_envelope(key, pid, ts=None):
    fng = {'v': 1, 'typ': 'bitlocker', 'host': FQDN, 'huid': HUID,
           'ts': ts or wc.rfc3339(NOW), 'vol': '\\\\?\\Volume{1}\\',
           'drive': 'C:', 'pid': pid}
    return wc.encrypt_envelope(key, fng, {
        'pid': pid, 'recovery_password': '-'.join(['111111'] * 8)})


def checkin(world, **options):
    options.setdefault('state', 'operational')
    options.setdefault('agent_version', '1.0.0')
    options.setdefault('arch', 'x64')
    return wck.wincheckin(world.api).execute(**options)['result']


def stored(world, attr):
    return world.conn.get_entry(HOST_DN).get(attr)


# ---------------------------------------------------------------------------
# report validation
# ---------------------------------------------------------------------------

class TestReport:
    def test_normalization(self):
        report = wck.validate_report({
            'uptime_s': 5, 'ip_addresses': ['10.0.0.1'],
            'applied': {'policy_digest': 'sha256:x', 'failures': [
                {'key': 'k', 'id': 'i', 'error': 'e' * 600, 'x': 1}],
                'actions': ['resync', 'bogus']},
            'laps': {'applied_seq': 3}, 'unknown': True})
        assert 'unknown' not in report
        assert report['applied']['failures'][0]['error'] == 'e' * 512
        assert report['applied']['actions'] == ['resync']
        assert report['laps'] == {'applied_seq': 3}

    @pytest.mark.parametrize('report', [
        [], {'uptime_s': -1}, {'uptime_s': True},
        {'ip_addresses': ['x'] * 33}, {'logged_on_users': 'jdoe'},
        {'applied': {'failures': [1]}}, {'laps': {'applied_seq': 'x'}},
        {'errors': ['e' * 513]}, {'blob': 'x' * 40000},
    ])
    def test_invalid(self, report):
        with pytest.raises(errors.ValidationError):
            wck.validate_report(report)

    def test_json_rpc_tuples(self):
        """Regression: ipalib.ipajson decodes the arrays inside JSON objects
        as tuples, so every real agent report with arrays was refused."""
        report = wck.validate_report({
            'uptime_s': 5, 'ip_addresses': ('10.0.0.1', 'fd00::1'),
            'logged_on_users': ('jdoe',), 'errors': (),
            'applied': {'failures': ({'key': 'k', 'id': 'i', 'error': 'e'},),
                        'actions': ('resync',)}})
        assert report['ip_addresses'] == ['10.0.0.1', 'fd00::1']
        assert report['logged_on_users'] == ['jdoe']
        assert report['applied']['failures'] == [
            {'key': 'k', 'id': 'i', 'error': 'e'}]
        assert report['applied']['actions'] == ['resync']

    def test_json_rpc_decoded_report(self):
        """The report as the JSON-RPC server decodes the agent's body."""
        from ipalib.ipajson import json_decode_binary
        report = json_decode_binary(
            '{"uptime_s": 5, "ip_addresses": ["10.0.0.1"], '
            '"applied": {"actions": ["resync"], "failures": []}}')
        assert isinstance(report['ip_addresses'], tuple)
        out = wck.validate_report(report)
        assert out['ip_addresses'] == ['10.0.0.1']
        assert out['applied']['actions'] == ['resync']

    def test_usable_addresses(self):
        v4, v6 = wck._usable_addresses([
            '10.0.0.1', '127.0.0.1', '169.254.1.1', '8.8.8.8', 'fe80::1%3',
            'fd00::1', '2001:4860::1', 'garbage', '::1', '10.0.0.1'])
        assert v4 == ['10.0.0.1', '8.8.8.8']
        assert v6 == ['2001:4860::1', 'fd00::1']


# ---------------------------------------------------------------------------
# wincheckin
# ---------------------------------------------------------------------------

class TestCheckin:
    def test_only_windows_hosts(self, world):
        context.principal = 'admin@%s' % REALM
        with pytest.raises(errors.ACIError):
            checkin(world)
        context.principal = 'host/other.x@%s' % REALM
        with pytest.raises(errors.ACIError):
            checkin(world)

    def test_sections(self, world):
        res = checkin(world)
        assert res['server'] == api.env.host
        realm = res['realm']
        assert realm['kdcs'] == ['ipa1.x'] and realm['netbios_name'] == 'WS1'
        assert [u['uid'] for u in res['accounts']['users']] == ['jdoe']
        assert res['local_groups']['groups'] == []
        assert res['policy']['user_map'] == {
            'jdoe': res['policy']['user_map']['jdoe']}
        assert res['policy']['machine'][0]['policy'] == '__baseline__'
        assert res['laps']['escrow_kid'] == world.kid
        assert res['laps']['escrow_key']['crv'] == 'P-384'
        assert res['laps']['max_seq'] == 0
        assert res['machine_password'] == {'max_age_days': 30,
                                           'rotate_now': False}
        assert res['agent']['update'] == {
            'version': '1.0.3', 'url': 'https://repo.x/fng-agent-x64.msi',
            'sha256': 'a' * 64}
        assert res['agent']['update_required'] is False
        for name in ('realm', 'accounts', 'local_groups', 'policy'):
            assert res[name]['digest'].startswith('sha256:')

    def test_unchanged_sections(self, world):
        first = checkin(world)
        have = {k: first[k]['digest'] for k in ('realm', 'accounts',
                                                'local_groups', 'policy')}
        second = checkin(world, have=have)
        for name, digest in have.items():
            assert second[name] == {'digest': digest, 'unchanged': True}

    def test_checkin_data_written_as_host(self, world):
        checkin(world, report={'ip_addresses': ['10.1.1.1']},
                os_build='10.0.26100.1')
        data = json.loads(stored(world, 'fngwincheckindata')[0])
        assert data['report']['ip_addresses'] == ['10.1.1.1']
        assert data['server'] == api.env.host
        assert stored(world, 'fngwinosbuild') == ['10.0.26100.1']
        assert stored(world, 'nshardwareplatform') == ['x64']
        assert stored(world, 'fngwinlastcheckin')

    def test_write_throttle(self, world):
        checkin(world)
        writes = len(world.conn.modifications)
        checkin(world)
        assert len(world.conn.modifications) == writes
        checkin(world, report={'uptime_s': 10})
        assert len(world.conn.modifications) == writes + 1

    def test_laps_intake_and_ack(self, world):
        env = laps_envelope(world.key, 1)
        res = checkin(world, laps_envelope=env)
        assert res['laps']['max_seq'] == 1
        assert stored(world, 'fngwinlapsblob') == [env]
        # idempotent re-send
        assert checkin(world, laps_envelope=env)['laps']['max_seq'] == 1
        # lower or equal seq with other content is refused
        with pytest.raises(errors.ValidationError, match='seq'):
            checkin(world, laps_envelope=laps_envelope(world.key, 1, 'x%d'))
        res = checkin(world, report={'laps': {'applied_seq': 1}})
        assert res['laps']['applied_seq'] == 1
        assert stored(world, 'fngwinlapsappliedseq') == [1]
        assert stored(world, 'fngwinlapsaccount') == ['fngadmin']
        assert stored(world, 'fngwinlapslastrotation')

    def test_laps_keeps_newest_four(self, world):
        for seq in range(1, 7):
            checkin(world, laps_envelope=laps_envelope(world.key, seq))
        values = stored(world, 'fngwinlapsblob')
        seqs = sorted(wc.envelope_header(v)['fng']['seq'] for v in values)
        assert seqs == [3, 4, 5, 6]

    @pytest.mark.parametrize('kw', [
        {'host': 'other.x'}, {'huid': 'other'},
        {'ts': wc.rfc3339(NOW - datetime.timedelta(hours=25))},
    ])
    def test_laps_binding(self, world, kw):
        with pytest.raises(errors.ValidationError, match='laps_envelope'):
            checkin(world, laps_envelope=laps_envelope(world.key, 1, **kw))

    def test_unknown_escrow_key(self, world):
        other = wc.generate_key(wc.KEY_PURPOSE_ESCROW)
        with pytest.raises(errors.ValidationError, match='unknown escrow'):
            checkin(world, laps_envelope=laps_envelope(other, 1))

    def test_bitlocker_intake(self, world):
        pid1 = '{4E1F2A3B-5C6D-4E7F-8A9B-0C1D2E3F4A5B}'
        pid2 = '{AAAAAAAA-5C6D-4E7F-8A9B-0C1D2E3F4A5B}'
        res = checkin(world, bitlocker_envelopes=[bl_envelope(world.key,
                                                              pid1)])
        assert [e['protector_id'] for e in res['bitlocker']['escrowed']] == [
            pid1]
        newer = bl_envelope(world.key, pid1,
                            wc.rfc3339(NOW + datetime.timedelta(minutes=1)))
        res = checkin(world, bitlocker_envelopes=[
            newer, bl_envelope(world.key, pid2)])
        assert len(stored(world, 'fngwinbitlockerblob')) == 2
        assert newer in stored(world, 'fngwinbitlockerblob')
        assert {e['kid'] for e in res['bitlocker']['escrowed']} == {
            world.kid}

    def test_actions(self, world):
        winbase.replace(world.conn, HOST_DN, {'fngWinAgentAction': [
            'resync', 'rotate-password']})
        res = checkin(world)
        assert res['actions'] == ['resync', 'rotate-password']
        assert res['machine_password']['rotate_now'] is True
        res = checkin(world, report={'applied': {'actions': ['resync']}})
        assert res['actions'] == ['rotate-password']
        assert stored(world, 'fngwinagentaction') == ['rotate-password']

    def test_laps_rotation_directive(self, world):
        winbase.replace(world.conn, HOST_DN, {
            'fngWinLapsRotateRequested': [NOW - datetime.timedelta(
                minutes=1)]})
        assert checkin(world)['laps']['rotate_now'] is True

    def test_update_required(self, world):
        res = checkin(world, agent_version='0.9.0')
        assert res['agent']['update_required'] is True

    def test_dns_update(self, world):
        winbase.replace(world.conn, winbase.config_dn(),
                        {'fngWinUpdateDns': [True]})
        zone = DN(('idnsname', '%s.' % api.env.domain), api.env.container_dns,
                  B)
        world.conn.add(zone, idnsname='%s.' % api.env.domain,
                       objectclass=['idnszone'], idnszoneactive=True,
                       idnsallowdynupdate=True)
        checkin(world, report={'ip_addresses': ['10.0.0.5', 'fe80::1']})
        record = world.conn.get_entry(DN(('idnsname', 'ws1'), zone))
        assert record['arecord'] == ['10.0.0.5']
        assert 'aaaarecord' not in record

    def _dns_world(self, world):
        winbase.replace(world.conn, winbase.config_dn(),
                        {'fngWinUpdateDns': [True]})
        zone = DN(('idnsname', '%s.' % api.env.domain), api.env.container_dns,
                  B)
        world.conn.add(zone, idnsname='%s.' % api.env.domain,
                       objectclass=['idnszone'], idnszoneactive=True,
                       idnsallowdynupdate=True)
        world.conn.entries[world.conn._key(HOST_DN)]['createtimestamp'] = [
            NOW - datetime.timedelta(days=1)]
        return zone

    def test_dns_update_never_takes_over_older_records(self, world):
        """Regression: a host enrolled under a name that already had an
        A record (e.g. www, reachable with a wildcard token) must not
        rewrite that record."""
        zone = self._dns_world(world)
        rec = DN(('idnsname', 'ws1'), zone)
        world.conn.add(rec, idnsname='ws1', objectclass=['idnsrecord'],
                       arecord=['192.0.2.80'],
                       createtimestamp=NOW - datetime.timedelta(days=30))
        checkin(world, report={'ip_addresses': ['10.0.0.5']})
        assert world.conn.get_entry(rec)['arecord'] == ['192.0.2.80']

    def test_dns_update_own_record(self, world):
        zone = self._dns_world(world)
        rec = DN(('idnsname', 'ws1'), zone)
        world.conn.add(rec, idnsname='ws1', objectclass=['idnsrecord'],
                       arecord=['10.0.0.4'],
                       createtimestamp=NOW - datetime.timedelta(hours=1))
        checkin(world, report={'ip_addresses': ['10.0.0.5']})
        assert world.conn.get_entry(rec)['arecord'] == ['10.0.0.5']

    def test_dns_update_unknown_timestamps(self, world):
        zone = self._dns_world(world)
        rec = DN(('idnsname', 'ws1'), zone)
        world.conn.add(rec, idnsname='ws1', objectclass=['idnsrecord'],
                       arecord=['10.0.0.4'])
        checkin(world, report={'ip_addresses': ['10.0.0.5']})
        assert world.conn.get_entry(rec)['arecord'] == ['10.0.0.4']

    def test_checkin_rejects_non_ia5_inventory(self, world):
        with pytest.raises(errors.ValidationError):
            checkin(world, os_build='10.0.\u00e9')


# ---------------------------------------------------------------------------
# winhost_rotate_password
# ---------------------------------------------------------------------------

class TestRotatePassword:
    def test_guard(self, world):
        # relative to the time the test runs: NOW is taken at import, and
        # a full run collects this module long before it runs
        winbase.replace(world.conn, HOST_DN, {'fngWinMachinePwdLastSet': [
            wc.utcnow() - datetime.timedelta(minutes=5)]})
        with pytest.raises(errors.ValidationError, match='10 minutes'):
            wck.winhost_rotate_password(world.api).execute(
                machine_password='a' * 120)

    def test_rotation(self, world):
        winbase.replace(world.conn, HOST_DN, {'fngWinAgentAction': [
            'rotate-password', 'resync']})
        res = wck.winhost_rotate_password(world.api).execute(
            machine_password='B' * 120)['result']
        assert res['kvno'] == 300
        assert res['enctypes'] == list(winbase.AES_SHA1_ENCTYPES)
        assert stored(world, 'fngwinagentaction') == ['resync']
        [req] = world.conn.extop_requests
        assert PRINCIPAL.encode() in req.encodedRequestValue()

    def test_password_rules(self, world):
        with pytest.raises(errors.ValidationError):
            wck.winhost_rotate_password(world.api).execute(
                machine_password='short')

    def test_realm_enctypes(self, world):
        world.conn.add(DN(('cn', REALM), ('cn', 'kerberos'), B),
                       krbsupportedencsalttypes=[
                           'aes256-cts-hmac-sha384-192:normal'])
        with pytest.raises(errors.ValidationError, match='AES-SHA1'):
            wck.winhost_rotate_password(world.api).execute(
                machine_password='C' * 120)

    def test_realm_enctypes_krb5_aliases(self, world):
        """Regression: the realm stores krb5 aliases ("aes256-cts:normal");
        they must satisfy the check (they were compared as long names)."""
        dn = DN(('cn', REALM), ('cn', 'kerberos'), B)
        world.conn.add(dn, krbsupportedencsalttypes=[
            'aes256-sha2:normal', 'aes128-sha2:normal',
            'aes256-cts:normal', 'aes256-cts:special',
            'aes128-cts:normal', 'aes128-cts:special'])
        wck.check_realm_enctypes(world.conn, [
            'aes256-cts-hmac-sha1-96', 'aes128-cts-hmac-sha1-96'])

    def test_realm_enctypes_special_salt_only(self, world):
        world.conn.add(DN(('cn', REALM), ('cn', 'kerberos'), B),
                       krbsupportedencsalttypes=[
                           'aes256-cts:normal', 'aes128-cts:special'])
        with pytest.raises(errors.ValidationError,
                           match='aes128-cts-hmac-sha1-96'):
            wck.check_realm_enctypes(world.conn, [
                'aes256-cts-hmac-sha1-96', 'aes128-cts-hmac-sha1-96'])


# ---------------------------------------------------------------------------
# winjoin (command part; the session endpoint authenticates first)
# ---------------------------------------------------------------------------

JOIN = dict(device_id='4C4C4544-0042', os_version='Windows 11',
            os_build='10.0.26100.2314', edition='Enterprise', arch='x64',
            agent_version='1.0.0', macaddress=['AA:BB:CC:DD:EE:FF'])


def add_host_cmd(world):
    def winhost_add(fqdn, **kw):
        canonical, principals = winbase.windows_principals(
            fqdn, kw.get('fngwinnetbiosname') or
            winbase.default_netbios_name(fqdn), REALM)
        world.conn.add(winbase.host_dn(fqdn), fqdn=fqdn,
                       objectclass=['ipahost', 'fngwindowshost'],
                       krbprincipalname=principals,
                       krbcanonicalname=canonical,
                       fngwinnetbiosname=kw.get('fngwinnetbiosname') or
                       winbase.default_netbios_name(fqdn))
        world.created = (fqdn, kw)
    world.api.Command.winhost_add = winhost_add
    world.groups = []
    world.api.Command.hostgroup_add_member = (
        lambda hg, host: world.groups.append((hg, host)) or {'failed': {}})


class TestWinjoin:
    def test_admin_requires_user(self, world):
        add_host_cmd(world)
        with pytest.raises(errors.ACIError):
            winjoin.winjoin(world.api).execute('ws9.corp.example', **JOIN)

    def test_admin_creates_host(self, world):
        add_host_cmd(world)
        context.principal = 'admin@%s' % REALM
        res = winjoin.winjoin(world.api).execute(
            'ws9.%s' % api.env.domain, **JOIN)['result']
        assert res['kvno'] == 300 and res['enrolled_via'] == 'admin'
        assert len(res['machine_password']) == 120
        assert res['netbios_name'] == 'WS9'
        assert 'cifs/ws9@%s' % REALM in res['aliases']
        assert res['api_version'] == '2.258'
        entry = world.conn.get_entry(winbase.host_dn('ws9.%s' %
                                                     api.env.domain))
        assert entry['fngwinenrolledvia'] == ['admin:admin@%s' % REALM]
        assert entry['fngwindeviceid'] == ['4C4C4544-0042']
        assert entry['macaddress'] == ['AA:BB:CC:DD:EE:FF']

    def test_admin_existing_enrolled_host(self, world):
        add_host_cmd(world)
        context.principal = 'admin@%s' % REALM
        with pytest.raises(errors.DuplicateEntry):
            winjoin.winjoin(world.api).execute(FQDN, **JOIN)
        res = winjoin.winjoin(world.api).execute(
            FQDN, rejoin=True, machine_password='Z' * 100, **JOIN)['result']
        assert 'machine_password' not in res

    def test_admin_non_windows_host(self, world):
        add_host_cmd(world)
        world.conn.add(winbase.host_dn('linux.x'), fqdn='linux.x',
                       objectclass=['ipahost'])
        context.principal = 'admin@%s' % REALM
        with pytest.raises(errors.ValidationError, match='not a Windows'):
            winjoin.winjoin(world.api).execute('linux.x', **JOIN)

    def test_otp_path(self, world):
        add_host_cmd(world)
        dn = winbase.host_dn('ws5.x')
        world.conn.add(dn, fqdn='ws5.x', objectclass=['ipahost',
                                                      'fngwindowshost'],
                       krbprincipalname=['host/ws5.x@%s' % REALM],
                       fngwinnetbiosname='WS5')
        context.fng_winjoin_auth = winjoin.WinJoinAuth('otp')
        res = winjoin.winjoin(world.api).execute(
            'ws5.x', machine_password='Q' * 64, **JOIN)['result']
        assert res['enrolled_via'] == 'otp'
        entry = world.conn.get_entry(dn)
        assert entry['fngwinenrolledvia'] == ['otp']
        with pytest.raises(winjoin.WinJoinError) as e:
            winjoin.winjoin(world.api).execute(
                'ws5.x', netbios_name='OTHER', **JOIN)
        assert e.value.name == 'ValidationError'

    def test_otp_rejects_rejoin(self, world):
        context.fng_winjoin_auth = winjoin.WinJoinAuth('otp')
        with pytest.raises(winjoin.WinJoinError):
            winjoin.winjoin(world.api).execute(FQDN, rejoin=True, **JOIN)

    def test_token_path(self, world):
        add_host_cmd(world)
        hg = DN(('cn', 'wks'), api.env.container_hostgroup, B)
        context.fng_winjoin_auth = winjoin.WinJoinAuth(
            'token', jti='j1', hostgroups=[hg], userclass=['std'])
        res = winjoin.winjoin(world.api).execute(
            'ws7.x', **JOIN)['result']
        assert res['enrolled_via'] == 'token'
        assert world.created[1]['userclass'] == ['std']
        assert world.groups == [('wks', ['ws7.x'])]
        entry = world.conn.get_entry(winbase.host_dn('ws7.x'))
        assert entry['fngwinenrolledvia'] == ['token:j1']

    def test_token_path_records_progress(self, world):
        add_host_cmd(world)
        auth = winjoin.WinJoinAuth('token', jti='j1')
        context.fng_winjoin_auth = auth
        winjoin.winjoin(world.api).execute('ws7.x', **JOIN)
        assert (auth.created, auth.keyed) == (True, True)

    def test_token_path_netbios_bound_to_fqdn(self, world):
        """Regression: the token path never stores a NetBIOS name (and
        short-name SPNs) other than the first label of the FQDN."""
        add_host_cmd(world)
        auth = winjoin.WinJoinAuth('token', jti='j1')
        context.fng_winjoin_auth = auth
        with pytest.raises(winjoin.WinJoinError) as e:
            winjoin.winjoin(world.api).execute('ws7.x', netbios_name='DC1',
                                               **JOIN)
        assert e.value.name == 'NotAllowedByToken'
        assert not hasattr(world, 'created') and not auth.created
        assert world.conn.extop_requests == []

    @pytest.mark.parametrize('kind', ['token', 'otp', 'admin'])
    def test_ia5_checked_before_keys(self, world, kind):
        """Regression: an IA5String value the directory rejects used to
        fail the enrollment after the keys were set; on the token path the
        use was then refunded, so a single-use token enrolled any number of
        hosts."""
        add_host_cmd(world)
        if kind == 'admin':
            context.principal = 'admin@%s' % REALM
        else:
            context.fng_winjoin_auth = winjoin.WinJoinAuth(kind, jti='j1')
        with pytest.raises((winjoin.WinJoinError, errors.ValidationError)):
            winjoin.winjoin(world.api).execute(
                FQDN if kind == 'otp' else 'ws7.x',
                **dict(JOIN, os_build='10.0.26100.\u00e9'))
        assert world.conn.extop_requests == []

    def test_never_logs_secrets(self, world, caplog):
        add_host_cmd(world)
        context.principal = 'admin@%s' % REALM
        pw = 'S' * 80
        with caplog.at_level('DEBUG'):
            winjoin.winjoin(world.api).execute('ws8.%s' % api.env.domain,
                                               machine_password=pw, **JOIN)
        assert pw not in caplog.text


# ---------------------------------------------------------------------------
# escrow reveal
# ---------------------------------------------------------------------------

class TestReveal:
    def _escrow(self, world, applied=1):
        envs = [laps_envelope(world.key, seq) for seq in (1, 2)]
        winbase.replace(world.conn, HOST_DN, {
            'fngWinLapsBlob': envs, 'fngWinLapsAppliedSeq': [applied]})
        return envs

    def test_caller_without_read_access(self, world):
        self._escrow(world)
        context.principal = 'helpdesk@%s' % REALM
        caller = world.conn.view(HOST_READABLE)
        api_ = types.SimpleNamespace(Backend=types.SimpleNamespace(
            ldap2=caller), env=api.env)
        with pytest.raises(errors.ACIError):
            winescrow.winlaps_show(api_).execute(FQDN)

    def test_not_escrowed(self, world):
        context.principal = 'helpdesk@%s' % REALM
        api_ = types.SimpleNamespace(Backend=types.SimpleNamespace(
            ldap2=world.conn.view()), env=api.env)
        with pytest.raises(errors.NotFound):
            winescrow.winlaps_show(api_).execute(FQDN)

    def test_reveal_current_and_audit(self, world, caplog):
        self._escrow(world, applied=1)
        context.principal = 'helpdesk@%s' % REALM
        api_ = types.SimpleNamespace(Backend=types.SimpleNamespace(
            ldap2=world.conn.view()), env=api.env)
        with caplog.at_level('INFO'):
            res = winescrow.winlaps_show(api_).execute(
                FQDN, reason='ticket 4711')['result']
        assert (res['seq'], res['password'], res['applied']) == (
            1, 'Pw-1', True)
        assert 'Pw-1' not in caplog.text
        assert 'FNG-AUDIT event=laps-reveal' in caplog.text
        [record] = stored(world, 'fngwinescrowaudit')
        record = json.loads(record)
        assert record['event'] == 'laps-reveal'
        assert record['by'] == 'helpdesk@%s' % REALM
        assert record['reason'] == 'ticket 4711'
        # design 10.6: seq is the integer of the revealed envelope
        assert record['detail'] == {'seq': 1, 'acct': 'fngadmin'}
        due = stored(world, 'fngwinlapsrotaterequested')[0]
        assert due > NOW + datetime.timedelta(hours=7)

    def test_history_and_pending(self, world):
        self._escrow(world, applied=1)
        context.principal = 'helpdesk@%s' % REALM
        api_ = types.SimpleNamespace(Backend=types.SimpleNamespace(
            ldap2=world.conn.view()), env=api.env)
        res = winescrow.winlaps_show(api_).execute(FQDN, all=True)['result']
        assert [(h['seq'], h['applied']) for h in res['history']] == [
            (2, False), (1, True)]
        [record] = stored(world, 'fngwinescrowaudit')
        assert json.loads(record)['detail'] == {
            'seq': 2, 'acct': 'fngadmin', 'history_seq': [2, 1]}

    def test_offline_mode_returns_envelope(self, world):
        envs = self._escrow(world)
        winbase.replace(world.conn, winbase.config_dn(),
                        {'fngWinEscrowMode': ['offline']})
        context.principal = 'helpdesk@%s' % REALM
        api_ = types.SimpleNamespace(Backend=types.SimpleNamespace(
            ldap2=world.conn.view()), env=api.env)
        res = winescrow.winlaps_show(api_).execute(FQDN)['result']
        assert res['envelope'] == envs[0] and 'password' not in res
        [record] = stored(world, 'fngwinescrowaudit')
        assert json.loads(record)['event'] == 'envelope-export'
        assert not stored(world, 'fngwinlapsrotaterequested')

    def test_rotate(self, world):
        context.principal = 'helpdesk@%s' % REALM
        api_ = types.SimpleNamespace(Backend=types.SimpleNamespace(
            ldap2=world.conn.view()), env=api.env)
        res = winescrow.winlaps_rotate(api_).execute(FQDN)['result']
        assert res['rotate_requested_at']
        assert json.loads(stored(world, 'fngwinescrowaudit')[0])[
            'event'] == 'laps-rotate-request'

    def test_bitlocker(self, world):
        pid = '{4E1F2A3B-5C6D-4E7F-8A9B-0C1D2E3F4A5B}'
        winbase.replace(world.conn, HOST_DN, {'fngWinBitLockerBlob': [
            bl_envelope(world.key, pid)]})
        context.principal = 'helpdesk@%s' % REALM
        api_ = types.SimpleNamespace(Backend=types.SimpleNamespace(
            ldap2=world.conn.view()), env=api.env)
        res = winescrow.winbitlocker_show(api_).execute(
            FQDN, key_id='4e1f2a3b')['result']
        assert res['keys'][0]['recovery_password'] == '-'.join(
            ['111111'] * 8)
        with pytest.raises(errors.NotFound):
            winescrow.winbitlocker_show(api_).execute(FQDN,
                                                      key_id='DEADBEEF')
        with pytest.raises(errors.ValidationError):
            winescrow.winbitlocker_show(api_).execute(FQDN, key_id='4e1f')

    def test_audit_keeps_newest_100(self, world):
        existing = [wc.canonical_json({'ts': '2026-01-01T00:00:%02dZ' % (
            i % 60), 'n': i}).decode() for i in range(100)]
        winbase.replace(world.conn, HOST_DN, {'fngWinEscrowAudit': existing})
        winescrow.append_audit(world.conn, HOST_DN, {
            'ts': '2026-12-01T00:00:00Z', 'event': 'x'})
        values = stored(world, 'fngwinescrowaudit')
        assert len(values) == 100
        assert '2026-12-01T00:00:00Z' in values[-1]

    def test_escrow_present(self, world):
        assert winescrow.escrow_present(HOST_DN) is False
        self._escrow(world)
        assert winescrow.escrow_present(HOST_DN) is True


class TestEscrowAudit:
    """Regression: the audit trail was rewritten with MOD_REPLACE, so two
    concurrent reveals (or reveals on two replicas) dropped a record."""

    def record(self, ts, by='helpdesk@%s' % REALM):
        return {'ts': ts, 'event': 'laps-reveal', 'by': by,
                'server': 'ipa1.x', 'reason': '', 'detail': {'seq': 1}}

    def stored(self, world):
        return [str(v) for v in world.conn.get_entry(HOST_DN).get(
            'fngwinescrowaudit', [])]

    def test_concurrent_appends_keep_both(self, world):
        stale = self.stored(world)
        winescrow.append_audit(world.conn, HOST_DN,
                               self.record('2026-10-23T10:00:00Z', 'a@R'),
                               stale)
        winescrow.append_audit(world.conn, HOST_DN,
                               self.record('2026-10-23T10:00:00Z', 'b@R'),
                               stale)
        by = sorted(json.loads(v)['by'] for v in self.stored(world))
        assert by == ['a@R', 'b@R']
        ops = [m for m in world.conn.modifications if m[0] == 'modify' and
               any(attr.lower() == 'fngwinescrowaudit' for _op, attr, _v in
                   m[2])]
        assert all(op != winbase.MOD_REPLACE for m in ops
                   for op, _a, _v in m[2])

    def test_identical_record_stored_once(self, world):
        rec = self.record('2026-10-23T10:00:00Z')
        winescrow.append_audit(world.conn, HOST_DN, rec)
        winescrow.append_audit(world.conn, HOST_DN, rec, [])
        assert len(self.stored(world)) == 1

    def test_prunes_to_limit(self, world):
        for i in range(winescrow.AUDIT_MAX_RECORDS + 5):
            winescrow.append_audit(world.conn, HOST_DN, self.record(
                '2026-10-%02dT10:%02d:%02dZ' % (1 + i // 3600, i // 60 % 60,
                                                 i % 60)))
        values = self.stored(world)
        assert len(values) == winescrow.AUDIT_MAX_RECORDS
        stamps = sorted(json.loads(v)['ts'] for v in values)
        assert stamps[0] == '2026-10-01T10:00:05Z'

    def test_retry_after_concurrent_prune(self, world):
        winescrow.append_audit(world.conn, HOST_DN,
                               self.record('2026-10-01T00:00:00Z'))
        gone = self.stored(world)
        # the caller still believes the old record exists and that the
        # trail is full, so it tries to prune it; it was pruned elsewhere
        world.conn.modify_s(str(HOST_DN), [(winbase.MOD_DELETE,
                                            'fngWinEscrowAudit',
                                            [gone[0].encode()])])
        full = gone + ['{"ts":"2026-10-02T00:00:%02dZ"}' % i
                       for i in range(winescrow.AUDIT_MAX_RECORDS - 1)]
        winescrow.append_audit(world.conn, HOST_DN,
                               self.record('2026-10-23T10:00:00Z'), full)
        assert any(json.loads(v)['ts'] == '2026-10-23T10:00:00Z'
                   for v in self.stored(world))
