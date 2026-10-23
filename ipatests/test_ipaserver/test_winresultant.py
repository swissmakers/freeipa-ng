#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Unit tests for the freeipa-ng effective Windows policy (resultant),
presets, the baseline virtual policy and the restricted/unrestricted
classifier (ipaserver/plugins/winpolicy.py, design sections 8.1-8.6).
No server is needed.
"""

import json

import pytest

from ipalib import api, errors
from ipapython.dn import DN

from ipatests.test_ipaserver.test_winbase import (
    FakeEntry, ensure_test_env)

ensure_test_env()

from ipaserver.plugins import winbundle as wb  # noqa: E402
from ipaserver.plugins import winpolicy as wp  # noqa: E402

pytestmark = pytest.mark.tier0

BASEDN = api.env.basedn
H = DN(('fqdn', 'ws1.corp.example'), api.env.container_host, BASEDN)
HG = DN(('cn', 'wks'), api.env.container_hostgroup, BASEDN)
OTHER_HG = DN(('cn', 'servers'), api.env.container_hostgroup, BASEDN)
U = DN(('uid', 'jdoe'), api.env.container_user, BASEDN)
G = DN(('cn', 'staff'), api.env.container_group, BASEDN)
HOST = {'dn': H, 'memberof': [HG]}
USER = {'dn': U, 'memberof': [G]}
CFG = {'fngwinenctypes': ['aes256-cts-hmac-sha1-96',
                          'aes128-cts-hmac-sha1-96'],
       'fngwindefaultlogondomain': 'CORP.EXAMPLE'}

KEY = 'Software\\Policies\\Test'


def reg(item_id, name, data, scope='machine', key=KEY, action='set',
        vtype='REG_DWORD', **kw):
    raw = {'id': item_id, 'type': 'registry', 'scope': scope, 'key': key,
           'action': action, 'origin': 'manual'}
    if action not in wb.KEY_ACTIONS:
        raw['name'] = name
    if action in ('set', 'set_if_absent'):
        raw['vtype'] = vtype
        raw['data'] = data
    raw.update(kw)
    return wb.normalize_item(raw)


def policy(cn, priority=1000, items=(), enabled=True, hostcategory=None,
           memberhost=(HG,), usercategory=None, memberuser=(), revision=0,
           unrestricted=False):
    return {'cn': cn, 'ipauniqueid': 'id-' + cn, 'enabled': enabled,
            'priority': priority, 'revision': revision,
            'unrestricted': unrestricted, 'hostcategory': hostcategory,
            'usercategory': usercategory, 'memberhost': list(memberhost),
            'memberuser': list(memberuser), 'items': list(items)}


def keys(entries):
    return [e['key'] for e in entries]


class TestApplicability:
    def test_host_membership(self):
        assert wp.applicable(policy('p'), HOST)
        assert wp.applicable(policy('p', memberhost=[H]), HOST)
        assert not wp.applicable(policy('p', memberhost=[OTHER_HG]), HOST)
        assert wp.applicable(policy('p', memberhost=[], hostcategory='all'),
                             HOST)
        assert not wp.applicable(policy('p', enabled=False), HOST)

    def test_dn_case_insensitive(self):
        upper = DN(str(HG).upper())
        assert wp.applicable(policy('p', memberhost=[upper]), HOST)

    def test_user_membership(self):
        assert wp.user_applies(policy('p', memberuser=[G]), USER)
        assert wp.user_applies(policy('p', usercategory='all'), USER)
        assert not wp.user_applies(policy('p', memberuser=[U]), None)
        assert not wp.user_applies(policy('p'), USER)


class TestPrecedence:
    def test_lower_priority_wins(self):
        a = policy('a', 100, [reg('i1', 'X', 1)])
        b = policy('b', 50, [reg('i2', 'X', 2)])
        res = wp.compute_resultant([a, b], HOST)
        [entry] = res['machine']
        assert (entry['policy'], entry['item']['data']) == ('b', 2)
        [over] = res['overridden']
        assert (over['policy'], over['winner']) == ('a', 'b')
        assert [p['cn'] for p in res['policies']] == ['__baseline__', 'b',
                                                      'a']

    def test_tie_breaks_on_casefolded_name(self):
        a = policy('Beta', 10, [reg('i1', 'X', 1)])
        b = policy('alpha', 10, [reg('i2', 'X', 2)])
        res = wp.compute_resultant([a, b], HOST)
        assert res['machine'][0]['policy'] == 'alpha'

    def test_first_item_in_policy_wins(self):
        p = policy('p', items=[reg('i1', 'X', 1), reg('i2', 'x', 2)])
        res = wp.compute_resultant([p], HOST)
        assert res['machine'][0]['item']['id'] == 'i1'
        assert len(res['overridden']) == 1

    def test_disabled_and_unrelated_policies(self):
        res = wp.compute_resultant([
            policy('off', items=[reg('i1', 'X', 1)], enabled=False),
            policy('other', items=[reg('i2', 'Y', 1)],
                   memberhost=[OTHER_HG])], HOST)
        assert res['machine'] == []
        assert [p['cn'] for p in res['policies']] == ['__baseline__']

    def test_user_scope(self):
        item = reg('u1', 'Wallpaper', 'x', scope='user', vtype='REG_SZ')
        p = policy('p', items=[item, reg('m1', 'M', 1)], memberuser=[G])
        res = wp.compute_resultant([p], HOST)
        assert keys(res['user']) == []
        assert len(res['machine']) == 1
        res = wp.compute_resultant([p], HOST, USER)
        assert keys(res['user']) == [
            'reg|user|software\\policies\\test|wallpaper']
        assert res['policies'][1]['applies_user'] is True
        other = {'dn': DN(('uid', 'x'), api.env.container_user, BASEDN),
                 'memberof': []}
        assert wp.compute_resultant([p], HOST, other)['user'] == []

    def test_machine_items_ignore_user_dimension(self):
        p = policy('p', items=[reg('m1', 'M', 1)], memberuser=[G])
        other = {'dn': DN(('uid', 'x'), api.env.container_user, BASEDN),
                 'memberof': []}
        assert len(wp.compute_resultant([p], HOST, other)['machine']) == 1


class TestOrderingAndDigest:
    def test_op_ordering(self):
        items = [
            reg('s', 'A', 1, key=KEY + '\\Sub'),
            reg('soft', 'B', 1, action='set_if_absent'),
            reg('del', 'C', None, action='delete'),
            reg('dv', None, None, action='delete_all_values'),
            reg('ck', None, None, action='create_key'),
            reg('dk', None, None, action='delete_key', key=KEY + '\\Sub'),
            wb.normalize_item({'id': 'aud', 'type': 'audit',
                               'subcategory':
                                   '{0CCE9215-69AE-11D9-BED3-505054503030}',
                               'setting': 'success'}),
            wb.normalize_item({'id': 'svc', 'type': 'service',
                               'name': 'Spooler', 'start': 'disabled'}),
        ]
        # the service item is unrestricted: only a flagged policy may carry it
        res = wp.compute_resultant(
            [policy('p', items=items, unrestricted=True)], HOST)
        order = [e['item']['id'] for e in res['machine']
                 if not e['item']['id'].startswith('baseline')]
        assert order == ['ck', 'dv', 'del', 'soft', 'dk', 's', 'aud', 'svc']

    def test_digest_is_stable(self):
        items = [reg('a', 'A', 1), reg('b', 'B', 2)]
        d1 = wp.compute_resultant([policy('p', items=items)], HOST)['digest']
        d2 = wp.compute_resultant([policy('q', items=list(reversed(items)))],
                                  HOST)['digest']
        assert d1 == d2

    def test_digest_ignores_id_origin_comment(self):
        d1 = wp.compute_resultant([policy('p', items=[
            reg('a', 'A', 1)])], HOST)['digest']['machine']
        d2 = wp.compute_resultant([policy('p', items=[
            reg('z', 'A', 1, comment='hello')])], HOST)['digest']['machine']
        assert d1 == d2
        d3 = wp.compute_resultant([policy('p', items=[
            reg('a', 'A', 2)])], HOST)['digest']['machine']
        assert d3 != d1

    def test_digest_definition(self):
        res = wp.compute_resultant([policy('p', items=[reg('a', 'A', 1)])],
                                   HOST)
        expected = wb.canonical_json([[e['key'], wb.strip_for_digest(
            e['item'])] for e in res['machine']])
        import hashlib
        assert res['digest']['machine'] == 'sha256:' + hashlib.sha256(
            expected).hexdigest()


class TestPresets:
    def test_browser_sso_defaults(self):
        item = wb.normalize_item({'id': 'sso', 'type': 'browser-sso'})
        out = wp.expand_presets([item], ['corp.example'])
        values = {(i['key'], i['name']): i['data'] for i in out}
        assert values[('SOFTWARE\\Policies\\Microsoft\\Edge',
                       'AuthServerAllowlist')] == '*.corp.example,corp.example'
        assert values[('SOFTWARE\\Policies\\Google\\Chrome',
                       'AuthServerAllowlist')] == '*.corp.example,corp.example'
        ff = 'SOFTWARE\\Policies\\Mozilla\\Firefox\\Authentication\\SPNEGO'
        assert values[(ff, '1')] == '.corp.example'
        assert values[(ff, '2')] == 'corp.example'
        assert not any('Delegat' in k[1] or 'Delegated' in k[0]
                       for k in values)
        assert [i['id'] for i in out] == ['sso.%d' % n
                                          for n in range(1, len(out) + 1)]
        assert {i['origin'] for i in out} == {'preset:browser-sso'}
        assert {wb.item_class(i) for i in out} == {'restricted'}

    def test_browser_sso_delegate_and_browsers(self):
        item = wb.normalize_item({'id': 'sso', 'type': 'browser-sso',
                                  'domains': ['*.x.example'],
                                  'delegate': True, 'browsers': ['edge']})
        out = wp.expand_presets([item])
        assert [(i['key'], i['name'], i['data']) for i in out] == [
            ('SOFTWARE\\Policies\\Microsoft\\Edge', 'AuthServerAllowlist',
             '*.x.example'),
            ('SOFTWARE\\Policies\\Microsoft\\Edge',
             'AuthNegotiateDelegateAllowlist', '*.x.example')]

    def test_ntlm_restrict(self):
        out = wp.expand_presets([wb.normalize_item({
            'id': 'n', 'type': 'ntlm-restrict', 'mode': 'deny',
            'exceptions': ['legacy.corp.example']})])
        assert [(i['name'], i['data']) for i in out] == [
            ('RestrictSendingNTLMTraffic', 2),
            ('ClientAllowedNTLMServers', ['legacy.corp.example'])]
        out = wp.expand_presets([wb.normalize_item({
            'id': 'n', 'type': 'ntlm-restrict', 'mode': 'audit'})])
        assert [(i['name'], i['data']) for i in out] == [
            ('RestrictSendingNTLMTraffic', 1)]

    def test_inactivity_lock(self):
        [item] = wp.expand_presets([wb.normalize_item({
            'id': 'l', 'type': 'inactivity-lock', 'seconds': 600})])
        assert item['key'] == ('SOFTWARE\\Microsoft\\Windows\\CurrentVersion'
                               '\\Policies\\System')
        assert (item['name'], item['data'], item['id']) == (
            'InactivityTimeoutSecs', 600, 'l.1')

    def test_presets_in_resultant(self):
        p = policy('p', items=[wb.normalize_item({
            'id': 'l', 'type': 'inactivity-lock', 'seconds': 600})])
        res = wp.compute_resultant([p], HOST)
        assert res['machine'][0]['item']['origin'] == 'preset:inactivity-lock'


PEM = None


def _ca_pem():
    from ipatests.test_ipaserver.test_winbundle import _ca_pem as make
    return make()


class TestBaseline:
    def test_items(self):
        cfg = dict(CFG, fngwinkdcproxyurl='https://ipa.corp.example/KdcProxy',
                   fngwinntpservers=['ntp2.x', 'ntp1.x'])
        items = wp.baseline_items(cfg, 'CORP.EXAMPLE', [_ca_pem()])
        by_id = {i['id']: i for i in items}
        assert by_id['baseline.enctypes']['data'] == 0x18
        assert by_id['baseline.enctypes']['key'] == (
            'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'
            '\\Kerberos\\Parameters')
        assert by_id['baseline.logondomain']['data'] == 'CORP.EXAMPLE'
        assert by_id['baseline.kdcproxy']['name'] == 'CORP.EXAMPLE'
        assert by_id['baseline.kdcproxy']['data'] == \
            '<https ipa.corp.example:443:KdcProxy />'
        assert by_id['baseline.ntp-server']['data'] == 'ntp1.x,0x8 ntp2.x,0x8'
        assert by_id['baseline.ntp-type']['data'] == 'NTP'
        assert by_id['baseline.ntp-client']['data'] == 1
        assert by_id['baseline.ca1']['store'] == 'Root'
        assert {i['origin'] for i in items} == {'baseline'}

    @pytest.mark.parametrize('enctypes,value', [
        (['aes256-cts-hmac-sha1-96'], 0x10),
        (['aes128-cts-hmac-sha1-96'], 0x08)])
    def test_enctype_values(self, enctypes, value):
        items = wp.baseline_items(dict(CFG, fngwinenctypes=enctypes), 'R')
        assert items[0]['data'] == value

    def test_minimal(self):
        items = wp.baseline_items(dict(CFG, fngwindefaultlogondomain=None),
                                  'R')
        assert [i['id'] for i in items] == ['baseline.enctypes']

    def test_kdc_proxy_value(self):
        assert wp.kdc_proxy_value('https://kp.x:8443/kdc') == \
            '<https kp.x:8443:kdc />'
        with pytest.raises(ValueError):
            wp.kdc_proxy_value('http://kp.x/KdcProxy')

    def test_baseline_wins(self):
        base = wp.baseline_items(CFG, 'R')
        conflicting = reg(
            'i1', 'SupportedEncryptionTypes', 4,
            key='SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\'
                'System\\Kerberos\\Parameters')
        res = wp.compute_resultant([policy('p', 0, [conflicting])], HOST,
                                   baseline=base)
        winner = [e for e in res['machine']
                  if e['item']['name'] == 'SupportedEncryptionTypes']
        assert winner[0]['policy'] == '__baseline__'
        assert winner[0]['item']['data'] == 0x18
        assert res['overridden'][0]['winner'] == '__baseline__'
        assert 'baseline owns' in res['warnings'][0]

    def test_audit_baseline_item_only_with_audit_items(self):
        audit = wb.normalize_item({
            'id': 'a', 'type': 'audit',
            'subcategory': '{0CCE9215-69AE-11D9-BED3-505054503030}',
            'setting': 'success'})
        res = wp.compute_resultant([policy('p', items=[reg('x', 'X', 1)])],
                                   HOST)
        assert not any(e['item']['type'] == 'secedit' for e in res['machine'])
        res = wp.compute_resultant([policy('p', items=[audit])], HOST)
        sec = [e for e in res['machine'] if e['item']['type'] == 'secedit']
        assert sec[0]['item']['value'] == '4,1'
        assert sec[0]['policy'] == '__baseline__'

    def test_domain_firewall_warning(self):
        fw = wb.normalize_item({'id': 'f', 'type': 'firewall', 'name': 'x',
                                'direction': 'in', 'action': 'allow',
                                'protocol': 'any'})
        res = wp.compute_resultant([policy('p', items=[fw])], HOST)
        assert 'domain profile' in res['warnings'][0]


class TestPolicySection:
    def test_user_sets_deduplicated(self):
        user_item = reg('u', 'W', 'x', scope='user', vtype='REG_SZ')
        p = policy('p', items=[user_item], memberuser=[G])
        users = {
            'jdoe': USER,
            'asmith': {'dn': DN(('uid', 'asmith'), api.env.container_user,
                                BASEDN), 'memberof': [G]},
            'other': {'dn': DN(('uid', 'other'), api.env.container_user,
                               BASEDN), 'memberof': []},
        }
        section, _warnings = wp.policy_section([p], HOST, users)
        assert len(section['user_sets']) == 2
        assert section['user_map']['jdoe'] == section['user_map']['asmith']
        assert section['user_map']['other'] != section['user_map']['jdoe']
        assert section['user_sets'][section['user_map']['other']] == []
        again, _w = wp.policy_section([p], HOST, dict(reversed(list(
            users.items()))))
        assert again['digest'] == section['digest']

    def test_digest_changes_with_content(self):
        s1, _w = wp.policy_section([policy('p', items=[reg('a', 'A', 1)])],
                                   HOST, {})
        s2, _w = wp.policy_section([policy('p', items=[reg('a', 'A', 2)])],
                                   HOST, {})
        assert s1['digest'] != s2['digest']


class TestStoredPolicies:
    def test_policy_from_entry(self):
        good = wb.canonical_json(reg('a', 'A', 1)).decode()
        entry = FakeEntry(DN(('ipauniqueid', 'x'), BASEDN), {
            'cn': 'p', 'ipauniqueid': 'x', 'ipaenabledflag': True,
            'fngwinpolicypriority': 10, 'fngwinpolicyrevision': '3',
            'hostcategory': 'all',
            'fngwinpolicyitem': [good, '{"type": "script"}', 'not json']})
        warnings = []
        p = wp.policy_from_entry(entry, warnings)
        assert (p['priority'], p['revision'], p['enabled']) == (10, 3, True)
        assert len(p['items']) == 1
        assert len(warnings) == 2

    def test_check_items_class(self):
        unrestricted = reg('a', 'A', 1, key='Software\\Contoso')
        wp.check_items_class([unrestricted], True, [])
        with pytest.raises(errors.ValidationError, match='unrestricted'):
            wp.check_items_class([unrestricted], False, [])
        wp.check_items_class([reg('b', 'B', 1)], False, [])
        drive = wb.normalize_item({'id': 'd', 'type': 'drive-map',
                                   'letter': 'H:',
                                   'unc': '\\\\fs.corp.example\\h'})
        wp.check_items_class([drive], False, ['corp.example'])
        with pytest.raises(errors.ValidationError):
            wp.check_items_class([drive], False, ['other.example'])

    def test_unrestricted_items_dropped_from_restricted_policy(self):
        """Regression: a restricted policy administrator can write
        fngWinPolicyItem with plain LDAP; unrestricted items stored that way
        must never reach the resultant (and so never the agent)."""
        injected = [
            reg('svcpath', 'ImagePath', 'C:\\evil.exe', vtype='REG_SZ',
                key='SYSTEM\\CurrentControlSet\\Services\\Spooler'),
            wb.normalize_item({'id': 'svc', 'type': 'service',
                               'name': 'WinDefend', 'start': 'disabled'}),
            wb.normalize_item({'id': 'priv', 'type': 'secedit',
                               'section': 'Privilege Rights',
                               'name': 'SeDebugPrivilege',
                               'value': '*S-1-5-32-545'}),
            wb.normalize_item({'id': 'drv', 'type': 'drive-map',
                               'scope': 'user', 'letter': 'X:',
                               'unc': '\\\\evil.example\\share'}),
        ]
        ok = [reg('ok', 'A', 1),
              wb.normalize_item({'id': 'ntlm', 'type': 'ntlm-restrict',
                                 'mode': 'audit'})]
        p = policy('p', items=injected + ok, usercategory='all')
        res = wp.compute_resultant([p], HOST, USER,
                                   realm_domains=['corp.example'])
        ids = {e['item']['id'] for e in res['machine'] + res['user']}
        assert {'svcpath', 'svc', 'priv', 'drv'}.isdisjoint(ids)
        assert 'ok' in ids and 'ntlm.1' in ids
        assert sum('unrestricted item' in w for w in res['warnings']) == 4
        flagged = policy('p', items=injected + ok, usercategory='all',
                         unrestricted=True)
        res = wp.compute_resultant([flagged], HOST, USER,
                                   realm_domains=['corp.example'])
        ids = {e['item']['id'] for e in res['machine'] + res['user']}
        assert {'svcpath', 'svc', 'priv', 'drv', 'ok'} <= ids

    def test_policy_section_drops_unrestricted(self):
        item = wb.normalize_item({'id': 'svc', 'type': 'service',
                                  'name': 'WinDefend', 'start': 'disabled'})
        section, warnings = wp.policy_section(
            [policy('p', items=[item])], HOST, {}, (), ['corp.example'])
        assert all(e['item']['id'] != 'svc' for e in section['machine'])
        assert any('unrestricted item svc' in w for w in warnings)

    def test_new_item_id(self):
        existing = set()
        for _i in range(50):
            new = wp.new_item_id(existing)
            assert new not in existing and new.startswith('i')
            assert len(new) == 9
            existing.add(new)
        json.dumps(sorted(existing))
