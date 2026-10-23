#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
The normative Windows HBAC vectors (doc/ng/windows-design.md, Appendix A)
evaluated three ways, which must agree with each other and with the KDC
evaluator in daemons/ipa-kdb/ipa_kdb_winhbac.c:

* winbase.hbac_eval (the Python mirror of the KDC evaluator),
* pyhbac / libipa_hbac (the SSSD engine used as the provisioning guard),
* the account provisioning algorithm of design section 12.1.

No server is needed.
"""

import pytest

from ipalib import api
from ipapython.dn import DN

from ipatests.test_ipaserver.test_winbase import FakeLDAP, ensure_test_env

ensure_test_env()

from ipaserver.plugins import winbase  # noqa: E402
from ipaserver.plugins import wincheckin  # noqa: E402

pytestmark = pytest.mark.tier0

B = api.env.basedn
U = DN(('uid', 'jdoe'), api.env.container_user, B)
U_UPPER = DN(str(U).upper())
STAFF = DN(('cn', 'staff'), api.env.container_group, B)
ENG = DN(('cn', 'eng'), api.env.container_group, B)
OTHER = DN(('cn', 'other'), api.env.container_group, B)
H = DN(('fqdn', 'ws1.%s' % api.env.domain), api.env.container_host, B)
WKS = DN(('cn', 'wks'), api.env.container_hostgroup, B)
SERVERS = DN(('cn', 'servers'), api.env.container_hostgroup, B)
SG = DN(('cn', 'windows'), api.env.container_hbacservicegroup, B)
SRC = DN(('fqdn', 'x.%s' % api.env.domain), api.env.container_host, B)


def S(name):
    return DN(('cn', 'windows-%s' % name), api.env.container_hbacservice, B)


USER_MEMBEROF = [STAFF, ENG]
HOST_MEMBEROF = [WKS]
SERVICE_MEMBEROF = [SG]


def rule(cn, users=None, hosts=None, svcs=None, enabled=True,
         rtype='allow', sourcehost=None):
    return {
        'cn': cn, 'enabled': enabled, 'type': rtype,
        'usercategory': 'all' if users == 'all' else None,
        'hostcategory': 'all' if hosts == 'all' else None,
        'servicecategory': 'all' if svcs == 'all' else None,
        'memberuser': [] if users in (None, 'all') else list(users),
        'memberhost': [] if hosts in (None, 'all') else list(hosts),
        'memberservice': [] if svcs in (None, 'all') else list(svcs),
        'sourcehost': list(sourcehost or []),
    }


A3_RULE = rule('a3', [U], [H], [S('rdp')])
A5_RULE = rule('a5', [STAFF], [WKS], [SG])

#: (id, rules, client, service, expected); client is 'U' or 'foreign';
#: service is an HBAC service name or None for an unmapped Kerberos service
VECTORS = [
    ('A1', [], 'U', 'logon', False),
    ('A2', [rule('a2', 'all', 'all', 'all')], 'U', 'logon', True),
    ('A3', [A3_RULE], 'U', 'rdp', True),
    ('A4', [A3_RULE], 'U', 'logon', False),
    ('A5', [A5_RULE], 'U', 'smb', True),
    ('A6', [dict(A5_RULE, enabled=False)], 'U', 'smb', False),
    ('A7', [rule('a7', [OTHER], 'all', 'all')], 'U', 'logon', False),
    ('A8', [rule('a8', 'all', [SERVERS], 'all')], 'U', 'logon', False),
    ('A9', [rule('a9', [U], 'all', [S('logon')])], 'U', None, False),
    ('A10', [rule('a10', [U], 'all', 'all')], 'U', None, True),
    ('A11', [rule('a11', 'all', 'all', 'all')], 'foreign', 'smb', True),
    ('A12', [rule('a12', [U], 'all', 'all')], 'foreign', 'smb', False),
    ('A14', [rule('a14', [U_UPPER], [H], 'all')], 'U', 'logon', True),
    ('A15', [rule('a15', [U], [H], 'all', rtype='deny')], 'U', 'logon',
     False),
    ('A16', [rule('a16', [U], [H], [S('logon')], sourcehost=[SRC])], 'U',
     'logon', True),
]

#: A13 (non-user client bypass) and A17 (unknown client) are decided by
#: the KDC's client classification before the evaluator runs.
KDC_ONLY = ('A13', 'A17')


def _ids(vectors):
    return [v[0] for v in vectors]


@pytest.mark.parametrize('vid,rules,client,service,expected', VECTORS,
                         ids=_ids(VECTORS))
def test_python_evaluator(vid, rules, client, service, expected):
    foreign = client == 'foreign'
    allowed, matched = winbase.hbac_eval(
        rules, foreign, None if foreign else U,
        [] if foreign else USER_MEMBEROF, H, HOST_MEMBEROF,
        S(service) if service else None,
        SERVICE_MEMBEROF if service else [])
    assert allowed is expected
    assert (matched is not None) is expected


@pytest.mark.parametrize('vid,rules,client,service,expected', VECTORS,
                         ids=_ids(VECTORS))
def test_pyhbac(vid, rules, client, service, expected):
    pytest.importorskip('pyhbac')
    # the server loads only enabled allow rules (wincheckin.load_hbac_rules)
    loaded = [r for r in rules if r['enabled'] and r['type'] == 'allow']
    uid = 'bob@ad.example' if client == 'foreign' else 'jdoe'
    memberof = [] if client == 'foreign' else USER_MEMBEROF
    svc = 'windows-%s' % service if service else 'MSSQLSvc'
    allowed = wincheckin.pyhbac_allowed(
        loaded, uid, memberof, H[0].value, HOST_MEMBEROF, svc,
        SERVICE_MEMBEROF if service else [])
    assert allowed is expected


def test_kdc_only_vectors_documented():
    assert set(KDC_ONLY) | set(_ids(VECTORS)) == {
        'A%d' % n for n in range(1, 18)}


# ---------------------------------------------------------------------------
# provisioning (design 12.1): A2 and A11 provision nobody, A3 and A5 jdoe
# ---------------------------------------------------------------------------

def directory(rules):
    conn = FakeLDAP()
    conn.add(H, fqdn=H[0].value, objectclass=['ipahost', 'fngwindowshost'],
             memberof=HOST_MEMBEROF)
    for name in winbase.HBAC_SERVICES:
        conn.add(DN(('cn', name), api.env.container_hbacservice, B), cn=name,
                 memberof=SERVICE_MEMBEROF)
    conn.add(U, uid='jdoe', cn='John Doe', ipauniqueid='u-jdoe',
             objectclass=['posixaccount'], memberof=USER_MEMBEROF,
             krbprincipalname=['jdoe@%s' % api.env.realm],
             ipanthomedirectory='\\\\fs\\home\\jdoe')
    conn.add(DN(('uid', 'asmith'), api.env.container_user, B), uid='asmith',
             cn='A Smith', ipauniqueid='u-asmith',
             objectclass=['posixaccount'], memberof=[OTHER])
    for n, r in enumerate(rules):
        attrs = {'cn': r['cn'], 'objectclass': ['ipahbacrule'],
                 'ipaenabledflag': r['enabled'],
                 'accessruletype': r['type']}
        for cat in ('usercategory', 'hostcategory', 'servicecategory'):
            if r[cat]:
                attrs[cat] = r[cat]
        for attr in ('memberuser', 'memberhost', 'memberservice'):
            if r[attr]:
                attrs[attr] = r[attr]
        conn.add(DN(('ipauniqueid', 'r%d' % n), api.env.container_hbac, B),
                 **attrs)
    return conn


CFG = {'fngwinlapsaccountname': None, 'fngwinmaxlocalaccounts': 500,
       'fngwinaccountgracedays': 30}


@pytest.mark.parametrize('vid,rules,expected', [
    ('A2', [rule('a2', 'all', 'all', 'all')], []),
    ('A11', [rule('a11', 'all', 'all', 'all')], []),
    ('A3', [A3_RULE], ['jdoe']),
    ('A5', [A5_RULE], ['jdoe']),
    ('A6', [dict(A5_RULE, enabled=False)], []),
    ('A15', [rule('a15', [U], [H], 'all', rtype='deny')], []),
    ('smb-only', [rule('smb', [U], [H], [S('smb')])], []),
    ('other-host', [rule('oh', [U], [SERVERS], 'all')], []),
])
def test_provisioning(vid, rules, expected):
    conn = directory(rules)
    host = conn.get_entry(H, ['fqdn', 'memberof'])
    section, contexts = wincheckin.compute_accounts(conn, host, CFG)
    assert [u['uid'] for u in section['users']] == expected
    assert sorted(contexts) == expected
    if expected:
        user = section['users'][0]
        assert user['local_name'] == 'jdoe'
        assert user['principal'] == 'jdoe@%s' % api.env.realm
        assert user['home_dir'] == '\\\\fs\\home\\jdoe'
        assert user['disabled'] is False


def test_provisioning_truncation_and_disabled():
    rules = [rule('all-users', [STAFF, OTHER], 'all', [S('logon')])]
    conn = directory(rules)
    conn.entries[conn._key(U)]['nsaccountlock'] = [True]
    host = conn.get_entry(H, ['fqdn', 'memberof'])
    section, _contexts = wincheckin.compute_accounts(conn, host, CFG)
    assert [(u['uid'], u['disabled']) for u in section['users']] == [
        ('asmith', False), ('jdoe', True)]
    section, contexts = wincheckin.compute_accounts(
        conn, host, dict(CFG, fngwinmaxlocalaccounts=1))
    assert section['truncated'] is True
    assert [u['uid'] for u in section['users']] == ['asmith']
    assert list(contexts) == ['asmith']


def test_local_groups():
    rules = [rule('logon', [STAFF, OTHER], 'all', [S('logon')])]
    conn = directory(rules)
    maps = DN(winbase.CONTAINER_WINLOCALGROUPMAP, B)
    conn.add(DN(('ipauniqueid', 'm1'), maps), cn='admins',
             objectclass=['fngwinlocalgroupmap'], ipaenabledflag=True,
             fngwinlocalgroupsid='S-1-5-32-544', memberuser=[STAFF],
             hostcategory='all')
    conn.add(DN(('ipauniqueid', 'm2'), maps), cn='admins2',
             objectclass=['fngwinlocalgroupmap'], ipaenabledflag=True,
             fngwinlocalgroupsid='S-1-5-32-544', memberuser=[OTHER],
             memberhost=[WKS], fngwinlocalgroupauthoritative=True)
    conn.add(DN(('ipauniqueid', 'm3'), maps), cn='app',
             objectclass=['fngwinlocalgroupmap'], ipaenabledflag=True,
             fngwinlocalgroupname='App Users', usercategory='all',
             memberhost=[H])
    conn.add(DN(('ipauniqueid', 'm4'), maps), cn='off',
             objectclass=['fngwinlocalgroupmap'], ipaenabledflag=False,
             fngwinlocalgroupsid='S-1-5-32-555', usercategory='all',
             hostcategory='all')
    conn.add(DN(('ipauniqueid', 'm5'), maps), cn='elsewhere',
             objectclass=['fngwinlocalgroupmap'], ipaenabledflag=True,
             fngwinlocalgroupsid='S-1-5-32-555', usercategory='all',
             memberhost=[SERVERS])
    host = conn.get_entry(H, ['fqdn', 'memberof'])
    accounts, contexts = wincheckin.compute_accounts(conn, host, CFG)
    groups = wincheckin.compute_local_groups(conn, host, accounts['users'],
                                             contexts)
    assert groups == {'groups': [
        {'map': 'app', 'sid': None, 'name': 'App Users',
         'authoritative': False, 'members': ['asmith', 'jdoe']},
        {'map': 'admins,admins2', 'sid': 'S-1-5-32-544', 'name': None,
         'authoritative': True, 'members': ['asmith', 'jdoe']},
    ]}
