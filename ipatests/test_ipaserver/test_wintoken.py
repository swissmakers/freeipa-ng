#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Unit tests for Windows enrollment token redemption (design 7.3.3, 7.3.4):
token verification against the LDAP token entry, the FQDN rule, strict
single use through compare-and-swap, and refunds.  The directory is the
in-memory FakeLDAP; no server is needed.
"""

import datetime

import pytest

from ipalib import api
from ipapython.dn import DN

from ipatests.test_ipaserver.test_winbase import FakeLDAP, ensure_test_env

ensure_test_env()

from ipaserver.plugins import winbase  # noqa: E402
from ipaserver.plugins import wincrypto as wc  # noqa: E402
from ipaserver.plugins import winenrolltoken as wet  # noqa: E402
from ipaserver.plugins import winjoin  # noqa: E402
from ipaserver.plugins.winconfig import key_dn  # noqa: E402

pytestmark = pytest.mark.tier0

B = api.env.basedn
DOMAIN = 'corp.example'
NOW = datetime.datetime(2026, 10, 23, 10, 0, 0)
JTI = '2f1c6c1e-6c55-4d6a-9d73-0b3c9c3f6a10'
HG = DN(('cn', 'windows-workstations'), api.env.container_hostgroup, B)


@pytest.fixture(scope='module')
def key():
    return wc.generate_key(wc.KEY_PURPOSE_ENROLL)


def directory(key, subject='*', domains=(DOMAIN,), uses=1, expiry=None,
              hostgroups=(HG,), userclass=('windows-std',), server=None):
    conn = FakeLDAP()
    conn.add(key_dn(wc.key_id(key)), cn=wc.key_id(key),
             objectclass=['fngwinkey'], fngwinkeypurpose='enroll-signing',
             fngwinkeypublic=wc.public_jwk_json(key))
    conn.add(DN(api.env.container_realm_domains, B),
             associateddomain=[DOMAIN])
    for hg in hostgroups:
        conn.add(hg, cn=hg[0].value)
    expiry = expiry or NOW + datetime.timedelta(hours=24)
    claims = {
        'iss': 'https://%s/ipa' % api.env.host, 'srv': server or api.env.host,
        'aud': 'fng-winjoin', 'jti': JTI, 'iat': wc.to_epoch(NOW),
        'nbf': wc.to_epoch(NOW), 'exp': wc.to_epoch(expiry),
        'realm': api.env.realm, 'sub': subject,
        'dom': list(domains) if subject == '*' else [], 'max': uses,
        'ucl': sorted(userclass), 'hg': sorted(h[0].value for h in hostgroups),
        'ca': 'sha256:' + '0' * 64,
    }
    token = wc.sign_token(key, claims)
    attrs = dict(cn=JTI, objectclass=['fngwinenrolltoken'],
                 fngwinenrolltokensubject=subject,
                 fngwinenrolltokenexpiry=expiry,
                 fngwinenrolltokenmaxuses=uses,
                 fngwinenrolltokenusesleft=uses,
                 fngwinenrolltokenserver=server or api.env.host,
                 fngwinenrolltokendigest=wc.token_digest(token))
    if subject == '*':
        attrs['associateddomain'] = list(domains)
    if hostgroups:
        attrs['fngwinenrolltokenhostgroup'] = list(hostgroups)
    if userclass:
        attrs['userclass'] = list(userclass)
    conn.add(DN(('cn', JTI), winjoin.tokens_base()), **attrs)
    return conn, token


def params(fqdn='ws042.corp.example', **kw):
    p = {'fqdn': fqdn}
    p.update(kw)
    return p


def error_of(callable_, *args):
    with pytest.raises(winjoin.WinJoinError) as e:
        callable_(*args)
    return e.value


class TestFqdnRule:
    @pytest.mark.parametrize('fqdn,subject,domains,ok', [
        ('ws1.corp.example', '*', ['corp.example'], True),
        ('WS1.Corp.Example', '*', ['corp.example'], True),
        ('a.ws1.corp.example', '*', ['corp.example'], False),
        ('corp.example', '*', ['corp.example'], False),
        ('ws1.evilcorp.example', '*', ['corp.example'], False),
        ('ws1.other.example', '*', ['corp.example', 'other.example'], True),
        ('ws1.corp.example', 'ws1.corp.example', [], True),
        ('ws2.corp.example', 'ws1.corp.example', [], False),
    ])
    def test_rule(self, fqdn, subject, domains, ok):
        assert wet.fqdn_allowed(fqdn, subject, domains) is ok


class TestPrepare:
    def test_valid(self, key):
        conn, token = directory(key)
        claims, entry = winjoin.prepare_token(conn, token, params(), NOW)
        assert claims['jti'] == JTI
        assert entry.dn == DN(('cn', JTI), winjoin.tokens_base())

    def test_exact_subject(self, key):
        conn, token = directory(key, subject='ws042.corp.example',
                                domains=())
        winjoin.prepare_token(conn, token, params(), NOW)
        e = error_of(winjoin.prepare_token, conn, token,
                     params('ws043.corp.example'), NOW)
        assert e.name == 'NotAllowedByToken'

    @pytest.mark.parametrize('mangle', [
        lambda t: t[:-4] + 'AAAA', lambda t: 'x' + t, lambda t: 'a.b.c',
        lambda t: '',
    ])
    def test_invalid_tokens(self, key, mangle):
        conn, token = directory(key)
        e = error_of(winjoin.prepare_token, conn, mangle(token), params(),
                     NOW)
        assert e.name == 'InvalidCredentials'

    def test_unknown_kid(self, key):
        conn, token = directory(key)
        conn.delete_entry(key_dn(wc.key_id(key)))
        e = error_of(winjoin.prepare_token, conn, token, params(), NOW)
        assert e.name == 'InvalidCredentials'

    def test_forged_with_other_key(self, key):
        conn, _token = directory(key)
        other = wc.generate_key(wc.KEY_PURPOSE_ENROLL)
        _c2, forged = directory(other)
        e = error_of(winjoin.prepare_token, conn, forged, params(), NOW)
        assert e.name == 'InvalidCredentials'

    def test_expired(self, key):
        conn, token = directory(key)
        later = NOW + datetime.timedelta(days=2)
        e = error_of(winjoin.prepare_token, conn, token, params(), later)
        assert e.name == 'TokenExpired'

    def test_wrong_server(self, key):
        conn, token = directory(key, server='ipa2.corp.example')
        e = error_of(winjoin.prepare_token, conn, token, params(), NOW)
        assert (e.name, e.data) == ('TokenWrongServer',
                                    {'server': 'ipa2.corp.example'})

    def test_revoked(self, key):
        conn, token = directory(key)
        conn.delete_entry(DN(('cn', JTI), winjoin.tokens_base()))
        e = error_of(winjoin.prepare_token, conn, token, params(), NOW)
        assert e.name == 'InvalidCredentials'

    def test_digest_mismatch(self, key):
        conn, token = directory(key)
        dn = DN(('cn', JTI), winjoin.tokens_base())
        conn.entries[conn._key(dn)]['fngwinenrolltokendigest'] = [
            'sha256:' + 'f' * 64]
        e = error_of(winjoin.prepare_token, conn, token, params(), NOW)
        assert e.name == 'InvalidCredentials'

    @pytest.mark.parametrize('attr,value', [
        ('fngwinenrolltokenmaxuses', 5),
        ('fngwinenrolltokensubject', 'ws042.corp.example'),
        ('associateddomain', ['other.example']),
        ('userclass', ['other']),
        ('fngwinenrolltokenhostgroup', []),
        ('fngwinenrolltokenexpiry', NOW + datetime.timedelta(hours=48)),
    ])
    def test_ldap_wins_on_claim_difference(self, key, attr, value):
        conn, token = directory(key)
        dn = DN(('cn', JTI), winjoin.tokens_base())
        entry = conn.entries[conn._key(dn)]
        if value == []:
            entry.pop(attr)
        else:
            entry[attr] = value
        e = error_of(winjoin.prepare_token, conn, token, params(), NOW)
        assert e.name == 'InvalidCredentials'

    def test_consumed(self, key):
        conn, token = directory(key)
        dn = DN(('cn', JTI), winjoin.tokens_base())
        conn.entries[conn._key(dn)]['fngwinenrolltokenusesleft'] = [0]
        e = error_of(winjoin.prepare_token, conn, token, params(), NOW)
        assert e.name == 'TokenConsumed'

    def test_host_exists(self, key):
        conn, token = directory(key)
        conn.add(winbase.host_dn('ws042.corp.example'), fqdn='ws042')
        e = error_of(winjoin.prepare_token, conn, token, params(), NOW)
        assert e.name == 'HostExists'

    def test_hostgroup_removed(self, key):
        conn, token = directory(key)
        conn.delete_entry(HG)
        e = error_of(winjoin.prepare_token, conn, token, params(), NOW)
        assert e.name == 'NotAllowedByToken'

    def test_domain_no_longer_realm_domain(self, key):
        conn, token = directory(key)
        conn.entries[conn._key(DN(api.env.container_realm_domains, B))][
            'associateddomain'] = ['other.example']
        e = error_of(winjoin.prepare_token, conn, token, params(), NOW)
        assert e.name == 'NotAllowedByToken'

    def test_netbios(self, key):
        conn, token = directory(key)
        e = error_of(winjoin.prepare_token, conn, token,
                     params('a-very-long-hostname.corp.example'), NOW)
        assert e.name == 'ValidationError'
        # a token never lets the requester pick another NetBIOS name: that
        # would claim the short-name SPNs (cifs/ws1, host/ws1, ...) of an
        # unrelated machine
        e = error_of(winjoin.prepare_token, conn, token, params(
            'a-very-long-hostname.corp.example', netbios_name='WS1'), NOW)
        assert e.name == 'ValidationError'
        winjoin.prepare_token(conn, token, params(netbios_name='ws042'),
                              NOW)

    def test_netbios_must_be_first_label(self, key):
        """Regression: the token holder must not choose the NetBIOS name,
        otherwise a token for ws042 claims cifs/filesrv, host/filesrv, ..."""
        conn, token = directory(key)
        e = error_of(winjoin.prepare_token, conn, token,
                     params(netbios_name='FILESRV'), NOW)
        assert e.name == 'NotAllowedByToken'
        e = error_of(winjoin.prepare_token, conn, token,
                     params(netbios_name=['WS042']), NOW)
        assert e.name == 'NotAllowedByToken'
        stored = conn.get_entry(DN(('cn', JTI), winjoin.tokens_base()))
        assert stored['fngwinenrolltokenusesleft'] == [1]

    @pytest.mark.parametrize('fqdn', ['ipa-ca.corp.example',
                                      'IPA-CA.corp.example'])
    def test_reserved_ipa_ca(self, key, fqdn):
        """Regression: a wildcard token must not enroll ipa-ca.<domain>
        (host/HTTP principals and a certificate for the CA service name)."""
        conn, token = directory(key)
        e = error_of(winjoin.prepare_token, conn, token, params(fqdn.lower()),
                     NOW)
        assert e.name == 'NotAllowedByToken'

    @pytest.mark.parametrize('fqdn', ['-ws.corp.example', 'w_s.corp.example',
                                      '.corp.example'])
    def test_invalid_hostname_before_consumption(self, key, fqdn):
        conn, token = directory(key)
        e = error_of(winjoin.prepare_token, conn, token, params(fqdn), NOW)
        assert e.name == 'ValidationError'

    @pytest.mark.parametrize('opt', ['os_build', 'agent_version'])
    def test_ia5_inventory_before_consumption(self, key, opt):
        """Regression: a value the directory would reject (IA5String) must
        fail before the token is consumed and the keys are set."""
        conn, token = directory(key)
        e = error_of(winjoin.prepare_token, conn, token,
                     params(**{opt: '10.0.26100.\u00e9'}), NOW)
        assert (e.name, e.data['name']) == ('ValidationError', opt)


class TestConsume:
    def test_single_use(self, key):
        conn, token = directory(key)
        _claims, entry = winjoin.prepare_token(conn, token, params(), NOW)
        uses, record = winjoin.consume_token(conn, entry,
                                             'ws042.corp.example', NOW)
        assert uses == 1
        assert record == 'ws042.corp.example 20261023100000Z %s' % \
            api.env.host
        stored = conn.get_entry(entry.dn)
        assert stored['fngwinenrolltokenusesleft'] == [0]
        assert stored['fngwinenrolltokenredeemed'] == [record]
        e = error_of(winjoin.prepare_token, conn, token, params(), NOW)
        assert e.name == 'TokenConsumed'

    def test_concurrent_redemption(self, key):
        """Two redemptions read uses_left=1; only one CAS succeeds."""
        conn, token = directory(key)
        _c, first = winjoin.prepare_token(conn, token, params(), NOW)
        _c, second = winjoin.prepare_token(
            conn, token, params('ws043.corp.example'), NOW)
        winjoin.consume_token(conn, first, 'ws042.corp.example', NOW)
        e = error_of(winjoin.consume_token, conn, second,
                     'ws043.corp.example', NOW)
        assert e.name == 'TokenConsumed'

    def test_concurrent_multi_use(self, key):
        conn, token = directory(key, uses=3)
        _c, a = winjoin.prepare_token(conn, token, params(), NOW)
        _c, b = winjoin.prepare_token(conn, token,
                                      params('ws043.corp.example'), NOW)
        winjoin.consume_token(conn, a, 'ws042.corp.example', NOW)
        uses, _record = winjoin.consume_token(conn, b, 'ws043.corp.example',
                                              NOW)
        assert uses == 2
        assert conn.get_entry(a.dn)['fngwinenrolltokenusesleft'] == [1]

    def test_refund(self, key):
        conn, token = directory(key)
        _c, entry = winjoin.prepare_token(conn, token, params(), NOW)
        uses, record = winjoin.consume_token(conn, entry,
                                             'ws042.corp.example', NOW)
        winjoin._refund(conn, entry.dn, uses, record)
        stored = conn.get_entry(entry.dn)
        assert stored['fngwinenrolltokenusesleft'] == [1]
        assert 'fngwinenrolltokenredeemed' not in stored
        winjoin.prepare_token(conn, token, params(), NOW)

    def test_refund_is_best_effort(self, key):
        conn, _token = directory(key)
        dn = DN(('cn', JTI), winjoin.tokens_base())
        winjoin._refund(conn, dn, 5, 'nonexistent')
        assert conn.get_entry(dn)['fngwinenrolltokenusesleft'] == [1]


class TestClaimsMatchEntry:
    def test_entry_claims(self, key):
        conn, token = directory(key)
        entry = conn.get_entry(DN(('cn', JTI), winjoin.tokens_base()))
        claims = wc.verify_token(token, key, api.env.realm, NOW)
        assert wet.claims_match_entry(claims, entry)
        assert wet.entry_claims(entry)['hg'] == ['windows-workstations']
