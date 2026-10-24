#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Unit tests of the server plugin with the native CA (integration plan
D-INT-9, critic P1-8, CAD 20.4):

* ``server-del`` refuses to delete the CRL generation master
  (``ipaConfigString: crlGenerationMaster`` on ``cn=CA``) unless
  ``--ignore-last-of-role`` is given;
* ``server-state --state=hidden`` refuses to hide it;
* the security domain entries of a removed server are deleted for the KRA
  and the CA independently, and a missing entry is not an error;
* the Custodia key cleanup covers the ``cn=ipa-ca`` container.

No server is needed: the API, the LDAP connection and the CA client are
doubles, and ``ipaserver.masters.find_crl_generation_masters`` (provided by
the installer package) is replaced by a fake with the same signature.
"""

import fnmatch
import inspect
import types

import pytest

from ipalib import api, errors
from ipapython.dn import DN

from ipaserver import masters
from ipaserver.ca import client as ca_client
from ipaserver.ca import errors as ca_errors
from ipaserver.plugins import dogtag
from ipaserver.plugins import server as server_plugin

pytestmark = pytest.mark.tier0

REALM = 'IPA.TEST'
BASEDN = DN(('dc', 'ipa'), ('dc', 'test'))
IPA1 = 'ipa1.ipa.test'
IPA2 = 'ipa2.ipa.test'
IPA3 = 'ipa3.ipa.test'


def _env(**overrides):
    values = dict(
        realm=REALM, basedn=BASEDN, host=IPA1,
        container_custodia=api.env.container_custodia,
        container_masters=api.env.container_masters,
    )
    values.update(overrides)
    return types.SimpleNamespace(**values)


class FakeCommands:
    """``api.Command`` double; records calls."""

    def __init__(self, config, ca=True, dns=False, kra_servers=()):
        self.config = config
        self.ca = ca
        self.dns = dns
        self.kra_servers = list(kra_servers)
        self.calls = []

    def config_show(self):
        return {'result': dict(self.config)}

    def dns_is_enabled(self, **options):
        return {'result': self.dns}

    def ca_is_enabled(self):
        return {'result': self.ca}

    def server_role_find(self, **kw):
        return {'result': [{'server_server': s} for s in self.kra_servers]}

    def config_mod(self, **kw):
        self.calls.append(('config_mod', kw))
        return {'result': {}}


def _api(commands, backends=None):
    return types.SimpleNamespace(
        env=_env(), Command=commands,
        Backend=types.SimpleNamespace(ldap2=object(), **(backends or {})))


class _ListWithAttrs(list):
    pass


@pytest.fixture
def crl_flag(monkeypatch):
    """Replace the masters helper; the test appends flagged servers."""
    flagged = _ListWithAttrs()
    flagged.seen = {}

    def find_crl_generation_masters(conn=None, api=api):
        flagged.seen['conn'] = conn
        flagged.seen['api'] = api
        return sorted(flagged)

    monkeypatch.setattr(masters, 'find_crl_generation_masters',
                        find_crl_generation_masters, raising=False)
    return flagged


def _command(cls, fake_api):
    cmd = cls(fake_api)
    cmd.messages = []
    cmd.add_message = cmd.messages.append
    return cmd


def _warnings(cmd):
    return [str(m.strerror) for m in cmd.messages]


THREE_CA_CONFIG = {
    'ipa_master_server': [IPA1, IPA2, IPA3],
    'ca_server_server': [IPA1, IPA2, IPA3],
    'ca_renewal_master_server': IPA1,
}


class TestServerDelCRLGenerationMaster:
    def test_flagged_server_is_refused(self, crl_flag):
        crl_flag.append(IPA2)
        fake = _api(FakeCommands(THREE_CA_CONFIG))
        cmd = _command(server_plugin.server_del, fake)
        with pytest.raises(errors.ServerRemovalError) as e:
            cmd._ensure_last_of_role(IPA2)
        assert 'CRL generation master' in str(e.value)
        # the native CA keeps a single generator and 'ipa-crlgen-manage
        # enable' refuses while another server holds the flag, so the
        # advice is to release it on this server first (T2-F4)
        assert ("Run 'ipa-crlgen-manage disable' on %s and then "
                "'ipa-crlgen-manage enable' on another CA server first."
                % IPA2) in str(e.value)
        assert ("If %s is no longer reachable, use 'ipa server-del "
                "--ignore-last-of-role'" % IPA2) in str(e.value)
        assert '..' not in str(e.value)
        assert str(e.value).endswith('on another CA server.')
        # the helper is called with the plugin's API and LDAP connection
        assert crl_flag.seen['api'] is fake
        assert crl_flag.seen['conn'] is fake.Backend.ldap2

    def test_other_refusals_have_single_full_stop(self, crl_flag):
        # ServerRemovalError's format appends the full stop (T2-F4)
        config = dict(THREE_CA_CONFIG, ca_server_server=[IPA2])
        cmd = _command(server_plugin.server_del, _api(FakeCommands(config)))
        with pytest.raises(errors.ServerRemovalError) as e:
            cmd._ensure_last_of_role(IPA2)
        assert str(e.value) == (
            'Server removal aborted: Deleting this server is not allowed '
            'as it would leave your installation without a CA.')

    def test_flag_is_case_insensitive(self, crl_flag):
        crl_flag.append(IPA2.upper())
        cmd = _command(server_plugin.server_del,
                       _api(FakeCommands(THREE_CA_CONFIG)))
        with pytest.raises(errors.ServerRemovalError):
            cmd._ensure_last_of_role(IPA2)

    def test_ignore_last_of_role_warns(self, crl_flag):
        crl_flag.append(IPA2)
        commands = FakeCommands(THREE_CA_CONFIG)
        cmd = _command(server_plugin.server_del, _api(commands))
        cmd._ensure_last_of_role(IPA2, ignore_last_of_role=True)
        warnings = _warnings(cmd)
        assert any('CRL generation master' in w and w.endswith('.')
                   for w in warnings)
        assert any('Ignoring these warnings' in w for w in warnings)
        # the renewal master is not touched (IPA1 stays)
        assert commands.calls == []

    def test_other_server_is_deleted(self, crl_flag):
        crl_flag.append(IPA1)
        cmd = _command(server_plugin.server_del,
                       _api(FakeCommands(THREE_CA_CONFIG)))
        cmd._ensure_last_of_role(IPA2)
        assert _warnings(cmd) == []

    def test_no_generator_in_mixed_topology(self, crl_flag):
        # Dogtag peers do not write the flag; nothing is refused
        cmd = _command(server_plugin.server_del,
                       _api(FakeCommands(THREE_CA_CONFIG)))
        cmd._ensure_last_of_role(IPA2)
        assert _warnings(cmd) == []

    def test_renewal_master_moves_after_check(self, crl_flag):
        # the renewal master is also the generator: refused, nothing moved
        crl_flag.append(IPA1)
        commands = FakeCommands(THREE_CA_CONFIG)
        cmd = _command(server_plugin.server_del, _api(commands))
        with pytest.raises(errors.ServerRemovalError):
            cmd._ensure_last_of_role(IPA1)
        assert commands.calls == []
        crl_flag[:] = [IPA3]
        cmd._ensure_last_of_role(IPA1)
        assert commands.calls == [
            ('config_mod', {'ca_renewal_master_server': IPA2})]

    def test_last_master_is_not_checked(self, crl_flag):
        crl_flag.append(IPA1)
        config = {'ipa_master_server': [IPA1], 'ca_server_server': [IPA1]}
        cmd = _command(server_plugin.server_del,
                       _api(FakeCommands(config)))
        cmd._ensure_last_of_role(IPA1)
        assert _warnings(cmd) == []

    def test_ca_less_realm_is_not_checked(self, crl_flag):
        crl_flag.append(IPA2)
        cmd = _command(server_plugin.server_del,
                       _api(FakeCommands(THREE_CA_CONFIG, ca=False)))
        cmd._ensure_last_of_role(IPA2)
        assert _warnings(cmd) == []


class TestServerStateHide:
    def test_hide_crl_generation_master_refused(self, crl_flag):
        crl_flag.append(IPA2)
        cmd = _command(server_plugin.server_state,
                       _api(FakeCommands(THREE_CA_CONFIG)))
        with pytest.raises(errors.ValidationError) as e:
            cmd._check_hide_server(IPA2)
        assert 'Cannot hide CRL generation master.' in str(e.value)

    def test_hide_other_server(self, crl_flag):
        crl_flag.append(IPA2)
        cmd = _command(server_plugin.server_state,
                       _api(FakeCommands(THREE_CA_CONFIG)))
        cmd._check_hide_server(IPA3)

    def test_renewal_master_and_generator(self, crl_flag):
        crl_flag.append(IPA1)
        cmd = _command(server_plugin.server_state,
                       _api(FakeCommands(THREE_CA_CONFIG)))
        with pytest.raises(errors.ValidationError) as e:
            cmd._check_hide_server(IPA1)
        assert 'Cannot hide CA renewal master.' in str(e.value)
        assert 'Cannot hide CRL generation master.' in str(e.value)


class FakeDomainAPI:
    def __init__(self, fail=(), login_error=None):
        self.fail = dict(fail)
        self.login_error = login_error
        self.calls = []

    def __enter__(self):
        if self.login_error is not None:
            raise self.login_error
        return self

    def __exit__(self, *exc):
        return False

    def delete_domain(self, hostname, subsystem):
        self.calls.append((hostname, subsystem))
        if subsystem in self.fail:
            raise self.fail[subsystem]


class TestSecurityDomainRemoval:
    def test_both_subsystems_removed(self):
        domain = FakeDomainAPI()
        cmd = _command(server_plugin.server_del,
                       _api(FakeCommands({}),
                            {'ra_securitydomain': domain}))
        cmd._remove_server_from_security_domain(IPA2)
        assert domain.calls == [(IPA2, 'KRA'), (IPA2, 'CA')]
        assert _warnings(cmd) == []

    def test_kra_failure_does_not_skip_ca(self):
        domain = FakeDomainAPI(fail={
            'KRA': errors.RemoteRetrieveError(reason='403 Forbidden')})
        cmd = _command(server_plugin.server_del,
                       _api(FakeCommands({}),
                            {'ra_securitydomain': domain}))
        cmd._remove_server_from_security_domain(IPA2)
        assert domain.calls == [(IPA2, 'KRA'), (IPA2, 'CA')]
        warnings = _warnings(cmd)
        assert len(warnings) == 1
        assert 'Failed to remove server from security domain' in warnings[0]

    def test_login_failure_warns_once(self):
        domain = FakeDomainAPI(
            login_error=errors.RemoteRetrieveError(reason='login failed'))
        cmd = _command(server_plugin.server_del,
                       _api(FakeCommands({}),
                            {'ra_securitydomain': domain}))
        cmd._remove_server_from_security_domain(IPA2)
        assert domain.calls == []
        assert len(_warnings(cmd)) == 1


class FakeCAClient:
    def __init__(self, exc=None):
        self.exc = exc
        self.calls = []

    def remove_security_domain_host(self, subsystem, hostname, port=443):
        self.calls.append((subsystem, hostname, port))
        if self.exc is not None:
            raise self.exc


def _securitydomain(client):
    fake_api = types.SimpleNamespace(
        env=types.SimpleNamespace(in_tree=False, tls_ca_cert='/ca.crt'))
    backend = dogtag.ra_securitydomain(fake_api)
    object.__setattr__(backend, 'client', client)
    return backend


class TestDeleteDomain:
    def test_removed(self):
        client = FakeCAClient()
        _securitydomain(client).delete_domain(IPA2, 'KRA')
        assert client.calls == [('kra', IPA2, 443)]

    @pytest.mark.parametrize('exc', [
        ca_errors.ResourceNotFoundException('Host not found'),
        ca_client.HTTPStatusError('404 Client Error: Not Found', code=404),
        ca_errors.PKIException('no such host', code=404),
    ])
    def test_missing_entry_is_not_an_error(self, exc):
        client = FakeCAClient(exc)
        _securitydomain(client).delete_domain(IPA2, 'CA')
        assert client.calls == [('ca', IPA2, 443)]

    @pytest.mark.parametrize('exc', [
        ca_errors.ForbiddenException('Authorization Error'),
        ca_client.HTTPStatusError('500 Server Error', code=500),
        ca_errors.CAConnectionError('connection refused'),
    ])
    def test_other_errors_raise(self, exc):
        with pytest.raises(errors.PublicError):
            _securitydomain(FakeCAClient(exc)).delete_domain(IPA2, 'CA')


class FakeCustodiaLDAP:
    """Subtree search with the substring semantics of memberPrincipal."""

    SCOPE_SUBTREE = 2

    def __init__(self, entries):
        self.entries = {DN(dn): attrs for dn, attrs in entries.items()}
        self.deleted = []
        self.searches = []

    @staticmethod
    def make_filter_from_attr(attr, value, exact=True,
                              leading_wildcard=True, trailing_wildcard=True):
        assert not exact and leading_wildcard and not trailing_wildcard
        return '(%s=*%s)' % (attr, value)

    def get_entries(self, base, scope, filter):
        self.searches.append((base, scope, filter))
        attr, pattern = filter[1:-1].split('=', 1)
        assert attr == 'memberPrincipal'
        found = []
        for dn, attrs in self.entries.items():
            if not dn.endswith(base):
                continue
            if any(fnmatch.fnmatchcase(p, pattern)
                   for p in attrs.get('memberPrincipal', [])):
                found.append(types.SimpleNamespace(dn=dn))
        if not found:
            raise errors.EmptyResult(reason='no matching entry found')
        return found

    def delete_entry(self, entry):
        self.deleted.append(entry.dn)


class TestCustodiaKeyCleanup:
    def test_ipa_ca_keys_are_removed(self):
        custodia = DN(api.env.container_custodia, BASEDN)

        def key(usage, service, host):
            container = DN(('cn', service), custodia) if service else custodia
            dn = DN(('cn', '%s/%s' % (usage, host)), container)
            principal = '%s/%s@%s' % (service or 'host', host, REALM)
            return dn, {'memberPrincipal': [principal]}

        keys = dict(
            key(usage, service, host)
            for usage in ('sig', 'enc')
            for service in (None, 'dogtag', 'ipa-ca')
            for host in (IPA2, IPA3)
        )
        conn = FakeCustodiaLDAP(keys)
        fake = _api(FakeCommands({}))
        fake.Backend.ldap2 = conn
        cmd = _command(server_plugin.server_del, fake)
        cmd._remove_server_custodia_keys(conn, IPA2)

        assert conn.searches == [
            (custodia, conn.SCOPE_SUBTREE,
             '(memberPrincipal=*/%s@%s)' % (IPA2, REALM))]
        expected = {dn for dn, attrs in keys.items()
                    if attrs['memberPrincipal'][0].endswith(
                        '/%s@%s' % (IPA2, REALM))}
        assert set(conn.deleted) == expected
        assert DN(('cn', 'sig/%s' % IPA2), ('cn', 'ipa-ca'),
                  custodia) in conn.deleted
        assert all(IPA3 not in str(dn) for dn in conn.deleted)
        assert _warnings(cmd) == []


def test_masters_helper_contract():
    """The installer package provides the helper with this signature
    (integration plan 3.3); server.py calls it with keywords only."""
    helper = getattr(masters, 'find_crl_generation_masters', None)
    if helper is None:
        pytest.skip('ipaserver.masters.find_crl_generation_masters is '
                    'provided by the installer package (plan 3.3)')
    params = inspect.signature(helper).parameters
    assert list(params)[:2] == ['conn', 'api']
    assert params['conn'].default is None


class FakeMastersLDAP:
    """``cn=masters`` with ``cn=CA`` role entries, for the real helper."""

    SCOPE_SUBTREE = 2
    MATCH_ALL = '&'

    def __init__(self, flags):
        base = DN(api.env.container_masters, BASEDN)
        self.entries = [
            types.SimpleNamespace(
                dn=DN(('cn', 'CA'), ('cn', fqdn), base),
                get=(lambda attr, default=None, values=values:
                     values if attr.lower() == 'ipaconfigstring' else
                     default))
            for fqdn, values in flags.items()
        ]

    @staticmethod
    def make_filter(entry_attrs, rules='&'):
        return '(cn=CA)'

    def get_entries(self, base, scope, filter, attrs_list):
        assert filter == '(cn=CA)'
        return list(self.entries)


def test_server_del_with_masters_helper():
    """server-del and server-state with the installer package's helper."""
    if not hasattr(masters, 'find_crl_generation_masters'):
        pytest.skip('ipaserver.masters.find_crl_generation_masters is '
                    'provided by the installer package (plan 3.3)')
    conn = FakeMastersLDAP({
        IPA1: ['enabledService', 'caRenewalMaster', 'startOrder 50'],
        IPA2: ['enabledService', 'ngCA', 'crlGenerationMaster'],
        IPA3: ['hiddenService', 'ngCA'],
    })
    fake = _api(FakeCommands(THREE_CA_CONFIG))
    fake.Backend.ldap2 = conn
    delete = _command(server_plugin.server_del, fake)
    with pytest.raises(errors.ServerRemovalError):
        delete._ensure_last_of_role(IPA2)
    delete._ensure_last_of_role(IPA3)
    state = _command(server_plugin.server_state, fake)
    with pytest.raises(errors.ValidationError):
        state._check_hide_server(IPA2)
    state._check_hide_server(IPA3)


def test_plugin_does_not_hold_installer_modules():
    """The installer functions are imported where they are used."""
    for name in ('bindinstance', 'dnskeysyncinstance', 'hide_services',
                 'enable_services'):
        assert not hasattr(server_plugin, name), name
