#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Last steps of ipa-server-install, ipa-replica-install and ipa-ca-install
(round 3 e2e).

R3-T2-1 / T3-R3-N1: bind-dyndb-ldap misses the final
``dns_update_system_records`` while it reconnects after a 389-ds restart;
the installers restart named and wait until it serves ``ipa-ca`` from
LDAP (:func:`ipaserver.install.dns.resync_named`).

R3-T2-2: the first LWCA key sync of ipa-ca runs before the local named
does and backs off; the installers run ``ipa-ca lwca sync`` before they
report success (:func:`ipaserver.install.ca.sync_lwca_keys`).
"""

import ast
import json
import os
import types

import dns.exception
import dns.rdatatype
import dns.resolver
import pytest

import ipaserver
from ipalib import errors
from ipapython import ipautil
from ipaplatform.paths import paths
from ipaserver.install import ca as ca_install
from ipaserver.install import dns as dns_install
from ipaserver.install.server import replicainstall

TREE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(
    ipaserver.__file__)))
DOMAIN = 'ipa.test'
LWCA = '6792a0cd-4ad5-43a7-a9b2-d669966458e9'


# ---------------------------------------------------------------------------
# dns.resync_named
# ---------------------------------------------------------------------------

class FakeCommands:
    def __init__(self, records=None, zone=True, active=True):
        self.records = records
        self.zone = zone
        self.active = active

    def dnszone_show(self, zone):
        assert zone == DOMAIN
        if not self.zone:
            raise errors.NotFound(reason='zone not found')
        return {'result': {'idnszoneactive': [self.active]}}

    def dnsrecord_show(self, zone, record):
        assert (zone, record) == (DOMAIN, 'ipa-ca')
        if self.records is None:
            raise errors.NotFound(reason='record not found')
        return {'result': dict(self.records)}


def fake_api(**kwargs):
    return types.SimpleNamespace(
        env=types.SimpleNamespace(domain=DOMAIN),
        Command=FakeCommands(**kwargs))


class FakeNamed:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def restart(self, capture_output=True):
        self.calls.append('restart')
        if self.fail:
            raise ipautil.CalledProcessError(1, ['systemctl'])


@pytest.fixture
def named(monkeypatch):
    named = FakeNamed()
    monkeypatch.setattr(dns_install.bindinstance, 'named_conf_exists',
                        lambda: True)
    monkeypatch.setattr(dns_install.services, 'knownservices',
                        types.SimpleNamespace(named=named))
    monkeypatch.setattr(dns_install.service, 'print_msg',
                        lambda *args, **kwargs: None)
    monkeypatch.setattr(dns_install.time, 'sleep', lambda s: None)
    return named


@pytest.fixture
def served(monkeypatch):
    """What the local named answers, one entry per poll."""
    answers = []
    queried = []

    def serve(domain):
        queried.append(domain)
        return answers.pop(0) if len(answers) > 1 else answers[0]

    monkeypatch.setattr(dns_install, '_ipa_ca_served_addresses', serve)
    return types.SimpleNamespace(answers=answers, queried=queried)


class TestResyncNamed:
    def test_without_local_named(self, monkeypatch, named):
        monkeypatch.setattr(dns_install.bindinstance, 'named_conf_exists',
                            lambda: False)
        assert not dns_install.resync_named(fake_api())
        assert named.calls == []

    def test_restarts_and_verifies(self, named, served):
        served.answers.append({'192.0.2.1', '192.0.2.2'})
        api = fake_api(records={'arecord': ['192.0.2.1', '192.0.2.2']})
        assert dns_install.resync_named(api)
        assert named.calls == ['restart']
        assert served.queried == [DOMAIN]

    def test_waits_until_named_catches_up(self, named, served):
        """named answers SERVFAIL while bind-dyndb-ldap loads the zones,
        then NXDOMAIN (T3-R3-N1), then the RRset of LDAP."""
        served.answers.extend([None, set(), {'2001:db8::1', '192.0.2.1'}])
        api = fake_api(records={'arecord': ['192.0.2.1'],
                                'aaaarecord': ['2001:db8:0::1']})
        assert dns_install.resync_named(api, timeout=60)
        assert len(served.queried) == 3
        assert named.calls == ['restart']

    def test_stale_rrset_is_a_warning(self, named, served, caplog):
        """R3-T2-1: a stale RRset (one of two CA servers)."""
        served.answers.append({'192.0.2.1'})
        api = fake_api(records={'arecord': ['192.0.2.1', '192.0.2.2']})
        assert not dns_install.resync_named(api, timeout=0)
        assert "serves ipa-ca.ipa.test as ['192.0.2.1']" in caplog.text
        assert "LDAP has ['192.0.2.1', '192.0.2.2']" in caplog.text
        assert 'dig ipa-ca.ipa.test @127.0.0.1' in caplog.text

    def test_no_record_and_nxdomain(self, named, served):
        served.answers.append(set())
        assert dns_install.resync_named(fake_api(records=None))

    def test_domain_not_managed(self, named, served):
        assert not dns_install.resync_named(fake_api(zone=False))
        # named is restarted for the other zones anyway
        assert named.calls == ['restart']
        assert served.queried == []

    @pytest.mark.parametrize('active', [False, 'FALSE'])
    def test_inactive_zone(self, named, served, active):
        assert not dns_install.resync_named(fake_api(active=active))
        assert served.queried == []

    def test_restart_failure(self, named, served, caplog):
        named.fail = True
        assert not dns_install.resync_named(fake_api(records={}))
        assert 'named failed to restart' in caplog.text
        assert served.queried == []


class FakeResolver:
    """dns.resolver.Resolver(configure=False) with canned answers."""

    answers = {}
    instances = []

    def __init__(self, configure=True):
        assert not configure
        self.queries = []
        FakeResolver.instances.append(self)

    def resolve(self, qname, rdtype, search=True):
        self.queries.append((qname, rdtype, search))
        answer = self.answers[rdtype]
        if isinstance(answer, Exception):
            raise answer
        return [types.SimpleNamespace(address=a) for a in answer]


@pytest.fixture
def resolver(monkeypatch):
    FakeResolver.instances = []
    FakeResolver.answers = {}
    monkeypatch.setattr(dns.resolver, 'Resolver', FakeResolver)
    return FakeResolver


class TestServedAddresses:
    def test_a_and_aaaa(self, resolver):
        resolver.answers = {dns.rdatatype.A: ['192.0.2.1'],
                            dns.rdatatype.AAAA: ['2001:db8:0:0::1']}
        assert dns_install._ipa_ca_served_addresses(DOMAIN) == {
            '192.0.2.1', '2001:db8::1'}
        r = resolver.instances[0]
        assert r.nameservers == ['127.0.0.1', '::1']
        assert r.lifetime <= 5
        assert r.queries == [('ipa-ca.ipa.test.', dns.rdatatype.A, False),
                             ('ipa-ca.ipa.test.', dns.rdatatype.AAAA, False)]

    def test_nxdomain_and_no_answer(self, resolver):
        resolver.answers = {dns.rdatatype.A: dns.resolver.NXDOMAIN(),
                            dns.rdatatype.AAAA: dns.resolver.NoAnswer()}
        assert dns_install._ipa_ca_served_addresses(DOMAIN) == set()

    @pytest.mark.parametrize('error', [dns.resolver.NoNameservers(),
                                       dns.exception.Timeout()])
    def test_not_answering(self, resolver, error):
        resolver.answers = {dns.rdatatype.A: error,
                            dns.rdatatype.AAAA: ['2001:db8::1']}
        assert dns_install._ipa_ca_served_addresses(DOMAIN) is None


class TestLDAPAddresses:
    def test_normalized(self):
        api = fake_api(records={'arecord': ['192.0.2.1'],
                                'aaaarecord': ['2001:DB8:0::1']})
        assert dns_install._ipa_ca_ldap_addresses(api) == {
            '192.0.2.1', '2001:db8::1'}

    def test_no_record(self):
        assert dns_install._ipa_ca_ldap_addresses(fake_api()) == set()

    def test_no_zone(self):
        assert dns_install._ipa_ca_ldap_addresses(
            fake_api(zone=False)) is None


# ---------------------------------------------------------------------------
# ca.sync_lwca_keys
# ---------------------------------------------------------------------------

def sync_output(failed=(), imported=()):
    return json.dumps({'certs_updated': [], 'failed': list(failed),
                       'imported': list(imported), 'removed': []})


@pytest.fixture
def lwca_sync(monkeypatch):
    """Canned ``ipa-ca lwca sync --json`` runs, one per call."""
    state = types.SimpleNamespace(runs=[], calls=[], sleeps=[])

    def run(args, raiseonerr=True, capture_output=False,
            capture_error=False):
        assert not raiseonerr and capture_output and capture_error
        state.calls.append(args)
        output, error, rc = state.runs.pop(0) if len(state.runs) > 1 \
            else state.runs[0]
        return types.SimpleNamespace(output=output, error_output=error,
                                     returncode=rc)

    monkeypatch.setattr(ca_install.ipautil, 'run', run)
    monkeypatch.setattr(ca_install.time, 'sleep', state.sleeps.append)
    monkeypatch.setattr(ca_install.service, 'print_msg',
                        lambda *args, **kwargs: None)
    monkeypatch.setattr(paths, 'IPA_CA_TOOL', '/usr/sbin/ipa-ca',
                        raising=False)
    return state


class TestSyncLWCAKeys:
    def test_imported_at_once(self, lwca_sync):
        lwca_sync.runs.append((sync_output(imported=[LWCA]), '', 0))
        assert ca_install.sync_lwca_keys()
        assert lwca_sync.calls == [
            ['/usr/sbin/ipa-ca', 'lwca', 'sync', '--json']]
        assert lwca_sync.sleeps == []

    def test_no_lwca(self, lwca_sync):
        lwca_sync.runs.append((sync_output(), '', 0))
        assert ca_install.sync_lwca_keys()
        assert len(lwca_sync.calls) == 1

    def test_retried_while_a_key_is_missing(self, lwca_sync):
        """The peer's Custodia is not reachable at the first attempt."""
        lwca_sync.runs.extend([(sync_output(failed=[LWCA]), '', 1),
                               (sync_output(imported=[LWCA]), '', 0)])
        assert ca_install.sync_lwca_keys(timeout=60, interval=5)
        assert len(lwca_sync.calls) == 2
        assert lwca_sync.sleeps == [5]

    def test_missing_key_is_a_warning(self, lwca_sync, caplog):
        lwca_sync.runs.append((sync_output(failed=[LWCA]), '', 1))
        assert not ca_install.sync_lwca_keys(timeout=0)
        assert ('The keys of the lightweight CAs %s are not on this server '
                'yet' % LWCA) in caplog.text
        assert "Run 'ipa-ca lwca sync'" in caplog.text

    def test_command_failure(self, lwca_sync, caplog):
        lwca_sync.runs.append(('', 'ipa-ca: cannot read the config\n', 1))
        assert not ca_install.sync_lwca_keys(timeout=0)
        assert ('ipa-ca lwca sync failed: ipa-ca: cannot read the config'
                in caplog.text)


# ---------------------------------------------------------------------------
# installer order
# ---------------------------------------------------------------------------

def _function_source(path, name):
    with open(path) as f:
        source = f.read()
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(source, node)
    raise AssertionError('%s not found in %s' % (name, path))


class TestInstallerOrder:
    def test_replica_install(self):
        source = _function_source(replicainstall.__file__, 'install')
        sidgen = source.index('adtrust.install(')
        records = source.index('api.Command.dns_update_system_records()')
        resync = source.index('dns.resync_named(api)')
        keys = source.index('ca.sync_lwca_keys()')
        done = source.index("sstore.backup_state('installation', "
                            "'complete', True)")
        # after the last 389-ds restart and the last record update,
        # before the install counts as complete
        assert sidgen < records < resync < keys < done
        assert 'if cainstance.is_ca_installed_locally():\n' \
               '        # the first key sync' in source

    def test_server_install(self):
        path = os.path.join(TREE_ROOT, 'ipaserver', 'install', 'server',
                            'install.py')
        source = _function_source(path, 'install')
        dns_setup = source.index('dns.install(')
        sidgen = source.index('adtrust.install(')
        records = source.index('api.Command.dns_update_system_records()')
        resync = source.index('dns.resync_named(api)')
        done = source.index("sstore.backup_state('installation', "
                            "'complete', True)")
        # the SID generation restarts 389-ds after named runs
        assert dns_setup < sidgen < records < resync < done

    def test_ca_install(self):
        path = os.path.join(TREE_ROOT, 'install', 'tools',
                            'ipa-ca-install.in')
        source = _function_source(path, 'main')
        restart = source.index('install(safe_options, options)')
        records = source.index('api.Command.dns_update_system_records()')
        resync = source.index('dns.resync_named(api)')
        # the first disconnect is the domain level refusal
        disconnect = source.rindex('api.Backend.ldap2.disconnect()')
        ipactl = source.index('paths.IPACTL')
        keys = source.index('ca.sync_lwca_keys()')
        assert restart < records < resync < disconnect < ipactl < keys
