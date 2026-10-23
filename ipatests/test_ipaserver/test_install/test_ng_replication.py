#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``ipaserver.install.replication`` without the Dogtag 9 and 389-ds < 1.3
branches.

* ``replica_conn_check()`` keeps its signature (ansible-freeipa calls it
  with ``check_ca`` and ``dogtag_master_ds_port`` positionally) and never
  passes ``--check-ca`` (port 7389 is gone);
* ``get_cs_replication_manager()`` probes the merged directory server on
  389 only;
* ``CSReplicationManager.agreement_dn()`` uses the Dogtag 10+ instance
  name for every port;
* the replica settings are written without a vendorVersion probe.
"""

import inspect
import itertools
from unittest import mock

import pytest

from ipalib import errors
from ipapython.admintool import ScriptError
from ipapython.dn import DN
from ipaplatform.paths import paths
from ipaserver.install import replication

BASEDN = DN('dc=ipa,dc=test')
IPACA = DN('o=ipaca')


def test_replica_conn_check_signature():
    spec = inspect.getfullargspec(replication.replica_conn_check)
    assert spec.args == ['master_host', 'host_name', 'realm', 'check_ca',
                         'dogtag_master_ds_port', 'admin_password',
                         'principal', 'ca_cert_file']
    assert spec.defaults == (None, 'admin', None)
    assert spec.kwonlyargs == []
    assert spec.annotations == {}
    assert spec.varargs is None and spec.varkw is None


@pytest.mark.parametrize('check_ca, port', list(itertools.product(
    (True, False), (389, 7389, 0, None))))
def test_replica_conn_check_never_checks_ca(monkeypatch, check_ca, port):
    run = mock.Mock(return_value=mock.Mock(returncode=0))
    monkeypatch.setattr(replication.ipautil, 'run', run)
    replication.replica_conn_check(
        'master.ipa.test', 'replica.ipa.test', 'IPA.TEST', check_ca, port,
        'Secret123', principal='admin', ca_cert_file='/etc/ipa/ca.crt')
    args = run.call_args.args[0]
    assert '--check-ca' not in args
    assert args == [paths.IPA_REPLICA_CONNCHECK, '--master',
                    'master.ipa.test', '--auto-master-check', '--realm',
                    'IPA.TEST', '--hostname', 'replica.ipa.test',
                    '--principal', 'admin', '--password', 'Secret123',
                    '--ca-cert-file', '/etc/ipa/ca.crt']
    assert run.call_args.kwargs['nolog'] == ('Secret123',)
    assert run.call_args.kwargs['raiseonerr'] is False


def test_replica_conn_check_ansible_call(monkeypatch):
    """The call of ansible-freeipa ipareplica_prepare."""
    run = mock.Mock(return_value=mock.Mock(returncode=0))
    monkeypatch.setattr(replication.ipautil, 'run', run)
    replication.replica_conn_check(
        'master.ipa.test', 'replica.ipa.test', 'IPA.TEST', True, 389,
        None, principal=None, ca_cert_file=None)
    args = run.call_args.args[0]
    assert args == [paths.IPA_REPLICA_CONNCHECK, '--master',
                    'master.ipa.test', '--auto-master-check', '--realm',
                    'IPA.TEST', '--hostname', 'replica.ipa.test']
    assert run.call_args.kwargs['nolog'] == ()


def test_replica_conn_check_failure(monkeypatch):
    monkeypatch.setattr(replication.ipautil, 'run',
                        mock.Mock(return_value=mock.Mock(returncode=1)))
    with pytest.raises(ScriptError, match='Connection check failed'):
        replication.replica_conn_check(
            'master.ipa.test', 'replica.ipa.test', 'IPA.TEST', True, 389)


class FakeCSManager:
    """Records the ports get_cs_replication_manager() probes."""

    probes = []
    has_tree = True

    def __init__(self, realm, hostname, dirman_passwd, port):
        self.probes.append((realm, hostname, dirman_passwd, port))
        self.db_suffix = IPACA

    def has_ipaca(self):
        return self.has_tree


@pytest.fixture
def fake_cs(monkeypatch):
    FakeCSManager.probes = []
    FakeCSManager.has_tree = True
    monkeypatch.setattr(replication, 'CSReplicationManager', FakeCSManager)
    return FakeCSManager


def test_cs_replication_manager_probes_389(fake_cs):
    manager = replication.get_cs_replication_manager(
        'IPA.TEST', 'ca1.ipa.test', 'DMSecret')
    assert isinstance(manager, FakeCSManager)
    assert fake_cs.probes == [('IPA.TEST', 'ca1.ipa.test', 'DMSecret', 389)]


def test_cs_replication_manager_without_ipaca(fake_cs):
    fake_cs.has_tree = False
    with pytest.raises(errors.NotFound, match='ca1.ipa.test:389'):
        replication.get_cs_replication_manager(
            'IPA.TEST', 'ca1.ipa.test', None)
    # no fallback to the Dogtag 9 directory server
    assert [p[3] for p in fake_cs.probes] == [389]


def make_cs_manager(port, existing=()):
    manager = object.__new__(replication.CSReplicationManager)
    manager.db_suffix = IPACA
    manager.hostnames = []
    manager.conn = mock.Mock()
    manager.conn.port = port

    def get_entry(dn, *args, **kwargs):
        if dn in existing:
            return mock.Mock(dn=dn)
        raise errors.NotFound(reason=str(dn))

    manager.conn.get_entry.side_effect = get_entry
    return manager


@pytest.mark.parametrize('port', [389, 636, 7389])
def test_agreement_names(port):
    manager = make_cs_manager(port)
    replica_dn = DN(('cn', 'replica'), ('cn', str(IPACA)),
                    ('cn', 'mapping tree'), ('cn', 'config'))
    assert manager.agreement_dn('ca1.ipa.test', master=True) == (
        'masterAgreement1-ca1.ipa.test-pki-tomcat',
        DN(('cn', 'masterAgreement1-ca1.ipa.test-pki-tomcat'), replica_dn))
    assert manager.agreement_dn('ca1.ipa.test', master=False)[0] == \
        'cloneAgreement1-ca1.ipa.test-pki-tomcat'


def test_agreement_lookup():
    replica_dn = DN(('cn', 'replica'), ('cn', str(IPACA)),
                    ('cn', 'mapping tree'), ('cn', 'config'))
    clone = DN(('cn', 'cloneAgreement1-ca2.ipa.test-pki-tomcat'), replica_dn)
    manager = make_cs_manager(7389, existing=(clone,))
    manager.hostnames = ['ca1.ipa.test', 'ca2.ipa.test']
    assert manager.agreement_dn('ca2.ipa.test') == (
        'cloneAgreement1-ca2.ipa.test-pki-tomcat', clone)
    manager.hostnames = ['ca1.ipa.test']
    with pytest.raises(errors.NotFound):
        manager.agreement_dn('ca1.ipa.test')


class ReplicaEntry(dict):
    def __init__(self, dn, attrs):
        super().__init__(attrs)
        self.dn = dn


@pytest.fixture
def repl(monkeypatch):
    env = mock.Mock(container_sysaccounts=DN('cn=sysaccounts,cn=etc'),
                    basedn=BASEDN)
    monkeypatch.setattr(replication, 'api', mock.Mock(env=env))
    conn = mock.Mock()
    return replication.ReplicationManager('IPA.TEST', 'replica.ipa.test',
                                          conn=conn)


def test_replica_config_without_vendor_version(repl):
    dn = repl.replica_dn()
    group = DN('cn=replication managers,cn=sysaccounts,cn=etc', BASEDN)
    entry = ReplicaEntry(dn, {'nsDS5ReplicaBindDN': [],
                              'nsds5replicabinddngroup': [group]})
    conn = mock.Mock()
    conn.get_entry.return_value = entry
    bind_dn = DN('cn=replication manager,cn=config')
    assert repl.replica_config(conn, 4, bind_dn) is entry
    assert entry['nsDS5ReplicaBindDN'] == [bind_dn]
    for key, value in replication.REPLICA_CREATION_SETTINGS.items():
        assert entry[key] == value
    conn.update_entry.assert_called_once_with(entry)
    # only the replica entry is read: no rootDSE vendorVersion probe
    for call in conn.get_entry.call_args_list:
        assert call.args[0] == dn
    conn.modify_s.assert_not_called()


def test_finalize_replica_config_without_vendor_version(repl, monkeypatch):
    local = ReplicaEntry(repl.replica_dn(), {})
    remote = ReplicaEntry(repl.replica_dn(), {})
    repl.conn.get_entry.return_value = local
    r_conn = mock.Mock()
    r_conn.get_entry.return_value = remote
    monkeypatch.setattr(replication.ipaldap.LDAPClient,
                        'from_hostname_secure',
                        mock.Mock(return_value=r_conn))
    repl.finalize_replica_config('master.ipa.test')
    for entry in (local, remote):
        for key, value in replication.REPLICA_FINAL_SETTINGS.items():
            assert entry[key] == value
    r_conn.gssapi_bind.assert_called_once_with()
    r_conn.update_entry.assert_called_once_with(remote)
    for call in r_conn.get_entry.call_args_list:
        assert call.args[0] == repl.replica_dn()
    r_conn.close.assert_called_once_with()


def test_legacy_code_removed():
    source = inspect.getsource(replication)
    assert not hasattr(replication, 'get_ds_version')
    assert 'vendorVersion' not in source
    assert '7389' not in source.replace(
        'the separate PKI directory server of Dogtag 9 (port 7389)', '')
    assert 'import six' not in source
    assert 'pki-ca' not in source
