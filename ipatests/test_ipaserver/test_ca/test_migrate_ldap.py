#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""LDAP side of the Dogtag conversion against the throwaway 389-ds.

:class:`ipaserver.ca.migrate.LDAPOperations` runs with an
``ipapython.ipaldap.LDAPClient`` (as ``api.Backend.ldap2`` in
``ipa-server-upgrade``) on the oracle's ``o=ipaca`` and main-suffix
captures. The conversion must never write into ``o=ipaca``.
"""

import ldap
import pytest

from ipalib import errors as ipa_errors
from ipapython import ipaldap
from ipapython.dn import DN

from ipaserver.ca import constants
from ipaserver.ca import install
from ipaserver.ca import migrate

pytestmark = pytest.mark.ldapserver

FQDN = 'dogtag1.ipa.test'
REALM = 'IPA.TEST'
BASEDN = DN('dc=ipa,dc=test')


def _client(server):
    client = ipaldap.LDAPClient(server.uri)
    client.external_bind()
    return client


GOLDEN_LDIF = ('ldif/o=ipaca.ldif', 'ldif/cn=masters-ca-kra.ldif',
               'ldif/cn=ca.ldif', 'ldif/cn=ipaConfig.ldif',
               'ldif/cn=ca_renewal.ldif')


@pytest.fixture(scope='module')
def golden_server(ldap_server):
    """The session 389-ds; the base DIT is restored after the module."""
    try:
        yield ldap_server
    finally:
        ldap_server.reset()


@pytest.fixture
def golden_ipaca(golden_server):
    """The oracle's captures (reloaded after a base-DIT test)."""
    ldap_server = golden_server
    masters = DN(('cn', FQDN), constants.MASTERS_CONTAINER, BASEDN)
    if ldap_server.entry(masters) is None:
        ldap_server.reset(ipaca_base=False)
        for name in GOLDEN_LDIF:
            ldap_server.load_golden(name)
    return ldap_server


@pytest.fixture
def golden_conn(golden_ipaca):
    """LDAPClient (root autobind) on the oracle data."""
    client = _client(golden_ipaca)
    try:
        yield client
    finally:
        client.close()


@pytest.fixture
def base_conn(ipaca_conn, ldap_server):
    """LDAPClient on the empty base DIT."""
    client = _client(ldap_server)
    try:
        yield client
    finally:
        client.close()


def ipaca_snapshot(server):
    """Every entry of ``o=ipaca`` with all attributes (incl. ACIs)."""
    with server.admin() as conn:
        result = conn.search_s('o=ipaca', ldap.SCOPE_SUBTREE,
                               '(|(objectClass=*)(objectClass=ldapsubentry))',
                               ['*', 'aci'])
    return {DN(dn): {k.lower(): sorted(v) for k, v in attrs.items()}
            for dn, attrs in result if dn is not None}


def ops(conn, fqdn=FQDN):
    return migrate.LDAPOperations(conn, BASEDN, REALM, fqdn)


class TestFacts:
    def test_oracle(self, golden_conn):
        facts = ops(golden_conn).facts()
        assert facts.rsn_version == 3
        assert facts.hsm_config is None
        assert facts.acme_enabled is True
        flags = facts.flags(FQDN)
        assert 'carenewalmaster' in flags
        assert 'ngca' not in flags
        assert facts.flags(FQDN, constants.SERVICE_KRA) is not None
        assert facts.renewal_master() == FQDN
        assert facts.dogtag_peers(FQDN) == []
        assert facts.dogtag_peers('ng1.ipa.test') == [FQDN]
        assert sorted(facts.lwca_ids) == [
            '59c87fd5-a119-4cf7-bbba-6bda611c9f59',
            '6aff87d0-0743-4dce-8e34-a0985fe8b468']

    def test_empty_directory(self, base_conn):
        facts = ops(base_conn).facts()
        assert facts.rsn_version is None
        assert facts.acme_enabled is False
        assert facts.ca_servers == {}
        assert facts.flags(FQDN) is None

    def test_reading_writes_nothing(self, golden_conn, golden_ipaca):
        before = ipaca_snapshot(golden_ipaca)
        ops(golden_conn).facts()
        assert ipaca_snapshot(golden_ipaca) == before

    def test_timezone_without_records(self, base_conn):
        assert ops(base_conn).detect_timezone('UTC') is None


class TestWrites:
    def test_markers_round_trip_and_no_ipaca_write(self, golden_conn,
                                                   golden_ipaca):
        ldap_ops = ops(golden_conn)
        for dn, _aci in install.service_acis(BASEDN, REALM):
            if golden_ipaca.entry(dn) is None:
                golden_conn.add_entry(golden_conn.make_entry(
                    dn, objectclass=['top', 'nsContainer'],
                    cn=[dn[0].value]))
        # 74-ipa-ca-service.update ran before the conversion
        install.install_service_acis(golden_conn, BASEDN, REALM)
        before = ipaca_snapshot(golden_ipaca)
        assert ldap_ops.install_acis() == 0
        ldap_ops.mark_ng(['CA', 'KRA'])
        facts = ldap_ops.facts()
        assert 'ngca' in facts.flags(FQDN)
        assert 'ngca' in facts.flags(FQDN, constants.SERVICE_KRA)
        assert facts.dogtag_peers('ng1.ipa.test') == []
        ldap_ops.mark_ng(['CA'])
        ldap_ops.unmark_ng(['CA', 'KRA'])
        facts = ldap_ops.facts()
        assert 'ngca' not in facts.flags(FQDN)
        assert 'ngca' not in facts.flags(FQDN, constants.SERVICE_KRA)
        assert 'carenewalmaster' in facts.flags(FQDN)
        assert ipaca_snapshot(golden_ipaca) == before

    def test_custodia_container(self, golden_conn, golden_ipaca):
        ldap_ops = ops(golden_conn)
        dn = DN(('cn', 'ipa-ca'), constants.CUSTODIA_CONTAINER, BASEDN)
        try:
            assert ldap_ops.ensure_custodia_container() is True
            assert ldap_ops.ensure_custodia_container() is False
            assert golden_ipaca.entry(dn) is not None
        finally:
            golden_conn.delete_entry(dn)

    def test_principal_move_and_delete(self, golden_conn, golden_ipaca):
        ldap_ops = ops(golden_conn)
        principal = ldap_ops.principal
        assert principal == 'ipa-ca/%s@%s' % (FQDN, REALM)
        kerberos = DN(('cn', 'kerberos'), BASEDN)
        realm = DN(('cn', REALM), kerberos)
        created = []
        for dn in (kerberos, realm):
            try:
                golden_conn.get_entry(dn)
            except ipa_errors.NotFound:
                golden_conn.add_entry(golden_conn.make_entry(
                    dn, objectclass=['top', 'nsContainer'],
                    cn=[dn[0].value]))
                created.append(dn)
        old = DN(('krbprincipalname', principal), realm)
        golden_conn.add_entry(golden_conn.make_entry(
            old, objectclass=['top', 'krbprincipal', 'krbprincipalaux'],
            krbprincipalname=[principal]))
        try:
            assert ldap_ops.principal_exists() is False
            assert ldap_ops.move_principal(principal) == \
                ldap_ops.principal_dn
            assert ldap_ops.principal_exists() is True
            entry = golden_conn.get_entry(ldap_ops.principal_dn)
            classes = {c.lower() for c in entry['objectclass']}
            assert {'ipaservice', 'ipaobject', 'pkiuser'} <= classes
            with pytest.raises(ipa_errors.NotFound):
                golden_conn.get_entry(old)
            # a second move finds nothing below cn=kerberos
            assert ldap_ops.move_principal(principal) is None
            ldap_ops.delete_principal()
            assert ldap_ops.principal_exists() is False
            ldap_ops.delete_principal()
        finally:
            for dn in reversed(created):
                golden_conn.delete_entry(dn)

    def test_autobind_round_trip(self, base_conn, ldap_server):
        ldap_ops = ops(base_conn)
        assert ldap_ops.autobind_exists() is False
        ldap_ops.configure_autobind(4242, 4242)
        try:
            assert ldap_ops.autobind_exists() is True
            entry = ldap_server.entry(ldap_ops.autobind_dn)
            assert entry['uidNumber'] == [b'4242']
            assert DN(entry['nsslapd-authenticateAsDN'][0].decode()) == \
                ldap_ops.principal_dn
        finally:
            ldap_ops.delete_autobind()
        assert ldap_ops.autobind_exists() is False
        ldap_ops.delete_autobind()

    def test_unmark_without_entry(self, base_conn):
        ops(base_conn).unmark_ng(['CA', 'KRA'])

    def test_mark_requires_role_entry(self, base_conn):
        from ipaserver.ca import errors
        with pytest.raises(errors.EntryNotFound):
            ops(base_conn).mark_ng(['CA'])
