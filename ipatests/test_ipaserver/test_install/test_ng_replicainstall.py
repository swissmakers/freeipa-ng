#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ipa-replica-install helpers of freeipa-ng (no LDAP server needed)."""

import types

import pytest

from ipalib import errors
from ipapython.dn import DN
from ipapython.ipaldap import LDAPClient
from ipaserver.install.server import replicainstall

BASEDN = DN('dc=ipa,dc=test')
MASTERS = DN(('cn', 'masters'), ('cn', 'ipa'), ('cn', 'etc'))


class FakeConn:
    """Filter helpers of LDAPClient, canned search result."""

    MATCH_ALL = LDAPClient.MATCH_ALL
    MATCH_ANY = LDAPClient.MATCH_ANY
    make_filter = LDAPClient.make_filter
    combine_filters = LDAPClient.combine_filters

    def __init__(self, entries):
        self.entries = entries
        self.searches = []

    def find_entries(self, filter=None, attrs_list=None, base_dn=None):
        # pylint: disable=redefined-builtin
        self.searches.append((filter, base_dn))
        if not self.entries:
            raise errors.NotFound(reason='no entries')
        return self.entries, False


class FakeEntry(dict):
    def __init__(self, dn, **attrs):
        super().__init__(attrs)
        self.dn = dn


def ca_entry(fqdn, *values):
    return FakeEntry(DN(('cn', 'CA'), ('cn', fqdn), MASTERS, BASEDN),
                     ipaConfigString=list(values))


@pytest.fixture
def fake_api():
    return types.SimpleNamespace(env=types.SimpleNamespace(
        container_masters=MASTERS, basedn=BASEDN))


def test_find_ca_servers_counts_hidden(fake_api):
    """A hidden CA replica (ng phase-in next to a Dogtag server, D-INT-8)
    counts as a second CA server: no 'only installed on one server'
    warning after ipa-replica-install --setup-ca (T3-D1 c)."""
    conn = FakeConn([
        ca_entry('dogtag.ipa.test', 'enabledService', 'startOrder 50',
                 'caRenewalMaster'),
        ca_entry('NG.ipa.test', 'hiddenService', 'ngCA', 'startOrder 50'),
    ])
    assert replicainstall.find_ca_servers(conn, api=fake_api) == [
        'dogtag.ipa.test', 'ng.ipa.test']
    flt, base_dn = conn.searches[0]
    assert base_dn == DN(MASTERS, BASEDN)
    assert '(cn=CA)' in flt
    assert '(ipaConfigString=enabledService)' in flt
    assert '(ipaConfigString=hiddenService)' in flt


def test_find_ca_servers_ignores_configured(fake_api):
    """A configured-only (unfinished) CA does not count; the search filter
    already drops it, the result check holds without the filter too."""
    conn = FakeConn([
        ca_entry('one.ipa.test', 'enabledService'),
        ca_entry('two.ipa.test', 'configuredService'),
    ])
    assert replicainstall.find_ca_servers(conn, api=fake_api) == [
        'one.ipa.test']


def test_find_ca_servers_none(fake_api):
    assert replicainstall.find_ca_servers(FakeConn([]), api=fake_api) == []
