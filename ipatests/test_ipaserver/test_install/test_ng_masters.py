#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``cn=masters`` helpers of the native CA (``ipaserver.masters``).

The CRL generation master and ``ngCA`` helpers must answer exactly like
``ipaserver.ca.storage.ngconfig.ServerRoles`` (integration plan 3.3), the
CA and KRA roles map to ``ipa-ca.service`` (D-INT-1). The comparison runs
on the throwaway 389-ds of the CA tests, with the framework's
``LDAPClient`` on one side and the CA's connection pool on the other.
"""

import itertools
import os

import ldap
import pytest

from ipalib import errors
from ipapython import ipaldap
from ipapython.dn import DN

from ipaserver import masters
from ipaserver.ca import config as config_mod
from ipaserver.ca import constants
from ipaserver.ca.storage.ngconfig import ServerRoles
from ipatests.test_ipaserver.test_ca import ldapserver
from ipatests.test_ipaserver.test_ca.ldapserver import BASEDN

MASTERS_DN = DN(('cn', 'masters'), ('cn', 'ipa'), ('cn', 'etc'), BASEDN)


@pytest.fixture(scope='module')
def ldap_server():
    """A throwaway 389-ds of this module, removed at module end.

    Not the session-wide ``ldap_server`` of the CA tests: a session fixture
    imported into several test modules is instantiated once per module and
    stays alive until the session ends, and every instance would be named
    ``ipacatest<pid>``. The instance name of this one is unique.
    """
    reason = ldapserver.unavailable_reason()
    if reason:
        pytest.skip(reason)
    server = ldapserver.LDAPServer()
    server.instance = 'ipang%s%d' % ('masters', os.getpid())
    server.ldapi_path = os.path.join(server.socket_dir,
                                     'slapd-%s.socket' % server.instance)
    server.uri = ldapserver.ldapi_uri(server.ldapi_path)
    try:
        server.start()
    except Exception:
        server.destroy()
        raise
    try:
        yield server
    finally:
        server.destroy()


class FakeEnv:
    container_masters = DN(('cn', 'masters'), ('cn', 'ipa'), ('cn', 'etc'))
    basedn = DN(BASEDN)
    host = 'ca1.ipa.test'


class FakeAPI:
    env = FakeEnv()


def test_ca_and_kra_roles_map_to_ipa_ca():
    assert masters.SERVICE_LIST['CA'].systemd_name == 'ipa-ca'
    assert masters.SERVICE_LIST['KRA'].systemd_name == 'ipa-ca'
    assert masters.SERVICE_LIST['CA'].startorder == 50
    assert masters.SERVICE_LIST['KRA'].startorder == 51
    assert 'pki-tomcatd' not in {
        s.systemd_name for s in masters.SERVICES}


def test_flag_names_equal_the_ca_constants():
    assert masters.CRL_GENERATION_MASTER == \
        constants.CONFIG_CRL_GENERATION_MASTER
    assert masters.NG_CA == constants.CONFIG_NG_CA
    assert masters.CA_RENEWAL_MASTER == constants.CONFIG_CA_RENEWAL_MASTER


# ---------------------------------------------------------------------------
# against 389-ds
# ---------------------------------------------------------------------------

def _add_server(server, fqdn, services):
    with server.admin() as conn:
        conn.add_s('cn=%s,%s' % (fqdn, MASTERS_DN), [
            ('objectClass', [b'top', b'nsContainer']),
            ('cn', [fqdn.encode()])])
        for service, flags in services.items():
            attrs = [('objectClass', [b'top', b'nsContainer',
                                      b'ipaConfigObject']),
                     ('cn', [service.encode()])]
            if flags:
                attrs.append(('ipaConfigString',
                              [f.encode() for f in flags]))
            conn.add_s('cn=%s,cn=%s,%s' % (service, fqdn, MASTERS_DN),
                       attrs)


@pytest.fixture
def topology(ldap_server):
    # the base DIT (o=ipaca and the main suffix containers, including an
    # empty cn=masters)
    ldap_server.reset()
    client = ipaldap.LDAPClient(ldap_server.uri)
    client.external_bind()
    pool = ldap_server.make_pool()
    config = config_mod.load_config(
        None, default_conf=None, overrides={'global': {
            'realm': 'IPA.TEST', 'domain': 'ipa.test',
            'host': 'ca1.ipa.test', 'basedn': BASEDN,
            'ldap_uri': ldap_server.uri, 'dogtag_timezone': 'UTC'}})
    roles = ServerRoles(pool, config)
    try:
        yield ldap_server, client, roles
    finally:
        pool.close()
        client.close()
        ldap_server.reset()


#: role flags of every server in the comparison topologies
_FLAG_SETS = (
    (),
    ('enabledService', 'ngCA'),
    ('hiddenService', 'NGCA', 'crlGenerationMaster'),
    ('configuredService', 'CRLGENERATIONMASTER'),
    ('enabledService', 'caRenewalMaster'),
)


@pytest.mark.parametrize('flags', list(itertools.product(_FLAG_SETS,
                                                         repeat=2)))
def test_helpers_equal_server_roles(topology, flags):
    server, client, roles = topology
    for index, values in enumerate(flags):
        _add_server(server, 'Ca%d.ipa.test' % index, {
            'CA': list(values), 'KRA': ['enabledService']})
    _add_server(server, 'dns1.ipa.test', {'DNS': ['enabledService',
                                                  'ngCA']})
    api = FakeAPI()
    assert masters.find_crl_generation_masters(client, api) == \
        roles.crl_generation_masters()
    assert masters.find_ng_ca_servers(client, api) == roles.ng_ca_servers()
    assert masters.find_dogtag_ca_servers(client, api) == \
        roles.dogtag_ca_servers()
    for index in range(len(flags)):
        fqdn = 'ca%d.ipa.test' % index
        assert masters.is_crl_generation_master(fqdn, client, api) == \
            roles.is_crl_generation_master(fqdn)
        assert masters.is_ng_ca_server(fqdn, client, api) == \
            (fqdn in roles.ng_ca_servers())


def test_set_crl_generation_master(topology):
    server, client, roles = topology
    _add_server(server, 'ca1.ipa.test', {
        'CA': ['enabledService', 'caRenewalMaster', 'ngCA']})
    _add_server(server, 'ipa2.ipa.test', {'DNS': ['enabledService']})
    api = FakeAPI()
    assert masters.set_crl_generation_master('ca1.ipa.test', True,
                                             client, api) is True
    assert masters.set_crl_generation_master('ca1.ipa.test', True,
                                             client, api) is False
    assert roles.crl_generation_masters() == ['ca1.ipa.test']
    entry = client.get_entry(
        DN(('cn', 'CA'), ('cn', 'ca1.ipa.test'), MASTERS_DN),
        ['ipaConfigString'])
    assert sorted(entry['ipaConfigString']) == sorted([
        'enabledService', 'caRenewalMaster', 'ngCA', 'crlGenerationMaster'])
    assert masters.set_crl_generation_master('ca1.ipa.test', False,
                                             client, api) is True
    assert masters.set_crl_generation_master('ca1.ipa.test', False,
                                             client, api) is False
    assert roles.crl_generation_masters() == []
    with pytest.raises(errors.NotFound):
        masters.set_crl_generation_master('ipa2.ipa.test', True, client,
                                          api)
    # a flag written in another case is found and removed
    with server.admin() as conn:
        conn.modify_s('cn=CA,cn=ca1.ipa.test,%s' % MASTERS_DN,
                      [(ldap.MOD_ADD, 'ipaConfigString',
                        [b'CRLgenerationMASTER'])])
    assert masters.is_crl_generation_master('ca1.ipa.test', client, api)
    assert masters.set_crl_generation_master('ca1.ipa.test', False,
                                             client, api) is True
    assert not roles.is_crl_generation_master('ca1.ipa.test')


def test_empty_topology(topology):
    _server, client, _roles = topology
    api = FakeAPI()
    assert masters.find_crl_generation_masters(client, api) == []
    assert masters.find_ng_ca_servers(client, api) == []
    assert masters.find_dogtag_ca_servers(client, api) == []
    assert not masters.is_ng_ca_server('ca1.ipa.test', client, api)
