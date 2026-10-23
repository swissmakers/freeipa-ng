#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.storage.securitydomain` (design 8.9)."""

import pytest

from ipapython.dn import DN

from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage.base import RawEntry
from ipaserver.ca.storage.securitydomain import (
    SecurityDomainHost, SecurityDomainRepository)
from ipaserver.ca.storage.users import UserRepository
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    golden_records, ipaca_config_factory, strip_operational)

pytestmark = pytest.mark.ldapserver


@pytest.fixture
def domain(ipaca_conn, ipaca_config_factory):
    return SecurityDomainRepository(ipaca_conn, ipaca_config_factory())


def test_golden_hosts_parse():
    hosts = [SecurityDomainHost.from_entry(RawEntry(dn, attrs),
                                           dn.split(',')[1][3:-4])
             for dn, attrs in golden_records('ldif/o=ipaca.ldif',
                                             'pkiSubsystem')]
    by_id = {h.host_id: h for h in hosts}
    ca = by_id['CA dogtag1.ipa.test 443']
    assert ca.domain_manager and not ca.clone
    assert ca.unsecure_port == 80 and ca.agent_port == 443
    assert ca.subsystem_name == 'CA dogtag1.ipa.test 8443'
    kra = by_id['KRA dogtag1.ipa.test 443']
    assert not kra.domain_manager


def test_empty_domain(domain):
    info = domain.get_domain()
    assert info['name'] == constants.SECURITY_DOMAIN_NAME
    assert info['subsystems'] == {t: [] for t in
                                  constants.SECURITY_DOMAIN_TYPES}


def test_add_get_remove(domain, ldap_server):
    host = SecurityDomainHost('CA', 'ca1.ipa.test', domain_manager=False,
                              clone=True)
    domain.add_host(host)
    stored = domain.get_host('CA ca1.ipa.test 443')
    assert stored.subsystem_name == 'CA ca1.ipa.test 443'
    assert stored.clone and not stored.domain_manager
    raw = strip_operational(ldap_server.entry(
        'cn=ca1.ipa.test:443,cn=CAList,ou=Security Domain,o=ipaca'))
    assert sorted(raw['objectClass']) == [b'pkiSubsystem', b'top']
    assert raw['Clone'] == [b'TRUE'] and raw['DomainManager'] == [b'FALSE']
    assert raw['UnSecurePort'] == [b'80']
    # idempotent: a second registration replaces the attributes
    domain.add_host(SecurityDomainHost('ca', 'ca1.ipa.test',
                                       domain_manager=True, clone=False))
    stored = domain.get_host('CA ca1.ipa.test 443')
    assert stored.domain_manager and not stored.clone
    domain.add_host(SecurityDomainHost('KRA', 'ca1.ipa.test'))
    assert [h.host_id for h in domain.list_hosts()] == [
        'CA ca1.ipa.test 443', 'KRA ca1.ipa.test 443']
    assert [h.host_id for h in domain.list_hosts('kra')] == [
        'KRA ca1.ipa.test 443']
    info = domain.get_domain()
    assert [h.host for h in info['subsystems']['KRA']] == ['ca1.ipa.test']
    # 4.x delete_domain sends a lowercase type
    assert domain.remove_host('kra', 'ca1.ipa.test', 443)
    assert not domain.remove_host('kra', 'ca1.ipa.test', '443')
    with pytest.raises(errors.EntryNotFound):
        domain.get_host('KRA ca1.ipa.test 443')


def test_remove_host_removes_subsystem_user(domain, ipaca_conn,
                                            ipaca_config_factory):
    users = UserRepository(ipaca_conn, ipaca_config_factory())
    user = users.add_user('KRA-ca2.ipa.test-443',
                          constants.USER_TYPE_AGENT)
    users.add_member(constants.GROUP_SUBSYSTEM, user.dn)
    domain.add_host(SecurityDomainHost('KRA', 'ca2.ipa.test'))
    assert domain.remove_host('KRA', 'ca2.ipa.test', 443)
    with pytest.raises(errors.EntryNotFound):
        users.get('KRA-ca2.ipa.test-443')
    assert users.groups_of(user.dn) == frozenset()


def test_dogtag_host_entry_round_trip(domain, ldap_server):
    for dn, attrs in golden_records('ldif/o=ipaca.ldif', 'pkiSubsystem'):
        kind = DN(dn)[1].value[:-4]
        domain.add_host(SecurityDomainHost.from_entry(RawEntry(dn, attrs),
                                                      kind))
        stored = strip_operational(ldap_server.entry(dn))
        assert {k.lower(): sorted(v) for k, v in stored.items()} == \
            {k.lower(): sorted(v) for k, v in
             strip_operational(attrs).items()}


def test_validation(domain):
    for host_id in ('CA ca1', 'CA ca1 x y', 'XX ca1.ipa.test 443',
                    'CA ca,1 443', 'CA ca1 99999'):
        with pytest.raises(errors.CAValueError):
            domain.get_host(host_id)
    with pytest.raises(errors.CAValueError):
        domain.add_host(SecurityDomainHost('CA', 'ca1', secure_port=0))
    with pytest.raises(errors.CAValueError):
        domain.remove_host('TOKEN', 'ca1', 443)
