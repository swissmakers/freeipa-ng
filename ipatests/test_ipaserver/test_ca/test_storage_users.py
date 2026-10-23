#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.storage.users` (design 8.8, 10.2, 13.10)."""

import ldap
import pytest

from ipapython.dn import DN

from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage.users import (
    UserRepository, certificate_description)
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    golden_attr, golden_records, ipaca_config_factory,
    make_leaf_certificate)

pytestmark = pytest.mark.ldapserver

RA_SUBJECT = 'CN=IPA RA,O=IPA.TEST'


@pytest.fixture
def users(ipaca_conn, ipaca_config_factory):
    return UserRepository(ipaca_conn, ipaca_config_factory())


@pytest.fixture
def kra_users(ipaca_conn, ipaca_config_factory):
    return UserRepository(ipaca_conn, ipaca_config_factory(),
                          suffix=constants.KRA_SUFFIX)


def test_containers(users, kra_users):
    assert users.people_dn == DN('ou=people,o=ipaca')
    assert users.groups_dn == DN('ou=groups,o=ipaca')
    assert kra_users.people_dn == DN('ou=people,o=kra,o=ipaca')


def test_add_user_and_lookup(users, ca_keypair, ldap_server):
    serial = 139359473547745650451762826171392699859
    cert = make_leaf_certificate(ca_keypair, subject=RA_SUBJECT,
                                 serial=serial)
    user = users.add_user('ipara', constants.USER_TYPE_AGENT, cert_der=cert)
    assert user.uid == 'ipara'
    assert user.certificates == (cert,)
    assert user.descriptions == (
        '2;139359473547745650451762826171392699859;'
        'CN=Certificate Authority,O=IPA.TEST;CN=IPA RA,O=IPA.TEST',)
    assert user.user_state == '1' and user.is_enabled
    raw = ldap_server.entry(user.dn)
    assert sorted(raw['objectClass']) == sorted(
        v.encode() for v in constants.OC_CMS_USER)
    # plain attribute name, as Dogtag's UGSubsystem reads it
    assert raw['userCertificate'] == [cert]
    assert 'userCertificate;binary' not in raw
    with pytest.raises(errors.EntryExists):
        users.add_user('ipara', constants.USER_TYPE_AGENT)
    for group in (constants.GROUP_CERT_MANAGER_AGENTS,
                  constants.GROUP_REGISTRATION_MANAGER_AGENTS):
        users.add_member(group, user.dn)
        users.add_member(group, user.dn)
    found = users.find_by_certificate(cert)
    assert found.uid == 'ipara'
    assert found.groups == {constants.GROUP_CERT_MANAGER_AGENTS,
                            constants.GROUP_REGISTRATION_MANAGER_AGENTS}
    assert users.get('ipara').groups == found.groups
    assert users.get('ipara', with_groups=False).groups == frozenset()
    users.remove_member(constants.GROUP_CERT_MANAGER_AGENTS, user.dn)
    users.remove_member(constants.GROUP_CERT_MANAGER_AGENTS, user.dn)
    assert users.groups_of(user.dn) == {
        constants.GROUP_REGISTRATION_MANAGER_AGENTS}


def test_certificate_mapping_is_exact(users, ca_keypair, ca_keypair_factory):
    serial = 4242
    cert = make_leaf_certificate(ca_keypair, subject=RA_SUBJECT,
                                 serial=serial)
    users.add_user('ipara', constants.USER_TYPE_AGENT, cert_der=cert)
    # same serial, issuer and subject (so the same description) but a
    # different certificate: no mapping (no subject-DN matching, G2/G15)
    forged = make_leaf_certificate(ca_keypair, subject=RA_SUBJECT,
                                   serial=serial, days=30)
    assert certificate_description(forged) == \
        certificate_description(cert)
    assert users.find_by_certificate(forged) is None
    other_ca = ca_keypair_factory(subject='CN=Other CA,O=IPA.TEST')
    assert users.find_by_certificate(make_leaf_certificate(
        other_ca, subject=RA_SUBJECT, serial=serial)) is None
    with pytest.raises(errors.CAValueError):
        users.find_by_certificate(b'garbage')


def test_ambiguous_mapping_is_rejected(users, ca_keypair):
    cert = make_leaf_certificate(ca_keypair, subject='CN=CA Subsystem,'
                                 'O=IPA.TEST', serial=777)
    users.add_user('pkidbuser', constants.USER_TYPE_AGENT, cert_der=cert)
    assert users.find_by_certificate(cert).uid == 'pkidbuser'
    users.add_user('CA-ca1.ipa.test-8443', constants.USER_TYPE_AGENT,
                   cert_der=cert)
    assert users.find_by_certificate(cert) is None


def test_disabled_user_is_ignored(users, ca_keypair, ldap_server):
    cert = make_leaf_certificate(ca_keypair, subject=RA_SUBJECT, serial=1)
    user = users.add_user('agent1', constants.USER_TYPE_AGENT,
                          cert_der=cert)
    with ldap_server.admin() as conn:
        conn.modify_s(str(user.dn), [(ldap.MOD_REPLACE, 'userstate',
                                      [b'0'])])
    assert users.find_by_certificate(cert) is None
    with ldap_server.admin() as conn:
        conn.modify_s(str(user.dn), [(ldap.MOD_DELETE, 'userstate', None)])
    assert users.find_by_certificate(cert).uid == 'agent1'


def test_add_certificate_renewal(users, ca_keypair):
    old = make_leaf_certificate(ca_keypair, subject=RA_SUBJECT, serial=10)
    new = make_leaf_certificate(ca_keypair, subject=RA_SUBJECT, serial=11)
    users.add_user('ipara', constants.USER_TYPE_AGENT, cert_der=old)
    users.add_certificate('ipara', new)
    users.add_certificate('ipara', new)
    user = users.get('ipara')
    assert sorted(user.certificates) == sorted([old, new])
    assert user.descriptions == (certificate_description(new),)
    assert users.find_by_certificate(new).uid == 'ipara'
    # Dogtag semantics: only the current description maps
    assert users.find_by_certificate(old) is None


def test_kra_suffix(kra_users, users, ca_keypair):
    cert = make_leaf_certificate(ca_keypair, subject=RA_SUBJECT, serial=5)
    kra_users.add_user('ipakra', constants.USER_TYPE_UNDEFINED,
                       cert_der=cert, full_name='IPA KRA User')
    kra_users.add_member(constants.GROUP_DRM_AGENTS,
                         kra_users.get('ipakra').dn)
    found = kra_users.find_by_certificate(cert)
    assert found.uid == 'ipakra' and found.full_name == 'IPA KRA User'
    assert found.groups == {constants.GROUP_DRM_AGENTS}
    assert users.find_by_certificate(cert) is None


def test_groups_and_acls(users, ldap_server):
    users.ensure_group('Test Group', 'A test group')
    users.ensure_group('Test Group', 'A test group')
    assert ldap_server.entry(DN(('cn', 'Test Group'), users.groups_dn))[
        'description'] == [b'A test group']
    acls = ['certServer.ca.authorities:list,read:allow (list,read) '
            'user="anybody":Anybody may list and read lightweight '
            'authorities', 'certServer.x:read:allow (read) user="x":x']
    users.add_resource_acls(acls)
    users.add_resource_acls(acls[:1] + ['certServer.y:read:allow (read) '
                                        'user="y":y'])
    raw = ldap_server.entry('cn=aclResources,o=ipaca')
    assert len(raw['resourceACLS']) == 3
    with pytest.raises(errors.CAValueError):
        users.add_resource_acls([''])
    with pytest.raises(errors.CAValueError):
        users.ensure_group('x\nbad', 'd')
    with pytest.raises(errors.CAValueError):
        users.get('bad uid')
    with pytest.raises(errors.CAValueError):
        users.add_user('u1', 'superType')
    with pytest.raises(errors.EntryNotFound):
        users.get('nobody')


def test_golden_agents(ldap_server, ipaca_config_factory):
    """The RA certificate maps to ipara/ipakra; the subsystem
    certificate (three Dogtag users) is ambiguous (design 10.2)."""
    ldap_server.reset(ipaca_base=False)
    ldap_server.load_ldif([
        (dn, attrs) for dn, attrs in golden_records('ldif/o=ipaca.ldif')
        if 'ou=people' in dn.lower() or 'ou=groups' in dn.lower() or
        dn.lower() == 'o=kra,o=ipaca'])
    pool = ldap_server.make_pool()
    try:
        config = ipaca_config_factory()
        users = UserRepository(pool, config)
        kra_users = UserRepository(pool, config,
                                   suffix=constants.KRA_SUFFIX)
        ra_cert = subsystem_cert = None
        for dn, attrs in golden_records('ldif/o=ipaca.ldif', 'cmsuser'):
            if dn.lower().startswith('uid=ipara,'):
                ra_cert = golden_attr(attrs, 'userCertificate')[0]
            if dn.lower().startswith('uid=pkidbuser,'):
                subsystem_cert = golden_attr(attrs, 'userCertificate')[0]
        ipara = users.find_by_certificate(ra_cert)
        assert ipara.uid == 'ipara'
        assert constants.GROUP_CERT_MANAGER_AGENTS in ipara.groups
        assert constants.GROUP_REGISTRATION_MANAGER_AGENTS in ipara.groups
        ipakra = kra_users.find_by_certificate(ra_cert)
        assert ipakra.uid == 'ipakra' and ipakra.user_state is None
        assert ipakra.user_type == 'undefined'
        assert constants.GROUP_DRM_AGENTS in ipakra.groups
        assert users.find_by_certificate(subsystem_cert) is None
    finally:
        pool.close()
        ldap_server.reset()
