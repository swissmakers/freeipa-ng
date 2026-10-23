#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Self-tests of the shared 389-ds fixture (``ldapserver.py``, 20.1.3)."""

import ldap
import pytest

from ipapython.dn import DN

from ipaserver.ca import constants
from ipatests.test_ipaserver.test_ca import ldapserver

pytestmark = pytest.mark.ldapserver


def _schema(server):
    with server.admin() as conn:
        result = conn.search_s('cn=schema', ldap.SCOPE_BASE,
                               '(objectClass=*)',
                               ['objectClasses', 'attributeTypes'])
    attrs = result[0][1]
    return (b'\n'.join(attrs['objectClasses']).lower(),
            b'\n'.join(attrs['attributeTypes']).lower())


def test_dogtag_and_ipa_schema_loaded(ldap_server):
    classes, types = _schema(ldap_server)
    for name in ('certificaterecord', 'request', 'keyrecord',
                 'crlissuingpointrecord', 'repository', 'certprofile',
                 'authority', 'cmsuser', 'certacls', 'pkisecuritydomain',
                 'pkisubsystem', 'acmeaccount', 'acmechallengedns01',
                 'ipaconfigobject', 'ipaca'):
        assert b"name '%s'" % name.encode() in classes, name
    for name in ('serialno', 'revinfo', 'metainfo', 'authorityserial',
                 'certprofileconfig', 'acmecreated', 'shrtok',
                 'ipaconfigstring', 'ipacarandomserialnumberversion'):
        assert b"name '%s'" % name.encode() in types, name


def test_usn_and_ldapi(ldap_server, ipaca_conn):
    with ipaca_conn.connection() as client:
        result = client.conn.search_s(str(constants.CERT_REPOSITORY_DN),
                                      ldap.SCOPE_BASE, '(objectClass=*)',
                                      ['entryUSN'])
        assert int(result[0][1]['entryUSN'][0]) >= 0
    assert ldap_server.uri.startswith('ldapi://%2F')


def test_base_dit_is_the_oracle_layout(ldap_server):
    ldap_server.reset()
    for dn in (constants.CERT_REPOSITORY_DN, constants.CA_REQUESTS_DN,
               constants.CRL_ISSUING_POINTS_DN, constants.PROFILES_DN,
               constants.AUTHORITIES_DN, constants.KEY_REPOSITORY_DN,
               constants.ACME_CONFIG_DN, constants.ACME_CHALLENGES_DN,
               constants.security_domain_list_dn('KRA'),
               DN(('cn', constants.GROUP_CERT_MANAGER_AGENTS),
                  constants.GROUPS_DN),
               DN(('cn', constants.GROUP_DRM_AGENTS),
                  constants.KRA_GROUPS_DN),
               DN(constants.MASTERS_CONTAINER, ldapserver.BASEDN)):
        assert ldap_server.entry(dn) is not None, dn
    repo = ldap_server.entry(constants.CERT_REPOSITORY_DN)
    assert sorted(repo['objectClass']) == [b'repository', b'top']
    assert ldap_server.entry(constants.ACME_CONFIG_DN).get(
        'acmeEnabled') is None
    group = ldap_server.entry(DN(('cn', constants.GROUP_CERT_MANAGER_AGENTS),
                                 constants.GROUPS_DN))
    assert 'uniqueMember' not in group


def test_reset_restores_changes(ldap_server):
    ldap_server.reset()
    with ldap_server.admin() as conn:
        conn.add_s('cn=1,' + str(constants.CERT_REPOSITORY_DN), [
            ('objectClass', [b'top', b'certificateRecord']),
            ('cn', [b'1'])])
        conn.modify_s(str(constants.ACME_CONFIG_DN), [
            (ldap.MOD_ADD, 'acmeEnabled', [b'TRUE'])])
        conn.delete_s(str(constants.PROFILES_DN))
    ldap_server.reset()
    assert ldap_server.entry('cn=1,' + str(constants.CERT_REPOSITORY_DN)) \
        is None
    assert 'acmeEnabled' not in ldap_server.entry(constants.ACME_CONFIG_DN)
    assert ldap_server.entry(constants.PROFILES_DN) is not None


def test_load_golden(ldap_server):
    ldap_server.reset(ipaca_base=False)
    try:
        assert ldap_server.entry(constants.CERT_REPOSITORY_DN) is None
        added = ldap_server.load_golden('ldif/o=ipaca.ldif')
        assert added == 396
        assert ldap_server.load_golden('ldif/o=ipaca.ldif') == 0
        with pytest.raises(ValueError):
            ldap_server.load_golden('../conftest.py')
    finally:
        ldap_server.reset()


def test_safety_gate(monkeypatch):
    assert ldapserver.in_container()
    monkeypatch.setenv(ldapserver.DISABLE_ENV, '1')
    assert ldapserver.unavailable_reason() == '%s=1' % ldapserver.DISABLE_ENV
