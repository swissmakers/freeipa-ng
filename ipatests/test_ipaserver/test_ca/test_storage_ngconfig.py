#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.storage.ngconfig` (design 8.13, 13.14)."""

import ldap
import pytest

from ipapython.dn import DN

from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage.ngconfig import CAMirror, ServerRoles
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    BASEDN, ipaca_config_factory)

pytestmark = pytest.mark.ldapserver


@pytest.fixture
def roles(ipaca_conn, ipaca_config_factory):
    return ServerRoles(ipaca_conn, ipaca_config_factory())


@pytest.fixture
def mirror(ipaca_conn, ipaca_config_factory):
    return CAMirror(ipaca_conn, ipaca_config_factory())


def _add_server(server, fqdn, services):
    """Add ``cn=<fqdn>,cn=masters`` and role entries (like IPA)."""
    masters = 'cn=masters,cn=ipa,cn=etc,%s' % BASEDN
    with server.admin() as conn:
        conn.add_s('cn=%s,%s' % (fqdn, masters), [
            ('objectClass', [b'top', b'nsContainer',
                             b'ipaReplTopoManagedServer',
                             b'ipaSupportedDomainLevelConfig',
                             b'ipaConfigObject']),
            ('cn', [fqdn.encode()]), ('ipaReplTopoManagedSuffix',
                                      [BASEDN.encode()]),
            ('ipaMinDomainLevel', [b'1']), ('ipaMaxDomainLevel', [b'1'])])
        for service, flags in services.items():
            attrs = [('objectClass', [b'top', b'nsContainer',
                                      b'ipaConfigObject']),
                     ('cn', [service.encode()])]
            if flags:
                attrs.append(('ipaConfigString',
                              [f.encode() for f in flags]))
            conn.add_s('cn=%s,cn=%s,%s' % (service, fqdn, masters), attrs)


def test_flags(roles, ldap_server):
    _add_server(ldap_server, 'ca1.ipa.test', {
        'CA': [constants.CONFIG_ENABLED_SERVICE,
               constants.CONFIG_CA_RENEWAL_MASTER],
        'KRA': [constants.CONFIG_ENABLED_SERVICE]})
    _add_server(ldap_server, 'ca2.ipa.test', {
        'CA': [constants.CONFIG_HIDDEN_SERVICE]})
    _add_server(ldap_server, 'ipa3.ipa.test', {'DNS': ['enabledService']})
    assert set(roles.ca_servers()) == {'ca1.ipa.test', 'ca2.ipa.test'}
    assert not roles.is_crl_generation_master('ca2.ipa.test')
    roles.set_crl_generation_master('ca2.ipa.test', True)
    roles.set_crl_generation_master('ca2.ipa.test', True)
    assert roles.is_crl_generation_master('ca2.ipa.test')
    assert roles.crl_generation_masters() == ['ca2.ipa.test']
    roles.set_crl_generation_master('ca2.ipa.test', False)
    roles.set_crl_generation_master('ca2.ipa.test', False)
    assert roles.crl_generation_masters() == []
    with pytest.raises(errors.EntryNotFound):
        roles.set_crl_generation_master('ipa3.ipa.test', True)
    # values are matched case-insensitively
    with ldap_server.admin() as conn:
        conn.modify_s('cn=CA,cn=ca2.ipa.test,cn=masters,cn=ipa,cn=etc,'
                      + BASEDN, [(ldap.MOD_ADD, 'ipaConfigString',
                                  [b'CRLGENERATIONMASTER'])])
    assert roles.is_crl_generation_master('ca2.ipa.test')
    roles.set_crl_generation_master('ca2.ipa.test', False)
    assert not roles.is_crl_generation_master('ca2.ipa.test')


def test_ng_markers_and_lwca_renewer(roles, ldap_server):
    _add_server(ldap_server, 'dogtag.ipa.test', {
        'CA': [constants.CONFIG_ENABLED_SERVICE,
               constants.CONFIG_CA_RENEWAL_MASTER]})
    _add_server(ldap_server, 'ng2.ipa.test', {
        'CA': [constants.CONFIG_HIDDEN_SERVICE],
        'KRA': [constants.CONFIG_HIDDEN_SERVICE]})
    _add_server(ldap_server, 'ng1.ipa.test', {
        'CA': [constants.CONFIG_CONFIGURED_SERVICE]})
    assert roles.lwca_renewer() is None
    for fqdn in ('ng1.ipa.test', 'ng2.ipa.test'):
        roles.set_ng_marker(fqdn, 'CA', True)
    roles.set_ng_marker('ng2.ipa.test', 'KRA', True)
    assert roles.ng_ca_servers() == ['ng1.ipa.test', 'ng2.ipa.test']
    assert roles.dogtag_ca_servers() == ['dogtag.ipa.test']
    assert constants.CONFIG_NG_CA in roles.kra_servers()['ng2.ipa.test']
    # the renewal master is a Dogtag server: smallest active ng server
    # (ng1 is only configured, not enabled or hidden)
    assert roles.lwca_renewer() == 'ng2.ipa.test'
    with ldap_server.admin() as conn:
        conn.modify_s('cn=CA,cn=ng1.ipa.test,cn=masters,cn=ipa,cn=etc,'
                      + BASEDN, [(ldap.MOD_ADD, 'ipaConfigString',
                                  [b'enabledService'])])
    assert roles.lwca_renewer() == 'ng1.ipa.test'
    # the renewal master moves to an ng server
    roles.set_ng_marker('dogtag.ipa.test', 'CA', True)
    assert roles.lwca_renewer() == 'dogtag.ipa.test'
    roles.set_ng_marker('dogtag.ipa.test', 'CA', False)
    assert roles.dogtag_ca_servers() == ['dogtag.ipa.test']
    with pytest.raises(errors.CAValueError):
        roles.set_ng_marker('ng1.ipa.test', 'DNS', True)
    with pytest.raises(errors.CAValueError):
        roles.is_crl_generation_master('bad,host')


def test_mirror(mirror, ldap_server, ca_keypair):
    with ldap_server.admin() as conn:
        conn.add_s('cn=ipa,cn=cas,cn=ca,' + BASEDN, [
            ('objectClass', [b'top', b'ipaca']), ('cn', [b'ipa']),
            ('ipaCaId', [b'8f3d9fa3-6364-40ba-bc42-d0e7e5aef3a5']),
            ('ipaCaSubjectDN', [b'CN=Certificate Authority,O=IPA.TEST']),
            ('ipaCaIssuerDN', [b'CN=Certificate Authority,O=IPA.TEST']),
            ('ipaCaRandomSerialNumberVersion', [b'3']),
            ('description', [b'IPA CA'])])
        conn.add_s('cn=caSigningCert cert-pki-ca,cn=ca_renewal,cn=ipa,'
                   'cn=etc,' + BASEDN, [
                       ('objectClass', [b'top', b'pkiuser', b'nsContainer']),
                       ('cn', [b'caSigningCert cert-pki-ca']),
                       ('userCertificate', [ca_keypair.der])])
    ipa = mirror.ipa_ca()
    assert ipa['rsn_version'] == 3 and ipa['hsm_configuration'] is None
    assert ipa['description'] == 'IPA CA'
    assert mirror.renewal_certificate('caSigningCert cert-pki-ca') == \
        ca_keypair.der
    assert mirror.renewal_certificate('ocspSigningCert cert-pki-ca') is None
    # [global] subject_base wins when configured (test config: O=IPA.TEST)
    assert mirror.subject_base() == DN('O=IPA.TEST')
    with pytest.raises(errors.CAValueError):
        mirror.renewal_certificate('bad,name')
