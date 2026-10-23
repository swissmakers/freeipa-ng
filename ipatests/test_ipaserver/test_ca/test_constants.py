#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.constants`."""

import pytest

from ipapython.dn import DN

from ipaserver.ca import constants as c


def test_nicknames_match_dogtag():
    assert c.CA_SIGNING_NICKNAME == 'caSigningCert cert-pki-ca'
    assert c.OCSP_SIGNING_NICKNAME == 'ocspSigningCert cert-pki-ca'
    assert c.KRA_TRANSPORT_NICKNAME == 'transportCert cert-pki-kra'
    assert set(c.CA_TRACKING_REQS) >= set(c.CA_SYSTEM_NICKNAMES)
    assert set(c.KRA_TRACKING_REQS) == set(c.KRA_SYSTEM_NICKNAMES)


def test_lwca_nickname():
    aid = '8F3D9FA3-6364-40BA-BC42-D0E7E5AEF3A5'
    assert c.lwca_nickname(aid) == \
        'caSigningCert cert-pki-ca 8f3d9fa3-6364-40ba-bc42-d0e7e5aef3a5'
    for bad in ('', 'host-authority', None, 'x' * 36):
        with pytest.raises(ValueError):
            c.lwca_nickname(bad)


def test_split_token_nickname():
    assert c.split_token_nickname('caSigningCert cert-pki-ca') == \
        (None, 'caSigningCert cert-pki-ca')
    assert c.split_token_nickname('hsm1:caSigningCert cert-pki-ca') == \
        ('hsm1', 'caSigningCert cert-pki-ca')
    for bad in ('', ':nick', 'tok:'):
        with pytest.raises(ValueError):
            c.split_token_nickname(bad)


def test_dit():
    assert c.CERT_REPOSITORY_DN == DN(
        'ou=certificateRepository,ou=ca,o=ipaca')
    assert c.MASTER_CRL_DN == DN(
        'cn=MasterCRL,ou=crlIssuingPoints,ou=ca,o=ipaca')
    assert c.KEY_REPOSITORY_DN == DN(
        'ou=keyRepository,ou=kra,o=kra,o=ipaca')
    assert c.RA_AGENT_DN == DN('uid=ipara,ou=People,o=ipaca')
    assert c.security_domain_list_dn('kra') == DN(
        'cn=KRAList,ou=Security Domain,o=ipaca')
    with pytest.raises(ValueError):
        c.security_domain_list_dn('XYZ')


def test_main_suffix_helpers():
    basedn = DN('dc=ipa,dc=test')
    assert c.master_service_dn('ca1.ipa.test', c.SERVICE_CA, basedn) == \
        DN('cn=CA,cn=ca1.ipa.test,cn=masters,cn=ipa,cn=etc,dc=ipa,dc=test')
    assert c.service_principal_dn('ca1.ipa.test', 'IPA.TEST', basedn) == \
        DN(('krbprincipalname', 'ipa-ca/ca1.ipa.test@IPA.TEST'),
           'cn=services,cn=accounts,dc=ipa,dc=test')
    assert c.acme_user_uid('CA1.ipa.test') == 'acme-ca1.ipa.test'


def test_object_classes_exact():
    assert c.OC_CERT_RECORD == ('top', 'certificateRecord')
    assert c.OC_REQUEST_RECORD == ('top', 'request', 'extensibleObject')
    assert c.OC_KEY_RECORD == ('top', 'keyRecord')
    assert c.OC_CRL_RECORD == ('top', 'crlIssuingPointRecord')


@pytest.mark.parametrize('value,code', [
    (0, 0), ('Unspecified', 0), ('key_compromise', 1),
    ('CERTIFICATE_HOLD', 6), ('Remove_from_CRL', 8), ('10', 10),
    (' AA_Compromise ', 10),
])
def test_revocation_reason_code(value, code):
    assert c.revocation_reason_code(value) == code


@pytest.mark.parametrize('value', [7, '7', 11, -1, 'nope', None, True, 1.0,
                                   '010'])
def test_revocation_reason_invalid(value):
    with pytest.raises(ValueError):
        c.revocation_reason_code(value)


def test_revocation_reason_label():
    assert c.revocation_reason_label(4) == 'Superseded'
    assert c.revocation_reason_label('certificate_hold') == \
        'Certificate_Hold'


def test_brace_oids():
    assert c.oid_to_brace(c.OID_AES128_CBC) == '{2 16 840 1 101 3 4 1 2}'
    assert c.brace_to_oid('{2 16 840 1 101 3 4 1 2}') == c.OID_AES128_CBC
    assert c.brace_to_oid('{ 1 2 840 113549 3 7 }') == c.OID_DES_EDE3_CBC
    assert c.brace_to_oid(c.OID_DES_EDE3_CBC) == c.OID_DES_EDE3_CBC
    for bad in ('{}', '{1}', '1.', 'x', None, '{1 2 a}'):
        with pytest.raises(ValueError):
            c.brace_to_oid(bad)
    with pytest.raises(ValueError):
        c.oid_to_brace('{1 2}')


def test_profile_ids():
    assert c.PROFILE_ID_PATTERN.match('caIPAserviceCert')
    assert not c.PROFILE_ID_PATTERN.match('1abc')
    assert not c.PROFILE_ID_PATTERN.match('a-b')
    assert c.AUTHENTICATOR_GROUPS[c.AUTH_RA_CERT] == \
        'Registration Manager Agents'
    assert c.DOGTAG_COMPAT_VERSION.replace('.', '').isdigit()


def test_curve_aliases_unique():
    seen = set()
    for aliases in c.CURVE_ALIASES.values():
        for alias in aliases:
            assert alias == alias.lower()
            assert alias not in seen
            seen.add(alias)


def test_revocation_reason_lenient():
    assert c.revocation_reason_code_lenient('Bogus') == 0
    assert c.revocation_reason_code_lenient(7) == 0
    assert c.revocation_reason_code_lenient('Superseded') == 4


def test_acme_objectclasses_without_top():
    for oc in (c.OC_ACME_NONCE, c.OC_ACME_ACCOUNT, c.OC_ACME_ORDER,
               c.OC_ACME_AUTHORIZATION, c.OC_ACME_CHALLENGE_HTTP01,
               c.OC_ACME_CHALLENGE_DNS01):
        assert 'top' not in oc


def test_dogtag_version_matches_oracle(golden):
    import json
    data = json.loads(golden.read_text('rest/info/01-pki-v2-info.json'))
    assert data['response']['body']['Version'] == c.DOGTAG_COMPAT_VERSION


def test_revision2_constants():
    """Constants added by design revision 2 (sections 7.1, 8.13, 10.4)."""
    assert c.CONFIG_NG_CA == 'ngCA'
    assert c.OID_MS_EXTENSION_REQUEST == '1.3.6.1.4.1.311.2.1.14'
    assert c.EXTENSION_REQUEST_OIDS == (
        '1.2.840.113549.1.9.14', '1.3.6.1.4.1.311.2.1.14')
    assert c.AUTHMGR_PASSWD_USERDB == 'passwdUserDBAuthMgr'
    assert c.AUTHMGR_CERT_USERDB == 'certUserDBAuthMgr'


def test_auth_manager_names_match_golden(golden):
    """The ACME and LWCA requests of the oracle use these names."""
    acme = golden.read_text('requests/enrollment-acme.ldif')
    assert ('extdata-auth--005ftoken--002eauthmgrinstname: %s'
            % c.AUTHMGR_PASSWD_USERDB) in acme
    lwca = golden.read_text('requests/enrollment-lwca-caCACert.ldif')
    assert ('extdata-auth--005ftoken--002eauthmgrinstname: %s'
            % c.AUTHMGR_CERT_USERDB) in lwca
