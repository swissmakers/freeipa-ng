#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Install primitives of the native CA (``ipaserver.ca.install``).

The first-master sequence runs end to end into an empty ``o=ipaca`` of
the throwaway 389-ds (``ldapserver.py``) with a real NSS softoken; the
result is compared with the oracle's DIT, groups, ACLs and users
(``GOLD/ldif``), every primitive is re-run (idempotency) and the engine
then issues, revokes, generates a CRL and answers OCSP on it. Further
tests cover the ACIs (negative: an ``ipa-ca/<fqdn>`` bind cannot write
the main suffix), the LDAPI autobind mapping, R-T1 zone detection and
the token and file primitives.
"""

import datetime
import os
import shutil
import stat
import subprocess
import sys
import tempfile

import ldap
import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp as crypto_ocsp

from ipapython import ipaldap
from ipapython.dn import DN

from ipaserver.ca import config as config_mod
from ipaserver.ca import constants, errors, install
from ipaserver.ca.clock import FixedClock
from ipaserver.ca.storage.connection import BIND_SIMPLE, LDAPConnectionPool
from ipaserver.ca.token import nss
from ipaserver.ca.x509 import names

from ipatests.test_ipaserver.test_ca import conftest
from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca import test_token_helpers as tok
from ipatests.test_ipaserver.test_ca.ldapserver import (
    GOLDEN_DIR, SCHEMA_DIR, golden_attr, golden_records, strip_operational)
from ipatests.test_ipaserver.test_ca.test_install_data import (
    NG_DOGTAG_DIR, NG_PROFILE_DIR, require_tree)
from ipatests.test_ipaserver.test_ca.test_profile_support import (
    IPA_PROFILE_DIR, TEMPLATE_VALUES)

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 10, 23, 12, 0, 0, tzinfo=UTC)
FQDN = conftest.TEST_HOST
BASEDN = conftest.TEST_BASEDN
REALM = conftest.TEST_REALM
SUBJECT_BASE = conftest.TEST_SUBJECT_BASE
CA_SUBJECT = conftest.TEST_CA_SUBJECT
PRINCIPAL_DN = constants.service_principal_dn(FQDN, REALM, DN(BASEDN))
PRINCIPAL_PASSWORD = 'Throwaway.Principal.1'
#: objectClasses whose entries are records, not DIT containers
_RECORD_CLASSES = frozenset((
    'certificaterecord', 'request', 'keyrecord', 'certprofile', 'authority',
    'cmsuser', 'acmeaccount', 'acmeorder', 'acmeauthorization',
    'acmechallenge', 'crlissuingpointrecord', 'pkisubsystem', 'pkirange',
    'securitydomainsessionentry', 'certacls', 'groupofuniquenames'))


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _classes(attrs):
    return {v.decode().lower() for v in golden_attr(attrs, 'objectClass')}


def golden_containers():
    """``{DN: objectClass set}`` of the oracle's o=ipaca containers."""
    result = {}
    for dn, attrs in golden_records('ldif/o=ipaca.ldif'):
        classes = _classes(attrs)
        if classes & _RECORD_CLASSES:
            continue
        result[DN(dn)] = classes
    return result


def entries_below(server, base, scope=ldap.SCOPE_SUBTREE,
                  filterstr='(objectClass=*)', attrs=None):
    with server.admin() as conn:
        try:
            return conn.search_s(str(base), scope, filterstr, attrs)
        except ldap.NO_SUCH_OBJECT:
            return []


def add_principal(server):
    """The ``ipa-ca/<fqdn>`` service entry (with a test password)."""
    with server.admin() as conn:
        try:
            conn.add_s(str(PRINCIPAL_DN), [
                ('objectClass', [b'top', b'nsContainer', b'krbPrincipal',
                                 b'krbPrincipalAux', b'extensibleObject']),
                ('cn', [b'ipa-ca']),
                ('krbPrincipalName',
                 [str(PRINCIPAL_DN[0].value).encode()]),
                ('userPassword', [PRINCIPAL_PASSWORD.encode()])])
        except ldap.ALREADY_EXISTS:
            pass


def add_main_suffix_entries(server):
    """cn=ipaConfig, cn=ipa,cn=cas,cn=ca and the role entries of FQDN."""
    with server.admin() as conn:
        for dn, attrs in (
                ('cn=ipaConfig,cn=etc,%s' % BASEDN, [
                    ('objectClass', [b'top', b'nsContainer',
                                     b'extensibleObject']),
                    ('cn', [b'ipaConfig']),
                    ('ipaCertificateSubjectBase', [SUBJECT_BASE.encode()])]),
                ('cn=ipa,cn=cas,cn=ca,%s' % BASEDN, [
                    ('objectClass', [b'top', b'ipaca']),
                    ('cn', [b'ipa']), ('ipaCaId', [b'00000000']),
                    ('ipaCaSubjectDN', [CA_SUBJECT.encode()]),
                    ('ipaCaIssuerDN', [CA_SUBJECT.encode()]),
                    ('ipaCaRandomSerialNumberVersion', [b'3'])])):
            try:
                conn.add_s(dn, attrs)
            except ldap.ALREADY_EXISTS:
                pass
    for service in ('CA', 'KRA'):
        try:
            sup.add_master(server, FQDN, service=service,
                           flags=('enabledService', 'caRenewalMaster')
                           if service == 'CA' else ('enabledService',))
        except ldap.ALREADY_EXISTS:
            pass


def nss_config(ca_config_factory, ldap_server, **sections):
    overrides = {'global': {'ldap_uri': ldap_server.uri,
                            'dogtag_timezone': 'UTC'}}
    for name, values in sections.items():
        overrides.setdefault(name, {}).update(values)
    return ca_config_factory(overrides)


class Installed:
    """Result of the first-master sequence."""

    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


def run_first_master(server, config, pool, token, profile_dir):
    """The ng first-master sequence (orchestration order)."""
    counts = {}
    counts['schema'] = install.install_schema(pool, data_dir=NG_DOGTAG_DIR)
    counts['dit'] = install.create_dit(pool, config, with_kra=True)
    counts['indexes'] = install.create_indexes(pool)
    counts['groups'] = install.create_default_groups(pool, with_kra=True)
    counts['acls'] = install.add_acl_resources(pool, with_kra=True,
                                               data_dir=NG_DOGTAG_DIR)
    key = install.generate_ca_key(token, key_size=2048)
    ca_der = install.create_self_signed_ca(token, key, CA_SUBJECT,
                                           'SHA256withRSA', now=NOW)
    install.import_ca_certificate(token, ca_der, now=NOW)
    runtime = sup.make_runtime(config, pool, token, FixedClock(NOW))
    host = install.create_host_authority(runtime)
    counts['ca_record'] = install.record_ca_certificate(runtime, ca_der)
    counts['profiles'] = install.import_profiles(runtime, profile_dir, None)
    counts['ipa_profiles'] = install.import_profiles(
        runtime, IPA_PROFILE_DIR, TEMPLATE_VALUES)
    system = install.issue_system_certificates(runtime, SUBJECT_BASE,
                                               kra=True)
    ra_der = install.issue_ra_agent_certificate(runtime, SUBJECT_BASE,
                                                now=NOW)
    install.create_agent(pool, constants.RA_AGENT_UID, ra_der,
                         install.RA_AGENT_GROUPS)
    install.create_agent(pool, constants.KRA_AGENT_UID, ra_der,
                         [constants.GROUP_DRM_AGENTS],
                         user_type=constants.USER_TYPE_UNDEFINED,
                         suffix=constants.KRA_SUFFIX,
                         full_name=install.KRA_AGENT_FULL_NAME,
                         user_state=None)
    install.setup_acme(pool, FQDN)
    install.register_security_domain(runtime, FQDN, 'CA',
                                     domain_manager=True)
    install.register_security_domain(runtime, FQDN, 'KRA')
    add_main_suffix_entries(server)
    add_principal(server)
    install.mark_ng_server(pool, BASEDN, FQDN, ('CA', 'KRA'))
    counts['acis'] = install.install_service_acis(pool, BASEDN, REALM)
    counts['principal'] = install.add_ca_server_principal(pool, BASEDN,
                                                          REALM, FQDN)
    counts['autobind'] = install.configure_ldapi_autobind(
        pool, 54321, 54321, PRINCIPAL_DN)
    install.setup_crl_publish_dir(config.paths.publish_dir)
    return Installed(runtime=runtime, ca_der=ca_der, host=host,
                     system=system, ra_der=ra_der, counts=counts, key=key)


def _drop_autobind_entry(server):
    with server.admin() as conn:
        try:
            conn.delete_s('cn=ipa-ca,cn=auto_bind,cn=config')
        except ldap.NO_SUCH_OBJECT:
            pass


@pytest.fixture
def empty_ipaca(ldap_server):
    """o=ipaca with only its suffix entry; base DIT restored afterwards."""
    ldap_server.reset(ipaca_base=False)
    _drop_autobind_entry(ldap_server)
    try:
        yield ldap_server
    finally:
        ldap_server.reset()


@pytest.fixture(scope='module')
def first_master(ldap_server):
    """One first-master install per module (the tests below read it in
    file order; the mutating ones come last)."""
    tok.require_nss()
    ldap_server.reset(ipaca_base=False)
    _drop_autobind_entry(ldap_server)
    base = tempfile.mkdtemp(prefix='ipa-ca-install-')
    os.chmod(base, 0o700)
    config = config_mod.load_config(conftest.write_ca_config(
        base, overrides={'global': {'ldap_uri': ldap_server.uri,
                                    'dogtag_timezone': 'UTC'}}),
        default_conf=None)
    install.create_token(config, tok.NSS_PIN)
    token = nss.NSSSoftToken(config)
    pool = ldap_server.make_pool(timeout=30)
    # the shipped data files (install/share/ng), which
    # test_install_data.py compares with the oracle
    require_tree()
    profile_dir = NG_PROFILE_DIR
    try:
        result = run_first_master(ldap_server, config, pool, token,
                                  profile_dir)
        result.server = ldap_server
        result.config = config
        result.pool = pool
        result.token = token
        result.profile_dir = profile_dir
        yield result
    finally:
        token.close()
        pool.close()
        _drop_autobind_entry(ldap_server)
        ldap_server.reset()
        shutil.rmtree(base, ignore_errors=True)


# ---------------------------------------------------------------------------
# the first master, compared with the oracle
# ---------------------------------------------------------------------------

@pytest.mark.ldapserver
def test_first_master_profiles_match_oracle(first_master):
    """The shipped system profiles are stored like a Dogtag 11.9
    installation stores them (same properties and classId)."""
    from ipaserver.ca.profile import parser
    golden = {DN(dn)[0].value: attrs for dn, attrs in
              golden_records('ldif/o=ipaca.ldif', 'certProfile')}
    for profile_id in constants.SYSTEM_PROFILES:
        entry = first_master.server.entry(
            DN(('cn', profile_id), constants.PROFILES_DN))
        assert entry is not None, profile_id
        stored = parser.parse_stored_profile(
            golden_attr(entry, 'certProfileConfig')[0])
        expected = parser.parse_stored_profile(
            golden_attr(golden[profile_id], 'certProfileConfig')[0])
        assert stored == expected, profile_id
        assert golden_attr(entry, 'classId') == \
            golden_attr(golden[profile_id], 'classId')


@pytest.mark.ldapserver
def test_first_master_dit_matches_oracle(first_master):
    server = first_master.server
    golden = golden_containers()
    ours = {}
    for dn, attrs in entries_below(server, constants.IPACA_SUFFIX):
        classes = {v.decode().lower() for v in attrs.get('objectClass', ())}
        if classes & _RECORD_CLASSES:
            continue
        ours[DN(dn)] = classes
    assert set(ours) == set(golden), (
        sorted(str(d) for d in set(ours) ^ set(golden)))
    for dn, classes in golden.items():
        assert ours[dn] == classes, dn
    # Dogtag's initial repository values (create.ldif, design 8.10)
    repo = server.entry(constants.CERT_REPOSITORY_DN)
    assert repo['serialno'] == [b'011']
    requests = server.entry(constants.CA_REQUESTS_DN)
    assert requests['publishingStatus'] == [b'-2']
    people = server.entry(constants.PEOPLE_DN, ['aci'])
    assert people['aci'] == [install.ANONYMOUS_READ_ACI.encode()]
    golden_people = dict(golden_records('ldif/o=ipaca.ldif'))[
        'ou=people,o=ipaca']
    assert people['aci'] == golden_attr(golden_people, 'aci')


@pytest.mark.ldapserver
def test_first_master_groups_and_acls_match_oracle(first_master):
    server = first_master.server
    golden = {}
    for dn, attrs in golden_records('ldif/o=ipaca.ldif',
                                    'groupOfUniqueNames'):
        golden[DN(dn)] = golden_attr(attrs, 'description')
    ours = {DN(dn): attrs.get('description', [])
            for dn, attrs in entries_below(
                server, constants.IPACA_SUFFIX,
                filterstr='(objectClass=groupOfUniqueNames)')}
    assert ours == golden
    for suffix in (constants.IPACA_SUFFIX, constants.KRA_SUFFIX):
        dn = DN(('cn', 'aclResources'), suffix)
        stored = dict(golden_records('ldif/o=ipaca.ldif'))
        expected = set(golden_attr(stored[str(dn)], 'resourceACLS'))
        assert set(server.entry(dn)['resourceACLS']) == expected


@pytest.mark.ldapserver
def test_first_master_users_match_oracle(first_master):
    server = first_master.server
    stored = dict(golden_records('ldif/o=ipaca.ldif'))
    for dn in ('uid=ipara,ou=People,o=ipaca',
               'uid=ipakra,ou=people,o=kra,o=ipaca'):
        ours = server.entry(dn)
        golden = strip_operational(stored[dn])
        assert {k.lower() for k in ours} == {k.lower() for k in golden}
        for name in ('objectClass', 'usertype', 'cn', 'sn'):
            assert sorted(ours[name]) == sorted(golden_attr(golden, name))
        assert ours['userCertificate'] == [first_master.ra_der]
    ra_groups = set()
    for dn, attrs in entries_below(server, constants.GROUPS_DN,
                                   filterstr='(uniqueMember=*)',
                                   attrs=['cn', 'uniqueMember']):
        if b'uid=ipara,ou=people,o=ipaca' in [v.lower() for v in
                                               attrs['uniqueMember']]:
            ra_groups.add(attrs['cn'][0].decode())
    assert ra_groups == set(sup.RA_GROUPS)
    acme = server.entry('uid=%s,ou=people,o=ipaca'
                        % constants.acme_user_uid(FQDN))
    assert acme['usertype'] == [b'agentType']
    assert 'userPassword' not in acme


@pytest.mark.ldapserver
def test_first_master_indexes(first_master):
    server = first_master.server
    created = set(first_master.counts['indexes'])
    container = 'cn=index,cn=ipaca,cn=ldbm database,cn=plugins,cn=config'
    for attr, types in install.DOGTAG_INDEXES:
        entry = server.entry('cn=%s,%s' % (attr, container))
        assert entry is not None, attr
        have = {v.decode().lower() for v in entry['nsIndexType']}
        assert set(types) <= have, attr
    assert created
    # the table is the union of the shipped Dogtag index.ldif files
    golden = set()
    for name in ('pki-ca_database_ds_index.ldif',
                 'pki-kra_database_ds_index.ldif',
                 'pki-acme_database_ds_index.ldif'):
        with open(os.path.join(SCHEMA_DIR, name), encoding='utf-8') as f:
            for line in f:
                if line.lower().startswith('cn:'):
                    golden.add(line.split(':', 1)[1].strip().lower())
    assert {a.lower() for a, _t in install.DOGTAG_INDEXES} == golden


@pytest.mark.ldapserver
def test_first_master_certificates(first_master):
    ca = crypto_x509.load_der_x509_certificate(first_master.ca_der)
    golden = crypto_x509.load_pem_x509_certificate(open(os.path.join(
        GOLDEN_DIR, 'certs', 'nssdb-caSigningCert_cert-pki-ca.pem'),
        'rb').read())
    # same extension set, order and criticality as Dogtag's caCert.profile
    assert [(e.oid, e.critical) for e in ca.extensions] == \
        [(e.oid, e.critical) for e in golden.extensions]
    assert ca.extensions.get_extension_for_class(
        crypto_x509.KeyUsage).value == golden.extensions \
        .get_extension_for_class(crypto_x509.KeyUsage).value
    assert ca.not_valid_after_utc - ca.not_valid_before_utc == \
        datetime.timedelta(days=7305)
    assert ca.serial_number >> 127 == 1
    assert names.names_equal(ca.subject.public_bytes(),
                             names.name_from_dogtag_string(CA_SUBJECT))
    system = first_master.system
    assert set(system) == {n for n, _p, _c in install.CA_SYSTEM_CERTS +
                           install.KRA_SYSTEM_CERTS}
    for nickname, _profile, cn in install.CA_SYSTEM_CERTS + \
            install.KRA_SYSTEM_CERTS:
        cert = crypto_x509.load_der_x509_certificate(system[nickname])
        assert cert.subject.get_attributes_for_oid(
            crypto_x509.NameOID.COMMON_NAME)[0].value == cn
        assert cert.issuer == ca.subject
        assert first_master.token.get_certificate(nickname) == \
            system[nickname]
    ocsp = crypto_x509.load_der_x509_certificate(
        system[constants.OCSP_SIGNING_NICKNAME])
    assert ocsp.extensions.get_extension_for_class(
        crypto_x509.ExtendedKeyUsage).value == crypto_x509.ExtendedKeyUsage(
        [crypto_x509.ExtendedKeyUsageOID.OCSP_SIGNING])
    # every certificate has a Dogtag record in o=ipaca, the CA
    # certificate too (pkispawn imports it with profile caCACert)
    certs = first_master.runtime.repositories.certs
    for cert_der in list(system.values()) + [first_master.ra_der,
                                             first_master.ca_der]:
        serial = crypto_x509.load_der_x509_certificate(cert_der) \
            .serial_number
        assert certs.get(serial).certificate == cert_der
    assert first_master.counts['ca_record'] is True
    record = certs.get(ca.serial_number)
    assert record.profile_id == 'caCACert'
    assert record.status == 'VALID'
    assert install.record_ca_certificate(first_master.runtime,
                                         first_master.ca_der) is False
    # NSS trust flags exactly like pkispawn's NSS DB on the oracle
    def trust(listing):
        flags = {}
        for line in listing.splitlines()[3:]:
            nick, _sep, value = line.rstrip().rpartition(' ')
            if nick.strip():
                flags[nick.strip()] = value
        return flags

    ours = trust(subprocess.run(
        ['certutil', '-L', '-d', 'sql:' + first_master.config.paths
         .token_dir], capture_output=True, text=True, check=True).stdout)
    with open(os.path.join(GOLDEN_DIR, 'certs',
                           'pki-tomcat-nssdb-list.txt')) as f:
        golden_flags = trust(f.read())
    for nickname in system:
        assert ours[nickname] == golden_flags[nickname], nickname
    assert ours[constants.CA_SIGNING_NICKNAME] == 'CTu,Cu,Cu'


@pytest.mark.ldapserver
def test_first_master_ra_files(first_master):
    paths = first_master.config.paths
    for path in (paths.ra_agent_cert, paths.ra_agent_key):
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o440
    with open(paths.ra_agent_cert, 'rb') as f:
        cert = crypto_x509.load_pem_x509_certificate(f.read())
    with open(paths.ra_agent_key, 'rb') as f:
        key = serialization.load_pem_private_key(f.read(), None)
    assert cert.public_key().public_numbers() == \
        key.public_key().public_numbers()
    assert cert.subject.rfc4514_string() == 'CN=IPA RA,O=IPA.TEST'
    eku = cert.extensions.get_extension_for_class(
        crypto_x509.ExtendedKeyUsage).value
    assert list(eku) == [crypto_x509.ExtendedKeyUsageOID.CLIENT_AUTH]


@pytest.mark.ldapserver
def test_first_master_main_suffix_and_config(first_master):
    server = first_master.server
    for service in ('CA', 'KRA'):
        entry = server.entry(constants.master_service_dn(FQDN, service,
                                                         DN(BASEDN)))
        assert b'ngCA' in entry['ipaConfigString']
    domain = first_master.runtime.repositories.security_domain
    (ca_host,) = domain.list_hosts('CA')
    assert (ca_host.domain_manager, ca_host.clone) == (True, False)
    assert ca_host.subsystem_name == 'CA %s 443' % FQDN
    (kra_host,) = domain.list_hosts('KRA')
    assert (kra_host.domain_manager, kra_host.clone) == (False, False)
    autobind = server.entry('cn=ipa-ca,cn=auto_bind,cn=config')
    assert autobind['uidNumber'] == [b'54321']
    assert DN(autobind['nsslapd-authenticateAsDN'][0].decode()) == \
        PRINCIPAL_DN
    assert server.entry(PRINCIPAL_DN, ['nsPagedSizeLimit'])[
        'nsPagedSizeLimit'] == [b'-1']
    publish = first_master.config.paths.publish_dir
    assert stat.S_IMODE(os.stat(publish).st_mode) == 0o775
    host = server.entry(DN(('cn', first_master.host.authority_id),
                           constants.AUTHORITIES_DN))
    assert 'authorityKeyHost' not in host and 'authoritySerial' not in host
    assert host['authorityKeyNickname'] == [
        constants.CA_SIGNING_NICKNAME.encode()]


@pytest.mark.ldapserver
def test_first_master_is_idempotent(first_master):
    runtime = first_master.runtime
    before = sorted(dn for dn, _a in entries_below(
        first_master.server, constants.IPACA_SUFFIX, attrs=['1.1']))
    again = run_first_master(first_master.server, first_master.config,
                             first_master.pool, first_master.token,
                             first_master.profile_dir)
    counts = again.counts
    assert counts['dit'] == 0
    assert counts['indexes'] == []
    assert counts['groups'] == 0
    assert counts['acls'] == 0
    assert counts['profiles'] == [] and counts['ipa_profiles'] == []
    assert counts['acis'] == 0
    assert counts['principal'] is False
    assert counts['ca_record'] is False
    assert again.ca_der == first_master.ca_der
    assert again.system == first_master.system
    assert again.ra_der == first_master.ra_der
    after = sorted(dn for dn, _a in entries_below(
        first_master.server, constants.IPACA_SUFFIX, attrs=['1.1']))
    assert after == before
    ra = first_master.server.entry('uid=ipara,ou=People,o=ipaca')
    assert ra['userCertificate'] == [first_master.ra_der]
    del runtime


@pytest.mark.ldapserver
def test_engine_operations_on_installed_ca(first_master, make_csr):
    """Issue, revoke, CRL and OCSP through the engine on the result."""
    runtime = first_master.runtime
    server = first_master.server
    with server.admin() as conn:
        conn.modify_s(str(constants.master_service_dn(FQDN, 'CA',
                                                      DN(BASEDN))),
                      [(ldap.MOD_ADD, 'ipaConfigString',
                        [b'crlGenerationMaster'])])
    agent = sup.agent_token(first_master.ra_der)
    issued = []
    for name in ('web1', 'web2'):
        csr_der, _key = make_csr('CN=%s.ipa.test,O=IPA.TEST' % name,
                                 dns_names=('%s.ipa.test' % name,))
        (result,) = runtime.ca.enroll(
            'caIPAserviceCert', {'cert_request_type': 'pkcs10',
                                 'cert_request': sup.csr_pem(csr_der)},
            agent)
        assert result.certificate is not None, result.request.ext.get(
            'error')
        issued.append(result.certificate)
    revoked, good = issued
    runtime.ca.revoke_certificate(revoked.serial, 1, agent)
    assert runtime.repositories.certs.get(revoked.serial).status == \
        constants.CERT_STATUS_REVOKED
    crl = runtime.crl.generate(reason='manual', now=NOW)
    assert crl.entries == 1
    parsed = crypto_x509.load_der_x509_crl(crl.der)
    ca = crypto_x509.load_der_x509_certificate(first_master.ca_der)
    assert parsed.is_signature_valid(ca.public_key())
    entry = parsed.get_revoked_certificate_by_serial_number(revoked.serial)
    assert entry.extensions.get_extension_for_class(
        crypto_x509.CRLReason).value.reason == \
        crypto_x509.ReasonFlags.key_compromise
    assert os.path.exists(crl.published_path)
    responses = {}
    for record in (revoked, good):
        cert = crypto_x509.load_der_x509_certificate(record.certificate)
        request = crypto_ocsp.OCSPRequestBuilder().add_certificate(
            cert, ca, hashes.SHA1()).build()
        answer = crypto_ocsp.load_der_ocsp_response(runtime.ocsp.respond(
            request.public_bytes(serialization.Encoding.DER)))
        assert answer.response_status == \
            crypto_ocsp.OCSPResponseStatus.SUCCESSFUL
        responses[record.serial] = answer
    assert responses[revoked.serial].certificate_status == \
        crypto_ocsp.OCSPCertStatus.REVOKED
    assert responses[good.serial].certificate_status == \
        crypto_ocsp.OCSPCertStatus.GOOD
    signer = responses[good.serial].certificates[0]
    assert signer.public_bytes(serialization.Encoding.DER) == \
        first_master.system[constants.OCSP_SIGNING_NICKNAME]
    # R-T1 on the result: every record was written in UTC
    assert install.detect_dogtag_timezone(first_master.pool,
                                          host_zone='Europe/Zurich') == 'UTC'
    assert runtime.ca.check_timezone(force=True)['ok']


# ---------------------------------------------------------------------------
# ACIs and LDAPI autobind
# ---------------------------------------------------------------------------

#: ``ipa-ca/<host>`` of a host that is not an IPA server: a Service
#: Administrator can create the principal and set its keys
EVIL_HOST = 'evil-client.ipa.test'
EVIL_DN = constants.service_principal_dn(EVIL_HOST, REALM, DN(BASEDN))
EVIL_PASSWORD = 'Throwaway.Attacker.Keytab.1'
CA_SERVERS_GROUP_DN = DN(install.CA_SERVERS_GROUP, BASEDN)
#: the bind rule part an earlier ng build did not have
_GROUP_RULE = ('groupdn = "ldap:///%s" and ' % CA_SERVERS_GROUP_DN)


def _bind_pool(server, dn, password):
    return LDAPConnectionPool(server.uri, size=1, timeout=10,
                              bind_method=BIND_SIMPLE, bind_dn=str(dn),
                              bind_password=password)


def _principal_pool(server):
    return _bind_pool(server, PRINCIPAL_DN, PRINCIPAL_PASSWORD)


def _add_service_entry(server, dn, password):
    """A service entry; the password stands in for its keytab."""
    with server.admin() as conn:
        conn.add_s(str(dn), [
            ('objectClass', [b'top', b'nsContainer', b'krbPrincipal',
                             b'krbPrincipalAux', b'extensibleObject']),
            ('cn', [b'ipa-ca']),
            ('krbPrincipalName', [str(DN(dn)[0].value).encode()]),
            ('userPassword', [password.encode()])])


def _delete_entries(server, *dns):
    with server.admin() as conn:
        for dn in dns:
            try:
                conn.delete_s(str(dn))
            except ldap.NO_SUCH_OBJECT:
                pass


def _agent_entry(uid):
    return [('objectClass', [b'top', b'person', b'organizationalPerson',
                             b'inetOrgPerson', b'cmsuser']),
            ('uid', [uid.encode()]), ('cn', [uid.encode()]),
            ('sn', [uid.encode()]), ('usertype', [b'agentType']),
            ('userstate', [b'1'])]


def _assert_no_ca_rights(conn, own_dn):
    """*conn* can neither make anyone a CA or KRA agent, nor change the RA
    agent, nor join the CA servers group, nor read the role flags."""
    people = (DN(('uid', 'evil'), constants.PEOPLE_DN),
              DN(('uid', 'evilkra'), constants.KRA_PEOPLE_DN))
    for dn in people:
        with pytest.raises(ldap.INSUFFICIENT_ACCESS):
            conn.add_s(str(dn), _agent_entry(dn[0].value))
    for group, member in (
            (DN(('cn', constants.GROUP_CERT_MANAGER_AGENTS),
                constants.GROUPS_DN), people[0]),
            (DN(('cn', constants.GROUP_REGISTRATION_MANAGER_AGENTS),
                constants.GROUPS_DN), people[0]),
            (DN(('cn', constants.GROUP_DRM_AGENTS), constants.KRA_GROUPS_DN),
             people[1])):
        with pytest.raises(ldap.INSUFFICIENT_ACCESS):
            conn.modify_s(str(group), [(ldap.MOD_ADD, 'uniqueMember',
                                        [str(member).encode()])])
    with pytest.raises(ldap.INSUFFICIENT_ACCESS):
        conn.modify_s(str(constants.RA_AGENT_DN), [
            (ldap.MOD_REPLACE, 'description', [b'2;1;CN=Evil;CN=Evil'])])
    with pytest.raises(ldap.INSUFFICIENT_ACCESS):
        conn.modify_s(str(CA_SERVERS_GROUP_DN), [
            (ldap.MOD_ADD, 'member', [str(own_dn).encode()])])
    try:
        roles = conn.search_s(str(DN(constants.MASTERS_CONTAINER, BASEDN)),
                              ldap.SCOPE_SUBTREE, '(cn=CA)',
                              ['ipaConfigString'])
    except ldap.NO_SUCH_OBJECT:
        roles = []
    assert roles == []


def _assert_ca_rights(conn):
    """*conn* has the rights of design 8.14 in o=ipaca and o=kra."""
    for dn in (DN(('uid', 'aci-probe'), constants.PEOPLE_DN),
               DN(('uid', 'aci-probe'), constants.KRA_PEOPLE_DN)):
        conn.add_s(str(dn), _agent_entry('aci-probe'))
        conn.delete_s(str(dn))
    roles = conn.search_s(str(DN(constants.MASTERS_CONTAINER, BASEDN)),
                          ldap.SCOPE_SUBTREE, '(cn=CA)', ['ipaConfigString'])
    assert roles


@pytest.mark.ldapserver
def test_service_acis_allow_ipaca_and_deny_main_suffix_writes(first_master):
    server = first_master.server
    pool = _principal_pool(server)
    try:
        with pool.connection() as client:
            conn = client.conn
            # all rights in o=ipaca
            dn = 'cn=aci-probe,ou=certificateProfiles,ou=ca,o=ipaca'
            conn.add_s(dn, [('objectClass', [b'top', b'certProfile']),
                            ('cn', [b'aci-probe']),
                            ('classId', [b'caEnrollImpl'])])
            conn.delete_s(dn)
            assert conn.search_s(str(constants.KEY_REPOSITORY_DN),
                                 ldap.SCOPE_BASE)
            # reads of the main-suffix data the CA needs
            roles = conn.search_s(
                str(DN(constants.MASTERS_CONTAINER, BASEDN)),
                ldap.SCOPE_SUBTREE, '(cn=CA)', ['ipaConfigString'])
            assert any(b'ngCA' in a.get('ipaConfigString', [])
                       for _dn, a in roles)
            (_dn, config), = conn.search_s(
                str(DN(constants.IPA_CONFIG_DN, BASEDN)), ldap.SCOPE_BASE,
                '(objectClass=*)', ['ipaCertificateSubjectBase'])
            assert config['ipaCertificateSubjectBase'] == \
                [SUBJECT_BASE.encode()]
            cas = conn.search_s(str(DN(constants.CAS_CONTAINER, BASEDN)),
                                ldap.SCOPE_ONELEVEL, '(objectClass=ipaca)',
                                ['ipaCaRandomSerialNumberVersion'])
            assert cas[0][1]['ipaCaRandomSerialNumberVersion'] == [b'3']
            # no write right outside o=ipaca (design 8.14)
            role_dn = str(constants.master_service_dn(FQDN, 'CA',
                                                      DN(BASEDN)))
            with pytest.raises(ldap.INSUFFICIENT_ACCESS):
                conn.modify_s(role_dn, [(ldap.MOD_ADD, 'ipaConfigString',
                                         [b'crlGenerationMaster'])])
            with pytest.raises(ldap.INSUFFICIENT_ACCESS):
                conn.add_s('cn=caSigningCert cert-pki-ca,' +
                           str(DN(constants.CA_RENEWAL_CONTAINER, BASEDN)),
                           [('objectClass', [b'top', b'pkiuser']),
                            ('cn', [b'caSigningCert cert-pki-ca'])])
            with pytest.raises(ldap.INSUFFICIENT_ACCESS):
                conn.modify_s(str(DN(constants.IPA_CONFIG_DN, BASEDN)),
                              [(ldap.MOD_REPLACE,
                                'ipaCertificateSubjectBase', [b'O=EVIL'])])
            # the role check works through the repositories as well
    finally:
        pool.close()
    from ipaserver.ca.storage.ngconfig import ServerRoles
    pool = _principal_pool(server)
    try:
        roles = ServerRoles(pool, first_master.config)
        assert roles.ng_ca_servers() == [FQDN]
        assert roles.renewal_master() == FQDN
    finally:
        pool.close()


@pytest.mark.ldapserver
def test_service_acis_refuse_ipa_ca_principal_of_other_host(first_master):
    """``ipa-ca/<host>`` of a host that is not a CA server gets no rights.

    A Service Administrator can create such a principal and get its keys.
    With a name wildcard in the ACIs it could add a CA agent and a DRM
    agent and so have a subordinate CA certificate issued. The CA server's
    own principal keeps its rights.
    """
    server = first_master.server
    _add_service_entry(server, EVIL_DN, EVIL_PASSWORD)
    pool = _bind_pool(server, EVIL_DN, EVIL_PASSWORD)
    try:
        with pool.connection() as client:
            assert DN(client.conn.whoami_s()[3:]) == EVIL_DN
            _assert_no_ca_rights(client.conn, EVIL_DN)
    finally:
        pool.close()
        _delete_entries(server, EVIL_DN)
    assert server.entry(str(DN(('uid', 'evil'), constants.PEOPLE_DN))) is None
    pool = _principal_pool(server)
    try:
        with pool.connection() as client:
            _assert_ca_rights(client.conn)
    finally:
        pool.close()


@pytest.mark.ldapserver
def test_ca_servers_group_holds_the_rights(first_master):
    """The rights follow the membership in the CA servers group; removing
    it (server-del) takes them away, adding it again restores them."""
    server = first_master.server
    group = server.entry(str(CA_SERVERS_GROUP_DN))
    assert sorted(c.decode().lower() for c in group['objectClass']) == \
        sorted(c.lower() for c in install.CA_SERVERS_GROUP_CLASSES)
    assert [DN(m.decode()) for m in group['member']] == [PRINCIPAL_DN]
    # server-del removes it through the framework's LDAPClient (ldap2)
    client = ipaldap.LDAPClient(server.uri)
    client.external_bind()
    try:
        assert install.remove_ca_server_principal(client, BASEDN, REALM,
                                                  FQDN.upper())
        assert install.remove_ca_server_principal(
            client, BASEDN, REALM, FQDN) is False
        assert 'member' not in server.entry(str(CA_SERVERS_GROUP_DN))
        pool = _principal_pool(server)
        try:
            with pool.connection() as client:
                _assert_no_ca_rights(client.conn, PRINCIPAL_DN)
        finally:
            pool.close()
    finally:
        client.close()
        assert install.add_ca_server_principal(first_master.pool, BASEDN,
                                               REALM, FQDN)
    assert install.add_ca_server_principal(first_master.pool, BASEDN,
                                           REALM, FQDN) is False
    pool = _principal_pool(server)
    try:
        with pool.connection() as client:
            _assert_ca_rights(client.conn)
    finally:
        pool.close()


@pytest.mark.ldapserver
def test_add_ca_server_principal_requires_server_and_entry(first_master):
    pool = first_master.pool
    server = first_master.server
    # not an IPA server: refused even when the principal entry exists
    _add_service_entry(server, EVIL_DN, EVIL_PASSWORD)
    try:
        with pytest.raises(errors.EntryNotFound):
            install.add_ca_server_principal(pool, BASEDN, REALM, EVIL_HOST)
    finally:
        _delete_entries(server, EVIL_DN)
    # an IPA server whose principal entry does not exist (yet)
    other = 'ca2.ipa.test'
    sup.add_master(server, other)
    master_dn = DN(('cn', other), constants.MASTERS_CONTAINER, BASEDN)
    try:
        with pytest.raises(errors.EntryNotFound):
            install.add_ca_server_principal(pool, BASEDN, REALM, other)
    finally:
        _delete_entries(server, DN(('cn', 'CA'), master_dn), master_dn)
    members = server.entry(str(CA_SERVERS_GROUP_DN))['member']
    assert [DN(m.decode()) for m in members] == [PRINCIPAL_DN]
    # removing a principal that is not a member is not an error
    assert install.remove_ca_server_principal(pool, BASEDN, REALM,
                                              EVIL_HOST) is False


@pytest.mark.ldapserver
def test_install_service_acis_replaces_wildcard_acis(first_master):
    """An upgraded host loses the ``ipa-ca/*`` wildcard ACIs of earlier
    ng builds (the update file removes the same values)."""
    server = first_master.server
    pool = first_master.pool
    acis = install.service_acis(BASEDN, REALM)
    legacy = []
    for dn, aci in acis:
        assert _GROUP_RULE in aci
        legacy.append((dn, aci.replace(_GROUP_RULE, '')))
    with server.admin() as conn:
        for dn, aci in legacy:
            conn.modify_s(str(dn), [(ldap.MOD_ADD, 'aci', [aci.encode()])])
    _add_service_entry(server, EVIL_DN, EVIL_PASSWORD)
    try:
        assert install.install_service_acis(pool, BASEDN, REALM) == 0
        for (dn, aci), (_dn, old) in zip(acis, legacy):
            values = [v.decode() for v in server.entry(
                str(dn), ['aci']).get('aci', [])]
            assert aci in values and old not in values
        evil = _bind_pool(server, EVIL_DN, EVIL_PASSWORD)
        try:
            with evil.connection() as client:
                _assert_no_ca_rights(client.conn, EVIL_DN)
        finally:
            evil.close()
        # a missing ACI is added again
        dn, aci = acis[0]
        with server.admin() as conn:
            conn.modify_s(str(dn), [(ldap.MOD_DELETE, 'aci',
                                     [aci.encode()])])
        assert install.install_service_acis(pool, BASEDN, REALM) == 1
    finally:
        _delete_entries(server, EVIL_DN)
        with server.admin() as conn:
            for dn, aci in legacy:
                try:
                    conn.modify_s(str(dn), [(ldap.MOD_DELETE, 'aci',
                                             [aci.encode()])])
                except ldap.NO_SUCH_ATTRIBUTE:
                    pass


@pytest.mark.ldapserver
def test_ca_servers_group_refuses_a_foreign_entry(first_master):
    """An entry in place of the group that is not such a group (e.g. a
    system account a System Accounts Administrator created before the
    group existed) stops the installation instead of being used."""
    server = first_master.server
    pool = first_master.pool
    _delete_entries(server, CA_SERVERS_GROUP_DN)
    try:
        with server.admin() as conn:
            conn.add_s(str(CA_SERVERS_GROUP_DN), [
                ('objectClass', [b'top', b'groupOfNames',
                                 b'simpleSecurityObject']),
                ('cn', [b'ipa-ca servers']),
                ('userPassword', [b'Throwaway.Sysaccount.1']),
                ('member', [str(EVIL_DN).encode()])])
        for call in (lambda: install.install_service_acis(pool, BASEDN,
                                                          REALM),
                     lambda: install.add_ca_server_principal(
                         pool, BASEDN, REALM, FQDN)):
            with pytest.raises(errors.StorageError) as exc:
                call()
            assert exc.type is errors.StorageError
            assert 'not the group of the CA servers' in str(exc.value)
    finally:
        _delete_entries(server, CA_SERVERS_GROUP_DN)
        install.install_service_acis(pool, BASEDN, REALM)
        install.add_ca_server_principal(pool, BASEDN, REALM, FQDN)
    members = server.entry(str(CA_SERVERS_GROUP_DN))['member']
    assert [DN(m.decode()) for m in members] == [PRINCIPAL_DN]


def test_service_acis_table():
    acis = install.service_acis(BASEDN, REALM)
    targets = [str(dn) for dn, _aci in acis]
    assert targets == [
        'o=ipaca', 'cn=masters,cn=ipa,cn=etc,dc=ipa,dc=test',
        'cn=cas,cn=ca,dc=ipa,dc=test', 'cn=ipaConfig,cn=etc,dc=ipa,dc=test',
        'cn=ca_renewal,cn=ipa,cn=etc,dc=ipa,dc=test',
        'cn=custodia,cn=ipa,cn=etc,dc=ipa,dc=test']
    # an ipa-ca/* principal that is a member of the CA servers group; the
    # wildcard alone matches ipa-ca/<host> of any host
    who = ('groupdn = "ldap:///cn=ipa-ca servers,cn=sysaccounts,cn=etc,'
           'dc=ipa,dc=test" and userdn = "ldap:///krbprincipalname='
           'ipa-ca/*@IPA.TEST,cn=services,cn=accounts,dc=ipa,dc=test";)')
    for _dn, aci in acis:
        assert aci.endswith(who)
        assert aci.count('userdn') == 1 and aci.count('groupdn') == 1
    assert 'allow (all)' in acis[0][1]
    for _dn, aci in acis[1:]:
        assert 'allow (read, search, compare)' in aci
        assert 'write' not in aci and '(all)' not in aci
    with pytest.raises(errors.CAValueError):
        install.service_acis(BASEDN, 'ipa.test"; allow (all)')
    assert install.CA_SERVERS_GROUP == DN(
        'cn=ipa-ca servers,cn=sysaccounts,cn=etc')


@pytest.mark.parametrize('realm, fqdn', [
    ('ipa.test"; allow (all)', FQDN), (REALM, 'evil,cn=x'),
    (REALM, '*.ipa.test'), (REALM, ''), (REALM, None), (None, FQDN),
    (REALM, FQDN + '\n'), (REALM + '\n', FQDN)])
def test_ca_server_principal_arguments(realm, fqdn):
    for func in (install.add_ca_server_principal,
                 install.remove_ca_server_principal):
        with pytest.raises(errors.CAValueError):
            func(object(), BASEDN, realm, fqdn)


def _ldapi_settings(server):
    with server.admin() as conn:
        (_dn, attrs), = conn.search_s('cn=config', ldap.SCOPE_BASE,
                                      '(objectClass=*)', [
                                          'nsslapd-ldapimaptoentries',
                                          'nsslapd-ldapientrysearchbase',
                                          'nsslapd-ldapidnmappingbase',
                                          'nsslapd-ldapiautobind'])
    return attrs


@pytest.mark.ldapserver
def test_ldapi_autobind_maps_uid_to_principal(first_master):
    """A process with the mapped uid/gid binds as ``ipa-ca/<fqdn>``."""
    if os.geteuid() != 0:
        pytest.skip('needs root in the test container')
    server = first_master.server
    uid = gid = 65534
    install.configure_ldapi_autobind(first_master.pool, uid, gid,
                                     PRINCIPAL_DN)
    previous = _ldapi_settings(server)
    wanted = {'nsslapd-ldapimaptoentries': b'on',
              'nsslapd-ldapientrysearchbase': b'cn=auto_bind,cn=config',
              'nsslapd-ldapidnmappingbase': b'cn=auto_bind,cn=config',
              'nsslapd-ldapiautobind': b'on'}
    with server.admin() as conn:
        conn.modify_s('cn=config', [(ldap.MOD_REPLACE, k, [v])
                                    for k, v in wanted.items()])
    try:
        install.configure_ldapi_autobind(first_master.pool, uid, gid,
                                         PRINCIPAL_DN, service_name='ipa-ca')
        # a changed mapping is reloaded; force one reload after the switch
        with server.admin() as conn:
            conn.modify_s('cn=ipa-ca,cn=auto_bind,cn=config',
                          [(ldap.MOD_REPLACE, 'gidNumber', [b'1'])])
        install.configure_ldapi_autobind(first_master.pool, uid, gid,
                                         PRINCIPAL_DN)
        code = ('import ldap, sys\n'
                'c = ldap.initialize(sys.argv[1])\n'
                'c.sasl_external_bind_s()\n'
                'print(c.whoami_s())\n')
        result = subprocess.run([sys.executable, '-I', '-c', code,
                                 server.uri], user=uid, group=gid,
                                extra_groups=[], capture_output=True,
                                text=True, timeout=60, cwd='/')
        if result.returncode != 0 and 'Permission denied' in result.stderr:
            pytest.skip('LDAPI socket not reachable for uid %d' % uid)
        assert result.returncode == 0, result.stderr
        whoami = result.stdout.strip()
        assert whoami.lower().startswith('dn:')
        assert DN(whoami[3:]) == PRINCIPAL_DN
    finally:
        with server.admin() as conn:
            for name in wanted:
                values = previous.get(name)
                if not values:
                    continue
                try:
                    conn.modify_s('cn=config',
                                  [(ldap.MOD_REPLACE, name, values)])
                except ldap.LDAPError:
                    pass


def test_configure_ldapi_autobind_rejects_root():
    with pytest.raises(errors.CAValueError):
        install.configure_ldapi_autobind(object(), 0, 0, PRINCIPAL_DN)
    with pytest.raises(errors.CAValueError):
        install.configure_ldapi_autobind(object(), 5, True, PRINCIPAL_DN)


# ---------------------------------------------------------------------------
# token and file primitives
# ---------------------------------------------------------------------------

def test_self_signed_and_external_ca(ca_config_factory, ca_keypair_factory):
    from ipaserver.ca.token.softtoken import SoftToken
    token = SoftToken(testing=True)
    key = install.generate_ca_key(token, key_size=2048)
    assert key.key_type == 'RSA'
    ca_der = install.create_self_signed_ca(token, key, CA_SUBJECT,
                                           'SHA256withRSA', now=NOW,
                                           validity_days=10)
    cert = crypto_x509.load_der_x509_certificate(ca_der)
    assert cert.not_valid_before_utc == NOW
    assert cert.not_valid_after_utc == NOW + datetime.timedelta(days=10)
    basic = cert.extensions.get_extension_for_class(
        crypto_x509.BasicConstraints)
    assert basic.critical and basic.value.ca and \
        basic.value.path_length is None
    ski = cert.extensions.get_extension_for_class(
        crypto_x509.SubjectKeyIdentifier).value.digest
    aki = cert.extensions.get_extension_for_class(
        crypto_x509.AuthorityKeyIdentifier).value.key_identifier
    assert ski == aki
    with pytest.raises(errors.CAValueError):
        install.import_ca_certificate(token, ca_der,
                                      now=NOW + datetime.timedelta(days=11))
    install.import_ca_certificate(token, ca_der, now=NOW)
    # re-running returns the certificate on the token
    assert install.create_self_signed_ca(token, key, CA_SUBJECT,
                                         'SHA256withRSA') == ca_der
    with pytest.raises(errors.CAValueError):
        install.create_self_signed_ca(token, key, CA_SUBJECT,
                                      'SHA256withEC')
    with pytest.raises(errors.CAValueError):
        install.create_self_signed_ca(token, key, CA_SUBJECT, None,
                                      validity_days=0)

    # external CA: step 1 CSR with the MS template, step 2 import
    from ipalib.x509 import MSCSTemplateV1
    ext_token = SoftToken(testing=True)
    ext_key = install.generate_ca_key(ext_token, key_size=2048)
    csr_der = install.create_ca_csr(ext_token, ext_key, CA_SUBJECT, None,
                                    ms_template=MSCSTemplateV1('SubCA'))
    csr = crypto_x509.load_der_x509_csr(csr_der)
    assert csr.is_signature_valid
    oids = [e.oid.dotted_string for e in csr.extensions]
    assert oids == ['2.5.29.14', '2.5.29.19', '2.5.29.15',
                    '1.3.6.1.4.1.311.20.2']
    root = ca_keypair_factory(subject='CN=External Root,O=Example')
    signed = (
        crypto_x509.CertificateBuilder()
        .subject_name(csr.subject).issuer_name(root.certificate.subject)
        .public_key(csr.public_key()).serial_number(4242)
        .not_valid_before(NOW - datetime.timedelta(days=1))
        .not_valid_after(NOW + datetime.timedelta(days=3650))
        .add_extension(crypto_x509.BasicConstraints(ca=True,
                                                    path_length=0),
                       critical=True)
        .sign(root.private_key, hashes.SHA256()))
    signed_der = signed.public_bytes(serialization.Encoding.DER)
    with pytest.raises(errors.CAValueError):
        install.import_ca_certificate(ext_token, signed_der, now=NOW)
    with pytest.raises(errors.CAValueError):
        # the certificate of another key
        install.import_ca_certificate(token, signed_der, [root.der],
                                      now=NOW)
    chain = install.import_ca_certificate(ext_token, signed_der,
                                          [root.der], now=NOW)
    assert chain == ['CN=External Root,O=Example']
    assert ext_token.get_certificate(constants.CA_SIGNING_NICKNAME) == \
        signed_der
    leaf = crypto_x509.CertificateBuilder().subject_name(
        csr.subject).issuer_name(root.certificate.subject).public_key(
        csr.public_key()).serial_number(1).not_valid_before(
        NOW).not_valid_after(NOW + datetime.timedelta(days=1)).sign(
        root.private_key, hashes.SHA256())
    with pytest.raises(errors.CAValueError):
        install.import_ca_certificate(
            ext_token, leaf.public_bytes(serialization.Encoding.DER),
            [root.der], now=NOW)


def test_install_replica_keys(ca_config_factory):
    from ipaserver.ca.token.softtoken import SoftToken
    token = SoftToken(testing=True)
    config = ca_config_factory()
    fetched = []

    def fetch(nickname):
        fetched.append(nickname)
        raise errors.CustodiaError('no Custodia in this test')

    with pytest.raises(errors.CustodiaError):
        install.install_replica_keys(config, token, fetch)
    assert fetched == [constants.CA_SIGNING_NICKNAME]
    hsm = ca_config_factory({'token': {
        'type': 'pkcs11', 'module': tok.SOFTHSM_LIBRARY,
        'token_name': 'hsm'}})
    with pytest.raises(errors.NotSupported):
        install.install_replica_keys(hsm, token, fetch)
    assert install.shared_nicknames(kra=True) == [
        constants.CA_SIGNING_NICKNAME, constants.OCSP_SIGNING_NICKNAME,
        constants.SUBSYSTEM_NICKNAME, constants.CA_AUDIT_SIGNING_NICKNAME,
        constants.KRA_TRANSPORT_NICKNAME, constants.KRA_STORAGE_NICKNAME,
        constants.KRA_AUDIT_SIGNING_NICKNAME]


def test_import_profiles_validation(ca_tmpdir):
    class Repo:
        def __init__(self):
            self.stored = {}

        def exists(self, pid):
            return pid in self.stored

        def add(self, pid, class_id, data):
            self.stored[pid] = (class_id, data)

        def update(self, pid, data, class_id=None):
            self.stored[pid] = (class_id, data)

    class Engine:
        def __init__(self):
            self.validated = []
            self.invalidated = []

        def validate_profile(self, pid, class_id, properties,
                             dogtag_compatible=None):
            assert dogtag_compatible is True
            if 'bad' in properties:
                raise errors.BadRequestException('Invalid profile')
            self.validated.append((pid, class_id, dict(properties)))

        def invalidate(self, pid=None):
            self.invalidated.append(pid)

    class Runtime:
        def __init__(self):
            self.profiles = Engine()
            self.repositories = type('R', (), {'profiles': Repo()})()

    runtime = Runtime()
    directory = os.path.join(ca_tmpdir, 'p')
    os.makedirs(directory)
    with open(os.path.join(directory, 'one.cfg'), 'w') as f:
        f.write('profileId=one\nclassId=caEnrollImpl\nname=$DOMAIN\n'
                'enable=false\n')
    with open(os.path.join(directory, 'ignored.UPGRADE.cfg'), 'w') as f:
        f.write('x=y\n')
    assert install.import_profiles(runtime, directory,
                                   {'DOMAIN': 'ipa.test'}) == ['one']
    class_id, data = runtime.repositories.profiles.stored['one']
    assert class_id == 'caEnrollImpl'
    assert data == b'enable=true\nenableBy=admin\nname=ipa.test\n'
    # kept unless overwrite
    assert install.import_profiles(runtime, directory,
                                   {'DOMAIN': 'x'}) == []
    assert install.import_profiles(runtime, directory, {'DOMAIN': 'x'},
                                   overwrite=True) == ['one']
    with pytest.raises(errors.CAValueError):
        install.import_profiles(runtime, directory,
                                {'DOMAIN': 'evil\nauth.class_id=x'},
                                overwrite=True)
    with pytest.raises(errors.CAValueError):
        install.import_profiles(runtime, directory, {}, overwrite=True)
    with open(os.path.join(directory, 'two.cfg'), 'w') as f:
        f.write('profileId=other\n')
    with pytest.raises(errors.CAValueError):
        install.import_profiles(runtime, directory, None, ['two'])
    with open(os.path.join(directory, 'two.cfg'), 'w') as f:
        f.write('bad=1\n')
    with pytest.raises(errors.CAValueError):
        install.import_profiles(runtime, directory, None, ['two'])
    with pytest.raises(errors.CAValueError):
        install.import_profiles(runtime, directory, None, ['../x'])
    with pytest.raises(errors.CAValueError):
        install.import_profiles(runtime, os.path.join(directory, 'nope'),
                                None)


def test_dit_tables():
    ca = install.ca_dit_entries()
    dns = [dn for dn, _attrs in ca]
    assert dns[0] == constants.IPACA_SUFFIX
    # parents always come first
    seen = set()
    for dn in dns:
        if dn != constants.IPACA_SUFFIX:
            assert dn[1:] in seen, dn
        seen.add(dn)
    kra = install.kra_dit_entries()
    assert kra[0][0] == constants.KRA_SUFFIX
    assert install.system_trust_flags(
        constants.KRA_AUDIT_SIGNING_NICKNAME) == 'u,u,Pu'
    assert install.system_trust_flags(
        'hsm:' + constants.CA_SIGNING_NICKNAME) == 'CT,C,C'
    assert install.system_trust_flags(constants.SUBSYSTEM_NICKNAME) == \
        'u,u,u'


def test_shipped_data_files_required(ca_tmpdir):
    with pytest.raises(errors.CAError):
        install.install_schema(object(), data_dir=ca_tmpdir)
    with pytest.raises(errors.CAError):
        install.add_acl_resources(object(), data_dir=ca_tmpdir)
    # the shipped files exist in the golden capture and in install/share/ng
    # (byte equality: test_install_data.py)
    for name in install.DOGTAG_SCHEMA_FILES + (install.CA_ACL_FILE,
                                               install.KRA_ACL_FILE):
        assert os.path.isfile(os.path.join(SCHEMA_DIR, name))
        assert os.path.isfile(os.path.join(NG_DOGTAG_DIR, name))


class _SchemaConnection:
    """python-ldap stand-in serving ``cn=schema`` (install_schema)."""

    def __init__(self, attribute_types, object_classes):
        self.values = {'attributeTypes': list(attribute_types),
                       'objectClasses': list(object_classes)}
        self.modlists = []

    def search_ext_s(self, dn, scope, filterstr, attrs):
        assert dn == 'cn=schema' and scope == ldap.SCOPE_BASE
        return [(dn, {k: list(v) for k, v in self.values.items()})]

    def modify_ext_s(self, dn, modlist):
        assert dn == 'cn=schema'
        self.modlists.append(modlist)
        for _op, attr, values in modlist:
            self.values[attr].extend(values)


def _shipped_schema():
    elements = {'attributetypes': [], 'objectclasses': []}
    for name in install.DOGTAG_SCHEMA_FILES:
        path = os.path.join(NG_DOGTAG_DIR, name)
        for mods in install._schema_modlists(path):
            for _op, attr, value in mods:
                elements[attr.lower()].append(value.encode())
    return elements['attributetypes'], elements['objectclasses']


def test_install_schema_adds_only_missing_elements():
    """T4-F1: 389-ds accepts an add of an identical definition, so a
    re-run must not send the elements the server already has (nsSchemaCSN
    and 99user.ldif would change on every ipa-server-upgrade)."""
    require_tree()
    attribute_types, object_classes = _shipped_schema()
    assert len(attribute_types) + len(object_classes) == 182
    missing_at = attribute_types.pop()
    missing_oc = object_classes.pop()
    # the server's own rendering (case, spacing) of what it has
    served = [b'  ' + v.replace(b'NAME', b'NAME ').upper()
              for v in attribute_types]
    conn = _SchemaConnection(served, object_classes)
    assert install.install_schema(conn, data_dir=NG_DOGTAG_DIR) == 2
    sent = [values[0] for modlist in conn.modlists
            for _op, _attr, values in modlist]
    assert sent == [missing_at, missing_oc]
    conn.modlists.clear()
    assert install.install_schema(conn, data_dir=NG_DOGTAG_DIR) == 0
    assert conn.modlists == []


def test_schema_element_ids():
    assert install._schema_element_ids(
        "( 2.5.4.3 NAME ( 'cn' 'commonName' ) SUP name )") == \
        ('2.5.4.3', {'cn', 'commonname'})
    assert install._schema_element_ids(
        b"( authorityID-oid NAME 'authorityID' DESC 'x' )") == \
        ('authorityid-oid', {'authorityid'})


@pytest.mark.ldapserver
def test_install_schema_rerun_leaves_the_schema_alone(first_master):
    server = first_master.server
    before = server.entry('cn=schema', ['nsSchemaCSN'])
    assert install.install_schema(first_master.pool,
                                  data_dir=NG_DOGTAG_DIR) == 0
    assert server.entry('cn=schema', ['nsSchemaCSN']) == before


def test_create_agent_validation():
    with pytest.raises(errors.CAValueError):
        install.create_agent(object(), 'bad uid,x', None, [])
    with pytest.raises(errors.CAValueError):
        install.create_agent(object(), 'ipara', None, 'groups')
    with pytest.raises(errors.CAValueError):
        install.create_agent(object(), 'ipara', None, [], user_type='root')
    with pytest.raises(errors.CAValueError):
        install.create_agent(object(), 'ipara', None, [],
                             suffix='o=other')


@pytest.mark.ldapserver
def test_update_people_and_renewal_entries(first_master, ca_keypair_factory):
    pool = first_master.pool
    server = first_master.server
    old = first_master.ra_der
    install.create_agent(pool, 'extra', old, [])
    other = ca_keypair_factory(subject='CN=IPA RA,O=IPA.TEST')
    updated = install.update_people_certificates(pool, old, other.der)
    assert {str(d).lower() for d in updated} == {
        'uid=ipara,ou=people,o=ipaca', 'uid=extra,ou=people,o=ipaca',
        'uid=ipakra,ou=people,o=kra,o=ipaca'}
    entry = server.entry('uid=ipara,ou=People,o=ipaca')
    assert entry['userCertificate'] == [old, other.der]
    from ipaserver.ca.storage.users import certificate_description
    assert entry['description'] == [
        certificate_description(other.der).encode()]
    dn = install.store_renewal_certificate(pool, BASEDN, 'ipaCert', old)
    assert server.entry(dn)['objectClass'] == [b'top', b'pkiuser',
                                               b'nsContainer']
    install.store_renewal_certificate(pool, BASEDN, 'ipaCert', other.der)
    assert server.entry(dn)['userCertificate'] == [other.der]
    from ipaserver.ca.storage.ngconfig import CAMirror
    mirror = CAMirror(pool, first_master.config)
    assert mirror.renewal_certificate('ipaCert') == other.der
    with pytest.raises(errors.CAValueError):
        install.store_renewal_certificate(pool, BASEDN, 'a,b', old)
    shutil.rmtree(first_master.config.paths.publish_dir, ignore_errors=True)


@pytest.mark.ldapserver
def test_update_people_repairs_desynchronised_agents(first_master,
                                                     ca_keypair_factory,
                                                     ca_tmpdir):
    """T8-F3: the RA certificate in ra-agent.pem was replaced without
    LDAP (description names another serial); cert-fix's renewal must
    still reach uid=ipara and uid=ipakra, matched on issuer and subject
    like the framework's update_people_entry."""
    from ipaserver.ca.storage.users import certificate_description
    pool = first_master.pool
    server = first_master.server

    def ra_certificate(name):
        return install.issue_ra_agent_certificate(
            first_master.runtime, SUBJECT_BASE,
            cert_path=os.path.join(ca_tmpdir, name + '.pem'),
            key_path=os.path.join(ca_tmpdir, name + '.key'), now=NOW)
    stale = ra_certificate('stale')
    renewed = ra_certificate('renewed')
    assert len({stale, renewed, first_master.ra_der}) == 3
    agents = (DN('uid=ipara,ou=people,o=ipaca'),
              DN('uid=ipakra,ou=people,o=kra,o=ipaca'))
    fields = certificate_description(first_master.ra_der).split(';', 2)
    fields[1] = '4242'
    with server.admin() as conn:
        for dn in agents:
            conn.modify_s(str(dn), [(ldap.MOD_REPLACE, 'description',
                                     [';'.join(fields).encode()])])
    somebody = ca_keypair_factory(subject='CN=Somebody,O=IPA.TEST')
    install.create_agent(pool, 'somebody', somebody.der, [])
    updated = {str(d).lower() for d in
               install.update_people_certificates(pool, stale, renewed)}
    assert {str(d).lower() for d in agents} <= updated
    assert 'uid=somebody,ou=people,o=ipaca' not in updated
    for dn in agents:
        entry = server.entry(dn)
        assert entry['description'] == [
            certificate_description(renewed).encode()]
        assert renewed in entry['userCertificate']
    assert install.people_containers(pool) == [constants.PEOPLE_DN,
                                               constants.KRA_PEOPLE_DN]


# ---------------------------------------------------------------------------
# system certificate key types (after every first-master test: the
# fixtures below reset the directory)
# ---------------------------------------------------------------------------

#: the profiles of the CA and KRA system certificates
SYSTEM_PROFILE_IDS = sorted({p for _n, p, _c in install.CA_SYSTEM_CERTS +
                             install.KRA_SYSTEM_CERTS})
SYSTEM_NICKNAMES = [n for n, _p, _c in install.CA_SYSTEM_CERTS +
                    install.KRA_SYSTEM_CERTS]


def _public_spki(public_key):
    return public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)


def system_runtime(ipaca_conn, ipaca_config_factory, ca, profile_ids=None,
                   profile_dir=None):
    """Runtime on a SoftToken holding the host CA *ca*, with the shipped
    system profiles imported."""
    from ipaserver.ca.token.softtoken import SoftToken
    require_tree()
    token = SoftToken.from_keys({constants.CA_SIGNING_NICKNAME:
                                 (ca.private_key, ca.der)})
    runtime = sup.make_runtime(sup.make_config(ipaca_config_factory),
                               ipaca_conn, token, FixedClock(NOW))
    install.create_host_authority(runtime)
    install.import_profiles(runtime, profile_dir or NG_PROFILE_DIR, None,
                            profile_ids=profile_ids or SYSTEM_PROFILE_IDS)
    return runtime, token


def assert_untouched(token):
    """Only the CA key and certificate are on the token."""
    assert token.list_private_keys() == [constants.CA_SIGNING_NICKNAME]
    assert [n for n, _der in token.list_certificates()] == [
        constants.CA_SIGNING_NICKNAME]


@pytest.mark.ldapserver
@pytest.mark.parametrize('ca_curve, curve, name', [
    ('secp256r1', 'P-256', 'secp256r1'),
    ('secp384r1', 'P-384', 'secp384r1'),
    ('secp256r1', 'P-521', 'secp521r1')])
def test_system_certificates_with_ec_keys(ipaca_conn, ipaca_config_factory,
                                          ca_keypair_factory, ca_curve,
                                          curve, name):
    """CRYPTO-3: ``key_type='ec'`` gives the OCSP and audit signing
    certificates EC keys and the RSA-only ones (subsystem, KRA transport
    and storage) RSA keys of *key_size* under an EC host CA."""
    ca = ca_keypair_factory('ec', curve=ca_curve)
    runtime, token = system_runtime(ipaca_conn, ipaca_config_factory, ca)
    system = install.issue_system_certificates(
        runtime, SUBJECT_BASE, key_type='ec', curve=curve, kra=True)
    assert sorted(system) == sorted(SYSTEM_NICKNAMES)
    assert token.list_private_keys() == sorted(
        SYSTEM_NICKNAMES + [constants.CA_SIGNING_NICKNAME])
    for nickname in SYSTEM_NICKNAMES:
        cert = crypto_x509.load_der_x509_certificate(system[nickname])
        cert.verify_directly_issued_by(ca.certificate)
        public = cert.public_key()
        assert _public_spki(public) == _public_spki(
            token.get_private_key(nickname).public_key)
        assert token.get_certificate(nickname) == system[nickname]
        if nickname in install.RSA_SYSTEM_NICKNAMES:
            assert public.key_size == 2048, nickname
        else:
            assert public.curve.name == name, nickname
    assert install.RSA_SYSTEM_NICKNAMES == {
        constants.SUBSYSTEM_NICKNAME, constants.KRA_TRANSPORT_NICKNAME,
        constants.KRA_STORAGE_NICKNAME}
    # idempotent
    assert install.issue_system_certificates(
        runtime, SUBJECT_BASE, key_type='ec', curve=curve,
        kra=True) == system


@pytest.mark.ldapserver
@pytest.mark.parametrize('kwargs, message', [
    ({'key_type': 'ml-dsa'}, 'RSA or EC'),
    ({'key_type': 'dsa'}, 'unsupported key type'),
    ({'key_type': 'ec', 'curve': 'P-192'}, 'curve'),
    ({'key_size': 1024}, 'RSA key size'),
    # every profile caps RSA at 4096 bits (keyParameters)
    ({'key_size': 8192}, 'profile caOCSPCert does not accept the RSA-8192'),
    # the EC OCSP and audit keys would be accepted; the RSA-only
    # subsystem key is checked before the OCSP key is generated
    ({'key_type': 'ec', 'curve': 'P-256', 'key_size': 8192},
     'profile caSubsystemCert does not accept the RSA-8192'),
])
def test_system_certificates_checked_before_any_key(
        ipaca_conn, ipaca_config_factory, ca_keypair_factory, kwargs,
        message):
    """CRYPTO-3: unsupported parameters raise CAValueError before a key
    is generated or a request is stored."""
    ca = ca_keypair_factory('ec', curve='secp256r1')
    runtime, token = system_runtime(ipaca_conn, ipaca_config_factory, ca)
    with pytest.raises(errors.CAValueError, match=message):
        install.issue_system_certificates(runtime, SUBJECT_BASE, kra=True,
                                          **kwargs)
    assert_untouched(token)
    assert runtime.repositories.requests.find(size=10) == []


@pytest.mark.ldapserver
def test_system_certificates_follow_the_stored_profile(
        ipaca_conn, ipaca_config_factory, ca_keypair_factory, ca_tmpdir):
    """CRYPTO-3: the key constraints of the stored profiles are checked
    for every certificate before the first key is generated."""
    with open(os.path.join(NG_PROFILE_DIR, 'caSignedLogCert.cfg')) as f:
        text = f.read()
    prefix = 'policyset.caLogSigningSet.3.constraint.params.'
    assert prefix + 'keyType=-\n' in text
    text = text.replace(prefix + 'keyType=-\n', prefix + 'keyType=EC\n')
    text = text.replace(
        prefix + 'keyParameters=1024,2048,3072,4096,nistp256,nistp521\n',
        prefix + 'keyParameters=nistp521\n')
    with open(os.path.join(ca_tmpdir, 'caSignedLogCert.cfg'), 'w') as f:
        f.write(text)
    ca = ca_keypair_factory('ec', curve='secp256r1')
    runtime, token = system_runtime(
        ipaca_conn, ipaca_config_factory, ca,
        profile_ids=[p for p in SYSTEM_PROFILE_IDS
                     if p != 'caSignedLogCert'])
    install.import_profiles(runtime, ca_tmpdir, None)
    # caOCSPCert (first) accepts P-256, caSignedLogCert (third) does not
    with pytest.raises(errors.CAValueError,
                       match='caSignedLogCert does not accept the EC P-256'):
        install.issue_system_certificates(runtime, SUBJECT_BASE,
                                          key_type='ec', curve='P-256')
    assert_untouched(token)
    system = install.issue_system_certificates(
        runtime, SUBJECT_BASE, key_type='ec', curve='P-521')
    audit = crypto_x509.load_der_x509_certificate(
        system[constants.CA_AUDIT_SIGNING_NICKNAME])
    assert audit.public_key().curve.name == 'secp521r1'


@pytest.mark.ldapserver
def test_system_certificates_existing_keys(ipaca_conn, ipaca_config_factory,
                                           ca_keypair_factory):
    """CRYPTO-3: a key without certificate is reused only with the
    planned type; an EC subsystem key (left by an earlier build) is
    refused before another key is generated."""
    ca = ca_keypair_factory('ec', curve='secp256r1')
    runtime, token = system_runtime(ipaca_conn, ipaca_config_factory, ca)
    token.generate_key_pair(constants.SUBSYSTEM_NICKNAME, 'EC',
                            curve='P-256', extractable=True)
    with pytest.raises(errors.CAValueError,
                       match="'subsystemCert cert-pki-ca' exists without "
                             "certificate with type EC, not RSA"):
        install.issue_system_certificates(runtime, SUBJECT_BASE,
                                          key_type='ec')
    assert token.list_private_keys() == sorted(
        [constants.CA_SIGNING_NICKNAME, constants.SUBSYSTEM_NICKNAME])
    token.delete_private_key(constants.SUBSYSTEM_NICKNAME)
    # an interrupted run left an RSA-3072 OCSP key: it is reused
    ocsp_key = token.generate_key_pair(constants.OCSP_SIGNING_NICKNAME,
                                       'RSA', key_size=3072,
                                       extractable=True)
    system = install.issue_system_certificates(runtime, SUBJECT_BASE)
    ocsp = crypto_x509.load_der_x509_certificate(
        system[constants.OCSP_SIGNING_NICKNAME])
    assert _public_spki(ocsp.public_key()) == _public_spki(
        ocsp_key.public_key)
    subsystem = crypto_x509.load_der_x509_certificate(
        system[constants.SUBSYSTEM_NICKNAME])
    assert subsystem.public_key().key_size == 2048


@pytest.mark.ldapserver
def test_system_certificates_discard_key_of_failed_issuance(
        ipaca_conn, ipaca_config_factory, ca_keypair_factory, monkeypatch):
    """CRYPTO-3: a key generated for a certificate that cannot be issued
    is deleted; the certificates issued before it are kept and reused."""
    ca = ca_keypair_factory('ec', curve='secp256r1')
    runtime, token = system_runtime(ipaca_conn, ipaca_config_factory, ca)
    engine = runtime.ca
    issue_direct = engine.issue_direct

    def failing(profile_id, csr, **kwargs):
        if profile_id == constants.PROFILE_SUBSYSTEM_CERT:
            raise errors.PolicyRejected('injected failure')
        return issue_direct(profile_id, csr, **kwargs)

    monkeypatch.setattr(engine, 'issue_direct', failing)
    with pytest.raises(errors.PolicyRejected, match='injected failure'):
        install.issue_system_certificates(runtime, SUBJECT_BASE,
                                          key_type='ec')
    assert token.list_private_keys() == sorted(
        [constants.CA_SIGNING_NICKNAME, constants.OCSP_SIGNING_NICKNAME])
    ocsp_der = token.get_certificate(constants.OCSP_SIGNING_NICKNAME)
    with pytest.raises(errors.KeyNotFound):
        token.get_certificate(constants.SUBSYSTEM_NICKNAME)
    monkeypatch.undo()
    system = install.issue_system_certificates(runtime, SUBJECT_BASE,
                                               key_type='ec')
    assert system[constants.OCSP_SIGNING_NICKNAME] == ocsp_der
    assert token.list_private_keys() == sorted(
        [constants.CA_SIGNING_NICKNAME] +
        [n for n, _p, _c in install.CA_SYSTEM_CERTS])
