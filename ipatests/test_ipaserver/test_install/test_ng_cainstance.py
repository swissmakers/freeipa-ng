#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""The CA installer of freeipa-ng (``ipaserver.install.cainstance``).

* step order of the first CA, the external CA steps, CA replicas (the
  ``o=ipaca`` DIT only after the replication was initialised) and RA-only
  replicas;
* the first-CA sequence run for real on the throwaway 389-ds of the CA
  tests and an NSS softoken, followed by an in-process issuance
  (``certs.issue_certificate_locally``, D-INT-11);
* external CA step 1 (CSR, ``SystemExit(0)``, sysrestore marker, key kept)
  and step 2 (chain validation and import);
* the certmonger tracking table, the renewal helper registration, the
  hidden phase-in decision, the CRL generation flag check, the sysrestore
  keys, the time zone rule (R-T1) and the CA key backup.
"""

import datetime
import os
import subprocess

import ldap
import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

import ipalib.constants
from ipalib import errors
from ipalib.install import sysrestore
from ipaplatform.constants import constants as platform_constants
from ipaplatform.paths import paths
from ipapython import ipaldap
from ipapython.dn import DN

from ipaserver.ca import config as config_mod
from ipaserver.ca import constants
from ipaserver.ca import install as ca_install
from ipaserver.install import cainstance
from ipaserver.install import certs
from ipaserver.install import installutils
from ipaserver.install.dogtaginstance import KeySpec, PKIIniLoader

from ipatests.test_ipaserver.test_ca import conftest as ca_conftest
from ipatests.test_ipaserver.test_ca import test_token_helpers as tok
from ipatests.test_ipaserver.test_ca import ldapserver
from ipatests.test_ipaserver.test_ca.ldapserver import BASEDN
from ipatests.test_ipaserver.test_ca.test_install_data import (
    NG_DOGTAG_DIR, NG_PROFILE_DIR, require_tree)
from ipatests.test_ipaserver.test_ca.test_profile_support import (
    IPA_PROFILE_DIR, TEMPLATE_VALUES)

REALM = 'IPA.TEST'
FQDN = 'ca1.ipa.test'
DOMAIN = 'ipa.test'
DM_PASSWORD = 'DMSecret123!'
CA_SUBJECT = DN('CN=Certificate Authority,O=IPA.TEST')
SUBJECT_BASE = DN('O=IPA.TEST')

#: the platform paths of the native CA (integration plan 3.10)
NG_PATHS = {
    'IPA_CA_CONF_DIR': 'etc',
    'IPA_CA_CONF': 'etc/ipa-ca.conf',
    'IPA_CA_STATE_DIR': 'state',
    'IPA_CA_TOKEN_DIR': 'state/alias',
    'IPA_CA_PASSWORD_CONF': 'state/password.conf',
    'IPA_CA_TOKEN_GENERATION': 'state/token.generation',
    'IPA_CA_KEYTAB': 'state/ipa-ca.keytab',
    'IPA_CA_CUSTODIA_KEYS': 'state/ipa-ca.keys',
    'IPA_CA_LOG_DIR': 'log',
    'IPA_CA_AUDIT_LOG': 'log/audit.log',
    'IPA_CA_RUN_DIR': 'run',
    'HTTPD_IPA_CA_CONF': 'httpd-ipa-ca.conf',
    'IPA_CA_RENEW_AGENT_SUBMIT': 'ipa-ca-renew-agent-submit',
    'RA_AGENT_PEM': 'ra-agent.pem',
    'RA_AGENT_KEY': 'ra-agent.key',
    'IPA_CA_CRT': 'ca.crt',
    'KDC_CA_BUNDLE_PEM': 'kdc-ca-bundle.pem',
    'CA_BUNDLE_PEM': 'ca-bundle.pem',
    'CACERT_P12': 'cacert.p12',
    'PKI_CA_PUBLISH_DIR': 'publish',
    'SYSRESTORE': 'sysrestore',
    'IPA_DEFAULT_CONF': 'default.conf',
}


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
    server.instance = 'ipang%s%d' % ('cainst', os.getpid())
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


@pytest.fixture
def ng_paths(tmp_path, monkeypatch):
    """Point the platform paths of the CA below *tmp_path*."""
    for name, relative in NG_PATHS.items():
        monkeypatch.setattr(paths, name, str(tmp_path / relative),
                            raising=False)
    (tmp_path / 'sysrestore').mkdir()
    (tmp_path / 'default.conf').write_text(
        '[global]\nrealm = %s\nhost = %s\n' % (REALM, FQDN))
    monkeypatch.setattr(platform_constants, 'IPA_CA_USER', 'ipaca',
                        raising=False)
    monkeypatch.setattr(platform_constants, 'IPA_CA_GROUP', 'ipaca',
                        raising=False)
    monkeypatch.delenv(cainstance.TIMEZONE_ENV, raising=False)
    return tmp_path


class FakeEnv:
    realm = REALM
    domain = DOMAIN
    host = FQDN
    basedn = DN(BASEDN)
    container_masters = DN(('cn', 'masters'), ('cn', 'ipa'), ('cn', 'etc'))
    container_ca = DN(('cn', 'cas'), ('cn', 'ca'))
    container_certprofile = DN(('cn', 'certprofiles'), ('cn', 'ca'))
    container_caacl = DN(('cn', 'caacls'), ('cn', 'ca'))
    container_ca_renewal = DN(('cn', 'ca_renewal'), ('cn', 'ipa'),
                              ('cn', 'etc'))
    container_service = DN(('cn', 'services'), ('cn', 'accounts'))
    startup_timeout = 300
    key_type_size = 'rsa:2048'
    ldap_uri = 'ldapi://%2Frun%2Fslapd-IPA-TEST.socket'


class FakeLDAP:
    """``api.Backend.ldap2`` stand-in for the step-order tests."""

    def isconnected(self):
        return True


class LDAPClient(ipaldap.LDAPClient):
    """An ``ldap2``-like client of the test 389-ds."""

    def isconnected(self):
        return self._conn is not None


class FakeBackend:
    def __init__(self, ldap2):
        self.ldap2 = ldap2


class FakeAPI:
    def __init__(self, ldap2=None):
        self.env = FakeEnv()
        self.Backend = FakeBackend(ldap2 or FakeLDAP())


def add_main_suffix_entries(server):
    """cn=ipaConfig, cn=ipa,cn=cas,cn=ca and the CA role entry of FQDN."""
    from ipatests.test_ipaserver.test_ca import test_engine_support as sup
    with server.admin() as conn:
        for dn, attrs in (
                ('cn=ipaConfig,cn=etc,%s' % BASEDN, [
                    ('objectClass', [b'top', b'nsContainer',
                                     b'extensibleObject']),
                    ('cn', [b'ipaConfig']),
                    ('ipaCertificateSubjectBase', [str(SUBJECT_BASE)
                                                   .encode()])]),
                ('cn=ipa,cn=cas,cn=ca,%s' % BASEDN, [
                    ('objectClass', [b'top', b'ipaca']),
                    ('cn', [b'ipa']), ('ipaCaId', [b'00000000']),
                    ('ipaCaSubjectDN', [str(CA_SUBJECT).encode()]),
                    ('ipaCaIssuerDN', [str(CA_SUBJECT).encode()]),
                    ('ipaCaRandomSerialNumberVersion', [b'0'])])):
            try:
                conn.add_s(dn, attrs)
            except ldap.ALREADY_EXISTS:
                pass
    try:
        sup.add_master(server, FQDN, flags=('enabledService',
                                            'caRenewalMaster'))
    except ldap.ALREADY_EXISTS:
        pass


def _sstore(path):
    return sysrestore.StateFile(str(path / 'sysrestore'))


def _new_instance(path):
    ca = cainstance.CAInstance(realm=REALM, host_name=FQDN)
    ca.sstore = _sstore(path)
    return ca


# ---------------------------------------------------------------------------
# step order
# ---------------------------------------------------------------------------

@pytest.fixture
def recorded_steps(ng_paths, monkeypatch):
    """configure_instance() collects its steps without running them."""
    monkeypatch.setattr(cainstance, 'api', FakeAPI())
    monkeypatch.setattr(cainstance, '_host_timezone', lambda: None)
    recorded = {}

    def start_creation(self, start_message=None, end_message=None,
                       show_service_name=True, runtime=None):
        recorded['steps'] = [method.__name__ for _m, method, _r in
                             self.steps]
        recorded['runtime'] = runtime
        self.steps = []

    monkeypatch.setattr(cainstance.CAInstance, 'start_creation',
                        start_creation)

    def configure(**kwargs):
        ca = _new_instance(ng_paths)
        options = dict(subject_base=SUBJECT_BASE, ca_subject=CA_SUBJECT)
        options.update(kwargs)
        ca.configure_instance(FQDN, DM_PASSWORD, **options)
        return ca, recorded['steps']
    return configure


def _before(steps, first, second):
    return steps.index(first) < steps.index(second)


def test_first_master_steps(recorded_steps):
    ca, steps = recorded_steps()
    assert steps[0] == '_backup_state_installed'
    # token and CA certificate before o=ipaca; o=ipaca before the
    # engine needs it; the principal before its autobind mapping
    for first, second in (
            ('_write_config', '_create_token'),
            ('_create_token', '_generate_ca_key'),
            ('_generate_ca_key', '_create_self_signed_ca'),
            ('_create_self_signed_ca', '_create_backend'),
            ('_create_backend', '_install_schema'),
            ('_install_schema', '_create_dit'),
            ('_create_dit', '_create_indexes'),
            ('_create_dit', '_create_host_authority'),
            ('_create_host_authority', '_record_ca_certificate'),
            ('_record_ca_certificate', '_import_system_profiles'),
            ('_import_system_profiles', '_issue_system_certificates'),
            ('_issue_system_certificates', '_issue_ra_certificate'),
            ('_issue_ra_certificate', '_create_ra_agent'),
            ('_create_ra_agent', '_setup_acme'),
            ('_create_principal', '_configure_autobind'),
            ('_configure_autobind', '_enable_instance'),
            ('_register_security_domain', '_enable_instance'),
            ('_enable_instance', 'configure_renewal'),
            ('configure_certmonger_renewal_helpers', 'configure_renewal'),
            ('_export_ca_chain', 'configure_renewal'),
            ('configure_renewal', '_configure_httpd'),
            ('import_included_profiles', 'ensure_default_caacl'),
            ('ensure_ipa_authority_entry',
             '_store_random_serial_number_state'),
            ('_store_random_serial_number_state', '_backup_ca_keys')):
        assert _before(steps, first, second), (first, second)
    for absent in ('_setup_replication', '_import_replica_keys',
                   '_detect_timezone', '_create_ca_csr',
                   '_import_external_ca_certificate', '_configure_hsm_nssdb',
                   '_store_hsm_configuration_state'):
        assert absent not in steps
    assert ca.dogtag_timezone == 'UTC'
    assert ca.ca_key == KeySpec('rsa', key_size=3072)
    assert ca.ca_cert_signing_algorithm == 'SHA256withRSA'
    assert ca.signing_algorithm == 'SHA256withRSA'


def test_external_ca_step_one_stops_after_the_csr(recorded_steps):
    ca, steps = recorded_steps(csr_file='/root/ipa.csr', ca_type='ms-cs')
    assert steps[-1] == '_create_ca_csr'
    assert '_create_backend' not in steps
    assert _before(steps, '_generate_ca_key', '_create_ca_csr')
    assert ca.external == 1


def test_external_ca_step_two_imports_the_certificate(recorded_steps):
    ca, steps = recorded_steps(cert_file='/tmp/ca.pem',
                               cert_chain_file='/tmp/chain.pem')
    assert '_import_external_ca_certificate' in steps
    assert '_create_self_signed_ca' not in steps
    assert _before(steps, '_generate_ca_key',
                   '_import_external_ca_certificate')
    assert _before(steps, '_import_external_ca_certificate',
                   '_create_backend')
    assert ca.external == 2


def test_replica_steps(recorded_steps):
    ca, steps = recorded_steps(replica=True, master_host='dogtag1.ipa.test')
    # nothing is written into o=ipaca before its replication is set up
    first_ipaca_write = min(steps.index(name) for name in (
        '_create_dit', '_setup_acme', '_register_security_domain',
        '_create_host_authority'))
    assert steps.index('_setup_replication') < first_ipaca_write
    assert _before(steps, '_create_backend', '_setup_replication')
    assert _before(steps, '_install_schema', '_setup_replication')
    assert _before(steps, 'replica_ignore_initial_time_skew',
                   '_setup_replication')
    assert _before(steps, '_setup_replication',
                   'replica_revert_time_skew')
    # the zone of the replicated records decides the configuration
    assert _before(steps, '_setup_replication', '_detect_timezone')
    assert _before(steps, '_detect_timezone', '_write_config')
    assert _before(steps, '_create_token', '_import_replica_keys')
    assert _before(steps, '_import_replica_keys', '_create_host_authority')
    assert _before(steps, 'configure_certmonger_renewal_helpers',
                   '_import_ra_key')
    assert _before(steps, '_create_principal', '_configure_autobind')
    assert steps[-2:] == ['_finalize_replication', '_restore_file_contexts']
    for absent in ('_generate_ca_key', '_create_self_signed_ca',
                   '_issue_system_certificates', '_issue_ra_certificate',
                   '_create_ra_agent', '_export_ca_chain',
                   '_backup_ca_keys', 'ensure_default_caacl',
                   'ensure_ipa_authority_entry',
                   '_store_random_serial_number_state'):
        assert absent not in steps
    assert ca.replica


def test_principal_joins_the_ca_servers_group(ng_paths, monkeypatch):
    """SEC2-1: the service ACIs grant their rights to the members of the
    CA servers group; the principal joins it as soon as it exists, which
    on a replica is before the shared keys are fetched."""
    calls = []

    class PrincipalLDAP(FakeLDAP):
        def get_entry(self, dn, attrs_list=None):
            calls.append(('get_entry', dn))
            raise errors.NotFound(reason='no principal')

    fake_api = FakeAPI(PrincipalLDAP())
    monkeypatch.setattr(cainstance, 'api', fake_api)
    monkeypatch.setattr(installutils, 'kadmin_addprinc',
                        lambda principal: calls.append(('addprinc',
                                                        principal)))
    monkeypatch.setattr(installutils, 'create_keytab',
                        lambda path, principal: calls.append(('keytab',
                                                              principal)))
    monkeypatch.setattr(cainstance.CAInstance, 'move_service',
                        lambda self, principal: calls.append(('move',
                                                              principal)))
    monkeypatch.setattr(cainstance, '_chown_ipaca', lambda path, mode: None)

    def add_member(conn, basedn, realm, fqdn):
        calls.append(('member', conn, DN(basedn), realm, fqdn))
        return True

    monkeypatch.setattr(ca_install, 'add_ca_server_principal', add_member)
    ca = _new_instance(ng_paths)
    ca._create_principal()
    principal = 'ipa-ca/%s@%s' % (FQDN, REALM)
    assert [c[0] for c in calls] == ['get_entry', 'addprinc', 'move',
                                     'keytab', 'member']
    assert calls[1][1] == principal
    assert calls[-1] == ('member', fake_api.Backend.ldap2, DN(BASEDN),
                         REALM, FQDN)


def test_replica_joins_the_group_before_fetching_keys(recorded_steps):
    _ca, steps = recorded_steps(replica=True, master_host='ng1.ipa.test')
    assert _before(steps, '_create_principal', '_import_replica_keys')


def test_replica_with_ra_key_skips_the_import(recorded_steps, ng_paths):
    (ng_paths / 'ra-agent.pem').write_text('cert')
    _ca, steps = recorded_steps(replica=True, master_host='ng1.ipa.test')
    assert '_import_ra_key' not in steps


def test_ra_only_steps(recorded_steps, ng_paths):
    _ca, steps = recorded_steps(replica=True, ra_only=True,
                                master_host='ng1.ipa.test')
    assert steps == ['configure_certmonger_renewal_helpers',
                     '_import_ra_key']
    (ng_paths / 'ra-agent.pem').write_text('cert')
    _ca, steps = recorded_steps(replica=True, ra_only=True,
                                master_host='ng1.ipa.test')
    assert steps == []


def test_hsm_steps(recorded_steps):
    ca, steps = recorded_steps(token_name='ipa_token',
                               token_library_path='/usr/lib64/libsofthsm2.so',
                               token_password='Secret123')
    assert _before(steps, '_configure_hsm_nssdb', 'configure_renewal')
    assert '_store_hsm_configuration_state' in steps
    assert '_backup_ca_keys' not in steps
    assert ca.hsm_token_name == 'ipa_token'


def test_internal_token_is_not_an_hsm(recorded_steps):
    ca, steps = recorded_steps(token_name='internal')
    assert ca.hsm_token_name is None
    assert '_backup_ca_keys' in steps


def test_explicit_timezone(recorded_steps, monkeypatch):
    monkeypatch.setattr(cainstance, '_host_timezone',
                        lambda: 'America/New_York')
    ca, _steps = recorded_steps()
    assert ca.dogtag_timezone == 'America/New_York'
    monkeypatch.setenv(cainstance.TIMEZONE_ENV, 'Europe/Zurich')
    ca, _steps = recorded_steps()
    assert ca.dogtag_timezone == 'Europe/Zurich'
    monkeypatch.setenv(cainstance.TIMEZONE_ENV, 'Mars/Olympus')
    with pytest.raises(RuntimeError):
        recorded_steps()


def test_key_settings_precedence(recorded_steps, ng_paths):
    ca, _steps = recorded_steps(ca_key_type='rsa:4096',
                                ca_signing_algorithm='SHA384withRSA')
    assert ca.ca_key == KeySpec('rsa', key_size=4096)
    assert ca.ca_cert_signing_algorithm == 'SHA384withRSA'
    assert ca.signing_algorithm == 'SHA384withRSA'
    override = ng_paths / 'override.ini'
    override.write_text('[DEFAULT]\nipa_ca_key_size=8192\n'
                        'ipa_ca_key_algorithm=SHA512withRSA\n'
                        'ipa_key_size=3072\n'
                        '[CA]\npki_default_ocsp_uri=http://ocsp.ipa.test/\n')
    ca, _steps = recorded_steps(pki_config_override=str(override))
    assert ca.ca_key == KeySpec('rsa', key_size=8192)
    assert ca.ca_cert_signing_algorithm == 'SHA512withRSA'
    assert ca.signing_algorithm == 'SHA256withRSA'
    assert set(ca.system_keys.values()) == {KeySpec('rsa', key_size=3072)}
    assert ca.override.default_ocsp_uri == 'http://ocsp.ipa.test/'
    # the override file wins over --ca-key-type for the key, the command
    # line wins for the signing algorithm
    ca, _steps = recorded_steps(pki_config_override=str(override),
                                ca_key_type='rsa:2048',
                                ca_signing_algorithm='SHA384withRSA')
    assert ca.ca_key == KeySpec('rsa', key_size=8192)
    assert ca.ca_cert_signing_algorithm == 'SHA384withRSA'
    with pytest.raises(RuntimeError):
        recorded_steps(ca_key_type='mldsa')


def test_replica_signs_like_the_ca_certificate(recorded_steps, ng_paths):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = crypto_x509.Name.from_rfc4514_string(str(CA_SUBJECT))
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (crypto_x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(7)
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=30))
            .sign(key, hashes.SHA384()))
    (ng_paths / 'ca.crt').write_bytes(
        cert.public_bytes(serialization.Encoding.PEM))
    ca, _steps = recorded_steps(replica=True, master_host='ng1.ipa.test')
    assert ca.signing_algorithm == 'SHA384withRSA'
    assert ca.ca_cert_signing_algorithm is None


# ---------------------------------------------------------------------------
# certmonger
# ---------------------------------------------------------------------------

def test_tracking_requests_softoken(ng_paths):
    (ng_paths / 'state').mkdir()
    (ng_paths / 'state' / 'password.conf').write_text(
        'internal=SoftPin\nhardware-ipa_token=HsmPin\n')
    requests = cainstance.ca_tracking_requests()
    assert [r.get('nickname') for r in requests] == [
        'auditSigningCert cert-pki-ca', 'ocspSigningCert cert-pki-ca',
        'subsystemCert cert-pki-ca', 'caSigningCert cert-pki-ca', None]
    profiles = [r['profile'] for r in requests]
    assert profiles == ['caSignedLogCert', 'caOCSPCert', 'caSubsystemCert',
                        'caCACert', 'caSubsystemCert']
    for request in requests[:4]:
        assert request['certpath'] == paths.IPA_CA_TOKEN_DIR
        assert request['ca'] == 'dogtag-ipa-ca-renew-agent'
        assert request['pre_command'] == 'stop_ipaca'
        assert request['post_command'] == \
            'renew_ca_cert "%s"' % request['nickname']
        assert request['storage'] == 'NSSDB'
        assert request['token_name'] == 'internal'
        assert request['pin'] == 'SoftPin'
        assert request['nss_user'] is None
    ra = requests[4]
    assert ra == {
        'certpath': (paths.RA_AGENT_PEM, paths.RA_AGENT_KEY),
        'ca': 'dogtag-ipa-ca-renew-agent', 'profile': 'caSubsystemCert',
        'pre_command': 'renew_ra_cert_pre', 'post_command': 'renew_ra_cert',
        'storage': 'FILE'}
    # every row is a valid start_tracking() call
    import inspect
    from ipalib.install import certmonger
    parameters = inspect.signature(certmonger.start_tracking).parameters
    for request in requests:
        assert set(request) <= set(parameters)
    assert 'Server-Cert cert-pki-ca' not in cainstance.CAInstance.tracking_reqs


def test_tracking_requests_hsm(ng_paths):
    (ng_paths / 'state').mkdir()
    (ng_paths / 'state' / 'password.conf').write_text(
        'internal=SoftPin\nhardware-ipa_token=HsmPin\n')
    (ng_paths / 'etc').mkdir()
    (ng_paths / 'etc' / 'ipa-ca.conf').write_text(
        '[token]\ntype = pkcs11\nmodule = /usr/lib64/libsofthsm2.so\n'
        'token_name = ipa_token\n')
    for requests in (cainstance.ca_tracking_requests(),
                     cainstance.ca_tracking_requests('ipa_token')):
        for request in requests[:4]:
            assert request['token_name'] == 'ipa_token'
            assert request['pin'] == 'HsmPin'
            assert request['nss_user'] == 'ipaca'
    ca = cainstance.CAInstance(REALM)
    assert ca.hsm_enabled
    assert ca.token_name == 'ipa_token'


def test_tracking_requests_without_pin(ng_paths):
    requests = cainstance.ca_tracking_requests()
    assert all(r['pin'] is None for r in requests[:4])


class FakeProps:
    def __init__(self, store, path):
        self.store = store
        self.path = path

    def Get(self, interface, name):
        assert interface == 'org.fedorahosted.certmonger.ca'
        return self.store[self.path][name]

    def Set(self, interface, name, value, timeout=None):
        self.store[self.path][name] = value


class FakeCertmonger:
    def __init__(self, known):
        self.cas = {'/ca/%d' % i: {'nickname': name,
                                   'external-helper': helper}
                    for i, (name, helper) in enumerate(known.items())}
        self.added = []
        self.removed = []

    def find_ca_by_nickname(self, name):
        for path, ca in self.cas.items():
            if ca['nickname'] == name:
                return path
        return ''

    def add_known_ca(self, name, command, extra, timeout=None):
        assert timeout == ipalib.constants.CA_DBUS_TIMEOUT
        path = '/ca/%d' % (len(self.cas) + 10)
        self.cas[path] = {'nickname': name, 'external-helper': command}
        self.added.append(name)
        return True

    def remove_known_ca(self, path):
        self.removed.append(self.cas.pop(path)['nickname'])


class FakeBus:
    def __init__(self, certmonger):
        self.certmonger = certmonger

    def get_object(self, service, path):
        return path


@pytest.fixture
def fake_certmonger(ng_paths, monkeypatch):
    state = {}

    def install(known):
        manager = FakeCertmonger(known)
        bus = FakeBus(manager)

        class FakeService:
            def is_running(self):
                return True

            def start(self):
                pass

            def enable(self):
                pass

        services = type('KnownServices', (), {
            'certmonger': FakeService(), 'dbus': FakeService()})
        monkeypatch.setattr(cainstance.services, 'knownservices', services)

        def interface(obj, name):
            if name == 'org.fedorahosted.certmonger':
                return manager
            return FakeProps(manager.cas, obj)

        monkeypatch.setattr(cainstance.dbus, 'SystemBus', lambda: bus)
        monkeypatch.setattr(cainstance.dbus, 'Interface', interface)
        monkeypatch.setattr(
            cainstance.sysupgrade, 'set_upgrade_state',
            lambda section, key, value: state.__setitem__(
                (section, key), value))
        return manager, state
    return install


def test_renewal_helpers_are_registered(fake_certmonger):
    helper = paths.IPA_CA_RENEW_AGENT_SUBMIT
    old = '/usr/libexec/certmonger/dogtag-ipa-ca-renew-agent-submit'
    manager, state = fake_certmonger({
        'IPA': '/usr/libexec/certmonger/ipa-submit',
        'dogtag-ipa-ca-renew-agent': old,
        'dogtag-ipa-ca-renew-agent-reuse': helper + ' --reuse-existing',
    })
    changed = cainstance.configure_certmonger_renewal_helpers()
    assert changed == ['dogtag-ipa-ca-renew-agent',
                       'dogtag-ipa-ca-renew-agent-selfsigned']
    assert manager.added == ['dogtag-ipa-ca-renew-agent-selfsigned']
    helpers = {ca['nickname']: ca['external-helper']
               for ca in manager.cas.values()}
    assert helpers == {
        'IPA': '/usr/libexec/certmonger/ipa-submit',
        'dogtag-ipa-ca-renew-agent': helper,
        'dogtag-ipa-ca-renew-agent-reuse': helper + ' --reuse-existing',
        'dogtag-ipa-ca-renew-agent-selfsigned':
            helper + ' --force-self-signed',
    }
    assert state == {('ng_ca', 'renewal_helpers'): helper}
    assert cainstance.configure_certmonger_renewal_helpers() == []
    assert sorted(cainstance.remove_certmonger_renewal_helpers()) == [
        'dogtag-ipa-ca-renew-agent', 'dogtag-ipa-ca-renew-agent-reuse',
        'dogtag-ipa-ca-renew-agent-selfsigned']
    assert [ca['nickname'] for ca in manager.cas.values()] == ['IPA']


def test_configure_renewal_skips_tracked_requests(ng_paths, monkeypatch):
    (ng_paths / 'state').mkdir()
    (ng_paths / 'state' / 'password.conf').write_text('internal=SoftPin\n')
    tracked = {('cert-database', paths.IPA_CA_TOKEN_DIR,
                'cert-nickname', 'caSigningCert cert-pki-ca')}
    started = []

    def get_request_id(criteria):
        key = tuple(x for item in sorted(criteria.items()) for x in item)
        return '1' if key in tracked else None

    monkeypatch.setattr(cainstance.certmonger, 'get_request_id',
                        get_request_id)
    monkeypatch.setattr(cainstance.certmonger, 'start_tracking',
                        lambda **kw: started.append(kw))
    ca = _new_instance(ng_paths)
    ca.configure_renewal()
    assert [r.get('nickname', r['certpath']) for r in started] == [
        'auditSigningCert cert-pki-ca', 'ocspSigningCert cert-pki-ca',
        'subsystemCert cert-pki-ca',
        (paths.RA_AGENT_PEM, paths.RA_AGENT_KEY)]


def test_configure_renewal_needs_the_pin(ng_paths, monkeypatch):
    monkeypatch.setattr(cainstance.certmonger, 'get_request_id',
                        lambda criteria: None)
    with pytest.raises(RuntimeError):
        _new_instance(ng_paths).configure_renewal()


# ---------------------------------------------------------------------------
# hidden phase-in (D-INT-8)
# ---------------------------------------------------------------------------

@pytest.fixture
def masters_conn(ldap_server, monkeypatch):
    ldap_server.reset()
    client = LDAPClient(ldap_server.uri)
    client.external_bind()
    api = FakeAPI(client)
    monkeypatch.setattr(cainstance, 'api', api)
    try:
        yield ldap_server, client, api
    finally:
        client.close()
        ldap_server.reset()


def _add(server, fqdn, service, flags):
    from ipatests.test_ipaserver.test_ca import test_engine_support as sup
    sup.add_master(server, fqdn, flags=flags, service=service)


def _flags(client, fqdn, service):
    entry = client.get_entry(
        DN(('cn', service), ('cn', fqdn), FakeEnv.container_masters,
           DN(BASEDN)), ['ipaConfigString'])
    return sorted(entry['ipaConfigString'])


def test_phase_in_with_dogtag_peers(masters_conn, capsys):
    server, client, api = masters_conn
    _add(server, 'dogtag1.ipa.test', 'CA', ['enabledService',
                                            'caRenewalMaster'])
    _add(server, 'mix1.ipa.test', 'CA', ['enabledService', 'ngCA'])
    _add(server, 'mix1.ipa.test', 'KRA', ['enabledService', 'ngCA'])
    _add(server, 'mix1.ipa.test', 'DNS', ['enabledService'])
    api.env.host = 'mix1.ipa.test'
    assert cainstance.dogtag_ca_peers(client, api) == ['dogtag1.ipa.test']
    assert cainstance.ng_phase_in_hidden(conn=client, api=api)
    assert cainstance.apply_ng_phase_in('mix1.ipa.test', client,
                                        api) == ['CA', 'KRA']
    assert _flags(client, 'mix1.ipa.test', 'CA') == ['hiddenService', 'ngCA']
    assert _flags(client, 'mix1.ipa.test', 'KRA') == ['hiddenService',
                                                      'ngCA']
    assert _flags(client, 'mix1.ipa.test', 'DNS') == ['enabledService']
    output = capsys.readouterr().out
    assert 'ipa server-state mix1.ipa.test --state=enabled' in output
    assert 'never run ipa-ca-install or ipa-kra-install on a 4.x' in output
    assert 'dogtag1.ipa.test' in output
    # idempotent
    assert cainstance.apply_ng_phase_in('mix1.ipa.test', client,
                                        api) == ['CA', 'KRA']


def test_no_phase_in_without_dogtag_peers(masters_conn, capsys):
    server, client, api = masters_conn
    _add(server, 'ng1.ipa.test', 'CA', ['enabledService', 'ngCA',
                                        'caRenewalMaster'])
    _add(server, 'ng2.ipa.test', 'CA', ['enabledService', 'ngCA'])
    api.env.host = 'ng2.ipa.test'
    assert not cainstance.ng_phase_in_hidden(conn=client, api=api)
    assert cainstance.apply_ng_phase_in('ng2.ipa.test', client, api) == []
    assert _flags(client, 'ng2.ipa.test', 'CA') == ['enabledService', 'ngCA']
    assert capsys.readouterr().out == ''


def test_phase_in_ignores_this_host_and_dogtag_entries(masters_conn):
    server, client, api = masters_conn
    # this host's own entry has no ngCA yet: it is not a Dogtag peer
    _add(server, 'ng3.ipa.test', 'CA', ['configuredService'])
    api.env.host = 'ng3.ipa.test'
    assert not cainstance.ng_phase_in_hidden(conn=client, api=api)
    _add(server, 'dogtag1.ipa.test', 'CA', ['enabledService'])
    assert cainstance.ng_phase_in_hidden(conn=client, api=api)
    # an entry without ngCA is never hidden by the phase-in
    assert cainstance.apply_ng_phase_in('ng3.ipa.test', client, api) == []
    assert _flags(client, 'ng3.ipa.test', 'CA') == ['configuredService']


class FakeCommands:
    """``server_role_find`` of sync_services_state()."""

    def __init__(self, hidden_master=False):
        self.hidden_master = hidden_master

    def server_role_find(self, **kwargs):
        return {'count': 1 if self.hidden_master else 0}


def _service_states(client, fqdn):
    states = {}
    for name in ('CA', 'KRA', 'HTTP'):
        try:
            values = _flags(client, fqdn, name)
        except errors.NotFound:
            continue
        states[name] = [v for v in values if v in (
            'configuredService', 'enabledService', 'hiddenService')]
    return states


@pytest.mark.parametrize('dogtag_peer', [True, False])
def test_enable_services_phases_in_ng_services(masters_conn, monkeypatch,
                                               dogtag_peer):
    from ipaserver.install import service
    server, client, api = masters_conn
    api.Command = FakeCommands()
    monkeypatch.setattr(service, 'api', api)
    if dogtag_peer:
        _add(server, 'dogtag1.ipa.test', 'CA', ['enabledService'])
    _add(server, 'ng2.ipa.test', 'CA', ['configuredService', 'ngCA'])
    _add(server, 'ng2.ipa.test', 'KRA', ['configuredService', 'ngCA'])
    _add(server, 'ng2.ipa.test', 'HTTP', ['configuredService'])
    hidden = ['hiddenService'] if dogtag_peer else ['enabledService']
    service.enable_services('ng2.ipa.test')
    assert _service_states(client, 'ng2.ipa.test') == {
        'CA': hidden, 'KRA': hidden, 'HTTP': ['enabledService']}
    # ipa-server-upgrade and later installers keep the phase-in
    service.sync_services_state('ng2.ipa.test')
    assert _service_states(client, 'ng2.ipa.test') == {
        'CA': hidden, 'KRA': hidden, 'HTTP': ['enabledService']}
    # the administrator unhides it (ipa server-state --state=enabled)
    service.enable_services('ng2.ipa.test')
    assert _service_states(client, 'ng2.ipa.test') == {
        'CA': ['enabledService'], 'KRA': ['enabledService'],
        'HTTP': ['enabledService']}
    # an unhidden server is not hidden again by sync_services_state
    service.sync_services_state('ng2.ipa.test')
    assert _service_states(client, 'ng2.ipa.test')['CA'] == [
        'enabledService']
    # a hidden replica hides everything
    api.Command = FakeCommands(hidden_master=True)
    service.sync_services_state('ng2.ipa.test')
    assert all(v == ['hiddenService'] for v in
               _service_states(client, 'ng2.ipa.test').values())


def test_enable_services_ignores_dogtag_services(masters_conn, monkeypatch):
    from ipaserver.install import service
    server, client, api = masters_conn
    monkeypatch.setattr(service, 'api', api)
    _add(server, 'dogtag1.ipa.test', 'CA', ['enabledService'])
    _add(server, 'dogtag2.ipa.test', 'CA', ['configuredService'])
    service.enable_services('dogtag2.ipa.test')
    assert _service_states(client, 'dogtag2.ipa.test') == {
        'CA': ['enabledService']}


# ---------------------------------------------------------------------------
# CRL generation master, time zone, sysrestore
# ---------------------------------------------------------------------------

_INCONSISTENT = cainstance.InconsistentCRLGenConfigException


@pytest.mark.parametrize('flag, mode, expected', [
    (True, 'generator', True),
    (False, 'redirect', False),
    (True, 'redirect', _INCONSISTENT),
    (False, 'generator', _INCONSISTENT),
    (True, None, _INCONSISTENT),
])
def test_is_crlgen_enabled(ng_paths, monkeypatch, flag, mode, expected):
    from ipaserver.install import httpinstance
    monkeypatch.setattr(cainstance, 'api', FakeAPI())
    seen = []

    def is_master(fqdn, conn=None, api=None):
        seen.append(fqdn)
        return flag

    monkeypatch.setattr(cainstance.masters, 'is_crl_generation_master',
                        is_master)
    monkeypatch.setattr(httpinstance, 'ipa_ca_httpd_mode', lambda: mode)
    ca = cainstance.CAInstance(REALM)
    if isinstance(expected, bool):
        assert ca.is_crlgen_enabled() is expected
    else:
        with pytest.raises(expected):
            ca.is_crlgen_enabled()
    assert seen == [FQDN]


@pytest.mark.parametrize('detected, host, explicit, expected', [
    (None, 'Europe/Zurich', None, 'Europe/Zurich'),
    (None, None, None, 'UTC'),
    ('UTC', 'UTC', None, 'UTC'),
    ('Europe/Zurich', None, None, 'Europe/Zurich'),
    ('UTC', 'Europe/Zurich', 'UTC', 'UTC'),
    ('UTC', 'Europe/Zurich', 'America/New_York', 'America/New_York'),
    (None, 'UTC', 'Europe/Zurich', 'Europe/Zurich'),
])
def test_choose_dogtag_timezone(detected, host, explicit, expected):
    assert cainstance.choose_dogtag_timezone(detected, host,
                                             explicit) == expected


def test_choose_dogtag_timezone_refuses_a_mismatch():
    with pytest.raises(RuntimeError) as e:
        cainstance.choose_dogtag_timezone('UTC', 'Europe/Zurich')
    assert 'IPA_NG_DOGTAG_TIMEZONE=UTC' in str(e.value)


def test_host_timezone(tmp_path, monkeypatch):
    monkeypatch.delenv('TZ', raising=False)
    link = tmp_path / 'localtime'
    link.symlink_to('../usr/share/zoneinfo/Europe/Zurich')
    monkeypatch.setattr(cainstance, '_LOCALTIME', str(link))
    assert cainstance._host_timezone() == 'Europe/Zurich'
    monkeypatch.setenv('TZ', ':America/New_York')
    assert cainstance._host_timezone() == 'America/New_York'
    monkeypatch.setenv('TZ', 'Not/AZone')
    assert cainstance._host_timezone() == 'Europe/Zurich'
    monkeypatch.delenv('TZ')
    monkeypatch.setattr(cainstance, '_LOCALTIME', str(tmp_path / 'none'))
    assert cainstance._host_timezone() is None


def test_detect_timezone_step(ng_paths, monkeypatch):
    monkeypatch.setattr(cainstance, 'api', FakeAPI())
    monkeypatch.setattr(cainstance, '_host_timezone',
                        lambda: 'Europe/Zurich')
    monkeypatch.setattr(ca_install, 'detect_dogtag_timezone',
                        lambda conn, sample=50, host_zone=None: 'UTC')
    ca = _new_instance(ng_paths)
    with pytest.raises(RuntimeError):
        ca._detect_timezone()
    monkeypatch.setenv(cainstance.TIMEZONE_ENV, 'UTC')
    ca._detect_timezone()
    assert ca.dogtag_timezone == 'UTC'


def test_step_one_marker(ng_paths):
    assert not cainstance.is_step_one_done()
    ca = _new_instance(ng_paths)
    ca.backup_state(cainstance.EXTERNAL_CA_STEP, '1')
    assert cainstance.is_step_one_done()
    ca.delete_state(cainstance.EXTERNAL_CA_STEP)
    assert not cainstance.is_step_one_done()


def test_ca_installed_locally(ng_paths):
    assert not cainstance.is_ca_installed_locally()
    ca = cainstance.CAInstance(REALM)
    assert not ca.is_installed()
    assert ca.token_name is None and not ca.hsm_enabled
    (ng_paths / 'etc').mkdir()
    (ng_paths / 'etc' / 'ipa-ca.conf').write_text('[global]\n')
    assert cainstance.is_ca_installed_locally()
    assert ca.is_installed()
    assert ca.token_name == 'internal' and not ca.hsm_enabled


def test_sysrestore_module(ng_paths, monkeypatch):
    monkeypatch.setattr(cainstance, 'api', FakeAPI())
    ca = _new_instance(ng_paths)
    assert ca.service_name == 'ipa-ca'
    assert not ca.is_configured()
    ca._backup_state_installed()
    assert ca.is_configured()
    assert ca.sstore.get_state('ipa-ca', 'installed') is True
    from ipalib import facts
    assert 'ipa-ca' in facts.IPA_MODULES
    assert 'pki-tomcatd' in facts.IPA_MODULES

    configured = []
    monkeypatch.setattr(ca, 'is_enabled', lambda: False)
    monkeypatch.setattr(
        ca, 'ldap_configure',
        lambda name, fqdn, dm, suffix, config: configured.append(
            (name, fqdn, list(config))))
    monkeypatch.setattr(ca_install, 'mark_ng_server',
                        lambda conn, basedn, fqdn, services: configured
                        .append(('mark', fqdn, list(services))))
    monkeypatch.setattr(ca, '_update_topology', lambda: None)
    ca.suffix = DN(BASEDN)
    ca._enable_instance()
    assert ca.sstore.get_state('ipa-ca', 'enabled') is False
    assert configured == [
        ('CA', FQDN, ['caRenewalMaster', 'crlGenerationMaster']),
        ('mark', FQDN, ['CA'])]
    configured[:] = []
    ca.replica = True
    ca._enable_instance()
    assert configured == [('CA', FQDN, []), ('mark', FQDN, ['CA'])]


def test_uninstall_removes_the_state(ng_paths, monkeypatch):
    from ipaserver.install import httpinstance
    monkeypatch.setattr(cainstance, 'api', FakeAPI())
    for name in ('etc', 'state/alias', 'log', 'publish'):
        (ng_paths / name).mkdir(parents=True)
    (ng_paths / 'etc' / 'ipa-ca.conf').write_text('[global]\n')
    (ng_paths / 'state' / 'password.conf').write_text('internal=x\n')
    (ng_paths / 'log' / 'audit.log').write_text('x\n')
    (ng_paths / 'publish' / 'MasterCRL.bin').write_text('x')
    (ng_paths / 'cacert.p12').write_text('x')
    ca = _new_instance(ng_paths)
    for key, value in (('installed', True), ('enabled', False),
                       ('external_ca_step', '1'), ('kra_installed', True)):
        ca.backup_state(key, value)
    calls = []
    monkeypatch.setattr(ca, 'stop', lambda: calls.append('stop'))
    monkeypatch.setattr(cainstance, 'remove_certmonger_renewal_helpers',
                        lambda: calls.append('helpers'))
    monkeypatch.setattr(httpinstance, 'unconfigure_ipa_ca_httpd',
                        lambda: calls.append('httpd'))
    ca.uninstall()
    assert calls == ['stop', 'helpers', 'httpd']
    assert not ca.sstore.has_state('ipa-ca')
    for name in ('etc', 'state', 'publish', 'cacert.p12'):
        assert not (ng_paths / name).exists(), name
    assert (ng_paths / 'log').is_dir()
    assert os.listdir(ng_paths / 'log') == []


# ---------------------------------------------------------------------------
# real token: external CA steps and the key backup
# ---------------------------------------------------------------------------

@pytest.fixture
def nss_instance(ng_paths, monkeypatch):
    """CAInstance with a CA configuration and an NSS softoken below
    ``ng_paths`` (paths of :func:`ca_conftest.ca_config_values`)."""
    tok.require_nss()
    base = str(ng_paths / 'ca')
    os.makedirs(base)
    config_path = ca_conftest.write_ca_config(base)
    config = config_mod.load_config(config_path, default_conf=None)
    ca_install.create_token(config, tok.NSS_PIN)
    monkeypatch.setattr(paths, 'IPA_CA_CONF', config_path, raising=False)
    monkeypatch.setattr(paths, 'IPA_CA_TOKEN_DIR', config.paths.token_dir,
                        raising=False)
    monkeypatch.setattr(paths, 'IPA_CA_PASSWORD_CONF',
                        config.paths.password_file, raising=False)
    ca = _new_instance(ng_paths)
    ca._config = config
    ca.ca_subject = CA_SUBJECT
    ca.subject_base = SUBJECT_BASE
    ca.ca_key = KeySpec('rsa', key_size=2048)
    ca.ca_cert_signing_algorithm = 'SHA256withRSA'
    ca.override = PKIIniLoader.load_pki_config_override()
    ca.dm_password = DM_PASSWORD
    try:
        yield ca, config
    finally:
        ca._close_runtime()


def _external_root():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = crypto_x509.Name([crypto_x509.NameAttribute(
        NameOID.COMMON_NAME, 'External Root CA')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (crypto_x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(crypto_x509.BasicConstraints(ca=True,
                                                        path_length=None),
                           critical=True)
            .add_extension(crypto_x509.SubjectKeyIdentifier.from_public_key(
                key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return key, cert


def _sign_csr(csr, issuer_key, issuer):
    now = datetime.datetime.now(datetime.timezone.utc)
    return (crypto_x509.CertificateBuilder()
            .subject_name(csr.subject).issuer_name(issuer.subject)
            .public_key(csr.public_key()).serial_number(4242)
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=3000))
            .add_extension(crypto_x509.BasicConstraints(ca=True,
                                                        path_length=None),
                           critical=True)
            .add_extension(crypto_x509.KeyUsage(
                digital_signature=True, content_commitment=True,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False), critical=True)
            .add_extension(crypto_x509.SubjectKeyIdentifier.from_public_key(
                csr.public_key()), critical=False)
            .add_extension(crypto_x509.AuthorityKeyIdentifier
                           .from_issuer_public_key(issuer_key.public_key()),
                           critical=False)
            .sign(issuer_key, hashes.SHA256()))


def test_external_ca_two_steps(nss_instance, ng_paths):
    ca, _config = nss_instance
    ca.csr_file = str(ng_paths / 'ipa.csr')
    ca.ca_type = 'ms-cs'
    ca._generate_ca_key()
    with pytest.raises(SystemExit) as e:
        ca._create_ca_csr()
    assert e.value.code == 0
    # step 1: the CSR, the marker, the key stays on the token
    assert cainstance.is_step_one_done()
    assert ca.sstore.get_state('ipa-ca', 'external_ca_step') == '1'
    with open(ca.csr_file, 'rb') as f:
        csr = crypto_x509.load_pem_x509_csr(f.read())
    assert csr.is_signature_valid
    assert csr.subject.rfc4514_string() == \
        'CN=Certificate Authority,O=IPA.TEST'
    basic = csr.extensions.get_extension_for_class(
        crypto_x509.BasicConstraints)
    assert basic.critical and basic.value.ca
    template = csr.extensions.get_extension_for_oid(
        crypto_x509.ObjectIdentifier('1.3.6.1.4.1.311.20.2'))
    assert b'S\x00u\x00b\x00C\x00A' in template.value.value
    assert oct(os.stat(ca.csr_file).st_mode & 0o777) == '0o644'
    token = ca._get_runtime().token
    assert token.has_private_key(constants.CA_SIGNING_NICKNAME)

    # step 2: a certificate of another key is refused
    root_key, root = _external_root()
    other = crypto_x509.CertificateSigningRequestBuilder().subject_name(
        csr.subject).sign(rsa.generate_private_key(65537, 2048),
                          hashes.SHA256())
    wrong = _sign_csr(other, root_key, root)
    (ng_paths / 'wrong.pem').write_bytes(
        wrong.public_bytes(serialization.Encoding.PEM))
    (ng_paths / 'chain.pem').write_bytes(
        root.public_bytes(serialization.Encoding.PEM))
    ca.cert_file = str(ng_paths / 'wrong.pem')
    ca.cert_chain_file = str(ng_paths / 'chain.pem')
    with pytest.raises(RuntimeError):
        ca._import_external_ca_certificate()
    assert cainstance.is_step_one_done()

    # step 2: an incomplete chain is refused
    signed = _sign_csr(csr, root_key, root)
    (ng_paths / 'signed.pem').write_bytes(
        signed.public_bytes(serialization.Encoding.PEM))
    (ng_paths / 'empty.pem').write_bytes(b'')
    ca.cert_file = str(ng_paths / 'signed.pem')
    ca.cert_chain_file = None
    with pytest.raises(RuntimeError):
        ca._import_external_ca_certificate()

    # step 2: the signed certificate and its chain are imported
    ca.cert_chain_file = str(ng_paths / 'chain.pem')
    ca.external = 2
    ca._import_external_ca_certificate()
    assert not cainstance.is_step_one_done()
    assert token.get_certificate(constants.CA_SIGNING_NICKNAME) == \
        signed.public_bytes(serialization.Encoding.DER)
    labels = [nickname for nickname, _der in token.list_certificates()]
    assert 'CN=External Root CA' in labels
    # the published chain carries the external root
    ca._export_ca_chain()
    with open(paths.IPA_CA_CRT, 'rb') as f:
        published = crypto_x509.load_pem_x509_certificates(f.read())
    assert [c.subject for c in published] == [signed.subject, root.subject]


def test_ca_key_backup(nss_instance, ng_paths):
    ca, _config = nss_instance
    token = ca._get_runtime().token
    for nickname in cainstance.CA_BACKUP_NICKNAMES:
        ca_install.generate_ca_key(token, key_size=2048, nickname=nickname)
        cert = ca_install.create_self_signed_ca(
            token, nickname, 'CN=%s,O=IPA.TEST' % nickname.split()[0],
            'SHA256withRSA')
        token.import_certificate(nickname, cert)
    ca._backup_ca_keys()
    backup = paths.CACERT_P12
    assert oct(os.stat(backup).st_mode & 0o777) == '0o600'
    with open(backup, 'rb') as f:
        data = f.read()
    bundle = pkcs12.load_pkcs12(data, DM_PASSWORD.encode())
    assert bundle.key is not None
    result = subprocess.run(
        ['openssl', 'pkcs12', '-in', backup, '-nodes', '-passin',
         'pass:' + DM_PASSWORD], capture_output=True, check=True)
    assert result.stdout.count(b'-----BEGIN PRIVATE KEY-----') == 4
    for nickname in cainstance.CA_BACKUP_NICKNAMES:
        assert nickname.encode() in result.stdout
    with pytest.raises(ValueError):
        pkcs12.load_pkcs12(data, b'wrong password')

    # pki_backup_keys=False skips it, an HSM never writes it
    os.unlink(backup)
    override = ng_paths / 'override.ini'
    override.write_text('[DEFAULT]\npki_backup_keys=False\n')
    ca.override = PKIIniLoader.load_pki_config_override(str(override))
    ca._backup_ca_keys()
    assert not os.path.exists(backup)
    with open(paths.IPA_CA_CONF, 'a') as f:
        f.write('\n[token]\ntype = pkcs11\nmodule = /usr/lib64/x.so\n'
                'token_name = hsm\n')
    assert cainstance.write_ca_key_backup(backup, DM_PASSWORD) is False
    assert not os.path.exists(backup)


# ---------------------------------------------------------------------------
# the first CA for real (389-ds, NSS softoken)
# ---------------------------------------------------------------------------

#: steps that need kadmin, certmonger, systemd, httpd or the framework's
#: IPA schema; the others run against the throwaway 389-ds
_SKIPPED_STEPS = frozenset((
    'configure_certmonger_renewal_helpers', '_create_principal',
    '_setup_custodia_keys', '_create_backend', '_configure_autobind',
    '_enable_instance', 'configure_renewal', '_configure_httpd',
    'import_included_profiles', 'ensure_default_caacl',
))


@pytest.fixture
def first_ca(ldap_server, ng_paths, monkeypatch):
    tok.require_nss()
    require_tree()
    ldap_server.reset(ipaca_base=False)
    add_main_suffix_entries(ldap_server)
    base = str(ng_paths / 'ca')
    os.makedirs(base)
    test_values = ca_conftest.ca_config_values(base)
    for subdir in ('etc', 'state', 'run', 'log', 'publish'):
        os.makedirs(os.path.join(base, subdir), exist_ok=True)
    real_write_config = ca_install.write_config

    def write_config(values, path):
        values = dict(values)
        values['paths'] = dict(test_values['paths'])
        values['global'] = dict(values['global'],
                                ldap_uri=ldap_server.uri)
        return real_write_config(values, path=path)

    monkeypatch.setattr(ca_install, 'write_config', write_config)
    monkeypatch.setattr(ca_install, 'DOGTAG_DATA_DIR', NG_DOGTAG_DIR)
    monkeypatch.setattr(ca_install, 'NG_PROFILE_DIR', NG_PROFILE_DIR)
    monkeypatch.setattr(ca_install, 'IPA_PROFILE_DIR', IPA_PROFILE_DIR)
    monkeypatch.setattr(paths, 'IPA_CA_TOKEN_DIR',
                        test_values['paths']['token_dir'], raising=False)
    monkeypatch.setattr(paths, 'IPA_CA_PASSWORD_CONF',
                        test_values['paths']['password_file'],
                        raising=False)
    monkeypatch.setattr(paths, 'RA_AGENT_PEM',
                        test_values['paths']['ra_agent_cert'])
    monkeypatch.setattr(paths, 'RA_AGENT_KEY',
                        test_values['paths']['ra_agent_key'])
    monkeypatch.setattr(installutils, 'find_subject_base',
                        lambda: TEMPLATE_VALUES['SUBJECT_DN_O'])
    monkeypatch.setattr(cainstance.CAInstance, '_set_ra_cert_perms',
                        staticmethod(lambda: None))
    monkeypatch.setenv(cainstance.TIMEZONE_ENV, 'UTC')

    client = LDAPClient(ldap_server.uri)
    client.external_bind()
    api = FakeAPI(client)
    monkeypatch.setattr(cainstance, 'api', api)
    monkeypatch.setattr(certs, 'api', api)
    ran = []

    def start_creation(self, start_message=None, end_message=None,
                       show_service_name=True, runtime=None):
        for _message, method, _cleanup in self.steps:
            if method.__name__ in _SKIPPED_STEPS:
                continue
            method()
            ran.append(method.__name__)
        self.steps = []

    monkeypatch.setattr(cainstance.CAInstance, 'start_creation',
                        start_creation)
    try:
        yield ldap_server, client, ran
    finally:
        client.close()
        with ldap_server.admin() as conn:
            try:
                conn.delete_s('cn=ipa-ca,cn=auto_bind,cn=config')
            except Exception:
                pass
        ldap_server.reset()


def test_first_ca_for_real(first_ca, ng_paths):
    server, client, ran = first_ca
    ca = _new_instance(ng_paths)
    ca.configure_instance(FQDN, DM_PASSWORD, subject_base=SUBJECT_BASE,
                          ca_subject=CA_SUBJECT, ca_key_type='rsa:2048')
    assert ran[:3] == ['_backup_state_installed', '_write_config',
                       '_create_token']
    assert '_backup_ca_keys' in ran
    config = config_mod.load_config(paths.IPA_CA_CONF, default_conf=None)
    assert config.general.host == FQDN
    assert config.general.realm == REALM
    assert getattr(config.timezone, 'key', 'UTC') in ('UTC', 'Etc/UTC') or \
        config.timezone == datetime.timezone.utc
    assert config.ca.signing_algorithm == 'SHA256withRSA'
    assert ca.sstore.get_state('ipa-ca', 'installed') is True

    # token: CA, OCSP, subsystem and audit certificates, no Server-Cert
    with cainstance.ca_runtime() as runtime:
        token = runtime.token
        ca_der = token.get_certificate(constants.CA_SIGNING_NICKNAME)
        nicknames = {nick for nick, _der in token.list_certificates()}
    assert set(cainstance.CA_BACKUP_NICKNAMES) <= nicknames
    assert 'Server-Cert cert-pki-ca' not in nicknames
    ca_cert = crypto_x509.load_der_x509_certificate(ca_der)
    assert ca_cert.subject == ca_cert.issuer
    assert ca_cert.subject.rfc4514_string() == \
        'CN=Certificate Authority,O=IPA.TEST'
    assert ca_cert.public_key().key_size == 2048
    # the CA certificate has its record in o=ipaca, as with pkispawn
    assert '_record_ca_certificate' in ran
    record = client.get_entry(
        DN(('cn', str(ca_cert.serial_number)),
           ('ou', 'certificateRepository'), ('ou', 'ca'), ('o', 'ipaca')),
        ['certStatus', 'metaInfo'])
    assert record.single_value['certStatus'] == 'VALID'
    assert 'profileId:caCACert' in record['metaInfo']

    # files: RA agent, published chain, key backup
    with open(paths.RA_AGENT_PEM, 'rb') as f:
        ra = crypto_x509.load_pem_x509_certificate(f.read())
    assert ra.subject.rfc4514_string() == 'CN=IPA RA,O=IPA.TEST'
    with open(paths.IPA_CA_CRT, 'rb') as f:
        assert crypto_x509.load_pem_x509_certificates(f.read()) == [ca_cert]
    assert os.path.exists(paths.KDC_CA_BUNDLE_PEM)
    with open(paths.CACERT_P12, 'rb') as f:
        assert pkcs12.load_pkcs12(f.read(), DM_PASSWORD.encode()).key

    # o=ipaca: RA agent, ACME account, security domain, host authority
    ipara = client.get_entry(constants.RA_AGENT_DN, ['userCertificate',
                                                     'description'])
    assert ra.public_bytes(serialization.Encoding.DER) in [
        c.public_bytes(serialization.Encoding.DER)
        for c in ipara['userCertificate']]
    client.get_entry(DN(('uid', 'acme-' + FQDN), constants.PEOPLE_DN))
    host = client.get_entry(DN(('cn', FQDN + ':443'),
                               constants.security_domain_list_dn('CA')),
                            ['SubsystemName', 'DomainManager'])
    assert host.single_value['SubsystemName'] == 'CA %s 443' % FQDN
    assert host.single_value['DomainManager'] in (True, 'TRUE')
    entry = client.get_entry(DN(('cn', 'ipa'), ('cn', 'cas'), ('cn', 'ca'),
                                DN(BASEDN)),
                             ['ipaCaRandomSerialNumberVersion'])
    # the native CA issues RSNv3 serials only
    assert entry.single_value['ipaCaRandomSerialNumberVersion'] == '3'

    # the IPA profiles through the local CA (import_included_profiles)
    cainstance._import_profiles_locally(['caIPAserviceCert'])

    # D-INT-11: the first-server certificates are issued in-process
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (crypto_x509.CertificateSigningRequestBuilder()
           .subject_name(crypto_x509.Name.from_rfc4514_string(
               'CN=%s,O=IPA.TEST' % FQDN))
           .add_extension(crypto_x509.SubjectAlternativeName(
               [crypto_x509.DNSName(FQDN)]), critical=False)
           .sign(key, hashes.SHA256()))
    pem = certs.issue_certificate_locally(
        'caIPAserviceCert',
        csr.public_bytes(serialization.Encoding.PEM).decode())
    issued = crypto_x509.load_pem_x509_certificate(pem.encode())
    assert issued.issuer == ca_cert.subject
    assert issued.public_key().public_numbers() == \
        key.public_key().public_numbers()
    issued.verify_directly_issued_by(ca_cert)
    with pytest.raises(RuntimeError):
        certs.issue_certificate_locally('noSuchProfile', pem)

    # ensure_ipa_authority_entry finds the host authority of the token
    cainstance.ensure_ipa_authority_entry()

    # a re-run keeps the CA (idempotent primitives)
    ran[:] = []
    again = _new_instance(ng_paths)
    again.configure_instance(FQDN, DM_PASSWORD, subject_base=SUBJECT_BASE,
                             ca_subject=CA_SUBJECT, ca_key_type='rsa:2048')
    with cainstance.ca_runtime() as runtime:
        assert runtime.token.get_certificate(
            constants.CA_SIGNING_NICKNAME) == ca_der


def test_cleanup_server_specific_data(first_ca, ng_paths):
    server, client, _ran = first_ca
    ca = _new_instance(ng_paths)
    ca.configure_instance(FQDN, DM_PASSWORD, subject_base=SUBJECT_BASE,
                          ca_subject=CA_SUBJECT, ca_key_type='rsa:2048')
    acme = DN(('uid', 'acme-' + FQDN), constants.PEOPLE_DN)
    client.get_entry(acme)
    cainstance.cleanup_server_specific_data(FQDN)
    with pytest.raises(errors.NotFound):
        client.get_entry(acme)
    with pytest.raises(errors.NotFound):
        client.get_entry(DN(('cn', FQDN + ':443'),
                            constants.security_domain_list_dn('CA')))
    group = client.get_entry(DN(('cn', constants.GROUP_ACME_ADMINS),
                                constants.GROUPS_DN), ['uniqueMember'])
    assert acme not in [DN(v) for v in group.get('uniqueMember', [])]
    # idempotent
    cainstance.cleanup_server_specific_data(FQDN)


# ---------------------------------------------------------------------------
# HSM (SoftHSM2): certmonger sees the HSM certificates
# ---------------------------------------------------------------------------

def test_configure_hsm_nssdb(ng_paths, monkeypatch):
    tok.require_nss()
    tok.require_softhsm()
    tokens = ng_paths / 'softhsm-tokens'
    tokens.mkdir()
    conf = ng_paths / 'softhsm2.conf'
    conf.write_text('directories.tokendir = %s\nobjectstore.backend = file\n'
                    'log.level = ERROR\nslots.removable = false\n' % tokens)
    monkeypatch.setenv('SOFTHSM2_CONF', str(conf))
    subprocess.run(['softhsm2-util', '--init-token', '--free', '--label',
                    'ipa_token', '--pin', '123456', '--so-pin', '654321'],
                   check=True, capture_output=True)
    base = str(ng_paths / 'ca')
    os.makedirs(base)
    config_path = ca_conftest.write_ca_config(base, overrides={'token': {
        'type': 'pkcs11', 'module': tok.SOFTHSM_LIBRARY,
        'token_name': 'ipa_token'}})
    config = config_mod.load_config(config_path, default_conf=None)
    ca_install.create_token(config, tok.NSS_PIN, hsm_pin='123456')
    monkeypatch.setattr(paths, 'IPA_CA_CONF', config_path, raising=False)
    monkeypatch.setattr(paths, 'IPA_CA_TOKEN_DIR', config.paths.token_dir,
                        raising=False)
    monkeypatch.setattr(paths, 'IPA_CA_PASSWORD_CONF',
                        config.paths.password_file, raising=False)
    with cainstance.ca_runtime(config) as runtime:
        token = runtime.token
        key = ca_install.generate_ca_key(token, key_size=2048)
        cert = ca_install.create_self_signed_ca(token, key, str(CA_SUBJECT),
                                                'SHA256withRSA')
        ca_install.import_ca_certificate(token, cert)

    assert cainstance.configure_hsm_nssdb(None, None) is False
    assert cainstance.configure_hsm_nssdb('internal', None) is False
    assert cainstance.configure_hsm_nssdb('ipa_token',
                                          tok.SOFTHSM_LIBRARY) is True
    # idempotent: the module is registered once
    cainstance.configure_hsm_nssdb('ipa_token', tok.SOFTHSM_LIBRARY)
    dbdir = 'sql:' + config.paths.token_dir
    modules = subprocess.run(['modutil', '-dbdir', dbdir, '-list'],
                             capture_output=True, text=True, check=True)
    assert modules.stdout.count('token: ipa_token') == 1
    pwfile = ng_paths / 'pwfile'
    pwfile.write_text('ipa_token:123456\n')
    listing = subprocess.run(
        ['certutil', '-L', '-d', dbdir, '-h', 'ipa_token', '-f',
         str(pwfile)], capture_output=True, text=True, check=True)
    line = [row for row in listing.stdout.splitlines()
            if 'caSigningCert cert-pki-ca' in row][0]
    # 'u': the private key is on the token
    assert line.split()[-1].replace('u', '') == 'CT,C,C'
    # the tracking table of an HSM server
    requests = cainstance.ca_tracking_requests()
    assert requests[3]['token_name'] == 'ipa_token'
    assert requests[3]['pin'] == '123456'
    assert requests[3]['nss_user'] == 'ipaca'
