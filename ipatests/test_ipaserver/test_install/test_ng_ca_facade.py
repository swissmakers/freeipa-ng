#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""The public installer surface of the CA (integration plan 3.5).

ansible-freeipa calls ``ipaserver.install.ca`` and imports
``dogtaginstance.PKIIniLoader`` directly and introspects signatures with a
``getargspec`` that rejects annotations and keyword-only parameters
(HAT 2.6.6); missing option knobs are set by every entry point (HAT
2.8.1). This module checks the surface, the option normalisation, the
install checks of the native CA, the ``--pki-config-override`` subset and
the HSM validator on SoftHSM2.
"""

import inspect
import os
import shutil
import subprocess

import pytest

from ipaplatform.paths import paths
from ipapython.admintool import ScriptError
from ipapython.dn import DN

from ipaserver import masters
from ipaserver.install import ca
from ipaserver.install import cainstance
from ipaserver.install import dogtag
from ipaserver.install import dogtaginstance
from ipaserver.install import installutils
from ipaserver.install.dogtaginstance import KeySpec, PKIIniLoader

SOFTHSM_LIBRARY = '/usr/lib64/pkcs11/libsofthsm2.so'


def _args(func):
    spec = inspect.getfullargspec(func)
    assert spec.kwonlyargs == [], func
    assert not spec.annotations, func
    return spec.args


@pytest.mark.parametrize('func, args', [
    (ca.subject_validator, ['valid_attrs', 'value']),
    (ca.random_serial_numbers_version, ['enabled']),
    (ca.random_serial_numbers_validator, ['enabled']),
    (ca.lookup_ca_subject, ['api', 'subject_base']),
    (ca.lookup_random_serial_number_version, ['api']),
    (ca.lookup_hsm_configuration, ['api']),
    (ca.hsm_version, []),
    (ca.hsm_validator, ['token_name', 'token_library', 'token_password']),
    (ca.set_subject_base_in_config, ['subject_base']),
    (ca.print_ca_configuration, ['options']),
    (ca.uninstall_check, ['options']),
    (ca.uninstall_crl_check, ['options']),
    (ca.install_check, ['standalone', 'replica_config', 'options']),
    (ca.install, ['standalone', 'replica_config', 'options', 'custodia']),
    (ca.install_step_0, ['standalone', 'replica_config', 'options',
                         'custodia']),
    (ca.install_step_1, ['standalone', 'replica_config', 'options',
                         'custodia']),
    (ca.uninstall, []),
    (dogtaginstance.get_security_domain, []),
    (dogtaginstance.is_installing_replica, ['sys_type']),
    (dogtaginstance.PKIIniLoader.verify_pki_config_override,
     ['cls', 'filename']),
    (cainstance.is_ca_installed_locally, []),
    (cainstance.is_step_one_done, []),
    (cainstance.lookup_ldap_backend, ['api']),
    (cainstance.check_ipa_ca_san, ['cert']),
    (cainstance.get_crl_files, ['path']),
    (cainstance.update_people_entry, ['cert']),
    (cainstance.update_authority_entry, ['cert']),
    (cainstance.get_ca_renewal_nickname, ['subject_base', 'ca_subject_dn',
                                          'sdn']),
    (cainstance.update_ca_renewal_entry, ['conn', 'nickname', 'cert']),
    (cainstance.ensure_entry, ['dn']),
    (cainstance.ensure_ldap_profiles_container, []),
    (cainstance.import_included_profiles, []),
    (cainstance.ensure_ipa_authority_entry, []),
    (cainstance.ensure_default_caacl, []),
    (cainstance.update_ipa_conf, ['ca_host']),
    (cainstance.import_ra_key, ['custodia']),
    (cainstance.ca_tracking_requests, ['token_name']),
    (cainstance.configure_certmonger_renewal_helpers, []),
    (cainstance.ng_phase_in_hidden, ['conn', 'api']),
    (cainstance.write_ca_key_backup, ['path', 'password']),
    (cainstance.CAInstance.__init__, ['self', 'realm', 'host_name',
                                      'custodia']),
    (cainstance.CAInstance.is_configured, ['self']),
    (cainstance.CAInstance.is_installed, ['self']),
    (cainstance.CAInstance.is_crlgen_enabled, ['self']),
    (cainstance.CAInstance.is_renewal_master, ['self', 'fqdn']),
    (cainstance.CAInstance.set_renewal_master, ['self', 'fqdn']),
    (cainstance.CAInstance.configure_renewal, ['self']),
    (cainstance.CAInstance.stop_tracking_certificates, ['self']),
    (cainstance.CAInstance.uninstall, ['self']),
    (masters.find_crl_generation_masters, ['conn', 'api']),
    (masters.set_crl_generation_master, ['fqdn', 'enabled', 'conn', 'api']),
    (masters.find_ng_ca_servers, ['conn', 'api']),
    (masters.find_dogtag_ca_servers, ['conn', 'api']),
    (masters.is_ng_ca_server, ['fqdn', 'conn', 'api']),
    (masters.find_providing_server, ['svcname', 'conn', 'preferred_hosts',
                                     'api']),
    (masters.find_providing_servers, ['svcname', 'conn', 'preferred_hosts',
                                      'api']),
    (installutils.load_external_cert, ['files', 'ca_subject']),
    (installutils.check_available_memory, ['ca']),
])
def test_signatures(func, args):
    assert _args(func) == args


def test_module_names():
    for name in ('external_cert_file', 'external_ca_file',
                 'VALID_SUBJECT_ATTRS', 'VALID_SUBJECT_BASE_ATTRS',
                 'CASigningAlgorithm', 'CAKeyType', 'CAInstallInterface'):
        assert hasattr(ca, name), name
    assert ca.external_cert_file is None or hasattr(
        ca.external_cert_file, 'name')
    for name in ('INTERNAL_TOKEN', 'InconsistentCRLGenConfigException',
                 'CAInstance'):
        assert hasattr(cainstance, name), name
    assert cainstance.INTERNAL_TOKEN == dogtaginstance.INTERNAL_TOKEN == \
        'internal'
    assert cainstance.CAInstance.service_name == 'ipa-ca'
    assert cainstance.CAInstance(None).service_name == 'ipa-ca'
    for name in ('hsm_enabled', 'token_name', 'tracking_reqs'):
        assert hasattr(cainstance.CAInstance, name), name
    assert set(cainstance.CAInstance.tracking_reqs) == {
        'auditSigningCert cert-pki-ca', 'ocspSigningCert cert-pki-ca',
        'subsystemCert cert-pki-ca', 'caSigningCert cert-pki-ca'}
    # everything else of the Dogtag instance is gone
    for name in ('DogtagInstance', 'secure_ajp_connector'):
        assert not hasattr(dogtaginstance, name), name
    for name in ('check_ports', 'minimum_acme_support',
                 'add_lightweight_ca_tracking_requests',
                 'migrate_profiles_to_ldap', 'get_ca_key_algorithm',
                 'repair_profile_caIPAserviceCert', 'ACME_CONFIG_FILES',
                 'configure_profiles_acl', 'enable_lightweight_ca_monitor'):
        assert not hasattr(cainstance, name), name


def test_knobs():
    knobs = {name for _owner, name in ca.CAInstallInterface.knobs()}
    for name in ('external_ca', 'external_ca_type', 'external_ca_profile',
                 'external_cert_files', 'subject_base', 'ca_subject',
                 'ca_signing_algorithm', 'ca_key_type', 'skip_schema_check',
                 'random_serial_numbers', 'pki_config_override'):
        assert name in knobs, name
    assert 'ca_file' not in {
        name for _owner, name in dogtag.DogtagInstallInterface.knobs()}
    assert [m.value for m in ca.CASigningAlgorithm][:4] == [
        'SHA1withRSA', 'SHA256withRSA', 'SHA384withRSA', 'SHA512withRSA']
    assert ca.CAKeyType('rsa') is ca.CAKeyType.rsa


# ---------------------------------------------------------------------------
# option normalisation and install_check
# ---------------------------------------------------------------------------

class AnsibleOptions:
    """Like ansible-freeipa's ``options_obj``: plain attributes, no
    ``__getattr__`` fallback and none of the newer knobs."""

    def __init__(self, **kwargs):
        self.realm_name = 'IPA.TEST'
        self.host_name = 'ng1.ipa.test'
        self.domain_name = 'ipa.test'
        self.dm_password = 'DMSecret123!'
        self.setup_ca = True
        self.subject_base = 'O=IPA.TEST'
        self.ca_subject = 'CN=Certificate Authority,O=IPA.TEST'
        self.external_ca = False
        self.external_ca_type = None
        self.external_ca_profile = None
        self.external_cert_files = None
        self.ca_signing_algorithm = None
        self.unattended = True
        self.__dict__.update(kwargs)


@pytest.fixture
def token_dir(tmp_path, monkeypatch):
    path = tmp_path / 'alias'
    monkeypatch.setattr(paths, 'IPA_CA_TOKEN_DIR', str(path), raising=False)
    return path


def test_install_check_normalises_ansible_options(token_dir):
    options = AnsibleOptions()
    ca.install_check(False, None, options)
    for name, default in ca._OPTIONAL_KNOBS:
        assert options.__dict__[name] == default, name
    assert options._subject_base == 'O=IPA.TEST'
    assert options._ca_subject == 'CN=Certificate Authority,O=IPA.TEST'
    assert options._random_serial_numbers is False


def test_normalisation_keeps_set_values():
    options = AnsibleOptions(ca_key_type='rsa:4096', skip_schema_check=True)
    ca._normalize_options(options)
    assert options.ca_key_type == 'rsa:4096'
    assert options.skip_schema_check is True
    assert options.token_name is None


def test_normalisation_skips_knobs_removed_for_the_mode():
    """ipa-server-install: skip_schema_check is replica-only, the installer
    class replaces it with a read-only property that raises."""
    from ipalib.install.service import installs_master

    master = installs_master(ca.CAInstallInterface)
    options = object.__new__(master)
    with pytest.raises(AttributeError):
        options.skip_schema_check  # pylint: disable=pointless-statement
    for name, value in vars(AnsibleOptions()).items():
        setattr(options, name, value)
    ca._normalize_options(options)
    assert not hasattr(options, 'skip_schema_check')
    assert options.ca_key_type is None
    assert options.random_serial_numbers is False


@pytest.mark.parametrize('kwargs', [
    dict(ca_key_type='mldsa'),
    dict(ca_key_type='mldsa:65'),
    dict(ca_key_type=ca.CAKeyType.mldsa_87),
    dict(ca_key_type='rsa:1024'),
    dict(ca_signing_algorithm='ML-DSA-65'),
    dict(ca_signing_algorithm=ca.CASigningAlgorithm.SHA1_WITH_RSA),
])
def test_install_check_refuses_what_the_ca_cannot_do(token_dir, kwargs):
    with pytest.raises(ScriptError):
        ca.install_check(False, None, AnsibleOptions(**kwargs))


def test_install_check_accepts_rsa_options(token_dir):
    ca.install_check(False, None, AnsibleOptions(
        ca_key_type=ca.CAKeyType.rsa,
        ca_signing_algorithm=ca.CASigningAlgorithm.SHA_512_WITH_RSA))


def test_install_check_refuses_an_old_token(token_dir):
    token_dir.mkdir()
    (token_dir / 'cert9.db').write_text('')
    with pytest.raises(ScriptError) as e:
        ca.install_check(False, None, AnsibleOptions())
    assert str(token_dir) in str(e.value)


def test_install_check_validates_the_override(token_dir, tmp_path):
    override = tmp_path / 'override.ini'
    override.write_text('[CA]\npki_ds_hostname=evil.example\n')
    with pytest.raises(ScriptError) as e:
        ca.install_check(False, None, AnsibleOptions(
            pki_config_override=str(override)))
    assert 'immutable options: pki_ds_hostname' in str(e.value)


# ---------------------------------------------------------------------------
# install_step_0 / install_step_1
# ---------------------------------------------------------------------------

class RecordingCA:
    instances = []

    def __init__(self, realm=None, host_name=None, custodia=None):
        self.realm = realm
        self.host_name = host_name
        self.custodia = custodia
        self.calls = []
        RecordingCA.instances.append(self)

    def configure_instance(self, *args, **kwargs):
        self.calls.append(('configure_instance', args, kwargs))

    def start(self, wait=True):
        self.calls.append(('start', wait))


@pytest.fixture
def recording(monkeypatch):
    RecordingCA.instances = []
    calls = []
    monkeypatch.setattr(ca.cainstance, 'CAInstance', RecordingCA)
    monkeypatch.setattr(ca, 'set_subject_base_in_config',
                        lambda base: calls.append(('subject_base', base)))
    monkeypatch.setattr(ca.sysupgrade, 'set_upgrade_state',
                        lambda *args: calls.append(('sysupgrade',) + args))
    monkeypatch.setattr(ca.dsinstance, 'write_certmap_conf',
                        lambda realm, subject: calls.append(
                            ('certmap', realm, subject)))
    monkeypatch.setattr(ca, 'lookup_hsm_configuration',
                        lambda api: ('hsm1', '/usr/lib64/libx.so'))
    return calls


def test_install_step_0_first_ca(recording):
    options = AnsibleOptions(_subject_base='O=IPA.TEST',
                             _ca_subject='CN=CA,O=IPA.TEST',
                             _random_serial_numbers=False,
                             ca_key_type=ca.CAKeyType.rsa,
                             ca_signing_algorithm=ca.CASigningAlgorithm
                             .SHA_384_WITH_RSA)
    ca.install_step_0(False, None, options, custodia='custodia')
    assert ('subject_base', 'O=IPA.TEST') in recording
    assert ('certmap', 'IPA.TEST', 'CN=CA,O=IPA.TEST') in recording
    (instance,) = RecordingCA.instances
    assert instance.custodia == 'custodia'
    ((name, args, kwargs),) = instance.calls
    assert name == 'configure_instance'
    assert args == ('ng1.ipa.test', 'DMSecret123!')
    assert kwargs['replica'] is False and kwargs['ra_only'] is False
    assert kwargs['ca_key_type'] == 'rsa'
    assert kwargs['ca_signing_algorithm'] == 'SHA384withRSA'
    assert kwargs['csr_file'] is None and kwargs['cert_file'] is None
    assert kwargs['token_name'] is None


def test_install_step_0_external_step_one(recording):
    options = AnsibleOptions(_subject_base='O=IPA.TEST',
                             _ca_subject='CN=CA,O=IPA.TEST',
                             _random_serial_numbers=True,
                             external_ca=True, external_ca_type='ms-cs')
    ca.install_step_0(False, None, options)
    kwargs = RecordingCA.instances[0].calls[0][2]
    assert kwargs['csr_file'] == paths.ROOT_IPA_CSR
    assert kwargs['ca_type'] == 'ms-cs'


class ReplicaConfig:
    def __init__(self, setup_ca=True):
        self.setup_ca = setup_ca
        self.ca_host_name = 'dogtag1.ipa.test'
        self.ca_ds_port = 389
        self.subject_base = DN('O=IPA.TEST')


@pytest.mark.parametrize('setup_ca', [True, False])
def test_install_step_0_replica(recording, setup_ca):
    options = AnsibleOptions(_subject_base='O=IPA.TEST',
                             _ca_subject='CN=CA,O=IPA.TEST',
                             _random_serial_numbers=True,
                             token_library_path='/usr/lib64/libx.so',
                             token_password='Secret')
    ca.install_step_0(False, ReplicaConfig(setup_ca), options, 'custodia')
    kwargs = RecordingCA.instances[0].calls[0][2]
    assert kwargs['replica'] is True
    assert kwargs['ra_only'] is (not setup_ca)
    assert kwargs['master_host'] == 'dogtag1.ipa.test'
    assert kwargs['token_name'] == 'hsm1'
    assert kwargs['token_password'] == 'Secret'
    assert kwargs['ca_key_type'] is None


def test_install_step_1(recording, monkeypatch):
    events = []
    monkeypatch.setattr(ca.installutils, 'restart_dirsrv',
                        lambda: events.append('dirsrv'))

    class Httpd:
        def restart(self, capture_output=True):
            events.append('httpd')

    monkeypatch.setattr(ca.services, 'knownservices',
                        type('K', (), {'httpd': Httpd()}))
    options = AnsibleOptions(_subject_base='O=IPA.TEST')
    # first server: the readiness check waits for the HTTP instance
    ca.install_step_1(False, None, options)
    assert events == ['dirsrv']
    assert RecordingCA.instances[-1].calls == [('start', False)]
    # CA replica: httpd serves ipa-ca.conf, then the CA must be running
    events[:] = []
    ca.install_step_1(False, ReplicaConfig(), options)
    assert events == ['dirsrv', 'httpd']
    assert RecordingCA.instances[-1].calls == [('start', True)]
    # replica without CA: nothing to do
    events[:] = []
    ca.install_step_1(False, ReplicaConfig(setup_ca=False), options)
    assert events == []


# ---------------------------------------------------------------------------
# --pki-config-override
# ---------------------------------------------------------------------------

def _override(tmp_path, text):
    path = tmp_path / 'pki.ini'
    path.write_text(text)
    return str(path)


def test_override_defaults():
    o = PKIIniLoader.load_pki_config_override()
    assert o.ca_key == KeySpec('rsa', key_size=3072)
    assert o.ca_cert_signing_algorithm == 'SHA256withRSA'
    assert o.ca_signing_algorithm == 'SHA256withRSA'
    assert set(o.ca_keys.values()) == {KeySpec('rsa', key_size=2048)}
    assert set(o.kra_keys) == {'storageCert cert-pki-kra',
                               'transportCert cert-pki-kra',
                               'auditSigningCert cert-pki-kra'}
    assert o.default_ocsp_uri == ''
    assert o.backup_keys is True
    assert o.backup_password == ''
    assert o.overridden == frozenset()


def test_override_documented_ipa_variables(tmp_path):
    # the override of ipatests/test_integration/test_pki_config_override
    o = PKIIniLoader.load_pki_config_override(_override(
        tmp_path, '[DEFAULT]\nipa_ca_key_size=4096\n'
                  'ipa_ca_key_algorithm=SHA512withRSA\n'
                  'ipa_ca_signing_algorithm=SHA512withRSA\n'))
    assert o.ca_key == KeySpec('rsa', key_size=4096)
    assert o.ca_cert_signing_algorithm == 'SHA512withRSA'
    assert o.ca_signing_algorithm == 'SHA512withRSA'
    assert o.is_overridden('ca_key')
    assert not o.is_overridden('ca_keys')


def test_override_pki_keys(tmp_path):
    o = PKIIniLoader.load_pki_config_override(_override(
        tmp_path,
        '[DEFAULT]\npki_ca_signing_key_size=8192\n'
        'pki_audit_signing_key_size=4096\n'
        '[CA]\npki_ocsp_signing_key_type=ecc\n'
        'pki_ocsp_signing_key_size=nistp384\n'
        'pki_default_ocsp_uri=http://ocsp.ipa.test/ca/ocsp\n'
        'pki_backup_keys=False\n'
        '[KRA]\npki_transport_key_size=3072\n'))
    assert o.ca_key == KeySpec('rsa', key_size=8192)
    assert o.ca_keys['ocspSigningCert cert-pki-ca'] == KeySpec(
        'ec', curve='P-384')
    assert o.ca_keys['auditSigningCert cert-pki-ca'] == KeySpec(
        'rsa', key_size=4096)
    assert o.ca_keys['subsystemCert cert-pki-ca'] == KeySpec(
        'rsa', key_size=2048)
    assert o.kra_keys['transportCert cert-pki-kra'] == KeySpec(
        'rsa', key_size=3072)
    assert o.kra_keys['auditSigningCert cert-pki-kra'] == KeySpec(
        'rsa', key_size=4096)
    assert o.default_ocsp_uri == 'http://ocsp.ipa.test/ca/ocsp'
    assert o.backup_keys is False


def test_override_accepts_a_copy_of_the_customizable_settings(tmp_path):
    PKIIniLoader.verify_pki_config_override(_override(
        tmp_path,
        '[DEFAULT]\nipa_key_algorithm=SHA256withRSA\nipa_key_size=2048\n'
        'ipa_key_type=rsa\nipa_signing_algorithm=SHA256withRSA\n'
        'ipa_ca_key_algorithm=%(ipa_key_algorithm)s\nipa_ca_key_size=3072\n'
        'ipa_ca_key_type=%(ipa_key_type)s\n'
        'ipa_ca_signing_algorithm=%(ipa_signing_algorithm)s\n'
        'pki_backup_keys=True\n'
        'pki_backup_password=%(pki_admin_password)s\n'
        'pki_admin_email=root@localhost\n'
        'pki_audit_signing_token=internal\n'
        'pki_status_request_timeout=15\npki_san_inject=False\n'
        'pki_sslserver_key_size=%(ipa_key_size)s\n'
        '[CA]\npki_ca_signing_key_size=%(ipa_ca_key_size)s\n'
        '[KRA]\npki_kra_ephemeral_requests=True\n'))


@pytest.mark.parametrize('text, message', [
    ('[CA]\npki_hsm_enable = True\npki_hsm_libfile = /x.so\n'
     'pki_hsm_modulename = x\npki_token_name = t\n'
     'pki_token_password = p\n',
     'immutable options: pki_hsm_enable, pki_hsm_libfile, '
     'pki_hsm_modulename, pki_token_name, pki_token_password'),
    ('[CA]\npki_ca_signing_subject_dn=CN=x\n',
     'immutable options: pki_ca_signing_subject_dn'),
    ('[CA]\npki_some_tomcat_knob=1\n',
     'does not support: pki_some_tomcat_knob'),
    ('[Tomcat]\npki_http_port=8080\n', 'unsupported sections: Tomcat'),
    ('[CA]\npki_ca_signing_key_size=1024\n', 'RSA key size 1024'),
    ('[CA]\npki_ca_signing_key_type=mldsa\n', "key type 'mldsa'"),
    ('[CA]\npki_ca_signing_key_type=ecc\n'
     'pki_ca_signing_key_size=nistp192\n', 'EC curve'),
    ('[CA]\npki_ca_signing_signing_algorithm=SHA1withRSA\n',
     "'SHA1withRSA' is not one of"),
    ('[CA]\npki_random_serial_numbers_enable=False\n',
     'always issues random serial numbers'),
    ('[KRA]\npki_kra_ephemeral_requests=False\n', 'ephemeral requests'),
    ('[CA]\npki_default_ocsp_uri=ldap://x\n', 'http(s) URL'),
    ('[CA\nbroken', 'Invalid config'),
    ('[DEFAULT]\nipa_ca_key_size=%(undefined_variable)s\n',
     'Invalid config'),
])
def test_override_rejects(tmp_path, text, message):
    with pytest.raises(ValueError) as e:
        PKIIniLoader.verify_pki_config_override(_override(tmp_path, text))
    assert message in str(e.value)


def test_override_file_checks(tmp_path):
    with pytest.raises(ValueError):
        PKIIniLoader.verify_pki_config_override('relative.ini')
    with pytest.raises(ValueError):
        PKIIniLoader.verify_pki_config_override(str(tmp_path / 'none.ini'))


def test_knob_validator(tmp_path):
    good = _override(tmp_path, '[DEFAULT]\nipa_ca_key_size=4096\n')
    knob_cls = dogtag.DogtagInstallInterface.pki_config_override
    knob = object.__new__(knob_cls)
    knob.outer = None
    knob.validate(good)
    knob.validate(None)
    bad = tmp_path / 'bad.ini'
    bad.write_text('[CA]\npki_ds_password=x\n')
    with pytest.raises(ValueError):
        knob.validate(str(bad))


# ---------------------------------------------------------------------------
# HSM validator (SoftHSM2)
# ---------------------------------------------------------------------------

@pytest.fixture
def softhsm(tmp_path, monkeypatch):
    if not os.path.exists(SOFTHSM_LIBRARY) or \
            shutil.which('softhsm2-util') is None:
        pytest.skip('SoftHSM2 not available')
    tokens = tmp_path / 'tokens'
    tokens.mkdir()
    conf = tmp_path / 'softhsm2.conf'
    conf.write_text('directories.tokendir = %s\nobjectstore.backend = file\n'
                    'log.level = ERROR\nslots.removable = false\n' % tokens)
    monkeypatch.setenv('SOFTHSM2_CONF', str(conf))
    subprocess.run(['softhsm2-util', '--init-token', '--free', '--label',
                    'ipa_token', '--pin', '123456', '--so-pin', '654321'],
                   check=True, capture_output=True)
    return 'ipa_token', '123456'


def test_hsm_validator(softhsm):
    label, pin = softhsm
    ca.hsm_validator(label, SOFTHSM_LIBRARY, pin)
    with pytest.raises(ValueError) as e:
        ca.hsm_validator(label, SOFTHSM_LIBRARY, '000000')
    assert 'Invalid HSM token password' in str(e.value)
    with pytest.raises(ValueError) as e:
        ca.hsm_validator('other_token', SOFTHSM_LIBRARY, pin)
    assert "Token named 'other_token' was not found" in str(e.value)


@pytest.mark.parametrize('name, library, password, message', [
    ('tok', '/nonexistent/libx.so', 'pw', 'does not exist'),
    ('to:k', SOFTHSM_LIBRARY, 'pw', 'Colon and semi-colon'),
    ('tok', SOFTHSM_LIBRARY, None, 'No token password'),
])
def test_hsm_validator_checks(name, library, password, message):
    with pytest.raises(ValueError) as e:
        ca.hsm_validator(name, library, password)
    assert message in str(e.value)


def test_hsm_validator_without_token():
    assert ca.hsm_validator(None, None, None) is None
