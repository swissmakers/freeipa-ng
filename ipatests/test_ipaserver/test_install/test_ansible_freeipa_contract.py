#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Static ansible-freeipa contract of the installer modules.

The ansible-freeipa roles do not run ``ipa-server-install``; their
``module_utils`` import FreeIPA installer internals and call them with
fake ``options`` objects (``_reference/analysis/healthcheck-ansible-tuura.md``
2.2-2.6, integration plan 3.5). The data below is taken from
ansible-freeipa c6f0e6b9 (``roles/*/module_utils/ansible_ipa_*.py`` and the
role ``library`` modules); the signatures are the ones of FreeIPA before
freeipa-ng rewrote the CA installer.

Contract tests 1, 2 and 4 of HAT 2.8.6:

1. every symbol the roles import (no-fallback imports must exist; the
   fallback ones are part of the kept surface of plan 3.5);
2. no keyword-only parameters and no annotations on the introspected
   callables (ansible-freeipa's ``getargspec`` raises ``ValueError``), and
   the positional parameters the roles pass;
4. golden values of the JSON-RPC wire format the collection modules parse
   (``cert_show`` dates, revocation reasons, the vault archive summary).
"""

import datetime
import enum
import importlib
import inspect
import time

import pytest

pytestmark = pytest.mark.tier0

# -- 1. imports ----------------------------------------------------------------

#: no-fallback imports of roles/ipaserver/module_utils/ansible_ipa_server.py
SERVER_IMPORTS = (
    ('ipapython.version', ('NUM_VERSION', 'VERSION')),
    ('ipaclient.install.ipachangeconf', ('IPAChangeConf',)),
    ('ipalib.install', ('certmonger',)),
    ('ipapython', ('ipautil',)),
    ('ipapython.ipa_log_manager', ('standard_logging_setup',)),
    ('ipapython.ipautil', ('ipa_generate_password', 'run')),
    ('ipapython.admintool', ('ScriptError',)),
    ('ipaplatform', ('services',)),
    ('ipaplatform.paths', ('paths',)),
    ('ipaplatform.tasks', ('tasks',)),
    ('ipalib', ('api', 'errors', 'x509')),
    ('ipalib.constants', ('DOMAIN_LEVEL_0', 'MIN_DOMAIN_LEVEL',
                          'MAX_DOMAIN_LEVEL')),
    ('ipalib.util', ('validate_domain_name',
                     'no_matching_interface_for_ip_address_warning')),
    ('ipapython.dnsutil', ('check_zone_overlap',)),
    ('ipapython.dn', ('DN',)),
    ('ipaclient.install', ('timeconf',)),
    ('ipaclient.install.client', ('sync_time',)),
    ('ipaserver.install', ('adtrust', 'bindinstance', 'ca', 'dns',
                           'dsinstance', 'httpinstance', 'installutils',
                           'kra', 'krbinstance', 'otpdinstance',
                           'custodiainstance', 'replication', 'service',
                           'sysupgrade')),
    ('ipaserver.install.installutils', ('BadHostError', 'get_fqdn',
                                        'get_server_ip_address',
                                        'load_pkcs12', 'read_password',
                                        'verify_fqdn', 'update_hosts_file')),
    ('ipaserver.install.server.install', ('check_dirsrv',
                                          'validate_admin_password',
                                          'validate_dm_password',
                                          'read_cache', 'write_cache')),
)

#: no-fallback imports of roles/ipareplica/module_utils/ansible_ipa_replica.py
REPLICA_IMPORTS = (
    ('ipaclient.install.ipachangeconf', ('IPAChangeConf',)),
    ('ipalib.install', ('certstore', 'sysrestore')),
    ('ipapython.ipautil', ('ipa_generate_password',)),
    ('ipapython', ('ipaldap', 'ipautil', 'kernel_keyring')),
    ('ipapython.certdb', ('IPA_CA_TRUST_FLAGS', 'EXTERNAL_CA_TRUST_FLAGS')),
    ('ipapython.dn', ('DN',)),
    ('ipapython.admintool', ('ScriptError',)),
    ('ipapython.ipa_log_manager', ('standard_logging_setup',)),
    ('ipaplatform', ('services',)),
    ('ipaplatform.tasks', ('tasks',)),
    ('ipaplatform.paths', ('paths',)),
    ('ipalib', ('api', 'constants', 'create_api', 'errors', 'rpc', 'x509')),
    ('ipalib.config', ('Env',)),
    ('ipalib.util', ('validate_domain_name',
                     'no_matching_interface_for_ip_address_warning')),
    ('ipaclient.install.client', ('configure_krb5_conf',
                                  'purge_host_keytab')),
    ('ipaserver.install', ('adtrust', 'bindinstance', 'ca', 'certs', 'dns',
                           'dsinstance', 'httpinstance', 'installutils',
                           'kra', 'krbinstance', 'otpdinstance',
                           'custodiainstance', 'service', 'upgradeinstance',
                           'adtrustinstance')),
    ('ipaserver.install.installutils', ('ReplicaConfig', 'load_pkcs12')),
    ('ipaserver.install.replication', ('ReplicationManager',
                                       'replica_conn_check')),
    ('ipaserver.install.server.replicainstall', (
        'make_pkcs12_info', 'install_replica_ds', 'install_krb',
        'install_http', 'install_dns_records', 'create_ipa_conf',
        'check_dirsrv', 'check_dns_resolution', 'configure_certmonger',
        'remove_replica_info_dir', 'preserve_enrollment_state',
        'uninstall_client', 'promote_sssd', 'promote_openldap_conf',
        'rpc_client', 'check_remote_fips_mode', 'check_remote_version',
        'common_check', 'current_domain_level',
        'check_domain_level_is_supported', 'promotion_check_ipa_domain')),
    ('SSSDConfig', ()),
    ('ipaclient.install', ('timeconf',)),
)

#: no-fallback imports of roles/ipaclient/module_utils/ansible_ipa_client.py
CLIENT_IMPORTS = (
    ('ipapython', ('version', 'certdb', 'ipautil')),
    ('ipaclient.install', ('ipadiscovery',)),
    ('ipalib', ('api', 'errors', 'x509', 'constants')),
    ('ipalib.rpc', ('delete_persistent_client_session_data',)),
    ('ipapython.admintool', ('ScriptError',)),
    ('ipapython.ipautil', ('CheckedIPAddress', 'CalledProcessError',
                           'write_tmp_file', 'ipa_generate_password')),
    ('ipalib.util', ('validate_domain_name', 'normalize_hostname',
                     'validate_hostname')),
    ('ipapython.dn', ('DN',)),
    ('ipapython.ipa_log_manager', ('standard_logging_setup',)),
    ('ipaclient.install.client', (
        'configure_krb5_conf', 'get_ca_certs', 'SECURE_PATH',
        'get_server_connection_interface', 'disable_ra', 'client_dns',
        'configure_certmonger', 'update_ssh_keys', 'configure_openldap_conf',
        'hardcode_ldap_server', 'get_certs_from_ldap', 'save_state',
        'create_ipa_nssdb', 'configure_ssh_config', 'configure_sshd_config',
        'configure_automount', 'configure_firefox', 'configure_nisdomain',
        'CLIENT_INSTALL_ERROR', 'is_ipa_client_installed',
        'CLIENT_ALREADY_CONFIGURED', 'nssldap_exists', 'remove_file',
        'check_ip_addresses', 'print_port_conf_info', 'configure_ipa_conf',
        'purge_host_keytab', 'configure_sssd_conf', 'configure_ldap_conf',
        'configure_nslcd_conf')),
)

#: imports with a fallback in the roles; the fallback disables a feature or
#: belongs to FreeIPA < 4.6, so freeipa-ng keeps the names (plan 3.5)
KEPT_FALLBACK_IMPORTS = (
    ('ipalib', ('sysrestore',)),
    ('ipalib.constants', ('IPAAPI_USER',)),
    ('ipapython.ipaldap', ('realm_to_ldapi_uri',)),
    ('ipalib.facts', ('is_ipa_configured', 'IPA_MODULES')),
    ('ipaserver.install.dogtaginstance', ('PKIIniLoader',)),
    ('ipaserver.install.installutils', ('default_subject_base',
                                        'default_ca_subject_dn',
                                        'check_available_memory')),
    ('ipaserver.install', ('adtrustinstance',)),
    ('ipaclient.install.client', ('check_ldap_conf',
                                  'ClientInstallInterface')),
    ('ipalib.x509', ('Encoding', 'load_pem_x509_certificate')),
    ('ipaserver.install.server.install', ('get_min_idstart',)),
    ('ipalib.parameters', ('SerialNumber',)),
    ('ipaserver.masters', ('find_providing_servers',
                           'find_providing_server')),
    ('ipaserver.install.server.replicainstall', ('clean_up_hsm_nicknames',)),
    ('ipalib.install.kinit', ('kinit_keytab', 'kinit_password')),
)

#: module attributes the role library modules read or assign
ROLE_ATTRIBUTES = (
    ('ipaserver.install.adtrust', ('install', 'install_check',
                                   'netbios_name', 'reset_netbios_name')),
    ('ipaserver.install.bindinstance', ('BindInstance',
                                        'validate_zonemgr_str')),
    ('ipaserver.install.ca', ('external_ca_file', 'external_cert_file',
                              'install', 'install_check', 'install_step_0',
                              'install_step_1', 'lookup_ca_subject',
                              'set_subject_base_in_config',
                              'subject_validator', 'VALID_SUBJECT_ATTRS',
                              'hsm_version')),
    ('ipaserver.install.custodiainstance', ('CustodiaInstance',
                                            'CustodiaModes',
                                            'get_custodia_instance')),
    ('ipaserver.install.dns', ('install', 'install_check', 'ip_addresses',
                               'reverse_zones')),
    ('ipaserver.install.dsinstance', ('check_ports', 'DsInstance',
                                      'get_all_external_schema_files',
                                      'write_certmap_conf')),
    ('ipaserver.install.httpinstance', ('HTTPInstance', 'OCSP_ENABLED',
                                        'OCSP_DIRECTIVE')),
    ('ipaserver.install.installutils', ('check_creds',
                                        'default_ca_subject_dn',
                                        'get_server_ip_address',
                                        'load_external_cert',
                                        'realm_to_serverid', 'store_version',
                                        'verify_fqdn')),
    ('ipaserver.install.kra', ('install', 'install_check')),
    ('ipaserver.install.krbinstance', ('KrbInstance',)),
    ('ipaserver.install.otpdinstance', ('OtpdInstance',)),
    ('ipaserver.install.service', ('enable_services', 'hide_services',
                                   'print_msg')),
    ('ipaserver.install.upgradeinstance', ('IPAUpgrade',)),
    ('ipaserver.install.adtrustinstance', ('ADTRUSTInstance',)),
    ('ipalib.install.sysrestore', ('FileStore', 'StateFile')),
)

#: the rest of the kept installer surface of integration plan 3.5 (used by
#: ansible-freeipa, freeipa-healthcheck and the tools)
PLAN_SURFACE = (
    ('ipaserver.install.ca', ('VALID_SUBJECT_ATTRS',
                              'VALID_SUBJECT_BASE_ATTRS', 'CASigningAlgorithm',
                              'CAKeyType', 'CAInstallInterface')),
    ('ipaserver.install.kra', ('KRAInstallInterface',)),
    ('ipaserver.install.dogtag', ('DogtagInstallInterface',)),
    ('ipaserver.install.dogtaginstance', ('PKIIniLoader', 'INTERNAL_TOKEN',
                                          'get_security_domain',
                                          'is_installing_replica')),
    ('ipaserver.install.cainstance', (
        'INTERNAL_TOKEN', 'InconsistentCRLGenConfigException',
        'is_ca_installed_locally', 'is_step_one_done', 'lookup_ldap_backend',
        'check_ipa_ca_san', 'get_crl_files', 'update_people_entry',
        'update_authority_entry', 'get_ca_renewal_nickname',
        'update_ca_renewal_entry', 'ensure_entry',
        'ensure_ldap_profiles_container', 'import_included_profiles',
        'ensure_ipa_authority_entry', 'ensure_default_caacl',
        'update_ipa_conf', 'import_ra_key', 'ca_tracking_requests',
        'configure_certmonger_renewal_helpers', 'ng_phase_in_hidden',
        'write_ca_key_backup', 'CAInstance')),
    ('ipaserver.install.krainstance', ('KRAInstance',
                                       'kra_tracking_requests')),
    ('ipaserver.install.installutils', ('get_nickname_by_subject_dn',
                                        'find_subject_base',
                                        'lookup_ca_subject',
                                        'realm_to_serverid',
                                        'stopped_service',
                                        'check_server_configuration',
                                        'ReplicaConfig',
                                        'load_external_cert')),
    ('ipaserver.install.server.replicainstall', (
        'install_replica_ds', 'install_krb', 'install_http',
        'install_dns_records', 'create_ipa_conf', 'common_check',
        'check_remote_version', 'clean_up_hsm_nicknames')),
    ('ipaserver.install.replication', ('ReplicationManager',
                                       'CAReplicationManager',
                                       'replica_conn_check',
                                       'get_cs_replication_manager')),
    ('ipaserver.install.httpinstance', ('HTTPInstance', 'OCSP_ENABLED',
                                        'OCSP_DIRECTIVE')),
    ('ipaserver.install.dsinstance', ('DsInstance', 'write_certmap_conf')),
    ('ipalib.facts', ('is_ipa_configured', 'IPA_MODULES')),
    ('ipalib.parameters', ('SerialNumber',)),
)

#: CAInstance / KRAInstance members of plan 3.5 (healthcheck, tools)
INSTANCE_MEMBERS = (
    ('ipaserver.install.cainstance', 'CAInstance',
     ('service_name', 'is_configured', 'is_installed', 'hsm_enabled',
      'token_name', 'tracking_reqs', 'is_crlgen_enabled',
      'is_renewal_master', 'set_renewal_master', 'configure_renewal',
      'stop_tracking_certificates', 'start', 'stop', 'restart',
      'configure_instance', 'uninstall')),
    ('ipaserver.install.krainstance', 'KRAInstance',
     ('is_installed', 'tracking_reqs', 'configure_instance', 'uninstall')),
    ('ipaserver.install.custodiainstance', 'CustodiaInstance',
     ('fetch_ca_key',)),
)

#: class attributes the roles use
CLASS_ATTRIBUTES = (
    ('ipaserver.install.custodiainstance', 'CustodiaModes',
     ('CA_PEER', 'KRA_PEER', 'MASTER_PEER', 'FIRST_MASTER')),
    ('ipaserver.install.custodiainstance', 'CustodiaInstance',
     ('create_instance', 'set_output', 'import_dm_password',
      'import_ra_key', 'get_ca_keys', 'get_kra_keys')),
    ('ipaserver.install.dsinstance', 'DsInstance',
     ('init_info', 'create_instance', 'enable_ssl', 'apply_updates',
      'change_admin_password', 'set_output')),
    ('ipaserver.install.httpinstance', 'HTTPInstance',
     ('create_instance', 'set_output')),
    ('ipaserver.install.krbinstance', 'KrbInstance',
     ('init_info', 'create_instance', 'enable_ssl', 'restart',
      'set_output')),
    ('ipaserver.install.otpdinstance', 'OtpdInstance',
     ('create_instance', 'set_output')),
    ('ipaserver.install.bindinstance', 'BindInstance',
     ('create_file_with_system_records',)),
    ('ipaserver.install.dogtaginstance', 'PKIIniLoader',
     ('verify_pki_config_override',)),
)

#: installer interface knobs (ipa-server-install/ipa-ca-install options
#: and the knobs the roles set on their options objects)
INTERFACE_KNOBS = (
    ('ipaserver.install.ca', 'CAInstallInterface',
     ('external_ca', 'external_ca_type', 'external_ca_profile',
      'external_cert_files', 'subject_base', 'ca_subject',
      'ca_signing_algorithm', 'ca_key_type', 'skip_schema_check',
      'random_serial_numbers', 'pki_config_override')),
    ('ipaserver.install.kra', 'KRAInstallInterface',
     ('pki_config_override',)),
    ('ipaserver.install.dogtag', 'DogtagInstallInterface',
     ('pki_config_override',)),
    ('ipaserver.install.server', 'ServerInstallInterface',
     ('token_name', 'token_library_path', 'token_password',
      'token_password_file')),
)

#: enum values the roles and the CLI pass through
ENUM_VALUES = (
    ('ipaserver.install.ca', 'CASigningAlgorithm',
     ('SHA1withRSA', 'SHA256withRSA', 'SHA384withRSA', 'SHA512withRSA',
      'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87')),
    ('ipaserver.install.ca', 'CAKeyType',
     ('rsa', 'mldsa', 'mldsa:44', 'mldsa:65', 'mldsa:87')),
)


def _all_imports():
    for group in (SERVER_IMPORTS, REPLICA_IMPORTS, CLIENT_IMPORTS,
                  KEPT_FALLBACK_IMPORTS, PLAN_SURFACE):
        for module, names in group:
            yield module, names


def _import(module):
    return importlib.import_module(module)


@pytest.mark.parametrize(
    'module,names', list(_all_imports()),
    ids=lambda value: value if isinstance(value, str) else None)
def test_role_imports(module, names):
    mod = _import(module)
    for name in names:
        value = getattr(mod, name, None)
        if value is None:
            # "from package import submodule"
            value = importlib.import_module('%s.%s' % (module, name))
        assert value is not None, '%s.%s' % (module, name)


@pytest.mark.parametrize('module,names', ROLE_ATTRIBUTES,
                         ids=[m for m, _n in ROLE_ATTRIBUTES])
def test_role_module_attributes(module, names):
    mod = _import(module)
    missing = [name for name in names if not hasattr(mod, name)]
    assert not missing, '%s: %s' % (module, missing)


@pytest.mark.parametrize('module,cls,names', CLASS_ATTRIBUTES,
                         ids=['%s.%s' % (m, c) for m, c, _n
                              in CLASS_ATTRIBUTES])
def test_role_class_attributes(module, cls, names):
    klass = getattr(_import(module), cls)
    missing = [name for name in names if not hasattr(klass, name)]
    assert not missing, '%s.%s: %s' % (module, cls, missing)


@pytest.mark.parametrize('module,cls,names', INSTANCE_MEMBERS,
                         ids=['%s.%s' % (m, c) for m, c, _n
                              in INSTANCE_MEMBERS])
def test_instance_members(module, cls, names):
    klass = getattr(_import(module), cls)
    missing = [name for name in names if not hasattr(klass, name)]
    assert not missing, '%s.%s: %s' % (module, cls, missing)


def test_ca_service_name():
    """sysrestore module of the native CA (D-INT-2)"""
    cainstance = _import('ipaserver.install.cainstance')
    assert cainstance.CAInstance.service_name == 'ipa-ca'
    assert 'ipa-ca' in _import('ipalib.facts').IPA_MODULES
    assert 'pki-tomcatd' in _import('ipalib.facts').IPA_MODULES


@pytest.mark.parametrize('module,cls,names', INTERFACE_KNOBS,
                         ids=['%s.%s' % (m, c) for m, c, _n
                              in INTERFACE_KNOBS])
def test_installer_knobs(module, cls, names):
    klass = getattr(_import(module), cls)
    missing = [name for name in names if not hasattr(klass, name)]
    assert not missing, '%s.%s: %s' % (module, cls, missing)


@pytest.mark.parametrize('module,cls,values', ENUM_VALUES,
                         ids=['%s.%s' % (m, c) for m, c, _v in ENUM_VALUES])
def test_installer_enums(module, cls, values):
    klass = getattr(_import(module), cls)
    assert issubclass(klass, enum.Enum)
    assert set(values) <= {member.value for member in klass}


def test_install_step_0_raises_systemexit_contract():
    """ansible's ipaserver_setup_ca catches SystemExit of external CA step 1;
    the external CA module globals start unset."""
    ca = _import('ipaserver.install.ca')
    assert ca.external_cert_file is None
    assert ca.external_ca_file is None
    assert callable(ca.hsm_version)


def test_custodia_modes_are_distinct():
    modes = _import('ipaserver.install.custodiainstance').CustodiaModes
    values = {modes.CA_PEER, modes.KRA_PEER, modes.MASTER_PEER,
              modes.FIRST_MASTER}
    assert len(values) == 4


def test_dogtaginstance_import_emits_no_deprecation_warning(recwarn):
    """The server role imports PKIIniLoader on every run (plan 4.1)."""
    module = _import('ipaserver.install.dogtaginstance')
    importlib.reload(module)
    assert not [w for w in recwarn.list
                if issubclass(w.category, DeprecationWarning)
                and 'dogtaginstance' in str(w.filename)]


# -- 2. signatures -------------------------------------------------------------

#: callable -> (positional parameters, number of them with defaults);
#: "Class.method" includes self/cls. Taken from FreeIPA before the wave-4
#: rewrite; freeipa-ng may only append parameters with defaults.
#: (Context managers such as rpc_client are not listed: getfullargspec
#: sees the wrapper.)
SIGNATURES = {
    # HAT 2.6.2 and plan 3.5, ipaserver.install.ca
    ('ipaserver.install.ca', 'subject_validator'):
        (('valid_attrs', 'value'), 0),
    ('ipaserver.install.ca', 'random_serial_numbers_version'):
        (('enabled',), 0),
    ('ipaserver.install.ca', 'random_serial_numbers_validator'):
        (('enabled',), 0),
    ('ipaserver.install.ca', 'lookup_ca_subject'):
        (('api', 'subject_base'), 0),
    ('ipaserver.install.ca', 'lookup_random_serial_number_version'):
        (('api',), 0),
    ('ipaserver.install.ca', 'lookup_hsm_configuration'): (('api',), 0),
    ('ipaserver.install.ca', 'hsm_version'): ((), 0),
    ('ipaserver.install.ca', 'hsm_validator'):
        (('token_name', 'token_library', 'token_password'), 0),
    ('ipaserver.install.ca', 'set_subject_base_in_config'):
        (('subject_base',), 0),
    ('ipaserver.install.ca', 'print_ca_configuration'): (('options',), 0),
    ('ipaserver.install.ca', 'uninstall_check'): (('options',), 0),
    ('ipaserver.install.ca', 'uninstall_crl_check'): (('options',), 0),
    ('ipaserver.install.ca', 'install_check'):
        (('standalone', 'replica_config', 'options'), 0),
    ('ipaserver.install.ca', 'install'):
        (('standalone', 'replica_config', 'options', 'custodia'), 1),
    ('ipaserver.install.ca', 'install_step_0'):
        (('standalone', 'replica_config', 'options', 'custodia'), 1),
    ('ipaserver.install.ca', 'install_step_1'):
        (('standalone', 'replica_config', 'options', 'custodia'), 1),
    ('ipaserver.install.ca', 'uninstall'): ((), 0),
    # ipaserver.install.kra
    ('ipaserver.install.kra', 'install_check'):
        (('api', 'replica_config', 'options'), 0),
    ('ipaserver.install.kra', 'install'):
        (('api', 'replica_config', 'options', 'custodia'), 1),
    ('ipaserver.install.kra', 'uninstall_check'): (('options',), 0),
    ('ipaserver.install.kra', 'uninstall'): ((), 0),
    # ipaserver.install.installutils
    ('ipaserver.install.installutils', 'get_fqdn'): ((), 0),
    ('ipaserver.install.installutils', 'get_server_ip_address'):
        (('host_name', 'unattended', 'setup_dns', 'ip_addresses'), 0),
    ('ipaserver.install.installutils', 'load_pkcs12'):
        (('cert_files', 'key_password', 'key_nickname', 'ca_cert_files',
          'host_name', 'realm_name'), 2),
    ('ipaserver.install.installutils', 'read_password'):
        (('user', 'confirm', 'validate', 'retry', 'validator'), 4),
    ('ipaserver.install.installutils', 'verify_fqdn'):
        (('host_name', 'no_host_dns', 'local_hostname'), 2),
    ('ipaserver.install.installutils', 'update_hosts_file'):
        (('ip_addresses', 'host_name', 'fstore'), 0),
    ('ipaserver.install.installutils', 'default_subject_base'):
        (('realm_name',), 0),
    ('ipaserver.install.installutils', 'default_ca_subject_dn'):
        (('subject_base',), 0),
    ('ipaserver.install.installutils', 'check_available_memory'):
        (('ca',), 1),
    ('ipaserver.install.installutils', 'load_external_cert'):
        (('files', 'ca_subject'), 0),
    ('ipaserver.install.installutils', 'get_nickname_by_subject_dn'):
        (('subject_base', 'ca_subject_dn'), 0),
    ('ipaserver.install.installutils', 'find_subject_base'): ((), 0),
    ('ipaserver.install.installutils', 'lookup_ca_subject'):
        (('api', 'subject_base'), 0),
    ('ipaserver.install.installutils', 'realm_to_serverid'):
        (('realm_name',), 0),
    ('ipaserver.install.installutils', 'check_server_configuration'):
        ((), 0),
    ('ipaserver.install.installutils', 'check_creds'):
        (('options', 'realm_name'), 0),
    ('ipaserver.install.installutils', 'store_version'): ((), 0),
    # ipaserver.install.server.replicainstall (introspected by the role)
    ('ipaserver.install.server.replicainstall', 'install_replica_ds'):
        (('config', 'options', 'ca_is_configured', 'remote_api', 'ca_file',
          'pkcs12_info', 'fstore'), 2),
    ('ipaserver.install.server.replicainstall', 'install_krb'):
        (('config', 'setup_pkinit', 'pkcs12_info', 'fstore'), 3),
    ('ipaserver.install.server.replicainstall', 'install_http'):
        (('config', 'auto_redirect', 'ca_is_configured', 'ca_file',
          'pkcs12_info', 'fstore'), 2),
    ('ipaserver.install.server.replicainstall', 'install_dns_records'):
        (('config', 'options', 'remote_api', 'fstore'), 1),
    ('ipaserver.install.server.replicainstall', 'create_ipa_conf'):
        (('fstore', 'config', 'ca_enabled', 'master'), 1),
    ('ipaserver.install.server.replicainstall', 'common_check'):
        (('no_ntp', 'skip_mem_check', 'setup_ca'), 0),
    ('ipaserver.install.server.replicainstall', 'check_remote_version'):
        (('client', 'local_version'), 0),
    ('ipaserver.install.server.replicainstall', 'clean_up_hsm_nicknames'):
        (('api',), 0),
    ('ipaserver.install.server.replicainstall', 'make_pkcs12_info'):
        (('directory', 'cert_name', 'password_name'), 0),
    ('ipaserver.install.server.replicainstall', 'check_dns_resolution'):
        (('host_name', 'dns_servers'), 0),
    ('ipaserver.install.server.replicainstall', 'promote_sssd'):
        (('host_name',), 0),
    ('ipaserver.install.server.replicainstall', 'promote_openldap_conf'):
        (('hostname', 'master'), 0),
    ('ipaserver.install.server.replicainstall', 'check_remote_fips_mode'):
        (('client', 'local_fips_mode'), 0),
    ('ipaserver.install.server.replicainstall', 'current_domain_level'):
        (('api',), 0),
    ('ipaserver.install.server.replicainstall',
     'check_domain_level_is_supported'): (('current',), 0),
    ('ipaserver.install.server.replicainstall',
     'promotion_check_ipa_domain'): (('master_ldap_conn', 'basedn'), 0),
    # ipaserver.install.server.install
    ('ipaserver.install.server.install', 'check_dirsrv'):
        (('unattended',), 0),
    ('ipaserver.install.server.install', 'validate_admin_password'):
        (('password',), 0),
    ('ipaserver.install.server.install', 'validate_dm_password'):
        (('password',), 0),
    ('ipaserver.install.server.install', 'read_cache'):
        (('dm_password',), 0),
    ('ipaserver.install.server.install', 'write_cache'): (('options',), 0),
    ('ipaserver.install.server.install', 'get_min_idstart'):
        (('default_idstart',), 1),
    # ipaserver.install.custodiainstance
    ('ipaserver.install.custodiainstance', 'get_custodia_instance'):
        (('config', 'mode'), 0),
    ('ipaserver.install.custodiainstance', 'CustodiaInstance.__init__'):
        (('self', 'host_name', 'realm', 'custodia_peer'), 3),
    ('ipaserver.install.custodiainstance',
     'CustodiaInstance.create_instance'): (('self',), 0),
    ('ipaserver.install.custodiainstance',
     'CustodiaInstance.import_dm_password'): (('self',), 0),
    ('ipaserver.install.custodiainstance',
     'CustodiaInstance.import_ra_key'): (('self',), 0),
    ('ipaserver.install.custodiainstance', 'CustodiaInstance.get_ca_keys'):
        (('self', 'cacerts_file', 'cacerts_pwd'), 0),
    ('ipaserver.install.custodiainstance', 'CustodiaInstance.get_kra_keys'):
        (('self', 'cacerts_file', 'cacerts_pwd'), 0),
    # P3 services (plan 3.5)
    ('ipaserver.install.httpinstance', 'HTTPInstance.create_instance'):
        (('self', 'realm', 'fqdn', 'domain_name', 'dm_password',
          'pkcs12_info', 'subject_base', 'auto_redirect', 'ca_file',
          'ca_is_configured', 'promote', 'master_fqdn'), 8),
    ('ipaserver.install.dsinstance', 'DsInstance.init_info'):
        (('self', 'realm_name', 'fqdn', 'domain_name', 'dm_password',
          'subject_base', 'ca_subject', 'idstart', 'idmax', 'pkcs12_info',
          'ca_file', 'setup_pkinit'), 2),
    ('ipaserver.install.dsinstance', 'DsInstance.create_instance'):
        (('self', 'realm_name', 'fqdn', 'domain_name', 'dm_password',
          'pkcs12_info', 'idstart', 'idmax', 'subject_base', 'ca_subject',
          'hbac_allow', 'ca_file', 'setup_pkinit'), 8),
    ('ipaserver.install.dsinstance', 'DsInstance.change_admin_password'):
        (('self', 'password'), 0),
    ('ipaserver.install.dsinstance', 'write_certmap_conf'):
        (('realm', 'ca_subject'), 0),
    ('ipaserver.install.dsinstance', 'get_all_external_schema_files'):
        (('root',), 0),
    ('ipaserver.install.krbinstance', 'KrbInstance.init_info'):
        (('self', 'realm_name', 'host_name', 'setup_pkinit',
          'subject_base'), 2),
    ('ipaserver.install.krbinstance', 'KrbInstance.create_instance'):
        (('self', 'realm_name', 'host_name', 'domain_name',
          'admin_password', 'master_password', 'setup_pkinit',
          'pkcs12_info', 'subject_base', 'promote'), 4),
    ('ipaserver.install.replication', 'replica_conn_check'):
        (('master_host', 'host_name', 'realm', 'check_ca',
          'dogtag_master_ds_port', 'admin_password', 'principal',
          'ca_cert_file'), 3),
    ('ipaserver.install.replication', 'get_cs_replication_manager'):
        (('realm', 'host', 'dirman_passwd'), 0),
    # P1 facade of plan 3.5
    ('ipaserver.install.dogtaginstance',
     'PKIIniLoader.verify_pki_config_override'): (('cls', 'filename'), 0),
    ('ipaserver.install.dogtaginstance', 'get_security_domain'): ((), 0),
    ('ipaserver.install.dogtaginstance', 'is_installing_replica'):
        (('sys_type',), 0),
    ('ipaserver.install.cainstance', 'CAInstance.__init__'):
        (('self', 'realm', 'host_name', 'custodia'), 3),
    ('ipaserver.install.cainstance', 'is_ca_installed_locally'): ((), 0),
    ('ipaserver.install.cainstance', 'is_step_one_done'): ((), 0),
    ('ipaserver.install.cainstance', 'lookup_ldap_backend'): (('api',), 0),
    ('ipaserver.install.cainstance', 'check_ipa_ca_san'): (('cert',), 0),
    ('ipaserver.install.cainstance', 'get_crl_files'): (('path',), 1),
    ('ipaserver.install.cainstance', 'update_people_entry'): (('cert',), 0),
    ('ipaserver.install.cainstance', 'update_authority_entry'):
        (('cert',), 0),
    ('ipaserver.install.cainstance', 'get_ca_renewal_nickname'):
        (('subject_base', 'ca_subject_dn', 'sdn'), 0),
    ('ipaserver.install.cainstance', 'update_ca_renewal_entry'):
        (('conn', 'nickname', 'cert'), 0),
    ('ipaserver.install.cainstance', 'ensure_entry'): (('dn',), 0),
    ('ipaserver.install.cainstance', 'ensure_ldap_profiles_container'):
        ((), 0),
    ('ipaserver.install.cainstance', 'import_included_profiles'): ((), 0),
    ('ipaserver.install.cainstance', 'ensure_ipa_authority_entry'):
        ((), 0),
    ('ipaserver.install.cainstance', 'ensure_default_caacl'): ((), 0),
    ('ipaserver.install.cainstance', 'update_ipa_conf'): (('ca_host',), 1),
    ('ipaserver.install.cainstance', 'import_ra_key'): (('custodia',), 0),
    ('ipaserver.install.krainstance', 'KRAInstance.__init__'):
        (('self', 'realm'), 0),
    ('ipaserver.masters', 'find_providing_servers'):
        (('svcname', 'conn', 'preferred_hosts', 'api'), 3),
    ('ipaserver.masters', 'find_providing_server'):
        (('svcname', 'conn', 'preferred_hosts', 'api'), 3),
    ('ipalib.facts', 'is_ipa_configured'): ((), 0),
    # new in freeipa-ng (plan 3.5)
    ('ipaserver.install.cainstance', 'ca_tracking_requests'):
        (('token_name',), 1),
    ('ipaserver.install.cainstance', 'configure_certmonger_renewal_helpers'):
        ((), 0),
    ('ipaserver.install.cainstance', 'ng_phase_in_hidden'):
        (('conn', 'api'), 2),
    ('ipaserver.install.cainstance', 'write_ca_key_backup'):
        (('path', 'password'), 0),
    ('ipaserver.install.krainstance', 'kra_tracking_requests'):
        (('token_name',), 1),
    ('ipaserver.install.custodiainstance', 'CustodiaInstance.fetch_ca_key'):
        (('self', 'nickname'), 0),
    # HAT 2.6.6: further callables the roles introspect
    ('ipaserver.install.adtrustinstance', 'ADTRUSTInstance.__init__'):
        (('self', 'fstore', 'fulltrust'), 2),
    ('ipalib.util', 'validate_domain_name'):
        (('domain_name', 'allow_underscore', 'allow_slash', 'entity'), 3),
    ('ipaclient.install.client', 'sync_time'):
        (('ntp_servers', 'ntp_pool', 'fstore', 'statestore'), 0),
    ('ipaclient.install.client', 'configure_automount'):
        (('options', 'statestore'), 0),
    ('ipaclient.install.client', 'configure_nisdomain'):
        (('options', 'domain', 'statestore'), 0),
    ('ipaclient.install.client', 'client_dns'):
        (('server', 'hostname', 'options', 'statestore'), 0),
    ('ipaclient.install.client', 'update_ssh_keys'):
        (('hostname', 'ssh_dir', 'options', 'server'), 0),
    ('ipaclient.install.client', 'save_state'):
        (('service', 'statestore'), 0),
    ('ipapython.certdb', 'NSSDatabase.create_db'):
        (('self', 'user', 'group', 'mode', 'backup'), 4),
    ('ipaserver.install.service', 'enable_services'): (('fqdn',), 0),
    ('ipaserver.install.service', 'hide_services'): (('fqdn',), 0),
    ('ipaserver.install.service', 'print_msg'):
        (('message', 'output_fd'), 1),
}

#: introspected by ansible-freeipa's getargspec, their signatures may only
#: grow by parameters with defaults; listed here with the role module that
#: calls getargspec (HAT 2.6.6)
GETARGSPEC_CALLABLES = (
    ('ipaserver.install.server.replicainstall', 'install_replica_ds'),
    ('ipaserver.install.server.replicainstall', 'install_dns_records'),
    ('ipaserver.install.server.replicainstall', 'install_krb'),
    ('ipaserver.install.server.replicainstall', 'install_http'),
    ('ipaserver.install.server.replicainstall', 'create_ipa_conf'),
    ('ipaserver.install.server.replicainstall', 'common_check'),
    ('ipaserver.install.adtrustinstance', 'ADTRUSTInstance.__init__'),
    ('ipaserver.install.custodiainstance',
     'CustodiaInstance.import_dm_password'),
    ('ipalib.util', 'validate_domain_name'),
    ('ipaclient.install.client', 'sync_time'),
    ('ipaclient.install.client', 'configure_automount'),
    ('ipaclient.install.client', 'configure_nisdomain'),
    ('ipaclient.install.client', 'client_dns'),
    ('ipaclient.install.client', 'update_ssh_keys'),
    ('ipaclient.install.client', 'save_state'),
    ('ipapython.certdb', 'NSSDatabase.create_db'),
)


def _resolve(module, qualname):
    obj = _import(module)
    for part in qualname.split('.'):
        obj = getattr(obj, part)
    return obj


def ansible_getargspec(func):
    """ansible-freeipa's getargspec polyfill (module_utils, Python 3.11+)."""
    spec = inspect.getfullargspec(func)
    if spec.kwonlyargs or spec.annotations:
        raise ValueError(
            "Function has keyword-only parameters or annotations"
            ", use inspect.signature() API which can support them")
    return spec.args, spec.varargs, spec.varkw, spec.defaults


@pytest.mark.parametrize('key', sorted(SIGNATURES),
                         ids=['%s:%s' % key for key in sorted(SIGNATURES)])
def test_signature(key):
    module, qualname = key
    expected, expected_defaults = SIGNATURES[key]
    func = _resolve(module, qualname)
    args, _varargs, _varkw, defaults = ansible_getargspec(func)
    assert tuple(args[:len(expected)]) == expected, args
    # appended parameters must have defaults, the old optional ones too
    required = len(args) - len(defaults or ())
    assert required <= len(expected) - expected_defaults, args


@pytest.mark.parametrize('key', GETARGSPEC_CALLABLES,
                         ids=['%s:%s' % key for key in GETARGSPEC_CALLABLES])
def test_getargspec_callables(key):
    """getargspec() of the role modules must not raise."""
    func = _resolve(*key)
    assert ansible_getargspec(func)


def test_ansible_getargspec_rejects_annotations():
    """The polyfill really rejects what the contract forbids."""
    def annotated(value: int):
        return value

    def keyword_only(*, value):
        return value

    for func in (annotated, keyword_only):
        with pytest.raises(ValueError):
            ansible_getargspec(func)


# -- 4. wire format golden values -----------------------------------------

#: ansible-freeipa plugins/modules/ipacert.py parse_cert_timestamp()
ANSIBLE_CERT_TIME_FORMAT = "%a %b %d %H:%M:%S %Y UTC"

#: ansible-freeipa plugins/modules/ipacert.py REVOCATION_REASONS
ANSIBLE_REVOCATION_REASONS = {
    'unspecified': 0,
    'keyCompromise': 1,
    'cACompromise': 2,
    'affiliationChanged': 3,
    'superseded': 4,
    'cessationOfOperation': 5,
    'certificateHold': 6,
    'removeFromCRL': 8,
    'privilegeWithdrawn': 9,
    'aACompromise': 10,
}


def test_cert_show_date_format():
    """valid_not_before/after of cert_show parse with ansible's format."""
    x509 = _import('ipalib.x509')
    value = datetime.datetime(2026, 10, 23, 7, 5, 9,
                              tzinfo=datetime.timezone.utc)
    text = x509.format_datetime(value)
    assert text == 'Fri Oct 23 07:05:09 2026 UTC'
    parsed = time.strptime(text, ANSIBLE_CERT_TIME_FORMAT)
    assert time.strftime("%Y%m%d%H%M%SZ", parsed) == '20261023070509Z'


def test_cert_find_date_format():
    """cert_find converts the CA's millisecond timestamps the same way."""
    cert = _import('ipaserver.plugins.cert')
    millis = int(datetime.datetime(
        2026, 10, 23, 7, 5, 9,
        tzinfo=datetime.timezone.utc).timestamp() * 1000)
    text = cert.convert_pkidatetime(str(millis))
    time.strptime(text, ANSIBLE_CERT_TIME_FORMAT)
    assert text == 'Fri Oct 23 07:05:09 2026 UTC'


def test_revocation_reasons():
    """revocation_reason is the RFC 5280 integer, 7 is not used."""
    cert = _import('ipaserver.plugins.cert')
    param = [p for p in cert.cert.takes_params
             if p.name == 'revocation_reason'][0]
    assert param.minvalue == 0
    assert param.maxvalue == 10
    doc = str(cert.__doc__)
    for name, code in ANSIBLE_REVOCATION_REASONS.items():
        assert '* %d - %s' % (code, name) in doc
    assert '7 is not used' in doc


def test_vault_archive_summary():
    """ipavault decides "changed" by 'Archived data into' in the
    summary of vault_archive (the client forwards the server summary)."""
    vault = _import('ipaserver.plugins.vault')
    summary = str(vault.vault_archive_internal.msg_summary)
    assert summary == 'Archived data into vault "%(value)s"'
    assert 'Archived data into' in summary % dict(value='v1')
    retrieved = str(vault.vault_retrieve_internal.msg_summary)
    assert retrieved == 'Retrieved data from vault "%(value)s"'
