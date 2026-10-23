#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Platform layer of the native CA (doc/ng/integration-plan.md 3.10)

* the path constants of the native CA exist on every platform variant,
  with the Red Hat values and the Debian/SUSE httpd and libexec
  overrides;
* the Dogtag constants are either removed or kept and marked
  migration-only;
* ``ipa-ca``/``ipa_ca`` resolve to ``ipa-ca.service`` with the getStatus
  readiness probe, ``pki_tomcatd`` is a plain unit for the conversion;
* the ``ipaca`` account constants.
"""

import importlib
import os
import re
import types

import pytest

from ipaplatform.base import services as base_services
from ipaplatform.base.paths import BasePathNamespace


HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM_DIR = os.path.join(
    os.path.dirname(os.path.dirname(HERE)), 'ipaplatform')

#: every platform variant package (ipaplatform/<name>/paths.py)
VARIANTS = (
    'base', 'debian', 'fedora', 'fedora_container', 'nixos', 'opencloudos',
    'redhat', 'rhel', 'rhel_container', 'suse', 'tencentos',
    'test_fedora_legacy',
)

#: variants of the Red Hat family (no override of the native CA paths)
REDHAT_FAMILY = tuple(v for v in VARIANTS if v not in ('debian', 'suse'))

#: doc/ng/integration-plan.md 3.10 (Red Hat values)
NG_PATHS = {
    'IPA_CA_CONF_DIR': '/etc/ipa/ca',
    'IPA_CA_CONF': '/etc/ipa/ca/ipa-ca.conf',
    'IPA_CA_STATE_DIR': '/var/lib/ipa/ca',
    'IPA_CA_TOKEN_DIR': '/var/lib/ipa/ca/alias',
    'IPA_CA_PASSWORD_CONF': '/var/lib/ipa/ca/password.conf',
    'IPA_CA_TOKEN_GENERATION': '/var/lib/ipa/ca/token.generation',
    'IPA_CA_KEYTAB': '/var/lib/ipa/ca/ipa-ca.keytab',
    'IPA_CA_CUSTODIA_KEYS': '/var/lib/ipa/ca/ipa-ca.keys',
    'IPA_CA_LOG_DIR': '/var/log/ipa-ca',
    'IPA_CA_AUDIT_LOG': '/var/log/ipa-ca/audit.log',
    'IPA_CA_RUN_DIR': '/run/ipa-ca',
    'IPA_CA_NG_DATA_DIR': '/usr/share/ipa/ng',
    'IPA_CA_WSGI': '/usr/share/ipa/ng/ipa-ca.wsgi',
    'HTTPD_IPA_CA_CONF': '/etc/httpd/conf.d/ipa-ca.conf',
    'IPA_CA_TOOL': '/usr/sbin/ipa-ca',
    'IPA_CA_RENEW_AGENT_SUBMIT':
        '/usr/libexec/certmonger/ipa-ca-renew-agent-submit',
    'IPA_NG_MIGRATION_DIR': '/var/lib/ipa/ng-migration',
    'SYSTEMD_IPA_CA_SERVICE':
        '/etc/systemd/system/multi-user.target.wants/ipa-ca.service',
}

#: Debian and SUSE keep the native CA files in their httpd and libexec dirs
NG_OVERRIDES = {
    'debian': {
        'HTTPD_IPA_CA_CONF': '/etc/apache2/conf-enabled/ipa-ca.conf',
        'IPA_CA_RENEW_AGENT_SUBMIT':
            '/usr/lib/certmonger/ipa-ca-renew-agent-submit',
    },
    'suse': {
        'HTTPD_IPA_CA_CONF': '/etc/apache2/conf.d/ipa-ca.conf',
        'IPA_CA_RENEW_AGENT_SUBMIT':
            '/usr/lib/certmonger/ipa-ca-renew-agent-submit',
    },
}

#: Dogtag constants that are gone (3.10 "Remove")
REMOVED = (
    'PKISPAWN', 'PKIDESTROY', 'PKI', 'BIN_TOMCAT', 'TOMCAT_TOPLEVEL_DIR',
    'TOMCAT_CA_DIR', 'TOMCAT_CA_ARCHIVE_DIR', 'TOMCAT_SIGNEDAUDIT_DIR',
    'TOMCAT_KRA_DIR', 'TOMCAT_KRA_ARCHIVE_DIR', 'TOMCAT_KRA_SIGNEDAUDIT_DIR',
    'IPA_PKI_RETRIEVE_KEY', 'IPA_PKI_WAIT_RUNNING', 'OLD_KRA_AGENT_PEM',
    'CASIGNEDLOGCERT_CFG', 'VAR_LIB_PKI_CA_ALIAS_DIR',
    'SYSCONFIG_PKI_TOMCAT_PKI_TOMCAT_DIR', 'CERTMONGER_CAS_CA_RENEWAL',
    'CERTMONGER_DOGTAG_SUBMIT', 'ROOT_PKI',
)

#: unused constants removed with cleanup A (doc/ng/cleanup-a-deferred.md
#: IR-16); CERTMONGER_CAS_DIR (Dogtag conversion), DNSSEC_KEYFROMLABEL_9_17
#: (ipa-dnskeysyncd) and LIBEXEC_CERTMONGER_DIR (check_paths) are in use
REMOVED_UNUSED = (
    'ALL_SLAPD_INSTANCE_SOCKETS', 'BIND_LDAP_SO_64', 'BIN_TIMEOUT',
    'CHRONYD', 'CONNCHECK_CCACHE', 'DIRSRV_BOOT_LDIF', 'DSCONF', 'DSCREATE',
    'ETC_FEDORA_RELEASE', 'ETC_HTTPD_DIR', 'ETC_REDHAT_RELEASE',
    'ETC_SYSCONFIG_DIR', 'GETCERT', 'GPG_CONF', 'GROUPADD',
    'HTTPD_CONF_D_DIR', 'IPA_DNSKEYSYNCD', 'LIBSOFTHSM2_SO_64', 'NOLOGIN',
    'PAM_KRB5_SO_64', 'PASSWD', 'REPLICA_INFO_TEMPLATE',
    'SCHEMA_COMPAT_POST_ULDIF', 'SLAPD_INSTANCE_AUDIT_LOG_TEMPLATE',
    'SSLGET', 'SYSCONFIG_DIRSRV_SYSTEMD', 'USERADD', 'USR_DIR',
    'VAR_KRB5KDC_K5_REALM', 'VAR_LIB', 'VAR_LIB_DIRSRV', 'VAR_LIB_KDCPROXY',
)

#: kept for the conversion of Dogtag servers (3.10 "Kept, migration-only")
MIGRATION_ONLY = (
    'PKI_TOMCAT', 'PKI_TOMCAT_ALIAS_DIR', 'PKI_TOMCAT_ALIAS_PWDFILE_TXT',
    'PKI_TOMCAT_PASSWORD_CONF', 'PKI_TOMCAT_SERVER_XML',
    'PKI_ACME_CONFIGSOURCES_CONF', 'PKI_ACME_DATABASE_CONF',
    'PKI_ACME_ENGINE_CONF', 'PKI_ACME_ISSUER_CONF', 'PKI_ACME_REALM_CONF',
    'CA_CS_CFG_PATH', 'KRA_CS_CFG_PATH', 'VAR_LIB_PKI_DIR',
    'VAR_LIB_PKI_TOMCAT_DIR', 'SYSCONFIG_PKI', 'SYSCONFIG_PKI_TOMCAT',
    'SYSTEMD_PKI_TOMCAT_SERVICE', 'SYSTEMD_PKI_TOMCAT_IPA_CONF',
    'HTTPD_IPA_PKI_PROXY_CONF', 'VAR_LOG_PKI_DIR', 'DOGTAG_ADMIN_P12',
    'ADMIN_CERT_PATH', 'CA_BACKUP_KEYS_P12', 'KRA_BACKUP_KEYS_P12',
    'DOGTAG_IPA_CA_RENEW_AGENT_SUBMIT', 'PKI_CONFIGURATION',
)

#: kept unchanged, used by the native CA and its tools
KEPT = (
    'PKI_CA_PUBLISH_DIR', 'RA_AGENT_PEM', 'RA_AGENT_KEY', 'IPA_CA_CSR',
    'ROOT_IPA_CSR', 'CACERT_P12', 'KRACERT_P12',
    'CERTMONGER_COMMAND_TEMPLATE', 'IPA_SERVER_GUARD',
    'DOGTAG_IPA_RENEW_AGENT_SUBMIT', 'CERTUTIL', 'PK12UTIL', 'IPA_CA_CRT',
    'USR_SHARE_IPA_DIR', 'CERTMONGER_CAS_DIR', 'DNSSEC_KEYFROMLABEL_9_17',
    'LIBEXEC_CERTMONGER_DIR', 'SLAPD_INSTANCE_ACCESS_LOG_TEMPLATE',
)

#: service module of every platform that has one
SERVICE_VARIANTS = tuple(v for v in VARIANTS if v != 'base')


def variant_paths(name):
    return importlib.import_module('ipaplatform.%s.paths' % name).paths


def variant_services(name):
    return importlib.import_module('ipaplatform.%s.services' % name)


# -- paths -------------------------------------------------------------------

@pytest.mark.parametrize('variant', VARIANTS)
def test_ng_paths_exist_on_every_variant(variant):
    paths = variant_paths(variant)
    expected = dict(NG_PATHS)
    expected.update(NG_OVERRIDES.get(variant, {}))
    for name, value in expected.items():
        assert getattr(paths, name) == value, (variant, name)


@pytest.mark.parametrize('variant', REDHAT_FAMILY)
def test_ng_paths_red_hat_values(variant):
    paths = variant_paths(variant)
    for name, value in NG_PATHS.items():
        assert getattr(paths, name) == value, (variant, name)


def test_ng_paths_are_consistent():
    paths = BasePathNamespace()
    assert paths.IPA_CA_CONF.startswith(paths.IPA_CA_CONF_DIR + '/')
    for name in ('IPA_CA_TOKEN_DIR', 'IPA_CA_PASSWORD_CONF',
                 'IPA_CA_TOKEN_GENERATION', 'IPA_CA_KEYTAB',
                 'IPA_CA_CUSTODIA_KEYS'):
        assert getattr(paths, name).startswith(paths.IPA_CA_STATE_DIR + '/')
    assert paths.IPA_CA_AUDIT_LOG.startswith(paths.IPA_CA_LOG_DIR + '/')
    assert paths.IPA_CA_WSGI.startswith(paths.IPA_CA_NG_DATA_DIR + '/')
    assert paths.IPA_CA_NG_DATA_DIR == os.path.join(
        paths.USR_SHARE_IPA_DIR, 'ng')
    assert os.path.dirname(paths.IPA_CA_RENEW_AGENT_SUBMIT) == \
        paths.LIBEXEC_CERTMONGER_DIR
    assert os.path.dirname(paths.DOGTAG_IPA_CA_RENEW_AGENT_SUBMIT) == \
        paths.LIBEXEC_CERTMONGER_DIR


def test_ng_paths_match_the_ca_defaults():
    """The platform paths equal the defaults of ipa-ca.conf [paths]"""
    config = pytest.importorskip('ipaserver.ca.config')
    schema = config.SCHEMA['paths']
    paths = BasePathNamespace()
    assert schema['state_dir'].default == paths.IPA_CA_STATE_DIR
    assert schema['log_dir'].default == paths.IPA_CA_LOG_DIR
    assert schema['run_dir'].default == paths.IPA_CA_RUN_DIR
    assert schema['publish_dir'].default == paths.PKI_CA_PUBLISH_DIR
    assert config.DEFAULT_CONFIG_PATH == paths.IPA_CA_CONF


@pytest.mark.parametrize('variant', VARIANTS)
def test_dogtag_paths_removed(variant):
    paths = variant_paths(variant)
    for name in REMOVED + REMOVED_UNUSED:
        assert not hasattr(paths, name), (variant, name)


@pytest.mark.parametrize('variant', VARIANTS)
def test_migration_only_and_kept_paths(variant):
    paths = variant_paths(variant)
    for name in MIGRATION_ONLY + KEPT:
        value = getattr(paths, name)
        assert isinstance(value, str) and value.startswith('/'), name


def _marked_constants(filename):
    """Names defined in a block that starts with ``# migration-only:``

    The block runs from the marker comment to the next empty line or
    function/class definition.
    """
    marked = set()
    in_block = False
    with open(filename) as f:
        for line in f:
            stripped = line.strip()
            if stripped.startswith('# migration-only:'):
                in_block = True
            elif not stripped or stripped.startswith(('def ', 'class ')):
                in_block = False
            elif in_block:
                match = re.match(r'([A-Z][A-Z0-9_]*) = ', stripped)
                if match:
                    marked.add(match.group(1))
    return marked


def test_migration_only_paths_are_marked():
    """5.1 deletes the Dogtag constants by grepping for the marker"""
    marked = _marked_constants(
        os.path.join(PLATFORM_DIR, 'base', 'paths.py'))
    assert set(MIGRATION_ONLY) <= marked, set(MIGRATION_ONLY) - marked
    assert not marked & set(NG_PATHS)
    assert not marked & set(KEPT)


@pytest.mark.parametrize('variant', ('debian', 'suse', 'fedora_container',
                                     'rhel_container'))
def test_migration_only_overrides_are_marked(variant):
    filename = os.path.join(PLATFORM_DIR, variant, 'paths.py')
    marked = _marked_constants(filename)
    with open(filename) as f:
        defined = set(re.findall(r'^    ([A-Z][A-Z0-9_]*) = ', f.read(),
                                 re.MULTILINE))
    overridden = defined & set(MIGRATION_ONLY)
    assert overridden
    assert overridden <= marked, overridden - marked


@pytest.mark.parametrize('variant', ('fedora_container', 'rhel_container'))
def test_container_backup_logs_on_the_volume(variant):
    paths = variant_paths(variant)
    assert paths.IPABACKUP_LOG == '/data/var/log/ipabackup.log'
    assert paths.IPARESTORE_LOG == '/data/var/log/iparestore.log'
    assert paths.PKI_CONFIGURATION == '/data/etc/pki'


@pytest.mark.parametrize('variant', ('redhat', 'rhel', 'fedora'))
def test_host_backup_logs(variant):
    paths = variant_paths(variant)
    assert paths.IPABACKUP_LOG == '/var/log/ipabackup.log'
    assert paths.IPARESTORE_LOG == '/var/log/iparestore.log'


def test_redhat_64bit_library_paths():
    paths = variant_paths('redhat')
    if paths.LIBARCH == '64':
        assert paths.LIBSOFTHSM2_SO == '/usr/lib64/pkcs11/libsofthsm2.so'
        assert paths.PAM_KRB5_SO == '/usr/lib64/security/pam_krb5.so'
        assert paths.BIND_LDAP_SO == '/usr/lib64/bind/ldap.so'


# -- constants ---------------------------------------------------------------

@pytest.mark.parametrize('variant', VARIANTS)
def test_ipaca_account(variant):
    constants = importlib.import_module(
        'ipaplatform.%s.constants' % variant).constants
    assert constants.IPA_CA_USER == 'ipaca'
    assert constants.IPA_CA_GROUP == 'ipaca'
    # migration-only, owner of the Dogtag files the conversion reads
    assert constants.PKI_USER == 'pkiuser'
    assert not hasattr(constants, 'MOD_WSGI_PYTHON2')


def test_ipaca_account_matches_the_ca():
    ca_constants = pytest.importorskip('ipaserver.ca.constants')
    from ipaplatform.base.constants import BaseConstantsNamespace
    assert BaseConstantsNamespace.IPA_CA_USER == \
        ca_constants.IPA_CA_UNIX_USER
    assert BaseConstantsNamespace.IPA_CA_GROUP == \
        ca_constants.IPA_CA_UNIX_GROUP


# -- services ----------------------------------------------------------------

class FakeEnv:
    host = 'ca1.ipa.test'
    startup_timeout = 30


FAKE_API = types.SimpleNamespace(env=FakeEnv())


def test_wellknown_services_and_ports():
    assert 'ipa_ca' in base_services.wellknownservices
    # migration-only: stop, disable and mask Dogtag during the conversion
    assert 'pki_tomcatd' in base_services.wellknownservices
    for ports in base_services.wellknownports.values():
        assert 8080 not in ports
        assert 8443 not in ports
    assert not any('pki' in name for name in base_services.wellknownports)


@pytest.mark.parametrize('variant', SERVICE_VARIANTS)
@pytest.mark.parametrize('name', ('ipa-ca', 'ipa_ca'))
def test_ipa_ca_service(variant, name):
    module = variant_services(variant)
    service = module.service(name, FAKE_API)
    assert service.systemd_name == 'ipa-ca.service'
    assert service.service_instance('') == 'ipa-ca.service'
    assert isinstance(service, base_services.IPACAService)
    known = module.knownservices['ipa_ca']
    assert known.systemd_name == 'ipa-ca.service'
    assert isinstance(known, base_services.IPACAService)


@pytest.mark.parametrize('variant', SERVICE_VARIANTS)
@pytest.mark.parametrize('name', ('pki-tomcatd', 'pki_tomcatd'))
def test_pki_tomcatd_is_a_plain_unit(variant, name):
    module = variant_services(variant)
    service = module.service(name, FAKE_API)
    assert not isinstance(service, base_services.IPACAService)
    unit = ('pki-tomcatd.service' if variant == 'debian'
            else 'pki-tomcatd@pki-tomcat.service')
    assert service.systemd_name == unit
    assert not isinstance(module.knownservices['pki_tomcatd'],
                          base_services.IPACAService)


@pytest.mark.parametrize('variant', SERVICE_VARIANTS)
def test_no_dogtag_ca_service_class(variant):
    module = variant_services(variant)
    for name in ('RedHatCAService', 'SuseCAService'):
        assert not hasattr(module, name)


def test_masters_roles_use_the_platform_unit():
    masters = pytest.importorskip('ipaserver.masters')
    from ipaplatform import services
    for role in ('CA', 'KRA'):
        name = masters.SERVICE_LIST[role].systemd_name
        assert services.service(name, FAKE_API).systemd_name == \
            'ipa-ca.service'


def test_known_services_call_returns_the_services():
    known = base_services.KnownServices({'a': 1, 'b': 2})
    assert sorted(known()) == [1, 2]


class ReadinessFixture:
    """Fake systemd state, getStatus answers and clock"""

    def __init__(self, monkeypatch, active=True, statuses=('running',)):
        self.active = active
        self.statuses = list(statuses)
        self.status_calls = []
        self.unit_calls = []
        self.now = 1000.0
        self.sleeps = []

        def systemd_is_running(service, instance_name='', wait=True):
            self.unit_calls.append((service.systemd_name, instance_name,
                                    wait))
            return self.active

        def ca_status(ca_host=None):
            self.status_calls.append(ca_host)
            status = (self.statuses.pop(0) if len(self.statuses) > 1
                      else self.statuses[0])
            if isinstance(status, Exception):
                raise status
            return status

        def sleep(seconds):
            self.sleeps.append(seconds)
            self.now += seconds

        monkeypatch.setattr(base_services.SystemdService, 'is_running',
                            systemd_is_running)
        import ipapython.dogtag
        monkeypatch.setattr(ipapython.dogtag, 'ca_status', ca_status)
        monkeypatch.setattr(base_services.time, 'monotonic',
                            lambda: self.now)
        monkeypatch.setattr(base_services.time, 'sleep', sleep)


CA_SERVICE_VARIANTS = ('redhat', 'suse')


@pytest.mark.parametrize('variant', CA_SERVICE_VARIANTS)
class TestIPACAReadiness:
    def service(self, variant):
        return variant_services(variant).service('ipa-ca', FAKE_API)

    def test_unit_inactive(self, variant, monkeypatch):
        fx = ReadinessFixture(monkeypatch, active=False)
        assert not self.service(variant).is_running()
        assert fx.status_calls == []
        assert fx.unit_calls == [('ipa-ca.service', '', True)]

    def test_running(self, variant, monkeypatch):
        fx = ReadinessFixture(monkeypatch)
        assert self.service(variant).is_running()
        # getStatus of this host, not of api.env.ca_host
        assert fx.status_calls == ['ca1.ipa.test']
        assert fx.sleeps == []

    @pytest.mark.parametrize('starting', ('starting', 503))
    def test_starting_then_running(self, variant, monkeypatch, starting):
        fx = ReadinessFixture(
            monkeypatch, statuses=(starting, starting, starting, 'running'))
        assert self.service(variant).is_running()
        assert len(fx.status_calls) == 4
        assert fx.sleeps == [1, 1]

    def test_starting_without_wait(self, variant, monkeypatch):
        fx = ReadinessFixture(monkeypatch, statuses=('starting',))
        assert not self.service(variant).is_running(wait=False)
        assert fx.status_calls == ['ca1.ipa.test']
        assert fx.sleeps == []
        assert fx.unit_calls == [('ipa-ca.service', '', False)]

    def test_status_unreadable(self, variant, monkeypatch):
        fx = ReadinessFixture(
            monkeypatch, statuses=(ConnectionRefusedError(111, 'refused'),))
        assert not self.service(variant).is_running()
        assert fx.sleeps == []

    def test_starting_until_timeout(self, variant, monkeypatch):
        fx = ReadinessFixture(monkeypatch, statuses=('starting',))
        assert not self.service(variant).is_running()
        assert sum(fx.sleeps) == FakeEnv.startup_timeout

    def test_wait_until_running_raises_on_timeout(self, variant,
                                                  monkeypatch):
        fx = ReadinessFixture(monkeypatch, statuses=(
            RuntimeError('httpd down'), 'starting'))
        with pytest.raises(RuntimeError, match='CA did not start in 30'):
            self.service(variant).wait_until_running()
        assert sum(fx.sleeps) == FakeEnv.startup_timeout

    def test_wait_until_running_recovers(self, variant, monkeypatch):
        fx = ReadinessFixture(monkeypatch, statuses=(
            RuntimeError('httpd restarting'), 503, 'running'))
        self.service(variant).wait_until_running()
        assert fx.sleeps == [1, 1]

    def test_instance_name_is_passed_to_systemd(self, variant, monkeypatch):
        fx = ReadinessFixture(monkeypatch)
        assert self.service(variant).is_running('x', wait=False)
        assert fx.unit_calls == [('ipa-ca.service', 'x', False)]


# -- tasks -------------------------------------------------------------------

def test_p11_kit_rationale_names_the_native_ca():
    from ipaplatform.base.tasks import BaseTaskNamespace
    doc = BaseTaskNamespace.configure_pkcs11_modules.__doc__
    assert 'Dogtag' not in doc
    assert 'native CA' in doc


def test_configure_httpd_wsgi_conf_uses_python3_module(monkeypatch, tmp_path):
    tasks_mod = importlib.import_module('ipaplatform.redhat.tasks')
    conf = tmp_path / 'conf.modules.d' / '02-ipa-wsgi.conf'
    template = tmp_path / 'ipa-httpd-wsgi.conf.template'
    template.write_text('LoadModule wsgi_module $WSGI_MODULE\n')
    monkeypatch.setattr(tasks_mod.paths, 'HTTPD_IPA_WSGI_MODULES_CONF',
                        str(conf), raising=False)
    monkeypatch.setattr(tasks_mod.paths, 'USR_SHARE_IPA_DIR',
                        str(tmp_path), raising=False)
    monkeypatch.setattr(tasks_mod.constants, 'MOD_WSGI_PYTHON3',
                        'modules/mod_wsgi_python3.so', raising=False)
    task = tasks_mod.RedHatTaskNamespace()
    monkeypatch.setattr(task, 'restore_context', lambda *a, **kw: None)
    task.configure_httpd_wsgi_conf()
    assert conf.read_text() == \
        'LoadModule wsgi_module modules/mod_wsgi_python3.so\n'
