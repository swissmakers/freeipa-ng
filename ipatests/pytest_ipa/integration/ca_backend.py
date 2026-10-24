#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""CA backends of the hosts in an integration test topology.

freeipa-ng servers run the native CA (``ipa-ca.service``, token in
``/var/lib/ipa/ca/alias``, configuration ``/etc/ipa/ca/ipa-ca.conf``).
FreeIPA 4.13.4 servers, which appear in the migration tests as the
``legacy_master`` role, run Dogtag (``pki-tomcatd@pki-tomcat``, token in
``/etc/pki/pki-tomcat/alias``, configuration ``CS.cfg``).

Tests that used to read Dogtag files assert the semantics through a backend
instead ("the CA signing key is 3072-bit with trust CTu,Cu,Cu"), so the same
test runs against both implementations::

    backend = ca_backend.get_ca_backend(host)
    certs, keys = backend.certs_keys()
    assert certs == backend.system_certs(kra=True)

Configuration keys are backend specific: the native backend takes
``"<section>.<key>"`` of ``ipa-ca.conf`` (``"crl.update_interval"``), the
Dogtag backend a ``CS.cfg`` key (``"ca.crl.MasterCRL.autoUpdateInterval"``).
"""

import abc
import collections
import contextlib
import json
import logging
import os
import re

from ipaplatform.paths import paths

logger = logging.getLogger(__name__)

NATIVE = 'native'
DOGTAG = 'dogtag'

#: multihost roles and host types of FreeIPA 4.x Dogtag servers
LEGACY_ROLES = ('legacy_master', 'legacy_replica')
LEGACY_HOST_TYPES = ('legacy', 'dogtag')

CA_SIGNING_NICKNAME = 'caSigningCert cert-pki-ca'
OCSP_SIGNING_NICKNAME = 'ocspSigningCert cert-pki-ca'
SUBSYSTEM_NICKNAME = 'subsystemCert cert-pki-ca'
CA_AUDIT_NICKNAME = 'auditSigningCert cert-pki-ca'
SERVER_CERT_NICKNAME = 'Server-Cert cert-pki-ca'
KRA_TRANSPORT_NICKNAME = 'transportCert cert-pki-kra'
KRA_STORAGE_NICKNAME = 'storageCert cert-pki-kra'
KRA_AUDIT_NICKNAME = 'auditSigningCert cert-pki-kra'

CA_TRUST = 'CTu,Cu,Cu'
AUDIT_TRUST = 'u,u,Pu'
SYSTEM_TRUST = 'u,u,u'

#: certmonger CA of the system certificates (D-INT-3: kept on ng)
RENEWAL_CA = 'dogtag-ipa-ca-renew-agent'

#: profile of each certmonger-tracked system certificate
CA_TRACKING_PROFILES = collections.OrderedDict((
    (CA_AUDIT_NICKNAME, 'caSignedLogCert'),
    (OCSP_SIGNING_NICKNAME, 'caOCSPCert'),
    (SUBSYSTEM_NICKNAME, 'caSubsystemCert'),
    (CA_SIGNING_NICKNAME, 'caCACert'),
))
KRA_TRACKING_PROFILES = collections.OrderedDict((
    (KRA_AUDIT_NICKNAME, 'caAuditSigningCert'),
    (KRA_TRANSPORT_NICKNAME, 'caTransportCert'),
    (KRA_STORAGE_NICKNAME, 'caStorageCert'),
))

#: the shared keys a replica fetches through Custodia
SHARED_CA_NICKNAMES = (CA_SIGNING_NICKNAME, OCSP_SIGNING_NICKNAME,
                       SUBSYSTEM_NICKNAME, CA_AUDIT_NICKNAME)
SHARED_KRA_NICKNAMES = (KRA_TRANSPORT_NICKNAME, KRA_STORAGE_NICKNAME,
                        KRA_AUDIT_NICKNAME)

_SECTION_RE = re.compile(r'^\s*\[\s*([^\]]+?)\s*\]\s*$')
_INI_OPTION_RE = re.compile(r'^\s*([A-Za-z0-9_.-]+)\s*[=:]\s*(.*?)\s*$')
_CSCFG_RE = re.compile(r'^([^#=\s][^=]*?)=(.*)$')


# ---------------------------------------------------------------------------
# Pure helpers (unit tested in ipatests/test_ipatests_plugins)
# ---------------------------------------------------------------------------

def split_native_key(key):
    """``"crl.update_interval"`` -> ``("crl", "update_interval")``"""
    section, sep, option = key.partition('.')
    if not sep or not section or not option or '.' in option:
        raise ValueError(
            "native CA configuration keys are '<section>.<key>': %r" % key)
    return section, option


def ini_get(text, section, key, default=None):
    """Value of *key* in *section* of an INI text (last one wins)."""
    current = None
    value = default
    for line in text.splitlines():
        match = _SECTION_RE.match(line)
        if match:
            current = match.group(1)
            continue
        if current == section and _option_name(line) == key:
            value = _INI_OPTION_RE.match(line).group(2)
    return value


def _option_name(line):
    """Option name of an INI line (``None`` for comments and blanks)."""
    stripped = line.strip()
    if not stripped or stripped[0] in '#;':
        return None
    match = _INI_OPTION_RE.match(line)
    return match.group(1) if match else None


def ini_set(text, section, key, value):
    """Return *text* with ``key = value`` in *section*.

    An existing option line is replaced in place, a missing option is
    added at the end of its section and a missing section is appended.
    ``value=None`` removes the option. Comments and order are kept.
    """
    new_line = None if value is None else '%s = %s' % (key, value)
    out = []
    current = None
    seen = False
    done = new_line is None

    def close_section():
        # insert before the blank lines that end the section
        tail = []
        while out and not out[-1].strip():
            tail.insert(0, out.pop())
        out.append(new_line)
        out.extend(tail)

    for line in text.splitlines():
        match = _SECTION_RE.match(line)
        if match:
            if current == section and not done:
                close_section()
                done = True
            current = match.group(1)
            seen = seen or current == section
            out.append(line)
            continue
        if current == section and _option_name(line) == key:
            if not done:
                out.append(new_line)
                done = True
            continue
        out.append(line)
    if not done:
        if seen and current == section:
            close_section()
        else:
            if out and out[-1].strip():
                out.append('')
            out.extend(['[%s]' % section, new_line])
    return '\n'.join(out) + '\n'


def cscfg_get(text, key, default=None):
    """Value of *key* in a Dogtag ``CS.cfg`` text."""
    for line in text.splitlines():
        match = _CSCFG_RE.match(line)
        if match and match.group(1) == key:
            return match.group(2)
    return default


def cscfg_set(text, key, value):
    """Return ``CS.cfg`` *text* with ``key=value``; ``None`` removes it."""
    out = []
    found = False
    for line in text.splitlines():
        match = _CSCFG_RE.match(line)
        if match and match.group(1) == key:
            if value is not None and not found:
                out.append('%s=%s' % (key, value))
            found = True
            continue
        out.append(line)
    if not found and value is not None:
        out.append('%s=%s' % (key, value))
    return '\n'.join(out) + '\n'


def parse_password_conf(text):
    """``password.conf`` (``name=PIN`` lines) -> dict."""
    result = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        name, sep, pin = line.partition('=')
        if sep:
            result[name.strip()] = pin.rstrip('\r\n')
    return result


def password_entry(token_name=None):
    """``password.conf`` entry name of the internal token or an HSM."""
    if token_name in (None, '', 'internal',
                      'NSS Certificate DB', 'NSS FIPS 140-2 Certificate DB'):
        return 'internal'
    return 'hardware-%s' % token_name


def expected_system_certs(native, kra=False):
    """Nickname -> NSS trust flags of the system certificates of a token.

    ng servers have no ``Server-Cert cert-pki-ca`` (D-CA-10, D-INT-5).
    """
    certs = collections.OrderedDict((
        (CA_SIGNING_NICKNAME, CA_TRUST),
        (OCSP_SIGNING_NICKNAME, SYSTEM_TRUST),
        (SUBSYSTEM_NICKNAME, SYSTEM_TRUST),
        (CA_AUDIT_NICKNAME, AUDIT_TRUST),
    ))
    if kra:
        certs[KRA_TRANSPORT_NICKNAME] = SYSTEM_TRUST
        certs[KRA_STORAGE_NICKNAME] = SYSTEM_TRUST
        certs[KRA_AUDIT_NICKNAME] = AUDIT_TRUST
    if not native:
        certs[SERVER_CERT_NICKNAME] = SYSTEM_TRUST
    return certs


def parse_systemctl_show(text):
    """``systemctl show -p A -p B`` output -> dict."""
    result = {}
    for line in text.splitlines():
        name, sep, value = line.partition('=')
        if sep:
            result[name.strip()] = value.strip()
    return result


# ---------------------------------------------------------------------------
# Backends
# ---------------------------------------------------------------------------

class CABackend(abc.ABC):
    """Operations on the CA of one host."""

    name = None
    #: systemd unit of the CA
    service_name = None
    #: service name ``ipactl`` prints ("<name> Service: RUNNING")
    ipactl_name = None
    #: Unix account the CA runs as (token owner, member of ``ods`` for
    #: SoftHSM tokens)
    unix_user = None
    unix_group = None
    token_dir = None
    password_file = None
    config_file = None
    kra_config_file = None
    log_dir = None
    publish_dir = paths.PKI_CA_PUBLISH_DIR
    renewal_ca = RENEWAL_CA
    #: helper of the certmonger CA ``dogtag-ipa-ca-renew-agent``
    renewal_helper = None
    #: systemd unit whose stop makes certificate issuance impossible
    issuance_service = None
    #: files the integration log collector copies
    log_files = ()

    def __init__(self, host):
        self.host = host

    def __repr__(self):
        return '<%s %s>' % (type(self).__name__, self.host.hostname)

    @property
    def native(self):
        return self.name == NATIVE

    # -- installation state --------------------------------------------

    def is_installed(self):
        return self.host.transport.file_exists(self.config_file)

    @abc.abstractmethod
    def kra_installed(self):
        """Whether a KRA is configured on the host."""

    # -- certificates ---------------------------------------------------

    def system_certs(self, kra=False):
        """Nickname -> trust flags expected in the token."""
        return expected_system_certs(self.native, kra=kra)

    def tracking_profiles(self, kra=False):
        """Nickname -> profile of the certmonger requests on the token."""
        profiles = collections.OrderedDict(CA_TRACKING_PROFILES)
        if kra:
            profiles.update(KRA_TRACKING_PROFILES)
        return profiles

    def tracked_request_count(self, kra=False):
        """certmonger requests of a CA server: the system certificates of
        the token plus RA agent, HTTP, LDAP and KDC."""
        return len(self.tracking_profiles(kra=kra)) + 4

    def token_pin(self, token_name=None):
        content = self.host.get_file_contents(self.password_file,
                                              encoding='utf-8')
        entries = parse_password_conf(content)
        entry = password_entry(token_name)
        try:
            return entries[entry]
        except KeyError:
            raise KeyError("%s has no %r entry"
                           % (self.password_file, entry)) from None

    @contextlib.contextmanager
    def token_pwfile(self, token_name=None):
        """Temporary raw PIN file on the host (``certutil -f``)."""
        from . import tasks
        name = tasks.upload_temp_contents(self.host,
                                          self.token_pin(token_name))
        try:
            yield name
        finally:
            self.host.run_command(['rm', '-f', name], raiseonerr=False)

    def certutil(self, args, token_name=None, raiseonerr=True, stdin=None):
        """Run ``certutil -d <token dir> -f <pin file> ARGS``."""
        from . import tasks
        with self.token_pwfile(token_name) as pwfile:
            return tasks.run_certutil(self.host, ['-f', pwfile] + list(args),
                                      self.token_dir, raiseonerr=raiseonerr,
                                      stdin=stdin)

    def certs_keys(self, token_name=None):
        """``(nickname -> trust flags, nickname -> key id)`` of the token."""
        from . import tasks
        with self.token_pwfile(token_name) as pwfile:
            return tasks.certutil_certs_keys(self.host, self.token_dir,
                                             pwfile, token_name=token_name)

    def fetch_cert(self, nickname, token_name=None):
        """Certificate *nickname* as ``cryptography`` certificate."""
        from . import tasks
        with self.token_pwfile(token_name) as pwfile:
            return tasks.certutil_fetch_cert(self.host, self.token_dir,
                                             pwfile, nickname,
                                             token_name=token_name)

    @abc.abstractmethod
    def delete_cert(self, nickname):
        """Delete a certificate (not its key) from the token."""

    # -- configuration --------------------------------------------------

    @abc.abstractmethod
    def ca_config_get(self, key, default=None):
        """Value of a CA option (see the module documentation)."""

    @abc.abstractmethod
    def ca_config_set(self, key, value):
        """Set (or with ``None`` remove) a CA option; restart to apply."""

    @abc.abstractmethod
    def kra_config_get(self, key, default=None):
        """Value of a KRA option."""

    def crl_generation_enabled(self):
        """Whether this host generates the CRL (``ipa-crlgen-manage``
        status, the same contract on 4.x and ng)."""
        result = self.host.run_command(['ipa-crlgen-manage', 'status'])
        return 'CRL generation: enabled' in result.stdout_text

    def ldap_rsn_version(self):
        """``ipaCaRandomSerialNumberVersion`` of the IPA CA entry."""
        from . import tasks
        result = tasks.ldapsearch_dm(
            self.host,
            'cn=ipa,cn=cas,cn=ca,%s' % self.host.domain.basedn,
            ['ipaCaRandomSerialNumberVersion'], scope='base')
        match = re.search(r'^ipacarandomserialnumberversion:\s*(\S+)',
                          result.stdout_text, re.MULTILINE | re.IGNORECASE)
        return match.group(1) if match else None

    @abc.abstractmethod
    def random_serial_numbers_configured(self, kra=False):
        """Whether the CA (and KRA) issue random serial numbers (RSNv3)."""

    # -- service --------------------------------------------------------

    def _systemctl(self, action, raiseonerr=True):
        return self.host.run_command(['systemctl', action, self.service_name],
                                     raiseonerr=raiseonerr)

    def start(self):
        self._systemctl('start')

    def stop(self):
        self._systemctl('stop')

    def restart(self):
        self._systemctl('restart')
        self.wait_until_running()

    def is_active(self):
        result = self._systemctl('is-active', raiseonerr=False)
        return result.returncode == 0

    def pid(self):
        """Main PID of the CA service (0 when stopped)."""
        result = self.host.run_command(
            ['systemctl', 'show', '-p', 'MainPID', self.service_name])
        return int(parse_systemctl_show(result.stdout_text)['MainPID'])

    def wait_until_running(self, timeout=300):
        """Wait until the CA answers ``getStatus`` over HTTP."""
        self.host.run_command([
            'timeout', str(timeout), 'bash', '-c',
            'until curl -sf http://%s/ca/admin/ca/getStatus | '
            'grep -q running; do sleep 2; done' % self.host.hostname
        ])

    @abc.abstractmethod
    def version(self):
        """Version of the CA implementation (``packaging`` version)."""

    # -- cleanup --------------------------------------------------------

    @abc.abstractmethod
    def leftovers(self):
        """Paths a failed install or an uninstall may leave behind (test
        cleanup removes them)."""

    @abc.abstractmethod
    def instance_files(self):
        """Files of a configured CA that an uninstall removes."""

    def remove_leftovers(self):
        """Remove what a failed install or uninstall left behind."""
        self.host.run_command(['rm', '-rf'] + list(self.leftovers()),
                              raiseonerr=False)


class NativeBackend(CABackend):
    """freeipa-ng native CA (``ipaserver.ca``)."""

    name = NATIVE
    service_name = 'ipa-ca'
    ipactl_name = 'ipa-ca'
    renewal_helper = paths.IPA_CA_RENEW_AGENT_SUBMIT
    # the CA protocol endpoints run in httpd (mod_wsgi daemon ipa-ca);
    # ipa-ca.service is the worker (CRL, key sync, renewal, pruning)
    issuance_service = 'httpd'
    unix_user = 'ipaca'
    unix_group = 'ipaca'
    token_dir = paths.IPA_CA_TOKEN_DIR
    password_file = paths.IPA_CA_PASSWORD_CONF
    config_file = paths.IPA_CA_CONF
    kra_config_file = paths.IPA_CA_CONF
    log_dir = paths.IPA_CA_LOG_DIR
    log_files = (paths.IPA_CA_LOG_DIR, paths.IPA_CA_CONF,
                 paths.HTTPD_IPA_CA_CONF)

    def kra_installed(self):
        """sysrestore ``ipa-ca``/``kra_installed`` (D-INT-2)."""
        state = os.path.join(paths.SYSRESTORE, 'sysrestore.state')
        if not self.host.transport.file_exists(state):
            return False
        text = self.host.get_file_contents(state, encoding='utf-8')
        return ini_get(text, 'ipa-ca', 'kra_installed') == 'True'

    def _config_text(self):
        return self.host.get_file_contents(self.config_file,
                                           encoding='utf-8')

    def ca_config_get(self, key, default=None):
        section, option = split_native_key(key)
        value = ini_get(self._config_text(), section, option)
        if value is not None:
            return value
        if default is not None:
            return default
        return _native_default(section, option)

    def ca_config_set(self, key, value):
        section, option = split_native_key(key)
        text = ini_set(self._config_text(), section, option, value)
        self.host.put_file_contents(self.config_file, text)

    def kra_config_get(self, key, default=None):
        return self.ca_config_get(key, default=default)

    def random_serial_numbers_configured(self, kra=False):
        # the native CA and KRA follow the topology-wide LDAP setting
        return self.ldap_rsn_version() == '3'

    def crl_status(self):
        """``ipa-ca crl-status --json`` as dict."""
        result = self.host.run_command([paths.IPA_CA_TOOL, 'crl-status',
                                        '--json'])
        return json.loads(result.stdout_text)

    def delete_cert(self, nickname):
        # --force: like certutil -D on Dogtag, system certificates too
        self.host.run_command([paths.IPA_CA_TOOL, 'token', 'delete-cert',
                               '--force', nickname])

    def status(self):
        """``ipa-ca status --json`` as dict."""
        result = self.host.run_command([paths.IPA_CA_TOOL, 'status',
                                        '--json'], raiseonerr=False)
        return json.loads(result.stdout_text)

    def version(self):
        from packaging.version import parse as parse_version
        result = self.host.run_command([
            'python3', '-c',
            'from ipapython.version import VERSION; print(VERSION)'])
        return parse_version(result.stdout_text.strip())

    def leftovers(self):
        return (paths.IPA_CA_CONF, paths.IPA_CA_PASSWORD_CONF,
                paths.IPA_CA_TOKEN_DIR, paths.IPA_CA_KEYTAB,
                paths.IPA_CA_CUSTODIA_KEYS, paths.HTTPD_IPA_CA_CONF,
                paths.IPA_RENEWAL_LOCK)

    def instance_files(self):
        # /etc/ipa/ca and /var/lib/ipa/ca belong to the package
        return (paths.IPA_CA_CONF, paths.IPA_CA_PASSWORD_CONF,
                os.path.join(paths.IPA_CA_TOKEN_DIR, 'cert9.db'),
                paths.IPA_CA_KEYTAB, paths.IPA_CA_CUSTODIA_KEYS,
                paths.HTTPD_IPA_CA_CONF)


# Dogtag peer: FreeIPA 4.13.4 servers of the migration tests
class DogtagBackend(CABackend):
    """Dogtag CA of a FreeIPA 4.x server."""

    name = DOGTAG
    service_name = 'pki-tomcatd@pki-tomcat'
    ipactl_name = 'pki-tomcatd'
    renewal_helper = paths.DOGTAG_IPA_CA_RENEW_AGENT_SUBMIT
    issuance_service = 'pki-tomcatd@pki-tomcat'
    unix_user = 'pkiuser'
    unix_group = 'pkiuser'
    token_dir = paths.PKI_TOMCAT_ALIAS_DIR
    password_file = paths.PKI_TOMCAT_PASSWORD_CONF
    config_file = paths.CA_CS_CFG_PATH
    kra_config_file = paths.KRA_CS_CFG_PATH
    log_dir = paths.VAR_LOG_PKI_DIR
    log_files = (paths.VAR_LOG_PKI_DIR, paths.PKI_TOMCAT_SERVER_XML,
                 paths.CA_CS_CFG_PATH, paths.KRA_CS_CFG_PATH,
                 paths.PKI_TOMCAT_ALIAS_DIR,
                 paths.PKI_TOMCAT_ALIAS_PWDFILE_TXT)
    #: Dogtag layout of 4.13.4 (no ipaplatform constant on ng)
    sysconfig_instance_dir = '/etc/sysconfig/pki/tomcat/pki-tomcat'
    var_log_instance_dir = '/var/log/pki/pki-tomcat'
    version_file = '/usr/share/pki/VERSION'

    def kra_installed(self):
        return self.host.transport.file_exists(self.kra_config_file)

    def tracking_profiles(self, kra=False):
        profiles = super().tracking_profiles(kra=kra)
        profiles[SERVER_CERT_NICKNAME] = 'caServerCert'
        return profiles

    def ca_config_get(self, key, default=None):
        text = self.host.get_file_contents(self.config_file,
                                           encoding='utf-8')
        return cscfg_get(text, key, default)

    def ca_config_set(self, key, value):
        text = self.host.get_file_contents(self.config_file,
                                           encoding='utf-8')
        self.host.put_file_contents(self.config_file,
                                    cscfg_set(text, key, value))

    def kra_config_get(self, key, default=None):
        text = self.host.get_file_contents(self.kra_config_file,
                                           encoding='utf-8')
        return cscfg_get(text, key, default)

    def random_serial_numbers_configured(self, kra=False):
        ca_random = all(
            self.ca_config_get('dbs.%s.id.generator' % kind) == 'random'
            for kind in ('cert', 'request'))
        if kra:
            return ca_random and self.kra_config_get(
                'dbs.key.id.generator') == 'random'
        return ca_random

    def delete_cert(self, nickname):
        self.certutil(['-D', '-n', nickname])

    def version(self):
        from packaging.version import parse as parse_version
        data = self.host.get_file_contents(self.version_file,
                                           encoding='utf-8')
        match = re.search(r'^Specification-Version: ([\d.]+)$', data,
                          re.MULTILINE)
        if not match:
            raise ValueError("pki is not installed on %s" %
                             self.host.hostname)
        return parse_version(match.group(1))

    def wait_until_running(self, timeout=300):
        self.host.run_command([
            'timeout', str(timeout), 'bash', '-c',
            'until curl -sfk https://%s:8443/ca/admin/ca/getStatus | '
            'grep -q running; do sleep 2; done' % self.host.hostname
        ])

    def leftovers(self):
        return (self.var_log_instance_dir, paths.SYSCONFIG_PKI_TOMCAT,
                self.sysconfig_instance_dir, paths.VAR_LIB_PKI_TOMCAT_DIR,
                paths.PKI_TOMCAT, paths.IPA_RENEWAL_LOCK)

    def instance_files(self):
        return (paths.CA_CS_CFG_PATH, paths.PKI_TOMCAT_ALIAS_DIR,
                paths.HTTPD_IPA_PKI_PROXY_CONF)

    def remove_leftovers(self):
        self.host.run_command(['pkidestroy', '-s', 'CA', '-i', 'pki-tomcat'],
                              raiseonerr=False)
        super().remove_leftovers()


def _native_default(section, option):
    """Schema default of an ``ipa-ca.conf`` option (``None`` if the
    controller has no ``ipaserver.ca``)."""
    try:
        from ipaserver.ca import config
    except ImportError:
        return None
    try:
        return config.SCHEMA[section][option].default
    except KeyError:
        raise KeyError("ipa-ca.conf has no option [%s] %s" %
                       (section, option)) from None


def dogtag_older_than(host, version):
    """True when *host* runs Dogtag older than *version*: version gates of
    Dogtag defects that the native CA does not have."""
    from packaging.version import parse as parse_version
    backend = get_ca_backend(host)
    if backend.native:
        return False
    return backend.version() < parse_version(version)


def is_legacy_host(host):
    """Whether *host* is a FreeIPA 4.x (Dogtag) server of the topology."""
    return (getattr(host, 'role', None) in LEGACY_ROLES
            or getattr(host, 'host_type', None) in LEGACY_HOST_TYPES)


def detect_backend_name(host):
    """``native`` or ``dogtag`` for *host*.

    An installed CA decides (``ipa-ca.conf`` wins: a converted server keeps
    the Dogtag files as migration input); without a CA the host role does.
    """
    exists = host.transport.file_exists
    if exists(paths.IPA_CA_CONF):
        return NATIVE
    if exists(paths.CA_CS_CFG_PATH):
        return DOGTAG
    return DOGTAG if is_legacy_host(host) else NATIVE


_BACKENDS = {NATIVE: NativeBackend, DOGTAG: DogtagBackend}


def get_ca_backend(host, refresh=False):
    """The (cached) :class:`CABackend` of *host*.

    :param refresh: detect again (after an install, uninstall or an
        in-place Dogtag conversion)
    """
    backend = getattr(host, '_ipa_ca_backend', None)
    if backend is None or refresh:
        backend = _BACKENDS[detect_backend_name(host)](host)
        host._ipa_ca_backend = backend
    return backend


def remove_all_leftovers(host):
    """Remove what an uninstall of either CA left behind and forget the
    cached backend of *host*."""
    for cls in (NativeBackend, DogtagBackend):
        cls(host).remove_leftovers()
    host._ipa_ca_backend = None


def all_log_files():
    """CA files collected from every host (both implementations)."""
    return list(NativeBackend.log_files) + list(DogtagBackend.log_files)
