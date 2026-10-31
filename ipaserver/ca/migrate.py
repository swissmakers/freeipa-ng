#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""In-place conversion of a FreeIPA 4.13 Dogtag CA server to the native CA.

migration-only: the whole module exists for servers that still carry a
Dogtag instance (``/etc/pki/pki-tomcat``); it is removed together with
``ipaserver.install.server.upgrade.ca_convert_dogtag`` once no Dogtag
server can exist any more (freeipa-ng 5.1).

``ipa-server-upgrade`` runs :func:`convert` as its first CA step whenever
:func:`detect` finds a local Dogtag CA that was not converted yet
(``doc/ng/integration-plan.md`` 3.9, D-INT-16). The conversion

* keeps the Dogtag NSS database as the token (a copy below
  ``/var/lib/ipa/ca/alias``; the Dogtag files are never modified),
* translates the CS.cfg state into ``/etc/ipa/ca/ipa-ca.conf``
  (:func:`translate`) and the LDAP CRL generation flag,
* rewrites the sysrestore, httpd and certmonger configuration,
* stops, disables and masks ``pki-tomcatd@pki-tomcat``,
* writes nothing into ``o=ipaca``.

Steps 2-9 are undone by :func:`rollback` from the backup written to
``/var/lib/ipa/ng-migration/<UTC yyyymmddTHHMMSSZ>/``; step 10 is the
commit point. :func:`plan` and ``convert(..., dry_run=True)`` change
nothing (``ipa-server-upgrade --check-dogtag-conversion``), with one
exception: :func:`repair_dogtag_dropin` removes the ``ExecStartPost`` of
the 4.13 ``pki-tomcatd`` drop-in that runs a program freeipa-ng no longer
ships, so that a Dogtag CA waiting for its conversion stays startable.

Side effects go through two small interfaces, :class:`SystemOperations`
(services, certmonger, Kerberos, NSS tools, ``ipa-ca``) and
:class:`LDAPOperations` (main suffix and ``cn=config``), built by
:func:`system_operations` and :func:`ldap_operations`; the unit tests
replace them. Importing the module has no side effects; ``ipaserver.install``
is imported only inside functions (layer L7, ``doc/ng/ca-design.md`` 4.2).
"""

import base64
import collections
import contextlib
import datetime
import grp
import json
import logging
import os
import pwd
import re
import shutil
import stat
import zoneinfo

from ipalib import errors as ipa_errors
from ipalib import sysrestore
from ipalib.constants import RA_PLUGINS
from ipaplatform.paths import paths
from ipapython.dn import DN

from ipaserver.ca import config as config_mod
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca import install

logger = logging.getLogger(__name__)

__all__ = [
    'Finding', 'DogtagState', 'ConversionPlan', 'ConversionResult',
    'ConversionError', 'InconsistentCRLConfig', 'Layout',
    'SystemOperations', 'LDAPOperations', 'detect', 'preflight',
    'translate', 'plan', 'convert', 'rollback', 'host_timezone',
    'resolve_timezone', 'dogtag_crl_master', 'dogtag_ca_pending',
    'parse_cs_cfg', 'parse_certmonger_file', 'STEPS',
]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SEVERITY_ERROR = 'error'
SEVERITY_WARNING = 'warning'
SEVERITY_INFO = 'info'
_SEVERITY_ORDER = {SEVERITY_ERROR: 0, SEVERITY_WARNING: 1, SEVERITY_INFO: 2}

#: sysupgrade section of the native CA (``doc/ng/integration-plan.md`` 3.2)
SYSUPGRADE_SECTION = 'ng_ca'
#: sysrestore module of the native CA (D-INT-2)
SYSRESTORE_MODULE = 'ipa-ca'
#: sysrestore modules of Dogtag that the conversion removes (C-P1-9)
DOGTAG_SYSRESTORE_MODULES = ('pki-tomcatd', 'pki_hsm')

#: environment variable naming the Dogtag time zone (D-INT-16)
TIMEZONE_ENV = 'IPA_NG_DOGTAG_TIMEZONE'

#: platform service names (D-INT-1)
DOGTAG_SERVICE = 'pki_tomcatd'
DOGTAG_INSTANCE = 'pki-tomcat'
IPA_CA_SERVICE = 'ipa-ca'

#: files of an NSS sql database
NSS_DB_FILES = ('cert9.db', 'key4.db', 'pkcs11.txt')

#: backup layout below the conversion directory
MANIFEST_FILE = 'conversion.json'
REPORT_FILE = 'report.txt'
PLAN_FILE = 'plan.txt'
FILES_DIR = 'files'
LEFTOVER_DIR = 'leftover'
MANIFEST_VERSION = 1

MAX_CONFIG_FILE = 4 * 1024 * 1024
MAX_REQUEST_FILE = 1024 * 1024
MAX_REQUESTS = 10000

#: conversion steps (``doc/ng/integration-plan.md`` 3.9)
STEP_PREFLIGHT = 1
STEP_BACKUP = 2
STEP_STOP_DOGTAG = 3
STEP_TOKEN = 4
STEP_CONFIG = 5
STEP_LDAP = 6
STEP_HTTPD = 7
STEP_SERVICES = 8
STEP_CERTMONGER = 9
STEP_COMMIT = 10
STEPS = (
    (STEP_PREFLIGHT, 'preflight'),
    (STEP_BACKUP, 'back up the Dogtag configuration'),
    (STEP_STOP_DOGTAG, 'stop Dogtag and its certmonger requests'),
    (STEP_TOKEN, 'copy the NSS database to the native token'),
    (STEP_CONFIG, 'write ipa-ca.conf'),
    (STEP_LDAP, 'configure the ipa-ca service identity in LDAP'),
    (STEP_HTTPD, 'configure httpd for the native CA'),
    (STEP_SERVICES, 'switch sysrestore and systemd to ipa-ca'),
    (STEP_CERTMONGER, 'track the system certificates and start ipa-ca'),
    (STEP_COMMIT, 'commit'),
)
_STEP_TITLES = dict(STEPS)

# Finding codes. Errors block the conversion (and ipa-server-upgrade).
NGMIG_DS_UNREACHABLE = 'NGMIG-001'
NGMIG_CSCFG_UNREADABLE = 'NGMIG-002'
NGMIG_KEY_MISSING = 'NGMIG-003'
NGMIG_HSM_UNREACHABLE = 'NGMIG-004'
NGMIG_CRL_INCONSISTENT = 'NGMIG-005'
NGMIG_KRA_EPHEMERAL = 'NGMIG-006'
NGMIG_TIMEZONE = 'NGMIG-007'
NGMIG_PASSWORD = 'NGMIG-008'
NGMIG_KRA_CSCFG = 'NGMIG-009'
NGMIG_ACCOUNT = 'NGMIG-010'
NGMIG_TOKEN_UNREADABLE = 'NGMIG-011'
NGMIG_ROLE_ENTRY = 'NGMIG-012'
NGMIG_TRACKING_TABLE = 'NGMIG-013'
NGMIG_STEP_FAILED = 'NGMIG-020'
# warnings
NGMIG_SEQUENTIAL_SERIALS = 'NGMIG-101'
NGMIG_DOGTAG_PEERS = 'NGMIG-102'
NGMIG_UNKNOWN_SETTING = 'NGMIG-103'
NGMIG_ACME_ENABLED = 'NGMIG-104'
NGMIG_PRUNING = 'NGMIG-105'
NGMIG_PUBLISH_DIR = 'NGMIG-106'
NGMIG_TIMEZONE_OVERRIDE = 'NGMIG-107'
NGMIG_UNTRANSLATED = 'NGMIG-108'
NGMIG_KRA_ROLE_ENTRY = 'NGMIG-110'
NGMIG_RA_PLUGIN = 'NGMIG-111'
NGMIG_HSM_MODULE = 'NGMIG-112'
NGMIG_LEFTOVER = 'NGMIG-113'
NGMIG_INTERRUPTED = 'NGMIG-114'
# information
NGMIG_RSN = 'NGMIG-201'
NGMIG_CRL_ROLE = 'NGMIG-202'
NGMIG_TIMEZONE_DETECTED = 'NGMIG-203'
NGMIG_SERVER_CERT = 'NGMIG-204'
NGMIG_REQUESTS = 'NGMIG-205'
NGMIG_LWCA_KEYS = 'NGMIG-206'
NGMIG_AUDIT = 'NGMIG-207'
NGMIG_RENEWAL_MASTER = 'NGMIG-208'
NGMIG_KRA = 'NGMIG-209'
NGMIG_DROPIN_REPAIRED = 'NGMIG-210'

#: the 4.x RewriteRule of ``ipa-pki-proxy.conf`` that redirects the CRL
#: of a non-generating server (``cainstance.crl_rewrite_pattern``)
_CRL_REWRITE_RE = re.compile(
    r'^\s*(RewriteRule\s+\^/ipa/crl/MasterCRL.bin\s.*)$')
_ACTIVE_RE = re.compile(r'^(true|false)$', re.IGNORECASE)
_INTERNAL_TOKENS = frozenset(('internal', 'internal key storage token',
                              'nss certificate db',
                              'nss fips 140-2 certificate db'))
_PROFILE_DEFAULT = constants.PROFILE_ACME_SERVER_CERT

#: CS.cfg settings the native CA does not translate, with the value a
#: FreeIPA 4.13.4 installation writes (captured on the reference oracle);
#: another value is reported as NGMIG-103 (the setting is lost)
CA_CSCFG_DEFAULTS = {
    'ca.Policy.enable': 'false',
    'ca.authorityMonitor.enable': 'true',
    'ca.certTransparency.mode': 'disabled',
    'ca.crl.MasterCRL.allowExtensions': 'true',
    'ca.crl.MasterCRL.alwaysUpdate': 'false',
    'ca.crl.MasterCRL.caCertsOnly': 'false',
    'ca.crl.MasterCRL.enable': 'true',
    'ca.crl.MasterCRL.extendedNextUpdate': 'true',
    'ca.crl.MasterCRL.extension.AuthorityInformationAccess.enable': 'false',
    'ca.crl.MasterCRL.extension.AuthorityKeyIdentifier.critical': 'false',
    'ca.crl.MasterCRL.extension.CRLNumber.critical': 'false',
    'ca.crl.MasterCRL.extension.CRLReason.critical': 'false',
    'ca.crl.MasterCRL.extension.DeltaCRLIndicator.enable': 'false',
    'ca.crl.MasterCRL.extension.FreshestCRL.enable': 'false',
    'ca.crl.MasterCRL.extension.InvalidityDate.critical': 'false',
    'ca.crl.MasterCRL.extension.IssuerAlternativeName.enable': 'false',
    'ca.crl.MasterCRL.extension.IssuingDistributionPoint.critical': 'true',
    'ca.crl.MasterCRL.minUpdateInterval': '0',
    'ca.crl.MasterCRL.publishOnStart': 'false',
    'ca.crl.MasterCRL.updateSchema': '1',
    'ca.enableNonces': 'false',
    'ca.notification.certIssued.enabled': 'false',
    'ca.notification.certRevoked.enabled': 'false',
    'ca.notification.requestInQ.enabled': 'false',
    'ca.ocspUseCache': 'false',
    'ca.publish.cert.enable': 'false',
    'ca.publish.ldappublish.enable': 'false',
    'ca.publish.publisher.instance.FileBaseCRLPublisher.Filename.b64':
        'false',
    'ca.publish.publisher.instance.FileBaseCRLPublisher.Filename.der':
        'true',
    'ca.publish.publisher.instance.FileBaseCRLPublisher.zipCRLs': 'false',
    'ca.scep.enable': 'false',
    'features.authority.enabled': 'true',
}
KRA_CSCFG_DEFAULTS = {
    'kra.Policy.enable': 'false',
    'kra.keySplitting': 'false',
    'kra.noOfRequiredRecoveryAgents': '1',
    'kra.storageUnit.wrapping.choice': '1',
}

#: ``[crl] ext_*`` options and the CS.cfg extension they translate
CRL_EXTENSIONS = (
    ('ext_authority_key_identifier', 'AuthorityKeyIdentifier'),
    ('ext_crl_number', 'CRLNumber'),
    ('ext_crl_reason', 'CRLReason'),
    ('ext_invalidity_date', 'InvalidityDate'),
    ('ext_issuing_distribution_point', 'IssuingDistributionPoint'),
)

#: Dogtag ``PruningJob`` retention units (``Calendar`` fields) in seconds
_RETENTION_UNITS = {
    'year': 365 * 86400, 'month': 30 * 86400, 'day': 86400,
    'hour': 3600, 'minute': 60,
}
#: ACME ``ACMERetention`` units (``ChronoUnit`` names) in seconds
_CHRONO_UNITS = {
    'SECONDS': 1, 'MINUTES': 60, 'HOURS': 3600, 'DAYS': 86400,
    'WEEKS': 7 * 86400,
}
#: ``[acme]`` retention option -> ``engine.conf`` retention names
ACME_RETENTION = (
    ('nonce_retention', ('nonces',)),
    ('authorization_retention',
     ('pendingAuthorizations', 'invalidAuthorizations')),
    ('valid_authorization_retention', ('validAuthorizations',)),
    ('order_retention',
     ('pendingOrders', 'invalidOrders', 'readyOrders', 'processingOrders',
      'validOrders')),
    ('certificate_retention', ('certificates',)),
)

#: ``ipa-ca.conf [paths]`` keys and the :class:`Layout` field they mirror
CONFIG_PATHS = (
    ('config_dir', 'ca_conf_dir'),
    ('state_dir', 'ca_state_dir'),
    ('token_dir', 'ca_token_dir'),
    ('password_file', 'ca_password_conf'),
    ('token_generation_file', 'ca_token_generation'),
    ('run_dir', 'ca_run_dir'),
    ('log_dir', 'ca_log_dir'),
    ('audit_log', 'ca_audit_log'),
    ('publish_dir', 'publish_dir'),
    ('ca_bundle', 'ca_bundle'),
    ('ra_agent_cert', 'ra_agent_pem'),
    ('ra_agent_key', 'ra_agent_key'),
    ('keytab', 'ca_keytab'),
    ('custodia_keys', 'ca_custodia_keys'),
)


# ---------------------------------------------------------------------------
# Value types
# ---------------------------------------------------------------------------

class Finding(collections.namedtuple('Finding', 'severity code message')):
    """One preflight result.

    ``severity`` is ``error`` (blocks the conversion), ``warning`` or
    ``info``; ``code`` is ``NGMIG-<nnn>`` (``doc/ng/migration.md``).
    """

    __slots__ = ()

    @property
    def blocking(self):
        """True for errors."""
        return self.severity == SEVERITY_ERROR

    def __str__(self):
        return '%s %s: %s' % (self.code, self.severity.upper(), self.message)


def _error(code, message):
    return Finding(SEVERITY_ERROR, code, message)


def _warning(code, message):
    return Finding(SEVERITY_WARNING, code, message)


def _info(code, message):
    return Finding(SEVERITY_INFO, code, message)


def sort_findings(findings):
    """Errors first, then warnings, then information (stable)."""
    return sorted(findings, key=lambda f: _SEVERITY_ORDER[f.severity])


class ConversionError(RuntimeError):
    """The conversion did not run or was rolled back.

    :ivar findings: the blocking findings
    :ivar backup_dir: the backup of a rolled back conversion (or None)
    :ivar report: the rendered plan or failure report
    """

    def __init__(self, findings, report=None, backup_dir=None):
        self.findings = list(findings)
        self.report = report
        self.backup_dir = backup_dir
        super().__init__('; '.join(str(f) for f in self.findings))


class InconsistentCRLConfig(ValueError):
    """CS.cfg and ``ipa-pki-proxy.conf`` disagree on the CRL role
    (``cainstance.InconsistentCRLGenConfigException`` semantics)."""


class TokenListing(collections.namedtuple('TokenListing',
                                          'certs keys error')):
    """Certificates (``{nickname: trust flags}``) and private key
    nicknames of an NSS database; ``error`` when it could not be read."""

    __slots__ = ()


class LDAPFacts(collections.namedtuple(
        'LDAPFacts', 'rsn_version hsm_config acme_enabled ca_servers '
                     'kra_servers lwca_ids')):
    """Main-suffix and ``o=ipaca`` data the conversion reads.

    ``ca_servers``/``kra_servers`` map fqdn to the lowercased
    ``ipaConfigString`` values of ``cn=CA``/``cn=KRA``.
    """

    __slots__ = ()

    def flags(self, fqdn, service=constants.SERVICE_CA):
        """Lowercased flags of *fqdn* or None without a role entry."""
        servers = self.ca_servers if service == constants.SERVICE_CA \
            else self.kra_servers
        return servers.get(fqdn.lower())

    def dogtag_peers(self, fqdn):
        """CA servers other than *fqdn* without the ``ngCA`` marker."""
        flag = constants.CONFIG_NG_CA.lower()
        return sorted(host for host, values in self.ca_servers.items()
                      if host != fqdn.lower() and flag not in values)

    def renewal_master(self):
        """The CA renewal master or None."""
        flag = constants.CONFIG_CA_RENEWAL_MASTER.lower()
        masters = sorted(host for host, values in self.ca_servers.items()
                         if flag in values)
        return masters[0] if masters else None


class ConversionPlan(collections.namedtuple(
        'ConversionPlan', 'steps config_values untrack track findings')):
    """What :func:`convert` would do.

    ``steps`` is a list of ``(number, title, [detail lines])``,
    ``config_values`` the ``ipa-ca.conf`` content (None when blocked),
    ``untrack``/``track`` describe the certmonger requests.
    """

    __slots__ = ()

    @property
    def blocked(self):
        """True when an error finding blocks the conversion."""
        return any(f.blocking for f in self.findings)

    def render(self):
        """Human readable plan (no secrets)."""
        lines = ['Dogtag to native CA conversion plan']
        lines.append('')
        if self.findings:
            lines.append('Findings:')
            lines.extend('  %s' % (f,) for f in self.findings)
        else:
            lines.append('Findings: none')
        lines.append('')
        if self.blocked:
            if any(f.code == NGMIG_DROPIN_REPAIRED for f in self.findings):
                lines.append('The conversion is blocked by the errors '
                             'above; nothing was changed except the '
                             'pki-tomcatd drop-in (%s).'
                             % NGMIG_DROPIN_REPAIRED)
            else:
                lines.append('The conversion is blocked by the errors '
                             'above; nothing was changed.')
            lines.append('')
        for number, title, details in self.steps:
            lines.append('%2d. %s' % (number, title))
            lines.extend('      %s' % d for d in details)
        return '\n'.join(lines) + '\n'


class ConversionResult(collections.namedtuple(
        'ConversionResult', 'backup_dir steps warnings report')):
    """Outcome of :func:`convert` (``backup_dir`` is None for a dry run)."""

    __slots__ = ()


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

#: :class:`Layout` field -> ``ipaplatform.paths`` constant
LAYOUT_FIELDS = (
    # Dogtag (migration input, never written)
    ('ca_cs_cfg', 'CA_CS_CFG_PATH'),
    ('kra_cs_cfg', 'KRA_CS_CFG_PATH'),
    ('dogtag_alias_dir', 'PKI_TOMCAT_ALIAS_DIR'),
    ('dogtag_password_conf', 'PKI_TOMCAT_PASSWORD_CONF'),
    ('dogtag_server_xml', 'PKI_TOMCAT_SERVER_XML'),
    ('acme_configsources', 'PKI_ACME_CONFIGSOURCES_CONF'),
    ('acme_database', 'PKI_ACME_DATABASE_CONF'),
    ('acme_engine', 'PKI_ACME_ENGINE_CONF'),
    ('acme_issuer', 'PKI_ACME_ISSUER_CONF'),
    ('acme_realm', 'PKI_ACME_REALM_CONF'),
    ('pki_proxy_conf', 'HTTPD_IPA_PKI_PROXY_CONF'),
    ('pki_wants_link', 'SYSTEMD_PKI_TOMCAT_SERVICE'),
    ('pki_dropin', 'SYSTEMD_PKI_TOMCAT_IPA_CONF'),
    # shared
    ('certmonger_requests_dir', 'CERTMONGER_REQUESTS_DIR'),
    ('certmonger_cas_dir', 'CERTMONGER_CAS_DIR'),
    ('sysrestore_dir', 'SYSRESTORE'),
    ('sysupgrade_dir', 'STATEFILE_DIR'),
    ('publish_dir', 'PKI_CA_PUBLISH_DIR'),
    ('ra_agent_pem', 'RA_AGENT_PEM'),
    ('ra_agent_key', 'RA_AGENT_KEY'),
    ('ca_bundle', 'IPA_CA_CRT'),
    # native CA (doc/ng/integration-plan.md 3.10)
    ('httpd_ipa_ca_conf', 'HTTPD_IPA_CA_CONF'),
    ('ca_conf_dir', 'IPA_CA_CONF_DIR'),
    ('ca_conf', 'IPA_CA_CONF'),
    ('ca_state_dir', 'IPA_CA_STATE_DIR'),
    ('ca_token_dir', 'IPA_CA_TOKEN_DIR'),
    ('ca_password_conf', 'IPA_CA_PASSWORD_CONF'),
    ('ca_token_generation', 'IPA_CA_TOKEN_GENERATION'),
    ('ca_keytab', 'IPA_CA_KEYTAB'),
    ('ca_custodia_keys', 'IPA_CA_CUSTODIA_KEYS'),
    ('ca_log_dir', 'IPA_CA_LOG_DIR'),
    ('ca_audit_log', 'IPA_CA_AUDIT_LOG'),
    ('ca_run_dir', 'IPA_CA_RUN_DIR'),
    ('migration_dir', 'IPA_NG_MIGRATION_DIR'),
)


class Layout:
    """Every path the conversion reads or writes."""

    __slots__ = tuple(name for name, _constant in LAYOUT_FIELDS)

    def __init__(self, **values):
        missing = [n for n in self.__slots__ if n not in values]
        unknown = [n for n in values if n not in self.__slots__]
        if missing or unknown:
            raise errors.CAValueError(
                "layout: missing %s, unknown %s" % (missing, unknown))
        for name in self.__slots__:
            value = values[name]
            if not isinstance(value, str) or not os.path.isabs(value):
                raise errors.CAValueError("layout: %s must be an absolute "
                                          "path" % name)
            object.__setattr__(self, name, value)

    def __setattr__(self, name, value):
        raise AttributeError("Layout is read-only")

    @classmethod
    def from_platform(cls):
        """Paths of ``ipaplatform.paths``."""
        return cls(**{name: getattr(paths, constant)
                      for name, constant in LAYOUT_FIELDS})

    def as_dict(self):
        """``{field: path}``."""
        return {name: getattr(self, name) for name in self.__slots__}

    @property
    def acme_files(self):
        """The Dogtag ACME configuration files."""
        return (self.acme_configsources, self.acme_database,
                self.acme_engine, self.acme_issuer, self.acme_realm)

    @property
    def sysrestore_state(self):
        """``sysrestore.state`` of the installer."""
        return os.path.join(self.sysrestore_dir,
                            sysrestore.SYSRESTORE_STATEFILE)

    def config_paths(self):
        """``ipa-ca.conf [paths]`` entries that differ from the defaults
        (empty with the platform layout)."""
        result = {}
        for key, field in CONFIG_PATHS:
            value = getattr(self, field)
            if value != config_mod.SCHEMA['paths'][key].default:
                result[key] = value
        return result


def current_layout():
    """The layout used by :func:`detect` and :func:`convert`."""
    return Layout.from_platform()


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

def _read_text(path, limit=MAX_CONFIG_FILE):
    """Read a bounded UTF-8 text file (follows symbolic links: the
    container keeps /etc/pki/pki-tomcat on the /data volume)."""
    with open(path, 'rb') as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise errors.CAValueError("%s is too large" % path)
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        raise errors.CAValueError("%s is not UTF-8" % path)


def _read_optional(path):
    try:
        return _read_text(path)
    except FileNotFoundError:
        return None


# migration-only: Dogtag CS.cfg (``key=value`` lines)
def parse_cs_cfg(text):
    """Parse a Dogtag ``CS.cfg``.

    Blank lines and ``#`` comments are skipped; the value is everything
    after the first ``=`` (Dogtag does not escape); a key that appears
    twice keeps its last value (Dogtag ``LDAPConfigStore`` order).

    :raises CAValueError: for a line without ``=``
    """
    result = {}
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        key, sep, value = line.partition('=')
        if not sep or not key.strip():
            raise errors.CAValueError("malformed CS.cfg line %d" % number)
        result[key.strip()] = value.rstrip('\r\n').strip()
    return result


# migration-only: certmonger request and CA files of Dogtag requests
def parse_certmonger_file(text):
    """Parse a certmonger request or CA file (``key=value``).

    Values continued on lines starting with a blank (PEM blocks) are
    dropped; PINs (``key_pin``) are never returned.
    """
    result = {}
    for line in text.splitlines():
        if not line or line[0] in ' \t' or '=' not in line:
            continue
        key, value = line.split('=', 1)
        if key in ('key_pin', 'cert_pin'):
            continue
        result[key] = value
    return result


def _parse_properties(text):
    """``name=value`` lines of the Dogtag ACME configuration."""
    result = {}
    for line in (text or '').splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#') or '=' not in stripped:
            continue
        key, value = stripped.split('=', 1)
        result[key.strip()] = value.strip()
    return result


# migration-only: 4.x ``CAInstance.is_crlgen_enabled`` semantics
def dogtag_crl_master(ca_cfg, proxy_text):
    """Return True when the local Dogtag generates the CRL.

    CS.cfg ``ca.crl.MasterCRL.enableCRLCache``,
    ``ca.crl.MasterCRL.enableCRLUpdates`` and
    ``ca.listenToCloneModifications`` must agree, a generator must not
    have ``ca.certStatusUpdateInterval=0``, and the ``MasterCRL.bin``
    RewriteRule of ``ipa-pki-proxy.conf`` must be active exactly on
    servers that do not generate.

    :raises InconsistentCRLConfig:
    """
    cache = ca_cfg.get('ca.crl.MasterCRL.enableCRLCache')
    if cache is None:
        raise InconsistentCRLConfig(
            "ca.crl.MasterCRL.enableCRLCache is missing in CS.cfg")
    cache = cache.lower() == 'true'
    updates = (ca_cfg.get('ca.crl.MasterCRL.enableCRLUpdates') or '') \
        .lower() == 'true'
    listen = (ca_cfg.get('ca.listenToCloneModifications') or '') \
        .lower() == 'true'
    if not cache == updates == listen:
        raise InconsistentCRLConfig(
            "ca.crl.MasterCRL.enableCRLCache, "
            "ca.crl.MasterCRL.enableCRLUpdates and "
            "ca.listenToCloneModifications disagree in CS.cfg")
    if cache and ca_cfg.get('ca.certStatusUpdateInterval') == '0':
        raise InconsistentCRLConfig(
            "ca.certStatusUpdateInterval is 0 on a CRL generator")
    if proxy_text is None:
        raise InconsistentCRLConfig("ipa-pki-proxy.conf is missing")
    redirect = any(_CRL_REWRITE_RE.search(line)
                   for line in proxy_text.splitlines())
    if updates == redirect:
        raise InconsistentCRLConfig(
            "the MasterCRL.bin RewriteRule of ipa-pki-proxy.conf "
            "contradicts ca.crl.MasterCRL.enableCRLUpdates")
    return updates


def _is_internal_token(name):
    return not name or name.strip().lower() in _INTERNAL_TOKENS


# ---------------------------------------------------------------------------
# Time zone (R-T1)
# ---------------------------------------------------------------------------

def host_timezone(localtime='/etc/localtime'):
    """IANA name of the host zone, the zone a Dogtag JVM writes its
    ``DateMapper`` values in.

    ``TZ`` wins, then the ``/etc/localtime`` symbolic link; a missing
    ``/etc/localtime`` means UTC. Returns None when the zone cannot be
    named (a copied zone file).
    """
    candidates = []
    tz = os.environ.get('TZ', '').lstrip(':')
    if tz:
        candidates.append(tz)
    try:
        target = os.readlink(localtime)
    except FileNotFoundError:
        if not candidates:
            return 'UTC'
        target = None
    except OSError:
        target = None
    if target:
        marker = 'zoneinfo/'
        index = target.find(marker)
        if index >= 0:
            candidates.append(target[index + len(marker):])
    for name in candidates:
        try:
            zoneinfo.ZoneInfo(name)
        except (zoneinfo.ZoneInfoNotFoundError, ValueError):
            continue
        return name
    return None


def validate_timezone(name):
    """Return *name* if it is ``UTC`` or a known IANA zone.

    :raises CAValueError:
    """
    if not isinstance(name, str) or not name.strip():
        raise errors.CAValueError("empty time zone")
    name = name.strip()
    if name.lower() == 'local':
        raise errors.CAValueError("pass an IANA time zone name, not local")
    try:
        config_mod.parse_timezone(name)
    except ValueError as e:
        raise errors.CAValueError(str(e))
    return name


def resolve_timezone(ldap_ops, explicit, host_zone):
    """Decide ``[global] dogtag_timezone`` (R-T1, D-INT-16).

    :param ldap_ops: :class:`LDAPOperations` or None (LDAP unreachable)
    :param explicit: zone given by the operator or None
    :param host_zone: :func:`host_timezone`
    :returns: ``(zone or None, [Finding])``; None only together with a
        blocking finding
    """
    findings = []
    if explicit:
        try:
            zone = validate_timezone(explicit)
        except errors.CAValueError as e:
            findings.append(_error(NGMIG_TIMEZONE,
                                   "invalid time zone %r: %s"
                                   % (explicit, e)))
            return None, findings
        if ldap_ops is not None:
            try:
                detected = ldap_ops.detect_timezone(zone)
            except errors.ConfigError as e:
                findings.append(_warning(
                    NGMIG_TIMEZONE_OVERRIDE,
                    "time zone %s given explicitly; the stored Dogtag "
                    "dates are inconsistent (%s)" % (zone, e)))
            else:
                if detected not in (None, zone):
                    findings.append(_warning(
                        NGMIG_TIMEZONE_OVERRIDE,
                        "time zone %s given explicitly, but the stored "
                        "Dogtag dates match %s; ipa-ca refuses to serve "
                        "while R-T1 fails" % (zone, detected)))
        findings.append(_info(NGMIG_TIMEZONE_DETECTED,
                              "Dogtag time zone: %s (explicit)" % zone))
        return zone, findings
    if ldap_ops is None:
        return None, findings
    try:
        detected = ldap_ops.detect_timezone(host_zone)
    except errors.ConfigError as e:
        findings.append(_error(
            NGMIG_TIMEZONE,
            "%s; run ipa-server-upgrade --dogtag-timezone=ZONE or set %s"
            % (e, TIMEZONE_ENV)))
        return None, findings
    if detected is None:
        if host_zone is None:
            findings.append(_error(
                NGMIG_TIMEZONE,
                "the host time zone cannot be named and no certificate "
                "record shows the Dogtag zone; run ipa-server-upgrade "
                "--dogtag-timezone=ZONE or set %s" % TIMEZONE_ENV))
            return None, findings
        findings.append(_info(NGMIG_TIMEZONE_DETECTED,
                              "Dogtag time zone: %s (host zone, no "
                              "certificate records)" % host_zone))
        return host_zone, findings
    if host_zone is not None and detected != host_zone:
        findings.append(_error(
            NGMIG_TIMEZONE,
            "the stored Dogtag dates use time zone %s, the host zone is "
            "%s (R-T1); run ipa-server-upgrade --dogtag-timezone=%s (or "
            "set %s) after checking the zone of every Dogtag server"
            % (detected, host_zone, detected, TIMEZONE_ENV)))
        return None, findings
    findings.append(_info(NGMIG_TIMEZONE_DETECTED,
                          "Dogtag time zone: %s (matches the stored dates)"
                          % detected))
    return detected, findings


# ---------------------------------------------------------------------------
# Local Dogtag snapshot
# ---------------------------------------------------------------------------

class DogtagState:
    """Read-only snapshot of the local Dogtag CA (:func:`detect`).

    Holds the parsed CA/KRA ``CS.cfg``, the ``password.conf`` entries
    (values private, never rendered), the NSS database listing, the HSM
    token, the ACME engine/issuer settings, the pruning job, the CRL role,
    the certmonger requests (without PINs), the httpd proxy file, the
    sysrestore modules and the ``pki-tomcatd`` service state. The LDAP
    part (RSN version, HSM module, ACME switch, role entries) is read by
    :meth:`ldap_facts`.
    """

    def __init__(self, layout, ca_cfg, kra_cfg, passwords, acme_engine,
                 acme_issuer, proxy_text, requests, sysrestore_modules,
                 service, token, load_findings=()):
        self.layout = layout
        self.ca_cfg = ca_cfg
        self.kra_cfg = kra_cfg
        self._passwords = dict(passwords or {})
        self.acme_engine = acme_engine
        self.acme_issuer = acme_issuer
        self.proxy_text = proxy_text
        self.requests = list(requests)
        self.sysrestore_modules = sysrestore_modules
        self.service = dict(service)
        self.token = token
        #: problems found while reading local files: ``[Finding]``
        self.load_findings = list(load_findings)
        self._facts = None

    def __repr__(self):
        return 'DogtagState(kra=%s, hsm=%s, requests=%d)' % (
            self.kra_installed, self.token_name, len(self.requests))

    @property
    def kra_installed(self):
        """True when the KRA subsystem is configured."""
        return self.kra_cfg is not None

    @property
    def password_entries(self):
        """Names of the ``password.conf`` entries."""
        return sorted(self._passwords)

    def token_passwords(self):
        """PIN entries the native token keeps (``internal`` and
        ``hardware-<token>``); secret values."""
        return {name: value for name, value in self._passwords.items()
                if name == 'internal' or name.startswith('hardware-')}

    @property
    def token_name(self):
        """HSM token label, or None for the NSS softoken."""
        name = (self.ca_cfg or {}).get('ca.signing.tokenname', 'internal')
        return None if _is_internal_token(name) else name

    @property
    def acme_deployed(self):
        """True when Dogtag's ACME configuration exists."""
        return self.acme_engine is not None

    def crl_role(self):
        """``(is_generator, problem)``; *problem* is None or the
        inconsistency message."""
        try:
            return dogtag_crl_master(self.ca_cfg or {},
                                     self.proxy_text), None
        except InconsistentCRLConfig as e:
            return None, str(e)

    @property
    def dogtag_requests(self):
        """certmonger requests of the Dogtag NSS database."""
        aliases = {self.layout.dogtag_alias_dir,
                   os.path.realpath(self.layout.dogtag_alias_dir)}
        return [r for r in self.requests
                if r.get('cert_storage_location') in aliases or
                r.get('key_storage_location') in aliases]

    @property
    def lwca_nicknames(self):
        """LWCA signing certificates in the NSS database."""
        prefix = constants.CA_SIGNING_NICKNAME + ' '
        return sorted(n for n in (self.token.certs if self.token else ())
                      if n.startswith(prefix))

    def ldap_facts(self, ldap_ops):
        """Read (once) and return the :class:`LDAPFacts`."""
        if self._facts is None:
            self._facts = ldap_ops.facts()
        return self._facts

    @property
    def facts(self):
        """The cached :class:`LDAPFacts` or None."""
        return self._facts


def _read_requests(directory):
    requests = []
    try:
        names = sorted(os.listdir(directory))
    except FileNotFoundError:
        return requests
    for name in names[:MAX_REQUESTS]:
        path = os.path.join(directory, name)
        if not os.path.isfile(path):
            continue
        try:
            values = parse_certmonger_file(_read_text(path,
                                                      MAX_REQUEST_FILE))
        except (OSError, errors.CAValueError) as e:
            logger.warning("cannot read certmonger request %s: %s", path, e)
            continue
        values.setdefault('id', name)
        values['_file'] = name
        requests.append(values)
    return requests


def _sysrestore_modules(layout):
    store = sysrestore.StateFile(layout.sysrestore_dir)
    return {module: dict(store.modules.get(module, {}))
            for module in DOGTAG_SYSRESTORE_MODULES + (SYSRESTORE_MODULE,)
            if module in store.modules}


def _converted(layout):
    store = sysrestore.StateFile(layout.sysupgrade_dir, 'sysupgrade.state')
    if store.get_state(SYSUPGRADE_SECTION, 'dogtag_converted'):
        return True
    # a conversion that committed but died before the sysupgrade write
    return any(m.get('committed') for _d, m in _manifests(layout))


def dogtag_ca_pending():
    """True when a local Dogtag CA waits for its conversion, or an
    interrupted conversion waits for its rollback (used by the upgrade
    before :func:`convert` ran)."""
    layout = current_layout()
    if _converted(layout):
        return False
    if _interrupted(layout):
        return True
    if not os.path.isfile(layout.ca_cs_cfg):
        return False
    return 'pki-tomcatd' in _sysrestore_modules(layout)


def detect():
    """Return the :class:`DogtagState` of the local Dogtag CA, or None
    when there is none or it was converted already
    (sysupgrade ``ng_ca/dogtag_converted``)."""
    layout = current_layout()
    if _converted(layout):
        logger.debug("the Dogtag CA was converted already")
        return None
    if not os.path.isfile(layout.ca_cs_cfg):
        return None
    modules = _sysrestore_modules(layout)
    if 'pki-tomcatd' not in modules:
        logger.warning("%s exists but sysrestore has no pki-tomcatd "
                       "module; not a configured Dogtag CA",
                       layout.ca_cs_cfg)
        return None
    ops = system_operations()
    problems = []
    ca_cfg = kra_cfg = None
    try:
        ca_cfg = parse_cs_cfg(_read_text(layout.ca_cs_cfg))
    except (OSError, errors.CAValueError) as e:
        problems.append(_error(NGMIG_CSCFG_UNREADABLE,
                               "cannot read %s: %s" % (layout.ca_cs_cfg, e)))
    if os.path.exists(layout.kra_cs_cfg):
        try:
            kra_cfg = parse_cs_cfg(_read_text(layout.kra_cs_cfg))
        except (OSError, errors.CAValueError) as e:
            problems.append(_error(NGMIG_KRA_CSCFG,
                                   "cannot read %s: %s"
                                   % (layout.kra_cs_cfg, e)))
            kra_cfg = {}
    passwords = {}
    try:
        from ipaserver.ca.token import nss
        passwords = nss.parse_password_conf(
            _read_text(layout.dogtag_password_conf, 65536))
    except (OSError, errors.CAError) as e:
        problems.append(_error(NGMIG_PASSWORD,
                               "cannot read %s: %s"
                               % (layout.dogtag_password_conf, e)))
    if passwords and 'internal' not in passwords:
        problems.append(_error(NGMIG_PASSWORD,
                               "%s has no internal= PIN"
                               % layout.dogtag_password_conf))
    engine = _read_optional(layout.acme_engine)
    issuer = _read_optional(layout.acme_issuer)
    token_name = None
    if ca_cfg is not None:
        name = ca_cfg.get('ca.signing.tokenname', 'internal')
        token_name = None if _is_internal_token(name) else name
    if passwords:
        token = ops.nssdb_listing(layout.dogtag_alias_dir, passwords,
                                  token_name)
    else:
        token = TokenListing({}, frozenset(), 'no PIN')
    return DogtagState(
        layout, ca_cfg, kra_cfg, passwords,
        None if engine is None else _parse_properties(engine),
        None if issuer is None else _parse_properties(issuer),
        _read_optional(layout.pki_proxy_conf),
        _read_requests(layout.certmonger_requests_dir),
        modules, ops.dogtag_service_state(layout), token, problems)


# ---------------------------------------------------------------------------
# Translation (CS.cfg -> ipa-ca.conf)
# ---------------------------------------------------------------------------

def _bool_text(value, default):
    if value is None:
        return default
    if not _ACTIVE_RE.match(value.strip()):
        raise ValueError("not a boolean: %r" % value)
    return value.strip().lower()


def _cron_text(value):
    """Translate a Dogtag cron expression into the ng subset (ranges are
    expanded to lists).

    :raises ValueError: for steps and other unsupported syntax
    """
    fields = value.split()
    if len(fields) != 5:
        raise ValueError("cron needs 5 fields")
    result = []
    for field in fields:
        if field == '*':
            result.append('*')
            continue
        numbers = []
        for part in field.split(','):
            match = re.fullmatch(r'(\d+)(?:-(\d+))?', part)
            if not match:
                raise ValueError("unsupported cron field %r" % field)
            low = int(match.group(1))
            high = int(match.group(2) or low)
            if high < low or high - low > 60:
                raise ValueError("invalid cron range %r" % part)
            numbers.extend(range(low, high + 1))
        result.append(','.join(str(n) for n in sorted(set(numbers))))
    text = ' '.join(result)
    config_mod.parse_cron(text)
    return text


class _Translator:
    """Builds the ``ipa-ca.conf`` values and the translation findings."""

    def __init__(self, env, state, timezone, layout, facts):
        self.env = env
        self.state = state
        self.timezone = timezone
        self.layout = layout
        self.facts = facts
        self.ca = state.ca_cfg or {}
        self.values = {}
        self.findings = []

    def _set(self, section, key, value):
        self.values.setdefault(section, {})[key] = str(value)

    def _untranslated(self, key, value, why):
        self.findings.append(_warning(
            NGMIG_UNTRANSLATED, "%s=%s %s" % (key, value, why)))

    def _bool(self, section, key, cs_key, default):
        value = self.ca.get(cs_key)
        try:
            self._set(section, key, _bool_text(value, default))
        except ValueError:
            self._untranslated(cs_key, value, "is not a boolean; using %s"
                               % default)
            self._set(section, key, default)

    def _int(self, section, key, cs_key, suffix=''):
        value = self.ca.get(cs_key)
        if value is None:
            return
        if not re.fullmatch(r'\d{1,9}', value.strip()):
            self._untranslated(cs_key, value, "is not a number; the ng "
                               "default is used")
            return
        self._set(section, key, '%d%s' % (int(value), suffix))

    def run(self):
        env = self.env
        self._set('global', 'realm', env.realm)
        self._set('global', 'domain', env.domain)
        self._set('global', 'host', env.host)
        self._set('global', 'basedn', str(env.basedn))
        self._set('global', 'dogtag_timezone', self.timezone)
        for key, value in sorted(self.layout.config_paths().items()):
            self._set('paths', key, value)
        self._token()
        self._ca()
        self._crl()
        self._ocsp()
        self._acme()
        self._audit()
        self._pruning()
        self._kra()
        self._unknown()
        return self.values

    def _token(self):
        token_name = self.state.token_name
        if token_name is None:
            return
        hsm = self.facts.hsm_config if self.facts else None
        module = None
        if hsm:
            from ipaserver.ca.token.hsm import parse_hsm_configuration
            try:
                hsm_token, module = parse_hsm_configuration(hsm)
            except errors.CAValueError as e:
                raise errors.CAValueError("ipaCaHSMConfiguration: %s" % e)
            if hsm_token != token_name:
                raise errors.CAValueError(
                    "ipaCaHSMConfiguration names token %s, CS.cfg %s"
                    % (hsm_token, token_name))
        if not module:
            raise errors.CAValueError("no HSM library in "
                                      "ipaCaHSMConfiguration")
        self._set('token', 'type', 'pkcs11')
        self._set('token', 'module', module)
        self._set('token', 'token_name', token_name)

    def _ca(self):
        algorithm = self.ca.get('ca.signing.defaultSigningAlgorithm',
                                'SHA256withRSA')
        self.signing_algorithm = algorithm
        self._set('ca', 'signing_algorithm', algorithm)
        uri = self.ca.get('ca.defaultOcspUri', '')
        default = constants.OCSP_URL_TEMPLATE.format(
            record=constants.IPA_CA_RECORD, domain=self.env.domain)
        self._set('ca', 'default_ocsp_uri',
                  '' if uri.rstrip('/') == default else uri)
        self._bool('ca', 'enable_past_ca_time', 'ca.enablePastCATime',
                   'false')
        self._bool('ca', 'enable_past_ca_time_ca_cert',
                   'ca.enablePastCATime_caCert', 'false')
        # 0 only marks a Dogtag clone (CRL role, not translated); the
        # native status update runs on the CRL generation master only
        if self.ca.get('ca.certStatusUpdateInterval', '').strip() != '0':
            self._int('ca', 'cert_status_update_interval',
                      'ca.certStatusUpdateInterval')
        self._int('ca', 'transit_max_records', 'ca.transitMaxRecords')
        self._int('ca', 'transit_page_size', 'ca.transitRecordPageSize')

    def _crl(self):
        crl = 'ca.crl.MasterCRL.'
        ca = self.ca
        if (ca.get(crl + 'enableDailyUpdates', 'false').lower() ==
                'true'):
            daily = ca.get(crl + 'dailyUpdates', '')
            try:
                config_mod.parse_daily_times(daily)
            except ValueError:
                self._untranslated(crl + 'dailyUpdates', daily,
                                   "uses a weekly schedule; daily updates "
                                   "at 1:00 are used")
                daily = '1:00'
            self._set('crl', 'daily_updates', daily)
        else:
            self._set('crl', 'daily_updates', '')
        if (ca.get(crl + 'enableUpdateInterval', 'false').lower() ==
                'true'):
            self._int('crl', 'update_interval', crl + 'autoUpdateInterval',
                      'm')
        else:
            self._set('crl', 'update_interval', '0')
        self._int('crl', 'next_update_grace_period',
                  crl + 'nextUpdateGracePeriod', 'm')
        self._bool('crl', 'include_expired_certs',
                   crl + 'includeExpiredCerts', 'false')
        algorithm = ca.get(crl + 'signingAlgorithm', '')
        self._set('crl', 'signing_algorithm',
                  '' if algorithm == self.signing_algorithm else algorithm)
        for key, extension in CRL_EXTENSIONS:
            self._bool('crl', key, '%sextension.%s.enable'
                       % (crl, extension),
                       config_mod.SCHEMA['crl'][key].default)
        self._int('crl', 'page_size', 'ca.crl.pageSize')
        publisher = 'ca.publish.publisher.instance.FileBaseCRLPublisher.'
        try:
            publish = (_bool_text(ca.get('ca.publish.enable'), 'false') ==
                       'true' and _bool_text(ca.get(
                           'ca.publish.rule.instance.FileCrlRule.enable'),
                           'false') == 'true')
        except ValueError:
            publish = True
        self._set('crl', 'publish', 'true' if publish else 'false')
        self._bool('crl', 'latest_link', publisher + 'latestCrlLink',
                   'true')
        extension = ca.get(publisher + 'crlLinkExt', 'bin')
        if extension not in ('bin', 'crl', 'der'):
            self._untranslated(publisher + 'crlLinkExt', extension,
                               "is not supported; bin is used")
            extension = 'bin'
        self._set('crl', 'link_extension', extension)
        stamp = ca.get(publisher + 'timeStamp', 'LocalTime')
        if stamp.lower() == 'localtime':
            self._set('crl', 'timestamp', 'local')
        elif stamp.upper() in ('GMT', 'UTC'):
            self._set('crl', 'timestamp', 'utc')
        else:
            self._untranslated(publisher + 'timeStamp', stamp,
                               "is not supported; local time is used")
            self._set('crl', 'timestamp', 'local')
        directory = ca.get(publisher + 'directory', self.layout.publish_dir)
        if os.path.normpath(directory) != os.path.normpath(
                self.layout.publish_dir):
            self.findings.append(_warning(
                NGMIG_PUBLISH_DIR,
                "Dogtag publishes CRLs to %s; the native CA publishes to "
                "%s (the directory httpd serves as /ipa/crl)"
                % (directory, self.layout.publish_dir)))

    def _ocsp(self):
        self._bool('ocsp', 'enabled', 'ca.ocsp', 'true')
        by_name = self.ca.get('ca.byName', 'false')
        self._set('ocsp', 'responder_id',
                  'by_name' if by_name.lower() == 'true' else 'by_key')
        reject = self.ca.get('ca.ocspRejectAlgorithms')
        if reject:
            self._set('ocsp', 'reject_algorithms', reject)
        algorithm = self.ca.get('ca.ocsp_signing.defaultSigningAlgorithm',
                                '')
        self._set('ocsp', 'signing_algorithm',
                  '' if algorithm == self.signing_algorithm else algorithm)

    def _acme(self):
        engine = self.state.acme_engine
        if engine is None:
            return
        wildcard = engine.get('policy.wildcard')
        try:
            self._set('acme', 'wildcard', _bool_text(wildcard, 'false'))
        except ValueError:
            self._untranslated('policy.wildcard', wildcard,
                               "is not a boolean; wildcards stay off")
            self._set('acme', 'wildcard', 'false')
        base_url = engine.get('baseURL', '').rstrip('/')
        default = constants.ACME_URL_TEMPLATE.format(host=self.env.host)
        if base_url and base_url != default.rstrip('/'):
            self._set('acme', 'base_url', base_url)
        profile = (self.state.acme_issuer or {}).get('profile')
        if profile and profile != _PROFILE_DEFAULT:
            self._set('acme', 'profile', profile)
        for key, names in ACME_RETENTION:
            seconds = []
            for name in names:
                length = engine.get('policy.retention.%s.length' % name)
                unit = engine.get('policy.retention.%s.unit' % name,
                                  'MINUTES')
                if length is None:
                    continue
                if not length.isdigit() or unit.upper() not in \
                        _CHRONO_UNITS:
                    self._untranslated('policy.retention.%s' % name,
                                       '%s %s' % (length, unit),
                                       "is not supported")
                    continue
                seconds.append(int(length) * _CHRONO_UNITS[unit.upper()])
            if seconds:
                if len(set(seconds)) > 1:
                    self._untranslated(
                        'policy.retention.%s' % names[0],
                        ','.join(str(s) for s in seconds),
                        "differs per state; the longest is used")
                self._set('acme', key, '%ds' % max(seconds))

    def _audit(self):
        self._bool('audit', 'enabled', 'log.instance.SignedAudit.enable',
                   'true')
        self._bool('audit', 'signed', 'log.instance.SignedAudit.logSigning',
                   'false')

    def _retention(self, key, time_key, unit_key):
        job = 'jobsScheduler.job.pruning.'
        amount = self.ca.get(job + time_key)
        unit = self.ca.get(job + unit_key, 'day')
        if amount is None:
            return
        if not amount.isdigit() or unit.lower() not in _RETENTION_UNITS:
            self._untranslated(job + time_key, '%s %s' % (amount, unit),
                               "is not supported; the ng default is used")
            return
        seconds = int(amount) * _RETENTION_UNITS[unit.lower()]
        if unit.lower() in ('year', 'month'):
            self._untranslated(job + unit_key, unit,
                               "is approximated as %d days"
                               % (seconds // 86400))
        if seconds < 86400:
            self._untranslated(job + time_key, '%s %s' % (amount, unit),
                               "is below the native minimum of one day; "
                               "one day is used")
            seconds = 86400
        self._set('pruning', key, '%dd' % (seconds // 86400))

    def _pruning(self):
        job = 'jobsScheduler.job.pruning.'
        ca = self.ca
        scheduler = ca.get('jobsScheduler.enabled', 'false').lower()
        enabled = ca.get(job + 'enabled', 'false').lower()
        dogtag_enabled = scheduler == 'true' and enabled == 'true'
        rsn = self.facts.rsn_version if self.facts else None
        if dogtag_enabled and rsn != 3:
            self.findings.append(_warning(
                NGMIG_PRUNING,
                "the Dogtag pruning job is enabled, but the realm does not "
                "use random serial numbers (version %s); native pruning "
                "stays disabled" % rsn))
            dogtag_enabled = False
        self._set('pruning', 'enabled',
                  'true' if dogtag_enabled else 'false')
        cron = ca.get(job + 'cron', '')
        if cron.strip():
            try:
                self._set('pruning', 'schedule', _cron_text(cron))
            except ValueError as e:
                self._untranslated(job + 'cron', cron,
                                   "cannot be translated (%s); pruning "
                                   "runs only manually" % e)
        self._retention('cert_retention', 'certRetentionTime',
                        'certRetentionUnit')
        self._retention('request_retention', 'requestRetentionTime',
                        'requestRetentionUnit')
        for key, cs_key in (
                ('cert_search_size_limit', 'certSearchSizeLimit'),
                ('cert_search_time_limit', 'certSearchTimeLimit'),
                ('request_search_size_limit', 'requestSearchSizeLimit'),
                ('request_search_time_limit', 'requestSearchTimeLimit')):
            self._int('pruning', key, job + cs_key)
        owner = ca.get(job + 'owner')
        if owner:
            self._set('pruning', 'owner', owner)

    def _kra(self):
        kra = self.state.kra_cfg
        if kra is None:
            return
        self._set('kra', 'ephemeral_requests', 'true')
        oaep = kra.get('keyWrap.useOAEP', 'false').lower() == 'true'
        self._set('kra', 'storage_session_key_wrap',
                  'rsa-oaep' if oaep else 'rsa')

    def _unknown(self):
        """NGMIG-103 for settings the native CA does not reproduce."""
        checks = [(self.ca, CA_CSCFG_DEFAULTS, 'CS.cfg')]
        if self.state.kra_cfg is not None:
            checks.append((self.state.kra_cfg, KRA_CSCFG_DEFAULTS,
                           'KRA CS.cfg'))
        for cfg, defaults, name in checks:
            for key, default in sorted(defaults.items()):
                value = cfg.get(key)
                if value is not None and value.lower() != default.lower():
                    self.findings.append(_warning(
                        NGMIG_UNKNOWN_SETTING,
                        "%s %s=%s differs from the IPA default %s and is "
                        "not carried over" % (name, key, value, default)))
        for key, value in sorted(self.ca.items()):
            match = re.fullmatch(r'ca\.crl\.([^.]+)\.class', key)
            if match and match.group(1) != constants.MASTER_CRL_ID:
                self.findings.append(_warning(
                    NGMIG_UNKNOWN_SETTING,
                    "CS.cfg defines the CRL issuing point %s; the native "
                    "CA only maintains MasterCRL" % match.group(1)))
            match = re.fullmatch(
                r'ca\.publish\.rule\.instance\.([^.]+)\.enable', key)
            if match and match.group(1) != 'FileCrlRule' and \
                    value.lower() == 'true':
                self.findings.append(_warning(
                    NGMIG_UNKNOWN_SETTING,
                    "CS.cfg publishing rule %s is enabled; the native CA "
                    "only publishes the CRL file" % match.group(1)))
            match = re.fullmatch(r'jobsScheduler\.job\.([^.]+)\.enabled',
                                 key)
            if match and match.group(1) != 'pruning' and \
                    value.lower() == 'true':
                self.findings.append(_warning(
                    NGMIG_UNKNOWN_SETTING,
                    "CS.cfg job %s is enabled; the native CA has no such "
                    "job" % match.group(1)))


def _translate(api, state, timezone, layout, facts):
    translator = _Translator(api.env, state, timezone, layout, facts)
    values = translator.run()
    # validate every value exactly as write_config() will
    config_mod.render_config(values)
    return values, translator.findings


def translate(api, state, timezone):
    """Return the ``ipa-ca.conf`` values (``{section: {key: text}}``) for
    :func:`ipaserver.ca.install.write_config`.

    :param timezone: explicit IANA zone of ``[global] dogtag_timezone``
    :raises CAValueError: when the state cannot be translated (HSM
        configuration incomplete)
    :raises ConfigError: for values the native configuration rejects
    """
    validate_timezone(timezone)
    facts = state.facts
    if facts is None:
        facts = state.ldap_facts(_ldap_ops_for(api))
    values, _findings = _translate(api, state, timezone, state.layout,
                                   facts)
    return values


# ---------------------------------------------------------------------------
# Preflight and plan
# ---------------------------------------------------------------------------

class _Analysis:
    """Preflight result shared by :func:`preflight`, :func:`plan` and
    :func:`convert`."""

    def __init__(self):
        self.findings = []
        self.zone = None
        self.values = None
        self.crl_master = None
        self.untrack = []
        self.track = []
        self.ldap_ops = None
        self.ng_services = (constants.SERVICE_CA,)


def _ldap_ops_for(api):
    backend = api.Backend.ldap2
    if not backend.isconnected():
        backend.connect()
    return ldap_operations(backend, api.env.basedn, api.env.realm,
                           api.env.host)


def _describe_request(request):
    if request.get('storage', 'NSSDB') == 'FILE':
        certfile, _keyfile = request['certpath']
        where = 'FILE:%s' % certfile
    else:
        where = 'NSSDB:%s:%s' % (request['certpath'],
                                 request.get('nickname'))
    return '%s (CA %s, profile %s)' % (where, request.get('ca', 'IPA'),
                                       request.get('profile') or '-')


def _token_findings(state, analysis):
    if state.token_name and 'hardware-%s' % state.token_name not in \
            state.password_entries:
        analysis.findings.append(_error(
            NGMIG_PASSWORD,
            "%s has no hardware-%s= PIN for the HSM token" % (
                state.layout.dogtag_password_conf, state.token_name)))
    listing = state.token
    if listing is None or listing.error:
        code = NGMIG_HSM_UNREACHABLE if state.token_name else \
            NGMIG_TOKEN_UNREADABLE
        analysis.findings.append(_error(
            code, "cannot list the keys of %s%s: %s" % (
                state.layout.dogtag_alias_dir,
                ' (HSM token %s)' % state.token_name
                if state.token_name else '',
                listing.error if listing else 'not read')))
        return
    for nickname in install.shared_nicknames(kra=state.kra_installed):
        if nickname not in listing.certs:
            analysis.findings.append(_error(
                NGMIG_KEY_MISSING,
                "certificate %s is missing in %s" % (
                    nickname, state.layout.dogtag_alias_dir)))
        elif nickname not in listing.keys:
            analysis.findings.append(_error(
                NGMIG_KEY_MISSING,
                "the private key of %s is missing in %s%s" % (
                    nickname, state.layout.dogtag_alias_dir,
                    ' (HSM token %s)' % state.token_name
                    if state.token_name else '')))
    if constants.SERVER_CERT_NICKNAME in listing.certs:
        analysis.findings.append(_info(
            NGMIG_SERVER_CERT,
            "%s (the Tomcat TLS certificate) is not carried over"
            % constants.SERVER_CERT_NICKNAME))
    if state.lwca_nicknames:
        analysis.findings.append(_info(
            NGMIG_LWCA_KEYS,
            "%d lightweight CA signing keys are carried over; their "
            "certmonger tracking ends (the worker renews them)"
            % len(state.lwca_nicknames)))


def _ldap_findings(api, state, analysis):
    facts = state.facts
    fqdn = api.env.host.lower()
    if facts.flags(fqdn) is None:
        analysis.findings.append(_error(
            NGMIG_ROLE_ENTRY, "cn=CA,cn=%s,cn=masters does not exist" % fqdn))
    if state.kra_installed:
        if facts.flags(fqdn, constants.SERVICE_KRA) is None:
            analysis.findings.append(_warning(
                NGMIG_KRA_ROLE_ENTRY,
                "the KRA is configured locally but cn=KRA,cn=%s,cn=masters "
                "does not exist; only the CA role is marked ngCA" % fqdn))
        else:
            analysis.ng_services = (constants.SERVICE_CA,
                                    constants.SERVICE_KRA)
    if facts.rsn_version == 3:
        analysis.findings.append(_info(
            NGMIG_RSN, "the realm uses random serial numbers (version 3)"))
    else:
        analysis.findings.append(_warning(
            NGMIG_SEQUENTIAL_SERIALS,
            "the realm uses sequential serial numbers (RSN version %s); "
            "the native CA issues random serials in a disjoint range, "
            "pruning stays off while Dogtag servers exist (ADR-0001 4.4)"
            % facts.rsn_version))
    peers = facts.dogtag_peers(fqdn)
    if peers:
        analysis.findings.append(_warning(
            NGMIG_DOGTAG_PEERS,
            "Dogtag CA servers remain: %s. After the conversion never run "
            "ipa-ca-install or ipa-kra-install on a 4.x server again"
            % ', '.join(peers)))
    master = facts.renewal_master()
    analysis.findings.append(_info(
        NGMIG_RENEWAL_MASTER, "CA renewal master: %s" % (master or 'none')))
    if facts.acme_enabled:
        message = ("ACME is enabled; the native ACME service takes over the "
                   "existing accounts and orders (new accounts are limited "
                   "to RS256/ES256 keys while Dogtag servers exist)")
        if _acme_denies_self():
            # T4-F2: Dogtag validated http-01 against its own addresses
            message += (
                "; unlike Dogtag it refuses http-01 challenges for names "
                "that resolve to this server's own addresses (ACME clients "
                "on the server): allow them with [acme] "
                "validation_allow_networks in %s" % paths.IPA_CA_CONF)
        analysis.findings.append(_warning(NGMIG_ACME_ENABLED, message))
    if state.token_name:
        analysis.findings.append(_warning(
            NGMIG_HSM_MODULE,
            "HSM token %s: the PKCS#11 module must be readable by the "
            "ipaca account" % state.token_name))
    if api.env.ra_plugin not in RA_PLUGINS:
        analysis.findings.append(_warning(
            NGMIG_RA_PLUGIN,
            "ra_plugin=%s in default.conf is none of %s"
            % (api.env.ra_plugin, ', '.join(RA_PLUGINS))))


def _acme_denies_self():
    """Default of ``[acme] validation_deny_self`` (the conversion does
    not write it, Dogtag has no such setting)."""
    option = config_mod.SCHEMA.get('acme', {}).get('validation_deny_self')
    if option is None:
        return False
    return bool(config_mod.parse_bool(option.default))


def _analyse(api, state, timezone, ops):
    analysis = _Analysis()
    findings = analysis.findings
    findings.extend(state.load_findings)
    try:
        analysis.ldap_ops = _ldap_ops_for(api)
        state.ldap_facts(analysis.ldap_ops)
    except (ipa_errors.PublicError, errors.CAError, OSError) as e:
        analysis.ldap_ops = None
        findings.append(_error(NGMIG_DS_UNREACHABLE,
                               "the directory server is not reachable: %s"
                               % e))
    _token_findings(state, analysis)
    if state.ca_cfg is not None:
        master, problem = state.crl_role()
        if problem:
            findings.append(_error(
                NGMIG_CRL_INCONSISTENT,
                "inconsistent CRL generation configuration: %s; run "
                "ipa-crlgen-manage enable or disable on the 4.x server "
                "first" % problem))
        else:
            analysis.crl_master = master
            findings.append(_info(
                NGMIG_CRL_ROLE,
                "this server %s the CRL" % (
                    'generates' if master else 'does not generate')))
        audit = state.ca_cfg.get('log.instance.SignedAudit.logSigning',
                                 'false')
        findings.append(_info(NGMIG_AUDIT,
                              "audit log signing: %s" % audit.lower()))
    if state.kra_installed:
        findings.append(_info(NGMIG_KRA, "the KRA is converted as well"))
        ephemeral = (state.kra_cfg or {}).get('kra.ephemeralRequests')
        if (ephemeral or '').lower() != 'true':
            findings.append(_error(
                NGMIG_KRA_EPHEMERAL,
                "kra.ephemeralRequests is %s in the KRA CS.cfg; the native "
                "KRA keeps no request records (run ipa-server-upgrade of "
                "4.13 first)" % ephemeral))
    if ops.ipaca_ids() == (None, None):
        findings.append(_error(NGMIG_ACCOUNT,
                               "the ipaca account does not exist"))
    if state.facts is not None:
        _ldap_findings(api, state, analysis)
    zone, zone_findings = resolve_timezone(
        analysis.ldap_ops if state.facts is not None else None, timezone,
        host_timezone())
    findings.extend(zone_findings)
    analysis.zone = zone
    if state.dogtag_requests:
        analysis.untrack = list(state.dogtag_requests)
        findings.append(_info(
            NGMIG_REQUESTS,
            "%d certmonger requests of the Dogtag NSS database are "
            "replaced" % len(state.dogtag_requests)))
    leftovers = [p for p in _ng_paths(state.layout) if os.path.lexists(p)]
    if leftovers:
        findings.append(_warning(
            NGMIG_LEFTOVER,
            "native CA files of an interrupted conversion are moved into "
            "the backup: %s" % ', '.join(leftovers)))
    blocked = any(f.blocking for f in findings)
    if not blocked:
        try:
            analysis.values, translation = _translate(
                api, state, zone, state.layout, state.facts)
            findings.extend(translation)
        except (errors.CAValueError, errors.ConfigError) as e:
            findings.append(_error(NGMIG_HSM_UNREACHABLE
                                   if state.token_name else
                                   NGMIG_CSCFG_UNREADABLE,
                                   "CS.cfg cannot be translated: %s" % e))
        try:
            analysis.track = list(ops.tracking_requests(
                state.token_name, state.kra_installed))
        except Exception as e:
            logger.debug("tracking table failed", exc_info=True)
            findings.append(_error(NGMIG_TRACKING_TABLE,
                                   "cannot compute the certmonger tracking "
                                   "table: %s" % e))
    analysis.findings = sort_findings(findings)
    return analysis


def preflight(api, state, timezone=None):
    """Return the :class:`Finding` list of the conversion of *state*.

    Blocking errors: directory server unreachable, CS.cfg or
    ``password.conf`` unreadable, a shared system key or certificate
    missing in the NSS database, the HSM token not reachable, an
    inconsistent CRL generation configuration, ``kra.ephemeralRequests``
    false, no ``ipaca`` account, and R-T1: the stored Dogtag dates use
    another zone than the host and *timezone* was not given. Everything
    else is a warning or an information.
    """
    return _analyse(api, state, timezone, system_operations()).findings


def _ng_paths(layout):
    """Native CA files the conversion creates (leftover check)."""
    return (layout.ca_conf, layout.ca_token_dir, layout.ca_password_conf,
            layout.ca_token_generation, layout.ca_keytab,
            layout.ca_custodia_keys)


def _backup_sources(layout, state):
    files = [layout.ca_cs_cfg, layout.dogtag_password_conf,
             layout.dogtag_server_xml, layout.pki_proxy_conf,
             layout.sysrestore_state, layout.pki_dropin]
    if state.kra_installed:
        files.append(layout.kra_cs_cfg)
    files.extend(layout.acme_files)
    dirs = [layout.dogtag_alias_dir, layout.certmonger_requests_dir,
            layout.certmonger_cas_dir]
    return files, dirs


def _plan_steps(api, state, analysis):
    layout = state.layout
    files, dirs = _backup_sources(layout, state)
    fqdn = api.env.host
    steps = [(STEP_PREFLIGHT, _STEP_TITLES[STEP_PREFLIGHT],
              ['%d findings, %d blocking' % (
                  len(analysis.findings),
                  sum(f.blocking for f in analysis.findings))])]
    steps.append((STEP_BACKUP, _STEP_TITLES[STEP_BACKUP],
                  ['to %s/<UTC timestamp>' % layout.migration_dir] +
                  ['copy %s' % p for p in files + dirs
                   if os.path.lexists(p)]))
    details = ['stop pki-tomcatd@pki-tomcat (%s)' % (
        'running' if state.service.get('running') else 'not running')]
    details += ['stop tracking request %s (%s)' % (
        r.get('id'), r.get('cert_nickname') or
        r.get('cert_storage_location')) for r in analysis.untrack]
    steps.append((STEP_STOP_DOGTAG, _STEP_TITLES[STEP_STOP_DOGTAG],
                  details))
    pins = [n for n in state.password_entries
            if n == 'internal' or n.startswith('hardware-')]
    steps.append((STEP_TOKEN, _STEP_TITLES[STEP_TOKEN], [
        'copy %s to %s' % (layout.dogtag_alias_dir, layout.ca_token_dir),
        'write %s (%s)' % (layout.ca_password_conf, ', '.join(pins)),
        'delete %s from the copy' % constants.SERVER_CERT_NICKNAME,
        'set the system certificate trust flags']))
    config_lines = []
    for section, items in sorted((analysis.values or {}).items()):
        for key, value in sorted(items.items()):
            config_lines.append('[%s] %s = %s' % (section, key, value))
    steps.append((STEP_CONFIG, _STEP_TITLES[STEP_CONFIG],
                  ['write %s' % layout.ca_conf] + config_lines))
    steps.append((STEP_LDAP, _STEP_TITLES[STEP_LDAP], [
        'principal ipa-ca/%s@%s, keytab %s' % (fqdn, api.env.realm,
                                               layout.ca_keytab),
        'Custodia keys %s (cn=ipa-ca,cn=custodia)' % layout.ca_custodia_keys,
        'LDAPI autobind of ipaca, service ACIs, Dogtag indexes',
        'ipaConfigString: ngCA on %s' % ', '.join(
            'cn=%s,cn=%s' % (s, fqdn) for s in analysis.ng_services),
        'nothing is written into o=ipaca']))
    steps.append((STEP_HTTPD, _STEP_TITLES[STEP_HTTPD], [
        'write %s (%s mode), remove %s' % (
            layout.httpd_ipa_ca_conf,
            'generator' if analysis.crl_master else 'redirect',
            layout.pki_proxy_conf),
        'CRL publish directory %s root:ipaca 0775' % layout.publish_dir]))
    steps.append((STEP_SERVICES, _STEP_TITLES[STEP_SERVICES], [
        'sysrestore: move pki-tomcatd to ipa-ca, drop pki_hsm',
        'disable and mask pki-tomcatd@pki-tomcat, remove %s and %s' % (
            layout.pki_dropin, layout.pki_wants_link),
        'enable ipa-ca.service']))
    steps.append((STEP_CERTMONGER, _STEP_TITLES[STEP_CERTMONGER],
                  ['register the renewal helpers'] +
                  ['track %s' % _describe_request(r)
                   for r in analysis.track] +
                  ['restart httpd, start ipa-ca.service',
                   'verify ipa-ca status, getStatus, the RA certificate '
                   'and R-T1']))
    commit = ['sysupgrade ng_ca/dogtag_converted']
    if analysis.crl_master:
        commit.append('crlGenerationMaster on cn=CA,cn=%s and ipa-ca '
                      'crl-generate --takeover' % fqdn)
    steps.append((STEP_COMMIT, _STEP_TITLES[STEP_COMMIT], commit))
    return steps


def _plan_from(api, state, analysis):
    return ConversionPlan(_plan_steps(api, state, analysis),
                          analysis.values,
                          [r.get('id') for r in analysis.untrack],
                          [_describe_request(r) for r in analysis.track],
                          analysis.findings)


def plan(api, state, timezone=None):
    """Return the :class:`ConversionPlan` of *state* (changes nothing)."""
    analysis = _analyse(api, state, timezone, system_operations())
    return _plan_from(api, state, analysis)


# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------

def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


def _chown(path, uid, gid):
    """chown when running as root and the ids are known."""
    if os.geteuid() != 0 or uid is None or gid is None:
        return
    os.chown(path, uid, gid, follow_symlinks=False)


def _makedir(path, mode, uid=None, gid=None):
    """Create *path* with *mode* and owner if missing (existing
    directories, e.g. the ones the RPM ships, are left alone).

    :returns: True when the directory was created
    """
    if os.path.lexists(path):
        if not stat.S_ISDIR(os.stat(path).st_mode):
            raise errors.CAError("%s is not a directory" % path)
        return False
    os.makedirs(path, mode=mode)
    os.chmod(path, mode)
    _chown(path, uid, gid)
    return True


def _copy_file(source, target, mode=None):
    """Copy a regular file with its metadata (atomic rename)."""
    tmp = target + '.ng-migration-tmp'
    shutil.copy2(source, tmp, follow_symlinks=True)
    if mode is not None:
        os.chmod(tmp, mode)
    os.replace(tmp, target)


def _write_private(path, text, mode=0o600):
    tmp = path + '.ng-migration-tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                 mode)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _backup_name(path):
    return os.path.join(FILES_DIR, path.lstrip('/'))


def _file_meta(path):
    info = os.stat(path)
    return [info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)]


#: programs of FreeIPA 4.x that freeipa-ng does not ship any more but that
#: a restored Dogtag systemd drop-in may still run (IR-P5-5)
REMOVED_4X_PROGRAMS = ('/usr/libexec/ipa/ipa-pki-wait-running',)


def _strip_removed_programs(path):
    """Remove the ``Exec*=`` lines of the systemd drop-in *path* that run a
    program of :data:`REMOVED_4X_PROGRAMS` which does not exist: 4.13
    starts ``ipa-pki-wait-running`` after pki-tomcatd, and a failing
    ``ExecStartPost`` would fail the Dogtag start after a rollback.

    :returns: True when the file changed
    """
    try:
        with open(path, encoding='utf-8') as f:
            lines = f.readlines()
    except FileNotFoundError:
        return False
    kept = []
    for line in lines:
        key, sep, value = line.partition('=')
        if sep and key.strip().startswith('Exec'):
            program = value.strip().lstrip('-@:+!').split(None, 1)
            if (program and program[0] in REMOVED_4X_PROGRAMS
                    and not os.path.exists(program[0])):
                logger.info("dropping %s from %s (not part of freeipa-ng)",
                            line.strip(), path)
                continue
        kept.append(line)
    if kept == lines:
        return False
    with open(path, 'w', encoding='utf-8') as f:
        f.writelines(kept)
    return True


def repair_dogtag_dropin(ops=None):
    """Keep a Dogtag CA that waits for its conversion startable (T4-F5).

    The freeipa-ng packages remove ``/usr/libexec/ipa/ipa-pki-wait-running``
    while the 4.13 drop-in of ``pki-tomcatd@pki-tomcat`` still runs it as
    ``ExecStartPost``: until the conversion commits (it removes the
    drop-in), every start of Dogtag would fail with 203/EXEC, also when the
    conversion is blocked by a preflight error or ``ipa-server-upgrade``
    fails before its CA step. The dead ``Exec*=`` lines are removed with
    :func:`_strip_removed_programs` and systemd is reloaded. This is the
    only change made before the conversion (also by the dry run); it is
    idempotent and does nothing while the 4.x program exists.

    :returns: True when the drop-in changed
    """
    layout = current_layout()
    if (_converted(layout) or not os.path.isfile(layout.ca_cs_cfg)
            or not os.path.isfile(layout.pki_dropin)):
        return False
    try:
        changed = _strip_removed_programs(layout.pki_dropin)
    except OSError as e:
        logger.warning("cannot repair %s: %s", layout.pki_dropin, e)
        return False
    if not changed:
        return False
    logger.info("removed the programs freeipa-ng does not ship from %s "
                "so that pki-tomcatd stays startable until the conversion",
                layout.pki_dropin)
    try:
        (ops or system_operations()).daemon_reload()
    except Exception as e:
        logger.warning("systemctl daemon-reload failed: %s", e)
    return True


def _restore_path_file(backup_dir, relative, target, meta=None):
    """Copy a backed up file back with its original owner and mode."""
    source = os.path.join(backup_dir, relative)
    directory = os.path.dirname(target)
    if not os.path.isdir(directory):
        os.makedirs(directory, mode=0o755)
    _copy_file(source, target)
    if meta:
        uid, gid, mode = meta
        os.chmod(target, mode)
        if os.geteuid() == 0:
            os.chown(target, uid, gid)


def _dir_snapshot(directory):
    """``{name: bytes}`` of the regular files of *directory*."""
    result = {}
    if not os.path.isdir(directory):
        return result
    for name in os.listdir(directory):
        path = os.path.join(directory, name)
        if os.path.isfile(path) and not os.path.islink(path):
            with open(path, 'rb') as f:
                result[name] = f.read()
    return result


def _manifests(layout):
    """``[(backup_dir, manifest)]`` of earlier conversions, newest first."""
    result = []
    try:
        names = sorted(os.listdir(layout.migration_dir), reverse=True)
    except FileNotFoundError:
        return result
    for name in names:
        directory = os.path.join(layout.migration_dir, name)
        try:
            result.append((directory, _read_manifest(directory)))
        except (OSError, ValueError, errors.CAValueError) as e:
            logger.debug("no conversion manifest in %s: %s", directory, e)
    return result


def _interrupted(layout):
    """Backups of conversions that neither committed nor rolled back
    (``ipa-server-upgrade`` was killed)."""
    return [d for d, m in _manifests(layout)
            if not m.get('committed') and not m.get('rolled_back')]


# ---------------------------------------------------------------------------
# Conversion
# ---------------------------------------------------------------------------

class _Conversion:
    """Runs steps 2-10 of a conversion that passed preflight."""

    def __init__(self, api, fstore, sstore, state, analysis, conversion_plan,
                 ops):
        self.api = api
        self.fstore = fstore
        self.sstore = sstore
        self.state = state
        self.layout = state.layout
        self.analysis = analysis
        self.plan = conversion_plan
        self.ops = ops
        self.ldap = analysis.ldap_ops
        self.fqdn = api.env.host
        self.now = _utc_now()
        self.timestamp = self.now.strftime('%Y%m%dT%H%M%SZ')
        self.backup_dir = None
        self.manifest = None
        self.config = None
        self.uid, self.gid = ops.ipaca_ids()

    # -- manifest -----------------------------------------------------------

    def _save_manifest(self):
        _write_private(os.path.join(self.backup_dir, MANIFEST_FILE),
                       json.dumps(self.manifest, indent=2, sort_keys=True))

    def _flag(self, name):
        """Record *name* before the action it names (rollback input)."""
        self.manifest[name] = True
        self._save_manifest()

    def _created(self, path):
        if path not in self.manifest['created_paths']:
            self.manifest['created_paths'].append(path)
            self._save_manifest()

    # -- step 2 -------------------------------------------------------------

    def _make_backup_dir(self):
        _makedir(self.layout.migration_dir, 0o700, 0, 0)
        name = self.timestamp
        for counter in range(100):
            candidate = os.path.join(self.layout.migration_dir, name)
            try:
                os.mkdir(candidate, 0o700)
            except FileExistsError:
                name = '%s-%d' % (self.timestamp, counter + 1)
                continue
            os.chmod(candidate, 0o700)
            return candidate
        raise errors.CAError("cannot create a backup directory below %s"
                             % self.layout.migration_dir)

    def _backup(self):
        layout = self.layout
        files, dirs = _backup_sources(layout, self.state)
        for path in files:
            if not os.path.lexists(path):
                self.manifest['absent'].append(path)
                continue
            relative = _backup_name(path)
            target = os.path.join(self.backup_dir, relative)
            os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
            _copy_file(path, target)
            self.manifest['backup'][path] = relative
            self.manifest['meta'][path] = _file_meta(path)
        for path in dirs:
            relative = _backup_name(path.rstrip('/'))
            target = os.path.join(self.backup_dir, relative)
            os.makedirs(target, mode=0o700, exist_ok=True)
            entries = {}
            if os.path.isdir(path):
                for name in sorted(os.listdir(path)):
                    source = os.path.join(path, name)
                    if os.path.isfile(source) and \
                            not os.path.islink(source):
                        _copy_file(source, os.path.join(target, name))
                        entries[name] = _file_meta(source)
            self.manifest['dirs'][path] = {'backup': relative,
                                           'files': entries}
        if os.path.isdir(layout.publish_dir):
            self.manifest['meta'][layout.publish_dir] = _file_meta(
                layout.publish_dir)
        link = layout.pki_wants_link
        if os.path.islink(link):
            self.manifest['links'][link] = os.readlink(link)
        else:
            self.manifest['absent'].append(link)
        leftovers = [p for p in _ng_paths(layout) if os.path.lexists(p)]
        for path in leftovers:
            target = os.path.join(self.backup_dir, LEFTOVER_DIR,
                                  path.lstrip('/'))
            os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
            shutil.move(path, target)
            logger.warning("moved the leftover %s to %s", path, target)
        _write_private(os.path.join(self.backup_dir, PLAN_FILE),
                       self.plan.render())

    # -- step 3 -------------------------------------------------------------

    def _stop_dogtag(self):
        self._flag('dogtag_stopped')
        if self.state.service.get('running'):
            self.ops.stop_dogtag()
        if not self.ops.certmonger_running():
            self.ops.start_certmonger()
        self._flag('certmonger_changed')
        for request in self.analysis.untrack:
            self.ops.stop_tracking(request.get('id'))
            self.manifest['untracked'].append(request.get('id'))
            self._save_manifest()

    # -- step 4 -------------------------------------------------------------

    def _copy_token(self):
        layout = self.layout
        uid, gid = self.uid, self.gid
        for path, owner in ((layout.ca_conf_dir, 0),
                            (layout.ca_state_dir, uid),
                            (layout.ca_log_dir, uid)):
            if _makedir(path, 0o750, owner, gid):
                self._created(path)
        if _makedir(layout.ca_run_dir, 0o750, uid, gid):
            self._created(layout.ca_run_dir)
        if _makedir(layout.ca_token_dir, 0o750, uid, gid):
            self._created(layout.ca_token_dir)
        for name in NSS_DB_FILES:
            source = os.path.join(layout.dogtag_alias_dir, name)
            target = os.path.join(layout.ca_token_dir, name)
            if not os.path.exists(source):
                if name == 'pkcs11.txt':
                    continue
                raise errors.CAError("%s is missing" % source)
            self._created(target)
            _copy_file(source, target, 0o600)
            _chown(target, uid, gid)
        from ipaserver.ca.token import nss
        passwords = self.state.token_passwords()
        self._created(layout.ca_password_conf)
        nss.write_password_conf(layout.ca_password_conf, passwords)
        _chown(layout.ca_password_conf, uid, gid)
        if constants.SERVER_CERT_NICKNAME in self.state.token.certs:
            self.ops.nssdb_delete(layout.ca_token_dir, passwords,
                                  constants.SERVER_CERT_NICKNAME)
        if self.state.token_name is None:
            for nickname in install.shared_nicknames(
                    kra=self.state.kra_installed):
                self.ops.set_trust(layout.ca_token_dir,
                                   layout.ca_password_conf, nickname)
        self.config = config_mod.load_config(
            None, default_conf=None, overrides=self.analysis.values)
        self._created(layout.ca_token_generation)
        install.bump_token_generation(self.config)
        for path in (layout.ca_state_dir, layout.ca_token_dir,
                     layout.ca_password_conf, layout.ca_token_generation,
                     layout.ca_log_dir, layout.ca_conf_dir):
            self.ops.restore_context(path)
        for name in NSS_DB_FILES:
            target = os.path.join(layout.ca_token_dir, name)
            if os.path.exists(target):
                self.ops.restore_context(target)

    # -- step 5 -------------------------------------------------------------

    def _write_config(self):
        self._created(self.layout.ca_conf)
        self.config = install.write_config(self.analysis.values,
                                           path=self.layout.ca_conf)
        self.ops.restore_context(self.layout.ca_conf)

    # -- step 6 -------------------------------------------------------------

    def _configure_ldap(self):
        layout = self.layout
        ldap_ops = self.ldap
        principal = ldap_ops.principal
        created = self.manifest['ldap']
        if not ldap_ops.principal_exists():
            created['principal'] = True
            self._save_manifest()
            self.ops.add_principal(principal)
            ldap_ops.move_principal(principal)
        self._created(layout.ca_keytab)
        self.ops.create_keytab(layout.ca_keytab, principal)
        os.chmod(layout.ca_keytab, 0o600)
        _chown(layout.ca_keytab, self.uid, self.gid)
        ldap_ops.ensure_custodia_container()
        created['kem_keys'] = True
        self._created(layout.ca_custodia_keys)
        self.ops.generate_kem_keys(layout.ca_custodia_keys)
        os.chmod(layout.ca_custodia_keys, 0o600)
        _chown(layout.ca_custodia_keys, self.uid, self.gid)
        for path in (layout.ca_keytab, layout.ca_custodia_keys):
            self.ops.restore_context(path)
        if not ldap_ops.autobind_exists():
            created['autobind'] = True
            self._save_manifest()
        ldap_ops.configure_autobind(self.uid, self.gid)
        ldap_ops.install_acis()
        ldap_ops.add_ca_server_member()
        ldap_ops.create_indexes()
        services = list(self.analysis.ng_services)
        created['ng_markers'] = services
        self._save_manifest()
        ldap_ops.mark_ng(services)

    # -- step 7 -------------------------------------------------------------

    def _configure_httpd(self):
        self._flag('httpd_configured')
        self.ops.configure_httpd(self.fqdn, bool(self.analysis.crl_master))
        self.ops.setup_publish_dir(self.layout.publish_dir)

    # -- step 8 -------------------------------------------------------------

    def _switch_services(self):
        layout = self.layout
        current = sysrestore.StateFile(layout.sysrestore_dir)
        saved = {module: dict(current.modules.get(module, {}))
                 for module in DOGTAG_SYSRESTORE_MODULES}
        self.manifest['sysrestore'] = saved
        self._save_manifest()
        sstore = self.sstore
        for module, values in saved.items():
            for key in list(values):
                sstore.delete_state(module, key)
        sstore.backup_state(SYSRESTORE_MODULE, 'installed', True)
        sstore.backup_state(SYSRESTORE_MODULE, 'enabled',
                            bool(self.state.service.get('enabled')))
        if self.state.kra_installed:
            sstore.backup_state(SYSRESTORE_MODULE, 'kra_installed', True)
        sstore.backup_state(SYSRESTORE_MODULE, 'converted_from_dogtag',
                            self.now.strftime('%Y-%m-%dT%H:%M:%SZ'))
        self._flag('dogtag_disabled')
        self.ops.disable_dogtag()
        if os.path.islink(layout.pki_wants_link):
            os.unlink(layout.pki_wants_link)
        if os.path.lexists(layout.pki_dropin):
            os.unlink(layout.pki_dropin)
        self.ops.mask_dogtag()
        self.ops.daemon_reload()
        # like a fresh install, ipactl starts ipa-ca from cn=masters after
        # dirsrv; a systemd-enabled unit would start at boot before the
        # directory server instance runs
        self._flag('ipa_ca_enabled')
        self.ops.disable_ipa_ca()

    # -- step 9 -------------------------------------------------------------

    def _track_and_start(self):
        ops = self.ops
        self._flag('certmonger_changed')
        ops.configure_renewal_helpers()
        # computed again: the rows carry the PIN of the token written in
        # step 4 (the plan was computed before it existed)
        for request in ops.tracking_requests(self.state.token_name,
                                             self.state.kra_installed):
            ops.ensure_tracking(request)
        # an expired RA certificate (or CA system certificate) would keep
        # the converted server from talking to its own CA, and the 4.x
        # ipa-cert-fix is gone with the Dogtag packages
        renewed = ops.renew_expired_system_certs()
        if renewed:
            logger.warning("renewed expired certificates during the "
                           "conversion: %s", ', '.join(renewed))
        self._flag('ipa_ca_started')
        ops.restart_httpd()
        ops.start_ipa_ca()
        self._verify()

    def _verify(self):
        ops = self.ops
        problems = []
        rc, out, err = ops.run_ipa_ca(['status', '--json'])
        report = {}
        with contextlib.suppress(ValueError):
            report = json.loads(out or '{}')
        if rc != 0 or not report.get('healthy'):
            problems.append('ipa-ca status reports an unhealthy CA (exit '
                            '%d): %s' % (rc, (err or out or '').strip()[:400]))
        status = ops.ca_status(self.fqdn)
        if status != 'running':
            problems.append('getStatus answers %r instead of running'
                            % status)
        try:
            ops.check_ra_certificate(self.api, self.layout.ra_agent_pem)
        except Exception as e:
            problems.append('the framework cannot read the RA certificate '
                            'from the native CA: %s' % e)
        rc, out, err = ops.run_ipa_ca(['timezone-check', '--json'])
        if rc != 0:
            problems.append('ipa-ca timezone-check failed (R-T1): %s'
                            % (out or err or '').strip()[:400])
        if problems:
            raise errors.CAError('; '.join(problems))

    # -- step 10 ------------------------------------------------------------

    def _commit(self):
        """Step 10; never rolled back. Returns remedy lines."""
        self._flag('committed')
        upgrade = sysrestore.StateFile(self.layout.sysupgrade_dir,
                                       'sysupgrade.state')
        upgrade.backup_state(SYSUPGRADE_SECTION, 'dogtag_converted', True)
        upgrade.backup_state(SYSUPGRADE_SECTION, 'conversion_backup',
                             self.backup_dir)
        upgrade.backup_state(SYSUPGRADE_SECTION, 'lwca_tracking_removed',
                             True)
        remedy = []
        if self.analysis.crl_master:
            try:
                self.ldap.set_crl_generation_master(True)
            except Exception as e:
                logger.error("cannot set crlGenerationMaster: %s", e,
                             exc_info=True)
                remedy.append('cannot set crlGenerationMaster on this '
                              'server: %s' % e)
            else:
                rc, out, err = self.ops.run_ipa_ca(
                    ['crl-generate', '--takeover'])
                if rc != 0:
                    remedy.append('ipa-ca crl-generate --takeover failed: %s'
                                  % (err or out or '').strip()[:400])
            if remedy:
                remedy.append('check "ipa-ca crl-status" and run '
                              '"ipa-crlgen-manage enable" on this server '
                              '(R-C2)')
        return remedy

    def _report(self, remedy):
        lines = ['Dogtag to native CA conversion of %s: committed'
                 % self.fqdn, 'Backup: %s' % self.backup_dir, '']
        warnings = [f for f in self.plan.findings
                    if f.severity == SEVERITY_WARNING]
        if warnings:
            lines.append('Warnings:')
            lines.extend('  %s' % (f,) for f in warnings)
            lines.append('')
        if remedy:
            lines.append('CRL generation needs attention:')
            lines.extend('  %s' % r for r in remedy)
            lines.append('')
        lines.append('Next steps:')
        lines.append('  ipa-healthcheck --failures-only')
        lines.append("  dnf remove 'idm-pki-*' python3-idm-pki   "
                     "(RPM installations, after the validation)")
        lines.append('  remove %s after the validation (it holds a copy of '
                     'the CA keys)' % self.backup_dir)
        facts = self.state.facts
        peers = facts.dogtag_peers(self.fqdn) if facts else []
        if peers:
            lines.append('')
            lines.append('Dogtag CA servers remain: %s' % ', '.join(peers))
            lines.append('  Never run ipa-ca-install or ipa-kra-install on '
                         'a 4.x server again (doc/ng/migration.md).')
        text = '\n'.join(lines) + '\n'
        _write_private(os.path.join(self.backup_dir, REPORT_FILE), text)
        return text

    # -- driver -------------------------------------------------------------

    def execute(self):
        self.backup_dir = self._make_backup_dir()
        self.manifest = {
            'version': MANIFEST_VERSION, 'fqdn': self.fqdn,
            'timestamp': self.timestamp, 'steps_done': [],
            'backup': {}, 'meta': {}, 'dirs': {}, 'links': {},
            'absent': [], 'created_paths': [], 'untracked': [],
            'ldap': {},
            'services': {
                'dogtag': dict(self.state.service),
                'httpd_running': bool(self.ops.httpd_running()),
                'certmonger_running': bool(self.ops.certmonger_running()),
            },
            'crl_master': bool(self.analysis.crl_master),
            'committed': False,
        }
        self._save_manifest()
        steps = ((STEP_BACKUP, self._backup),
                 (STEP_STOP_DOGTAG, self._stop_dogtag),
                 (STEP_TOKEN, self._copy_token),
                 (STEP_CONFIG, self._write_config),
                 (STEP_LDAP, self._configure_ldap),
                 (STEP_HTTPD, self._configure_httpd),
                 (STEP_SERVICES, self._switch_services),
                 (STEP_CERTMONGER, self._track_and_start))
        current = None
        try:
            for number, method in steps:
                current = number
                logger.info("[%d/%d] %s", number, STEP_COMMIT,
                            _STEP_TITLES[number])
                self.ops.begin_step(number)
                method()
                self.manifest['steps_done'].append(number)
                self._save_manifest()
                self.ops.end_step(number)
        except Exception as e:
            logger.error("conversion step %d (%s) failed: %s", current,
                         _STEP_TITLES[current], e, exc_info=True)
            problems = rollback(self.api, self.fstore, self.sstore,
                                self.backup_dir)
            message = ("conversion step %d (%s) failed: %s; the Dogtag CA "
                       "was restored from %s" % (current,
                                                 _STEP_TITLES[current], e,
                                                 self.backup_dir))
            if problems:
                message += ('; the rollback needs manual repair: %s'
                            % '; '.join(problems))
            finding = _error(NGMIG_STEP_FAILED, message)
            raise ConversionError([finding], report=message,
                                  backup_dir=self.backup_dir) from e
        logger.info("[%d/%d] %s", STEP_COMMIT, STEP_COMMIT,
                    _STEP_TITLES[STEP_COMMIT])
        remedy = self._commit()
        report = self._report(remedy)
        warnings = [f for f in self.plan.findings
                    if f.severity == SEVERITY_WARNING]
        return ConversionResult(self.backup_dir, self.plan.steps, warnings,
                                report)


def convert(api, fstore, sstore, timezone=None, dry_run=False):
    """Convert the local Dogtag CA to the native CA.

    A conversion that was interrupted (``ipa-server-upgrade`` killed) is
    rolled back first.

    :param fstore: installer file store (the conversion keeps its own
        backup and records no file there)
    :param sstore: installer sysrestore state (module ``pki-tomcatd`` is
        moved to ``ipa-ca``)
    :param timezone: IANA zone of the stored Dogtag dates, overriding the
        detection (``--dogtag-timezone``)
    :param dry_run: only preflight and plan, change nothing
    :returns: :class:`ConversionResult`, or None without a Dogtag CA
    :raises ConversionError: on blocking findings or a rolled back step
    """
    layout = current_layout()
    interrupted = [] if _converted(layout) else _interrupted(layout)
    if interrupted and not dry_run:
        for backup_dir in interrupted:
            logger.warning("rolling back the interrupted conversion in %s",
                           backup_dir)
            problems = rollback(api, fstore, sstore, backup_dir)
            if problems:
                raise ConversionError([_error(
                    NGMIG_INTERRUPTED,
                    "the interrupted conversion in %s could not be rolled "
                    "back: %s" % (backup_dir, '; '.join(problems)))],
                    backup_dir=backup_dir)
    state = detect()
    if state is None:
        return None
    ops = system_operations()
    # before the preflight: a blocked conversion must not leave a Dogtag
    # CA behind that cannot start (T4-F5)
    repaired = repair_dogtag_dropin(ops)
    analysis = _analyse(api, state, timezone, ops)
    extra = []
    if interrupted:
        extra.append(_warning(
            NGMIG_INTERRUPTED,
            "the interrupted conversion in %s is rolled back first"
            % ', '.join(interrupted)))
    if repaired:
        extra.append(_info(
            NGMIG_DROPIN_REPAIRED,
            "removed %s from %s so that pki-tomcatd stays startable "
            "until the conversion commits"
            % (', '.join(REMOVED_4X_PROGRAMS), state.layout.pki_dropin)))
    if extra:
        analysis.findings = sort_findings(analysis.findings + extra)
    conversion_plan = _plan_from(api, state, analysis)
    report = conversion_plan.render()
    # the callers print the report on stdout; the log file keeps a copy
    # (logging it at info level showed it twice on the console, T4-F6)
    for line in report.splitlines():
        logger.debug("%s", line)
    blocking = [f for f in analysis.findings if f.blocking]
    if blocking:
        raise ConversionError(blocking, report=report)
    warnings = [f for f in analysis.findings
                if f.severity == SEVERITY_WARNING]
    if dry_run:
        return ConversionResult(None, conversion_plan.steps, warnings,
                                report)
    return _Conversion(api, fstore, sstore, state, analysis,
                       conversion_plan, ops).execute()


# ---------------------------------------------------------------------------
# Rollback
# ---------------------------------------------------------------------------

def _read_manifest(backup_dir):
    path = os.path.join(backup_dir, MANIFEST_FILE)
    with open(path, encoding='utf-8') as f:
        manifest = json.load(f)
    if not isinstance(manifest, dict) or \
            manifest.get('version') != MANIFEST_VERSION:
        raise errors.CAValueError("unsupported conversion manifest %s"
                                  % path)
    return manifest


class _Rollback:
    """Restores the pre-conversion state from a backup directory."""

    def __init__(self, api, sstore, backup_dir, layout, ops):
        self.api = api
        self.sstore = sstore
        self.backup_dir = backup_dir
        self.layout = layout
        self.ops = ops
        self.manifest = _read_manifest(backup_dir)
        self.problems = []

    def _try(self, what, func):
        try:
            func()
        except Exception as e:
            logger.error("rollback: %s failed: %s", what, e, exc_info=True)
            self.problems.append('%s: %s' % (what, e))

    def _stop_ipa_ca(self):
        if self.manifest.get('ipa_ca_started'):
            self.ops.stop_ipa_ca()
        if self.manifest.get('ipa_ca_enabled'):
            self.ops.disable_ipa_ca()

    def _httpd(self):
        if not self.manifest.get('httpd_configured'):
            return
        self.ops.unconfigure_httpd()
        proxy = self.layout.pki_proxy_conf
        relative = self.manifest['backup'].get(proxy)
        if relative:
            _restore_path_file(self.backup_dir, relative, proxy,
                               self.manifest['meta'].get(proxy))
            self.ops.restore_context(proxy)
        publish = self.layout.publish_dir
        meta = self.manifest['meta'].get(publish)
        if meta and os.path.isdir(publish):
            # Dogtag (pkiuser) writes the CRL files through the group
            uid, gid, mode = meta
            os.chmod(publish, mode)
            if os.geteuid() == 0:
                os.chown(publish, uid, gid)

    def _sysrestore(self):
        saved = self.manifest.get('sysrestore')
        if saved is None:
            return
        sstore = self.sstore
        current = sysrestore.StateFile(self.layout.sysrestore_dir)
        for key in list(current.modules.get(SYSRESTORE_MODULE, {})):
            sstore.delete_state(SYSRESTORE_MODULE, key)
        for module, values in saved.items():
            for key, value in values.items():
                if not isinstance(value, (bool, str)):
                    value = str(value)
                sstore.backup_state(module, key, value)

    def _certmonger(self):
        if not self.manifest.get('certmonger_changed'):
            return
        dirs = self.manifest.get('dirs', {})
        changed = []
        for target in (self.layout.certmonger_requests_dir,
                       self.layout.certmonger_cas_dir):
            entry = dirs.get(target)
            if entry is None:
                continue
            source = os.path.join(self.backup_dir, entry['backup'])
            if _dir_snapshot(target) != _dir_snapshot(source):
                changed.append((target, entry))
        was_running = self.manifest['services'].get('certmonger_running')
        if not changed:
            if not was_running and self.ops.certmonger_running():
                self.ops.stop_certmonger()
            return
        self.ops.stop_certmonger()
        for target, entry in changed:
            directory = os.path.realpath(target)
            os.makedirs(directory, exist_ok=True)
            for name in os.listdir(directory):
                path = os.path.join(directory, name)
                if os.path.isfile(path) or os.path.islink(path):
                    os.unlink(path)
            for name, meta in sorted(entry['files'].items()):
                _restore_path_file(self.backup_dir,
                                   os.path.join(entry['backup'], name),
                                   os.path.join(directory, name), meta)
            self.ops.restore_context(directory)
        if was_running:
            self.ops.start_certmonger()

    def _ldap(self):
        created = self.manifest.get('ldap') or {}
        if not created:
            return
        ldap_ops = _ldap_ops_for(self.api)
        markers = created.get('ng_markers')
        if markers:
            ldap_ops.unmark_ng(markers)
        if created.get('kem_keys'):
            self.ops.remove_kem_keys(self.layout.ca_custodia_keys)
        if created.get('autobind'):
            ldap_ops.delete_autobind()
        if created.get('principal'):
            ldap_ops.delete_principal()

    def _local_files(self):
        conf = self.layout.ca_conf
        if os.path.lexists(conf):
            stamp = _utc_now().strftime('%Y%m%dT%H%M%SZ')
            failed = '%s.failed-%s' % (conf, stamp)
            os.replace(conf, failed)
            logger.info("kept the failed configuration as %s", failed)
        created = list(self.manifest.get('created_paths', ()))
        for path in sorted(created, key=len, reverse=True):
            if path == conf:
                continue
            if path == self.layout.ca_conf_dir:
                # keeps ipa-ca.conf.failed-<ts>
                with contextlib.suppress(OSError):
                    os.rmdir(path)
                continue
            if os.path.isdir(path) and not os.path.islink(path):
                # remove only what the conversion created inside
                with contextlib.suppress(OSError):
                    os.rmdir(path)
                if os.path.isdir(path):
                    shutil.rmtree(path)
            elif os.path.lexists(path):
                os.unlink(path)

    def _dogtag(self):
        manifest = self.manifest
        layout = self.layout
        if not (manifest.get('dogtag_stopped') or
                manifest.get('dogtag_disabled')):
            return
        before = manifest['services']['dogtag']
        if manifest.get('dogtag_disabled'):
            if not before.get('masked'):
                self.ops.unmask_dogtag()
            relative = manifest['backup'].get(layout.pki_dropin)
            if relative and not os.path.exists(layout.pki_dropin):
                _restore_path_file(self.backup_dir, relative,
                                   layout.pki_dropin,
                                   manifest['meta'].get(layout.pki_dropin))
                _strip_removed_programs(layout.pki_dropin)
            target = manifest['links'].get(layout.pki_wants_link)
            if target and not os.path.lexists(layout.pki_wants_link):
                os.makedirs(os.path.dirname(layout.pki_wants_link),
                            exist_ok=True)
                os.symlink(target, layout.pki_wants_link)
            self.ops.daemon_reload()
            if before.get('enabled') and not target:
                self.ops.enable_dogtag()
        if manifest.get('httpd_configured') and (
                manifest['services'].get('httpd_running') or
                self.ops.httpd_running()):
            self.ops.restart_httpd()
        if before.get('running'):
            self.ops.start_dogtag()

    def run(self):
        if self.manifest.get('committed'):
            raise errors.CAValueError("the conversion in %s was committed; "
                                      "it cannot be rolled back"
                                      % self.backup_dir)
        self._try('stop ipa-ca.service', self._stop_ipa_ca)
        self._try('restore the httpd configuration', self._httpd)
        self._try('restore sysrestore', self._sysrestore)
        self._try('restore the certmonger requests', self._certmonger)
        self._try('remove the ngCA markers and the ipa-ca identity',
                  self._ldap)
        self._try('remove the native CA files', self._local_files)
        self._try('restore pki-tomcatd', self._dogtag)
        self.manifest['rolled_back'] = True
        self.manifest['rollback_problems'] = list(self.problems)
        try:
            _write_private(os.path.join(self.backup_dir, MANIFEST_FILE),
                           json.dumps(self.manifest, indent=2,
                                      sort_keys=True))
        except OSError as e:
            self.problems.append('cannot update the manifest: %s' % e)
        return self.problems


def rollback(api, fstore, sstore, backup_dir):
    """Undo steps 2-9 of a conversion from *backup_dir*.

    Restores the httpd file, sysrestore, the certmonger requests and CA
    helper definitions, removes the ``ngCA`` markers and the ``ipa-ca``
    service identity the conversion created, keeps the written
    ``ipa-ca.conf`` as ``ipa-ca.conf.failed-<ts>``, removes the native
    token copy, and unmasks, enables and starts ``pki-tomcatd@pki-tomcat``
    as it was. Every action is attempted; failures are returned.

    :param fstore: installer file store (no conversion file is recorded
        there, so nothing is restored from it)
    :returns: list of problem descriptions (empty: fully restored)
    :raises CAValueError: for a committed conversion
    """
    return _Rollback(api, sstore, backup_dir, current_layout(),
                     system_operations()).run()


# ---------------------------------------------------------------------------
# Side effects
# ---------------------------------------------------------------------------

class _CertutilTrust:
    """Token adapter for :func:`ipaserver.ca.install.set_system_trust` that
    sets NSS trust flags with ``certutil`` (no PKCS#11 module is loaded
    into ``ipa-server-upgrade``)."""

    def __init__(self, dbdir, password_file):
        self.dbdir = dbdir
        self.password_file = password_file

    def set_trust(self, nickname, flags):
        from ipaserver.ca.token import nss
        nss.set_trust(self.dbdir, nickname, flags, self.password_file)


class SystemOperations:
    """Services, certmonger, Kerberos, NSS tools and ``ipa-ca`` calls."""

    # -- progress -----------------------------------------------------------

    def begin_step(self, number):
        """Called before conversion step *number* (2-9)."""
        logger.debug("conversion step %d starts", number)

    def end_step(self, number):
        """Called after conversion step *number* succeeded."""
        logger.debug("conversion step %d done", number)

    # -- accounts and files -------------------------------------------------

    def ipaca_ids(self):
        """``(uid, gid)`` of the ipaca account or ``(None, None)``."""
        try:
            uid = pwd.getpwnam(constants.IPA_CA_UNIX_USER).pw_uid
            gid = grp.getgrnam(constants.IPA_CA_UNIX_GROUP).gr_gid
        except KeyError:
            return None, None
        return uid, gid

    def restore_context(self, path):
        """restorecon *path*."""
        from ipaplatform.tasks import tasks
        tasks.restore_context(path)

    def daemon_reload(self):
        """systemctl daemon-reload."""
        from ipaplatform.tasks import tasks
        tasks.systemd_daemon_reload()

    # -- services -----------------------------------------------------------

    @staticmethod
    def _service(name):
        from ipalib import api
        from ipaplatform import services
        return services.service(name, api)

    def _dogtag(self, action):
        from ipapython import ipautil
        service = self._service(DOGTAG_SERVICE)
        try:
            getattr(service, action)(DOGTAG_INSTANCE)
        except ipautil.CalledProcessError as e:
            # the unit file is gone in the ng container image
            logger.warning("%s of pki-tomcatd@pki-tomcat failed: %s",
                           action, e)

    def dogtag_service_state(self, layout):
        """``{'running', 'enabled', 'masked'}`` of pki-tomcatd."""
        service = self._service(DOGTAG_SERVICE)
        state = {'running': False, 'enabled': False, 'masked': False}
        queries = (('running', lambda: service.is_running(DOGTAG_INSTANCE,
                                                          wait=False)),
                   ('enabled', lambda: service.is_enabled(DOGTAG_INSTANCE)),
                   ('masked', lambda: service.is_masked(DOGTAG_INSTANCE)))
        for key, query in queries:
            try:
                state[key] = bool(query())
            except Exception as e:
                logger.debug("pki-tomcatd %s: %s", key, e)
        if os.path.islink(layout.pki_wants_link):
            state['enabled'] = True
        return state

    def stop_dogtag(self):
        """Stop pki-tomcatd@pki-tomcat."""
        self._dogtag('stop')

    def start_dogtag(self):
        """Start pki-tomcatd@pki-tomcat (rollback).

        The freeipa-ng container image has no pki-tomcatd unit: the start
        fails with a warning there, and the way back to Dogtag is the
        ``/data`` snapshot (container/README-ng.md).
        """
        self._dogtag('start')

    def disable_dogtag(self):
        """Disable pki-tomcatd@pki-tomcat."""
        self._dogtag('disable')

    def enable_dogtag(self):
        """Enable pki-tomcatd@pki-tomcat."""
        self._dogtag('enable')

    def mask_dogtag(self):
        """Mask pki-tomcatd@pki-tomcat."""
        self._service(DOGTAG_SERVICE).mask(DOGTAG_INSTANCE)

    def unmask_dogtag(self):
        """Unmask pki-tomcatd@pki-tomcat."""
        self._service(DOGTAG_SERVICE).unmask(DOGTAG_INSTANCE)

    def enable_ipa_ca(self):
        """Enable ipa-ca.service."""
        self._service(IPA_CA_SERVICE).enable()

    def disable_ipa_ca(self):
        """Disable ipa-ca.service."""
        self._service(IPA_CA_SERVICE).disable()

    def start_ipa_ca(self):
        """Start ipa-ca.service (waits for getStatus, D-INT-1)."""
        self._service(IPA_CA_SERVICE).start()

    def stop_ipa_ca(self):
        """Stop ipa-ca.service."""
        self._service(IPA_CA_SERVICE).stop()

    def httpd_running(self):
        """True when httpd runs."""
        from ipaplatform import services
        return services.knownservices.httpd.is_running()

    def restart_httpd(self):
        """Restart httpd."""
        from ipaplatform import services
        services.knownservices.httpd.restart()

    # -- certmonger ---------------------------------------------------------

    def certmonger_running(self):
        """True when certmonger runs."""
        from ipaplatform import services
        return services.knownservices.certmonger.is_running()

    def start_certmonger(self):
        """Start certmonger."""
        from ipaplatform import services
        services.knownservices.certmonger.start()

    def stop_certmonger(self):
        """Stop certmonger."""
        from ipaplatform import services
        services.knownservices.certmonger.stop()

    def stop_tracking(self, request_id):
        """Stop the certmonger request *request_id*."""
        from ipalib.install import certmonger
        certmonger.stop_tracking(request_id=request_id)

    def ensure_tracking(self, request):
        """Track *request* (``start_tracking`` keywords) unless an equal
        request exists; a request for the same certificate with other
        parameters is replaced. Returns True when tracking was added."""
        from ipalib.install import certmonger
        from ipaserver.install.server.upgrade import (
            tracking_criteria, tracking_location)
        if certmonger.get_request_id(tracking_criteria(request)):
            return False
        existing = certmonger.get_request_id(tracking_location(request))
        if existing:
            certmonger.stop_tracking(request_id=existing)
        certmonger.start_tracking(**request)
        return True

    def configure_renewal_helpers(self):
        """Register the three ``dogtag-ipa-ca-renew-agent*`` CAs."""
        from ipaserver.install import cainstance
        cainstance.configure_certmonger_renewal_helpers()

    def tracking_requests(self, token_name, kra):
        """The CA (and KRA) rows of the tracking table (D-INT-4)."""
        from ipaserver.install import cainstance
        requests = list(cainstance.ca_tracking_requests(token_name))
        if kra:
            from ipaserver.install import krainstance
            requests.extend(krainstance.kra_tracking_requests(token_name))
        return requests

    # -- httpd --------------------------------------------------------------

    def configure_httpd(self, fqdn, crl_generator):
        """Write ``ipa-ca.conf`` for httpd, remove ``ipa-pki-proxy.conf``."""
        from ipaserver.install import httpinstance
        httpinstance.configure_ipa_ca_httpd(fqdn, crl_generator)

    def unconfigure_httpd(self):
        """Remove the httpd files of the native CA and Dogtag."""
        from ipaserver.install import httpinstance
        httpinstance.unconfigure_ipa_ca_httpd()

    def setup_publish_dir(self, path):
        """CRL publish directory 0775 root:ipaca."""
        install.setup_crl_publish_dir(path)

    # -- Kerberos and Custodia ----------------------------------------------

    def add_principal(self, principal):
        """kadmin.local addprinc -randkey.

        kadmin.local exits 0 also when the KDB refuses the principal, so
        its error output decides.
        """
        from ipaserver.install import installutils
        result = installutils.kadmin_addprinc(principal)
        err = (result.error_output or '').strip()
        if 'error' in err.lower():
            raise RuntimeError('kadmin.local could not create %s: %s'
                               % (principal, err.splitlines()[-1]))

    def create_keytab(self, path, principal):
        """kadmin.local ktadd into *path*."""
        from ipaserver.install import installutils
        installutils.create_keytab(path, principal)

    def generate_kem_keys(self, path):
        """KEM keys of ``ipa-ca/<fqdn>`` (``cn=ipa-ca,cn=custodia``)."""
        from ipaserver.secrets.kem import IPAKEMKeys
        IPAKEMKeys({'server_keys': path}).generate_keys(
            constants.IPA_CA_SERVICE_NAME)

    def remove_kem_keys(self, path):
        """Remove the KEM keys of ``ipa-ca/<fqdn>`` (file and LDAP)."""
        from ipaserver.secrets.kem import IPAKEMKeys
        IPAKEMKeys({'server_keys': path}).remove_keys(
            constants.IPA_CA_SERVICE_NAME)

    # -- NSS ----------------------------------------------------------------

    def nssdb_listing(self, dbdir, passwords, token_name=None):
        """:class:`TokenListing` of an NSS database (read-only)."""
        from ipapython import certdb, ipautil
        from ipaserver.ca.token import nss
        try:
            with nss.tool_password_file(passwords) as pwfile:
                db = certdb.NSSDatabase(nssdir=dbdir, dbtype='sql',
                                        pwd_file=pwfile, token=token_name)
                certs = {}
                result = db.run_certutil(['-L'], capture_output=True)
                for line in result.output.splitlines():
                    match = certdb.CERT_RE.match(line)
                    if match:
                        nick = match.group('nick')
                        if token_name and nick.startswith(token_name + ':'):
                            nick = nick[len(token_name) + 1:]
                        certs[nick] = match.group('flags')
                keys = set()
                for _slot, _algo, _keyid, nick in db.list_keys():
                    keys.add(nick.split(':', 1)[1] if ':' in nick
                             else nick)
        except (ipautil.CalledProcessError, OSError, errors.CAError) as e:
            return TokenListing({}, frozenset(), str(e))
        return TokenListing(certs, frozenset(keys), None)

    def nssdb_delete(self, dbdir, passwords, nickname):
        """Delete certificate and key *nickname* (``certutil -F``)."""
        from ipapython import certdb
        from ipaserver.ca.token import nss
        with nss.tool_password_file(passwords) as pwfile:
            db = certdb.NSSDatabase(nssdir=dbdir, dbtype='sql',
                                    pwd_file=pwfile)
            db.delete_key_and_cert(nickname)

    def set_trust(self, dbdir, password_file, nickname):
        """Dogtag trust flags of a system certificate."""
        install.set_system_trust(_CertutilTrust(dbdir, password_file),
                                 nickname)

    # -- native CA ----------------------------------------------------------

    def run_ipa_ca(self, args):
        """Run ``ipa-ca`` (it drops root itself); ``(rc, out, err)``."""
        from ipapython import ipautil
        result = ipautil.run([paths.IPA_CA_TOOL] + list(args),
                             raiseonerr=False, capture_output=True,
                             capture_error=True)
        return result.returncode, result.output, result.error_output

    def ca_status(self, fqdn):
        """``getStatus`` of the CA served by httpd (port 80)."""
        from ipapython import dogtag
        return dogtag.ca_status(fqdn)

    def renew_expired_system_certs(self):
        """Renew expired CA system and RA certificates with the token
        before ipa-ca starts (``ipa_cert_fix.renew_expired_for_conversion``).

        :returns: the renewed nicknames
        """
        from ipaserver.install import ipa_cert_fix
        return ipa_cert_fix.renew_expired_for_conversion()

    def check_ra_certificate(self, api, ra_pem):
        """Read the RA certificate through the framework's RA backend.

        :raises CAError: when the CA returns another certificate
        """
        from ipalib import x509
        cert = x509.load_certificate_from_file(ra_pem)
        result = api.Backend.ra.get_certificate(str(cert.serial_number))
        served = base64.b64decode(result['certificate'])
        if served != cert.public_bytes(x509.Encoding.DER):
            raise errors.CAError("the CA returned another certificate for "
                                 "serial %d" % cert.serial_number)


def system_operations():
    """The :class:`SystemOperations` used by the conversion."""
    return SystemOperations()


class LDAPOperations:
    """LDAP reads and writes of the conversion (never ``o=ipaca``).

    :param conn: ``ipapython.ipaldap.LDAPClient`` bound as root (LDAPI
        autobind, the ``ipa-server-upgrade`` connection)
    """

    def __init__(self, conn, basedn, realm, fqdn):
        self.conn = conn
        self.basedn = DN(basedn)
        self.realm = realm
        self.fqdn = fqdn

    @property
    def principal(self):
        """``ipa-ca/<fqdn>@REALM``."""
        return '%s/%s@%s' % (constants.IPA_CA_SERVICE_NAME, self.fqdn,
                             self.realm)

    @property
    def principal_dn(self):
        """DN of the ``ipa-ca/<fqdn>`` service entry."""
        return constants.service_principal_dn(self.fqdn, self.realm,
                                              self.basedn)

    @property
    def autobind_dn(self):
        """``cn=ipa-ca,cn=auto_bind,cn=config``."""
        return DN(('cn', constants.IPA_CA_SERVICE_NAME), ('cn', 'auto_bind'),
                  ('cn', 'config'))

    def _exists(self, dn):
        try:
            self.conn.get_entry(dn, ['1.1'])
        except ipa_errors.NotFound:
            return False
        return True

    def _get(self, dn, attrs):
        # ipaserver.ca.install writes through the raw python-ldap
        # connection, which the ldap2 entry cache does not see
        forget = getattr(self.conn, 'remove_cache_entry', None)
        if forget is not None:
            forget(DN(dn))
        try:
            return self.conn.get_entry(dn, attrs)
        except ipa_errors.NotFound:
            return None

    def _search(self, base, filterstr, attrs, scope=None):
        if scope is None:
            scope = self.conn.SCOPE_SUBTREE
        try:
            return self.conn.get_entries(base, scope, filterstr, attrs)
        except ipa_errors.NotFound:
            return []

    # -- reads --------------------------------------------------------------

    def facts(self):
        """Return the :class:`LDAPFacts` (read-only)."""
        cas = DN(constants.CAS_CONTAINER, self.basedn)
        host_ca = self._get(DN(('cn', constants.IPA_CA_CN), cas),
                            ['ipaCaRandomSerialNumberVersion',
                             'ipaCaHSMConfiguration'])
        rsn = None
        hsm = None
        if host_ca is not None:
            value = host_ca.single_value.get(
                'ipaCaRandomSerialNumberVersion')
            if value is not None and str(value).isdigit():
                rsn = int(value)
            hsm = host_ca.single_value.get('ipaCaHSMConfiguration')
        lwcas = []
        for entry in self._search(cas, '(objectClass=ipaca)',
                                  ['cn', 'ipaCaId'],
                                  self.conn.SCOPE_ONELEVEL):
            if entry.single_value.get('cn') != constants.IPA_CA_CN:
                lwcas.append(entry.single_value.get('ipaCaId'))
        acme = self._get(constants.ACME_CONFIG_DN, ['acmeEnabled'])
        acme_enabled = False
        if acme is not None:
            value = acme.single_value.get('acmeEnabled')
            acme_enabled = str(value).upper() == 'TRUE'
        masters = DN(constants.MASTERS_CONTAINER, self.basedn)
        servers = {constants.SERVICE_CA: {}, constants.SERVICE_KRA: {}}
        for entry in self._search(masters, '(|(cn=CA)(cn=KRA))',
                                  ['cn', 'ipaConfigString']):
            dn = entry.dn
            if len(dn) != len(masters) + 2:
                continue
            service = dn[0].value.upper()
            if service not in servers:
                continue
            servers[service][dn[1].value.lower()] = frozenset(
                str(v).lower() for v in entry.get('ipaConfigString', ()))
        return LDAPFacts(rsn, hsm, acme_enabled,
                         servers[constants.SERVICE_CA],
                         servers[constants.SERVICE_KRA],
                         sorted(v for v in lwcas if v))

    def detect_timezone(self, host_zone):
        """:func:`ipaserver.ca.install.detect_dogtag_timezone`."""
        return install.detect_dogtag_timezone(self.conn,
                                              host_zone=host_zone)

    def principal_exists(self):
        """True when the ``ipa-ca/<fqdn>`` service entry exists."""
        return self._exists(self.principal_dn)

    def autobind_exists(self):
        """True when the LDAPI mapping of ipaca exists."""
        return self._exists(self.autobind_dn)

    # -- writes (main suffix and cn=config) ----------------------------------

    def move_principal(self, principal):
        """Move the principal kadmin.local created below ``cn=kerberos`` to
        ``cn=services`` (``Service.move_service``)."""
        old = DN(('krbprincipalname', principal), ('cn', self.realm),
                 ('cn', 'kerberos'), self.basedn)
        entry = self._get(old, ['*'])
        if entry is None:
            return None
        entry.pop('krbpwdpolicyreference', None)
        self.conn.delete_entry(entry)
        entry.dn = self.principal_dn
        classes = list(entry.get('objectclass', ()))
        entry['objectclass'] = list(set(classes + [
            'ipaobject', 'ipaservice', 'pkiuser']))
        entry['ipauniqueid'] = ['autogenerate']
        entry['managedby'] = [DN(('fqdn', self.fqdn), ('cn', 'computers'),
                                 ('cn', 'accounts'), self.basedn)]
        self.conn.add_entry(entry)
        return self.principal_dn

    def delete_principal(self):
        """Delete the ``ipa-ca/<fqdn>`` service entry."""
        with contextlib.suppress(ipa_errors.NotFound):
            self.conn.delete_entry(self.principal_dn)

    def ensure_custodia_container(self):
        """``cn=ipa-ca,cn=custodia,cn=ipa,cn=etc`` (73-custodia.update)."""
        dn = DN(('cn', constants.IPA_CA_SERVICE_NAME),
                constants.CUSTODIA_CONTAINER, self.basedn)
        if self._exists(dn):
            return False
        entry = self.conn.make_entry(dn, objectclass=['top', 'nsContainer'],
                                     cn=[constants.IPA_CA_SERVICE_NAME])
        with contextlib.suppress(ipa_errors.DuplicateEntry):
            self.conn.add_entry(entry)
        return True

    def configure_autobind(self, uid, gid):
        """LDAPI autobind of the ipaca account (``install``)."""
        install.configure_ldapi_autobind(self.conn, uid, gid,
                                         self.principal_dn)

    def delete_autobind(self):
        """Delete the LDAPI mapping of ipaca."""
        with contextlib.suppress(ipa_errors.NotFound):
            self.conn.delete_entry(self.autobind_dn)

    def install_acis(self):
        """ACIs of ``ipa-ca/*`` (present after 74-ipa-ca-service.update)."""
        return install.install_service_acis(self.conn, self.basedn,
                                            self.realm)

    def add_ca_server_member(self):
        """``ipa-ca/<fqdn>`` joins the CA servers group that the ACIs of
        :meth:`install_acis` grant their rights to (SEC2-1)."""
        return install.add_ca_server_principal(self.conn, self.basedn,
                                               self.realm, self.fqdn)

    def create_indexes(self):
        """Dogtag indexes on the ipaca backend (``cn=config`` only)."""
        return install.create_indexes(self.conn)

    def mark_ng(self, services):
        """``ipaConfigString: ngCA`` on this server's role entries."""
        install.mark_ng_server(self.conn, self.basedn, self.fqdn,
                               services=tuple(services))

    def unmark_ng(self, services):
        """Remove ``ngCA`` from this server's role entries."""
        flag = constants.CONFIG_NG_CA.lower()
        for service in services:
            dn = constants.master_service_dn(self.fqdn, service, self.basedn)
            entry = self._get(dn, ['ipaConfigString'])
            if entry is None:
                continue
            values = list(entry.get('ipaConfigString', ()))
            kept = [v for v in values if str(v).lower() != flag]
            if kept != values:
                entry['ipaConfigString'] = kept
                self.conn.update_entry(entry)

    def set_crl_generation_master(self, enabled):
        """``crlGenerationMaster`` on this server (D-INT-9)."""
        from ipaserver import masters
        return masters.set_crl_generation_master(self.fqdn, enabled,
                                                 conn=self.conn)


def ldap_operations(conn, basedn, realm, fqdn):
    """The :class:`LDAPOperations` used by the conversion."""
    return LDAPOperations(conn, basedn, realm, fqdn)
