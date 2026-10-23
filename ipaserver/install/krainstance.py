# Authors: Ade Lee <alee@redhat.com>
#
# Copyright (C) 2014  Red Hat
# see file 'COPYING' for use and warranty information
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#

"""Native KRA of freeipa-ng (vault back end).

The KRA is a part of the native CA (``ipaserver.ca.kra``): it is served by
the ``ipa-ca`` mod_wsgi application and uses the CA token. Installing it
adds the KRA system keys and certificates (``transportCert``,
``storageCert`` and ``auditSigningCert cert-pki-kra``) to the token, the
``o=kra,o=ipaca`` tree, the ``uid=ipakra`` agent, the vault containers and
the ``cn=KRA`` role entry. Its presence is recorded in sysrestore module
``ipa-ca`` key ``kra_installed`` (integration decision D-INT-2).
"""

import configparser
import logging
import os
import tempfile

import dbus

from ipalib import api
from ipalib import x509
from ipalib.constants import KRA_TRACKING_REQS, RENEWAL_CA_NAME
from ipalib.install import certmonger
from ipalib.install.kinit import kinit_keytab
from ipaplatform import services
from ipaplatform.constants import constants as platform_constants
from ipaplatform.paths import paths
from ipaplatform.tasks import tasks
from ipapython import ipautil
from ipapython.dn import DN
from ipaserver.ca import constants as ca_constants
from ipaserver.install import certs
from ipaserver.install import installutils
from ipaserver.install import service
from ipaserver.secrets import pkcs12

logger = logging.getLogger(__name__)

KRA_BASEDN = ca_constants.KRA_SUFFIX
KRA_AGENT_DN = ca_constants.KRA_AGENT_DN
KRA_AGENT_GROUPS = (ca_constants.GROUP_DRM_AGENTS,)
KRA_AGENT_FULL_NAME = 'IPA KRA User'

#: sysrestore module of the native CA and the KRA marker (D-INT-2)
SYSRESTORE_MODULE = ca_constants.IPA_CA_SERVICE_NAME
SYSRESTORE_KRA_INSTALLED = 'kra_installed'

#: certmonger pre-save and post-save commands of the KRA system
#: certificates (integration plan 3.4 rows 6-8)
PRE_SAVE_COMMAND = 'stop_ipaca'
POST_SAVE_TEMPLATE = 'renew_ca_cert "%s"'

#: keys written to /root/kracert.p12 (D-INT-18)
KRA_BACKUP_NICKNAMES = (
    ca_constants.KRA_TRANSPORT_NICKNAME,
    ca_constants.KRA_STORAGE_NICKNAME,
    ca_constants.KRA_AUDIT_SIGNING_NICKNAME,
)

#: KRA keys are RSA (transport and storage keys wrap session keys); 4.x
#: used RSA 2048 for the transport and storage keys
KRA_KEY_TYPE = 'rsa'
DEFAULT_KRA_KEY_SIZE = 2048
#: ``--pki-config-override`` keys the native KRA applies
PKI_OVERRIDE_KEY_SIZES = ('pki_transport_key_size', 'pki_storage_key_size',
                          'pki_audit_signing_key_size')
PKI_OVERRIDE_KEY_TYPES = ('pki_transport_key_type', 'pki_storage_key_type',
                          'pki_audit_signing_key_type')

#: name of the NSS softoken in the CA configuration and password file
INTERNAL_TOKEN = 'internal'

#: storage session key wrapping where PKCS#1 v1.5 is not available (4.x:
#: ``pki_use_oaep_rsa_keywrap`` in FIPS mode and for nShield HSMs)
OAEP_KEY_WRAP = 'rsa-oaep'


def _cainstance():
    # imported on use: the CA installer module is large and imports the
    # installer stack
    from ipaserver.install import cainstance
    return cainstance


def _ca_config_path():
    return paths.IPA_CA_CONF


def _load_ca_config():
    from ipaserver.ca import config as ca_config
    return ca_config.load_config(_ca_config_path())


def configured_token():
    """``(token type, token name, module)`` of ``ipa-ca.conf [token]``
    (``cainstance.token_settings``); ``('nss', 'internal', '')`` when the
    CA is not installed locally."""
    settings = _cainstance().token_settings()
    if settings is None:
        return 'nss', INTERNAL_TOKEN, ''
    return settings.type, settings.token_name, settings.module or ''


def kra_tracking_requests(token_name=None):
    """certmonger requests of the KRA system certificates.

    Rows 6-8 of the tracking table (integration plan 3.4): NSS database
    ``paths.IPA_CA_TOKEN_DIR``, CA ``dogtag-ipa-ca-renew-agent``, pre-save
    ``stop_ipaca``, post-save ``renew_ca_cert "<nickname>"``. With an HSM
    the requests name the token and the key owner ``ipaca``.

    :param token_name: token of the system keys; None reads
        ``ipa-ca.conf [token]``
    :returns: list of keyword dicts for
        :func:`ipalib.install.certmonger.start_tracking`
    """
    if token_name is None:
        token_type, token_name, _module = configured_token()
        if token_type != 'pkcs11':
            token_name = INTERNAL_TOKEN
    hsm = token_name != INTERNAL_TOKEN
    try:
        pin = _cainstance().token_pin(token_name)
    except OSError as e:
        # healthcheck and the conversion compare rows without the PIN
        logger.debug("Cannot read the CA token PIN: %s", e)
        pin = None
    nss_user = str(platform_constants.IPA_CA_USER) if hsm else None
    requests = []
    for nickname, profile in KRA_TRACKING_REQS.items():
        requests.append(dict(
            certpath=paths.IPA_CA_TOKEN_DIR,
            ca=RENEWAL_CA_NAME,
            nickname=nickname,
            token_name=token_name,
            pin=pin,
            pre_command=PRE_SAVE_COMMAND,
            post_command=POST_SAVE_TEMPLATE % nickname,
            profile=profile,
            storage='NSSDB',
            nss_user=nss_user,
        ))
    return requests


def _pki_override_key_size(filename, default):
    """KRA key size from a ``--pki-config-override`` file.

    The native KRA issues the three KRA keys with one size; the keys of
    :data:`PKI_OVERRIDE_KEY_SIZES` (``[KRA]`` before ``[DEFAULT]``) must
    agree and the key types must be RSA.
    """
    if not filename:
        return default
    parser = configparser.RawConfigParser()
    with open(filename) as f:
        parser.read_file(f)

    def lookup(key):
        for section in ('KRA', 'DEFAULT'):
            if section == 'DEFAULT':
                value = parser.defaults().get(key)
            elif parser.has_section(section) and \
                    parser.has_option(section, key):
                value = parser.get(section, key)
            else:
                value = None
            if value is not None:
                return value.strip()
        return None

    for key in PKI_OVERRIDE_KEY_TYPES:
        value = lookup(key)
        if value is not None and value.lower() != KRA_KEY_TYPE:
            raise ValueError(
                "{}={}: the KRA keys must be RSA keys".format(key, value))
    sizes = set()
    for key in PKI_OVERRIDE_KEY_SIZES:
        value = lookup(key)
        if value is None:
            continue
        try:
            size = int(value)
        except ValueError:
            raise ValueError("{}={} is not a number".format(key, value))
        if not 2048 <= size <= 8192:
            raise ValueError("{}={} is out of range 2048..8192".format(
                key, value))
        sizes.add(size)
    if len(sizes) > 1:
        raise ValueError(
            "the KRA keys are created with one key size; {} differ".format(
                ', '.join(PKI_OVERRIDE_KEY_SIZES)))
    return sizes.pop() if sizes else default


def kra_key_size(key_type_size=None, pki_config_override=None):
    """RSA key size of the KRA keys.

    ``api.env.key_type_size`` when it is an RSA size (4.x used the IPA key
    size for the KRA audit key and RSA 2048 for the other two), RSA 2048
    for ML-DSA deployments; a ``--pki-config-override`` value wins.
    """
    if key_type_size is None:
        key_type_size = api.env.key_type_size
    key_type, size = certs.get_key_type_and_strength(key_type_size)
    default = int(size) if key_type == KRA_KEY_TYPE else DEFAULT_KRA_KEY_SIZE
    return _pki_override_key_size(pki_config_override, max(
        default, DEFAULT_KRA_KEY_SIZE))


def needs_oaep_key_wrap(token_module=''):
    """True in FIPS mode and with nShield (nfast) HSMs."""
    return tasks.is_fips_enabled() or 'nfast' in (token_module or '')


def update_ca_config(changes):
    """Set ``{section: {key: value}}`` in ``ipa-ca.conf``.

    Only the given keys change; the other explicitly written keys are
    kept. The file is written by ``ipaserver.ca.install.write_config``
    (validated, 0640 root:ipaca).

    :returns: True when the file changed
    """
    from ipaserver.ca import install as ca_install
    path = _ca_config_path()
    parser = configparser.RawConfigParser(interpolation=None)
    parser.optionxform = str.lower
    with open(path, encoding='utf-8') as f:
        parser.read_file(f)
    values = {section: dict(parser.items(section))
              for section in parser.sections()}
    changed = False
    for section, items in changes.items():
        current = values.setdefault(section, {})
        for key, value in items.items():
            if current.get(key) != value:
                current[key] = value
                changed = True
    if changed:
        ca_install.write_config(values, path)
    return changed


def write_kra_key_backup(path, password, nicknames=KRA_BACKUP_NICKNAMES):
    """Write the KRA keys as one PKCS#12 file protected by *password*.

    Each key is exported with ``ipa-ca export-key`` (audited,
    ``SECURITY_DATA_EXPORT_KEY``) into a private temporary directory and
    the files are merged (:func:`ipaserver.secrets.pkcs12.merge_pkcs12`).
    The result is ``0600 root`` (``/root/kracert.p12``, D-INT-18). NSS
    softoken only; HSM keys never leave the HSM.
    """
    with tempfile.TemporaryDirectory(prefix='ipa-kra-backup-') as tmpdir:
        os.chmod(tmpdir, 0o700)
        pwfile = os.path.join(tmpdir, 'password')
        fd = os.open(pwfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(password)
        blobs = []
        for index, nickname in enumerate(nicknames):
            out = os.path.join(tmpdir, 'key-%d.p12' % index)
            result = ipautil.run(
                [paths.IPA_CA_TOOL, 'export-key', nickname, '--out', out,
                 '--password-file', pwfile],
                raiseonerr=False, capture_output=True, capture_error=True,
                nolog=(password,))
            if result.returncode != 0:
                raise RuntimeError(
                    "Exporting the KRA key '{}' failed: {}".format(
                        nickname, (result.error_output or '').strip()))
            with open(out, 'rb') as f:
                blobs.append(f.read())
        bundle = pkcs12.merge_pkcs12(blobs, password)
    pkcs12.write_pkcs12_file(path, bundle)


class KRAInstance(service.Service):
    """
    The native KRA shares the CA's token, configuration and service
    (``ipa-ca``); the RA agent certificate of the CA authenticates the
    framework to the KRA as ``uid=ipakra``.
    """

    # Mapping of nicknames for tracking requests, and the profile to
    # use for that certificate.  'configure_renewal()' reads this
    # dict.  The profile MUST be specified.
    tracking_reqs = KRA_TRACKING_REQS

    def __init__(self, realm, host_name=None):
        super(KRAInstance, self).__init__(
            SYSRESTORE_MODULE,
            service_desc="KRA server",
            realm_name=realm,
        )
        if host_name is not None:
            self.fqdn = host_name
        self.clone = False
        self.custodia = None
        self.subject_base = None
        self.key_size = DEFAULT_KRA_KEY_SIZE
        self._runtime = None

    # -- state ---------------------------------------------------------------

    def is_installed(self):
        """True when a native KRA is configured (sysrestore ``ipa-ca`` /
        ``kra_installed``)."""
        return bool(self.sstore.get_state(SYSRESTORE_MODULE,
                                          SYSRESTORE_KRA_INSTALLED))

    def is_configured(self):
        return self.is_installed()

    @property
    def token_name(self):
        token_type, token_name, _module = configured_token()
        return token_name if token_type == 'pkcs11' else INTERNAL_TOKEN

    @property
    def hsm_enabled(self):
        return configured_token()[0] == 'pkcs11'

    # -- installation --------------------------------------------------------

    def configure_instance(self, realm_name, host_name, dm_password,
                           subject_base=None, promote=False,
                           pki_config_override=None, custodia=None):
        """Configure the KRA on this CA server.

        The first KRA of the topology issues the KRA system certificates;
        a replica (*promote*) imports the shared KRA keys from its
        Custodia peer (*custodia*, ``CustodiaInstance.fetch_ca_key``).
        The ``o=ipaca`` replication was initialised by the CA installation,
        so the idempotent ``o=kra,o=ipaca`` DIT step is safe on replicas.
        An HSM PIN is not needed: the CA's password file holds it.
        """
        self.fqdn = host_name
        self.realm = realm_name
        self.suffix = ipautil.realm_to_suffix(realm_name)
        self.dm_password = dm_password
        self.promote = promote
        self.clone = bool(promote)
        self.custodia = custodia
        self.subject_base = DN(
            subject_base or installutils.default_subject_base(realm_name))
        self.key_size = kra_key_size(pki_config_override=pki_config_override)

        if self.is_installed():
            raise RuntimeError("KRA already installed.")
        if not _cainstance().is_ca_installed_locally():
            raise RuntimeError(
                "KRA configuration failed. A CA must be installed first")
        if self.clone and custodia is None:
            raise RuntimeError(
                "A KRA replica needs a Custodia peer to fetch the KRA keys")

        self.step("creating the KRA directory entries", self.__create_dit)
        if self.clone:
            self.step("importing the KRA keys from %s" %
                      custodia.custodia_peer, self.__import_keys)
        else:
            self.step("issuing the KRA system certificates",
                      self.__issue_certificates)
            self.step("creating the KRA agent", self.__create_kra_agent)
        self.step("configuring the KRA key wrapping",
                  self.__configure_key_wrapping)
        if not self.clone:
            self.step("adding the vault container",
                      self.__add_vault_container)
        self.step("applying LDAP updates", self.__apply_updates)
        self.step("enabling the KRA role", self.__enable_instance)
        self.step("registering the KRA in the security domain",
                  self.__register_security_domain)
        self.step("configuring certmonger for renewals",
                  self.__configure_renewal_helpers)
        self.step("configuring certificate renewals", self.configure_renewal)
        self.step("recording the KRA installation", self.__record_install)
        if not self.clone and not self.hsm_enabled:
            self.step("backing up the KRA keys to %s" % paths.KRACERT_P12,
                      self.__backup_keys)

        from ipaserver.ca.runtime import Runtime
        runtime = Runtime(_load_ca_config())
        self._runtime = runtime
        try:
            self.start_creation(runtime=30)
        finally:
            self._runtime = None
            runtime.close()

    def __create_dit(self):
        from ipaserver.ca import install as ca_install
        conn = api.Backend.ldap2
        ca_install.create_dit(conn, self._runtime.config, with_kra=True)
        ca_install.create_default_groups(conn, with_kra=True)
        ca_install.add_acl_resources(conn, with_kra=True)

    def __import_keys(self):
        from ipaserver.ca import errors as ca_errors
        from ipaserver.ca import install as ca_install
        # the Custodia client waits for this host's KEM keys over LDAP
        # (GSSAPI): use the host principal in a private ccache
        with ipautil.private_ccache() as ccache:
            kinit_keytab(
                'host/{}@{}'.format(self.fqdn, self.realm),
                paths.KRB5_KEYTAB, ccache)
            try:
                imported = ca_install.install_replica_keys(
                    self._runtime.config, self._runtime.token,
                    self.custodia.fetch_ca_key, kra=True)
            except ca_errors.NotSupported as e:
                raise RuntimeError(
                    "The KRA keys are not on the HSM token of this server "
                    "({}). HSM keys are shared through the HSM, not "
                    "through Custodia.".format(e))
        logger.debug("Imported KRA keys: %s", ', '.join(imported) or 'none')

    def __issue_certificates(self):
        from ipaserver.ca import install as ca_install
        # the KRA system profiles (kept when the CA installation or a
        # Dogtag server already stored them)
        ca_install.import_profiles(
            self._runtime, ca_install.NG_PROFILE_DIR, None,
            profile_ids=[profile for _nickname, profile, _cn
                         in ca_install.KRA_SYSTEM_CERTS])
        ca_install.issue_system_certificates(
            self._runtime, self.subject_base, key_type=KRA_KEY_TYPE,
            key_size=self.key_size, kra=True)

    def __create_kra_agent(self):
        """
        Create KRA agent, assign a certificate, and add the user to
        the appropriate groups for accessing KRA services.
        """
        from ipaserver.ca import install as ca_install
        cert = x509.load_certificate_from_file(paths.RA_AGENT_PEM)
        ca_install.create_agent(
            api.Backend.ldap2, ca_constants.KRA_AGENT_UID,
            cert.public_bytes(x509.Encoding.DER), list(KRA_AGENT_GROUPS),
            user_type=ca_constants.USER_TYPE_UNDEFINED,
            suffix=KRA_BASEDN, full_name=KRA_AGENT_FULL_NAME,
            user_state=None)

    def __configure_key_wrapping(self):
        token = self._runtime.config.token
        if not needs_oaep_key_wrap(token.module):
            return
        if update_ca_config(
                {'kra': {'storage_session_key_wrap': OAEP_KEY_WRAP}}):
            logger.info("KRA storage key wrapping set to %s",
                        OAEP_KEY_WRAP)

    def __add_vault_container(self):
        self._ldap_mod(
            'vault.ldif', {'SUFFIX': self.suffix}, raise_on_err=True)

    def __apply_updates(self):
        self._ldap_update(['40-vault.update'])

    def __enable_instance(self):
        from ipaserver.ca import install as ca_install
        self.ldap_configure(ca_constants.SERVICE_KRA, self.fqdn, None,
                            self.suffix)
        ca_install.mark_ng_server(api.Backend.ldap2, self.suffix, self.fqdn,
                                  services=(ca_constants.SERVICE_KRA,))

    def __register_security_domain(self):
        from ipaserver.ca import install as ca_install
        ca_install.register_security_domain(
            self._runtime, self.fqdn, subsystem=ca_constants.SERVICE_KRA,
            domain_manager=False)

    def __configure_renewal_helpers(self):
        _cainstance().configure_certmonger_renewal_helpers()

    def __record_install(self):
        self.sstore.backup_state(SYSRESTORE_MODULE, SYSRESTORE_KRA_INSTALLED,
                                 True)

    def __backup_keys(self):
        write_kra_key_backup(paths.KRACERT_P12, self.dm_password)

    # -- renewal -------------------------------------------------------------

    def configure_renewal(self):
        """Track the KRA system certificates (plan 3.4 rows 6-8)."""
        for request in kra_tracking_requests(self.token_name):
            try:
                certmonger.start_tracking(**request)
            except RuntimeError as e:
                logger.error(
                    "certmonger failed to start tracking certificate: %s", e)
            except dbus.exceptions.DBusException as e:
                if e.get_dbus_name() == "org.freedesktop.DBus.Error.NoReply":
                    logger.error(
                        "Timeout encountered starting tracking of '%s'. "
                        "This timeout can be tuned using "
                        "certmonger_wait_timeout in /etc/ipa/installer.conf.",
                        request['nickname'])
                raise

    def stop_tracking_certificates(self):
        """Stop tracking the KRA system certificates (uninstall, upgrade)."""
        logger.debug("Configuring certmonger to stop tracking the KRA "
                     "system certificates")
        if not services.knownservices.dbus.is_running():
            # some platforms protect dbus with RefuseManualStart=True
            services.knownservices.dbus.start()
        services.knownservices.certmonger.start()
        for nickname in self.tracking_reqs:
            try:
                certmonger.stop_tracking(paths.IPA_CA_TOKEN_DIR,
                                         nickname=nickname)
            except RuntimeError as e:
                logger.error(
                    "certmonger failed to stop tracking certificate: %s", e)

    # -- removal -------------------------------------------------------------

    def uninstall(self):
        """Remove the local KRA state.

        The KRA keys live in the CA token, which the CA uninstallation
        removes; ``o=kra,o=ipaca`` is replicated data and stays.
        """
        if self.is_installed():
            self.print_msg("Unconfiguring KRA")
        ipautil.remove_file(paths.KRACERT_P12)
        self.sstore.delete_state(SYSRESTORE_MODULE, SYSRESTORE_KRA_INSTALLED)
