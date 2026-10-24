#
# Copyright (C) 2015  FreeIPA Contributors see COPYING for license
#

"""
KRA installer module

Public interface of the KRA installation used by ipa-server-install,
ipa-replica-install, ipa-kra-install and ansible-freeipa: the function
names, positional parameters and the knobs of :class:`KRAInstallInterface`
are a compatibility contract (no annotations, no keyword-only parameters).
"""

import logging

from ipalib import api
from ipaplatform import services
from ipaplatform.paths import paths
from ipapython import ipautil
from ipapython.admintool import ScriptError
from ipapython.install.core import group
from ipaserver.install import ca, cainstance
from ipaserver.install import krainstance
from ipaserver.install import dsinstance
from ipaserver.install import installutils
from ipaserver.install.dogtaginstance import PKIIniLoader

from . import dogtag

logger = logging.getLogger(__name__)

#: installer knobs a caller (ansible-freeipa) may not set; they are
#: normalised to None before use
OPTIONAL_KNOBS = ('token_name', 'token_library_path', 'token_password',
                  'token_password_file', 'pki_config_override')


def _normalize_options(options):
    """Give *options* the knobs a caller (ansible-freeipa) may not set.

    Mirrors :func:`ipaserver.install.ca._normalize_options`: in replica
    mode the installer class turns master-only knobs such as
    ``token_name`` into read-only properties whose getter raises, so
    ``hasattr`` is False and ``setattr`` raises AttributeError.  The code
    paths of that mode never read those knobs.
    """
    for name in OPTIONAL_KNOBS:
        if hasattr(options, name):
            continue
        try:
            setattr(options, name, None)
        except AttributeError:
            logger.debug("Knob %s is not available here", name)


def install_check(api, replica_config, options):
    _normalize_options(options)
    if replica_config is not None and not replica_config.setup_kra:
        return

    kra = krainstance.KRAInstance(api.env.realm)
    if kra.is_installed():
        raise RuntimeError("KRA is already installed.")

    if not getattr(options, 'setup_ca', False):
        if not cainstance.is_ca_installed_locally():
            raise RuntimeError(
                "CA is not installed. Please install the CA first")

    if replica_config is not None:
        if not api.Command.kra_is_enabled()['result']:
            raise RuntimeError(
                "KRA is not installed on the master system. Please use "
                "'ipa-kra-install' command to install the first instance.")

    if api.env.ca_host is not None and api.env.ca_host != api.env.host:
        raise RuntimeError(
            "KRA can not be installed when 'ca_host' is overriden in "
            "IPA configuration file.")

    if options.pki_config_override:
        try:
            PKIIniLoader.verify_pki_config_override(
                options.pki_config_override)
            krainstance.kra_key_size(api.env.key_type_size,
                                     options.pki_config_override)
        except (ValueError, OSError) as e:
            raise ScriptError(
                "Invalid --pki-config-override file: {}".format(e))

    # There are three scenarios for installing a KRA
    #   1. At install time of the initial server
    #   2. Using ipa-kra-install
    #   3. At install time of a replica
    #
    # These tests are done in reverse order. If we are doing a
    # replica install we can check the remote CA.
    #
    # If we are running ipa-kra-install then there must be a CA
    # use that.
    #
    # If initial install we either have the token options or we don't.

    cai = cainstance.CAInstance()
    if replica_config is not None:
        (token_name, token_library_path) = ca.lookup_hsm_configuration(api)
    elif cai.is_configured() and cai.hsm_enabled:
        (token_name, token_library_path) = ca.lookup_hsm_configuration(api)
    else:
        token_name = options.token_name
        token_library_path = options.token_library_path

    if replica_config is not None:
        if (
            token_name
            and options.token_password_file
            and options.token_password
        ):
            raise ScriptError(
                "token-password and token-password-file are mutually "
                "exclusive"
            )

    if options.token_password_file:
        with open(options.token_password_file, "r") as fd:
            options.token_password = fd.readline().strip()

    if (
        token_name
        and not options.token_password_file
        and not options.token_password
    ):
        if getattr(options, 'unattended', False):
            raise ScriptError("HSM token password required")
        token_password = installutils.read_password(
            f"HSM token '{token_name}'", confirm=False
        )
        if token_password is None:
            raise ScriptError("HSM token password required")
        else:
            options.token_password = token_password

    if token_name:
        ca.hsm_validator(token_name, token_library_path, options.token_password)


def install(api, replica_config, options, custodia=None):
    _normalize_options(options)
    if replica_config is None:
        if not options.setup_kra:
            return
        realm_name = api.env.realm
        dm_password = options.dm_password
        host_name = api.env.host
        subject_base = dsinstance.DsInstance().find_subject_base()
        promote = False
        custodia = None
    else:
        if not replica_config.setup_kra:
            return
        realm_name = replica_config.realm_name
        dm_password = replica_config.dirman_password
        host_name = replica_config.host_name
        subject_base = replica_config.subject_base
        promote = True

    kra = krainstance.KRAInstance(realm_name)
    kra.configure_instance(
        realm_name, host_name, dm_password,
        subject_base=subject_base,
        promote=promote,
        pki_config_override=options.pki_config_override,
        custodia=custodia,
    )

    # The ipa-ca WSGI daemon opens the token again and reads the KRA
    # configuration (key wrapping) after the restart.
    services.knownservices.httpd.restart(capture_output=True)


def uninstall_check(options):
    """IPA needs to be running so that the server removal can unregister
    the KRA from the security domain (``server_del`` through the CA)."""
    kra = krainstance.KRAInstance(api.env.realm)
    if not kra.is_installed():
        return

    result = ipautil.run([paths.IPACTL, 'status'],
                         raiseonerr=False)

    if result.returncode not in [0, 4]:
        try:
            logger.info(
                "Starting services to unregister KRA from security domain")
            ipautil.run([paths.IPACTL, 'start'])
        except Exception:
            logger.info("Re-starting IPA failed, continuing uninstall")


def uninstall():
    kra = krainstance.KRAInstance(api.env.realm)
    kra.stop_tracking_certificates()
    if kra.is_installed():
        kra.uninstall()


@group
class KRAInstallInterface(dogtag.DogtagInstallInterface):
    """
    Interface of the KRA installer

    Knobs defined here will be available in:
    * ipa-server-install
    * ipa-replica-prepare
    * ipa-replica-install
    * ipa-kra-install
    """
    description = "KRA"
