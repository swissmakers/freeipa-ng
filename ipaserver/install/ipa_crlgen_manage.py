#
# Copyright (C) 2019  FreeIPA Contributors see COPYING for license
#
"""ipa-crlgen-manage: move the CRL generation role.

The CRL generation master is the CA server whose ``cn=CA`` entry in
``cn=masters`` carries ``ipaConfigString: crlGenerationMaster``; only that
server generates ``MasterCRL`` (``ipa-ca.service``) and serves the
published ``/ipa/crl/MasterCRL.bin`` file, every other CA server redirects
it to ``getCRL`` (``/etc/httpd/conf.d/ipa-ca.conf``).

Moving the role to or from a Dogtag CA server of a mixed topology follows
the handover protocol of the native CA (``doc/ng/ca-design.md`` 8.5):

* R-C2 (Dogtag -> this server): CRL generation is disabled on the Dogtag
  server first (``ipa-crlgen-manage disable`` there); ``enable`` then sets
  the flag and acknowledges the last Dogtag CRL with ``ipa-ca crl-generate
  --takeover``, so the CRL number continues.
* R-C1 (this server -> Dogtag): ``disable`` writes a final CRL, removes
  the flag and marks the CRL cache for rebuilding (``ipa-ca crl-release``);
  the Dogtag server must be enabled immediately afterwards.
"""

import datetime
import json
import logging
import sys

from ipalib import api
from ipalib.errors import NetworkError
from ipaplatform import services
from ipaplatform.paths import paths
from ipapython import ipautil
from ipapython.admintool import AdminTool, ScriptError
from ipaserver import masters
from ipaserver.install import cainstance
from ipaserver.install import httpinstance
from ipaserver.install import installutils

logger = logging.getLogger(__name__)

HTTPD_GENERATOR = 'generator'
HTTPD_REDIRECT = 'redirect'

_ISO_UTC = '%Y-%m-%dT%H:%M:%SZ'


class ConfirmationRequired(RuntimeError):
    """Dogtag CA servers exist and the takeover was not confirmed."""


def run_ca_tool(args):
    """Run ``ipa-ca`` (it drops root privileges itself)."""
    return ipautil.run([paths.IPA_CA_TOOL] + list(args), raiseonerr=False,
                       capture_output=True, capture_error=True)


def _tool_error(result):
    text = (result.error_output or result.output or '').strip()
    return text or 'exit code %d' % result.returncode


def _json_output(result):
    try:
        return json.loads(result.output)
    except (TypeError, ValueError):
        return None


def _same_host(name, fqdn):
    return name.lower().rstrip('.') == fqdn.lower().rstrip('.')


def _restart_httpd():
    httpd = services.knownservices.httpd
    if httpd.is_running():
        httpd.restart()


def crl_generation_status(api):
    """Return the CRL generation state of this server.

    :returns: dict with ``enabled`` (this server carries the
        ``crlGenerationMaster`` flag), ``httpd_mode`` (``generator``,
        ``redirect`` or None without ``ipa-ca.conf``), ``consistent``,
        ``generation_masters`` (flagged servers), ``dogtag_ca_servers``
        and ``crl`` (``ipa-ca crl-status --json`` or None)
    """
    fqdn = api.env.host
    generation_masters = masters.find_crl_generation_masters(api=api)
    enabled = any(_same_host(m, fqdn) for m in generation_masters)
    httpd_mode = httpinstance.ipa_ca_httpd_mode()
    if enabled:
        consistent = httpd_mode == HTTPD_GENERATOR
    else:
        consistent = httpd_mode == HTTPD_REDIRECT
    crl = None
    result = run_ca_tool(['crl-status', '--json'])
    # crl-status exits 1 when it reports a foreign writer or a stale CRL
    if result.returncode in (0, 1):
        crl = _json_output(result)
    if crl is None:
        logger.debug("ipa-ca crl-status failed: %s", _tool_error(result))
    return {
        'enabled': enabled,
        'httpd_mode': httpd_mode,
        'consistent': consistent,
        'generation_masters': list(generation_masters),
        'dogtag_ca_servers': list(masters.find_dogtag_ca_servers(api=api)),
        'crl': crl,
    }


def _configure_httpd(api, generator):
    if httpinstance.configure_ipa_ca_httpd(api.env.host,
                                           crl_generator=generator):
        _restart_httpd()
        return True
    return False


def enable_crl_generation(api, takeover=None):
    """Make this server the CRL generation master (R-C2 for Dogtag).

    :param takeover: True: the operator confirmed that CRL generation was
        disabled on every Dogtag CA server, the last foreign CRL is
        acknowledged (``ipa-ca crl-generate --takeover``); False: never
        acknowledge a foreign CRL; None: acknowledge only when the topology
        has no Dogtag CA server, otherwise raise
        :class:`ConfirmationRequired`
    :returns: dict with ``changed``, ``repaired``, ``crl`` (the
        ``crl-generate`` output) and ``httpd_changed``
    :raises RuntimeError: another server is the CRL generation master,
        or the first CRL could not be generated
    """
    fqdn = api.env.host
    generation_masters = masters.find_crl_generation_masters(api=api)
    others = [m for m in generation_masters if not _same_host(m, fqdn)]
    if others:
        raise RuntimeError(
            "CRL generation is enabled on {servers}. Only one server may "
            "generate CRLs: run 'ipa-crlgen-manage disable' on {servers} "
            "first.".format(servers=', '.join(sorted(others))))

    enabled = len(generation_masters) > len(others)
    httpd_mode = httpinstance.ipa_ca_httpd_mode()
    if enabled and httpd_mode == HTTPD_GENERATOR:
        return {'changed': False, 'repaired': False, 'crl': None,
                'httpd_changed': False}

    if enabled:
        # flag present, httpd still redirects: finish the configuration
        result = run_ca_tool(['crl-generate'])
        if result.returncode != 0:
            logger.warning("Generating a CRL failed: %s",
                           _tool_error(result))
        httpd_changed = _configure_httpd(api, True)
        return {'changed': True, 'repaired': True,
                'crl': result.output.strip() or None,
                'httpd_changed': httpd_changed}

    if takeover is None:
        dogtag_servers = masters.find_dogtag_ca_servers(api=api)
        if dogtag_servers:
            raise ConfirmationRequired(
                "The topology has Dogtag CA servers ({servers}). Disable "
                "CRL generation on the Dogtag CRL generation master first "
                "('ipa-crlgen-manage disable' on that server), then "
                "confirm the takeover.".format(
                    servers=', '.join(sorted(dogtag_servers))))
        # without Dogtag servers no foreign generator can be active
        takeover = True

    masters.set_crl_generation_master(fqdn, True, conn=api.Backend.ldap2,
                                      api=api)
    args = ['crl-generate']
    if takeover:
        args.append('--takeover')
    result = run_ca_tool(args)
    if result.returncode != 0:
        raise RuntimeError(
            "This server is now flagged as the CRL generation master, but "
            "the first CRL could not be generated: {error}\nFix the cause "
            "and run 'ipa-crlgen-manage enable' again.".format(
                error=_tool_error(result)))
    httpd_changed = _configure_httpd(api, True)
    return {'changed': True, 'repaired': False,
            'crl': result.output.strip() or None,
            'httpd_changed': httpd_changed}


def disable_crl_generation(api):
    """Stop CRL generation on this server (R-C1 for a Dogtag target).

    ``ipa-ca crl-release`` writes a final CRL, removes the
    ``crlGenerationMaster`` flag and marks the CRL cache as new, then httpd
    redirects ``MasterCRL.bin`` to ``getCRL``.

    :returns: dict with ``changed``, ``repaired``, ``release`` (the
        ``crl-release --json`` result), ``httpd_changed`` and
        ``dogtag_ca_servers``
    :raises RuntimeError: when the release fails
    """
    fqdn = api.env.host
    generation_masters = masters.find_crl_generation_masters(api=api)
    enabled = any(_same_host(m, fqdn) for m in generation_masters)
    dogtag_servers = list(masters.find_dogtag_ca_servers(api=api))
    if not enabled:
        httpd_mode = httpinstance.ipa_ca_httpd_mode()
        if httpd_mode == HTTPD_REDIRECT:
            return {'changed': False, 'repaired': False, 'release': None,
                    'httpd_changed': False,
                    'dogtag_ca_servers': dogtag_servers}
        httpd_changed = _configure_httpd(api, False)
        return {'changed': True, 'repaired': True, 'release': None,
                'httpd_changed': httpd_changed,
                'dogtag_ca_servers': dogtag_servers}

    result = run_ca_tool(['crl-release', '--json'])
    if result.returncode != 0:
        still_enabled = any(
            _same_host(m, fqdn)
            for m in masters.find_crl_generation_masters(api=api))
        if still_enabled:
            raise RuntimeError(
                "Releasing the CRL generation role failed, CRL generation "
                "is still enabled: {error}".format(
                    error=_tool_error(result)))
        _configure_httpd(api, False)
        raise RuntimeError(
            "The CRL generation flag was removed, but the CRL cache could "
            "not be marked for rebuilding: {error}\nRun 'ipa-ca crl-release "
            "--mark-new' before CRL generation is enabled on a Dogtag "
            "server.".format(error=_tool_error(result)))
    httpd_changed = _configure_httpd(api, False)
    return {'changed': True, 'repaired': False,
            'release': _json_output(result),
            'httpd_changed': httpd_changed,
            'dogtag_ca_servers': dogtag_servers}


def _format_crl_time(value):
    """``thisUpdate`` of ``crl-status`` as the 4.x tool printed it."""
    try:
        return str(datetime.datetime.strptime(value, _ISO_UTC))
    except (TypeError, ValueError):
        return value


class CRLGenManage(AdminTool):
    command_name = "ipa-crlgen-manage"
    usage = "%prog <enable|disable|status>"
    description = "Manage CRL Generation Master."

    @classmethod
    def add_options(cls, parser):
        super(CRLGenManage, cls).add_options(parser)
        parser.add_option(
            "--force", dest="force", action="store_true", default=False,
            help="enable: confirm that CRL generation was disabled on the "
                 "Dogtag CA servers of the topology")

    def validate_options(self):
        super(CRLGenManage, self).validate_options(needs_root=True)
        installutils.check_server_configuration()

        option_parser = self.option_parser

        if not self.args:
            option_parser.error("action not specified")
        elif len(self.args) > 1:
            option_parser.error("too many arguments")

        action = self.args[0]
        if action not in {'enable', 'disable', 'status'}:
            option_parser.error("unrecognized action '{}'".format(action))

    def run(self):
        api.bootstrap(in_server=True, confdir=paths.ETC_IPA)
        api.finalize()

        try:
            api.Backend.ldap2.connect()
        except NetworkError as e:
            logger.debug("Unable to connect to the local instance: %s", e)
            raise RuntimeError("IPA must be running, please run ipactl start")

        try:
            action = self.args[0]
            if action == 'enable':
                self.enable()
            elif action == 'disable':
                self.disable()
            elif action == 'status':
                self.status()
        finally:
            api.Backend.ldap2.disconnect()

        return 0

    def check_local_ca_instance(self, raiseOnErr=False):
        if not api.Command.ca_is_enabled()['result'] or \
           not cainstance.is_ca_installed_locally():
            if raiseOnErr:
                raise RuntimeError("CA is not installed. "
                                   "Please install a CA first with the "
                                   "`ipa-ca-install` command.")
            else:
                logger.warning(
                    "Warning: CA is not installed on this server.")
                return False
        return True

    def _confirm_takeover(self, message):
        if self.options.force:
            return True
        print(message)
        if not sys.stdin.isatty():
            raise ScriptError(
                "Confirm the takeover with --force once CRL generation is "
                "disabled on the Dogtag CA servers.")
        return ipautil.user_input(
            "Is CRL generation disabled on every Dogtag CA server?", False)

    def enable(self):
        # When the local node is not a CA, raise an Exception
        self.check_local_ca_instance(raiseOnErr=True)
        takeover = True if self.options.force else None
        try:
            result = enable_crl_generation(api, takeover=takeover)
        except ConfirmationRequired as e:
            if not self._confirm_takeover(str(e)):
                raise ScriptError("CRL generation not enabled.")
            result = enable_crl_generation(api, takeover=True)
        if not result['changed']:
            logger.info("Nothing to do, CRL generation already enabled")
            return
        if result['repaired']:
            logger.info("CRL generation is partially enabled, repairing...")
        if result['crl']:
            logger.debug("%s", result['crl'])
        logger.info("CRL generation enabled on the local host. "
                    "Please make sure to have only a single CRL generation "
                    "master.")

    def disable(self):
        # When the local node is not a CA, nothing to do
        if not self.check_local_ca_instance():
            return
        result = disable_crl_generation(api)
        if not result['changed']:
            logger.info("Nothing to do, CRL generation already disabled")
            return
        if result['repaired']:
            logger.info("CRL generation is partially enabled, repairing...")
            return
        release = result['release'] or {}
        if release.get('crl_number') is not None:
            logger.info("Final CRL number: %s", release['crl_number'])
        if result['dogtag_ca_servers']:
            logger.info(
                "CRL generation disabled on the local host. Enable CRL "
                "generation on the Dogtag CA server that takes over now "
                "(run '%s enable' on it) and do not restart any other "
                "Dogtag CA server before that. Then run 'ipa-ca crl-verify' "
                "to check that every revoked certificate is on its CRL.",
                self.command_name)
        else:
            logger.info(
                "CRL generation disabled on the local host. "
                "Please make sure to configure CRL generation on another "
                "master with %s enable", self.command_name)

    def status(self):
        # When the local node is not a CA, return "disabled"
        if not self.check_local_ca_instance():
            print("CRL generation: disabled")
            return

        status = crl_generation_status(api)
        if not status['consistent']:
            raise cainstance.InconsistentCRLGenConfigException(
                "Configuration is inconsistent, please check the "
                "crlGenerationMaster flag of {host} and {conf} (mode: "
                "{mode})".format(host=api.env.host,
                                 conf=paths.HTTPD_IPA_CA_CONF,
                                 mode=status['httpd_mode']))
        if status['enabled']:
            print("CRL generation: enabled")
        else:
            print("CRL generation: disabled")
        crl = status['crl']
        if crl is None:
            logger.error("Unable to find last CRL")
            return
        if crl.get('this_update'):
            print("Last CRL update: {}".format(
                _format_crl_time(crl['this_update'])))
        if crl.get('crl_number') is not None:
            print("Last CRL Number: {}".format(crl['crl_number']))
        if status['generation_masters']:
            print("CRL generation master: {}".format(
                ', '.join(status['generation_masters'])))
        else:
            print("CRL generation master: none")
        if crl.get('foreign_writer'):
            logger.warning("Foreign CRL writer: %s", crl['foreign_writer'])
        if crl.get('stale'):
            logger.warning("The CRL is stale (nextUpdate %s has passed)",
                           crl.get('next_update'))
