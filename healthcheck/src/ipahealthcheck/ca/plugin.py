#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Checks of the native certificate authority of freeipa-ng.

The source ``ipahealthcheck.ca`` checks the native CA (``ipaserver.ca``):
the service and its worker, the key token and system certificates, the
time zone of the stored Dogtag dates (R-T1), the CRL generation role and
the CRL itself (R-C3, R-C4, R-C1 step 5), lightweight CA keys, the KRA,
ACME and OCSP (integration plan 3.11).

The checks read the CA through the ``ipa-ca`` administration tool, which
always runs as a separate process because it drops root privileges to the
CA account (integration plan 3.8), and through the read-only library calls
``ipaserver.ca.config.load_config`` and ``ipaserver.ca.worker.read_health``.
"""

import collections
import json
import logging
import tempfile

from cryptography import x509 as crypto_x509

from ipahealthcheck.core.plugin import Plugin, Registry

from ipalib import api, errors, x509
from ipalib.install import sysrestore
from ipaplatform.paths import paths
from ipapython import ipautil
from ipaserver.install import cainstance
from ipaserver.install import installutils

logger = logging.getLogger()

#: ``ipa-ca`` exit code of a successful command (``ipaserver.ca.cli``)
TOOL_OK = 0

#: format of the datetimes in the ``--json`` output of ``ipa-ca``
TOOL_DATETIME_FORMAT = '%Y-%m-%dT%H:%M:%SZ'

# migration-only: sysrestore module of a local Dogtag CA. ipa-server-upgrade
# moves it to the module of the native CA ('ipa-ca') when it converts the
# Dogtag CA; while it exists the Dogtag instance has not been converted.
DOGTAG_SYSRESTORE_MODULE = 'pki-tomcatd'


def dogtag_ca_configured():
    """True while this server has a Dogtag CA that was not converted to
       the native CA (sysrestore module ``pki-tomcatd``)."""
    sstore = sysrestore.StateFile(paths.SYSRESTORE)
    return sstore.has_state(DOGTAG_SYSRESTORE_MODULE)


class ToolResult(collections.namedtuple(
        'ToolResult', 'returncode data output error')):
    """Outcome of one ``ipa-ca`` invocation.

       returncode: exit code, None when the tool could not be started
       data: the parsed ``--json`` output, None when there is none
       output: stdout text
       error: stderr text (or the reason the tool could not run)
    """

    @property
    def message(self):
        """A short reason for a failed invocation"""
        text = (self.error or '').strip()
        if not text:
            text = (self.output or '').strip()
        if not text:
            text = 'ipa-ca exited with %s' % self.returncode
        lines = text.splitlines()
        return lines[-1] if lines else text


def run_ipa_ca(args):
    """Run ``ipa-ca`` with *args* and parse its JSON output.

       The tool prints JSON on stdout also when it exits 1 because the
       state it reports is bad (``status``, ``crl-status``,
       ``crl-verify``, ``timezone-check``, ``lwca key-status``,
       ``audit-verify``).

       :param args: list of arguments
       :returns: ToolResult
    """
    argv = [paths.IPA_CA_TOOL] + list(args)
    try:
        result = ipautil.run(argv, raiseonerr=False, capture_output=True,
                             capture_error=True)
    except OSError as e:
        logger.debug('Unable to run %s: %s', ' '.join(argv), e)
        return ToolResult(None, None, '', str(e))
    output = result.output or ''
    data = None
    if '--json' in args and output.strip():
        try:
            data = json.loads(output)
        except ValueError as e:
            logger.debug('%s printed no JSON: %s', ' '.join(argv), e)
    return ToolResult(result.returncode, data, output,
                      result.error_output or '')


def read_token_pin(token):
    """Return the PIN of a token of the native CA

       The PINs are in paths.IPA_CA_PASSWORD_CONF: ``internal=<pin>`` for
       the NSS softoken and ``hardware-<token>=<pin>`` for an HSM token.

       :param token: the HSM token name, 'internal' or None (softoken)
       :returns: the PIN or None when the file has no line for the token
       :raises: OSError when the file cannot be read
    """
    if token in (None, cainstance.INTERNAL_TOKEN):
        name = cainstance.INTERNAL_TOKEN
    else:
        name = 'hardware-' + token
    with open(paths.IPA_CA_PASSWORD_CONF, 'r') as passfile:
        for line in passfile:
            data = line.rstrip('\n').split('=', 1)
            if len(data) == 2 and data[0] == name:
                return data[1]
    return None


def ca_token_pin_file(token):
    """Write the PIN of a CA token to a temporary file

       :param token: the HSM token name, 'internal' or None (softoken)
       :returns: a NamedTemporaryFile (deleted on close) or None when the
                 PIN is not available
    """
    try:
        pin = read_token_pin(token)
    except OSError as e:
        logger.debug('Unable to read %s: %s', paths.IPA_CA_PASSWORD_CONF, e)
        return None
    if pin is None:
        return None
    pinfile = tempfile.NamedTemporaryFile(mode='w')
    pinfile.write(pin)
    pinfile.flush()
    return pinfile


class CAPlugin(Plugin):
    """Base class of the checks of the native CA"""

    def __init__(self, reg):
        super().__init__(reg)
        self.ca = cainstance.CAInstance(api.env.realm, host_name=api.env.host)
        self.conn = api.Backend.ldap2

    def ipa_ca(self, *args):
        """Run ``ipa-ca`` (results are shared by the checks of one run)"""
        return self.registry.ipa_ca(*args)

    def ca_config(self):
        """The parsed ``ipa-ca.conf`` (``ipaserver.ca.config.Config``)

           :raises: ipaserver.ca.errors.ConfigError or OSError
        """
        return self.registry.ca_config()

    def nickname_label(self, nickname):
        """Strip the HSM token prefix ``<token>:`` off a nickname"""
        token = self.ca.token_name
        if token and token != cainstance.INTERNAL_TOKEN:
            prefix = token + ':'
            if nickname.startswith(prefix):
                return nickname[len(prefix):]
        return nickname

    def token_certificate(self, nickname):
        """Return a certificate of the CA token as IPACertificate

           The system certificates are in the NSS database of the token
           (an HSM token is registered in it, its certificates carry the
           ``<token>:`` prefix).

           :param nickname: nickname without the token prefix
           :raises: RuntimeError when the certificate cannot be read
        """
        # deferred import for mock
        # pylint: disable=import-outside-toplevel
        from ipaserver.install import certs
        # pylint: enable=import-outside-toplevel
        if self.ca.hsm_enabled:
            token = self.ca.token_name
            nickname = '%s:%s' % (token, nickname)
        else:
            token = cainstance.INTERNAL_TOKEN
        pinfile = ca_token_pin_file(token)
        try:
            db = certs.CertDB(api.env.realm, paths.IPA_CA_TOKEN_DIR,
                              pwd_file=pinfile.name if pinfile else None)
            return db.get_cert_from_db(nickname)
        finally:
            if pinfile is not None:
                pinfile.close()


class CARegistry(Registry):
    """Registry of the checks of the native CA

       ca_configured follows the registry protocol of the core: it is
       True when the native CA is installed on this server.
    """
    def __init__(self):
        super().__init__()
        self.ca_configured = False
        self._tool_results = {}
        self._ca_config = None

    def initialize(self, framework, config, options=None):
        super().initialize(framework, config, options)
        self._tool_results = {}
        self._ca_config = None

        installutils.check_server_configuration()

        if not api.isdone('finalize'):
            if not api.isdone('bootstrap'):
                api.bootstrap(in_server=True,
                              context='ipahealthcheck',
                              log=None)
            if not api.isdone('finalize'):
                api.finalize()

        if not api.Backend.ldap2.isconnected():
            try:
                api.Backend.ldap2.connect()
            except (errors.CCacheError, errors.NetworkError) as e:
                logger.debug('Failed to connect to LDAP: %s', e)

        ca = cainstance.CAInstance(api.env.realm, host_name=api.env.host)
        self.ca_configured = ca.is_configured()

    def ipa_ca(self, *args):
        """Run ``ipa-ca`` once per argument list and remember the result"""
        if args not in self._tool_results:
            self._tool_results[args] = run_ipa_ca(args)
        return self._tool_results[args]

    def ca_config(self):
        """Load ``ipa-ca.conf`` once"""
        if self._ca_config is None:
            # deferred import for mock
            # pylint: disable=import-outside-toplevel
            from ipaserver.ca import config as ca_config
            # pylint: enable=import-outside-toplevel
            self._ca_config = ca_config.load_config(paths.IPA_CA_CONF)
        return self._ca_config


def parse_tool_datetime(value):
    """Parse a datetime of the ``ipa-ca --json`` output

       :returns: an aware UTC datetime or None
    """
    # deferred import to keep the module import light
    # pylint: disable=import-outside-toplevel
    from datetime import datetime, timezone
    # pylint: enable=import-outside-toplevel
    if not value:
        return None
    try:
        parsed = datetime.strptime(value, TOOL_DATETIME_FORMAT)
    except (TypeError, ValueError):
        logger.debug('Unexpected datetime %r', value)
        return None
    return parsed.replace(tzinfo=timezone.utc)


def load_ca_chain():
    """The certificates of /etc/ipa/ca.crt as cryptography certificates"""
    return [
        crypto_x509.load_der_x509_certificate(
            cert.public_bytes(x509.Encoding.DER))
        for cert in x509.load_certificate_list_from_file(paths.IPA_CA_CRT)
    ]


def find_issuer(cert, chain):
    """Return the certificate of *chain* that issued *cert*, or None

       The issuer must have the subject the certificate names as issuer
       and its key must verify the signature.
    """
    for candidate in chain:
        if candidate.subject != cert.issuer:
            continue
        try:
            cert.verify_directly_issued_by(candidate)
        except Exception as e:
            # ValueError (names), TypeError (key type) or InvalidSignature
            logger.debug('%s is not issued by %s: %r',
                         cert.subject.rfc4514_string(),
                         candidate.subject.rfc4514_string(), e)
            continue
        return candidate
    return None


registry = CARegistry()
