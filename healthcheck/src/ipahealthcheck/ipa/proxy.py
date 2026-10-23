#
# Copyright (C) 2021 FreeIPA Contributors see COPYING for license
#
"""httpd front end of the native CA.

``IPAProxySecretCheck`` keeps its name for monitoring and ``[excludes]``
compatibility (integration plan D-INT-17). It verified the AJP secrets
shared by httpd and Dogtag's Tomcat before freeipa-ng; the native CA runs
inside httpd (mod_wsgi daemon ``ipa-ca``), so the check now verifies that
``ipa-ca.conf`` wires the CA URL spaces to that daemon
(``doc/ng/ca-design.md`` 9.9, integration plan 3.7).
"""

import logging
import os
import re

from ipahealthcheck.ipa.plugin import IPAPlugin, registry
from ipahealthcheck.core.plugin import Result
from ipahealthcheck.core.plugin import duration
from ipahealthcheck.core import constants

from ipaplatform.constants import constants as platform_constants
from ipaplatform.paths import paths


logger = logging.getLogger()

#: result key of every result of IPAProxySecretCheck
PROXY_KEY = 'ipa_ca_httpd'

#: URL spaces the native CA application serves
CA_URL_SPACES = ('/ca', '/kra', '/pki', '/acme')

#: name of the mod_wsgi daemon process group of the native CA
WSGI_DAEMON = 'ipa-ca'

#: module the WSGI script must import the application from
WSGI_MODULE = 'ipaserver.ca.web'

_CONTINUATION_RE = re.compile(r'\\\n')
_COMMENT_RE = re.compile(r'^\s*#')


def read_ipa_ca_httpd_conf():
    """Read the httpd configuration of the native CA

       Split out to make it easier to mock. Returns None when the file
       does not exist.
    """
    try:
        with open(paths.HTTPD_IPA_CA_CONF, "r") as fd:
            return fd.read()
    except FileNotFoundError:
        return None


def read_ipa_ca_wsgi():
    """Read the WSGI script of the native CA, None when it is missing"""
    try:
        with open(paths.IPA_CA_WSGI, "r") as fd:
            return fd.read()
    except FileNotFoundError:
        return None


def pki_proxy_conf_exists():
    """True when the Dogtag AJP proxy configuration is still present"""
    # migration-only: ipa-pki-proxy.conf of a Dogtag CA; the native CA
    # installer and the conversion delete it
    return os.path.lexists(paths.HTTPD_IPA_PKI_PROXY_CONF)


def parse_directives(text):
    """Return the active httpd directives of *text*

       Continuation lines are joined, comments and empty lines dropped.

       :returns: list of (directive name, [arguments]) tuples
    """
    directives = []
    for line in _CONTINUATION_RE.sub(' ', text).splitlines():
        if _COMMENT_RE.match(line) or not line.strip():
            continue
        words = line.split()
        name = words[0].lstrip('<').rstrip('>')
        directives.append((name.lower(), [w.rstrip('>') for w in words[1:]]))
    return directives


def daemon_options(arguments):
    """Return the key=value options of a WSGIDaemonProcess directive"""
    options = {}
    for argument in arguments[1:]:
        if '=' in argument:
            key, value = argument.split('=', 1)
            options[key.lower()] = value
    return options


@registry
class IPAProxySecretCheck(IPAPlugin):
    """
    Ensure that httpd hands the CA URL spaces to the native CA

    The httpd configuration ipa-ca.conf must define the mod_wsgi daemon
    ipa-ca running as the CA account, map /ca, /kra, /pki and /acme to
    the WSGI script of the native CA, run the application in that daemon
    and export the TLS client certificate to it. The Dogtag AJP proxy
    configuration must be gone.
    """
    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug("CA is not configured, skipping IPAProxySecretCheck")
            return

        failures = False

        if pki_proxy_conf_exists():
            failures = True
            yield Result(
                self, constants.CRITICAL,
                key=PROXY_KEY,
                proxy_conf=paths.HTTPD_IPA_PKI_PROXY_CONF,
                msg='The Dogtag proxy configuration {proxy_conf} still '
                    'exists and competes with the native CA for the CA '
                    'URLs. Run ipa-server-upgrade to remove it.'
            )

        text = read_ipa_ca_httpd_conf()
        if text is None:
            yield Result(
                self, constants.CRITICAL,
                key=PROXY_KEY,
                httpd_conf=paths.HTTPD_IPA_CA_CONF,
                msg='The httpd configuration of the CA {httpd_conf} is '
                    'missing. Run ipa-server-upgrade to create it.'
            )
            return

        directives = parse_directives(text)

        def find(name):
            return [args for (dname, args) in directives if dname == name]

        daemons = [args for args in find('wsgidaemonprocess')
                   if args and args[0] == WSGI_DAEMON]
        if not daemons:
            failures = True
            yield Result(
                self, constants.CRITICAL,
                key=PROXY_KEY,
                httpd_conf=paths.HTTPD_IPA_CA_CONF,
                daemon=WSGI_DAEMON,
                msg='No WSGIDaemonProcess {daemon} is defined in '
                    '{httpd_conf}'
            )
        else:
            options = daemon_options(daemons[0])
            expected_user = str(platform_constants.IPA_CA_USER)
            expected_group = str(platform_constants.IPA_CA_GROUP)
            if (options.get('user') != expected_user or
                    options.get('group') != expected_group):
                failures = True
                yield Result(
                    self, constants.CRITICAL,
                    key=PROXY_KEY,
                    httpd_conf=paths.HTTPD_IPA_CA_CONF,
                    daemon=WSGI_DAEMON,
                    expected='%s:%s' % (expected_user, expected_group),
                    got='%s:%s' % (options.get('user'),
                                   options.get('group')),
                    msg='The WSGIDaemonProcess {daemon} in {httpd_conf} '
                        'runs as {got} instead of {expected}'
                )

        aliases = {args[0]: args[1] for args in find('wsgiscriptalias')
                   if len(args) >= 2}
        for space in CA_URL_SPACES:
            target = aliases.get(space)
            if target != paths.IPA_CA_WSGI:
                failures = True
                yield Result(
                    self, constants.CRITICAL,
                    key=PROXY_KEY,
                    httpd_conf=paths.HTTPD_IPA_CA_CONF,
                    location=space,
                    expected=paths.IPA_CA_WSGI,
                    got=target,
                    msg='{location} is not mapped to {expected} in '
                        '{httpd_conf} (WSGIScriptAlias: {got})'
                )

        if [WSGI_DAEMON] not in find('wsgiprocessgroup'):
            failures = True
            yield Result(
                self, constants.CRITICAL,
                key=PROXY_KEY,
                httpd_conf=paths.HTTPD_IPA_CA_CONF,
                daemon=WSGI_DAEMON,
                msg='The CA application is not assigned to the daemon '
                    'process group {daemon} (WSGIProcessGroup) in '
                    '{httpd_conf}'
            )

        if find('wsgiimportscript'):
            failures = True
            yield Result(
                self, constants.ERROR,
                key=PROXY_KEY,
                httpd_conf=paths.HTTPD_IPA_CA_CONF,
                msg='{httpd_conf} preloads the application with '
                    'WSGIImportScript; it must be created on the first '
                    'request of each daemon process'
            )

        exported = any('+ExportCertData' in args
                       for args in find('ssloptions'))
        if not exported:
            failures = True
            yield Result(
                self, constants.CRITICAL,
                key=PROXY_KEY,
                httpd_conf=paths.HTTPD_IPA_CA_CONF,
                msg='{httpd_conf} does not export the TLS client '
                    'certificate (SSLOptions +ExportCertData); agent '
                    'authentication of the CA fails'
            )

        proxies = [name for (name, args) in directives
                   if name in ('proxypass', 'proxypassmatch')]
        if proxies:
            failures = True
            yield Result(
                self, constants.ERROR,
                key=PROXY_KEY,
                httpd_conf=paths.HTTPD_IPA_CA_CONF,
                msg='{httpd_conf} contains proxy directives; the native '
                    'CA is served by mod_wsgi only'
            )

        wsgi = read_ipa_ca_wsgi()
        if wsgi is None:
            failures = True
            yield Result(
                self, constants.CRITICAL,
                key=PROXY_KEY,
                wsgi=paths.IPA_CA_WSGI,
                msg='The WSGI script of the CA {wsgi} is missing'
            )
        elif WSGI_MODULE not in wsgi:
            failures = True
            yield Result(
                self, constants.CRITICAL,
                key=PROXY_KEY,
                wsgi=paths.IPA_CA_WSGI,
                module=WSGI_MODULE,
                msg='The WSGI script {wsgi} does not load {module}'
            )

        if not failures:
            yield Result(self, constants.SUCCESS,
                         key=PROXY_KEY,
                         httpd_conf=paths.HTTPD_IPA_CA_CONF)
