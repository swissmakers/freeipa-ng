#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ACME service of the native CA."""

import json
import logging

from ipahealthcheck.ca.plugin import CAPlugin, registry
from ipahealthcheck.core.plugin import Result, duration
from ipahealthcheck.core import constants

from ipalib import api
from ipaplatform.paths import paths
from ipapython import dogtag

logger = logging.getLogger()

#: path of the ACME directory
ACME_DIRECTORY_PATH = '/acme/directory'

#: resources every ACME directory must announce (RFC 8555 7.1.1)
ACME_RESOURCES = ('newNonce', 'newAccount', 'newOrder')


def get_acme_directory(host):
    """Fetch the ACME directory of *host* over HTTPS

       The TLS certificate of the server is verified with the IPA CA.

       :returns: (HTTP status, body bytes)
    """
    status, _headers, body = dogtag.https_request(
        host, 443, ACME_DIRECTORY_PATH,
        cafile=paths.IPA_CA_CRT,
        client_certfile=None,
        client_keyfile=None,
        method='GET')
    return status, body


@registry
class ACMEEndpointCheck(CAPlugin):
    """When ACME is enabled, this server serves a valid ACME directory.

       ACME is enabled topology wide (ipa-acme-manage enable); the
       directory of this server is requested at
       https://<this server>/acme/directory.
    """
    requires = ('dirsrv',)

    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            return

        result = self.ipa_ca('status', '--json')
        report = result.data
        acme = report.get('acme') if isinstance(report, dict) else None
        if not isinstance(acme, dict) or 'enabled' not in acme:
            if isinstance(acme, dict) and acme.get('error'):
                error = acme['error']
            else:
                error = result.message
            yield Result(self, constants.ERROR,
                         key='acme',
                         error=error,
                         msg='Unable to determine whether ACME is '
                             'enabled: {error}')
            return
        if not acme['enabled']:
            yield Result(self, constants.SUCCESS,
                         key='acme',
                         enabled=False)
            return

        url = 'https://%s%s' % (api.env.host, ACME_DIRECTORY_PATH)
        try:
            status, body = get_acme_directory(api.env.host)
        except Exception as e:
            yield Result(self, constants.ERROR,
                         key='acme',
                         url=url,
                         error=str(e),
                         msg='Unable to fetch the ACME directory {url}: '
                             '{error}')
            return
        if status != 200:
            yield Result(self, constants.ERROR,
                         key='acme',
                         url=url,
                         status=status,
                         msg='The ACME directory {url} answers HTTP '
                             '{status} although ACME is enabled')
            return
        try:
            directory = json.loads(body)
        except (TypeError, ValueError) as e:
            yield Result(self, constants.ERROR,
                         key='acme',
                         url=url,
                         error=str(e),
                         msg='The ACME directory {url} is not JSON: '
                             '{error}')
            return
        if not isinstance(directory, dict):
            directory = {}
        missing = [name for name in ACME_RESOURCES
                   if not isinstance(directory.get(name), str)
                   or not directory[name].startswith('https://')]
        if missing:
            yield Result(self, constants.ERROR,
                         key='acme',
                         url=url,
                         missing=missing,
                         msg='The ACME directory {url} lacks {missing}')
        else:
            yield Result(self, constants.SUCCESS,
                         key='acme',
                         enabled=True,
                         url=url)
