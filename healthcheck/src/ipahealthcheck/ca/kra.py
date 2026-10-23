#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""KRA (vault) checks of the native CA."""

import logging

from ipahealthcheck.ca.plugin import CAPlugin, registry
from ipahealthcheck.core.plugin import Result, duration
from ipahealthcheck.core import constants

from ipalib import api, x509
from ipaserver.ca import constants as ca_constants
from ipaserver.install import krainstance

logger = logging.getLogger()


@registry
class KRAConnectivityCheck(CAPlugin):
    """The KRA answers vault requests with this server's transport
       certificate.

       vaultconfig_show retrieves the transport certificate from a KRA of
       the topology through the framework; the KRA servers share the
       transport key, so it must equal transportCert cert-pki-kra of the
       local token.
    """
    requires = ('dirsrv',)

    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            return
        if not krainstance.KRAInstance(api.env.realm).is_installed():
            logger.debug('KRA is not installed, skipping')
            return

        nickname = ca_constants.KRA_TRANSPORT_NICKNAME
        try:
            result = api.Command.vaultconfig_show()
            served = result['result']['transport_cert']
        except Exception as e:
            yield Result(self, constants.ERROR,
                         key='kra_connectivity',
                         error=str(e),
                         msg='Unable to retrieve the KRA transport '
                             'certificate with vaultconfig-show: {error}')
            return

        try:
            local = self.token_certificate(nickname).public_bytes(
                x509.Encoding.DER)
        except Exception as e:
            yield Result(self, constants.ERROR,
                         key='kra_connectivity',
                         nickname=nickname,
                         error=str(e),
                         msg='Unable to read {nickname} from the CA token: '
                             '{error}')
            return

        if bytes(served) != local:
            yield Result(self, constants.ERROR,
                         key='kra_connectivity',
                         nickname=nickname,
                         msg='The KRA serves another transport certificate '
                             'than {nickname} of the local token')
        else:
            yield Result(self, constants.SUCCESS,
                         key='kra_connectivity',
                         nickname=nickname)
