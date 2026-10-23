#
# Copyright (C) 2019 FreeIPA Contributors see COPYING for license
#
"""CA connectivity through the IPA framework.

The source keeps its name although freeipa-ng runs a native CA (integration
plan D-INT-17): ``DogtagCertsConnectivityCheck`` only uses the ``cert_show``
command, which works against the native CA and against Dogtag peers. The
former ``DogtagCertsConfigCheck`` compared the NSS database with ``CS.cfg``
and was removed, the native CA has no ``CS.cfg``.
"""

import logging

from ipahealthcheck.dogtag.plugin import DogtagPlugin, registry
from ipahealthcheck.core.plugin import Result
from ipahealthcheck.core.plugin import duration
from ipahealthcheck.core import constants

from ipalib import api, errors, x509
from ipaplatform.paths import paths

logger = logging.getLogger()


@registry
class DogtagCertsConnectivityCheck(DogtagPlugin):
    """
    Test basic connectivity by using cert-show to fetch a cert

    The RA agent certificate is used because if a CA is configured we
    know this certificate should exist. Use its serial number to do
    the lookup.
    """
    requires = ('dirsrv',)

    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping connectivity check')
            return

        try:
            cert = x509.load_certificate_from_file(paths.RA_AGENT_PEM)
        except Exception as e:
            yield Result(self, constants.ERROR,
                         key='ipa_ra_crt_file_missing',
                         path=paths.RA_AGENT_PEM,
                         error=str(e),
                         msg='The IPA RA cert file {path} could not be '
                             'opened: {error}')
            return

        # We used to use serial #1 but with RSNv3 it can be anything.
        try:
            api.Command.cert_show(cert.serial_number, all=True)
        except errors.CertificateOperationError as e:
            if 'not found' in str(e):
                yield Result(self, constants.ERROR,
                             key='cert_show_ra',
                             error=str(e),
                             serial=str(cert.serial_number),
                             msg='Serial number not found: {error}')
            else:
                yield Result(self, constants.ERROR,
                             key='cert_show_ra',
                             error=str(e),
                             serial=str(cert.serial_number),
                             msg='Request for certificate failed: {error}')
        except Exception as e:
            yield Result(self, constants.ERROR,
                         key='cert_show_ra',
                         error=str(e),
                         serial=str(cert.serial_number),
                         msg='Request for certificate failed: {error}')
        else:
            yield Result(self, constants.SUCCESS)
