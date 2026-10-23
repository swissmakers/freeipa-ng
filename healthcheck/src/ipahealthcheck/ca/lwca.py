#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Lightweight CA keys of the native CA.

Every CA server needs the signing key of every lightweight CA in its
token; the worker of ``ipa-ca.service`` fetches the keys of new
lightweight CAs from the other CA servers (key sync).
"""

import logging

from ipahealthcheck.ca.plugin import CAPlugin, registry
from ipahealthcheck.core.plugin import Result, duration
from ipahealthcheck.core import constants

logger = logging.getLogger()


@registry
class LWCAKeysPresentCheck(CAPlugin):
    """Every lightweight CA key is present in the local token."""
    requires = ('dirsrv',)

    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            return

        result = self.ipa_ca('lwca', 'key-status', '--json')
        report = result.data
        if not isinstance(report, dict):
            yield Result(self, constants.ERROR,
                         key='lwca_keys',
                         error=result.message,
                         msg='Unable to read the lightweight CA key '
                             'status: {error}')
            return

        failed = False
        count = 0
        for row in report.get('authorities') or ():
            if not isinstance(row, dict) or row.get('host_ca'):
                continue
            count += 1
            name = row.get('id') or row.get('dn')
            if not row.get('key_present'):
                failed = True
                # a disabled lightweight CA issues nothing, its missing
                # key only matters once it is enabled again
                severity = constants.ERROR if row.get('enabled') \
                    else constants.WARNING
                yield Result(self, severity,
                             key=name,
                             dn=row.get('dn'),
                             enabled=row.get('enabled'),
                             key_hosts=row.get('key_hosts'),
                             msg='The signing key of the lightweight CA '
                                 '{key} is not in the local token. The '
                                 'key sync of ipa-ca.service fetches it '
                                 'from {key_hosts}; run ipa-ca lwca sync '
                                 'to retry now.')
            elif row.get('note'):
                failed = True
                yield Result(self, constants.WARNING,
                             key=name,
                             dn=row.get('dn'),
                             note=row.get('note'),
                             msg='Lightweight CA {key}: {note}')
        if not failed:
            yield Result(self, constants.SUCCESS,
                         key='lwca_keys',
                         count=count)
