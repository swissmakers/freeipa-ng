#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""CRL generation role and CRL checks of the native CA.

The CRL generation master is the CA server whose ``cn=CA`` entry in
``cn=masters`` carries ``crlGenerationMaster`` (ADR-0001 4.10). While
Dogtag CA servers remain, one of them may generate the CRL instead; its
role is in its CS.cfg and invisible in LDAP. The checks implement the
foreign-writer guard (R-C3), the staleness alarm (R-C4) and the
consistency check after a hand-over (R-C1 step 5) of
``doc/ng/ca-design.md`` 8.5.
"""

import logging

from ipahealthcheck.ca.plugin import CAPlugin, registry
from ipahealthcheck.core.plugin import Result, duration
from ipahealthcheck.core import constants

from ipalib import api
from ipaserver import masters

logger = logging.getLogger()

#: at most this many serial numbers are listed in a result
MAX_LISTED_SERIALS = 10


def format_serials(serials):
    """Hexadecimal serial numbers, at most MAX_LISTED_SERIALS of them"""
    listed = []
    for serial in list(serials)[:MAX_LISTED_SERIALS]:
        try:
            listed.append('0x%x' % int(serial))
        except (TypeError, ValueError):
            listed.append(str(serial))
    return listed


class CRLPlugin(CAPlugin):
    """Base class of the checks that read ``ipa-ca crl-status``"""
    requires = ('dirsrv',)

    def crl_status(self):
        """``ipa-ca crl-status --json`` (dict) or a ToolResult on failure"""
        result = self.ipa_ca('crl-status', '--json')
        if isinstance(result.data, dict):
            return result.data
        return result


@registry
class CRLGenerationMasterCheck(CAPlugin):
    """Exactly one CA server is flagged as CRL generation master.

       No flagged server is a WARNING while Dogtag CA servers remain (one
       of them may generate the CRL) and an ERROR otherwise; several
       flagged servers are an ERROR.
    """
    requires = ('dirsrv',)

    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            return

        flagged = masters.find_crl_generation_masters(conn=self.conn)
        if len(flagged) == 1:
            yield Result(self, constants.SUCCESS,
                         key='crl_generation_master',
                         master=flagged[0],
                         local=flagged[0] == api.env.host.lower())
            return
        if len(flagged) > 1:
            yield Result(self, constants.ERROR,
                         key='crl_generation_master',
                         masters=flagged,
                         msg='Several CA servers are flagged as CRL '
                             'generation master: {masters}. Run '
                             'ipa-crlgen-manage disable on all but one.')
            return
        dogtag_servers = masters.find_dogtag_ca_servers(conn=self.conn)
        if dogtag_servers:
            yield Result(self, constants.WARNING,
                         key='crl_generation_master',
                         servers=dogtag_servers,
                         msg='No freeipa-ng CA server generates the CRL. '
                             'One of the Dogtag CA servers {servers} must '
                             'be the CRL generation master; check with '
                             'ipa-crlgen-manage status on them.')
        else:
            yield Result(self, constants.ERROR,
                         key='crl_generation_master',
                         msg='No CA server generates the CRL. Run '
                             'ipa-crlgen-manage enable on one CA server.')


@registry
class CRLForeignWriterCheck(CRLPlugin):
    """The CRL generation master is the only writer of the CRL (R-C3).

       When a Dogtag CA server still generates the CRL next to the
       flagged freeipa-ng server, the native CA stops generating it.
    """

    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            return

        status = self.crl_status()
        if not isinstance(status, dict):
            yield Result(self, constants.ERROR,
                         key='crl_foreign_writer',
                         error=status.message,
                         msg='Unable to read the CRL status: {error}')
            return
        if not status.get('generation_master'):
            # A Dogtag generator next to freeipa-ng replicas is the normal
            # state of a mixed topology, only the flagged server is
            # blocked by a foreign writer.
            yield Result(self, constants.SUCCESS,
                         key='crl_foreign_writer',
                         generation_master=False,
                         last_writer=status.get('last_writer'))
            return
        reason = status.get('foreign_writer')
        if reason:
            yield Result(self, constants.ERROR,
                         key='crl_foreign_writer',
                         reason=reason,
                         last_writer=status.get('last_writer'),
                         crl_number=status.get('crl_number'),
                         msg='Another CRL generator writes the CRL: '
                             '{reason}')
        else:
            yield Result(self, constants.SUCCESS,
                         key='crl_foreign_writer',
                         generation_master=True,
                         last_writer=status.get('last_writer'))


@registry
class CRLFreshnessCheck(CRLPlugin):
    """The CRL is renewed in time (R-C4).

       A CRL whose nextUpdate passed more than one hour ago means that no
       CRL generator works, for example after the Dogtag generator was
       removed without moving the role. The generation master must also
       publish the CRL file served as /ipa/crl/MasterCRL.bin.
    """

    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            return

        status = self.crl_status()
        if not isinstance(status, dict):
            yield Result(self, constants.ERROR,
                         key='crl_freshness',
                         error=status.message,
                         msg='Unable to read the CRL status: {error}')
            return
        if status.get('crl_number') is None:
            yield Result(self, constants.WARNING,
                         key='crl_freshness',
                         msg='No CRL has been generated yet')
            return
        if status.get('stale'):
            yield Result(self, constants.ERROR,
                         key='crl_freshness',
                         crl_number=status.get('crl_number'),
                         next_update=status.get('next_update'),
                         msg='CRL {crl_number} should have been replaced '
                             'at {next_update}: no CRL generator is '
                             'working. Check ipa-crlgen-manage status on '
                             'the CA servers.')
        else:
            yield Result(self, constants.SUCCESS,
                         key='crl_freshness',
                         crl_number=status.get('crl_number'),
                         this_update=status.get('this_update'),
                         next_update=status.get('next_update'))

        if status.get('generation_master'):
            if status.get('published_path'):
                yield Result(self, constants.SUCCESS,
                             key='crl_published',
                             path=status.get('published_path'))
            else:
                yield Result(self, constants.ERROR,
                             key='crl_published',
                             msg='The CRL generation master has not '
                                 'published a CRL file for '
                                 '/ipa/crl/MasterCRL.bin')


@registry
class CRLConsistencyCheck(CAPlugin):
    """Every revoked certificate is on the current CRL (R-C1 step 5).

       After a hand-over of the CRL role from freeipa-ng to Dogtag, a
       Dogtag generator that trusts a stale cache misses revocations.
    """
    requires = ('dirsrv',)

    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            return

        result = self.ipa_ca('crl-verify', '--json')
        report = result.data
        if not isinstance(report, dict):
            yield Result(self, constants.ERROR,
                         key='crl_consistency',
                         error=result.message,
                         msg='Unable to verify the CRL: {error}')
            return
        if report.get('error'):
            yield Result(self, constants.ERROR,
                         key='crl_consistency',
                         error=report['error'],
                         msg='Unable to verify the CRL: {error}')
            return
        if report.get('ok'):
            yield Result(self, constants.SUCCESS,
                         key='crl_consistency',
                         crl_number=report.get('crl_number'),
                         checked=report.get('checked'),
                         pending=len(report.get('pending') or ()))
            return
        missing = report.get('missing') or ()
        mismatch = report.get('reason_mismatch') or ()
        unexpected = report.get('unexpected') or ()
        yield Result(self, constants.ERROR,
                     key='crl_consistency',
                     crl_number=report.get('crl_number'),
                     missing=format_serials(missing),
                     missing_count=len(missing),
                     reason_mismatch=format_serials(mismatch),
                     reason_mismatch_count=len(mismatch),
                     unexpected=format_serials(unexpected),
                     unexpected_count=len(unexpected),
                     msg='CRL {crl_number} does not match the certificate '
                         'records: {missing_count} revoked certificate(s) '
                         'missing {missing}, {reason_mismatch_count} with '
                         'another reason, {unexpected_count} unexpected. '
                         'If a Dogtag server generates the CRL, run '
                         'ipa-ca crl-release --mark-new and restart it.')
