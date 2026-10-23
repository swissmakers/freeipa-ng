#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``ipa-ca.service`` scheduler daemon (``python3 -m ipaserver.ca.worker``).

Jobs: CRL generation and certificate status update on the CRL generation
master, LWCA renewal on the LWCA renewer, LWCA key sync (with orphan
removal), ACME maintenance, pruning, token reload, time-zone check
(``doc/ng/ca-design.md`` 19.2).
Owner: W3-ops.
"""

import logging
import sys

logger = logging.getLogger(__name__)


class Job:
    """Periodic job.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`
    """

    name = None
    interval = 60

    def __init__(self, runtime):
        self.runtime = runtime

    def enabled(self):
        """Role and configuration check, re-evaluated before every run."""
        raise NotImplementedError

    def run(self, now):
        """Run once; returns a summary dict."""
        raise NotImplementedError


class CRLJob(Job):
    """Generate MasterCRL when due (CRL generation master)."""
    name = 'crl'


class CertStatusJob(Job):
    """Certificate status transitions (CRL generation master)."""
    name = 'cert-status'


class LWCARenewalJob(Job):
    """Renew expiring LWCA certificates (the LWCA renewer, design 18.2)."""
    name = 'lwca-renewal'


class LWCAKeySyncJob(Job):
    """Import missing LWCA keys and renewed LWCA certificates."""
    name = 'lwca-key-sync'


class ACMEMaintenanceJob(Job):
    """Purge the host nonce store; remove expired ACME objects."""
    name = 'acme-maintenance'


class PruningJob(Job):
    """Certificate and request pruning (when enabled)."""
    name = 'pruning'


class TokenReloadJob(Job):
    """Pick up NSS DB changes written by certmonger."""
    name = 'token-reload'


class TimezoneCheckJob(Job):
    """Hourly time-zone consistency check R-T1 (runs first)."""
    name = 'timezone-check'


class Scheduler:
    """Runs jobs sequentially; a failing job never stops the scheduler."""

    def __init__(self, runtime, jobs=None, clock=None):
        self.runtime = runtime
        self.jobs = jobs
        self.clock = clock

    def run_once(self, now=None):
        """Run every due job once; returns ``{job: summary}``."""
        raise NotImplementedError

    def run_forever(self, stop_event):
        """Loop until *stop_event* is set (sd_notify integration)."""
        raise NotImplementedError


def main(argv=None):
    """Service entry point; returns the exit code."""
    raise NotImplementedError


if __name__ == '__main__':
    sys.exit(main())
