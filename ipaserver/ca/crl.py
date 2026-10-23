#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""MasterCRL generation, schedule and file publishing.

Reproduces ``CRLIssuingPoint`` (``getFilter``, ``findNextUpdate:1694``,
``generateFullCRL``), ``CertRecordProcessor.process:209`` and
``FileBasedPublisher.java:285-420``; the generation master is the LDAP
flag ``crlGenerationMaster`` (ADR-0001 4.10). ``doc/ng/ca-design.md``
8.5, 18.4. Owner: W2-crl.
"""

import logging

logger = logging.getLogger(__name__)

CRL_UPDATE_SUCCESS = 'Success'
CRL_UPDATE_SCHEDULED = 'Scheduled'
CRL_UPDATE_DISABLED = 'Disabled'
CRL_UPDATE_FAILURE = 'Failure'
CRL_UPDATE_IN_PROGRESS = 'inProgress'


class CRLGenerationResult:
    """Outcome of one CRL generation."""

    __slots__ = ('crl_number', 'this_update', 'next_update', 'entries',
                 'der', 'published_path')

    def __init__(self, crl_number, this_update, next_update, entries, der,
                 published_path=None):
        self.crl_number = crl_number
        self.this_update = this_update
        self.next_update = next_update
        self.entries = entries
        self.der = der
        self.published_path = published_path


class CRLGenerator:
    """CRL service (generation on the master, serving everywhere).

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`
    """

    def __init__(self, runtime):
        self.runtime = runtime

    def is_generation_master(self):
        """True if this host carries the LDAP flag and may generate."""
        raise NotImplementedError

    def next_update_after(self, when):
        """Return the next schedule slot after *when*."""
        raise NotImplementedError

    def due(self, now=None):
        """True when a new CRL must be generated."""
        raise NotImplementedError

    def generate(self, reason='scheduled', now=None):
        """Generate, store and publish a CRL (master only).

        Refuses while :meth:`check_foreign_writer` reports a foreign
        generator and re-checks this host's flag before storing.
        """
        raise NotImplementedError

    def publish(self, crl_der, this_update):
        """Write ``MasterCRL-<ts>.der`` and update the link; returns path."""
        raise NotImplementedError

    def current(self):
        """Return the stored CRL issuing point record."""
        raise NotImplementedError

    def update_now(self, wait=True):
        """``updateCRL`` servlet behaviour; returns the crlUpdate value."""
        raise NotImplementedError

    def check_foreign_writer(self, record=None, now=None):
        """Foreign-writer guard R-C3 (design 8.5).

        Compares the record's ``(crlNumber, thisUpdate)`` and
        ``modifiersName`` with ``[paths] state_dir/crl.state``.

        :returns: a reason text when a non-ng generator is active, else None
        """
        raise NotImplementedError

    def release(self, mark_new_only=False):
        """Hand the CRL role to a Dogtag server (R-C1 steps 1-3).

        Final CRL, removal of this host's ``crlGenerationMaster`` flag
        (privileged connection), then ``firstUnsaved: -2``. Root only.
        """
        raise NotImplementedError

    def take_over(self):
        """Acknowledge a foreign writer after the Dogtag master was
        disabled (R-C2): store the record's values in ``crl.state``."""
        raise NotImplementedError

    def verify_published(self):
        """Check that every in-validity host-CA REVOKED record is on the
        current MasterCRL with its reason (R-C1 step 5).

        :returns: ``{'missing': [serials], 'unexpected': [serials],
            'crl_number': n}``
        """
        raise NotImplementedError
