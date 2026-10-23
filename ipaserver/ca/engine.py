#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Certificate authority engine: enrollment, retrieval, revocation.

Reproduces Dogtag 11.9 ``CertRequestServlet.enrollCert:109-180``,
``EnrollProfile``, ``CAService.issueX509Cert:543-830``/``storeX509Cert``,
``RevocationProcessor.validateCertificateToRevoke:203-236``,
``CertStatusUpdateTask`` and ``PruningJob`` (``doc/ng/ca-design.md``
18.1). Host-CA self renewal is never clamped (critic P0-3).
Owner: W2-engine.
"""

import logging

logger = logging.getLogger(__name__)


class EnrollmentResult:
    """Request record and (when issued) certificate record."""

    __slots__ = ('request', 'certificate')

    def __init__(self, request, certificate=None):
        self.request = request
        self.certificate = certificate


def new_serial_number():
    """Return a fresh RSNv3 serial (128 bit, top bit set)."""
    raise NotImplementedError


class CertificateAuthority:
    """Thread-safe CA service.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`
    """

    def __init__(self, runtime):
        self.runtime = runtime

    def enrollment_template(self, profile_id):
        """Return the CertEnrollmentRequest template of a profile."""
        raise NotImplementedError

    def enroll(self, profile_id, inputs, auth_token, authority_id=None,
               renewal=False, serial_number=None, remote_host='',
               remote_addr='', flags=()):
        """Process an enrollment (algorithm of design section 18.1.1).

        :param inputs: ``{input attribute name: value}``
        :param auth_token: :class:`ipaserver.ca.profile.context.AuthToken`
            from the agent authenticator, the ACME service or the install
            path only; never built from request data (design 10.3)
        :param flags: engine-internal request flags, never from REST
        :returns: list of :class:`EnrollmentResult`
        :raises PKIException: subclasses listed in section 9.3
        """
        raise NotImplementedError

    def review_request(self, request_id):
        """Return CertReviewResponse data of a request."""
        raise NotImplementedError

    def approve_request(self, request_id, agent):
        """Approve and issue a pending request."""
        raise NotImplementedError

    def reject_request(self, request_id, agent):
        """Reject a pending request."""
        raise NotImplementedError

    def cancel_request(self, request_id, agent):
        """Cancel a pending request."""
        raise NotImplementedError

    def get_request(self, request_id):
        """Return a request record.

        :raises RequestNotFoundException:
        """
        raise NotImplementedError

    def list_requests(self, state=None, request_type=None, start=0,
                      size=20):
        """List request records."""
        raise NotImplementedError

    def get_certificate(self, serial):
        """Return a certificate record.

        :raises CertNotFoundException:
        """
        raise NotImplementedError

    def search_certificates(self, criteria, start=0, size=20,
                            max_time=None):
        """Run a certificate search (size capped by configuration)."""
        raise NotImplementedError

    def certificate_chain(self, record):
        """Return ``[cert DER] + issuer chain`` for CertData."""
        raise NotImplementedError

    def revoke_certificate(self, serial, reason, agent,
                           invalidity_date=None, comments=None,
                           allow_ca=False, require_ca=False):
        """Revoke (reason 8 = unrevoke); returns the request record."""
        raise NotImplementedError

    def unrevoke_certificate(self, serial, agent):
        """Take a certificate off hold; returns the request record."""
        raise NotImplementedError

    def issue_direct(self, profile_id, csr, authority_id=None,
                     auth_token=None, flags=()):
        """Issue without the REST layer (install, system certificates)."""
        raise NotImplementedError

    def update_status(self, now=None):
        """Run the certificate status transitions; returns counters."""
        raise NotImplementedError

    def prune(self, now=None):
        """Delete expired certificates and stale requests; returns counters."""
        raise NotImplementedError

    def check_timezone(self, force=False):
        """Time-zone consistency check R-T1 (design 4.4).

        Compares stored ``notBefore`` wall times with the DER validity of
        recent certificate records; the result is cached for one hour.

        :returns: ``{'ok': bool, 'checked': n, 'offsets': [...]}``
        """
        raise NotImplementedError

    def is_ready(self):
        """True when LDAP, the host CA key and the R-T1 check are fine."""
        raise NotImplementedError
