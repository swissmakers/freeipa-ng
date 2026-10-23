#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""RFC 6960 OCSP responder with Dogtag 11.9 semantics.

``CAEngine.validate:2162-2275``, ``CertificateAuthority.processRequest``,
``getCertStatusFromDB:1265-1319``; multi CertID, nonce echo, per-CA
signers, optional bounded cache (``doc/ng/ca-design.md`` 18.5).
Owner: W2-crl.
"""

import logging

logger = logging.getLogger(__name__)


class OCSPResponder:
    """Thread-safe OCSP responder.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`
    """

    def __init__(self, runtime):
        self.runtime = runtime

    def respond(self, request_der):
        """Return a DER OCSPResponse (errors as OCSP error statuses).

        Unparsable requests and nonces longer than 32 octets give
        ``malformedRequest`` (D-CA-25); more than ``[ocsp]
        max_concurrent`` concurrent signatures give ``tryLater``.
        """
        raise NotImplementedError

    def respond_get(self, raw_tail):
        """Handle the GET form.

        :param raw_tail: the raw ``REQUEST_URI`` part after ``/ca/ocsp/``
            (not ``PATH_INFO``: httpd merges ``//``), percent-decoded once,
            length-checked, then base64-decoded (design 9.6.5)
        """
        raise NotImplementedError
