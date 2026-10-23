#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Legacy servlets: getStatus, getCertChain, getCRL, updateCRL, OCSP.

Formats ``doc/ng/ca-design.md`` 9.6 (rows 46-53). Owner: W3-web.
"""

import logging

logger = logging.getLogger(__name__)


def handle_get_status(runtime, request, params):
    """Row 46."""
    raise NotImplementedError


def handle_get_cert_chain(runtime, request, params):
    """Row 47."""
    raise NotImplementedError


def handle_get_crl(runtime, request, params):
    """Row 48."""
    raise NotImplementedError


def handle_update_crl(runtime, request, params):
    """Row 49."""
    raise NotImplementedError


def handle_ocsp_get(runtime, request, params):
    """Row 50: payload from the raw ``REQUEST_URI`` tail (design 9.6.5)."""
    raise NotImplementedError


def handle_ocsp_post(runtime, request, params):
    """Row 51."""
    raise NotImplementedError


def handle_not_implemented(runtime, request, params):
    """Row 52 (501 XML)."""
    raise NotImplementedError
