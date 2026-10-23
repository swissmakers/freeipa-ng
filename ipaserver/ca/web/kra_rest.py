#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Handlers of ``/kra/{v2,rest}/*`` (design 9.3 rows 38-45).

Both flavours are first-class: 4.13.4 servers send every vault call to
``/kra/rest`` (v1 URLs in responses, design 9.4.9). Owner: W3-web.
"""

import logging

logger = logging.getLogger(__name__)


def handle_transport_cert(runtime, request, params):
    """Row 38."""
    raise NotImplementedError


def handle_list_keys(runtime, request, params):
    """Row 39."""
    raise NotImplementedError


def handle_get_key(runtime, request, params):
    """Row 40 (``keys/active/{clientKeyID*}`` is a tail capture)."""
    raise NotImplementedError


def handle_modify_key_status(runtime, request, params):
    """Row 41."""
    raise NotImplementedError


def handle_retrieve_key(runtime, request, params):
    """Row 42."""
    raise NotImplementedError


def handle_key_request(runtime, request, params):
    """Row 43."""
    raise NotImplementedError


def handle_list_key_requests(runtime, request, params):
    """Row 44."""
    raise NotImplementedError


def handle_key_request_action(runtime, request, params):
    """Row 45."""
    raise NotImplementedError
