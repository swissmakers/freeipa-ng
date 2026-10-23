#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``/acme/*`` routes (design 9.7). Owner: W3-web."""

import logging

logger = logging.getLogger(__name__)


def handle_directory(runtime, request, params):
    """``GET /acme/directory``."""
    raise NotImplementedError


def handle_new_nonce(runtime, request, params):
    """``HEAD|GET /acme/new-nonce``."""
    raise NotImplementedError


def handle_jws_post(runtime, request, params):
    """Every JWS-authenticated ``POST /acme/...`` resource."""
    raise NotImplementedError


def handle_admin(runtime, request, params):
    """``/acme/enable|disable|login|logout`` (ACME admin certificate)."""
    raise NotImplementedError
