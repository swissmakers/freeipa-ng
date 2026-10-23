#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Response helpers (Dogtag JSON, errors, raw bodies, XML).

Owner: W3-web.
"""

import logging

logger = logging.getLogger(__name__)


class Response:
    """WSGI response: status code, header list and body bytes."""

    __slots__ = ('status', 'headers', 'body')

    def __init__(self, status, headers=(), body=b''):
        self.status = status
        self.headers = list(headers)
        self.body = body

    def __call__(self, start_response):
        """Start the WSGI response and return the body iterable."""
        raise NotImplementedError


def json_response(obj, status=200, pretty=True, headers=()):
    """JSON response with the agent security headers."""
    raise NotImplementedError


def error_response(exc, pretty=True):
    """Dogtag JSON error body for a PKIException (section 9.2)."""
    raise NotImplementedError


def raw_response(data, content_type, status=200, headers=()):
    """Arbitrary bytes response."""
    raise NotImplementedError


def empty_response(status=204):
    """Empty response."""
    raise NotImplementedError


def xml_response(text, status=200):
    """XML response (legacy servlets)."""
    raise NotImplementedError


def not_found():
    """Plain-text 404 (unknown route)."""
    raise NotImplementedError


def method_not_allowed(allowed):
    """405 with ``Allow``."""
    raise NotImplementedError
