#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Route table of the CA web application (design section 9.3).

Owner: W3-web.
"""

import logging

logger = logging.getLogger(__name__)

AUTH_NONE = 'none'
AUTH_AGENT = 'agent'
AUTH_CMA = 'cma'
AUTH_DRM = 'drm'
AUTH_ACME_ADMIN = 'acme-admin'
AUTH_SDA = 'sda'


class Route:
    """One route.

    :param pattern: path template; ``{name}`` captures one segment,
        ``{name*}`` (last segment only) captures the rest of the path
        including ``/`` (OCSP GET, KRA ``keys/active``; design 9.3)
    :param auth: one of the ``AUTH_*`` constants
    :param max_body: body limit override in bytes
    :param tls_only: refuse plain HTTP
    """

    __slots__ = ('method', 'pattern', 'handler', 'auth', 'max_body',
                 'tls_only', 'name')

    def __init__(self, method, pattern, handler, auth, max_body=None,
                 tls_only=True, name=None):
        self.method = method
        self.pattern = pattern
        self.handler = handler
        self.auth = auth
        self.max_body = max_body
        self.tls_only = tls_only
        self.name = name


class Router:
    """Path matcher (exact segments, ``{name}`` and tail ``{name*}``)."""

    def __init__(self, routes=()):
        self.routes = list(routes)

    def add(self, route):
        """Register a route."""
        raise NotImplementedError

    def match(self, method, path):
        """Return ``(route, params)``.

        :raises ResourceNotFoundException: no route (served as plain 404)
        :raises CAValueError: route exists with another method (405)
        """
        raise NotImplementedError


def build_routes(config=None):
    """Return the complete list of routes of section 9.3.

    :param config: :class:`ipaserver.ca.config.CAConfig`; ``[ca]
        revoke_ca_endpoint`` decides whether route 8 exists
    """
    raise NotImplementedError
