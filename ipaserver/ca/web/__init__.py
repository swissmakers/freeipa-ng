#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""WSGI application of the native CA (mod_wsgi daemon ``ipa-ca``).

Serves the Dogtag REST v2/v1 subset, legacy servlets, KRA, OCSP/CRL and
ACME routes (``doc/ng/ca-design.md`` sections 9, 10.2, 19.1). Importing
this package has no side effects; the runtime is built on the first
request in each daemon process. Owner: W3-web.
"""

import logging

logger = logging.getLogger(__name__)

__all__ = ['application']

_application = None


def application(environ, start_response):
    """mod_wsgi entry point (``WSGIScriptAlias`` target)."""
    raise NotImplementedError
