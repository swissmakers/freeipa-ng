#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Request dispatcher: routing, authentication, error mapping.

``doc/ng/ca-design.md`` 19.1. Owner: W3-web.
"""

import logging

logger = logging.getLogger(__name__)


class CAApplication:
    """WSGI callable.

    :param runtime_factory: ``callable() -> Runtime`` (default
        :func:`ipaserver.ca.runtime.get_runtime`)
    :param router: :class:`~.routing.Router` (default: full route table)
    """

    def __init__(self, runtime_factory=None, router=None):
        self.runtime_factory = runtime_factory
        self.router = router

    def __call__(self, environ, start_response):
        """Handle one request; never raises."""
        raise NotImplementedError
