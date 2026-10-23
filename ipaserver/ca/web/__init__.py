#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""WSGI application of the native CA (mod_wsgi daemon ``ipa-ca``).

Serves the Dogtag REST v2/v1 subset, legacy servlets, KRA, OCSP/CRL and
ACME routes (``doc/ng/ca-design.md`` sections 9, 10.2, 19.1). Importing
this package has no side effects; the runtime is built on the first
request in each daemon process. Owner: W3-web.

httpd configuration (``ipa-ca.wsgi``)::

    from ipaserver.ca.web import application
"""

import logging
import threading

logger = logging.getLogger(__name__)

__all__ = ['application']

_application = None
_application_lock = threading.Lock()


def _get_application():
    global _application
    app = _application
    if app is None:
        with _application_lock:
            if _application is None:
                from ipaserver.ca.web.app import CAApplication
                _application = CAApplication()
            app = _application
    return app


def application(environ, start_response):
    """mod_wsgi entry point (``WSGIScriptAlias`` target).

    The :class:`~ipaserver.ca.web.app.CAApplication` is created on the
    first call; it obtains the per-process runtime
    (:func:`ipaserver.ca.runtime.get_runtime`, ``/etc/ipa/ca/ipa-ca.conf``)
    for every request, so ``fork()`` and configuration reloads are safe.
    """
    return _get_application()(environ, start_response)
