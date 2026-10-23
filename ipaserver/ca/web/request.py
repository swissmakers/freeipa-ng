#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Request wrapper: bounded body, JSON/form parsing, client certificate.

The client certificate is taken only from the WSGI environ keys that
mod_ssl sets with ``SSLOptions +StdEnvVars +ExportCertData``:
``environ['SSL_CLIENT_CERT']`` (PEM), accepted only when
``environ['SSL_CLIENT_VERIFY'] == 'SUCCESS'``. mod_wsgi does not offer
``mod_ssl.var_lookup`` to WSGI applications, and request headers (which
only ever produce ``HTTP_*`` keys) are never used for identity
(``doc/ng/ca-design.md`` 9.9, 10.2, D-CA-31). TLS is detected with
``environ['wsgi.url_scheme'] == 'https'``. Owner: W3-web.
"""

import logging

logger = logging.getLogger(__name__)


class Request:
    """One HTTP request.

    :param environ: WSGI environ
    :param max_body: maximum body size in bytes
    """

    def __init__(self, environ, max_body):
        self.environ = environ
        self.max_body = max_body

    @property
    def method(self):
        """HTTP method (upper case)."""
        raise NotImplementedError

    @property
    def path(self):
        """Request path (``SCRIPT_NAME`` + ``PATH_INFO``)."""
        raise NotImplementedError

    @property
    def raw_uri(self):
        """``REQUEST_URI`` as sent by the client (not slash-merged).

        Used by the OCSP GET handler, whose base64 payload contains ``/``
        (design 9.6.5).
        """
        raise NotImplementedError

    @property
    def query(self):
        """Parsed query string ``{name: [values]}``."""
        raise NotImplementedError

    @property
    def headers(self):
        """Case-insensitive header mapping."""
        raise NotImplementedError

    @property
    def remote_addr(self):
        """Client address as seen by httpd."""
        raise NotImplementedError

    @property
    def is_tls(self):
        """True when ``environ['wsgi.url_scheme'] == 'https'``."""
        raise NotImplementedError

    def body(self):
        """Return the body bytes.

        Reads at most ``max_body + 1`` bytes from ``wsgi.input`` whatever
        ``CONTENT_LENGTH`` says (absent, wrong or chunked) and refuses a
        declared length above the limit before reading (design 10.8).

        :raises BadRequestException: when larger than *max_body* (413)
        """
        raise NotImplementedError

    def json(self):
        """Return the decoded JSON body.

        :raises BadRequestException: invalid or too deeply nested JSON
        """
        raise NotImplementedError

    def form(self):
        """Return urlencoded body and query parameters ``{name: value}``."""
        raise NotImplementedError

    def param(self, name, default=None):
        """Return the first query (or form) value of *name*."""
        raise NotImplementedError

    def client_certificate(self):
        """Return the verified client certificate DER or None.

        DER of ``environ['SSL_CLIENT_CERT']`` iff
        ``environ['SSL_CLIENT_VERIFY'] == 'SUCCESS'``; any other value
        (``NONE``, ``GENEROUS``, ``FAILED:...``), a missing key or an
        unparsable PEM gives None. ``HTTP_*`` keys are never consulted.
        """
        raise NotImplementedError
