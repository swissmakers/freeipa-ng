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

import base64
import binascii
import http.cookies
import json
import logging
import re
import urllib.parse

from cryptography import x509 as crypto_x509

from ipaserver.ca import errors

logger = logging.getLogger(__name__)

__all__ = ['Request', 'MSG_TOO_LARGE', 'MAX_QUERY_LENGTH',
           'MAX_QUERY_FIELDS', 'log_text']

MSG_TOO_LARGE = 'Request entity too large'
#: longest accepted query string (characters)
MAX_QUERY_LENGTH = 8192
#: most query (and form) fields parsed
MAX_QUERY_FIELDS = 128
#: largest accepted client certificate PEM
MAX_CLIENT_CERT_PEM = 65536
#: largest Cookie header parsed
MAX_COOKIE_LENGTH = 4096
#: JSON nesting depth limit (Dogtag documents are at most 7 deep)
MAX_JSON_DEPTH = 32
#: longest piece of request data written into a log line
MAX_LOG_TEXT = 256
_READ_CHUNK = 65536
_PEM_RE = re.compile(
    r'\A\s*-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*'
    r'-----END CERTIFICATE-----\s*\Z', re.ASCII)
_HOST_RE = re.compile(
    r'\A(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
    r'(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*'
    r'|\[[0-9A-Fa-f:.]{2,45}\])\Z', re.ASCII)
_PORT_RE = re.compile(r'\A[0-9]{1,5}\Z', re.ASCII)


def log_text(value, limit=MAX_LOG_TEXT):
    """*value* for a log line: truncated to *limit* characters, control
    and non-ASCII characters escaped, so request data cannot forge or
    split journal lines (CWE-117)."""
    text = str(value)
    clipped = len(text) > limit
    text = text[:limit].encode('ascii', 'backslashreplace').decode('ascii')
    text = ''.join(c if c.isprintable() else '\\x%02x' % ord(c)
                   for c in text)
    return text + '...' if clipped else text


def _too_large():
    return errors.BadRequestException(MSG_TOO_LARGE, code=413)


def _json_depth(value, depth=0):
    """Raise ``BadRequestException`` for documents nested too deeply."""
    if depth > MAX_JSON_DEPTH:
        raise errors.BadRequestException('Invalid JSON: nested too deeply')
    if isinstance(value, dict):
        for item in value.values():
            _json_depth(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _json_depth(item, depth + 1)


def _reject_constant(name):
    raise ValueError("invalid JSON constant %s" % name)


def split_host(value):
    """Return ``(host, port or None)`` of a ``Host`` header, or None when
    it is not a plain host name/IP literal with an optional port."""
    if not isinstance(value, str) or not value or len(value) > 300:
        return None
    host, port = value, None
    if value.startswith('['):
        end = value.find(']')
        if end < 0:
            return None
        host, rest = value[:end + 1], value[end + 1:]
        if rest:
            if not rest.startswith(':'):
                return None
            port = rest[1:]
    elif ':' in value:
        host, port = value.rsplit(':', 1)
    if not _HOST_RE.match(host):
        return None
    if port is not None:
        if not _PORT_RE.match(port) or not 0 < int(port) < 65536:
            return None
        port = int(port)
    return host.lower(), port


class Request:
    """One HTTP request.

    :param environ: WSGI environ
    :param max_body: maximum body size in bytes (may be changed before
        :meth:`body` is called first, e.g. per route)

    :ivar auth_token: :class:`~ipaserver.ca.profile.context.AuthToken` of
        the authenticated agent (set by the application) or None
    :ivar agent: :class:`~ipaserver.ca.web.auth.AgentIdentity` of the
        authenticated agent (account data for ``account/login``) or None
    :ivar route: the matched :class:`~ipaserver.ca.web.routing.Route`
    """

    def __init__(self, environ, max_body):
        if not isinstance(environ, dict):
            raise errors.CAValueError("environ must be a dict")
        self.environ = environ
        self.max_body = max_body
        self.auth_token = None
        self.agent = None
        self.route = None
        self._body = None
        self._query = None
        self._headers = None
        self._form = None

    def __repr__(self):
        return '<Request %s %s>' % (self.method, self.path)

    @property
    def method(self):
        """HTTP method (upper case)."""
        return str(self.environ.get('REQUEST_METHOD') or 'GET').upper()

    @property
    def path(self):
        """Request path (``SCRIPT_NAME`` + ``PATH_INFO``).

        WSGI delivers the decoded path as latin-1 code points of the
        original bytes; it is re-decoded as UTF-8 where possible.
        """
        text = (self.environ.get('SCRIPT_NAME') or '') + \
            (self.environ.get('PATH_INFO') or '')
        try:
            return text.encode('latin-1').decode('utf-8')
        except (UnicodeEncodeError, UnicodeDecodeError):
            return text

    @property
    def log_path(self):
        """:attr:`path` for log lines (:func:`log_text`)."""
        return log_text(self.path)

    @property
    def raw_uri(self):
        """``REQUEST_URI`` as sent by the client (not slash-merged).

        Used by the OCSP GET handler, whose base64 payload contains ``/``
        (design 9.6.5), and by the ACME URL check. Falls back to the
        quoted path and query when the server did not set it.
        """
        uri = self.environ.get('REQUEST_URI')
        if isinstance(uri, str) and uri:
            return uri
        uri = urllib.parse.quote(self.path)
        query = self.environ.get('QUERY_STRING') or ''
        if query:
            uri += '?' + query
        return uri

    @property
    def raw_path(self):
        """Path part of :attr:`raw_uri` (query string removed)."""
        return self.raw_uri.split('?', 1)[0]

    @property
    def query_string(self):
        """Raw ``QUERY_STRING``."""
        return str(self.environ.get('QUERY_STRING') or '')

    @property
    def query(self):
        """Parsed query string ``{name: [values]}``.

        :raises BadRequestException: query string too long or too many
            fields
        """
        if self._query is None:
            self._query = self._parse_qs(self.query_string)
        return self._query

    @staticmethod
    def _parse_qs(text):
        if len(text) > MAX_QUERY_LENGTH:
            raise errors.BadRequestException('Query string too long')
        try:
            pairs = urllib.parse.parse_qsl(
                text, keep_blank_values=True, strict_parsing=False,
                max_num_fields=MAX_QUERY_FIELDS, errors='strict')
        except ValueError:
            raise errors.BadRequestException('Invalid query string')
        result = {}
        for name, value in pairs:
            result.setdefault(name, []).append(value)
        return result

    @property
    def headers(self):
        """Case-insensitive header mapping (lower-case names)."""
        if self._headers is None:
            headers = {}
            for key, value in self.environ.items():
                if not isinstance(key, str) or not isinstance(value, str):
                    continue
                if key.startswith('HTTP_'):
                    name = key[5:].replace('_', '-').lower()
                elif key in ('CONTENT_TYPE', 'CONTENT_LENGTH'):
                    name = key.replace('_', '-').lower()
                else:
                    continue
                headers[name] = value
            self._headers = headers
        return self._headers

    def header(self, name, default=None):
        """Value of request header *name* or *default*."""
        return self.headers.get(name.lower(), default)

    @property
    def remote_addr(self):
        """Client address as seen by httpd."""
        value = self.environ.get('REMOTE_ADDR') or ''
        return value[:128] if value.isprintable() else ''

    @property
    def remote_host(self):
        """Client host as seen by httpd (``REMOTE_HOST`` or the address)."""
        value = self.environ.get('REMOTE_HOST') or ''
        if value and value.isprintable() and len(value) <= 255:
            return value
        return self.remote_addr

    @property
    def is_tls(self):
        """True when ``environ['wsgi.url_scheme'] == 'https'``."""
        return self.environ.get('wsgi.url_scheme') == 'https'

    @property
    def scheme(self):
        """``https`` or ``http``."""
        return 'https' if self.is_tls else 'http'

    @property
    def server_port(self):
        """Port the request was received on (int)."""
        value = str(self.environ.get('SERVER_PORT') or '')
        if _PORT_RE.match(value) and 0 < int(value) < 65536:
            return int(value)
        return 443 if self.is_tls else 80

    @property
    def host(self):
        """Host name the client used (``Host`` header), or ``SERVER_NAME``.

        Used only to build URLs that are echoed to the client (Dogtag
        builds them from the request base URI); never for decisions.
        """
        parsed = split_host(self.header('host'))
        if parsed is not None:
            return parsed[0]
        parsed = split_host(str(self.environ.get('SERVER_NAME') or ''))
        if parsed is not None:
            return parsed[0]
        return None

    def base_url(self, default_host):
        """``https://<host>[:port]`` of this request (Dogtag base URI).

        :param default_host: host used when the request carries none
        """
        host = self.host or default_host
        port = self.server_port
        if (self.scheme, port) in (('https', 443), ('http', 80)):
            return '%s://%s' % (self.scheme, host)
        return '%s://%s:%d' % (self.scheme, host, port)

    @property
    def cookies(self):
        """Cookies sent by the client (ignored by the CA, D-CA-2)."""
        text = self.header('cookie') or ''
        if not text or len(text) > MAX_COOKIE_LENGTH:
            return {}
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(text)
        except http.cookies.CookieError:
            return {}
        return {k: v.value for k, v in jar.items()}

    @property
    def content_length(self):
        """Declared ``CONTENT_LENGTH`` (int) or None."""
        value = self.environ.get('CONTENT_LENGTH')
        if value is None or value == '':
            return None
        value = str(value).strip()
        if not value.isdigit() or len(value) > 18:
            raise errors.BadRequestException('Invalid Content-Length')
        return int(value)

    def body(self):
        """Return the body bytes.

        Reads at most ``max_body + 1`` bytes from ``wsgi.input`` whatever
        ``CONTENT_LENGTH`` says (absent, wrong or chunked) and refuses a
        declared length above the limit before reading (design 10.8).

        :raises BadRequestException: when larger than *max_body* (413)
        """
        if self._body is not None:
            return self._body
        limit = self.max_body
        if isinstance(limit, bool) or not isinstance(limit, int) or \
                limit < 0:
            raise errors.CAValueError("invalid body limit %r" % (limit,))
        declared = self.content_length
        if declared is not None and declared > limit:
            raise _too_large()
        stream = self.environ.get('wsgi.input')
        if stream is None or declared == 0:
            self._body = b''
            return self._body
        # without a declared length (chunked transfer) read until EOF,
        # bounded by the limit
        wanted = limit + 1 if declared is None else min(declared, limit + 1)
        chunks = []
        received = 0
        while received < wanted:
            chunk = stream.read(min(_READ_CHUNK, wanted - received))
            if not chunk:
                break
            if not isinstance(chunk, bytes):
                raise errors.CAValueError("wsgi.input returned %s"
                                          % type(chunk).__name__)
            chunks.append(chunk)
            received += len(chunk)
        data = b''.join(chunks)
        if len(data) > limit:
            raise _too_large()
        self._body = data
        return data

    def text(self):
        """Body decoded as UTF-8.

        :raises BadRequestException: not valid UTF-8
        """
        try:
            return self.body().decode('utf-8')
        except UnicodeDecodeError:
            raise errors.BadRequestException('Request body is not UTF-8')

    def json(self, empty=None):
        """Return the decoded JSON body.

        :param empty: value returned for an empty body
        :raises BadRequestException: invalid or too deeply nested JSON
        """
        text = self.text()
        if not text.strip():
            return empty
        try:
            value = json.loads(text, parse_constant=_reject_constant)
        except RecursionError:
            raise errors.BadRequestException('Invalid JSON: nested too '
                                             'deeply')
        except ValueError as e:
            raise errors.BadRequestException('Invalid JSON: %s'
                                             % str(e)[:128])
        _json_depth(value)
        return value

    def form(self):
        """Return urlencoded body and query parameters ``{name: value}``.

        The first value of a name wins; body values come before query
        values (servlet ``getParameter`` behaviour).
        """
        if self._form is not None:
            return self._form
        result = {}
        content_type = (self.header('content-type') or '').lower()
        if self.method in ('POST', 'PUT') and (
                not content_type or
                content_type.startswith('application/x-www-form-urlencoded')):
            try:
                body = self.body().decode('ascii')
            except UnicodeDecodeError:
                raise errors.BadRequestException('Invalid form data')
            for name, values in self._parse_qs(body).items():
                result.setdefault(name, values[0])
        for name, values in self.query.items():
            result.setdefault(name, values[0])
        self._form = result
        return result

    def param(self, name, default=None):
        """Return the first query value of *name*."""
        values = self.query.get(name)
        if not values:
            return default
        return values[0]

    def client_certificate(self):
        """Return the verified client certificate DER or None.

        DER of ``environ['SSL_CLIENT_CERT']`` iff
        ``environ['SSL_CLIENT_VERIFY'] == 'SUCCESS'``; any other value
        (``NONE``, ``GENEROUS``, ``FAILED:...``), a missing key or an
        unparsable PEM gives None. ``HTTP_*`` keys are never consulted.
        """
        if self.environ.get('SSL_CLIENT_VERIFY') != 'SUCCESS':
            return None
        pem = self.environ.get('SSL_CLIENT_CERT')
        if not isinstance(pem, str) or not pem or \
                len(pem) > MAX_CLIENT_CERT_PEM:
            return None
        match = _PEM_RE.match(pem)
        if match is None:
            logger.warning("SSL_CLIENT_CERT is not one PEM certificate")
            return None
        try:
            der = base64.b64decode(''.join(match.group(1).split()),
                                   validate=True)
            crypto_x509.load_der_x509_certificate(der)
        except (binascii.Error, ValueError) as e:
            logger.warning("SSL_CLIENT_CERT cannot be parsed: %s", e)
            return None
        return der
