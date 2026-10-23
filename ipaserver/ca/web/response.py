#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Response helpers (Dogtag JSON, errors, raw bodies, XML).

Dogtag 11.9 conventions reproduced here (``doc/ng/ca-design.md`` 9.1,
9.2): JSON bodies are serialised with ``ensure_ascii`` (so the charset of
``Content-Type: application/json`` is irrelevant), error bodies carry the
``Attributes``/``ClassName``/``Code``/``Message`` members of
``PKIException.to_dict()``, unknown resources answer a plain-text 404 and
authentication failures on agent resources a plain-text 401 (D-CA-23).
Owner: W3-web.
"""

import http
import json
import logging

from ipaserver.ca import constants
from ipaserver.ca import errors

logger = logging.getLogger(__name__)

__all__ = ['Response', 'json_response', 'error_response', 'raw_response',
           'empty_response', 'xml_response', 'text_response', 'not_found',
           'method_not_allowed', 'unauthorized', 'CONTENT_TYPE_TEXT']

CONTENT_TYPE_TEXT = 'text/plain; charset=utf-8'

#: headers of every response to an authenticated (agent) resource
AGENT_HEADERS = (
    ('Cache-Control', 'no-store'),
    ('X-Content-Type-Options', 'nosniff'),
)

#: header names a handler may not set itself (computed by Response)
_RESERVED_HEADERS = frozenset(('content-length',))
_MAX_HEADER_VALUE = 8192


def _check_header(name, value):
    if not isinstance(name, str) or not name or \
            not all(33 <= ord(c) <= 126 and c != ':' for c in name):
        raise errors.CAValueError("invalid header name %r" % (name,))
    if not isinstance(value, str) or len(value) > _MAX_HEADER_VALUE or \
            any(ord(c) < 0x20 and c != '\t' or ord(c) == 0x7f or
                ord(c) > 0xff for c in value):
        raise errors.CAValueError("invalid value of header %s" % name)


class Response:
    """WSGI response: status code, header list and body bytes."""

    __slots__ = ('status', 'headers', 'body')

    def __init__(self, status, headers=(), body=b''):
        if isinstance(status, bool) or not isinstance(status, int) or \
                not 100 <= status <= 599:
            raise errors.CAValueError("invalid HTTP status %r" % (status,))
        if isinstance(body, (bytearray, memoryview)):
            body = bytes(body)
        if not isinstance(body, bytes):
            raise errors.CAValueError("response body must be bytes")
        self.status = status
        self.headers = []
        for name, value in headers:
            self.add_header(name, value)
        self.body = body

    def __repr__(self):
        return '<Response %d %s (%d bytes)>' % (
            self.status, self.header('Content-Type'), len(self.body))

    def add_header(self, name, value):
        """Append a header (``Content-Length`` is computed, not set)."""
        _check_header(name, value)
        if name.lower() in _RESERVED_HEADERS:
            raise errors.CAValueError("%s is computed by the response"
                                      % name)
        self.headers.append((name, value))

    def set_header(self, name, value):
        """Replace every header *name* by one value."""
        self.remove_header(name)
        self.add_header(name, value)

    def remove_header(self, name):
        """Drop every header *name*."""
        lower = name.lower()
        self.headers = [(k, v) for k, v in self.headers
                        if k.lower() != lower]

    def header(self, name):
        """First value of header *name* or None."""
        lower = name.lower()
        for key, value in self.headers:
            if key.lower() == lower:
                return value
        return None

    @property
    def status_line(self):
        """WSGI status string, e.g. ``'200 OK'``."""
        try:
            reason = http.HTTPStatus(self.status).phrase
        except ValueError:
            reason = 'Unknown'
        return '%d %s' % (self.status, reason)

    def __call__(self, start_response, head=False):
        """Start the WSGI response and return the body iterable.

        :param head: HEAD request; the headers describe the GET body but
            no body is sent
        """
        headers = list(self.headers)
        headers.append(('Content-Length', str(len(self.body))))
        start_response(self.status_line, headers)
        if head:
            return [b'']
        return [self.body]


def _json_bytes(obj, pretty):
    if pretty:
        text = json.dumps(obj, indent=2, ensure_ascii=True)
    else:
        text = json.dumps(obj, separators=(',', ':'), ensure_ascii=True)
    return text.encode('ascii')


def json_response(obj, status=200, pretty=True, headers=()):
    """JSON response (``application/json``, ``nosniff``).

    Member order is kept (Jackson writes the members in declaration
    order; clients do not depend on it).
    """
    response = Response(status, [('Content-Type',
                                  constants.CONTENT_TYPE_JSON)],
                        _json_bytes(obj, pretty))
    response.add_header('X-Content-Type-Options', 'nosniff')
    for name, value in headers:
        response.add_header(name, value)
    return response


def error_response(exc, pretty=True):
    """Dogtag JSON error body for a PKIException (design 9.2).

    HTTP status = ``Code``; ``ClassName`` = the wire class name (D-CA-3).
    """
    if not isinstance(exc, errors.PKIException):
        exc = errors.to_pki_exception(exc)
    return json_response(exc.to_dict(), status=exc.code, pretty=pretty)


def raw_response(data, content_type, status=200, headers=()):
    """Arbitrary bytes response."""
    if isinstance(data, str):
        data = data.encode('utf-8')
    response = Response(status, [('Content-Type', content_type)], data)
    for name, value in headers:
        response.add_header(name, value)
    return response


def empty_response(status=204, headers=()):
    """Response without a body.

    Dogtag also sends ``Content-Type: application/json`` with its 204
    answers; a 204 carries no content, so ng sends no media type (RFC
    9110 15.3.5; no client reads it).
    """
    response = Response(status)
    if status not in (204, 304):
        response.add_header('Content-Type', constants.CONTENT_TYPE_JSON)
    for name, value in headers:
        response.add_header(name, value)
    return response


def xml_response(text, status=200):
    """XML response (legacy servlets)."""
    if isinstance(text, str):
        text = text.encode('utf-8')
    return Response(status, [('Content-Type', constants.CONTENT_TYPE_XML)],
                    text)


def text_response(text, status):
    """Plain-text response."""
    if isinstance(text, str):
        text = text.encode('utf-8')
    return Response(status, [('Content-Type', CONTENT_TYPE_TEXT),
                             ('X-Content-Type-Options', 'nosniff')], text)


def not_found():
    """Plain-text 404 (unknown route)."""
    return text_response('Not Found', 404)


def method_not_allowed(allowed):
    """405 with ``Allow``, empty body."""
    response = Response(405, [('Allow', ', '.join(sorted(set(allowed)))),
                              ('Content-Type', CONTENT_TYPE_TEXT)])
    return response


def unauthorized():
    """Plain-text 401 of agent resources (Tomcat parity, D-CA-23)."""
    return text_response('Unauthorized', 401)
