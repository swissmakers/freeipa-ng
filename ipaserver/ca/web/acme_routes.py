#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``/acme/*`` routes (design 9.7). Owner: W3-web.

The protocol (JWS, nonces, the enable switch, problem documents with a
fresh ``Replay-Nonce`` and the index link) lives in
:class:`ipaserver.ca.acme.service.ACMEService`; this module only turns
WSGI requests into :class:`~ipaserver.ca.acme.service.ACMERequest`
objects and :class:`~ipaserver.ca.acme.service.ACMEResponse` objects into
WSGI responses. The request URL handed to the service is ``https://`` +
the ``Host`` the client used (plus a non-default port) + the raw
``REQUEST_URI``, so the JWS ``url`` check sees exactly what the client
signed (design 17.2, 19.1).

Administration (``enable``, ``disable``, ``login``, ``logout``) requires
an ACME administrator certificate (``Enterprise ACME Administrators`` or
``Administrators``); ``enable``/``disable`` answer 200 with an empty
body, ``login`` the Account JSON, ``logout`` 204 (oracle
``GOLD/rest/acme-admin``).
"""

import logging

from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.web import ca_rest
from ipaserver.ca.web import response as resp
from ipaserver.ca.web import serializers as ser

logger = logging.getLogger(__name__)

#: protocol operations that take the object id of the URL
OBJECT_OPERATIONS = frozenset((
    'update_account', 'account_orders', 'get_order', 'finalize_order',
    'get_authorization', 'respond_challenge', 'get_certificate'))
#: protocol operations without an object id
PLAIN_OPERATIONS = frozenset(('new_account', 'new_order',
                              'revoke_certificate'))
ADMIN_OPERATIONS = frozenset(('enable', 'disable', 'login', 'logout'))


def request_url(runtime, request):
    """URL of the request as the client addressed it (design 19.1)."""
    host = request.host or runtime.config.general.host
    port = request.server_port
    scheme = request.scheme
    default = 443 if scheme == 'https' else 80
    netloc = host if port == default else '%s:%d' % (host, port)
    return '%s://%s%s' % (scheme, netloc, request.raw_uri)


def to_response(acme_response):
    """WSGI :class:`~.response.Response` of an ``ACMEResponse``."""
    headers = []
    if acme_response.content_type:
        headers.append(('Content-Type', acme_response.content_type))
    elif acme_response.status not in (204, 304):
        # HEAD new-nonce (200) has no body; WSGI servers expect a type
        headers.append(('Content-Type', resp.CONTENT_TYPE_TEXT))
    for name, value in acme_response.headers:
        if name.lower() in ('content-length', 'content-type'):
            continue
        headers.append((name, value))
    return resp.Response(acme_response.status, headers,
                         acme_response.body_bytes())


def _add_replay_nonce(runtime, response):
    """Add a fresh ``Replay-Nonce`` to *response* (RFC 8555 6.5: every
    successful response to a POST carries one)."""
    from ipaserver.ca.acme import protocol
    try:
        nonce = runtime.acme.nonces.new_nonce()
    except Exception as e:
        logger.error("cannot create an ACME nonce: %s", e)
        return response
    name, value = protocol.replay_nonce_header(nonce)
    response.add_header(name, value)
    return response


def handle_directory(runtime, request, params):
    """``GET|POST /acme/directory`` (503 plain text while disabled).

    A POST (POST-as-GET, RFC 8555 6.3) is answered like a GET plus a
    ``Replay-Nonce``; the directory is public, so the JWS body is only
    read within the body limit, not authenticated (design 9.7).
    """
    if request.method != 'POST':
        return to_response(runtime.acme.directory())
    request.body()
    response = to_response(runtime.acme.directory())
    if response.status == 200:
        _add_replay_nonce(runtime, response)
    return response


def handle_new_nonce(runtime, request, params):
    """``HEAD|GET|POST /acme/new-nonce`` (200 to HEAD, 204 to GET).

    A POST (POST-as-GET, RFC 8555 6.3) has the semantics of a GET (204);
    the body is read within the body limit and not authenticated, a
    nonce is public (design 9.7).
    """
    if request.method == 'POST':
        request.body()
    method = 'HEAD' if request.method == 'HEAD' else 'GET'
    return to_response(runtime.acme.new_nonce(method))


def handle_jws_post(runtime, request, params):
    """Every JWS-authenticated ``POST /acme/...`` resource."""
    from ipaserver.ca.acme.service import ACMERequest
    operation = params.get('operation')
    if operation not in OBJECT_OPERATIONS | PLAIN_OPERATIONS:
        raise errors.CAValueError("unknown ACME operation %r"
                                  % (operation,))
    try:
        acme_request = ACMERequest(request.body(),
                                   request_url(runtime, request),
                                   remote_addr=request.remote_addr or None)
    except errors.CAValueError:
        raise errors.Malformed('Invalid request URL')
    method = getattr(runtime.acme, operation)
    if operation in OBJECT_OPERATIONS:
        return to_response(method(acme_request, params['object_id']))
    return to_response(method(acme_request))


def handle_admin(runtime, request, params):
    """``/acme/enable|disable|login|logout`` (ACME admin certificate)."""
    operation = params.get('operation')
    if operation not in ADMIN_OPERATIONS:
        raise errors.CAValueError("unknown ACME admin operation %r"
                                  % (operation,))
    token = ca_rest.agent_of(request)
    if operation in ('enable', 'disable'):
        runtime.acme.set_enabled(operation == 'enable', token)
        return resp.raw_response(b'', constants.CONTENT_TYPE_JSON)
    if operation == 'login':
        identity = request.agent
        return ca_rest.json_reply(runtime, ser.account(
            token, full_name=getattr(identity, 'full_name', None),
            email=getattr(identity, 'email', None)))
    return resp.empty_response(204)
