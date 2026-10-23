#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Request dispatcher: routing, authentication, error mapping.

``doc/ng/ca-design.md`` 19.1. Per request:

1. route lookup (404 plain text, 405 with ``Allow``; ACME resources: a
   405 ``malformed`` problem document, RFC 8555 6.3);
2. plain HTTP is refused for TLS-only routes (403
   ``ForbiddenException("HTTPS required")``);
3. the per-process runtime is obtained from ``runtime_factory()`` (built
   lazily on the first request of each mod_wsgi daemon process,
   re-created after ``fork()``); when it cannot be built only getStatus
   answers (``starting``), everything else is 503;
4. the R-T1 time-zone gate (503 for every route but getStatus);
5. agent authentication by exact DER mapping and the route's group
   (401 plain text / 403 ``Authorization Error``, D-CA-23);
6. the handler, with the route's body limit;
7. every exception becomes a Dogtag JSON error (ACME routes: an RFC 8555
   problem document); unexpected ones are logged with a traceback and
   answered with a generic 500.

Agent responses carry ``Cache-Control: no-store`` and ``nosniff``.
Owner: W3-web.
"""

import logging
import threading
import time

from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.web import auth as auth_mod
from ipaserver.ca.web import response as resp
from ipaserver.ca.web import routing
from ipaserver.ca.web.request import Request, log_text

logger = logging.getLogger(__name__)

__all__ = ['CAApplication', 'MSG_HTTPS_REQUIRED']

MSG_HTTPS_REQUIRED = 'HTTPS required'
MSG_UNAVAILABLE = 'Service temporarily unavailable'
MSG_AUTHN_FAILED = 'Authentication failed: Invalid Credential.'
MSG_ACME_METHOD_NOT_ALLOWED = 'Method not allowed'


def _default_runtime_factory():
    from ipaserver.ca.runtime import get_runtime
    return get_runtime()


class _Components:
    """Router and authenticator bound to one runtime."""

    __slots__ = ('runtime', 'router', 'authenticator')

    def __init__(self, runtime, router, authenticator):
        self.runtime = runtime
        self.router = router
        self.authenticator = authenticator


class CAApplication:
    """WSGI callable.

    :param runtime_factory: ``callable() -> Runtime`` (default
        :func:`ipaserver.ca.runtime.get_runtime`)
    :param router: :class:`~.routing.Router` (default: full route table
        built from the runtime's configuration)
    """

    def __init__(self, runtime_factory=None, router=None):
        self.runtime_factory = runtime_factory or _default_runtime_factory
        self.router = router
        self._lock = threading.Lock()
        self._components = None
        self._fallback_router = None

    # -- per-runtime state ----------------------------------------------------

    def _bind(self, runtime):
        """Router and authenticator of *runtime* (rebuilt when the runtime
        changes, e.g. after ``fork()`` or a configuration reload)."""
        current = self._components
        if current is not None and current.runtime is runtime:
            return current
        with self._lock:
            current = self._components
            if current is None or current.runtime is not runtime:
                router = self.router or routing.Router(
                    routing.build_routes(runtime.config))
                current = _Components(runtime, router,
                                      auth_mod.AgentAuthenticator(runtime))
                self._components = current
        return current

    def _router_without_runtime(self):
        if self.router is not None:
            return self.router
        with self._lock:
            if self._fallback_router is None:
                self._fallback_router = routing.Router(
                    routing.build_routes(None))
            return self._fallback_router

    # -- WSGI -----------------------------------------------------------------

    def __call__(self, environ, start_response):
        """Handle one request; never raises."""
        started = time.monotonic()
        request = Request(environ, routing.DEFAULT_MAX_BODY)
        try:
            response = self._dispatch(request)
        except Exception:
            logger.exception("unhandled error in %s %s",
                             log_text(request.method), request.log_path)
            response = resp.error_response(
                errors.PKIException('Internal server error'))
        token = request.auth_token
        logger.info("%s %s -> %d (%s, %.1f ms)", log_text(request.method),
                    request.log_path, response.status,
                    token.uid if token is not None else '-',
                    (time.monotonic() - started) * 1000)
        return response(start_response, head=request.method == 'HEAD')

    def _dispatch(self, request):
        runtime = None
        runtime_error = None
        try:
            runtime = self.runtime_factory()
        except Exception as e:
            runtime_error = e
        if runtime is not None:
            components = self._bind(runtime)
            router = components.router
        else:
            components = None
            router = self._router_without_runtime()
        try:
            route, params = router.match(request.method, request.path)
        except routing.NotFound:
            return resp.not_found()
        except routing.MethodNotAllowed as e:
            if routing.FLAG_ACME in e.flags:
                return self._acme_method_not_allowed(request, e.allowed,
                                                     runtime)
            return resp.method_not_allowed(e.allowed)
        request.route = route
        try:
            response = self._run(request, route, params, components,
                                 runtime_error)
        except Exception as e:
            response = self._error(request, route, e, runtime)
        if route.auth != routing.AUTH_NONE:
            for name, value in resp.AGENT_HEADERS:
                response.set_header(name, value)
        return response

    def _run(self, request, route, params, components, runtime_error):
        if route.tls_only and not request.is_tls:
            raise errors.ForbiddenException(MSG_HTTPS_REQUIRED)
        if components is None:
            if routing.FLAG_STATUS in route.flags:
                logger.warning("CA runtime not available: %s",
                               runtime_error)
                return route.handler(None, request, params)
            logger.error("CA runtime not available: %s", runtime_error)
            raise errors.ServiceUnavailableException(MSG_UNAVAILABLE)
        runtime = components.runtime
        request.max_body = route.max_body if route.max_body is not None \
            else int(runtime.config.web.max_body)
        if routing.FLAG_STATUS not in route.flags:
            self._timezone_gate(runtime)
        if route.auth != routing.AUTH_NONE:
            authenticator = components.authenticator
            token = authenticator.authenticate(
                request, routing.AUTH_SUBSYSTEMS[route.auth])
            authenticator.require(token, routing.AUTH_GROUPS[route.auth],
                                  request)
        return route.handler(runtime, request, params)

    @staticmethod
    def _timezone_gate(runtime):
        """503 while R-T1 reports a mismatch (``timezone_check =
        enforce``, design 4.4)."""
        if runtime.config.general.timezone_check != 'enforce':
            return
        if not runtime.ca.check_timezone()['ok']:
            from ipaserver.ca import engine
            raise errors.ServiceUnavailableException(engine.MSG_TIMEZONE)

    # -- errors -------------------------------------------------------------

    def _pretty(self, runtime):
        if runtime is None:
            return True
        try:
            return bool(runtime.config.web.pretty_json)
        except (AttributeError, errors.ConfigError):
            return True

    def _error(self, request, route, exc, runtime):
        """Map an exception raised for *route* to its response."""
        if isinstance(exc, routing.NotFound):
            return resp.not_found()
        if isinstance(exc, routing.ParamNotFound):
            # RESTEasy's answer: 404 without a body (design 9.5)
            logger.debug("%s %s: path parameter %s does not convert",
                         log_text(request.method), request.log_path,
                         exc.name)
            return resp.text_response(b'', 404)
        if routing.FLAG_ACME in route.flags:
            return self._acme_error(request, exc, runtime)
        if isinstance(exc, auth_mod.AuthenticationRequired):
            if routing.FLAG_JSON_AUTH_ERROR in route.flags:
                return resp.error_response(
                    errors.UnauthorizedException(MSG_AUTHN_FAILED),
                    pretty=self._pretty(runtime))
            if routing.FLAG_XML_AUTH_ERROR in route.flags:
                from ipaserver.ca.web import legacy
                return legacy.update_crl_denied(False)
            return resp.unauthorized()
        if isinstance(exc, errors.ForbiddenException) and \
                routing.FLAG_XML_AUTH_ERROR in route.flags and \
                exc.message == auth_mod.MSG_AUTHORIZATION_ERROR:
            from ipaserver.ca.web import legacy
            return legacy.update_crl_denied(True)
        wire = self._wire_exception(request, exc)
        return resp.error_response(wire, pretty=self._pretty(runtime))

    @staticmethod
    def _wire_exception(request, exc):
        """``to_pki_exception`` with the logging policy of design 4.3."""
        wire = errors.to_pki_exception(exc)
        where = '%s %s' % (log_text(request.method), request.log_path)
        if wire is exc:
            if wire.code >= 500:
                logger.warning("%s: %s %s", where, wire.code, wire.message)
            else:
                logger.debug("%s: %s %s", where, wire.code, wire.message)
        elif wire.code == 503:
            logger.error("%s: service unavailable: %s", where, exc)
        elif wire.code >= 500:
            logger.error("%s failed", where, exc_info=exc)
        else:
            logger.info("%s: %s", where, exc)
        return wire

    def _acme_method_not_allowed(self, request, allowed, runtime):
        """405 of an ACME protocol resource (RFC 8555 6.3, design 9.7).

        A GET of a POST-as-GET resource (or any other method the resource
        does not serve) is a ``malformed`` problem document with
        ``Allow``, a fresh ``Replay-Nonce`` and the index link. Plain HTTP
        is refused first, like on every ACME route.
        """
        if not request.is_tls:
            return self._acme_error(
                request, errors.ForbiddenException(MSG_HTTPS_REQUIRED),
                runtime)
        response = self._acme_error(
            request, errors.Malformed(MSG_ACME_METHOD_NOT_ALLOWED,
                                      status=405), runtime)
        response.add_header('Allow', ', '.join(sorted(set(allowed))))
        return response

    def _acme_error(self, request, exc, runtime):
        """RFC 8555 problem document for errors of the ACME routes."""
        from ipaserver.ca.acme import protocol
        if isinstance(exc, errors.ACMEProblem):
            problem = exc
        elif isinstance(exc, auth_mod.AuthenticationRequired):
            return resp.unauthorized()
        else:
            wire = self._wire_exception(request, exc)
            if wire.code == 403:
                problem = errors.Unauthorized(wire.message, status=403)
            elif 400 <= wire.code < 500:
                problem = errors.Malformed(wire.message, status=wire.code)
            else:
                problem = errors.ServerInternal(wire.message,
                                                status=wire.code)
        response = resp.Response(
            problem.status,
            [('Content-Type', constants.CONTENT_TYPE_PROBLEM_JSON)],
            problem.to_json())
        if runtime is not None:
            try:
                acme = runtime.acme
                nonce = acme.nonces.new_nonce()
                name, value = protocol.replay_nonce_header(nonce)
                response.add_header(name, value)
                name, value = protocol.index_link(acme.base_url)
                response.add_header(name, value)
            except Exception as e:
                logger.debug("ACME error without nonce: %s", e)
        return response
