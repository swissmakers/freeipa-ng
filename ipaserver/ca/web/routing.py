#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Route table of the CA web application (design section 9.3).

Every Dogtag REST resource exists in the ``v2`` flavour and in the v1
flavour under both ``rest`` and ``v1`` (Dogtag 11.9 maps ``/rest`` to the
v1 application, whose generated URLs say ``/v1/``); handlers receive the
flavour as ``params['api']`` (``'v2'`` or ``'rest'``). Paths are matched
segment by segment: literal segments first, then ``{name}`` (one
segment), then ``{name*}`` (the rest of the path including ``/``).
Owner: W3-web.
"""

import logging

from ipaserver.ca import constants
from ipaserver.ca import errors

logger = logging.getLogger(__name__)

__all__ = ['Route', 'Router', 'NotFound', 'ParamNotFound',
           'MethodNotAllowed', 'build_routes', 'AUTH_NONE', 'AUTH_AGENT',
           'AUTH_CMA', 'AUTH_DRM', 'AUTH_ACME_ADMIN', 'AUTH_SDA',
           'AUTH_GROUPS', 'AUTH_SUBSYSTEMS', 'FLAG_JSON_AUTH_ERROR',
           'FLAG_XML_AUTH_ERROR', 'FLAG_ACME', 'FLAG_STATUS']

AUTH_NONE = 'none'
AUTH_AGENT = 'agent'
AUTH_CMA = 'cma'
AUTH_DRM = 'drm'
AUTH_ACME_ADMIN = 'acme-admin'
AUTH_SDA = 'sda'

#: groups a route's auth class requires (any one of them)
AUTH_GROUPS = {
    AUTH_AGENT: constants.CA_AGENT_GROUPS,
    AUTH_CMA: frozenset((constants.GROUP_CERT_MANAGER_AGENTS,)),
    AUTH_DRM: frozenset((constants.GROUP_DRM_AGENTS,)),
    AUTH_ACME_ADMIN: constants.ACME_ADMIN_GROUPS,
    AUTH_SDA: constants.SECURITY_DOMAIN_ADMIN_GROUPS,
}
#: user suffix of each auth class (``o=ipaca`` or ``o=kra,o=ipaca``)
AUTH_SUBSYSTEMS = {
    AUTH_AGENT: 'ca', AUTH_CMA: 'ca', AUTH_ACME_ADMIN: 'ca', AUTH_SDA: 'ca',
    AUTH_DRM: 'kra',
}
_AUTH_CLASSES = frozenset((AUTH_NONE,)) | frozenset(AUTH_GROUPS)

#: authentication failures answer the JSON ``UnauthorizedException``
#: (``POST /certrequests``, design 9.2) instead of the plain 401
FLAG_JSON_AUTH_ERROR = 'json-auth-error'
#: authentication failures answer the legacy XML document (updateCRL)
FLAG_XML_AUTH_ERROR = 'xml-auth-error'
#: ACME protocol resource (errors as problem documents)
FLAG_ACME = 'acme'
#: getStatus: answered even when the runtime is not ready (R-T1)
FLAG_STATUS = 'status'
_FLAGS = frozenset((FLAG_JSON_AUTH_ERROR, FLAG_XML_AUTH_ERROR, FLAG_ACME,
                    FLAG_STATUS))

_METHODS = frozenset(('GET', 'HEAD', 'POST', 'PUT', 'DELETE'))
_LITERAL, _PARAM, _TAIL = 0, 1, 2

#: (path segment, generated URL segment, handler flavour)
API_FLAVOURS = (
    (constants.API_V2, 'v2', constants.API_V2),
    (constants.API_V1, 'v1', constants.API_V1),
    ('v1', 'v1', constants.API_V1),
)

#: request body bounds when no configuration is given (design 4.6)
DEFAULT_MAX_BODY = 256 * 1024
DEFAULT_MAX_BODY_KRA = 4 * 1024 * 1024
DEFAULT_MAX_BODY_ACME = 64 * 1024
DEFAULT_MAX_BODY_OCSP = 5000


class NotFound(errors.ResourceNotFoundException):
    """No route for the path (served as a plain-text 404)."""

    def __init__(self, path=''):
        super().__init__('Not Found')
        self.path = path


class ParamNotFound(errors.ResourceNotFoundException):
    """A path parameter of a v1 resource does not convert (design 9.5).

    The v1 resources declare ``@PathParam("id") CertId|RequestId|KeyId``;
    RESTEasy answers a failed conversion with 404 and an empty body
    (oracle), where the v2 servlets say ``Id not valid: <raw>`` (400).
    """

    def __init__(self, name=''):
        super().__init__('Not Found')
        self.name = name


class MethodNotAllowed(errors.CAValueError):
    """A route exists for the path, but not for the method (405).

    :ivar allowed: methods of the routes of the path
    :ivar flags: union of the ``FLAG_*`` values of those routes (ACME
        resources answer a problem document, design 9.7)
    """

    def __init__(self, allowed, flags=()):
        super().__init__('Method Not Allowed')
        self.allowed = frozenset(allowed)
        self.flags = frozenset(flags)


def _compile(pattern):
    if not isinstance(pattern, str) or not pattern.startswith('/') or \
            len(pattern) > 512:
        raise errors.CAValueError("invalid route pattern %r" % (pattern,))
    segments = []
    parts = pattern[1:].split('/')
    for index, part in enumerate(parts):
        if part.startswith('{') and part.endswith('}'):
            name = part[1:-1]
            kind = _PARAM
            if name.endswith('*'):
                if index != len(parts) - 1:
                    raise errors.CAValueError(
                        "tail capture must be the last segment: %r"
                        % pattern)
                name = name[:-1]
                kind = _TAIL
            if not name.isidentifier():
                raise errors.CAValueError("invalid parameter in %r"
                                          % pattern)
            segments.append((kind, name))
        elif not part or '{' in part or '}' in part:
            raise errors.CAValueError("invalid route pattern %r" % pattern)
        else:
            segments.append((_LITERAL, part))
    return tuple(segments)


class Route:
    """One route.

    :param pattern: path template; ``{name}`` captures one segment,
        ``{name*}`` (last segment only) captures the rest of the path
        including ``/`` (OCSP GET, KRA ``keys/active``; design 9.3)
    :param auth: one of the ``AUTH_*`` constants
    :param max_body: body limit override in bytes
    :param tls_only: refuse plain HTTP
    :param name: route name (logs and audit)
    :param defaults: static parameters merged into the captured ones
        (``api``, ``subsystem``, ...)
    :param flags: ``FLAG_*`` values
    """

    __slots__ = ('method', 'pattern', 'handler', 'auth', 'max_body',
                 'tls_only', 'name', 'defaults', 'flags', 'segments')

    def __init__(self, method, pattern, handler, auth, max_body=None,
                 tls_only=True, name=None, defaults=None, flags=()):
        if method not in _METHODS:
            raise errors.CAValueError("unsupported method %r" % (method,))
        if not callable(handler):
            raise errors.CAValueError("route handler must be callable")
        if auth not in _AUTH_CLASSES:
            raise errors.CAValueError("unknown auth class %r" % (auth,))
        if max_body is not None and (
                isinstance(max_body, bool) or
                not isinstance(max_body, int) or max_body < 0):
            raise errors.CAValueError("invalid body limit %r" % (max_body,))
        flags = frozenset(flags)
        if flags - _FLAGS:
            raise errors.CAValueError("unknown route flags %s"
                                      % sorted(flags - _FLAGS))
        self.method = method
        self.pattern = pattern
        self.segments = _compile(pattern)
        self.handler = handler
        self.auth = auth
        self.max_body = max_body
        self.tls_only = bool(tls_only)
        self.name = name or '%s %s' % (method, pattern)
        self.defaults = dict(defaults or {})
        self.flags = flags

    def __repr__(self):
        return '<Route %s %s %s>' % (self.method, self.pattern, self.auth)

    @property
    def sort_key(self):
        """Literal segments win over parameters, parameters over tails."""
        return tuple(kind for kind, _name in self.segments)

    @property
    def first_segment(self):
        """Literal first segment or None."""
        kind, name = self.segments[0]
        return name if kind == _LITERAL else None

    def match_path(self, parts):
        """Return the captured parameters for split *parts*, or None."""
        segments = self.segments
        params = {}
        for index, (kind, name) in enumerate(segments):
            if kind == _TAIL:
                rest = parts[index:]
                if not rest or not any(rest):
                    return None
                params[name] = '/'.join(rest)
                break
            if index >= len(parts):
                return None
            part = parts[index]
            if kind == _LITERAL:
                if part != name:
                    return None
            else:
                if not part:
                    return None
                params[name] = part
        else:
            if len(parts) != len(segments):
                return None
        merged = dict(self.defaults)
        merged.update(params)
        return merged


class Router:
    """Path matcher (exact segments, ``{name}`` and tail ``{name*}``)."""

    def __init__(self, routes=()):
        self.routes = []
        self._index = {}
        for route in routes:
            self.add(route)

    def add(self, route):
        """Register a route."""
        if not isinstance(route, Route):
            raise errors.CAValueError("expected a Route")
        for other in self.routes:
            if other.method == route.method and \
                    other.segments == route.segments:
                raise errors.CAValueError("duplicate route %s %s"
                                          % (route.method, route.pattern))
        self.routes.append(route)
        bucket = self._index.setdefault(route.first_segment, [])
        bucket.append(route)
        bucket.sort(key=lambda r: r.sort_key)

    def _candidates(self, parts):
        first = parts[0] if parts else ''
        result = list(self._index.get(first, ()))
        result.extend(self._index.get(None, ()))
        return result

    def match(self, method, path):
        """Return ``(route, params)``.

        ``HEAD`` is served by ``GET`` routes unless an explicit ``HEAD``
        route exists.

        :raises NotFound: no route (served as plain 404)
        :raises MethodNotAllowed: route exists with another method (405)
        """
        if not isinstance(path, str) or not path.startswith('/'):
            raise NotFound(str(path)[:128])
        parts = path[1:].split('/')
        method = (method or '').upper()
        allowed = set()
        flags = set()
        fallback = None
        for route in self._candidates(parts):
            params = route.match_path(parts)
            if params is None:
                continue
            if route.method == method:
                return route, params
            if method == 'HEAD' and route.method == 'GET' and \
                    fallback is None:
                fallback = (route, params)
            allowed.add(route.method)
            flags.update(route.flags)
        if fallback is not None:
            return fallback
        if allowed:
            if 'GET' in allowed:
                allowed.add('HEAD')
            raise MethodNotAllowed(allowed, flags)
        raise NotFound(path[:128])


def _limits(config):
    if config is None:
        return {'json': DEFAULT_MAX_BODY, 'kra': DEFAULT_MAX_BODY_KRA,
                'acme': DEFAULT_MAX_BODY_ACME, 'ocsp': DEFAULT_MAX_BODY_OCSP}
    return {'json': int(config.web.max_body),
            'kra': int(config.web.max_body_kra),
            'acme': int(config.web.max_body_acme),
            'ocsp': int(config.ocsp.max_request_size)}


def _rest_routes(routes, limits, revoke_ca):
    from ipaserver.ca.web import ca_rest
    from ipaserver.ca.web import kra_rest

    def add(method, pattern, handler, auth, defaults, **kwargs):
        routes.append(Route(method, pattern, handler, auth,
                            defaults=defaults, **kwargs))

    for segment, url_segment, api in API_FLAVOURS:
        base = {'api': api, 'url_api': url_segment}
        ca_base = dict(base, subsystem='ca')
        kra_base = dict(base, subsystem='kra')
        p = '/ca/%s' % segment
        k = '/kra/%s' % segment
        name = 'ca-%s ' % segment

        # row 1
        add('GET', '/pki/%s/info' % segment, ca_rest.handle_info,
            AUTH_NONE, base, name='pki-%s info' % segment)
        # rows 2-3 (CA and KRA)
        add('GET', p + '/account/login', ca_rest.handle_account_login,
            AUTH_AGENT, ca_base, name=name + 'login')
        add('GET', p + '/account/logout', ca_rest.handle_account_logout,
            AUTH_NONE, ca_base, name=name + 'logout')
        add('GET', k + '/account/login', ca_rest.handle_account_login,
            AUTH_DRM, kra_base, name='kra-%s login' % segment)
        add('GET', k + '/account/logout', ca_rest.handle_account_logout,
            AUTH_NONE, kra_base, name='kra-%s logout' % segment)
        # rows 4-9
        add('GET', p + '/certs/{id}', ca_rest.handle_get_cert, AUTH_AGENT,
            ca_base, name=name + 'cert')
        add('POST', p + '/certs/search', ca_rest.handle_search_certs,
            AUTH_AGENT, ca_base, name=name + 'cert-search')
        add('GET', p + '/agent/certs/{id}', ca_rest.handle_get_cert,
            AUTH_CMA, ca_base, name=name + 'agent-cert')
        add('POST', p + '/agent/certs/{id}/revoke',
            ca_rest.handle_revoke_cert, AUTH_CMA, ca_base,
            name=name + 'revoke')
        if revoke_ca:
            add('POST', p + '/agent/certs/{id}/revoke-ca',
                ca_rest.handle_revoke_cert, AUTH_CMA,
                dict(ca_base, revoke_ca=True), name=name + 'revoke-ca')
        add('POST', p + '/agent/certs/{id}/unrevoke',
            ca_rest.handle_unrevoke_cert, AUTH_CMA, ca_base,
            name=name + 'unrevoke')
        # rows 10-16
        add('GET', p + '/certrequests/profiles/{profile_id}',
            ca_rest.handle_enrollment_template, AUTH_AGENT, ca_base,
            name=name + 'enrollment-template')
        add('POST', p + '/certrequests', ca_rest.handle_enroll, AUTH_AGENT,
            ca_base, name=name + 'enroll', flags=(FLAG_JSON_AUTH_ERROR,))
        add('GET', p + '/certrequests/{id}', ca_rest.handle_get_request,
            AUTH_AGENT, ca_base, name=name + 'request')
        add('GET', p + '/agent/certrequests', ca_rest.handle_list_requests,
            AUTH_CMA, ca_base, name=name + 'list-requests')
        add('GET', p + '/agent/certrequests/{id}',
            ca_rest.handle_review_request, AUTH_CMA, ca_base,
            name=name + 'review')
        add('POST', p + '/agent/certrequests/{id}/{action}',
            ca_rest.handle_request_action, AUTH_CMA, ca_base,
            name=name + 'request-action')
        # rows 17-24
        add('GET', p + '/profiles', ca_rest.handle_list_profiles,
            AUTH_AGENT, ca_base, name=name + 'profiles')
        add('POST', p + '/profiles', ca_rest.handle_profile_unsupported_format,
            AUTH_CMA, ca_base, name=name + 'profile-create-json')
        add('POST', p + '/profiles/raw', ca_rest.handle_create_profile_raw,
            AUTH_CMA, ca_base, name=name + 'profile-create-raw')
        add('GET', p + '/profiles/{profile_id}', ca_rest.handle_get_profile,
            AUTH_AGENT, ca_base, name=name + 'profile')
        add('POST', p + '/profiles/{profile_id}',
            ca_rest.handle_profile_action, AUTH_CMA, ca_base,
            name=name + 'profile-action')
        add('PUT', p + '/profiles/{profile_id}',
            ca_rest.handle_profile_unsupported_format, AUTH_CMA, ca_base,
            name=name + 'profile-modify-json')
        add('DELETE', p + '/profiles/{profile_id}',
            ca_rest.handle_delete_profile, AUTH_CMA, ca_base,
            name=name + 'profile-delete')
        add('GET', p + '/profiles/{profile_id}/raw',
            ca_rest.handle_get_profile_raw, AUTH_CMA, ca_base,
            name=name + 'profile-raw')
        add('PUT', p + '/profiles/{profile_id}/raw',
            ca_rest.handle_update_profile_raw, AUTH_CMA, ca_base,
            name=name + 'profile-modify-raw')
        # rows 25-33
        # authority reads are public data (metadata, certificates, chains)
        # and anonymous on Dogtag 11.9 too (EE); writes stay CMA
        add('GET', p + '/authorities', ca_rest.handle_list_authorities,
            AUTH_NONE, ca_base, name=name + 'authorities')
        add('POST', p + '/authorities', ca_rest.handle_create_authority,
            AUTH_CMA, ca_base, name=name + 'authority-create')
        add('GET', p + '/authorities/{aid}', ca_rest.handle_get_authority,
            AUTH_NONE, ca_base, name=name + 'authority')
        add('PUT', p + '/authorities/{aid}', ca_rest.handle_modify_authority,
            AUTH_CMA, ca_base, name=name + 'authority-modify')
        add('DELETE', p + '/authorities/{aid}',
            ca_rest.handle_delete_authority, AUTH_CMA, ca_base,
            name=name + 'authority-delete')
        add('GET', p + '/authorities/{aid}/cert',
            ca_rest.handle_authority_cert, AUTH_NONE, ca_base,
            name=name + 'authority-cert')
        add('GET', p + '/authorities/{aid}/chain',
            ca_rest.handle_authority_chain, AUTH_NONE, ca_base,
            name=name + 'authority-chain')
        add('POST', p + '/authorities/{aid}/enable',
            ca_rest.handle_authority_enable, AUTH_CMA,
            dict(ca_base, enabled=True), name=name + 'authority-enable')
        add('POST', p + '/authorities/{aid}/disable',
            ca_rest.handle_authority_enable, AUTH_CMA,
            dict(ca_base, enabled=False), name=name + 'authority-disable')
        add('POST', p + '/authorities/{aid}/renew',
            ca_rest.handle_authority_renew, AUTH_CMA, ca_base,
            name=name + 'authority-renew')
        # rows 34-37
        add('GET', p + '/securityDomain/domainInfo',
            ca_rest.handle_domain_info, AUTH_NONE, ca_base,
            name=name + 'domain-info')
        add('GET', p + '/securityDomain/hosts',
            ca_rest.handle_security_domain_hosts, AUTH_AGENT, ca_base,
            name=name + 'domain-hosts')
        add('GET', p + '/securityDomain/hosts/{host_id}',
            ca_rest.handle_security_domain_hosts, AUTH_AGENT, ca_base,
            name=name + 'domain-host')
        add('DELETE', p + '/securityDomain/hosts/{host_id}',
            ca_rest.handle_remove_security_domain_host, AUTH_SDA, ca_base,
            name=name + 'domain-host-delete')
        add('GET', p + '/securityDomain/installToken',
            ca_rest.handle_clone_protocol, AUTH_NONE, ca_base,
            name=name + 'install-token')
        add('PUT', p + '/securityDomain/hosts',
            ca_rest.handle_clone_protocol, AUTH_NONE, ca_base,
            name=name + 'domain-host-add')

        # rows 38-45 (KRA)
        kname = 'kra-%s ' % segment
        add('GET', k + '/config/cert/transport',
            kra_rest.handle_transport_cert, AUTH_NONE, kra_base,
            name=kname + 'transport-cert')
        add('GET', k + '/agent/keys', kra_rest.handle_list_keys, AUTH_DRM,
            kra_base, name=kname + 'keys')
        add('GET', k + '/agent/keys/{key_id}', kra_rest.handle_get_key,
            AUTH_DRM, kra_base, name=kname + 'key')
        add('GET', k + '/agent/keys/active/{client_key_id*}',
            kra_rest.handle_get_key, AUTH_DRM, kra_base,
            name=kname + 'active-key')
        add('POST', k + '/agent/keys/{key_id}',
            kra_rest.handle_modify_key_status, AUTH_DRM, kra_base,
            name=kname + 'key-status')
        add('POST', k + '/agent/keys/retrieve', kra_rest.handle_retrieve_key,
            AUTH_DRM, kra_base, max_body=limits['kra'],
            name=kname + 'retrieve')
        add('POST', k + '/agent/keyrequests', kra_rest.handle_key_request,
            AUTH_DRM, kra_base, max_body=limits['kra'],
            name=kname + 'archive')
        add('GET', k + '/agent/keyrequests',
            kra_rest.handle_list_key_requests, AUTH_DRM, kra_base,
            name=kname + 'key-requests')
        add('GET', k + '/agent/keyrequests/{request_id}',
            kra_rest.handle_list_key_requests, AUTH_DRM, kra_base,
            name=kname + 'key-request')
        add('POST', k + '/agent/keyrequests/{request_id}/{action}',
            kra_rest.handle_key_request_action, AUTH_DRM, kra_base,
            name=kname + 'key-request-action')


#: Dogtag clone-protocol servlets answered 501 (design 9.3 row 52)
CLONE_SERVLETS = (
    ('ca', 'admin', ('getConfigEntries', 'getCookie', 'securityDomainLogin',
                     'getDomainXML', 'updateNumberRange',
                     'tokenAuthenticate', 'updateDomainXML',
                     'updateConnector', 'getSubsystemCert')),
    ('ca', 'ee', ('updateNumberRange', 'tokenAuthenticate', 'getTokenInfo',
                  'checkRequest')),
    ('kra', 'admin', ('updateNumberRange', 'getConfigEntries')),
    ('ca', 'agent', ('displayBySerial', 'doRevoke', 'doUnrevoke',
                     'updateDomainXML')),
)


def _legacy_routes(routes, limits):
    from ipaserver.ca.web import legacy

    def add(method, pattern, handler, auth, **kwargs):
        routes.append(Route(method, pattern, handler, auth, **kwargs))

    for method in ('GET', 'POST'):
        # row 46
        add(method, '/ca/admin/ca/getStatus', legacy.handle_get_status,
            AUTH_NONE, tls_only=False, defaults={'subsystem': 'ca'},
            flags=(FLAG_STATUS,), name='ca getStatus')
        add(method, '/kra/admin/kra/getStatus', legacy.handle_get_status,
            AUTH_NONE, tls_only=False, defaults={'subsystem': 'kra'},
            flags=(FLAG_STATUS,), name='kra getStatus')
        # row 47
        for area in ('ee', 'admin'):
            add(method, '/ca/%s/ca/getCertChain' % area,
                legacy.handle_get_cert_chain, AUTH_NONE, tls_only=False,
                name='getCertChain')
        # row 48
        add(method, '/ca/ee/ca/getCRL', legacy.handle_get_crl, AUTH_NONE,
            tls_only=False, name='getCRL')
        # row 49
        add(method, '/ca/agent/ca/updateCRL', legacy.handle_update_crl,
            AUTH_CMA, flags=(FLAG_XML_AUTH_ERROR,), name='updateCRL')
        # row 52
        for subsystem, area, servlets in CLONE_SERVLETS:
            for servlet in servlets:
                add(method, '/%s/%s/%s/%s' % (subsystem, area, subsystem,
                                              servlet),
                    legacy.handle_not_implemented, AUTH_NONE,
                    tls_only=False, name='clone %s' % servlet)
        add(method, '/kra/agent/kra/connector',
            legacy.handle_not_implemented, AUTH_NONE, tls_only=False,
            name='clone connector')
    add('GET', '/ipa/crl/MasterCRL.bin', legacy.handle_get_crl, AUTH_NONE,
        tls_only=False, defaults={'file': True}, name='MasterCRL.bin')
    # rows 50-51
    add('GET', '/ca/ocsp/{request*}', legacy.handle_ocsp_get, AUTH_NONE,
        tls_only=False, name='ocsp-get')
    add('POST', '/ca/ocsp', legacy.handle_ocsp_post, AUTH_NONE,
        tls_only=False, max_body=limits['ocsp'], name='ocsp-post')


def _acme_routes(routes, limits):
    from ipaserver.ca.web import acme_routes

    def add(method, path, handler, auth=AUTH_NONE, operation=None,
            name=None):
        defaults = {'operation': operation} if operation else {}
        # the administration servlets are no RFC 8555 resources: their
        # errors are Dogtag errors (401 plain text, 403 JSON)
        flags = (FLAG_ACME,) if auth == AUTH_NONE else ()
        routes.append(Route(method, '/acme' + path, handler, auth,
                            max_body=limits['acme'], defaults=defaults,
                            flags=flags, name=name or 'acme' + path))

    # RFC 8555 6.3: GET and POST-as-GET for these two (Dogtag 11.9 serves
    # GET/HEAD only); every other method of an ACME resource is a 405
    # ``malformed`` problem (design 9.7)
    add('GET', '/directory', acme_routes.handle_directory)
    add('POST', '/directory', acme_routes.handle_directory)
    add('GET', '/new-nonce', acme_routes.handle_new_nonce)
    add('HEAD', '/new-nonce', acme_routes.handle_new_nonce)
    add('POST', '/new-nonce', acme_routes.handle_new_nonce)
    for path, operation in (
            ('/new-account', 'new_account'),
            ('/new-order', 'new_order'),
            ('/revoke-cert', 'revoke_certificate'),
            ('/acct/{object_id}', 'update_account'),
            ('/acct/{object_id}/orders', 'account_orders'),
            ('/order/{object_id}', 'get_order'),
            ('/order/{object_id}/finalize', 'finalize_order'),
            ('/authz/{object_id}', 'get_authorization'),
            ('/chall/{object_id}', 'respond_challenge'),
            ('/cert/{object_id}', 'get_certificate')):
        add('POST', path, acme_routes.handle_jws_post, operation=operation)
    for operation in ('enable', 'disable'):
        add('POST', '/' + operation, acme_routes.handle_admin,
            AUTH_ACME_ADMIN, operation=operation)
    add('GET', '/login', acme_routes.handle_admin, AUTH_ACME_ADMIN,
        operation='login')
    add('POST', '/login', acme_routes.handle_admin, AUTH_ACME_ADMIN,
        operation='login')
    add('POST', '/logout', acme_routes.handle_admin, AUTH_ACME_ADMIN,
        operation='logout')


def build_routes(config=None):
    """Return the complete list of routes of section 9.3.

    :param config: :class:`ipaserver.ca.config.CAConfig`; ``[ca]
        revoke_ca_endpoint`` decides whether route 8 exists, ``[web]``
        and ``[ocsp]`` give the body limits
    """
    limits = _limits(config)
    revoke_ca = True if config is None else \
        bool(config.ca.revoke_ca_endpoint)
    routes = []
    _rest_routes(routes, limits, revoke_ca)
    _legacy_routes(routes, limits)
    _acme_routes(routes, limits)
    return routes
