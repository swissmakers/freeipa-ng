#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Handlers of ``/ca/{v2,rest}/*`` and ``/pki/{v2,rest}/info``.

One function per row of ``doc/ng/ca-design.md`` 9.3 (rows 1-37); each
takes ``(runtime, request, params)`` and returns a Response. ``params``
holds the path captures plus the route defaults ``api`` (``'v2'`` or
``'rest'``) and ``subsystem``; the authenticated agent is
``request.auth_token``. Business rules and the Dogtag error texts live in
the services (``engine``, ``lwca``, ``profile.engine``); the handlers
parse, validate and serialize. Owner: W3-web.
"""

import logging
import re
import secrets

from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.web import response as resp
from ipaserver.ca.web import serializers as ser

logger = logging.getLogger(__name__)

MSG_PROFILE_FORMAT = 'Profile format not supported, use the raw format'
MSG_CLONE_PROTOCOL = ('The freeipa-ng CA does not implement the Dogtag '
                      'clone protocol')
MSG_INVALID_OPERATION = 'Invalid operation'
#: ``AgentCertRequestServlet`` (oracle): agent request paths do not say
#: ``Id not valid``
MSG_INVALID_REQUEST_ID = 'Invalid request ID: %s'
#: ``AgentCertServlet.revokeCert`` for a ``null`` body (oracle)
MSG_INVALID_REVOCATION = 'Unable to revoke cert: invalid request'
#: ``CertRequestServlet.enrollCert`` messages (oracle)
MSG_MISSING_ENROLLMENT = ('Unable to create enrollment request: Missing '
                          'input data')
MSG_BOTH_ISSUERS = 'Cannot provide both issuer ID and issuer DN'
MSG_INVALID_DN = 'Invalid DN: %s'
#: ``SecurityDomainServlet.getHost`` (oracle)
MSG_HOST_NOT_FOUND = 'Security domain host not found: %s'
#: requests actions Dogtag offers but IPA never uses (design 9.3 row 16)
UNSUPPORTED_REQUEST_ACTIONS = frozenset(('update', 'validate', 'assign',
                                         'unassign'))
REQUEST_ACTIONS = frozenset(('approve', 'reject', 'cancel'))
MAX_QUERY_INT = (1 << 31) - 1
#: ``Integer.MIN_VALUE`` (v1 ``@QueryParam Integer``)
JAVA_INT_MIN = -(1 << 31)
#: longest v1 ``@QueryParam RequestId`` text (a 160-bit id has 49 digits)
MAX_QUERY_ID_LENGTH = 128
_JAVA_INT_RE = re.compile(r'[+-]?[0-9]{1,12}', re.ASCII)
_JAVA_HEX_ID_RE = re.compile(r'0x[0-9a-fA-F]+', re.ASCII)
_JAVA_DECIMAL_ID_RE = re.compile(r'[+-]?[0-9]+', re.ASCII)
_SESSION_ID_BYTES = 16


# ---------------------------------------------------------------------------
# helpers (shared with kra_rest, legacy and acme_routes)
# ---------------------------------------------------------------------------

def pretty(runtime):
    """``[web] pretty_json``."""
    try:
        return bool(runtime.config.web.pretty_json)
    except (AttributeError, errors.ConfigError):
        return True


def json_reply(runtime, obj, status=200, headers=()):
    """JSON response honouring ``[web] pretty_json``."""
    return resp.json_response(obj, status=status, pretty=pretty(runtime),
                              headers=headers)


def base_url(runtime, request):
    """``https://<host>`` of the request (Dogtag's base URI)."""
    return request.base_url(runtime.config.general.host)


def api_of(params):
    """Handler flavour ``'v2'`` or ``'rest'``."""
    api = params.get('api', constants.API_V2)
    if api not in (constants.API_V2, constants.API_V1):
        raise errors.CAValueError("unknown API flavour %r" % (api,))
    return api


def agent_of(request):
    """The authenticated agent token (set by the application)."""
    token = request.auth_token
    if token is None:
        raise errors.CAValueError("route requires an authenticated agent")
    return token


def int_param(request, name, default=None, minimum=0):
    """Integer query parameter; invalid text is a 400.

    Values below *minimum* return *default* (Dogtag treats ``size=0`` and
    negative sizes as the default).
    """
    raw = request.param(name)
    if raw is None or raw == '':
        return default
    text = raw.strip()
    if not text.lstrip('-').isdigit() or len(text) > 12:
        raise errors.BadRequestException('Invalid %s: %s'
                                         % (name, raw[:32]))
    value = int(text)
    if value < minimum:
        return default
    return min(value, MAX_QUERY_INT)


def bool_param(request, name):
    """``true``/``false`` query parameter or None; others are a 400."""
    raw = request.param(name)
    if raw is None or raw == '':
        return None
    value = raw.strip().lower()
    if value not in ('true', 'false'):
        raise errors.BadRequestException('Invalid %s: %s'
                                         % (name, raw[:32]))
    return value == 'true'


def text_param(request, name, limit=1024):
    """Text query parameter (control characters rejected) or None."""
    raw = request.param(name)
    if raw is None or raw == '':
        return None
    if len(raw) > limit or any(ord(c) < 0x20 or ord(c) == 0x7f
                               for c in raw):
        raise errors.BadRequestException('Invalid %s' % name)
    return raw


def audit(runtime, request, event, outcome, **attrs):
    """Write an audit record for a web-level operation.

    The subject is the authenticated agent; write failures are logged
    (configuration changes are not issuance events, design 12).
    """
    token = request.auth_token
    subject = token.uid if token is not None else 'anonymous'
    if request.remote_addr:
        attrs['ClientAddress'] = request.remote_addr
    try:
        runtime.audit.log(event, subject, outcome, **attrs)
    except errors.CAValueError:
        raise
    except Exception as e:
        logger.error("Unable to write audit event %s: %s", event, e)


def _cert_not_found(serial):
    """``CertNotFoundException(CertId)``: the ``certId`` attribute is the
    decimal ``CertId.toString()``, also for hex paths (oracle)."""
    return errors.CertNotFoundException(
        'Certificate ID 0x%x not found' % serial,
        attributes=[('certId', str(serial))])


def _request_not_found(request_id):
    """``RequestNotFoundException(RequestId)`` (decimal ``requestId``
    attribute, oracle)."""
    return errors.RequestNotFoundException(
        'Request ID 0x%x not found' % request_id,
        attributes=[('requestId', str(request_id))])


def path_id(params, name='id', invalid=None):
    """Id of the path capture *name* (syntax: design 4.5).

    A malformed id is a 400 on v2: ``Id not valid: <raw>``, or the
    servlet's own *invalid* text (``%s`` = the raw id). The v1 resources
    take the id as ``@PathParam CertId|RequestId|KeyId``, and RESTEasy
    answers a failed conversion with 404 and an empty body (oracle,
    design 9.5).

    :raises routing.ParamNotFound: malformed id on v1
    :raises BadRequestException: malformed id on v2
    """
    raw = params[name]
    try:
        return ser.parse_id(raw)
    except errors.BadRequestException:
        if api_of(params) == constants.API_V1:
            from ipaserver.ca.web.routing import ParamNotFound
            raise ParamNotFound(name)
        if invalid is None:
            raise
        raise errors.BadRequestException(
            invalid % str(raw)[:ser.MAX_ID_ECHO])


def _serial(params):
    """Serial of the path; unknown ids are reported with the decimal
    ``certId`` attribute, so no raw id is passed to the engine."""
    serial = path_id(params)
    if serial == 0:
        raise _cert_not_found(serial)
    return serial


def _request_id(params):
    """Request id of ``/certrequests/{id}`` (``Id not valid: <raw>``)."""
    request_id = path_id(params)
    if request_id == 0:
        raise _request_not_found(request_id)
    return request_id


def _agent_request_id(params):
    """Request id of ``/agent/certrequests/{id}[/{op}]``.

    ``AgentCertRequestServlet`` reports malformed ids as ``Invalid
    request ID: <raw>`` (oracle) instead of ``Id not valid``.
    """
    return path_id(params, invalid=MSG_INVALID_REQUEST_ID)


def request_info(runtime, request, record, api):
    """CertRequestInfo dict of a stored request record."""
    from ipaserver.ca import engine
    return ser.cert_request_info(record, base_url(runtime, request), api,
                                 cert_id=engine.request_cert_id(record),
                                 outcome=engine.request_outcome(record))


# ---------------------------------------------------------------------------
# rows 1-3: info and sessions
# ---------------------------------------------------------------------------

def handle_info(runtime, request, params):
    """Row 1."""
    return json_reply(runtime, ser.info())


def handle_account_login(runtime, request, params):
    """Row 2.

    ng keeps no server-side session (D-CA-2): every request is
    authenticated by its certificate. The cookie only satisfies clients
    that expect one.
    """
    token = agent_of(request)
    identity = request.agent
    body = ser.account(token,
                       full_name=getattr(identity, 'full_name', None),
                       email=getattr(identity, 'email', None))
    path = '/kra' if params.get('subsystem') == 'kra' else '/ca'
    cookie = '%s=%s; Path=%s; Secure; HttpOnly' % (
        runtime.config.web.session_cookie,
        secrets.token_hex(_SESSION_ID_BYTES).upper(), path)
    return json_reply(runtime, body, headers=[('Set-Cookie', cookie)])


def handle_account_logout(runtime, request, params):
    """Row 3."""
    return resp.empty_response(204)


# ---------------------------------------------------------------------------
# rows 4-9: certificates
# ---------------------------------------------------------------------------

def handle_get_cert(runtime, request, params):
    """Rows 4 and 6."""
    api = api_of(params)
    serial = _serial(params)
    record = runtime.ca.get_certificate(serial)
    chain = runtime.ca.certificate_chain(record)
    return json_reply(runtime, ser.cert_data(record, chain,
                                             runtime.config.timezone, api))


def handle_search_certs(runtime, request, params):
    """Row 5 (v2: directory order, no ``total``; v1: serial order)."""
    from ipaserver.ca import engine
    api = api_of(params)
    start = int_param(request, 'start', 0)
    size = int_param(request, 'size', constants.DEFAULT_PAGE_SIZE,
                     minimum=1)
    max_results = int_param(request, 'maxResults', None, minimum=1)
    if max_results is not None:
        size = min(size, max_results)
    max_time = int_param(request, 'maxTime', None, minimum=1)
    criteria = request.json(empty={})
    order = engine.ORDER_SERVER if api == constants.API_V2 \
        else engine.ORDER_SERIAL
    records = runtime.ca.search_certificates(criteria, start=start,
                                             size=size, max_time=max_time,
                                             order=order)
    return json_reply(runtime, ser.cert_data_infos(records, api))


def handle_revoke_cert(runtime, request, params):
    """Rows 7 and 8."""
    api = api_of(params)
    serial = _serial(params)
    body = request.json(empty=None)
    if body is None:
        # an empty body or JSON null (Dogtag: Jackson error / this text)
        raise errors.BadRequestException(MSG_INVALID_REVOCATION)
    reason, invalidity, comments = ser.parse_revocation_request(body)
    revoke_ca = bool(params.get('revoke_ca'))
    record = runtime.ca.revoke_certificate(
        serial, reason, agent_of(request), invalidity_date=invalidity,
        comments=comments, allow_ca=revoke_ca, require_ca=revoke_ca)
    return json_reply(runtime, request_info(runtime, request, record, api))


def handle_unrevoke_cert(runtime, request, params):
    """Row 9."""
    api = api_of(params)
    serial = _serial(params)
    record = runtime.ca.unrevoke_certificate(serial, agent_of(request))
    return json_reply(runtime, request_info(runtime, request, record, api))


# ---------------------------------------------------------------------------
# rows 10-16: requests
# ---------------------------------------------------------------------------

def handle_enrollment_template(runtime, request, params):
    """Row 10."""
    template = runtime.ca.enrollment_template(params['profile_id'])
    return json_reply(runtime, ser.enrollment_template(template))


def _issuer(runtime, request):
    """``issuer-id`` (passed to the engine) or ``issuer-dn`` (resolved).

    Like ``CertRequestServlet.enrollCert`` a parameter counts when it is
    present, also with an empty value (``issuer-id=`` is ``Invalid
    authority ID: ``, oracle).
    """
    issuer_id = request.param('issuer-id')
    issuer_dn = request.param('issuer-dn')
    if issuer_id is not None and issuer_dn is not None:
        raise errors.BadRequestException(MSG_BOTH_ISSUERS)
    if issuer_id is not None:
        return issuer_id
    if issuer_dn is None:
        return None
    if not issuer_dn or len(issuer_dn) > 4096:
        raise errors.BadRequestException(MSG_INVALID_DN % issuer_dn[:256])
    try:
        authorities = runtime.authorities.list(dn=issuer_dn)
    except errors.BadRequestException:
        raise errors.BadRequestException(MSG_INVALID_DN % issuer_dn[:256])
    if not authorities:
        raise errors.ResourceNotFoundException('CA not found: %s'
                                               % issuer_dn[:256])
    return authorities[0].authority_id


def handle_enroll(runtime, request, params):
    """Row 11.

    Only ``ProfileID``, ``Renewal``, ``SerialNumber`` and the input values
    are read from the body; the profile authenticator works on the
    AuthToken of the agent authenticator (design 10.3).
    """
    from ipaserver.ca import engine
    api = api_of(params)
    body = request.json(empty=None)
    if body is None:
        # Dogtag means to answer this and fails with an HTML 500
        raise errors.BadRequestException(MSG_MISSING_ENROLLMENT)
    profile_id, inputs, renewal, serial = ser.parse_enrollment_request(
        body)
    authority_id = _issuer(runtime, request)
    try:
        results = runtime.ca.enroll(
            profile_id, inputs, agent_of(request),
            authority_id=authority_id, renewal=renewal,
            serial_number=serial, remote_host=request.remote_host,
            remote_addr=request.remote_addr)
    except errors.BadRequestException as e:
        if profile_id is None:
            # Java's String.valueOf(null) in Dogtag's message (oracle)
            raise errors.BadRequestException(
                e.message.replace('Profile None ', 'Profile null '))
        raise
    triples = [(r.request, engine.request_cert_id(r.request),
                engine.request_outcome(r.request)) for r in results]
    return json_reply(runtime, ser.cert_request_infos(
        triples, base_url(runtime, request), api))


def handle_get_request(runtime, request, params):
    """Row 12."""
    api = api_of(params)
    request_id = _request_id(params)
    record = runtime.ca.get_request(request_id)
    return json_reply(runtime, request_info(runtime, request, record, api))


def _v1_query_int(request, name):
    """``@QueryParam Integer`` of a v1 resource, or None.

    RESTEasy converts with ``Integer.valueOf``; text that does not convert
    is a 404 with an empty body (oracle ``/ca/rest/agent/certrequests?
    pageSize=abc``, design 9.5).

    :raises routing.ParamNotFound:
    """
    raw = request.param(name)
    if raw is None or raw == '':
        return None
    value = None
    if _JAVA_INT_RE.fullmatch(raw):
        value = int(raw)
    if value is None or not JAVA_INT_MIN <= value <= MAX_QUERY_INT:
        from ipaserver.ca.web.routing import ParamNotFound
        raise ParamNotFound(name)
    return value


def _v1_query_request_id(request, name):
    """``@QueryParam RequestId`` of a v1 resource, or None.

    ``new RequestId(text)``: trimmed, ``0x`` + hex or a signed decimal;
    anything else is RESTEasy's 404 with an empty body (oracle ``start=
    abc``, ``start=0X1f``).

    :raises routing.ParamNotFound:
    """
    raw = request.param(name)
    if raw is None:
        return None
    text = raw.strip()
    if len(text) <= MAX_QUERY_ID_LENGTH:
        if _JAVA_HEX_ID_RE.fullmatch(text):
            return int(text[2:], 16)
        if _JAVA_DECIMAL_ID_RE.fullmatch(text):
            return int(text)
    from ipaserver.ca.web.routing import ParamNotFound
    raise ParamNotFound(name)


def handle_list_requests(runtime, request, params):
    """Row 13 (CertRequestInfos with ``total`` in both flavours).

    The flavours page differently (oracle, design 9.4.5): v2 lists in
    directory order with ``start`` as an offset and ignores
    ``maxResults``; v1 takes ``start`` as the first request id of a VLV
    filter, or returns up to ``maxResults`` matches for the other
    filters (``CertificateAuthority.list_requests``). ``pageSize=0`` is
    an empty page with the full total.
    """
    from ipaserver.ca import engine
    api = api_of(params)
    state = text_param(request, 'requestState', 32)
    request_type = text_param(request, 'requestType', 64)
    if api == constants.API_V1:
        start = _v1_query_request_id(request, 'start')
        size = _v1_query_int(request, 'pageSize')
        max_results = _v1_query_int(request, 'maxResults')
        _v1_query_int(request, 'maxTime')
        order = engine.ORDER_SERIAL
    else:
        start = int_param(request, 'start', 0)
        size = int_param(request, 'pageSize', None, minimum=-MAX_QUERY_INT)
        max_results = None
        order = engine.ORDER_SERVER
    if size is None:
        size = int_param(request, 'size', None, minimum=0)
    records, total = runtime.ca.list_requests(
        state=state, request_type=request_type, start=start, size=size,
        order=order, max_results=max_results)
    entries = [request_info(runtime, request, r, api) for r in records]
    return json_reply(runtime, {'total': total, 'entries': entries})


def handle_review_request(runtime, request, params):
    """Row 14 (CertReviewResponse, ``ProfilePolicySet`` always present).

    v2: every unknown id, 0 included, is the 500 ``Unable to review cert
    request`` of the engine (``AgentCertRequestServlet`` wraps every
    failure). v1: ``AgentCertRequestService.reviewRequest`` answers 404
    ``RequestNotFoundException`` for an unknown id, 0 included (oracle).
    """
    api = api_of(params)
    request_id = _agent_request_id(params)
    if api == constants.API_V1:
        if request_id == 0:
            raise _request_not_found(request_id)
        runtime.ca.get_request(request_id)
    review = runtime.ca.review_request(request_id)
    return json_reply(runtime, ser.cert_review(review,
                                               runtime.config.timezone,
                                               api))


def handle_request_action(runtime, request, params):
    """Rows 15 and 16.

    ``approve`` accepts the CertReviewResponse back; only the path id is
    used (the body is read, bounded, and ignored). Like
    ``AgentCertRequestServlet`` the id is checked first and an unknown
    request is a 404 for every operation (oracle).
    """
    action = params['action']
    if action not in REQUEST_ACTIONS | UNSUPPORTED_REQUEST_ACTIONS:
        from ipaserver.ca.web.routing import NotFound
        raise NotFound(request.path)
    request_id = _agent_request_id(params)
    if request_id == 0:
        raise _request_not_found(request_id)
    request.body()
    if action in UNSUPPORTED_REQUEST_ACTIONS:
        runtime.ca.get_request(request_id)
        raise errors.BadRequestException('Operation not supported: %s'
                                         % action)
    agent = agent_of(request)
    if action == 'approve':
        runtime.ca.approve_request(request_id, agent)
    elif action == 'reject':
        runtime.ca.reject_request(request_id, agent)
    else:
        runtime.ca.cancel_request(request_id, agent)
    return resp.empty_response(204)


# ---------------------------------------------------------------------------
# rows 17-24: profiles
# ---------------------------------------------------------------------------

def handle_list_profiles(runtime, request, params):
    """Row 17."""
    api = api_of(params)
    start = int_param(request, 'start', 0)
    size = int_param(request, 'size', constants.DEFAULT_PAGE_SIZE,
                     minimum=1)
    size = min(size, runtime.config.ca.search_size_limit)
    visible = bool_param(request, 'visible')
    enabled = bool_param(request, 'enable')
    enabled_by = text_param(request, 'enableBy', 255)
    profiles = runtime.profiles
    records, total = profiles.list(start=start, size=size, visible=visible,
                                   enabled=enabled, enabled_by=enabled_by)
    summaries = []
    for record in records:
        try:
            summaries.append(profiles.summary(record))
        except errors.ProfileError as e:
            logger.warning("Profile %s skipped: %s", record.profile_id, e)
    return json_reply(runtime, ser.profile_data_infos(
        summaries, total, base_url(runtime, request), api))


def handle_get_profile(runtime, request, params):
    """Row 18 (ProfileData; the pki CLI uses it, IPA does not)."""
    return json_reply(runtime,
                      runtime.profiles.describe(params['profile_id']))


def _octets(data):
    return resp.raw_response(data, constants.CONTENT_TYPE_OCTET)


def handle_get_profile_raw(runtime, request, params):
    """Row 19 (raw text incl. ``profileId=``/``classId=`` lines)."""
    return _octets(runtime.profiles.get_raw(params['profile_id']))


def _profile_id_of(text):
    from ipaserver.ca.profile import parser
    properties = parser.properties_dict(parser.parse_properties(text))
    return properties.get(parser.PROFILE_ID_KEY), \
        properties.get(parser.CLASS_ID_KEY)


def handle_create_profile_raw(runtime, request, params):
    """Row 20 (stored disabled; 201 + ``Location``).

    The request ``Content-Type`` is not checked: the 11.9 client sends
    ``application/json`` with the properties text (design 9.1).
    """
    agent = agent_of(request)
    data = request.body()
    try:
        stored = runtime.profiles.create_raw(data, agent.uid)
    except errors.PKIException as e:
        audit(runtime, request, 'CONFIG_CERT_PROFILE', 'Failure',
              Op='create', Info=e.message[:256])
        raise
    profile_id, class_id = _profile_id_of(stored)
    audit(runtime, request, 'CONFIG_CERT_PROFILE', 'Success', Op='create',
          ProfileID=profile_id, ClassID=class_id)
    location = '%s/ca/%s/profiles/raw/%s' % (
        base_url(runtime, request), ser.url_segment(api_of(params)),
        profile_id)
    return resp.raw_response(stored, constants.CONTENT_TYPE_OCTET,
                             status=201, headers=[('Location', location)])


def handle_update_profile_raw(runtime, request, params):
    """Row 21."""
    agent = agent_of(request)
    profile_id = params['profile_id']
    try:
        stored = runtime.profiles.update_raw(profile_id, request.body(),
                                             agent.uid)
    except errors.PKIException as e:
        audit(runtime, request, 'CONFIG_CERT_PROFILE', 'Failure',
              Op='modify', ProfileID=profile_id[:128],
              Info=e.message[:256])
        raise
    audit(runtime, request, 'CONFIG_CERT_PROFILE', 'Success', Op='modify',
          ProfileID=profile_id)
    return _octets(stored)


def handle_profile_action(runtime, request, params):
    """Row 22 (``?action=enable|disable``)."""
    agent = agent_of(request)
    profile_id = params['profile_id']
    action = request.param('action')
    if action not in ('enable', 'disable'):
        raise errors.BadRequestException(MSG_INVALID_OPERATION)
    try:
        runtime.profiles.set_enabled(profile_id, action == 'enable',
                                     agent.uid)
    except errors.PKIException as e:
        audit(runtime, request, 'CERT_PROFILE_APPROVAL', 'Failure',
              Op=action, ProfileID=profile_id[:128], Info=e.message[:256])
        raise
    audit(runtime, request, 'CERT_PROFILE_APPROVAL', 'Success', Op=action,
          ProfileID=profile_id)
    return resp.empty_response(204)


def handle_delete_profile(runtime, request, params):
    """Row 23."""
    agent = agent_of(request)
    profile_id = params['profile_id']
    try:
        runtime.profiles.delete(profile_id, agent.uid)
    except errors.PKIException as e:
        audit(runtime, request, 'CONFIG_CERT_PROFILE', 'Failure',
              Op='delete', ProfileID=profile_id[:128],
              Info=e.message[:256])
        raise
    audit(runtime, request, 'CONFIG_CERT_PROFILE', 'Success', Op='delete',
          ProfileID=profile_id)
    return resp.empty_response(204)


def handle_profile_unsupported_format(runtime, request, params):
    """Row 24 (ProfileData JSON/XML create and modify, critic P1-2)."""
    raise errors.BadRequestException(MSG_PROFILE_FORMAT)


# ---------------------------------------------------------------------------
# rows 25-33: authorities
# ---------------------------------------------------------------------------

def _authority_body(request):
    body = request.json(empty={})
    if not isinstance(body, dict):
        raise errors.BadRequestException('Invalid authority data')
    return body


def _optional_text(body, name, limit=4096):
    value = body.get(name)
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > limit:
        raise errors.BadRequestException('Invalid %s' % name)
    return value


def handle_list_authorities(runtime, request, params):
    """Row 25 (a JSON array)."""
    authorities = runtime.authorities.list(
        authority_id=text_param(request, 'id', 64),
        parent_id=text_param(request, 'parentID', 64),
        dn=text_param(request, 'dn', 4096),
        issuer_dn=text_param(request, 'issuerDN', 4096))
    return json_reply(runtime, [ser.authority_data(a) for a in authorities])


def handle_create_authority(runtime, request, params):
    """Row 26 (``id``, ``enabled``, ``isHostAuthority`` and ``link`` of
    the body are ignored; the new CA is enabled)."""
    body = _authority_body(request)
    dn = _optional_text(body, 'dn')
    if not dn:
        raise errors.BadRequestException('Bad Request: missing DN')
    parent_id = _optional_text(body, 'parentID', 128)
    description = _optional_text(body, 'description')
    authority = runtime.authorities.create(dn, parent_id, description,
                                           agent_of(request))
    location = '%s/ca/%s/authorities/%s' % (
        base_url(runtime, request), ser.url_segment(api_of(params)),
        authority.authority_id)
    return json_reply(runtime, ser.authority_data(authority), status=201,
                      headers=[('Location', location)])


def handle_get_authority(runtime, request, params):
    """Row 27 (``host-authority`` alias accepted)."""
    authority = runtime.authorities.get(params['aid'])
    return json_reply(runtime, ser.authority_data(authority))


def handle_modify_authority(runtime, request, params):
    """Row 28 (``enabled`` and ``description``)."""
    body = _authority_body(request)
    enabled = body.get('enabled')
    if enabled is not None and not isinstance(enabled, bool):
        raise errors.BadRequestException('Invalid enabled value')
    description = _optional_text(body, 'description')
    authority = runtime.authorities.modify(params['aid'], agent_of(request),
                                           enabled=enabled,
                                           description=description)
    return json_reply(runtime, ser.authority_data(authority))


def handle_delete_authority(runtime, request, params):
    """Row 29."""
    runtime.authorities.delete(params['aid'], agent_of(request))
    return resp.empty_response(204)


def _accepted_format(request, binary_type):
    """``'pem'`` or ``'der'`` for the ``Accept`` header (design 9.3 rows
    30-31; Dogtag ``@Produces``).

    :raises RequestNotAcceptable: any other media type (406)
    """
    accept = request.header('accept')
    if accept is None or not accept.strip():
        return 'der'
    types = [part.split(';', 1)[0].strip().lower()
             for part in accept.split(',')]
    if constants.CONTENT_TYPE_PEM in types:
        return 'pem'
    if binary_type in types or '*/*' in types or 'application/*' in types:
        return 'der'
    raise errors.RequestNotAcceptable('Certificate format not supported: %s'
                                      % accept[:256])


def handle_authority_cert(runtime, request, params):
    """Row 30 (DER ``application/pkix-cert`` or PEM)."""
    from ipaserver.ca.asn1 import pkcs7
    fmt = _accepted_format(request, constants.CONTENT_TYPE_PKIX_CERT)
    authority = runtime.authorities.get(params['aid'])
    if authority.certificate is None:
        raise errors.ResourceNotFoundException(
            'Certificate of CA "%s" not available' % params['aid'][:64])
    if fmt == 'pem':
        return resp.raw_response(
            pkcs7.pem_armor(authority.certificate,
                            pkcs7.PEM_LABEL_CERTIFICATE, api_of(params)),
            constants.CONTENT_TYPE_PEM)
    return resp.raw_response(authority.certificate,
                             constants.CONTENT_TYPE_PKIX_CERT)


def handle_authority_chain(runtime, request, params):
    """Row 31 (PKCS#7, DER SET OF order, design 16.4)."""
    from ipaserver.ca.asn1 import pkcs7
    fmt = _accepted_format(request, constants.CONTENT_TYPE_PKCS7)
    authority = runtime.authorities.get(params['aid'])
    if not authority.chain:
        raise errors.ResourceNotFoundException(
            'Certificate chain of CA "%s" not available'
            % params['aid'][:64])
    der = pkcs7.build_certs_only(authority.chain, sort=True)
    if fmt == 'pem':
        return resp.raw_response(pkcs7.pem_pkcs7(der, api_of(params)),
                                 constants.CONTENT_TYPE_PEM)
    return resp.raw_response(der, constants.CONTENT_TYPE_PKCS7)


def handle_authority_enable(runtime, request, params):
    """Row 32 (enable/disable; repeating the state is a 200 no-op)."""
    authority = runtime.authorities.modify(params['aid'], agent_of(request),
                                           enabled=bool(params['enabled']))
    return json_reply(runtime, ser.authority_data(authority))


def handle_authority_renew(runtime, request, params):
    """Row 33."""
    runtime.authorities.renew(params['aid'], agent_of(request))
    return resp.empty_response(204)


# ---------------------------------------------------------------------------
# rows 34-37: security domain
# ---------------------------------------------------------------------------

def handle_domain_info(runtime, request, params):
    """Row 34 (unauthenticated, Dogtag parity, design 10.9)."""
    try:
        domain = runtime.repositories.security_domain.get_domain()
    except errors.EntryNotFound:
        raise errors.ResourceNotFoundException(
            'Security domain does not exist')
    return json_reply(runtime, ser.domain_info(domain))


def _host_id(params):
    raw = params['host_id']
    parts = raw.split()
    if len(parts) != 3 or len(raw) > 512:
        raise errors.BadRequestException('Invalid host ID: %s' % raw[:128])
    return raw, parts


def handle_security_domain_hosts(runtime, request, params):
    """Row 35 (list, or one host by id).

    An unknown or malformed host id is ``Security domain host not found:
    <id>`` (404, oracle).
    """
    repo = runtime.repositories.security_domain
    if 'host_id' not in params:
        return json_reply(runtime, [ser.domain_host(h)
                                    for h in repo.list_hosts()])
    raw = params['host_id']
    not_found = errors.ResourceNotFoundException(
        MSG_HOST_NOT_FOUND % raw[:128])
    if len(raw.split()) != 3 or len(raw) > 512:
        raise not_found
    try:
        host = repo.get_host(raw)
    except (errors.EntryNotFound, errors.CAValueError):
        raise not_found
    return json_reply(runtime, ser.domain_host(host))


def handle_remove_security_domain_host(runtime, request, params):
    """Row 36 (idempotent 204 for SDA members, D-CA-20)."""
    raw, (kind, hostname, port) = _host_id(params)
    try:
        removed = runtime.repositories.security_domain.remove_host(
            kind, hostname, port)
    except errors.CAValueError:
        raise errors.BadRequestException('Invalid host ID: %s' % raw[:128])
    audit(runtime, request, 'SECURITY_DOMAIN_UPDATE', 'Success',
          Op='remove' if removed else 'remove-absent', HostID=raw[:256])
    return resp.empty_response(204)


def handle_clone_protocol(runtime, request, params):
    """Row 37 (501, D-CA-13)."""
    raise errors.PKIException(MSG_CLONE_PROTOCOL, code=501)
