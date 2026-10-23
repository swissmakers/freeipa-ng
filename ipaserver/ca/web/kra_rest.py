#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Handlers of ``/kra/{v2,rest}/*`` (design 9.3 rows 38-45).

Both flavours are first-class: 4.13.4 servers send every vault call to
``/kra/rest`` (v1 URLs in responses, design 9.4.9). Key requests are
ephemeral in ng (``[kra] ephemeral_requests``): archival and recovery
answer synchronously and no request record can be read back. The
crypto and every Dogtag error text live in :mod:`ipaserver.ca.kra`.
Owner: W3-web.
"""

import logging

from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.web import ca_rest
from ipaserver.ca.web import response as resp
from ipaserver.ca.web import serializers as ser

logger = logging.getLogger(__name__)

#: ``KeyRequestInfo`` actions; requests are ephemeral, so always 404
KEY_REQUEST_ACTIONS = frozenset(('approve', 'reject', 'cancel'))
#: transport certificate caching (Dogtag ``KRASystemCertServlet``)
TRANSPORT_CACHE_CONTROL = 'no-transform, max-age=1000'
#: attributes of the archival and recovery messages ng understands
ARCHIVAL_ATTRIBUTES = frozenset((
    'clientKeyID', 'dataType', 'wrappedPrivateData',
    'transWrappedSessionKey', 'algorithmOID', 'symmetricAlgorithmParams',
    'keyAlgorithm', 'keySize', 'realm'))
RECOVERY_ATTRIBUTES = frozenset((
    'keyId', 'transWrappedSessionKey', 'payloadEncryptionOID',
    'payloadWrappingName', 'requestId'))
#: ``KeyProcessor`` messages (oracle); ng has no realms, so every realm
#: is unknown like on a Dogtag KRA without realm configuration
MSG_UNKNOWN_REALM_LIST = 'Unknown realm: Realm not found'
MSG_UNKNOWN_REALM = 'Unknown realm: %s'
MSG_MISSING_KEY_ID = 'Missing recovery request ID and key ID'
MSG_RECOVERY_REQUEST_NOT_FOUND = 'Request not found: %s'
MSG_MISSING_KEY_STATUS = 'Missing key status'
#: ``KeyNotFoundException`` text of ``modifyKeyStatus`` (oracle)
MSG_KEY_NOT_FOUND_MODIFY = 'key not found to modify'


def _key_id(params):
    """Key id of the path (v1: RESTEasy 404 when malformed)."""
    return ca_rest.path_id(params, 'key_id')


def _key_not_found(key_id, message):
    return errors.KeyNotFoundException(message,
                                       attributes=[('KeyId', str(key_id))])


def _request_not_found(params):
    """``RequestNotFoundException`` of the path's key request id."""
    request_id = ca_rest.path_id(params, 'request_id')
    return errors.RequestNotFoundException(
        'Request ID 0x%x not found' % request_id,
        attributes=[('requestId', str(request_id))])


def handle_transport_cert(runtime, request, params):
    """Row 38 (transport flavour of CertData, both APIs)."""
    api = ca_rest.api_of(params)
    der = runtime.kra.transport_certificate()
    chain = runtime.ca.certificate_chain(der)
    body = ser.cert_data(der, chain, runtime.config.timezone, api,
                         flavour=ser.CERT_DATA_TRANSPORT)
    return ca_rest.json_reply(
        runtime, body, headers=[('Cache-Control', TRANSPORT_CACHE_CONTROL)])


def handle_list_keys(runtime, request, params):
    """Row 39 (``clientKeyID``, ``status``, paging, ``owner``).

    The owner filter is the ``owner`` parameter (``KeyResource``
    ``@QueryParam("owner")``, ``KeyServlet``; ``pki kra-key-find
    --owner``); it matches the records' ``ownerName``.
    """
    api = ca_rest.api_of(params)
    if request.param('realm'):
        raise errors.BadRequestException(MSG_UNKNOWN_REALM_LIST)
    client_key_id = ca_rest.text_param(request, 'clientKeyID', 1024)
    status = ca_rest.text_param(request, 'status', 64)
    owner = ca_rest.text_param(request, 'owner', 255)
    start = ca_rest.int_param(request, 'start', 0)
    size = ca_rest.int_param(request, 'pageSize', None, minimum=1)
    if size is None:
        size = ca_rest.int_param(request, 'size',
                                 constants.DEFAULT_PAGE_SIZE, minimum=1)
    size = min(size, runtime.config.ca.search_size_limit)
    max_results = ca_rest.int_param(request, 'maxResults', None, minimum=1)
    max_time = ca_rest.int_param(request, 'maxTime', None, minimum=1)
    records, total = runtime.kra.list_keys(
        client_key_id=client_key_id, status=status, start=start, size=size,
        max_time=max_time, max_results=max_results, owner=owner)
    return ca_rest.json_reply(runtime, ser.key_info_collection(
        records, total, ca_rest.base_url(runtime, request), api))


def handle_get_key(runtime, request, params):
    """Row 40 (``keys/active/{clientKeyID*}`` is a tail capture)."""
    api = ca_rest.api_of(params)
    base = ca_rest.base_url(runtime, request)
    if 'client_key_id' in params:
        client_key_id = params['client_key_id']
        if len(client_key_id) > 1024 or \
                any(ord(c) < 0x20 or ord(c) == 0x7f for c in client_key_id):
            raise errors.BadRequestException('Invalid client key ID')
        record = runtime.kra.get_active_key_info(client_key_id)
    else:
        key_id = _key_id(params)
        if key_id == 0:
            raise _key_not_found(key_id, 'key not found')
        record = runtime.kra.get_key_info(key_id)
    return ca_rest.json_reply(runtime, ser.key_info(record, base, api,
                                                    public_key=True))


def handle_modify_key_status(runtime, request, params):
    """Row 41 (``?status=active|inactive``; D-CA-26 for other values).

    Like ``KeyProcessor.modifyKeyStatus`` (v2) and
    ``KeyService.modifyKeyStatus`` (v1) the record is read before the
    status is looked at: an unknown key is ``key not found to modify``
    (404) also without ``status`` (oracle) or with an invalid one.
    """
    key_id = _key_id(params)
    if key_id == 0:
        raise _key_not_found(key_id, MSG_KEY_NOT_FOUND_MODIFY)
    status = request.param('status')
    if status not in constants.KEY_STATUSES:
        try:
            runtime.kra.get_key_info(key_id)
        except errors.KeyNotFoundException:
            raise _key_not_found(key_id, MSG_KEY_NOT_FOUND_MODIFY)
        if status is None or status == '':
            raise errors.BadRequestException(MSG_MISSING_KEY_STATUS)
    runtime.kra.set_key_status(key_id, status, ca_rest.agent_of(request))
    return resp.empty_response(204)


def _check_attributes(attributes, known, what):
    unknown = sorted(set(attributes) - known)
    if unknown:
        raise errors.BadRequestException(
            'Unsupported %s attribute: %s' % (what, unknown[0][:64]))


def handle_retrieve_key(runtime, request, params):
    """Row 42 (``KeyRecoveryRequest`` -> ``KeyData``, synchronous).

    Only the transport-wrapped session key path IPA uses is supported
    (no passphrase or request based recovery).
    """
    body = request.json()
    if isinstance(body, dict) and 'ClassName' not in body:
        # Jackson binds the body to KeyRecoveryRequest whatever it says
        body = dict(body, ClassName=constants.CLASS_KEY_RECOVERY_REQUEST)
    attributes = ser.parse_resource_message(
        body, constants.CLASS_KEY_RECOVERY_REQUEST)
    _check_attributes(attributes, RECOVERY_ATTRIBUTES, 'recovery')
    if attributes.get('requestId'):
        # recovery requests are ephemeral: none can be found (Dogtag's
        # answer for an unknown request)
        raise errors.BadRequestException(
            MSG_RECOVERY_REQUEST_NOT_FOUND
            % ser.parse_id(attributes['requestId']))
    raw_key_id = attributes.get('keyId')
    if raw_key_id is None:
        raise errors.BadRequestException(MSG_MISSING_KEY_ID)
    # a member of the body, not a path parameter: 400 on both flavours
    key_id = ser.parse_id(raw_key_id)
    if key_id == 0:
        raise _key_not_found(key_id, 'key not found to recover')
    session_key = ser.decode_base64(attributes.get('transWrappedSessionKey'),
                                    'transWrappedSessionKey')
    result = runtime.kra.recover(
        key_id, session_key, attributes.get('payloadEncryptionOID'),
        attributes.get('payloadWrappingName'), ca_rest.agent_of(request))
    return ca_rest.json_reply(runtime, ser.key_data(result))


def handle_key_request(runtime, request, params):
    """Row 43 (``KeyArchivalRequest`` of a ``passPhrase``; 201)."""
    api = ca_rest.api_of(params)
    body = request.json()
    class_name = body.get('ClassName') if isinstance(body, dict) else None
    if class_name in (constants.CLASS_SYMKEY_GENERATION_REQUEST,
                      constants.CLASS_ASYMKEY_GENERATION_REQUEST,
                      constants.CLASS_KEY_RECOVERY_REQUEST):
        raise errors.BadRequestException(
            'Unsupported request type: %s' % class_name)
    attributes = ser.parse_resource_message(
        body, constants.CLASS_KEY_ARCHIVAL_REQUEST)
    _check_attributes(attributes, ARCHIVAL_ATTRIBUTES, 'archival')
    if attributes.get('realm'):
        raise errors.BadRequestException(
            MSG_UNKNOWN_REALM % attributes['realm'][:128])
    result = runtime.kra.archive(
        attributes.get('clientKeyID'), attributes.get('dataType'),
        ser.decode_base64(attributes.get('transWrappedSessionKey'),
                          'transWrappedSessionKey'),
        ser.decode_base64(attributes.get('wrappedPrivateData'),
                          'wrappedPrivateData'),
        attributes.get('algorithmOID'),
        ser.decode_base64(attributes.get('symmetricAlgorithmParams'),
                          'symmetricAlgorithmParams'),
        ca_rest.agent_of(request))
    base = ca_rest.base_url(runtime, request)
    return ca_rest.json_reply(
        runtime, ser.key_request_response(result, base, api), status=201,
        headers=[('Location', ser.key_request_location(result, base, api))])


def handle_list_key_requests(runtime, request, params):
    """Row 44: no request records exist (ephemeral requests)."""
    if 'request_id' in params:
        raise _request_not_found(params)
    for name in ('start', 'pageSize', 'maxResults', 'maxTime'):
        ca_rest.int_param(request, name, None)
    return ca_rest.json_reply(runtime, {'entries': [], 'total': 0})


def handle_key_request_action(runtime, request, params):
    """Row 45: approve/reject/cancel of an (ephemeral) request -> 404."""
    if params['action'] not in KEY_REQUEST_ACTIONS:
        from ipaserver.ca.web.routing import NotFound
        raise NotFound(request.path)
    raise _request_not_found(params)
