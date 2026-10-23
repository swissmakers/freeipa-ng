#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Legacy servlets: getStatus, getCertChain, getCRL, updateCRL, OCSP.

Formats ``doc/ng/ca-design.md`` 9.6 (rows 46-53). getStatus and
getCertChain are always JSON (Dogtag 11.9 ignores ``xml=true``), updateCRL
answers single-line XML, getCRL and ``/ipa/crl/MasterCRL.bin`` the DER
stored in ``cn=MasterCRL`` (any server), OCSP the DER response of
:class:`ipaserver.ca.ocsp.OCSPResponder` over HTTP and HTTPS.
Owner: W3-web.
"""

import base64
import json
import logging
from xml.sax.saxutils import escape as xml_escape

from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.web import ca_rest
from ipaserver.ca.web import response as resp

logger = logging.getLogger(__name__)

STATUS_RUNNING = 'running'
STATUS_STARTING = 'starting'
#: ``CS.cfg cs.state`` of a configured subsystem
STATE_CONFIGURED = '1'
MSG_NOT_IMPLEMENTED = ('The freeipa-ng CA does not implement this Dogtag '
                       'servlet')
MSG_NO_CERTIFICATE = ('You did not provide a valid certificate for this '
                      'operation')
MSG_NOT_AUTHORIZED = 'Authorization Error'
AUTHORITY_NAME = 'Certificate Manager'
XML_DECLARATION = '<?xml version="1.0" encoding="UTF-8" standalone="no"?>'
#: getCRL operations Dogtag offers that ng does not (design 9.6.3)
UNSUPPORTED_CRL_OPS = frozenset(('importCRL', 'getDeltaCRL', 'displayCRL',
                                 'checkCRL', 'checkCRLcache'))
OCSP_PREFIX = '/ca/ocsp/'
CMS_STATUS_ERROR = 6
CMS_STATUS_EXCEPTION = 7


def _status_json(obj):
    return resp.raw_response(json.dumps(obj).encode('ascii'),
                             constants.CONTENT_TYPE_JSON)


# ---------------------------------------------------------------------------
# row 46: getStatus
# ---------------------------------------------------------------------------

def _ready(runtime, subsystem):
    """True when the CA (and, for the KRA, its transport key) is usable."""
    if runtime is None:
        return False
    try:
        if not runtime.ca.is_ready():
            return False
        if subsystem == 'kra':
            runtime.kra.transport_certificate()
    except Exception as e:
        logger.info("getStatus: %s not ready: %s", subsystem, e)
        return False
    return True


def handle_get_status(runtime, request, params):
    """Row 46 (always JSON; ``running`` or ``starting``, HTTP 200).

    *runtime* is None when it could not be built (configuration or
    LDAP problems); the status is then ``starting``.
    """
    subsystem = params.get('subsystem', 'ca')
    status = STATUS_RUNNING if _ready(runtime, subsystem) \
        else STATUS_STARTING
    return _status_json({'Response': {
        'State': STATE_CONFIGURED,
        'Type': 'KRA' if subsystem == 'kra' else 'CA',
        'Status': status,
        'Version': constants.DOGTAG_COMPAT_VERSION,
    }})


# ---------------------------------------------------------------------------
# row 47: getCertChain
# ---------------------------------------------------------------------------

def handle_get_cert_chain(runtime, request, params):
    """Row 47 (host CA chain as one-line base64 PKCS#7)."""
    from ipaserver.ca.asn1 import pkcs7
    chain = runtime.authorities.host_authority().chain
    if not chain:
        raise errors.ServiceUnavailableException(
            'CA certificate chain not available')
    der = pkcs7.build_certs_only(chain, sort=True)
    return _status_json({'Response': {
        'Status': '0',
        'ChainBase64': base64.b64encode(der).decode('ascii'),
    }})


# ---------------------------------------------------------------------------
# row 48: getCRL (and /ipa/crl/MasterCRL.bin)
# ---------------------------------------------------------------------------

def _crl_der(runtime):
    try:
        return runtime.crl.current_der(), None
    except errors.ServiceUnavailableException as e:
        return None, resp.text_response(e.message, 503)


def handle_get_crl(runtime, request, params):
    """Row 48 (``op=getCRL&crlIssuingPoint=MasterCRL``, stored DER)."""
    if params.get('file'):
        der, error = _crl_der(runtime)
        if error is not None:
            return error
        return resp.raw_response(der, constants.CONTENT_TYPE_OCTET,
                                 headers=[('Cache-Control',
                                           'no-cache, private')])
    form = request.form()
    op = form.get('op')
    issuing_point = form.get('crlIssuingPoint') or constants.MASTER_CRL_ID
    if op != 'getCRL':
        if op in UNSUPPORTED_CRL_OPS:
            return resp.text_response('Unsupported operation: %s' % op, 400)
        return resp.text_response('Invalid operation', 400)
    if issuing_point != constants.MASTER_CRL_ID:
        return resp.text_response('CRL issuing point %s not found'
                                  % issuing_point[:64], 404)
    der, error = _crl_der(runtime)
    if error is not None:
        return error
    return resp.raw_response(
        der, constants.CONTENT_TYPE_OCTET,
        headers=[('Content-Disposition',
                  'attachment; filename=%s.crl' % constants.MASTER_CRL_ID)])


# ---------------------------------------------------------------------------
# row 49: updateCRL
# ---------------------------------------------------------------------------

def _element(name, value):
    return '<%s>%s</%s>' % (name, xml_escape(str(value)), name)


def update_crl_xml(header=(), fixed=()):
    """Single-line updateCRL document (``GOLD/rest/legacy/11-14``).

    :param header: ``[(name, value)]`` of ``<header>``
    :param fixed: ``[(name, value)]`` of ``<fixed>``
    """
    head = '<header>%s</header>' % ''.join(_element(k, v)
                                           for k, v in header) \
        if header else '<header/>'
    fix = '<fixed>%s</fixed>' % ''.join(_element(k, v) for k, v in fixed) \
        if fixed else '<fixed/>'
    return '%s<xml>%s%s<records/></xml>' % (XML_DECLARATION, head, fix)


def update_crl_denied(authenticated):
    """XML answer of an unauthenticated or unauthorised updateCRL (HTTP
    200, ``GOLD/rest/legacy/14``)."""
    message = MSG_NOT_AUTHORIZED if authenticated else MSG_NO_CERTIFICATE
    return resp.xml_response(update_crl_xml(fixed=(
        ('authorityName', AUTHORITY_NAME),
        ('unexpectedError', message),
        ('requestStatus', CMS_STATUS_EXCEPTION))))


def handle_update_crl(runtime, request, params):
    """Row 49 (form ``crlIssuingPoint``, ``waitForUpdate``, ``xml``).

    Unknown issuing points select ``MasterCRL`` like Dogtag's
    ``UpdateCRL.process``; a synchronous success sends ``crlUpdate`` and
    ``crlPublished`` (D-CA-22).
    """
    agent = ca_rest.agent_of(request)
    form = request.form()
    wait = (form.get('waitForUpdate') or '').strip().lower() == 'true'
    issuing_point = form.get('crlIssuingPoint')
    if issuing_point and issuing_point != constants.MASTER_CRL_ID:
        logger.info("updateCRL: unknown issuing point %r, using %s",
                    issuing_point[:64], constants.MASTER_CRL_ID)
    outcome = runtime.crl.update(wait=wait, subject=agent.uid)
    header = [('crlIssuingPoint', constants.MASTER_CRL_ID)]
    fixed = []
    from ipaserver.ca import crl as crl_mod
    if outcome.status == crl_mod.CRL_UPDATE_SUCCESS:
        result = outcome.result
        publish_error = getattr(result, 'publish_error', None)
        header.append(('crlUpdate', crl_mod.CRL_UPDATE_SUCCESS))
        header.append(('crlPublished',
                       'Failure' if publish_error else 'Success'))
        header.append(('time', outcome.elapsed_ms or 0))
    else:
        header.append(('crlUpdate', outcome.status))
        if outcome.status == crl_mod.CRL_UPDATE_FAILURE:
            fixed = [('requestStatus', CMS_STATUS_ERROR),
                     ('errorDetails', outcome.error or
                      'Unable to update CRL')]
    return resp.xml_response(update_crl_xml(header, fixed))


# ---------------------------------------------------------------------------
# rows 50-51: OCSP
# ---------------------------------------------------------------------------

def _ocsp_reply(runtime, der):
    headers = []
    try:
        headers = runtime.ocsp.cache_headers(der)
    except Exception as e:
        logger.warning("OCSP: no cache headers: %s", e)
    return resp.raw_response(der, constants.CONTENT_TYPE_OCSP_RESPONSE,
                             headers=headers)


def _malformed():
    from ipaserver.ca.x509 import ocsp as x509_ocsp
    return x509_ocsp.build_error_response(
        x509_ocsp.RESPONSE_MALFORMED_REQUEST)


def handle_ocsp_get(runtime, request, params):
    """Row 50: payload from the raw ``REQUEST_URI`` tail (design 9.6.5).

    httpd merges ``//`` in ``PATH_INFO`` and base64 contains ``/``; the
    raw URI keeps it. Percent-decoding, the length bound and base64
    decoding happen in ``OCSPResponder.respond_get``.
    """
    raw_path = request.raw_path
    index = raw_path.find(OCSP_PREFIX)
    if index >= 0:
        tail = raw_path[index + len(OCSP_PREFIX):]
    else:
        tail = params.get('request', '')
    return _ocsp_reply(runtime, runtime.ocsp.respond_get(tail))


def handle_ocsp_post(runtime, request, params):
    """Row 51 (``application/ocsp-request``; oversized requests get a
    ``malformedRequest`` response like any unparsable one)."""
    try:
        body = request.body()
    except errors.BadRequestException as e:
        if e.code != 413:
            raise
        logger.info("OCSP: request above %d bytes", request.max_body)
        return _ocsp_reply(runtime, _malformed())
    return _ocsp_reply(runtime, runtime.ocsp.respond(body))


# ---------------------------------------------------------------------------
# row 52: clone protocol servlets
# ---------------------------------------------------------------------------

def handle_not_implemented(runtime, request, params):
    """Row 52 (501 XML, D-CA-13)."""
    text = ('<XMLResponse><Status>1</Status><Error>%s</Error>'
            '</XMLResponse>' % xml_escape(MSG_NOT_IMPLEMENTED))
    return resp.xml_response(text, status=501)
