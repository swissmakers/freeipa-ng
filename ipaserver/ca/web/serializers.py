#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Dogtag JSON shapes (v2 and v1) and request body parsers.

``doc/ng/ca-design.md`` 9.4-9.5. Pure functions. *api* is ``'v2'`` or
``'rest'`` (v1); URLs generated for v1 use the ``/v1/`` segment like
Dogtag 11.9. Member order follows Dogtag's Jackson output (clients do
not depend on it). Members whose value is unknown are omitted
(``JsonInclude.NON_NULL``). Owner: W3-web.
"""

import base64
import binascii
import datetime
import logging
import re

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives.asymmetric import rsa

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.asn1 import pkcs7

logger = logging.getLogger(__name__)

API_V2 = 'v2'
API_V1 = 'rest'
CERT_DATA_CA = 'ca'
CERT_DATA_TRANSPORT = 'transport'

#: URL segment Dogtag 11.9 writes for each flavour (``/ca/v1/`` sic)
URL_SEGMENTS = {API_V2: 'v2', API_V1: 'v1'}

_DAYS = ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')
_MONTHS = ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep',
           'Oct', 'Nov', 'Dec')

#: path id syntax (design 4.5): decimal or 0x hex, length gated
_DECIMAL_RE = re.compile(r'\A[0-9]{1,49}\Z', re.ASCII)
_HEX_RE = re.compile(r'\A0[xX][0-9a-fA-F]{1,42}\Z', re.ASCII)
MAX_ID = 1 << 160
MAX_ID_ECHO = 64

#: request document bounds
MAX_INPUT_GROUPS = 64
MAX_INPUT_ATTRIBUTES = 256
MAX_INPUT_VALUE = 128 * 1024
MAX_COMMENTS = 1024
MAX_RESOURCE_ATTRIBUTES = 64
MAX_RESOURCE_VALUE = 4 * 1024 * 1024


def _check_api(api):
    if api not in (API_V2, API_V1):
        raise errors.CAValueError("api must be 'v2' or 'rest'")
    return api


def url_segment(api):
    """``'v2'`` or ``'v1'`` for generated URLs."""
    return URL_SEGMENTS[_check_api(api)]


def hex_id(value):
    """Dogtag ``CertId``/``RequestId.toHexString()``: ``0x`` + lowercase
    hex without leading zeros."""
    return '0x%x' % value


def key_id_hex(value):
    """Dogtag ``KeyId.toHexString()``: ``0x`` + hex of the two's
    complement byte array (a leading ``00`` octet when the top bit of
    the highest octet is set)."""
    length = value.bit_length() // 8 + 1
    return '0x' + value.to_bytes(length, 'big').hex()


def parse_id(raw):
    """Parse an id of a URL path or request member (design 4.5).

    Decimal or ``0x``/``0X`` hex, at most 49 decimal or 42 hex digits,
    below 2**160; the syntax is checked before ``int()``.

    :raises BadRequestException: ``Id not valid: <raw>``
    """
    if isinstance(raw, int) and not isinstance(raw, bool):
        if 0 <= raw < MAX_ID:
            return raw
        raise errors.BadRequestException('Id not valid: %s'
                                         % str(raw)[:MAX_ID_ECHO])
    if not isinstance(raw, str):
        raise errors.BadRequestException('Id not valid: %s'
                                         % str(raw)[:MAX_ID_ECHO])
    if _DECIMAL_RE.match(raw):
        value = int(raw, 10)
    elif _HEX_RE.match(raw):
        value = int(raw[2:], 16)
    else:
        raise errors.BadRequestException('Id not valid: %s'
                                         % raw[:MAX_ID_ECHO])
    if value >= MAX_ID:
        raise errors.BadRequestException('Id not valid: %s'
                                         % raw[:MAX_ID_ECHO])
    return value


# ---------------------------------------------------------------------------
# dates
# ---------------------------------------------------------------------------

def _local(value, tz):
    value = clock_mod.ensure_aware_utc(value)
    return value.astimezone(tz)


def java_date_string(value, tz):
    """Java ``Date.toString()`` of an aware datetime in *tz*.

    ``EEE MMM dd HH:mm:ss zzz yyyy`` with English names, e.g.
    ``Fri Oct 23 00:48:53 UTC 2026`` (design 4.4).
    """
    local = _local(value, tz)
    zone = local.tzname() or 'UTC'
    if zone in ('UTC', 'Z', 'GMT') and local.utcoffset() == \
            datetime.timedelta(0):
        zone = 'UTC'
    return '%s %s %02d %02d:%02d:%02d %s %04d' % (
        _DAYS[local.weekday()], _MONTHS[local.month - 1], local.day,
        local.hour, local.minute, local.second, zone, local.year)


def certdata_date_string(value, tz):
    """``yyyy-MM-dd HH:mm:ss Z`` in *tz* (v2 ``CertData`` dates)."""
    return _local(value, tz).strftime(constants.CERTDATA_DATE_FORMAT)


def epoch_ms(value):
    """Epoch milliseconds of an aware datetime (None stays None)."""
    if value is None:
        return None
    return clock_mod.to_epoch_ms(value)


# ---------------------------------------------------------------------------
# simple documents
# ---------------------------------------------------------------------------

def info():
    """``/pki/v2/info`` body."""
    return {'Version': constants.DOGTAG_COMPAT_VERSION,
            'Attributes': {'Attribute': []}}


def account(token, full_name=None, email=None):
    """Account body of ``account/login`` (``Roles`` sorted, design 9.4.2).

    :param token: :class:`~ipaserver.ca.profile.context.AuthToken`
    :param full_name: ``cn`` of the user (defaults to the uid)
    :param email: ``mail`` of the user (omitted when None)
    """
    body = {'id': token.uid, 'FullName': full_name or token.uid}
    if email:
        body['Email'] = email
    body['Roles'] = sorted(token.groups)
    body['Attributes'] = {'Attribute': []}
    return body


def pem_certificate(der):
    """CertData ``Encoded`` framing (section 9.4.3)."""
    return pkcs7.pem_armor(der, pkcs7.PEM_LABEL_CERTIFICATE, API_V1)


# ---------------------------------------------------------------------------
# certificates
# ---------------------------------------------------------------------------

class _DerCertificate:
    """CertRecord-like view of a bare DER certificate (transport cert)."""

    def __init__(self, der):
        issuer, subject = codec.cert_name_ders(der)
        self.certificate = der
        self.x509 = crypto_x509.load_der_x509_certificate(der)
        self.serial = self.x509.serial_number
        self.issuer_name = codec.dn_string(issuer)
        self.subject_name = codec.dn_string(subject)
        self.not_before, self.not_after = codec.cert_validity(self.x509)
        self.status = None
        self.revoked_on = None
        self.revoked_by = None
        self.revocation_reason = None


def cert_data(record, chain, tz, api, flavour=CERT_DATA_CA):
    """CertData dict (design 9.4.3).

    :param record: :class:`~ipaserver.ca.storage.certs.CertRecord` (or
        the DER of the certificate for the transport flavour)
    :param chain: DER certificates, the certificate itself first,
        followed by its real issuer chain (D-CA-24)
    :param api: ``'v2'`` (``yyyy-MM-dd HH:mm:ss Z`` dates) or ``'rest'``
        (Java ``Date.toString()`` dates)
    :param flavour: ``'ca'`` or ``'transport'`` (KRA transport
        certificate: ``Date.toString()`` dates in both APIs, no
        ``Status``, ``PKCS7CertChain`` on one line without trailing CRLF)
    """
    _check_api(api)
    if flavour not in (CERT_DATA_CA, CERT_DATA_TRANSPORT):
        raise errors.CAValueError("unknown CertData flavour %r"
                                  % (flavour,))
    if isinstance(record, (bytes, bytearray)):
        record = _DerCertificate(bytes(record))
    chain = list(chain) or [record.certificate]
    p7 = pkcs7.build_certs_only(chain)
    body = {'id': hex_id(record.serial),
            'IssuerDN': record.issuer_name,
            'SubjectDN': record.subject_name,
            'Encoded': pem_certificate(record.certificate)}
    if flavour == CERT_DATA_TRANSPORT:
        body['PKCS7CertChain'] = pkcs7.base64_lines(p7, width=None,
                                                    trailing=False)
    else:
        body['PKCS7CertChain'] = pkcs7.base64_lines(p7)
    if flavour == CERT_DATA_CA and api == API_V2:
        body['NotBefore'] = certdata_date_string(record.not_before, tz)
        body['NotAfter'] = certdata_date_string(record.not_after, tz)
    else:
        body['NotBefore'] = java_date_string(record.not_before, tz)
        body['NotAfter'] = java_date_string(record.not_after, tz)
    if flavour == CERT_DATA_TRANSPORT:
        return body
    body['Status'] = record.status
    if record.revoked_on is not None:
        body['RevokedOn'] = epoch_ms(record.revoked_on)
    if record.revoked_by is not None:
        body['RevokedBy'] = record.revoked_by
    reason = record.revocation_reason
    if record.status in (constants.CERT_STATUS_REVOKED,
                         constants.CERT_STATUS_REVOKED_EXPIRED) and \
            reason is not None:
        body['RevocationReason'] = reason
    return body


def _key_info(cert):
    """``(KeyAlgorithmOID, KeyLength)``; the length only for RSA keys
    (Dogtag ``CertServlet.createCertDataInfo``)."""
    oid = None
    length = None
    try:
        oid = cert.public_key_algorithm_oid.dotted_string
    except (AttributeError, ValueError):
        oid = None
    try:
        key = cert.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            length = key.key_size
    except (ValueError, TypeError) as e:
        logger.debug("cannot read the public key of 0x%x: %s",
                     cert.serial_number, e)
    return oid, length


def cert_data_info(record, api):
    """CertDataInfo dict (``POST /certs/search`` entries)."""
    _check_api(api)
    cert = record.x509
    oid, length = _key_info(cert)
    body = {'id': hex_id(record.serial),
            'SubjectDN': record.subject_name,
            'IssuerDN': record.issuer_name,
            'Status': record.status,
            'Type': 'X.509',
            'Version': cert.version.value}
    if oid is not None:
        body['KeyAlgorithmOID'] = oid
    if length is not None:
        body['KeyLength'] = length
    body['NotValidBefore'] = epoch_ms(record.not_before)
    body['NotValidAfter'] = epoch_ms(record.not_after)
    if record.created is not None:
        body['IssuedOn'] = epoch_ms(record.created)
    if record.issued_by is not None:
        body['IssuedBy'] = record.issued_by
    if record.revoked_on is not None:
        body['RevokedOn'] = epoch_ms(record.revoked_on)
    if record.revoked_by is not None:
        body['RevokedBy'] = record.revoked_by
    return body


def cert_data_infos(records, api):
    """CertDataInfos dict: v2 has no ``total`` (oracle), v1 has."""
    entries = [cert_data_info(r, api) for r in records]
    if _check_api(api) == API_V1:
        return {'total': len(entries), 'entries': entries}
    return {'entries': entries}


# ---------------------------------------------------------------------------
# requests
# ---------------------------------------------------------------------------

def cert_request_info(request, base_url, api, cert_id=None,
                      outcome=(constants.OPERATION_RESULT_SUCCESS, None)):
    """CertRequestInfo dict (``CertRequestInfoFactory``).

    :param request: :class:`~ipaserver.ca.storage.requests.RequestRecord`
    :param base_url: ``https://<host>`` of the request
    :param cert_id: serial of the issued or revoked certificate
        (``engine.request_cert_id``) or None
    :param outcome: ``(operationResult, errorMessage)``
        (``engine.request_outcome``)
    """
    _check_api(api)
    body = {'requestID': hex_id(request.request_id),
            'requestType': request.request_type,
            'requestStatus': request.request_state}
    if api == API_V1:
        body['requestURL'] = '%s/ca/v1/%d' % (base_url, request.request_id)
    if request.created is not None:
        body['creationTime'] = epoch_ms(request.created)
    if request.modified is not None:
        body['modificationTime'] = epoch_ms(request.modified)
    if cert_id is not None:
        body['certId'] = hex_id(cert_id)
        if api == API_V1:
            body['certURL'] = '%s/ca/v1/%d' % (base_url, cert_id)
    cert_request_type = request.ext.get('cert_request_type')
    if isinstance(cert_request_type, str):
        body['certRequestType'] = cert_request_type
    result, message = outcome
    body['operationResult'] = result
    if message is not None:
        body['errorMessage'] = message
    if api == API_V1:
        body['requestId'] = hex_id(request.request_id)
    return body


def cert_request_infos(results, base_url, api):
    """CertRequestInfos dict of an enrollment: ``(request, cert_id,
    outcome)`` triples; ``total`` in both flavours (oracle)."""
    entries = [cert_request_info(request, base_url, api, cert_id, outcome)
               for request, cert_id, outcome in results]
    return {'total': len(entries), 'entries': entries}


def enrollment_template(template):
    """CertEnrollmentRequest dict (the profile engine builds the shape)."""
    if not isinstance(template, dict):
        raise errors.CAValueError("template must be a dict")
    return dict(template)


def cert_review(review, tz, api):
    """CertReviewResponse dict (exact shape of design 9.4.5).

    ``ProfilePolicySet`` is always present (``[{"policies": [...]}]``);
    review ``Input`` entries carry the Java class short name in
    ``ClassID`` and only ``name``/``Value`` attributes.

    :param review: dict of ``CertificateAuthority.review_request``
    """
    _check_api(api)
    body = {}
    for key, value in review.items():
        if key == 'requestId':
            value = hex_id(value)
        elif key in ('requestCreationTime', 'requestModificationTime'):
            value = java_date_string(value, tz) if value is not None \
                else ''
        body[key] = value
    if not isinstance(body.get('ProfilePolicySet'), list):
        body['ProfilePolicySet'] = []
    body.setdefault('Attributes', {'Attribute': []})
    body.pop('nonce', None)
    return body


# ---------------------------------------------------------------------------
# authorities and profiles
# ---------------------------------------------------------------------------

def authority_data(authority):
    """AuthorityData dict (design 9.4.7; ``serial`` is a JSON integer)."""
    body = {'isHostAuthority': bool(authority.is_host),
            'id': authority.authority_id}
    if authority.parent_id:
        body['parentID'] = authority.parent_id
    if authority.issuer_dn:
        body['issuerDN'] = authority.issuer_dn
    if authority.serial is not None:
        body['serial'] = authority.serial
    body['dn'] = authority.dn
    body['enabled'] = bool(authority.enabled)
    if authority.description is not None:
        body['description'] = authority.description
    body['ready'] = bool(authority.ready)
    return body


def profile_data_info(summary, base_url, api=API_V2):
    """ProfileDataInfo dict.

    :param summary: ``ProfileEngine.summary(record)``
    """
    body = {'profileURL': '%s/ca/%s/profiles/%s' % (
        base_url, url_segment(api), summary['profileId'])}
    body.update(summary)
    return body


def profile_data_infos(summaries, total, base_url, api=API_V2):
    """ProfileDataInfos dict (``total`` in both flavours, oracle)."""
    return {'total': total,
            'entries': [profile_data_info(s, base_url, api)
                        for s in summaries]}


# ---------------------------------------------------------------------------
# KRA
# ---------------------------------------------------------------------------

def key_url(base_url, api, key_id, form='hex'):
    """URL of a key; ``form`` ``hex`` (KeyInfo) or ``decimal``."""
    text = key_id_hex(key_id) if form == 'hex' else '%d' % key_id
    return '%s/kra/%s/agent/keys/%s' % (base_url, url_segment(api), text)


def key_info(record, base_url, api, public_key=False):
    """KeyInfo dict (``keyURL`` with ``/kra/v2/`` or ``/kra/v1/``).

    :param public_key: include ``publicKey`` (single key info, Dogtag
        ``createKeyDataInfo(rec, true)``)
    """
    body = {'keyId': key_id_hex(record.key_id),
            'keyURL': key_url(base_url, api, record.key_id),
            'clientKeyID': record.client_key_id,
            'status': record.status}
    if record.algorithm is not None:
        body['algorithm'] = record.algorithm
    if record.key_size is not None:
        body['size'] = record.key_size
    if record.owner_name is not None:
        body['ownerName'] = record.owner_name
    if public_key and record.public_key_data:
        body['publicKey'] = base64.b64encode(
            record.public_key_data).decode('ascii')
    if record.realm is not None:
        body['realm'] = record.realm
    return body


def key_info_collection(records, total, base_url, api):
    """KeyInfoCollection dict."""
    return {'total': total,
            'entries': [key_info(r, base_url, api) for r in records]}


def key_data(result):
    """KeyData dict of a synchronous recovery (no ``requestID``)."""
    return {
        'wrappedPrivateData': base64.b64encode(
            result.wrapped_private_data).decode('ascii'),
        'nonceData': base64.b64encode(result.nonce_data).decode('ascii'),
        'encryptAlgorithmOID': result.encrypt_algorithm_oid,
        'type': result.data_type,
    }


def key_request_url(base_url, api, request_id, form='decimal'):
    """URL of an (ephemeral) key request."""
    text = hex_id(request_id) if form == 'hex' else '%d' % request_id
    return '%s/kra/%s/agent/keyrequests/%s' % (base_url, url_segment(api),
                                               text)


def key_request_response(result, base_url, api):
    """KeyRequestResponse dict (URL forms of design 9.4.9)."""
    created = epoch_ms(result.created) if result.created is not None \
        else None
    info_body = {
        'requestID': hex_id(result.request_id),
        'requestType': constants.KRA_REQUEST_TYPE_ARCHIVAL,
        'requestStatus': constants.REQUEST_STATE_BEGIN,
        'requestURL': key_request_url(base_url, api, result.request_id),
    }
    if created is not None:
        info_body['creationTime'] = created
        info_body['modificationTime'] = created
    info_body['keyURL'] = key_url(base_url, api, result.key_id,
                                  form='decimal')
    info_body['keyId'] = key_id_hex(result.key_id)
    info_body['requestId'] = hex_id(result.request_id)
    return {'requestInfo': info_body,
            'requestId': hex_id(result.request_id),
            'keyId': key_id_hex(result.key_id)}


def key_request_location(result, base_url, api):
    """``Location`` of an archival: hex id on v2, decimal on v1."""
    form = 'hex' if _check_api(api) == API_V2 else 'decimal'
    return key_request_url(base_url, api, result.request_id, form=form)


# ---------------------------------------------------------------------------
# security domain
# ---------------------------------------------------------------------------

def _bool_text(value):
    return 'TRUE' if value else 'FALSE'


def domain_host(host):
    """SecurityDomainHost dict (all values strings)."""
    body = {'id': host.host_id, 'Hostname': host.host}
    for key, value in (('Port', host.unsecure_port),
                       ('SecurePort', host.secure_port),
                       ('SecureEEClientAuthPort', host.ee_client_auth_port),
                       ('SecureAgentPort', host.agent_port),
                       ('SecureAdminPort', host.admin_port)):
        if value is not None:
            body[key] = str(value)
    body['Clone'] = _bool_text(host.clone)
    if host.subsystem_name is not None:
        body['SubsystemName'] = host.subsystem_name
    body['DomainManager'] = _bool_text(host.domain_manager)
    return body


def domain_info(domain):
    """Security domain DomainInfo dict (Jackson shape, design 9.4.10).

    Like ``SecurityDomainProcessor.getDomainInfo`` only subsystem types
    with at least one host appear.

    :param domain: ``SecurityDomainRepository.get_domain()``
    """
    subsystems = {}
    for kind, hosts in (domain.get('subsystems') or {}).items():
        if not hosts:
            continue
        entries = [domain_host(h) for h in hosts]
        subsystems[kind] = {'hosts': {e['id']: e for e in entries},
                            'hostArray': entries, 'id': kind}
    body = {'subsystemArray': list(subsystems.values())}
    if domain.get('name') is not None:
        body['id'] = domain['name']
    body['subsystems'] = subsystems
    return body


# ---------------------------------------------------------------------------
# request bodies
# ---------------------------------------------------------------------------

def _bool_member(value, what):
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ('true',
                                                            'false'):
        return value.strip().lower() == 'true'
    raise errors.BadRequestException('Invalid %s value' % what)


def parse_enrollment_request(obj):
    """Return ``(profile_id, inputs, renewal, serial_number)``.

    Reads only ``ProfileID``, ``Renewal``, ``SerialNumber`` and the
    ``name``/``Value`` pairs of ``Input[].Attribute[]``; every other
    member (``ClassID``, descriptors, approval or authentication data,
    flags) is ignored (design 10.3).

    :raises BadRequestException:
    """
    if not isinstance(obj, dict):
        raise errors.BadRequestException('Invalid enrollment request')
    profile_id = obj.get('ProfileID')
    if profile_id is not None and not isinstance(profile_id, str):
        raise errors.BadRequestException('Invalid ProfileID')
    renewal = _bool_member(obj.get('Renewal'), 'Renewal')
    serial = obj.get('SerialNumber')
    if serial is not None and serial != '':
        serial = parse_id(serial)
    else:
        serial = None
    groups = obj.get('Input')
    if groups is None:
        groups = []
    if not isinstance(groups, list) or len(groups) > MAX_INPUT_GROUPS:
        raise errors.BadRequestException('Invalid enrollment inputs')
    inputs = {}
    count = 0
    for group in groups:
        if not isinstance(group, dict):
            raise errors.BadRequestException('Invalid enrollment input')
        attributes = group.get('Attribute') or []
        if isinstance(attributes, dict):
            attributes = [attributes]
        if not isinstance(attributes, list):
            raise errors.BadRequestException('Invalid enrollment input')
        for attribute in attributes:
            count += 1
            if count > MAX_INPUT_ATTRIBUTES:
                raise errors.BadRequestException('Too many input values')
            if not isinstance(attribute, dict):
                raise errors.BadRequestException('Invalid enrollment input')
            name = attribute.get('name')
            if not isinstance(name, str) or not name or len(name) > 128:
                raise errors.BadRequestException('Invalid input name')
            value = attribute.get('Value')
            if value is None:
                continue
            if not isinstance(value, str) or len(value) > MAX_INPUT_VALUE:
                raise errors.BadRequestException('Invalid value for input '
                                                 '%s' % name[:64])
            inputs[name] = value
    return profile_id, inputs, renewal, serial


def parse_revocation_request(obj):
    """Return ``(reason_code, invalidity_date, comments)``.

    ``Reason`` is a JSS label (case-insensitive) or an RFC 5280 code;
    unknown labels and a missing ``Reason`` count as ``Unspecified`` like
    ``RevocationReason.valueOf`` (oracle: ``{}`` reaches the certificate
    lookup); ``8`` (``Remove_from_CRL``) is returned as is (the engine
    executes it as unrevoke). ``Nonce`` is ignored (D-CA-2).

    :returns: ``(int, aware datetime or None, str or None)``
    :raises BadRequestException:
    """
    if obj is None:
        obj = {}
    if not isinstance(obj, dict):
        raise errors.BadRequestException('Invalid revocation request')
    reason = obj.get('Reason')
    if reason is None:
        reason = constants.REASON_UNSPECIFIED
    if isinstance(reason, bool) or not isinstance(reason, (str, int)) or \
            (isinstance(reason, str) and len(reason) > 64):
        raise errors.BadRequestException('Invalid revocation reason')
    try:
        code = constants.revocation_reason_code(reason)
    except ValueError:
        logger.warning("unknown revocation reason %r treated as "
                       "Unspecified", str(reason)[:32])
        code = constants.REASON_UNSPECIFIED
    invalidity = obj.get('InvalidityDate')
    if invalidity is not None:
        if isinstance(invalidity, str) and invalidity.isdigit() and \
                len(invalidity) <= 15:
            invalidity = int(invalidity)
        if isinstance(invalidity, bool) or \
                not isinstance(invalidity, int) or \
                not 0 <= invalidity < 253402300800000:
            raise errors.BadRequestException('Invalid invalidity date')
        invalidity = clock_mod.from_epoch_ms(invalidity)
    comments = obj.get('Comments')
    if comments is not None:
        if not isinstance(comments, str) or len(comments) > MAX_COMMENTS \
                or any(ord(c) < 0x20 or ord(c) == 0x7f for c in comments):
            raise errors.BadRequestException('Invalid comments')
        comments = comments or None
    return code, invalidity, comments


def parse_resource_message(obj, expected_class):
    """Return the attributes of a Dogtag ResourceMessage as a dict.

    :param expected_class: accepted ``ClassName`` (str or iterable)
    :raises BadRequestException: wrong ``ClassName`` or shape
    """
    if isinstance(expected_class, str):
        expected_class = (expected_class,)
    if not isinstance(obj, dict):
        raise errors.BadRequestException('Invalid request')
    class_name = obj.get('ClassName')
    if class_name not in expected_class:
        raise errors.BadRequestException(
            'Unsupported request type: %s' % str(class_name)[:128])
    attributes = obj.get('Attributes')
    items = []
    if isinstance(attributes, dict):
        items = attributes.get('Attribute') or []
        if isinstance(items, dict):
            items = [items]
    elif attributes is not None:
        raise errors.BadRequestException('Invalid request attributes')
    if not isinstance(items, list) or len(items) > MAX_RESOURCE_ATTRIBUTES:
        raise errors.BadRequestException('Invalid request attributes')
    result = {}
    for item in items:
        if not isinstance(item, dict):
            raise errors.BadRequestException('Invalid request attribute')
        name = item.get('name')
        value = item.get('value')
        if not isinstance(name, str) or not name or len(name) > 128:
            raise errors.BadRequestException('Invalid request attribute')
        if value is None:
            continue
        if not isinstance(value, str) or len(value) > MAX_RESOURCE_VALUE:
            raise errors.BadRequestException('Invalid value of %s'
                                             % name[:64])
        result[name] = value
    return result


def decode_base64(value, what):
    """Bytes of a base64 member (whitespace tolerated) or None.

    :raises BadRequestException:
    """
    if value is None or value == '':
        return None
    try:
        return base64.b64decode(''.join(value.split()), validate=True)
    except (binascii.Error, ValueError, AttributeError):
        raise errors.BadRequestException('Invalid base64 in %s' % what)
