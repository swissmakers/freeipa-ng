#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Certificate authority engine: enrollment, retrieval, revocation.

Reproduces Dogtag 11.9 ``CertRequestServlet.enrollCert:109-180``,
``EnrollmentProcessor``/``RenewalProcessor``, ``CertProcessor``,
``EnrollProfile.submit``, ``CAService.issueX509Cert:594-865``/
``storeX509Cert``, ``RevocationProcessor.validateCertificateToRevoke``,
``CAService.revokeCert``/``unrevokeCert``, ``CertStatusUpdateTask`` and
``PruningJob`` (``doc/ng/ca-design.md`` 18.1).

Request records carry the Dogtag 11.9 ExtData keys (design 8.4,
``GOLD/requests``), serials are RSNv3 (128 bit random, top bit set) and
host-CA self renewal is never clamped to the old CA ``notAfter`` (critic
P0-3, D-CA-16).

Approval of profiles without an authenticator (``auth.instance_id``
unset, e.g. the system profiles ``caServerCert``, ``caSubsystemCert``,
``caCACert``): Dogtag leaves such requests ``pending`` and every IPA
caller (python3-idm-pki ``enroll_cert``, the ng ``client.py``) reviews
and approves them at once with the same agent identity. The engine
completes them immediately when the submitting agent is a member of
``Certificate Manager Agents`` (the group that may approve), writing the
request exactly as Dogtag's agent approval does (approver token in both
Dogtag spellings, ``errorCode: 2``, extension order of
``ProfileEngine.apply_approval``). Submitters without that group still
get a ``pending`` request for ``/agent/certrequests/{id}/approve``.

Owner: W2-engine.
"""

import datetime
import logging
import re
import secrets
import threading
import time

from cryptography import x509 as crypto_x509

from ipapython.dn import DN

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import codec, constants, errors
from ipaserver.ca.profile.context import (
    AuthToken, EnrollmentContext, FLAG_BYPASS_CA_NOTAFTER, KNOWN_FLAGS,
    RenewalInfo, SYSTEM_AUTH_TOKEN)
from ipaserver.ca.storage import filters
from ipaserver.ca.storage import requests as storage_requests
from ipaserver.ca.x509 import algorithms, der
from ipaserver.ca.x509 import csr as csr_mod
from ipaserver.ca.x509 import verify as x509_verify
from ipaserver.ca.x509.cert import (
    CertInfo, CertificateAssembler, certinfo_from_certificate)

logger = logging.getLogger(__name__)

__all__ = ['EnrollmentResult', 'CertificateAuthority', 'new_serial_number',
           'evaluate_authz_acl', 'request_cert_id', 'request_outcome',
           'v1_paged_filter', 'ORDER_SERIAL', 'ORDER_SERVER']

#: result orders of :meth:`CertificateAuthority.search_certificates`
#: (same values as ``storage.certs.ORDER_SERIAL``/``ORDER_SERVER``) and
#: of :meth:`CertificateAuthority.list_requests` (v1 / v2 paging)
ORDER_SERIAL = 'serial'
ORDER_SERVER = 'server'

#: Dogtag ``Request`` keys (lowercased by ExtData)
KEY_REQUEST_TYPE = 'requestType'
KEY_REQUEST_STATUS = 'requestStatus'
KEY_REQUEST_VERSION = 'requestVersion'
KEY_SEQ_NUM = 'req_seq_num'
KEY_LOCALE = 'req_locale'
KEY_IS_ENCRYPTION_CERT = 'isEncryptionCert'
KEY_DB_STATUS = 'dbStatus'
KEY_REMOTE_HOST = 'profileRemoteHost'
KEY_REMOTE_ADDR = 'profileRemoteAddr'
KEY_AUTHORITY_ID = 'req_authority_id'
KEY_X509INFO = 'req_x509info'
KEY_ISSUED_CERT = 'req_issued_cert'
KEY_UPDATED_BY = 'updatedBy'
KEY_ERROR = 'error'
KEY_ERROR_CODE = 'errorCode'
KEY_RESULT = 'result'
KEY_SERVICE_ERRORS = 'serviceErrors'
KEY_OLD_CERTS = 'OLD_CERTS'
KEY_OLD_SERIALS = 'OLD_SERIALS'
KEY_CERT_INFO = 'CERT_INFO'
KEY_REVOCATION_REASON = 'revocationReason'
KEY_REQUESTOR_TYPE = 'requestorType'
KEY_COMMENTS = 'csrRequestorComments'
KEY_PROFILE = 'profile'
KEY_PROFILE_ID = 'profileId'
KEY_PROFILE_APPROVED_BY = 'profileApprovedBy'
KEY_PROFILE_SET_ID = 'profileSetId'
KEY_REQUEST_NOTES = 'requestNotes'
KEY_ORIG_NOT_AFTER = 'origNotAfter'
KEY_AUTHENTICATED_NAME = 'authenticatedName'
KEY_RENEWAL_PROFILE_ID = 'rprofileId'
KEY_SERIAL_NUM = 'serial_num'
KEY_AUTH_TOKEN = 'auth_token'

REQUEST_VERSION = '1.0.0'
REQUEST_LOCALE = 'en'
DB_STATUS_UPDATED = 'UPDATED'
REQUESTOR_AGENT = 'Agent'
RESULT_SUCCESS = '1'
RESULT_ERROR = '2'
ERROR_CODE_INTERNAL = '1'
ERROR_CODE_DEFERRED = '2'
ERROR_CODE_REJECTED = '3'

#: Dogtag messages reproduced byte for byte (design 9.3)
MSG_ALREADY_REVOKED = 'certificate #%x has already been revoked'
MSG_CA_SIGNING_CERT = 'Certificate 0x%x is a CA signing certificate'
MSG_NOT_CA_SIGNING_CERT = 'Certificate 0x%x is not a CA signing certificate'
MSG_UNREVOKE_FAILED = 'One or more certificates could not be unrevoked'
MSG_REVOKE_FAILED = 'One or more certificates could not be revoked'
#: CMS_CA_CERT_ALREADY_REVOKED; Dogtag formats the serial with
#: ``Long.toHexString(serialno.longValue())`` (its low 64 bits)
MSG_SERVICE_ALREADY_REVOKED = ('Certificate Serial Number 0x%x is already '
                               'revoked')
MSG_REVOCATION_FAILED = ('Unable to revoke certificate: Error encountered '
                         'while marking certificate revoked.')
MSG_NOT_ON_HOLD = ('Certificate %d has to be on-hold to perform this '
                   'operation')
MSG_NOT_PENDING = 'Bad request data: Request Not In Pending State'
MSG_REVIEW_FAILED = 'Unable to review cert request: error retrieving the ' \
    'request'
MSG_AUTHN_FAILED = 'Authentication failed: Invalid Credential.'
MSG_BEGIN_AFTER_CA = ("Certificate validity cannot begin past the CA "
                      "certificate's validity")
MSG_TIMEZONE = 'CA time zone does not match the stored Dogtag dates'
PREFIX_ENROLL = 'Unable to create enrollment request: '

#: processing modes of an enrollment
MODE_ISSUE = 'issue'
MODE_APPROVE = 'approve'
MODE_PENDING = 'pending'

#: bounds
MAX_INPUTS = 256
MAX_INPUT_NAME = 128
MAX_REMOTE = 255
MAX_COMMENTS = 1024
#: longest request type searched (``filters.request_search_filter``)
MAX_REQUEST_TYPE = 64
#: Dogtag ``CMSRequestDAO.vlvFilters``: v1 listings with these states and
#: types page by request id, the others are bounded by ``maxResults``
V1_PAGED_STATES = (None, constants.REQUEST_STATE_CANCELED,
                   constants.REQUEST_STATE_REJECTED,
                   constants.REQUEST_STATE_COMPLETE)
V1_PAGED_TYPES = (None, constants.REQUEST_TYPE_ENROLLMENT, 'recovery')
#: ``AgentCertRequestService.DEFAULT_MAXRESULTS``
V1_DEFAULT_MAX_RESULTS = 100
MAX_ACL_LENGTH = 4096
MAX_ACL_TERMS = 64
MAX_SERIAL = (1 << 160) - 1
JAVA_LONG_MASK = (1 << 64) - 1
#: R-T1: recheck interval and evidence window (design 4.4)
TZ_CHECK_INTERVAL = 3600
TZ_EVIDENCE_WINDOW = datetime.timedelta(days=90)
TZ_EVIDENCE_SIZE = 10
_STORED_DATE_RE = re.compile(r'^[0-9]{14}Z$', re.ASCII)
_PKIDBUSER_DN = DN(('uid', constants.PKIDBUSER_UID), ('ou', 'People'),
                   constants.IPACA_SUFFIX)

#: Dogtag ``CertRecord``: statuses of a revoked certificate
_REVOKED = (constants.CERT_STATUS_REVOKED,
            constants.CERT_STATUS_REVOKED_EXPIRED)


def new_serial_number():
    """Return a fresh RSNv3 serial (128 bit, top bit set; design 4.5)."""
    return secrets.randbits(constants.RSN_BITS) | \
        (1 << (constants.RSN_BITS - 1))


class EnrollmentResult:
    """Request record and (when issued) certificate record."""

    __slots__ = ('request', 'certificate')

    def __init__(self, request, certificate=None):
        self.request = request
        self.certificate = certificate

    def __repr__(self):
        return 'EnrollmentResult(%r, %r)' % (self.request, self.certificate)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _check_text(value, what, limit=MAX_REMOTE, allow_empty=True):
    if not isinstance(value, str):
        raise errors.CAValueError("%s must be a string" % what)
    if not value and not allow_empty:
        raise errors.CAValueError("%s must not be empty" % what)
    if len(value) > limit or \
            any(ord(c) < 0x20 or ord(c) == 0x7f for c in value):
        raise errors.CAValueError("invalid %s" % what)
    return value


def _check_serial(serial, what='serial number'):
    if isinstance(serial, bool) or not isinstance(serial, int) or \
            not 0 < serial <= MAX_SERIAL:
        raise errors.CAValueError("invalid %s" % what)
    return serial


def _cert_not_found(serial, raw_id=None):
    return errors.CertNotFoundException(
        'Certificate ID 0x%x not found' % serial,
        attributes=[('certId', str(raw_id)[:64] if raw_id is not None
                     else str(serial))])


def _request_not_found(request_id, raw_id=None):
    return errors.RequestNotFoundException(
        'Request ID 0x%x not found' % request_id,
        attributes=[('requestId', str(raw_id)[:64] if raw_id is not None
                     else str(request_id))])


def _agent_uid(agent):
    """uid of an agent passed as AuthToken or uid string."""
    if isinstance(agent, AuthToken):
        return agent.uid
    return _check_text(agent, 'agent', allow_empty=False)


def _request_state(value):
    """Stored spelling of a ``requestState`` filter value.

    Directory strings compare case-insensitively, so ``COMPLETE`` lists
    the complete requests like in Dogtag (oracle).

    :returns: the state, or None when no request can be in it
    """
    if isinstance(value, str):
        value = value.lower()
        if value in constants.REQUEST_STATES:
            return value
    return None


def _request_type(value):
    """``requestType`` filter value.

    Known types get their stored spelling; any other value up to
    :data:`MAX_REQUEST_TYPE` characters is searched as given (records
    written by Dogtag can carry further types).

    :returns: the value, or None when no request can carry it
    """
    if not isinstance(value, str) or not value or \
            len(value) > MAX_REQUEST_TYPE:
        return None
    if value.lower() in constants.REQUEST_TYPES:
        return value.lower()
    return value


def v1_paged_filter(state, request_type):
    """True when a v1 request listing pages with the VLV index.

    Dogtag ``CMSRequestDAO.isVLVSearch``: the filters of ``vlvFilters``
    (state none, ``canceled``, ``rejected`` or ``complete`` combined with
    type none, ``enrollment`` or ``recovery``; compared ignoring case).
    *state* and *request_type* are the stored spellings
    (:func:`_request_state`, :func:`_request_type`).
    """
    if isinstance(request_type, str):
        request_type = request_type.lower()
    return state in V1_PAGED_STATES and request_type in V1_PAGED_TYPES


def _int_or(value, default):
    """*value* when it is an int (not a bool), else *default*."""
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return value


def _ext_string(ext, key):
    """``Request.getExtDataInString``: the string value or None."""
    value = ext.get(key)
    return value if isinstance(value, str) else None


def _strip_quotes(text):
    """Dogtag ``Utils.stripQuotes``."""
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return text[1:-1]
    return text


def _acl_operator(expression):
    """Dogtag ``AAclAuthz.getOp``: ``!=`` before ``=``, ``>``, ``<``."""
    for op in ('!=', '=', '>', '<'):
        if op in expression:
            return op
    return ''


def _evaluate_acl_expression(expression, token, orig_ext):
    op = _acl_operator(expression)
    if op not in ('=', '!='):
        logger.warning("authz.acl: unsupported expression %r",
                       expression[:128])
        return False
    index = expression.index(op)
    kind = expression[:index].strip()
    value = _strip_quotes(expression[index + len(op):].strip())
    if kind == 'group':
        matched = token.is_member(value)
        return matched if op == '=' else not matched
    if kind in ('user', 'user_origreq'):
        if value in ('anybody', 'everybody') and op == '=':
            return True
        if kind == 'user':
            other = value
        else:
            if orig_ext is None:
                return False
            other = orig_ext.get(value)
            if not isinstance(other, str):
                return False
        matched = token.uid.lower() == other.lower()
        return matched if op == '=' else not matched
    logger.warning("authz.acl: unsupported evaluator %r (fails closed)",
                   kind[:64])
    return False


def evaluate_authz_acl(expression, token, orig_ext=None):
    """Evaluate a profile ``authz.acl`` like Dogtag 11.9 ``AAclAuthz``.

    Supported evaluators: ``group``, ``user`` (``anybody``/``everybody``)
    and ``user_origreq`` (renewals: a key of the original request such as
    ``auth_token.uid``), operators ``=`` and ``!=``. Terms are joined with
    ``||`` and ``&&`` and folded **left to right** without precedence,
    exactly as ``AAclAuthz.evaluateExpressions`` does, so a profile gets
    the same decision on Dogtag peers and ng servers. Anything else
    (``ipaddress``, unknown evaluators, overlong expressions) fails closed.

    :param token: :class:`AuthToken` of the requester
    :param orig_ext: ExtData of the original request (renewals) or None
    :returns: bool
    """
    if not isinstance(expression, str) or not isinstance(token, AuthToken):
        raise errors.CAValueError("invalid authz.acl evaluation arguments")
    if len(expression) > MAX_ACL_LENGTH:
        return False
    terms = []
    rest = expression
    while rest:
        if len(terms) > 2 * MAX_ACL_TERMS:
            return False
        or_index = rest.find('||')
        and_index = rest.find('&&')
        if or_index == -1 and and_index == -1:
            terms.append(_evaluate_acl_expression(rest.strip(), token,
                                                  orig_ext))
            break
        if and_index == -1 or (or_index != -1 and or_index < and_index):
            index, op = or_index, '||'
        else:
            index, op = and_index, '&&'
        terms.append(_evaluate_acl_expression(rest[:index].strip(), token,
                                              orig_ext))
        terms.append(op)
        rest = rest[index + 2:]
    if not terms:
        return False
    value = terms[0]
    for position in range(1, len(terms) - 1, 2):
        right = terms[position + 1]
        value = (value or right) if terms[position] == '||' \
            else (value and right)
    if len(terms) % 2 == 0:
        # dangling operator (``a ||``): Dogtag evaluates an empty term
        value = False
    return value


def _encode_x509info(assembler, certinfo, algorithm):
    """``req_x509info``: TBS of the template with serial 0 (Dogtag).

    Dogtag stores the template after the profile defaults and before
    ``CAService`` assigns the serial (``GOLD/requests``: serial 0).
    """
    info = certinfo.copy()
    info.serial_number = 1
    tbs = assembler.tbs_der(info, algorithm)
    fields = der.split_sequence(tbs)
    index = 1 if fields[0][:1] == b'\xa0' else 0
    fields[index] = der.encode_integer(0)
    return der.encode_sequence(fields)


def _decode_x509info(data):
    """Template :class:`CertInfo` of a stored ``req_x509info``.

    The key gets the JSS encoding (``algorithms.canonical_key``): a
    request stored pending before ng re-encoded request keys can hold an
    RSA key without NULL parameters, which approval would issue as is.
    """
    fields = der.split_sequence(data)
    index = 1 if fields[0][:1] == b'\xa0' else 0
    algid = fields[index + 1]
    wrapped = der.encode_sequence([data, algid, der.encode_bit_string(b'')])
    info = certinfo_from_certificate(wrapped)
    info.serial_number = None
    if info.public_key_info:
        try:
            info.public_key_info = algorithms.canonical_key(
                info.public_key_info)
        except errors.ASN1Error as e:
            logger.debug("stored template key kept as is: %s", e)
    return info


def _is_ca_template(certinfo):
    """True if the template's BasicConstraints say ``cA=TRUE``."""
    ext = certinfo.get_extension(constants.OID_BASIC_CONSTRAINTS)
    if ext is None:
        return False
    try:
        value = ext.decoded()
    except errors.CAValueError:
        return False
    return bool(value is not None and value.ca)


def _is_encryption_cert(cert):
    """Dogtag ``CertUtils.isEncryptionCert``: keyEncipherment or
    dataEncipherment in KeyUsage."""
    try:
        usage = cert.extensions.get_extension_for_class(
            crypto_x509.KeyUsage).value
    except crypto_x509.ExtensionNotFound:
        return False
    return bool(usage.key_encipherment or usage.data_encipherment)


def _revoked_entry_der(serial, revocation_date, reason, invalidity_date):
    """DER ``RevokedCertificate`` stored as ``CERT_INFO`` (RevokedCertImpl).

    CRLReason is always present (also for 0), InvalidityDate follows when
    set (``GOLD/ldif/o=ipaca.ldif``).
    """
    extensions = [der.encode_sequence([
        der.encode_oid(constants.OID_CRL_REASON),
        der.encode_octet_string(der.encode_enumerated(reason))])]
    if invalidity_date is not None:
        extensions.append(der.encode_sequence([
            der.encode_oid(constants.OID_INVALIDITY_DATE),
            der.encode_octet_string(
                der.encode_generalized_time(invalidity_date))]))
    return der.encode_sequence([
        der.encode_integer(serial), der.encode_time(revocation_date),
        der.encode_sequence(extensions)])


def request_cert_id(record):
    """Serial of the certificate a request refers to, or None.

    ``CertRequestInfoFactory``: completed requests report the issued
    certificate, completed revocations the revoked one.
    """
    if record.request_state != constants.REQUEST_STATE_COMPLETE:
        return None
    try:
        issued = record.ext.get_bytes(KEY_ISSUED_CERT)
        if issued is None and record.request_type == \
                constants.REQUEST_TYPE_REVOCATION:
            old = record.ext.get_list(KEY_OLD_CERTS)
            if old:
                issued = codec.extdata_bytes_decode(old[0])
        if issued is None:
            return None
        return crypto_x509.load_der_x509_certificate(issued).serial_number
    except (errors.CodecError, ValueError) as e:
        logger.warning("request 0x%x: unreadable certificate: %s",
                       record.request_id, e)
        return None


def request_outcome(record):
    """``(operationResult, errorMessage)`` of ``CertRequestInfoFactory``.

    ``error`` only when the ``Result`` key says so (rejected enrollments
    report ``success`` with an ``errorMessage``, ``GOLD/rest/
    certrequests/14``).
    """
    result = record.ext.get(KEY_RESULT)
    outcome = constants.OPERATION_RESULT_SUCCESS
    if result is not None and result.strip() != RESULT_SUCCESS:
        outcome = constants.OPERATION_RESULT_ERROR
    error = record.ext.get(KEY_ERROR)
    return outcome, error if isinstance(error, str) else None


class _Pending:
    """Internal: an enrollment request being processed."""

    __slots__ = ('record', 'ctx', 'definition', 'authority', 'mode',
                 'token', 'issuer_token', 'flags', 'renewal',
                 'expected_state', 'extra_meta', 'subject')

    def __init__(self, record, ctx, definition, authority, mode, token,
                 issuer_token, flags, renewal=None, expected_state=None,
                 extra_meta=None, subject='anonymous'):
        self.subject = subject
        self.record = record
        self.ctx = ctx
        self.definition = definition
        self.authority = authority
        self.mode = mode
        self.token = token
        self.issuer_token = issuer_token
        self.flags = flags
        self.renewal = renewal
        self.expected_state = expected_state
        self.extra_meta = extra_meta


class CertificateAuthority:
    """Thread-safe CA service.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`
    """

    def __init__(self, runtime):
        self.runtime = runtime
        self._assembler = CertificateAssembler()
        self._tz_lock = threading.Lock()
        self._tz_result = None
        self._tz_time = None

    # -- infrastructure ----------------------------------------------------

    @property
    def _config(self):
        return self.runtime.config

    @property
    def _repos(self):
        return self.runtime.repositories

    @property
    def _clock(self):
        return self.runtime.clock

    def _audit(self, event, subject, outcome, required=False,
               severity=None, **attrs):
        """Write an audit record; *required* events fail closed."""
        try:
            self.runtime.audit.log(event, subject, outcome,
                                   severity=severity, **attrs)
        except errors.CAValueError:
            raise
        except Exception as e:
            logger.error("Unable to write audit event %s: %s", event, e)
            if required:
                raise errors.CAError("Unable to write the audit record")

    def _new_ext(self, request_type, state):
        from ipaserver.ca.storage.requests import ExtData
        ext = ExtData()
        ext.set(KEY_REQUEST_TYPE, request_type)
        ext.set(KEY_REQUEST_STATUS, state)
        ext.set(KEY_REQUEST_VERSION, REQUEST_VERSION)
        ext.set(KEY_DB_STATUS, DB_STATUS_UPDATED)
        ext.set(KEY_SEQ_NUM, '0')
        ext.set(KEY_IS_ENCRYPTION_CERT, 'false')
        return ext

    def _set_state(self, record, state):
        record.request_state = state
        record.ext.set(KEY_REQUEST_STATUS, state)

    # -- R-T1 ----------------------------------------------------------------

    def check_timezone(self, force=False):
        """Time-zone consistency check R-T1 (design 4.4).

        Compares stored ``notBefore`` wall times with the DER validity of
        recent certificate records written by other servers; the result is
        cached for one hour.

        :returns: ``{'ok', 'mode', 'checked', 'offsets', 'warnings',
            'evidence'}`` (offsets in seconds, stored minus expected)
        """
        mode = self._config.general.timezone_check
        if mode == 'off':
            return {'ok': True, 'mode': mode, 'checked': 0, 'offsets': [],
                    'warnings': [], 'evidence': 'disabled'}
        with self._tz_lock:
            if not force and self._tz_result is not None and \
                    time.monotonic() - self._tz_time < TZ_CHECK_INTERVAL:
                return dict(self._tz_result)
        result = self._compute_timezone_check(mode)
        with self._tz_lock:
            self._tz_result = result
            self._tz_time = time.monotonic()
        if not result['ok']:
            logger.error("R-T1: stored Dogtag dates use another time zone "
                         "than %s (offsets %s s)",
                         self._config.general.dogtag_timezone,
                         result['offsets'])
        for warning in result['warnings']:
            logger.warning("R-T1: %s", warning)
        return dict(result)

    def _compute_timezone_check(self, mode):
        general = self._config.general
        own = constants.service_principal_dn(general.host, general.realm,
                                             general.basedn)
        certs = self._repos.certs
        now = self._clock.now()
        samples = certs.sample_stored_dates(
            limit=TZ_EVIDENCE_SIZE, created_after=now - TZ_EVIDENCE_WINDOW,
            exclude_creator=own)
        if not samples:
            samples = certs.sample_stored_dates(limit=TZ_EVIDENCE_SIZE,
                                                exclude_creator=own)
        dogtag = [s for s in samples
                  if s[2] is not None and DN(s[2]) == _PKIDBUSER_DN]
        evidence = dogtag or samples
        source = 'dogtag' if dogtag else ('ng' if samples else 'none')
        tz = self._config.timezone
        diffs = []
        for stored, der_not_before, _creator, _created in evidence:
            text = (stored or '').strip()
            if not _STORED_DATE_RE.match(text):
                continue
            try:
                wall = datetime.datetime.strptime(text[:14],
                                                  '%Y%m%d%H%M%S')
            except ValueError:
                continue
            expected = der_not_before.astimezone(tz).replace(
                tzinfo=None, microsecond=0)
            diffs.append(int((wall - expected).total_seconds()))
        zeros = sum(1 for d in diffs if d == 0)
        ok = not diffs or zeros * 2 > len(diffs)
        offsets = sorted(set(d for d in diffs if d != 0))
        warnings = []
        if ok and offsets:
            warnings = ['%d of %d stored dates differ from the configured '
                        'zone (offsets %s s)' % (len(diffs) - zeros,
                                                 len(diffs), offsets)]
        return {'ok': ok, 'mode': mode, 'checked': len(diffs),
                'offsets': offsets, 'warnings': warnings,
                'evidence': source}

    def _check_writable(self):
        """503 while R-T1 reports a mismatch in ``enforce`` mode."""
        mode = self._config.general.timezone_check
        if mode == 'off':
            return
        result = self.check_timezone()
        if result['ok']:
            return
        if mode == 'enforce':
            raise errors.ServiceUnavailableException(MSG_TIMEZONE)
        logger.warning("R-T1 mismatch ignored (timezone_check = warn)")

    def is_ready(self):
        """True when LDAP, the host CA key and the R-T1 check are fine."""
        try:
            host = self.runtime.authorities.host_authority()
            if not host.ready:
                return False
            if self._config.general.timezone_check == 'enforce' and \
                    not self.check_timezone()['ok']:
                return False
        except Exception as e:
            logger.warning("CA not ready: %s", e)
            return False
        return True

    # -- profiles and authorities ----------------------------------------

    def enrollment_template(self, profile_id):
        """Return the CertEnrollmentRequest template of a profile.

        :raises BadRequestException: unknown or unsupported profile
        """
        try:
            return self.runtime.profiles.enrollment_template(profile_id)
        except errors.PKIException:
            raise
        except errors.ProfileError as e:
            raise errors.BadRequestException(
                'Unable to get enrollment template for %s: %s'
                % (str(profile_id)[:64], e))

    def _load_profile(self, profile_id, check_enabled=True):
        if not isinstance(profile_id, str):
            raise errors.BadRequestException(
                'Bad request data: Profile None Not Found')
        try:
            definition = self.runtime.profiles.load(profile_id)
        except errors.ProfileNotFoundException:
            raise errors.BadRequestException(
                'Bad request data: Profile %s Not Found' % profile_id[:64])
        except errors.ProfileError as e:
            raise errors.PKIException(PREFIX_ENROLL + str(e))
        if check_enabled and not definition.enabled:
            raise errors.BadRequestException(
                'Bad request data: Profile %s not enabled' % profile_id)
        return definition

    def _enroll_authority(self, authority_id):
        """Issuer of an enrollment (``CertRequestServlet.enrollCert``)."""
        manager = self.runtime.authorities
        if authority_id is None:
            return manager.host_authority(), None
        if not isinstance(authority_id, str):
            raise errors.BadRequestException('Invalid authority ID: %r'
                                             % (authority_id,))
        try:
            aid = constants.normalize_authority_id(authority_id)
        except ValueError:
            raise errors.BadRequestException('Invalid authority ID: %s'
                                             % authority_id[:64])
        authority = manager.lookup(aid)
        if authority is None:
            raise errors.ResourceNotFoundException('CA not found: %s'
                                                   % authority_id)
        if not authority.enabled:
            raise errors.ConflictingOperationException('CA not enabled: %s'
                                                       % aid)
        return authority, aid

    @staticmethod
    def _require_ready(authority):
        if not authority.ready:
            raise errors.ServiceUnavailableException(
                'CA %s signing key not available'
                % (authority.authority_id or 'host'))

    # -- authentication and authorization (design 10.3) ---------------------

    def _profile_token(self, definition, auth_token):
        """Return ``(profile token, mode)`` for an enrollment."""
        if auth_token is not None and not isinstance(auth_token, AuthToken):
            raise errors.CAValueError("auth_token must be an AuthToken")
        if auth_token is not None and auth_token.is_system:
            return auth_token, MODE_ISSUE
        authenticator = definition.auth_instance_id
        if authenticator is None:
            if auth_token is not None and \
                    auth_token.is_member(
                        constants.GROUP_CERT_MANAGER_AGENTS):
                return auth_token, MODE_APPROVE
            return None, MODE_PENDING
        if authenticator in (constants.AUTH_RA_CERT,
                             constants.AUTH_AGENT_CERT):
            group = constants.AUTHENTICATOR_GROUPS[authenticator]
            if auth_token is None or auth_token.cert_der is None or \
                    not auth_token.is_member(group):
                self._audit('AUTH', auth_token.uid if auth_token
                            else 'anonymous', 'Failure',
                            AuthMgr=authenticator,
                            Reason='not a member of %s' % group)
                raise errors.UnauthorizedException(MSG_AUTHN_FAILED)
            auth_time = auth_token.auth_time
            if auth_time is None:
                auth_time = self._clock.now_ms()
            token = AuthToken(authenticator, auth_token.uid,
                              user_dn=auth_token.user_dn,
                              groups=auth_token.groups,
                              cert_der=auth_token.cert_der,
                              auth_time=auth_time)
            return token, MODE_ISSUE
        if authenticator == constants.AUTH_SESSION:
            if auth_token is None:
                self._audit('AUTH', 'anonymous', 'Failure',
                            AuthMgr=authenticator, Reason='no session')
                raise errors.UnauthorizedException(MSG_AUTHN_FAILED)
            return auth_token, MODE_ISSUE
        raise errors.BadRequestException(
            'Unsupported authenticator %s in profile %s'
            % (authenticator[:64], definition.profile_id))

    def _authorize(self, definition, token, orig_ext=None):
        """``CAProcessor.authorize``: the profile ``authz.acl``."""
        if token is None or token.is_system or not definition.authz_acl:
            return
        if evaluate_authz_acl(definition.authz_acl, token, orig_ext):
            return
        self._audit('AUTHZ', token.uid, 'Failure', Op='enroll',
                    Info='%s.authz.acl' % definition.profile_id)
        raise errors.UnauthorizedException(
            'Authorization failed: Authorization failed on resource: '
            '%s.authz.acl, operation: enroll' % definition.profile_id)

    def _approval_keys(self, ext, approver):
        """Approver token in both Dogtag spellings (design 8.4)."""
        auth_time = approver.auth_time
        if auth_time is None:
            auth_time = self._clock.now_ms()
        values = {
            'authmanagerid': constants.AUTHMGR_CERT_USERDB,
            'authmgrinstname': constants.AUTHMGR_CERT_USERDB,
            'authtime': str(auth_time),
            'uid': approver.uid,
            'userid': approver.uid,
        }
        if approver.user_dn:
            values['userdn'] = approver.user_dn
            values['user'] = approver.user_dn
        for name, value in values.items():
            ext.set('%s-%s' % (KEY_AUTH_TOKEN, name), value)
        subkeys = dict(values)
        if approver.cert_der is not None:
            # the presented chain, DER SEQUENCE OF Certificate
            # (``GOLD/requests/enrollment-agent-approved-*``)
            subkeys['sslclientcert'] = codec.extdata_bytes_encode(
                der.encode_sequence([approver.cert_der]))
        ext.set(KEY_AUTH_TOKEN, subkeys)
        ext.set(KEY_UPDATED_BY, approver.uid)

    # -- enrollment ---------------------------------------------------------

    @staticmethod
    def _check_inputs(inputs):
        if not isinstance(inputs, dict):
            raise errors.CAValueError("inputs must be a dict")
        if len(inputs) > MAX_INPUTS:
            raise errors.BadRequestException("Too many input values")
        checked = {}
        for name, value in inputs.items():
            if not isinstance(name, str) or not name or \
                    len(name) > MAX_INPUT_NAME:
                raise errors.BadRequestException("Invalid input name")
            if value is None:
                continue
            if not isinstance(value, str):
                raise errors.BadRequestException(
                    "Invalid value for input %s" % name[:64])
            checked[name] = value
        return checked

    @staticmethod
    def _check_flags(flags):
        if flags is None:
            return frozenset()
        if isinstance(flags, str):
            raise errors.CAValueError("flags must be an iterable")
        flags = frozenset(flags)
        unknown = flags - KNOWN_FLAGS
        if unknown:
            raise errors.CAValueError("unknown request flags: %s"
                                      % ', '.join(sorted(unknown)))
        return flags

    def enroll(self, profile_id, inputs, auth_token, authority_id=None,
               renewal=False, serial_number=None, remote_host='',
               remote_addr='', flags=()):
        """Process an enrollment (algorithm of design section 18.1.1).

        :param inputs: ``{input attribute name: value}``
        :param auth_token: :class:`ipaserver.ca.profile.context.AuthToken`
            from the agent authenticator, the ACME service or the install
            path only; never built from request data (design 10.3)
        :param authority_id: issuer UUID (``issuer-id``) or None for the
            host CA
        :param renewal: ``Renewal`` of the request (renewal profiles)
        :param serial_number: certificate to renew (``SerialNumber``)
        :param flags: engine-internal request flags, never from REST
        :returns: list of :class:`EnrollmentResult`
        :raises PKIException: subclasses listed in section 9.3
        """
        inputs = self._check_inputs(inputs)
        flags = self._check_flags(flags)
        if not isinstance(renewal, bool):
            raise errors.CAValueError("renewal must be a bool")
        _check_text(remote_host, 'remote host')
        _check_text(remote_addr, 'remote address')
        self._check_writable()
        if renewal:
            return [self._enroll_renewal(
                profile_id, inputs, auth_token, serial_number, remote_host,
                remote_addr, flags)]
        authority, aid = self._enroll_authority(authority_id)
        definition = self._load_profile(profile_id)
        if definition.renewal:
            raise errors.BadRequestException(
                'Bad request data: Profile %s is a renewal profile'
                % definition.profile_id)
        token, mode = self._profile_token(definition, auth_token)
        if mode == MODE_ISSUE:
            self._authorize(definition, token)
        if mode != MODE_PENDING:
            self._require_ready(authority)
        result = self._submit(definition, authority, aid, inputs, token,
                              mode, flags, remote_host, remote_addr,
                              subject=self._subject(auth_token))
        return [result]

    def issue_direct(self, profile_id, csr, authority_id=None,
                     auth_token=None, flags=()):
        """Issue without the REST layer (install, LWCA, system paths).

        The request is approved at once; *auth_token* (default
        :data:`SYSTEM_AUTH_TOKEN`) is written as the submitting token and
        the profile ``authz.acl`` applies to non-system tokens.

        :param csr: DER bytes, PEM or base64 text of a PKCS#10 request
        :returns: the new :class:`~ipaserver.ca.storage.certs.CertRecord`
        :raises PolicyRejected: when the profile rejects the request (the
            rejected request record is stored)
        """
        flags = self._check_flags(flags)
        if auth_token is None:
            auth_token = SYSTEM_AUTH_TOKEN
        if not isinstance(auth_token, AuthToken):
            raise errors.CAValueError("auth_token must be an AuthToken")
        if isinstance(csr, (bytes, bytearray)):
            data = bytes(csr)
            if data.lstrip().startswith(b'-----'):
                text = data.decode('ascii', 'replace')
            else:
                text = csr_mod.csr_to_pem(data)
        elif isinstance(csr, str):
            text = csr
        else:
            raise errors.CAValueError("csr must be bytes or str")
        self._check_writable()
        if authority_id is None:
            authority, aid = self.runtime.authorities.host_authority(), None
        else:
            authority = self.runtime.authorities.get(authority_id)
            aid = authority.authority_id
            if not authority.enabled:
                raise errors.ConflictingOperationException(
                    'CA not enabled: %s' % aid)
        definition = self._load_profile(profile_id)
        self._authorize(definition, auth_token)
        self._require_ready(authority)
        result = self._submit(
            definition, authority, aid,
            {'cert_request_type': 'pkcs10', 'cert_request': text},
            auth_token, MODE_ISSUE, flags, '', '')
        if result.certificate is None:
            raise errors.PolicyRejected(
                result.request.ext.get(KEY_ERROR) or 'request rejected')
        return result.certificate

    def _make_context(self, definition, authority, ext, token, flags,
                      renewal=None, certinfo=None):
        info = authority.info()
        if certinfo is None:
            certinfo = CertInfo(issuer=info.subject)
        return EnrollmentContext(
            definition, info, ext, certinfo, token, self._config,
            self._clock, repositories=self._repos, renewal=renewal,
            flags=flags)

    def _submit(self, definition, authority, aid, inputs, token, mode,
                flags, remote_host, remote_addr, renewal_info=None,
                request_type=constants.REQUEST_TYPE_ENROLLMENT,
                extra_ext=None, extra_meta=None, subject=None):
        """Create, process and (maybe) issue one request.

        ``CertProcessor.populateRequests`` + ``submitRequests``: the
        request is stored ``begin`` first, so a crash leaves a visible
        incomplete request (pruned later); its final state is written
        after the certificate record exists.
        """
        ext = self._new_ext(request_type, constants.REQUEST_STATE_BEGIN)
        ext.set(KEY_LOCALE, REQUEST_LOCALE)
        if remote_host:
            ext.set(KEY_REMOTE_HOST, remote_host)
        if remote_addr:
            ext.set(KEY_REMOTE_ADDR, remote_addr)
        if aid is not None:
            ext.set(KEY_AUTHORITY_ID, aid)
        for key, value in (extra_ext or {}).items():
            ext.set(key, value)
        if token is not None and not token.is_system:
            ext.set(KEY_UPDATED_BY, token.uid)
        record = self._repos.requests.create(
            request_type, constants.REQUEST_STATE_BEGIN, ext)
        submit_token = token if mode == MODE_ISSUE else None
        ctx = self._make_context(definition, authority, record.ext,
                                 submit_token, flags, renewal=renewal_info)
        if subject is None:
            subject = self._subject(token)
        pending = _Pending(record, ctx, definition, authority, mode, token,
                           token, flags, renewal=renewal_info,
                           expected_state=constants.REQUEST_STATE_BEGIN,
                           extra_meta=extra_meta, subject=subject)
        try:
            self.runtime.profiles.process(ctx, inputs)
        except errors.PolicyRejected as e:
            return self._reject(pending, str(e))
        except errors.UnsupportedProfileClass as e:
            self._fail(pending, str(e))
            raise errors.BadRequestException(str(e))
        except errors.PKIException as e:
            self._fail(pending, e.message)
            raise
        except errors.ProfileError as e:
            self._fail(pending, str(e))
            raise errors.PKIException(PREFIX_ENROLL + str(e))
        except errors.CAValueError as e:
            self._fail(pending, str(e))
            raise errors.BadRequestException(PREFIX_ENROLL + str(e))
        if ctx.request_owner:
            record.owner = ctx.request_owner
        if ctx.realm:
            record.realm = ctx.realm
        if mode == MODE_PENDING:
            return self._defer(pending)
        if mode == MODE_APPROVE:
            record.ext.set(KEY_ERROR_CODE, ERROR_CODE_DEFERRED)
            self._approval_keys(record.ext, token)
            try:
                self.runtime.profiles.apply_approval(ctx)
            except errors.PolicyRejected as e:
                return self._reject(pending, str(e))
            except errors.ProfileError as e:
                self._fail(pending, str(e))
                raise errors.PKIException(PREFIX_ENROLL + str(e))
        return self._issue(pending)

    def _update(self, pending, expected=None):
        record = self._repos.requests.update(
            pending.record, expected_state=expected)
        pending.record = record
        pending.expected_state = record.request_state
        return record

    def _fail(self, pending, message):
        """Best effort: mark a request that failed processing."""
        record = pending.record
        self._set_state(record, constants.REQUEST_STATE_REJECTED)
        record.ext.set(KEY_ERROR_CODE, ERROR_CODE_INTERNAL)
        record.ext.set(KEY_ERROR, message[:1024])
        try:
            self._update(pending, pending.expected_state)
        except errors.CAError as e:
            logger.error("request 0x%x: cannot store the failure: %s",
                         record.request_id, e)

    def _store_x509info(self, pending):
        """``req_x509info``: the template as Dogtag stores it.

        ``EnrollProfile.setDefaultCertInfo`` puts the **host** CA's
        subject into the template; ``CAService`` substitutes the issuing
        authority only when signing (``GOLD/requests/enrollment-sub1-*``).
        """
        info = pending.ctx.certinfo
        if info.not_before is None or info.not_after is None or \
                not info.public_key_info:
            return
        try:
            alg = self._signing_algorithm(pending.authority, info)
            template = info.copy()
            if not pending.authority.is_host:
                template.issuer = self.runtime.authorities \
                    .host_authority().info().subject
            data = _encode_x509info(self._assembler, template, alg)
        except (errors.CAValueError, errors.ASN1Error,
                errors.ProfileError) as e:
            logger.debug("request 0x%x: no x509info: %s",
                         pending.record.request_id, e)
            return
        pending.record.ext.set_bytes(KEY_X509INFO, data)

    def _reject(self, pending, message):
        record = pending.record
        self._set_state(record, constants.REQUEST_STATE_REJECTED)
        record.ext.set(KEY_ERROR_CODE, ERROR_CODE_REJECTED)
        record.ext.set(KEY_ERROR, message)
        self._store_x509info(pending)
        record = self._update(pending, pending.expected_state)
        logger.info("request 0x%x (%s) rejected: %s", record.request_id,
                    pending.definition.profile_id, message)
        self._audit('PROFILE_CERT_REQUEST', pending.subject,
                    'Failure', ReqID='0x%x' % record.request_id,
                    ProfileID=pending.definition.profile_id,
                    AuthorityID=pending.authority.authority_id or '',
                    Status=constants.REQUEST_STATE_REJECTED,
                    Info=message[:256])
        return EnrollmentResult(record)

    def _defer(self, pending):
        record = pending.record
        info = pending.ctx.certinfo
        if info.not_before is None or info.not_after is None:
            self._fail(pending, 'Profile %s does not set a validity period'
                       % pending.definition.profile_id)
            raise errors.BadRequestException(
                'Profile %s does not set a validity period'
                % pending.definition.profile_id)
        self._store_x509info(pending)
        if record.ext.get(KEY_X509INFO) is None:
            self._fail(pending, 'Invalid certificate template')
            raise errors.PKIException(PREFIX_ENROLL +
                                      'Invalid certificate template')
        self._set_state(record, constants.REQUEST_STATE_PENDING)
        record.ext.set(KEY_ERROR_CODE, ERROR_CODE_DEFERRED)
        record = self._update(pending, pending.expected_state)
        logger.info("request 0x%x (%s) pending agent approval",
                    record.request_id, pending.definition.profile_id)
        self._audit('PROFILE_CERT_REQUEST', pending.subject, 'Success',
                    ReqID='0x%x' % record.request_id,
                    ProfileID=pending.definition.profile_id,
                    AuthorityID=pending.authority.authority_id or '',
                    Status=constants.REQUEST_STATE_PENDING)
        return EnrollmentResult(record)

    @staticmethod
    def _subject(token):
        if token is None:
            return 'anonymous'
        return token.uid

    def _signing_algorithm(self, authority, certinfo):
        info = authority.info()
        public_key = x509_verify.load_public_key(info.public_key)
        try:
            return algorithms.select_signing_algorithm(
                public_key, certinfo.signature_algorithm,
                self._config.ca.signing_algorithm)
        except errors.CAValueError as e:
            raise errors.PolicyRejected(str(e))

    def _self_renewal(self, pending):
        """Host-CA self renewal: never clamped (critic P0-3)."""
        authority = pending.authority
        info = pending.ctx.certinfo
        if not authority.is_host or \
                pending.definition.profile_id != constants.PROFILE_CA_CERT:
            return False
        ca = authority.info()
        return info.subject == ca.subject and \
            bytes(info.public_key_info or b'') == ca.public_key

    def _adjust_validity(self, pending):
        """``CAService.issueX509Cert`` validity rules (design 18.1.1)."""
        info = pending.ctx.certinfo
        if info.not_before is None or info.not_after is None:
            raise errors.BadRequestException(
                'Profile %s does not set a validity period'
                % pending.definition.profile_id)
        ca_not_after = pending.authority.info().not_after
        if info.not_before > ca_not_after:
            raise errors.PolicyRejected(MSG_BEGIN_AFTER_CA)
        if info.not_after <= ca_not_after:
            return
        if FLAG_BYPASS_CA_NOTAFTER in pending.flags or \
                self._self_renewal(pending):
            return
        ca_config = self._config.ca
        if _is_ca_template(info):
            allowed = ca_config.enable_past_ca_time_ca_cert
        else:
            allowed = ca_config.enable_past_ca_time
        if not allowed:
            logger.debug("request 0x%x: notAfter clamped to the CA's",
                         pending.record.request_id)
            info.not_after = ca_not_after

    def _issue(self, pending):
        """Steps 7-9 of design 18.1.1."""
        info = pending.ctx.certinfo
        self._store_x509info(pending)
        try:
            self._adjust_validity(pending)
            algorithm = self._signing_algorithm(pending.authority, info)
        except errors.PolicyRejected as e:
            return self._reject(pending, str(e))
        except errors.BadRequestException as e:
            self._fail(pending, e.message)
            raise
        token = pending.issuer_token
        issued_by = constants.SYSTEM_UID if token is None or \
            token.is_system else token.uid
        claimed = pending.expected_state == constants.REQUEST_STATE_APPROVED
        # CAService.issueX509Cert: exact subject encoding of the issuer
        info.issuer = pending.authority.info().subject
        try:
            signer = pending.authority.signer(algorithm)
            cert_record = self._sign_and_store(
                info, signer, issued_by, pending.record.request_id,
                pending.definition.profile_id, pending.extra_meta)
        except errors.CAError as e:
            logger.error("request 0x%x: issuance failed: %s",
                         pending.record.request_id, e)
            if not claimed:
                self._fail(pending, 'Unable to issue the certificate')
            raise
        record = pending.record
        record.ext.set_bytes(KEY_ISSUED_CERT, cert_record.certificate)
        record.ext.set(KEY_IS_ENCRYPTION_CERT,
                       'true' if _is_encryption_cert(cert_record.x509)
                       else 'false')
        self._set_state(record, constants.REQUEST_STATE_COMPLETE)
        try:
            record = self._update(pending, pending.expected_state)
        except errors.CAError as e:
            logger.error("request 0x%x: certificate 0x%x issued but the "
                         "request could not be completed: %s",
                         record.request_id, cert_record.serial, e)
            raise
        if pending.renewal is not None:
            try:
                self._repos.certs.link_renewal(pending.renewal.serial,
                                               cert_record.serial)
            except errors.StorageError as e:
                logger.error("cannot link renewal 0x%x -> 0x%x: %s",
                             pending.renewal.serial, cert_record.serial, e)
        logger.info("request 0x%x (%s): issued 0x%x %s",
                    record.request_id, pending.definition.profile_id,
                    cert_record.serial, cert_record.subject_name)
        self._audit('CERT_REQUEST_PROCESSED', issued_by, 'Success',
                    required=True, ReqID='0x%x' % record.request_id,
                    CertSerialNum='0x%x' % cert_record.serial,
                    ProfileID=pending.definition.profile_id,
                    AuthorityID=pending.authority.authority_id or '',
                    SubjectDN=cert_record.subject_name or '')
        return EnrollmentResult(record, cert_record)

    def _sign_and_store(self, certinfo, signer, issued_by, request_id,
                        profile_id, extra_meta):
        """Sign with a fresh RSNv3 serial; a collision re-signs."""
        retries = self._config.ca.id_collision_retries
        for attempt in range(retries):
            certinfo.serial_number = new_serial_number()
            cert_der = self._assembler.assemble(certinfo, signer)
            try:
                return self._repos.certs.add(cert_der, issued_by,
                                             request_id, profile_id,
                                             extra_meta=extra_meta)
            except errors.EntryExists:
                logger.warning("serial collision 0x%x (attempt %d)",
                               certinfo.serial_number, attempt + 1)
        raise errors.PKIException(PREFIX_ENROLL +
                                  'no free serial number')

    # -- renewal (RenewalProcessor) -------------------------------------

    def _renewal_serial(self, inputs, serial_number):
        if serial_number is None:
            serial_number = inputs.get(KEY_SERIAL_NUM)
        if serial_number is None or serial_number == '':
            raise errors.BadRequestException('Missing serial number')
        return filters.parse_serial(serial_number, 'serial number')

    def _original_inputs(self, definition, orig_ext):
        """``setInputsIntoRequest(origReq, ...)``: stored input values."""
        compiled = self.runtime.profiles.compile(definition)
        values = {}
        for item in compiled.inputs:
            for name in item.value_names():
                value = orig_ext.get(name)
                if isinstance(value, str):
                    values[name] = value
        return values

    def _enroll_renewal(self, profile_id, inputs, auth_token, serial_number,
                        remote_host, remote_addr, flags):
        """``RenewalProcessor.processRenewal``.

        The renewal profile supplies authentication and authorization,
        the original request its profile, inputs (same key) and issuer.
        Like Dogtag, ``caManualRenewal`` (no authenticator) is executed at
        once for an agent allowed to approve requests (the LWCA renewal
        special case of ``RenewalProcessor``).
        """
        renew_definition = self._load_profile(profile_id)
        if not renew_definition.renewal:
            raise errors.BadRequestException(
                'Bad request data: Profile %s is not a renewal profile'
                % renew_definition.profile_id)
        serial = self._renewal_serial(inputs, serial_number)
        try:
            old = self._repos.certs.get(serial)
        except errors.EntryNotFound:
            raise _cert_not_found(serial)
        if old.status in _REVOKED:
            raise errors.BadRequestException(
                'Bad request data: Certificate serial number %d to be '
                'renewed is revoked. Cannot renew a revoked certificate'
                % serial)
        if old.request_id is None:
            raise errors.PKIException(PREFIX_ENROLL +
                                      'original request not found')
        try:
            orig = self._repos.requests.get(old.request_id)
        except errors.EntryNotFound:
            raise errors.PKIException(PREFIX_ENROLL +
                                      'original request not found')
        orig_profile = orig.ext.get(KEY_PROFILE_ID)
        if not isinstance(orig_profile, str):
            raise errors.PKIException(PREFIX_ENROLL +
                                      'original request has no profile')
        definition = self._load_profile(orig_profile)
        aid = orig.ext.get(KEY_AUTHORITY_ID)
        if isinstance(aid, str):
            authority = self.runtime.authorities.get(aid)
            aid = authority.authority_id
            if not authority.enabled:
                raise errors.ConflictingOperationException(
                    'CA not enabled: %s' % aid)
        else:
            authority, aid = self.runtime.authorities.host_authority(), None
        token, mode = self._profile_token(renew_definition, auth_token)
        if mode == MODE_APPROVE and renew_definition.profile_id == \
                constants.PROFILE_MANUAL_RENEWAL:
            mode = MODE_ISSUE
        if mode == MODE_ISSUE:
            self._authorize(renew_definition, token, orig.ext)
            self._require_ready(authority)
        elif mode == MODE_APPROVE:
            self._require_ready(authority)
        _issuer, subject = codec.cert_name_ders(old.certificate)
        renewal = RenewalInfo(serial, old.not_after, subject=subject,
                              request_id=old.request_id)
        extra = {
            KEY_ORIG_NOT_AFTER: str(clock_mod.to_epoch_ms(old.not_after)),
            KEY_AUTHENTICATED_NAME: codec.dn_string(subject),
            KEY_RENEWAL_PROFILE_ID: renew_definition.profile_id,
        }
        return self._submit(
            definition, authority, aid,
            self._original_inputs(definition, orig.ext), token, mode, flags,
            remote_host, remote_addr, renewal_info=renewal,
            request_type=constants.REQUEST_TYPE_RENEWAL, extra_ext=extra,
            extra_meta={constants.META_OLD_CERT_SERIAL: str(serial)},
            subject=self._subject(auth_token))

    # -- agent request operations -----------------------------------------

    def _get_request(self, request_id, raw_id=None):
        _check_serial(request_id, 'request id')
        try:
            return self._repos.requests.get(request_id)
        except errors.EntryNotFound:
            raise _request_not_found(request_id, raw_id)

    def get_request(self, request_id, raw_id=None):
        """Return a request record.

        :param raw_id: the id as received (error attribute)
        :raises RequestNotFoundException:
        """
        return self._get_request(request_id, raw_id)

    def list_requests(self, state=None, request_type=None, start=0,
                      size=None, order=ORDER_SERIAL, max_results=None):
        """List request records: ``(records, total)``.

        State and type are matched like the LDAP filter of Dogtag's
        ``createSearchFilter`` (case-insensitive); a value no request
        carries matches nothing, it is not an error (HTTP 200 without
        entries in both API flavours, oracle). The two flavours page
        differently (oracle):

        * :data:`ORDER_SERVER` (v2, ``AgentCertRequestServlet``
          ``pagedSearch``): directory order, *start* is an offset, *size*
          entries (None: 20, negative: every match), *max_results* is
          ignored; *total* counts every match.
        * :data:`ORDER_SERIAL` (v1, ``CMSRequestDAO.listCMSRequests``)
          with a filter of ``vlvFilters`` (:func:`v1_paged_filter`):
          ascending request id from the first id >= *start* (past the
          end: the highest id only), *size* entries (None: 20, 0 or
          less: none), *max_results* is ignored; *total* counts every
          match.
        * :data:`ORDER_SERIAL` with any other filter
          (``listRequestsByFilter``): every match in directory order up
          to *max_results* (None: 100, 0 or less: no limit); *start* and
          *size* are ignored and *total* is the number returned. Dogtag
          fails with HTTP 500 when more than *max_results* match, ng
          returns the first *max_results*.

        Every page is capped at ``[ca] search_size_limit``.

        :returns: ``(list of RequestRecord, int)``
        """
        if order not in (ORDER_SERIAL, ORDER_SERVER):
            raise errors.CAValueError("unknown result order %r" % (order,))
        if state is not None:
            state = _request_state(state)
            if state is None:
                return [], 0
        if request_type is not None:
            request_type = _request_type(request_type)
            if request_type is None:
                return [], 0
        repo = self._repos.requests
        cap = self._config.ca.search_size_limit
        start = _int_or(start, 0)
        if order == ORDER_SERVER:
            size = _int_or(size, constants.DEFAULT_PAGE_SIZE)
            if size < 0:
                size = cap
            records = repo.find(state=state, request_type=request_type,
                                start=max(start, 0), size=min(size, cap),
                                order=storage_requests.ORDER_SERVER)
            return records, repo.count(state=state,
                                       request_type=request_type)
        if v1_paged_filter(state, request_type):
            size = _int_or(size, constants.DEFAULT_PAGE_SIZE)
            records = repo.find(state=state, request_type=request_type,
                                size=min(max(size, 0), cap),
                                order=storage_requests.ORDER_ID,
                                min_id=start)
            return records, repo.count(state=state,
                                       request_type=request_type)
        limit = _int_or(max_results, V1_DEFAULT_MAX_RESULTS)
        if limit <= 0:
            limit = cap
        records = repo.find(state=state, request_type=request_type,
                            size=min(limit, cap),
                            order=storage_requests.ORDER_SERVER)
        return records, len(records)

    def _paging(self, start, size):
        if isinstance(start, bool) or not isinstance(start, int) or \
                start < 0:
            start = 0
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            size = constants.DEFAULT_PAGE_SIZE
        return start, min(size, self._config.ca.search_size_limit)

    def _request_context(self, record):
        """Rebuild the enrollment context of a stored request."""
        profile_id = record.ext.get(KEY_PROFILE_ID)
        data = record.ext.get_bytes(KEY_X509INFO)
        if not isinstance(profile_id, str) or data is None:
            raise errors.PKIException(MSG_REVIEW_FAILED)
        definition = self._load_profile(profile_id, check_enabled=False)
        aid = record.ext.get(KEY_AUTHORITY_ID)
        if isinstance(aid, str):
            authority = self.runtime.authorities.get(aid)
        else:
            authority = self.runtime.authorities.host_authority()
        certinfo = _decode_x509info(data)
        ctx = self._make_context(definition, authority, record.ext, None,
                                 frozenset(), certinfo=certinfo)
        ctx.policy_set = definition.policy_sets.get(
            record.ext.get(KEY_PROFILE_SET_ID))
        return ctx, definition, authority

    def review_request(self, request_id):
        """Return CertReviewResponse data of a request (design 9.4.5).

        Times are aware datetimes (the serializer formats them); the
        structures ``Input`` and ``ProfilePolicySet`` come from the
        profile engine.

        :raises PKIException: ``Unable to review cert request: error
            retrieving the request`` (Dogtag answers 500)
        """
        try:
            record = self._get_request(request_id)
            ctx, definition, _authority = self._request_context(record)
            inputs = self.runtime.profiles.review_inputs(ctx)
            policy_sets = self.runtime.profiles.review_policy_sets(ctx)
        except (errors.CAError, ValueError) as e:
            if isinstance(e, errors.StorageUnavailable):
                raise
            logger.info("review of request %r failed: %s", request_id, e)
            raise errors.PKIException(MSG_REVIEW_FAILED)
        # CertReviewResponseFactory.create: owner and notes default to
        # "", the other request values are getExtDataInString() and
        # omitted (Jackson NON_NULL) when the request has none (oracle:
        # requests issued without a remote host)
        ext = record.ext
        review = {
            'requestId': record.request_id,
            'requestType': record.request_type,
            'requestStatus': record.request_state,
            'requestOwner': record.owner or '',
            'requestCreationTime': record.created,
            'requestModificationTime': record.modified,
            'requestNotes': _ext_string(ext, KEY_REQUEST_NOTES) or '',
        }
        optional = (
            ('profileApprovedBy', _ext_string(ext, KEY_PROFILE_APPROVED_BY)),
            ('profileSetId', _ext_string(ext, KEY_PROFILE_SET_ID)),
            ('profileIsVisible', 'true' if definition.visible else 'false'),
            ('profileName', definition.name),
            ('profileDescription', definition.description),
            ('profileRemoteHost', _ext_string(ext, KEY_REMOTE_HOST)),
            ('profileRemoteAddr', _ext_string(ext, KEY_REMOTE_ADDR)),
        )
        review.update((k, v) for k, v in optional if v is not None)
        review.update({
            'ProfileID': definition.profile_id,
            'Renewal': record.request_type ==
            constants.REQUEST_TYPE_RENEWAL,
            'Input': inputs,
            'Output': [],
            'ProfilePolicySet': policy_sets,
            'Attributes': {'Attribute': []},
        })
        return review

    def _pending_request(self, request_id):
        record = self._get_request(request_id)
        if record.request_state != constants.REQUEST_STATE_PENDING:
            raise errors.BadRequestException(MSG_NOT_PENDING)
        return record

    @staticmethod
    def _approver(agent):
        if not isinstance(agent, AuthToken):
            raise errors.CAValueError("agent must be an AuthToken")
        if not agent.is_system and \
                not agent.is_member(constants.GROUP_CERT_MANAGER_AGENTS):
            raise errors.ForbiddenException('Authorization Error')
        return agent

    def approve_request(self, request_id, agent):
        """Approve and issue a pending request.

        The request is claimed with a compare-and-swap ``pending ->
        approved`` before anything is signed, so two concurrent approvals
        cannot both issue.

        :param agent: :class:`AuthToken` of a Certificate Manager Agent
        :raises BadRequestException: request not pending
        """
        agent = self._approver(agent)
        self._check_writable()
        record = self._pending_request(request_id)
        ctx, definition, authority = self._request_context(record)
        if not authority.enabled:
            raise errors.ConflictingOperationException(
                'CA not enabled: %s' % authority.authority_id)
        self._require_ready(authority)
        self._set_state(record, constants.REQUEST_STATE_APPROVED)
        try:
            record = self._repos.requests.update(
                record, expected_state=constants.REQUEST_STATE_PENDING)
        except errors.ConcurrentModification:
            raise errors.BadRequestException(MSG_NOT_PENDING)
        ctx.request_ext = record.ext
        pending = _Pending(record, ctx, definition, authority,
                           MODE_APPROVE, agent, agent, frozenset(),
                           expected_state=constants.REQUEST_STATE_APPROVED,
                           subject=agent.uid)
        if not agent.is_system:
            self._approval_keys(record.ext, agent)
        try:
            self.runtime.profiles.apply_approval(ctx)
        except errors.PolicyRejected as e:
            self._release(pending)
            raise errors.BadRequestException('Bad request data: %s' % e)
        except errors.ProfileError as e:
            self._release(pending)
            raise errors.PKIException('Unable to approve request: %s' % e)
        try:
            return self._issue(pending)
        except errors.CAError:
            if pending.record.request_state == \
                    constants.REQUEST_STATE_APPROVED:
                self._release(pending)
            raise

    def _release(self, pending):
        """Return a claimed request to ``pending`` (best effort).

        The stored record is re-read so that nothing of the failed
        approval (approver keys) is written.
        """
        request_id = pending.record.request_id
        try:
            record = self._repos.requests.get(request_id)
            self._set_state(record, constants.REQUEST_STATE_PENDING)
            self._repos.requests.update(
                record, expected_state=constants.REQUEST_STATE_APPROVED)
        except errors.CAError as e:
            logger.error("request 0x%x: cannot return it to pending: %s",
                         request_id, e)

    def _finish_pending(self, request_id, agent, state):
        agent = self._approver(agent)
        self._check_writable()
        record = self._pending_request(request_id)
        self._set_state(record, state)
        if not agent.is_system:
            record.ext.set(KEY_UPDATED_BY, agent.uid)
        try:
            record = self._repos.requests.update(
                record, expected_state=constants.REQUEST_STATE_PENDING)
        except errors.ConcurrentModification:
            raise errors.BadRequestException(MSG_NOT_PENDING)
        self._audit('PROFILE_CERT_REQUEST', agent.uid, 'Success',
                    ReqID='0x%x' % record.request_id,
                    ProfileID=record.ext.get(KEY_PROFILE_ID) or '',
                    Status=state)
        return record

    def reject_request(self, request_id, agent):
        """Reject a pending request."""
        return self._finish_pending(request_id, agent,
                                    constants.REQUEST_STATE_REJECTED)

    def cancel_request(self, request_id, agent):
        """Cancel a pending request."""
        return self._finish_pending(request_id, agent,
                                    constants.REQUEST_STATE_CANCELED)

    # -- certificates ---------------------------------------------------

    def get_certificate(self, serial, raw_id=None):
        """Return a certificate record.

        :param raw_id: the id as received (error attribute ``certId``)
        :raises CertNotFoundException:
        """
        _check_serial(serial)
        try:
            return self._repos.certs.get(serial)
        except errors.EntryNotFound:
            raise _cert_not_found(serial, raw_id)

    def search_certificates(self, criteria, start=0, size=20,
                            max_time=None, order=ORDER_SERIAL):
        """Run a certificate search (size capped by configuration).

        :param criteria: :class:`~ipaserver.ca.storage.filters.
            CertSearchCriteria` or the JSON dict of ``POST /certs/search``
        :param max_time: seconds, capped at ``[ca] search_time_limit``
        :param order: :data:`ORDER_SERIAL` (v1) or :data:`ORDER_SERVER`
            (v2 directory order, design 9.4.4)
        :raises BadRequestException: invalid criteria
        """
        if not isinstance(criteria, filters.CertSearchCriteria):
            criteria = filters.CertSearchCriteria.from_json(criteria)
        if order not in (ORDER_SERIAL, ORDER_SERVER):
            raise errors.CAValueError("unknown result order %r" % (order,))
        start, size = self._paging(start, size)
        limit = self._config.ca.search_time_limit
        if isinstance(max_time, int) and not isinstance(max_time, bool) \
                and max_time > 0:
            limit = min(limit, max_time)
        known = []
        try:
            known = [a.dn for a in self.runtime.authorities.list()]
        except errors.CAError as e:
            logger.warning("search: authorities unavailable: %s", e)
        return self._repos.certs.search(criteria, start=start, size=size,
                                        time_limit=limit,
                                        known_issuer_dns=known, order=order)

    def certificate_chain(self, record):
        """Return ``[cert DER] + issuer chain`` for CertData (D-CA-24).

        The real issuer chain is returned, also for LWCA-issued
        certificates (Dogtag 11.9 appends the host CA chain).
        """
        cert_der = record.certificate if hasattr(record, 'certificate') \
            else record
        if not isinstance(cert_der, (bytes, bytearray)):
            raise errors.CAValueError("record must carry a certificate")
        cert_der = bytes(cert_der)
        if x509_verify.is_self_signed(cert_der):
            return [cert_der]
        issuer, _subject = codec.cert_name_ders(cert_der)
        authority = self.runtime.authorities.find_by_subject(issuer)
        if authority is None or not authority.chain:
            return [cert_der]
        if authority.certificate == cert_der:
            return list(authority.chain)
        return [cert_der] + list(authority.chain)

    # -- revocation (design 18.1.2) ---------------------------------------

    def _host_signing_serial(self):
        """Serial of the self-signed host CA certificate or None."""
        try:
            host = self.runtime.authorities.host_authority()
        except errors.CAError as e:
            logger.warning("host CA unavailable: %s", e)
            return None
        cert = host.certificate
        if cert is None or not x509_verify.is_self_signed(cert):
            return None
        return crypto_x509.load_der_x509_certificate(cert).serial_number

    @staticmethod
    def _invalidity_date(value):
        if value is None:
            return None
        if isinstance(value, datetime.datetime):
            return clock_mod.ensure_aware_utc(value).replace(microsecond=0)
        if isinstance(value, int) and not isinstance(value, bool):
            try:
                return clock_mod.from_epoch_ms(value).replace(microsecond=0)
            except (OverflowError, ValueError):
                pass
        raise errors.BadRequestException('Invalid invalidity date')

    def _revocation_ext(self, request_type, cert_der, uid):
        ext = self._new_ext(request_type, constants.REQUEST_STATE_BEGIN)
        ext.set(KEY_PROFILE, 'true')
        ext.set(KEY_PROFILE_APPROVED_BY, constants.SYSTEM_UID)
        ext.set(KEY_REQUESTOR_TYPE, REQUESTOR_AGENT)
        ext.set(KEY_UPDATED_BY, uid)
        ext.set(KEY_OLD_CERTS, {'0': codec.extdata_bytes_encode(cert_der)})
        return ext

    def revoke_certificate(self, serial, reason, agent,
                           invalidity_date=None, comments=None,
                           allow_ca=False, require_ca=False, raw_id=None):
        """Revoke a certificate; returns the revocation request record.

        :param reason: RFC 5280 code or Dogtag label; unknown labels and 7
            count as ``Unspecified`` (JSS ``RevocationReason.valueOf``),
            8 (``Remove_from_CRL``) is executed as unrevoke
        :param agent: :class:`AuthToken` or uid of the revoking agent
        :param invalidity_date: aware datetime or epoch ms
        :param allow_ca: ``/revoke-ca`` (the host CA certificate)
        :param require_ca: refuse anything but the host CA certificate
        :raises CertNotFoundException, BadRequestException,
            UnauthorizedException:
        :raises PKIException: the certificate is ``REVOKED_EXPIRED``
            (Dogtag stores the refused request and answers HTTP 500; the
            certificate record is not changed)
        """
        _check_serial(serial)
        uid = _agent_uid(agent)
        try:
            code = constants.revocation_reason_code(reason)
        except ValueError:
            logger.warning("unknown revocation reason %r treated as "
                           "Unspecified", str(reason)[:32])
            code = constants.REASON_UNSPECIFIED
        if code == constants.REASON_REMOVE_FROM_CRL:
            return self.unrevoke_certificate(serial, agent, raw_id=raw_id)
        invalidity = self._invalidity_date(invalidity_date)
        if comments is not None:
            _check_text(comments, 'comments', limit=MAX_COMMENTS)
        self._check_writable()
        record = self.get_certificate(serial, raw_id)
        is_ca = self._host_signing_serial() == serial
        if not allow_ca and is_ca:
            raise errors.UnauthorizedException(MSG_CA_SIGNING_CERT % serial)
        if require_ca and not is_ca:
            raise errors.UnauthorizedException(MSG_NOT_CA_SIGNING_CERT
                                               % serial)
        if record.status == constants.CERT_STATUS_REVOKED:
            raise errors.BadRequestException(MSG_ALREADY_REVOKED % serial)
        now = self._clock.now().replace(microsecond=0)
        ext = self._revocation_ext(constants.REQUEST_TYPE_REVOCATION,
                                   record.certificate, uid)
        ext.set(KEY_REVOCATION_REASON, str(code))
        ext.set(KEY_CERT_INFO, {'0': codec.extdata_bytes_encode(
            _revoked_entry_der(serial, now, code, invalidity))})
        if comments:
            ext.set(KEY_COMMENTS, comments)
        request = self._repos.requests.create(
            constants.REQUEST_TYPE_REVOCATION,
            constants.REQUEST_STATE_BEGIN, ext)
        audit = dict(ReqID='0x%x' % request.request_id,
                     CertSerialNum='0x%x' % serial,
                     RequestType='on-hold' if code ==
                     constants.REASON_CERTIFICATE_HOLD else 'revoke',
                     RevokeReasonNum=code,
                     Endpoint='revoke-ca' if allow_ca else 'revoke')
        if record.status == constants.CERT_STATUS_REVOKED_EXPIRED:
            # validateCertificateToRevoke lets it through, the service
            # (CAService.revokeCert) refuses it: the revocation history
            # of the record stays as it is
            raise self._revocation_refused(request, serial, uid, audit)
        info = codec.RevocationInfo(now, code, invalidity)
        try:
            self._repos.certs.mark_revoked(serial, info, uid, now)
        except errors.ConcurrentModification:
            self._finish_service(request, RESULT_ERROR, [
                'Certificate %d is already revoked' % serial])
            raise errors.BadRequestException(MSG_ALREADY_REVOKED % serial)
        request = self._finish_service(request, RESULT_SUCCESS)
        severity = 'high' if is_ca else None
        if is_ca:
            logger.warning("host CA signing certificate 0x%x revoked by %s",
                           serial, uid)
        logger.info("certificate 0x%x revoked by %s (reason %d)", serial,
                    uid, code)
        self._audit('CERT_STATUS_CHANGE_REQUEST_PROCESSED', uid, 'Success',
                    required=True, severity=severity, **audit)
        return request

    def _revocation_refused(self, request, serial, uid, audit):
        """``ServiceRevoke`` error path.

        The request is completed with ``result: 2`` and the service
        error; ``RevocationProcessor.processRevocationRequest`` then
        fails the call (HTTP 500 in both API flavours).

        :returns: the :class:`PKIException` to raise
        """
        self._finish_service(
            request, RESULT_ERROR,
            [MSG_SERVICE_ALREADY_REVOKED % (serial & JAVA_LONG_MASK)],
            error=MSG_REVOKE_FAILED)
        logger.info("certificate 0x%x: revocation refused, the "
                    "certificate is already revoked", serial)
        self._audit('CERT_STATUS_CHANGE_REQUEST_PROCESSED', uid, 'Failure',
                    required=True, **audit)
        return errors.PKIException(MSG_REVOCATION_FAILED)

    def _finish_service(self, record, result, service_errors=(),
                        error=None):
        """Complete a revocation/unrevocation request with *result*."""
        self._set_state(record, constants.REQUEST_STATE_COMPLETE)
        record.ext.set(KEY_RESULT, result)
        if service_errors:
            record.ext.set_list(KEY_SERVICE_ERRORS, list(service_errors))
        if error:
            record.ext.set(KEY_ERROR, error)
        try:
            return self._repos.requests.update(
                record, expected_state=constants.REQUEST_STATE_BEGIN)
        except errors.StorageError as e:
            logger.error("request 0x%x: cannot store the result: %s",
                         record.request_id, e)
            raise

    def unrevoke_certificate(self, serial, agent, raw_id=None):
        """Take a certificate off hold; returns the request record.

        Only a certificate revoked with reason 6 (on hold) is released.
        Anything else completes the request with ``Result: 2`` and the
        Dogtag error texts (HTTP 200, ``GOLD/requests/unrevocation-*``).
        """
        _check_serial(serial)
        uid = _agent_uid(agent)
        self._check_writable()
        record = self.get_certificate(serial, raw_id)
        ext = self._revocation_ext(constants.REQUEST_TYPE_UNREVOCATION,
                                   record.certificate, uid)
        ext.set(KEY_OLD_SERIALS, {'0': str(serial)})
        request = self._repos.requests.create(
            constants.REQUEST_TYPE_UNREVOCATION,
            constants.REQUEST_STATE_BEGIN, ext)
        on_hold = record.status in _REVOKED and \
            record.revocation_reason == constants.REASON_CERTIFICATE_HOLD
        released = False
        if on_hold:
            try:
                self._repos.certs.mark_unrevoked(serial)
                released = True
            except errors.ConcurrentModification:
                released = False
        if not released:
            request = self._finish_service(
                request, RESULT_ERROR, [MSG_NOT_ON_HOLD % serial],
                error=MSG_UNREVOKE_FAILED)
            logger.info("certificate 0x%x is not on hold", serial)
            self._audit('CERT_STATUS_CHANGE_REQUEST_PROCESSED', uid,
                        'Failure', required=True,
                        ReqID='0x%x' % request.request_id,
                        CertSerialNum='0x%x' % serial,
                        RequestType='off-hold', Endpoint='unrevoke')
            return request
        request = self._finish_service(request, RESULT_SUCCESS)
        logger.info("certificate 0x%x taken off hold by %s", serial, uid)
        self._audit('CERT_STATUS_CHANGE_REQUEST_PROCESSED', uid, 'Success',
                    required=True, ReqID='0x%x' % request.request_id,
                    CertSerialNum='0x%x' % serial, RequestType='off-hold',
                    Endpoint='unrevoke')
        return request

    # -- maintenance (design 18.1.3) ---------------------------------------

    def update_status(self, now=None):
        """Run the certificate status transitions; returns counters.

        ``CertStatusUpdateTask``; every change is a compare-and-swap on the
        status read, so a concurrent revocation wins.
        """
        if now is None:
            now = self._clock.now()
        now = clock_mod.ensure_aware_utc(now)
        ca_config = self._config.ca
        counters = {constants.CERT_STATUS_VALID: 0,
                    constants.CERT_STATUS_EXPIRED: 0,
                    constants.CERT_STATUS_REVOKED_EXPIRED: 0,
                    'skipped': 0}
        certs = self._repos.certs
        for record, new in certs.iter_status_transitions(
                now, ca_config.transit_max_records,
                ca_config.transit_page_size):
            try:
                certs.set_status(record.serial, new, expected=record.status)
            except (errors.ConcurrentModification, errors.EntryNotFound) \
                    as e:
                logger.info("status of 0x%x changed concurrently: %s",
                            record.serial, e)
                counters['skipped'] += 1
                continue
            counters[new] += 1
        return counters

    def _pruning_blocked(self):
        pruning = self._config.pruning
        if not pruning.enabled:
            return 'pruning is disabled'
        try:
            rsn = self._repos.mirror.ipa_ca().get('rsn_version')
        except errors.EntryNotFound:
            rsn = None
        if rsn != 3:
            return 'pruning requires random serial numbers (RSNv3)'
        dogtag = self._repos.roles.dogtag_ca_servers()
        if dogtag:
            return 'Dogtag CA servers exist: %s' % ', '.join(dogtag)
        return None

    def prune(self, now=None):
        """Delete expired certificates and stale requests; returns counters.

        ``PruningJob``: only with ``[pruning] enabled``, RSNv3 and no
        Dogtag CA server left (design 19.2).
        """
        if now is None:
            now = self._clock.now()
        now = clock_mod.ensure_aware_utc(now)
        blocked = self._pruning_blocked()
        if blocked:
            logger.info("pruning skipped: %s", blocked)
            return {'certificates': 0, 'requests': 0, 'skipped': blocked}
        pruning = self._config.pruning
        certs = self._repos.certs
        requests = self._repos.requests
        cert_cutoff = now - datetime.timedelta(
            seconds=pruning.cert_retention)
        removed_certs = 0
        removed_requests = 0
        for record in certs.iter_expired_before(
                cert_cutoff, pruning.cert_search_size_limit,
                pruning.cert_search_time_limit):
            try:
                certs.delete(record.serial)
                removed_certs += 1
            except errors.EntryNotFound:
                continue
            if record.request_id is not None:
                try:
                    requests.delete(record.request_id)
                    removed_requests += 1
                except (errors.EntryNotFound, errors.CAValueError):
                    pass
        request_cutoff = now - datetime.timedelta(
            seconds=pruning.request_retention)
        for record in requests.iter_stale(
                request_cutoff, pruning.request_search_size_limit,
                pruning.request_search_time_limit):
            try:
                requests.delete(record.request_id)
                removed_requests += 1
            except errors.EntryNotFound:
                continue
        self._audit('PRUNING', pruning.owner, 'Success',
                    Certificates=removed_certs, Requests=removed_requests,
                    Cutoff=cert_cutoff.isoformat())
        return {'certificates': removed_certs, 'requests': removed_requests,
                'skipped': None}

