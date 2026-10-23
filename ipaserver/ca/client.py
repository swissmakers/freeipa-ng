#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Dogtag REST v2/v1 client for the IPA framework (no ``pki`` import).

Speaks the subset of the Dogtag 11.9 REST API and legacy servlets that the
framework uses (``AN/dogtag-api-contract.md`` sections 3-6) against both
Dogtag peers and ng CAs, authenticating with the RA agent certificate.

Wire behaviour follows the ``python3-idm-pki`` 11.9 client that 4.13.4
servers use (``pki/client.py``, ``cert.py``, ``profile.py``,
``authority.py``, ``key.py``, ``system.py``): the same paths, headers, JSON
bodies (``sort_keys=True``) and API detection (``support_v2``).

Errors from the server are parsed into :mod:`ipaserver.ca.errors`
exceptions (never ``None``):

* an HTTP error with a Dogtag JSON body becomes the
  :class:`~ipaserver.ca.errors.PKIException` subclass registered for its
  ``ClassName`` (``errors.pki_exception_from_body``);
* an HTTP error without such a body becomes :class:`HTTPStatusError` (the
  4.13.4 client raised ``requests.HTTPError`` there), with the same message
  text ``requests`` produces;
* transport failures become :class:`~ipaserver.ca.errors.CAConnectionError`;
* unparsable success responses become :class:`ResponseError`.

Every HTTP derived exception carries ``status``, ``url``, ``http_message``
(the ``requests.HTTPError`` text) and ``json_error``. :func:`ipa_error` maps
them to the ``ipalib.errors`` 4.13.4 raises (``doc/ng/ca-design.md`` 17.1).

Only L0 modules of ``ipaserver.ca`` are imported here (design section 4.2).
A client object is not thread safe; create one per call or per thread.
"""

import base64
import copy
import json
import logging
import os
import re
import ssl
import urllib.parse
from xml.etree import ElementTree

import requests
import requests.adapters
import requests.exceptions

from cryptography.exceptions import InternalError as CryptographyInternalError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:  # cryptography < 43
    from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES

from ipalib import errors as ipa_errors
from ipalib import x509
from ipalib.text import _
from ipaplatform.paths import paths
from ipapython.ipautil import format_netloc

from ipaserver.ca import constants
from ipaserver.ca import errors

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Limits and constants
# ---------------------------------------------------------------------------

#: largest response body accepted (a certificate search over a big
#: repository is the largest legitimate answer)
MAX_RESPONSE_SIZE = 64 * 1024 * 1024
#: largest legacy XML answer (updateCRL, getStatus, getCertChain)
MAX_XML_SIZE = 1024 * 1024
#: largest KRA payload accepted for archival (IPA limits vault data to
#: 1 MiB before JSON/Fernet/base64 framing)
MAX_KRA_PAYLOAD = 4 * 1024 * 1024
#: largest raw profile accepted for upload
MAX_PROFILE_SIZE = 1024 * 1024
MAX_TIMEOUT = 3600
#: page size used when :meth:`DogtagClient.list_profiles` pages through
#: every profile, and the maximum number of pages (bounded loop)
PROFILE_PAGE_SIZE = 100
MAX_PROFILE_PAGES = 1000
_MAX_SEGMENT = 1024
_MAX_COMMENT = 1024

CONTENT_JSON = constants.CONTENT_TYPE_JSON
CONTENT_PEM = constants.CONTENT_TYPE_PEM
CONTENT_FORM = constants.CONTENT_TYPE_FORM

#: KRA key wrap parameter sets (pki ``KeyClient.set_crypto_algorithms``)
KEYSET_DES3 = 0
KEYSET_AES = 1
DES_EDE3_CBC_OID = constants.oid_to_brace(constants.OID_DES_EDE3_CBC)
AES_128_CBC_OID = constants.oid_to_brace(constants.OID_AES128_CBC)
WRAP_AES_CBC_PAD = constants.KRA_WRAP_AES_CBC_PAD
WRAP_DES3_CBC_PAD = 'DES3/CBC/Pad'
KEYSET_PARAMETERS = {
    KEYSET_DES3: (DES_EDE3_CBC_OID, WRAP_DES3_CBC_PAD),
    KEYSET_AES: (AES_128_CBC_OID, WRAP_AES_CBC_PAD),
}
#: client keyset when neither the environment nor a pki.conf sets it (the
#: value /usr/share/pki/etc/pki.conf ships on every 4.13.4 server)
DEFAULT_CLIENT_KEYSET = KEYSET_AES
KEY_WRAP_PARAMETER_SET = 'KEY_WRAP_PARAMETER_SET'
#: sourced in this order by pki.util.read_environment_files
PKI_ENV_FILES = ('/usr/share/pki/etc/pki.conf', '/etc/pki/pki.conf')
#: Dogtag 10.4 introduced AES key wrapping (pki KeyClient.get_server_keyset)
AES_MIN_SERVER_VERSION = (10, 4)

SESSION_KEY_PKCS1 = 'pkcs1'
SESSION_KEY_OAEP = 'oaep'

#: CMS ``requestStatus`` values of the legacy servlets
CMS_STATUS_UNAUTHORIZED = 1
CMS_STATUS_SUCCESS = 2
CMS_STATUS_PENDING = 3
CMS_STATUS_SVC_PENDING = 4
CMS_STATUS_REJECTED = 5
CMS_STATUS_ERROR = 6
CMS_STATUS_EXCEPTION = 7
_CMS_STATUS_NAMES = {
    CMS_STATUS_UNAUTHORIZED: 'UNAUTHORIZED',
    CMS_STATUS_SUCCESS: 'SUCCESS',
    CMS_STATUS_PENDING: 'PENDING',
    CMS_STATUS_SVC_PENDING: 'SVC_PENDING',
    CMS_STATUS_REJECTED: 'REJECTED',
    CMS_STATUS_ERROR: 'ERROR',
    CMS_STATUS_EXCEPTION: 'EXCEPTION',
}

_HOST_RE = re.compile(r'^[A-Za-z0-9._:-]+$')
_DECIMAL_RE = re.compile(r'^[0-9]+$')
_HEX_RE = re.compile(r'^0[xX][0-9a-fA-F]+$')
_CONTROL_RE = re.compile(r'[\x00-\x1f\x7f]')
_B64_STRIP_RE = re.compile(r'\s+')
_XML_FORBIDDEN_RE = re.compile(rb'<!(DOCTYPE|ENTITY)', re.IGNORECASE)

#: CertSearchRequest JSON members (pki ``CertSearchRequest``, server
#: ``CertSearchRequest.java``); anything else is a caller error
CERT_SEARCH_KEYS = frozenset((
    'serialFrom', 'serialTo', 'serialNumberRangeInUse', 'eMail',
    'commonName', 'userID', 'orgUnit', 'org', 'locality', 'state',
    'country', 'matchExactly', 'subjectInUse', 'status', 'issuerDN',
    'revokedBy', 'revokedByInUse', 'revokedOnFrom', 'revokedOnTo',
    'revokedOnInUse', 'revocationReason', 'revocationReasonInUse',
    'issuedBy', 'issuedByInUse', 'issuedOnFrom', 'issuedOnTo',
    'issuedOnInUse', 'validNotBeforeFrom', 'validNotBeforeTo',
    'validNotBeforeInUse', 'validNotAfterFrom', 'validNotAfterTo',
    'validNotAfterInUse', 'validityOperation', 'validityCount',
    'validityUnit', 'validityLengthInUse', 'certTypeSubEmailCA',
    'certTypeSubSSLCA', 'certTypeSecureEmail', 'certTypeSSLClient',
    'certTypeSSLServer', 'certTypeInUse',
))

#: pki CertSearchRequest keyword -> (JSON member, flag set with it)
_SEARCH_PARAMS = {
    'serial_to': ('serialTo', 'serialNumberRangeInUse'),
    'serial_from': ('serialFrom', 'serialNumberRangeInUse'),
    'email': ('eMail', 'subjectInUse'),
    'common_name': ('commonName', 'subjectInUse'),
    'user_id': ('userID', 'subjectInUse'),
    'org_unit': ('orgUnit', 'subjectInUse'),
    'org': ('org', 'subjectInUse'),
    'locality': ('locality', 'subjectInUse'),
    'state': ('state', 'subjectInUse'),
    'country': ('country', 'subjectInUse'),
    'match_exactly': ('matchExactly', 'subjectInUse'),
    'status': ('status', None),
    'issuer_dn': ('issuerDN', None),
    'revoked_by': ('revokedBy', 'revokedByInUse'),
    'revoked_on_from': ('revokedOnFrom', 'revokedOnInUse'),
    'revoked_on_to': ('revokedOnTo', 'revokedOnInUse'),
    'revocation_reason': ('revocationReason', 'revocationReasonInUse'),
    'issued_by': ('issuedBy', 'issuedByInUse'),
    'issued_on_from': ('issuedOnFrom', 'issuedOnInUse'),
    'issued_on_to': ('issuedOnTo', 'issuedOnInUse'),
    'valid_not_before_from': ('validNotBeforeFrom', 'validNotBeforeInUse'),
    'valid_not_before_to': ('validNotBeforeTo', 'validNotBeforeInUse'),
    'valid_not_after_from': ('validNotAfterFrom', 'validNotAfterInUse'),
    'valid_not_after_to': ('validNotAfterTo', 'validNotAfterInUse'),
    'validity_operation': ('validityOperation', 'validityLengthInUse'),
    'validity_count': ('validityCount', 'validityLengthInUse'),
    'validity_unit': ('validityUnit', 'validityLengthInUse'),
    'cert_type_sub_email_ca': ('certTypeSubEmailCA', 'certTypeInUse'),
    'cert_type_sub_ssl_ca': ('certTypeSubSSLCA', 'certTypeInUse'),
    'cert_type_secure_email': ('certTypeSecureEmail', 'certTypeInUse'),
    'cert_type_ssl_client': ('certTypeSSLClient', 'certTypeInUse'),
    'cert_type_ssl_server': ('certTypeSSLServer', 'certTypeInUse'),
}

SECURITY_DOMAIN_TYPES = frozenset(
    t.lower() for t in constants.SECURITY_DOMAIN_TYPES)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class HTTPStatusError(errors.PKIException):
    """HTTP error response without a Dogtag JSON error body.

    The 4.13.4 ``pki`` client raised ``requests.HTTPError`` for these
    responses (Tomcat HTML pages, httpd 404, plain text 503); the message is
    the text ``requests`` used (``'404 Client Error: ... for url: ...'``).
    """


class ResponseError(errors.CAError):
    """A success response could not be parsed."""

    def __init__(self, message, url=None, status=None):
        super().__init__(message)
        self.url = url
        self.status = status


class CMSError(errors.CAError):
    """A legacy CMS servlet (``updateCRL``) reported a failure."""

    def __init__(self, request_status, error_string=None, descriptions=(),
                 authority=None):
        self.request_status = request_status
        self.error_string = error_string
        self.descriptions = list(descriptions)
        self.authority = authority
        text = cms_request_status_to_string(request_status)
        if error_string:
            text = '%s (%s)' % (text, error_string)
        super().__init__(text)


def cms_request_status_to_string(request_status):
    """Return the name of a CMS ``requestStatus`` value."""
    return _CMS_STATUS_NAMES.get(request_status,
                                 'unknown(%s)' % (request_status,))


# ---------------------------------------------------------------------------
# Results and small helpers
# ---------------------------------------------------------------------------

class EnrollmentResult:
    """Result of one enrollment.

    :ivar request: CertRequestInfo dict (``requestID``, ``requestStatus``,
        ``certId``, ``operationResult``, ``errorMessage``, ...)
    :ivar certificate: CertData dict of the issued certificate, or None
    """

    __slots__ = ('request', 'certificate')

    def __init__(self, request, certificate):
        self.request = request
        self.certificate = certificate

    @property
    def request_id(self):
        """Request id as the pki library derives it (see
        :func:`request_id_from_info`)."""
        return request_id_from_info(self.request)

    def __repr__(self):
        return 'EnrollmentResult(%r, %s)' % (
            self.request, 'None' if self.certificate is None else '<cert>')


def request_id_from_info(info):
    """Return the request id of a CertRequestInfo dict.

    Like ``pki.cert.CertRequestInfo.from_json``: the last ``requestURL``
    segment when present (v1, decimal), else ``requestID`` (v2, ``0x`` hex).
    """
    if not isinstance(info, dict):
        raise errors.CAValueError("request info must be a dict")
    url = info.get('requestURL')
    if url:
        return str(url).rsplit('/', 1)[-1]
    return info.get('requestID')


def key_id_from_info(info):
    """Return the KRA key id of a KeyInfo dict (last ``keyURL`` segment).

    Mirrors ``pki.key.KeyInfo.get_key_id``; falls back to ``keyId``.
    """
    if not isinstance(info, dict):
        raise errors.CAValueError("key info must be a dict")
    url = info.get('keyURL')
    if url:
        return str(url).rsplit('/', 1)[-1]
    return info.get('keyId')


def parse_id(value, what='id'):
    """Return the integer of a decimal, ``0x`` hex or int identifier."""
    if isinstance(value, bool):
        raise errors.CAValueError("invalid %s: %r" % (what, value))
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if len(text) > 100:
            raise errors.CAValueError("invalid %s: too long" % what)
        if _DECIMAL_RE.match(text):
            number = int(text, 10)
        elif _HEX_RE.match(text):
            number = int(text, 16)
        else:
            raise errors.CAValueError("invalid %s: %r" % (what, value))
    else:
        raise errors.CAValueError("invalid %s: %r" % (what, value))
    if number < 0 or number.bit_length() > constants.MAX_SERIAL_BITS + 1:
        raise errors.CAValueError("%s out of range: %r" % (what, value))
    return number


def build_cert_search_request(**params):
    """Build a CertSearchRequest dict like ``pki.cert.CertSearchRequest``.

    Keywords are the pki names (``common_name``, ``issuer_dn``,
    ``revocation_reason``, ``valid_not_after_from``, ...). The ``...InUse``
    flags are set the way the 11.9 library sets them; no keyword gives
    ``{"serialNumberRangeInUse": true}`` (Dogtag's all-certificates filter).
    """
    request = {}
    if not params:
        request['serialNumberRangeInUse'] = True
        return request
    for name, value in params.items():
        try:
            member, flag = _SEARCH_PARAMS[name]
        except KeyError:
            raise errors.CAValueError(
                'Invalid search parameter: %s' % name) from None
        if value is None:
            continue
        request[member] = _search_value(name, value)
        if flag is not None:
            request[flag] = True
    return request


def _search_value(name, value):
    if isinstance(value, (bool, int)):
        return value
    if isinstance(value, str):
        if len(value) > _MAX_SEGMENT or _CONTROL_RE.search(value):
            raise errors.CAValueError("invalid search value for %s" % name)
        return value
    # ipapython.dn.DN and similar objects are sent as their string form
    text = str(value)
    if len(text) > _MAX_SEGMENT or _CONTROL_RE.search(text):
        raise errors.CAValueError("invalid search value for %s" % name)
    return text


def _segment(value, what):
    """Return *value* percent-encoded as one URL path segment."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise errors.CAValueError("invalid %s: %r" % (what, value))
    text = str(value)
    if not text or len(text) > _MAX_SEGMENT or _CONTROL_RE.search(text):
        raise errors.CAValueError("invalid %s: %r" % (what, value))
    return urllib.parse.quote(text, safe='')


def _id_segment(value, what):
    """Return a certificate/request id path segment.

    Integers are sent in decimal (as IPA did); strings that are valid
    decimal or ``0x`` hex ids are sent unchanged (as the pki library did).
    """
    parse_id(value, what)
    if isinstance(value, int):
        return str(value)
    return value.strip()


def _validate_bytes(value, what, limit):
    if isinstance(value, str):
        value = value.encode('utf-8')
    if not isinstance(value, (bytes, bytearray)):
        raise errors.CAValueError("%s must be bytes" % what)
    if not value:
        raise errors.CAValueError("missing %s" % what)
    if len(value) > limit:
        raise errors.CAValueError("%s exceeds %d bytes" % (what, limit))
    return bytes(value)


def _b64(data):
    return base64.b64encode(data).decode('ascii')


def _b64decode(text, what):
    if not isinstance(text, str):
        raise ResponseError("missing %s in response" % what)
    try:
        return base64.b64decode(_B64_STRIP_RE.sub('', text), validate=True)
    except (ValueError, TypeError):
        raise ResponseError("invalid base64 in %s" % what) from None


def pem_to_der(text, label='CERTIFICATE'):
    """Decode the first PEM block with *label* (CRLF tolerant)."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode('ascii', 'replace')
    if not isinstance(text, str):
        raise ResponseError("missing PEM data")
    begin = '-----BEGIN %s-----' % label
    end = '-----END %s-----' % label
    start = text.find(begin)
    if start < 0:
        raise ResponseError("no %s PEM block in response" % label)
    stop = text.find(end, start + len(begin))
    if stop < 0:
        raise ResponseError("unterminated %s PEM block" % label)
    return _b64decode(text[start + len(begin):stop], label)


def _escape_properties(text):
    """Encode profile text as Java ``Properties.load`` reads it.

    ASCII stays unchanged, U+0080..U+00FF become ISO-8859-1 bytes and every
    other character a ``\\uXXXX`` escape (UTF-16 surrogates above U+FFFF).
    """
    out = []
    for char in text:
        code = ord(char)
        if code <= 0xff:
            out.append(char)
        elif code <= 0xffff:
            out.append('\\u%04x' % code)
        else:
            code -= 0x10000
            out.append('\\u%04x\\u%04x' % (0xd800 + (code >> 10),
                                           0xdc00 + (code & 0x3ff)))
    return ''.join(out).encode('iso-8859-1')


def _profile_body(data):
    if isinstance(data, str):
        data = _escape_properties(data)
    return _validate_bytes(data, 'profile data', MAX_PROFILE_SIZE)


def _http_message(response):
    """Return the text ``requests.Response.raise_for_status`` produces."""
    reason = response.reason
    if isinstance(reason, bytes):
        try:
            reason = reason.decode('utf-8')
        except UnicodeDecodeError:
            reason = reason.decode('iso-8859-1')
    status = response.status_code
    if 400 <= status < 500:
        kind = 'Client Error'
    elif 500 <= status < 600:
        kind = 'Server Error'
    else:
        kind = 'HTTP Error'
    return '%s %s: %s for url: %s' % (status, kind, reason, response.url)


def _decode_json(content, url):
    if not content:
        raise ResponseError("empty response from %s" % url, url=url)
    try:
        text = content.decode('utf-8')
    except UnicodeDecodeError:
        text = content.decode('iso-8859-1')
    try:
        return json.loads(text)
    except ValueError:
        raise ResponseError("invalid JSON in response from %s" % url,
                            url=url) from None


def _entries(data, url):
    """Return the ``entries`` list of a collection (single object allowed,
    as the pki ``*Collection.from_json`` parsers accept)."""
    if not isinstance(data, dict):
        raise ResponseError("unexpected collection from %s" % url, url=url)
    entries = data.get('entries', [])
    if entries is None:
        return []
    if isinstance(entries, dict):
        entries = [entries]
    if not isinstance(entries, list) or \
            not all(isinstance(e, dict) for e in entries):
        raise ResponseError("unexpected entries from %s" % url, url=url)
    return entries


def _bool_text(value, what):
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, str) and value.lower() in ('true', 'false'):
        return value.lower()
    raise errors.CAValueError("invalid %s: %r" % (what, value))


# ---------------------------------------------------------------------------
# KRA payload crypto (the wrapping python3-idm-pki and ipaclient perform)
# ---------------------------------------------------------------------------

def keyset_parameters(keyset):
    """Return ``(payload encryption OID, payload wrapping name)``."""
    try:
        return KEYSET_PARAMETERS[keyset]
    except (KeyError, TypeError):
        raise errors.CAValueError("invalid key wrap parameter set: %r"
                                  % (keyset,)) from None


def _cipher_for_oid(oid):
    """Return ``(algorithm class, key size, block size)`` for a payload OID.
    """
    try:
        dotted = constants.brace_to_oid(oid)
    except ValueError:
        raise errors.CAValueError("invalid algorithm OID: %r"
                                  % (oid,)) from None
    if dotted == constants.OID_AES128_CBC:
        return algorithms.AES, 16, 16
    if dotted == constants.OID_DES_EDE3_CBC:
        return TripleDES, 24, 8
    raise errors.CAValueError("unsupported payload algorithm: %s" % oid)


def generate_session_key(algorithm_oid=AES_128_CBC_OID):
    """Return a random session key for the payload algorithm.

    AES-128 keys are 16 bytes; DES-EDE3 keys 24 bytes (python-cryptography
    and pki use the full 192 bit encoding).
    """
    _cls, size, _block = _cipher_for_oid(algorithm_oid)
    return os.urandom(size)


def generate_nonce_iv(algorithm_oid=AES_128_CBC_OID):
    """Return a random CBC IV for the payload algorithm."""
    _cls, _size, block = _cipher_for_oid(algorithm_oid)
    return os.urandom(block)


def wrap_session_key(transport_cert, session_key, scheme=SESSION_KEY_PKCS1):
    """Wrap *session_key* with the KRA transport certificate.

    :param transport_cert: DER bytes or a cryptography certificate
    :param scheme: ``'pkcs1'`` (RSA PKCS#1 v1.5, what pki and the 4.13.4
        vault client use by default) or ``'oaep'`` (RSA-OAEP with SHA-256
        and MGF1-SHA-256, the ipaclient fallback)
    """
    if isinstance(transport_cert, (bytes, bytearray)):
        transport_cert = x509.load_der_x509_certificate(bytes(transport_cert))
    public_key = transport_cert.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise errors.CAValueError("KRA transport key is not an RSA key")
    session_key = _validate_bytes(session_key, 'session key', 64)
    if scheme == SESSION_KEY_PKCS1:
        pad = asym_padding.PKCS1v15()
    elif scheme == SESSION_KEY_OAEP:
        pad = asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(), label=None)
    else:
        raise errors.CAValueError("invalid session key scheme: %r"
                                  % (scheme,))
    return public_key.encrypt(session_key, pad)


def encrypt_payload(data, session_key, nonce_iv,
                    algorithm_oid=AES_128_CBC_OID):
    """CBC-encrypt *data* with PKCS#7 padding (pki ``symmetric_wrap``)."""
    cls, size, block = _cipher_for_oid(algorithm_oid)
    if not isinstance(session_key, bytes) or len(session_key) != size:
        raise errors.CAValueError("session key does not match %s"
                                  % algorithm_oid)
    if not isinstance(nonce_iv, bytes) or len(nonce_iv) != block:
        raise errors.CAValueError("IV does not match %s" % algorithm_oid)
    if not isinstance(data, bytes):
        raise errors.CAValueError("data must be bytes")
    padder = sym_padding.PKCS7(block * 8).padder()
    padded = padder.update(data) + padder.finalize()
    encryptor = Cipher(cls(session_key), modes.CBC(nonce_iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def decrypt_payload(data, session_key, nonce_iv,
                    algorithm_oid=AES_128_CBC_OID):
    """Reverse :func:`encrypt_payload`.

    :raises errors.DecryptionError: on any padding or length failure (one
        uniform message)
    """
    cls, size, block = _cipher_for_oid(algorithm_oid)
    if not isinstance(session_key, bytes) or len(session_key) != size:
        raise errors.CAValueError("session key does not match %s"
                                  % algorithm_oid)
    if not isinstance(nonce_iv, bytes) or len(nonce_iv) != block or \
            not isinstance(data, bytes) or not data or len(data) % block:
        raise errors.DecryptionError()
    decryptor = Cipher(cls(session_key), modes.CBC(nonce_iv)).decryptor()
    padded = decryptor.update(data) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(block * 8).unpadder()
    try:
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError:
        raise errors.DecryptionError() from None


def _oid_from_jss_algorithm(name, default):
    """Map a KeyData ``encryptAlgorithmOID`` (JSS algorithm name such as
    ``AES/CBC/PKCS5Padding/128`` or ``DESede/CBC/PKCS5Padding/168``, or a
    brace OID) to the payload OID."""
    if not isinstance(name, str) or not name:
        return default
    text = name.strip()
    if text.startswith('{'):
        return text
    upper = text.upper()
    if upper.startswith('AES/'):
        return AES_128_CBC_OID
    if upper.startswith(('DESEDE/', 'DES3/')):
        return DES_EDE3_CBC_OID
    return default


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------

def _make_ssl_context():
    """TLS 1.2+ client context with TLS 1.3 post-handshake authentication.

    httpd requests the RA certificate per location (``SSLVerifyClient
    optional``), which needs renegotiation (TLS 1.2) or post-handshake
    authentication (TLS 1.3, ``PY/client.py:110-111``). No CA is loaded
    here: ``requests`` loads the configured bundle (``verify``) and the
    client certificate into this context for every connection, so the
    system trust store is never used.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if getattr(context, 'post_handshake_auth', None) is not None:
        context.post_handshake_auth = True
    return context


class TLSAdapter(requests.adapters.HTTPAdapter):
    """HTTPS adapter using :func:`_make_ssl_context`, no retries."""

    def __init__(self, **kwargs):
        kwargs.setdefault('max_retries', 0)
        kwargs.setdefault('pool_connections', 1)
        kwargs.setdefault('pool_maxsize', 2)
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize,
                         block=requests.adapters.DEFAULT_POOLBLOCK,
                         **pool_kwargs):
        pool_kwargs['ssl_context'] = _make_ssl_context()
        return super().init_poolmanager(connections, maxsize, block,
                                        **pool_kwargs)


class _Reply:
    """Status, headers and fully read body of one response."""

    __slots__ = ('status', 'headers', 'content', 'url')

    def __init__(self, status, headers, content, url):
        self.status = status
        self.headers = headers
        self.content = content
        self.url = url


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------

class DogtagClient:
    """Client of one CA/KRA host.

    :param host: CA host name (or IP address)
    :param port: HTTPS port (443; 8443 for legacy calls to a Dogtag peer)
    :param ca_bundle: CA certificate bundle (default ``paths.IPA_CA_CRT``)
    :param client_cert: RA agent certificate (default ``paths.RA_AGENT_PEM``);
        ``False`` sends no client certificate
    :param client_key: RA agent key (default ``paths.RA_AGENT_KEY``)
    :param timeout: seconds per request (connect and read)
    :param api_version: ``'v2'``, ``'rest'`` (``'v1'`` is accepted as an
        alias) or None (detect lazily like ``support_v2``)
    """

    max_response_size = MAX_RESPONSE_SIZE

    def __init__(self, host, port=443, ca_bundle=None, client_cert=None,
                 client_key=None, timeout=60, api_version=None):
        if not isinstance(host, str) or not host or len(host) > 253 or \
                not _HOST_RE.match(host):
            raise errors.CAValueError("invalid CA host: %r" % (host,))
        if isinstance(port, str) and port.isdigit():
            port = int(port)
        if isinstance(port, bool) or not isinstance(port, int) or \
                not 0 < port < 65536:
            raise errors.CAValueError("invalid port: %r" % (port,))
        if isinstance(timeout, bool) or \
                not isinstance(timeout, (int, float)) or \
                not 0 < timeout <= MAX_TIMEOUT:
            raise errors.CAValueError("invalid timeout: %r" % (timeout,))
        if api_version == 'v1':
            api_version = constants.API_V1
        if api_version is not None and api_version not in constants.API_PATHS:
            raise errors.CAValueError("invalid API version: %r"
                                      % (api_version,))
        self.host = host
        self.port = port
        self.ca_bundle = ca_bundle or paths.IPA_CA_CRT
        if client_cert is False:
            self.client_cert = None
            self.client_key = None
        else:
            self.client_cert = client_cert or paths.RA_AGENT_PEM
            self.client_key = client_key or (
                None if client_cert else paths.RA_AGENT_KEY)
        self.timeout = timeout
        self.base_url = 'https://%s' % format_netloc(host, port)
        self._api_path = api_version
        self._info = None
        self._session = None
        self._logged_in = set()
        self._templates = {}

    def __repr__(self):
        return '%s(%r, port=%r)' % (type(self).__name__, self.host,
                                    self.port)

    # -- session ----------------------------------------------------------

    def _make_adapter(self):
        """Return the transport adapter mounted for ``https://``."""
        return TLSAdapter()

    @property
    def session(self):
        """The ``requests.Session`` of this client (created lazily)."""
        if self._session is None:
            session = requests.Session()
            session.trust_env = False
            session.verify = self.ca_bundle
            if self.client_cert:
                if self.client_key:
                    session.cert = (self.client_cert, self.client_key)
                else:
                    session.cert = self.client_cert
            session.mount('https://', self._make_adapter())
            # plain HTTP is never used
            session.adapters.pop('http://', None)
            self._session = session
        return self._session

    def close(self):
        """Log out open CA/KRA sessions and close the HTTP session.

        Idempotent; logout failures are ignored.
        """
        if self._session is not None:
            try:
                for subsystem in sorted(self._logged_in):
                    self.logout(subsystem)
                self._session.close()
            finally:
                self._session = None
                self._logged_in.clear()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    @property
    def api_path(self):
        """REST API flavour, ``'v2'`` or ``'rest'`` (detected lazily)."""
        if self._api_path is None:
            self.detect_api()
        return self._api_path

    # -- low level ------------------------------------------------------------

    def _send(self, method, path, params=None, body=None, headers=None,
              timeout=None):
        """Send one request and read the whole body.

        :returns: :class:`_Reply` for 2xx responses
        :raises errors.PKIException: (or :class:`HTTPStatusError`) for any
            other status
        :raises errors.CAConnectionError: on transport failures
        """
        if params:
            params = {k: v for k, v in params.items() if v is not None}
        url = self.base_url + path
        try:
            response = self.session.request(
                method, url, params=params or None, data=body,
                headers=headers, timeout=timeout or self.timeout,
                allow_redirects=False, stream=True)
        except requests.exceptions.RequestException as e:
            logger.debug("%s %s failed: %s", method, url, e)
            raise self._connection_error(e, url) from e
        except (OSError, ValueError) as e:
            # missing CA bundle or client certificate files
            logger.debug("%s %s failed: %s", method, url, e)
            raise self._connection_error(e, url) from e
        try:
            content = self._read_body(response)
        finally:
            response.close()
        logger.debug("%s %s -> %s (%d bytes)", method, response.url,
                     response.status_code, len(content))
        if not 200 <= response.status_code < 300:
            raise self._http_error(response, content)
        return _Reply(response.status_code, response.headers, content,
                      response.url)

    def _connection_error(self, exc, url):
        error = errors.CAConnectionError(
            'Unable to connect to %s: %s' % (url, exc))
        error.url = url
        return error

    def _read_body(self, response):
        chunks = []
        total = 0
        try:
            for chunk in response.iter_content(65536):
                total += len(chunk)
                if total > self.max_response_size:
                    raise ResponseError(
                        "response from %s exceeds %d bytes"
                        % (response.url, self.max_response_size),
                        url=response.url, status=response.status_code)
                chunks.append(chunk)
        except requests.exceptions.RequestException as e:
            raise self._connection_error(e, response.url) from e
        return b''.join(chunks)

    def _http_error(self, response, content):
        status = response.status_code
        http_message = _http_message(response)
        data = None
        if content and content.lstrip()[:1] == b'{':
            try:
                data = json.loads(content.decode('utf-8', 'replace'))
            except ValueError:
                data = None
        if isinstance(data, dict) and (
                'ClassName' in data or 'Message' in data):
            exc = errors.pki_exception_from_body(status, data)
            exc.json_error = True
        else:
            exc = HTTPStatusError(http_message, code=status)
            exc.json_error = False
        exc.status = status
        exc.url = response.url
        exc.http_message = http_message
        logger.debug("%s: %s", http_message, exc.message)
        return exc

    def _json(self, method, path, params=None, json_body=None,
              headers=None, timeout=None):
        """JSON request; returns the decoded JSON value (None for 204)."""
        hdrs = {'Accept': CONTENT_JSON, 'Content-Type': CONTENT_JSON}
        if headers:
            hdrs.update(headers)
        body = None
        if json_body is not None:
            body = json.dumps(json_body, sort_keys=True).encode('utf-8')
        reply = self._send(method, path, params=params, body=body,
                           headers=hdrs, timeout=timeout)
        if not reply.content:
            return None
        return _decode_json(reply.content, reply.url)

    def _json_dict(self, method, path, **kwargs):
        data = self._json(method, path, **kwargs)
        if not isinstance(data, dict):
            raise ResponseError("unexpected response from %s%s"
                                % (self.base_url, path))
        return data

    def _ca(self, suffix):
        return '/ca/%s%s' % (self.api_path, suffix)

    def _kra(self, suffix):
        return '/kra/%s%s' % (self.api_path, suffix)

    # -- discovery and sessions ------------------------------------------

    def get_info(self):
        """``GET /pki/v2/info`` (``/pki/rest/info`` on 404).

        :returns: dict with ``Version`` (and ``Attributes``)
        """
        last = None
        for api in constants.API_PATHS:
            try:
                info = self._json_dict('GET', '/pki/%s/info' % api)
            except errors.PKIException as e:
                if e.code != 404:
                    raise
                last = e
                continue
            self._info = info
            return info
        raise last

    def detect_api(self):
        """Return ``'v2'`` unless ``GET /pki/v2/info`` fails (``support_v2``).

        Any failure selects the v1 (``rest``) API, exactly like the 4.13.4
        ``support_v2`` helper. An explicit ``api_version`` is returned
        without a request.
        """
        if self._api_path is not None:
            return self._api_path
        try:
            self._info = self._json_dict('GET', '/pki/v2/info')
            api = constants.API_V2
        except errors.CAError as e:
            logger.debug("PKI v2 API not available: %s", e)
            api = constants.API_V1
        self._api_path = api
        logger.debug("PKI detected API %s",
                     'v2' if api == constants.API_V2 else 'v1')
        return api

    def login(self, subsystem='ca'):
        """``GET /<subsystem>/<api>/account/login``; returns the Account."""
        if subsystem not in ('ca', 'kra'):
            raise errors.CAValueError("invalid subsystem: %r" % (subsystem,))
        data = self._json(
            'GET', '/%s/%s/account/login' % (subsystem, self.api_path),
            headers={'Content-Type': None})
        if not isinstance(data, dict):
            raise ResponseError("unexpected login response from %s"
                                % self.base_url)
        self._logged_in.add(subsystem)
        return data

    def _ensure_session(self, subsystem='ca'):
        """Log in unless this client already has a session.

        Dogtag answers the profile resources, authority changes and the
        security domain only for a logged in session (``ForbiddenException:
        No user principal provided.``, verified on the 11.9 oracle); the
        11.9 ``ProfileClient`` wrapped every call in login/logout and IPA
        logged in before the other calls. ng CAs authenticate every request
        by its certificate and accept the login as a no-op.
        """
        if subsystem not in self._logged_in:
            self.login(subsystem)

    def logout(self, subsystem='ca'):
        """``GET .../account/logout``; errors are logged and ignored."""
        if subsystem not in ('ca', 'kra'):
            raise errors.CAValueError("invalid subsystem: %r" % (subsystem,))
        self._logged_in.discard(subsystem)
        try:
            self._send('GET', '/%s/%s/account/logout'
                       % (subsystem, self.api_path),
                       headers={'Accept': CONTENT_JSON})
        except errors.CAError as e:
            logger.debug("%s logout failed: %s", subsystem, e)

    # -- certificates ---------------------------------------------------

    def get_cert(self, serial):
        """``GET /ca/<api>/certs/{serial}`` -> CertData dict."""
        return self._json_dict(
            'GET', self._ca('/certs/%s' % _id_segment(serial, 'serial')))

    def review_cert(self, serial):
        """``GET /ca/<api>/agent/certs/{serial}`` -> CertData dict."""
        return self._json_dict(
            'GET', self._ca('/agent/certs/%s'
                            % _id_segment(serial, 'serial')))

    def revoke_cert(self, serial, reason, nonce=None, invalidity_date=None,
                    comments=None):
        """``POST .../agent/certs/{serial}/revoke``; reason label or code.

        The body is the pki ``CertRevokeRequest`` (``Nonce`` is always
        present, null when the server issued none).

        :returns: CertRequestInfo dict
        """
        try:
            label = constants.revocation_reason_label(reason)
        except ValueError:
            raise errors.CAValueError(
                'Invalid revocation reason specified: %r' % (reason,)
            ) from None
        if nonce is not None and (isinstance(nonce, bool) or
                                  not isinstance(nonce, (int, str))):
            raise errors.CAValueError("invalid nonce")
        body = {'Nonce': nonce, 'Reason': label}
        if invalidity_date is not None:
            if isinstance(invalidity_date, bool) or \
                    not isinstance(invalidity_date, int) or \
                    invalidity_date < 0:
                raise errors.CAValueError("invalid invalidity date")
            body['InvalidityDate'] = invalidity_date
        if comments is not None:
            if not isinstance(comments, str) or \
                    len(comments) > _MAX_COMMENT:
                raise errors.CAValueError("invalid revocation comments")
            body['Comments'] = comments
        return self._json_dict(
            'POST', self._ca('/agent/certs/%s/revoke'
                             % _id_segment(serial, 'serial')),
            json_body=body)

    def unrevoke_cert(self, serial):
        """``POST .../agent/certs/{serial}/unrevoke`` -> CertRequestInfo."""
        return self._json_dict(
            'POST', self._ca('/agent/certs/%s/unrevoke'
                             % _id_segment(serial, 'serial')))

    def search_certs(self, criteria, size=None, start=None,
                     max_results=None, max_time=None):
        """``POST .../certs/search`` with a CertSearchRequest dict.

        :param criteria: CertSearchRequest JSON members (camelCase, see
            :data:`CERT_SEARCH_KEYS`; :func:`build_cert_search_request`
            builds it from the pki keywords)
        :returns: list of CertDataInfo dicts
        """
        if not isinstance(criteria, dict):
            raise errors.CAValueError("criteria must be a dict")
        unknown = set(criteria) - CERT_SEARCH_KEYS
        if unknown:
            raise errors.CAValueError(
                "invalid search members: %s" % ', '.join(sorted(unknown)))
        params = {}
        for name, value in (('maxResults', max_results),
                            ('maxTime', max_time), ('start', start),
                            ('size', size)):
            if value is None:
                continue
            if isinstance(value, bool) or not isinstance(value, int) or \
                    not 0 <= value <= constants.JAVA_INT_MAX:
                raise errors.CAValueError("invalid %s: %r" % (name, value))
            params[name] = value
        path = self._ca('/certs/search')
        data = self._json('POST', path, params=params, json_body=criteria)
        return _entries(data, self.base_url + path)

    # -- requests ---------------------------------------------------------

    def get_enrollment_template(self, profile_id):
        """``GET .../certrequests/profiles/{profile_id}``.

        Templates are cached per client like ``pki.cert.CertClient``; a deep
        copy is returned.
        """
        segment = _segment(profile_id, 'profile id')
        if segment not in self._templates:
            self._templates[segment] = self._json_dict(
                'GET', self._ca('/certrequests/profiles/%s' % segment))
        return copy.deepcopy(self._templates[segment])

    @staticmethod
    def _fill_template(template, inputs):
        """Fill *inputs* into a template the way the pki library sends it.

        The pki ``CertEnrollmentRequest`` serialiser adds ``SerialNumber``,
        ``Input[].Text`` and ``Descriptor.{Constraint,DefaultValue}`` as
        nulls when absent; the body is identical to the 4.13.4 one.
        """
        template.setdefault('SerialNumber', None)
        for item in template.get('Input') or []:
            if not isinstance(item, dict):
                raise ResponseError("invalid enrollment template input")
            item.setdefault('Text', None)
            for attr in item.get('Attribute') or []:
                if not isinstance(attr, dict):
                    raise ResponseError("invalid enrollment template")
                descriptor = attr.get('Descriptor')
                if isinstance(descriptor, dict):
                    descriptor.setdefault('Constraint', None)
                    descriptor.setdefault('DefaultValue', None)
                if attr.get('name') in inputs:
                    attr['Value'] = inputs[attr['name']]
        return template

    def enroll(self, profile_id, inputs, issuer_id=None, auto_approve=True):
        """Submit an enrollment; approves pending requests when asked.

        Reproduces ``pki.cert.CertClient.enroll_cert``: template, submit
        (``issuer-id`` query parameter), approve pending requests (review +
        approve), then fetch the request and the certificate.

        :param inputs: dict of profile input attribute name -> value
            (``cert_request_type``, ``cert_request``, ...)
        :returns: list of :class:`EnrollmentResult`
        """
        if not isinstance(inputs, dict) or not inputs:
            raise errors.CAValueError("No inputs provided.")
        for name, value in inputs.items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise errors.CAValueError("enrollment inputs must be str")
        params = None
        if issuer_id is not None:
            # validated like a path segment; requests encodes the query
            _segment(issuer_id, 'issuer id')
            params = {'issuer-id': str(issuer_id)}
        request = self._fill_template(
            self.get_enrollment_template(profile_id), inputs)
        path = self._ca('/certrequests')
        data = self._json('POST', path, params=params, json_body=request)
        results = []
        for info in _entries(data, self.base_url + path):
            status = info.get('requestStatus')
            if status in (constants.REQUEST_STATE_REJECTED,
                          constants.REQUEST_STATE_CANCELED):
                results.append(EnrollmentResult(info, None))
                continue
            request_id = request_id_from_info(info)
            if request_id is None:
                raise ResponseError("enrollment response without request id")
            if status == constants.REQUEST_STATE_PENDING:
                if not auto_approve:
                    results.append(EnrollmentResult(info, None))
                    continue
                self.approve_request(request_id)
            info = self.get_request(request_id)
            cert = None
            if info.get('certId'):
                cert = self.get_cert(info['certId'])
            results.append(EnrollmentResult(info, cert))
        return results

    def get_request(self, request_id):
        """``GET .../certrequests/{id}`` -> CertRequestInfo dict."""
        return self._json_dict(
            'GET', self._ca('/certrequests/%s'
                            % _id_segment(request_id, 'request id')))

    def review_request(self, request_id):
        """``GET .../agent/certrequests/{id}`` -> CertReviewResponse dict."""
        return self._json_dict(
            'GET', self._ca('/agent/certrequests/%s'
                            % _id_segment(request_id, 'request id')))

    def approve_request(self, request_id, review=None):
        """``POST .../agent/certrequests/{id}/approve``.

        :param review: CertReviewResponse dict; reviewed first when None.
            It is echoed back unchanged (Dogtag reads the nonce from it).
        """
        segment = _id_segment(request_id, 'request id')
        if review is None:
            review = self.review_request(request_id)
        if not isinstance(review, dict):
            raise errors.CAValueError("review must be a dict")
        self._json('POST', self._ca('/agent/certrequests/%s/approve'
                                    % segment), json_body=review)

    # -- profiles ---------------------------------------------------------

    def list_profiles(self, start=0, size=None):
        """List profiles; ``size=None`` pages through all of them.

        Dogtag answers 20 profiles when no size is given
        (``PKIServlet.DEFAULT_SIZE``), which made 4.13.4
        ``certprofile-find --all`` miss profiles (contract section 11.1-2).

        :returns: list of ProfileDataInfo dicts
        """
        for name, value in (('start', start), ('size', size)):
            if value is None:
                continue
            if isinstance(value, bool) or not isinstance(value, int) or \
                    not 0 <= value <= constants.JAVA_INT_MAX:
                raise errors.CAValueError("invalid %s: %r" % (name, value))
        self._ensure_session('ca')
        path = self._ca('/profiles')
        if size is not None:
            data = self._json('GET', path,
                              params={'start': start, 'size': size})
            return _entries(data, self.base_url + path)
        results = []
        offset = start or 0
        for _page in range(MAX_PROFILE_PAGES):
            data = self._json('GET', path, params={
                'start': offset, 'size': PROFILE_PAGE_SIZE})
            entries = _entries(data, self.base_url + path)
            results.extend(entries)
            offset += len(entries)
            total = data.get('total')
            if isinstance(total, bool) or not isinstance(total, int):
                total = None
            if len(entries) < PROFILE_PAGE_SIZE or not entries or \
                    (total is not None and offset >= total):
                return results
        raise ResponseError("too many profiles at %s" % self.base_url)

    def get_profile_raw(self, profile_id):
        """Return the raw profile bytes (``GET .../profiles/{id}/raw``)."""
        segment = _segment(profile_id, 'profile id')
        self._ensure_session('ca')
        reply = self._send(
            'GET', self._ca('/profiles/%s/raw' % segment),
            headers={'Accept': CONTENT_JSON, 'Content-Type': CONTENT_JSON})
        return reply.content

    def create_profile_raw(self, data):
        """``POST .../profiles/raw``; the profile is stored disabled.

        :param data: profile properties (bytes, or str encoded the way Java
            ``Properties`` reads it); sent with ``Content-Type:
            application/json`` like the 11.9 client
        :returns: the stored profile text returned by the server (bytes)
        """
        body = _profile_body(data)
        self._ensure_session('ca')
        reply = self._send(
            'POST', self._ca('/profiles/raw'), body=body,
            headers={'Accept': CONTENT_JSON, 'Content-Type': CONTENT_JSON})
        return reply.content

    def update_profile_raw(self, profile_id, data):
        """``PUT .../profiles/{id}/raw``; returns the server's text."""
        segment = _segment(profile_id, 'profile id')
        body = _profile_body(data)
        self._ensure_session('ca')
        reply = self._send(
            'PUT', self._ca('/profiles/%s/raw' % segment), body=body,
            headers={'Accept': CONTENT_JSON, 'Content-Type': CONTENT_JSON})
        return reply.content

    def _profile_action(self, profile_id, action):
        segment = _segment(profile_id, 'profile id')
        self._ensure_session('ca')
        self._json('POST', self._ca('/profiles/%s' % segment),
                   params={'action': action})

    def enable_profile(self, profile_id):
        """``POST .../profiles/{id}?action=enable`` (409 if enabled)."""
        self._profile_action(profile_id, 'enable')

    def disable_profile(self, profile_id):
        """``POST .../profiles/{id}?action=disable`` (409 if disabled)."""
        self._profile_action(profile_id, 'disable')

    def delete_profile(self, profile_id):
        """``DELETE .../profiles/{id}`` (409 if enabled)."""
        segment = _segment(profile_id, 'profile id')
        self._ensure_session('ca')
        self._json('DELETE', self._ca('/profiles/%s' % segment))

    # -- authorities ------------------------------------------------------

    def list_authorities(self):
        """``GET .../authorities`` -> list of AuthorityData dicts."""
        data = self._json('GET', self._ca('/authorities'))
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list) or \
                not all(isinstance(a, dict) for a in data):
            raise ResponseError("unexpected authority list from %s"
                                % self.base_url)
        return data

    def get_authority(self, authority_id):
        """``GET .../authorities/{id}`` (``host-authority`` allowed)."""
        return self._json_dict(
            'GET', self._ca('/authorities/%s'
                            % _segment(authority_id, 'authority id')))

    def create_authority(self, dn, parent_id, description=None):
        """``POST .../authorities``; the new authority is enabled.

        The body is the pki ``AuthorityData`` of 4.13.4 (``id``, ``link``
        null, ``enabled``/``isHostAuthority`` false; the server ignores
        them).
        """
        if dn is None or not str(dn):
            raise errors.CAValueError("missing authority DN")
        if not isinstance(parent_id, str) or not parent_id:
            raise errors.CAValueError("missing parent authority id")
        if description is not None and not isinstance(description, str):
            raise errors.CAValueError("invalid description")
        body = {
            'dn': str(dn),
            'description': description,
            'parentID': parent_id,
            'id': None,
            'enabled': False,
            'isHostAuthority': False,
            'link': None,
        }
        self._ensure_session('ca')
        return self._json_dict('POST', self._ca('/authorities'),
                               json_body=body)

    def get_authority_cert(self, authority_id):
        """Return the DER certificate of an authority (PEM on the wire)."""
        reply = self._send(
            'GET', self._ca('/authorities/%s/cert'
                            % _segment(authority_id, 'authority id')),
            headers={'Accept': CONTENT_PEM, 'Content-Type': CONTENT_JSON})
        if reply.content[:1] == b'\x30':
            return reply.content
        return pem_to_der(reply.content, 'CERTIFICATE')

    def get_authority_chain(self, authority_id):
        """Return the DER PKCS#7 chain of an authority (PEM on the wire)."""
        reply = self._send(
            'GET', self._ca('/authorities/%s/chain'
                            % _segment(authority_id, 'authority id')),
            headers={'Accept': CONTENT_PEM, 'Content-Type': CONTENT_JSON})
        if reply.content[:1] == b'\x30':
            return reply.content
        return pem_to_der(reply.content, 'PKCS7')

    def enable_authority(self, authority_id):
        """``POST .../authorities/{id}/enable`` -> AuthorityData dict."""
        segment = _segment(authority_id, 'authority id')
        self._ensure_session('ca')
        return self._json('POST', self._ca('/authorities/%s/enable'
                                           % segment))

    def disable_authority(self, authority_id):
        """``POST .../authorities/{id}/disable`` -> AuthorityData dict."""
        segment = _segment(authority_id, 'authority id')
        self._ensure_session('ca')
        return self._json('POST', self._ca('/authorities/%s/disable'
                                           % segment))

    def delete_authority(self, authority_id):
        """``DELETE .../authorities/{id}``."""
        segment = _segment(authority_id, 'authority id')
        self._ensure_session('ca')
        self._json('DELETE', self._ca('/authorities/%s' % segment))

    # -- security domain ----------------------------------------------------

    def get_security_domain_info(self):
        """``GET .../securityDomain/domainInfo`` -> DomainInfo dict.

        Unauthenticated on Dogtag and ng. ``subsystemArray`` lists one entry
        per subsystem type with its ``hostArray``.
        """
        return self._json_dict('GET', self._ca('/securityDomain/domainInfo'))

    @staticmethod
    def security_domain_hosts(info, subsystem):
        """Host dicts of *subsystem* (``'CA'``, ``'KRA'``) in a DomainInfo.

        Mirrors ``pki.system.DomainInfo.subsystems[type].hosts`` used by
        ``dogtaginstance.is_installing_replica``.
        """
        if not isinstance(info, dict):
            raise errors.CAValueError("domain info must be a dict")
        for entry in info.get('subsystemArray') or []:
            if isinstance(entry, dict) and \
                    str(entry.get('id', '')).upper() == subsystem.upper():
                hosts = entry.get('hostArray')
                if isinstance(hosts, list):
                    return [h for h in hosts if isinstance(h, dict)]
                hosts = entry.get('hosts')
                if isinstance(hosts, dict):
                    return [h for h in hosts.values() if isinstance(h, dict)]
        return []

    def remove_security_domain_host(self, subsystem, hostname, port=443):
        """``DELETE .../securityDomain/hosts/<subsystem host port>``.

        The host id is sent as given (4.13.4 sends the subsystem type in
        lower case, ``kra web1.ipa.test 443``).
        """
        if not isinstance(subsystem, str) or \
                subsystem.lower() not in SECURITY_DOMAIN_TYPES:
            raise errors.CAValueError("invalid subsystem type: %r"
                                      % (subsystem,))
        if not isinstance(hostname, str) or not _HOST_RE.match(hostname):
            raise errors.CAValueError("invalid host name: %r" % (hostname,))
        if isinstance(port, str) and port.isdigit():
            port = int(port)
        if isinstance(port, bool) or not isinstance(port, int) or \
                not 0 < port < 65536:
            raise errors.CAValueError("invalid port: %r" % (port,))
        host_id = '%s %s %d' % (subsystem, hostname, port)
        segment = _segment(host_id, 'host id')
        self._ensure_session('ca')
        self._json('DELETE', self._ca('/securityDomain/hosts/%s' % segment))

    # -- KRA ------------------------------------------------------------------

    def get_transport_cert(self):
        """Return the KRA transport certificate DER."""
        data = self._json_dict('GET', self._kra('/config/cert/transport'))
        return pem_to_der(data.get('Encoded'), 'CERTIFICATE')

    @staticmethod
    def client_keyset():
        """Client key wrap parameter set (``KEY_WRAP_PARAMETER_SET``).

        Read from the environment, else from the pki.conf files when they
        exist (simple ``KEY=VALUE`` lines, nothing is executed), else
        :data:`DEFAULT_CLIENT_KEYSET`.
        """
        value = os.environ.get(KEY_WRAP_PARAMETER_SET)
        if value is None:
            for name in PKI_ENV_FILES:
                try:
                    with open(name, 'r', encoding='utf-8') as f:
                        lines = f.read(65536).splitlines()
                except OSError:
                    continue
                for line in lines:
                    line = line.strip()
                    if line.startswith('export '):
                        line = line[7:].strip()
                    key, sep, val = line.partition('=')
                    if sep and key.strip() == KEY_WRAP_PARAMETER_SET:
                        value = val.strip().strip('"\'')
        if value is None:
            return DEFAULT_CLIENT_KEYSET
        try:
            return int(value)
        except ValueError:
            logger.warning("Ignoring invalid %s=%r", KEY_WRAP_PARAMETER_SET,
                           value)
            return DEFAULT_CLIENT_KEYSET

    def kra_keyset(self):
        """Effective KRA key wrap parameter set (0 = DES3, 1 = AES).

        ``min(server, client, 1)`` like ``pki.key.KeyClient``: the server
        keyset is 1 when ``/pki/{v2,rest}/info`` reports a version >= 10.4
        and 0 when the version cannot be read.
        """
        server = KEYSET_DES3
        try:
            info = self._info or self.get_info()
            version = tuple(int(p) for p in
                            str(info.get('Version', '')).split('.')[:3])
            if not 1 <= len(version) <= 3:
                raise ValueError(version)
            if version >= AES_MIN_SERVER_VERSION:
                server = KEYSET_AES
        except (errors.CAError, ValueError, TypeError) as e:
            logger.debug("Cannot determine the KRA version: %s", e)
        return max(KEYSET_DES3, min(server, self.client_keyset(), KEYSET_AES))

    def list_keys(self, client_key_id=None, status=None):
        """``GET /kra/<api>/agent/keys`` -> list of KeyInfo dicts."""
        if client_key_id is not None and (
                not isinstance(client_key_id, str) or
                len(client_key_id) > _MAX_SEGMENT or
                _CONTROL_RE.search(client_key_id)):
            raise errors.CAValueError("invalid client key id")
        if status is not None and status not in constants.KEY_STATUSES:
            raise errors.CAValueError("invalid key status: %r" % (status,))
        path = self._kra('/agent/keys')
        data = self._json('GET', path, params={'clientKeyID': client_key_id,
                                               'status': status})
        return _entries(data, self.base_url + path)

    def modify_key_status(self, key_id, status):
        """``POST /kra/<api>/agent/keys/{id}?status=...``."""
        if status not in constants.KEY_STATUSES:
            raise errors.CAValueError("invalid key status: %r" % (status,))
        self._json('POST', self._kra('/agent/keys/%s'
                                     % _id_segment(key_id, 'key id')),
                   params={'status': status})

    def archive_encrypted_data(self, client_key_id, data_type, wrapped_data,
                               trans_wrapped_session_key, algorithm_oid,
                               nonce_iv):
        """``POST /kra/<api>/agent/keyrequests`` (KeyArchivalRequest).

        The ResourceMessage attributes are those of
        ``pki.key.KeyClient.archive_encrypted_data`` in the same order.

        :param algorithm_oid: payload encryption OID (brace or dotted)
        :returns: KeyRequestResponse dict
        """
        if not isinstance(client_key_id, str) or not client_key_id or \
                len(client_key_id) > _MAX_SEGMENT or \
                _CONTROL_RE.search(client_key_id):
            raise errors.CAValueError("invalid client key id")
        if data_type != constants.KEY_DATA_TYPE_PASSPHRASE:
            raise errors.CAValueError("unsupported KRA data type: %r"
                                      % (data_type,))
        wrapped_data = _validate_bytes(wrapped_data, 'encrypted data',
                                       MAX_KRA_PAYLOAD)
        session = _validate_bytes(trans_wrapped_session_key,
                                  'wrapped session key', 8192)
        nonce_iv = _validate_bytes(nonce_iv, 'nonce IV', 64)
        try:
            algorithm_oid = constants.oid_to_brace(
                constants.brace_to_oid(algorithm_oid))
        except ValueError:
            raise errors.CAValueError("invalid algorithm OID: %r"
                                      % (algorithm_oid,)) from None
        attributes = [
            ('clientKeyID', client_key_id),
            ('dataType', data_type),
            ('wrappedPrivateData', _b64(wrapped_data)),
            ('transWrappedSessionKey', _b64(session)),
            ('algorithmOID', algorithm_oid),
            ('symmetricAlgorithmParams', _b64(nonce_iv)),
        ]
        body = {
            'Attributes': {'Attribute': [{'name': n, 'value': v}
                                         for n, v in attributes]},
            'ClassName': constants.CLASS_KEY_ARCHIVAL_REQUEST,
        }
        data = self._json('POST', self._kra('/agent/keyrequests'),
                          json_body=body)
        return data if isinstance(data, dict) else {}

    def retrieve_key(self, key_id, trans_wrapped_session_key,
                     payload_wrapping_name=None,
                     payload_encryption_oid=None):
        """``POST /kra/<api>/agent/keys/retrieve`` -> KeyData dict.

        :param payload_wrapping_name: ``AES/CBC/PKCS5Padding`` or
            ``DES3/CBC/Pad``; default from :meth:`kra_keyset`
        :param payload_encryption_oid: payload OID; default from the keyset
            (the 4.13.4 vault plugin overrides only this one)
        :returns: KeyData dict (``wrappedPrivateData``, ``nonceData``,
            ``encryptAlgorithmOID``, ``type``)
        """
        key_segment = _id_segment(key_id, 'key id')
        session = _validate_bytes(trans_wrapped_session_key,
                                  'wrapped session key', 8192)
        if payload_wrapping_name is None or payload_encryption_oid is None:
            oid, wrap_name = keyset_parameters(self.kra_keyset())
            payload_wrapping_name = payload_wrapping_name or wrap_name
            payload_encryption_oid = payload_encryption_oid or oid
        if payload_wrapping_name not in (WRAP_AES_CBC_PAD, WRAP_DES3_CBC_PAD):
            raise errors.CAValueError("invalid payload wrapping name: %r"
                                      % (payload_wrapping_name,))
        try:
            payload_encryption_oid = constants.oid_to_brace(
                constants.brace_to_oid(payload_encryption_oid))
        except ValueError:
            raise errors.CAValueError("invalid payload OID: %r"
                                      % (payload_encryption_oid,)) from None
        attributes = [
            ('transWrappedSessionKey', _b64(session)),
            ('keyId', key_segment),
            ('payloadWrappingName', payload_wrapping_name),
            ('payloadEncryptionOID', payload_encryption_oid),
        ]
        body = {
            'Attributes': {'Attribute': [{'name': n, 'value': v}
                                         for n, v in attributes]},
            'ClassName': constants.CLASS_KEY_RECOVERY_REQUEST,
        }
        return self._json_dict('POST', self._kra('/agent/keys/retrieve'),
                               json_body=body)

    def _session_scheme(self, transport_cert, session_key, use_oaep):
        """Wrap the session key; PKCS#1 v1.5 falls back to OAEP when the
        local crypto refuses it (FIPS), like ipaclient."""
        if use_oaep:
            return SESSION_KEY_OAEP, wrap_session_key(
                transport_cert, session_key, SESSION_KEY_OAEP)
        try:
            return SESSION_KEY_PKCS1, wrap_session_key(
                transport_cert, session_key, SESSION_KEY_PKCS1)
        except (ValueError, TypeError, CryptographyInternalError) as e:
            if isinstance(e, errors.CAValueError):
                raise
            logger.debug("PKCS#1 v1.5 unavailable (%s), using OAEP", e)
            return SESSION_KEY_OAEP, wrap_session_key(
                transport_cert, session_key, SESSION_KEY_OAEP)

    def archive_data(self, client_key_id, data, use_oaep=None):
        """Wrap *data* client side and archive it (pki ``archive_key``).

        A fresh session key and IV of the effective keyset encrypt *data*;
        the session key is wrapped with the transport certificate, RSA
        PKCS#1 v1.5 first (what Dogtag accepts by default) and RSA-OAEP when
        ``use_oaep`` is true. With ``use_oaep=None`` a server-side unwrap
        failure (HTTP 500) of the PKCS#1 v1.5 key is retried once with OAEP
        (ng KRAs accept both, Dogtag only what ``keyWrap.useOAEP`` selects).

        :returns: KeyRequestResponse dict
        """
        data = _validate_bytes(data, 'data', MAX_KRA_PAYLOAD - 4096)
        oid, _wrap_name = keyset_parameters(self.kra_keyset())
        transport = self.get_transport_cert()

        def attempt(oaep):
            session_key = generate_session_key(oid)
            nonce_iv = generate_nonce_iv(oid)
            scheme, wrapped = self._session_scheme(transport, session_key,
                                                   oaep)
            encrypted = encrypt_payload(data, session_key, nonce_iv, oid)
            return scheme, self.archive_encrypted_data(
                client_key_id, constants.KEY_DATA_TYPE_PASSPHRASE, encrypted,
                wrapped, oid, nonce_iv)

        try:
            return attempt(bool(use_oaep))[1]
        except errors.PKIException as e:
            if use_oaep is not None or e.code != 500 or \
                    isinstance(e, HTTPStatusError):
                raise
            logger.debug("Archival with a PKCS#1 v1.5 session key failed "
                         "(%s), retrying with OAEP", e)
            return attempt(True)[1]

    def retrieve_data(self, key_id, use_oaep=None):
        """Retrieve and decrypt a passphrase record (pki ``retrieve_key``).

        Session key scheme selection and retry as in :meth:`archive_data`.

        :returns: the archived bytes
        """
        oid, wrap_name = keyset_parameters(self.kra_keyset())
        transport = self.get_transport_cert()

        def attempt(oaep):
            session_key = generate_session_key(oid)
            _scheme, wrapped = self._session_scheme(transport, session_key,
                                                    oaep)
            key_data = self.retrieve_key(key_id, wrapped, wrap_name, oid)
            encrypted = _b64decode(key_data.get('wrappedPrivateData'),
                                   'wrappedPrivateData')
            nonce = _b64decode(key_data.get('nonceData'), 'nonceData')
            payload_oid = _oid_from_jss_algorithm(
                key_data.get('encryptAlgorithmOID'), oid)
            if payload_oid != oid:
                raise ResponseError("KRA encrypted the payload with %s"
                                    % key_data.get('encryptAlgorithmOID'))
            return decrypt_payload(encrypted, session_key, nonce, oid)

        try:
            return attempt(bool(use_oaep))
        except (errors.PKIException, errors.DecryptionError) as e:
            if use_oaep is not None or isinstance(e, HTTPStatusError) or \
                    (isinstance(e, errors.PKIException) and e.code != 500):
                raise
            logger.debug("Retrieval with a PKCS#1 v1.5 session key failed "
                         "(%s), retrying with OAEP", e)
            return attempt(True)

    # -- ACME administration and legacy servlets ----------------------------

    def acme_enable(self):
        """``POST /acme/enable``."""
        self._json('POST', '/acme/enable')

    def acme_disable(self):
        """``POST /acme/disable``."""
        self._json('POST', '/acme/disable')

    def acme_status(self):
        """True if ``GET /acme/directory`` answers 200, False on 503.

        Other statuses are logged and reported as False
        (``ipapython.dogtag.acme_status``); transport failures raise.
        """
        try:
            self._send('GET', '/acme/directory', headers={'Accept': '*/*'})
        except errors.PKIException as e:
            if e.code != 503:
                logger.error('ACME status request returned %d', e.code)
            return False
        return True

    def _xml(self, method, path, body=None, headers=None):
        hdrs = {'Accept': '*/*'}
        if headers:
            hdrs.update(headers)
        reply = self._send(method, path, body=body, headers=hdrs)
        if len(reply.content) > MAX_XML_SIZE or \
                _XML_FORBIDDEN_RE.search(reply.content):
            raise ResponseError("unacceptable XML response from %s"
                                % reply.url, url=reply.url)
        return reply

    @staticmethod
    def _xml_root(content, url):
        try:
            return ElementTree.fromstring(content)
        except ElementTree.ParseError as e:
            raise ResponseError("invalid XML response from %s: %s"
                                % (url, e), url=url) from None

    @staticmethod
    def _xml_text(node):
        return ''.join(node.itertext()).strip()

    def update_crl(self, wait=True):
        """``POST /ca/agent/ca/updateCRL`` (form, XML reply).

        Uses ``self.port`` (8443 for a Dogtag peer, where 443 is not
        proxied; ng serves it on 443).

        :param wait: bool or ``'true'``/``'false'``
        :returns: dict with the header members present among
            ``crlIssuingPoint``, ``crlUpdate`` and ``crlPublished``
        :raises CMSError: when the servlet reports a failure
        """
        body = urllib.parse.urlencode((
            ('crlIssuingPoint', constants.MASTER_CRL_ID),
            ('waitForUpdate', _bool_text(wait, 'wait')),
            ('xml', 'true'),
        ))
        reply = self._xml('POST', '/ca/agent/ca/updateCRL',
                          body=body.encode('ascii'),
                          headers={'Content-Type': CONTENT_FORM})
        root = self._xml_root(reply.content, reply.url)
        status = CMS_STATUS_SUCCESS
        node = root.find('fixed/requestStatus')
        if node is not None:
            try:
                status = int(self._xml_text(node))
            except ValueError:
                raise ResponseError("invalid requestStatus in %s"
                                    % reply.url) from None
        details = root.find('fixed/errorDetails')
        detail_text = self._xml_text(details) if details is not None else ''
        if detail_text and status not in (CMS_STATUS_ERROR,
                                          CMS_STATUS_EXCEPTION):
            status = CMS_STATUS_ERROR
        if status != CMS_STATUS_SUCCESS:
            error_string = detail_text or None
            unexpected = root.find('fixed/unexpectedError')
            if unexpected is not None:
                error_string = self._xml_text(unexpected)
            authority = root.find('fixed/authorityName')
            raise CMSError(
                status, error_string,
                [self._xml_text(n)
                 for n in root.findall('records/record/errorDescription')],
                self._xml_text(authority) if authority is not None else None)
        result = {}
        for name in ('crlIssuingPoint', 'crlUpdate', 'crlPublished'):
            node = root.find('header/%s' % name)
            if node is not None:
                result[name] = self._xml_text(node)
        return result

    def get_status(self, subsystem='ca'):
        """Return ``Response.Status`` of ``/<subsystem>/admin/<subsystem>/
        getStatus`` (JSON, or ``XMLResponse/Status`` from old servers)."""
        if subsystem not in ('ca', 'kra'):
            raise errors.CAValueError("invalid subsystem: %r" % (subsystem,))
        reply = self._xml('GET', '/%s/admin/%s/getStatus'
                          % (subsystem, subsystem))
        content = reply.content.strip()
        if content[:1] == b'{':
            data = _decode_json(content, reply.url)
            try:
                status = data['Response']['Status']
            except (KeyError, TypeError):
                raise ResponseError("invalid getStatus response from %s"
                                    % reply.url) from None
        else:
            root = self._xml_root(content, reply.url)
            node = root if root.tag == 'XMLResponse' else \
                root.find('XMLResponse')
            node = node.find('Status') if node is not None else None
            if node is None:
                raise ResponseError("invalid getStatus response from %s"
                                    % reply.url)
            status = self._xml_text(node)
        if not isinstance(status, str):
            raise ResponseError("invalid getStatus response from %s"
                                % reply.url)
        return status

    def get_cert_chain(self):
        """Return the DER certificates of ``/ca/ee/ca/getCertChain``."""
        reply = self._xml('GET', '/ca/ee/ca/getCertChain')
        content = reply.content.strip()
        if content[:1] == b'{':
            data = _decode_json(content, reply.url)
            try:
                chain = data['Response']['ChainBase64']
            except (KeyError, TypeError):
                raise ResponseError("invalid getCertChain response from %s"
                                    % reply.url) from None
        else:
            root = self._xml_root(content, reply.url)
            node = root.find('.//ChainBase64')
            if node is None:
                raise ResponseError("invalid getCertChain response from %s"
                                    % reply.url)
            chain = self._xml_text(node)
        der = _b64decode(chain, 'ChainBase64')
        try:
            certs = x509.pkcs7_to_certs(der, x509.DER)
        except ValueError as e:
            raise ResponseError("invalid PKCS#7 chain from %s: %s"
                                % (reply.url, e)) from None
        return [c.public_bytes(x509.Encoding.DER) for c in certs]


# ---------------------------------------------------------------------------
# Error mapping to ipalib.errors (identical to 4.13.4)
# ---------------------------------------------------------------------------

def _message(exc):
    if isinstance(exc, errors.CAError):
        return exc.message
    return str(exc)


def cms_error(err_msg=None, detail=None):
    """``ra.raise_certificate_operation_error`` of 4.13.4 (returned)."""
    if err_msg is None:
        err_msg = _('Unable to communicate with CMS')
    if detail is not None:
        err_msg = u'%s (%s)' % (err_msg, detail)
    if detail == 404:
        return ipa_errors.NotFound(reason=err_msg)
    return ipa_errors.CertificateOperationError(error=err_msg)


def operation_error(exc):
    """``APIClient.raise_certificate_operation_exception`` of 4.13.4.

    Only these exact classes become NotFound (``type(exc) in (...)``);
    their subclasses (certificate, key, request not found) do not.
    """
    message = _message(exc)
    if type(exc) in (errors.ProfileNotFoundException,
                     errors.BadRequestException,
                     errors.ResourceNotFoundException):
        return ipa_errors.NotFound(reason=message)
    return ipa_errors.CertificateOperationError(error=message)


def _login_error(exc, message):
    if isinstance(exc, errors.PKIException):
        if exc.code == 401:
            return ipa_errors.RemoteRetrieveError(
                reason=_("PKI API login failed: invalid authentication"))
        return ipa_errors.RemoteRetrieveError(
            reason=getattr(exc, 'http_message', None) or message)
    return ipa_errors.RemoteRetrieveError(reason=message)


def _profile_state_error(exc, message):
    if isinstance(exc, errors.ConflictingOperationException):
        return ipa_errors.RemoteRetrieveError(reason=message)
    return operation_error(exc)


def _rule_get_certificate(exc, message):
    if isinstance(exc, errors.CertNotFoundException):
        return ipa_errors.NotFound(reason=message)
    return cms_error(detail="Failed to retrieve certificate: %s" % message)


def _rule_revoke(exc, message):
    if isinstance(exc, errors.BadRequestException):
        # Dogtag reports "certificate #<hex> has already been revoked"
        return cms_error(detail=message.replace('#', '0x'))
    return cms_error(detail=message)


def _rule_off_hold(exc, message):
    if isinstance(exc, errors.CertNotFoundException):
        return ipa_errors.NotFound(reason=message)
    return ipa_errors.CertificateOperationError(error=message)


def _rule_request_status(exc, message):
    if isinstance(exc, errors.RequestNotFoundException):
        return ipa_errors.NotFound(reason=message)
    if isinstance(exc, errors.PKIException):
        # 4.13.4: requests.HTTPError -> "<message> (<status>)", 404 NotFound
        return cms_error(err_msg=message, detail=exc.code)
    return cms_error(detail=message)


def _rule_update_crl(exc, message):
    if isinstance(exc, errors.CAConnectionError):
        return ipa_errors.NetworkError(uri=getattr(exc, 'url', ''),
                                       error=message)
    if isinstance(exc, errors.PKIException):
        return cms_error(detail=exc.code)
    if isinstance(exc, CMSError):
        return cms_error(err_msg=cms_request_status_to_string(
            exc.request_status), detail=exc.error_string)
    return cms_error(detail=message)


def _rule_security_domain(exc, message):
    return ipa_errors.RemoteRetrieveError(
        reason=getattr(exc, 'http_message', None) or message)


def _rule_kra_archive(exc, message):
    if isinstance(exc, errors.CAConnectionError):
        return ipa_errors.NetworkError(uri=getattr(exc, 'url', ''),
                                       error=message)
    return ipa_errors.EncodingError(
        message=_("Unable to archive key: %s") % message)


def _rule_kra_retrieve(exc, message):
    if isinstance(exc, errors.CAConnectionError):
        return ipa_errors.NetworkError(uri=getattr(exc, 'url', ''),
                                       error=message)
    return ipa_errors.EncodingError(
        message=_("Unable to retrieve key: %s") % message)


def _rule_remote(exc, message):
    if isinstance(exc, errors.ResourceNotFoundException):
        return ipa_errors.NotFound(reason=message)
    return ipa_errors.RemoteRetrieveError(reason=message)


def _rule_default(exc, message):
    if isinstance(exc, errors.ResourceNotFoundException):
        return ipa_errors.NotFound(reason=message)
    if isinstance(exc, errors.CAConnectionError):
        return ipa_errors.NetworkError(uri=getattr(exc, 'url', ''),
                                       error=message)
    return ipa_errors.CertificateOperationError(error=message)


def _const(factory):
    return lambda exc, message: factory(message)


_RULES = {
    # APIClient.__enter__ / pki AccountClient
    'login': _login_error,
    'kra_login': _login_error,
    # ra (rabase)
    'check_request_status': _rule_request_status,
    'get_certificate': _rule_get_certificate,
    'request_certificate': _const(
        lambda m: ipa_errors.CertificateOperationError(error=m)),
    'revoke_certificate': _rule_revoke,
    'take_certificate_off_hold': _rule_off_hold,
    'find': _const(lambda m: ipa_errors.CertificateOperationError(error=m)),
    'updateCRL': _rule_update_crl,
    'get_pki_version': _const(lambda m: cms_error(detail=m)),
    # ra_certprofile
    'create_profile': _profile_state_error,
    'enable_profile': _profile_state_error,
    'disable_profile': _profile_state_error,
    'read_profile': lambda exc, message: operation_error(exc),
    'update_profile': lambda exc, message: operation_error(exc),
    'delete_profile': lambda exc, message: operation_error(exc),
    'list_profiles': lambda exc, message: operation_error(exc),
    # ra_lightweight_ca
    'create_ca': lambda exc, message: operation_error(exc),
    'read_ca': lambda exc, message: operation_error(exc),
    'read_ca_cert': lambda exc, message: operation_error(exc),
    'read_ca_chain': lambda exc, message: operation_error(exc),
    'enable_ca': lambda exc, message: operation_error(exc),
    'disable_ca': lambda exc, message: operation_error(exc),
    'delete_ca': lambda exc, message: operation_error(exc),
    # ra_securitydomain
    'delete_domain': _rule_security_domain,
    # kra / vault
    'get_transport_cert': _rule_remote,
    'list_keys': _rule_remote,
    'modify_key_status': _rule_remote,
    'archive_key': _rule_kra_archive,
    'retrieve_key': _rule_kra_retrieve,
}


def ipa_error(exc, operation):
    """Map a client exception to the ``ipalib.errors`` 4.13.4 raises.

    Operations are the backend method names (``'get_certificate'``,
    ``'revoke_certificate'``, ``'create_profile'``, ``'read_ca'``,
    ``'delete_domain'``, ``'archive_key'``, ...), plus ``'login'`` and
    ``'kra_login'``. Unknown operations use the generic rule of the design
    (not found -> NotFound, transport -> NetworkError, other ->
    CertificateOperationError).

    Per operation the 4.13.4 rules are reproduced (``AN/dogtag-api-
    contract.md`` 7.3): login failures -> RemoteRetrieveError (401 ->
    ``PKI API login failed: invalid authentication``), profile 409 ->
    RemoteRetrieveError, profile/LWCA ``ProfileNotFound``/``BadRequest``/
    ``ResourceNotFound`` -> NotFound, KRA archive/retrieve ->
    EncodingError, ``updateCRL`` transport -> NetworkError, other ->
    CertificateOperationError(error=<Message>); ``#`` in revoke messages
    becomes ``0x``.

    :param exc: exception raised by :class:`DogtagClient` (any exception
        is accepted)
    :param operation: short name used in messages and to select the rule
    :returns: an ``ipalib.errors.PublicError`` instance (not raised)
    """
    if not isinstance(operation, str) or not operation:
        raise errors.CAValueError("invalid operation: %r" % (operation,))
    if isinstance(exc, ipa_errors.PublicError):
        return exc
    rule = _RULES.get(operation, _rule_default)
    return rule(exc, _message(exc))
