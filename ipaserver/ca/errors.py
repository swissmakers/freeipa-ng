#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Exception hierarchy of the native CA.

Three families (``doc/ng/ca-design.md`` section 7.2):

* internal errors (:class:`StorageError`, :class:`TokenError`, ...) raised
  by the infrastructure layers;
* Dogtag wire errors (:class:`PKIException` and subclasses) carrying the
  Dogtag Java ``ClassName`` and HTTP status, serialised to the Dogtag JSON
  error body by the web layer and parsed back by ``client.py``;
* ACME problem documents (:class:`ACMEProblem` and subclasses, RFC 8555).
"""

import json
import logging

logger = logging.getLogger(__name__)

_MAX_MESSAGE = 1024


def _clip(text, limit=_MAX_MESSAGE):
    """Return *text* as str, truncated to *limit* characters."""
    if text is None:
        return ''
    if isinstance(text, bytes):
        text = text.decode('utf-8', 'replace')
    text = str(text)
    if len(text) > limit:
        return text[:limit - 3] + '...'
    return text


class CAError(Exception):
    """Base class of every exception raised by ``ipaserver.ca``."""

    def __init__(self, message='', *args):
        super().__init__(message, *args)
        self.message = _clip(message)

    def __str__(self):
        return self.message


# ---------------------------------------------------------------------------
# Internal errors
# ---------------------------------------------------------------------------

class CAValueError(CAError, ValueError):
    """Invalid argument passed to a CA function."""


class ConfigError(CAError):
    """Invalid or unreadable ``ipa-ca.conf``."""

    def __init__(self, message, section=None, key=None):
        super().__init__(message)
        self.section = section
        self.key = key


class CodecError(CAError, ValueError):
    """An LDAP value cannot be encoded or decoded in Dogtag format."""


class ASN1Error(CAError, ValueError):
    """Malformed or unsupported ASN.1/DER input."""


class StorageError(CAError):
    """Generic LDAP storage failure."""


class EntryNotFound(StorageError):
    """The requested LDAP entry does not exist."""


class EntryExists(StorageError):
    """An LDAP entry with the same DN already exists."""


class ConcurrentModification(StorageError):
    """A compare-and-swap style modification lost a race."""


class StorageUnavailable(StorageError):
    """LDAP is not reachable or timed out (maps to HTTP 503)."""


class StorageLimitExceeded(StorageError):
    """A size or time limit was exceeded."""


class TokenError(CAError):
    """Generic PKCS#11 token failure."""


class TokenNotReady(TokenError):
    """The token is not initialised in this process (maps to HTTP 503)."""


class TokenLoginError(TokenError):
    """The token PIN is missing, unreadable or wrong."""


class KeyNotFound(TokenError):
    """No key or certificate with the requested nickname."""


class MechanismNotSupported(TokenError):
    """The token does not support the requested PKCS#11 mechanism."""


class PKCS11Error(TokenError):
    """A PKCS#11 function returned an error code."""

    def __init__(self, rv, function, rv_name=None):
        self.rv = rv
        self.function = function
        self.rv_name = rv_name or '0x%08x' % rv
        super().__init__('%s failed: %s' % (function, self.rv_name))


class CryptoError(CAError):
    """Generic cryptographic failure."""


class SignatureVerificationError(CryptoError):
    """A signature produced or received does not verify."""


class DecryptionError(CryptoError):
    """Decryption or unwrapping failed (message is deliberately uniform)."""

    def __init__(self, message='Decryption failed'):
        super().__init__(message)


class ProfileError(CAError):
    """Generic certificate profile failure."""


class ProfileSyntaxError(ProfileError):
    """A profile text or parameter is malformed."""


class UnsupportedProfileClass(ProfileError):
    """A profile references a class the native CA does not implement."""

    def __init__(self, profile_id, class_id, reason='not supported'):
        self.profile_id = profile_id
        self.class_id = class_id
        self.reason = reason
        super().__init__(
            'Profile %s uses unsupported class %s (%s)'
            % (profile_id, class_id, reason))


class PolicyRejected(ProfileError):
    """A profile default or constraint rejected the request."""

    def __init__(self, message, policy_id=None):
        super().__init__(message)
        self.policy_id = policy_id


class PolicyDeferred(ProfileError):
    """The request needs agent approval (stays pending)."""


class CustodiaError(CAError):
    """Custodia key export/import failure."""


class NotSupported(CAError):
    """The requested feature is deliberately not implemented."""


class CAConnectionError(CAError):
    """Network failure talking to a CA (used by ``client.py``)."""


# ---------------------------------------------------------------------------
# Dogtag wire errors
# ---------------------------------------------------------------------------

#: ClassName -> exception class (filled by the class definitions below)
EXCEPTION_CLASSES = {}


def _register(cls):
    EXCEPTION_CLASSES[cls.class_name] = cls
    return cls


@_register
class PKIException(CAError):
    """Dogtag ``com.netscape.certsrv.base.PKIException`` (HTTP 500).

    :param message: Dogtag ``Message``
    :param attributes: list of ``(name, value)`` pairs or a dict, sent as
        ``Attributes.Attribute``
    :param code: HTTP status override (default: the class status)
    :param class_name: received ``ClassName`` (only used for errors parsed
        from a response with an unknown class)
    """

    class_name = 'com.netscape.certsrv.base.PKIException'
    code = 500

    def __init__(self, message='', attributes=None, code=None,
                 class_name=None):
        super().__init__(message)
        if code is not None:
            if isinstance(code, bool) or not isinstance(code, int) or \
                    not 100 <= code <= 599:
                raise CAValueError("invalid HTTP status: %r" % (code,))
            self.code = code
        if class_name is not None:
            self.class_name = class_name
        if attributes is None:
            attributes = []
        elif isinstance(attributes, dict):
            attributes = sorted(attributes.items())
        self.attributes = [(str(k), _clip(v)) for k, v in attributes]

    @property
    def wire_class_name(self):
        """``ClassName`` to emit: own name if the 11.9 client maps it."""
        if self.class_name in MAPPED_CLASS_NAMES:
            return self.class_name
        return PKIException.class_name

    def to_dict(self):
        """Return the Dogtag JSON error body as a dict."""
        return {
            'Attributes': {
                'Attribute': [{'name': k, 'value': v}
                              for k, v in self.attributes],
            },
            'ClassName': self.wire_class_name,
            'Code': self.code,
            'Message': self.message,
        }

    def to_json(self, pretty=False):
        """Return the Dogtag JSON error body as UTF-8 bytes."""
        if pretty:
            text = json.dumps(self.to_dict(), indent=2, sort_keys=True)
        else:
            text = json.dumps(self.to_dict(), separators=(',', ':'),
                              sort_keys=True)
        return text.encode('utf-8')

    @classmethod
    def from_dict(cls, data, status=None):
        """Build the exception registered for ``data['ClassName']``."""
        return pki_exception_from_body(status, data)

    def __repr__(self):
        return '%s(%r, code=%r)' % (type(self).__name__, self.message,
                                    self.code)


@_register
class BadRequestException(PKIException):
    """HTTP 400."""
    class_name = 'com.netscape.certsrv.base.BadRequestException'
    code = 400


@_register
class UnauthorizedException(PKIException):
    """HTTP 401 (not mapped by the 11.9 client)."""
    class_name = 'com.netscape.certsrv.base.UnauthorizedException'
    code = 401


@_register
class ForbiddenException(PKIException):
    """HTTP 403."""
    class_name = 'com.netscape.certsrv.base.ForbiddenException'
    code = 403


@_register
class ResourceNotFoundException(PKIException):
    """HTTP 404."""
    class_name = 'com.netscape.certsrv.base.ResourceNotFoundException'
    code = 404


@_register
class CertNotFoundException(ResourceNotFoundException):
    """HTTP 404, unknown certificate."""
    class_name = 'com.netscape.certsrv.cert.CertNotFoundException'


@_register
class RequestNotFoundException(ResourceNotFoundException):
    """HTTP 404, unknown request."""
    class_name = 'com.netscape.certsrv.request.RequestNotFoundException'


@_register
class ProfileNotFoundException(ResourceNotFoundException):
    """HTTP 404, unknown profile."""
    class_name = 'com.netscape.certsrv.profile.ProfileNotFoundException'


@_register
class KeyNotFoundException(ResourceNotFoundException):
    """HTTP 404, unknown KRA key."""
    class_name = 'com.netscape.certsrv.key.KeyNotFoundException'


@_register
class UserNotFoundException(ResourceNotFoundException):
    """HTTP 404, unknown user."""
    class_name = 'com.netscape.certsrv.base.UserNotFoundException'


@_register
class GroupNotFoundException(ResourceNotFoundException):
    """HTTP 404, unknown group."""
    class_name = 'com.netscape.certsrv.group.GroupNotFoundException'


@_register
class RequestNotAcceptable(PKIException):
    """HTTP 406 (not mapped by the 11.9 client)."""
    class_name = 'com.netscape.certsrv.base.RequestNotAcceptable'
    code = 406


@_register
class ConflictingOperationException(PKIException):
    """HTTP 409."""
    class_name = 'com.netscape.certsrv.base.ConflictingOperationException'
    code = 409


@_register
class HTTPGoneException(PKIException):
    """HTTP 410."""
    class_name = 'com.netscape.certsrv.base.HTTPGoneException'
    code = 410


@_register
class UnsupportedMediaType(PKIException):
    """HTTP 415 (not mapped by the 11.9 client)."""
    class_name = 'com.netscape.certsrv.base.UnsupportedMediaType'
    code = 415


@_register
class ServiceUnavailableException(PKIException):
    """HTTP 503 (not mapped by the 11.9 client)."""
    class_name = 'com.netscape.certsrv.base.ServiceUnavailableException'
    code = 503


#: ClassNames the python3-idm-pki 11.9 client maps to exceptions
#: (pki/__init__.py EXCEPTION_MAPPINGS). Anything else makes the decorated
#: client method silently return None, so ng never emits other names.
MAPPED_CLASS_NAMES = frozenset((
    BadRequestException.class_name,
    ConflictingOperationException.class_name,
    ForbiddenException.class_name,
    HTTPGoneException.class_name,
    ResourceNotFoundException.class_name,
    CertNotFoundException.class_name,
    GroupNotFoundException.class_name,
    KeyNotFoundException.class_name,
    ProfileNotFoundException.class_name,
    RequestNotFoundException.class_name,
    UserNotFoundException.class_name,
    PKIException.class_name,
))


def pki_exception_from_body(status, body, content_type=None):
    """Turn an HTTP error response into a :class:`PKIException`.

    :param status: HTTP status code (int) or None
    :param body: response body (bytes, str or an already decoded dict)
    :param content_type: response Content-Type (informational)
    :returns: an instance of the class registered for ``ClassName``; an
        unknown or missing ``ClassName`` yields a plain :class:`PKIException`
        that keeps the received name and status. Never returns None.
    """
    data = body
    if isinstance(body, (bytes, str)):
        text = body.decode('utf-8', 'replace') if isinstance(body, bytes) \
            else body
        try:
            data = json.loads(text) if text.strip() else None
        except ValueError:
            data = None
        if not isinstance(data, dict):
            code = status if isinstance(status, int) and \
                100 <= status <= 599 else 500
            return PKIException(_clip(text.strip()) or
                                'HTTP error %s' % status, code=code)
    if not isinstance(data, dict):
        code = status if isinstance(status, int) and \
            100 <= status <= 599 else 500
        return PKIException('HTTP error %s' % status, code=code)

    class_name = data.get('ClassName')
    message = data.get('Message') or ''
    attributes = []
    attrs = data.get('Attributes')
    if isinstance(attrs, dict):
        items = attrs.get('Attribute') or []
        if isinstance(items, dict):
            items = [items]
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict) and 'name' in item:
                    attributes.append((item.get('name'),
                                       item.get('value', '')))
    code = data.get('Code')
    if isinstance(code, bool) or not isinstance(code, int) or \
            not 100 <= code <= 599:
        code = status if isinstance(status, int) and \
            100 <= status <= 599 else None

    cls = EXCEPTION_CLASSES.get(class_name)
    if cls is None:
        return PKIException(message, attributes=attributes, code=code or 500,
                            class_name=class_name or PKIException.class_name)
    return cls(message, attributes=attributes, code=code)


def to_pki_exception(exc):
    """Map any exception to the Dogtag wire exception the web layer sends.

    Internal details are not exposed; callers log the original exception.
    """
    if isinstance(exc, PKIException):
        return exc
    if isinstance(exc, (StorageUnavailable, TokenNotReady)):
        return ServiceUnavailableException(
            'Service temporarily unavailable')
    if isinstance(exc, (CAValueError, CodecError, ASN1Error)):
        return BadRequestException(str(exc))
    if isinstance(exc, ProfileError):
        return BadRequestException(str(exc))
    if isinstance(exc, NotSupported):
        return BadRequestException(str(exc))
    return PKIException('Internal server error')


# ---------------------------------------------------------------------------
# ACME problems (RFC 8555 section 6.7)
# ---------------------------------------------------------------------------

ACME_ERROR_PREFIX = 'urn:ietf:params:acme:error:'

#: problem type -> class (filled below)
ACME_PROBLEM_CLASSES = {}


class ACMEProblem(CAError):
    """RFC 8555 problem document.

    :param detail: human readable detail
    :param status: HTTP status (default: the class status)
    :param subproblems: list of :class:`ACMEProblem`
    :param identifier: ``{'type': 'dns', 'value': ...}`` for subproblems
    :param algorithms: JWS algorithm names the server accepts, sent as the
        ``algorithms`` member of a ``badSignatureAlgorithm`` problem
        (RFC 8555 6.2)
    """

    problem_type = 'serverInternal'
    status = 500

    def __init__(self, detail='', status=None, subproblems=(),
                 identifier=None, algorithms=None):
        super().__init__(detail)
        self.detail = self.message
        if status is not None:
            if isinstance(status, bool) or not isinstance(status, int) or \
                    not 400 <= status <= 599:
                raise CAValueError("invalid HTTP status: %r" % (status,))
            self.status = status
        for sub in subproblems:
            if not isinstance(sub, ACMEProblem):
                raise CAValueError("subproblems must be ACMEProblem")
        self.subproblems = list(subproblems)
        if identifier is not None and not isinstance(identifier, dict):
            raise CAValueError("identifier must be a dict")
        self.identifier = identifier
        if algorithms is not None:
            if isinstance(algorithms, str) or not all(
                    isinstance(a, str) and a for a in algorithms):
                raise CAValueError("algorithms must be a list of names")
            algorithms = list(algorithms)
        self.algorithms = algorithms

    @property
    def type_urn(self):
        """Full ``urn:ietf:params:acme:error:<type>``."""
        return ACME_ERROR_PREFIX + self.problem_type

    def to_dict(self):
        """Return the problem document as a dict."""
        result = {'type': self.type_urn, 'detail': self.detail,
                  'status': self.status}
        if self.subproblems:
            result['subproblems'] = [s.to_dict() for s in self.subproblems]
        if self.identifier is not None:
            result['identifier'] = dict(self.identifier)
        if self.algorithms:
            result['algorithms'] = [str(a) for a in self.algorithms]
        return result

    def to_json(self):
        """Return the problem document as UTF-8 JSON bytes."""
        return json.dumps(self.to_dict(), sort_keys=True).encode('utf-8')

    @classmethod
    def from_dict(cls, data):
        """Rebuild a problem from a document (unknown types -> base)."""
        if not isinstance(data, dict):
            raise CAValueError("problem document must be a dict")
        ptype = data.get('type') or ''
        if ptype.startswith(ACME_ERROR_PREFIX):
            ptype = ptype[len(ACME_ERROR_PREFIX):]
        klass = ACME_PROBLEM_CLASSES.get(ptype, ACMEProblem)
        status = data.get('status')
        if isinstance(status, bool) or not isinstance(status, int) or \
                not 400 <= status <= 599:
            status = None
        subs = [cls.from_dict(s) for s in data.get('subproblems') or []
                if isinstance(s, dict)]
        identifier = data.get('identifier')
        if not isinstance(identifier, dict):
            identifier = None
        algorithms = data.get('algorithms')
        if not isinstance(algorithms, list) or not all(
                isinstance(a, str) and a for a in algorithms):
            algorithms = None
        return klass(data.get('detail') or '', status=status,
                     subproblems=subs, identifier=identifier,
                     algorithms=algorithms)


def _acme(name, problem_type, status):
    cls = type(name, (ACMEProblem,), {
        'problem_type': problem_type,
        'status': status,
        '__doc__': 'ACME ``%s`` problem (HTTP %d).' % (problem_type,
                                                       status),
    })
    ACME_PROBLEM_CLASSES[problem_type] = cls
    return cls


ACME_PROBLEM_CLASSES['serverInternal'] = ACMEProblem
AccountDoesNotExist = _acme('AccountDoesNotExist', 'accountDoesNotExist',
                            400)
AlreadyRevoked = _acme('AlreadyRevoked', 'alreadyRevoked', 400)
BadCSR = _acme('BadCSR', 'badCSR', 400)
BadNonce = _acme('BadNonce', 'badNonce', 400)
BadPublicKey = _acme('BadPublicKey', 'badPublicKey', 400)
BadRevocationReason = _acme('BadRevocationReason', 'badRevocationReason',
                            400)
BadSignatureAlgorithm = _acme('BadSignatureAlgorithm',
                              'badSignatureAlgorithm', 400)
CAAProblem = _acme('CAAProblem', 'caa', 403)
CompoundProblem = _acme('CompoundProblem', 'compound', 403)
ConnectionProblem = _acme('ConnectionProblem', 'connection', 400)
DNSProblem = _acme('DNSProblem', 'dns', 400)
ExternalAccountRequired = _acme('ExternalAccountRequired',
                                'externalAccountRequired', 400)
IncorrectResponse = _acme('IncorrectResponse', 'incorrectResponse', 400)
InvalidContact = _acme('InvalidContact', 'invalidContact', 400)
Malformed = _acme('Malformed', 'malformed', 400)
OrderNotReady = _acme('OrderNotReady', 'orderNotReady', 403)
RateLimited = _acme('RateLimited', 'rateLimited', 429)
RejectedIdentifier = _acme('RejectedIdentifier', 'rejectedIdentifier', 400)
ServerInternal = ACMEProblem
TLSProblem = _acme('TLSProblem', 'tls', 400)
Unauthorized = _acme('Unauthorized', 'unauthorized', 403)
UnsupportedContact = _acme('UnsupportedContact', 'unsupportedContact', 400)
UnsupportedIdentifier = _acme('UnsupportedIdentifier',
                              'unsupportedIdentifier', 400)
UserActionRequired = _acme('UserActionRequired', 'userActionRequired', 403)
