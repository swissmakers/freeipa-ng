#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ACME wire protocol: JWS/JWK (jwcrypto), nonces, directory, problems.

RFC 8555 message layer of the native CA, compatible with Dogtag 11.9
``pki-acme`` (``base/acme/src/main/java/org/dogtagpki/acme``) and hardened
as required by ``doc/ng/ca-design.md`` 9.7, 10.6 and 17.2:

* flattened JWS JSON serialization only, strict unpadded base64url,
  duplicate JSON members rejected, no unprotected header, no ``crit``;
* ``alg`` allow-list :data:`ALLOWED_JWS_ALGORITHMS`; the header ``alg``
  must match the key (RSA -> ``RS*``, P-256/384/521 -> ``ES256/384/512``,
  Ed25519 -> ``EdDSA``) and exactly that algorithm is handed to jwcrypto;
* account JWKs without private members, RSA 2048..8192 bits, EC points
  on the curve; ``[acme] dogtag_compatible_keys`` restricts new accounts
  to what Dogtag 11.9 verifies (RS256, ES256 on P-256);
* RFC 7638 thumbprints computed exactly like Dogtag (the account id);
* ``kid`` is host independent (last path segment of ``/acme/acct/<id>``),
  the ``url`` header must equal the request URL (scheme, path, query) on
  one of this server's host names;
* nonces are issued and consumed once in a host-local store
  (:class:`ipaserver.ca.acme.nonces.HostNonceStore`); a nonce of another
  server is ``badNonce`` and clients retry with the ``Replay-Nonce`` of
  the error response (RFC 8555 6.5).

Nothing here touches LDAP or the token; the module has no import side
effects. Owner: W1-acme.
"""

import base64
import binascii
import copy
import datetime
import hashlib
import hmac
import json
import logging
import re
import secrets
import string
import urllib.parse

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from jwcrypto import jwk as jwcrypto_jwk
from jwcrypto import jws as jwcrypto_jws

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import constants
from ipaserver.ca import errors

logger = logging.getLogger(__name__)

ALLOWED_JWS_ALGORITHMS = ('RS256', 'RS384', 'RS512', 'ES256', 'ES384',
                          'ES512', 'EdDSA')
#: what Dogtag 11.9 ACME verifies (ES256 only on P-256), design 10.6
DOGTAG_JWS_ALGORITHMS = ('RS256', 'ES256')
#: private JWK members that make a key unacceptable
JWK_PRIVATE_MEMBERS = frozenset(('d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'))

#: random octets of a nonce and of a challenge token (Dogtag: 128 bit)
NONCE_BYTES = 16
TOKEN_BYTES = 16
#: Dogtag ``randomAlphanumeric(10)`` ids of orders/authorizations/challenges
OBJECT_ID_LENGTH = 10
OBJECT_ID_ALPHABET = string.ascii_letters + string.digits

#: RSA account key bounds (design 10.6)
MIN_RSA_BITS = 2048
MAX_RSA_BITS = 8192
#: largest accepted RSA public exponent (bit length); real keys use 65537
MAX_RSA_EXPONENT_BITS = 64

#: key reference rules per endpoint (RFC 8555 6.2, 7.6; design 10.6, 17.4)
KEY_REFERENCE_JWK = 'jwk'
KEY_REFERENCE_KID = 'kid'
KEY_REFERENCE_ANY = 'any'
ENDPOINT_KEY_REFERENCE = {
    'new-account': KEY_REFERENCE_JWK,
    'revoke-cert': KEY_REFERENCE_ANY,
}
#: endpoints that are protected by a JWS (POST)
JWS_ENDPOINTS = frozenset((
    'new-account', 'acct', 'orders', 'new-order', 'order', 'finalize',
    'authz', 'chall', 'cert', 'revoke-cert',
))

_B64URL_RE = re.compile(r'\A[A-Za-z0-9_-]*\Z')
_NONCE_RE = re.compile(r'\A[A-Za-z0-9_-]{1,128}\Z')
_TOKEN_RE = re.compile(r'\A[A-Za-z0-9_-]{22,128}\Z')
#: RFC 7638 SHA-256 thumbprint: 32 octets -> 43 base64url characters
_ACCOUNT_ID_RE = re.compile(r'\A[A-Za-z0-9_-]{43}\Z')
_PATH_ID_RE = re.compile(r'\A[A-Za-z0-9_-]{1,128}\Z')
_LDH_LABEL_RE = re.compile(
    r'\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z')
_REL_RE = re.compile(r'\A[a-z][a-z0-9.-]{0,31}\Z')

_MAX_HEADER_VALUE = 2048
_MAX_DNS_NAME = 253
_MAX_SERIAL_OCTETS = 21

#: JWK members that enter the RFC 7638 thumbprint, per key type
_REQUIRED_MEMBERS = {
    'RSA': ('e', 'kty', 'n'),
    'EC': ('crv', 'kty', 'x', 'y'),
    'OKP': ('crv', 'kty', 'x'),
}
#: members of other key types; present -> the key is ambiguous. Dogtag
#: serialises every one of e/crv/kty/n/x/y it receives into the thumbprint
#: input, so accepting them would split the account id between Dogtag
#: and ng (JWK.java toJSON).
_FOREIGN_MEMBERS = {
    'RSA': ('crv', 'x', 'y'),
    'EC': ('e', 'n'),
    'OKP': ('e', 'n', 'y'),
}
#: crv -> (cryptography curve class, coordinate octets, JWS alg)
_EC_CURVES = {
    'P-256': (ec.SECP256R1, 32, 'ES256'),
    'P-384': (ec.SECP384R1, 48, 'ES384'),
    'P-521': (ec.SECP521R1, 66, 'ES512'),
}
_RSA_ALGORITHMS = ('RS256', 'RS384', 'RS512')
_EDDSA_SIGNATURE_LENGTH = 64
_ED25519_KEY_LENGTH = 32


# ---------------------------------------------------------------------------
# Encoding helpers
# ---------------------------------------------------------------------------

def _clip(text, limit=64):
    """Printable, length-limited rendering of a client value."""
    text = str(text)
    text = ''.join(c if c.isprintable() else '?' for c in text)
    if len(text) > limit:
        return text[:limit - 3] + '...'
    return text


def b64url_encode(data):
    """Unpadded base64url (RFC 7515 2).

    :param data: bytes-like
    :returns: str
    """
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise errors.CAValueError("b64url_encode expects bytes, got %s"
                                  % type(data).__name__)
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def b64url_decode(text, what='value'):
    """Strict unpadded base64url decoding.

    Only the URL-safe alphabet is accepted; padding, white space and
    non-canonical trailing bits are rejected so that every encoded value
    has exactly one textual form (the JWS signing input is the received
    text).

    :param text: str (or ASCII bytes)
    :param what: name used in the error message
    :raises Malformed:
    """
    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode('ascii')
        except UnicodeDecodeError:
            raise errors.Malformed("%s is not valid base64url" % what)
    if not isinstance(text, str):
        raise errors.Malformed("%s must be a base64url string" % what)
    if len(text) % 4 == 1 or not _B64URL_RE.match(text):
        raise errors.Malformed("%s is not valid unpadded base64url" % what)
    try:
        data = base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise errors.Malformed("%s is not valid unpadded base64url" % what)
    if b64url_encode(data) != text:
        raise errors.Malformed("%s is not canonical base64url" % what)
    return data


class _DuplicateMember(ValueError):
    """A JSON object contains the same member twice."""


def _object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateMember(key)
        result[key] = value
    return result


def _reject_constant(name):
    raise ValueError("invalid JSON constant %s" % name)


def _json_loads(data, what):
    """Strict JSON: UTF-8, no duplicate members, no NaN/Infinity.

    :raises Malformed:
    """
    if isinstance(data, (bytes, bytearray, memoryview)):
        try:
            data = bytes(data).decode('utf-8')
        except UnicodeDecodeError:
            raise errors.Malformed("%s is not valid UTF-8" % what)
    if not isinstance(data, str):
        raise errors.Malformed("%s must be JSON text" % what)
    try:
        return json.loads(data, object_pairs_hook=_object_pairs,
                          parse_constant=_reject_constant)
    except _DuplicateMember as e:
        raise errors.Malformed("%s contains the member %r more than once"
                               % (what, _clip(e.args[0])))
    except (ValueError, RecursionError):
        raise errors.Malformed("%s is not valid JSON" % what)


def _ascii_value(value, name, max_length=_MAX_HEADER_VALUE):
    """Return a printable ASCII header value or raise Malformed."""
    if not isinstance(value, str) or not value:
        raise errors.Malformed("JWS header parameter %r must be a non-empty "
                               "string" % name)
    if len(value) > max_length or not value.isascii() or \
            not value.isprintable():
        raise errors.Malformed("JWS header parameter %r is not a valid "
                               "value" % name)
    return value


# ---------------------------------------------------------------------------
# JWS
# ---------------------------------------------------------------------------

class JWSMessage:
    """Parsed flattened JWS.

    :ivar protected: decoded protected header (dict)
    :ivar payload: decoded payload (bytes; ``b''`` for POST-as-GET)
    :ivar signature_input: ``ASCII(protected '.' payload)`` as received
    :ivar signature: signature octets
    :ivar algorithm: header ``alg``
    :ivar nonce: header ``nonce`` (secret: never log it)
    :ivar url: header ``url``
    :ivar jwk: header ``jwk`` (raw dict) or None
    :ivar kid: header ``kid`` or None
    :ivar raw: the outer JSON object (base64url members as received)
    """

    __slots__ = ('protected', 'payload', 'signature_input', 'signature',
                 'algorithm', 'nonce', 'url', 'jwk', 'kid', 'raw')

    def __init__(self, protected, payload, signature_input, signature,
                 algorithm, nonce, url, jwk, kid, raw):
        self.protected = protected
        self.payload = payload
        self.signature_input = signature_input
        self.signature = signature
        self.algorithm = algorithm
        self.nonce = nonce
        self.url = url
        self.jwk = jwk
        self.kid = kid
        self.raw = raw

    @property
    def is_post_as_get(self):
        """True for a POST-as-GET request (empty payload, RFC 8555 6.3)."""
        return self.payload == b''

    def json_payload(self):
        """Return the payload as a JSON object.

        :returns: dict, or None for POST-as-GET
        :raises Malformed: the payload is not a JSON object
        """
        if self.payload == b'':
            return None
        value = _json_loads(self.payload, 'JWS payload')
        if not isinstance(value, dict):
            raise errors.Malformed("JWS payload must be a JSON object")
        return value

    def __repr__(self):
        # the nonce is a secret (design 4.1) and is left out on purpose
        return '<JWSMessage alg=%s url=%r %s>' % (
            self.algorithm, self.url,
            'kid=%r' % (self.kid,) if self.kid is not None else 'jwk')


def _bad_algorithm(detail, algorithms=ALLOWED_JWS_ALGORITHMS):
    """``badSignatureAlgorithm`` carrying the RFC 8555 6.2 list."""
    problem = errors.BadSignatureAlgorithm(detail)
    problem.algorithms = list(algorithms)
    return problem


def parse_jws(body, max_size):
    """Parse a flattened JWS JSON body.

    The protected header must carry ``alg``, ``nonce``, ``url`` and
    exactly one of ``jwk`` and ``kid``. Neither the signature nor the
    nonce is checked here (see :func:`verify_jws` and
    :class:`NonceManager`).

    :param body: request body (bytes or str)
    :param max_size: ``[acme] max_jws_size``
    :raises ACMEProblem: ``malformed`` (413 above *max_size*),
        ``badSignatureAlgorithm`` or ``badNonce`` (no nonce)
    """
    if isinstance(max_size, bool) or not isinstance(max_size, int) or \
            max_size <= 0:
        raise errors.CAValueError("invalid max_size %r" % (max_size,))
    if isinstance(body, str):
        body = body.encode('utf-8')
    elif isinstance(body, (bytearray, memoryview)):
        body = bytes(body)
    if not isinstance(body, bytes):
        raise errors.CAValueError("JWS body must be bytes")
    if len(body) > max_size:
        raise errors.Malformed("JWS exceeds %d bytes" % max_size,
                               status=413)
    if not body.strip():
        raise errors.Malformed("Request body is empty; a JWS is required")

    outer = _json_loads(body, 'Request body')
    if not isinstance(outer, dict):
        raise errors.Malformed("JWS must be a JSON object in flattened "
                               "JSON serialization")
    if 'signatures' in outer:
        raise errors.Malformed("JWS general JSON serialization is not "
                               "supported")
    if 'header' in outer:
        raise errors.Malformed("JWS unprotected header is not allowed")
    for name in ('protected', 'payload', 'signature'):
        if not isinstance(outer.get(name), str):
            raise errors.Malformed("JWS member %r is missing or not a "
                                   "string" % name)

    header = _json_loads(b64url_decode(outer['protected'],
                                       'JWS protected header'),
                         'JWS protected header')
    if not isinstance(header, dict):
        raise errors.Malformed("JWS protected header must be a JSON object")
    for name in ('crit', 'b64'):
        if name in header:
            raise errors.Malformed("JWS header parameter %r is not "
                                   "supported" % name)

    algorithm = header.get('alg')
    if not isinstance(algorithm, str) or not algorithm:
        raise errors.Malformed("JWS header parameter 'alg' is required")
    if algorithm not in ALLOWED_JWS_ALGORITHMS:
        raise _bad_algorithm("JWS algorithm %s is not supported"
                             % _clip(algorithm))

    if 'nonce' not in header:
        raise errors.BadNonce("JWS has no anti-replay nonce")
    nonce = header['nonce']
    if not isinstance(nonce, str) or not nonce:
        raise errors.BadNonce("JWS has an invalid anti-replay nonce")

    if 'url' not in header:
        raise errors.Malformed("JWS header parameter 'url' is required")
    url = _ascii_value(header['url'], 'url')

    has_jwk = 'jwk' in header
    has_kid = 'kid' in header
    if has_jwk == has_kid:
        raise errors.Malformed("JWS header must contain exactly one of "
                               "'jwk' and 'kid'")
    jwk = kid = None
    if has_jwk:
        jwk = header['jwk']
        if not isinstance(jwk, dict):
            raise errors.Malformed("JWS header parameter 'jwk' must be a "
                                   "JSON object")
    else:
        kid = _ascii_value(header['kid'], 'kid')

    payload = b64url_decode(outer['payload'], 'JWS payload')
    signature = b64url_decode(outer['signature'], 'JWS signature')
    if not signature:
        raise errors.Malformed("JWS signature is empty")
    signature_input = (outer['protected'] + '.' +
                       outer['payload']).encode('ascii')
    raw = {name: outer[name] for name in ('protected', 'payload',
                                           'signature')}
    return JWSMessage(header, payload, signature_input, signature,
                      algorithm, nonce, url, jwk, kid, raw)


def check_key_reference(message, endpoint):
    """Enforce the ``jwk``/``kid`` rule of *endpoint*.

    ``new-account`` must carry ``jwk``; ``revoke-cert`` may carry either
    (account key or certificate key, RFC 8555 7.6); every other endpoint
    must carry ``kid`` (design 10.6).

    :param endpoint: one of :data:`JWS_ENDPOINTS`
    :raises Malformed:
    """
    if not isinstance(message, JWSMessage):
        raise errors.CAValueError("message must be a JWSMessage")
    if endpoint not in JWS_ENDPOINTS:
        raise errors.CAValueError("unknown ACME endpoint %r" % (endpoint,))
    rule = ENDPOINT_KEY_REFERENCE.get(endpoint, KEY_REFERENCE_KID)
    if rule == KEY_REFERENCE_JWK and message.jwk is None:
        raise errors.Malformed("%s requests must be signed with the key "
                               "in the 'jwk' header parameter" % endpoint)
    if rule == KEY_REFERENCE_KID and message.kid is None:
        raise errors.Malformed("%s requests must identify the account "
                               "with the 'kid' header parameter"
                               % endpoint)


def _public_params(key):
    """Public JWK members of a jwcrypto key or a dict."""
    if isinstance(key, jwcrypto_jwk.JWK):
        return json.loads(key.export_public())
    if isinstance(key, dict):
        return key
    raise errors.CAValueError("expected a JWK, got %s"
                              % type(key).__name__)


def algorithms_for_key(jwk):
    """Return the tuple of ``alg`` values allowed for *jwk* (design 10.6).

    RSA -> ``('RS256', 'RS384', 'RS512')``, EC P-256 -> ``('ES256',)``,
    P-384 -> ``('ES384',)``, P-521 -> ``('ES512',)``, Ed25519 ->
    ``('EdDSA',)``; any other key -> ``()``.

    :param jwk: :class:`jwcrypto.jwk.JWK` or a JWK dict
    """
    params = _public_params(jwk)
    kty = params.get('kty')
    if kty == 'RSA':
        return _RSA_ALGORITHMS
    if kty == 'EC':
        curve = _EC_CURVES.get(params.get('crv'))
        return (curve[2],) if curve else ()
    if kty == 'OKP' and params.get('crv') == 'Ed25519':
        return ('EdDSA',)
    return ()


def _signature_length(algorithm, params):
    """Exact signature length in octets (RFC 7518 3.3, 3.4; RFC 8037)."""
    if algorithm in _RSA_ALGORITHMS:
        modulus = int.from_bytes(b64url_decode(params['n'], "JWK 'n'"),
                                 'big')
        return (modulus.bit_length() + 7) // 8
    if algorithm == 'EdDSA':
        return _EDDSA_SIGNATURE_LENGTH
    return 2 * _EC_CURVES[params['crv']][1]


def verify_jws(message, jwk, dogtag_compatible=False):
    """Verify the signature with a jwcrypto JWK.

    The header ``alg`` must be in :func:`algorithms_for_key` (and in
    :data:`DOGTAG_JWS_ALGORITHMS` when *dogtag_compatible*); exactly that
    checked algorithm is passed to jwcrypto, never a list it could choose
    from. The signing input is the received text.

    :param message: :class:`JWSMessage`
    :param jwk: :class:`jwcrypto.jwk.JWK` from :func:`jwk_from_json`
        (a dict is loaded with :func:`jwk_from_json` first)
    :param dogtag_compatible: restrict to what Dogtag 11.9 verifies
    :raises ACMEProblem: ``badSignatureAlgorithm`` or ``malformed``
    """
    if not isinstance(message, JWSMessage):
        raise errors.CAValueError("message must be a JWSMessage")
    # re-validated every time: a key object built elsewhere must meet
    # the same bounds (size, curve, no private part)
    params = _public_params(jwk)
    jwk = jwk_from_json(params)
    params = _public_params(jwk)
    allowed = algorithms_for_key(params)
    if dogtag_compatible:
        allowed = tuple(a for a in allowed if a in DOGTAG_JWS_ALGORITHMS)
    algorithm = message.algorithm
    if algorithm not in allowed:
        supported = DOGTAG_JWS_ALGORITHMS if dogtag_compatible \
            else ALLOWED_JWS_ALGORITHMS
        raise _bad_algorithm(
            "JWS algorithm %s cannot be used with this %s key"
            % (_clip(algorithm), _clip(params.get('kty'))),
            allowed or supported)
    if len(message.signature) != _signature_length(algorithm, params):
        raise errors.Malformed("JWS signature is invalid")

    protected_text = b64url_decode(message.raw['protected'],
                                   'JWS protected header').decode('utf-8')
    try:
        core = jwcrypto_jws.JWSCore(algorithm, jwk, protected_text,
                                    message.payload, algs=[algorithm])
    except Exception as e:
        logger.debug("JWSCore rejected %s: %s", algorithm, e)
        raise _bad_algorithm("JWS algorithm %s is not supported"
                             % algorithm)
    # jwcrypto re-encodes header and payload; with canonical base64url
    # this is the received signing input, which is asserted here.
    signing_input = core.protected.encode('ascii') + b'.' + core.payload
    if not hmac.compare_digest(signing_input, message.signature_input):
        raise errors.Malformed("JWS signing input is not canonical")
    try:
        core.verify(message.signature)
    except jwcrypto_jws.InvalidJWSSignature:
        raise errors.Malformed("JWS signature is invalid")


# ---------------------------------------------------------------------------
# JWK
# ---------------------------------------------------------------------------

def _member_octets(members, name):
    try:
        return b64url_decode(members[name], "JWK member %r" % name)
    except errors.Malformed as e:
        raise errors.BadPublicKey(str(e))


def _check_rsa(members):
    modulus = int.from_bytes(_member_octets(members, 'n'), 'big')
    exponent = int.from_bytes(_member_octets(members, 'e'), 'big')
    bits = modulus.bit_length()
    if not MIN_RSA_BITS <= bits <= MAX_RSA_BITS:
        raise errors.BadPublicKey("RSA key size %d is not in %d..%d bits"
                                  % (bits, MIN_RSA_BITS, MAX_RSA_BITS))
    if modulus % 2 == 0:
        raise errors.BadPublicKey("RSA modulus is invalid")
    if exponent < 3 or exponent % 2 == 0 or \
            exponent.bit_length() > MAX_RSA_EXPONENT_BITS:
        raise errors.BadPublicKey("RSA public exponent is invalid")
    try:
        rsa.RSAPublicNumbers(exponent, modulus).public_key()
    except (ValueError, UnsupportedAlgorithm):
        raise errors.BadPublicKey("RSA public key is invalid")


def _check_ec(members):
    curve = _EC_CURVES.get(members['crv'])
    if curve is None:
        raise errors.BadPublicKey("EC curve %s is not supported"
                                  % _clip(members['crv']))
    curve_class, size, _alg = curve
    coordinates = []
    for name in ('x', 'y'):
        octets = _member_octets(members, name)
        # RFC 7518 6.2.1.2 asks for the full coordinate size; shorter
        # values are accepted like Dogtag does (BigInteger), longer not.
        if not octets or len(octets) > size:
            raise errors.BadPublicKey("EC coordinate %r has an invalid "
                                      "length" % name)
        coordinates.append(int.from_bytes(octets, 'big'))
    try:
        ec.EllipticCurvePublicNumbers(coordinates[0], coordinates[1],
                                      curve_class()).public_key()
    except (ValueError, UnsupportedAlgorithm):
        raise errors.BadPublicKey("EC point is not on curve %s"
                                  % members['crv'])


def _check_okp(members):
    if members['crv'] != 'Ed25519':
        raise errors.BadPublicKey("OKP curve %s is not supported"
                                  % _clip(members['crv']))
    octets = _member_octets(members, 'x')
    if len(octets) != _ED25519_KEY_LENGTH:
        raise errors.BadPublicKey("Ed25519 public key has an invalid "
                                  "length")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(octets)
    except UnsupportedAlgorithm:
        raise errors.BadPublicKey("EdDSA keys are not supported by this "
                                  "server")
    except ValueError:
        raise errors.BadPublicKey("Ed25519 public key is invalid")


def jwk_from_json(obj, dogtag_compatible=False):
    """Validate and load a public account JWK.

    Rejects private members (:data:`JWK_PRIVATE_MEMBERS`), unknown
    ``kty``/``crv``, members of another key type, RSA moduli outside
    2048..8192 bits, even or tiny exponents and EC points off the curve.
    With *dogtag_compatible* only RSA and P-256 keys are accepted
    (``[acme] dogtag_compatible_keys``). Members that do not describe the
    key (``alg``, ``use``, ``kid``, ...) are ignored, as by Dogtag.

    :param obj: JWK dict, or its JSON text (e.g. ``acmeAccountKey``)
    :returns: :class:`jwcrypto.jwk.JWK` holding only the public members
    :raises ACMEProblem: ``badPublicKey`` / ``malformed``
    """
    if isinstance(obj, (str, bytes, bytearray)):
        obj = _json_loads(obj, 'JWK')
    if not isinstance(obj, dict):
        raise errors.Malformed("JWK must be a JSON object")
    if JWK_PRIVATE_MEMBERS.intersection(obj):
        raise errors.BadPublicKey("JWK contains private key material")
    kty = obj.get('kty')
    if not isinstance(kty, str) or kty not in _REQUIRED_MEMBERS:
        raise errors.BadPublicKey("JWK key type %s is not supported"
                                  % _clip(kty))
    for name in _FOREIGN_MEMBERS[kty]:
        if name in obj:
            raise errors.BadPublicKey("JWK member %r is not valid for key "
                                      "type %s" % (name, kty))
    members = {}
    for name in _REQUIRED_MEMBERS[kty]:
        value = obj.get(name)
        if not isinstance(value, str) or not value:
            raise errors.BadPublicKey("JWK member %r is missing" % name)
        members[name] = value

    if kty == 'RSA':
        _check_rsa(members)
    elif kty == 'EC':
        _check_ec(members)
    else:
        _check_okp(members)

    if dogtag_compatible and not (
            kty == 'RSA' or (kty == 'EC' and members['crv'] == 'P-256')):
        raise errors.BadPublicKey(
            "Only RSA and P-256 EC account keys are accepted while Dogtag "
            "ACME servers are part of the topology")
    try:
        return jwcrypto_jwk.JWK(**members)
    except Exception as e:
        logger.debug("jwcrypto rejected a %s JWK: %s", kty, e)
        raise errors.BadPublicKey("JWK is invalid")


def jwk_to_json(jwk):
    """Compact JSON of the required members, sorted (RFC 7638 3.2).

    This is both the thumbprint input and the ``acmeAccountKey`` value
    Dogtag stores (Jackson output of ``JWK.java``, oracle).
    """
    params = _public_params(jwk)
    kty = params.get('kty')
    if kty not in _REQUIRED_MEMBERS:
        raise errors.CAValueError("unsupported JWK key type %r" % (kty,))
    members = {}
    for name in _REQUIRED_MEMBERS[kty]:
        value = params.get(name)
        if not isinstance(value, str) or not value:
            raise errors.CAValueError("JWK member %r is missing" % name)
        members[name] = value
    return json.dumps(members, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True)


def jwk_thumbprint(jwk):
    """RFC 7638 SHA-256 thumbprint (equals the Dogtag account id).

    Computed over the members exactly as received, like Dogtag
    (``ACMEEngine.generateThumbprint``).
    """
    digest = hashlib.sha256(jwk_to_json(jwk).encode('ascii')).digest()
    return b64url_encode(digest)


def jwk_public_key(jwk):
    """Return the cryptography public key of *jwk* (revocation by key)."""
    if not isinstance(jwk, jwcrypto_jwk.JWK):
        jwk = jwk_from_json(jwk)
    return jwk.get_op_key('verify')


# ---------------------------------------------------------------------------
# kid and url
# ---------------------------------------------------------------------------

def _split_url(value, what, problem=errors.Malformed):
    if not isinstance(value, str) or not value or not value.isascii() or \
            not value.isprintable() or ' ' in value:
        raise problem("%s is not a valid URL" % what)
    try:
        parts = urllib.parse.urlsplit(value)
        port = parts.port
    except ValueError:
        raise problem("%s is not a valid URL" % what)
    scheme = parts.scheme.lower()
    if scheme not in ('http', 'https') or not parts.hostname:
        raise problem("%s is not an http(s) URL" % what)
    if parts.username is not None or parts.password is not None or \
            '@' in parts.netloc:
        raise problem("%s must not contain user information" % what)
    if parts.fragment or value.endswith('#'):
        raise problem("%s must not contain a fragment" % what)
    return parts, scheme, port


def account_id_from_kid(kid):
    """Return the account id of a ``kid`` URL.

    The path must be ``/acme/acct/<id>``; the host is ignored so that
    accounts registered on a Dogtag peer keep working (design 9.7).

    :raises ACMEProblem: ``malformed``
    """
    parts, _scheme, _port = _split_url(kid, "JWS 'kid'")
    if parts.query or '?' in kid:
        raise errors.Malformed("JWS 'kid' must not contain a query")
    segments = parts.path.split('/')
    if len(segments) != 4 or segments[0] != '' or \
            segments[1] != 'acme' or segments[2] != 'acct':
        raise errors.Malformed("JWS 'kid' is not an ACME account URL")
    account_id = segments[3]
    if not _ACCOUNT_ID_RE.match(account_id):
        raise errors.Malformed("JWS 'kid' does not contain a valid "
                               "account id")
    return account_id


def _normalize_host(host):
    host = str(host).strip().lower()
    if host.startswith('[') and host.endswith(']'):
        host = host[1:-1]
    return host.rstrip('.')


def allowed_hosts_from_config(config):
    """This server's names for the ``url`` check (design 10.6).

    ``[global] host``, ``<ca_record>.<domain>`` and the host of
    ``[acme] base_url``.
    """
    general = config.general
    hosts = {_normalize_host(general.host)}
    if general.ca_record and general.domain:
        hosts.add(_normalize_host('%s.%s' % (general.ca_record,
                                             general.domain)))
    base = urllib.parse.urlsplit(config.acme_base_url)
    if base.hostname:
        hosts.add(_normalize_host(base.hostname))
    hosts.discard('')
    return frozenset(hosts)


def _default_port(scheme):
    return constants.HTTPS_PORT if scheme == 'https' else constants.HTTP_PORT


def check_request_url(message, request_url, allowed_hosts):
    """Check the protected ``url`` header against the request URL.

    Scheme, path and query must be equal; the host must be one of
    *allowed_hosts* (this server's names, design 10.6) and the port must
    be the request's port (default ports may be omitted). Because nonces
    are host-local, a JWS cannot be replayed to another server either.

    :param message: :class:`JWSMessage`
    :param request_url: URL of the received request (scheme, host, raw
        path and query as received)
    :param allowed_hosts: iterable of host names
    :raises ACMEProblem: ``unauthorized`` (``malformed`` for an
        unparsable header URL)
    """
    if not isinstance(message, JWSMessage):
        raise errors.CAValueError("message must be a JWSMessage")
    hosts = frozenset(_normalize_host(h) for h in allowed_hosts) - {''}
    if not hosts:
        raise errors.CAValueError("no allowed hosts configured")
    try:
        request, request_scheme, request_port = _split_url(
            request_url, 'request URL', errors.CAValueError)
    except errors.CAValueError:
        raise errors.CAValueError("invalid request URL %r"
                                  % (request_url,))
    header, scheme, port = _split_url(message.url, "JWS 'url'")
    mismatch = errors.Unauthorized(
        "JWS 'url' %s does not match the request URL" % _clip(message.url,
                                                              200))
    if scheme != request_scheme:
        raise mismatch
    if header.path != request.path or header.query != request.query:
        raise mismatch
    if ('?' in message.url) != ('?' in request_url):
        raise mismatch
    if _normalize_host(header.hostname) not in hosts:
        raise mismatch
    if (port or _default_port(scheme)) != \
            (request_port or _default_port(request_scheme)):
        raise mismatch


# ---------------------------------------------------------------------------
# Challenges and identifiers
# ---------------------------------------------------------------------------

def check_token(token):
    """Validate a challenge token (base64url, >= 128 bit, RFC 8555 8.1).

    :raises CAValueError:
    """
    if not isinstance(token, str) or not _TOKEN_RE.match(token):
        raise errors.CAValueError("invalid challenge token")
    return token


def key_authorization(token, jwk):
    """Return ``token + '.' + thumbprint`` (RFC 8555 8.1).

    Dogtag builds the same value from the account id, which is the
    thumbprint (``HTTP01Validator.java``).
    """
    return check_token(token) + '.' + jwk_thumbprint(jwk)


def dns01_digest(key_authorization_text):
    """base64url(SHA-256(key authorization)) (RFC 8555 8.4)."""
    if not isinstance(key_authorization_text, str) or \
            not key_authorization_text:
        raise errors.CAValueError("invalid key authorization")
    return b64url_encode(hashlib.sha256(
        key_authorization_text.encode('utf-8')).digest())


def parse_dns_identifier(value, allow_wildcard=False):
    """Validate a ``dns`` identifier value (Dogtag
    ``ACMEIdentifierValidator.validateSyntaxDNS`` plus RFC 1035 length).

    :returns: ``(name, wildcard)`` with the ``*.`` prefix removed
    :raises ACMEProblem: ``malformed`` (syntax), ``rejectedIdentifier``
        (wildcard while ``[acme] wildcard`` is false)
    """
    if not isinstance(value, str):
        raise errors.Malformed("dns identifier must be a string")
    if not value:
        raise errors.Malformed("dns identifier is empty")
    wildcard = value.startswith('*.')
    name = value[2:] if wildcard else value
    if not name or len(name) > _MAX_DNS_NAME:
        raise errors.Malformed("dns identifier %s has an invalid length"
                               % _clip(value))
    for label in name.split('.'):
        if not _LDH_LABEL_RE.match(label):
            raise errors.Malformed("invalid label in dns identifier: `%s`"
                                   % _clip(label))
    if wildcard and not allow_wildcard:
        raise errors.RejectedIdentifier(
            "Identifier %s is disallowed by ACME policy because it "
            "contains a wildcard" % _clip(value))
    return name, wildcard


def parse_identifier(obj, allow_wildcard=False):
    """Validate an RFC 8555 identifier object; only ``dns`` is supported.

    :returns: ``(name, wildcard)``
    :raises ACMEProblem: ``malformed``, ``unsupportedIdentifier``
        (Dogtag message ``Unsupported identifier type: <type>``, oracle),
        ``rejectedIdentifier``
    """
    if not isinstance(obj, dict):
        raise errors.Malformed("identifier must be a JSON object")
    id_type = obj.get('type')
    value = obj.get('value')
    if not isinstance(id_type, str) or not isinstance(value, str):
        raise errors.Malformed("identifier needs string 'type' and "
                               "'value' members")
    if id_type != constants.ACME_IDENTIFIER_DNS:
        raise errors.UnsupportedIdentifier(
            "Unsupported identifier type: %s" % _clip(id_type))
    return parse_dns_identifier(value, allow_wildcard)


# ---------------------------------------------------------------------------
# Identifiers, tokens and timestamps (design 8.12)
# ---------------------------------------------------------------------------

def random_id(length=OBJECT_ID_LENGTH):
    """Random ``[A-Za-z0-9]{length}`` id (orders, authorizations,
    challenges; Dogtag ``randomAlphanumeric(10)``)."""
    if isinstance(length, bool) or not isinstance(length, int) or \
            not 8 <= length <= 64:
        raise errors.CAValueError("invalid id length %r" % (length,))
    return ''.join(secrets.choice(OBJECT_ID_ALPHABET)
                   for _i in range(length))


def new_token():
    """Challenge token: base64url of 16 random octets (22 characters)."""
    return b64url_encode(secrets.token_bytes(TOKEN_BYTES))


def certificate_id(serial):
    """ACME certificate id of *serial* (``PKIIssuer.java``): base64url of
    the minimal two's-complement big-endian octets (Java
    ``BigInteger.toByteArray()``)."""
    if isinstance(serial, bool) or not isinstance(serial, int) or \
            serial <= 0:
        raise errors.CAValueError("invalid serial number %r" % (serial,))
    octets = serial.to_bytes(serial.bit_length() // 8 + 1, 'big')
    if len(octets) > _MAX_SERIAL_OCTETS:
        raise errors.CAValueError("serial number too large")
    return b64url_encode(octets)


def serial_from_certificate_id(cert_id):
    """Inverse of :func:`certificate_id`.

    :raises Malformed: not the canonical id of a positive serial
    """
    octets = b64url_decode(cert_id, 'certificate id')
    if not octets or len(octets) > _MAX_SERIAL_OCTETS:
        raise errors.Malformed("Invalid certificate id")
    serial = int.from_bytes(octets, 'big', signed=True)
    if serial <= 0 or certificate_id(serial) != cert_id:
        raise errors.Malformed("Invalid certificate id")
    return serial


def format_timestamp(value):
    """RFC 3339 UTC timestamp with second precision
    (``2026-10-23T01:38:48Z``, oracle)."""
    value = clock_mod.ensure_aware_utc(value)
    return value.strftime('%Y-%m-%dT%H:%M:%SZ')


# ---------------------------------------------------------------------------
# Nonces
# ---------------------------------------------------------------------------

class NonceManager:
    """Nonces valid on the host that issued them (design 8.12).

    A nonce is base64url of 16 random octets, stored with its expiry in
    the host-local store and consumed exactly once. Unknown, expired,
    replayed and foreign nonces (issued by another server) all yield
    ``badNonce``; the web layer answers every ACME response, errors
    included, with a fresh ``Replay-Nonce`` so clients retry
    (RFC 8555 6.5).

    :param store: :class:`ipaserver.ca.acme.nonces.HostNonceStore` (or any
        object with ``add(nonce, expires)`` and ``consume(nonce, now) ->
        bool``)
    :param clock: :class:`ipaserver.ca.clock.Clock` (None: system clock)
    :param retention: lifetime in seconds (``[acme] nonce_retention``)
    """

    def __init__(self, store, clock, retention):
        for method in ('add', 'consume'):
            if not callable(getattr(store, method, None)):
                raise errors.CAValueError("nonce store lacks %s()" % method)
        if isinstance(retention, bool) or not isinstance(retention, int) or \
                not 1 <= retention <= 86400:
            raise errors.CAValueError("invalid nonce retention %r"
                                      % (retention,))
        self.store = store
        self.clock = clock if clock is not None else clock_mod.SystemClock()
        self.retention = retention

    def new_nonce(self):
        """Create and store a nonce; returns it."""
        nonce = b64url_encode(secrets.token_bytes(NONCE_BYTES))
        expires = self.clock.now() + datetime.timedelta(
            seconds=self.retention)
        self.store.add(nonce, expires)
        return nonce

    def consume(self, nonce):
        """Consume a nonce exactly once.

        :raises BadNonce:
        """
        if not isinstance(nonce, str) or not _NONCE_RE.match(nonce):
            raise errors.BadNonce("JWS has an invalid anti-replay nonce")
        if not self.store.consume(nonce, self.clock.now()):
            raise errors.BadNonce("JWS has an invalid anti-replay nonce")

    def purge(self):
        """Remove expired nonces from the store; returns the count."""
        purge = getattr(self.store, 'purge', None)
        if purge is None:
            return 0
        return purge(self.clock.now())


# ---------------------------------------------------------------------------
# Directory and URLs
# ---------------------------------------------------------------------------

def _check_base_url(base_url):
    if not isinstance(base_url, str):
        raise errors.CAValueError("invalid ACME base URL %r" % (base_url,))
    base = base_url.rstrip('/')
    try:
        _split_url(base, 'ACME base URL', errors.CAValueError)
    except errors.CAValueError:
        raise errors.CAValueError("invalid ACME base URL %r" % (base_url,))
    if '?' in base:
        raise errors.CAValueError("invalid ACME base URL %r" % (base_url,))
    return base


def _check_path_id(value, what):
    if not isinstance(value, str) or not _PATH_ID_RE.match(value):
        raise errors.CAValueError("invalid %s %r" % (what, value))
    return value


def directory(base_url):
    """Return the directory object (no ``keyChange``; oracle
    ``GOLD/rest/acme-admin/01``)."""
    base = _check_base_url(base_url)
    return {
        'newNonce': base + '/new-nonce',
        'newAccount': base + '/new-account',
        'newOrder': base + '/new-order',
        'revokeCert': base + '/revoke-cert',
        'meta': copy.deepcopy(constants.ACME_DIRECTORY_META),
    }


def directory_url(base_url):
    """``<base>/directory``."""
    return _check_base_url(base_url) + '/directory'


def new_nonce_url(base_url):
    """``<base>/new-nonce``."""
    return _check_base_url(base_url) + '/new-nonce'


def account_url(base_url, account_id):
    """``<base>/acct/<id>``."""
    return '%s/acct/%s' % (_check_base_url(base_url),
                           _check_path_id(account_id, 'account id'))


def account_orders_url(base_url, account_id):
    """``<base>/acct/<id>/orders``."""
    return account_url(base_url, account_id) + '/orders'


def order_url(base_url, order_id):
    """``<base>/order/<id>``."""
    return '%s/order/%s' % (_check_base_url(base_url),
                            _check_path_id(order_id, 'order id'))


def finalize_url(base_url, order_id):
    """``<base>/order/<id>/finalize``."""
    return order_url(base_url, order_id) + '/finalize'


def authz_url(base_url, authz_id):
    """``<base>/authz/<id>``."""
    return '%s/authz/%s' % (_check_base_url(base_url),
                            _check_path_id(authz_id, 'authorization id'))


def challenge_url(base_url, challenge_id):
    """``<base>/chall/<id>``."""
    return '%s/chall/%s' % (_check_base_url(base_url),
                            _check_path_id(challenge_id, 'challenge id'))


def cert_url(base_url, cert_id):
    """``<base>/cert/<id>``."""
    return '%s/cert/%s' % (_check_base_url(base_url),
                           _check_path_id(cert_id, 'certificate id'))


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------

def link_header(url, rel):
    """``('Link', '<url>;rel="rel"')`` in Dogtag's spelling (oracle)."""
    if not isinstance(url, str) or not url.isascii() or \
            not url.isprintable() or any(c in url for c in '<> '):
        raise errors.CAValueError("invalid link target %r" % (url,))
    if not isinstance(rel, str) or not _REL_RE.match(rel):
        raise errors.CAValueError("invalid link relation %r" % (rel,))
    return ('Link', '<%s>;rel="%s"' % (url, rel))


def index_link(base_url):
    """``Link: <base>/directory;rel="index"`` (every ACME response)."""
    return link_header(directory_url(base_url), 'index')


def up_link(url):
    """``Link: <url>;rel="up"`` (challenge -> authorization,
    certificate -> issuer chain)."""
    return link_header(url, 'up')


def retry_after_header(value, now=None):
    """``('Retry-After', '<seconds>')`` (RFC 8555 6.6, 7.4, 8.2).

    :param value: seconds (int >= 0) or an aware datetime
    :param now: reference time for a datetime (default: system clock)
    """
    if isinstance(value, datetime.datetime):
        value = clock_mod.ensure_aware_utc(value)
        if now is None:
            now = clock_mod.SystemClock().now()
        delta = (value - clock_mod.ensure_aware_utc(now)).total_seconds()
        seconds = max(0, int(-(-delta // 1)))
    elif isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise errors.CAValueError("invalid Retry-After %r" % (value,))
    else:
        seconds = value
    return ('Retry-After', str(seconds))


def replay_nonce_header(nonce):
    """``('Replay-Nonce', nonce)`` after a syntax check (RFC 8555 6.5.1)."""
    if not isinstance(nonce, str) or not _NONCE_RE.match(nonce):
        raise errors.CAValueError("invalid nonce")
    return ('Replay-Nonce', nonce)


def problem_document(problem):
    """RFC 8555 problem document of *problem* as a dict.

    Adds the ``algorithms`` member of a ``badSignatureAlgorithm`` problem
    (RFC 8555 6.2) that :meth:`ACMEProblem.to_dict` does not know.
    """
    if not isinstance(problem, errors.ACMEProblem):
        raise errors.CAValueError("problem must be an ACMEProblem")
    document = problem.to_dict()
    algorithms = getattr(problem, 'algorithms', None)
    if algorithms:
        document['algorithms'] = [str(a) for a in algorithms]
    return document


def problem_response(problem, nonce=None, base_url=None, retry_after=None):
    """Return ``(status, headers, body)`` for an ACMEProblem.

    :param nonce: fresh nonce for ``Replay-Nonce`` (mandatory on
        ``badNonce``, RFC 8555 6.5; the web layer sends one with every
        error)
    :param base_url: adds ``Link: <base>/directory;rel="index"``
    :param retry_after: seconds or datetime for ``Retry-After``
    :returns: ``(int, [(name, value)], bytes)``; body is
        ``application/problem+json``
    """
    document = problem_document(problem)
    body = json.dumps(document, sort_keys=True,
                      ensure_ascii=True).encode('ascii')
    headers = [('Content-Type', constants.CONTENT_TYPE_PROBLEM_JSON)]
    if nonce is not None:
        headers.append(replay_nonce_header(nonce))
    if base_url is not None:
        headers.append(index_link(base_url))
    if retry_after is not None:
        headers.append(retry_after_header(retry_after))
    return problem.status, headers, body
