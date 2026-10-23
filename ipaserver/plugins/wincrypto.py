#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
freeipa-ng Windows integration: JWS enrollment tokens and JWE escrow
envelopes (design doc/ng/windows-design.md, sections 7.3.3, 10.1, 10.2).

This is a helper module without plugins (no ``register``).  It is pure: it
never touches LDAP or the API object, so it can be unit tested without a
server and imported by the update plugin that creates the initial keys.

Only FIPS-approved primitives are used: ECDSA P-256 (ES256) for tokens and
ECDH-ES on P-384 with AES-256-GCM for escrow envelopes.  Nothing in this
module ever logs key material, token contents or envelope plaintext.
"""

import base64
import binascii
import datetime
import hashlib
import hmac
import json
import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jwcrypto import jwe, jwk, jws
from jwcrypto.common import JWException, json_encode

# Key purposes (fngWinKeyPurpose) and their curves
KEY_PURPOSE_ESCROW = 'escrow'
KEY_PURPOSE_ENROLL = 'enroll-signing'
KEY_CURVES = {
    KEY_PURPOSE_ESCROW: 'P-384',
    KEY_PURPOSE_ENROLL: 'P-256',
}

# Enrollment token (compact JWS)
TOKEN_ALG = 'ES256'
TOKEN_TYP = 'fng-enroll+jwt'
TOKEN_AUD = 'fng-winjoin'
TOKEN_MAX_LENGTH = 8192
CLOCK_SKEW = 120  # seconds

# Escrow envelope (compact JWE)
ESCROW_ALG = 'ECDH-ES'
ESCROW_ENC = 'A256GCM'
ESCROW_CTY = 'application/vnd.freeipa-ng.escrow+json'
ESCROW_VERSION = 1
ENVELOPE_MAX_LENGTH = 8192
ENVELOPE_TYPES = ('laps', 'bitlocker')

_B64URL_RE = re.compile(r'^[A-Za-z0-9_-]*$')
_GUID_RE = re.compile(
    r'^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$')
_VOLUME_RE = re.compile(r'^[\x21-\x7e]{1,128}$')
_DRIVE_RE = re.compile(r'^([A-Z]:)?$')
_RECOVERY_RE = re.compile(r'^\d{6}(-\d{6}){7}$')
_RFC3339_RE = re.compile(
    r'^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?Z$')


class CryptoError(ValueError):
    """A key, token or envelope is malformed or does not verify."""


class TokenError(CryptoError):
    """An enrollment token was rejected.

    ``reason`` is one of ``invalid`` (malformed or bad signature, maps to
    InvalidCredentials) or ``expired`` (maps to TokenExpired).
    """

    def __init__(self, reason, message):
        super(TokenError, self).__init__(message)
        self.reason = reason


# ---------------------------------------------------------------------------
# Canonical JSON and digests (design section 7.1)
# ---------------------------------------------------------------------------

def canonical_json(obj):
    """Return the canonical UTF-8 JSON encoding of *obj* (bytes)."""
    return json.dumps(obj, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False).encode('utf-8')


def sha256_tag(data):
    """Return ``sha256:<lowercase hex>`` of *data* (bytes or str)."""
    if isinstance(data, str):
        data = data.encode('utf-8')
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def digest(obj):
    """Digest of the canonical JSON encoding of *obj*."""
    return sha256_tag(canonical_json(obj))


def constant_time_equal(a, b):
    """Compare two str or bytes values in constant time."""
    if isinstance(a, str):
        a = a.encode('utf-8')
    if isinstance(b, str):
        b = b.encode('utf-8')
    return hmac.compare_digest(a, b)


# ---------------------------------------------------------------------------
# Time helpers
# ---------------------------------------------------------------------------

def utcnow():
    """Current time as a naive UTC datetime with second precision."""
    now = datetime.datetime.now(tz=datetime.timezone.utc)
    return now.replace(tzinfo=None, microsecond=0)


def to_naive_utc(value):
    if value.tzinfo is not None:
        value = value.astimezone(datetime.timezone.utc).replace(tzinfo=None)
    return value


def rfc3339(value):
    """Format a datetime as RFC 3339 UTC (``2026-10-23T10:00:00Z``)."""
    if value is None:
        return None
    return to_naive_utc(value).strftime('%Y-%m-%dT%H:%M:%SZ')


def parse_rfc3339(text):
    """Parse an RFC 3339 UTC timestamp; return a naive UTC datetime.

    Only the ``Z`` form is accepted (no offsets); fractional seconds are
    allowed and truncated.
    """
    if not isinstance(text, str):
        raise ValueError('timestamp must be a string')
    m = _RFC3339_RE.match(text)
    if not m:
        raise ValueError('timestamp must be RFC 3339 UTC '
                         '(YYYY-MM-DDTHH:MM:SSZ)')
    return datetime.datetime(*(int(m.group(i)) for i in range(1, 7)))


def to_epoch(value):
    value = to_naive_utc(value)
    return int((value - datetime.datetime(1970, 1, 1)).total_seconds())


def from_epoch(seconds):
    return datetime.datetime(1970, 1, 1) + datetime.timedelta(
        seconds=int(seconds))


# ---------------------------------------------------------------------------
# Base64url helpers (strict)
# ---------------------------------------------------------------------------

def b64url_decode(segment):
    """Strict base64url decoding without padding."""
    if not isinstance(segment, str) or not _B64URL_RE.match(segment):
        raise CryptoError('invalid base64url segment')
    if len(segment) % 4 == 1:
        raise CryptoError('invalid base64url length')
    try:
        return base64.urlsafe_b64decode(segment + '=' * (-len(segment) % 4))
    except (binascii.Error, ValueError):
        raise CryptoError('invalid base64url segment')


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _json_segment(segment, what):
    raw = b64url_decode(segment)
    try:
        obj = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        raise CryptoError('%s is not valid JSON' % what)
    if not isinstance(obj, dict):
        raise CryptoError('%s must be a JSON object' % what)
    return obj


# ---------------------------------------------------------------------------
# Keys (design section 10.1)
# ---------------------------------------------------------------------------

def generate_key(purpose):
    """Generate a new EC key for *purpose* (``escrow`` or
    ``enroll-signing``) and return it as a jwcrypto JWK."""
    try:
        crv = KEY_CURVES[purpose]
    except KeyError:
        raise CryptoError('unknown key purpose %r' % purpose)
    return jwk.JWK.generate(kty='EC', crv=crv)


def key_id(key):
    """RFC 7638 JWK thumbprint (SHA-256, base64url) of *key*."""
    return key.thumbprint()


def public_jwk(key):
    """Public JWK as a dict, including ``kid``."""
    pub = key.export_public(as_dict=True)
    pub = {k: pub[k] for k in ('kty', 'crv', 'x', 'y')}
    pub['kid'] = key_id(key)
    return pub


def public_jwk_json(key):
    """Public JWK (with ``kid``) as canonical JSON text."""
    return canonical_json(public_jwk(key)).decode('utf-8')


def private_key_der(key):
    """PKCS#8 DER (unencrypted) of the private part of *key*."""
    if not key.has_private:
        raise CryptoError('key has no private part')
    pkey = serialization.load_pem_private_key(
        key.export_to_pem(private_key=True, password=None), password=None)
    return pkey.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())


def load_private_key(der, purpose=None):
    """Load a PKCS#8 DER private key as a JWK; check the curve."""
    try:
        pkey = serialization.load_der_private_key(bytes(der), password=None)
    except (ValueError, TypeError):
        raise CryptoError('invalid private key')
    if not isinstance(pkey, ec.EllipticCurvePrivateKey):
        raise CryptoError('private key is not an EC key')
    key = jwk.JWK.from_pyca(pkey)
    _check_curve(key, purpose)
    return key


def load_public_key(text, purpose=None):
    """Load a public JWK stored in ``fngWinKeyPublic``.

    The ``kid`` member, if present, must equal the RFC 7638 thumbprint.
    """
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        raise CryptoError('public key is not valid JSON')
    if not isinstance(data, dict):
        raise CryptoError('public key must be a JSON object')
    if 'd' in data:
        raise CryptoError('public key must not contain a private part')
    if data.get('kty') != 'EC':
        raise CryptoError('public key must be an EC key')
    kid = data.get('kid')
    try:
        key = jwk.JWK(**{k: data[k] for k in ('kty', 'crv', 'x', 'y')})
    except (KeyError, JWException, ValueError, TypeError):
        raise CryptoError('invalid public key')
    _check_curve(key, purpose)
    if kid is not None and kid != key_id(key):
        raise CryptoError('public key kid does not match its thumbprint')
    return key


def parse_escrow_public_key(text):
    """Parse an offline escrow public key given as PEM SPKI or JWK JSON.

    The key must be a public EC P-384 key.  Returns a JWK without a
    private part.
    """
    if not isinstance(text, str) or not text.strip():
        raise CryptoError('empty public key')
    text = text.strip()
    if text.startswith('-----BEGIN'):
        if 'PRIVATE KEY' in text:
            raise CryptoError('a private key was given; expected a public key')
        try:
            pkey = serialization.load_pem_public_key(text.encode('ascii'))
        except (ValueError, UnicodeEncodeError):
            raise CryptoError('invalid PEM public key')
        if not isinstance(pkey, ec.EllipticCurvePublicKey):
            raise CryptoError('public key is not an EC key')
        key = jwk.JWK.from_pyca(pkey)
        _check_curve(key, KEY_PURPOSE_ESCROW)
        return key
    return load_public_key(text, KEY_PURPOSE_ESCROW)


def _check_curve(key, purpose):
    if purpose is None:
        return
    expected = KEY_CURVES[purpose]
    if key.get('kty') != 'EC' or key.get('crv') != expected:
        raise CryptoError('%s keys must be EC %s' % (purpose, expected))


def key_entry_attrs(key, purpose, created=None, with_private=True):
    """LDAP attributes for a ``fngWinKey`` entry (RDN ``cn=<kid>``).

    Shared by the API (key rotation) and the update plugin (initial keys)
    so that both produce identical entries.
    """
    _check_curve(key, purpose)
    attrs = {
        'objectclass': ['top', 'fngWinKey'],
        'cn': [key_id(key)],
        'fngWinKeyPurpose': [purpose],
        'fngWinKeyPublic': [public_jwk_json(key)],
        'fngWinKeyCreated': [created or utcnow()],
    }
    if with_private:
        attrs['fngWinKeyPrivate'] = [private_key_der(key)]
    return attrs


# ---------------------------------------------------------------------------
# Enrollment tokens (design section 7.3.3 / 7.3.4)
# ---------------------------------------------------------------------------

_TOKEN_CLAIMS = {
    'iss': str, 'srv': str, 'aud': str, 'jti': str, 'iat': int, 'nbf': int,
    'exp': int, 'realm': str, 'sub': str, 'dom': list, 'max': int,
    'ucl': list, 'hg': list, 'ca': str,
}


def token_digest(token):
    """``sha256:<hex>`` of the compact token text."""
    return sha256_tag(token.encode('ascii'))


def token_header(token):
    """Decode and check the protected header of a compact JWS token.

    Raises TokenError('invalid') unless ``alg=ES256``,
    ``typ=fng-enroll+jwt`` and ``kid`` is a non-empty string.
    """
    if not isinstance(token, str) or len(token) > TOKEN_MAX_LENGTH:
        raise TokenError('invalid', 'malformed token')
    parts = token.split('.')
    if len(parts) != 3 or not all(parts):
        raise TokenError('invalid', 'malformed token')
    try:
        header = _json_segment(parts[0], 'token header')
    except CryptoError:
        raise TokenError('invalid', 'malformed token header')
    kid = header.get('kid')
    if (header.get('alg') != TOKEN_ALG or header.get('typ') != TOKEN_TYP or
            not isinstance(kid, str) or not kid or
            set(header) - {'alg', 'typ', 'kid'}):
        raise TokenError('invalid', 'unsupported token header')
    return header


def sign_token(key, claims):
    """Sign *claims* (dict) with the enrollment key; return a compact JWS."""
    _check_curve(key, KEY_PURPOSE_ENROLL)
    header = {'alg': TOKEN_ALG, 'typ': TOKEN_TYP, 'kid': key_id(key)}
    token = jws.JWS(canonical_json(claims))
    token.add_signature(key, alg=TOKEN_ALG, protected=json_encode(header))
    return token.serialize(compact=True)


def verify_token(token, public_key, realm, now=None, skew=CLOCK_SKEW):
    """Verify the signature and the time/audience/realm claims of a token.

    Returns the claims dict.  The caller still has to compare the claims
    with the LDAP token entry (design section 7.3.4 step 4).
    """
    token_header(token)
    _check_curve(public_key, KEY_PURPOSE_ENROLL)
    verifier = jws.JWS()
    verifier.allowed_algs = [TOKEN_ALG]
    try:
        verifier.deserialize(token)
        verifier.verify(public_key, alg=TOKEN_ALG)
    except (JWException, ValueError, TypeError):
        raise TokenError('invalid', 'token signature does not verify')
    try:
        claims = json.loads(verifier.payload.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        raise TokenError('invalid', 'token payload is not JSON')
    if not isinstance(claims, dict):
        raise TokenError('invalid', 'token payload must be an object')
    for name, typ in _TOKEN_CLAIMS.items():
        value = claims.get(name)
        if typ is int:
            ok = isinstance(value, int) and not isinstance(value, bool)
        else:
            ok = isinstance(value, typ)
        if not ok:
            raise TokenError('invalid', 'token claim %s is missing' % name)
    for name in ('dom', 'ucl', 'hg'):
        if not all(isinstance(v, str) for v in claims[name]):
            raise TokenError('invalid', 'token claim %s is malformed' % name)
    if claims['aud'] != TOKEN_AUD:
        raise TokenError('invalid', 'token audience mismatch')
    if claims['realm'] != realm:
        raise TokenError('invalid', 'token realm mismatch')
    if now is None:
        now = utcnow()
    now = to_epoch(now)
    if claims['nbf'] > now + skew:
        raise TokenError('expired', 'token is not yet valid')
    if claims['exp'] <= now - skew:
        raise TokenError('expired', 'token has expired')
    return claims


# ---------------------------------------------------------------------------
# Escrow envelopes (design section 10.2)
# ---------------------------------------------------------------------------

def envelope_header(envelope):
    """Decode and validate the protected header of an escrow JWE without
    decrypting it.  Returns the header dict.

    Checks: compact form with 5 parts and an empty encrypted key (direct
    key agreement), size <= 8 KiB, ``alg=ECDH-ES``, ``enc=A256GCM``, an
    ephemeral P-384 public key, ``cty``, ``kid`` and the ``fng`` context.
    """
    if not isinstance(envelope, str) or len(envelope) > ENVELOPE_MAX_LENGTH:
        raise CryptoError('envelope is too large or not a string')
    parts = envelope.split('.')
    if len(parts) != 5:
        raise CryptoError('envelope is not a compact JWE')
    if parts[1] != '':
        raise CryptoError('envelope must use direct key agreement')
    if not all(parts[i] for i in (0, 2, 3, 4)):
        raise CryptoError('envelope has empty segments')
    for part in parts[2:]:
        b64url_decode(part)
    header = _json_segment(parts[0], 'envelope header')
    if header.get('alg') != ESCROW_ALG or header.get('enc') != ESCROW_ENC:
        raise CryptoError('envelope must use ECDH-ES with A256GCM')
    if header.get('cty') != ESCROW_CTY:
        raise CryptoError('envelope content type mismatch')
    if not isinstance(header.get('kid'), str) or not header['kid']:
        raise CryptoError('envelope kid is missing')
    epk = header.get('epk')
    if (not isinstance(epk, dict) or epk.get('kty') != 'EC' or
            epk.get('crv') != KEY_CURVES[KEY_PURPOSE_ESCROW] or
            'd' in epk or not isinstance(epk.get('x'), str) or
            not isinstance(epk.get('y'), str)):
        raise CryptoError('envelope ephemeral key must be EC P-384')
    if set(header) - {'alg', 'enc', 'kid', 'epk', 'cty', 'fng', 'apu',
                      'apv'}:
        raise CryptoError('envelope header has unexpected members')
    if header.get('apu', '') != '' or header.get('apv', '') != '':
        raise CryptoError('envelope must use empty apu and apv')
    validate_fng_context(header.get('fng'))
    return header


def validate_fng_context(fng):
    """Validate the ``fng`` member of an envelope header."""
    if not isinstance(fng, dict):
        raise CryptoError('envelope fng context is missing')
    if fng.get('v') != ESCROW_VERSION:
        raise CryptoError('unsupported envelope version')
    typ = fng.get('typ')
    if typ not in ENVELOPE_TYPES:
        raise CryptoError('unsupported envelope type')
    for name in ('host', 'huid', 'ts'):
        if not isinstance(fng.get(name), str) or not fng[name]:
            raise CryptoError('envelope fng.%s is missing' % name)
    try:
        parse_rfc3339(fng['ts'])
    except ValueError:
        raise CryptoError('envelope fng.ts is not RFC 3339 UTC')
    if typ == 'laps':
        allowed = {'v', 'typ', 'host', 'huid', 'ts', 'acct', 'seq'}
        acct = fng.get('acct')
        if not isinstance(acct, str) or not 0 < len(acct) <= 20:
            raise CryptoError('envelope fng.acct is invalid')
        seq = fng.get('seq')
        if (not isinstance(seq, int) or isinstance(seq, bool) or
                not 0 < seq < 2 ** 53):
            raise CryptoError('envelope fng.seq is invalid')
    else:
        allowed = {'v', 'typ', 'host', 'huid', 'ts', 'vol', 'drive', 'pid'}
        if not isinstance(fng.get('vol'), str) or not _VOLUME_RE.match(
                fng['vol']):
            raise CryptoError('envelope fng.vol is invalid')
        if not isinstance(fng.get('drive', ''), str) or not _DRIVE_RE.match(
                fng.get('drive', '')):
            raise CryptoError('envelope fng.drive is invalid')
        if not isinstance(fng.get('pid'), str) or not _GUID_RE.match(
                fng['pid']):
            raise CryptoError('envelope fng.pid must be an uppercase GUID '
                              'in braces')
    if set(fng) - allowed:
        raise CryptoError('envelope fng context has unexpected members')


def encrypt_envelope(public_key, fng, plaintext):
    """Encrypt *plaintext* (dict) to the escrow key; return a compact JWE.

    Used by tests and for the cross-implementation vectors; production
    envelopes are created by the agent.
    """
    _check_curve(public_key, KEY_PURPOSE_ESCROW)
    validate_fng_context(fng)
    header = {
        'alg': ESCROW_ALG, 'enc': ESCROW_ENC, 'kid': key_id(public_key),
        'cty': ESCROW_CTY, 'fng': fng,
    }
    pub = jwk.JWK(**public_key.export_public(as_dict=True))
    token = jwe.JWE(canonical_json(plaintext), protected=json_encode(header))
    token.add_recipient(pub)
    return token.serialize(compact=True)


def decrypt_envelope(private_key, envelope):
    """Decrypt an escrow envelope; return ``(header, plaintext_dict)``.

    The header is validated first; the AAD (the protected header) binds the
    ``fng`` context to the ciphertext.  The caller must compare the context
    with the LDAP entry and the plaintext with the context.
    """
    header = envelope_header(envelope)
    _check_curve(private_key, KEY_PURPOSE_ESCROW)
    if header['kid'] != key_id(private_key):
        raise CryptoError('envelope was not made for this key')
    token = jwe.JWE()
    token.allowed_algs = [ESCROW_ALG, ESCROW_ENC]
    try:
        token.deserialize(envelope, key=private_key)
    except (JWException, ValueError, TypeError):
        raise CryptoError('envelope does not decrypt')
    try:
        plaintext = json.loads(token.payload.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        raise CryptoError('envelope plaintext is not JSON')
    if not isinstance(plaintext, dict):
        raise CryptoError('envelope plaintext must be an object')
    fng = header['fng']
    if fng['typ'] == 'laps':
        if (set(plaintext) != {'acct', 'password'} or
                plaintext['acct'] != fng['acct'] or
                not isinstance(plaintext['password'], str) or
                not 0 < len(plaintext['password']) <= 256):
            raise CryptoError('envelope plaintext does not match its context')
    else:
        if (set(plaintext) != {'pid', 'recovery_password'} or
                plaintext['pid'] != fng['pid'] or
                not isinstance(plaintext['recovery_password'], str) or
                not _RECOVERY_RE.match(plaintext['recovery_password'])):
            raise CryptoError('envelope plaintext does not match its context')
    return header, plaintext
