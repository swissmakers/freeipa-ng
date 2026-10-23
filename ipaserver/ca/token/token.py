#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Token interface: key handles, secrets, signers, PKCS#11 implementation.

See ``doc/ng/ca-design.md`` 14.3 for object lookup by nickname, key
attributes and mechanism selection. Owner: W1-token.

* Lookup by nickname: the certificate object with ``CKA_LABEL=nickname``
  (several: the newest ``notBefore``/``notAfter`` wins, like NSS); the
  private key is the ``CKO_PRIVATE_KEY`` with the certificate's
  ``CKA_ID``, else the one whose ``CKA_ID`` is the NSS key id of the
  certificate key, else the one labelled *nickname* (a key without a
  certificate). ``token:nickname`` prefixes must name this token.
* Generated keys: ``CKA_TOKEN``, ``CKA_PRIVATE`` and ``CKA_SENSITIVE``
  true, ``CKA_EXTRACTABLE`` as requested, ``CKA_LABEL=nickname`` and
  ``CKA_ID`` = :func:`key_id_for_public_key` on both key objects.
* Session secrets are created in the pool's long-lived owner session
  (:meth:`~.module.SessionPool.owner_session`) so that they survive the
  replacement of other pooled sessions; they are sensitive and never
  read back.
* Every failure of an unwrap or decryption is reported as
  :class:`~ipaserver.ca.errors.DecryptionError` with one fixed message.
"""

import abc
import hashlib
import logging
import os
import threading
import time

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    encode_dss_signature)

from ipaserver.ca import constants, errors
from ipaserver.ca.token import pkcs11 as p11
from ipaserver.ca.token.module import PKCS11Module, SessionPool
from ipaserver.ca.x509 import algorithms, der
from ipaserver.ca.x509 import verify as x509_verify

logger = logging.getLogger(__name__)

PADDING_PKCS1V15 = 'pkcs1v15'
PADDING_OAEP = 'oaep'
MECH_AES_CBC_PAD = 'AES-CBC-PAD'
MECH_DES3_CBC_PAD = 'DES3-CBC-PAD'
MECH_AES_KWP = 'AES-KWP'

SECRET_AES = 'AES'
SECRET_DES3 = 'DES3'
#: secret type -> allowed lengths in octets
SECRET_LENGTHS = {SECRET_AES: (16, 24, 32), SECRET_DES3: (24,)}

RSA_MIN_BITS = 2048
RSA_MAX_BITS = 8192
MAX_SIGN_DATA = 1 << 26
MAX_CIPHER_DATA = 1 << 26
MAX_WRAPPED = 1 << 16
MAX_NICKNAME = 255
#: fixed message of every unwrap/decrypt failure (design 10.5)
DECRYPTION_FAILED = 'Decryption failed'

KEY_RSA = algorithms.KEY_RSA
KEY_EC = algorithms.KEY_EC
KEY_ML_DSA = algorithms.KEY_ML_DSA

_KEY_TYPES = {p11.CKK_RSA: KEY_RSA, p11.CKK_EC: KEY_EC,
              p11.CKK_ML_DSA: KEY_ML_DSA}
_CKK = {KEY_RSA: p11.CKK_RSA, KEY_EC: p11.CKK_EC}
_RSA_SIGN = {
    'sha1': p11.CKM_SHA1_RSA_PKCS, 'sha224': p11.CKM_SHA224_RSA_PKCS,
    'sha256': p11.CKM_SHA256_RSA_PKCS, 'sha384': p11.CKM_SHA384_RSA_PKCS,
    'sha512': p11.CKM_SHA512_RSA_PKCS,
}
_RSA_PSS = {
    'sha256': p11.CKM_SHA256_RSA_PKCS_PSS,
    'sha384': p11.CKM_SHA384_RSA_PKCS_PSS,
    'sha512': p11.CKM_SHA512_RSA_PKCS_PSS,
}
_HASH_MECH = {
    'sha1': p11.CKM_SHA_1, 'sha224': p11.CKM_SHA224,
    'sha256': p11.CKM_SHA256, 'sha384': p11.CKM_SHA384,
    'sha512': p11.CKM_SHA512,
}
_MGF = {
    'sha1': p11.CKG_MGF1_SHA1, 'sha224': p11.CKG_MGF1_SHA224,
    'sha256': p11.CKG_MGF1_SHA256, 'sha384': p11.CKG_MGF1_SHA384,
    'sha512': p11.CKG_MGF1_SHA512,
}
_OAEP_HASHES = ('sha1', 'sha256', 'sha384', 'sha512')
_CIPHERS = {
    MECH_AES_CBC_PAD: (SECRET_AES, p11.CKM_AES_CBC_PAD, 16),
    MECH_DES3_CBC_PAD: (SECRET_DES3, p11.CKM_DES3_CBC_PAD, 8),
}


def key_id_for_public_key(public_key):
    """NSS CKA_ID: SHA-1 of the RSA modulus or the EC public point.

    This is ``PK11_MakeIDFromPubKey`` (modulus as unsigned big-endian
    integer without leading zeros; EC point uncompressed, without the DER
    OCTET STRING wrapper). Verified against the oracle's NSS database.
    """
    if isinstance(public_key, rsa.RSAPublicKey):
        n = public_key.public_numbers().n
        return hashlib.sha1(n.to_bytes((n.bit_length() + 7) // 8,
                                       'big')).digest()
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        point = public_key.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint)
        return hashlib.sha1(point).digest()
    raise errors.CAValueError("no NSS key id for %s keys"
                              % type(public_key).__name__)


def digest_info(hash_name, digest):
    """DER PKCS#1 DigestInfo for RSA PKCS#1 v1.5 over a digest."""
    return der.encode_sequence([
        der.encode_sequence([der.encode_oid(algorithms.HASH_OIDS[hash_name]),
                             der.encode_null()]),
        der.encode_octet_string(digest)])


def _check_bytes(value, what, maximum):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise errors.CAValueError("%s must be bytes" % what)
    value = bytes(value)
    if len(value) > maximum:
        raise errors.CAValueError("%s is too large" % what)
    return value


class KeyHandle:
    """Reference to a private key stored on a token (no key material)."""

    __slots__ = ('nickname', 'key_id', 'key_type', 'key_size', 'curve_oid',
                 'public_key', 'token', 'handle')

    def __init__(self, nickname, key_id, key_type, key_size, public_key,
                 token, curve_oid=None, handle=None):
        self.nickname = nickname
        self.key_id = key_id
        self.key_type = key_type
        self.key_size = key_size
        self.public_key = public_key
        self.token = token
        self.curve_oid = curve_oid
        self.handle = handle

    def __repr__(self):
        return 'KeyHandle(%r, %s-%s)' % (self.nickname, self.key_type,
                                         self.key_size)


class SecretHandle:
    """Session secret key on a token; destroyed on context exit."""

    __slots__ = ('key_type', 'length', 'extractable', 'token', 'handle')

    def __init__(self, key_type, length, extractable, token, handle=None):
        self.key_type = key_type
        self.length = length
        self.extractable = extractable
        self.token = token
        self.handle = handle

    def destroy(self):
        """Destroy the session object (idempotent)."""
        handle, self.handle = self.handle, None
        if handle is not None and self.token is not None:
            self.token._destroy_secret(handle)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.destroy()

    def __repr__(self):
        return 'SecretHandle(%s-%d)' % (self.key_type, self.length * 8)


class Signer:
    """Signs data with a token key using one signature algorithm.

    :param key: :class:`KeyHandle`
    :param algorithm: :class:`ipaserver.ca.x509.algorithms.SignatureAlgorithm`
        or JSS name
    :raises CAValueError: when the algorithm does not fit the key or is
        verification-only (SHA-1, MD5)
    """

    def __init__(self, key, algorithm):
        if not isinstance(key, KeyHandle):
            raise errors.CAValueError("Signer needs a KeyHandle")
        algorithm = algorithms.get_signature_algorithm(algorithm)
        _check_algorithm(key, algorithm)
        self.key = key
        self.algorithm = algorithm

    @property
    def public_key(self):
        """cryptography public key of the signing key."""
        return self.key.public_key

    def sign(self, data):
        """Return the signature value (ECDSA as DER Ecdsa-Sig-Value)."""
        return self.key.token.sign(self.key, self.algorithm, data)

    def __repr__(self):
        return 'Signer(%r, %s)' % (self.key.nickname, self.algorithm.name)


def _check_algorithm(key, algorithm):
    if not algorithm.can_sign:
        raise errors.CAValueError("%s is not allowed for signing"
                                  % algorithm.name)
    if algorithm.key_type != key.key_type:
        raise errors.CAValueError("%s cannot be used with a %s key"
                                  % (algorithm.name, key.key_type))


def normalize_key_type(key_type):
    """Return ``RSA``, ``EC`` or ``ML-DSA`` for a key type name."""
    if not isinstance(key_type, str):
        raise errors.CAValueError("key type must be a string")
    value = key_type.strip().upper()
    if value in ('RSA',):
        return KEY_RSA
    if value in ('EC', 'ECC', 'ECDSA'):
        return KEY_EC
    if value in ('ML-DSA', 'MLDSA'):
        return KEY_ML_DSA
    raise errors.CAValueError("unsupported key type %r" % (key_type,))


def resolve_key_parameters(key_type, key_size=None, curve=None):
    """Validate key generation parameters.

    :returns: ``(key_type, key_size, curve_oid)``
    """
    key_type = normalize_key_type(key_type)
    if key_type == KEY_RSA:
        size = 2048 if key_size is None else key_size
        if isinstance(size, bool) or not isinstance(size, int) or \
                not RSA_MIN_BITS <= size <= RSA_MAX_BITS or size % 256:
            raise errors.CAValueError("unsupported RSA key size %r"
                                      % (key_size,))
        return key_type, size, None
    if key_type == KEY_EC:
        if curve is None:
            by_size = {None: 'P-256', 256: 'P-256', 384: 'P-384',
                       521: 'P-521'}
            if key_size not in by_size:
                raise errors.CAValueError("unsupported EC key size %r"
                                          % (key_size,))
            curve = by_size[key_size]
        oid = algorithms.curve_oid(curve)
        bits = algorithms.CURVE_BITS.get(oid)
        if bits is None:
            raise errors.CAValueError("unsupported curve %r" % (curve,))
        if key_size is not None and key_size != bits:
            raise errors.CAValueError("key size %r does not match curve %r"
                                      % (key_size, curve))
        return key_type, bits, oid
    raise errors.MechanismNotSupported("ML-DSA key generation is not "
                                       "supported")


class Token(abc.ABC):
    """Abstract token; every method is thread-safe."""

    label = None

    @abc.abstractmethod
    def get_certificate(self, nickname):
        """Return the DER certificate stored under *nickname*.

        :raises KeyNotFound:
        """

    @abc.abstractmethod
    def list_certificates(self):
        """Return ``[(nickname, der)]``."""

    @abc.abstractmethod
    def import_certificate(self, nickname, cert_der):
        """Store a certificate object labelled *nickname*."""

    @abc.abstractmethod
    def delete_certificate(self, nickname):
        """Delete the certificate object(s) labelled *nickname*.

        :returns: number of deleted objects (0 when absent)
        """

    def has_private_key(self, nickname):
        """True if the private key of *nickname* is present."""
        try:
            self.get_private_key(nickname)
        except errors.KeyNotFound:
            return False
        return True

    @abc.abstractmethod
    def get_private_key(self, nickname):
        """Return a :class:`KeyHandle`.

        :raises KeyNotFound:
        """

    @abc.abstractmethod
    def list_private_keys(self):
        """Return the sorted labels of all private keys."""

    @abc.abstractmethod
    def generate_key_pair(self, nickname, key_type, key_size=None,
                          curve=None, extractable=False):
        """Generate a token key pair; returns a :class:`KeyHandle`.

        Callers pass ``extractable=True`` on the NSS softoken for every CA,
        system and LWCA key (Custodia exports) and False on HSMs
        (design 14.3).

        :raises CAValueError: when a private key with that nickname exists
        """

    @abc.abstractmethod
    def delete_private_key(self, nickname):
        """Delete the private (and public) key objects of *nickname*.

        :returns: number of deleted objects (0 when absent)
        """

    def signer(self, nickname, algorithm):
        """Return a :class:`Signer` for *nickname*."""
        return Signer(self.get_private_key(nickname), algorithm)

    @abc.abstractmethod
    def sign(self, key, algorithm, data):
        """Sign *data*; returns the signature value."""

    @abc.abstractmethod
    def generate_secret(self, key_type, length, extractable=False):
        """Generate a session secret (``AES`` or ``DES3``)."""

    @abc.abstractmethod
    def rsa_unwrap_secret(self, key, wrapped, padding, oaep_hash='sha256',
                          key_type='AES', length=16):
        """Unwrap a secret with an RSA private key into the token.

        The ``C_UnwrapKey`` template fixes ``CKA_KEY_TYPE`` and
        ``CKA_VALUE_LEN`` from *key_type*/*length* (session object,
        sensitive, not extractable); the key bytes never reach Python
        (design 10.5).

        :raises DecryptionError: uniform failure (one fixed message)
        """

    @abc.abstractmethod
    def rsa_wrap_secret(self, public_key, secret, padding,
                        oaep_hash='sha256'):
        """Wrap a secret with an RSA public key; returns the bytes."""

    @abc.abstractmethod
    def encrypt(self, secret, mechanism, iv, data):
        """Encrypt with a secret (``AES-CBC-PAD``/``DES3-CBC-PAD``)."""

    @abc.abstractmethod
    def decrypt(self, secret, mechanism, iv, data):
        """Decrypt with a secret.

        :raises DecryptionError:
        """

    @abc.abstractmethod
    def wrap_private_key(self, secret, mechanism, iv, key):
        """Wrap a private key (PKCS#8 inside) with a secret."""

    @abc.abstractmethod
    def unwrap_private_key(self, secret, mechanism, iv, wrapped, nickname,
                           public_key, extractable=True):
        """Unwrap a PKCS#8 private key as a token object.

        :raises DecryptionError: uniform failure
        """

    @abc.abstractmethod
    def random(self, length):
        """Return *length* random bytes from the token."""

    @abc.abstractmethod
    def reload_if_changed(self):
        """Re-read objects when the generation file changed (True if so)."""

    @abc.abstractmethod
    def close(self):
        """Release sessions and finalize the module (idempotent)."""

    def _destroy_secret(self, handle):
        """Destroy a secret object (used by :meth:`SecretHandle.destroy`)."""

    # helpers shared by the implementations

    def _nickname(self, nickname):
        """Validate *nickname* and strip a ``token:`` prefix."""
        if not isinstance(nickname, str) or not nickname.strip() or \
                len(nickname) > MAX_NICKNAME or \
                any(c in nickname for c in '\x00\r\n'):
            raise errors.CAValueError("invalid nickname %r"
                                      % (str(nickname)[:64],))
        try:
            token, label = constants.split_token_nickname(nickname)
        except ValueError:
            raise errors.CAValueError("invalid nickname %r"
                                      % (nickname[:64],))
        if token is not None and token not in self._token_aliases():
            raise errors.KeyNotFound("%s is not on token %s"
                                     % (nickname, self.label))
        return label

    def _token_aliases(self):
        return frozenset((self.label,))


def _check_secret_length(session, handle, length):
    """Check the length of an unwrapped secret.

    The template cannot always carry ``CKA_VALUE_LEN`` (SoftHSM 2.6
    refuses it; DES3 templates never have it) and tokens differ in how
    they treat a shorter or longer plaintext. ``CKA_VALUE_LEN`` is
    readable even for sensitive keys: a wrong length (for instance the
    random-length result of PKCS#1 v1.5 implicit rejection) destroys the
    key and fails uniformly (design 10.5(b)). A token that does not reveal
    the length (no value, or 0 as SoftHSM 2.6 reports for every unwrapped
    key) cannot be checked here; its callers must treat a later cipher
    failure of the secret as a failed unwrap (the KRA does, design 18.6).

    :raises DecryptionError:
    """
    try:
        actual = session.get_attributes(
            handle, [p11.CKA_VALUE_LEN]).get(p11.CKA_VALUE_LEN)
    except errors.CAError as e:
        logger.debug("cannot read the unwrapped key length: %s",
                     p11.rv_name(p11.error_rv(e) or 0))
        actual = -1
    if not actual or actual == length:
        return
    logger.debug("unwrapped secret has length %s, expected %d", actual,
                 length)
    try:
        session.destroy_object(handle)
    except errors.CAError:
        logger.debug("cannot destroy an unwrapped secret of wrong length")
    raise errors.DecryptionError(DECRYPTION_FAILED)


def _public_key_from_attributes(key_type, attrs):
    """Build a cryptography public key from RSA or EC attributes."""
    if key_type == KEY_RSA:
        n = attrs.get(p11.CKA_MODULUS)
        e = attrs.get(p11.CKA_PUBLIC_EXPONENT)
        if not n or not e:
            return None
        return rsa.RSAPublicNumbers(int.from_bytes(e, 'big'),
                                    int.from_bytes(n, 'big')).public_key()
    if key_type == KEY_EC:
        params = attrs.get(p11.CKA_EC_PARAMS)
        point = attrs.get(p11.CKA_EC_POINT)
        if not params or not point:
            return None
        oid = der.read_oid(params)
        curve = algorithms.cryptography_curve(oid)
        size = 1 + 2 * ((curve.key_size + 7) // 8)
        if not (len(point) == size and point[0] == 4):
            tlv = der.read_single(point, der.TAG_OCTET_STRING)
            point = tlv.content(point)
        return ec.EllipticCurvePublicKey.from_encoded_point(curve, point)
    return None


def _public_template(public_key):
    """Attributes describing *public_key* (RSA or EC)."""
    if isinstance(public_key, rsa.RSAPublicKey):
        numbers = public_key.public_numbers()
        return {
            p11.CKA_KEY_TYPE: p11.CKK_RSA,
            p11.CKA_MODULUS: numbers.n.to_bytes(
                (numbers.n.bit_length() + 7) // 8, 'big'),
            p11.CKA_PUBLIC_EXPONENT: numbers.e.to_bytes(
                (numbers.e.bit_length() + 7) // 8, 'big'),
        }
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        point = public_key.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint)
        return {
            p11.CKA_KEY_TYPE: p11.CKK_EC,
            p11.CKA_EC_PARAMS: der.encode_oid(
                algorithms.curve_oid(public_key.curve)),
            p11.CKA_EC_POINT: der.encode_octet_string(point),
        }
    raise errors.CAValueError("unsupported public key type %s"
                              % type(public_key).__name__)


def _cert_public_key(cert):
    """Public key of a certificate (MechanismNotSupported if unknown)."""
    try:
        return cert.public_key()
    except Exception as e:  # cryptography UnsupportedAlgorithm, ValueError
        raise errors.MechanismNotSupported(
            "unsupported certificate key: %s" % e)


def _key_info(public_key):
    key_type, key_size, curve = algorithms.public_key_type(public_key)
    if key_type not in (KEY_RSA, KEY_EC):
        raise errors.MechanismNotSupported("unsupported key type %s"
                                           % key_type)
    return key_type, key_size, curve


class PKCS11Token(Token):
    """Token backed by a PKCS#11 module.

    :param module_path: library path
    :param token_label: label of the token to use (or a tuple of
        acceptable labels)
    :param pin_provider: ``callable() -> bytes``
    :param init_parameters: NSS ``LibraryParameters`` bytes or None
    :param generation_file: path whose mtime signals NSS DB changes
    :param function_list_symbol: ``C_GetFunctionList`` or the NSS FIPS
        ``FC_GetFunctionList``
    :raises TokenError: when the module cannot be loaded, the token is
        absent or the PIN is wrong
    """

    def __init__(self, module_path, token_label, pin_provider,
                 init_parameters=None, session_pool_size=8,
                 generation_file=None, reload_check_interval=5, clock=None,
                 function_list_symbol='C_GetFunctionList'):
        if isinstance(reload_check_interval, bool) or \
                not isinstance(reload_check_interval, (int, float)) or \
                reload_check_interval < 0:
            raise errors.CAValueError("invalid reload_check_interval")
        self._module = PKCS11Module(module_path, init_parameters,
                                    function_list_symbol)
        self._module.initialize()
        try:
            self.slot_id = self._module.find_slot(token_label)
            self.label = next(
                s.token_label for s in self._module.slots()
                if s.slot_id == self.slot_id)
            self._pool = SessionPool(self._module, self.slot_id,
                                     pin_provider, session_pool_size)
            self._pool.check_login()
            self.mechanisms = self._module.mechanisms(self.slot_id)
        except BaseException:
            self._module.finalize()
            raise
        self.clock = clock
        self._unwrap_value_len = True
        self._pid = os.getpid()
        self._lock = threading.RLock()
        self._keys = {}
        self._certs = {}
        self._closed = False
        self._generation_file = generation_file
        self._reload_interval = reload_check_interval
        self._generation_state = self._generation_stat()
        self._next_check = time.monotonic() + reload_check_interval

    # -- infrastructure ----------------------------------------------------

    @property
    def module(self):
        """The :class:`~.module.PKCS11Module`."""
        return self._module

    def _check_open(self):
        if self._closed:
            raise errors.TokenNotReady("token %s is closed" % self.label)
        if self._pid != os.getpid():
            raise errors.TokenNotReady("token %s was opened in another "
                                       "process" % self.label)

    def _invalidate(self):
        with self._lock:
            self._keys.clear()
            self._certs.clear()

    def _run(self, fn, read_write=False, owner=False, keys=()):
        """Run ``fn(session)`` once more after a stale-handle error."""
        self._check_open()
        for attempt in (0, 1):
            if owner:
                ctx = self._pool.owner_session()
            else:
                ctx = self._pool.session(read_write)
            try:
                with ctx as session:
                    return fn(session)
            except errors.CAError as e:
                rv = p11.error_rv(e)
                if attempt or rv not in p11.STALE_ERRORS:
                    raise
                logger.debug("retrying after %s", p11.rv_name(rv))
                self._invalidate()
                for key in keys:
                    key.handle = None
                if rv == p11.CKR_USER_NOT_LOGGED_IN:
                    self._pool.check_login()
        raise errors.TokenError("unreachable")

    def _generation_stat(self):
        if not self._generation_file:
            return None
        try:
            st = os.stat(self._generation_file)
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_ino, st.st_size)

    def reload_if_changed(self):
        """Re-read objects when the generation file changed (True if so).

        The file is checked at most every ``reload_check_interval``
        seconds; lookups call this method themselves.
        """
        if not self._generation_file:
            return False
        now = time.monotonic()
        with self._lock:
            if now < self._next_check:
                return False
            self._next_check = now + self._reload_interval
            state = self._generation_stat()
            if state == self._generation_state:
                return False
            self._generation_state = state
            self._keys.clear()
            self._certs.clear()
        logger.info("token %s: generation file changed, dropping cached "
                    "objects", self.label)
        return True

    def close(self):
        """Release sessions and finalize the module (idempotent)."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._keys.clear()
            self._certs.clear()
        if self._pid != os.getpid():
            return
        self._pool.close()
        self._module.finalize()

    def random(self, length):
        """Return *length* random bytes from the token."""
        return self._run(lambda s: s.generate_random(length))

    # -- object lookup -----------------------------------------------------

    def _cert_objects(self, session, label):
        return session.find_objects({p11.CKA_CLASS: p11.CKO_CERTIFICATE,
                                     p11.CKA_LABEL: label}, limit=64)

    def _best_certificate(self, session, label):
        """Return ``(handle, der, cka_id, cert)`` of the newest cert."""
        best = None
        for handle in self._cert_objects(session, label):
            attrs = session.get_attributes(handle, (
                p11.CKA_VALUE, p11.CKA_ID, p11.CKA_CERTIFICATE_TYPE))
            value = attrs[p11.CKA_VALUE]
            if not value or attrs[p11.CKA_CERTIFICATE_TYPE] not in (
                    None, p11.CKC_X_509):
                continue
            try:
                cert = crypto_x509.load_der_x509_certificate(value)
            except ValueError:
                logger.warning("token %s: unparsable certificate %r",
                               self.label, label)
                continue
            rank = (cert.not_valid_before_utc, cert.not_valid_after_utc)
            if best is None or rank > best[0]:
                best = (rank, handle, value, attrs[p11.CKA_ID], cert)
        return best[1:] if best is not None else None

    def get_certificate(self, nickname):
        """Return the DER certificate stored under *nickname*.

        :raises KeyNotFound:
        """
        label = self._nickname(nickname)
        self._check_open()
        self.reload_if_changed()
        with self._lock:
            cached = self._certs.get(label)
        if cached is not None:
            return cached
        found = self._run(lambda s: self._best_certificate(s, label))
        if found is None:
            raise errors.KeyNotFound("certificate %s not found on token %s"
                                     % (label, self.label))
        with self._lock:
            self._certs[label] = found[1]
        return found[1]

    def list_certificates(self):
        """Return ``[(nickname, der)]`` of every labelled certificate."""
        def op(session):
            result = []
            for handle in session.find_objects(
                    {p11.CKA_CLASS: p11.CKO_CERTIFICATE}, limit=10000):
                attrs = session.get_attributes(handle, (p11.CKA_LABEL,
                                                        p11.CKA_VALUE))
                if attrs[p11.CKA_LABEL] and attrs[p11.CKA_VALUE]:
                    result.append((attrs[p11.CKA_LABEL].decode(
                        'utf-8', 'replace'), attrs[p11.CKA_VALUE]))
            return result
        return sorted(self._run(op))

    def list_private_keys(self):
        """Return the sorted labels of all private keys."""
        def op(session):
            labels = set()
            for handle in session.find_objects(
                    {p11.CKA_CLASS: p11.CKO_PRIVATE_KEY}, limit=10000):
                label = session.get_attributes(
                    handle, (p11.CKA_LABEL,))[p11.CKA_LABEL]
                if label:
                    labels.add(label.decode('utf-8', 'replace'))
            return sorted(labels)
        return self._run(op)

    def _private_objects(self, session, template):
        query = {p11.CKA_CLASS: p11.CKO_PRIVATE_KEY}
        query.update(template)
        return session.find_objects(query, limit=16)

    def _resolve_private(self, session, label):
        """Return ``(private handle, certificate or None)``."""
        found = self._best_certificate(session, label)
        cert = None
        handles = []
        if found is not None:
            _handle, _der, cka_id, cert = found
            if cka_id:
                handles = self._private_objects(session,
                                                {p11.CKA_ID: cka_id})
            if not handles:
                try:
                    key_id = key_id_for_public_key(_cert_public_key(cert))
                except errors.CAError:
                    key_id = None
                if key_id:
                    handles = self._private_objects(session,
                                                    {p11.CKA_ID: key_id})
        if not handles:
            # a key without (or not matching) a certificate: its own public
            # key object describes it, never the certificate
            handles = self._private_objects(session, {p11.CKA_LABEL: label})
            cert = None
        if not handles:
            return None, None
        if len(handles) > 1:
            logger.warning("token %s: %d private keys for %r, using the "
                           "first", self.label, len(handles), label)
        return handles[0], cert

    def _key_handle(self, session, label, priv, cert):
        attrs = session.get_attributes(priv, (
            p11.CKA_KEY_TYPE, p11.CKA_ID, p11.CKA_MODULUS,
            p11.CKA_PUBLIC_EXPONENT))
        key_type = _KEY_TYPES.get(attrs[p11.CKA_KEY_TYPE])
        if key_type is None:
            raise errors.TokenError("private key %s has an unsupported "
                                    "type" % label)
        key_id = attrs[p11.CKA_ID] or b''
        public_key = None
        if cert is not None:
            public_key = _cert_public_key(cert)
        if public_key is None and key_id:
            for pub in session.find_objects({
                    p11.CKA_CLASS: p11.CKO_PUBLIC_KEY,
                    p11.CKA_ID: key_id}, limit=4):
                public_key = _public_key_from_attributes(
                    key_type, session.get_attributes(pub, (
                        p11.CKA_MODULUS, p11.CKA_PUBLIC_EXPONENT,
                        p11.CKA_EC_PARAMS, p11.CKA_EC_POINT)))
                if public_key is not None:
                    break
        if public_key is None and key_type == KEY_RSA:
            public_key = _public_key_from_attributes(key_type, attrs)
        if public_key is None:
            raise errors.KeyNotFound("public key of %s not found on token "
                                     "%s" % (label, self.label))
        if key_type == KEY_RSA and attrs[p11.CKA_MODULUS]:
            if not isinstance(public_key, rsa.RSAPublicKey) or \
                    int.from_bytes(attrs[p11.CKA_MODULUS], 'big') != \
                    public_key.public_numbers().n:
                raise errors.TokenError("private key %s does not match its "
                                        "certificate" % label)
        _kt, key_size, curve = _key_info(public_key)
        if _kt != key_type:
            raise errors.TokenError("private key %s does not match its "
                                    "certificate" % label)
        return KeyHandle(label, key_id, key_type, key_size, public_key,
                         self, curve_oid=curve, handle=priv)

    def get_private_key(self, nickname):
        """Return a :class:`KeyHandle`.

        :raises KeyNotFound:
        """
        label = self._nickname(nickname)
        self._check_open()
        self.reload_if_changed()
        with self._lock:
            cached = self._keys.get(label)
        if cached is not None:
            return cached

        def op(session):
            priv, cert = self._resolve_private(session, label)
            if priv is None:
                return None
            return self._key_handle(session, label, priv, cert)
        key = self._run(op)
        if key is None:
            raise errors.KeyNotFound("private key %s not found on token %s"
                                     % (label, self.label))
        with self._lock:
            self._keys[label] = key
        return key

    def _private_handle(self, session, key):
        """Return a valid object handle of *key* in this process."""
        if not isinstance(key, KeyHandle) or key.token is not self:
            raise errors.CAValueError("key does not belong to token %s"
                                      % self.label)
        if key.handle is not None:
            return key.handle
        handles = []
        if key.key_id:
            handles = self._private_objects(session, {p11.CKA_ID:
                                                      key.key_id})
        if not handles:
            handles = self._private_objects(session,
                                            {p11.CKA_LABEL: key.nickname})
        if not handles:
            raise errors.KeyNotFound("private key %s not found on token %s"
                                     % (key.nickname, self.label))
        key.handle = handles[0]
        return key.handle

    # -- certificates --------------------------------------------------------

    def import_certificate(self, nickname, cert_der):
        """Store a certificate object labelled *nickname* (idempotent)."""
        label = self._nickname(nickname)
        cert_der = _check_bytes(cert_der, 'certificate', MAX_WRAPPED * 4)
        try:
            cert = crypto_x509.load_der_x509_certificate(cert_der)
        except ValueError as e:
            raise errors.CAValueError("invalid certificate: %s" % e)
        tbs = der.split_sequence(x509_verify.split_signed(cert_der)[0])
        if tbs[0][:1] == b'\xa0':
            tbs = tbs[1:]
        template = {
            p11.CKA_CLASS: p11.CKO_CERTIFICATE,
            p11.CKA_CERTIFICATE_TYPE: p11.CKC_X_509,
            p11.CKA_TOKEN: True,
            p11.CKA_PRIVATE: False,
            p11.CKA_LABEL: label,
            p11.CKA_SUBJECT: tbs[4],
            p11.CKA_ISSUER: tbs[2],
            p11.CKA_SERIAL_NUMBER: tbs[0],
            p11.CKA_VALUE: cert_der,
        }
        try:
            template[p11.CKA_ID] = key_id_for_public_key(cert.public_key())
        except errors.CAValueError:
            pass

        def op(session):
            for handle in self._cert_objects(session, label):
                value = session.get_attributes(
                    handle, (p11.CKA_VALUE,))[p11.CKA_VALUE]
                if value == cert_der:
                    return False
            session.create_object(template)
            return True
        created = self._run(op, read_write=True)
        self._forget(label)
        if created:
            logger.debug("token %s: imported certificate %r", self.label,
                         label)

    def delete_certificate(self, nickname):
        """Delete the certificate object(s) labelled *nickname*."""
        label = self._nickname(nickname)

        def op(session):
            handles = self._cert_objects(session, label)
            for handle in handles:
                session.destroy_object(handle)
            return len(handles)
        try:
            return self._run(op, read_write=True)
        finally:
            self._forget(label)

    def _forget(self, label):
        with self._lock:
            self._certs.pop(label, None)
            self._keys.pop(label, None)

    # -- keys ----------------------------------------------------------------

    def generate_key_pair(self, nickname, key_type, key_size=None,
                          curve=None, extractable=False):
        """Generate a token key pair; returns a :class:`KeyHandle`."""
        label = self._nickname(nickname)
        if not isinstance(extractable, bool):
            raise errors.CAValueError("extractable must be bool")
        key_type, key_size, curve_oid = resolve_key_parameters(
            key_type, key_size, curve)
        if self.has_private_key(label):
            raise errors.CAValueError("a private key named %r already "
                                      "exists on token %s"
                                      % (label, self.label))
        public = {
            p11.CKA_CLASS: p11.CKO_PUBLIC_KEY,
            p11.CKA_KEY_TYPE: _CKK[key_type],
            p11.CKA_TOKEN: True,
            p11.CKA_PRIVATE: False,
            p11.CKA_LABEL: label,
            p11.CKA_VERIFY: True,
        }
        private = {
            p11.CKA_CLASS: p11.CKO_PRIVATE_KEY,
            p11.CKA_KEY_TYPE: _CKK[key_type],
            p11.CKA_TOKEN: True,
            p11.CKA_PRIVATE: True,
            p11.CKA_SENSITIVE: True,
            p11.CKA_EXTRACTABLE: extractable,
            p11.CKA_LABEL: label,
            p11.CKA_SIGN: True,
        }
        if key_type == KEY_RSA:
            mechanism = p11.CKM_RSA_PKCS_KEY_PAIR_GEN
            public.update({p11.CKA_MODULUS_BITS: key_size,
                           p11.CKA_PUBLIC_EXPONENT: b'\x01\x00\x01',
                           p11.CKA_ENCRYPT: True, p11.CKA_WRAP: True})
            private.update({p11.CKA_DECRYPT: True, p11.CKA_UNWRAP: True})
        else:
            mechanism = p11.CKM_EC_KEY_PAIR_GEN
            public[p11.CKA_EC_PARAMS] = der.encode_oid(curve_oid)

        def op(session):
            pub, priv = session.generate_key_pair(mechanism, public,
                                                  private)
            try:
                attrs = session.get_attributes(pub, (
                    p11.CKA_MODULUS, p11.CKA_PUBLIC_EXPONENT,
                    p11.CKA_EC_PARAMS, p11.CKA_EC_POINT))
                if key_type == KEY_EC and not attrs[p11.CKA_EC_PARAMS]:
                    attrs[p11.CKA_EC_PARAMS] = der.encode_oid(curve_oid)
                public_key = _public_key_from_attributes(key_type, attrs)
                if public_key is None:
                    raise errors.TokenError("cannot read the generated "
                                            "public key")
                key_id = key_id_for_public_key(public_key)
                try:
                    session.set_attributes(pub, {p11.CKA_ID: key_id})
                    session.set_attributes(priv, {p11.CKA_ID: key_id})
                except errors.PKCS11Error as e:
                    logger.warning("token %s: cannot set CKA_ID of %r: %s",
                                   self.label, label, e)
                    key_id = session.get_attributes(
                        priv, (p11.CKA_ID,))[p11.CKA_ID] or b''
            except BaseException:
                for handle in (priv, pub):
                    try:
                        session.destroy_object(handle)
                    except errors.CAError:
                        pass
                raise
            return KeyHandle(label, key_id, key_type, key_size, public_key,
                             self, curve_oid=curve_oid, handle=priv)
        key = self._run(op, read_write=True)
        with self._lock:
            self._keys[label] = key
        logger.info("token %s: generated %s-%d key %r (extractable=%s)",
                    self.label, key_type, key_size, label, extractable)
        return key

    def delete_private_key(self, nickname):
        """Delete the private (and public) key objects of *nickname*."""
        label = self._nickname(nickname)

        def op(session):
            priv, _cert = self._resolve_private(session, label)
            if priv is None:
                return 0
            key_id = session.get_attributes(priv, (p11.CKA_ID,))[p11.CKA_ID]
            session.destroy_object(priv)
            count = 1
            query = {p11.CKA_CLASS: p11.CKO_PUBLIC_KEY}
            if key_id:
                query[p11.CKA_ID] = key_id
            else:
                query[p11.CKA_LABEL] = label
            for pub in session.find_objects(query, limit=16):
                session.destroy_object(pub)
                count += 1
            return count
        try:
            return self._run(op, read_write=True)
        finally:
            self._forget(label)

    # -- signing -------------------------------------------------------------

    def sign(self, key, algorithm, data):
        """Sign *data*; returns the signature value.

        RSA PKCS#1 v1.5 uses ``CKM_SHA*_RSA_PKCS`` and falls back to
        ``CKM_RSA_PKCS`` over a DigestInfo; RSA-PSS uses
        ``CKM_SHA*_RSA_PKCS_PSS`` (salt = hash length, MGF1 with the same
        hash) or ``CKM_RSA_PKCS_PSS`` over the digest; ECDSA signs the
        digest with ``CKM_ECDSA`` and converts ``r||s`` to DER.
        """
        alg = algorithms.get_signature_algorithm(algorithm)
        if not isinstance(key, KeyHandle) or key.token is not self:
            raise errors.CAValueError("key does not belong to token %s"
                                      % self.label)
        _check_algorithm(key, alg)
        data = _check_bytes(data, 'data to sign', MAX_SIGN_DATA)
        if alg.key_type == KEY_ML_DSA:
            if not (algorithms.ml_dsa_supported() and
                    p11.CKM_ML_DSA in self.mechanisms):
                raise errors.MechanismNotSupported(
                    "ML-DSA signing needs a PKCS#11 3.2 module and ML-DSA "
                    "support in python-cryptography")
            return self._sign_raw(key, p11.CKM_ML_DSA, data)
        digest = hashlib.new(alg.hash_name, data).digest()
        if alg.key_type == KEY_EC:
            raw = self._sign_raw(key, p11.CKM_ECDSA, digest)
            if not raw or len(raw) % 2:
                raise errors.TokenError("invalid ECDSA signature length")
            half = len(raw) // 2
            return encode_dss_signature(int.from_bytes(raw[:half], 'big'),
                                        int.from_bytes(raw[half:], 'big'))
        if alg.pss:
            hash_mech = _HASH_MECH[alg.hash_name]
            mgf = _MGF[alg.hash_name]
            combined = _RSA_PSS[alg.hash_name]
            if not self.mechanisms or combined in self.mechanisms:
                try:
                    return self._sign_raw(key, p11.Mechanism.pss(
                        combined, hash_mech, mgf, alg.digest_size), data)
                except errors.MechanismNotSupported:
                    logger.debug("token %s lacks mechanism 0x%x", self.label,
                                 combined)
            return self._sign_raw(key, p11.Mechanism.pss(
                p11.CKM_RSA_PKCS_PSS, hash_mech, mgf, alg.digest_size),
                digest)
        combined = _RSA_SIGN[alg.hash_name]
        if not self.mechanisms or combined in self.mechanisms:
            try:
                return self._sign_raw(key, combined, data)
            except errors.MechanismNotSupported:
                logger.debug("token %s lacks mechanism 0x%x", self.label,
                             combined)
        return self._sign_raw(key, p11.CKM_RSA_PKCS,
                              digest_info(alg.hash_name, digest))

    def _sign_raw(self, key, mechanism, data):
        return self._run(
            lambda s: s.sign(mechanism, self._private_handle(s, key), data),
            keys=(key,))

    # -- secrets -------------------------------------------------------------

    def _secret_template(self, key_type, length, extractable):
        if key_type not in SECRET_LENGTHS:
            raise errors.CAValueError("unsupported secret type %r"
                                      % (key_type,))
        if length not in SECRET_LENGTHS[key_type]:
            raise errors.CAValueError("unsupported %s key length %r"
                                      % (key_type, length))
        template = {
            p11.CKA_CLASS: p11.CKO_SECRET_KEY,
            p11.CKA_KEY_TYPE: p11.CKK_AES if key_type == SECRET_AES
            else p11.CKK_DES3,
            p11.CKA_TOKEN: False,
            p11.CKA_PRIVATE: True,
            p11.CKA_SENSITIVE: True,
            p11.CKA_EXTRACTABLE: extractable,
            p11.CKA_ENCRYPT: True,
            p11.CKA_DECRYPT: True,
            p11.CKA_UNWRAP: True,
        }
        if key_type == SECRET_AES:
            template[p11.CKA_VALUE_LEN] = length
        return template

    def generate_secret(self, key_type, length, extractable=False):
        """Generate a session secret (``AES`` or ``DES3``)."""
        if not isinstance(extractable, bool):
            raise errors.CAValueError("extractable must be bool")
        template = self._secret_template(key_type, length, extractable)
        template[p11.CKA_WRAP] = True
        mechanism = p11.CKM_AES_KEY_GEN if key_type == SECRET_AES \
            else p11.CKM_DES3_KEY_GEN
        handle = self._run(lambda s: s.generate_key(mechanism, template),
                           owner=True)
        return SecretHandle(key_type, length, extractable, self, handle)

    def _oaep(self, oaep_hash):
        if oaep_hash not in _OAEP_HASHES:
            raise errors.CAValueError("unsupported OAEP hash %r"
                                      % (oaep_hash,))
        return p11.Mechanism.oaep(_HASH_MECH[oaep_hash], _MGF[oaep_hash])

    def _rsa_mechanism(self, padding, oaep_hash):
        if padding == PADDING_PKCS1V15:
            return p11.Mechanism(p11.CKM_RSA_PKCS)
        if padding == PADDING_OAEP:
            return self._oaep(oaep_hash)
        raise errors.CAValueError("unsupported padding %r" % (padding,))

    def rsa_unwrap_secret(self, key, wrapped, padding, oaep_hash='sha256',
                          key_type='AES', length=16):
        """Unwrap a secret with an RSA private key into the token.

        :raises DecryptionError: uniform failure (one fixed message)
        """
        if not isinstance(key, KeyHandle) or key.token is not self or \
                key.key_type != KEY_RSA:
            raise errors.CAValueError("an RSA key of token %s is required"
                                      % self.label)
        mechanism = self._rsa_mechanism(padding, oaep_hash)
        template = self._secret_template(key_type, length, False)
        template[p11.CKA_WRAP] = False
        wrapped = _check_bytes(wrapped, 'wrapped key', MAX_WRAPPED)

        def unwrap(session, unwrapping):
            handle = session.unwrap_key(mechanism, unwrapping, wrapped,
                                        template)
            _check_secret_length(session, handle, length)
            return handle

        def op(session):
            unwrapping = self._private_handle(session, key)
            if not self._unwrap_value_len:
                template.pop(p11.CKA_VALUE_LEN, None)
            try:
                return unwrap(session, unwrapping)
            except errors.PKCS11Error as e:
                if e.rv != p11.CKR_ATTRIBUTE_READ_ONLY or \
                        p11.CKA_VALUE_LEN not in template:
                    raise
            # the token refuses CKA_VALUE_LEN in unwrap templates (SoftHSM
            # 2.6); a token capability, detected once
            self._unwrap_value_len = False
            template.pop(p11.CKA_VALUE_LEN, None)
            return unwrap(session, unwrapping)
        try:
            handle = self._run(op, owner=True, keys=(key,))
        except errors.TokenNotReady:
            raise
        except errors.CAError as e:
            logger.debug("RSA unwrap failed: %s", p11.rv_name(
                p11.error_rv(e) or 0))
            raise errors.DecryptionError(DECRYPTION_FAILED)
        return SecretHandle(key_type, length, False, self, handle)

    def rsa_wrap_secret(self, public_key, secret, padding,
                        oaep_hash='sha256'):
        """Wrap a secret with an RSA public key; returns the bytes."""
        if isinstance(public_key, KeyHandle):
            public_key = public_key.public_key
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise errors.CAValueError("an RSA public key is required")
        self._check_secret(secret)
        mechanism = self._rsa_mechanism(padding, oaep_hash)
        template = _public_template(public_key)
        template.update({p11.CKA_CLASS: p11.CKO_PUBLIC_KEY,
                         p11.CKA_TOKEN: False, p11.CKA_WRAP: True,
                         p11.CKA_ENCRYPT: True})

        def op(session):
            pub = session.create_object(template)
            try:
                return session.wrap_key(mechanism, pub, secret.handle)
            finally:
                try:
                    session.destroy_object(pub)
                except errors.CAError:
                    logger.debug("cannot destroy temporary public key")
        return self._run(op)

    def _check_secret(self, secret):
        if not isinstance(secret, SecretHandle) or secret.token is not self:
            raise errors.CAValueError("secret does not belong to token %s"
                                      % self.label)
        if secret.handle is None:
            raise errors.CAValueError("secret was destroyed")

    def _cipher(self, secret, mechanism, iv):
        self._check_secret(secret)
        spec = _CIPHERS.get(mechanism)
        if spec is None:
            raise errors.CAValueError("unsupported cipher %r" % (mechanism,))
        key_type, ckm, iv_len = spec
        if secret.key_type != key_type:
            raise errors.CAValueError("%s needs a %s secret"
                                      % (mechanism, key_type))
        if not isinstance(iv, (bytes, bytearray)) or len(iv) != iv_len:
            raise errors.CAValueError("%s needs a %d octet IV"
                                      % (mechanism, iv_len))
        return p11.Mechanism.with_iv(ckm, bytes(iv))

    def encrypt(self, secret, mechanism, iv, data):
        """Encrypt with a secret (``AES-CBC-PAD``/``DES3-CBC-PAD``)."""
        mech = self._cipher(secret, mechanism, iv)
        data = _check_bytes(data, 'plaintext', MAX_CIPHER_DATA)
        return self._run(lambda s: s.encrypt(mech, secret.handle, data))

    def decrypt(self, secret, mechanism, iv, data):
        """Decrypt with a secret.

        :raises DecryptionError:
        """
        mech = self._cipher(secret, mechanism, iv)
        data = _check_bytes(data, 'ciphertext', MAX_CIPHER_DATA)
        try:
            return self._run(lambda s: s.decrypt(mech, secret.handle, data))
        except (errors.TokenNotReady, errors.MechanismNotSupported):
            raise
        except errors.CAError as e:
            logger.debug("decryption failed: %s",
                         p11.rv_name(p11.error_rv(e) or 0))
            raise errors.DecryptionError(DECRYPTION_FAILED)

    def _wrap_mechanism(self, secret, mechanism, iv):
        if mechanism == MECH_AES_KWP:
            self._check_secret(secret)
            if secret.key_type != SECRET_AES:
                raise errors.CAValueError("AES-KWP needs an AES secret")
            if iv is not None:
                raise errors.CAValueError("AES-KWP takes no IV")
            for candidate in (p11.CKM_AES_KEY_WRAP_KWP,
                              p11.CKM_NSS_AES_KEY_WRAP_PAD):
                if candidate in self.mechanisms:
                    return p11.Mechanism(candidate)
            raise errors.MechanismNotSupported("token %s supports no AES key "
                                               "wrap with padding"
                                               % self.label)
        return self._cipher(secret, mechanism, iv)

    def wrap_private_key(self, secret, mechanism, iv, key):
        """Wrap a private key (PKCS#8 inside) with a secret.

        :raises TokenError: when the key is not extractable
        """
        mech = self._wrap_mechanism(secret, mechanism, iv)

        def op(session):
            return session.wrap_key(mech, secret.handle,
                                    self._private_handle(session, key))
        try:
            return self._run(op, keys=(key,))
        except errors.PKCS11Error as e:
            if e.rv in (p11.CKR_KEY_UNEXTRACTABLE, p11.CKR_KEY_NOT_WRAPPABLE):
                raise errors.TokenError("private key %s is not extractable"
                                        % key.nickname)
            raise

    def unwrap_private_key(self, secret, mechanism, iv, wrapped, nickname,
                           public_key, extractable=True):
        """Unwrap a PKCS#8 private key as a token object.

        The new key gets ``CKA_LABEL=nickname`` and the NSS key id of
        *public_key*; a public key object is stored next to it, and a
        sign/verify probe proves that the key matches *public_key*.

        :raises DecryptionError: uniform failure
        """
        label = self._nickname(nickname)
        if not isinstance(extractable, bool):
            raise errors.CAValueError("extractable must be bool")
        mech = self._wrap_mechanism(secret, mechanism, iv)
        wrapped = _check_bytes(wrapped, 'wrapped key', MAX_WRAPPED)
        key_type, key_size, curve = _key_info(public_key)
        if self.has_private_key(label):
            raise errors.CAValueError("a private key named %r already "
                                      "exists on token %s"
                                      % (label, self.label))
        key_id = key_id_for_public_key(public_key)
        existing = self._run(lambda s: self._private_objects(
            s, {p11.CKA_ID: key_id}))
        if existing:
            raise errors.CAValueError("the private key of %r is already "
                                      "present on token %s"
                                      % (label, self.label))
        template = {
            p11.CKA_CLASS: p11.CKO_PRIVATE_KEY,
            p11.CKA_KEY_TYPE: _CKK[key_type],
            p11.CKA_TOKEN: True,
            p11.CKA_PRIVATE: True,
            p11.CKA_SENSITIVE: True,
            p11.CKA_EXTRACTABLE: extractable,
            p11.CKA_LABEL: label,
            p11.CKA_ID: key_id,
            p11.CKA_SIGN: True,
        }
        if key_type == KEY_RSA:
            template.update({p11.CKA_DECRYPT: True, p11.CKA_UNWRAP: True})
        public = _public_template(public_key)
        public.update({p11.CKA_CLASS: p11.CKO_PUBLIC_KEY,
                       p11.CKA_TOKEN: True, p11.CKA_PRIVATE: False,
                       p11.CKA_LABEL: label, p11.CKA_ID: key_id,
                       p11.CKA_VERIFY: True})
        if key_type == KEY_RSA:
            public.update({p11.CKA_ENCRYPT: True, p11.CKA_WRAP: True})
        self._check_secret(secret)
        try:
            priv = self._run(lambda s: s.unwrap_key(mech, secret.handle,
                                                    wrapped, template),
                             read_write=True)
        except (errors.TokenNotReady, errors.MechanismNotSupported):
            raise
        except errors.CAError as e:
            logger.debug("private key unwrap failed: %s",
                         p11.rv_name(p11.error_rv(e) or 0))
            raise errors.DecryptionError(DECRYPTION_FAILED)
        key = KeyHandle(label, key_id, key_type, key_size, public_key, self,
                        curve_oid=curve, handle=priv)
        try:
            alg = algorithms.default_signing_algorithm(public_key)
            challenge = os.urandom(32)
            x509_verify.verify_signature(public_key,
                                         self.sign(key, alg, challenge),
                                         challenge, alg)
        except (errors.CAError, ValueError):
            self._run(lambda s: s.destroy_object(priv), read_write=True)
            raise errors.DecryptionError(DECRYPTION_FAILED)
        try:
            self._run(lambda s: s.create_object(public), read_write=True)
        except errors.PKCS11Error as e:
            logger.warning("token %s: cannot store the public key of %r: "
                           "%s", self.label, label, e)
        self._forget(label)
        with self._lock:
            self._keys[label] = key
        return key

    def _destroy_secret(self, handle):
        if self._closed or self._pid != os.getpid():
            return
        try:
            self._run(lambda s: s.destroy_object(handle))
        except errors.CAError as e:
            logger.debug("cannot destroy secret: %s", e)

    def __repr__(self):
        return 'PKCS11Token(%r, %r)' % (self._module.path, self.label)
