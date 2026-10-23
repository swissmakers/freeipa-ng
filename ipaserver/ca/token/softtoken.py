#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""In-memory token for unit tests only (cryptography keys in memory).

Implements the complete :class:`~.token.Token` interface. It is never
returned by :func:`ipaserver.ca.token.open_token` and refuses to be
constructed without ``testing=True`` (``doc/ng/ca-design.md`` 14.5).
Owner: W1-token.
"""

import logging
import os
import threading

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, padding as sym_padding
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from cryptography.hazmat.primitives.ciphers import algorithms as ciphers
from cryptography.hazmat.primitives.keywrap import (
    InvalidUnwrap, aes_key_unwrap_with_padding, aes_key_wrap_with_padding)

from ipaserver.ca import errors
from ipaserver.ca.token import token as token_mod
from ipaserver.ca.token.token import (
    DECRYPTION_FAILED, KeyHandle, SecretHandle, Token, key_id_for_public_key)
from ipaserver.ca.x509 import algorithms

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:  # cryptography < 43
    TripleDES = ciphers.TripleDES

logger = logging.getLogger(__name__)

_HASHES = {'sha1': hashes.SHA1, 'sha256': hashes.SHA256,
           'sha384': hashes.SHA384, 'sha512': hashes.SHA512}


class _Secret:
    """Secret key bytes (tests only)."""

    __slots__ = ('value',)

    def __init__(self, value):
        self.value = value


class SoftToken(Token):
    """Token keeping cryptography key objects in memory (tests only).

    :param testing: must be True
    :raises CAValueError: when *testing* is not True
    """

    label = 'SoftToken'

    def __init__(self, testing=False):
        if testing is not True:
            raise errors.CAValueError("SoftToken is for tests only")
        self._lock = threading.RLock()
        self._keys = {}
        self._certs = {}
        self._closed = False
        self.sign_count = 0

    @classmethod
    def from_keys(cls, keys):
        """Build a token from ``{nickname: (private_key, cert_der)}``."""
        tok = cls(testing=True)
        for nickname, (private_key, cert_der) in keys.items():
            tok.add_key(nickname, private_key, cert_der)
        return tok

    def _check_open(self):
        if self._closed:
            raise errors.TokenNotReady("SoftToken is closed")

    def add_key(self, nickname, private_key, cert_der=None):
        """Add a private key (and certificate); returns a KeyHandle."""
        label = self._nickname(nickname)
        if not isinstance(private_key, (rsa.RSAPrivateKey,
                                        ec.EllipticCurvePrivateKey)):
            raise errors.CAValueError("unsupported private key type")
        with self._lock:
            self._check_open()
            self._keys[label] = private_key
        if cert_der is not None:
            self.import_certificate(label, cert_der)
        return self.get_private_key(label)

    # -- certificates --------------------------------------------------------

    def get_certificate(self, nickname):
        """Return the DER certificate stored under *nickname*."""
        label = self._nickname(nickname)
        with self._lock:
            self._check_open()
            cert = self._certs.get(label)
        if cert is None:
            raise errors.KeyNotFound("certificate %s not found" % label)
        return cert

    def list_certificates(self):
        """Return ``[(nickname, der)]``."""
        with self._lock:
            self._check_open()
            return sorted(self._certs.items())

    def import_certificate(self, nickname, cert_der):
        """Store a certificate under *nickname*."""
        label = self._nickname(nickname)
        if not isinstance(cert_der, (bytes, bytearray)):
            raise errors.CAValueError("certificate must be DER bytes")
        try:
            crypto_x509.load_der_x509_certificate(bytes(cert_der))
        except ValueError as e:
            raise errors.CAValueError("invalid certificate: %s" % e)
        with self._lock:
            self._check_open()
            self._certs[label] = bytes(cert_der)

    def delete_certificate(self, nickname):
        """Delete the certificate of *nickname*."""
        label = self._nickname(nickname)
        with self._lock:
            self._check_open()
            return 1 if self._certs.pop(label, None) is not None else 0

    # -- keys ----------------------------------------------------------------

    def _handle(self, label, private_key):
        public_key = private_key.public_key()
        cert = self._certs.get(label)
        if cert is not None:
            cert_key = crypto_x509.load_der_x509_certificate(
                cert).public_key()
            if cert_key.public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo) != \
                    public_key.public_bytes(
                        serialization.Encoding.DER,
                        serialization.PublicFormat.SubjectPublicKeyInfo):
                raise errors.TokenError("private key %s does not match its "
                                        "certificate" % label)
        key_type, key_size, curve = algorithms.public_key_type(public_key)
        return KeyHandle(label, key_id_for_public_key(public_key), key_type,
                         key_size, public_key, self, curve_oid=curve,
                         handle=label)

    def get_private_key(self, nickname):
        """Return a :class:`KeyHandle`."""
        label = self._nickname(nickname)
        with self._lock:
            self._check_open()
            private_key = self._keys.get(label)
            if private_key is None:
                raise errors.KeyNotFound("private key %s not found" % label)
            return self._handle(label, private_key)

    def list_private_keys(self):
        """Return the sorted labels of all private keys."""
        with self._lock:
            self._check_open()
            return sorted(self._keys)

    def generate_key_pair(self, nickname, key_type, key_size=None,
                          curve=None, extractable=False):
        """Generate an in-memory key pair."""
        label = self._nickname(nickname)
        key_type, key_size, curve_oid = token_mod.resolve_key_parameters(
            key_type, key_size, curve)
        with self._lock:
            self._check_open()
            if label in self._keys:
                raise errors.CAValueError("a private key named %r already "
                                          "exists" % label)
        if key_type == token_mod.KEY_RSA:
            private_key = rsa.generate_private_key(public_exponent=65537,
                                                   key_size=key_size)
        else:
            private_key = ec.generate_private_key(
                algorithms.cryptography_curve(curve_oid))
        with self._lock:
            self._keys[label] = private_key
            return self._handle(label, private_key)

    def delete_private_key(self, nickname):
        """Delete the key of *nickname*."""
        label = self._nickname(nickname)
        with self._lock:
            self._check_open()
            return 1 if self._keys.pop(label, None) is not None else 0

    def _private(self, key):
        if not isinstance(key, KeyHandle) or key.token is not self:
            raise errors.CAValueError("key does not belong to this token")
        with self._lock:
            self._check_open()
            private_key = self._keys.get(key.handle)
        if private_key is None:
            raise errors.KeyNotFound("private key %s not found"
                                     % key.nickname)
        return private_key

    def sign(self, key, algorithm, data):
        """Sign *data* with the in-memory key."""
        alg = algorithms.get_signature_algorithm(algorithm)
        token_mod._check_algorithm(key, alg)
        private_key = self._private(key)
        if not isinstance(data, (bytes, bytearray)):
            raise errors.CAValueError("data to sign must be bytes")
        data = bytes(data)
        with self._lock:
            self.sign_count += 1
        if alg.key_type == token_mod.KEY_ML_DSA:
            raise errors.MechanismNotSupported("ML-DSA is not supported")
        if alg.key_type == token_mod.KEY_EC:
            return private_key.sign(data, ec.ECDSA(alg.cryptography_hash()))
        if alg.pss:
            pad = padding.PSS(mgf=padding.MGF1(alg.cryptography_hash()),
                              salt_length=alg.digest_size)
        else:
            pad = padding.PKCS1v15()
        return private_key.sign(data, pad, alg.cryptography_hash())

    # -- secrets -------------------------------------------------------------

    def _check_secret_params(self, key_type, length):
        if key_type not in token_mod.SECRET_LENGTHS:
            raise errors.CAValueError("unsupported secret type %r"
                                      % (key_type,))
        if length not in token_mod.SECRET_LENGTHS[key_type]:
            raise errors.CAValueError("unsupported %s key length %r"
                                      % (key_type, length))

    def generate_secret(self, key_type, length, extractable=False):
        """Generate a random secret."""
        self._check_open()
        self._check_secret_params(key_type, length)
        return SecretHandle(key_type, length, extractable, self,
                            _Secret(os.urandom(length)))

    def _secret(self, secret):
        if not isinstance(secret, SecretHandle) or secret.token is not self:
            raise errors.CAValueError("secret does not belong to this token")
        if secret.handle is None:
            raise errors.CAValueError("secret was destroyed")
        return secret.handle.value

    def _rsa_padding(self, padding_name, oaep_hash):
        if padding_name == token_mod.PADDING_PKCS1V15:
            return padding.PKCS1v15()
        if padding_name == token_mod.PADDING_OAEP:
            if oaep_hash not in _HASHES:
                raise errors.CAValueError("unsupported OAEP hash %r"
                                          % (oaep_hash,))
            algo = _HASHES[oaep_hash]()
            return padding.OAEP(mgf=padding.MGF1(algo), algorithm=algo,
                                label=None)
        raise errors.CAValueError("unsupported padding %r" % (padding_name,))

    def rsa_unwrap_secret(self, key, wrapped, padding, oaep_hash='sha256',
                          key_type='AES', length=16):
        """Decrypt a wrapped secret with the in-memory RSA key."""
        private_key = self._private(key)
        if not isinstance(private_key, rsa.RSAPrivateKey):
            raise errors.CAValueError("an RSA key is required")
        pad = self._rsa_padding(padding, oaep_hash)
        self._check_secret_params(key_type, length)
        try:
            value = private_key.decrypt(bytes(wrapped), pad)
        except (ValueError, TypeError):
            raise errors.DecryptionError(DECRYPTION_FAILED)
        if len(value) != length:
            raise errors.DecryptionError(DECRYPTION_FAILED)
        return SecretHandle(key_type, length, False, self, _Secret(value))

    def rsa_wrap_secret(self, public_key, secret, padding,
                        oaep_hash='sha256'):
        """Encrypt the secret to an RSA public key."""
        if isinstance(public_key, KeyHandle):
            public_key = public_key.public_key
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise errors.CAValueError("an RSA public key is required")
        value = self._secret(secret)
        if not secret.extractable:
            raise errors.TokenError("secret is not extractable")
        return public_key.encrypt(value, self._rsa_padding(padding,
                                                           oaep_hash))

    def _cipher(self, secret, mechanism, iv):
        value = self._secret(secret)
        spec = {token_mod.MECH_AES_CBC_PAD: ('AES', 16),
                token_mod.MECH_DES3_CBC_PAD: ('DES3', 8)}.get(mechanism)
        if spec is None:
            raise errors.CAValueError("unsupported cipher %r" % (mechanism,))
        if secret.key_type != spec[0]:
            raise errors.CAValueError("%s needs a %s secret"
                                      % (mechanism, spec[0]))
        if not isinstance(iv, (bytes, bytearray)) or len(iv) != spec[1]:
            raise errors.CAValueError("%s needs a %d octet IV"
                                      % (mechanism, spec[1]))
        algo = ciphers.AES(value) if spec[0] == 'AES' else TripleDES(value)
        return Cipher(algo, modes.CBC(bytes(iv))), algo.block_size

    def encrypt(self, secret, mechanism, iv, data):
        """CBC encryption with PKCS#7 padding."""
        cipher, block = self._cipher(secret, mechanism, iv)
        padder = sym_padding.PKCS7(block).padder()
        padded = padder.update(bytes(data)) + padder.finalize()
        enc = cipher.encryptor()
        return enc.update(padded) + enc.finalize()

    def decrypt(self, secret, mechanism, iv, data):
        """CBC decryption with PKCS#7 padding."""
        cipher, block = self._cipher(secret, mechanism, iv)
        try:
            dec = cipher.decryptor()
            padded = dec.update(bytes(data)) + dec.finalize()
            unpadder = sym_padding.PKCS7(block).unpadder()
            return unpadder.update(padded) + unpadder.finalize()
        except ValueError:
            raise errors.DecryptionError(DECRYPTION_FAILED)

    def wrap_private_key(self, secret, mechanism, iv, key):
        """Encrypt the PKCS#8 encoding of a key with a secret."""
        private_key = self._private(key)
        pkcs8 = private_key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())
        if mechanism == token_mod.MECH_AES_KWP:
            if iv is not None:
                raise errors.CAValueError("AES-KWP takes no IV")
            return aes_key_wrap_with_padding(self._secret(secret), pkcs8)
        return self.encrypt(secret, mechanism, iv, pkcs8)

    def unwrap_private_key(self, secret, mechanism, iv, wrapped, nickname,
                           public_key, extractable=True):
        """Decrypt a PKCS#8 private key and store it."""
        label = self._nickname(nickname)
        try:
            if mechanism == token_mod.MECH_AES_KWP:
                if iv is not None:
                    raise errors.CAValueError("AES-KWP takes no IV")
                pkcs8 = aes_key_unwrap_with_padding(self._secret(secret),
                                                    bytes(wrapped))
            else:
                pkcs8 = self.decrypt(secret, mechanism, iv, wrapped)
            private_key = serialization.load_der_private_key(pkcs8, None)
        except (ValueError, TypeError, InvalidUnwrap,
                errors.DecryptionError):
            raise errors.DecryptionError(DECRYPTION_FAILED)
        spki = serialization.PublicFormat.SubjectPublicKeyInfo
        if private_key.public_key().public_bytes(
                serialization.Encoding.DER, spki) != public_key.public_bytes(
                serialization.Encoding.DER, spki):
            raise errors.DecryptionError(DECRYPTION_FAILED)
        with self._lock:
            self._check_open()
            if label in self._keys:
                raise errors.CAValueError("a private key named %r already "
                                          "exists" % label)
            self._keys[label] = private_key
            return self._handle(label, private_key)

    def random(self, length):
        """Return random bytes."""
        if isinstance(length, bool) or not isinstance(length, int) or \
                not 0 < length <= 1 << 20:
            raise errors.CAValueError("invalid random length")
        return os.urandom(length)

    def reload_if_changed(self):
        """Nothing to reload."""
        return False

    def close(self):
        """Forget every key (idempotent)."""
        with self._lock:
            self._closed = True
            self._keys.clear()
            self._certs.clear()

    def _destroy_secret(self, handle):
        handle.value = None
