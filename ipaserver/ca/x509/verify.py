#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Signature verification, key identifiers and chain building.

``doc/ng/ca-design.md`` 14.13. Signed structures (certificates, CRLs,
CSRs, OCSP BasicResponses) are split with :mod:`~ipaserver.ca.x509.der`;
the outer AlgorithmIdentifier must equal the one inside the signed data
where the structure carries one (RFC 5280 4.1.1.2, 5.1.1.2).
Owner: W1-token.
"""

import hashlib
import logging

from cryptography import exceptions as crypto_exceptions
from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from ipaserver.ca import errors
from ipaserver.ca.x509 import algorithms, der, names

logger = logging.getLogger(__name__)

_VERIFY_FAILED = "signature verification failed"
MAX_CHAIN_DEPTH = 16


def load_public_key(public_key):
    """Return a cryptography public key for a key, SPKI DER or certificate.

    :raises CAValueError: for unsupported input
    """
    if isinstance(public_key, (bytes, bytearray, memoryview)):
        data = bytes(public_key)
        try:
            return serialization.load_der_public_key(data)
        except Exception as e:  # ValueError, UnsupportedAlgorithm
            raise errors.CAValueError("invalid public key: %s" % e)
    if isinstance(public_key, crypto_x509.Certificate):
        return public_key.public_key()
    if isinstance(public_key, (rsa.RSAPrivateKey,
                               ec.EllipticCurvePrivateKey)):
        return public_key.public_key()
    if hasattr(public_key, 'verify') and hasattr(public_key,
                                                 'public_bytes'):
        return public_key
    inner = getattr(public_key, 'public_key', None)
    if inner is not None and not callable(inner):
        return load_public_key(inner)
    raise errors.CAValueError("unsupported public key %s"
                              % type(public_key).__name__)


def _resolve_algorithm(signature_algorithm):
    if isinstance(signature_algorithm, algorithms.SignatureAlgorithm):
        return signature_algorithm
    if isinstance(signature_algorithm, (bytes, bytearray, memoryview)):
        return algorithms.from_algorithm_identifier(
            bytes(signature_algorithm))
    return algorithms.get_signature_algorithm(signature_algorithm)


def verify_signature(public_key, signature, data, signature_algorithm):
    """Verify a raw signature.

    :param public_key: cryptography public key, SPKI DER or certificate
    :param signature: signature value (ECDSA: DER Ecdsa-Sig-Value)
    :param data: signed octets
    :param signature_algorithm: :class:`SignatureAlgorithm`, JSS name or
        DER AlgorithmIdentifier
    :raises SignatureVerificationError:
    """
    try:
        alg = _resolve_algorithm(signature_algorithm)
        key = load_public_key(public_key)
    except errors.CAValueError as e:
        raise errors.SignatureVerificationError(
            "%s: %s" % (_VERIFY_FAILED, e))
    if not isinstance(signature, (bytes, bytearray, memoryview)) or \
            not isinstance(data, (bytes, bytearray, memoryview)):
        raise errors.SignatureVerificationError(
            "%s: signature and data must be bytes" % _VERIFY_FAILED)
    signature = bytes(signature)
    data = bytes(data)
    try:
        if alg.key_type == algorithms.KEY_RSA:
            if not isinstance(key, rsa.RSAPublicKey):
                raise TypeError("RSA algorithm with a non-RSA key")
            if alg.pss:
                pad = padding.PSS(mgf=padding.MGF1(alg.cryptography_hash()),
                                  salt_length=alg.digest_size)
            else:
                pad = padding.PKCS1v15()
            key.verify(signature, data, pad, alg.cryptography_hash())
        elif alg.key_type == algorithms.KEY_EC:
            if not isinstance(key, ec.EllipticCurvePublicKey):
                raise TypeError("ECDSA algorithm with a non-EC key")
            key.verify(signature, data,
                       ec.ECDSA(alg.cryptography_hash()))
        elif alg.key_type == algorithms.KEY_ML_DSA:
            if not algorithms.ml_dsa_supported():
                raise TypeError("ML-DSA is not supported by cryptography")
            key.verify(signature, data)
        else:
            raise TypeError("unsupported algorithm %s" % alg.name)
    except crypto_exceptions.InvalidSignature:
        raise errors.SignatureVerificationError(_VERIFY_FAILED)
    except (TypeError, ValueError, AttributeError) as e:
        raise errors.SignatureVerificationError(
            "%s: %s" % (_VERIFY_FAILED, e))


def split_signed(signed_der):
    """Split ``SEQUENCE { tbs, AlgorithmIdentifier, BIT STRING, ... }``.

    :returns: ``(tbs_der, algid_der, signature_bytes, extra_elements)``
    :raises ASN1Error:
    """
    elements = der.split_sequence(signed_der)
    if len(elements) < 3:
        raise errors.ASN1Error("not a signed structure")
    tbs, algid, sig = elements[0], elements[1], elements[2]
    tlv = der.read_single(sig, der.TAG_BIT_STRING)
    value, unused = der.decode_bit_string(tlv.content(sig))
    if unused:
        raise errors.ASN1Error("signature BIT STRING with unused bits")
    return tbs, algid, value, elements[3:]


def _verify_signed(signed_der, public_key, inner_index, what):
    try:
        tbs, algid, signature, _extra = split_signed(signed_der)
        if inner_index is not None:
            fields = der.split_sequence(tbs)
            if fields and fields[0][:1] == b'\xa0' and what == 'certificate':
                fields = fields[1:]
            elif fields and fields[0][:1] == b'\x02' and what == 'CRL':
                fields = fields[1:]
            if len(fields) <= inner_index or fields[inner_index] != algid:
                raise errors.SignatureVerificationError(
                    "%s: %s signature algorithm mismatch"
                    % (_VERIFY_FAILED, what))
    except errors.ASN1Error as e:
        raise errors.SignatureVerificationError(
            "%s: malformed %s: %s" % (_VERIFY_FAILED, what, e))
    verify_signature(public_key, signature, tbs, algid)


def verify_certificate(cert_der, issuer_public_key):
    """Verify the signature of a certificate.

    :raises SignatureVerificationError:
    """
    _verify_signed(_der_of(cert_der), issuer_public_key, 1, 'certificate')


def verify_crl(crl_der, issuer_public_key):
    """Verify the signature of a CRL.

    :raises SignatureVerificationError:
    """
    _verify_signed(_der_of(crl_der), issuer_public_key, 0, 'CRL')


def verify_csr(csr_der, public_key=None):
    """Verify the self-signature of a PKCS#10 request.

    :param public_key: key to verify with (default: the request's key)
    :raises SignatureVerificationError:
    """
    csr_der = _der_of(csr_der)
    if public_key is None:
        try:
            tbs = split_signed(csr_der)[0]
            spki = der.split_sequence(tbs)[2]
        except (errors.ASN1Error, IndexError):
            raise errors.SignatureVerificationError(
                "%s: malformed certificate request" % _VERIFY_FAILED)
        public_key = spki
    _verify_signed(csr_der, public_key, None, 'certificate request')


def _der_of(value):
    if isinstance(value, crypto_x509.Certificate):
        return value.public_bytes(serialization.Encoding.DER)
    if isinstance(value, crypto_x509.CertificateRevocationList):
        return value.public_bytes(serialization.Encoding.DER)
    if isinstance(value, crypto_x509.CertificateSigningRequest):
        return value.public_bytes(serialization.Encoding.DER)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise errors.CAValueError("expected DER bytes, got %s"
                              % type(value).__name__)


def compute_ski(spki_der, hash_name='sha1'):
    """RFC 5280 method 1 key identifier of a SubjectPublicKeyInfo.

    The hash covers the subjectPublicKey BIT STRING value (without tag,
    length and unused-bits octet). *spki_der* may also be a cryptography
    public key.
    """
    if not isinstance(spki_der, (bytes, bytearray, memoryview)):
        spki_der = load_public_key(spki_der).public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
    if hash_name not in algorithms.HASH_SIZES or hash_name == 'md5':
        raise errors.CAValueError("unsupported hash %r" % (hash_name,))
    try:
        _oid, _params, key_bits = algorithms.spki_key_bits(bytes(spki_der))
    except errors.ASN1Error as e:
        raise errors.CAValueError("invalid SubjectPublicKeyInfo: %s" % e)
    return hashlib.new(hash_name, key_bits).digest()


def _load_cert(cert):
    if isinstance(cert, crypto_x509.Certificate):
        return cert
    try:
        return crypto_x509.load_der_x509_certificate(_der_of(cert))
    except ValueError as e:
        raise errors.CAValueError("invalid certificate: %s" % e)


def subject_key_identifier(cert):
    """Return the SKI extension value of a certificate or None."""
    cert = _load_cert(cert)
    try:
        ext = cert.extensions.get_extension_for_class(
            crypto_x509.SubjectKeyIdentifier)
    except crypto_x509.ExtensionNotFound:
        return None
    return ext.value.digest


def authority_key_identifier(cert):
    """Return the AKI keyIdentifier of a certificate or None."""
    cert = _load_cert(cert)
    try:
        ext = cert.extensions.get_extension_for_class(
            crypto_x509.AuthorityKeyIdentifier)
    except crypto_x509.ExtensionNotFound:
        return None
    return ext.value.key_identifier


def _tbs_names(cert_der):
    tbs = der.split_sequence(split_signed(cert_der)[0])
    if tbs[0][:1] == b'\xa0':
        tbs = tbs[1:]
    # serial, signature, issuer, validity, subject
    return tbs[2], tbs[4]


def _signed_by(cert_der, issuer):
    try:
        verify_certificate(cert_der, issuer.public_key())
        return True
    except (errors.SignatureVerificationError, errors.CAValueError):
        return False
    except Exception:  # unsupported key types of foreign certificates
        return False


def is_self_signed(cert_der):
    """True if issuer equals subject and the signature verifies."""
    cert_der = _der_of(cert_der)
    try:
        issuer, subject = _tbs_names(cert_der)
    except (errors.ASN1Error, IndexError):
        return False
    if not names.names_equal(issuer, subject):
        return False
    return _signed_by(cert_der, _load_cert(cert_der))


def build_chain(cert_der, candidates_der):
    """Return the chain leaf -> root using AKI/SKI and names.

    The issuer of each certificate is chosen among *candidates_der* by
    AKI keyIdentifier = SKI (or by name when either is absent); among
    several matches the ones whose public key verifies the signature win,
    then the latest ``notAfter``. Building stops at a self-signed
    certificate, when no issuer is found, or after
    :data:`MAX_CHAIN_DEPTH` certificates.
    """
    leaf_der = _der_of(cert_der)
    pool = []
    seen = set()
    for item in candidates_der:
        data = _der_of(item)
        if data in seen:
            continue
        seen.add(data)
        pool.append((data, _load_cert(data)))
    chain = [leaf_der]
    current_der = leaf_der
    current = _load_cert(leaf_der)
    used = {leaf_der}
    while len(chain) < MAX_CHAIN_DEPTH:
        if is_self_signed(current_der):
            break
        aki = authority_key_identifier(current)
        issuer_name = _tbs_names(current_der)[0]
        matches = []
        for data, cand in pool:
            if data in used:
                continue
            ski = subject_key_identifier(cand)
            if aki is not None and ski is not None:
                if aki != ski:
                    continue
            elif not names.names_equal(issuer_name, _tbs_names(data)[1]):
                continue
            matches.append((data, cand))
        if not matches:
            break
        verified = [m for m in matches if _signed_by(current_der, m[1])]
        best = max(verified or matches,
                   key=lambda m: m[1].not_valid_after_utc)
        chain.append(best[0])
        used.add(best[0])
        current_der, current = best
    return chain
