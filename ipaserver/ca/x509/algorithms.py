#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Signature and public-key algorithms with JSS names.

Profiles name algorithms the Dogtag/JSS way (``SHA256withRSA``,
``SHA384withEC``, ``SHA256withRSA/PSS``, ``ML-DSA-65``);
``doc/ng/ca-design.md`` 14.7. The AlgorithmIdentifier encodings match
JSS 5.9 ``AlgorithmId.encode`` (verified on the oracle JVM): RSA PKCS#1
v1.5 with NULL parameters, ECDSA without parameters, ML-DSA without
parameters; RSASSA-PSS uses RFC 4055 parameters (hash and MGF1 hash with
NULL parameters, salt length = hash length, default trailer).
Owner: W1-token.
"""

import hmac
import logging

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

from ipaserver.ca import constants, errors
from ipaserver.ca.x509 import der

logger = logging.getLogger(__name__)

KEY_RSA = 'RSA'
KEY_EC = 'EC'
KEY_DSA = 'DSA'
KEY_ML_DSA = 'ML-DSA'

_HASHES = {
    'sha1': hashes.SHA1,
    'sha224': hashes.SHA224,
    'sha256': hashes.SHA256,
    'sha384': hashes.SHA384,
    'sha512': hashes.SHA512,
    'md5': hashes.MD5,
}
#: hash name -> digest size in octets
HASH_SIZES = {
    'sha1': 20, 'sha224': 28, 'sha256': 32, 'sha384': 48, 'sha512': 64,
    'md5': 16,
}
#: hash name -> DER OID of the hash algorithm
HASH_OIDS = dict(constants.HASH_OIDS)
HASH_OIDS['md5'] = '1.2.840.113549.2.5'
HASH_NAMES_BY_OID = {v: k for k, v in HASH_OIDS.items()}

#: curve OID -> names used in profiles and by OpenSSL/NIST
CURVE_NAMES = {
    constants.OID_CURVE_P256: ('nistp256', 'secp256r1', 'prime256v1',
                               'P-256'),
    constants.OID_CURVE_P384: ('nistp384', 'secp384r1', 'P-384'),
    constants.OID_CURVE_P521: ('nistp521', 'secp521r1', 'P-521'),
}
#: curve OID -> field size in bits
CURVE_BITS = {
    constants.OID_CURVE_P256: 256,
    constants.OID_CURVE_P384: 384,
    constants.OID_CURVE_P521: 521,
}
_CRYPTOGRAPHY_CURVES = {
    constants.OID_CURVE_P256: ec.SECP256R1,
    constants.OID_CURVE_P384: ec.SECP384R1,
    constants.OID_CURVE_P521: ec.SECP521R1,
}
_CURVE_BY_CRYPTOGRAPHY_NAME = {
    'secp256r1': constants.OID_CURVE_P256,
    'secp384r1': constants.OID_CURVE_P384,
    'secp521r1': constants.OID_CURVE_P521,
}

OID_DSA = '1.2.840.10040.4.1'
OID_ED448 = '1.3.101.113'
#: ML-DSA OID -> parameter set name and public key size
ML_DSA_PARAMETERS = {
    constants.OID_ML_DSA_44: ('ML-DSA-44', 1312),
    constants.OID_ML_DSA_65: ('ML-DSA-65', 1952),
    constants.OID_ML_DSA_87: ('ML-DSA-87', 2592),
}


def _algid(oid, params=None, absent=False):
    """Encode an AlgorithmIdentifier."""
    parts = [der.encode_oid(oid)]
    if not absent:
        parts.append(params if params is not None else der.encode_null())
    return der.encode_sequence(parts)


def _pss_params(hash_name):
    """RFC 4055 RSASSA-PSS-params for *hash_name*."""
    hash_algid = _algid(HASH_OIDS[hash_name])
    return der.encode_sequence([
        der.encode_explicit(0, hash_algid),
        der.encode_explicit(1, _algid(constants.OID_MGF1, hash_algid)),
        der.encode_explicit(2, der.encode_integer(HASH_SIZES[hash_name])),
    ])


class SignatureAlgorithm:
    """Immutable description of one signature algorithm.

    :ivar name: JSS name (``SHA256withRSA``)
    :ivar oid: dotted signature algorithm OID
    :ivar hash_name: ``sha256`` ... or None (ML-DSA)
    :ivar key_type: ``RSA``, ``EC`` or ``ML-DSA``
    :ivar pss: True for RSASSA-PSS
    :ivar algorithm_identifier: DER AlgorithmIdentifier written into
        certificates, CRLs, OCSP responses and CSRs
    :ivar can_sign: False for legacy algorithms that are only accepted
        when verifying (SHA-1, MD5)
    """

    __slots__ = ('name', 'oid', 'hash_name', 'key_type', 'pss',
                 'algorithm_identifier', 'can_sign')

    def __init__(self, name, oid, hash_name, key_type, pss,
                 algorithm_identifier, can_sign=True):
        object.__setattr__(self, 'name', name)
        object.__setattr__(self, 'oid', oid)
        object.__setattr__(self, 'hash_name', hash_name)
        object.__setattr__(self, 'key_type', key_type)
        object.__setattr__(self, 'pss', pss)
        object.__setattr__(self, 'algorithm_identifier',
                           algorithm_identifier)
        object.__setattr__(self, 'can_sign', can_sign)

    def __setattr__(self, name, value):
        raise AttributeError("SignatureAlgorithm is immutable")

    def __delattr__(self, name):
        raise AttributeError("SignatureAlgorithm is immutable")

    def cryptography_hash(self):
        """Return a new cryptography hash instance (or None for ML-DSA)."""
        if self.hash_name is None:
            return None
        return _HASHES[self.hash_name]()

    @property
    def digest_size(self):
        """Digest size in octets (None for ML-DSA)."""
        if self.hash_name is None:
            return None
        return HASH_SIZES[self.hash_name]

    def __eq__(self, other):
        if not isinstance(other, SignatureAlgorithm):
            return NotImplemented
        return self.name == other.name

    def __hash__(self):
        return hash(self.name)

    def __repr__(self):
        return 'SignatureAlgorithm(%r)' % self.name


def _rsa(name, oid, hash_name, can_sign=True):
    return SignatureAlgorithm(name, oid, hash_name, KEY_RSA, False,
                              _algid(oid), can_sign)


def _ecdsa(name, oid, hash_name, can_sign=True):
    return SignatureAlgorithm(name, oid, hash_name, KEY_EC, False,
                              _algid(oid, absent=True), can_sign)


def _pss(name, hash_name):
    return SignatureAlgorithm(name, constants.OID_RSASSA_PSS, hash_name,
                              KEY_RSA, True,
                              _algid(constants.OID_RSASSA_PSS,
                                     _pss_params(hash_name)))


def _mldsa(oid):
    name = ML_DSA_PARAMETERS[oid][0]
    return SignatureAlgorithm(name, oid, None, KEY_ML_DSA, False,
                              _algid(oid, absent=True))


_ALL = (
    _rsa('SHA256withRSA', constants.OID_SHA256_WITH_RSA, 'sha256'),
    _rsa('SHA384withRSA', constants.OID_SHA384_WITH_RSA, 'sha384'),
    _rsa('SHA512withRSA', constants.OID_SHA512_WITH_RSA, 'sha512'),
    _rsa('SHA1withRSA', constants.OID_SHA1_WITH_RSA, 'sha1', False),
    _rsa('MD5withRSA', constants.OID_MD5_WITH_RSA, 'md5', False),
    _rsa('SHA224withRSA', constants.OID_SHA224_WITH_RSA, 'sha224', False),
    _pss('SHA256withRSA/PSS', 'sha256'),
    _pss('SHA384withRSA/PSS', 'sha384'),
    _pss('SHA512withRSA/PSS', 'sha512'),
    _ecdsa('SHA256withEC', constants.OID_ECDSA_WITH_SHA256, 'sha256'),
    _ecdsa('SHA384withEC', constants.OID_ECDSA_WITH_SHA384, 'sha384'),
    _ecdsa('SHA512withEC', constants.OID_ECDSA_WITH_SHA512, 'sha512'),
    _ecdsa('SHA1withEC', constants.OID_ECDSA_WITH_SHA1, 'sha1', False),
    _ecdsa('SHA224withEC', constants.OID_ECDSA_WITH_SHA224, 'sha224',
           False),
    _mldsa(constants.OID_ML_DSA_44),
    _mldsa(constants.OID_ML_DSA_65),
    _mldsa(constants.OID_ML_DSA_87),
)

#: name -> SignatureAlgorithm (JSS names incl. parse-only legacy ones)
SIGNATURE_ALGORITHMS = {alg.name: alg for alg in _ALL}
_BY_LOWER_NAME = {alg.name.lower(): alg for alg in _ALL}
_BY_OID = {}
for _alg in _ALL:
    if not _alg.pss:
        _BY_OID[_alg.oid] = _alg
_PSS_BY_HASH = {alg.hash_name: alg for alg in _ALL if alg.pss}
del _alg

#: JSS ``AlgorithmId.ALL_SIGNING_ALGORITHMS`` (Dogtag 11.9 order); the
#: default of ``signingAlgConstraintImpl``
JSS_SIGNING_ALGORITHMS = (
    'SHA256withRSA', 'SHA384withRSA', 'SHA512withRSA', 'SHA1withRSA',
    'SHA256withRSA/PSS', 'SHA384withRSA/PSS', 'SHA512withRSA/PSS',
    'SHA256withEC', 'SHA384withEC', 'SHA512withEC', 'SHA1withEC',
    'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87',
)


def get_signature_algorithm(name):
    """Look up a JSS algorithm name (case-insensitive).

    A :class:`SignatureAlgorithm` is returned unchanged.

    :raises CAValueError: for unknown names
    """
    if isinstance(name, SignatureAlgorithm):
        return name
    if not isinstance(name, str):
        raise errors.CAValueError("signing algorithm must be a string")
    alg = _BY_LOWER_NAME.get(name.strip().lower())
    if alg is None:
        raise errors.CAValueError("Unsupported signing algorithm: %s"
                                  % name[:64])
    return alg


def _parse_algid(algid_der):
    """Return ``(oid, params_der or None)`` of an AlgorithmIdentifier."""
    elements = der.split_sequence(algid_der)
    if not 1 <= len(elements) <= 2:
        raise errors.ASN1Error("invalid AlgorithmIdentifier")
    oid = der.read_oid(elements[0])
    params = elements[1] if len(elements) == 2 else None
    return oid, params


def _pss_from_params(params):
    """Map RSASSA-PSS-params to one of the named PSS algorithms."""
    if params is None:
        raise errors.CAValueError("RSASSA-PSS without parameters "
                                  "(SHA-1 defaults) is not supported")
    tlv = der.read_single(params, der.TAG_SEQUENCE)
    hash_name = 'sha1'
    mgf_hash = 'sha1'
    salt = 20
    trailer = 1
    for child in der.iter_children(params, tlv):
        inner = der.read_single(child.content(params))
        inner_der = inner.raw(child.content(params))
        if child.tag == 0xa0:
            hash_oid, _p = _parse_algid(inner_der)
            hash_name = HASH_NAMES_BY_OID.get(hash_oid)
        elif child.tag == 0xa1:
            mgf_oid, mgf_params = _parse_algid(inner_der)
            if mgf_oid != constants.OID_MGF1 or mgf_params is None:
                raise errors.CAValueError("unsupported PSS mask generation "
                                          "function")
            mgf_hash = HASH_NAMES_BY_OID.get(_parse_algid(mgf_params)[0])
        elif child.tag == 0xa2:
            salt = der.decode_integer(inner.content(child.content(params)))
        elif child.tag == 0xa3:
            trailer = der.decode_integer(
                inner.content(child.content(params)))
        else:
            raise errors.ASN1Error("invalid RSASSA-PSS parameters")
    alg = _PSS_BY_HASH.get(hash_name)
    if alg is None or mgf_hash != hash_name or trailer != 1 or \
            salt != HASH_SIZES[hash_name]:
        raise errors.CAValueError("unsupported RSASSA-PSS parameters")
    return alg


def from_algorithm_identifier(algid_der):
    """Return the algorithm of a DER AlgorithmIdentifier.

    RSA PKCS#1 v1.5 accepts NULL or absent parameters, ECDSA absent or
    NULL (JSS writes NULL for ``SHA1withEC``); RSASSA-PSS must use the
    hash-length salt and MGF1 with the same hash.

    :raises CAValueError: for unsupported algorithms
    """
    try:
        oid, params = _parse_algid(algid_der)
        if oid == constants.OID_RSASSA_PSS:
            return _pss_from_params(params)
        alg = _BY_OID.get(oid)
        if alg is None:
            raise errors.CAValueError("unsupported signature algorithm %s"
                                      % oid)
        if params is not None and params != der.encode_null():
            raise errors.CAValueError("unexpected parameters for %s"
                                      % alg.name)
        if alg.key_type == KEY_ML_DSA and params is not None:
            raise errors.CAValueError("unexpected parameters for %s"
                                      % alg.name)
        return alg
    except errors.ASN1Error as e:
        raise errors.CAValueError("invalid AlgorithmIdentifier: %s" % e)


def _to_public_key_info(public_key):
    if isinstance(public_key, PublicKeyInfo):
        return public_key
    if isinstance(public_key, (bytes, bytearray, memoryview)):
        return public_key_info(bytes(public_key))
    if isinstance(public_key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey,
                               dsa.DSAPublicKey)):
        return public_key_info(public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo))
    if isinstance(public_key, (rsa.RSAPrivateKey,
                               ec.EllipticCurvePrivateKey)):
        return _to_public_key_info(public_key.public_key())
    try:
        spki = public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
    except (AttributeError, TypeError, ValueError):
        raise errors.CAValueError("unsupported public key %r"
                                  % type(public_key).__name__)
    return public_key_info(spki)


def default_signing_algorithm(public_key):
    """Dogtag default for a CA key (RSA SHA256, EC by curve size).

    :param public_key: cryptography public key, :class:`PublicKeyInfo`
        or DER SubjectPublicKeyInfo
    """
    info = _to_public_key_info(public_key)
    if info.key_type == KEY_RSA:
        return SIGNATURE_ALGORITHMS['SHA256withRSA']
    if info.key_type == KEY_EC:
        bits = info.key_size or 0
        if bits <= 256:
            return SIGNATURE_ALGORITHMS['SHA256withEC']
        if bits <= 384:
            return SIGNATURE_ALGORITHMS['SHA384withEC']
        return SIGNATURE_ALGORITHMS['SHA512withEC']
    if info.key_type == KEY_ML_DSA:
        return SIGNATURE_ALGORITHMS[ML_DSA_PARAMETERS[info.curve_oid
                                                      or info.oid][0]]
    raise errors.CAValueError("no signing algorithm for %s keys"
                              % info.key_type)


def compatible(algorithm, public_key):
    """True if *algorithm* can be used with *public_key*."""
    alg = get_signature_algorithm(algorithm)
    info = _to_public_key_info(public_key)
    if alg.key_type != info.key_type:
        return False
    if alg.key_type == KEY_ML_DSA:
        return ML_DSA_PARAMETERS.get(info.oid, (None,))[0] == alg.name
    return True


def select_signing_algorithm(public_key, requested=None, configured=None):
    """Choose the signing algorithm for a CA key.

    *requested* (a profile's ``signingAlg``) wins unless it is empty or
    ``-``; it must fit the key. Otherwise the *configured* default
    (``[ca] signing_algorithm``, Dogtag ``ca.signing.defaultSigningAlgorithm``
    = ``SHA256withRSA``) is used when it fits the key, else
    :func:`default_signing_algorithm`.

    :raises CAValueError: for a requested algorithm that does not fit
    """
    if requested is not None and not (
            isinstance(requested, str) and requested.strip() in ('', '-')):
        alg = get_signature_algorithm(requested)
        if not alg.can_sign or not compatible(alg, public_key):
            raise errors.CAValueError("signing algorithm %s cannot be used "
                                      "with this CA key" % alg.name)
        return alg
    if configured is not None and not (
            isinstance(configured, str) and configured.strip() in ('', '-')):
        alg = get_signature_algorithm(configured)
        if alg.can_sign and compatible(alg, public_key):
            return alg
    return default_signing_algorithm(public_key)


def allowed(name, allowed_names):
    """``signingAlgConstraintImpl`` membership test.

    Dogtag splits ``signingAlgsAllowed`` with ``StringTokenizer(value,
    ",")`` (empty tokens skipped, blanks kept) and compares the JSS name
    exactly (``SigningAlgConstraint.validate``).

    :param name: JSS name or :class:`SignatureAlgorithm`
    :param allowed_names: comma separated string or iterable of names
    """
    if isinstance(name, SignatureAlgorithm):
        name = name.name
    if not isinstance(name, str):
        raise errors.CAValueError("signing algorithm must be a string")
    if isinstance(allowed_names, str):
        tokens = [t for t in allowed_names.split(',') if t]
    else:
        tokens = list(allowed_names)
    return name in tokens


class PublicKeyInfo:
    """Summary of a SubjectPublicKeyInfo for key constraints.

    :ivar key_type: ``RSA``, ``EC``, ``DSA`` or ``ML-DSA``
    :ivar key_size: modulus/curve/prime size in bits (None for ML-DSA)
    :ivar curve_oid: named curve OID (EC) or the ML-DSA parameter OID
    :ivar curve_names: names of the curve (empty for unknown curves)
    :ivar spki_der: DER of the SubjectPublicKeyInfo
    :ivar oid: algorithm OID of the key
    """

    __slots__ = ('key_type', 'key_size', 'curve_oid', 'curve_names',
                 'spki_der', 'oid')

    def __init__(self, key_type, key_size, curve_oid, curve_names, spki_der,
                 oid=None):
        self.key_type = key_type
        self.key_size = key_size
        self.curve_oid = curve_oid
        self.curve_names = tuple(curve_names)
        self.spki_der = spki_der
        self.oid = oid

    def __repr__(self):
        return 'PublicKeyInfo(%s, %r, %r)' % (self.key_type, self.key_size,
                                              self.curve_oid)


def spki_key_bits(spki_der):
    """Return ``(algorithm OID, params DER or None, key bits)``."""
    elements = der.split_sequence(spki_der)
    if len(elements) != 2:
        raise errors.ASN1Error("invalid SubjectPublicKeyInfo")
    oid, params = _parse_algid(elements[0])
    tlv = der.read_single(elements[1], der.TAG_BIT_STRING)
    data, unused = der.decode_bit_string(tlv.content(elements[1]))
    if unused:
        raise errors.ASN1Error("public key BIT STRING with unused bits")
    return oid, params, data


def canonical_key(spki):
    """Return *spki* as JSS ``CertificateX509Key.encode`` writes it.

    Dogtag never copies a request key: ``EnrollProfile.fillPKCS10``
    stores ``new CertificateX509Key(key).encode()`` as ``req_key`` and
    ``UserKeyDefault`` re-parses it into the certificate. JSS
    ``AlgorithmId.derEncode`` writes NULL for absent parameters, so an
    ``rsaEncryption`` AlgorithmIdentifier without parameters gains the
    NULL RFC 3279 2.3.1 requires (Go's ``crypto/x509`` rejects RSA keys
    without it). Only that case is re-encoded: the BIT STRING is kept as
    is (EC points stay compressed) and other key types are returned
    unchanged (DSA keys with inherited parameters and ML-DSA must not
    get a NULL).

    :raises ASN1Error: for a malformed SubjectPublicKeyInfo
    """
    spki = bytes(spki)
    elements = der.split_sequence(spki)
    if len(elements) != 2:
        raise errors.ASN1Error("invalid SubjectPublicKeyInfo")
    algid = der.split_sequence(elements[0])
    if len(algid) != 1 or \
            der.read_oid(algid[0]) != constants.OID_RSA_ENCRYPTION:
        return spki
    return der.encode_sequence([
        der.encode_sequence([algid[0], der.encode_null()]), elements[1]])


def same_public_key(first, second):
    """True if two DER SubjectPublicKeyInfos hold the same key.

    The encodings of one key can differ: RSA with or without NULL
    parameters, EC points compressed or not. Keys cryptography can load
    are compared in its encoding, other ones as :func:`canonical_key`
    bytes (constant time).
    """
    first, second = (_comparable_key(k) for k in (first, second))
    return hmac.compare_digest(first, second)


def _comparable_key(spki):
    spki = bytes(spki)
    try:
        key = serialization.load_der_public_key(spki)
    except Exception:  # malformed or unsupported (UnsupportedAlgorithm)
        try:
            return canonical_key(spki)
        except errors.ASN1Error:
            return spki
    return key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def public_key_info(spki_der):
    """Parse a DER SubjectPublicKeyInfo.

    :raises CAValueError: for unsupported key types or malformed input
    """
    if not isinstance(spki_der, (bytes, bytearray, memoryview)):
        raise errors.CAValueError("SubjectPublicKeyInfo must be DER bytes")
    spki_der = bytes(spki_der)
    try:
        oid, params, bits = spki_key_bits(spki_der)
    except errors.ASN1Error as e:
        raise errors.CAValueError("invalid SubjectPublicKeyInfo: %s" % e)
    if oid in ML_DSA_PARAMETERS:
        if params is not None or len(bits) != ML_DSA_PARAMETERS[oid][1]:
            raise errors.CAValueError("invalid %s public key"
                                      % ML_DSA_PARAMETERS[oid][0])
        return PublicKeyInfo(KEY_ML_DSA, None, oid, (), spki_der, oid)
    if oid not in (constants.OID_RSA_ENCRYPTION, constants.OID_EC_PUBLIC_KEY,
                   OID_DSA):
        raise errors.CAValueError("unsupported public key algorithm %s"
                                  % oid)
    if oid == constants.OID_EC_PUBLIC_KEY:
        if params is None:
            raise errors.CAValueError("EC public key without curve")
        try:
            curve = der.read_oid(params)
        except errors.ASN1Error:
            raise errors.CAValueError("EC public key without named curve")
        names = CURVE_NAMES.get(curve, ())
        size = CURVE_BITS.get(curve)
        if curve in _CRYPTOGRAPHY_CURVES:
            _load_spki(spki_der)
        return PublicKeyInfo(KEY_EC, size, curve, names, spki_der, oid)
    key = _load_spki(spki_der)
    if oid == constants.OID_RSA_ENCRYPTION:
        return PublicKeyInfo(KEY_RSA, key.key_size, None, (), spki_der, oid)
    return PublicKeyInfo(KEY_DSA, key.key_size, None, (), spki_der, oid)


def _load_spki(spki_der):
    try:
        return serialization.load_der_public_key(spki_der)
    except (ValueError, TypeError) as e:
        raise errors.CAValueError("invalid public key: %s" % e)
    except Exception as e:  # cryptography UnsupportedAlgorithm
        raise errors.CAValueError("unsupported public key: %s" % e)


def curve_oid(curve):
    """Resolve a curve name/alias, OID or cryptography curve to its OID.

    :raises CAValueError: for unsupported curves
    """
    if isinstance(curve, ec.EllipticCurve):
        oid = _CURVE_BY_CRYPTOGRAPHY_NAME.get(curve.name)
        if oid is None:
            raise errors.CAValueError("unsupported curve %s" % curve.name)
        return oid
    if not isinstance(curve, str):
        raise errors.CAValueError("invalid curve %r" % (curve,))
    text = curve.strip()
    if text in CURVE_NAMES:
        return text
    lowered = text.lower()
    for oid, aliases in constants.CURVE_ALIASES.items():
        if lowered in aliases:
            return oid
    raise errors.CAValueError("unsupported curve %s" % text[:64])


def cryptography_curve(oid):
    """Return a cryptography curve instance for a supported curve OID."""
    cls = _CRYPTOGRAPHY_CURVES.get(curve_oid(oid))
    return cls()


def public_key_type(public_key):
    """Return ``(key_type, key_size, curve_oid)`` of a public key."""
    info = _to_public_key_info(public_key)
    return info.key_type, info.key_size, info.curve_oid


_ML_DSA_STATE = {}


def ml_dsa_supported():
    """True when the installed cryptography supports ML-DSA.

    Detected by loading an ML-DSA-44 SubjectPublicKeyInfo (any 1312
    octets are a valid encoding); python-cryptography 43 cannot.
    """
    if 'value' not in _ML_DSA_STATE:
        spki = der.encode_sequence([
            _algid(constants.OID_ML_DSA_44, absent=True),
            der.encode_bit_string(b'\x00' * 1312)])
        try:
            serialization.load_der_public_key(spki)
            supported = True
        except Exception:  # UnsupportedAlgorithm, ValueError
            supported = False
        _ML_DSA_STATE['value'] = supported
    return _ML_DSA_STATE['value']
