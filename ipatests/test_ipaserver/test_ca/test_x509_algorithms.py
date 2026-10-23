#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Signature algorithms with JSS names (design 14.7).

The AlgorithmIdentifier bytes are those JSS 5.9 ``AlgorithmId.encode``
writes on the oracle JVM (measured 2026-10-23), except RSASSA-PSS which
JSS cannot encode without its provider (RFC 4055 parameters are used).
"""

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric import padding

from ipaserver.ca import constants, errors
from ipaserver.ca.x509 import algorithms, der

#: name -> AlgorithmIdentifier DER written by JSS on the oracle
JSS_ALGORITHM_IDS = {
    'SHA256withRSA': '300d06092a864886f70d01010b0500',
    'SHA384withRSA': '300d06092a864886f70d01010c0500',
    'SHA512withRSA': '300d06092a864886f70d01010d0500',
    'SHA1withRSA': '300d06092a864886f70d0101050500',
    'MD5withRSA': '300d06092a864886f70d0101040500',
    'SHA256withEC': '300a06082a8648ce3d040302',
    'SHA384withEC': '300a06082a8648ce3d040303',
    'SHA512withEC': '300a06082a8648ce3d040304',
    'ML-DSA-44': '300b0609608648016503040311',
    'ML-DSA-65': '300b0609608648016503040312',
    'ML-DSA-87': '300b0609608648016503040313',
}
#: JSS writes NULL parameters for SHA1withEC
JSS_SHA1_WITH_EC = '300b06072a8648ce3d04010500'


@pytest.mark.parametrize('name', sorted(JSS_ALGORITHM_IDS))
def test_algorithm_identifiers_match_jss(name):
    alg = algorithms.get_signature_algorithm(name)
    assert alg.name == name
    assert alg.algorithm_identifier.hex() == JSS_ALGORITHM_IDS[name]
    assert algorithms.from_algorithm_identifier(
        bytes.fromhex(JSS_ALGORITHM_IDS[name])) is alg


def test_jss_signing_algorithm_list():
    for name in algorithms.JSS_SIGNING_ALGORITHMS:
        assert name in algorithms.SIGNATURE_ALGORITHMS


def test_sha1_with_ec_null_parameters():
    alg = algorithms.from_algorithm_identifier(bytes.fromhex(
        JSS_SHA1_WITH_EC))
    assert alg.name == 'SHA1withEC'
    assert not alg.can_sign


@pytest.mark.parametrize('name, hash_name', [
    ('SHA256withRSA/PSS', 'sha256'), ('SHA384withRSA/PSS', 'sha384'),
    ('SHA512withRSA/PSS', 'sha512')])
def test_pss(name, hash_name, ca_keypair):
    alg = algorithms.get_signature_algorithm(name)
    assert alg.pss and alg.hash_name == hash_name
    assert alg.oid == constants.OID_RSASSA_PSS
    assert algorithms.from_algorithm_identifier(
        alg.algorithm_identifier) is alg
    # the identifier is what cryptography/OpenSSL write for PSS
    digest = alg.cryptography_hash()
    cert = x509.CertificateBuilder().subject_name(
        ca_keypair.certificate.subject).issuer_name(
        ca_keypair.certificate.subject).public_key(
        ca_keypair.public_key).serial_number(1).not_valid_before(
        ca_keypair.certificate.not_valid_before_utc).not_valid_after(
        ca_keypair.certificate.not_valid_after_utc).sign(
        ca_keypair.private_key, digest,
        rsa_padding=padding.PSS(mgf=padding.MGF1(digest),
                                salt_length=alg.digest_size))
    outer = der.split_sequence(cert.public_bytes(
        serialization.Encoding.DER))[1]
    assert outer == alg.algorithm_identifier


def test_pss_unsupported_parameters():
    sha256 = algorithms._algid(constants.OID_SHA256)
    sha1 = algorithms._algid(constants.OID_SHA1)

    def pss(*items):
        return der.encode_sequence([der.encode_oid(constants.OID_RSASSA_PSS),
                                    der.encode_sequence(list(items))])
    good = pss(der.encode_explicit(0, sha256),
               der.encode_explicit(1, algorithms._algid(constants.OID_MGF1,
                                                        sha256)),
               der.encode_explicit(2, der.encode_integer(32)))
    assert algorithms.from_algorithm_identifier(good).name == \
        'SHA256withRSA/PSS'
    for bad in (
            pss(),  # SHA-1 defaults
            pss(der.encode_explicit(0, sha256),
                der.encode_explicit(1, algorithms._algid(
                    constants.OID_MGF1, sha1)),
                der.encode_explicit(2, der.encode_integer(32))),
            pss(der.encode_explicit(0, sha256),
                der.encode_explicit(1, algorithms._algid(
                    constants.OID_MGF1, sha256)),
                der.encode_explicit(2, der.encode_integer(20))),
            der.encode_sequence([der.encode_oid(constants.OID_RSASSA_PSS)])):
        with pytest.raises(errors.CAValueError):
            algorithms.from_algorithm_identifier(bad)


def test_lookup():
    assert algorithms.get_signature_algorithm('sha256withrsa').name == \
        'SHA256withRSA'
    assert algorithms.get_signature_algorithm(' SHA384withEC ').name == \
        'SHA384withEC'
    alg = algorithms.SIGNATURE_ALGORITHMS['SHA256withRSA']
    assert algorithms.get_signature_algorithm(alg) is alg
    for bad in ('SHA256', '-', '', None, 5, 'SHA224withDSA'):
        with pytest.raises(errors.CAValueError):
            algorithms.get_signature_algorithm(bad)
    # RSA parameters may be absent; ML-DSA parameters must be absent
    assert algorithms.from_algorithm_identifier(der.encode_sequence([
        der.encode_oid(constants.OID_SHA256_WITH_RSA)])).name == \
        'SHA256withRSA'
    for bad in (der.encode_sequence([der.encode_oid(constants.OID_ML_DSA_44),
                                     der.encode_null()]),
                der.encode_sequence([der.encode_oid('1.2.3.4')]),
                der.encode_sequence([der.encode_oid(
                    constants.OID_SHA256_WITH_RSA), der.encode_integer(1)]),
                b'\x30\x00', b'junk'):
        with pytest.raises(errors.CAValueError):
            algorithms.from_algorithm_identifier(bad)


def test_immutability():
    alg = algorithms.SIGNATURE_ALGORITHMS['SHA256withRSA']
    with pytest.raises(AttributeError):
        alg.name = 'x'
    with pytest.raises(AttributeError):
        del alg.oid
    assert isinstance(alg.cryptography_hash(), hashes.SHA256)
    assert alg.cryptography_hash() is not alg.cryptography_hash()
    assert algorithms.SIGNATURE_ALGORITHMS['ML-DSA-65'] \
        .cryptography_hash() is None
    assert hash(alg) == hash(algorithms.get_signature_algorithm(
        'sha256withRSA'))


@pytest.mark.parametrize('key, expected', [
    (rsa.generate_private_key(65537, 2048), 'SHA256withRSA'),
    (ec.generate_private_key(ec.SECP256R1()), 'SHA256withEC'),
    (ec.generate_private_key(ec.SECP384R1()), 'SHA384withEC'),
    (ec.generate_private_key(ec.SECP521R1()), 'SHA512withEC'),
])
def test_default_signing_algorithm(key, expected):
    public = key.public_key()
    assert algorithms.default_signing_algorithm(public).name == expected
    spki = public.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    assert algorithms.default_signing_algorithm(spki).name == expected
    assert algorithms.default_signing_algorithm(
        algorithms.public_key_info(spki)).name == expected


def test_select_signing_algorithm():
    rsa_key = rsa.generate_private_key(65537, 2048).public_key()
    ec_key = ec.generate_private_key(ec.SECP384R1()).public_key()
    select = algorithms.select_signing_algorithm
    # Dogtag default ca.signing.defaultSigningAlgorithm=SHA256withRSA
    assert select(rsa_key).name == 'SHA256withRSA'
    assert select(rsa_key, '-', 'SHA512withRSA').name == 'SHA512withRSA'
    assert select(rsa_key, 'SHA384withRSA/PSS',
                  'SHA256withRSA').name == 'SHA384withRSA/PSS'
    # a configured RSA default does not fit an EC CA key
    assert select(ec_key, None, 'SHA256withRSA').name == 'SHA384withEC'
    assert select(ec_key, '', 'SHA256withEC').name == 'SHA256withEC'
    with pytest.raises(errors.CAValueError):
        select(ec_key, 'SHA256withRSA')
    with pytest.raises(errors.CAValueError):
        select(rsa_key, 'SHA1withRSA')
    assert select(rsa_key, None, 'SHA1withRSA').name == 'SHA256withRSA'


def test_allowed_dogtag_semantics():
    allowed = 'SHA256withRSA,SHA384withRSA,SHA512withRSA,SHA256withEC'
    assert algorithms.allowed('SHA256withRSA', allowed)
    assert algorithms.allowed(algorithms.SIGNATURE_ALGORITHMS[
        'SHA384withRSA'], allowed)
    assert not algorithms.allowed('sha256withrsa', allowed)
    assert not algorithms.allowed('SHA256withRSA/PSS', allowed)
    # StringTokenizer keeps blanks: Dogtag would not match ' SHA384withRSA'
    assert not algorithms.allowed('SHA384withRSA',
                                  'SHA256withRSA, SHA384withRSA')
    assert algorithms.allowed('SHA256withEC', ',,SHA256withEC,')
    assert algorithms.allowed('ML-DSA-65', ['ML-DSA-65'])
    with pytest.raises(errors.CAValueError):
        algorithms.allowed(None, allowed)


def _spki(public_key):
    return public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)


def test_canonical_key_and_same_public_key():
    """``canonical_key``: the JSS encoding (rsaEncryption gains NULL
    parameters, nothing else changes); ``same_public_key`` compares keys
    across encodings (CRYPTO-2, shared by profile and ACME)."""
    rsa_key = rsa.generate_private_key(65537, 2048).public_key()
    spki = _spki(rsa_key)
    algid, bits = der.split_sequence(spki)
    oid = der.split_sequence(algid)[0]
    bare = der.encode_sequence([der.encode_sequence([oid]), bits])
    assert algorithms.canonical_key(bare) == spki
    assert algorithms.canonical_key(memoryview(spki)) == spki
    ec_key = ec.generate_private_key(ec.SECP256R1()).public_key()
    ec_algid, _ec_bits = der.split_sequence(_spki(ec_key))
    compressed = der.encode_sequence([ec_algid, der.encode_bit_string(
        ec_key.public_bytes(serialization.Encoding.X962,
                            serialization.PublicFormat.CompressedPoint))])
    # EC points stay as they are
    assert algorithms.canonical_key(compressed) == compressed
    mldsa = der.encode_sequence([
        der.encode_sequence([der.encode_oid(constants.OID_ML_DSA_65)]),
        der.encode_bit_string(b'\x01' * 1952)])
    assert algorithms.canonical_key(mldsa) == mldsa
    with pytest.raises(errors.ASN1Error):
        algorithms.canonical_key(b'\x30\x00')
    assert algorithms.same_public_key(spki, bare)
    assert algorithms.same_public_key(_spki(ec_key), compressed)
    assert algorithms.same_public_key(mldsa, bytearray(mldsa))
    other = _spki(rsa.generate_private_key(65537, 2048).public_key())
    assert not algorithms.same_public_key(spki, other)
    assert not algorithms.same_public_key(spki, compressed)
    assert not algorithms.same_public_key(b'\x30\x00', spki)


def test_public_key_info():
    rsa_key = rsa.generate_private_key(65537, 3072).public_key()
    info = algorithms.public_key_info(rsa_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo))
    assert (info.key_type, info.key_size, info.curve_oid) == \
        ('RSA', 3072, None)
    for curve, oid, bits, names in (
            (ec.SECP256R1(), constants.OID_CURVE_P256, 256,
             ('nistp256', 'secp256r1', 'prime256v1', 'P-256')),
            (ec.SECP384R1(), constants.OID_CURVE_P384, 384,
             ('nistp384', 'secp384r1', 'P-384')),
            (ec.SECP521R1(), constants.OID_CURVE_P521, 521,
             ('nistp521', 'secp521r1', 'P-521'))):
        spki = ec.generate_private_key(curve).public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        info = algorithms.public_key_info(spki)
        assert (info.key_type, info.key_size, info.curve_oid) == \
            ('EC', bits, oid)
        assert info.curve_names == names
        assert info.spki_der == spki
    dsa_key = dsa.generate_private_key(2048).public_key()
    info = algorithms.public_key_info(dsa_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo))
    assert (info.key_type, info.key_size) == ('DSA', 2048)
    # ML-DSA keys are recognised by OID and size (no cryptography needed)
    mldsa = der.encode_sequence([
        der.encode_sequence([der.encode_oid(constants.OID_ML_DSA_65)]),
        der.encode_bit_string(b'\x01' * 1952)])
    info = algorithms.public_key_info(mldsa)
    assert info.key_type == 'ML-DSA'
    assert algorithms.default_signing_algorithm(info).name == 'ML-DSA-65'
    for bad in (ed25519.Ed25519PrivateKey.generate().public_key()
                .public_bytes(serialization.Encoding.DER,
                              serialization.PublicFormat
                              .SubjectPublicKeyInfo),
                der.encode_sequence([der.encode_sequence([der.encode_oid(
                    constants.OID_ML_DSA_65)]),
                    der.encode_bit_string(b'\x01' * 10)]),
                b'\x30\x00', 'text'):
        with pytest.raises(errors.CAValueError):
            algorithms.public_key_info(bad)


def test_curves():
    assert algorithms.curve_oid('P-256') == constants.OID_CURVE_P256
    assert algorithms.curve_oid('prime256v1') == constants.OID_CURVE_P256
    assert algorithms.curve_oid('nistp384') == constants.OID_CURVE_P384
    assert algorithms.curve_oid(constants.OID_CURVE_P521) == \
        constants.OID_CURVE_P521
    assert algorithms.curve_oid(ec.SECP384R1()) == constants.OID_CURVE_P384
    assert isinstance(algorithms.cryptography_curve('secp521r1'),
                      ec.SECP521R1)
    for bad in ('P-192', 'brainpoolP256r1', None, ec.SECP256K1()):
        with pytest.raises(errors.CAValueError):
            algorithms.curve_oid(bad)


def test_compatible():
    rsa_key = rsa.generate_private_key(65537, 2048).public_key()
    assert algorithms.compatible('SHA256withRSA/PSS', rsa_key)
    assert not algorithms.compatible('SHA256withEC', rsa_key)


def test_ml_dsa_feature_detection():
    # python-cryptography 43 (EL10) has no ML-DSA; newer ones may
    import cryptography
    if tuple(int(x) for x in cryptography.__version__.split('.')[:1]) < \
            (46,):
        assert algorithms.ml_dsa_supported() is False
    assert algorithms.ml_dsa_supported() in (True, False)
