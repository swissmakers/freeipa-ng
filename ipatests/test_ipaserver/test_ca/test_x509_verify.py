#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Signature verification, key identifiers and chain building (14.13)."""

import datetime

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from ipaserver.ca import errors
from ipaserver.ca.x509 import algorithms, der, verify

from ipatests.test_ipaserver.test_ca.conftest import FIXED_NOW
from ipatests.test_ipaserver.test_ca.test_token_helpers import read_golden

DATA = b'verify me'


def _pem(name):
    return x509.load_pem_x509_certificate(read_golden('certs', name))


def _der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def test_verify_signature_algorithms():
    rsa_key = rsa.generate_private_key(65537, 2048)
    ec_key = ec.generate_private_key(ec.SECP384R1())
    cases = [
        (rsa_key, 'SHA256withRSA', rsa_key.sign(DATA, padding.PKCS1v15(),
                                                hashes.SHA256())),
        (rsa_key, 'SHA512withRSA/PSS', rsa_key.sign(
            DATA, padding.PSS(padding.MGF1(hashes.SHA512()), 64),
            hashes.SHA512())),
        (ec_key, 'SHA384withEC', ec_key.sign(DATA,
                                             ec.ECDSA(hashes.SHA384()))),
    ]
    for key, name, signature in cases:
        alg = algorithms.get_signature_algorithm(name)
        public = key.public_key()
        spki = public.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        for key_input in (public, spki, key):
            for alg_input in (alg, name, alg.algorithm_identifier):
                verify.verify_signature(key_input, signature, DATA,
                                        alg_input)
        with pytest.raises(errors.SignatureVerificationError):
            verify.verify_signature(public, signature, DATA + b'x', alg)
        altered = bytes([signature[0] ^ 1]) + signature[1:]
        with pytest.raises(errors.SignatureVerificationError):
            verify.verify_signature(public, altered, DATA, alg)
    with pytest.raises(errors.SignatureVerificationError, match='non-EC'):
        verify.verify_signature(rsa_key.public_key(), b'x', DATA,
                                'SHA256withEC')
    with pytest.raises(errors.SignatureVerificationError, match='non-RSA'):
        verify.verify_signature(ec_key.public_key(), b'x', DATA,
                                'SHA256withRSA')
    with pytest.raises(errors.SignatureVerificationError):
        verify.verify_signature(rsa_key.public_key(), 'x', DATA,
                                'SHA256withRSA')
    with pytest.raises(errors.SignatureVerificationError):
        verify.verify_signature(object(), b'x', DATA, 'SHA256withRSA')
    with pytest.raises(errors.SignatureVerificationError):
        verify.verify_signature(rsa_key.public_key(), b'x', DATA, 'nope')
    with pytest.raises(errors.SignatureVerificationError):
        verify.verify_signature(ec_key.public_key(), b'x', DATA,
                                'ML-DSA-65')


def test_verify_golden_objects():
    ca = _pem('nssdb-caSigningCert_cert-pki-ca.pem')
    for name in ('svc-web1.pem', 'nssdb-ocspSigningCert_cert-pki-ca.pem',
                 'sub1-ca.pem', 'ra-agent.pem'):
        verify.verify_certificate(_der(_pem(name)), ca.public_key())
        verify.verify_certificate(_pem(name), ca)
    sub1 = _pem('sub1-ca.pem')
    with pytest.raises(errors.SignatureVerificationError):
        verify.verify_certificate(_der(_pem('svc-web1.pem')),
                                  sub1.public_key())
    verify.verify_certificate(_der(_pem('sub1-web2.pem')), sub1.public_key())
    crl = read_golden('crl', 'MasterCRL-20261023-032052.der')
    verify.verify_crl(crl, ca.public_key())
    verify.verify_crl(x509.load_der_x509_crl(crl), ca.public_key())
    with pytest.raises(errors.SignatureVerificationError):
        verify.verify_crl(crl[:-1] + bytes([crl[-1] ^ 1]), ca.public_key())
    csr = read_golden('certs', 'host-web1.csr')
    verify.verify_csr(x509.load_pem_x509_csr(csr))


def test_inner_outer_algorithm_mismatch():
    ca = _pem('nssdb-caSigningCert_cert-pki-ca.pem')
    cert_der = _der(_pem('svc-web1.pem'))
    tbs, algid, signature, _extra = verify.split_signed(cert_der)
    other = algorithms.SIGNATURE_ALGORITHMS['SHA384withRSA'] \
        .algorithm_identifier
    forged = der.encode_sequence([tbs, other,
                                  der.encode_bit_string(signature)])
    with pytest.raises(errors.SignatureVerificationError,
                       match='mismatch'):
        verify.verify_certificate(forged, ca.public_key())
    with pytest.raises(errors.SignatureVerificationError,
                       match='malformed'):
        verify.verify_certificate(b'\x30\x03\x02\x01\x01', ca.public_key())
    with pytest.raises(errors.CAValueError):
        verify.verify_certificate('text', ca.public_key())
    with pytest.raises(errors.ASN1Error):
        verify.split_signed(der.encode_sequence([tbs, algid,
                                                 der.encode_bit_string(
                                                     b'\xf0', 4)]))


def test_key_identifiers():
    ca = _pem('nssdb-caSigningCert_cert-pki-ca.pem')
    spki = ca.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    expected = x509.SubjectKeyIdentifier.from_public_key(
        ca.public_key()).digest
    assert verify.compute_ski(spki) == expected
    assert verify.compute_ski(ca.public_key()) == expected
    assert len(verify.compute_ski(spki, 'sha256')) == 32
    assert verify.subject_key_identifier(_der(ca)) == expected
    assert verify.authority_key_identifier(_der(_pem('svc-web1.pem'))) == \
        expected
    with pytest.raises(errors.CAValueError):
        verify.compute_ski(spki, 'md5')
    with pytest.raises(errors.CAValueError):
        verify.compute_ski(b'\x30\x00')


def test_build_chain_golden():
    host = _pem('nssdb-caSigningCert_cert-pki-ca.pem')
    sub1 = _pem('sub1-ca.pem')
    sub3 = _pem('sub3-ca.pem')
    leaf = _pem('sub1-web2.pem')
    ocsp_cert = _pem('nssdb-ocspSigningCert_cert-pki-ca.pem')
    candidates = [_der(c) for c in (ocsp_cert, sub3, sub1, host, sub1)]
    chain = verify.build_chain(_der(leaf), candidates)
    assert chain == [_der(leaf), _der(sub1), _der(host)]
    assert verify.build_chain(_der(host), candidates) == [_der(host)]
    assert verify.build_chain(_der(_pem('svc-web1.pem')), [_der(sub1)]) == \
        [_der(_pem('svc-web1.pem'))]
    assert verify.is_self_signed(_der(host))
    assert not verify.is_self_signed(_der(sub1))
    assert not verify.is_self_signed(b'junk')


def _ca(key, subject, issuer_key=None, issuer_name=None, days=365, ski=True,
        aki=None, serial=1):
    name = x509.Name.from_rfc4514_string(subject)
    builder = (x509.CertificateBuilder().subject_name(name)
               .issuer_name(issuer_name or name)
               .public_key(key.public_key()).serial_number(serial)
               .not_valid_before(FIXED_NOW)
               .not_valid_after(FIXED_NOW + datetime.timedelta(days=days))
               .add_extension(x509.BasicConstraints(True, None), True))
    if ski:
        builder = builder.add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            False)
    if aki is not None:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier(aki, None, None), False)
    return builder.sign(issuer_key or key, hashes.SHA256())


def test_build_chain_renewed_ca_and_name_fallback():
    """Two CA certificates with the same key: the newest wins; without
    key identifiers the issuer is found by name (and signature)."""
    root_key = ec.generate_private_key(ec.SECP256R1())
    old = _ca(root_key, 'CN=Root', days=10, serial=1)
    new = _ca(root_key, 'CN=Root', days=1000, serial=2)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    skid = x509.SubjectKeyIdentifier.from_public_key(
        root_key.public_key()).digest
    leaf = _ca(leaf_key, 'CN=Leaf', issuer_key=root_key,
               issuer_name=old.subject, aki=skid, ski=False)
    chain = verify.build_chain(_der(leaf), [_der(old), _der(new)])
    assert chain == [_der(leaf), _der(new)]
    # no SKI/AKI: by name; a same-named impostor is not chosen
    impostor_key = ec.generate_private_key(ec.SECP256R1())
    impostor = _ca(impostor_key, 'CN=Plain', ski=False, days=5000)
    plain_key = ec.generate_private_key(ec.SECP256R1())
    plain = _ca(plain_key, 'CN=Plain', ski=False)
    child = _ca(leaf_key, 'CN=Child', issuer_key=plain_key,
                issuer_name=plain.subject, ski=False)
    assert verify.build_chain(_der(child), [_der(impostor), _der(plain)]) \
        == [_der(child), _der(plain)]


def test_load_public_key():
    key = rsa.generate_private_key(65537, 2048)
    cert = _ca(key, 'CN=K')
    assert verify.load_public_key(cert).public_numbers() == \
        key.public_key().public_numbers()
    with pytest.raises(errors.CAValueError):
        verify.load_public_key(b'junk')
    with pytest.raises(errors.CAValueError):
        verify.load_public_key(42)
