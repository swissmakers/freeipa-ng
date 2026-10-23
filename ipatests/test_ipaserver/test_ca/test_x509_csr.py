#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""PKCS#10 canonical parse and CSR assembly (design 10.4, 14.12)."""

import base64
import glob
import os

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding
from cryptography.hazmat.primitives.asymmetric import rsa

from ipaserver.ca import constants, errors
from ipaserver.ca.x509 import algorithms, der, names
from ipaserver.ca.x509.cert import Extension
from ipaserver.ca.x509.csr import build_csr, csr_to_pem, parse_csr

from ipatests.test_ipaserver.test_ca.test_token_helpers import (  # noqa
    GOLDEN, any_token, openssl)

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _san(*dns):
    return Extension.from_extension_type(x509.SubjectAlternativeName(
        [x509.DNSName(d) for d in dns]), False)


def _ext_attr(oid, *extension_sets):
    """Attribute ``oid`` with one value per extension list."""
    values = [der.encode_sequence([e.der() for e in exts])
              for exts in extension_sets]
    return der.encode_sequence([der.encode_oid(oid),
                                der.encode_set(values)])


def _raw_csr(attributes, subject='CN=host1.ipa.test,O=IPA.TEST', key=_KEY,
             version=0):
    """Sign a CertificationRequestInfo built from raw attributes."""
    spki = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    info = der.encode_sequence([
        der.encode_integer(version), names.name_from_dogtag_string(subject),
        spki, der.encode_implicit(0, b''.join(attributes),
                                  constructed=True)])
    signature = key.sign(info, padding.PKCS1v15(), hashes.SHA256())
    return der.encode_sequence([
        info, algorithms.SIGNATURE_ALGORITHMS['SHA256withRSA']
        .algorithm_identifier, der.encode_bit_string(signature)])


def test_golden_csrs():
    paths = sorted(glob.glob(os.path.join(GOLDEN, 'certs', '*.csr')))
    assert paths
    for path in paths:
        with open(path, 'rb') as f:
            data = f.read()
        info = parse_csr(data)
        csr = x509.load_pem_x509_csr(data)
        assert info.der == csr.public_bytes(serialization.Encoding.DER)
        assert info.common_names == [
            a.value for a in csr.subject.get_attributes_for_oid(
                x509.NameOID.COMMON_NAME)]
        assert [e.oid for e in info.extensions] == [
            e.oid.dotted_string for e in csr.extensions]
        assert info.subject == csr.subject.public_bytes()
        assert info.public_key.public_numbers() == \
            csr.public_key().public_numbers()
        assert info.signature_algorithm_oid == \
            csr.signature_algorithm_oid.dotted_string


def test_input_formats(make_csr):
    csr_der, _key = make_csr(dns_names=('host1.ipa.test',))
    pem = csr_to_pem(csr_der)
    body = ''.join(pem.splitlines()[1:-1])
    for data in (csr_der, pem, pem.encode(),
                 pem.replace('CERTIFICATE REQUEST',
                             'NEW CERTIFICATE REQUEST'),
                 body, body.encode(), '\n'.join(body[i:i + 64]
                                               for i in range(0, len(body),
                                                              64)),
                 'garbage before\n' + pem + 'after'):
        info = parse_csr(data)
        assert info.der == csr_der
        assert info.common_names == ['host1.ipa.test']
        assert info.get_extension(constants.OID_SUBJECT_ALT_NAME) is not None
    assert info.public_key_info.key_type == 'RSA'
    for bad in ('', b'', 'not base64 !!!', '-----BEGIN CERTIFICATE-----\n'
                'MIIB\n-----END CERTIFICATE-----\n', 'AAAA', 42,
                'Müller'):
        with pytest.raises(errors.BadRequestException):
            parse_csr(bad)


def test_cn_order(make_csr):
    csr_der, _key = make_csr(subject='CN=last.ipa.test,CN=first.ipa.test,'
                             'O=IPA.TEST')
    info = parse_csr(csr_der)
    # DER order; the framework and profiles use the last one
    assert info.common_names == ['first.ipa.test', 'last.ipa.test']


def test_signature_verification(make_csr):
    csr_der, _key = make_csr()
    broken = csr_der[:-1] + bytes([csr_der[-1] ^ 1])
    with pytest.raises(errors.BadRequestException,
                       match='signature verification failed'):
        parse_csr(broken)
    assert parse_csr(broken, verify_signature=False).der == broken


def test_canonical_parse_accepts_single_attributes():
    for oid in (constants.OID_EXTENSION_REQUEST,
                constants.OID_MS_EXTENSION_REQUEST):
        csr_der = _raw_csr([_ext_attr(oid, [_san('a.ipa.test')])])
        info = parse_csr(csr_der)
        assert [e.oid for e in info.extensions] == [
            constants.OID_SUBJECT_ALT_NAME]
        assert oid in info.attributes
    assert parse_csr(_raw_csr([])).extensions == []


@pytest.mark.parametrize('attributes, reason', [
    # two PKCS#9 extension requests: cryptography 43 uses the last one
    ([_ext_attr(constants.OID_EXTENSION_REQUEST, [_san('a.ipa.test')]),
      _ext_attr(constants.OID_EXTENSION_REQUEST, [_san('evil.example')])],
     'more than one extension request'),
    # PKCS#9 and MS together: cryptography prefers PKCS#9
    ([_ext_attr(constants.OID_MS_EXTENSION_REQUEST, [_san('evil.example')]),
      _ext_attr(constants.OID_EXTENSION_REQUEST, [_san('a.ipa.test')])],
     'more than one extension request'),
    # one attribute with two Extensions values
    ([_ext_attr(constants.OID_EXTENSION_REQUEST, [_san('a.ipa.test')],
                [_san('evil.example')])], 'exactly one value'),
    # duplicate SAN inside one Extensions
    ([_ext_attr(constants.OID_EXTENSION_REQUEST,
                [_san('a.ipa.test'), _san('evil.example')])],
     'duplicate extension'),
    # duplicate other extension
    ([_ext_attr(constants.OID_EXTENSION_REQUEST, [
        Extension.from_extension_type(x509.BasicConstraints(False, None)),
        Extension.from_extension_type(x509.BasicConstraints(True, None))])],
     'duplicate extension'),
    # value is not an Extensions SEQUENCE
    ([der.encode_sequence([der.encode_oid(constants.OID_EXTENSION_REQUEST),
                           der.encode_set([der.encode_integer(1)])])],
     'Extensions'),
    # malformed extension inside
    ([der.encode_sequence([der.encode_oid(constants.OID_EXTENSION_REQUEST),
                           der.encode_set([der.encode_sequence([
                               der.encode_sequence([der.encode_integer(1)])
                           ])])])], 'invalid extension'),
])
def test_canonical_parse_rejections(attributes, reason):
    csr_der = _raw_csr(attributes)
    with pytest.raises(errors.BadRequestException) as exc:
        parse_csr(csr_der)
    assert str(exc.value).startswith('Invalid certificate request: ')
    assert reason in str(exc.value)


def test_parser_differential_rejected():
    """A SAN cryptography cannot parse makes both views disagree."""
    bad_san = Extension(constants.OID_SUBJECT_ALT_NAME, False,
                        der.encode_sequence([der.encode_implicit(
                            2, b'\xff\xfe')]))
    with pytest.raises(errors.BadRequestException):
        parse_csr(_raw_csr([_ext_attr(constants.OID_EXTENSION_REQUEST,
                                      [bad_san])]))


def test_other_rejections(make_csr):
    with pytest.raises(errors.BadRequestException, match='version'):
        parse_csr(_raw_csr([], version=1))
    csr_der, _key = make_csr()
    with pytest.raises(errors.BadRequestException, match='too large'):
        parse_csr(csr_der, max_size=100)
    with pytest.raises(errors.CAValueError):
        parse_csr(csr_der, max_size=0)
    with pytest.raises(errors.BadRequestException):
        parse_csr(csr_der + b'\x00')
    # unsupported key algorithm
    edkey = ed25519.Ed25519PrivateKey.generate()
    ed_csr = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name.from_rfc4514_string('CN=ed')).sign(edkey, None)
    with pytest.raises(errors.BadRequestException, match='unsupported'):
        parse_csr(ed_csr.public_bytes(serialization.Encoding.DER))
    # a non-string CN value
    with pytest.raises(errors.BadRequestException):
        parse_csr(_raw_csr([], subject='CN=#020105'))


def test_other_attributes_kept():
    challenge = der.encode_sequence([
        der.encode_oid(constants.OID_CHALLENGE_PASSWORD),
        der.encode_set([der.encode_tlv(der.TAG_UTF8_STRING, b'secret')])])
    info = parse_csr(_raw_csr([challenge, _ext_attr(
        constants.OID_EXTENSION_REQUEST, [_san('a.ipa.test')])]))
    assert info.attributes[constants.OID_CHALLENGE_PASSWORD] == [
        der.encode_tlv(der.TAG_UTF8_STRING, b'secret')]


@pytest.mark.parametrize('key_type', ['RSA', 'EC'])
def test_build_csr_on_tokens(any_token, ca_tmpdir, key_type):
    key = any_token.generate_key_pair('csr ' + key_type, key_type)
    alg = algorithms.default_signing_algorithm(key.public_key)
    signer = any_token.signer('csr ' + key_type, alg)
    subject = names.name_from_dogtag_string(
        'CN=Certificate Authority,O=IPA.TEST')
    ms_template = Extension(constants.OID_MS_CERT_TEMPLATE_V1, False,
                            der.encode_tlv(0x1e, 'SubCA'.encode(
                                'utf-16-be')))
    extensions = [Extension.from_extension_type(
        x509.BasicConstraints(True, None), True), ms_template]
    challenge = (constants.OID_CHALLENGE_PASSWORD,
                 [der.encode_tlv(der.TAG_UTF8_STRING, b'pw')])
    csr_der = build_csr(subject, key.public_key, signer, extensions,
                        [challenge])
    info = parse_csr(csr_der)
    assert info.subject == subject
    assert info.extensions == extensions
    assert info.common_names == ['Certificate Authority']
    csr = x509.load_der_x509_csr(csr_der)
    assert csr.is_signature_valid
    path = os.path.join(ca_tmpdir, 'req.pem')
    with open(path, 'w') as f:
        f.write(csr_to_pem(csr_der))
    result = openssl('req', '-in', path, '-noout', '-verify')
    assert result.returncode == 0, result.stderr
    assert b'verify OK' in result.stderr + result.stdout


def test_build_csr_errors(any_token):
    key = any_token.generate_key_pair('csr', 'EC')
    other = ec.generate_private_key(ec.SECP256R1()).public_key()
    signer = any_token.signer('csr', 'SHA256withEC')
    subject = names.name_from_dogtag_string('CN=x')
    with pytest.raises(errors.CAValueError, match='does not match'):
        build_csr(subject, other, signer)
    bc = Extension.from_extension_type(x509.BasicConstraints(True, None))
    with pytest.raises(errors.CAValueError, match='duplicate'):
        build_csr(subject, key.public_key, signer, [bc, bc])
    with pytest.raises(errors.CAValueError):
        build_csr(subject, key.public_key, signer, ['ext'])
    with pytest.raises(errors.CAValueError):
        build_csr(subject, key.public_key, signer, attributes=[
            (constants.OID_EXTENSION_REQUEST, [b'\x30\x00'])])
    with pytest.raises(errors.CAValueError):
        build_csr(subject, key.public_key, signer,
                  attributes=[('1.2.3', [])])
    with pytest.raises(errors.CAValueError):
        build_csr(b'junk', key.public_key, signer)
    # SPKI bytes and PublicKeyInfo are accepted
    spki = key.public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    build_csr(subject, spki, signer)
    build_csr(x509.Name.from_rfc4514_string('CN=x'),
              algorithms.public_key_info(spki), signer)


def test_csr_to_pem(make_csr):
    csr_der, _key = make_csr()
    pem = csr_to_pem(csr_der)
    lines = pem.splitlines()
    assert lines[0] == '-----BEGIN CERTIFICATE REQUEST-----'
    assert lines[-1] == '-----END CERTIFICATE REQUEST-----'
    assert all(len(line) <= 64 for line in lines[1:-1])
    assert base64.b64decode(''.join(lines[1:-1])) == csr_der
