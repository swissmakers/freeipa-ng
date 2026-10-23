#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Certificate TBS model and assembler (design 14.9).

The strongest check: every certificate the oracle's host CA issued is
re-assembled from its parsed fields and re-signed with the same key
(``private-TEST-ONLY/ca-signing.p12``) on SoftToken, the NSS softoken and
a SoftHSM2 token holding the key non-extractable; RSA PKCS#1 v1.5 is
deterministic, so the result must be byte-identical to Dogtag's
certificate.
"""

import datetime
import glob
import os

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from ipaserver.ca import constants, errors
from ipaserver.ca.token import nss, open_token
from ipaserver.ca.token.softtoken import SoftToken
from ipaserver.ca.token.token import Signer
from ipaserver.ca.x509 import algorithms, der, names, verify
from ipaserver.ca.x509.cert import (
    CertificateAssembler, CertInfo, DUPLICATE_EXTENSION_MESSAGE, Extension,
    certinfo_from_certificate, decode_extensions, ephemeral_key,
    validate_serial)

from ipatests.test_ipaserver.test_ca.conftest import FIXED_NOW
from ipatests.test_ipaserver.test_ca.test_token_helpers import (  # noqa
    GOLDEN, any_token, import_private_key, load_p12, make_nss_config,
    openssl, pem_file, read_golden)

CA_NICK = constants.CA_SIGNING_NICKNAME
UTC = datetime.timezone.utc


def golden_host_ca_certificates():
    """``(name, DER)`` of every golden certificate the host CA signed."""
    ca = x509.load_pem_x509_certificate(read_golden(
        'certs', 'nssdb-caSigningCert_cert-pki-ca.pem'))
    result = []
    for path in sorted(glob.glob(os.path.join(GOLDEN, 'certs', '*.pem'))):
        with open(path, 'rb') as f:
            data = f.read()
        try:
            cert = x509.load_pem_x509_certificate(data)
        except ValueError:
            continue
        cert_der = cert.public_bytes(serialization.Encoding.DER)
        try:
            verify.verify_certificate(cert_der, ca.public_key())
        except errors.SignatureVerificationError:
            continue
        result.append((os.path.basename(path), cert_der))
    return ca, result


@pytest.fixture(scope='module')
def golden_ca():
    """``(ca cryptography cert, [(name, der)], private key)``."""
    key, _cert = load_p12('ca-signing.p12')
    ca, certs = golden_host_ca_certificates()
    assert len(certs) >= 30
    return ca, certs, key


def test_golden_resign_softtoken(golden_ca):
    ca, certs, key = golden_ca
    tok = SoftToken.from_keys({CA_NICK: (key, ca.public_bytes(
        serialization.Encoding.DER))})
    signer = tok.signer(CA_NICK, 'SHA256withRSA')
    assembler = CertificateAssembler()
    for name, cert_der in certs:
        info = certinfo_from_certificate(cert_der)
        assert assembler.assemble(info, signer) == cert_der, name
        # the TBS alone matches as well
        assert assembler.tbs_der(info) == \
            x509.load_der_x509_certificate(cert_der).tbs_certificate_bytes


def test_golden_resign_on_pkcs11(any_token, golden_ca, ca_tmpdir):
    """Re-sign through C_Sign on the NSS softoken and on SoftHSM2."""
    ca, certs, key = golden_ca
    if isinstance(any_token, nss.NSSSoftToken):
        nss.import_pkcs12(any_token.dbdir,
                          read_golden('private-TEST-ONLY', 'ca-signing.p12'),
                          'Secret123', any_token.password_file)
    else:
        import_private_key(any_token, CA_NICK, key, extractable=False)
        any_token.import_certificate(CA_NICK, ca.public_bytes(
            serialization.Encoding.DER))
    signer = any_token.signer(CA_NICK, 'SHA256withRSA')
    assembler = CertificateAssembler()
    ca_pem = pem_file(ca_tmpdir, 'ca.pem', ca.public_bytes(
        serialization.Encoding.DER))
    for name, cert_der in certs:
        out = assembler.assemble(certinfo_from_certificate(cert_der), signer)
        assert out == cert_der, name
    # openssl accepts a certificate signed on the token
    leaf = pem_file(ca_tmpdir, 'leaf.pem', certs[-1][1])
    result = openssl('verify', '-no_check_time', '-partial_chain',
                     '-CAfile', ca_pem, leaf)
    assert result.returncode == 0, result.stderr
    assert b'OK' in result.stdout


def _csr_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _spki(key):
    return key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)


def _server_extensions(ca_cert, subject_key):
    ski = x509.SubjectKeyIdentifier.from_public_key(subject_key.public_key())
    aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(
        ca_cert.public_key())
    return [
        Extension.from_extension_type(aki, False),
        Extension.from_extension_type(x509.AuthorityInformationAccess([
            x509.AccessDescription(
                x509.AuthorityInformationAccessOID.OCSP,
                x509.UniformResourceIdentifier(
                    'http://ipa-ca.ipa.test/ca/ocsp'))]), False),
        Extension.from_extension_type(x509.KeyUsage(
            True, True, True, True, False, False, False, False, False),
            True),
        Extension.from_extension_type(x509.ExtendedKeyUsage([
            x509.ExtendedKeyUsageOID.SERVER_AUTH,
            x509.ExtendedKeyUsageOID.CLIENT_AUTH]), False),
        Extension.from_extension_type(ski, False),
        Extension.from_extension_type(x509.SubjectAlternativeName([
            x509.DNSName('host1.ipa.test')]), False),
        # an extension cryptography does not know, passed through
        Extension('1.3.6.1.4.1.311.25.2', False,
                  der.encode_sequence([der.encode_oid('1.2.3')])),
    ]


@pytest.mark.parametrize('key_type, alg_name', [
    ('rsa', 'SHA256withRSA'), ('rsa', 'SHA512withRSA'),
    ('rsa', 'SHA256withRSA/PSS'), ('ec', 'SHA384withEC')])
def test_issue_certificate(ca_keypair_factory, ca_tmpdir, key_type,
                           alg_name):
    pair = ca_keypair_factory(key_type=key_type, curve='secp384r1')
    tok = SoftToken.from_keys({CA_NICK: (pair.private_key, pair.der)})
    subject_key = _csr_key()
    issuer = der.split_sequence(der.split_sequence(pair.der)[0])[3]
    extensions = _server_extensions(pair.certificate, subject_key)
    info = CertInfo(
        issuer=issuer,
        subject=names.name_from_dogtag_string('CN=host1.ipa.test,O=IPA.TEST'),
        public_key_info=_spki(subject_key),
        not_before=FIXED_NOW, not_after=FIXED_NOW + datetime.timedelta(
            days=730, microseconds=123),
        serial_number=(1 << 127) | 0xabcdef, signature_algorithm='-',
        extensions=extensions)
    cert_der = CertificateAssembler().assemble(info, tok.signer(CA_NICK,
                                                                alg_name))
    cert = x509.load_der_x509_certificate(cert_der)
    assert cert.serial_number == (1 << 127) | 0xabcdef
    assert cert.issuer == pair.certificate.subject
    assert cert.not_valid_before_utc == FIXED_NOW
    assert cert.not_valid_after_utc == FIXED_NOW + datetime.timedelta(
        days=730)
    assert [e.oid.dotted_string for e in cert.extensions] == \
        [e.oid for e in extensions]
    assert [e.critical for e in cert.extensions] == \
        [e.critical for e in extensions]
    alg = algorithms.get_signature_algorithm(alg_name)
    assert cert.signature_algorithm_oid.dotted_string == alg.oid
    # the AlgorithmIdentifier inside the TBS equals the outer one
    fields = der.split_sequence(cert_der)
    assert der.split_sequence(fields[0])[2] == fields[1] == \
        alg.algorithm_identifier
    # the issuer DER is a byte copy of the CA subject
    assert der.split_sequence(fields[0])[3] == issuer
    verify.verify_certificate(cert_der, pair.public_key)
    ca_pem = pem_file(ca_tmpdir, 'ca.pem', pair.der)
    leaf = pem_file(ca_tmpdir, 'leaf.pem', cert_der)
    result = openssl('verify', '-no_check_time', '-CAfile', ca_pem, leaf)
    assert result.returncode == 0, result.stderr + result.stdout
    text = openssl('x509', '-in', leaf, '-noout', '-text').stdout
    if alg.pss:
        assert b'rsassaPss' in text
        assert b'Salt Length: 0x%02X' % alg.digest_size in text


def test_validity_encodings(soft_token, ca_keypair):
    key = _csr_key()
    info = CertInfo(
        issuer=ca_keypair.certificate.subject.public_bytes(),
        subject=names.name_from_dogtag_string('CN=x'),
        public_key_info=_spki(key),
        not_before=datetime.datetime(2049, 12, 31, 23, 59, 59, tzinfo=UTC),
        not_after=datetime.datetime(2050, 1, 1, tzinfo=UTC),
        serial_number=5)
    signer = soft_token.signer(CA_NICK, 'SHA256withRSA')
    tbs = der.split_sequence(CertificateAssembler().tbs_der(
        info, signer.algorithm))
    validity = der.split_sequence(tbs[4])
    assert validity[0] == b'\x17\x0d491231235959Z'
    assert validity[1] == b'\x18\x0f20500101000000Z'
    # equal notBefore and notAfter are allowed (Dogtag allows them)
    info.not_after = info.not_before
    CertificateAssembler().assemble(info, signer)
    # non-UTC input is converted
    info.not_before = datetime.datetime(
        2026, 10, 23, 3, 0, tzinfo=datetime.timezone(datetime.timedelta(
            hours=2)))
    info.not_after = info.not_before
    cert = x509.load_der_x509_certificate(
        CertificateAssembler().assemble(info, signer))
    assert cert.not_valid_before_utc == datetime.datetime(
        2026, 10, 23, 1, 0, tzinfo=UTC)


@pytest.mark.parametrize('version', [1])
def test_old_versions(soft_token, ca_keypair, version):
    info = CertInfo(
        issuer=ca_keypair.certificate.subject.public_bytes(),
        subject=names.name_from_dogtag_string('CN=old'),
        public_key_info=_spki(_csr_key()), not_before=FIXED_NOW,
        not_after=FIXED_NOW, serial_number=7, version=version)
    cert_der = CertificateAssembler().assemble(
        info, soft_token.signer(CA_NICK, 'SHA256withRSA'))
    cert = x509.load_der_x509_certificate(cert_der)
    assert cert.version.value == version - 1
    assert certinfo_from_certificate(cert_der).version == version
    info.extensions = [Extension.from_extension_type(
        x509.BasicConstraints(False, None), True)]
    with pytest.raises(errors.CAValueError, match='v3'):
        CertificateAssembler().assemble(
            info, soft_token.signer(CA_NICK, 'SHA256withRSA'))
    info.extensions = []
    info.version = 2
    with pytest.raises(errors.CAValueError, match='version'):
        CertificateAssembler().assemble(
            info, soft_token.signer(CA_NICK, 'SHA256withRSA'))


def test_assembler_errors(soft_token, ca_keypair):
    signer = soft_token.signer(CA_NICK, 'SHA256withRSA')
    base = dict(issuer=ca_keypair.certificate.subject.public_bytes(),
                subject=names.name_from_dogtag_string('CN=e'),
                public_key_info=_spki(_csr_key()), not_before=FIXED_NOW,
                not_after=FIXED_NOW + datetime.timedelta(days=1),
                serial_number=9)
    assembler = CertificateAssembler()
    with pytest.raises(errors.CAValueError, match='no signing algorithm'):
        assembler.tbs_der(CertInfo(**base))
    with pytest.raises(errors.CAValueError, match='requests SHA384'):
        assembler.assemble(CertInfo(signature_algorithm='SHA384withRSA',
                                    **base), signer)
    assembler.assemble(CertInfo(signature_algorithm='SHA256withRSA', **base),
                       signer)
    for field, value in (('serial_number', 0), ('serial_number', 1 << 159),
                         ('serial_number', True), ('serial_number', '5'),
                         ('not_before', datetime.datetime(2026, 1, 1)),
                         ('not_after', FIXED_NOW - datetime.timedelta(1)),
                         ('issuer', b'junk'), ('subject', 'CN=x'),
                         ('public_key_info', b'\x30\x00'),
                         ('version', 4)):
        kwargs = dict(base)
        kwargs[field] = value
        with pytest.raises(errors.CAValueError):
            assembler.assemble(CertInfo(**kwargs), signer)
    with pytest.raises(errors.CAValueError):
        assembler.tbs_der('not a certinfo', 'SHA256withRSA')
    dup = CertInfo(**base)
    dup.extensions = [Extension('2.5.29.19', True, b'\x30\x00')] * 2
    with pytest.raises(errors.PolicyRejected):
        assembler.assemble(dup, signer)


def test_signature_failure_is_detected(soft_token, ca_keypair,
                                       ca_keypair_factory):
    """A token signing with another key than the issuer's is caught."""
    other = ca_keypair_factory(key_type='ec')
    signer = soft_token.signer(CA_NICK, 'SHA256withRSA')

    class WrongKeySigner:
        algorithm = signer.algorithm
        public_key = rsa.generate_private_key(65537, 2048).public_key()

        def sign(self, data):
            return signer.sign(data)

    info = CertInfo(issuer=ca_keypair.certificate.subject.public_bytes(),
                    subject=names.name_from_dogtag_string('CN=x'),
                    public_key_info=_spki(other.private_key),
                    not_before=FIXED_NOW, not_after=FIXED_NOW,
                    serial_number=3)
    with pytest.raises(errors.SignatureVerificationError):
        CertificateAssembler().assemble(info, WrongKeySigner())

    class GarbageSigner(WrongKeySigner):
        public_key = ca_keypair.public_key

        def sign(self, data):
            return b'\x00' * 256
    with pytest.raises(errors.SignatureVerificationError):
        CertificateAssembler().assemble(info, GarbageSigner())


def test_validate_serial():
    assert validate_serial(1) == 1
    assert validate_serial((1 << 159) - 1) == (1 << 159) - 1
    for bad in (0, -1, 1 << 159, True, 1.0, None):
        with pytest.raises(errors.CAValueError):
            validate_serial(bad)


def test_extension_object():
    bc = x509.BasicConstraints(ca=True, path_length=0)
    ext = Extension.from_extension_type(bc, True)
    assert ext.oid == ExtensionOID.BASIC_CONSTRAINTS.dotted_string
    assert ext.critical is True
    assert ext.decoded() == bc
    assert Extension.from_der(ext.der()) == ext
    assert ext.der() == der.encode_sequence([
        der.encode_oid('2.5.29.19'), der.encode_boolean(True),
        der.encode_octet_string(ext.value)])
    plain = Extension('2.5.29.14', False, der.encode_octet_string(b'k'))
    assert der.split_sequence(plain.der())[1][:1] == b'\x04'
    # DEFAULT FALSE written explicitly is accepted on read
    explicit = der.encode_sequence([der.encode_oid('2.5.29.14'),
                                    der.encode_boolean(False),
                                    der.encode_octet_string(plain.value)])
    assert Extension.from_der(explicit) == plain
    unknown = Extension('1.2.3.4.5', False, b'\x05\x00')
    assert unknown.decoded() is None
    broken = Extension('2.5.29.17', False, b'\x30\x03\x02\x01\x01')
    with pytest.raises(errors.CAValueError):
        broken.decoded()
    assert Extension.from_cryptography(x509.Extension(
        ExtensionOID.BASIC_CONSTRAINTS, True, bc)) == ext
    assert Extension.from_extension_type(x509.UnrecognizedExtension(
        x509.ObjectIdentifier('1.2.3'), b'\x05\x00')).value == b'\x05\x00'
    with pytest.raises(AttributeError):
        ext.critical = False
    with pytest.raises(AttributeError):
        del ext.oid
    assert hash(ext) == hash(Extension.from_der(ext.der()))
    assert ext != plain and ext != 'x'
    for args in (('bad oid', False, b'\x05\x00'), ('1.2', 1, b'\x05\x00'),
                 ('1.2', False, 'text'), ('1.2', False, b'\x05')):
        with pytest.raises(errors.CAValueError):
            Extension(*args)
    for bad in (b'\x30\x00', der.encode_sequence([der.encode_oid('1.2'),
                                                  der.encode_integer(1)])):
        with pytest.raises(errors.CAValueError):
            Extension.from_der(bad)
    assert decode_extensions([]) == []
    with pytest.raises(errors.CAValueError):
        decode_extensions([plain, plain])


def test_certinfo_editing(ca_keypair):
    info = CertInfo()
    ku = Extension.from_extension_type(x509.KeyUsage(
        True, False, False, False, False, True, True, False, False), True)
    bc = Extension.from_extension_type(x509.BasicConstraints(True, None),
                                       True)
    info.add_extension(ku)
    info.add_extension(bc)
    with pytest.raises(errors.PolicyRejected) as exc:
        info.add_extension(ku)
    assert str(exc.value) == DUPLICATE_EXTENSION_MESSAGE % '2.5.29.15'
    assert info.get_extension(ExtensionOID.KEY_USAGE) is ku
    info.replace_extension(ku)
    assert [e.oid for e in info.extensions] == ['2.5.29.19', '2.5.29.15']
    dup = info.copy()
    dup.delete_extension('2.5.29.19')
    assert len(info.extensions) == 2 and len(dup.extensions) == 1
    info.delete_extension('1.2.3')
    assert info.get_extension('1.2.3') is None
    with pytest.raises(errors.CAValueError):
        info.add_extension('not an extension')
    with pytest.raises(errors.CAValueError):
        info.public_key
    info.public_key_info = _spki(ca_keypair.private_key)
    assert info.public_key.public_numbers() == \
        ca_keypair.public_key.public_numbers()
    info.subject = ca_keypair.certificate.subject.public_bytes()
    assert info.subject_name == ca_keypair.certificate.subject
    assert 'serial' in repr(info)


def test_ephemeral_keys_cached():
    assert ephemeral_key('RSA') is ephemeral_key('RSA')
    assert isinstance(ephemeral_key('EC'), ec.EllipticCurvePrivateKey)
    assert ephemeral_key('ML-DSA') is ephemeral_key('EC')


def test_tbs_matches_cryptography(ca_keypair):
    """For a cryptography-built certificate the spliced TBS is equal."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'cmp'),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME,
                                            'IPA.TEST')])
    cert = (x509.CertificateBuilder().subject_name(subject)
            .issuer_name(ca_keypair.certificate.subject)
            .public_key(key.public_key()).serial_number(77)
            .not_valid_before(FIXED_NOW)
            .not_valid_after(FIXED_NOW + datetime.timedelta(days=3))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName('cmp.ipa.test')]), critical=False)
            .sign(ca_keypair.private_key, hashes.SHA256()))
    info = certinfo_from_certificate(cert.public_bytes(
        serialization.Encoding.DER))
    assert info.signature_algorithm.name == 'SHA256withRSA'
    assert CertificateAssembler().tbs_der(info) == cert.tbs_certificate_bytes
    with pytest.raises(errors.CAValueError):
        certinfo_from_certificate(b'junk')


def test_signer_on_real_token_for_new_ca(ca_config_factory, ca_tmpdir):
    """Self-signed CA on the NSS softoken, checked by openssl."""
    config = make_nss_config(ca_config_factory)
    token = open_token(config)
    try:
        key = token.generate_key_pair(CA_NICK, 'RSA', 3072,
                                      extractable=True)
        name = names.name_from_dogtag_string(
            'CN=Certificate Authority,O=IPA.TEST')
        spki = _spki_of(key.public_key)
        ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key)
        info = CertInfo(
            issuer=name, subject=name, public_key_info=spki,
            not_before=FIXED_NOW,
            not_after=FIXED_NOW + datetime.timedelta(days=7305),
            serial_number=(1 << 127) | 1,
            extensions=[
                Extension.from_extension_type(
                    x509.AuthorityKeyIdentifier(ski.digest, None, None)),
                Extension.from_extension_type(
                    x509.BasicConstraints(True, None), True),
                Extension.from_extension_type(x509.KeyUsage(
                    True, True, False, False, False, True, True, False,
                    False), True),
                Extension.from_extension_type(ski)])
        cert_der = CertificateAssembler().assemble(
            info, Signer(key, 'SHA256withRSA'))
        token.import_certificate(CA_NICK, cert_der)
        assert verify.is_self_signed(cert_der)
        path = pem_file(ca_tmpdir, 'ca.pem', cert_der)
        result = openssl('verify', '-no_check_time', '-CAfile', path, path)
        assert result.returncode == 0, result.stderr
    finally:
        token.close()


def _spki_of(public_key):
    return public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
