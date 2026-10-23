#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""CRL assembly (design 14.10) against the oracle's MasterCRL files."""

import datetime
import glob
import os
import time

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ipaserver.ca import constants, errors
from ipaserver.ca.token import nss
from ipaserver.ca.token.softtoken import SoftToken
from ipaserver.ca.x509 import der, names, verify
from ipaserver.ca.x509.cert import Extension
from ipaserver.ca.x509.crl import CRLAssembler, RevokedEntry, entries_from_crl

from ipatests.test_ipaserver.test_ca.conftest import FIXED_NOW
from ipatests.test_ipaserver.test_ca.test_token_helpers import (  # noqa
    GOLDEN, any_token, import_private_key, load_p12, openssl, pem_file,
    read_golden)

CA_NICK = constants.CA_SIGNING_NICKNAME
UTC = datetime.timezone.utc


def _golden_crls():
    paths = sorted(glob.glob(os.path.join(GOLDEN, 'crl', '*.der')))
    if not paths:
        pytest.skip('golden CRLs missing')
    return paths


def _sorted_tbs(crl_der):
    """TBSCertList of *crl_der* with the entries sorted by serial."""
    tbs = verify.split_signed(crl_der)[0]
    fields = der.split_sequence(tbs)
    if len(fields) == 7:
        def serial(entry):
            first = der.split_sequence(entry)[0]
            return der.decode_integer(der.read_single(first).content(first))
        fields[5] = der.encode_sequence(sorted(der.split_sequence(fields[5]),
                                               key=serial))
    return der.encode_sequence(fields)


def _assemble_like(crl_der, signer):
    crl = x509.load_der_x509_crl(crl_der)
    aki = crl.extensions.get_extension_for_class(
        x509.AuthorityKeyIdentifier).value.key_identifier
    number = crl.extensions.get_extension_for_class(
        x509.CRLNumber).value.crl_number
    issuer = der.split_sequence(verify.split_signed(crl_der)[0])[2]
    return CRLAssembler().assemble(
        issuer, crl.last_update_utc, crl.next_update_utc,
        entries_from_crl(crl_der), number, aki, signer)


@pytest.fixture(scope='module')
def golden_signer():
    key, cert = load_p12('ca-signing.p12')
    tok = SoftToken.from_keys({CA_NICK: (key, cert.public_bytes(
        serialization.Encoding.DER))})
    return tok.signer(CA_NICK, 'SHA256withRSA'), cert


def test_golden_master_crls(golden_signer, ca_tmpdir):
    """ng reproduces Dogtag's MasterCRL TBS (entries sorted by serial)."""
    signer, ca_cert = golden_signer
    ca_pem = pem_file(ca_tmpdir, 'ca.pem', ca_cert.public_bytes(
        serialization.Encoding.DER))
    for path in _golden_crls():
        with open(path, 'rb') as f:
            golden = f.read()
        out = _assemble_like(golden, signer)
        assert verify.split_signed(out)[0] == _sorted_tbs(golden), path
        if not x509.load_der_x509_crl(golden).__len__():
            # without entries the CRL is byte-identical to Dogtag's
            assert out == golden
        verify.verify_crl(out, ca_cert.public_key())
        crl_path = os.path.join(ca_tmpdir, 'crl.der')
        with open(crl_path, 'wb') as f:
            f.write(out)
        result = openssl('crl', '-inform', 'DER', '-in', crl_path,
                         '-CAfile', ca_pem, '-noout')
        assert result.returncode == 0, result.stderr
        assert b'verify OK' in result.stderr + result.stdout


def test_golden_entries_decoded():
    path = _golden_crls()[-1]
    with open(path, 'rb') as f:
        entries = {e.serial: e for e in entries_from_crl(f.read())}
    hold = entries[0xDB08BB794C127079EBB5B1658CADE0AF]
    assert hold.reason == 6
    assert hold.revocation_date == datetime.datetime(
        2026, 10, 23, 1, 1, 27, tzinfo=UTC)
    unspecified = entries[0x2541021FF77EC8DC9265976255DA6A25]
    assert unspecified.reason is None
    affiliation = entries[0x847D7750391ADB53DFA198E89F70D096]
    assert affiliation.reason == 3
    assert affiliation.invalidity_date == datetime.datetime(
        2026, 10, 23, tzinfo=UTC)


def test_structure(golden_signer):
    signer, ca_cert = golden_signer
    entries = [
        RevokedEntry(30, FIXED_NOW, 0),
        RevokedEntry(10, FIXED_NOW, 1,
                     FIXED_NOW - datetime.timedelta(days=1)),
        RevokedEntry((1 << 127) | 3, FIXED_NOW, None),
        RevokedEntry(20, FIXED_NOW + datetime.timedelta(microseconds=5), 6),
    ]
    issuer = ca_cert.subject.public_bytes()
    out = CRLAssembler().assemble(
        issuer, FIXED_NOW, FIXED_NOW + datetime.timedelta(hours=4), entries,
        12345, b'\x01' * 20, signer)
    crl = x509.load_der_x509_crl(out)
    assert crl.issuer == ca_cert.subject
    assert [r.serial_number for r in crl] == [10, 20, 30, (1 << 127) | 3]
    by_serial = {r.serial_number: r for r in crl}
    assert [e.oid.dotted_string for e in by_serial[10].extensions] == [
        constants.OID_CRL_REASON, constants.OID_INVALIDITY_DATE]
    assert by_serial[20].extensions.get_extension_for_class(
        x509.CRLReason).value.reason == x509.ReasonFlags.certificate_hold
    # reason 0 and no reason: no entry extensions (Dogtag)
    assert len(by_serial[30].extensions) == 0
    assert len(by_serial[(1 << 127) | 3].extensions) == 0
    assert [e.oid.dotted_string for e in crl.extensions] == [
        constants.OID_AUTHORITY_KEY_IDENTIFIER, constants.OID_CRL_NUMBER]
    assert not any(e.critical for e in crl.extensions)
    assert crl.extensions.get_extension_for_class(
        x509.CRLNumber).value.crl_number == 12345
    aki = crl.extensions.get_extension_for_class(
        x509.AuthorityKeyIdentifier).value
    assert aki.key_identifier == b'\x01' * 20
    assert aki.authority_cert_issuer is None
    invalidity = by_serial[10].extensions.get_extension_for_class(
        x509.InvalidityDate)
    assert invalidity.value.invalidity_date_utc == \
        FIXED_NOW - datetime.timedelta(days=1)
    # GeneralizedTime as RFC 5280 requires
    assert invalidity.value.public_bytes()[:1] == b'\x18'
    tbs = der.split_sequence(verify.split_signed(out)[0])
    assert tbs[0] == der.encode_integer(1)
    assert tbs[1] == signer.algorithm.algorithm_identifier


def test_options_and_idp(golden_signer):
    signer, ca_cert = golden_signer
    idp = der.encode_sequence([der.encode_implicit(1, b'\xff')])
    out = CRLAssembler().assemble(
        ca_cert.subject.public_bytes(), FIXED_NOW, FIXED_NOW,
        [RevokedEntry(5, FIXED_NOW, 4, FIXED_NOW)], 1, None, signer,
        include_reason=False, include_invalidity_date=False,
        include_aki=False, include_crl_number=False,
        issuing_distribution_point=idp)
    crl = x509.load_der_x509_crl(out)
    assert [e.oid.dotted_string for e in crl.extensions] == [
        constants.OID_ISSUING_DISTRIBUTION_POINT]
    assert crl.extensions[0].critical
    assert len(list(crl)[0].extensions) == 0
    ext = Extension(constants.OID_ISSUING_DISTRIBUTION_POINT, True, idp)
    CRLAssembler().assemble(ca_cert.subject.public_bytes(), FIXED_NOW,
                            FIXED_NOW, [], 2, b'\x02', signer,
                            issuing_distribution_point=ext)
    with pytest.raises(errors.CAValueError):
        CRLAssembler().assemble(
            ca_cert.subject.public_bytes(), FIXED_NOW, FIXED_NOW, [], 2,
            b'\x02', signer, issuing_distribution_point=Extension(
                '2.5.29.20', False, b'\x02\x01\x01'))


def test_without_next_update(golden_signer, ca_tmpdir):
    """Dogtag without daily or interval updates: no nextUpdate field."""
    signer, ca_cert = golden_signer
    entries = [RevokedEntry(10, FIXED_NOW, 1)]
    out = CRLAssembler().assemble(
        ca_cert.subject.public_bytes(), FIXED_NOW, None, entries, 7,
        b'\x01' * 20, signer)
    crl = x509.load_der_x509_crl(out)
    assert crl.next_update_utc is None
    assert crl.last_update_utc == FIXED_NOW
    assert [r.serial_number for r in crl] == [10]
    tbs = der.split_sequence(verify.split_signed(out)[0])
    # version, signature, issuer, thisUpdate, revokedCertificates, [0]
    assert len(tbs) == 6
    assert tbs[3][:1] == b'\x17' and tbs[4][:1] == b'\x30'
    with_next = CRLAssembler().tbs_der(
        ca_cert.subject.public_bytes(), FIXED_NOW, FIXED_NOW, entries, 7,
        b'\x01' * 20, signer.algorithm)
    fields = der.split_sequence(with_next)
    del fields[4]
    assert der.encode_sequence(fields) == verify.split_signed(out)[0]
    path = os.path.join(ca_tmpdir, 'no-next-update.crl')
    with open(path, 'wb') as f:
        f.write(out)
    result = openssl('crl', '-inform', 'DER', '-in', path, '-CAfile',
                     pem_file(ca_tmpdir, 'ca.pem', ca_cert.public_bytes(
                         serialization.Encoding.DER)), '-noout')
    assert b'verify OK' in result.stderr + result.stdout, result.stderr


def test_aki_issuer_and_serial(golden_signer):
    """Dogtag's AKI for a CA certificate without SKI: the CA's own name
    (directoryName) and the CA certificate's serial number
    (CMSAuthorityKeyIdentifierExtension)."""
    signer, ca_cert = golden_signer
    name = ca_cert.subject.public_bytes()
    serial = (1 << 127) | 0x1234
    out = CRLAssembler().assemble(
        name, FIXED_NOW, FIXED_NOW, [], 3, (name, serial), signer)
    crl = x509.load_der_x509_crl(out)
    aki = crl.extensions.get_extension_for_class(
        x509.AuthorityKeyIdentifier)
    assert not aki.critical
    assert aki.value.key_identifier is None
    assert aki.value.authority_cert_issuer == [
        x509.DirectoryName(ca_cert.subject)]
    assert aki.value.authority_cert_serial_number == serial
    for bad in ((name,), (name, 0), (name, True), (b'junk', 1),
                (name, 1 << 160), [name, 1]):
        with pytest.raises(errors.CAValueError):
            CRLAssembler().assemble(name, FIXED_NOW, FIXED_NOW, [], 3, bad,
                                    signer)


@pytest.mark.parametrize('kwargs', [
    {'entries': [RevokedEntry(1, FIXED_NOW, 7)]},
    {'entries': [RevokedEntry(1, FIXED_NOW, True)]},
    {'entries': [RevokedEntry(1, FIXED_NOW), RevokedEntry(1, FIXED_NOW)]},
    {'entries': [RevokedEntry(0, FIXED_NOW)]},
    {'entries': [RevokedEntry(1, datetime.datetime(2026, 1, 1))]},
    {'entries': [RevokedEntry(1, FIXED_NOW, 1, '2026')]},
    {'entries': [(1, FIXED_NOW)]},
    {'next_update': FIXED_NOW - datetime.timedelta(seconds=1)},
    {'this_update': datetime.datetime(2026, 1, 1)},
    {'crl_number': -1}, {'crl_number': 1 << 159}, {'crl_number': True},
    {'authority_key_identifier': b''},
    {'authority_key_identifier': None},
    {'issuer': b'junk'},
])
def test_errors(golden_signer, kwargs):
    signer, ca_cert = golden_signer
    args = {'issuer': ca_cert.subject.public_bytes(),
            'this_update': FIXED_NOW, 'next_update': FIXED_NOW,
            'entries': [], 'crl_number': 1,
            'authority_key_identifier': b'\x01'}
    args.update(kwargs)
    with pytest.raises(errors.CAValueError):
        CRLAssembler().assemble(signer=signer, **args)


def test_large_crl(golden_signer):
    signer, ca_cert = golden_signer
    entries = [RevokedEntry((1 << 127) | i, FIXED_NOW, i % 6)
               for i in range(1, 10001)]
    start = time.monotonic()
    out = CRLAssembler().assemble(
        ca_cert.subject.public_bytes(), FIXED_NOW, FIXED_NOW, entries, 9,
        b'\x01', signer)
    elapsed = time.monotonic() - start
    assert len(x509.load_der_x509_crl(out)) == 10000
    assert elapsed < 30


def test_crl_signed_on_tokens(any_token, ca_tmpdir):
    """MasterCRL signed through C_Sign, verified by openssl."""
    key, cert = load_p12('ca-signing.p12')
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    if isinstance(any_token, nss.NSSSoftToken):
        nss.import_pkcs12(any_token.dbdir,
                          read_golden('private-TEST-ONLY', 'ca-signing.p12'),
                          'Secret123', any_token.password_file)
    else:
        import_private_key(any_token, CA_NICK, key)
        any_token.import_certificate(CA_NICK, cert_der)
    for alg in ('SHA256withRSA', 'SHA512withRSA/PSS'):
        signer = any_token.signer(CA_NICK, alg)
        golden = read_golden('crl', 'MasterCRL-20261023-032052.der')
        out = _assemble_like(golden, signer)
        if alg == 'SHA256withRSA':
            assert verify.split_signed(out)[0] == _sorted_tbs(golden)
        path = os.path.join(ca_tmpdir, 'token.crl')
        with open(path, 'wb') as f:
            f.write(out)
        result = openssl('crl', '-inform', 'DER', '-in', path, '-CAfile',
                         pem_file(ca_tmpdir, 'ca.pem', cert_der), '-noout')
        assert b'verify OK' in result.stderr + result.stdout, result.stderr
    assert names.name_to_dogtag_string(cert.subject) == \
        'CN=Certificate Authority,O=IPA.TEST'
