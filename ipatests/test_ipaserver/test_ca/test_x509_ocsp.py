#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""OCSP request parsing and response assembly (design 14.11).

Every golden request of the oracle (``GOLD/ocsp/``) is parsed and the
``tbsResponseData`` of Dogtag's answer is rebuilt byte for byte from the
decoded statuses (responder id byKey, producedAt, multi CertID, nonce
echo, no reason, no nextUpdate).
"""

import datetime
import glob
import logging
import os
import types

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp as crypto_ocsp

from ipaserver.ca import asn1, constants, errors
from ipaserver.ca.token.softtoken import SoftToken
from ipaserver.ca.x509 import algorithms, der, ocsp, verify
from ipaserver.ca.x509.cert import Extension

from ipatests.test_ipaserver.test_ca.conftest import FIXED_NOW
from ipatests.test_ipaserver.test_ca.test_token_helpers import (  # noqa
    GOLDEN, any_token, openssl, pem_file, read_golden)

UTC = datetime.timezone.utc
_STATUS = {
    crypto_ocsp.OCSPCertStatus.GOOD: ocsp.STATUS_GOOD,
    crypto_ocsp.OCSPCertStatus.REVOKED: ocsp.STATUS_REVOKED,
    crypto_ocsp.OCSPCertStatus.UNKNOWN: ocsp.STATUS_UNKNOWN,
}


def _golden_pairs():
    pairs = []
    for req in sorted(glob.glob(os.path.join(GOLDEN, 'ocsp', '*.req.der'))):
        resp = req[:-len('.req.der')] + '.resp.der'
        if os.path.exists(resp):
            pairs.append((os.path.basename(req)[:-8], req, resp))
    return pairs


@pytest.mark.parametrize('name, req_path, resp_path', _golden_pairs())
def test_golden_response_data(name, req_path, resp_path):
    with open(req_path, 'rb') as f:
        request = ocsp.parse_request(f.read())
    with open(resp_path, 'rb') as f:
        golden = f.read()
    resp = crypto_ocsp.load_der_ocsp_response(golden)
    assert resp.response_status == crypto_ocsp.OCSPResponseStatus.SUCCESSFUL
    singles = []
    for cert_id, single in zip(request.cert_ids, resp.responses):
        assert cert_id.serial_number == single.serial_number
        assert cert_id.issuer_name_hash == single.issuer_name_hash
        singles.append(ocsp.SingleResponseInfo(
            cert_id, _STATUS[single.certificate_status],
            single.revocation_time_utc, None, single.this_update_utc,
            single.next_update_utc))
        # Dogtag parity: no reason, no nextUpdate
        assert single.revocation_reason is None
        assert single.next_update_utc is None
    assert len(singles) == len(request.cert_ids)
    responder = ('key', resp.responder_key_hash)
    assert resp.responder_key_hash == ocsp.responder_key_hash(
        resp.certificates[0].public_bytes(serialization.Encoding.DER))
    extensions = [request.nonce_extension] if request.nonce_extension \
        else []
    tbs = ocsp.tbs_response_data(responder, resp.produced_at_utc, singles,
                                 extensions)
    assert tbs == resp.tbs_response_bytes
    # Dogtag's signature covers exactly these octets
    verify.verify_signature(resp.certificates[0].public_key(),
                            resp.signature, tbs, 'SHA256withRSA')


def test_golden_multi_certid_and_hashes():
    request = ocsp.parse_request(read_golden('ocsp',
                                             'multi-good-revoked.req.der'))
    assert len(request.cert_ids) == 2
    assert request.nonce_extension is not None
    assert not request.signed
    assert request.cert_ids[0].hash_name == 'sha1'
    ca = read_golden('certs', 'nssdb-caSigningCert_cert-pki-ca.pem')
    ca_der = x509.load_pem_x509_certificate(ca).public_bytes(
        serialization.Encoding.DER)
    name_hash, key_hash = ocsp.issuer_hashes(ca_der, constants.OID_SHA1)
    assert request.cert_ids[0].issuer_name_hash == name_hash
    assert request.cert_ids[0].issuer_key_hash == key_hash
    sha256 = ocsp.parse_request(read_golden(
        'ocsp', 'good-svc-web1-sha256-certid.req.der'))
    assert sha256.cert_ids[0].hash_name == 'sha256'
    assert (sha256.cert_ids[0].issuer_name_hash,
            sha256.cert_ids[0].issuer_key_hash) == \
        ocsp.issuer_hashes(ca_der, 'sha256')
    # the CertID echo is the request's DER
    assert ocsp.make_cert_id(ca_der, sha256.cert_ids[0].serial_number,
                             'sha256') == sha256.cert_ids[0].der
    assert len(ocsp.nonce_value(request.nonce_extension)) == 16
    with pytest.raises(errors.CAValueError):
        ocsp.issuer_hashes(ca_der, 'md5')
    with pytest.raises(errors.CAValueError):
        ocsp.issuer_hashes(ca_der, '1.2.3')


def test_golden_malformed_request():
    with pytest.raises(errors.ASN1Error):
        ocsp.parse_request(read_golden('ocsp', 'malformed.req.der'))


@pytest.fixture
def ocsp_setup(ca_keypair_factory):
    """CA, OCSP signer certificate and a SoftToken with the signer key."""
    ca = ca_keypair_factory()
    signer_key = ec.generate_private_key(ec.SECP256R1())
    signer_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name.from_rfc4514_string(
            'CN=OCSP Subsystem,O=IPA.TEST'))
        .issuer_name(ca.certificate.subject)
        .public_key(signer_key.public_key()).serial_number(99)
        .not_valid_before(FIXED_NOW - datetime.timedelta(days=1))
        .not_valid_after(FIXED_NOW + datetime.timedelta(days=700))
        .add_extension(x509.ExtendedKeyUsage(
            [x509.ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
        .add_extension(x509.OCSPNoCheck(), critical=False)
        .sign(ca.private_key, hashes.SHA256()))
    signer_der = signer_cert.public_bytes(serialization.Encoding.DER)
    tok = SoftToken.from_keys({
        constants.OCSP_SIGNING_NICKNAME: (signer_key, signer_der)})
    return ca, signer_der, tok


def _write(directory, name, data):
    path = os.path.join(directory, name)
    with open(path, 'wb') as f:
        f.write(data)
    return path


def test_build_and_verify_with_openssl(ocsp_setup, ca_tmpdir):
    ca, signer_der, tok = ocsp_setup
    good = ocsp.make_cert_id(ca.der, 1001)
    revoked = ocsp.make_cert_id(ca.der, 1002, 'sha256')
    unknown = ocsp.make_cert_id(ca.der, 1003)
    request_der = ocsp.build_request([good, revoked, unknown],
                                     nonce=b'\x01' * 16)
    request = ocsp.parse_request(request_der)
    revoked_at = FIXED_NOW - datetime.timedelta(hours=1)
    signer = tok.signer(constants.OCSP_SIGNING_NICKNAME, 'SHA256withEC')
    response = ocsp.build_response(
        ('key', ocsp.responder_key_hash(signer_der)), FIXED_NOW, [
            ocsp.SingleResponseInfo(request.cert_ids[0], 'good'),
            ocsp.SingleResponseInfo(request.cert_ids[1], 'revoked',
                                    revocation_time=revoked_at,
                                    revocation_reason=1),
            ocsp.SingleResponseInfo(
                request.cert_ids[2], 'unknown',
                next_update=FIXED_NOW + datetime.timedelta(hours=4))],
        signer, certificates=[signer_der, ca.der],
        response_extensions=[request.nonce_extension])
    parsed = crypto_ocsp.load_der_ocsp_response(response)
    statuses = [s.certificate_status for s in parsed.responses]
    assert statuses == [crypto_ocsp.OCSPCertStatus.GOOD,
                        crypto_ocsp.OCSPCertStatus.REVOKED,
                        crypto_ocsp.OCSPCertStatus.UNKNOWN]
    singles = list(parsed.responses)
    assert singles[1].revocation_time_utc == revoked_at
    assert singles[1].revocation_reason == x509.ReasonFlags.key_compromise
    assert singles[2].next_update_utc == FIXED_NOW + datetime.timedelta(
        hours=4)
    assert parsed.produced_at_utc == FIXED_NOW
    assert parsed.responder_key_hash == ocsp.responder_key_hash(signer_der)
    assert len(parsed.certificates) == 2
    assert parsed.extensions.get_extension_for_class(
        x509.OCSPNonce).value.nonce == b'\x01' * 16
    verify.verify_signature(signer.public_key, parsed.signature,
                            parsed.tbs_response_bytes, 'SHA256withEC')
    resp_path = _write(ca_tmpdir, 'resp.der', response)
    req_path = _write(ca_tmpdir, 'req.der', request_der)
    signer_pem = pem_file(ca_tmpdir, 'ocsp.pem', signer_der)
    ca_pem = pem_file(ca_tmpdir, 'ca.pem', ca.der)
    result = openssl('ocsp', '-reqin', req_path, '-respin', resp_path,
                     '-VAfile', signer_pem, '-resp_text')
    assert b'Response verify OK' in result.stderr + result.stdout, \
        result.stderr
    # chain validation through the CA as well (signer delegated by CA)
    result = openssl('ocsp', '-respin', resp_path, '-CAfile', ca_pem,
                     '-no_nonce', '-attime', str(int(FIXED_NOW.timestamp())))
    assert b'Response verify OK' in result.stderr + result.stdout, \
        result.stderr


def test_responder_by_name_and_defaults(ocsp_setup):
    ca, signer_der, tok = ocsp_setup
    cert_id = ocsp.make_cert_id(ca.der, 5)
    signer = tok.signer(constants.OCSP_SIGNING_NICKNAME, 'SHA384withEC')
    name = x509.load_der_x509_certificate(signer_der).subject.public_bytes()
    response = ocsp.build_response(
        ('name', name), FIXED_NOW + datetime.timedelta(microseconds=7),
        [ocsp.SingleResponseInfo(cert_id, 'good')], signer)
    parsed = crypto_ocsp.load_der_ocsp_response(response)
    assert parsed.responder_name.public_bytes() == name
    assert parsed.certificates == []
    assert list(parsed.responses)[0].this_update_utc == FIXED_NOW
    assert len(parsed.extensions) == 0
    # Extension objects are accepted as response extensions
    ext = Extension(constants.OID_OCSP_NONCE, False,
                    der.encode_octet_string(b'\x05' * 8))
    response = ocsp.build_response(
        ('name', name), FIXED_NOW, [ocsp.SingleResponseInfo(
            cert_id, 'good')], signer,
        response_extensions=[ext])
    assert crypto_ocsp.load_der_ocsp_response(
        response).extensions.get_extension_for_class(
        x509.OCSPNonce).value.nonce == b'\x05' * 8


@pytest.mark.parametrize('kwargs', [
    {'responder_id': ('key', b'short')},
    {'responder_id': ('id', b'\x00' * 20)},
    {'responder_id': 'key'},
    {'responder_id': ('name', b'junk')},
    {'produced_at': datetime.datetime(2026, 1, 1)},
    {'responses': []},
    {'responses': ['good']},
    {'responses': [ocsp.SingleResponseInfo(b'junk', 'good')]},
    {'responses': [ocsp.SingleResponseInfo(None, 'good')]},
    {'status': 'expired'},
    {'status': 'revoked'},
    {'reason': 7},
    {'certificates': ['pem text']},
    {'response_extensions': ['x']},
])
def test_build_errors(ocsp_setup, kwargs):
    ca, _signer_der, tok = ocsp_setup
    cert_id = ocsp.make_cert_id(ca.der, 5)
    single = ocsp.SingleResponseInfo(
        cert_id, kwargs.pop('status', 'revoked' if 'reason' in kwargs
                            else 'good'),
        revocation_time=FIXED_NOW if 'reason' in kwargs else None,
        revocation_reason=kwargs.pop('reason', None))
    args = {'responder_id': ('key', b'\x00' * 20), 'produced_at': FIXED_NOW,
            'responses': [single],
            'signer': tok.signer(constants.OCSP_SIGNING_NICKNAME,
                                 'SHA256withEC')}
    args.update(kwargs)
    with pytest.raises((errors.CAValueError, errors.ASN1Error)):
        ocsp.build_response(**args)


def test_error_responses():
    for status, code in (('malformedRequest', 1), ('internalError', 2),
                         ('tryLater', 3), ('sigRequired', 5),
                         ('unauthorized', 6)):
        response = ocsp.build_error_response(status)
        assert response == bytes.fromhex('30030a01%02x' % code)
        parsed = crypto_ocsp.load_der_ocsp_response(response)
        assert parsed.response_status.value == code
    for bad in ('successful', 'other', None):
        with pytest.raises(errors.CAValueError):
            ocsp.build_error_response(bad)


def _request(cert_ids, extensions=(), signature=None):
    requests = [der.encode_sequence([c]) for c in cert_ids]
    parts = [der.encode_sequence(requests)]
    if extensions:
        parts.append(der.encode_explicit(2, der.encode_sequence(
            list(extensions))))
    outer = [der.encode_sequence(parts)]
    if signature is not None:
        outer.append(der.encode_explicit(0, signature))
    return der.encode_sequence(outer)


def _nonce(value, wrap=True):
    inner = der.encode_octet_string(value) if wrap else value
    return der.encode_sequence([der.encode_oid(constants.OID_OCSP_NONCE),
                                der.encode_octet_string(inner)])


def ber_request(params=b'\x05\x00', name_hash=None, serial=b'\x01'):
    """One-CertID OCSPRequest around raw BER pieces.

    :param params: raw SHA-1 AlgorithmIdentifier parameters
    :param name_hash: raw issuerNameHash element (default 20 zero octets)
    :param serial: raw serialNumber INTEGER content
    """
    if name_hash is None:
        name_hash = der.encode_octet_string(b'\x00' * 20)
    cert_id = der.encode_sequence([
        der.encode_tlv(der.TAG_SEQUENCE, der.encode_oid(
            algorithms.HASH_OIDS['sha1']) + params),
        name_hash, der.encode_octet_string(b'\x00' * 20),
        der.encode_tlv(der.TAG_INTEGER, serial)])
    return _request([cert_id])


def nested_octets(depth, value=b'\x07' * 20):
    """*value* wrapped in *depth* indefinite constructed OCTET STRINGs."""
    return (b'\x24\x80' * depth + der.encode_octet_string(value) +
            b'\x00\x00' * depth)


#: CertID contents sit at nesting depth 5 (OCSPRequest, TBSRequest,
#: requestList, Request, CertID)
CERT_ID_DEPTH = 5

#: requests on which pyasn1 raised outside PyAsn1Error, so that the
#: unauthenticated responder answered internalError and logged a
#: traceback: a truncated mutation-fuzz sample whose NULL parameters
#: carry an 84-octet length field and the same field in a consistently
#: framed request (OverflowError), 1000 unterminated indefinite
#: SEQUENCEs and 1000 nested constructed OCTET STRINGs (RecursionError),
#: indefinite-length ANY parameters (AttributeError in pyasn1 0.6)
HOSTILE_REQUESTS = {
    'overflow': bytes.fromhex(
        '30773075304e304c304a300906052b0e03021a05d4a3690700f40a81e281be44'
        'f47214308b0000524d2c041498ef21d6892480d1e3803c2a1b2cb28771e88e60'
        '6a7102fcead9e50fcf17b9e81ea1b8cfa2233021301f06092b06010505073001'
        '020412041030313233343536373839616263646566'),
    'long-length': ber_request(params=b'\x05\xd4' + b'\xa3' * 84),
    'deep-sequences': ber_request(params=b'\x30\x80' * 1000),
    'deep-octets': ber_request(name_hash=nested_octets(1000)),
    'indefinite-any': ber_request(params=b'\x30\x80\x05\x00\x00\x00'),
}


@pytest.mark.parametrize('data, match', [
    # the outer SEQUENCE runs past the 117 octets of the request
    (HOSTILE_REQUESTS['overflow'], 'exceeds'),
    (HOSTILE_REQUESTS['long-length'], 'length field too long'),
    (HOSTILE_REQUESTS['deep-sequences'], 'deeper than 64'),
    (HOSTILE_REQUESTS['deep-octets'], 'deeper than 64'),
    (HOSTILE_REQUESTS['indefinite-any'], 'AttributeError'),
    # nesting one level beyond asn1.MAX_DEPTH
    (ber_request(name_hash=nested_octets(
        asn1.MAX_DEPTH - CERT_ID_DEPTH + 1)), 'deeper than 64'),
    # 5-octet length field (BER allows it, nothing needs it)
    (ber_request(params=b'\x05\x85\x00\x00\x00\x00\x00'),
     'length field too long'),
    # lengths running past the enclosing element or the buffer
    (ber_request(name_hash=b'\x04\x84\x7f\xff\xff\xff' + b'\x07' * 20),
     'exceeds'),
    (b'\x30\x84\x00\x01\x00\x00\x30\x00', 'exceeds'),
    (b'\x30\x82\x01', 'incomplete length'),
    (b'\x30\x80\x30\x00', 'end-of-contents'),
    (b'\x30\x80' * 10, 'end-of-contents'),
    # end-of-contents outside an indefinite element
    (ber_request(params=b'\x00\x00'), 'end-of-contents'),
    (b'\x00\x00', 'end-of-contents'),
    # indefinite primitive encoding
    (ber_request(name_hash=b'\x04\x80' + b'\x07' * 20 + b'\x00\x00'),
     'primitive'),
    # identifier octets beyond MAX_IDENTIFIER_OCTETS, truncated identifier
    (ber_request(params=b'\x1f\xff\xff\xff\xff\x7f\x00'), 'identifier'),
    (b'\x30\x02\x1f\x81', 'identifier'),
    (b'\x30\x80\x00\x00\x00', 'trailing'),
])
def test_parse_request_hostile_ber(caplog, data, match):
    """Hostile BER is rejected with ASN1Error, logged at debug at most
    (verify2 SEC2-2: RecursionError, OverflowError and AttributeError
    used to escape ``parse_request``)."""
    caplog.set_level(logging.DEBUG)
    with pytest.raises(errors.ASN1Error, match=match):
        ocsp.parse_request(data)
    assert all(r.levelno == logging.DEBUG for r in caplog.records)


def test_parse_request_ber_tolerance(ca_keypair):
    """The BER walk keeps what pyasn1 decodes: indefinite lengths,
    non-minimal length octets, constructed strings up to MAX_DEPTH,
    high-tag-number identifiers inside ANY."""
    cert_id = ocsp.make_cert_id(ca_keypair.der, 7)
    tlv = der.read_single(cert_id)
    content = tlv.content(cert_id)
    # every outer element indefinite, CertID with a non-minimal length
    indefinite = (b'\x30\x80' * 4 + b'\x30\x82' +
                  len(content).to_bytes(2, 'big') + content +
                  b'\x00\x00' * 4)
    info = ocsp.parse_request(indefinite)
    assert info.der == indefinite
    assert info.cert_ids[0].serial_number == 7
    # the CertID is echoed in DER
    assert info.cert_ids[0].der == cert_id
    depth = asn1.MAX_DEPTH - CERT_ID_DEPTH
    info = ocsp.parse_request(ber_request(name_hash=nested_octets(depth)))
    assert info.cert_ids[0].issuer_name_hash == b'\x07' * 20
    # many siblings at the depth limit
    siblings = b'\x24\x80' + (b'\x24\x80' * (depth - 1) + b'\x04\x01\x07' +
                              b'\x00\x00' * (depth - 1)) * 20 + b'\x00\x00'
    info = ocsp.parse_request(ber_request(name_hash=siblings))
    assert info.cert_ids[0].issuer_name_hash == b'\x07' * 20
    # [UNIVERSAL 200] (two identifier octets) as raw ANY parameters
    info = ocsp.parse_request(ber_request(params=b'\x1f\x81\x48\x01\x00'))
    assert info.cert_ids[0].hash_algorithm == '1.3.14.3.2.26'


@pytest.mark.parametrize('exc', [RecursionError, OverflowError, IndexError,
                                 KeyError, AttributeError, TypeError,
                                 ValueError])
def test_parse_request_decoder_errors(ca_keypair, monkeypatch, caplog, exc):
    """Whatever pyasn1 raises on hostile input ends as ASN1Error."""
    request = _request([ocsp.make_cert_id(ca_keypair.der, 7)])

    def fail(*_args, **_kwargs):
        raise exc('boom')

    # the module's own logger: another test may have raised the level of
    # ipaserver.ca (cli.main does)
    caplog.set_level(logging.DEBUG, logger=ocsp.logger.name)
    monkeypatch.setattr(ocsp, 'ber_decoder', types.SimpleNamespace(
        decode=fail))
    with pytest.raises(errors.ASN1Error, match=exc.__name__) as e:
        ocsp.parse_request(request)
    assert e.value.__cause__ is None
    monkeypatch.undo()
    monkeypatch.setattr(ocsp, 'der_encoder', types.SimpleNamespace(
        encode=fail))
    with pytest.raises(errors.ASN1Error, match=exc.__name__):
        ocsp.parse_request(request)
    assert caplog.records
    assert all(r.levelno == logging.DEBUG for r in caplog.records)


def test_parse_request_bounds(ca_keypair):
    cert_id = ocsp.make_cert_id(ca_keypair.der, 7)
    assert len(ocsp.parse_request(_request([cert_id] * 64)).cert_ids) == 64
    with pytest.raises(errors.ASN1Error, match='limit'):
        ocsp.parse_request(_request([cert_id] * 65))
    with pytest.raises(errors.ASN1Error, match='limit'):
        ocsp.parse_request(_request([cert_id] * 3), max_cert_ids=2)
    with pytest.raises(errors.ASN1Error, match='without CertID'):
        ocsp.parse_request(_request([]))
    # nonce 1..32 octets (RFC 8954)
    for length in (1, 32):
        info = ocsp.parse_request(_request([cert_id],
                                           [_nonce(b'n' * length)]))
        assert ocsp.nonce_value(info.nonce_extension) == b'n' * length
    for length in (0, 33):
        with pytest.raises(errors.ASN1Error, match='nonce'):
            ocsp.parse_request(_request([cert_id],
                                        [_nonce(b'n' * length)]))
    raw = ocsp.parse_request(_request([cert_id], [_nonce(b'abc', False)]))
    assert ocsp.nonce_value(raw.nonce_extension) == b'abc'
    with pytest.raises(errors.ASN1Error, match='duplicate'):
        ocsp.parse_request(_request([cert_id], [_nonce(b'a'),
                                                _nonce(b'b')]))
    other = der.encode_sequence([der.encode_oid('1.3.6.1.5.5.7.48.1.4'),
                                 der.encode_octet_string(b'\x30\x00')])
    info = ocsp.parse_request(_request([cert_id], [other]))
    assert info.nonce_extension is None
    assert info.extensions == [other]
    with pytest.raises(errors.ASN1Error, match='trailing'):
        ocsp.parse_request(_request([cert_id]) + b'\x00')
    for bad in (b'', b'junk', b'\x30\x00', 'text', b'\x30' * 70000):
        with pytest.raises(errors.ASN1Error):
            ocsp.parse_request(bad)
    with pytest.raises(errors.CAValueError):
        ocsp.parse_request(_request([cert_id]), max_cert_ids=0)


def test_signed_request_accepted(ca_keypair):
    """optionalSignature is recognised (and, like Dogtag, not checked)."""
    cert_id = ocsp.make_cert_id(ca_keypair.der, 7)
    signature = der.encode_sequence([
        algorithms.SIGNATURE_ALGORITHMS['SHA256withRSA']
        .algorithm_identifier, der.encode_bit_string(b'\x00' * 8)])
    info = ocsp.parse_request(_request([cert_id], signature=signature))
    assert info.signed


def test_cryptography_built_request(ca_keypair, ca_keypair_factory):
    leaf = ca_keypair_factory(key_type='ec',
                              subject='CN=leaf,O=IPA.TEST',
                              issuer_key=ca_keypair.private_key,
                              issuer_cert=ca_keypair.certificate, serial=44)
    builder = crypto_ocsp.OCSPRequestBuilder().add_certificate(
        leaf.certificate, ca_keypair.certificate, hashes.SHA1()) \
        .add_extension(x509.OCSPNonce(b'\x42' * 20), critical=False)
    request_der = builder.build().public_bytes(serialization.Encoding.DER)
    info = ocsp.parse_request(request_der)
    assert info.cert_ids[0].serial_number == 44
    assert info.cert_ids[0].der == ocsp.make_cert_id(ca_keypair.der, 44)
    assert info.der == request_der


def test_responses_signed_on_tokens(any_token, ca_keypair, ca_tmpdir):
    """OCSP responses signed through C_Sign verify with openssl."""
    for alg, args in (('SHA256withRSA', ('RSA', 2048)),
                      ('SHA256withEC', ('EC', None))):
        nick = 'ocsp %s' % alg
        key = any_token.generate_key_pair(nick, *args)
        signer = any_token.signer(nick, alg)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name.from_rfc4514_string('CN=' + nick))
            .issuer_name(ca_keypair.certificate.subject)
            .public_key(key.public_key).serial_number(5)
            .not_valid_before(FIXED_NOW - datetime.timedelta(days=1))
            .not_valid_after(FIXED_NOW + datetime.timedelta(days=1))
            .add_extension(x509.ExtendedKeyUsage(
                [x509.ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
            .sign(ca_keypair.private_key, hashes.SHA256()))
        cert_der = cert.public_bytes(serialization.Encoding.DER)
        cert_id = ocsp.make_cert_id(ca_keypair.der, 77)
        response = ocsp.build_response(
            ('key', ocsp.responder_key_hash(cert_der)), FIXED_NOW,
            [ocsp.SingleResponseInfo(cert_id, 'good')], signer,
            certificates=[cert_der, ca_keypair.der])
        path = _write(ca_tmpdir, 'resp.der', response)
        result = openssl('ocsp', '-respin', path, '-VAfile',
                         pem_file(ca_tmpdir, 'signer.pem', cert_der),
                         '-no_nonce')
        assert b'Response verify OK' in result.stderr + result.stdout, \
            result.stderr


@pytest.mark.oracle
def test_oracle_answers_ng_request(oracle_url):
    """The oracle's Dogtag responder accepts a request built by ng; its
    answer to three CertIDs is rebuilt byte for byte by ng."""
    import requests
    url = os.environ.get('IPA_NG_ORACLE_OCSP_URL',
                         'http://10.89.150.10/ca/ocsp')
    ca_der = x509.load_pem_x509_certificate(read_golden(
        'certs', 'nssdb-caSigningCert_cert-pki-ca.pem')).public_bytes(
        serialization.Encoding.DER)
    serials = [x509.load_pem_x509_certificate(read_golden(
        'certs', name)).serial_number
        for name in ('svc-web1.pem', 'rev-keycompromise.pem')] + [12345]
    request_der = ocsp.build_request(
        [ocsp.make_cert_id(ca_der, s) for s in serials], nonce=b'\x5a' * 16)
    request = ocsp.parse_request(request_der)
    response = requests.post(url, data=request_der, timeout=30, headers={
        'Host': 'ipa-ca.ipa.test',
        'Content-Type': 'application/ocsp-request'})
    assert response.status_code == 200
    resp = crypto_ocsp.load_der_ocsp_response(response.content)
    singles = [ocsp.SingleResponseInfo(
        cid, _STATUS[s.certificate_status], s.revocation_time_utc, None,
        s.this_update_utc, s.next_update_utc)
        for cid, s in zip(request.cert_ids, resp.responses)]
    assert [s.status for s in singles] == ['good', 'revoked', 'unknown']
    tbs = ocsp.tbs_response_data(('key', resp.responder_key_hash),
                                 resp.produced_at_utc, singles,
                                 [request.nonce_extension])
    assert tbs == resp.tbs_response_bytes
    del oracle_url
