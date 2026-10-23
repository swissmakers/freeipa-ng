#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Certs-only PKCS#7 and Dogtag PEM/base64 framing (design 9.4.3, 16.4).

Golden bodies: ``GOLD/rest/authorities`` (``/authorities/{id}/cert`` and
``/chain`` in DER and PEM, v2 and v1), ``GOLD/rest/certs`` (``CertData``)
and ``GOLD/rest/kra`` (transport certificate). The chain of
``/authorities/{id}/chain`` is in DER ``SET OF`` order (JSS
``CertificateChain.encode`` sorts), ``CertData.PKCS7CertChain`` keeps the
leaf-first order.
"""

import base64
import os

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs7 as c_pkcs7

from ipalib import x509 as ipa_x509
from ipaserver.ca import errors
from ipaserver.ca import asn1
from ipaserver.ca.asn1 import pkcs7

SUB1_AID = '6aff87d0-0743-4dce-8e34-a0985fe8b468'
AUTHORITIES = 'rest/authorities/'
#: CertData captures (v2, v1 and agent flavours)
CERT_DATA = (
    'rest/certs/01-get-decimal.json',
    'rest/certs/02-get-hex.json',
    'rest/certs/03-get-revoked-keycompromise.json',
    'rest/certs/04-get-on-hold.json',
    'rest/certs/05-get-subca-issued.json',
    'rest/certs/06-get-hold-removed.json',
    'rest/certs/10-v1-get.json',
    'rest/certs/25-agent-get.json',
    'rest/certs/28-v1-agent-get.json',
)
TRANSPORT = ('rest/kra/01-transport-v2.json',
             'rest/kra/02-transport-rest.json')


def _der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def _pem_cert_der(golden, name):
    return _der(x509.load_pem_x509_certificate(golden.read_bytes(name)))


def _body(golden, name):
    response = golden.json(name)['response']
    assert response['status'] == 200
    return response['body']


@pytest.fixture(scope='module')
def host_ca_der(golden):
    """DER of the oracle host CA certificate."""
    return _pem_cert_der(golden, 'certs/nssdb-caSigningCert_cert-pki-ca.pem')


@pytest.fixture(scope='module')
def sub1_der(golden):
    """DER of the LWCA sub1 certificate."""
    return _pem_cert_der(
        golden, 'certs/nssdb-caSigningCert_cert-pki-ca_%s.pem' % SUB1_AID)


class TestAuthorityChain:
    """``/ca/{v2,rest}/authorities/{id}/chain`` and ``/cert`` bodies."""

    def test_parse_sub1_chain(self, golden, host_ca_der, sub1_der):
        der = golden.read_bytes(AUTHORITIES + '12-chain-der-sub1.p7b')
        assert pkcs7.parse_certs_only(der) == [host_ca_der, sub1_der]
        # DER SET OF order: octet-wise ascending
        assert host_ca_der < sub1_der

    def test_build_sub1_chain_sorted(self, golden, host_ca_der, sub1_der):
        der = golden.read_bytes(AUTHORITIES + '12-chain-der-sub1.p7b')
        # authority's own certificate first, sorted like JSS
        assert pkcs7.build_certs_only([sub1_der, host_ca_der],
                                      sort=True) == der
        unsorted = pkcs7.build_certs_only([sub1_der, host_ca_der])
        assert unsorted != der
        assert pkcs7.parse_certs_only(unsorted) == [sub1_der, host_ca_der]

    def test_host_chain(self, golden, host_ca_der):
        der = golden.read_bytes(AUTHORITIES + '16-chain-der-host.p7b')
        assert pkcs7.parse_certs_only(der) == [host_ca_der]
        assert pkcs7.build_certs_only([host_ca_der]) == der
        assert pkcs7.build_certs_only([host_ca_der], sort=True) == der

    def test_binary_capture_matches_body(self, golden):
        for name, body_file in (('12-chain-der-sub1.json',
                                 '12-chain-der-sub1.p7b'),
                                ('16-chain-der-host.json',
                                 '16-chain-der-host.p7b')):
            body = _body(golden, AUTHORITIES + name)
            assert base64.b64decode(body) == golden.read_bytes(
                AUTHORITIES + body_file)

    @pytest.mark.parametrize('name, api', [
        ('11-chain-pem-sub1.json', 'v2'),
        ('41-v1-chain-pem.json', 'rest'),
    ])
    def test_pem_chain(self, golden, name, api):
        der = golden.read_bytes(AUTHORITIES + '12-chain-der-sub1.p7b')
        body = _body(golden, AUTHORITIES + name)
        assert pkcs7.pem_pkcs7(der, api) == body
        assert pkcs7.pem_armor(der, 'PKCS7', api) == body
        assert pkcs7.pem_unarmor(body, 'PKCS7') == der

    def test_pem_host_chain(self, golden):
        der = golden.read_bytes(AUTHORITIES + '16-chain-der-host.p7b')
        body = _body(golden, AUTHORITIES + '15-chain-pem-host.json')
        assert pkcs7.pem_pkcs7(der) == body

    @pytest.mark.parametrize('name, which, api', [
        ('09-cert-pem-sub1.json', 'sub1', 'v2'),
        ('13-cert-pem-host.json', 'host', 'v2'),
        ('40-v1-cert-pem.json', 'sub1', 'rest'),
    ])
    def test_pem_cert(self, golden, host_ca_der, sub1_der, name, which,
                      api):
        der = sub1_der if which == 'sub1' else host_ca_der
        body = _body(golden, AUTHORITIES + name)
        assert pkcs7.pem_armor(der, 'CERTIFICATE', api) == body
        assert pkcs7.pem_unarmor(body, 'CERTIFICATE') == der

    def test_der_cert_capture(self, golden, host_ca_der, sub1_der):
        assert golden.read_bytes(
            AUTHORITIES + '10-cert-der-sub1.der') == sub1_der
        assert golden.read_bytes(
            AUTHORITIES + '14-cert-der-host.der') == host_ca_der


class TestCertData:
    """``CertData.Encoded`` and ``PKCS7CertChain`` framing."""

    @pytest.mark.parametrize('name', CERT_DATA)
    def test_cert_data(self, golden, host_ca_der, name):
        body = _body(golden, name)
        chain_text = body['PKCS7CertChain']
        der = base64.b64decode(chain_text)
        certificates = pkcs7.parse_certs_only(der)
        # leaf first, then the host CA (Dogtag appends the host chain)
        assert len(certificates) == 2
        assert certificates[1] == host_ca_der
        leaf = x509.load_der_x509_certificate(certificates[0])
        assert '%x' % leaf.serial_number == body['id'][2:]
        # byte-identical rebuild in the given (unsorted) order
        assert pkcs7.build_certs_only(certificates) == der
        assert pkcs7.base64_lines(der) == chain_text
        # Encoded: CA framing without the v2 extra newline
        assert pkcs7.pem_armor(certificates[0], 'CERTIFICATE',
                               'rest') == body['Encoded']

    def test_lwca_issued_cert_chain(self, golden, sub1_der):
        """Dogtag 11.9 puts the host chain behind LWCA leaves (D-CA-24)."""
        body = _body(golden, 'rest/certs/05-get-subca-issued.json')
        certificates = pkcs7.parse_certs_only(
            base64.b64decode(body['PKCS7CertChain']))
        leaf = x509.load_der_x509_certificate(certificates[0])
        assert leaf.issuer == x509.load_der_x509_certificate(
            sub1_der).subject
        assert sub1_der not in certificates

    @pytest.mark.parametrize('name', TRANSPORT)
    def test_transport_cert(self, golden, host_ca_der, name):
        body = _body(golden, name)
        chain_text = body['PKCS7CertChain']
        der = base64.b64decode(chain_text)
        certificates = pkcs7.parse_certs_only(der)
        assert certificates[-1] == host_ca_der
        transport = _pem_cert_der(golden,
                                  'certs/nssdb-transportCert_cert-pki-kra.pem')
        assert certificates[0] == transport
        assert pkcs7.build_certs_only(certificates) == der
        # transport flavour: one line (Utils.base64encodeSingleLine)
        assert pkcs7.base64_lines(der, width=None,
                                  trailing=False) == chain_text
        assert pkcs7.pem_armor(transport, 'CERTIFICATE',
                               'rest') == body['Encoded']


class TestInterop:
    """Other PKCS#7 implementations read and write the same structures."""

    def test_cryptography_reads_ng_output(self, host_ca_der, sub1_der):
        for sort in (False, True):
            der = pkcs7.build_certs_only([sub1_der, host_ca_der], sort=sort)
            loaded = [_der(c) for c in c_pkcs7.load_der_pkcs7_certificates(
                der)]
            assert loaded == pkcs7.parse_certs_only(der)
            pem = pkcs7.pem_pkcs7(der).encode('ascii')
            assert [_der(c) for c in
                    c_pkcs7.load_pem_pkcs7_certificates(pem)] == loaded

    def test_ipalib_reads_ng_output(self, host_ca_der, sub1_der):
        der = pkcs7.build_certs_only([sub1_der, host_ca_der])
        certs = ipa_x509.pkcs7_to_certs(der, ipa_x509.DER)
        assert [_der(c) for c in certs] == [
            sub1_der, host_ca_der]
        pem = pkcs7.pem_pkcs7(der, 'rest').encode('ascii')
        assert len(ipa_x509.pkcs7_to_certs(pem, ipa_x509.PEM)) == 2

    def test_ng_reads_cryptography_output(self, host_ca_der, sub1_der):
        certs = [x509.load_der_x509_certificate(d)
                 for d in (sub1_der, host_ca_der)]
        der = c_pkcs7.serialize_certificates(
            certs, serialization.Encoding.DER)
        assert sorted(pkcs7.parse_certs_only(der)) == sorted(
            [sub1_der, host_ca_der])

    def test_accepts_cryptography_objects(self, host_ca_der):
        cert = x509.load_der_x509_certificate(host_ca_der)
        assert pkcs7.build_certs_only([cert]) == pkcs7.build_certs_only(
            [host_ca_der])
        ipa_cert = ipa_x509.load_der_x509_certificate(host_ca_der)
        assert pkcs7.build_certs_only([ipa_cert]) == \
            pkcs7.build_certs_only([cert])
        # a public key has public_bytes() too, but is no certificate
        with pytest.raises(errors.CAValueError):
            pkcs7.build_certs_only([cert.public_key()])


def _p7(signed_data_fields, content_type=None, extra=b''):
    """Build a ContentInfo(signedData) from raw SignedData fields."""
    if content_type is None:
        content_type = asn1.encode_tlv(0x06, bytes.fromhex(
            '2a864886f70d010702'))
    signed = asn1.encode_tlv(0x30, b''.join(signed_data_fields))
    return asn1.encode_tlv(0x30, content_type + asn1.encode_tlv(
        0xa0, signed + extra))


def _fields(certs, version=b'\x01', encap=None, crls=None, signers=b''):
    data_oid = asn1.encode_tlv(0x06, bytes.fromhex('2a864886f70d010701'))
    fields = [asn1.encode_tlv(0x02, version), asn1.encode_tlv(0x31, b''),
              encap if encap is not None else asn1.encode_tlv(0x30,
                                                              data_oid)]
    if certs is not None:
        fields.append(asn1.encode_tlv(0xa0, b''.join(certs)))
    if crls is not None:
        fields.append(asn1.encode_tlv(0xa1, crls))
    fields.append(asn1.encode_tlv(0x31, signers))
    return fields


class TestParseVariants:
    """Accepted structural variants."""

    def test_baseline(self, host_ca_der):
        der = _p7(_fields([host_ca_der]))
        assert der == pkcs7.build_certs_only([host_ca_der])
        assert pkcs7.parse_certs_only(der) == [host_ca_der]

    def test_encapsulated_content_and_crls(self, host_ca_der):
        data_oid = asn1.encode_tlv(0x06, bytes.fromhex(
            '2a864886f70d010701'))
        encap = asn1.encode_tlv(0x30, data_oid + asn1.encode_tlv(
            0xa0, asn1.encode_tlv(0x04, b'')))
        der = _p7(_fields([host_ca_der], encap=encap,
                          crls=asn1.encode_tlv(0x30, b'')))
        assert pkcs7.parse_certs_only(der) == [host_ca_der]

    def test_no_certificates(self):
        assert pkcs7.parse_certs_only(_p7(_fields(None))) == []
        assert pkcs7.parse_certs_only(_p7(_fields([]))) == []

    def test_bytes_like(self, host_ca_der):
        der = pkcs7.build_certs_only([host_ca_der])
        assert pkcs7.parse_certs_only(bytearray(der)) == [host_ca_der]


class TestParseErrors:
    """Malformed certs-only structures raise ASN1Error."""

    def test_errors(self, host_ca_der, sub1_der):
        good = pkcs7.build_certs_only([host_ca_der])
        data_oid = asn1.encode_tlv(0x06, bytes.fromhex(
            '2a864886f70d010701'))
        cases = [
            (b'', 'empty'),
            (asn1.encode_tlv(0x02, b'\x01'), 'ContentInfo'),
            (good + b'\x00', 'trailing'),
            (good[:-1], 'truncated'),
            (b'\x30\x80' + good[2:] + b'\x00\x00', 'indefinite'),
            (_p7(_fields([host_ca_der]), content_type=data_oid),
             'not a signedData'),
            (asn1.encode_tlv(0x30, asn1.encode_tlv(0x06, bytes.fromhex(
                '2a864886f70d010702'))), 'malformed ContentInfo'),
            (_p7(_fields([host_ca_der]), extra=asn1.encode_tlv(0x05, b'')),
             'malformed signedData content'),
            (_p7(_fields([host_ca_der], version=b'\x00')), 'version'),
            (_p7(_fields([host_ca_der], version=b'\x06')), 'version'),
            (_p7(_fields([host_ca_der], version=b'\x00\x01')), 'version'),
            (_p7(_fields([host_ca_der], encap=asn1.encode_tlv(0x30, b''))),
             'encapsulated'),
            (_p7(_fields([host_ca_der])[:-1]), 'signerInfos'),
            (_p7(_fields([host_ca_der]) + [asn1.encode_tlv(0x31, b'')]),
             'signerInfos'),
            (_p7(_fields([asn1.encode_tlv(0xa0, host_ca_der[4:])])),
             'only X.509'),
            (_p7(_fields([asn1.encode_tlv(0x30, b'\x02\x01\x01')])),
             'certificate 0 is invalid'),
            (_p7(_fields([host_ca_der[:-1]])), 'truncated'),
            (_p7(_fields([host_ca_der])[:2]), 'truncated'),
        ]
        for der, message in cases:
            with pytest.raises(errors.ASN1Error, match=message):
                pkcs7.parse_certs_only(der)

    def test_limits(self, host_ca_der, sub1_der):
        der = pkcs7.build_certs_only([host_ca_der, sub1_der])
        with pytest.raises(errors.ASN1Error, match='too many'):
            pkcs7.parse_certs_only(der, max_certificates=1)
        with pytest.raises(errors.ASN1Error, match='too large'):
            pkcs7.parse_certs_only(der, max_size=len(der) - 1)

    def test_argument_type(self, host_ca_der):
        with pytest.raises(errors.CAValueError):
            pkcs7.parse_certs_only('MIIJ')
        der = pkcs7.build_certs_only([host_ca_der])
        for bad in (-1, True, '1'):
            with pytest.raises(errors.CAValueError):
                pkcs7.parse_certs_only(der, max_certificates=bad)
        with pytest.raises(errors.CAValueError):
            pkcs7.parse_certs_only(der, max_size=0)


class TestBuildErrors:
    """:func:`pkcs7.build_certs_only` validates its input."""

    def test_errors(self, host_ca_der):
        for certificates in ([], host_ca_der, 'text', [b'\x30\x00'],
                             [host_ca_der + b'\x00'], [b''], ['pem'],
                             [asn1.encode_tlv(0x30, b'\x02\x01\x01')],
                             [asn1.encode_tlv(0x31, b'')]):
            with pytest.raises(errors.CAValueError):
                pkcs7.build_certs_only(certificates)

    def test_too_many(self, host_ca_der):
        with pytest.raises(errors.CAValueError, match='too many'):
            pkcs7.build_certs_only([host_ca_der] *
                                   (pkcs7.MAX_CERTIFICATES + 1))

    def test_generator(self, host_ca_der):
        assert pkcs7.parse_certs_only(pkcs7.build_certs_only(
            d for d in [host_ca_der])) == [host_ca_der]


class TestFraming:
    """:func:`base64_lines`, :func:`pem_armor`, :func:`pem_unarmor`."""

    def test_base64_lines(self):
        data = os.urandom(200)
        text = pkcs7.base64_lines(data)
        lines = text.split('\r\n')
        assert lines[-1] == ''
        assert all(len(line) == 76 for line in lines[:-2])
        assert 0 < len(lines[-2]) <= 76
        assert base64.b64decode(''.join(lines)) == data
        # 57 octets fill exactly one 76-character line
        assert pkcs7.base64_lines(b'\x00' * 57) == 'A' * 76 + '\r\n'
        assert pkcs7.base64_lines(b'\x00' * 57, trailing=False) == 'A' * 76
        assert pkcs7.base64_lines(b'\x00' * 6, width=4,
                                  newline='\n') == 'AAAA\nAAAA\n'
        assert pkcs7.base64_lines(b'') == ''
        single = pkcs7.base64_lines(data, width=None, trailing=False)
        assert single == base64.b64encode(data).decode('ascii')

    @pytest.mark.parametrize('kwargs', [
        {'der': 'text'}, {'der': b'a', 'width': 0},
        {'der': b'a', 'width': 75}, {'der': b'a', 'width': True},
        {'der': b'a', 'newline': b'\n'},
    ])
    def test_base64_lines_errors(self, kwargs):
        with pytest.raises(errors.CAValueError):
            pkcs7.base64_lines(**kwargs)

    def test_pem_armor_layout(self):
        text = pkcs7.pem_armor(b'\x00' * 3, 'CERTIFICATE', 'v2')
        assert text == ('-----BEGIN CERTIFICATE-----\nAAAA\r\n'
                        '-----END CERTIFICATE-----\n\n')
        assert pkcs7.pem_armor(b'\x00' * 3, 'CERTIFICATE', 'rest') == \
            text[:-1]
        # IPA strips the armour with string replaces (dogtag.py, vault.py)
        assert text.replace('-----BEGIN CERTIFICATE-----', '').replace(
            '-----END CERTIFICATE-----', '').strip() == 'AAAA'

    @pytest.mark.parametrize('args', [
        (b'', 'PKCS7'), ('text', 'PKCS7'), (b'a', 'pkcs7'),
        (b'a', 'PKCS7-----'), (b'a', ''), (b'a', 'PKCS7', 'v1'),
        (b'a', None),
    ])
    def test_pem_armor_errors(self, args):
        with pytest.raises(errors.CAValueError):
            pkcs7.pem_armor(*args)

    def test_pem_unarmor(self):
        der = os.urandom(100)
        for api in ('v2', 'rest'):
            text = pkcs7.pem_armor(der, 'PKCS7', api)
            assert pkcs7.pem_unarmor(text, 'PKCS7') == der
            assert pkcs7.pem_unarmor(text.encode(), 'PKCS7') == der
            assert pkcs7.pem_unarmor('\r\n' + text.replace('\r\n', '\n'),
                                     'PKCS7') == der

    @pytest.mark.parametrize('text', [
        'garbage',
        '-----BEGIN PKCS7-----\nAAAA\n-----END PKCS7-----\ntrailer',
        'header\n-----BEGIN PKCS7-----\nAAAA\n-----END PKCS7-----\n',
        '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n',
        '-----BEGIN PKCS7-----\nAA!A\n-----END PKCS7-----\n',
        '-----BEGIN PKCS7-----\nAAA\n-----END PKCS7-----\n',
        '-----BEGIN PKCS7-----\n\n-----END PKCS7-----\n',
        '-----BEGIN PKCS7-----\nAAAA\n-----END PKCS7-----\n'
        '-----BEGIN PKCS7-----\nAAAA\n-----END PKCS7-----\n',
        b'-----BEGIN PKCS7-----\n\xff\n-----END PKCS7-----\n',
    ])
    def test_pem_unarmor_errors(self, text):
        with pytest.raises(errors.ASN1Error):
            pkcs7.pem_unarmor(text, 'PKCS7')

    def test_pem_unarmor_argument_errors(self):
        with pytest.raises(errors.CAValueError):
            pkcs7.pem_unarmor(None, 'PKCS7')
        with pytest.raises(errors.CAValueError):
            pkcs7.pem_unarmor('', 'bad label')


@pytest.mark.oracle
class TestOracle:
    """Live comparison with ``dogtag1`` (anonymous chain endpoints)."""

    def _get(self, oracle_url, golden, ca_tmpdir, path, accept):
        import requests
        bundle = os.path.join(ca_tmpdir, 'ca.pem')
        with open(bundle, 'wb') as f:
            f.write(golden.read_bytes('certs/ipa-ca.pem'))
        response = requests.get(oracle_url + path, verify=bundle,
                                headers={'Accept': accept}, timeout=30)
        assert response.status_code == 200
        return response

    @pytest.mark.parametrize('aid', ['host-authority', SUB1_AID])
    def test_chain_matches_oracle(self, oracle_url, golden, ca_tmpdir, aid):
        path = '/ca/v2/authorities/%s/chain' % aid
        der = self._get(oracle_url, golden, ca_tmpdir, path,
                        'application/pkcs7-mime').content
        certificates = pkcs7.parse_certs_only(der)
        assert pkcs7.build_certs_only(list(reversed(certificates)),
                                      sort=True) == der
        pem = self._get(oracle_url, golden, ca_tmpdir, path,
                        'application/x-pem-file').text
        assert pkcs7.pem_pkcs7(der, 'v2') == pem
