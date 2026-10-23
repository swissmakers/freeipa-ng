#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ipahealthcheck.ca.ocsp: the OCSP responder answers for the RA
certificate (real OCSP requests and responses)."""

from datetime import timedelta
import os
import tempfile

from base import BaseTest
from unittest.mock import Mock, patch
from util import capture_results, CAInstance, m_api
from ca_util import FakeConfig, PKI, make_cert, name, new_key, utcnow

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import ocsp

from ipahealthcheck.core import config, constants
from ipahealthcheck.ca.plugin import registry
from ipahealthcheck.ca.ocsp import OCSPResponderCheck

from ipaplatform.paths import paths

NONCE = b'0123456789abcdef'


class TestOCSPResponder(BaseTest):
    pki = PKI()
    patches = {
        'ipaserver.install.cainstance.CAInstance':
        Mock(return_value=CAInstance()),
        'ipahealthcheck.ca.ocsp.os.urandom':
        Mock(return_value=NONCE),
    }

    def response(self, status=ocsp.OCSPCertStatus.GOOD, signer=None,
                 signer_key=None, by_key=True, include=True, nonce=NONCE,
                 this_update=None, next_update=None, cert=None):
        pki = self.pki
        if signer is None:
            signer = pki.certs['ocspSigningCert cert-pki-ca']
            signer_key = pki.keys['ocspSigningCert cert-pki-ca']
        now = utcnow()
        revocation = {}
        if status == ocsp.OCSPCertStatus.REVOKED:
            revocation = dict(revocation_time=now - timedelta(hours=1),
                              revocation_reason=x509.ReasonFlags.superseded)
        else:
            revocation = dict(revocation_time=None, revocation_reason=None)
        builder = ocsp.OCSPResponseBuilder().add_response(
            cert=cert or pki.ra_cert, issuer=pki.ca_cert,
            algorithm=hashes.SHA1(), cert_status=status,
            this_update=this_update or now - timedelta(minutes=1),
            next_update=next_update, **revocation
        ).responder_id(
            ocsp.OCSPResponderEncoding.HASH if by_key
            else ocsp.OCSPResponderEncoding.NAME,
            signer
        )
        if include and signer is not pki.ca_cert:
            builder = builder.certificates([signer])
        if nonce is not None:
            builder = builder.add_extension(x509.OCSPNonce(nonce),
                                            critical=False)
        return builder.sign(signer_key, hashes.SHA256()).public_bytes(
            Encoding.DER)

    def run_ocsp(self, body=None, http_status=200, side_effect=None,
                 ca_crt_pki=None):
        registry.initialize(object(), config.Config())
        if side_effect is not None:
            post = Mock(side_effect=side_effect)
        else:
            post = Mock(return_value=(http_status, body))
        with tempfile.TemporaryDirectory() as tmp:
            ca_crt = (ca_crt_pki or self.pki).ca_crt(
                os.path.join(tmp, 'ca.crt'))
            ra_pem = os.path.join(tmp, 'ra-agent.pem')
            with open(ra_pem, 'wb') as f:
                f.write(self.pki.ra_cert.public_bytes(Encoding.PEM))
            with patch.object(paths, 'IPA_CA_CRT', ca_crt), \
                    patch.object(paths, 'RA_AGENT_PEM', ra_pem), \
                    patch.object(registry, 'ca_config',
                                 Mock(return_value=FakeConfig())), \
                    patch('ipahealthcheck.ca.ocsp.post_ocsp_request', post):
                self.results = capture_results(OCSPResponderCheck(registry))
        self.post = post
        for result in self.results.results:
            if 'msg' in result.kw:
                result.kw['msg'].format(**result.kw)
        return self.results.results

    def assert_error(self, results, text):
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('key') == 'ocsp'
        assert text in results[0].kw.get('msg')

    def test_good_delegated_by_key(self):
        """The usual answer: OCSP signing certificate, ResponderID byKey"""
        results = self.run_ocsp(self.response())
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].source == 'ipahealthcheck.ca.ocsp'
        assert results[0].check == 'OCSPResponderCheck'
        assert results[0].kw.get('serial') == self.pki.ra_cert.serial_number
        host, request_der = self.post.call_args[0]
        assert host == m_api.env.host
        request = ocsp.load_der_ocsp_request(request_der)
        assert request.serial_number == self.pki.ra_cert.serial_number
        assert request.extensions.get_extension_for_class(
            x509.OCSPNonce).value.nonce == NONCE

    def test_good_signed_by_ca(self):
        results = self.run_ocsp(self.response(
            signer=self.pki.ca_cert, signer_key=self.pki.ca_key,
            by_key=False))
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS

    def test_good_without_nonce(self):
        """Responders may ignore the nonce (Dogtag peers)"""
        results = self.run_ocsp(self.response(nonce=None))
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS

    def test_revoked(self):
        results = self.run_ocsp(self.response(
            status=ocsp.OCSPCertStatus.REVOKED))
        self.assert_error(results, 'as {status}')
        assert results[0].kw.get('status') == 'REVOKED'

    def test_unknown(self):
        results = self.run_ocsp(self.response(
            status=ocsp.OCSPCertStatus.UNKNOWN))
        self.assert_error(results, 'as {status}')

    def test_foreign_responder(self):
        other = PKI()
        results = self.run_ocsp(self.response(
            signer=other.certs['ocspSigningCert cert-pki-ca'],
            signer_key=other.keys['ocspSigningCert cert-pki-ca']))
        self.assert_error(results, 'is not signed by the CA')

    def test_delegate_without_ocsp_eku(self):
        nickname = 'subsystemCert cert-pki-ca'
        results = self.run_ocsp(self.response(
            signer=self.pki.certs[nickname],
            signer_key=self.pki.keys[nickname]))
        self.assert_error(results, 'is not signed by the CA')

    def test_bad_signature(self):
        """A response whose signature was changed in transit"""
        body = bytearray(self.response(
            signer=self.pki.ca_cert, signer_key=self.pki.ca_key,
            by_key=False))
        # without certificates the signature is the last element; its
        # last byte is the last byte of the ECDSA s value
        body[-1] ^= 0x01
        results = self.run_ocsp(bytes(body))
        self.assert_error(results, 'does not verify')

    def test_nonce_mismatch(self):
        results = self.run_ocsp(self.response(nonce=b'another nonce...'))
        self.assert_error(results, 'another nonce')

    def test_other_certificate(self):
        other = make_cert(name('other'), new_key(), issuer=self.pki.ca_cert,
                          issuer_key=self.pki.ca_key)
        results = self.run_ocsp(self.response(cert=other))
        self.assert_error(results, 'not about the requested certificate')

    def test_expired_response(self):
        now = utcnow()
        results = self.run_ocsp(self.response(
            this_update=now - timedelta(days=2),
            next_update=now - timedelta(days=1)))
        self.assert_error(results, 'expired')

    def test_future_response(self):
        results = self.run_ocsp(self.response(
            this_update=utcnow() + timedelta(hours=1)))
        self.assert_error(results, 'not valid yet')

    def test_unsuccessful(self):
        body = ocsp.OCSPResponseBuilder.build_unsuccessful(
            ocsp.OCSPResponseStatus.TRY_LATER).public_bytes(Encoding.DER)
        results = self.run_ocsp(body)
        self.assert_error(results, 'answers {status}')
        assert results[0].kw.get('status') == 'TRY_LATER'

    def test_garbage(self):
        results = self.run_ocsp(b'<html>error</html>')
        self.assert_error(results, 'invalid response')

    def test_http_error(self):
        results = self.run_ocsp(b'', http_status=500)
        self.assert_error(results, 'answers HTTP {status}')

    def test_unreachable(self):
        results = self.run_ocsp(side_effect=ConnectionRefusedError(
            111, 'Connection refused'))
        self.assert_error(results, 'failed')

    def test_issuer_not_in_ca_crt(self):
        results = self.run_ocsp(self.response(), ca_crt_pki=PKI())
        self.assert_error(results, 'issuer of the IPA RA certificate')

    @patch('ipaserver.install.cainstance.CAInstance')
    def test_ca_not_configured(self, mock_ca):
        mock_ca.return_value = CAInstance(False)
        assert self.run_ocsp(self.response()) == []
