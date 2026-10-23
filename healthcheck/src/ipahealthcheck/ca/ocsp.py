#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""OCSP responder of the native CA.

Clients reach the responder at ``http://ipa-ca.<domain>/ca/ocsp`` (the
AIA of every certificate); the check asks the responder of this server,
which is also used when it is a hidden replica.
"""

from datetime import datetime, timedelta, timezone
import http.client
import logging
import os

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, SignatureAlgorithmOID

from ipahealthcheck.ca.plugin import (
    CAPlugin, find_issuer, load_ca_chain, registry)
from ipahealthcheck.core.plugin import Result, duration
from ipahealthcheck.core import constants

from ipalib import api, x509
from ipaplatform.paths import paths

logger = logging.getLogger()

#: path of the OCSP responder (port 80)
OCSP_PATH = '/ca/ocsp'

#: tolerated clock difference between this server and the responder
CLOCK_SKEW = timedelta(minutes=5)

#: timeout of the OCSP request (seconds)
OCSP_TIMEOUT = 5

#: largest OCSP response read
MAX_RESPONSE_SIZE = 1024 * 1024


def post_ocsp_request(host, request_der):
    """POST a DER OCSP request to the responder of *host*

       :returns: (HTTP status, body bytes)
    """
    conn = http.client.HTTPConnection(host, 80, timeout=OCSP_TIMEOUT)
    try:
        conn.request('POST', OCSP_PATH, body=request_der,
                     headers={'Content-Type': 'application/ocsp-request'})
        response = conn.getresponse()
        return response.status, response.read(MAX_RESPONSE_SIZE)
    finally:
        conn.close()


def verify_signature(public_key, signature, data, hash_algorithm,
                     algorithm_oid):
    """Verify a signature made by an RSA, EC or EdDSA key

       :raises: cryptography.exceptions.InvalidSignature or TypeError
    """
    if isinstance(public_key, rsa.RSAPublicKey):
        if algorithm_oid == SignatureAlgorithmOID.RSASSA_PSS:
            pad = padding.PSS(mgf=padding.MGF1(hash_algorithm),
                              salt_length=padding.PSS.AUTO)
        else:
            pad = padding.PKCS1v15()
        public_key.verify(signature, data, pad, hash_algorithm)
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(signature, data, ec.ECDSA(hash_algorithm))
    elif hash_algorithm is None:
        # Ed25519 and Ed448 sign the data itself
        public_key.verify(signature, data)
    else:
        raise TypeError('unsupported key type %s'
                        % type(public_key).__name__)


def responder_certificate(response, issuer):
    """Return the certificate that signed an OCSP response

       The CA signs the response itself or delegates to an OCSP signing
       certificate it issued (RFC 6960 4.2.2.2), which is included in the
       response.

       :returns: the certificate or None when no candidate is acceptable
    """
    def matches(cert):
        """The ResponderID (byName or byKey) designates *cert*"""
        if response.responder_name is not None:
            return cert.subject == response.responder_name
        # byKey: SHA-1 of the subjectPublicKey BIT STRING (RFC 6960 4.2.1)
        key_hash = crypto_x509.SubjectKeyIdentifier.from_public_key(
            cert.public_key()).digest
        return key_hash == response.responder_key_hash

    if matches(issuer):
        return issuer
    for cert in response.certificates:
        if not matches(cert):
            continue
        if find_issuer(cert, [issuer]) is None:
            continue
        try:
            eku = cert.extensions.get_extension_for_class(
                crypto_x509.ExtendedKeyUsage).value
        except crypto_x509.ExtensionNotFound:
            continue
        if ExtendedKeyUsageOID.OCSP_SIGNING in eku:
            return cert
    return None


@registry
class OCSPResponderCheck(CAPlugin):
    """The OCSP responder answers for the IPA RA certificate.

       The response must be signed by the CA or by an OCSP signing
       certificate the CA issued, be current and report the certificate
       as good.
    """
    requires = ('dirsrv',)

    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            return

        try:
            ra_cert = crypto_x509.load_der_x509_certificate(
                x509.load_certificate_from_file(
                    paths.RA_AGENT_PEM).public_bytes(x509.Encoding.DER))
            chain = load_ca_chain()
        except Exception as e:
            yield Result(self, constants.ERROR,
                         key='ocsp',
                         error=str(e),
                         msg='Unable to load the IPA RA certificate or the '
                             'CA chain: {error}')
            return
        issuer = find_issuer(ra_cert, chain)
        if issuer is None:
            yield Result(self, constants.ERROR,
                         key='ocsp',
                         path=paths.IPA_CA_CRT,
                         msg='The issuer of the IPA RA certificate is not '
                             'in {path}')
            return

        nonce = os.urandom(16)
        request = ocsp.OCSPRequestBuilder().add_certificate(
            ra_cert, issuer, hashes.SHA1()
        ).add_extension(
            crypto_x509.OCSPNonce(nonce), critical=False
        ).build()
        url = 'http://%s%s' % (api.env.host, OCSP_PATH)
        try:
            status, body = post_ocsp_request(
                api.env.host,
                request.public_bytes(x509.Encoding.DER))
        except Exception as e:
            yield Result(self, constants.ERROR,
                         key='ocsp',
                         url=url,
                         error=str(e),
                         msg='The OCSP request to {url} failed: {error}')
            return
        if status != 200:
            yield Result(self, constants.ERROR,
                         key='ocsp',
                         url=url,
                         status=status,
                         msg='The OCSP responder {url} answers HTTP '
                             '{status}')
            return
        yield from self.check_response(url, body, ra_cert, issuer, nonce)

    def check_response(self, url, body, ra_cert, issuer, nonce):
        try:
            response = ocsp.load_der_ocsp_response(body)
        except ValueError as e:
            yield Result(self, constants.ERROR,
                         key='ocsp',
                         url=url,
                         error=str(e),
                         msg='The OCSP responder {url} sent an invalid '
                             'response: {error}')
            return
        if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
            yield Result(self, constants.ERROR,
                         key='ocsp',
                         url=url,
                         status=response.response_status.name,
                         msg='The OCSP responder {url} answers {status}')
            return

        signer = responder_certificate(response, issuer)
        if signer is None:
            yield Result(self, constants.ERROR,
                         key='ocsp',
                         url=url,
                         msg='The OCSP response of {url} is not signed by '
                             'the CA or an OCSP signing certificate of the '
                             'CA')
            return
        try:
            verify_signature(signer.public_key(), response.signature,
                             response.tbs_response_bytes,
                             response.signature_hash_algorithm,
                             response.signature_algorithm_oid)
        except Exception as e:
            yield Result(self, constants.ERROR,
                         key='ocsp',
                         url=url,
                         error=repr(e),
                         msg='The signature of the OCSP response of {url} '
                             'does not verify: {error}')
            return

        if response.serial_number != ra_cert.serial_number:
            yield Result(self, constants.ERROR,
                         key='ocsp',
                         url=url,
                         msg='The OCSP response of {url} is not about the '
                             'requested certificate')
            return
        try:
            echoed = response.extensions.get_extension_for_class(
                crypto_x509.OCSPNonce).value.nonce
        except crypto_x509.ExtensionNotFound:
            echoed = None
        if echoed is not None and echoed != nonce:
            yield Result(self, constants.ERROR,
                         key='ocsp',
                         url=url,
                         msg='The OCSP response of {url} carries another '
                             'nonce than the request')
            return

        now = datetime.now(tz=timezone.utc)
        this_update = response.this_update_utc
        next_update = response.next_update_utc
        if this_update > now + CLOCK_SKEW:
            yield Result(self, constants.ERROR,
                         key='ocsp',
                         url=url,
                         this_update=this_update.isoformat(),
                         msg='The OCSP response of {url} is not valid yet '
                             '(thisUpdate {this_update})')
            return
        if next_update is not None and next_update < now - CLOCK_SKEW:
            yield Result(self, constants.ERROR,
                         key='ocsp',
                         url=url,
                         next_update=next_update.isoformat(),
                         msg='The OCSP response of {url} expired '
                             '(nextUpdate {next_update})')
            return

        cert_status = response.certificate_status
        if cert_status != ocsp.OCSPCertStatus.GOOD:
            yield Result(self, constants.ERROR,
                         key='ocsp',
                         url=url,
                         status=cert_status.name,
                         serial=ra_cert.serial_number,
                         msg='The OCSP responder {url} reports the IPA RA '
                             'certificate (serial {serial}) as {status}')
            return
        yield Result(self, constants.SUCCESS,
                     key='ocsp',
                     url=url,
                     serial=ra_cert.serial_number)
