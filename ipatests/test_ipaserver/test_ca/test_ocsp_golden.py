#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""The oracle's OCSP answers rebuilt by :mod:`ipaserver.ca.ocsp`.

Every request of ``GOLD/ocsp/`` is replayed against the oracle's
``o=ipaca`` (389-ds fixture) at the golden ``producedAt``. The golden
host CA, ``ocspSigningCert cert-pki-ca`` and LWCA certificates are used;
their private keys are not part of the capture (except the CA key), so
the responder signs with throwaway keys and the comparison covers
everything but the signature value: ``tbsResponseData`` byte for byte
(responder id, producedAt, CertID echo, statuses, revocation times,
thisUpdate, no nextUpdate, nonce), the signature algorithm and the
``certs`` chain (design 18.5: normalise only producedAt/thisUpdate, the
nonce and the signature - here even those are equal).
"""

import datetime
import glob
import os

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509 import ocsp as crypto_ocsp

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import constants
from ipaserver.ca.token.softtoken import SoftToken
from ipaserver.ca.x509 import ocsp as x509_ocsp

from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory)
from ipatests.test_ipaserver.test_ca.test_crl_support import (
    FakeAuthorities, FakeAuthority, make_runtime)
from ipatests.test_ipaserver.test_ca.test_token_helpers import (
    GOLDEN, read_golden)

pytestmark = pytest.mark.ldapserver

MALFORMED = b'\x30\x03\x0a\x01\x01'


def _cert(name):
    pem = read_golden('certs', name)
    return x509.load_pem_x509_certificate(pem).public_bytes(
        serialization.Encoding.DER)


def _golden_pairs():
    pairs = []
    for req in sorted(glob.glob(os.path.join(GOLDEN, 'ocsp',
                                             '*.req.der'))):
        name = os.path.basename(req)[:-len('.req.der')]
        if os.path.exists(os.path.join(GOLDEN, 'ocsp',
                                       name + '.resp.der')):
            pairs.append(name)
    return pairs


class CertOverlayToken:
    """Token whose certificates are the golden ones while the keys are
    throwaway keys (the oracle's OCSP and LWCA keys were not captured)."""

    def __init__(self, token, certificates):
        self._token = token
        self._certificates = dict(certificates)

    def get_certificate(self, nickname):
        """Golden certificate of *nickname*."""
        return self._certificates[nickname]

    def signer(self, nickname, algorithm):
        """Signer of the throwaway key stored under *nickname*."""
        return self._token.signer(nickname, algorithm)


@pytest.fixture(scope='module')
def golden_authorities():
    """Golden certificates with throwaway keys."""
    host_der = _cert('nssdb-caSigningCert_cert-pki-ca.pem')
    ocsp_der = _cert('nssdb-ocspSigningCert_cert-pki-ca.pem')
    inner = SoftToken(testing=True)
    certificates = {constants.CA_SIGNING_NICKNAME: host_der,
                    constants.OCSP_SIGNING_NICKNAME: ocsp_der}

    def key():
        return rsa.generate_private_key(public_exponent=65537,
                                        key_size=2048)

    inner.add_key(constants.OCSP_SIGNING_NICKNAME, key())
    lwcas = {}
    for name in ('sub1', 'sub3'):
        der = _cert('%s-ca.pem' % name)
        nickname = constants.lwca_nickname(
            '00000000-0000-4000-8000-00000000000%d' % int(name[-1]))
        inner.add_key(nickname, key())
        certificates[nickname] = der
        lwcas[name] = (nickname, der)
    token = CertOverlayToken(inner, certificates)
    host = FakeAuthority(host_der, token, constants.CA_SIGNING_NICKNAME,
                         is_host=True)
    others = [FakeAuthority(der, token, nickname, chain=[der, host_der])
              for nickname, der in lwcas.values()]
    return token, FakeAuthorities(host, others)


@pytest.fixture
def make_responder(golden_ipaca, ipaca_config_factory, golden_authorities):
    pools = []
    token, authorities = golden_authorities

    def make(when):
        pool = golden_ipaca.make_pool()
        pools.append(pool)
        config = ipaca_config_factory()
        runtime = make_runtime(config, pool, token, authorities,
                               clock_mod.FixedClock(when))
        return runtime.ocsp

    try:
        yield make
    finally:
        for pool in pools:
            pool.close()


def _compare(response, golden):
    ours = crypto_ocsp.load_der_ocsp_response(response)
    theirs = crypto_ocsp.load_der_ocsp_response(golden)
    assert ours.response_status == crypto_ocsp.OCSPResponseStatus.SUCCESSFUL
    assert ours.tbs_response_bytes == theirs.tbs_response_bytes
    assert ours.signature_algorithm_oid == theirs.signature_algorithm_oid
    assert [c.public_bytes(serialization.Encoding.DER)
            for c in ours.certificates] == \
        [c.public_bytes(serialization.Encoding.DER)
         for c in theirs.certificates]
    return ours


@pytest.mark.parametrize('name', _golden_pairs())
def test_golden_response(name, make_responder):
    request = read_golden('ocsp', name + '.req.der')
    golden = read_golden('ocsp', name + '.resp.der')
    produced = crypto_ocsp.load_der_ocsp_response(golden).produced_at_utc
    responder = make_responder(produced)
    ours = _compare(responder.respond(request), golden)
    # Dogtag parity: no reason, no nextUpdate
    for single in ours.responses:
        assert single.revocation_reason is None
        assert single.next_update_utc is None


def test_golden_lwca_responses_are_signed_by_the_lwca(make_responder,
                                                      golden_authorities):
    request = read_golden('ocsp', 'subca-revoked-cessation.req.der')
    golden = read_golden('ocsp', 'subca-revoked-cessation.resp.der')
    produced = crypto_ocsp.load_der_ocsp_response(golden).produced_at_utc
    ours = crypto_ocsp.load_der_ocsp_response(
        make_responder(produced).respond(request))
    _token, authorities = golden_authorities
    sub1 = authorities.find_by_subject(authorities.others[0].subject)
    assert ours.responder_key_hash == \
        x509_ocsp.responder_key_hash(sub1.certificate)
    assert ours.certificate_status == crypto_ocsp.OCSPCertStatus.REVOKED


def test_golden_get_request(make_responder):
    """The raw GET of the capture (base64 with ``/`` in the path)."""
    line = read_golden('ocsp', 'get-good-svc-web1.request').decode(
        'ascii').splitlines()[0]
    method, url = line.split()[:2]
    assert method == 'GET'
    tail = url.split('/ca/ocsp/', 1)[1]
    assert '/' in tail
    golden = read_golden('ocsp', 'get-good-svc-web1.resp.der')
    produced = crypto_ocsp.load_der_ocsp_response(golden).produced_at_utc
    _compare(make_responder(produced).respond_get(tail), golden)


def test_golden_malformed_request(make_responder):
    """Dogtag answers HTTP 200 with an empty body; ng a malformedRequest
    OCSPResponse (D-CA-25)."""
    assert read_golden('ocsp', 'post-malformed.resp.der') == b''
    responder = make_responder(datetime.datetime(
        2026, 10, 23, 1, 18, 8, tzinfo=datetime.timezone.utc))
    assert responder.respond(read_golden('ocsp', 'malformed.req.der')) == \
        MALFORMED


@pytest.mark.oracle
@pytest.mark.parametrize('names', [
    ('svc-web1.pem', 'rev-keycompromise.pem', 'rev-hold.pem'),
    ('sub1-web2.pem', 'sub1-rev-cessation.pem'),
])
def test_oracle_matches_ng(names, make_responder, oracle_url):
    """The live oracle and ng answer the same request identically
    (signature aside); the oracle's later data equals the capture for
    these certificates."""
    import requests
    url = os.environ.get('IPA_NG_ORACLE_OCSP_URL',
                         'http://10.89.150.10/ca/ocsp')
    certs = [x509.load_pem_x509_certificate(read_golden('certs', name))
             for name in names]
    issuer_name = certs[0].issuer
    issuer_der = None
    for candidate in ('nssdb-caSigningCert_cert-pki-ca.pem', 'sub1-ca.pem'):
        der = _cert(candidate)
        if x509.load_der_x509_certificate(der).subject == issuer_name:
            issuer_der = der
    assert issuer_der is not None
    serials = [c.serial_number for c in certs] + [12345]
    request = x509_ocsp.build_request(
        [x509_ocsp.make_cert_id(issuer_der, s) for s in serials],
        nonce=b'\x6b' * 16)
    reply = requests.post(url, data=request, timeout=30, headers={
        'Host': 'ipa-ca.ipa.test',
        'Content-Type': constants.CONTENT_TYPE_OCSP_REQUEST})
    assert reply.status_code == 200
    oracle = crypto_ocsp.load_der_ocsp_response(reply.content)
    produced = oracle.produced_at_utc
    if any(s.this_update_utc != produced for s in oracle.responses):
        pytest.skip("the oracle's lookup straddled a second boundary")
    _compare(make_responder(produced).respond(request), reply.content)
    del oracle_url
