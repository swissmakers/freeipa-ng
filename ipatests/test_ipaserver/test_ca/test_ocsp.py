#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.ocsp` (design 9.6.5, 10.9, 18.5).

A test host CA, its delegated ``ocspSigningCert cert-pki-ca`` and an EC
lightweight CA live in a SoftToken; certificate records live in the
throwaway 389-ds. Responses are decoded with python-cryptography and
verified with the ``openssl ocsp`` CLI.
"""

import base64
import datetime
import hashlib
import logging
import os
import threading
import time
import urllib.parse

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp as crypto_ocsp

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca import ocsp as ocsp_mod
from ipaserver.ca.token.softtoken import SoftToken
from ipaserver.ca.x509 import algorithms, der, verify
from ipaserver.ca.x509 import ocsp as x509_ocsp

from ipatests.test_ipaserver.test_ca.conftest import FIXED_NOW
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory, make_leaf_certificate)
from ipatests.test_ipaserver.test_ca.test_crl_support import (
    FakeAuthorities, FakeAuthority, make_runtime, make_signer_certificate,
    store_certificate)
from ipatests.test_ipaserver.test_ca.test_token_helpers import (
    openssl, pem_file)
from ipatests.test_ipaserver.test_ca.test_x509_ocsp import HOSTILE_REQUESTS

pytestmark = pytest.mark.ldapserver

UTC = datetime.timezone.utc
SUB_NICK = constants.lwca_nickname('0b9d3f4e-2c1a-4e5b-9a7f-1d2c3b4a5e6f')
MALFORMED = b'\x30\x03\x0a\x01\x01'
INTERNAL_ERROR = b'\x30\x03\x0a\x01\x02'
TRY_LATER = b'\x30\x03\x0a\x01\x03'
UNAUTHORIZED = b'\x30\x03\x0a\x01\x06'
_STATUS = {
    crypto_ocsp.OCSPCertStatus.GOOD: 'good',
    crypto_ocsp.OCSPCertStatus.REVOKED: 'revoked',
    crypto_ocsp.OCSPCertStatus.UNKNOWN: 'unknown',
}


class OCSPEnv:
    """Host CA + OCSP signer + LWCA on the 389-ds fixture."""

    def __init__(self, config, pool, ca, sub, clock):
        self.config = config
        self.ca = ca
        self.sub = sub
        self.clock = clock
        self.ocsp_key, self.ocsp_der = make_signer_certificate(ca)
        self.token = SoftToken.from_keys({
            constants.CA_SIGNING_NICKNAME: (ca.private_key, ca.der),
            constants.OCSP_SIGNING_NICKNAME: (self.ocsp_key,
                                              self.ocsp_der),
            SUB_NICK: (sub.private_key, sub.der)})
        self.host = FakeAuthority(ca.der, self.token,
                                  constants.CA_SIGNING_NICKNAME,
                                  is_host=True)
        self.lwca = FakeAuthority(sub.der, self.token, SUB_NICK,
                                  chain=[sub.der, ca.der])
        self.runtime = make_runtime(
            config, pool, self.token,
            FakeAuthorities(self.host, [self.lwca]), clock)

    @property
    def responder(self):
        return self.runtime.ocsp

    @property
    def certs(self):
        return self.runtime.repositories.certs

    def issue(self, serial, issuer=None, **kwargs):
        cert = make_leaf_certificate(issuer or self.ca, serial=serial,
                                     **kwargs)
        store_certificate(self.runtime, cert)
        return cert

    def revoke(self, serial, reason=1, when=None, revoked_on=None):
        when = when or self.clock.now()
        info = codec.RevocationInfo(when, reason)
        self.certs.mark_revoked(serial, info, 'ipara',
                                revoked_on or when)

    def cert_id(self, serial, issuer=None, hash_name='sha1'):
        issuer = issuer if issuer is not None else self.ca.der
        return x509_ocsp.make_cert_id(issuer, serial, hash_name)

    def ask(self, *cert_ids, nonce=None):
        request = x509_ocsp.build_request(list(cert_ids), nonce=nonce)
        return request, self.responder.respond(request)


@pytest.fixture
def sub_ca(ca_keypair_factory, ca_keypair):
    return ca_keypair_factory(
        key_type='ec', subject='CN=Sub One,O=IPA.TEST',
        issuer_key=ca_keypair.private_key,
        issuer_cert=ca_keypair.certificate, serial=(1 << 127) | 0x5B1)


@pytest.fixture
def make_env(ipaca_conn, ipaca_config_factory, ca_keypair, sub_ca):
    def make(ocsp=None, ca=None):
        sections = {}
        if ocsp:
            sections['ocsp'] = ocsp
        config = ipaca_config_factory(sections=sections, **(ca or {}))
        return OCSPEnv(config, ipaca_conn, ca_keypair, sub_ca,
                       clock_mod.FixedClock(FIXED_NOW))
    return make


@pytest.fixture
def env(make_env):
    return make_env()


def _load(response_der):
    resp = crypto_ocsp.load_der_ocsp_response(response_der)
    assert resp.response_status == \
        crypto_ocsp.OCSPResponseStatus.SUCCESSFUL
    return resp


def _statuses(resp):
    return [_STATUS[r.certificate_status] for r in resp.responses]


def _ders(certs):
    return [c.public_bytes(serialization.Encoding.DER) for c in certs]


# ---------------------------------------------------------------------------
# statuses
# ---------------------------------------------------------------------------

def test_status_matrix(env):
    """good / revoked (revokedOn, no reason) / unknown like Dogtag."""
    revoked_on = FIXED_NOW - datetime.timedelta(hours=2)
    for serial in range(0x101, 0x107):
        env.issue(serial)
    # revInfo date and revokedOn differ: OCSP reports revokedOn
    env.revoke(0x102, 1, when=revoked_on - datetime.timedelta(hours=5),
               revoked_on=revoked_on)
    env.revoke(0x103, constants.REASON_CERTIFICATE_HOLD, revoked_on)
    env.revoke(0x104, 0, revoked_on)
    env.certs.set_status(0x104, constants.CERT_STATUS_REVOKED_EXPIRED,
                         expected=constants.CERT_STATUS_REVOKED)
    env.certs.set_status(0x105, constants.CERT_STATUS_EXPIRED,
                         expected=constants.CERT_STATUS_VALID)
    env.certs.set_status(0x106, constants.CERT_STATUS_INVALID,
                         expected=constants.CERT_STATUS_VALID)
    ids = [env.cert_id(s) for s in range(0x101, 0x108)]
    request, response = env.ask(*ids, nonce=b'\x42' * 16)
    resp = _load(response)
    assert _statuses(resp) == ['good', 'revoked', 'revoked', 'revoked',
                               'unknown', 'unknown', 'unknown']
    singles = list(resp.responses)
    assert [s.serial_number for s in singles] == list(range(0x101, 0x108))
    for single in singles:
        assert single.this_update_utc == FIXED_NOW
        assert single.next_update_utc is None
        assert single.revocation_reason is None
        assert single.hash_algorithm.name == 'sha1'
    assert singles[1].revocation_time_utc == revoked_on
    assert singles[2].revocation_time_utc == revoked_on
    # responder: delegated OCSP certificate, byKey, chain OCSP + CA
    assert resp.produced_at_utc == FIXED_NOW
    assert resp.responder_name is None
    assert resp.responder_key_hash == \
        x509_ocsp.responder_key_hash(env.ocsp_der)
    assert _ders(resp.certificates) == [env.ocsp_der, env.ca.der]
    assert resp.signature_hash_algorithm.name == 'sha256'
    verify.verify_signature(env.ocsp_key.public_key(), resp.signature,
                            resp.tbs_response_bytes, 'SHA256withRSA')
    # the nonce extension is copied verbatim
    parsed = x509_ocsp.parse_request(request)
    assert parsed.nonce_extension in resp.tbs_response_bytes
    assert resp.extensions.get_extension_for_class(
        x509.OCSPNonce).value.nonce == b'\x42' * 16
    # every CertID is echoed with its exact DER
    for cert_id in ids:
        assert cert_id in resp.tbs_response_bytes


@pytest.mark.parametrize('hash_name', ['sha1', 'sha224', 'sha256',
                                       'sha384', 'sha512'])
def test_hash_algorithms(env, hash_name):
    env.issue(0x201)
    _request, response = env.ask(env.cert_id(0x201, hash_name=hash_name))
    resp = _load(response)
    assert _statuses(resp) == ['good']
    assert next(iter(resp.responses)).hash_algorithm.name == hash_name


def _raw_cert_id(hash_oid, name_hash, key_hash, serial):
    return der.encode_sequence([
        der.encode_sequence([der.encode_oid(hash_oid), der.encode_null()]),
        der.encode_octet_string(name_hash), der.encode_octet_string(key_hash),
        der.encode_integer(serial)])


def test_unsupported_and_mismatched_hashes(env):
    env.issue(0x301)
    name_der = codec.cert_name_ders(env.ca.der)[1]
    md5 = _raw_cert_id(algorithms.HASH_OIDS['md5'],
                       hashlib.md5(name_der).digest(), b'\x00' * 16, 0x301)
    unknown_alg = _raw_cert_id('1.2.3.4', b'\x01' * 20, b'\x02' * 20, 0x301)
    good = env.cert_id(0x301)
    parts = der.split_sequence(good)
    wrong_key = der.encode_sequence(parts[:2] + [
        der.encode_octet_string(b'\x00' * 20), parts[3]])
    wrong_name = der.encode_sequence([parts[0],
                                      der.encode_octet_string(b'\x00' * 20)]
                                     + parts[2:])
    _request, response = env.ask(good, md5, unknown_alg, wrong_key,
                                 wrong_name)
    assert _statuses(_load(response)) == ['good', 'unknown', 'unknown',
                                          'unknown', 'unknown']


# ---------------------------------------------------------------------------
# per-CA responders (CAEngine.validate dispatch)
# ---------------------------------------------------------------------------

def test_lwca_signs_its_own_responses(env):
    env.issue(0x401, issuer=env.sub)
    env.issue(0x402, issuer=env.sub)
    env.revoke(0x402, constants.REASON_CESSATION_OF_OPERATION)
    env.issue(0x403)
    _request, response = env.ask(env.cert_id(0x401, env.sub.der),
                                 env.cert_id(0x402, env.sub.der),
                                 env.cert_id(0x403))
    resp = _load(response)
    # the first CertID selects the LWCA; the host CA's certificate is not
    # answered by it
    assert _statuses(resp) == ['good', 'revoked', 'unknown']
    assert resp.responder_key_hash == \
        x509_ocsp.responder_key_hash(env.sub.der)
    assert _ders(resp.certificates) == [env.sub.der, env.ca.der]
    assert resp.signature_hash_algorithm.name == 'sha256'
    assert isinstance(env.sub.public_key, ec.EllipticCurvePublicKey)
    verify.verify_signature(env.sub.public_key, resp.signature,
                            resp.tbs_response_bytes, 'SHA256withEC')
    assert env.lwca.signer_calls == ['SHA256withEC']
    # host CA first: the host OCSP certificate answers, LWCA -> unknown
    _request, response = env.ask(env.cert_id(0x403),
                                 env.cert_id(0x401, env.sub.der))
    resp = _load(response)
    assert _statuses(resp) == ['good', 'unknown']
    assert resp.responder_key_hash == \
        x509_ocsp.responder_key_hash(env.ocsp_der)


def test_lwca_signing_certificate_is_answered_by_host(env):
    store_certificate(env.runtime, env.sub.der, profile_id='caCACert')
    serial = env.sub.certificate.serial_number
    _request, response = env.ask(env.cert_id(serial))
    resp = _load(response)
    assert _statuses(resp) == ['good']
    assert resp.responder_key_hash == \
        x509_ocsp.responder_key_hash(env.ocsp_der)
    env.revoke(serial, 0)
    _request, response = env.ask(env.cert_id(serial))
    assert _statuses(_load(response)) == ['revoked']


def test_serial_of_another_issuer_is_unknown(env):
    """Hardening: the host CA does not vouch for an LWCA certificate
    asked with the host CA's hashes (Dogtag looks up the serial only)."""
    env.issue(0x501, issuer=env.sub)
    _request, response = env.ask(env.cert_id(0x501))
    resp = _load(response)
    assert _statuses(resp) == ['unknown']
    assert resp.responder_key_hash == \
        x509_ocsp.responder_key_hash(env.ocsp_der)


def test_lwca_not_usable_gives_internal_error(env):
    env.issue(0x601, issuer=env.sub)
    request = x509_ocsp.build_request([env.cert_id(0x601, env.sub.der)])
    env.lwca.enabled = False
    assert env.responder.respond(request) == INTERNAL_ERROR
    env.lwca.enabled = True
    env.lwca.ready = False
    assert env.responder.respond(request) == INTERNAL_ERROR
    env.lwca.ready = True
    assert _statuses(_load(env.responder.respond(request))) == ['good']


def test_missing_ocsp_signing_certificate(env):
    env.issue(0x701)
    env.token.delete_certificate(constants.OCSP_SIGNING_NICKNAME)
    _request, response = env.ask(env.cert_id(0x701))
    assert response == INTERNAL_ERROR


# ---------------------------------------------------------------------------
# options
# ---------------------------------------------------------------------------

def test_by_name_next_update_and_algorithm(make_env):
    env = make_env(ocsp={'responder_id': 'by_name',
                         'include_next_update': 'true',
                         'next_update': '1h',
                         'signing_algorithm': 'SHA384withRSA'})
    env.issue(0x801)
    _request, response = env.ask(env.cert_id(0x801))
    resp = _load(response)
    assert resp.responder_key_hash is None
    assert resp.responder_name == x509.load_der_x509_certificate(
        env.ocsp_der).subject
    single = next(iter(resp.responses))
    assert single.next_update_utc == FIXED_NOW + datetime.timedelta(hours=1)
    assert resp.signature_hash_algorithm.name == 'sha384'
    # next_update 0 keeps Dogtag's behaviour (no nextUpdate)
    env = make_env(ocsp={'include_next_update': 'true'})
    _request, response = env.ask(env.cert_id(0x801))
    assert next(iter(_load(response).responses)).next_update_utc is None


def test_nonce_handling(env):
    env.issue(0x901)
    request, response = env.ask(env.cert_id(0x901), nonce=b'\x07' * 32)
    resp = _load(response)
    assert resp.extensions.get_extension_for_class(
        x509.OCSPNonce).value.nonce == b'\x07' * 32
    _request, response = env.ask(env.cert_id(0x901))
    assert len(_load(response).extensions) == 0
    _request, response = env.ask(env.cert_id(0x901), nonce=b'\x07' * 33)
    assert response == MALFORMED


@pytest.mark.parametrize('payload', [
    b'', b'\x00', b'garbage', b'\x30\x00', b'\x30\x80\x00\x00',
    b'\x30\x04\x30\x02\x30\x00',     # empty requestList
    'not bytes', None,
])
def test_malformed_requests(env, payload):
    assert env.responder.respond(payload) == MALFORMED


def _loud(caplog):
    return [(r.levelname, r.getMessage()) for r in caplog.records
            if r.levelno > logging.DEBUG or r.exc_info]


@pytest.mark.parametrize('name', sorted(HOSTILE_REQUESTS))
def test_hostile_requests(env, caplog, name):
    """Requests on which pyasn1 raised RecursionError, OverflowError or
    AttributeError are malformedRequest, logged at debug only: no
    internalError, no traceback per unauthenticated request (SEC2-2)."""
    caplog.set_level(logging.DEBUG)
    assert env.responder.respond(HOSTILE_REQUESTS[name]) == MALFORMED
    text = base64.b64encode(HOSTILE_REQUESTS[name]).decode('ascii')
    assert env.responder.respond_get(text) == MALFORMED
    assert _loud(caplog) == []


def test_out_of_range_serials(env, monkeypatch, caplog):
    """CertID serials no certificate can carry are answered ``unknown``
    without a repository read, like Dogtag (oracle: -1, 0, 2**160 and a
    200-octet INTEGER), instead of internalError (SEC2-2)."""
    env.issue(0x1201)
    real_get = env.certs.get
    looked_up = []

    def get(serial):
        looked_up.append(serial)
        return real_get(serial)

    monkeypatch.setattr(env.certs, 'get', get)
    caplog.set_level(logging.DEBUG)
    for serial in (-1, 0, -(1 << 200), 1 << 160, (1 << 1600) - 1):
        cert_id = env.cert_id(serial)
        del looked_up[:]
        # first CertID (dispatch) and a later one
        for ids in ((cert_id, env.cert_id(0x1201)),
                    (env.cert_id(0x1201), cert_id)):
            _request, response = env.ask(*ids)
            resp = _load(response)
            assert _statuses(resp) == [
                'unknown' if i == cert_id else 'good' for i in ids]
            for i in ids:
                assert i in resp.tbs_response_bytes
        assert looked_up == [0x1201, 0x1201], serial
    assert _loud(caplog) == []
    # the largest storable serial is still looked up
    del looked_up[:]
    _request, response = env.ask(env.cert_id((1 << 160) - 1))
    assert _statuses(_load(response)) == ['unknown']
    assert looked_up and set(looked_up) == {(1 << 160) - 1}


def test_request_limits(make_env):
    env = make_env(ocsp={'max_cert_ids': '3', 'max_request_size': '400'})
    ids = [env.cert_id(0xA00 + i) for i in range(4)]
    assert env.responder.respond(x509_ocsp.build_request(ids[:3]))[:5] != \
        MALFORMED
    assert env.responder.respond(x509_ocsp.build_request(ids)) == MALFORMED
    big = x509_ocsp.build_request(ids[:3], nonce=b'\x01' * 32)
    assert len(big) <= 400
    assert _load(env.responder.respond(big))
    assert env.responder.respond(big + b'\x00' * (401 - len(big))) == \
        MALFORMED


def test_reject_algorithms(make_env):
    env = make_env(ocsp={'reject_algorithms': 'MD5, SHA-1'})
    env.issue(0xB01)
    _request, response = env.ask(env.cert_id(0xB01))
    assert response == MALFORMED
    _request, response = env.ask(env.cert_id(0xB01, hash_name='sha256'))
    assert _statuses(_load(response)) == ['good']
    env = make_env(ocsp={'reject_algorithms': 'sha256'})
    _request, response = env.ask(env.cert_id(0xB01),
                                 env.cert_id(0xB01, hash_name='sha256'))
    assert response == MALFORMED


def test_disabled(make_env):
    env = make_env(ocsp={'enabled': 'false'})
    request = x509_ocsp.build_request([env.cert_id(1)])
    assert env.responder.respond(request) == UNAUTHORIZED
    assert env.responder.respond_get(
        base64.b64encode(request).decode()) == UNAUTHORIZED


def test_try_later(make_env):
    env = make_env(ocsp={'max_concurrent': '1', 'queue_timeout': '0'})
    env.issue(0xC01)
    request = x509_ocsp.build_request([env.cert_id(0xC01)])
    assert env.responder._slots.acquire(blocking=False)
    try:
        assert env.responder.respond(request) == TRY_LATER
    finally:
        env.responder._slots.release()
    assert _statuses(_load(env.responder.respond(request))) == ['good']


def test_burst_waits_for_a_slot(make_env):
    """T9-F1: a request that finds every slot busy waits up to [ocsp]
    queue_timeout instead of answering tryLater at once."""
    env = make_env(ocsp={'max_concurrent': '1', 'queue_timeout': '5'})
    env.issue(0xC02)
    request = x509_ocsp.build_request([env.cert_id(0xC02)])
    assert env.responder._slots.acquire(blocking=False)
    releaser = threading.Timer(0.3, env.responder._slots.release)
    releaser.start()
    try:
        start = time.monotonic()
        response = env.responder.respond(request)
        waited = time.monotonic() - start
    finally:
        releaser.join()
    assert _statuses(_load(response)) == ['good']
    assert waited >= 0.2
    # still bounded: a slot that is not freed in time gives tryLater
    env = make_env(ocsp={'max_concurrent': '1', 'queue_timeout': '1'})
    assert env.responder._slots.acquire(blocking=False)
    try:
        start = time.monotonic()
        assert env.responder.respond(request) == TRY_LATER
        assert 0.9 <= time.monotonic() - start < 5
    finally:
        env.responder._slots.release()


def test_default_slots_cover_the_wsgi_threads(make_env):
    env = make_env()
    assert env.runtime.config.ocsp.max_concurrent >= 16
    assert env.runtime.config.ocsp.queue_timeout > 0


def test_storage_errors(env, monkeypatch):
    env.issue(0xD01)
    env.issue(0xD02)
    real_get = env.certs.get

    def failing_get(serial):
        if serial == 0xD02:
            raise errors.StorageUnavailable("LDAP down")
        return real_get(serial)

    monkeypatch.setattr(env.certs, 'get', failing_get)
    # an error while reading a later CertID -> unknown for that entry
    _request, response = env.ask(env.cert_id(0xD01), env.cert_id(0xD02))
    assert _statuses(_load(response)) == ['good', 'unknown']
    # an error during the dispatch -> internalError (Dogtag)
    _request, response = env.ask(env.cert_id(0xD02), env.cert_id(0xD01))
    assert response == INTERNAL_ERROR


def test_response_cache(make_env):
    env = make_env(ocsp={'cache_ttl': '60', 'cache_size': '1'})
    env.issue(0xE01)
    env.issue(0xE02)
    request = x509_ocsp.build_request([env.cert_id(0xE01)])
    first = env.responder.respond(request)
    env.revoke(0xE01)
    env.clock.advance(5)
    # requests without a nonce are served from the cache ...
    assert env.responder.respond(request) == first
    # ... requests with a nonce never are
    _request, fresh = env.ask(env.cert_id(0xE01), nonce=b'\x01' * 8)
    assert _statuses(_load(fresh)) == ['revoked']
    # the cache is bounded (cache_size=1): another request evicts it
    other = x509_ocsp.build_request([env.cert_id(0xE02)])
    env.responder.respond(other)
    assert _statuses(_load(env.responder.respond(request))) == ['revoked']


# ---------------------------------------------------------------------------
# GET
# ---------------------------------------------------------------------------

def _request_with_slash(env):
    """A request whose base64 contains '/' and '+' (nonce search)."""
    for i in range(256):
        request = x509_ocsp.build_request([env.cert_id(0xF01)],
                                          nonce=bytes([i]) * 16)
        text = base64.b64encode(request).decode()
        if '/' in text and '+' in text:
            return request, text
    raise AssertionError("no suitable nonce")


def test_get_forms(env):
    env.issue(0xF01)
    request, text = _request_with_slash(env)
    expected = env.responder.respond(request)
    assert _statuses(_load(expected)) == ['good']
    forms = [
        text,                                       # raw, like openssl
        '/' + text,                                 # leading slash
        urllib.parse.quote(text, safe=''),           # %2F %2B %3D
        text.rstrip('='),                           # missing padding
        text.replace('+', '-').replace('/', '_'),   # URL-safe alphabet
        text + '?ignored=1',                        # query string
        text.encode('ascii'),                       # bytes
    ]
    for form in forms:
        assert env.responder.respond_get(form) == expected, form


@pytest.mark.parametrize('tail', [
    '', '/', '%%%', 'A', 'not*base64', '%FF%FE', b'\xff\xfe', 42,
])
def test_get_malformed(env, tail):
    assert env.responder.respond_get(tail) == MALFORMED


def test_get_length_limit(make_env):
    env = make_env(ocsp={'max_request_size': '300'})
    limit = ocsp_mod.get_request_limit(300)
    assert limit == 404
    assert env.responder.respond_get('M' * (limit + 1)) == MALFORMED
    assert env.responder.respond_get('%41' * limit) == MALFORMED
    # within the limit but the decoded request is larger than 300 bytes
    assert env.responder.respond_get(base64.b64encode(
        b'\x30' * 301).decode()) == MALFORMED


# ---------------------------------------------------------------------------
# interoperability
# ---------------------------------------------------------------------------

def test_openssl_verifies_responses(env, ca_tmpdir):
    env.issue(0x1001)
    env.issue(0x1002)
    env.revoke(0x1002, 1)
    env.issue(0x1003, issuer=env.sub)
    ca_pem = pem_file(ca_tmpdir, 'ca.pem', env.ca.der)
    cases = [
        ([env.cert_id(0x1001), env.cert_id(0x1002, hash_name='sha256')],
         [b'Cert Status: good', b'Cert Status: revoked']),
        ([env.cert_id(0x1003, env.sub.der)], [b'Cert Status: good']),
    ]
    for index, (ids, expected) in enumerate(cases):
        request, response = env.ask(*ids, nonce=bytes([index + 1]) * 16)
        req_path = os.path.join(ca_tmpdir, 'req%d.der' % index)
        resp_path = os.path.join(ca_tmpdir, 'resp%d.der' % index)
        with open(req_path, 'wb') as f:
            f.write(request)
        with open(resp_path, 'wb') as f:
            f.write(response)
        result = openssl('ocsp', '-reqin', req_path, '-respin', resp_path,
                         '-CAfile', ca_pem, '-resp_text', '-attime',
                         str(int(FIXED_NOW.timestamp())))
        output = result.stdout + result.stderr
        assert b'Response verify OK' in output, output
        for item in expected:
            assert item in output


def test_constructor_reads_configuration(make_env):
    env = make_env(ocsp={'reject_algorithms': 'SHA_256, md-5'})
    assert env.responder._rejected == frozenset(('sha256', 'md5'))
    assert env.responder._cache is None
    assert ocsp_mod.DIGEST_NAMES['1.3.14.3.2.26'] == 'SHA-1'


def test_cache_headers(make_env):
    env = make_env()
    env.issue(0x1101)
    _request, response = env.ask(env.cert_id(0x1101))
    # Dogtag sends no caching headers (default)
    assert env.responder.cache_headers(response) == []
    env = make_env(ocsp={'http_cache_headers': 'true'})
    _request, response = env.ask(env.cert_id(0x1101))
    headers = dict(env.responder.cache_headers(response))
    assert headers['Last-Modified'] == 'Fri, 23 Oct 2026 12:00:00 GMT'
    assert headers['ETag'].startswith('"') and len(headers['ETag']) == 66
    assert 'Expires' not in headers and 'Cache-Control' not in headers
    assert env.responder.cache_headers(MALFORMED) == []
    assert env.responder.cache_headers(b'garbage') == []
    env = make_env(ocsp={'http_cache_headers': 'true',
                         'include_next_update': 'true',
                         'next_update': '10m'})
    _request, response = env.ask(env.cert_id(0x1101))
    env.clock.advance(60)
    headers = dict(env.responder.cache_headers(response))
    assert headers['Expires'] == 'Fri, 23 Oct 2026 12:10:00 GMT'
    assert headers['Cache-Control'] == \
        'max-age=540, public, no-transform, must-revalidate'
