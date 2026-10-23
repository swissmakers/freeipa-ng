#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of ``ipaserver.ca.acme.protocol`` (JWS/JWK, nonces, directory,
problem documents; ``doc/ng/ca-design.md`` 9.7, 10.6, 17.2).

JWS vectors are signed here with jwcrypto; the golden vectors are the
real exchanges of the oracle capture (``data/golden/acme``).
"""

import base64
import datetime
import hashlib
import http.client
import json
import os
import ssl
import threading
import urllib.parse

import pytest

from cryptography import x509
from jwcrypto import jwk as jwcrypto_jwk
from jwcrypto import jws as jwcrypto_jws

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.acme import protocol

UTC = datetime.timezone.utc
BASE = 'https://ca1.ipa.test/acme'
GOLDEN_BASE = 'https://dogtag1.ipa.test/acme'
ACCOUNT_ID = '4EcEl0HBhX4kAC4BqBBlMG57OwsGRocmJegjRPaj3Ag'
NONCE = 'GovKVmJRWIp4Y_90CF6YSw'

# RFC 7638 section 3.1 example key and thumbprint
RFC7638_KEY = {
    'kty': 'RSA',
    'n': ('0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86'
          'zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5J'
          'sGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMi'
          'cAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt'
          '-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-cs'
          'FCur-kEgU8awapJzKnqDKgw'),
    'e': 'AQAB',
    'alg': 'RS256',
    'kid': '2011-04-29',
}
RFC7638_THUMBPRINT = 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs'


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


@pytest.fixture(scope='module')
def keys():
    """Private jwcrypto keys of every supported type (module cached)."""
    return {
        'rsa': jwcrypto_jwk.JWK.generate(kty='RSA', size=2048),
        'p256': jwcrypto_jwk.JWK.generate(kty='EC', crv='P-256'),
        'p384': jwcrypto_jwk.JWK.generate(kty='EC', crv='P-384'),
        'p521': jwcrypto_jwk.JWK.generate(kty='EC', crv='P-521'),
        'ed25519': jwcrypto_jwk.JWK.generate(kty='OKP', crv='Ed25519'),
    }


def public(key):
    return json.loads(key.export_public())


def make_jws(key, alg='ES256', header=None, payload=b'{}', jwk=True,
             kid=None, nonce=NONCE, url=BASE + '/new-account',
             header_text=None, outer=None):
    """Sign a flattened JWS with jwcrypto (independent of protocol.py)."""
    if header is None:
        header = {'alg': alg, 'nonce': nonce, 'url': url}
        if kid is not None:
            header['kid'] = kid
        elif jwk:
            header['jwk'] = public(key)
    if header_text is None:
        header_text = json.dumps(header)
    if isinstance(payload, dict):
        payload = json.dumps(payload).encode('utf-8')
    signed = jwcrypto_jws.JWSCore(alg, key, header_text, payload).sign()
    body = {'protected': signed['protected'],
            'payload': signed['payload'].decode('ascii'),
            'signature': signed['signature']}
    if outer:
        body.update(outer)
    return json.dumps(body).encode('utf-8')


def raw_jws(protected, payload='e30', signature='AAAA', **extra):
    body = {'protected': protected, 'payload': payload,
            'signature': signature}
    body.update(extra)
    return json.dumps(body).encode('utf-8')


def header_b64(header):
    return b64(json.dumps(header).encode('utf-8'))


GOOD_HEADER = {'alg': 'ES256', 'nonce': NONCE, 'url': BASE + '/new-order',
               'kid': BASE + '/acct/' + ACCOUNT_ID}


# ---------------------------------------------------------------------------
# base64url
# ---------------------------------------------------------------------------

class TestBase64URL:
    @pytest.mark.parametrize('data, text', [
        (b'', ''),
        (b'\x00', 'AA'),
        (b'\xff\xfe', '__4'),
        (b'\xfb\xff', '-_8'),
        (b'abc', 'YWJj'),
    ])
    def test_round_trip(self, data, text):
        assert protocol.b64url_encode(data) == text
        assert protocol.b64url_decode(text) == data

    def test_encode_accepts_bytes_like(self):
        assert protocol.b64url_encode(bytearray(b'\x00')) == 'AA'
        assert protocol.b64url_encode(memoryview(b'\x00')) == 'AA'

    @pytest.mark.parametrize('value', ['text', None, 1])
    def test_encode_rejects_non_bytes(self, value):
        with pytest.raises(errors.CAValueError):
            protocol.b64url_encode(value)

    @pytest.mark.parametrize('text', [
        'AA==',     # padding
        'A',        # impossible length
        'AB',       # non-canonical trailing bits
        'YWJ',      # non-canonical (would be YWI)
        'a+b/',     # standard alphabet
        ' AA',      # white space
        'AA\n',
        'A A',
        'äAA',
    ])
    def test_decode_is_strict(self, text):
        with pytest.raises(errors.Malformed):
            protocol.b64url_decode(text)

    def test_decode_bytes_and_types(self):
        assert protocol.b64url_decode(b'AA') == b'\x00'
        with pytest.raises(errors.Malformed):
            protocol.b64url_decode(b'\xff')
        with pytest.raises(errors.Malformed):
            protocol.b64url_decode(None)


# ---------------------------------------------------------------------------
# parse_jws
# ---------------------------------------------------------------------------

class TestParseJWS:
    def test_new_account(self, keys):
        body = make_jws(keys['p256'], payload={'termsOfServiceAgreed':
                                               True})
        msg = protocol.parse_jws(body, 65536)
        assert msg.algorithm == 'ES256'
        assert msg.nonce == NONCE
        assert msg.url == BASE + '/new-account'
        assert msg.jwk == public(keys['p256'])
        assert msg.kid is None
        assert msg.json_payload() == {'termsOfServiceAgreed': True}
        assert not msg.is_post_as_get
        outer = json.loads(body)
        assert msg.signature_input == (
            outer['protected'] + '.' + outer['payload']).encode('ascii')
        assert msg.raw == outer
        assert NONCE not in repr(msg)

    def test_post_as_get(self, keys):
        body = make_jws(keys['p256'], payload=b'',
                        kid=BASE + '/acct/' + ACCOUNT_ID,
                        url=BASE + '/order/abcdefghij')
        msg = protocol.parse_jws(body, 65536)
        assert msg.payload == b''
        assert msg.is_post_as_get
        assert msg.json_payload() is None
        assert msg.kid == BASE + '/acct/' + ACCOUNT_ID
        assert msg.jwk is None

    def test_accepts_str_and_bytearray(self, keys):
        body = make_jws(keys['p256'])
        assert protocol.parse_jws(body.decode('ascii'), 65536).jwk
        assert protocol.parse_jws(bytearray(body), 65536).jwk

    @pytest.mark.parametrize('payload', [b'[]', b'"x"', b'1', b'nul'])
    def test_json_payload_must_be_object(self, keys, payload):
        msg = protocol.parse_jws(make_jws(keys['p256'], payload=payload),
                                 65536)
        with pytest.raises(errors.Malformed):
            msg.json_payload()

    def test_json_payload_duplicate_member(self, keys):
        msg = protocol.parse_jws(
            make_jws(keys['p256'], payload=b'{"csr": "a", "csr": "b"}'),
            65536)
        with pytest.raises(errors.Malformed, match='more than once'):
            msg.json_payload()

    def test_size_bound(self, keys):
        body = make_jws(keys['p256'])
        with pytest.raises(errors.Malformed) as e:
            protocol.parse_jws(body, len(body) - 1)
        assert e.value.status == 413
        assert protocol.parse_jws(body, len(body)).jwk

    @pytest.mark.parametrize('max_size', [0, -1, True, '64K', None])
    def test_invalid_max_size(self, max_size):
        with pytest.raises(errors.CAValueError):
            protocol.parse_jws(b'{}', max_size)

    def test_body_type(self):
        with pytest.raises(errors.CAValueError):
            protocol.parse_jws({'protected': ''}, 100)

    @pytest.mark.parametrize('body', [
        b'', b'   ', b'not json', b'[]', b'"jws"', b'{"protected": 1}',
        b'\xff\xfe{}', b'{"a": NaN}',
        b'{"protected": "e30", "payload": "", "signature": "AAAA", '
        b'"protected": "e30"}',
    ])
    def test_malformed_bodies(self, body):
        with pytest.raises(errors.Malformed):
            protocol.parse_jws(body, 65536)

    def test_compact_serialization_rejected(self):
        with pytest.raises(errors.Malformed):
            protocol.parse_jws(b'eyJhbGciOiJFUzI1NiJ9.e30.AAAA', 65536)

    def test_general_serialization_rejected(self):
        body = json.dumps({'payload': 'e30', 'signatures': [
            {'protected': header_b64(GOOD_HEADER), 'signature': 'AAAA'}]})
        with pytest.raises(errors.Malformed, match='general'):
            protocol.parse_jws(body.encode(), 65536)

    def test_unprotected_header_rejected(self):
        body = raw_jws(header_b64(GOOD_HEADER), header={'kid': 'x'})
        with pytest.raises(errors.Malformed, match='unprotected'):
            protocol.parse_jws(body, 65536)

    @pytest.mark.parametrize('member', ['protected', 'payload',
                                        'signature'])
    def test_missing_member(self, member):
        body = json.loads(raw_jws(header_b64(GOOD_HEADER)))
        del body[member]
        with pytest.raises(errors.Malformed, match=member):
            protocol.parse_jws(json.dumps(body).encode(), 65536)

    def test_deep_nesting(self):
        body = b'[' * 50000 + b']' * 50000
        with pytest.raises(errors.Malformed):
            protocol.parse_jws(body, 200000)

    @pytest.mark.parametrize('protected', [
        'not base64!', 'e30=', b64(b'not json'), b64(b'[]'),
        b64(b'\xff\xfe'),
        b64(b'{"alg": "ES256", "alg": "RS256", "nonce": "x", "url": "u", '
            b'"kid": "k"}'),
    ])
    def test_bad_protected_header(self, protected):
        with pytest.raises(errors.Malformed):
            protocol.parse_jws(raw_jws(protected), 65536)

    @pytest.mark.parametrize('alg', ['none', 'None', 'HS256', 'HS512',
                                     'PS256', 'ES256K', 'RS1', 'Ed25519',
                                     'es256'])
    def test_unsupported_algorithms(self, alg):
        header = dict(GOOD_HEADER, alg=alg)
        with pytest.raises(errors.BadSignatureAlgorithm) as e:
            protocol.parse_jws(raw_jws(header_b64(header)), 65536)
        document = protocol.problem_document(e.value)
        assert document['type'] == \
            'urn:ietf:params:acme:error:badSignatureAlgorithm'
        assert document['algorithms'] == list(
            protocol.ALLOWED_JWS_ALGORITHMS)

    @pytest.mark.parametrize('alg', [None, '', 7])
    def test_missing_algorithm(self, alg):
        header = dict(GOOD_HEADER)
        if alg is None:
            del header['alg']
        else:
            header['alg'] = alg
        with pytest.raises(errors.Malformed):
            protocol.parse_jws(raw_jws(header_b64(header)), 65536)

    @pytest.mark.parametrize('name, value', [
        ('crit', ['b64']), ('b64', False), ('b64', True)])
    def test_unsupported_header_parameters(self, name, value):
        header = dict(GOOD_HEADER)
        header[name] = value
        with pytest.raises(errors.Malformed, match=name):
            protocol.parse_jws(raw_jws(header_b64(header)), 65536)

    @pytest.mark.parametrize('nonce', [None, '', 5, ['x']])
    def test_missing_or_bad_nonce(self, nonce):
        header = dict(GOOD_HEADER)
        if nonce is None:
            del header['nonce']
        else:
            header['nonce'] = nonce
        with pytest.raises(errors.BadNonce):
            protocol.parse_jws(raw_jws(header_b64(header)), 65536)

    @pytest.mark.parametrize('url', [None, '', 5, 'https://ca1/ä',
                                     'https://ca1/a\nb', 'x' * 3000])
    def test_missing_or_bad_url(self, url):
        header = dict(GOOD_HEADER)
        if url is None:
            del header['url']
        else:
            header['url'] = url
        with pytest.raises(errors.Malformed):
            protocol.parse_jws(raw_jws(header_b64(header)), 65536)

    def test_jwk_and_kid_are_exclusive(self, keys):
        both = dict(GOOD_HEADER, jwk=public(keys['p256']))
        with pytest.raises(errors.Malformed, match='exactly one'):
            protocol.parse_jws(raw_jws(header_b64(both)), 65536)
        neither = dict(GOOD_HEADER)
        del neither['kid']
        with pytest.raises(errors.Malformed, match='exactly one'):
            protocol.parse_jws(raw_jws(header_b64(neither)), 65536)

    @pytest.mark.parametrize('name, value', [
        ('jwk', 'not an object'), ('jwk', ['x']), ('kid', 5),
        ('kid', ''), ('kid', {'a': 1})])
    def test_bad_key_reference(self, name, value):
        header = dict(GOOD_HEADER)
        del header['kid']
        header[name] = value
        with pytest.raises(errors.Malformed):
            protocol.parse_jws(raw_jws(header_b64(header)), 65536)

    @pytest.mark.parametrize('payload, signature', [
        ('e30=', 'AAAA'), ('e30', ''), ('e30', 'AAAA='), ('e+0', 'AAAA')])
    def test_bad_payload_or_signature(self, payload, signature):
        body = raw_jws(header_b64(GOOD_HEADER), payload=payload,
                       signature=signature)
        with pytest.raises(errors.Malformed):
            protocol.parse_jws(body, 65536)


# ---------------------------------------------------------------------------
# key reference rules
# ---------------------------------------------------------------------------

class TestKeyReference:
    def test_new_account_needs_jwk(self, keys):
        with_jwk = protocol.parse_jws(make_jws(keys['p256']), 65536)
        with_kid = protocol.parse_jws(
            make_jws(keys['p256'], kid=BASE + '/acct/' + ACCOUNT_ID),
            65536)
        protocol.check_key_reference(with_jwk, 'new-account')
        with pytest.raises(errors.Malformed, match='jwk'):
            protocol.check_key_reference(with_kid, 'new-account')

    @pytest.mark.parametrize('endpoint', sorted(
        protocol.JWS_ENDPOINTS - {'new-account', 'revoke-cert'}))
    def test_other_endpoints_need_kid(self, keys, endpoint):
        with_jwk = protocol.parse_jws(make_jws(keys['p256']), 65536)
        with_kid = protocol.parse_jws(
            make_jws(keys['p256'], kid=BASE + '/acct/' + ACCOUNT_ID),
            65536)
        protocol.check_key_reference(with_kid, endpoint)
        with pytest.raises(errors.Malformed, match='kid'):
            protocol.check_key_reference(with_jwk, endpoint)

    def test_revoke_cert_accepts_both(self, keys):
        for kwargs in ({}, {'kid': BASE + '/acct/' + ACCOUNT_ID}):
            msg = protocol.parse_jws(make_jws(keys['p256'], **kwargs),
                                     65536)
            protocol.check_key_reference(msg, 'revoke-cert')

    def test_invalid_arguments(self, keys):
        msg = protocol.parse_jws(make_jws(keys['p256']), 65536)
        with pytest.raises(errors.CAValueError):
            protocol.check_key_reference(msg, 'key-change')
        with pytest.raises(errors.CAValueError):
            protocol.check_key_reference({}, 'new-account')


# ---------------------------------------------------------------------------
# verify_jws
# ---------------------------------------------------------------------------

SUPPORTED = [
    ('rsa', 'RS256'), ('rsa', 'RS384'), ('rsa', 'RS512'),
    ('p256', 'ES256'), ('p384', 'ES384'), ('p521', 'ES512'),
    ('ed25519', 'EdDSA'),
]


class TestVerifyJWS:
    @pytest.mark.parametrize('name, alg', SUPPORTED)
    def test_valid_signatures(self, keys, name, alg):
        msg = protocol.parse_jws(make_jws(keys[name], alg=alg,
                                          payload={'a': 1}), 65536)
        key = protocol.jwk_from_json(msg.jwk)
        protocol.verify_jws(msg, key)
        # a dict is loaded through jwk_from_json
        protocol.verify_jws(msg, msg.jwk)

    @pytest.mark.parametrize('name, expected', [
        ('rsa', ('RS256', 'RS384', 'RS512')), ('p256', ('ES256',)),
        ('p384', ('ES384',)), ('p521', ('ES512',)),
        ('ed25519', ('EdDSA',))])
    def test_algorithms_for_key(self, keys, name, expected):
        assert protocol.algorithms_for_key(public(keys[name])) == expected
        assert protocol.algorithms_for_key(
            protocol.jwk_from_json(public(keys[name]))) == expected

    def test_algorithms_for_unknown_keys(self):
        assert protocol.algorithms_for_key({'kty': 'oct'}) == ()
        assert protocol.algorithms_for_key({'kty': 'EC',
                                            'crv': 'P-192'}) == ()
        assert protocol.algorithms_for_key({'kty': 'OKP',
                                            'crv': 'Ed448'}) == ()
        with pytest.raises(errors.CAValueError):
            protocol.algorithms_for_key('RSA')

    @pytest.mark.parametrize('signer, header_alg, verifier', [
        ('rsa', 'ES256', 'rsa'),      # alg does not fit the key type
        ('p256', 'ES384', 'p256'),    # wrong hash for the curve
        ('p384', 'ES256', 'p384'),
        ('p521', 'ES384', 'p521'),
        ('ed25519', 'ES256', 'ed25519'),
        ('rsa', 'EdDSA', 'rsa'),
        ('p256', 'RS256', 'p256'),
    ])
    def test_algorithm_must_match_key(self, keys, signer, header_alg,
                                      verifier):
        header = {'alg': header_alg, 'nonce': NONCE,
                  'url': BASE + '/new-order',
                  'kid': BASE + '/acct/' + ACCOUNT_ID}
        body = raw_jws(header_b64(header), signature=b64(b'\x01' * 64))
        msg = protocol.parse_jws(body, 65536)
        with pytest.raises(errors.BadSignatureAlgorithm) as e:
            protocol.verify_jws(msg, protocol.jwk_from_json(
                public(keys[verifier])))
        assert 'algorithms' in protocol.problem_document(e.value)

    @pytest.mark.parametrize('name, alg, ok', [
        ('rsa', 'RS256', True), ('rsa', 'RS384', False),
        ('rsa', 'RS512', False), ('p256', 'ES256', True),
        ('p384', 'ES384', False), ('ed25519', 'EdDSA', False)])
    def test_dogtag_compatible(self, keys, name, alg, ok):
        msg = protocol.parse_jws(make_jws(keys[name], alg=alg), 65536)
        key = protocol.jwk_from_json(msg.jwk)
        if ok:
            protocol.verify_jws(msg, key, dogtag_compatible=True)
        else:
            with pytest.raises(errors.BadSignatureAlgorithm) as e:
                protocol.verify_jws(msg, key, dogtag_compatible=True)
            assert set(protocol.problem_document(e.value)['algorithms']) \
                <= set(protocol.DOGTAG_JWS_ALGORITHMS)

    @pytest.mark.parametrize('name, alg', SUPPORTED)
    def test_tampered_payload(self, keys, name, alg):
        body = json.loads(make_jws(keys[name], alg=alg, payload={'a': 1}))
        body['payload'] = b64(b'{"a": 2}')
        msg = protocol.parse_jws(json.dumps(body).encode(), 65536)
        with pytest.raises(errors.Malformed, match='signature'):
            protocol.verify_jws(msg, protocol.jwk_from_json(msg.jwk))

    def test_tampered_protected_header(self, keys):
        body = json.loads(make_jws(keys['p256']))
        header = json.loads(protocol.b64url_decode(body['protected']))
        header['url'] = BASE + '/new-order'
        body['protected'] = header_b64(header)
        msg = protocol.parse_jws(json.dumps(body).encode(), 65536)
        with pytest.raises(errors.Malformed):
            protocol.verify_jws(msg, protocol.jwk_from_json(msg.jwk))

    def test_signature_of_other_key(self, keys):
        other = jwcrypto_jwk.JWK.generate(kty='EC', crv='P-256')
        msg = protocol.parse_jws(make_jws(other), 65536)
        with pytest.raises(errors.Malformed):
            protocol.verify_jws(msg, protocol.jwk_from_json(
                public(keys['p256'])))

    @pytest.mark.parametrize('name, alg, delta', [
        ('p256', 'ES256', 1), ('p256', 'ES256', -1),
        ('rsa', 'RS256', 1), ('rsa', 'RS256', -1),
        ('ed25519', 'EdDSA', 1)])
    def test_signature_length(self, keys, name, alg, delta):
        body = json.loads(make_jws(keys[name], alg=alg))
        signature = protocol.b64url_decode(body['signature'])
        if delta > 0:
            signature = b'\x00' + signature
        else:
            signature = signature[1:]
        body['signature'] = b64(signature)
        msg = protocol.parse_jws(json.dumps(body).encode(), 65536)
        with pytest.raises(errors.Malformed):
            protocol.verify_jws(msg, protocol.jwk_from_json(msg.jwk))

    def test_der_ecdsa_signature_rejected(self, keys):
        """ES256 signatures are raw r||s, not DER (RFC 7518 3.4)."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        header = {'alg': 'ES256', 'nonce': NONCE,
                  'url': BASE + '/new-account',
                  'jwk': public(keys['p256'])}
        protected = header_b64(header)
        payload = b64(b'{}')
        private = keys['p256'].get_op_key('sign')
        der = private.sign((protected + '.' + payload).encode(),
                           ec.ECDSA(hashes.SHA256()))
        msg = protocol.parse_jws(raw_jws(protected, payload, b64(der)),
                                 65536)
        with pytest.raises(errors.Malformed):
            protocol.verify_jws(msg, protocol.jwk_from_json(msg.jwk))

    def test_key_objects_are_revalidated(self, keys):
        """A jwcrypto key not loaded by jwk_from_json meets the same
        bounds (here: RSA 1024)."""
        weak = jwcrypto_jwk.JWK.generate(kty='RSA', size=1024)
        msg = protocol.parse_jws(make_jws(weak, alg='RS256'), 65536)
        with pytest.raises(errors.BadPublicKey):
            protocol.verify_jws(msg, weak)
        # a private key object is reduced to its public part
        msg = protocol.parse_jws(make_jws(keys['p256']), 65536)
        protocol.verify_jws(msg, keys['p256'])

    def test_invalid_arguments(self, keys):
        with pytest.raises(errors.CAValueError):
            protocol.verify_jws({}, keys['p256'])


def _golden_accounts(golden):
    """account id -> JWK dict from the golden exchanges."""
    accounts = {}
    exchanges = golden.json('acme/acme-exchanges.json')
    for exchange in exchanges:
        jws = exchange['request'].get('jws')
        if jws and 'jwk' in jws['protected']:
            jwk = jws['protected']['jwk']
            accounts[protocol.jwk_thumbprint(jwk)] = jwk
    return accounts


class TestGoldenVectors:
    """Real JWS sent to Dogtag 11.9 by the capture client."""

    def test_every_golden_jws_verifies(self, golden):
        accounts = _golden_accounts(golden)
        exchanges = golden.json('acme/acme-exchanges.json')
        checked = 0
        for exchange in exchanges:
            request = exchange['request']
            if request.get('jws') is None:
                continue
            body = json.dumps(request['body']).encode('utf-8')
            msg = protocol.parse_jws(body, 65536)
            assert msg.protected == request['jws']['protected']
            assert msg.is_post_as_get == request['jws']['post_as_get']
            if not msg.is_post_as_get:
                assert msg.json_payload() == request['jws']['payload']
            if msg.jwk is not None:
                protocol.check_key_reference(msg, 'new-account')
                key = protocol.jwk_from_json(msg.jwk,
                                             dogtag_compatible=True)
            else:
                account_id = protocol.account_id_from_kid(msg.kid)
                key = protocol.jwk_from_json(accounts[account_id])
            protocol.verify_jws(msg, key, dogtag_compatible=True)
            request_url = 'https://dogtag1.ipa.test' + request['path']
            protocol.check_request_url(msg, request_url,
                                       ['dogtag1.ipa.test'])
            checked += 1
        assert checked >= 50

    def test_golden_account_thumbprints(self, golden):
        flows = golden.json('acme/acme-flows.json')
        account = flows['account']
        assert protocol.jwk_thumbprint(account['jwk']) == \
            account['thumbprint']
        assert protocol.account_id_from_kid(account['kid']) == \
            account['thumbprint']

    def test_stored_account_keys(self, golden):
        """``acmeAccountKey`` -> thumbprint == ``acmeAccountId``."""
        records = golden.ldif('ldif/o=ipaca.ldif')
        found = 0
        for _dn, entry in records:
            classes = [v.decode() for v in entry.get('objectClass', [])]
            if 'acmeAccount' not in classes:
                continue
            stored = entry['acmeAccountKey'][0].decode('utf-8')
            account_id = entry['acmeAccountId'][0].decode('ascii')
            key = protocol.jwk_from_json(stored, dogtag_compatible=True)
            assert protocol.jwk_thumbprint(key) == account_id
            assert protocol.jwk_to_json(key) == stored
            found += 1
        assert found == 4

    def test_golden_directory(self, golden):
        capture = golden.json('rest/acme-admin/01-directory-https.json')
        assert protocol.directory(GOLDEN_BASE) == \
            capture['response']['body']

    def test_golden_dns01_digest(self, golden):
        """run1 ec-csr dns-01 challenge validated by Dogtag."""
        flows = golden.json('acme/run1/acme-flows.json')
        jwk = flows['account']['jwk']
        ka = protocol.key_authorization('8EakVIyFhLt4WyLU8Vt2VA', jwk)
        assert ka == '8EakVIyFhLt4WyLU8Vt2VA.' + \
            flows['account']['thumbprint']
        records = dict(golden.ldif('ldif/dns-ipa-ca.ldif'))
        dn = [d for d in records
              if d.startswith('idnsname=_acme-challenge.acme2,')][0]
        assert protocol.dns01_digest(ka).encode('ascii') == \
            records[dn]['tXTRecord'][0]

    @pytest.mark.parametrize('flow, pem', [
        ('dns01', 'acme/dns01-chain.pem'),
        ('http01', 'acme/http01-chain.pem')])
    def test_golden_certificate_ids(self, golden, flow, pem):
        flows = golden.json('acme/acme-flows.json')
        cert_id = flows[flow]['certificate_url'].rsplit('/', 1)[1]
        leaf = x509.load_pem_x509_certificates(golden.read_bytes(pem))[0]
        assert protocol.certificate_id(leaf.serial_number) == cert_id
        assert protocol.serial_from_certificate_id(cert_id) == \
            leaf.serial_number
        assert protocol.cert_url(GOLDEN_BASE, cert_id) == \
            flows[flow]['certificate_url']

    def test_golden_problem_types(self, golden):
        exchanges = golden.json('acme/acme-exchanges.json')
        types = {e['response']['body']['type']
                 for e in exchanges
                 if isinstance(e['response'].get('body'), dict) and
                 str(e['response']['body'].get('type', '')).startswith(
                     'urn:')}
        for urn in types:
            problem = errors.ACMEProblem.from_dict({'type': urn})
            assert problem.type_urn == urn
            assert type(problem) is not errors.ACMEProblem


# ---------------------------------------------------------------------------
# JWK validation and thumbprints
# ---------------------------------------------------------------------------

def _rsa_members(n, e=65537):
    def octets(value):
        return value.to_bytes((value.bit_length() + 7) // 8, 'big')
    return {'kty': 'RSA', 'n': b64(octets(n)), 'e': b64(octets(e))}


class TestJWK:
    @pytest.mark.parametrize('name', ['rsa', 'p256', 'p384', 'p521',
                                      'ed25519'])
    def test_valid_keys(self, keys, name):
        key = protocol.jwk_from_json(public(keys[name]))
        assert isinstance(key, jwcrypto_jwk.JWK)
        assert not key.has_private
        assert protocol.jwk_thumbprint(key) == keys[name].thumbprint()

    def test_descriptive_members_ignored(self, keys):
        params = dict(public(keys['p256']), alg='ES256', use='sig',
                      kid='k1', key_ops=['verify'])
        key = protocol.jwk_from_json(params)
        assert protocol.jwk_thumbprint(key) == keys['p256'].thumbprint()

    def test_json_text(self, keys):
        text = json.dumps(public(keys['p256']))
        assert protocol.jwk_thumbprint(protocol.jwk_from_json(text)) == \
            keys['p256'].thumbprint()
        with pytest.raises(errors.Malformed):
            protocol.jwk_from_json('{"kty": "EC", "kty": "RSA"}')

    @pytest.mark.parametrize('member', sorted(protocol.JWK_PRIVATE_MEMBERS))
    def test_private_members_rejected(self, keys, member):
        params = dict(public(keys['rsa']))
        params[member] = 'AQAB'
        with pytest.raises(errors.BadPublicKey, match='private'):
            protocol.jwk_from_json(params)

    def test_private_key_export_rejected(self, keys):
        params = json.loads(keys['p256'].export_private())
        with pytest.raises(errors.BadPublicKey):
            protocol.jwk_from_json(params)

    @pytest.mark.parametrize('obj', [None, [], 'not json', 5])
    def test_not_an_object(self, obj):
        with pytest.raises((errors.Malformed, errors.BadPublicKey)):
            protocol.jwk_from_json(obj)

    @pytest.mark.parametrize('params', [
        {}, {'kty': 'oct', 'k': None}, {'kty': 'oct'}, {'kty': 'rsa'},
        {'kty': 5}, {'kty': 'EC', 'crv': 'P-192', 'x': 'AA', 'y': 'AA'},
        {'kty': 'EC', 'crv': 'secp256k1', 'x': 'AA', 'y': 'AA'},
        {'kty': 'OKP', 'crv': 'Ed448', 'x': 'AA'},
        {'kty': 'OKP', 'crv': 'X25519', 'x': b64(b'\x01' * 32)},
        {'kty': 'RSA', 'e': 'AQAB'},
        {'kty': 'EC', 'crv': 'P-256', 'x': 'AA'},
    ])
    def test_unsupported_or_incomplete(self, params):
        params = {k: v for k, v in params.items() if v is not None}
        with pytest.raises(errors.BadPublicKey):
            protocol.jwk_from_json(params)

    @pytest.mark.parametrize('name, member', [
        ('rsa', 'crv'), ('rsa', 'x'), ('p256', 'n'), ('p256', 'e'),
        ('ed25519', 'y'), ('ed25519', 'n')])
    def test_foreign_members_rejected(self, keys, name, member):
        params = dict(public(keys[name]))
        params[member] = 'AQAB'
        with pytest.raises(errors.BadPublicKey, match=member):
            protocol.jwk_from_json(params)

    @pytest.mark.parametrize('bits', [1024, 2047, 8193, 16384])
    def test_rsa_size_bounds(self, bits):
        n = (1 << (bits - 1)) | 1
        with pytest.raises(errors.BadPublicKey, match='size'):
            protocol.jwk_from_json(_rsa_members(n))

    def test_rsa_8192_accepted(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        # a structurally valid 8192-bit modulus (product of two primes
        # is not needed for the public checks)
        n = (1 << 8191) | (1 << 100) | 1
        key = protocol.jwk_from_json(_rsa_members(n))
        assert protocol.algorithms_for_key(key)[0] == 'RS256'
        assert isinstance(protocol.jwk_public_key(key), rsa.RSAPublicKey)

    @pytest.mark.parametrize('e', [1, 2, 4, 65536, (1 << 65) + 1])
    def test_rsa_bad_exponent(self, keys, e):
        n = int.from_bytes(protocol.b64url_decode(public(keys['rsa'])['n']),
                           'big')
        with pytest.raises(errors.BadPublicKey, match='exponent'):
            protocol.jwk_from_json(_rsa_members(n, e))

    def test_rsa_even_modulus(self):
        with pytest.raises(errors.BadPublicKey):
            protocol.jwk_from_json(_rsa_members(1 << 2047))

    def test_rsa_bad_base64(self, keys):
        params = dict(public(keys['rsa']), n='not+base64')
        with pytest.raises(errors.BadPublicKey):
            protocol.jwk_from_json(params)

    def test_ec_point_off_curve(self, keys):
        params = dict(public(keys['p256']))
        params['y'] = params['x']
        with pytest.raises(errors.BadPublicKey, match='curve'):
            protocol.jwk_from_json(params)

    def test_ec_coordinate_too_long(self, keys):
        params = dict(public(keys['p256']))
        params['x'] = b64(b'\x00' + protocol.b64url_decode(params['x']))
        with pytest.raises(errors.BadPublicKey, match='length'):
            protocol.jwk_from_json(params)

    def test_ec_coordinate_of_other_curve(self, keys):
        params = dict(public(keys['p384']), crv='P-256')
        with pytest.raises(errors.BadPublicKey):
            protocol.jwk_from_json(params)

    def test_ec_short_coordinate_like_dogtag(self):
        """A coordinate with leading zero octets stripped is accepted and
        the thumbprint uses the received text (Dogtag BigInteger)."""
        for _i in range(5000):
            key = jwcrypto_jwk.JWK.generate(kty='EC', crv='P-256')
            params = public(key)
            x = protocol.b64url_decode(params['x'])
            if x[0] == 0:
                break
        else:
            pytest.skip('no key with a leading zero coordinate found')
        params['x'] = b64(x.lstrip(b'\x00'))
        loaded = protocol.jwk_from_json(params)
        expected = b64(hashlib.sha256(json.dumps(
            params, sort_keys=True, separators=(',', ':')).encode()).digest())
        assert protocol.jwk_thumbprint(loaded) == expected

    def test_okp_bad_length(self):
        with pytest.raises(errors.BadPublicKey, match='length'):
            protocol.jwk_from_json({'kty': 'OKP', 'crv': 'Ed25519',
                                    'x': b64(b'\x01' * 31)})

    @pytest.mark.parametrize('name, ok', [
        ('rsa', True), ('p256', True), ('p384', False), ('p521', False),
        ('ed25519', False)])
    def test_dogtag_compatible_keys(self, keys, name, ok):
        params = public(keys[name])
        if ok:
            protocol.jwk_from_json(params, dogtag_compatible=True)
        else:
            with pytest.raises(errors.BadPublicKey, match='Dogtag'):
                protocol.jwk_from_json(params, dogtag_compatible=True)
            protocol.jwk_from_json(params, dogtag_compatible=False)

    def test_rfc7638_vector(self):
        assert protocol.jwk_thumbprint(RFC7638_KEY) == RFC7638_THUMBPRINT
        key = protocol.jwk_from_json(RFC7638_KEY)
        assert protocol.jwk_thumbprint(key) == RFC7638_THUMBPRINT
        assert protocol.jwk_to_json(key) == (
            '{"e":"AQAB","kty":"RSA","n":"%s"}' % RFC7638_KEY['n'])

    def test_jwk_to_json_invalid(self):
        with pytest.raises(errors.CAValueError):
            protocol.jwk_to_json({'kty': 'oct'})
        with pytest.raises(errors.CAValueError):
            protocol.jwk_to_json({'kty': 'RSA', 'n': 'AQAB'})

    def test_jwk_public_key(self, keys):
        from cryptography.hazmat.primitives import serialization
        expected = keys['p256'].get_op_key('verify').public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        got = protocol.jwk_public_key(public(keys['p256'])).public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        assert got == expected


# ---------------------------------------------------------------------------
# kid and url
# ---------------------------------------------------------------------------

class TestKidAndURL:
    @pytest.mark.parametrize('kid', [
        'https://dogtag1.ipa.test/acme/acct/' + ACCOUNT_ID,
        'https://ca1.ipa.test/acme/acct/' + ACCOUNT_ID,
        'https://ipa-ca.ipa.test:443/acme/acct/' + ACCOUNT_ID,
        'http://ca1.ipa.test/acme/acct/' + ACCOUNT_ID,
        'HTTPS://CA1.IPA.TEST/acme/acct/' + ACCOUNT_ID,
    ])
    def test_account_id_host_independent(self, kid):
        assert protocol.account_id_from_kid(kid) == ACCOUNT_ID

    @pytest.mark.parametrize('kid', [
        ACCOUNT_ID, '/acme/acct/' + ACCOUNT_ID,
        'urn:acme:acct:' + ACCOUNT_ID,
        'ftp://ca1.ipa.test/acme/acct/' + ACCOUNT_ID,
        'https://ca1.ipa.test/acme/acct/' + ACCOUNT_ID + '/',
        'https://ca1.ipa.test/acme/acct/' + ACCOUNT_ID + '/orders',
        'https://ca1.ipa.test/acct/' + ACCOUNT_ID,
        'https://ca1.ipa.test/acme/account/' + ACCOUNT_ID,
        'https://ca1.ipa.test/x/acme/acct/' + ACCOUNT_ID,
        'https://ca1.ipa.test/acme/acct/' + ACCOUNT_ID + '?x=1',
        'https://ca1.ipa.test/acme/acct/' + ACCOUNT_ID + '#f',
        'https://u@ca1.ipa.test/acme/acct/' + ACCOUNT_ID,
        'https://ca1.ipa.test/acme/acct/' + ACCOUNT_ID[:-1],
        'https://ca1.ipa.test/acme/acct/' + ACCOUNT_ID + 'A',
        'https://ca1.ipa.test/acme/acct/' + ACCOUNT_ID[:-1] + '.',
        'https://ca1.ipa.test/acme/acct/%2e%2e',
        'https://[::1/acme/acct/' + ACCOUNT_ID,
        'https://ca1.ipa.test:99999/acme/acct/' + ACCOUNT_ID,
        None, 5,
    ])
    def test_bad_kid(self, kid):
        with pytest.raises(errors.Malformed):
            protocol.account_id_from_kid(kid)

    @staticmethod
    def message(url):
        header = dict(GOOD_HEADER, url=url)
        return protocol.parse_jws(raw_jws(header_b64(header)), 65536)

    HOSTS = ('ca1.ipa.test', 'ipa-ca.ipa.test')

    @pytest.mark.parametrize('header_url, request_url', [
        (BASE + '/new-order', BASE + '/new-order'),
        ('https://ipa-ca.ipa.test/acme/new-order', BASE + '/new-order'),
        ('https://CA1.ipa.test/acme/new-order', BASE + '/new-order'),
        ('https://ca1.ipa.test./acme/new-order', BASE + '/new-order'),
        ('https://ca1.ipa.test:443/acme/new-order', BASE + '/new-order'),
        (BASE + '/new-order', 'https://ca1.ipa.test:443/acme/new-order'),
        ('HTTPS://ca1.ipa.test/acme/new-order', BASE + '/new-order'),
        (BASE + '/order/x?a=1', BASE + '/order/x?a=1'),
        ('https://ca1.ipa.test:8443/acme/x',
         'https://ca1.ipa.test:8443/acme/x'),
    ])
    def test_matching_url(self, header_url, request_url):
        protocol.check_request_url(self.message(header_url), request_url,
                                   self.HOSTS)

    @pytest.mark.parametrize('header_url, request_url', [
        ('https://dogtag1.ipa.test/acme/new-order', BASE + '/new-order'),
        ('https://evil.example/acme/new-order', BASE + '/new-order'),
        (BASE + '/new-account', BASE + '/new-order'),
        (BASE + '/new-order/', BASE + '/new-order'),
        (BASE + '/New-Order', BASE + '/new-order'),
        (BASE + '/new%2Dorder', BASE + '/new-order'),
        ('http://ca1.ipa.test/acme/new-order', BASE + '/new-order'),
        ('https://ca1.ipa.test:8443/acme/new-order', BASE + '/new-order'),
        (BASE + '/order/x?a=1', BASE + '/order/x?a=2'),
        (BASE + '/order/x?', BASE + '/order/x'),
        (BASE + '/order/x', BASE + '/order/x?a=1'),
    ])
    def test_mismatching_url(self, header_url, request_url):
        with pytest.raises(errors.Unauthorized):
            protocol.check_request_url(self.message(header_url),
                                       request_url, self.HOSTS)

    @pytest.mark.parametrize('header_url', [
        BASE + '/new-order#frag', 'https://u:p@ca1.ipa.test/acme/x',
        'urn:x', 'https://ca1.ipa.test:0x1/acme', '//ca1.ipa.test/acme'])
    def test_malformed_header_url(self, header_url):
        with pytest.raises(errors.Malformed):
            protocol.check_request_url(self.message(header_url),
                                       BASE + '/new-order', self.HOSTS)

    def test_invalid_arguments(self):
        msg = self.message(BASE + '/new-order')
        with pytest.raises(errors.CAValueError):
            protocol.check_request_url(msg, BASE + '/new-order', [])
        with pytest.raises(errors.CAValueError):
            protocol.check_request_url(msg, 'not a url', self.HOSTS)
        with pytest.raises(errors.CAValueError):
            protocol.check_request_url({}, BASE, self.HOSTS)

    def test_allowed_hosts_from_config(self, ca_config_factory):
        config = ca_config_factory()
        assert protocol.allowed_hosts_from_config(config) == \
            frozenset(('ca1.ipa.test', 'ipa-ca.ipa.test'))
        config = ca_config_factory(
            {'acme': {'base_url': 'https://acme.ipa.test/acme'}})
        assert protocol.allowed_hosts_from_config(config) == \
            frozenset(('ca1.ipa.test', 'ipa-ca.ipa.test', 'acme.ipa.test'))


# ---------------------------------------------------------------------------
# challenges, identifiers, ids
# ---------------------------------------------------------------------------

class TestChallengeHelpers:
    def test_key_authorization(self, keys):
        token = protocol.new_token()
        assert len(token) == 22
        ka = protocol.key_authorization(token, public(keys['p256']))
        assert ka == token + '.' + keys['p256'].thumbprint()
        digest = hashlib.sha256(ka.encode()).digest()
        assert protocol.dns01_digest(ka) == b64(digest)

    @pytest.mark.parametrize('token', ['', 'short', 'a' * 129, 'a.b' * 10,
                                       None, 'A' * 21 + '='])
    def test_bad_tokens(self, keys, token):
        with pytest.raises(errors.CAValueError):
            protocol.key_authorization(token, public(keys['p256']))

    @pytest.mark.parametrize('value', ['', None, 5])
    def test_bad_key_authorization(self, value):
        with pytest.raises(errors.CAValueError):
            protocol.dns01_digest(value)

    @pytest.mark.parametrize('value, allow, expected', [
        ('acme1.ipa.test', False, ('acme1.ipa.test', False)),
        ('ACME1.IPA.test', False, ('ACME1.IPA.test', False)),
        ('localhost', False, ('localhost', False)),
        ('xn--bcher-kva.example', False, ('xn--bcher-kva.example', False)),
        ('*.ipa.test', True, ('ipa.test', True)),
        ('a-b.c1.ipa.test', False, ('a-b.c1.ipa.test', False)),
    ])
    def test_dns_identifiers(self, value, allow, expected):
        assert protocol.parse_identifier(
            {'type': 'dns', 'value': value}, allow) == expected

    def test_wildcard_policy(self):
        with pytest.raises(errors.RejectedIdentifier, match='wildcard'):
            protocol.parse_identifier({'type': 'dns',
                                       'value': '*.ipa.test'})

    def test_unsupported_identifier_type(self):
        """Oracle: ``Unsupported identifier type: ip`` (exchange 54)."""
        with pytest.raises(errors.UnsupportedIdentifier) as e:
            protocol.parse_identifier({'type': 'ip',
                                       'value': '10.89.150.10'})
        assert e.value.detail == 'Unsupported identifier type: ip'
        assert e.value.status == 400

    @pytest.mark.parametrize('value', [
        '', '*', '*.', '-a.ipa.test', 'a-.ipa.test', 'a_b.ipa.test',
        'a..ipa.test', '.ipa.test', 'ipa.test.', 'a.*.ipa.test',
        '**.ipa.test', 'a' * 64 + '.ipa.test', ('a' * 63 + '.') * 4 + 'a',
        'hé.ipa.test', 'a b.ipa.test', 'a/b.ipa.test'])
    def test_malformed_dns_identifiers(self, value):
        with pytest.raises(errors.Malformed):
            protocol.parse_identifier({'type': 'dns', 'value': value},
                                      allow_wildcard=True)

    @pytest.mark.parametrize('obj', [None, [], {'type': 'dns'},
                                     {'value': 'a'},
                                     {'type': 'dns', 'value': 5}])
    def test_malformed_identifier_objects(self, obj):
        with pytest.raises(errors.Malformed):
            protocol.parse_identifier(obj)

    def test_random_id(self):
        ids = {protocol.random_id() for _i in range(200)}
        assert len(ids) == 200
        for value in ids:
            assert len(value) == 10
            assert value.isalnum() and value.isascii()
        assert len(protocol.random_id(16)) == 16
        for length in (0, 7, 65, True, '10'):
            with pytest.raises(errors.CAValueError):
                protocol.random_id(length)

    @pytest.mark.parametrize('serial, cert_id', [
        (1, 'AQ'),
        (0x7f, 'fw'),
        (0x80, 'AIA'),
        ((1 << 127) | 5, 'AIAAAAAAAAAAAAAAAAAAAAU'),
    ])
    def test_certificate_ids(self, serial, cert_id):
        assert protocol.certificate_id(serial) == cert_id
        assert protocol.serial_from_certificate_id(cert_id) == serial

    @pytest.mark.parametrize('serial', [0, -1, True, '5', 1 << 168])
    def test_bad_serials(self, serial):
        with pytest.raises(errors.CAValueError):
            protocol.certificate_id(serial)

    @pytest.mark.parametrize('cert_id', [
        '', 'gA', 'AAE', '_w', 'AA', 'A' * 40, 'AQ=='])
    def test_bad_certificate_ids(self, cert_id):
        with pytest.raises(errors.Malformed):
            protocol.serial_from_certificate_id(cert_id)

    def test_format_timestamp(self):
        value = datetime.datetime(2026, 10, 23, 1, 38, 48, 999999,
                                  tzinfo=UTC)
        assert protocol.format_timestamp(value) == '2026-10-23T01:38:48Z'
        zurich = datetime.timezone(datetime.timedelta(hours=2))
        assert protocol.format_timestamp(value.astimezone(zurich)) == \
            '2026-10-23T01:38:48Z'
        with pytest.raises(ValueError):
            protocol.format_timestamp(datetime.datetime(2026, 1, 1))


# ---------------------------------------------------------------------------
# nonces
# ---------------------------------------------------------------------------

class FakeNonceStore:
    """In-memory HostNonceStore (same interface, atomic consume)."""

    def __init__(self):
        self.rows = {}
        self.lock = threading.Lock()
        self.calls = []

    def add(self, nonce, expires):
        with self.lock:
            self.rows[nonce] = clock_mod.ensure_aware_utc(expires)

    def consume(self, nonce, now):
        self.calls.append(nonce)
        with self.lock:
            expires = self.rows.pop(nonce, None)
        return expires is not None and expires > now

    def purge(self, now):
        with self.lock:
            dead = [n for n, e in self.rows.items() if e <= now]
            for n in dead:
                del self.rows[n]
        return len(dead)


@pytest.fixture
def nonce_manager(fixed_clock):
    return protocol.NonceManager(FakeNonceStore(), fixed_clock, 1800)


class TestNonces:
    def test_new_nonce(self, nonce_manager, fixed_clock):
        nonce = nonce_manager.new_nonce()
        assert len(nonce) == 22
        assert len(protocol.b64url_decode(nonce)) == 16
        assert nonce_manager.store.rows[nonce] == \
            fixed_clock.now() + datetime.timedelta(seconds=1800)
        assert nonce_manager.new_nonce() != nonce

    def test_consumed_once(self, nonce_manager):
        nonce = nonce_manager.new_nonce()
        nonce_manager.consume(nonce)
        with pytest.raises(errors.BadNonce) as e:
            nonce_manager.consume(nonce)
        assert nonce not in str(e.value)
        assert e.value.status == 400

    def test_expired(self, nonce_manager, fixed_clock):
        nonce = nonce_manager.new_nonce()
        fixed_clock.advance(1800)
        with pytest.raises(errors.BadNonce):
            nonce_manager.consume(nonce)

    def test_valid_until_expiry(self, nonce_manager, fixed_clock):
        nonce = nonce_manager.new_nonce()
        fixed_clock.advance(1799)
        nonce_manager.consume(nonce)

    def test_unknown(self, nonce_manager):
        with pytest.raises(errors.BadNonce):
            nonce_manager.consume('AAAAbadnonceAAAA')

    @pytest.mark.parametrize('nonce', ['', 'a b', 'x' * 129, None, 5,
                                       'abc=', 'a+b'])
    def test_malformed_never_reaches_store(self, nonce_manager, nonce):
        with pytest.raises(errors.BadNonce):
            nonce_manager.consume(nonce)
        assert nonce_manager.store.calls == []

    def test_foreign_nonce_and_retry(self, fixed_clock):
        """A nonce of another server is badNonce; the error carries a
        fresh Replay-Nonce with which the retry succeeds (RFC 8555 6.5)."""
        here = protocol.NonceManager(FakeNonceStore(), fixed_clock, 1800)
        there = protocol.NonceManager(FakeNonceStore(), fixed_clock, 1800)
        foreign = there.new_nonce()
        with pytest.raises(errors.BadNonce) as e:
            here.consume(foreign)
        status, headers, body = protocol.problem_response(
            e.value, nonce=here.new_nonce(), base_url=BASE)
        assert status == 400
        assert json.loads(body)['type'] == \
            'urn:ietf:params:acme:error:badNonce'
        retry = dict(headers)['Replay-Nonce']
        here.consume(retry)

    def test_concurrent_consumption(self, nonce_manager):
        nonce = nonce_manager.new_nonce()
        results = []
        barrier = threading.Barrier(16)

        def worker():
            barrier.wait()
            try:
                nonce_manager.consume(nonce)
                results.append(True)
            except errors.BadNonce:
                results.append(False)

        threads = [threading.Thread(target=worker) for _i in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        assert sorted(results) == [False] * 15 + [True]

    def test_purge(self, nonce_manager, fixed_clock):
        nonce_manager.new_nonce()
        fixed_clock.advance(10)
        nonce_manager.new_nonce()
        fixed_clock.advance(1795)
        assert nonce_manager.purge() == 1
        assert len(nonce_manager.store.rows) == 1

    def test_purge_without_store_support(self, fixed_clock):
        class Minimal:
            def add(self, nonce, expires):
                pass

            def consume(self, nonce, now):
                return False
        assert protocol.NonceManager(Minimal(), fixed_clock, 60).purge() \
            == 0

    @pytest.mark.parametrize('retention', [0, -1, 86401, True, '30m',
                                           None])
    def test_invalid_retention(self, retention, fixed_clock):
        with pytest.raises(errors.CAValueError):
            protocol.NonceManager(FakeNonceStore(), fixed_clock, retention)

    def test_invalid_store(self, fixed_clock):
        with pytest.raises(errors.CAValueError):
            protocol.NonceManager(object(), fixed_clock, 60)

    def test_default_clock(self):
        manager = protocol.NonceManager(FakeNonceStore(), None, 60)
        manager.consume(manager.new_nonce())

    def test_host_nonce_store(self, ca_tmpdir, fixed_clock):
        """NonceManager on the real host-local store (when available)."""
        from ipaserver.ca.acme import nonces
        import os
        store = nonces.HostNonceStore(
            os.path.join(ca_tmpdir, nonces.NONCE_DB_NAME), 1000,
            fixed_clock)
        manager = protocol.NonceManager(store, fixed_clock, 1800)
        try:
            nonce = manager.new_nonce()
        except NotImplementedError:
            pytest.skip('HostNonceStore is not implemented yet')
        try:
            manager.consume(nonce)
            with pytest.raises(errors.BadNonce):
                manager.consume(nonce)
            expired = manager.new_nonce()
            fixed_clock.advance(1800)
            with pytest.raises(errors.BadNonce):
                manager.consume(expired)
        finally:
            store.close()


# ---------------------------------------------------------------------------
# directory, URLs, responses
# ---------------------------------------------------------------------------

class TestDirectoryAndURLs:
    def test_directory(self):
        result = protocol.directory(BASE + '/')
        assert result == {
            'newNonce': BASE + '/new-nonce',
            'newAccount': BASE + '/new-account',
            'newOrder': BASE + '/new-order',
            'revokeCert': BASE + '/revoke-cert',
            'meta': constants.ACME_DIRECTORY_META,
        }
        assert 'keyChange' not in result
        result['meta']['caaIdentities'].append('evil')
        assert constants.ACME_DIRECTORY_META['caaIdentities'] == \
            ['example.com']

    @pytest.mark.parametrize('base', [None, '', 'ftp://x/acme', 'acme',
                                      'https://ca1.ipa.test/acme?x',
                                      'https:///acme'])
    def test_bad_base_url(self, base):
        with pytest.raises(errors.CAValueError):
            protocol.directory(base)

    def test_urls(self):
        base = GOLDEN_BASE
        assert protocol.directory_url(base) == base + '/directory'
        assert protocol.new_nonce_url(base) == base + '/new-nonce'
        assert protocol.account_url(base, ACCOUNT_ID) == \
            base + '/acct/' + ACCOUNT_ID
        assert protocol.account_orders_url(base, ACCOUNT_ID) == \
            base + '/acct/' + ACCOUNT_ID + '/orders'
        assert protocol.order_url(base, 'fLcr6zXb1l') == \
            'https://dogtag1.ipa.test/acme/order/fLcr6zXb1l'
        assert protocol.finalize_url(base, 'fLcr6zXb1l') == \
            'https://dogtag1.ipa.test/acme/order/fLcr6zXb1l/finalize'
        assert protocol.authz_url(base, '8zhTI26klG') == \
            'https://dogtag1.ipa.test/acme/authz/8zhTI26klG'
        assert protocol.challenge_url(base, '14Qss8EFPH') == \
            'https://dogtag1.ipa.test/acme/chall/14Qss8EFPH'

    @pytest.mark.parametrize('func', [
        protocol.account_url, protocol.order_url, protocol.authz_url,
        protocol.challenge_url, protocol.cert_url, protocol.finalize_url])
    @pytest.mark.parametrize('value', ['', 'a/b', '..', 'a?b', None,
                                       'x' * 129])
    def test_bad_ids(self, func, value):
        with pytest.raises(errors.CAValueError):
            func(BASE, value)


class TestResponses:
    def test_problem_response(self):
        problem = errors.OrderNotReady('Order not ready: hmv8Ytirug')
        status, headers, body = protocol.problem_response(
            problem, nonce=NONCE, base_url=GOLDEN_BASE)
        assert status == 403
        assert headers == [
            ('Content-Type', 'application/problem+json'),
            ('Replay-Nonce', NONCE),
            ('Link', '<https://dogtag1.ipa.test/acme/directory>;'
                     'rel="index"'),
        ]
        assert json.loads(body) == {
            'type': 'urn:ietf:params:acme:error:orderNotReady',
            'detail': 'Order not ready: hmv8Ytirug',
            'status': 403,
        }

    def test_minimal_problem_response(self):
        status, headers, body = protocol.problem_response(
            errors.Unauthorized('Invalid account: x', status=401))
        assert status == 401
        assert headers == [('Content-Type', 'application/problem+json')]
        assert json.loads(body)['status'] == 401

    def test_non_ascii_detail(self):
        _s, _h, body = protocol.problem_response(
            errors.Malformed('café'))
        assert body.isascii()
        assert json.loads(body)['detail'] == 'café'

    def test_retry_after(self, fixed_clock):
        problem = errors.RateLimited('slow down')
        status, headers, _body = protocol.problem_response(
            problem, retry_after=60)
        assert status == 429
        assert ('Retry-After', '60') in headers
        when = fixed_clock.now() + datetime.timedelta(seconds=90.2)
        assert protocol.retry_after_header(when, fixed_clock.now()) == \
            ('Retry-After', '91')
        past = fixed_clock.now() - datetime.timedelta(seconds=5)
        assert protocol.retry_after_header(past, fixed_clock.now()) == \
            ('Retry-After', '0')
        for value in (-1, True, 1.5, 'x'):
            with pytest.raises(errors.CAValueError):
                protocol.retry_after_header(value)

    def test_subproblems(self):
        sub = errors.RejectedIdentifier(
            'no', identifier={'type': 'dns', 'value': 'a.ipa.test'})
        problem = errors.CompoundProblem('several', subproblems=[sub])
        document = json.loads(protocol.problem_response(problem)[2])
        assert document['subproblems'][0]['identifier'] == \
            {'type': 'dns', 'value': 'a.ipa.test'}

    def test_invalid_arguments(self):
        with pytest.raises(errors.CAValueError):
            protocol.problem_response(ValueError('x'))
        with pytest.raises(errors.CAValueError):
            protocol.problem_response(errors.Malformed('x'),
                                      nonce='bad nonce')

    def test_links(self):
        assert protocol.index_link(GOLDEN_BASE) == (
            'Link', '<https://dogtag1.ipa.test/acme/directory>;'
                    'rel="index"')
        assert protocol.up_link(GOLDEN_BASE + '/authz/8zhTI26klG') == (
            'Link', '<https://dogtag1.ipa.test/acme/authz/8zhTI26klG>;'
                    'rel="up"')
        for url, rel in (('https://a/<x>', 'up'), ('https://a/', 'UP'),
                         ('https://a/\n', 'up'), (None, 'up')):
            with pytest.raises(errors.CAValueError):
                protocol.link_header(url, rel)

    def test_replay_nonce_header(self):
        assert protocol.replay_nonce_header(NONCE) == ('Replay-Nonce',
                                                       NONCE)
        with pytest.raises(errors.CAValueError):
            protocol.replay_nonce_header('a\r\nSet-Cookie: x')


# ---------------------------------------------------------------------------
# oracle comparison (dogtag1, read-only: nothing is created)
# ---------------------------------------------------------------------------

#: the oracle's address on the ipang-test network; names are never
#: resolved so that no DNS query leaves the test network
ORACLE_ADDRESS_ENV = 'IPA_NG_ORACLE_ADDRESS'
DEFAULT_ORACLE_ADDRESS = '10.89.150.10'


@pytest.fixture
def oracle(oracle_url, golden):
    """``request(method, path, body=None) -> (status, headers, body)``
    against the oracle, TLS verified with the golden IPA CA."""
    parts = urllib.parse.urlsplit(oracle_url)
    address = os.environ.get(ORACLE_ADDRESS_ENV, DEFAULT_ORACLE_ADDRESS)
    context = ssl.create_default_context(
        cadata=golden.read_text('certs/ipa-ca.pem'))
    # connected by address; the chain is verified, the name is not
    context.check_hostname = False

    def request(method, path, body=None):
        conn = http.client.HTTPSConnection(address, parts.port or 443,
                                           timeout=30, context=context)
        try:
            headers = {'Host': parts.hostname}
            if body is not None:
                headers['Content-Type'] = 'application/jose+json'
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            return (response.status, dict(response.getheaders()),
                    response.read())
        finally:
            conn.close()
    request.base = 'https://%s/acme' % parts.hostname
    return request


@pytest.mark.oracle
class TestOracle:
    def test_directory(self, oracle):
        status, _headers, body = oracle('GET', '/acme/directory')
        assert status == 200
        assert json.loads(body) == protocol.directory(oracle.base)

    def test_nonce_format(self, oracle):
        status, headers, _body = oracle('HEAD', '/acme/new-nonce')
        assert status == 200
        nonce = headers['Replay-Nonce']
        assert len(protocol.b64url_decode(nonce)) == protocol.NONCE_BYTES
        assert protocol.replay_nonce_header(nonce)[1] == nonce
        assert headers['Link'] == protocol.index_link(oracle.base)[1]

    @pytest.mark.parametrize('kty, alg', [('EC', 'ES256'),
                                          ('RSA', 'RS256')])
    def test_dogtag_thumbprint_and_jws(self, oracle, kty, alg):
        """Dogtag verifies our JWS encoding and names the account by the
        same RFC 7638 thumbprint (onlyReturnExisting: nothing is
        written)."""
        if kty == 'EC':
            key = jwcrypto_jwk.JWK.generate(kty='EC', crv='P-256')
        else:
            key = jwcrypto_jwk.JWK.generate(kty='RSA', size=2048)
        thumbprint = protocol.jwk_thumbprint(public(key))
        for _attempt in range(3):
            _s, headers, _b = oracle('HEAD', '/acme/new-nonce')
            body = make_jws(key, alg=alg, nonce=headers['Replay-Nonce'],
                            url=oracle.base + '/new-account',
                            payload={'onlyReturnExisting': True})
            # our own checks accept what we send to Dogtag
            msg = protocol.parse_jws(body, 65536)
            protocol.verify_jws(msg, protocol.jwk_from_json(
                msg.jwk, dogtag_compatible=True), dogtag_compatible=True)
            status, headers, answer = oracle('POST', '/acme/new-account',
                                             body)
            if status != 500:
                # Dogtag's ES256 r||s conversion fails for ~1/256
                # signatures (MANIFEST 6.12); retry with a new one
                break
        assert status == 400, answer
        problem = json.loads(answer)
        assert problem['type'] == \
            'urn:ietf:params:acme:error:accountDoesNotExist'
        assert thumbprint in problem['detail']
        assert headers['Location'] == protocol.account_url(oracle.base,
                                                           thumbprint)

    def test_dogtag_rejects_es384(self, oracle):
        """Dogtag 11.9 verifies only RS256/ES256 (DOGTAG_JWS_ALGORITHMS)."""
        key = jwcrypto_jwk.JWK.generate(kty='EC', crv='P-384')
        _s, headers, _b = oracle('HEAD', '/acme/new-nonce')
        body = make_jws(key, alg='ES384', nonce=headers['Replay-Nonce'],
                        url=oracle.base + '/new-account',
                        payload={'onlyReturnExisting': True})
        msg = protocol.parse_jws(body, 65536)
        with pytest.raises(errors.BadSignatureAlgorithm):
            protocol.verify_jws(msg, protocol.jwk_from_json(msg.jwk),
                                dogtag_compatible=True)
        status, _headers, answer = oracle('POST', '/acme/new-account', body)
        assert status == 400, answer
        assert json.loads(answer)['type'] == \
            'urn:ietf:params:acme:error:badSignatureAlgorithm'
