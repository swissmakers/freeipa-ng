#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Unit tests for the freeipa-ng Windows enrollment tokens (JWS) and escrow
envelopes (JWE), ipaserver/plugins/wincrypto.py (design sections 7.3.3,
10.1, 10.2, 16.3).  No server is needed.
"""

import base64
import datetime
import hashlib
import json
import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jwcrypto import jwk

from ipaserver.plugins import wincrypto as wc
from ipaserver.plugins.wincrypto import CryptoError, TokenError

pytestmark = pytest.mark.tier0

DATA = os.path.join(os.path.dirname(__file__), 'data', 'winescrow')
#: made by jwcrypto (server implementation), copied byte for byte from
#: windows/agent/tests/vectors (design 16.3)
VECTORS = os.path.join(DATA, 'jwe-escrow-p384.json')
#: made by the agent's .NET JweEncryptor (agent -> server direction)
AGENT_VECTORS = os.path.join(DATA, 'jwe-agent-p384.json')
CANONICAL = os.path.join(DATA, 'canonical-json.json')
NOW = datetime.datetime(2026, 10, 23, 10, 0, 0)
REALM = 'CORP.EXAMPLE'


def b64(obj):
    return base64.urlsafe_b64encode(
        json.dumps(obj).encode()).rstrip(b'=').decode()


@pytest.fixture(scope='module')
def enroll_key():
    return wc.generate_key(wc.KEY_PURPOSE_ENROLL)


@pytest.fixture(scope='module')
def escrow_key():
    return wc.generate_key(wc.KEY_PURPOSE_ESCROW)


def claims(**kw):
    base = {
        'iss': 'https://ipa1.corp.example/ipa', 'srv': 'ipa1.corp.example',
        'aud': 'fng-winjoin', 'jti': '2f1c6c1e-6c55-4d6a-9d73-0b3c9c3f6a10',
        'iat': wc.to_epoch(NOW), 'nbf': wc.to_epoch(NOW),
        'exp': wc.to_epoch(NOW) + 3600, 'realm': REALM, 'sub': '*',
        'dom': ['corp.example'], 'max': 1, 'ucl': [], 'hg': [],
        'ca': 'sha256:' + '0' * 64,
    }
    base.update(kw)
    return base


class TestHelpers:
    def test_canonical_json(self):
        assert wc.canonical_json({'b': 1, 'a': [1, 'ü']}) == \
            '{"a":[1,"ü"],"b":1}'.encode('utf-8')

    def test_digest(self):
        assert wc.digest({'a': 1}) == 'sha256:' + hashlib.sha256(
            b'{"a":1}').hexdigest()
        assert wc.sha256_tag('x') == wc.sha256_tag(b'x')

    def test_rfc3339(self):
        assert wc.rfc3339(NOW) == '2026-10-23T10:00:00Z'
        aware = NOW.replace(tzinfo=datetime.timezone.utc)
        assert wc.rfc3339(aware) == '2026-10-23T10:00:00Z'
        assert wc.parse_rfc3339('2026-10-23T10:00:00.123Z') == NOW
        for bad in ('2026-10-23 10:00:00Z', '2026-10-23T10:00:00+01:00',
                    '2026-10-23T10:00:00', 5):
            with pytest.raises(ValueError):
                wc.parse_rfc3339(bad)

    def test_epoch(self):
        assert wc.from_epoch(wc.to_epoch(NOW)) == NOW

    def test_b64url(self):
        assert wc.b64url_decode(wc.b64url_encode(b'\xff\x00')) == b'\xff\x00'
        for bad in ('a=', 'a+b', 'a', 5):
            with pytest.raises(CryptoError):
                wc.b64url_decode(bad)

    def test_constant_time_equal(self):
        assert wc.constant_time_equal('abc', b'abc')
        assert not wc.constant_time_equal('abc', 'abd')


class TestKeys:
    def test_curves(self, enroll_key, escrow_key):
        assert enroll_key['crv'] == 'P-256'
        assert escrow_key['crv'] == 'P-384'
        with pytest.raises(CryptoError):
            wc.generate_key('other')

    def test_kid_is_rfc7638_thumbprint(self, escrow_key):
        pub = escrow_key.export_public(as_dict=True)
        members = {k: pub[k] for k in ('crv', 'kty', 'x', 'y')}
        expected = base64.urlsafe_b64encode(hashlib.sha256(json.dumps(
            members, sort_keys=True, separators=(',', ':')).encode()
        ).digest()).rstrip(b'=').decode()
        assert wc.key_id(escrow_key) == expected
        assert wc.public_jwk(escrow_key)['kid'] == expected

    def test_private_der_roundtrip(self, escrow_key):
        der = wc.private_key_der(escrow_key)
        assert serialization.load_der_private_key(der, None)
        loaded = wc.load_private_key(der, wc.KEY_PURPOSE_ESCROW)
        assert wc.key_id(loaded) == wc.key_id(escrow_key)
        with pytest.raises(CryptoError):
            wc.load_private_key(der, wc.KEY_PURPOSE_ENROLL)
        with pytest.raises(CryptoError):
            wc.load_private_key(b'garbage')

    def test_public_only_has_no_der(self, escrow_key):
        pub = wc.load_public_key(wc.public_jwk_json(escrow_key))
        with pytest.raises(CryptoError):
            wc.private_key_der(pub)

    def test_load_public_key(self, escrow_key):
        text = wc.public_jwk_json(escrow_key)
        key = wc.load_public_key(text, wc.KEY_PURPOSE_ESCROW)
        assert not key.has_private
        data = json.loads(text)
        data['kid'] = 'wrong'
        with pytest.raises(CryptoError, match='kid'):
            wc.load_public_key(json.dumps(data))
        with pytest.raises(CryptoError, match='private'):
            wc.load_public_key(escrow_key.export_private())
        with pytest.raises(CryptoError):
            wc.load_public_key('[1]')
        with pytest.raises(CryptoError):
            wc.load_public_key(text, wc.KEY_PURPOSE_ENROLL)

    def test_parse_escrow_public_key(self, escrow_key, enroll_key):
        pem = escrow_key.export_to_pem().decode()
        assert wc.key_id(wc.parse_escrow_public_key(pem)) == \
            wc.key_id(escrow_key)
        assert wc.key_id(wc.parse_escrow_public_key(
            wc.public_jwk_json(escrow_key))) == wc.key_id(escrow_key)
        with pytest.raises(CryptoError, match='private key was given'):
            wc.parse_escrow_public_key(escrow_key.export_to_pem(
                private_key=True, password=None).decode())
        with pytest.raises(CryptoError, match='P-384'):
            wc.parse_escrow_public_key(enroll_key.export_to_pem().decode())
        with pytest.raises(CryptoError):
            wc.parse_escrow_public_key('')

    def test_key_entry_attrs(self, escrow_key):
        attrs = wc.key_entry_attrs(escrow_key, wc.KEY_PURPOSE_ESCROW,
                                   created=NOW)
        assert attrs['cn'] == [wc.key_id(escrow_key)]
        assert attrs['fngWinKeyPurpose'] == ['escrow']
        assert json.loads(attrs['fngWinKeyPublic'][0])['kid'] == \
            wc.key_id(escrow_key)
        assert attrs['fngWinKeyCreated'] == [NOW]
        assert 'fngWinKeyPrivate' in attrs
        attrs = wc.key_entry_attrs(escrow_key, wc.KEY_PURPOSE_ESCROW,
                                   with_private=False)
        assert 'fngWinKeyPrivate' not in attrs

    def test_update_plugin_compatible_kid(self, escrow_key):
        """The update plugin's own kid computation gives the same value."""
        upd = pytest.importorskip(
            'ipaserver.install.plugins.update_fng_windows')
        helper = getattr(upd, 'public_jwk_with_kid', None)
        if helper is None:
            pytest.skip('update plugin helper not available')
        pub = helper(serialization.load_pem_public_key(
            escrow_key.export_to_pem()))
        assert pub == wc.public_jwk(escrow_key)


class TestTokens:
    def test_roundtrip(self, enroll_key):
        token = wc.sign_token(enroll_key, claims())
        header = wc.token_header(token)
        assert header == {'alg': 'ES256', 'typ': 'fng-enroll+jwt',
                          'kid': wc.key_id(enroll_key)}
        assert wc.verify_token(token, enroll_key, REALM, NOW) == claims()

    def test_verify_with_public_key(self, enroll_key):
        token = wc.sign_token(enroll_key, claims())
        pub = wc.load_public_key(wc.public_jwk_json(enroll_key))
        assert wc.verify_token(token, pub, REALM, NOW)['jti']

    def test_wrong_key(self, enroll_key):
        token = wc.sign_token(enroll_key, claims())
        other = wc.generate_key(wc.KEY_PURPOSE_ENROLL)
        with pytest.raises(TokenError) as e:
            wc.verify_token(token, other, REALM, NOW)
        assert e.value.reason == 'invalid'

    def test_tampered_payload(self, enroll_key):
        h, _p, s = wc.sign_token(enroll_key, claims()).split('.')
        forged = '.'.join((h, b64(claims(max=1000)), s))
        with pytest.raises(TokenError) as e:
            wc.verify_token(forged, enroll_key, REALM, NOW)
        assert e.value.reason == 'invalid'

    @pytest.mark.parametrize('header', [
        {'alg': 'none', 'typ': 'fng-enroll+jwt', 'kid': 'k'},
        {'alg': 'HS256', 'typ': 'fng-enroll+jwt', 'kid': 'k'},
        {'alg': 'ES256', 'typ': 'JWT', 'kid': 'k'},
        {'alg': 'ES256', 'typ': 'fng-enroll+jwt'},
        {'alg': 'ES256', 'typ': 'fng-enroll+jwt', 'kid': ''},
        {'alg': 'ES256', 'typ': 'fng-enroll+jwt', 'kid': 'k', 'jku': 'x'},
    ])
    def test_bad_headers(self, header):
        token = '.'.join((b64(header), b64(claims()), 'c2ln'))
        with pytest.raises(TokenError):
            wc.token_header(token)

    @pytest.mark.parametrize('token', ['', 'a.b', 'a.b.c.d', '..', 'x' * 9000,
                                       None, '%%%.a.b'])
    def test_malformed(self, token):
        with pytest.raises(TokenError):
            wc.token_header(token)

    @pytest.mark.parametrize('change,reason', [
        ({'aud': 'other'}, 'invalid'),
        ({'realm': 'OTHER.EXAMPLE'}, 'invalid'),
        ({'nbf': wc.to_epoch(NOW) + 121}, 'expired'),
        ({'exp': wc.to_epoch(NOW) - 120}, 'expired'),
        ({'max': '1'}, 'invalid'),
        ({'dom': 'corp.example'}, 'invalid'),
        ({'hg': [1]}, 'invalid'),
    ])
    def test_claims(self, enroll_key, change, reason):
        token = wc.sign_token(enroll_key, claims(**change))
        with pytest.raises(TokenError) as e:
            wc.verify_token(token, enroll_key, REALM, NOW)
        assert e.value.reason == reason

    def test_clock_skew_tolerance(self, enroll_key):
        token = wc.sign_token(enroll_key, claims(
            nbf=wc.to_epoch(NOW) + 120, exp=wc.to_epoch(NOW) - 119))
        assert wc.verify_token(token, enroll_key, REALM, NOW)

    def test_missing_claim(self, enroll_key):
        c = claims()
        del c['ca']
        with pytest.raises(TokenError, match='ca'):
            wc.verify_token(wc.sign_token(enroll_key, c), enroll_key, REALM,
                            NOW)

    def test_escrow_key_cannot_sign(self, escrow_key):
        with pytest.raises(CryptoError):
            wc.sign_token(escrow_key, claims())

    def test_digest(self, enroll_key):
        token = wc.sign_token(enroll_key, claims())
        assert wc.token_digest(token) == 'sha256:' + hashlib.sha256(
            token.encode()).hexdigest()


LAPS_FNG = {'v': 1, 'typ': 'laps', 'host': 'ws042.corp.example',
            'huid': 'u-1', 'ts': '2026-10-23T10:00:00Z', 'acct': 'fngadmin',
            'seq': 18}
BL_FNG = {'v': 1, 'typ': 'bitlocker', 'host': 'ws042.corp.example',
          'huid': 'u-1', 'ts': '2026-10-23T10:00:00Z',
          'vol': '\\\\?\\Volume{4b2a9f10-0c1d-4e2f-8a3b-5c6d7e8f9a0b}\\',
          'drive': 'C:', 'pid': '{4E1F2A3B-5C6D-4E7F-8A9B-0C1D2E3F4A5B}'}
BL_PLAIN = {'pid': BL_FNG['pid'], 'recovery_password':
            '123456-234567-345678-456789-567890-678901-789012-890123'}


class TestEnvelopes:
    def test_laps_roundtrip(self, escrow_key):
        env = wc.encrypt_envelope(escrow_key, LAPS_FNG,
                                  {'acct': 'fngadmin', 'password': 'pw'})
        header = wc.envelope_header(env)
        assert header['kid'] == wc.key_id(escrow_key)
        assert header['epk']['crv'] == 'P-384'
        assert header['fng'] == LAPS_FNG
        h, plain = wc.decrypt_envelope(escrow_key, env)
        assert plain == {'acct': 'fngadmin', 'password': 'pw'}

    def test_bitlocker_roundtrip(self, escrow_key):
        env = wc.encrypt_envelope(escrow_key, BL_FNG, BL_PLAIN)
        assert wc.decrypt_envelope(escrow_key, env)[1] == BL_PLAIN

    def test_public_key_can_encrypt(self, escrow_key):
        pub = wc.load_public_key(wc.public_jwk_json(escrow_key))
        env = wc.encrypt_envelope(pub, LAPS_FNG,
                                  {'acct': 'fngadmin', 'password': 'pw'})
        assert wc.decrypt_envelope(escrow_key, env)[1]['password'] == 'pw'

    def test_header_binding(self, escrow_key):
        """Changing the fng context breaks the AEAD tag (AAD)."""
        env = wc.encrypt_envelope(escrow_key, LAPS_FNG,
                                  {'acct': 'fngadmin', 'password': 'pw'})
        parts = env.split('.')
        header = json.loads(wc.b64url_decode(parts[0]))
        header['fng']['seq'] = 19
        parts[0] = wc.b64url_encode(json.dumps(header).encode())
        with pytest.raises(CryptoError, match='does not decrypt'):
            wc.decrypt_envelope(escrow_key, '.'.join(parts))

    def test_tampered_ciphertext(self, escrow_key):
        env = wc.encrypt_envelope(escrow_key, LAPS_FNG,
                                  {'acct': 'fngadmin', 'password': 'pw'})
        parts = env.split('.')
        ct = bytearray(wc.b64url_decode(parts[3]))
        ct[0] ^= 1
        parts[3] = wc.b64url_encode(bytes(ct))
        with pytest.raises(CryptoError):
            wc.decrypt_envelope(escrow_key, '.'.join(parts))

    def test_plaintext_must_match_context(self, escrow_key):
        env = wc.encrypt_envelope(escrow_key, LAPS_FNG,
                                  {'acct': 'other', 'password': 'pw'})
        with pytest.raises(CryptoError, match='does not match'):
            wc.decrypt_envelope(escrow_key, env)
        env = wc.encrypt_envelope(escrow_key, BL_FNG, dict(
            BL_PLAIN, recovery_password='1234'))
        with pytest.raises(CryptoError, match='does not match'):
            wc.decrypt_envelope(escrow_key, env)

    def test_wrong_key(self, escrow_key):
        env = wc.encrypt_envelope(escrow_key, LAPS_FNG,
                                  {'acct': 'fngadmin', 'password': 'pw'})
        with pytest.raises(CryptoError, match='not made for this key'):
            wc.decrypt_envelope(wc.generate_key('escrow'), env)

    @pytest.mark.parametrize('change', [
        {'alg': 'ECDH-ES+A256KW'}, {'enc': 'A128GCM'}, {'cty': 'x'},
        {'kid': ''}, {'epk': {'kty': 'EC', 'crv': 'P-256', 'x': 'a',
                              'y': 'b'}},
        {'epk': {'kty': 'OKP', 'crv': 'X25519', 'x': 'a'}},
        {'apu': 'YQ'}, {'zip': 'DEF'},
        {'fng': dict(LAPS_FNG, v=2)}, {'fng': dict(LAPS_FNG, typ='other')},
        {'fng': dict(LAPS_FNG, seq=0)}, {'fng': dict(LAPS_FNG, seq='1')},
        {'fng': dict(LAPS_FNG, ts='yesterday')},
        {'fng': dict(LAPS_FNG, acct='')}, {'fng': dict(LAPS_FNG, x=1)},
        {'fng': dict(BL_FNG, pid='{lowercase-not-guid}')},
        {'fng': dict(BL_FNG, drive='CD')},
    ])
    def test_header_validation(self, escrow_key, change):
        env = wc.encrypt_envelope(escrow_key, LAPS_FNG,
                                  {'acct': 'fngadmin', 'password': 'pw'})
        parts = env.split('.')
        header = json.loads(wc.b64url_decode(parts[0]))
        header.update(change)
        parts[0] = wc.b64url_encode(json.dumps(header).encode())
        with pytest.raises(CryptoError):
            wc.envelope_header('.'.join(parts))

    @pytest.mark.parametrize('env', ['a.b.c.d', 'a.x.c.d.e', 'a..c.d.',
                                     'x' * 9000, None])
    def test_malformed(self, env):
        with pytest.raises(CryptoError):
            wc.envelope_header(env)


class TestCrossVectors:
    """Vectors shared with the agent (windows/agent/tests/vectors)."""

    @pytest.fixture(scope='class')
    def vectors(self):
        with open(VECTORS) as f:
            return json.load(f)['cases']

    def test_vectors_decrypt(self, vectors):
        assert {c['fng']['typ'] for c in vectors} == {'laps', 'bitlocker'}
        for case in vectors:
            key = jwk.JWK(**case['private_jwk'])
            header, plain = wc.decrypt_envelope(key, case['jwe'])
            assert header['fng'] == case['fng']
            assert plain == case['plaintext']
            assert wc.public_jwk(key) == case['public_jwk']

    def test_vectors_reencrypt(self, vectors):
        for case in vectors:
            key = jwk.JWK(**case['private_jwk'])
            env = wc.encrypt_envelope(key, case['fng'], case['plaintext'])
            assert wc.decrypt_envelope(key, env)[1] == case['plaintext']

    @pytest.mark.parametrize('name', ['jwe-escrow-p384.json',
                                      'jwe-agent-p384.json',
                                      'canonical-json.json'])
    def test_agent_copy_is_identical(self, name):
        agent = os.path.join(os.path.dirname(__file__), '..', '..', 'windows',
                             'agent', 'tests', 'vectors', name)
        if not os.path.exists(agent):
            pytest.skip('agent vectors not present in this tree')
        with open(agent, 'rb') as a, open(os.path.join(DATA, name),
                                          'rb') as b:
            assert a.read() == b.read()

    def test_agent_made_envelopes(self):
        """Envelopes produced by the agent pass the server's strict header
        validation and decrypt (agent -> server direction)."""
        with open(AGENT_VECTORS) as f:
            cases = json.load(f)['cases']
        assert {c['fng']['typ'] for c in cases} == {'laps', 'bitlocker'}
        for case in cases:
            header = wc.envelope_header(case['jwe'])
            assert header['fng'] == case['fng']
            key = jwk.JWK(**case['private_jwk'])
            assert header['kid'] == wc.key_id(key)
            _h, plain = wc.decrypt_envelope(key, case['jwe'])
            assert plain == case['plaintext']

    def test_canonical_json_vectors(self):
        with open(CANONICAL) as f:
            vectors = json.load(f)['vectors']
        for vector in vectors:
            assert wc.canonical_json(vector['input']).decode('utf-8') == \
                vector['canonical']

    def test_concat_kdf_parameters(self, vectors):
        """Decrypt with an independent ECDH + Concat KDF implementation
        (RFC 7518 4.6.2, AlgorithmID A256GCM, empty apu/apv)."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.concatkdf import (
            ConcatKDFHash)
        for case in vectors:
            key = jwk.JWK(**case['private_jwk'])
            priv = serialization.load_pem_private_key(
                key.export_to_pem(private_key=True, password=None), None)
            h64, _ek, iv, ct, tag = case['jwe'].split('.')
            header = json.loads(wc.b64url_decode(h64))
            epk = jwk.JWK(**header['epk'])
            peer = serialization.load_pem_public_key(epk.export_to_pem())
            z = priv.exchange(ec.ECDH(), peer)
            alg = b'A256GCM'
            other = (len(alg).to_bytes(4, 'big') + alg + b'\0' * 4 +
                     b'\0' * 4 + (256).to_bytes(4, 'big'))
            cek = ConcatKDFHash(hashes.SHA256(), 32, other).derive(z)
            plain = AESGCM(cek).decrypt(
                wc.b64url_decode(iv),
                wc.b64url_decode(ct) + wc.b64url_decode(tag),
                h64.encode('ascii'))
            assert json.loads(plain) == case['plaintext']
