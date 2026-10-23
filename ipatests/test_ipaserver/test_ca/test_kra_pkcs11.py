#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""KRA on real PKCS#11 tokens (NSS softoken and SoftHSM2).

The oracle's TEST-ONLY transport and storage keys are imported into each
token (non-extractable, like keys on an HSM); the golden archival and
recovery requests of Dogtag 11.9 clients must work unchanged and the
session keys stay inside the token (``doc/ng/ca-design.md`` 10.5, 18.6).
SoftHSM 2.6 has no RSA-OAEP with SHA-256: the default
``transport_padding`` falls through to PKCS#1 v1.5 via the uniform
``DecryptionError``.
"""

import json
import os

import pytest

from ipaserver.ca import constants, errors
from ipaserver.ca.asn1 import kra as kra_asn1
from ipaserver.ca.token.nss import NSSSoftToken

from ipatests.test_ipaserver.test_ca.test_kra_support import (
    AES_OID, AGENT, DES3_OID, STORAGE, TRANSPORT, FakeAudit,
    FakeKeyRepository, cbc_decrypt, client_algorithm, client_archive_parts,
    decrypt_storage_data, golden_attr_text, golden_key_records,
    golden_kra_keys, legacy_record_data, make_runtime, read_golden_json,
    unb64, wrap_session_key)
from ipatests.test_ipaserver.test_ca.test_token_helpers import (
    import_private_key)

PAYLOAD = b'{"data": "cGtjczExIHZhdWx0"}'


def _attributes(body):
    return {a['name']: a['value'] for a in body['Attributes']['Attribute']}


def _is_nss(token):
    return isinstance(token, NSSSoftToken)


@pytest.fixture
def golden_keys():
    return golden_kra_keys()


@pytest.fixture
def token_kra(any_token, golden_keys, ca_config_factory):
    """``make(kra_options=None)`` -> (kra, repository, audit) on the token
    holding the golden KRA keys (imported non-extractable)."""
    for nickname, (key, cert_der) in golden_keys.items():
        import_private_key(any_token, nickname, key, extractable=False)
        any_token.import_certificate(nickname, cert_der)

    def make(kra_options=None):
        config = ca_config_factory(
            overrides={'kra': kra_options} if kra_options else None)
        repo = FakeKeyRepository()
        audit = FakeAudit()
        runtime = make_runtime(config, any_token, repository=repo,
                               audit=audit, clock=repo.clock)
        return runtime.kra, repo, audit
    return make


def _archive(kra, public, plaintext=PAYLOAD, client_id='ipa:/v',
             oid=AES_OID, wrap='pkcs1v15', oaep_hash='sha256'):
    session, data, iv, _algo = client_archive_parts(public, plaintext, oid,
                                                    wrap, oaep_hash)
    return kra.archive(client_id, 'passPhrase', session, data,
                       constants.oid_to_brace(oid), iv, AGENT)


def _recover(kra, public, key_id, oid=AES_OID, wrap='pkcs1v15',
             oaep_hash='sha256'):
    algo = client_algorithm(oid)
    session = wrap_session_key(public, algo.key, wrap, oaep_hash)
    key_data = kra.recover(key_id, session, constants.oid_to_brace(oid),
                           'AES/CBC/PKCS5Padding', AGENT)
    return cbc_decrypt(algo, key_data.nonce_data,
                       key_data.wrapped_private_data), key_data


class TestTokenKRA:

    def test_transport_certificate(self, token_kra, golden_keys):
        kra, _repo, _audit = token_kra()
        assert kra.transport_certificate() == golden_keys[TRANSPORT][1]

    @pytest.mark.parametrize('oid', [AES_OID, DES3_OID])
    def test_round_trip(self, token_kra, golden_keys, oid):
        kra, repo, _audit = token_kra()
        public = golden_keys[TRANSPORT][0].public_key()
        plaintext = os.urandom(1000)
        result = _archive(kra, public, plaintext, oid=oid)
        record = repo.get(result.key_id)
        # readable by Dogtag: independent decryption with the storage key
        assert decrypt_storage_data(record.private_key_data,
                                    record.meta_info,
                                    golden_keys[STORAGE][0]) == plaintext
        for client_oid in (AES_OID, DES3_OID):
            recovered, key_data = _recover(kra, public, result.key_id,
                                           client_oid)
            assert recovered == plaintext
            assert len(key_data.nonce_data) == (
                16 if client_oid == AES_OID else 8)

    def test_session_key_paddings(self, any_token, token_kra, golden_keys):
        kra, repo, _audit = token_kra()
        public = golden_keys[TRANSPORT][0].public_key()
        result = _archive(kra, public, wrap='oaep', oaep_hash='sha1',
                          client_id='ipa:/sha1')
        assert kra.decrypt_record(repo.get(result.key_id)) == PAYLOAD
        recovered, _key_data = _recover(kra, public, result.key_id,
                                        wrap='oaep', oaep_hash='sha1')
        assert recovered == PAYLOAD
        if _is_nss(any_token):
            result = _archive(kra, public, wrap='oaep',
                              client_id='ipa:/sha256')
            recovered, _key_data = _recover(kra, public, result.key_id,
                                            wrap='oaep')
            assert recovered == PAYLOAD
        else:
            # SoftHSM 2.6: no OAEP-SHA256; uniform failure, the 4.x
            # client then retries with PKCS#1 v1.5 on a fresh cache
            with pytest.raises(errors.BadRequestException) as e:
                _archive(kra, public, wrap='oaep', client_id='ipa:/sha256')
            assert e.value.message == 'Unable to unwrap session key'

    def test_golden_rest_vectors(self, token_kra, golden_keys):
        """rest/kra/14 archived on the token, rest/kra/17 recovered from
        the oracle's own record."""
        kra, repo, _audit = token_kra()
        secrets = read_golden_json('rest', 'kra', 'secrets-TEST-ONLY.json')
        expected = secrets['archive_v2']['plaintext'].encode()
        attrs = _attributes(read_golden_json(
            'rest', 'kra', '14-archive-v2.json')['request']['body'])
        result = kra.archive(
            'ipa:/shared/vrest-ng', attrs['dataType'],
            unb64(attrs['transWrappedSessionKey']),
            unb64(attrs['wrappedPrivateData']), attrs['algorithmOID'],
            unb64(attrs['symmetricAlgorithmParams']), AGENT)
        stored = json.loads(kra.decrypt_record(repo.get(result.key_id)))
        assert unb64(stored['data']) == expected
        exchange = read_golden_json('rest', 'kra', '17-retrieve-v2.json')
        attrs = _attributes(exchange['request']['body'])
        key_id = int(attrs['keyId'], 16)
        for _dn, entry in golden_key_records():
            if golden_attr_text(entry, 'cn') == str(key_id):
                repo.load_entry(entry)
        repo.set_status(key_id, 'active')
        key_data = kra.recover(
            key_id, unb64(attrs['transWrappedSessionKey']),
            attrs['payloadEncryptionOID'], attrs['payloadWrappingName'],
            AGENT)
        algo = client_algorithm(AES_OID, bytes.fromhex(
            secrets['retrieve_v2']['session_key']))
        plaintext = cbc_decrypt(algo, key_data.nonce_data,
                                key_data.wrapped_private_data)
        assert unb64(json.loads(plaintext)['data']) == expected
        assert key_data.encrypt_algorithm_oid == \
            exchange['response']['body']['encryptAlgorithmOID']

    def test_golden_records(self, token_kra):
        kra, repo, _audit = token_kra()
        for _dn, entry in golden_key_records():
            record = repo.get(repo.load_entry(entry))
            data = json.loads(kra.decrypt_record(record))
            assert set(data) <= {'data', 'encrypted_key'}

    def test_legacy_record(self, token_kra, golden_keys):
        kra, repo, _audit = token_kra()
        public = golden_keys[TRANSPORT][0].public_key()
        record = repo.add('ipa:/legacy', 'passPhrase', legacy_record_data(
            PAYLOAD, golden_keys[STORAGE][0].public_key()), {}, AGENT,
            AGENT)
        assert kra.decrypt_record(repo.get(record.key_id)) == PAYLOAD
        recovered, _key_data = _recover(kra, public, record.key_id)
        assert recovered == PAYLOAD

    def test_storage_wrap_oaep(self, any_token, token_kra, golden_keys):
        options = {'storage_session_key_wrap': 'rsa-oaep'}
        if not _is_nss(any_token):
            options['oaep_hashes'] = 'sha1'
        kra, repo, _audit = token_kra(options)
        public = golden_keys[TRANSPORT][0].public_key()
        result = _archive(kra, public, wrap='oaep', oaep_hash='sha1')
        record = repo.get(result.key_id)
        assert record.meta_info['sessionKeyWrapAlgorithm'] == 'RSAES-OAEP'
        assert kra.decrypt_record(record) == PAYLOAD

    def test_uniform_archival_failures(self, token_kra, golden_keys):
        kra, repo, _audit = token_kra()
        public = golden_keys[TRANSPORT][0].public_key()
        algo = client_algorithm(AES_OID)
        iv = os.urandom(16)
        good_key = wrap_session_key(public, algo.key)
        data = client_archive_parts(public, PAYLOAD)[1]
        cases = [(b'\xff' * 256, data), (b'\x01' * 10, data),
                 (good_key, data[:-1]), (good_key, data[:8])]
        messages = set()
        for session, payload in cases:
            with pytest.raises(errors.BadRequestException) as e:
                kra.archive('ipa:/v', 'passPhrase', session, payload,
                            AES_OID, iv, AGENT)
            messages.add(json.dumps(e.value.to_dict(), sort_keys=True))
        assert len(messages) == 1
        assert json.loads(messages.pop())['Message'] == \
            'Unable to unwrap session key'
        assert repo.entries == {}

    def test_garbage_recovery_session_key(self, any_token, token_kra,
                                          golden_keys):
        """A random transWrappedSessionKey: NSS PKCS#1 implicit rejection
        may yield a key (Dogtag answered 200, rest/kra/20); otherwise the
        uniform recovery error. The data is never readable."""
        kra, _repo, _audit = token_kra()
        public = golden_keys[TRANSPORT][0].public_key()
        result = _archive(kra, public)
        modulus = public.public_numbers().n
        garbage = (int.from_bytes(os.urandom(256), 'big') % modulus) \
            .to_bytes(256, 'big')
        try:
            key_data = kra.recover(result.key_id, garbage,
                                   '{2 16 840 1 101 3 4 1 2}', None, AGENT)
        except errors.PKIException as e:
            assert type(e) is errors.PKIException
            assert e.message == 'Unable to recover key'
        else:
            assert _is_nss(any_token)
            assert PAYLOAD not in key_data.wrapped_private_data
        # a ciphertext of the wrong length never unwraps
        with pytest.raises(errors.PKIException) as e:
            kra.recover(result.key_id, b'\x01' * 10,
                        '{2 16 840 1 101 3 4 1 2}', None, AGENT)
        assert e.value.message == 'Unable to recover key'

    def test_stored_session_key_stays_in_token(self, any_token, token_kra,
                                               golden_keys, monkeypatch):
        """Every unwrap creates a sensitive, non-extractable session
        object that is destroyed after use."""
        kra, _repo, _audit = token_kra()
        public = golden_keys[TRANSPORT][0].public_key()
        result = _archive(kra, public)
        seen = []
        original = type(any_token).rsa_unwrap_secret

        def spy(self, *args, **kwargs):
            secret = original(self, *args, **kwargs)
            seen.append(secret)
            return secret
        monkeypatch.setattr(type(any_token), 'rsa_unwrap_secret', spy)
        _recover(kra, public, result.key_id)
        assert len(seen) >= 2       # client key + stored key
        for secret in seen:
            assert secret.extractable is False
            assert secret.handle is None    # destroyed

    def test_record_format_matches_dogtag(self, token_kra, golden_keys):
        kra, repo, _audit = token_kra()
        public = golden_keys[TRANSPORT][0].public_key()
        record = repo.get(_archive(kra, public).key_id)
        session, payload = kra_asn1.decode_storage_data(
            record.private_key_data)
        assert len(session) == 256
        assert len(payload) == 32           # 28 octets + padding
        golden = [e for _dn, e in golden_key_records()][0]
        golden_names = [v.decode().split(':')[0]
                        for k, values in golden.items()
                        if k.lower() == 'metainfo' for v in values]
        names = [v.decode().split(':')[0]
                 for v in repo.entries[record.key_id]['metaInfo']]
        assert names == golden_names
