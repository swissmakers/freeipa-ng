#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.kra` (``doc/ng/ca-design.md`` 8.11, 10.5,
18.6) with the in-memory SoftToken and key repository.

Golden vectors: the oracle's ``keyRecord`` entries
(``ldif/o=ipaca.ldif``) decrypted with the TEST-ONLY storage key, and the
archival/recovery requests of ``rest/kra/14,17`` and ``ipa-wire/66-71``
unwrapped with the TEST-ONLY transport key (MANIFEST 6.7). The real
PKCS#11 tokens are covered by ``test_kra_pkcs11.py``, the 389-ds
repository by ``test_kra_ldap.py`` and the IPA vault client code by
``test_kra_vault_client.py``.
"""

import datetime
import fcntl
import json
import logging
import os
import stat
import threading

import pytest

from cryptography.hazmat.primitives.ciphers import Cipher, modes

from ipaserver.ca import audit as audit_mod
from ipaserver.ca import constants, errors
from ipaserver.ca import kra as kra_mod
from ipaserver.ca.asn1 import kra as kra_asn1
from ipaserver.ca.profile.context import AuthToken

from ipatests.test_ipaserver.test_ca.test_kra_support import (
    AES_BRACE, AES_OID, AGENT, DES3_BRACE, DES3_OID, DOGTAG_META, NOW,
    STORAGE, TRANSPORT, FakeAudit, FakeKeyRepository, b64, cbc_decrypt,
    cbc_encrypt, client_algorithm, client_archive_parts,
    decrypt_storage_data, fresh_kra_keys, golden_attr_text,
    golden_key_records, golden_kra_keys, legacy_record_data, make_runtime,
    read_golden_json, rsa_key, soft_token, unb64, wrap_session_key)

UTC = datetime.timezone.utc
CLIENT_ID = 'ipa:/users/admin/vault1'
PAYLOAD = b'{"data": "c2VjcmV0IHZhdWx0IGRhdGE="}'
ALL_PADDINGS = [('pkcs1v15', 'sha256'), ('oaep', 'sha256'),
                ('oaep', 'sha1')]


@pytest.fixture
def kra_keys():
    return fresh_kra_keys()


@pytest.fixture
def audit():
    return FakeAudit()


@pytest.fixture
def repo():
    from ipaserver.ca.clock import FixedClock
    return FakeKeyRepository(FixedClock(NOW))


@pytest.fixture
def kra_factory(ca_config_factory, kra_keys, repo, audit):
    """``make(kra_options=None, keys=None)`` -> KeyRecoveryAuthority."""
    def make(kra_options=None, keys=None, token=None):
        overrides = {'kra': kra_options} if kra_options else None
        config = ca_config_factory(overrides=overrides)
        if token is None:
            token = soft_token(kra_keys if keys is None else keys)
        runtime = make_runtime(config, token, repository=repo, audit=audit,
                               clock=repo.clock)
        return runtime.kra
    return make


@pytest.fixture
def kra(kra_factory):
    return kra_factory()


@pytest.fixture
def transport_public(kra_keys):
    return kra_keys[TRANSPORT][0].public_key()


@pytest.fixture
def storage_key(kra_keys):
    return kra_keys[STORAGE][0]


def archive(kra, transport_public, plaintext=PAYLOAD, client_id=CLIENT_ID,
            oid=AES_OID, wrap='pkcs1v15', oaep_hash='sha256', **kwargs):
    session, data, iv, _algo = client_archive_parts(
        transport_public, plaintext, oid, wrap, oaep_hash)
    return kra.archive(client_id, 'passPhrase', session, data,
                       kwargs.pop('algorithm_oid', oid), iv,
                       kwargs.pop('agent', AGENT), **kwargs)


def recover(kra, transport_public, key_id, oid=AES_OID, wrap='pkcs1v15',
            oaep_hash='sha256', wrapping_name='AES/CBC/PKCS5Padding'):
    """Recover like the 4.13.4 framework; returns (KeyData, plaintext)."""
    algo = client_algorithm(DES3_OID if oid is None else oid)
    session = wrap_session_key(transport_public, algo.key, wrap, oaep_hash)
    key_data = kra.recover(key_id, session,
                           None if oid is None else constants.oid_to_brace(
                               oid),
                           wrapping_name, AGENT)
    return key_data, cbc_decrypt(algo, key_data.nonce_data,
                                 key_data.wrapped_private_data)


def inner(plaintext):
    """``data`` of IPA vault JSON."""
    return unb64(json.loads(plaintext)['data'])


def raw_cbc(algo, iv, data):
    """CBC without padding: block aligned data whose padding is invalid."""
    enc = Cipher(algo, modes.CBC(iv)).encryptor()
    return enc.update(data) + enc.finalize()


def error_body(exc_info):
    exc = exc_info.value
    return type(exc), exc.to_dict(), exc.code, str(exc)


# ---------------------------------------------------------------------------
# transport certificate
# ---------------------------------------------------------------------------

class TestTransportCertificate:

    def test_transport_certificate(self, kra, kra_keys):
        assert kra.transport_certificate() == kra_keys[TRANSPORT][1]

    def test_missing_transport_certificate(self, kra_factory, kra_keys):
        kra = kra_factory(keys={STORAGE: kra_keys[STORAGE]})
        with pytest.raises(errors.PKIException) as e:
            kra.transport_certificate()
        assert e.value.code == 500
        assert e.value.message == 'KRA transport certificate not found'

    def test_runtime_required(self):
        with pytest.raises(errors.CAValueError):
            kra_mod.KeyRecoveryAuthority(None)


# ---------------------------------------------------------------------------
# archival
# ---------------------------------------------------------------------------

class TestArchive:

    def test_record_layout(self, kra, repo, transport_public, storage_key,
                           audit):
        result = archive(kra, transport_public)
        assert isinstance(result, kra_mod.KeyArchivalResult)
        assert result.key_id.bit_length() == 128
        assert result.request_id.bit_length() == 128
        assert result.created == NOW
        assert 'KeyArchivalResult' in repr(result)
        record = repo.get(result.key_id)
        assert record.client_key_id == CLIENT_ID
        assert record.status == 'active'
        assert record.data_type == 'passPhrase'
        assert record.owner_name == record.archived_by == AGENT
        assert record.key_state == 'VALID'
        assert record.realm is None and record.algorithm is None
        assert record.key_size is None and record.public_key_data is None
        assert record.created == NOW
        # exactly the metaInfo Dogtag 11.9 writes (design 8.11), in the
        # oracle's order
        meta = dict(record.meta_info)
        iv = unb64(meta.pop('payloadEncryptionIV'))
        assert len(iv) == 16
        assert meta == DOGTAG_META
        attrs = repo.entries[result.key_id]
        names = [v.decode().split(':')[0] for v in attrs['metaInfo']]
        assert names == ['sessionKeyWrapAlgorithm', 'payloadEncrypted',
                         'sessionKeyKeyGenAlgorithm', 'sessionKeyType',
                         'sessionKeyLength', 'payloadEncryptionOID',
                         'payloadEncryptionIV', 'payloadWrapAlgorithm']
        # StorageData: RSA PKCS#1 v1.5 wrapped AES-128 key + CBC payload,
        # decrypted independently of the KRA
        session, payload = kra_asn1.decode_storage_data(
            record.private_key_data)
        assert len(session) == 256 and len(payload) % 16 == 0
        assert decrypt_storage_data(record.private_key_data,
                                    record.meta_info,
                                    storage_key) == PAYLOAD
        assert kra.decrypt_record(record) == PAYLOAD
        _event, subject, outcome, attrs = audit.events(
            'SECURITY_DATA_ARCHIVAL_REQUEST')[-1]
        assert (subject, outcome) == (AGENT, 'Success')
        assert attrs == {'ClientKeyID': CLIENT_ID,
                         'KeyID': '0x%x' % result.key_id,
                         'RequestID': '0x%x' % result.request_id,
                         'DataType': 'passPhrase', 'AlgorithmOID': AES_OID}

    @pytest.mark.parametrize('oid', [AES_OID, DES3_OID])
    @pytest.mark.parametrize('wrap, oaep_hash', ALL_PADDINGS)
    def test_session_key_paddings(self, kra, repo, transport_public,
                                  storage_key, oid, wrap, oaep_hash):
        plaintext = os.urandom(333)
        result = archive(kra, transport_public, plaintext, oid=oid,
                         wrap=wrap, oaep_hash=oaep_hash)
        record = repo.get(result.key_id)
        # storage always uses AES-128 whatever the client cipher
        assert record.meta_info['sessionKeyType'] == 'AES'
        assert decrypt_storage_data(record.private_key_data,
                                    record.meta_info,
                                    storage_key) == plaintext

    @pytest.mark.parametrize('oid_text', [AES_OID, AES_BRACE,
                                          ' {2 16 840 1 101 3 4 1 2} '])
    def test_oid_notations(self, kra, transport_public, oid_text):
        archive(kra, transport_public, algorithm_oid=oid_text)

    def test_des3_brace(self, kra, transport_public):
        archive(kra, transport_public, oid=DES3_OID,
                algorithm_oid=DES3_BRACE)

    def test_empty_vault(self, kra, repo, transport_public):
        """vault_add archives an empty JSON document; CBC of b'' too."""
        for plaintext in (b'', b'{"data": ""}'):
            result = archive(kra, transport_public, plaintext,
                             client_id='ipa:/x/%d' % len(plaintext))
            assert kra.decrypt_record(repo.get(result.key_id)) == plaintext

    def test_auth_token_agent(self, kra, repo, transport_public):
        token = AuthToken('raCertAuth', 'ipakra',
                          groups=('Data Recovery Manager Agents',))
        result = archive(kra, transport_public, agent=token)
        assert repo.get(result.key_id).owner_name == 'ipakra'

    def test_duplicate_active(self, kra, repo, transport_public, audit):
        first = archive(kra, transport_public)
        with pytest.raises(errors.BadRequestException) as e:
            archive(kra, transport_public)
        assert e.value.code == 400
        assert e.value.message == \
            'Can not archive already active existing key!'
        assert repo.statuses(CLIENT_ID) == [(first.key_id, 'active')]
        _event, _subject, outcome, attrs = audit.events(
            'SECURITY_DATA_ARCHIVAL_REQUEST')[-1]
        assert outcome == 'Failure'
        assert attrs['Info'] == e.value.message

    def test_ipa_flow_deactivate_then_archive(self, kra, repo,
                                              transport_public):
        """4.13.4 vault_archive_internal: deactivate, then archive."""
        first = archive(kra, transport_public, b'v1')
        for record in kra.list_keys(CLIENT_ID, 'active')[0]:
            kra.set_key_status(record.key_id, 'inactive', AGENT)
        repo.clock.advance(5)
        second = archive(kra, transport_public, b'v2')
        assert repo.statuses(CLIENT_ID) == [(first.key_id, 'inactive'),
                                            (second.key_id, 'active')]
        assert kra.decrypt_record(repo.get(second.key_id)) == b'v2'

    def test_replace_active(self, kra, repo, transport_public, audit):
        first = archive(kra, transport_public, b'v1')
        repo.clock.advance(5)
        second = archive(kra, transport_public, b'v2', replace_active=True)
        assert repo.statuses(CLIENT_ID) == [(first.key_id, 'inactive'),
                                            (second.key_id, 'active')]
        change = audit.events('KEY_STATUS_CHANGE')[-1]
        assert change[3] == {'KeyID': '0x%x' % first.key_id,
                             'OldStatus': 'active', 'NewStatus': 'inactive'}
        # replacing without an active record works as well
        third = archive(kra, transport_public, b'v3', client_id='ipa:/new',
                        replace_active=True)
        assert repo.statuses('ipa:/new') == [(third.key_id, 'active')]

    def test_replace_active_older_creation_time(self, kra, repo,
                                                transport_public):
        """Records found before the add are replaced whatever their date
        (clock skew between servers)."""
        repo.clock.advance(3600)
        first = archive(kra, transport_public, b'v1')
        repo.clock.advance(-7200)
        second = archive(kra, transport_public, b'v2', replace_active=True)
        assert dict(repo.statuses(CLIENT_ID)) == {
            first.key_id: 'inactive', second.key_id: 'active'}

    def _concurrent_record(self, repo, created_offset):
        """find hook adding a concurrent archival before the post check."""
        def hook(kwargs):
            if kwargs['size'] == 1 or hook.done:
                return
            hook.done = True
            saved = repo.clock.now()
            repo.clock.set(saved + datetime.timedelta(
                seconds=created_offset))
            hook.record = repo.add(CLIENT_ID, 'passPhrase', b'\x30\x00',
                                   {}, AGENT, AGENT)
            repo.clock.set(saved)
        hook.done = False
        repo.find_hook = hook
        return hook

    def test_concurrent_older_archival_wins(self, kra, repo,
                                            transport_public):
        hook = self._concurrent_record(repo, -10)
        with pytest.raises(errors.BadRequestException) as e:
            archive(kra, transport_public)
        assert e.value.message == \
            'Can not archive already active existing key!'
        statuses = dict(repo.statuses(CLIENT_ID))
        assert statuses.pop(hook.record.key_id) == 'active'
        assert list(statuses.values()) == ['inactive']

    def test_concurrent_newer_archival_loses(self, kra, repo,
                                             transport_public):
        hook = self._concurrent_record(repo, 10)
        result = archive(kra, transport_public)
        # the newer concurrent writer withdraws its own record
        statuses = dict(repo.statuses(CLIENT_ID))
        assert statuses == {result.key_id: 'active',
                            hook.record.key_id: 'active'}

    def test_concurrent_replace_newest_wins(self, kra, repo,
                                            transport_public):
        hook = self._concurrent_record(repo, -10)
        result = archive(kra, transport_public, replace_active=True)
        assert dict(repo.statuses(CLIENT_ID)) == {
            result.key_id: 'active', hook.record.key_id: 'inactive'}

    @pytest.mark.parametrize('replace', [False, True])
    def test_threads_leave_one_active_record(self, kra, repo,
                                             transport_public, replace):
        """Concurrent archivals of one client key id on one host.

        Without *replace* every thread passes the early duplicate check
        before any record exists; the archival lock makes the
        authoritative check see the winner.
        """
        count = 6
        barrier = threading.Barrier(count, timeout=60)
        local = threading.local()

        def hook(kwargs):
            # the first search of each thread is its early duplicate check
            if not getattr(local, 'checked', False):
                local.checked = True
                barrier.wait()
        if not replace:
            repo.find_hook = hook
        parts = [client_archive_parts(transport_public, b'%d' % i)
                 for i in range(count)]
        outcomes = []

        def run(i):
            session, data, iv, _algo = parts[i]
            try:
                kra.archive(CLIENT_ID, 'passPhrase', session, data, AES_OID,
                            iv, AGENT, replace_active=replace)
            except errors.BadRequestException as e:
                outcomes.append(e.message)
            else:
                outcomes.append('ok')
        threads = [threading.Thread(target=run, args=(i,))
                   for i in range(count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        repo.find_hook = None
        statuses = [s for _k, s in repo.statuses(CLIENT_ID)]
        assert statuses.count('active') == 1
        if replace:
            assert outcomes == ['ok'] * count
            assert len(statuses) == count
        else:
            assert sorted(outcomes) == sorted(
                ['ok'] + ['Can not archive already active existing key!'] *
                (count - 1))
            assert statuses == ['active']

    def test_archival_lock_file(self, kra, ca_config_factory,
                                transport_public):
        archive(kra, transport_public)
        path = os.path.join(kra.runtime.config.paths.run_dir,
                            kra_mod.ARCHIVAL_LOCK_NAME)
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600

    def test_archival_lock_busy(self, kra, transport_public, monkeypatch,
                                repo):
        monkeypatch.setattr(kra_mod, 'ARCHIVAL_LOCK_TIMEOUT', 0.05)
        run_dir = kra.runtime.config.paths.run_dir
        os.makedirs(run_dir, exist_ok=True)
        path = os.path.join(run_dir, kra_mod.ARCHIVAL_LOCK_NAME)
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with pytest.raises(errors.ServiceUnavailableException) as e:
                archive(kra, transport_public)
            assert e.value.code == 503
        finally:
            os.close(fd)
        assert repo.entries == {}
        archive(kra, transport_public)

    def test_archival_lock_unusable(self, kra_factory, transport_public,
                                    ca_tmpdir, caplog):
        kra = kra_factory()
        missing = os.path.join(ca_tmpdir, 'no', 'such', 'dir')
        kra.runtime.config.paths._values['run_dir'] = missing
        caplog.set_level(logging.WARNING, logger='ipaserver.ca.kra')
        archive(kra, transport_public)
        assert 'serialised per process only' in caplog.text
        assert not os.path.exists(missing)

    def test_uniform_failures(self, kra, kra_keys, transport_public, repo,
                              audit):
        """Padding and payload failures are indistinguishable (10.5)."""
        algo = client_algorithm(AES_OID)
        iv = os.urandom(16)
        good_key = wrap_session_key(transport_public, algo.key)
        good_data = cbc_encrypt(algo, iv, PAYLOAD)
        # block aligned plaintext ending in 0x00: invalid PKCS#7 padding
        bad_padding = raw_cbc(algo, iv, b'\x00' * 32)
        other = rsa_key(3).public_key()
        cases = {
            # RSA padding failures
            'out of range': (b'\xff' * 256, good_data),
            'short': (b'\x00' * 10, good_data),
            'other key OAEP': (wrap_session_key(other, algo.key, 'oaep'),
                               good_data),
            'oversized': (b'\x01' * 4096, good_data),
            # payload failures with the right session key
            'bad padding': (good_key, bad_padding),
            'truncated': (good_key, good_data[:-1]),
            'one block short': (good_key, good_data[:8]),
            # DES3 key for an AES request (template length mismatch)
            'wrong key length': (wrap_session_key(
                transport_public, os.urandom(24)), good_data),
        }
        bodies = set()
        for name, (session, data) in cases.items():
            with pytest.raises(errors.BadRequestException) as e:
                kra.archive(CLIENT_ID, 'passPhrase', session, data, AES_OID,
                            iv, AGENT)
            exc_type, body, code, text = error_body(e)
            bodies.add((exc_type, json.dumps(body, sort_keys=True), code,
                        text))
            assert e.value.__cause__ is None, name
        assert bodies == {(errors.BadRequestException, json.dumps(
            {'Attributes': {'Attribute': []},
             'ClassName': 'com.netscape.certsrv.base.BadRequestException',
             'Code': 400, 'Message': 'Unable to unwrap session key'},
            sort_keys=True), 400, 'Unable to unwrap session key')}
        assert repo.entries == {}
        infos = {r[3]['Info'] for r in audit.events(
            'SECURITY_DATA_ARCHIVAL_REQUEST')}
        assert infos == {'session key unwrap or payload decryption failed'}
        # and the good combination works
        kra.archive(CLIENT_ID, 'passPhrase', good_key, good_data, AES_OID,
                    iv, AGENT)

    def test_missing_token_mechanism(self, kra_factory, kra_keys,
                                     transport_public):
        """A token without the cipher: explicit error, not uniform."""
        from ipaserver.ca.token import pkcs11 as p11
        token = soft_token(kra_keys)
        token.mechanisms = frozenset((p11.CKM_AES_CBC_PAD,))
        kra = kra_factory(token=token)
        archive(kra, transport_public)
        with pytest.raises(errors.MechanismNotSupported):
            archive(kra, transport_public, client_id='ipa:/des3',
                    oid=DES3_OID)

    def test_key_dependent_mechanism_error_is_uniform(self, kra,
                                                      transport_public,
                                                      monkeypatch):
        """SoftHSM cannot fix CKA_VALUE_LEN: a PKCS#1 implicit-rejection
        key of another length fails in C_DecryptInit with
        CKR_MECHANISM_INVALID; that is one more failed attempt."""
        token = kra.runtime.token
        original = token.decrypt
        calls = []

        def decrypt(secret, mechanism, iv, data):
            calls.append(mechanism)
            if len(calls) == 1 or fail_always:
                raise errors.MechanismNotSupported('C_DecryptInit failed')
            return original(secret, mechanism, iv, data)
        monkeypatch.setattr(token, 'decrypt', decrypt)
        monkeypatch.setattr(kra, '_transport_attempts', lambda: [
            ('pkcs1v15', 'sha256'), ('pkcs1v15', 'sha256')])
        fail_always = False
        archive(kra, transport_public)
        # two transport attempts, then the storage self-check
        assert len(calls) == 3
        fail_always = True
        with pytest.raises(errors.BadRequestException) as e:
            archive(kra, transport_public, client_id='ipa:/other')
        assert e.value.message == 'Unable to unwrap session key'

    def test_validation_messages(self, kra, transport_public):
        session, data, iv, _algo = client_archive_parts(transport_public,
                                                        PAYLOAD)
        valid = dict(client_key_id=CLIENT_ID, data_type='passPhrase',
                     trans_wrapped_session_key=session, wrapped_data=data,
                     algorithm_oid=AES_BRACE, iv=iv, agent=AGENT)
        cases = [
            ({'client_key_id': None}, 'Invalid key archival request.'),
            ({'client_key_id': ' '}, 'Invalid key archival request.'),
            ({'data_type': None}, 'Invalid key archival request.'),
            ({'wrapped_data': b''},
             'Invalid key archival request.  No data to archive'),
            ({'trans_wrapped_session_key': None},
             kra_mod.MSG_MISSING_PARAMETERS),
            ({'algorithm_oid': None}, kra_mod.MSG_MISSING_PARAMETERS),
            ({'iv': None}, kra_mod.MSG_MISSING_PARAMETERS),
            ({'data_type': 'symmetricKey'},
             'Data type symmetricKey not supported'),
            ({'data_type': 'asymmetricKey'},
             'Data type asymmetricKey not supported'),
            ({'algorithm_oid': 'not an oid'},
             'Invalid algorithm OID: not an oid'),
            ({'algorithm_oid': '{2 16 840 1 101 3 4 1 42}'},
             'Unsupported algorithm OID: 2.16.840.1.101.3.4.1.42'),
            ({'iv': b'\x00' * 8},
             'Invalid key archival request.  Invalid symmetric key '
             'parameters'),
            ({'client_key_id': 'ipa:/' + 'x' * 1100},
             'Invalid client key ID'),
            ({'client_key_id': 'ipa:/a\nb'}, 'Invalid client key ID'),
        ]
        for change, message in cases:
            args = dict(valid, **change)
            with pytest.raises(errors.BadRequestException) as e:
                kra.archive(**args)
            assert e.value.message == message, change
        for change in ({'trans_wrapped_session_key': 'text'},
                       {'wrapped_data': 1}, {'iv': [1]},
                       {'client_key_id': 1}, {'algorithm_oid': b'x'},
                       {'agent': None}, {'agent': ''},
                       {'agent': object()}):
            with pytest.raises(errors.CAValueError):
                kra.archive(**dict(valid, **change))
        with pytest.raises(errors.CAValueError):
            kra.archive(replace_active='yes', **valid)
        kra.archive(**valid)

    def test_des3_disabled(self, kra_factory, transport_public):
        kra = kra_factory({'allow_des3': 'false'})
        with pytest.raises(errors.BadRequestException) as e:
            archive(kra, transport_public, oid=DES3_OID)
        assert e.value.message == \
            'Unsupported algorithm OID: 1.2.840.113549.3.7'
        archive(kra, transport_public)

    def test_max_data_size(self, kra_factory, repo, transport_public):
        kra = kra_factory({'max_data_size': '64'})
        result = archive(kra, transport_public, b'x' * 64)
        assert kra.decrypt_record(repo.get(result.key_id)) == b'x' * 64
        for size, client_id in ((65, 'ipa:/a'), (81, 'ipa:/b')):
            # 65 passes the ciphertext bound (80) and fails afterwards
            with pytest.raises(errors.BadRequestException) as e:
                archive(kra, transport_public, b'x' * size,
                        client_id=client_id)
            assert e.value.message.startswith('Security data too large')
            assert e.value.message.endswith('(maximum 64)')
        assert len(repo.entries) == 1

    def test_ephemeral_requests_only(self, kra_factory, transport_public,
                                     ca_config_factory, monkeypatch):
        # the configuration refuses false (design 6) ...
        with pytest.raises(errors.ConfigError):
            ca_config_factory(overrides={
                'kra': {'ephemeral_requests': 'false'}})
        # ... and the KRA itself refuses to run without ephemeral requests
        from ipaserver.ca.config import Section
        kra = kra_factory()
        values = {key: kra._config[key] for key in kra._config}
        values['ephemeral_requests'] = False
        monkeypatch.setattr(type(kra), '_config',
                            property(lambda self: Section('kra', values)))
        with pytest.raises(errors.NotSupported):
            archive(kra, transport_public)
        with pytest.raises(errors.NotSupported):
            kra.recover(1, b'x', AES_BRACE, None, AGENT)

    def test_transport_padding_pkcs1_only(self, kra_factory,
                                          transport_public):
        kra = kra_factory({'transport_padding': 'pkcs1v15'})
        archive(kra, transport_public, client_id='ipa:/a')
        with pytest.raises(errors.BadRequestException) as e:
            archive(kra, transport_public, client_id='ipa:/b', wrap='oaep')
        assert e.value.message == 'Unable to unwrap session key'

    def test_transport_padding_oaep_only(self, kra_factory,
                                         transport_public):
        """A KRA refusing PKCS#1 v1.5 (the 4.x client retries with OAEP
        on the resulting EncodingError, AN/dogtag-api-contract 5.4)."""
        kra = kra_factory({'transport_padding': 'oaep',
                           'oaep_hashes': 'sha256'})
        with pytest.raises(errors.BadRequestException):
            archive(kra, transport_public, client_id='ipa:/a')
        with pytest.raises(errors.BadRequestException):
            archive(kra, transport_public, client_id='ipa:/a', wrap='oaep',
                    oaep_hash='sha1')
        archive(kra, transport_public, client_id='ipa:/a', wrap='oaep')

    def test_storage_wrap_oaep(self, kra_factory, repo, transport_public,
                               storage_key):
        kra = kra_factory({'storage_session_key_wrap': 'rsa-oaep'})
        result = archive(kra, transport_public)
        record = repo.get(result.key_id)
        assert record.meta_info['sessionKeyWrapAlgorithm'] == 'RSAES-OAEP'
        assert decrypt_storage_data(record.private_key_data,
                                    record.meta_info,
                                    storage_key) == PAYLOAD
        _key_data, plaintext = recover(kra, transport_public, result.key_id)
        assert plaintext == PAYLOAD

    def test_missing_storage_key(self, kra_factory, kra_keys,
                                 transport_public, repo):
        kra = kra_factory(keys={TRANSPORT: kra_keys[TRANSPORT]})
        with pytest.raises(errors.PKIException) as e:
            archive(kra, transport_public)
        assert e.value.message == 'KRA storage key not found'
        assert repo.entries == {}

    def test_secrets_never_logged_or_audited(self, kra, transport_public,
                                             audit, caplog):
        marker = b'TOP-SECRET-VAULT-MARKER'
        caplog.set_level(logging.DEBUG, logger='ipaserver.ca')
        session, data, iv, algo = client_archive_parts(transport_public,
                                                       marker)
        result = kra.archive(CLIENT_ID, 'passPhrase', session, data,
                             AES_OID, iv, AGENT)
        key_data, plaintext = recover(kra, transport_public, result.key_id)
        assert plaintext == marker
        texts = [caplog.text] + [json.dumps(r) for r in audit.records] + \
            [repr(result), repr(key_data)]
        forbidden = [marker.decode(), b64(marker), b64(session), b64(data),
                     b64(algo.key), b64(key_data.wrapped_private_data),
                     b64(key_data.nonce_data), b64(iv)]
        for text in texts:
            for value in forbidden:
                assert value not in text


# ---------------------------------------------------------------------------
# recovery
# ---------------------------------------------------------------------------

class TestRecover:

    @pytest.mark.parametrize('oid, name, block', [
        (AES_OID, 'AES/CBC/PKCS5Padding/128', 16),
        (DES3_OID, 'DESede/CBC/PKCS5Padding/168', 8)])
    @pytest.mark.parametrize('wrap, oaep_hash', ALL_PADDINGS)
    def test_round_trip(self, kra, transport_public, audit, oid, name,
                        block, wrap, oaep_hash):
        plaintext = os.urandom(100)
        result = archive(kra, transport_public, plaintext)
        key_data, recovered = recover(kra, transport_public, result.key_id,
                                      oid=oid, wrap=wrap,
                                      oaep_hash=oaep_hash)
        assert recovered == plaintext
        assert isinstance(key_data, kra_mod.KeyData)
        assert key_data.encrypt_algorithm_oid == name
        assert len(key_data.nonce_data) == block
        assert len(key_data.wrapped_private_data) % block == 0
        assert key_data.data_type == 'passPhrase'
        assert key_data.request_id.bit_length() == 128
        _event, subject, outcome, attrs = audit.events(
            'SECURITY_DATA_RECOVERY_REQUEST')[-1]
        assert (subject, outcome) == (AGENT, 'Success')
        assert attrs == {'ClientKeyID': CLIENT_ID,
                         'KeyID': '0x%x' % result.key_id,
                         'RequestID': '0x%x' % key_data.request_id,
                         'WrappingName': 'AES/CBC/PKCS5Padding'}

    def test_fresh_nonce_per_recovery(self, kra, transport_public):
        result = archive(kra, transport_public)
        nonces = {recover(kra, transport_public, result.key_id)[0]
                  .nonce_data for _i in range(5)}
        assert len(nonces) == 5

    def test_old_client_without_oid(self, kra, transport_public):
        """No payloadEncryptionOID: DES3 (getOldWrappingParams)."""
        result = archive(kra, transport_public)
        key_data, plaintext = recover(kra, transport_public, result.key_id,
                                      oid=None, wrapping_name=None)
        assert plaintext == PAYLOAD
        assert key_data.encrypt_algorithm_oid == \
            'DESede/CBC/PKCS5Padding/168'
        assert len(key_data.nonce_data) == 8

    @pytest.mark.parametrize('name', sorted(kra_mod._WRAPPING_NAMES))
    def test_wrapping_name_does_not_select_cipher(self, kra,
                                                  transport_public, name):
        """4.13.4 sends the keyset wrap name with the client's OID
        (GOLD/ipa-wire/71: AES/CBC/PKCS5Padding + DES-EDE3-CBC)."""
        result = archive(kra, transport_public)
        _key_data, plaintext = recover(kra, transport_public, result.key_id,
                                      oid=DES3_OID, wrapping_name=name)
        assert plaintext == PAYLOAD

    def test_validation(self, kra, transport_public):
        result = archive(kra, transport_public)
        algo = client_algorithm(AES_OID)
        session = wrap_session_key(transport_public, algo.key)
        cases = [
            ((result.key_id, None, AES_BRACE, None),
             'No wrapping method found.'),
            ((result.key_id, b'', AES_BRACE, None),
             'No wrapping method found.'),
            ((result.key_id, session, 'garbage', None),
             'Invalid payload encryption OID: garbage'),
            ((result.key_id, session, '{2 16 840 1 101 3 4 1 42}', None),
             'Unsupported payload encryption OID: 2.16.840.1.101.3.4.1.42'),
            ((result.key_id, session, AES_BRACE, 'RC4'),
             'Unsupported payload wrapping name: RC4'),
        ]
        for args, message in cases:
            with pytest.raises(errors.BadRequestException) as e:
                kra.recover(*(args + (AGENT,)))
            assert e.value.message == message
        for args in ((0, session, AES_BRACE, None, AGENT),
                     ('0x1', session, AES_BRACE, None, AGENT),
                     (True, session, AES_BRACE, None, AGENT),
                     (1 << 160, session, AES_BRACE, None, AGENT),
                     (result.key_id, 'text', AES_BRACE, None, AGENT),
                     (result.key_id, session, 5, None, AGENT),
                     (result.key_id, session, AES_BRACE, None, None)):
            with pytest.raises(errors.CAValueError):
                kra.recover(*args)

    def test_unknown_key(self, kra, transport_public, audit):
        with pytest.raises(errors.KeyNotFoundException) as e:
            recover(kra, transport_public, 0x7fffffff)
        assert e.value.code == 404
        assert e.value.to_dict() == {
            'Attributes': {'Attribute': [{'name': 'KeyId',
                                          'value': '2147483647'}]},
            'ClassName': 'com.netscape.certsrv.key.KeyNotFoundException',
            'Code': 404, 'Message': 'key not found to recover'}
        assert audit.events()[-1][2] == 'Failure'

    def test_realm_record_invisible(self, kra, repo, transport_public):
        result = archive(kra, transport_public)
        repo.set_attr(result.key_id, 'realm', [b'r1'])
        with pytest.raises(errors.KeyNotFoundException) as e:
            recover(kra, transport_public, result.key_id)
        assert e.value.message == 'key not found to recover'

    def test_inactive_record(self, kra, repo, transport_public):
        result = archive(kra, transport_public)
        for status in ('inactive', 'bogus'):
            repo.set_status(result.key_id, status)
            with pytest.raises(errors.BadRequestException) as e:
                recover(kra, transport_public, result.key_id)
            assert e.value.message == \
                'Unable to recover key: key is not active'

    def test_other_data_types(self, kra, repo, transport_public):
        result = archive(kra, transport_public)
        repo.set_attr(result.key_id, 'dataType', [b'symmetricKey'])
        with pytest.raises(errors.BadRequestException) as e:
            recover(kra, transport_public, result.key_id)
        assert e.value.message == 'Data type symmetricKey not supported'
        repo.set_attr(result.key_id, 'dataType', None)
        with pytest.raises(errors.BadRequestException) as e:
            recover(kra, transport_public, result.key_id)
        assert e.value.message == 'Data type None not supported'

    def test_uniform_failures(self, kra, repo, transport_public, audit,
                              kra_keys):
        """Client key and stored record failures look the same."""
        storage_public = kra_keys[STORAGE][0].public_key()
        algo = client_algorithm(AES_OID)
        good = wrap_session_key(transport_public, algo.key)
        records = {}

        def stored(name, private_key_data=None, meta=None):
            result = archive(kra, transport_public, client_id='ipa:/' + name)
            if private_key_data is not None:
                repo.set_attr(result.key_id, 'privateKeyData',
                              [private_key_data])
            if meta is not None:
                repo.set_attr(result.key_id, 'metaInfo',
                              [v.encode() for v in meta])
            records[name] = result.key_id
            return result.key_id

        ok = stored('ok')
        original = repo.get(ok)
        _session, payload = kra_asn1.decode_storage_data(
            original.private_key_data)
        key = os.urandom(16)
        iv = unb64(original.meta_info['payloadEncryptionIV'])
        bad_padding = kra_asn1.encode_storage_data(
            wrap_session_key(storage_public, key),
            raw_cbc(client_algorithm(AES_OID, key), iv, b'\x00' * 32))
        meta = ['%s:%s' % kv for kv in original.meta_info.items()]
        cases = [
            ('garbage client key', ok, b'\xff' * 256),
            ('short client key', ok, b'\x01' * 12),
            ('oversized client key', ok, b'\x01' * 4096),
            ('DES3 key for AES', ok,
             wrap_session_key(transport_public, os.urandom(24))),
            ('record padding', stored('pad', bad_padding), good),
            ('record session', stored('session', kra_asn1.encode_storage_data(
                b'\xff' * 256, payload)), good),
            ('record DER', stored('der', b'\x30\x03\x04\x01\x00'), good),
            ('record not DER', stored('notder', b'\x01\x02'), good),
            ('wrap mode', stored('wrap', meta=[m.replace(
                'payloadEncrypted:true', 'payloadEncrypted:false')
                for m in meta]), good),
            ('bad metaInfo', stored('meta', meta=[
                m for m in meta if not m.startswith('sessionKeyLength')]),
             good),
            ('unknown cipher', stored('cipher', meta=[m.replace(
                AES_OID, '2.16.840.1.101.3.4.1.42') for m in meta]), good),
        ]
        bodies = set()
        for name, key_id, session_key in cases:
            with pytest.raises(errors.PKIException) as e:
                kra.recover(key_id, session_key, AES_BRACE,
                            'AES/CBC/PKCS5Padding', AGENT)
            assert type(e.value) is errors.PKIException, name
            assert e.value.__cause__ is None
            bodies.add(json.dumps(e.value.to_dict(), sort_keys=True))
        assert bodies == {json.dumps(
            {'Attributes': {'Attribute': []},
             'ClassName': 'com.netscape.certsrv.base.PKIException',
             'Code': 500, 'Message': 'Unable to recover key'},
            sort_keys=True)}
        failures = [r for r in audit.events('SECURITY_DATA_RECOVERY_REQUEST')
                    if r[2] == 'Failure']
        assert len(failures) == len(cases)
        assert {r[3]['Info'] for r in failures} == {'recovery failed'}
        # the intact record is still recoverable
        _key_data, plaintext = recover(kra, transport_public, ok)
        assert plaintext == PAYLOAD

    def test_des3_disabled(self, kra_factory, repo, kra_keys,
                           transport_public):
        kra = kra_factory({'allow_des3': 'false'})
        result = archive(kra, transport_public)
        with pytest.raises(errors.BadRequestException) as e:
            recover(kra, transport_public, result.key_id, oid=DES3_OID)
        assert e.value.message == \
            'Unsupported payload encryption OID: 1.2.840.113549.3.7'
        with pytest.raises(errors.BadRequestException):
            recover(kra, transport_public, result.key_id, oid=None)
        # legacy DES3 records cannot be decrypted either
        legacy = repo.add('ipa:/legacy', 'passPhrase', legacy_record_data(
            PAYLOAD, kra_keys[STORAGE][0].public_key()), {}, AGENT, AGENT)
        with pytest.raises(errors.PKIException) as e:
            recover(kra, transport_public, legacy.key_id)
        assert e.value.message == 'Unable to recover key'
        with pytest.raises(errors.NotSupported):
            kra.decrypt_record(repo.get(legacy.key_id))


# ---------------------------------------------------------------------------
# stored records (golden and legacy)
# ---------------------------------------------------------------------------

@pytest.fixture
def golden_kra(ca_config_factory, repo, audit):
    keys = golden_kra_keys()
    config = ca_config_factory()
    runtime = make_runtime(config, soft_token(keys), repository=repo,
                           audit=audit, clock=repo.clock)
    return runtime.kra, keys


class TestStoredRecords:

    def test_golden_records(self, golden_kra, repo):
        """Every keyRecord the oracle stored decrypts (MANIFEST 6.7)."""
        kra, keys = golden_kra
        rest_secrets = read_golden_json('rest', 'kra',
                                        'secrets-TEST-ONLY.json')
        entries = golden_key_records()
        assert len(entries) == 26
        plaintexts = {}
        for _dn, attrs in entries:
            key_id = repo.load_entry(attrs)
            record = repo.get(key_id)
            plaintext = kra.decrypt_record(record)
            assert plaintext == decrypt_storage_data(
                record.private_key_data, record.meta_info, keys[STORAGE][0])
            plaintexts.setdefault(record.client_key_id, []).append(
                (record.status, plaintext))
        # vault_add archived empty vault JSON, the REST capture
        # (rest/kra/14, 26) vault JSON of its plaintext
        rest = rest_secrets['archive_v2']['plaintext'].encode()
        vrest = sorted(plaintexts['ipa:/shared/vrest'])
        assert [s for s, _p in vrest] == ['active', 'bogus', 'inactive']
        assert [inner(p) for _s, p in vrest] == [rest, rest, b'']
        # everything else is IPA vault JSON
        for values in plaintexts.values():
            for _status, plaintext in values:
                assert set(json.loads(plaintext)) <= {'data',
                                                      'encrypted_key'}
        vstd = dict(plaintexts['ipa:/users/admin/vstd'][::-1])
        assert unb64(json.loads(vstd['active'])['data']) == \
            b'golden standard vault payload v2\n'
        assert set(json.loads(
            dict(plaintexts['ipa:/users/admin/vasym'])['active'])) == {
                'data', 'encrypted_key'}

    def test_golden_listing(self, golden_kra, repo):
        kra, _keys = golden_kra
        for _dn, attrs in golden_key_records():
            repo.load_entry(attrs)
        records, total = kra.list_keys()
        assert total == 26 and len(records) == 20
        assert all(r.private_key_data is None for r in records)
        bogus, total = kra.list_keys(status='bogus')
        assert total == 1 and bogus[0].client_key_id == 'ipa:/shared/vrest'
        active, total = kra.list_keys('ipa:/users/admin/vstd', 'active')
        assert total == 1
        assert '0x%x' % active[0].key_id == \
            '0x9eceb574abc833be24ebd321e0c8e3d2'
        assert kra.get_active_key_info('ipa:/users/admin/vstd').key_id == \
            active[0].key_id

    @pytest.mark.parametrize('meta', [
        {}, {'payloadEncrypted': 'true'},
        {'payloadEncrypted': 'true', 'payloadEncryptionOID': AES_OID}])
    def test_legacy_des3_records(self, kra, repo, storage_key, meta):
        """Records without sessionKeyType (EncryptionUnit legacy)."""
        plaintext = b'{"data": "bGVnYWN5"}'
        record = repo.add('ipa:/legacy', 'passPhrase', legacy_record_data(
            plaintext, storage_key.public_key()), meta, AGENT, AGENT)
        assert kra.decrypt_record(repo.get(record.key_id)) == plaintext

    def test_legacy_record_recovery(self, kra, repo, storage_key,
                                    transport_public):
        record = repo.add('ipa:/legacy', 'passPhrase', legacy_record_data(
            PAYLOAD, storage_key.public_key()), {}, AGENT, AGENT)
        for oid in (AES_OID, DES3_OID):
            _key_data, plaintext = recover(kra, transport_public,
                                           record.key_id, oid=oid)
            assert plaintext == PAYLOAD

    def test_dogtag_des3_storage_parameters(self, kra, repo, storage_key):
        """A DES3 record with metaInfo (wrapping.choice=0)."""
        key = os.urandom(24)
        iv = os.urandom(8)
        der = kra_asn1.encode_storage_data(
            wrap_session_key(storage_key.public_key(), key),
            cbc_encrypt(client_algorithm(DES3_OID, key), iv, PAYLOAD))
        meta = {'sessionKeyWrapAlgorithm': 'RSA',
                'payloadEncrypted': 'true',
                'sessionKeyKeyGenAlgorithm': 'DESede',
                'sessionKeyType': 'DESede', 'sessionKeyLength': '168',
                'payloadEncryptionOID': DES3_OID,
                'payloadEncryptionIV': b64(iv),
                'payloadWrapAlgorithm': 'DES3/CBC/Pad',
                'payloadWrapIV': b64(iv)}
        record = repo.add('ipa:/des3', 'passPhrase', der, meta, AGENT,
                          AGENT)
        assert kra.decrypt_record(repo.get(record.key_id)) == PAYLOAD

    def test_oaep_storage_record_sha1(self, kra_factory, repo, storage_key):
        """RSAES-OAEP records: the configured hashes are tried in order."""
        key = os.urandom(16)
        iv = os.urandom(16)
        der = kra_asn1.encode_storage_data(
            wrap_session_key(storage_key.public_key(), key, 'oaep', 'sha1'),
            cbc_encrypt(client_algorithm(AES_OID, key), iv, PAYLOAD))
        meta = kra_asn1.WrappingParams.default_aes(iv, oaep=True)
        record = repo.add('ipa:/oaep', 'passPhrase', der,
                          meta.to_metainfo(), AGENT, AGENT)
        kra = kra_factory()
        assert kra.decrypt_record(repo.get(record.key_id)) == PAYLOAD
        kra = kra_factory({'oaep_hashes': 'sha256'})
        with pytest.raises(errors.DecryptionError):
            kra.decrypt_record(repo.get(record.key_id))

    def test_decrypt_record_errors(self, kra, repo, transport_public):
        result = archive(kra, transport_public)
        with pytest.raises(errors.CAValueError):
            kra.decrypt_record(None)
        with pytest.raises(errors.CAValueError, match='privateKeyData'):
            kra.decrypt_record(kra.list_keys()[0][0])
        record = repo.get(result.key_id)
        record.meta_info['payloadEncrypted'] = 'false'
        with pytest.raises(errors.NotSupported):
            kra.decrypt_record(record)
        record = repo.get(result.key_id)
        record.meta_info['sessionKeyLength'] = 'x'
        with pytest.raises(errors.CodecError):
            kra.decrypt_record(record)
        record = repo.get(result.key_id)
        record.private_key_data = b'\x04\x00'
        with pytest.raises(errors.ASN1Error):
            kra.decrypt_record(record)
        record = repo.get(result.key_id)
        record.meta_info['sessionKeyWrapAlgorithm'] = 'AES/ECB'
        with pytest.raises(errors.NotSupported):
            kra.decrypt_record(record)

    def test_missing_storage_key(self, kra_factory, kra_keys, repo,
                                 transport_public):
        kra = kra_factory()
        result = archive(kra, transport_public)
        kra = kra_factory(keys={TRANSPORT: kra_keys[TRANSPORT]})
        with pytest.raises(errors.PKIException) as e:
            kra.decrypt_record(repo.get(result.key_id))
        assert e.value.message == 'KRA storage key not found'


# ---------------------------------------------------------------------------
# golden wire vectors (requests sent by 4.13.4 to Dogtag 11.9)
# ---------------------------------------------------------------------------

def _attributes(body):
    return {a['name']: a['value'] for a in body['Attributes']['Attribute']}


def _wire_secrets(name):
    """``secrets_TEST_ONLY`` of an ipa-wire capture, bytes decoded."""
    def decode(value):
        if isinstance(value, dict) and set(value) == {'__base64__'}:
            return unb64(value['__base64__'])
        return value
    secrets = read_golden_json('ipa-wire', name)['secrets_TEST_ONLY']
    return {k: decode(v) for k, v in secrets.items()}


class TestGoldenWire:

    def test_rest_archive_v2(self, golden_kra, repo):
        kra, _keys = golden_kra
        exchange = read_golden_json('rest', 'kra', '14-archive-v2.json')
        attrs = _attributes(exchange['request']['body'])
        result = kra.archive(
            attrs['clientKeyID'], attrs['dataType'],
            unb64(attrs['transWrappedSessionKey']),
            unb64(attrs['wrappedPrivateData']), attrs['algorithmOID'],
            unb64(attrs['symmetricAlgorithmParams']), AGENT)
        secrets = read_golden_json('rest', 'kra', 'secrets-TEST-ONLY.json')
        assert inner(kra.decrypt_record(repo.get(result.key_id))) == \
            secrets['archive_v2']['plaintext'].encode()

    def test_rest_retrieve_v2(self, golden_kra, repo):
        """Dogtag's record + the recorded retrieve request (rest/kra/17)."""
        kra, _keys = golden_kra
        exchange = read_golden_json('rest', 'kra', '17-retrieve-v2.json')
        attrs = _attributes(exchange['request']['body'])
        key_id = int(attrs['keyId'], 16)
        for _dn, entry in golden_key_records():
            if golden_attr_text(entry, 'cn') == str(key_id):
                repo.load_entry(entry)
        # the capture's later steps set it inactive/bogus (rest/kra/22-24)
        repo.set_status(key_id, 'active')
        key_data = kra.recover(
            key_id, unb64(attrs['transWrappedSessionKey']),
            attrs['payloadEncryptionOID'], attrs['payloadWrappingName'],
            AGENT)
        body = exchange['response']['body']
        assert key_data.encrypt_algorithm_oid == body['encryptAlgorithmOID']
        assert key_data.data_type == body['type']
        secrets = read_golden_json('rest', 'kra', 'secrets-TEST-ONLY.json')
        algo = client_algorithm(AES_OID, bytes.fromhex(
            secrets['retrieve_v2']['session_key']))
        plaintext = cbc_decrypt(algo, key_data.nonce_data,
                                key_data.wrapped_private_data)
        assert inner(plaintext) == secrets['archive_v2']['plaintext'].encode()
        # Dogtag's own answer decrypts to the same data
        assert cbc_decrypt(algo, unb64(body['nonceData']),
                           unb64(body['wrappedPrivateData'])) == plaintext

    @pytest.mark.parametrize('archive_name, retrieve_name', [
        ('66-vault_archive_internal-aes-pkcs1.json',
         '67-vault_retrieve_internal-aes-pkcs1.json'),
        ('70-vault_archive_internal-3des-pkcs1.json',
         '71-vault_retrieve_internal-3des-pkcs1.json')])
    def test_ipa_wire_round_trip(self, golden_kra, repo, archive_name,
                                 retrieve_name):
        """The 4.13.4 framework's KRA requests, served by ng."""
        kra, _keys = golden_kra
        wire = read_golden_json('ipa-wire', archive_name)
        request = [e for e in wire['exchanges']
                   if e['request']['path'].endswith('/agent/keyrequests')][0]
        attrs = _attributes(request['request']['body'])
        result = kra.archive(
            attrs['clientKeyID'], attrs['dataType'],
            unb64(attrs['transWrappedSessionKey']),
            unb64(attrs['wrappedPrivateData']), attrs['algorithmOID'],
            unb64(attrs['symmetricAlgorithmParams']), AGENT)
        secrets = _wire_secrets(archive_name)
        assert kra.decrypt_record(repo.get(result.key_id)) == \
            secrets['json_vault_data']
        wire = read_golden_json('ipa-wire', retrieve_name)
        request = [e for e in wire['exchanges']
                   if e['request']['path'].endswith('/agent/keys/retrieve')]
        attrs = _attributes(request[0]['request']['body'])
        key_data = kra.recover(
            result.key_id, unb64(attrs['transWrappedSessionKey']),
            attrs['payloadEncryptionOID'], attrs['payloadWrappingName'],
            AGENT)
        body = request[0]['response']['body']
        assert key_data.encrypt_algorithm_oid == body['encryptAlgorithmOID']
        assert len(key_data.nonce_data) == len(unb64(body['nonceData']))
        retrieve_secrets = _wire_secrets(retrieve_name)
        oid = constants.brace_to_oid(attrs['payloadEncryptionOID'])
        algo = client_algorithm(oid, retrieve_secrets['session_key'])
        assert cbc_decrypt(algo, key_data.nonce_data,
                           key_data.wrapped_private_data) == \
            secrets['json_vault_data']

    def test_ipa_wire_oaep_archive(self, golden_kra, repo):
        """Dogtag 11.9 without keyWrap.useOAEP refused this request
        (ipa-wire/68); ng tries OAEP-SHA256 first (D-CA-9)."""
        kra, _keys = golden_kra
        name = '68-vault_archive_internal-aes-oaep.json'
        wire = read_golden_json('ipa-wire', name)
        request = [e for e in wire['exchanges']
                   if e['request']['path'].endswith('/agent/keyrequests')][0]
        assert request['response']['status'] == 500
        attrs = _attributes(request['request']['body'])
        result = kra.archive(
            attrs['clientKeyID'], attrs['dataType'],
            unb64(attrs['transWrappedSessionKey']),
            unb64(attrs['wrappedPrivateData']), attrs['algorithmOID'],
            unb64(attrs['symmetricAlgorithmParams']), AGENT)
        assert kra.decrypt_record(repo.get(result.key_id)) == \
            _wire_secrets(name)['json_vault_data']


# ---------------------------------------------------------------------------
# listing, key info, status changes
# ---------------------------------------------------------------------------

class TestKeysAndStatus:

    def _populate(self, kra, repo, transport_public, count=25):
        """5 active archived records, then inactive ones (5 clients)."""
        ids = []
        for i in range(count):
            repo.clock.advance(1)
            client_id = 'ipa:/v/%d' % (i % 5)
            if i < 5:
                key_id = archive(kra, transport_public, b'%d' % i,
                                 client_id=client_id).key_id
            else:
                key_id = repo.add(client_id, 'passPhrase', b'\x30\x00', {},
                                  AGENT, AGENT, status='inactive').key_id
            ids.append(key_id)
        return ids

    def test_list_paging(self, kra, repo, transport_public):
        ids = self._populate(kra, repo, transport_public)
        records, total = kra.list_keys()
        assert total == 25
        assert [r.key_id for r in records] == ids[:20]
        assert all(r.private_key_data is None for r in records)
        records, total = kra.list_keys(start=20)
        assert total == 25 and [r.key_id for r in records] == ids[20:]
        records, total = kra.list_keys(start=3, size=4)
        assert [r.key_id for r in records] == ids[3:7]
        records, total = kra.list_keys(size=0)
        assert (records, total) == ([], 25)
        records, total = kra.list_keys(max_results=7)
        assert total == 7 and len(records) == 7
        records, total = kra.list_keys('ipa:/v/1')
        assert total == 5
        records, total = kra.list_keys('ipa:/v/1', 'active')
        assert total == 1 and records[0].key_id == ids[1]
        records, total = kra.list_keys(status='inactive', owner=AGENT)
        assert total == 20
        assert kra.list_keys(owner='other') == ([], 0)
        assert repo.finds[-1]['time_limit'] is None
        kra.list_keys(max_time=7)
        assert repo.finds[-1]['time_limit'] == 7
        kra.list_keys(max_time=0)
        assert repo.finds[-1]['time_limit'] is None
        kra.list_keys(max_results=10 ** 9)
        assert repo.finds[-1]['size'] == 100000
        for kwargs in ({'start': -1}, {'size': -1}, {'size': True},
                       {'max_results': 0}, {'max_time': -1},
                       {'client_key_id': ''}, {'status': 5}):
            with pytest.raises(errors.CAValueError):
                kra.list_keys(**kwargs)

    def test_realm_records_hidden(self, kra, repo, transport_public):
        result = archive(kra, transport_public)
        repo.set_attr(result.key_id, 'realm', [b'r1'])
        assert kra.list_keys() == ([], 0)
        with pytest.raises(errors.KeyNotFoundException):
            kra.get_key_info(result.key_id)
        with pytest.raises(errors.KeyNotFoundException):
            kra.set_key_status(result.key_id, 'inactive', AGENT)
        with pytest.raises(errors.ResourceNotFoundException):
            kra.get_active_key_info(CLIENT_ID)

    def test_get_key_info(self, kra, transport_public):
        result = archive(kra, transport_public)
        record = kra.get_key_info(result.key_id)
        assert record.key_id == result.key_id
        assert record.client_key_id == CLIENT_ID
        assert record.private_key_data is None
        with pytest.raises(errors.KeyNotFoundException) as e:
            kra.get_key_info(0x7fffffff)
        assert e.value.to_dict() == {
            'Attributes': {'Attribute': [{'name': 'KeyId',
                                          'value': '2147483647'}]},
            'ClassName': 'com.netscape.certsrv.key.KeyNotFoundException',
            'Code': 404, 'Message': 'key not found'}
        with pytest.raises(errors.CAValueError):
            kra.get_key_info('1')

    def test_get_active_key_info(self, kra, repo, transport_public):
        first = archive(kra, transport_public)
        assert kra.get_active_key_info(CLIENT_ID).key_id == first.key_id
        kra.set_key_status(first.key_id, 'inactive', AGENT)
        with pytest.raises(errors.ResourceNotFoundException) as e:
            kra.get_active_key_info(CLIENT_ID)
        assert type(e.value) is errors.ResourceNotFoundException
        assert e.value.message == 'Key not found' and e.value.code == 404
        with pytest.raises(errors.BadRequestException):
            kra.get_active_key_info(None)
        with pytest.raises(errors.CAValueError):
            kra.get_active_key_info(5)

    def test_set_key_status(self, kra, repo, transport_public, audit):
        result = archive(kra, transport_public)
        repo.clock.advance(60)
        kra.set_key_status(result.key_id, 'inactive', AGENT)
        record = repo.get(result.key_id)
        assert record.status == 'inactive'
        assert record.modified == NOW + datetime.timedelta(seconds=60)
        # setting the same status again succeeds (rest/kra/23)
        kra.set_key_status(result.key_id, 'inactive', AGENT)
        kra.set_key_status(result.key_id, 'active', AGENT)
        assert repo.get(result.key_id).status == 'active'
        changes = [r[3] for r in audit.events('KEY_STATUS_CHANGE')]
        assert changes[-3:] == [
            {'KeyID': '0x%x' % result.key_id, 'OldStatus': 'active',
             'NewStatus': 'inactive'},
            {'KeyID': '0x%x' % result.key_id, 'OldStatus': 'inactive',
             'NewStatus': 'inactive'},
            {'KeyID': '0x%x' % result.key_id, 'OldStatus': 'inactive',
             'NewStatus': 'active'}]

    def test_invalid_status(self, kra, repo, transport_public, audit):
        """D-CA-26: only active/inactive (Dogtag stores any value)."""
        result = archive(kra, transport_public)
        for status in ('bogus', 'Active', '', None, 'x' * 200):
            with pytest.raises(errors.BadRequestException) as e:
                kra.set_key_status(result.key_id, status, AGENT)
            assert e.value.message == \
                'Invalid key status: %s' % str(status)[:64]
        assert repo.get(result.key_id).status == 'active'
        assert audit.events('KEY_STATUS_CHANGE')[-1][2] == 'Failure'

    def test_stored_unknown_status_reported(self, kra, repo,
                                            transport_public):
        result = archive(kra, transport_public)
        repo.set_status(result.key_id, 'bogus')
        assert kra.get_key_info(result.key_id).status == 'bogus'
        _records, total = kra.list_keys(status='bogus')
        assert total == 1
        # an archival is possible again: bogus is not active
        archive(kra, transport_public)
        kra.set_key_status(result.key_id, 'inactive', AGENT)
        assert repo.get(result.key_id).status == 'inactive'

    def test_unknown_key_status(self, kra, audit):
        with pytest.raises(errors.KeyNotFoundException) as e:
            kra.set_key_status(0x7fffffff, 'inactive', AGENT)
        assert e.value.to_dict() == {
            'Attributes': {'Attribute': [{'name': 'KeyId',
                                          'value': '2147483647'}]},
            'ClassName': 'com.netscape.certsrv.key.KeyNotFoundException',
            'Code': 404, 'Message': 'key not found to modify'}
        assert audit.events()[-1][2] == 'Failure'
        with pytest.raises(errors.CAValueError):
            kra.set_key_status(1, 'inactive', None)

    def test_status_change_races_deletion(self, kra, repo,
                                          transport_public):
        result = archive(kra, transport_public)

        def vanish(key_id, status):
            raise errors.EntryNotFound('gone')
        repo.set_status = vanish
        with pytest.raises(errors.KeyNotFoundException) as e:
            kra.set_key_status(result.key_id, 'inactive', AGENT)
        assert e.value.message == 'key not found to modify'


FULL_DISK = 'cannot write the audit log: No space left on device'
UNIFORM_RECOVERY_FAILURE = {
    'Attributes': {'Attribute': []},
    'ClassName': 'com.netscape.certsrv.base.PKIException',
    'Code': 500, 'Message': 'Unable to recover key'}
AUDIT_FAILURE = {
    'Attributes': {'Attribute': []},
    'ClassName': 'com.netscape.certsrv.base.PKIException',
    'Code': 500, 'Message': 'Unable to write the audit record'}


class FailingAudit(FakeAudit):
    """Audit log refusing the records that match *rules* like an
    unwritable :class:`ipaserver.ca.audit.AuditLog` (``CAError``).

    A rule is ``(event, outcome)``; None matches any value.
    """

    def __init__(self, *rules, error=errors.CAError):
        super().__init__()
        self.rules = list(rules)
        self.error = error
        self.refused = []

    def log(self, event, subject, outcome, severity=None, **attrs):
        for rule_event, rule_outcome in self.rules:
            if rule_event in (None, event) and \
                    rule_outcome in (None, outcome):
                self.refused.append((event, outcome, dict(attrs)))
                raise self.error(FULL_DISK)
        return super().log(event, subject, outcome, severity, **attrs)


class TestAuditFailures:
    """Signed audit fails closed (design 12, SEC2-4): no recovered secret,
    stored archival or status change without its success record."""

    @pytest.fixture
    def unwritable_log(self, ca_config_factory, ca_tmpdir):
        """``(config, AuditLog)`` whose log file cannot be created."""
        blocker = os.path.join(ca_tmpdir, 'notadir')
        with open(blocker, 'w', encoding='utf-8') as f:
            f.write('x')
        config = ca_config_factory(overrides={'paths': {
            'audit_log': os.path.join(blocker, 'audit.log')}})
        log = audit_mod.AuditLog(config, timer=False)
        yield config, log
        log.close()

    @staticmethod
    def make(config, kra_keys, repo, audit):
        return make_runtime(config, soft_token(kra_keys), repository=repo,
                            audit=audit, clock=repo.clock).kra

    def test_real_audit_log_unwritable(self, unwritable_log, kra_keys,
                                       repo, transport_public, caplog):
        config, log = unwritable_log
        with pytest.raises(errors.CAError):
            log.log('AUTH', 'x', 'Success')
        stored = archive(self.make(config, kra_keys, repo, FakeAudit()),
                         transport_public)
        kra = self.make(config, kra_keys, repo, log)
        caplog.set_level(logging.ERROR, logger='ipaserver.ca.kra')
        # recovery: no secret leaves
        with pytest.raises(errors.PKIException) as e:
            recover(kra, transport_public, stored.key_id)
        assert type(e.value) is errors.PKIException
        assert e.value.to_dict() == UNIFORM_RECOVERY_FAILURE
        assert e.value.__cause__ is None
        assert 'cannot write audit event SECURITY_DATA_RECOVERY_REQUEST' \
            in caplog.text
        # status change: undone
        with pytest.raises(errors.PKIException) as e:
            kra.set_key_status(stored.key_id, 'inactive', AGENT)
        assert e.value.to_dict() == AUDIT_FAILURE
        assert repo.get(stored.key_id).status == 'active'
        # archival: no record is left
        with pytest.raises(errors.PKIException) as e:
            archive(kra, transport_public, client_id='ipa:/other')
        assert e.value.to_dict() == AUDIT_FAILURE
        assert repo.statuses('ipa:/other') == []
        assert repo.statuses(CLIENT_ID) == [(stored.key_id, 'active')]

    def test_recovery_success_record_required(self, ca_config_factory,
                                              kra_keys, repo,
                                              transport_public,
                                              monkeypatch):
        audit = FailingAudit(('SECURITY_DATA_RECOVERY_REQUEST', 'Success'))
        kra = self.make(ca_config_factory(), kra_keys, repo, audit)
        stored = archive(kra, transport_public)
        created = []
        key_data_class = kra_mod.KeyData

        def key_data(*args, **kwargs):
            created.append(args)
            return key_data_class(*args, **kwargs)
        monkeypatch.setattr(kra_mod, 'KeyData', key_data)
        with pytest.raises(errors.PKIException) as e:
            recover(kra, transport_public, stored.key_id)
        monkeypatch.undo()
        # indistinguishable from any other recovery failure (10.5)
        assert type(e.value) is errors.PKIException
        assert e.value.to_dict() == UNIFORM_RECOVERY_FAILURE
        assert created == []
        # the refused success record was the one of this recovery
        (_event, _outcome, refused), = audit.refused
        assert refused['KeyID'] == '0x%x' % stored.key_id
        records = audit.events('SECURITY_DATA_RECOVERY_REQUEST')
        assert [(r[2], r[3]['Info']) for r in records] == [
            ('Failure', 'Unable to write the audit record')]
        assert records[0][3]['RequestID'] == refused['RequestID']
        # the record is intact and recoverable once the log works
        audit.rules = []
        _key_data, plaintext = recover(kra, transport_public, stored.key_id)
        assert plaintext == PAYLOAD

    def test_status_change_undone(self, ca_config_factory, kra_keys, repo,
                                  transport_public):
        audit = FailingAudit(('KEY_STATUS_CHANGE', 'Success'))
        kra = self.make(ca_config_factory(), kra_keys, repo, audit)
        stored = archive(kra, transport_public)
        with pytest.raises(errors.PKIException) as e:
            kra.set_key_status(stored.key_id, 'inactive', AGENT)
        assert e.value.to_dict() == AUDIT_FAILURE
        assert repo.get(stored.key_id).status == 'active'
        assert [r[2:] for r in audit.events('KEY_STATUS_CHANGE')] == [
            ('Failure', {'KeyID': '0x%x' % stored.key_id,
                         'OldStatus': 'active', 'NewStatus': 'inactive',
                         'Info': 'Unable to write the audit record'})]
        # still recoverable: the deactivation never took effect
        recover(kra, transport_public, stored.key_id)
        audit.rules = []
        kra.set_key_status(stored.key_id, 'inactive', AGENT)
        assert repo.get(stored.key_id).status == 'inactive'

    def test_status_change_undo_failure_logged(self, ca_config_factory,
                                               kra_keys, repo,
                                               transport_public, caplog):
        audit = FailingAudit(('KEY_STATUS_CHANGE', 'Success'))
        kra = self.make(ca_config_factory(), kra_keys, repo, audit)
        stored = archive(kra, transport_public)
        calls = []
        set_status = repo.set_status

        def flaky(key_id, status, expected=None):
            calls.append(status)
            if len(calls) > 1:
                raise errors.StorageUnavailable('ldap down')
            set_status(key_id, status, expected=expected)
        repo.set_status = flaky
        caplog.set_level(logging.ERROR, logger='ipaserver.ca.kra')
        with pytest.raises(errors.PKIException) as e:
            kra.set_key_status(stored.key_id, 'inactive', AGENT)
        assert e.value.message == 'Unable to write the audit record'
        assert calls == ['inactive', 'active']
        assert ('key 0x%x stays inactive without an audit record'
                % stored.key_id) in caplog.text

    def test_archival_withdrawn(self, ca_config_factory, kra_keys, repo,
                                transport_public):
        audit = FailingAudit(('SECURITY_DATA_ARCHIVAL_REQUEST', 'Success'))
        kra = self.make(ca_config_factory(), kra_keys, repo, audit)
        with pytest.raises(errors.PKIException) as e:
            archive(kra, transport_public)
        assert type(e.value) is errors.PKIException
        assert e.value.to_dict() == AUDIT_FAILURE
        # the withdrawn record is deleted: no stored secret is left
        assert repo.statuses(CLIENT_ID) == []
        assert repo.entries == {}
        (_event, _outcome, refused), = audit.refused
        key_id = int(refused['KeyID'], 16)
        records = audit.events('SECURITY_DATA_ARCHIVAL_REQUEST')
        assert [(r[2], r[3]['Info']) for r in records] == [
            ('Failure', 'Unable to write the audit record')]
        assert records[0][3]['RequestID'] == refused['RequestID']
        assert audit.events('KEY_STATUS_CHANGE') == []
        with pytest.raises(errors.KeyNotFoundException):
            recover(kra, transport_public, key_id)
        # nothing blocks the next archival once the log works
        audit.rules = []
        result = archive(kra, transport_public)
        assert repo.statuses(CLIENT_ID) == [(result.key_id, 'active')]

    @pytest.mark.parametrize('event', ['SECURITY_DATA_ARCHIVAL_REQUEST',
                                       'KEY_STATUS_CHANGE'])
    def test_replacing_archival_withdrawn(self, ca_config_factory,
                                          kra_keys, repo, transport_public,
                                          event):
        """The replaced record is active again, the new one deleted."""
        audit = FailingAudit()
        kra = self.make(ca_config_factory(), kra_keys, repo, audit)
        first = archive(kra, transport_public, b'v1')
        repo.clock.advance(5)
        audit.rules = [(event, 'Success')]
        with pytest.raises(errors.PKIException) as e:
            archive(kra, transport_public, b'v2', replace_active=True)
        assert e.value.message == 'Unable to write the audit record'
        assert repo.statuses(CLIENT_ID) == [(first.key_id, 'active')]
        audit.rules = []
        _key_data, plaintext = recover(kra, transport_public, first.key_id)
        assert plaintext == b'v1'

    def test_withdrawal_deactivates_when_delete_fails(
            self, ca_config_factory, kra_keys, repo, transport_public,
            caplog):
        """A record that cannot be deleted is deactivated, and the
        replaced record is active again."""
        audit = FailingAudit()
        kra = self.make(ca_config_factory(), kra_keys, repo, audit)
        first = archive(kra, transport_public, b'v1')
        repo.clock.advance(5)

        def down(key_id):
            raise errors.StorageUnavailable('ldap down')
        repo.delete = down
        audit.rules = [('SECURITY_DATA_ARCHIVAL_REQUEST', 'Success')]
        caplog.set_level(logging.ERROR, logger='ipaserver.ca.kra')
        with pytest.raises(errors.PKIException):
            archive(kra, transport_public, b'v2', replace_active=True)
        statuses = repo.statuses(CLIENT_ID)
        assert statuses[0] == (first.key_id, 'active')
        assert [s for _k, s in statuses[1:]] == ['inactive']
        assert 'cannot delete key' in caplog.text

    def test_withdrawal_failure_logged(self, ca_config_factory, kra_keys,
                                       repo, transport_public, caplog):
        """The new record can be neither deleted nor deactivated: the
        records it replaced stay inactive (never two active records)."""
        audit = FailingAudit()
        kra = self.make(ca_config_factory(), kra_keys, repo, audit)
        first = archive(kra, transport_public, b'v1')
        repo.clock.advance(5)
        set_status = repo.set_status

        def down(key_id, *args, **kwargs):
            raise errors.StorageUnavailable('ldap down')

        def deactivate_old_only(key_id, status, expected=None):
            if key_id != first.key_id:
                raise errors.StorageUnavailable('ldap down')
            set_status(key_id, status, expected=expected)
        repo.delete = down
        repo.set_status = deactivate_old_only
        audit.rules = [('SECURITY_DATA_ARCHIVAL_REQUEST', 'Success')]
        caplog.set_level(logging.ERROR, logger='ipaserver.ca.kra')
        with pytest.raises(errors.PKIException) as e:
            archive(kra, transport_public, b'v2', replace_active=True)
        assert e.value.message == 'Unable to write the audit record'
        assert 'while withdrawing a failed archival' in caplog.text
        assert 'stay inactive' in caplog.text
        statuses = dict(repo.statuses(CLIENT_ID))
        assert statuses.pop(first.key_id) == 'inactive'
        assert list(statuses.values()) == ['active']

    def test_status_rollback_keeps_concurrent_change(
            self, ca_config_factory, kra_keys, repo, transport_public,
            caplog):
        """The rollback is a compare-and-swap: a status another agent set
        after the failed change is not overwritten."""
        audit = FailingAudit(('KEY_STATUS_CHANGE', 'Success'))
        kra = self.make(ca_config_factory(), kra_keys, repo, audit)
        stored = archive(kra, transport_public)
        set_status = repo.set_status

        def concurrent(key_id, status, expected=None):
            set_status(key_id, status, expected=expected)
            if expected is None:
                # another agent writes right after this change
                repo.set_attr(key_id, 'status', [b'other'])
        repo.set_status = concurrent
        caplog.set_level(logging.ERROR, logger='ipaserver.ca.kra')
        with pytest.raises(errors.PKIException):
            kra.set_key_status(stored.key_id, 'inactive', AGENT)
        assert repo.get(stored.key_id).status == 'other'
        assert 'changed concurrently' in caplog.text

    def test_failure_records_best_effort(self, ca_config_factory, kra_keys,
                                         repo, transport_public, caplog):
        """Refusals keep their own error when the log is unwritable."""
        audit = FailingAudit((None, 'Failure'))
        kra = self.make(ca_config_factory(), kra_keys, repo, audit)
        caplog.set_level(logging.ERROR, logger='ipaserver.ca.kra')
        stored = archive(kra, transport_public)
        with pytest.raises(errors.BadRequestException) as e:
            archive(kra, transport_public)
        assert e.value.message == \
            'Can not archive already active existing key!'
        with pytest.raises(errors.BadRequestException) as e:
            kra.archive('ipa:/x', 'passPhrase', b'\xff' * 256, b'\x00' * 32,
                        AES_OID, b'\x00' * 16, AGENT)
        assert e.value.message == 'Unable to unwrap session key'
        with pytest.raises(errors.KeyNotFoundException):
            recover(kra, transport_public, 0x7fffffff)
        with pytest.raises(errors.BadRequestException):
            kra.set_key_status(stored.key_id, 'bogus', AGENT)
        assert {r[1] for r in audit.refused} == {'Failure'}
        assert len(audit.refused) == 4
        assert caplog.text.count('cannot write audit event') == 4
        assert repo.statuses(CLIENT_ID) == [(stored.key_id, 'active')]

    def test_attribute_errors_propagate(self, ca_config_factory, kra_keys,
                                        repo, transport_public):
        """A record the log rejects as invalid is a programming error: it
        is raised, and the archival is withdrawn all the same."""
        audit = FailingAudit(('SECURITY_DATA_ARCHIVAL_REQUEST', 'Success'),
                             error=errors.CAValueError)
        kra = self.make(ca_config_factory(), kra_keys, repo, audit)
        with pytest.raises(errors.CAValueError):
            archive(kra, transport_public)
        assert repo.statuses(CLIENT_ID) == []

    def test_audit_write_failure_is_logged(self, ca_config_factory,
                                           kra_keys, caplog):
        config = ca_config_factory()
        runtime = make_runtime(config, soft_token(kra_keys),
                               audit=FailingAudit((None, None)))
        caplog.set_level(logging.ERROR, logger='ipaserver.ca.kra')
        with pytest.raises(errors.PKIException):
            archive(runtime.kra, kra_keys[TRANSPORT][0].public_key())
        assert 'cannot write audit event SECURITY_DATA_ARCHIVAL_REQUEST' \
            in caplog.text
        assert not runtime.kra.list_keys(status='active')[1]
