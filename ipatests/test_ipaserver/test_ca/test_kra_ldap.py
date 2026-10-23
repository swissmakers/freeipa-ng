#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""KRA on the throwaway 389-ds (real ``storage.kra.KeyRepository``).

Records written by the native KRA must look like Dogtag 11.9's
(``doc/ng/ca-design.md`` 8.11, compared with the oracle's ``o=ipaca``
capture), and the oracle's records must be served unchanged.
"""

import datetime
import json

import ldap
import pytest

from ipapython.dn import DN

from ipaserver.ca import constants, errors
from ipaserver.ca.clock import FixedClock

from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    golden_attr, golden_ipaca, golden_records, ipaca_config_factory,
    strip_operational)
from ipatests.test_ipaserver.test_ca.test_kra_support import (
    AES_OID, AGENT, DES3_OID, STORAGE, TRANSPORT, FakeAudit, cbc_decrypt,
    client_algorithm, client_archive_parts, decrypt_storage_data,
    golden_kra_keys, legacy_record_data, make_runtime, soft_token,
    unb64, wrap_session_key)

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 10, 23, 1, 2, 3, tzinfo=UTC)
CLIENT_ID = 'ipa:/services/HTTP/web1.ipa.test@IPA.TEST/vsvc'

pytestmark = pytest.mark.ldapserver


@pytest.fixture
def golden_keys():
    return golden_kra_keys()


def _runtime(config, pool, keys, clock=None):
    audit = FakeAudit()
    runtime = make_runtime(config, soft_token(keys), audit=audit,
                           clock=clock or FixedClock(NOW),
                           pool_factory=lambda c: pool)
    return runtime, audit


@pytest.fixture
def ldap_kra(ipaca_conn, ipaca_config_factory, golden_keys):
    runtime, audit = _runtime(ipaca_config_factory(), ipaca_conn,
                              golden_keys)
    return runtime.kra, runtime, audit


def _archive(kra, public, plaintext, client_id=CLIENT_ID, oid=AES_OID,
             **kwargs):
    session, data, iv, _algo = client_archive_parts(public, plaintext, oid)
    return kra.archive(client_id, 'passPhrase', session, data,
                       constants.oid_to_brace(oid), iv, AGENT, **kwargs)


def _recover(kra, public, key_id, oid=AES_OID):
    algo = client_algorithm(oid)
    key_data = kra.recover(key_id, wrap_session_key(public, algo.key),
                           constants.oid_to_brace(oid),
                           'AES/CBC/PKCS5Padding', AGENT)
    return cbc_decrypt(algo, key_data.nonce_data,
                       key_data.wrapped_private_data)


def test_record_matches_dogtag_layout(ldap_kra, ldap_server, golden_keys):
    kra, _runtime_, audit = ldap_kra
    public = golden_keys[TRANSPORT][0].public_key()
    plaintext = b'{"data": "bGRhcCB2YXVsdA=="}'
    result = _archive(kra, public, plaintext)
    dn = DN(('cn', str(result.key_id)), constants.KEY_REPOSITORY_DN)
    raw = strip_operational(ldap_server.entry(dn))
    # the attribute set of a Dogtag 11.9 vault record (oracle capture)
    golden = [attrs for _dn, attrs in golden_records('ldif/o=ipaca.ldif',
                                                     'keyRecord')]
    golden_names = {k.lower() for k in strip_operational(golden[0])}
    assert {k.lower() for k in raw} == golden_names
    assert sorted(raw['objectClass']) == [b'keyRecord', b'top']
    assert raw['clientId'] == [CLIENT_ID.encode()]
    assert raw['status'] == [b'active']
    assert raw['dataType'] == [b'passPhrase']
    assert raw['ownerName'] == raw['archivedBy'] == [b'ipakra']
    assert raw['keyState'] == [b'VALID']
    assert raw['dateOfCreate'] == [b'20261023010203Z']
    assert raw['serialno'][0].decode() == \
        '%02d%d' % (len(str(result.key_id)), result.key_id)
    meta = [v.decode() for v in raw['metaInfo']]
    golden_meta = [v.decode() for v in golden_attr(golden[0], 'metaInfo')]
    assert [m.split(':')[0] for m in meta] == \
        [m.split(':')[0] for m in golden_meta]
    assert [m for m in meta if not m.startswith('payloadEncryptionIV')] == \
        [m for m in golden_meta if not m.startswith('payloadEncryptionIV')]
    meta_info = dict(m.split(':', 1) for m in meta)
    assert decrypt_storage_data(raw['privateKeyData'][0], meta_info,
                                golden_keys[STORAGE][0]) == plaintext
    assert _recover(kra, public, result.key_id) == plaintext
    assert [e[0] for e in audit.events()] == [
        'SECURITY_DATA_ARCHIVAL_REQUEST', 'SECURITY_DATA_RECOVERY_REQUEST']


def test_vault_lifecycle(ldap_kra, golden_keys):
    """The 4.13.4 vault_archive_internal/retrieve/vault_del sequences."""
    kra, runtime, _audit = ldap_kra
    public = golden_keys[TRANSPORT][0].public_key()
    clock = runtime.clock
    first = _archive(kra, public, b'{"data": ""}')
    with pytest.raises(errors.BadRequestException) as e:
        _archive(kra, public, b'{"data": "eA=="}')
    assert e.value.message == 'Can not archive already active existing key!'
    # vault_archive_internal: deactivate every active record, archive
    clock.advance(5)
    for record in kra.list_keys(CLIENT_ID, 'active')[0]:
        kra.set_key_status(record.key_id, 'inactive', AGENT)
    second = _archive(kra, public, b'{"data": "eA=="}')
    records, total = kra.list_keys(CLIENT_ID)
    assert total == 2
    assert [(r.key_id, r.status) for r in records] == [
        (first.key_id, 'inactive'), (second.key_id, 'active')]
    assert kra.get_active_key_info(CLIENT_ID).key_id == second.key_id
    assert _recover(kra, public, second.key_id, DES3_OID) == \
        b'{"data": "eA=="}'
    # ng callers can replace atomically
    clock.advance(5)
    third = _archive(kra, public, b'{"data": "eQ=="}', replace_active=True)
    assert [(r.key_id, r.status) for r in kra.list_keys(CLIENT_ID)[0]] == [
        (first.key_id, 'inactive'), (second.key_id, 'inactive'),
        (third.key_id, 'active')]
    # vault_del: deactivate
    kra.set_key_status(third.key_id, 'inactive', AGENT)
    with pytest.raises(errors.ResourceNotFoundException):
        kra.get_active_key_info(CLIENT_ID)
    with pytest.raises(errors.BadRequestException):
        _recover(kra, public, third.key_id)
    info = kra.get_key_info(third.key_id)
    assert info.status == 'inactive' and info.private_key_data is None
    with pytest.raises(errors.KeyNotFoundException) as e:
        kra.set_key_status(third.key_id + 1, 'active', AGENT)
    assert e.value.message == 'key not found to modify'


def test_realm_and_legacy_records(ldap_kra, ldap_server, golden_keys):
    kra, _runtime_, _audit = ldap_kra
    public = golden_keys[TRANSPORT][0].public_key()
    result = _archive(kra, public, b'{"data": "cg=="}')
    dn = DN(('cn', str(result.key_id)), constants.KEY_REPOSITORY_DN)
    with ldap_server.admin() as conn:
        conn.modify_s(str(dn), [(ldap.MOD_ADD, 'realm', [b'r1'])])
    assert kra.list_keys() == ([], 0)
    with pytest.raises(errors.KeyNotFoundException):
        kra.get_key_info(result.key_id)
    with pytest.raises(errors.KeyNotFoundException):
        _recover(kra, public, result.key_id)
    # a pre-10.4 record without metaInfo, written like Dogtag did
    plaintext = b'{"data": "bGVnYWN5"}'
    key_id = 0x2a
    legacy_dn = DN(('cn', str(key_id)), constants.KEY_REPOSITORY_DN)
    with ldap_server.admin() as conn:
        conn.add_s(str(legacy_dn), [
            ('objectClass', [b'top', b'keyRecord']),
            ('cn', [b'42']), ('serialno', [b'0242']),
            ('clientId', [b'ipa:/users/admin/old']),
            ('status', [b'active']), ('dataType', [b'passPhrase']),
            ('keyState', [b'VALID']), ('ownerName', [b'ipakra']),
            ('archivedBy', [b'ipakra']),
            ('privateKeyData', [legacy_record_data(
                plaintext, golden_keys[STORAGE][0].public_key())]),
            ('dateOfCreate', [b'20160101000000Z']),
            ('dateOfModify', [b'20160101000000Z'])])
    assert kra.get_active_key_info('ipa:/users/admin/old').key_id == key_id
    assert _recover(kra, public, key_id) == plaintext


def test_golden_records_served(golden_ipaca, ipaca_config_factory,
                               golden_keys):
    """The oracle's o=ipaca: listings and recoveries (read only)."""
    pool = golden_ipaca.make_pool()
    try:
        runtime, _audit = _runtime(ipaca_config_factory(), pool,
                                   golden_keys)
        kra = runtime.kra
        public = golden_keys[TRANSPORT][0].public_key()
        records, total = kra.list_keys()
        assert total == 26 and len(records) == 20
        records, total = kra.list_keys('ipa:/users/admin/vstd', 'active')
        assert total == 1
        assert '0x00%x' % records[0].key_id == \
            '0x009eceb574abc833be24ebd321e0c8e3d2'
        plaintext = _recover(kra, public, records[0].key_id)
        assert b'"data"' in plaintext
        data = json.loads(plaintext)['data']
        assert unb64(data) == b'golden standard vault payload v2\n'
        _bogus, total = kra.list_keys(status='bogus')
        assert total == 1
        for record in kra.list_keys(max_results=100, size=100)[0]:
            full = kra._keys.get(record.key_id)
            assert kra.decrypt_record(full)
    finally:
        pool.close()
