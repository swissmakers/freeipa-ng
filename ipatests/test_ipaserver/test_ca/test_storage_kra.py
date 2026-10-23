#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.storage.kra` (design 8.11, 13.11)."""

import datetime

import ldap
import pytest

from ipapython.dn import DN

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.clock import FixedClock
from ipaserver.ca.storage.base import RawEntry
from ipaserver.ca.storage.kra import KeyRecord, KeyRepository
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    golden_records, ipaca_config_factory, ldap_modifies, record_zone,
    strip_operational)

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 10, 23, 1, 2, 3, tzinfo=UTC)
#: metaInfo Dogtag 11.9 writes for a vault archival (design 8.11)
META = {
    'sessionKeyWrapAlgorithm': 'RSA', 'payloadEncrypted': 'true',
    'sessionKeyKeyGenAlgorithm': 'AES', 'sessionKeyType': 'AES',
    'sessionKeyLength': '128',
    'payloadEncryptionOID': '2.16.840.1.101.3.4.1.2',
    'payloadEncryptionIV': 'AAECAwQFBgcICQoLDA0ODw==',
    'payloadWrapAlgorithm': 'AES KeyWrap/Padding',
}


def test_golden_key_records_parse():
    records = [KeyRecord.from_entry(RawEntry(dn, attrs), record_zone(attrs))
               for dn, attrs in golden_records('ldif/o=ipaca.ldif',
                                               'keyRecord')]
    assert len(records) == 26
    statuses = {r.status for r in records}
    assert {'active', 'inactive'} <= statuses
    assert 'bogus' in statuses           # stored by Dogtag (MANIFEST 6.7)
    for record in records:
        assert record.client_key_id.startswith('ipa:/')
        assert record.data_type == constants.KEY_DATA_TYPE_PASSPHRASE
        assert record.owner_name == 'ipakra' == record.archived_by
        assert record.key_state == constants.KEY_STATE_VALID
        assert record.realm is None and record.algorithm is None
        assert record.private_key_data[0] == 0x30
        assert set(record.meta_info) == set(META)
        assert record.created is not None
        assert record.is_active == (record.status == 'active')


@pytest.fixture
def clock():
    return FixedClock(NOW)


@pytest.fixture
def keys(ipaca_conn, ipaca_config_factory, clock):
    return KeyRepository(ipaca_conn, ipaca_config_factory(), clock=clock)


def _archive(keys, client_id, status='active'):
    return keys.add(client_id, constants.KEY_DATA_TYPE_PASSPHRASE,
                    b'\x30\x03\x04\x01\x00', META, 'ipakra', 'ipakra',
                    status=status)


@pytest.mark.ldapserver
def test_add_get_layout(keys, ldap_server):
    record = _archive(keys, 'ipa:/users/admin/vstd')
    assert record.key_id.bit_length() == 128
    assert record.dn == DN(('cn', str(record.key_id)),
                           constants.KEY_REPOSITORY_DN)
    stored = keys.get(record.key_id)
    assert stored.meta_info == META and stored.created == NOW
    raw = strip_operational(ldap_server.entry(record.dn))
    assert sorted(raw['objectClass']) == [b'keyRecord', b'top']
    assert sorted(k.lower() for k in raw) == sorted(k.lower() for k in (
        'objectClass', 'cn', 'serialno', 'clientId', 'status', 'dataType',
        'keyState', 'ownerName', 'archivedBy', 'privateKeyData', 'metaInfo',
        'dateOfCreate', 'dateOfModify'))
    assert raw['dateOfCreate'] == [b'20261023010203Z']
    assert sorted(raw['metaInfo']) == sorted(
        v.encode() for v in codec.metainfo_to_db(META))
    with pytest.raises(errors.EntryNotFound):
        keys.get(record.key_id + 1)


@pytest.mark.ldapserver
def test_optional_attributes(keys):
    record = keys.add('ipa:/x', constants.KEY_DATA_TYPE_ASYMMETRIC,
                      b'\x01', {}, 'ipakra', 'ipakra', algorithm='RSA',
                      key_size=2048, public_key_data=b'\x30\x00')
    stored = keys.get(record.key_id)
    assert stored.algorithm == 'RSA' and stored.key_size == 2048
    assert stored.public_key_data == b'\x30\x00'
    assert stored.meta_info == {}


@pytest.mark.ldapserver
def test_find_and_status(keys, clock, ldap_server):
    first = _archive(keys, 'ipa:/users/admin/vstd')
    clock.advance(10)
    keys.set_status(first.key_id, 'inactive')
    assert keys.get(first.key_id).modified == NOW + \
        datetime.timedelta(seconds=10)
    second = _archive(keys, 'ipa:/users/admin/vstd')
    clock.advance(10)
    other = _archive(keys, 'ipa:/shared/vshared')
    found = keys.find(client_key_id='ipa:/users/admin/vstd',
                      status='active')
    assert [r.key_id for r in found] == [second.key_id]
    # listings do not carry the wrapped secret
    assert found[0].private_key_data is None
    assert found[0].meta_info == META
    assert keys.get(second.key_id).private_key_data == b'\x30\x03\x04\x01\x00'
    found = keys.find(client_key_id='ipa:/users/admin/vstd')
    assert [r.key_id for r in found] == [first.key_id, second.key_id]
    assert len(keys.find()) == 3
    assert [r.key_id for r in keys.find(owner='ipakra', start=1,
                                        size=1)] == [second.key_id]
    # filter values are escaped
    assert keys.find(client_key_id='ipa:/users/admin/*') == []
    # records with a realm are invisible to IPA
    with ldap_server.admin() as conn:
        conn.modify_s(str(other.dn), [(ldap.MOD_ADD, 'realm', [b'r1'])])
    assert [r.key_id for r in keys.find(status='active')] == \
        [second.key_id]
    # Dogtag stores any status value; readers report it
    keys.set_status(first.key_id, 'bogus')
    assert keys.get(first.key_id).status == 'bogus'


@pytest.mark.ldapserver
def test_status_compare_and_swap_and_delete(keys, ldap_modifies):
    """``set_status(expected=)`` changes only the expected status and
    converges with a MOD_REPLACE (``status`` is multi-valued, design
    13.4); ``delete`` removes a withdrawn archival record (SEC2-4)."""
    record = _archive(keys, 'ipa:/users/admin/cas')
    keys.set_status(record.key_id, 'inactive', expected='active')
    assert keys.get(record.key_id).status == 'inactive'
    swap, replace = [m for _dn, m in ldap_modifies[-2:]]
    assert (ldap.MOD_DELETE, 'status', [b'active']) in swap
    assert (ldap.MOD_ADD, 'status', [b'inactive']) in swap
    assert replace == [(ldap.MOD_REPLACE, 'status', [b'inactive'])]
    with pytest.raises(errors.ConcurrentModification):
        keys.set_status(record.key_id, 'active', expected='active')
    assert keys.get(record.key_id).status == 'inactive'
    with pytest.raises(errors.CAValueError):
        keys.set_status(record.key_id, 'active', expected='')
    keys.delete(record.key_id)
    with pytest.raises(errors.EntryNotFound):
        keys.get(record.key_id)
    with pytest.raises(errors.EntryNotFound):
        keys.delete(record.key_id)
    with pytest.raises(errors.EntryNotFound):
        keys.set_status(record.key_id, 'active', expected='inactive')


@pytest.mark.ldapserver
def test_validation(keys):
    with pytest.raises(errors.CAValueError):
        keys.add('', 'passPhrase', b'x', {}, 'a', 'b')
    with pytest.raises(errors.CAValueError):
        keys.add('c', 'passPhrase', b'', {}, 'a', 'b')
    with pytest.raises(errors.CAValueError):
        keys.add('c', 'passPhrase', b'x', {}, 'a', 'b', key_size=-1)
    with pytest.raises(errors.CodecError):
        keys.add('c', 'passPhrase', b'x', {'a': 'b:c'}, 'a', 'b')
    with pytest.raises(errors.CAValueError):
        keys.get(0)
    with pytest.raises(errors.CAValueError):
        keys.set_status(1, '')
    with pytest.raises(errors.CAValueError):
        keys.find(start=-1)
