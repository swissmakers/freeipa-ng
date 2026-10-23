#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.storage.authorities` (design 8.6, 13.8)."""

import uuid

import pytest

from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage.authorities import (
    AuthorityRecord, AuthorityRepository)
from ipaserver.ca.storage.base import RawEntry
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    golden_records, ipaca_config_factory, strip_operational)

pytestmark = pytest.mark.ldapserver

HOST_ID = '8f3d9fa3-6364-40ba-bc42-d0e7e5aef3a5'
SUB1_ID = '6aff87d0-0743-4dce-8e34-a0985fe8b468'
HOST_DN = 'CN=Certificate Authority,O=IPA.TEST'


@pytest.fixture
def authorities(ipaca_conn, ipaca_config_factory):
    return AuthorityRepository(ipaca_conn, ipaca_config_factory())


def _lwca(aid=None, dn='CN=Sub Test,O=IPA.TEST', **kwargs):
    aid = aid or str(uuid.uuid4())
    values = dict(
        authority_id=aid, dn=dn, key_nickname=constants.lwca_nickname(aid),
        enabled=True, parent_id=HOST_ID, parent_dn=HOST_DN, description=dn,
        key_hosts=('ca1.ipa.test:443',), serial=1234567)
    values.update(kwargs)
    return AuthorityRecord(**values)


def test_golden_authorities_parse():
    records = [AuthorityRecord.from_entry(RawEntry(dn, attrs))
               for dn, attrs in golden_records('ldif/o=ipaca.ldif',
                                               'authority')]
    by_id = {r.authority_id: r for r in records}
    host = by_id[HOST_ID]
    assert host.is_host and host.enabled
    assert host.serial is None and host.key_hosts == ()
    assert host.key_nickname == constants.CA_SIGNING_NICKNAME
    assert host.description == 'Host authority'
    sub1 = by_id[SUB1_ID]
    assert not sub1.is_host and sub1.parent_id == HOST_ID
    assert sub1.dn == 'CN=Sub One,O=IPA.TEST'
    assert sub1.key_hosts == ('dogtag1.ipa.test:443',)
    assert sub1.serial == 268701171564532630988547461939851184077
    assert sub1.entry_usn > 0 and sub1.unique_id
    assert not by_id['59c87fd5-a119-4cf7-bbba-6bda611c9f59'].enabled


def test_add_matches_dogtag_layout(authorities, ldap_server):
    for dn, attrs in golden_records('ldif/o=ipaca.ldif', 'authority'):
        record = AuthorityRecord.from_entry(RawEntry(dn, attrs))
        authorities.add(record)
        stored = strip_operational(ldap_server.entry(dn))
        golden = strip_operational(attrs)
        assert {k.lower(): sorted(v) for k, v in stored.items()} == \
            {k.lower(): sorted(v) for k, v in golden.items()}
    assert [r.authority_id for r in authorities.list()][0] == HOST_ID
    with pytest.raises(errors.EntryExists):
        authorities.add(authorities.get(HOST_ID))


def test_crud(authorities):
    record = _lwca()
    authorities.add(record)
    stored = authorities.get(record.authority_id.upper())
    assert stored.authority_id == record.authority_id
    assert stored.enabled and stored.serial == 1234567
    assert stored.key_nickname == record.key_nickname
    assert authorities.find_by_dn('cn=sub test, o=IPA.TEST').authority_id \
        == record.authority_id
    assert authorities.find_by_dn('CN=nope') is None
    authorities.modify(record.authority_id, enabled=False,
                       description='changed')
    stored = authorities.get(record.authority_id)
    assert not stored.enabled and stored.description == 'changed'
    authorities.modify(record.authority_id, description='')
    assert authorities.get(record.authority_id).description is None
    authorities.modify(record.authority_id)
    authorities.delete(record.authority_id)
    with pytest.raises(errors.EntryNotFound):
        authorities.get(record.authority_id)
    with pytest.raises(errors.EntryNotFound):
        authorities.delete(record.authority_id)


def test_update_serial_compare_and_swap(authorities):
    record = _lwca(serial=None)
    authorities.add(record)
    authorities.update_serial(record.authority_id, 10, None)
    with pytest.raises(errors.ConcurrentModification):
        authorities.update_serial(record.authority_id, 11, None)
    authorities.update_serial(record.authority_id, 11, 10)
    with pytest.raises(errors.ConcurrentModification):
        authorities.update_serial(record.authority_id, 12, 10)
    assert authorities.get(record.authority_id).serial == 11


def test_key_hosts_idempotent(authorities):
    record = _lwca(key_hosts=())
    authorities.add(record)
    authorities.add_key_host(record.authority_id, 'ca1.ipa.test:443')
    authorities.add_key_host(record.authority_id, 'ca1.ipa.test:443')
    authorities.add_key_host(record.authority_id, 'ca2.ipa.test:443')
    assert sorted(authorities.get(record.authority_id).key_hosts) == \
        ['ca1.ipa.test:443', 'ca2.ipa.test:443']
    authorities.remove_key_host(record.authority_id, 'ca1.ipa.test:443')
    authorities.remove_key_host(record.authority_id, 'ca1.ipa.test:443')
    assert authorities.get(record.authority_id).key_hosts == \
        ('ca2.ipa.test:443',)
    for bad in ('ca1', 'ca1:0', 'ca1:99999', 'a b:443'):
        with pytest.raises(errors.CAValueError):
            authorities.add_key_host(record.authority_id, bad)


def test_changes_since(authorities):
    first = _lwca(dn='CN=A,O=IPA.TEST')
    second = _lwca(dn='CN=B,O=IPA.TEST')
    authorities.add(first)
    records, usn = authorities.changes_since(0)
    assert [r.authority_id for r in records] == [first.authority_id]
    assert usn == records[0].entry_usn
    authorities.add(second)
    records, usn2 = authorities.changes_since(usn)
    assert [r.authority_id for r in records] == [second.authority_id]
    assert usn2 > usn
    authorities.modify(first.authority_id, enabled=False)
    records, usn3 = authorities.changes_since(usn2)
    assert [r.authority_id for r in records] == [first.authority_id]
    assert authorities.changes_since(usn3) == ([], usn3)


def test_validation(authorities):
    with pytest.raises(errors.CAValueError):
        authorities.get('not-a-uuid')
    with pytest.raises(errors.CAValueError):
        authorities.get('8f3d9fa3-6364-40ba-bc42-d0e7e5aef3a5,o=x')
    with pytest.raises(errors.CAValueError):
        authorities.add(_lwca(dn=''))
    with pytest.raises(errors.CAValueError):
        authorities.add(_lwca(serial=-1))
    with pytest.raises(errors.CAValueError):
        authorities.modify(HOST_ID, enabled='yes')
    with pytest.raises(errors.CAValueError):
        authorities.changes_since(-1)
    with pytest.raises(errors.CodecError):
        AuthorityRecord.from_entry(RawEntry('cn=x,o=ipaca', {
            'authorityID': ['x'], 'authorityDN': ['CN=x'],
            'authorityKeyNickname': ['n']}))
