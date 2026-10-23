#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.storage.crl` (design 8.5, 13.7)."""

import datetime
import threading

import pytest

from ipapython.dn import DN

from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage.base import RawEntry
from ipaserver.ca.storage.crl import CRLIssuingPointRecord, CRLRepository
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    golden_records, ipaca_config_factory, strip_operational)

pytestmark = pytest.mark.ldapserver

UTC = datetime.timezone.utc
THIS = datetime.datetime(2026, 10, 23, 1, 26, 49, tzinfo=UTC)
NEXT = datetime.datetime(2026, 10, 23, 5, 0, 0, tzinfo=UTC)
CRL_DER = b'\x30\x03\x02\x01\x00'


@pytest.fixture
def crl(ipaca_conn, ipaca_config_factory):
    return CRLRepository(ipaca_conn, ipaca_config_factory())


def _golden_master_crl():
    for dn, attrs in golden_records('ldif/o=ipaca.ldif',
                                    'crlIssuingPointRecord'):
        return dn, attrs
    raise AssertionError('no MasterCRL in the capture')


def test_create_initial_values(crl, ldap_server):
    record = crl.create()
    assert record.issuing_point == 'MasterCRL'
    assert record.crl_number == 0
    assert record.crl_size == -1
    assert record.delta_number == 0 and record.delta_size == -1
    assert record.first_unsaved == constants.CRL_FIRST_UNSAVED_NEW_CACHE
    raw = ldap_server.entry(constants.MASTER_CRL_DN)
    assert sorted(raw['objectClass']) == [b'crlIssuingPointRecord', b'top']
    assert raw['crlNumber'] == [b'010'] and raw['deltaSize'] == [b'02-1']
    with pytest.raises(errors.EntryExists):
        crl.create()
    stored = crl.get()
    assert stored.crl_number == 0 and stored.crl_der is None
    assert stored.modifiers_name == DN('cn=Directory Manager')
    assert stored.modify_timestamp.tzinfo is not None


def test_store_compare_and_swap(crl, ldap_server):
    crl.create()
    record = crl.store('MasterCRL', CRL_DER, 1, 0, THIS, NEXT,
                       expected_number=0)
    assert record.crl_number == 1 and record.crl_size == 0
    assert record.this_update == THIS and record.next_update == NEXT
    assert record.crl_der == CRL_DER
    raw = ldap_server.entry(constants.MASTER_CRL_DN)
    assert raw['crlNumber'] == [b'011']
    assert raw['thisUpdate'] == [b'20261023012649Z']
    assert raw['firstUnsaved'] == [b'-2']
    # another writer already moved the number on
    with pytest.raises(errors.ConcurrentModification):
        crl.store('MasterCRL', CRL_DER, 2, 1, THIS, NEXT, expected_number=0)
    assert crl.get().crl_number == 1
    crl.store('MasterCRL', CRL_DER, 2, 1, THIS, None, expected_number=1)
    assert crl.get().next_update is None
    with pytest.raises(errors.CAValueError):
        crl.store('MasterCRL', CRL_DER, 2, 0, THIS, NEXT, expected_number=2)
    with pytest.raises(errors.CAValueError):
        crl.store('MasterCRL', b'', 3, 0, THIS, NEXT, expected_number=2)
    with pytest.raises(errors.EntryNotFound):
        crl.store('OtherCRL', CRL_DER, 1, 0, THIS, NEXT, expected_number=0)


def test_concurrent_writers_only_one_wins(crl):
    crl.create()
    results = []

    def write():
        try:
            crl.store('MasterCRL', CRL_DER, 1, 0, THIS, NEXT,
                      expected_number=0)
            results.append('stored')
        except errors.ConcurrentModification:
            results.append('lost')

    threads = [threading.Thread(target=write) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == ['lost', 'lost', 'lost', 'stored']


def test_store_on_dogtag_record_removes_java_caches(crl, ldap_server):
    """Dogtag's serialized hashtables go, deltas stay (design 8.5)."""
    dn, attrs = _golden_master_crl()
    ldap_server.load_ldif([(dn, attrs)])
    golden = crl.get()
    assert golden.crl_number == 8
    assert golden.crl_size == 19
    assert golden.delta_number == 0 and golden.delta_size == -1
    assert golden.first_unsaved == constants.CRL_FIRST_UNSAVED_CLEAN
    assert golden.this_update == THIS and golden.next_update == NEXT
    assert golden.crl_der[0] == 0x30
    assert golden.modifiers_name is not None
    crl.store('MasterCRL', CRL_DER, 9, 0, THIS, NEXT,
              expected_number=golden.crl_number)
    raw = ldap_server.entry(constants.MASTER_CRL_DN)
    for name in constants.CRL_JAVA_CACHE_ATTRIBUTES:
        assert name not in raw
    assert raw['deltaNumber'] == [b'010'] and raw['deltaSize'] == [b'02-1']
    assert raw['crlNumber'] == [b'019'] and raw['firstUnsaved'] == [b'-2']


def test_mark_new_cache(crl, ldap_server):
    dn, attrs = _golden_master_crl()
    ldap_server.load_ldif([(dn, attrs)])
    with pytest.raises(errors.ConcurrentModification):
        crl.mark_new_cache('MasterCRL', 7)
    crl.mark_new_cache('MasterCRL', 8)
    raw = ldap_server.entry(constants.MASTER_CRL_DN)
    assert raw['firstUnsaved'] == [b'-2']
    assert raw['crlNumber'] == [b'018']
    # everything else is untouched
    golden = strip_operational(attrs)
    for name in ('revokedCerts', 'certificateRevocationList', 'thisUpdate'):
        assert raw[name] == golden[name]


def test_validation(crl):
    with pytest.raises(errors.CAValueError):
        crl.get('bad,name')
    with pytest.raises(errors.CAValueError):
        crl.create(starting_number=-1)
    with pytest.raises(errors.EntryNotFound):
        crl.get()


def test_record_without_number_is_undecodable():
    with pytest.raises(errors.CodecError):
        CRLIssuingPointRecord.from_entry(
            RawEntry(constants.MASTER_CRL_DN, {'cn': ['MasterCRL']}), UTC)
