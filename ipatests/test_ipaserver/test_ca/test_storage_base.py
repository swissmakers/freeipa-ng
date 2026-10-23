#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.storage.base` (design 13.4)."""

import ldap
import pytest

from ipapython.dn import DN

from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage import base
from ipaserver.ca.storage.base import RawEntry, Repository
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory)

PROFILES = constants.PROFILES_DN


def test_random_id():
    values = {base.random_id() for _ in range(200)}
    assert len(values) == 200
    for value in values:
        assert value.bit_length() == 128
    assert base.random_id(8).bit_length() == 8
    for bad in (0, 1, 5000, True, '128'):
        with pytest.raises(errors.CAValueError):
            base.random_id(bad)


def test_raw_helpers():
    entry = RawEntry('cn=x,o=ipaca', {
        'cn': [b'x'], 'userCertificate;binary': [b'\x30\x00'],
        'description': ['café', b'two'], 'bad': [b'\xff']})
    assert entry.dn == DN('cn=x,o=ipaca')
    assert base.raw_first(entry, 'usercertificate;binary') == b'\x30\x00'
    assert base.raw_first(entry, 'userCertificate', 'cn') == b'x'
    assert base.raw_first(entry, 'missing') is None
    assert base.raw_text(entry, 'CN') == 'x'
    assert base.raw_text(entry, 'missing') is None
    assert base.raw_texts(entry, 'description') == ['café', 'two']
    assert base.raw_values(entry, 'missing') == []
    with pytest.raises(errors.CodecError):
        base.raw_text(entry, 'bad')
    assert base.to_bytes(5) == b'5'
    assert base.to_bytes(DN('cn=a')) == b'cn=a'
    with pytest.raises(errors.CAValueError):
        base.to_bytes(None)


@pytest.fixture
def repo(ipaca_conn, ipaca_config_factory):
    return Repository(ipaca_conn, ipaca_config_factory(
        search_size_limit=50))


def _profile_dn(i):
    return DN(('cn', 'p%03d' % i), PROFILES)


def _add_profiles(repo, count):
    for i in range(count):
        repo._add_entry(_profile_dn(i), {
            'objectClass': ['top', 'certProfile'], 'cn': ['p%03d' % i],
            'classId': ['caEnrollImpl']})


@pytest.mark.ldapserver
def test_add_get_modify_delete(repo):
    dn = _profile_dn(1)
    repo._add_entry(dn, {'objectClass': [b'top', b'certProfile'],
                         'cn': ['p001'], 'classId': 'caEnrollImpl'})
    with pytest.raises(errors.EntryExists):
        repo._add_entry(dn, {'objectClass': ['top', 'certProfile'],
                             'cn': ['p001']})
    entry = repo._get_entry(dn)
    assert base.raw_text(entry, 'classId') == 'caEnrollImpl'
    assert repo._entry_exists(dn)
    repo._modify(dn, [(ldap.MOD_REPLACE, 'classId', ['caUserCertEnrollImpl'])])
    assert base.raw_text(repo._get_entry(dn, ['classId']),
                         'classId') == 'caUserCertEnrollImpl'
    with pytest.raises(errors.ConcurrentModification):
        repo._modify(dn, [(ldap.MOD_DELETE, 'classId', ['caEnrollImpl']),
                          (ldap.MOD_ADD, 'classId', ['x'])])
    repo._modify(dn, [])
    repo._delete(dn)
    with pytest.raises(errors.EntryNotFound):
        repo._get_entry(dn)
    with pytest.raises(errors.EntryNotFound):
        repo._delete(dn)
    assert not repo._entry_exists(dn)
    with pytest.raises(errors.EntryNotFound):
        repo._modify(dn, [(ldap.MOD_REPLACE, 'classId', ['x'])])


@pytest.mark.ldapserver
def test_modify_validation(repo):
    dn = _profile_dn(1)
    with pytest.raises(errors.CAValueError):
        repo._modify(dn, [(99, 'cn', ['x'])])
    with pytest.raises(errors.CAValueError):
        repo._modify(dn, [(ldap.MOD_ADD, 'cn', None)])
    with pytest.raises(errors.CAValueError):
        repo._modify(dn, ['broken'])
    with pytest.raises(errors.CAValueError):
        repo._add_entry(dn, {})


@pytest.mark.ldapserver
def test_paged_search(repo):
    _add_profiles(repo, 23)
    found = list(repo._search(PROFILES, '(objectClass=certProfile)',
                              attrs=['cn'], page_size=5))
    assert len(found) == 23
    assert sorted(base.raw_text(e, 'cn') for e in found) == \
        ['p%03d' % i for i in range(23)]
    # size limit stops quietly, strict raises
    assert len(list(repo._search(PROFILES, '(objectClass=certProfile)',
                                 size_limit=7, page_size=3))) == 7
    with pytest.raises(errors.StorageLimitExceeded):
        list(repo._search(PROFILES, '(objectClass=certProfile)',
                          size_limit=7, page_size=3, strict=True))
    # the config cap applies without an explicit limit (50 here)
    assert len(list(repo._search(PROFILES, '(cn=p*)'))) == 23
    # a missing base yields nothing
    assert list(repo._search(DN(('ou', 'none'), constants.CA_DN),
                             '(objectClass=*)')) == []


@pytest.mark.ldapserver
def test_search_cap(ipaca_conn, ipaca_config_factory):
    repo = Repository(ipaca_conn, ipaca_config_factory(search_size_limit=5))
    _add_profiles(repo, 8)
    assert len(list(repo._search(PROFILES, '(cn=p*)', page_size=2))) == 5


@pytest.mark.ldapserver
def test_early_close_returns_connection(ldap_server, ipaca_config_factory):
    ldap_server.reset()
    pool = ldap_server.make_pool(size=1)
    repo = Repository(pool, ipaca_config_factory())
    try:
        _add_profiles(repo, 12)
        iterator = repo._search(PROFILES, '(cn=p*)', page_size=4)
        first = next(iterator)
        assert first.dn
        assert pool.stats()['idle'] == 0
        iterator.close()
        assert pool.stats() == {'size': 1, 'open': 1, 'idle': 1}
        # the connection is clean: the next search sees everything
        assert len(list(repo._search(PROFILES, '(cn=p*)'))) == 12
    finally:
        pool.close()


@pytest.mark.ldapserver
def test_search_validation(repo):
    with pytest.raises(errors.CAValueError):
        list(repo._search(PROFILES, ''))
    with pytest.raises(errors.CAValueError):
        list(repo._search(PROFILES, '(cn=*)', scope=7))
    with pytest.raises(errors.CAValueError):
        list(repo._search(PROFILES, '(cn=*)', page_size=0))
    with pytest.raises(errors.CAValueError):
        list(repo._search(PROFILES, '(cn=*)', size_limit=-1))
    with pytest.raises(errors.StorageError):
        list(repo._search(PROFILES, '(cn=*'))


@pytest.mark.ldapserver
def test_add_with_random_id(repo, monkeypatch):
    def make(new_id):
        return DN(('cn', str(new_id)), constants.CA_REQUESTS_DN), {
            'objectClass': list(constants.OC_REQUEST_RECORD),
            'cn': [str(new_id)], 'requestState': ['begin']}

    first = repo._add_with_random_id(make, 3)
    assert first.bit_length() == 128
    ids = iter([first, first, first + 1])
    monkeypatch.setattr(base, 'random_id', lambda bits=128: next(ids))
    assert repo._add_with_random_id(make, 3) == first + 1
    monkeypatch.setattr(base, 'random_id', lambda bits=128: first)
    with pytest.raises(errors.EntryExists):
        repo._add_with_random_id(make, 4)
    with pytest.raises(errors.CAValueError):
        repo._add_with_random_id(make, 0)


@pytest.mark.ldapserver
def test_read_is_retried_once_after_server_restart(ldap_server, ipaca_conn,
                                                   ipaca_config_factory):
    repo = Repository(ipaca_conn, ipaca_config_factory())
    _add_profiles(repo, 2)
    assert repo._entry_exists(_profile_dn(1))
    assert ipaca_conn.stats()['idle'] == 1
    ldap_server.restart()
    # the idle connection is dead now; the read reconnects transparently
    assert base.raw_text(repo._get_entry(_profile_dn(1)), 'cn') == 'p001'
    assert len(list(repo._search(PROFILES, '(cn=p*)'))) == 2
    ldap_server.restart()
    # writes are never retried automatically
    with pytest.raises(errors.StorageUnavailable):
        repo._modify(_profile_dn(1),
                     [(ldap.MOD_REPLACE, 'classId', ['caEnrollImpl'])])
    repo._modify(_profile_dn(1),
                 [(ldap.MOD_REPLACE, 'classId', ['caEnrollImpl'])])


def test_repository_requires_pool(ca_config):
    with pytest.raises(errors.CAValueError):
        Repository(None, ca_config)
    repo = Repository(object(), ca_config)
    assert repo.tz is ca_config.timezone
    assert repo.basedn == DN('dc=ipa,dc=test')
