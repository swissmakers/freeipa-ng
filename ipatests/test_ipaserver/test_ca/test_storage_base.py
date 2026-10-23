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
    ipaca_config_factory, ldap_modifies)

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


def test_preferred_text(caplog):
    preference = ('REVOKED', 'VALID')
    entry = RawEntry('cn=x,o=ipaca', {'certStatus': [b'VALID']})
    assert base.preferred_text(entry, 'certStatus', preference) == 'VALID'
    assert base.preferred_text(entry, 'missing', preference) is None
    assert not caplog.records
    for values in ([b'VALID', b'REVOKED'], [b'REVOKED', b'VALID']):
        entry = RawEntry('cn=x,o=ipaca', {'certStatus': values})
        assert base.preferred_text(entry, 'certStatus',
                                   preference) == 'REVOKED'
    assert 'concurrent changes on two servers' in caplog.text
    # unlisted values follow the listed ones, in sorted order
    entry = RawEntry('cn=x,o=ipaca', {'s': [b'b', b'VALID', b'a']})
    assert base.preferred_text(entry, 's', preference) == 'VALID'
    entry = RawEntry('cn=x,o=ipaca', {'s': [b'b', b'a']})
    assert base.preferred_text(entry, 's', preference) == 'a'
    entry = RawEntry('cn=x,o=ipaca', {'s': [b'a', b'\xff']})
    with pytest.raises(errors.CodecError):
        base.preferred_text(entry, 's', preference)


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


def _status_entry(repo, *values):
    dn = DN(('ou', 'castest'), constants.CA_DN)
    repo._add_entry(dn, {'objectClass': ['top', 'organizationalUnit',
                                         'extensibleObject'],
                         'ou': ['castest'], 'certStatus': list(values)})
    return dn


def _values(repo, dn):
    return sorted(base.raw_values(repo._get_entry(dn, ['certStatus']),
                                  'certStatus'))


@pytest.mark.ldapserver
def test_modify_cas(repo, ldap_modifies):
    """DATA-3: a successful compare-and-swap is followed by a separate
    MOD_REPLACE (replication converges to one value)."""
    dn = _status_entry(repo, 'VALID')
    swap = [(ldap.MOD_DELETE, 'certStatus', ['VALID']),
            (ldap.MOD_ADD, 'certStatus', ['EXPIRED'])]
    repo._modify_cas(dn, swap, 'certStatus', 'EXPIRED')
    assert [mods for _dn, mods in ldap_modifies] == [
        [(ldap.MOD_DELETE, 'certStatus', [b'VALID']),
         (ldap.MOD_ADD, 'certStatus', [b'EXPIRED'])],
        [(ldap.MOD_REPLACE, 'certStatus', [b'EXPIRED'])]]
    assert _values(repo, dn) == [b'EXPIRED']
    del ldap_modifies[:]
    # the old value is gone: lost, and nothing is replaced
    with pytest.raises(errors.ConcurrentModification):
        repo._modify_cas(dn, swap, 'certStatus', 'EXPIRED')
    assert len(ldap_modifies) == 1
    # the new value is already there (left by replication): lost too
    repo._modify(dn, [(ldap.MOD_REPLACE, 'certStatus',
                       ['EXPIRED', 'REVOKED'])])
    with pytest.raises(errors.ConcurrentModification):
        repo._modify_cas(dn, [(ldap.MOD_DELETE, 'certStatus', ['EXPIRED']),
                              (ldap.MOD_ADD, 'certStatus', ['REVOKED'])],
                         'certStatus', 'REVOKED')
    assert _values(repo, dn) == [b'EXPIRED', b'REVOKED']
    # repair of a conflict: a swap on every stored value
    assert repo._collapse(dn, 'certStatus', [b'EXPIRED', b'REVOKED'],
                          'REVOKED')
    assert _values(repo, dn) == [b'REVOKED']
    assert not repo._collapse(dn, 'certStatus', [b'EXPIRED', b'REVOKED'],
                              'REVOKED')
    assert not repo._collapse(DN(('ou', 'missing'), constants.CA_DN),
                              'certStatus', [b'A', b'B'], 'A')


@pytest.mark.ldapserver
def test_find_multi_valued(ipaca_conn, ipaca_config_factory):
    """Healthcheck primitive: entries that replication left with several
    status values."""
    class StatusRepository(Repository):
        base_dn = constants.CA_DN

    repo = StatusRepository(ipaca_conn, ipaca_config_factory())
    single = _status_entry(repo, 'VALID')
    assert repo.find_multi_valued('certStatus') == []
    for name in ('two', 'three'):
        repo._add_entry(DN(('ou', name), constants.CA_DN), {
            'objectClass': ['top', 'organizationalUnit', 'extensibleObject'],
            'ou': [name], 'certStatus': ['EXPIRED', 'REVOKED']})
    found = repo.find_multi_valued('certStatus')
    assert sorted(str(dn) for dn, _values in found) == [
        'ou=three,ou=ca,o=ipaca', 'ou=two,ou=ca,o=ipaca']
    assert all(sorted(v) == [b'EXPIRED', b'REVOKED'] for _dn, v in found)
    assert single not in [dn for dn, _values in found]
    assert len(repo.find_multi_valued('certStatus', limit=1)) == 1
    for bad in ({'attr': 'a)(b'}, {'attr': 'certStatus', 'limit': 0},
                {'attr': 'certStatus', 'scan_limit': True}):
        with pytest.raises(errors.CAValueError):
            repo.find_multi_valued(**bad)


@pytest.mark.ldapserver
def test_modify_cas_replace_failure_is_not_raised(repo, monkeypatch,
                                                  caplog):
    dn = _status_entry(repo, 'VALID')
    original = ldap.ldapobject.SimpleLDAPObject.modify_ext_s

    def modify_ext_s(self, target, modlist, *args, **kwargs):
        if [m[0] for m in modlist] == [ldap.MOD_REPLACE]:
            raise ldap.UNWILLING_TO_PERFORM({'desc': 'test'})
        return original(self, target, modlist, *args, **kwargs)

    monkeypatch.setattr(ldap.ldapobject.SimpleLDAPObject, 'modify_ext_s',
                        modify_ext_s)
    repo._modify_cas(dn, [(ldap.MOD_DELETE, 'certStatus', ['VALID']),
                          (ldap.MOD_ADD, 'certStatus', ['EXPIRED'])],
                     'certStatus', 'EXPIRED')
    assert _values(repo, dn) == [b'EXPIRED']
    assert 'was changed but not replaced' in caplog.text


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
