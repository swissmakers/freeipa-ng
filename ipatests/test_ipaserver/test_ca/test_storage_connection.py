#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.storage.connection` (design 13.2)."""

import gc
import os
import threading
import time

import ldap
import pytest

from ipalib import errors as ipa_errors

from ipaserver.ca import errors
from ipaserver.ca.storage import connection
from ipaserver.ca.storage.connection import (
    BIND_EXTERNAL, BIND_SIMPLE, LDAPConnectionPool, translate_ldap_error)


# ---------------------------------------------------------------------------
# error translation (no server needed)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('exc,expected', [
    (ldap.NO_SUCH_OBJECT({'desc': 'No such object'}), errors.EntryNotFound),
    (ldap.ALREADY_EXISTS({'desc': 'Already exists'}), errors.EntryExists),
    (ldap.NO_SUCH_ATTRIBUTE({'desc': 'No such attribute'}),
     errors.ConcurrentModification),
    (ldap.SIZELIMIT_EXCEEDED({'desc': 'Size limit'}),
     errors.StorageLimitExceeded),
    (ldap.TIMELIMIT_EXCEEDED({'desc': 'Time limit'}),
     errors.StorageLimitExceeded),
    (ldap.SERVER_DOWN({'desc': "Can't contact LDAP server"}),
     errors.StorageUnavailable),
    (ldap.TIMEOUT({'desc': 'Timed out'}), errors.StorageUnavailable),
    (ldap.INSUFFICIENT_ACCESS({'desc': 'Insufficient access'}),
     errors.StorageError),
    (ipa_errors.NotFound(reason='x'), errors.EntryNotFound),
    (ipa_errors.DuplicateEntry(), errors.EntryExists),
    (ipa_errors.MidairCollision(), errors.ConcurrentModification),
    (ipa_errors.SizeLimitExceeded(), errors.StorageLimitExceeded),
    (ipa_errors.NetworkError(uri='ldapi://x', error='down'),
     errors.StorageUnavailable),
    (ipa_errors.DatabaseTimeout(), errors.StorageUnavailable),
    (ipa_errors.DatabaseError(desc='x', info='y'), errors.StorageError),
    (RuntimeError('boom'), errors.StorageError),
])
def test_translate_ldap_error(exc, expected):
    result = translate_ldap_error(exc)
    assert type(result) is expected or isinstance(result, expected)
    assert isinstance(result, errors.StorageError)


def test_translate_empty_modlist_and_passthrough():
    assert translate_ldap_error(ipa_errors.EmptyModlist()) is None
    err = errors.EntryNotFound('x')
    assert translate_ldap_error(err) is err


def test_connection_errors_are_flagged():
    lost = translate_ldap_error(ldap.SERVER_DOWN({'desc': 'down'}))
    assert connection.is_connection_error(lost)
    assert not connection.is_connection_error(errors.EntryNotFound('x'))
    assert connection.is_connection_error(ldap.CONNECT_ERROR({}))


@pytest.mark.parametrize('kwargs', [
    dict(uri='http://x'), dict(uri='nothing'),
    dict(uri='ldapi://%2Frun%2Fx', size=0),
    dict(uri='ldapi://%2Frun%2Fx', size=65),
    dict(uri='ldapi://%2Frun%2Fx', timeout=0),
    dict(uri='ldapi://%2Frun%2Fx', bind_method='gssapi'),
    dict(uri='ldapi://%2Frun%2Fx', bind_method=BIND_SIMPLE),
    dict(uri='ldap://x', bind_method=BIND_SIMPLE, bind_dn='cn=x',
         bind_password='p'),
    dict(uri='ldapi://%2Frun%2Fx', bind_dn='cn=x'),
])
def test_pool_validates_arguments(kwargs):
    with pytest.raises(errors.CAValueError):
        LDAPConnectionPool(**kwargs)


def test_pool_from_config(ca_config_factory):
    config = ca_config_factory(overrides={'global': {
        'ldap_pool_size': '3', 'ldap_timeout': '7'}})
    pool = LDAPConnectionPool.from_config(config)
    assert pool.uri == config.ldap_uri
    assert pool.size == 3
    assert pool.timeout == 7
    assert LDAPConnectionPool.from_config(config, size=1).size == 1


def test_unreachable_server_is_unavailable(ca_tmpdir):
    path = os.path.join(ca_tmpdir, 'nothing.socket')
    pool = LDAPConnectionPool('ldapi://' + path.replace('/', '%2F'),
                              size=1, timeout=2)
    with pytest.raises(errors.StorageUnavailable):
        with pool.connection():
            pass
    # the slot was released again
    assert pool.stats()['open'] == 0


# ---------------------------------------------------------------------------
# against the throwaway 389-ds
# ---------------------------------------------------------------------------

def _whoami(client):
    return client.conn.whoami_s()


@pytest.mark.ldapserver
def test_external_bind_is_root_autobind(ipaca_conn):
    with ipaca_conn.connection() as client:
        assert _whoami(client).lower() == 'dn: cn=directory manager'


@pytest.mark.ldapserver
def test_simple_bind(ldap_server):
    pool = ldap_server.make_pool(bind_method=BIND_SIMPLE)
    try:
        with pool.connection() as client:
            assert _whoami(client).lower() == 'dn: cn=directory manager'
    finally:
        pool.close()
    bad = LDAPConnectionPool(ldap_server.uri, size=1, timeout=5,
                             bind_method=BIND_SIMPLE,
                             bind_dn=ldap_server.root_dn,
                             bind_password='wrong password')
    with pytest.raises(errors.StorageUnavailable):
        with bad.connection():
            pass


@pytest.mark.ldapserver
def test_connections_are_reused(ldap_server):
    pool = ldap_server.make_pool(size=2)
    try:
        with pool.connection() as first:
            pass
        with pool.connection() as second:
            assert second is first
        assert pool.stats() == {'size': 2, 'open': 1, 'idle': 1}
    finally:
        pool.close()
    assert pool.stats()['idle'] == 0


@pytest.mark.ldapserver
def test_pool_is_bounded_and_times_out(ldap_server):
    pool = ldap_server.make_pool(size=2, timeout=1)
    try:
        with pool.connection() as a, pool.connection() as b:
            assert a is not b
            start = time.monotonic()
            with pytest.raises(errors.StorageUnavailable):
                with pool.connection():
                    pass
            assert time.monotonic() - start >= 0.9
        assert pool.stats()['open'] == 2
    finally:
        pool.close()


@pytest.mark.ldapserver
def test_pool_threads(ldap_server):
    pool = ldap_server.make_pool(size=3, timeout=30)
    failures = []
    active = []
    lock = threading.Lock()
    peak = [0]

    def work():
        try:
            for _ in range(20):
                with pool.connection() as client:
                    with lock:
                        active.append(client)
                        peak[0] = max(peak[0], len(active))
                        assert len(set(map(id, active))) == len(active)
                    client.conn.search_s('', ldap.SCOPE_BASE,
                                         '(objectClass=*)', ['1.1'])
                    with lock:
                        active.remove(client)
        except Exception as e:  # collected for the assertion below
            failures.append(e)

    threads = [threading.Thread(target=work) for _ in range(8)]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        assert not failures
        assert 1 <= peak[0] <= 3
        assert pool.stats()['open'] <= 3
    finally:
        pool.close()


@pytest.mark.ldapserver
def test_broken_connection_is_discarded(ldap_server):
    pool = ldap_server.make_pool(size=1)
    try:
        with pytest.raises(connection.ConnectionLost):
            with pool.connection() as client:
                raise translate_ldap_error(ldap.SERVER_DOWN({'desc': 'x'}))
        assert pool.stats()['open'] == 0
        with pytest.raises(ValueError):
            with pool.connection() as client:
                raise ValueError('application error keeps the connection')
        assert pool.stats() == {'size': 1, 'open': 1, 'idle': 1}
        with pool.connection() as client:
            assert _whoami(client)
    finally:
        pool.close()


@pytest.mark.ldapserver
def test_closed_pool_refuses_checkout(ldap_server):
    pool = ldap_server.make_pool(size=1)
    with pool.connection():
        pass
    pool.close()
    pool.close()
    assert pool.closed
    with pytest.raises(errors.StorageUnavailable):
        with pool.connection():
            pass


@pytest.mark.ldapserver
def test_close_while_checked_out(ldap_server):
    pool = ldap_server.make_pool(size=1)
    with pool.connection() as client:
        pool.close()
        assert _whoami(client)
    assert pool.stats()['open'] == 0


@pytest.mark.ldapserver
@pytest.mark.filterwarnings('ignore:This process.*fork:DeprecationWarning')
def test_fork_guard(ldap_server):
    pool = ldap_server.make_pool(size=1)
    try:
        with pool.connection():
            pass
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:  # child: must refuse and must not unbind
            code = 1
            try:
                try:
                    with pool.connection():
                        pass
                except errors.CAError as e:
                    if 'after fork' in str(e):
                        code = 0
                # neither close() nor deallocating the pool may send an
                # unbind on the socket shared with the parent
                pool.close()
                del pool
                gc.collect()
            finally:
                os.write(write_fd, bytes([code]))
                os._exit(0)
        os.close(write_fd)
        result = os.read(read_fd, 1)
        os.close(read_fd)
        os.waitpid(pid, 0)
        assert result == b'\x00'
        # the parent's connection survived the child's close()
        with pool.connection() as client:
            assert _whoami(client)
    finally:
        pool.close()


def test_bind_method_constant():
    assert BIND_EXTERNAL == 'external'
    assert BIND_SIMPLE == 'simple'
