#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.acme.nonces` (design 8.12, 13.12, D-CA-27).

The host-local store is shared by the mod_wsgi processes of one host: a
nonce must be consumed exactly once even when several threads and
processes present it at the same moment.
"""

import datetime
import json
import multiprocessing
import os
import sqlite3
import stat
import threading

import pytest

from ipaserver.ca import errors
from ipaserver.ca.acme import nonces as nonces_mod
from ipaserver.ca.acme import protocol
from ipaserver.ca.acme.nonces import HostNonceStore
from ipaserver.ca.clock import FixedClock

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 10, 23, 12, 0, 0, tzinfo=UTC)
LATER = NOW + datetime.timedelta(minutes=30)


@pytest.fixture
def store_path(ca_tmpdir):
    return os.path.join(ca_tmpdir, 'run', nonces_mod.NONCE_DB_NAME)


@pytest.fixture
def store(store_path):
    store = HostNonceStore(store_path, max_entries=1000)
    yield store
    store.close()


def _nonce(i):
    return 'nonce-%06d' % i


def _consume_all(path, names, now_iso, start, out):
    """Process body: consume every name once; report the wins."""
    store = HostNonceStore(path)
    start.wait(30)
    now = datetime.datetime.fromisoformat(now_iso)
    wins = [name for name in names if store.consume(name, now)]
    store.close()
    out.put(json.dumps(wins))


def run_in_child(fn):
    """Run *fn* in a forked child; return its JSON-able result."""
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:  # child
        os.close(read_fd)
        try:
            payload = {'ok': True, 'result': fn()}
        except BaseException as e:
            payload = {'ok': False,
                       'error': '%s: %s' % (type(e).__name__, e)}
        try:
            os.write(write_fd, json.dumps(payload).encode('utf-8'))
        finally:
            os._exit(0)
    os.close(write_fd)
    chunks = []
    while True:
        chunk = os.read(read_fd, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(read_fd)
    _pid, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
    return json.loads(b''.join(chunks).decode('utf-8'))


class TestBasics:
    def test_import_opens_nothing(self, store_path):
        HostNonceStore(store_path)
        assert not os.path.exists(store_path)
        assert not os.path.exists(os.path.dirname(store_path))

    def test_add_consume_once(self, store):
        store.add('abc_DEF-123', LATER)
        assert store.consume('abc_DEF-123', NOW) is True
        assert store.consume('abc_DEF-123', NOW) is False
        assert store.consume('unknown', NOW) is False
        assert store.count() == 0

    def test_expiry_is_exclusive(self, store):
        store.add('n1', LATER)
        store.add('n2', LATER)
        assert store.consume('n1', LATER) is False
        just_before = LATER - datetime.timedelta(microseconds=1)
        assert store.consume('n2', just_before) is True

    def test_other_time_zones(self, store):
        zurich = datetime.timezone(datetime.timedelta(hours=2))
        store.add('n1', LATER.astimezone(zurich))
        assert store.consume('n1', NOW.astimezone(zurich)) is True

    def test_invalid_input(self, store):
        for nonce in ('', 'a' * 129, 'no spaces', 'a/b', b'abc', None):
            with pytest.raises(errors.CAValueError):
                store.add(nonce, LATER)
            assert store.consume(nonce, NOW) is False
        for when in (None, '2026-10-23', LATER.replace(tzinfo=None)):
            with pytest.raises(errors.CAValueError):
                store.add('n1', when)
            with pytest.raises(errors.CAValueError):
                store.consume('n1', when)
        store.add('n1', LATER)
        with pytest.raises(errors.CAValueError):
            store.add('n1', LATER)
        # the failed insert left the store usable
        assert store.consume('n1', NOW) is True

    @pytest.mark.parametrize('path, bound', [
        ('relative/acme.sqlite', 10), ('/x\x00y', 10), (None, 10),
        ('/tmp/acme.sqlite', 0), ('/tmp/acme.sqlite', True),
        ('/tmp/acme.sqlite', 10000001), ('/tmp/acme.sqlite', '100'),
    ])
    def test_constructor_validation(self, path, bound):
        with pytest.raises(errors.CAValueError):
            HostNonceStore(path, max_entries=bound)

    def test_purge(self, store):
        clock = FixedClock(NOW)
        store.clock = clock
        for i in range(10):
            store.add(_nonce(i), NOW + datetime.timedelta(seconds=i))
        assert store.purge(NOW + datetime.timedelta(seconds=4)) == 5
        assert store.count() == 5
        assert store.purge(NOW) == 0
        clock.advance(100)
        assert store.purge() == 5
        assert store.count() == 0

    def test_bound_evicts_oldest(self, store_path):
        store = HostNonceStore(store_path, max_entries=5)
        try:
            for i in range(8):
                store.add(_nonce(i), LATER)
            assert store.count() == 5
            assert [store.consume(_nonce(i), NOW) for i in range(8)] == \
                [False] * 3 + [True] * 5
            # consumed rows leave gaps; the bound still holds
            for i in range(8, 20):
                store.add(_nonce(i), LATER)
                assert store.count() <= 5
            assert store.consume(_nonce(19), NOW) is True
        finally:
            store.close()

    def test_close_is_idempotent_and_reopens(self, store):
        store.add('n1', LATER)
        store.close()
        store.close()
        assert store.consume('n1', NOW) is True
        store.close()

    def test_persisted_across_instances(self, store_path):
        first = HostNonceStore(store_path)
        second = HostNonceStore(store_path)
        try:
            first.add('shared', LATER)
            assert second.consume('shared', NOW) is True
            assert first.consume('shared', NOW) is False
        finally:
            first.close()
            second.close()

    def test_nonce_manager(self, store):
        manager = protocol.NonceManager(store, FixedClock(NOW), 300)
        nonce = manager.new_nonce()
        manager.consume(nonce)
        with pytest.raises(errors.BadNonce):
            manager.consume(nonce)
        assert manager.purge() == 0


class TestFile:
    def test_mode_wal_and_schema(self, store, store_path):
        store.add('n1', LATER)
        st = os.stat(store_path)
        assert stat.S_IMODE(st.st_mode) == 0o600
        assert stat.S_IMODE(os.stat(os.path.dirname(store_path)).st_mode) \
            & 0o027 == 0
        conn = sqlite3.connect(store_path)
        try:
            assert conn.execute('PRAGMA journal_mode').fetchone()[0] == \
                'wal'
            columns = [(row[1], row[2]) for row in
                       conn.execute('PRAGMA table_info(nonce)')]
            assert columns == [('id', 'TEXT'), ('expires', 'INTEGER')]
            assert conn.execute('SELECT id, expires FROM nonce').fetchall() \
                == [('n1', int(LATER.timestamp()) * 1000000)]
        finally:
            conn.close()

    def test_wide_mode_is_fixed(self, store_path):
        os.makedirs(os.path.dirname(store_path))
        with open(store_path, 'wb'):
            pass
        os.chmod(store_path, 0o666)
        store = HostNonceStore(store_path)
        try:
            store.add('n1', LATER)
        finally:
            store.close()
        assert stat.S_IMODE(os.stat(store_path).st_mode) == 0o600

    def test_symlink_refused(self, store_path, ca_tmpdir):
        os.makedirs(os.path.dirname(store_path))
        target = os.path.join(ca_tmpdir, 'elsewhere.sqlite')
        os.symlink(target, store_path)
        store = HostNonceStore(store_path)
        with pytest.raises(errors.StorageUnavailable):
            store.add('n1', LATER)
        assert not os.path.exists(target)

    def test_directory_refused(self, store_path):
        os.makedirs(store_path)
        store = HostNonceStore(store_path)
        with pytest.raises(errors.StorageUnavailable):
            store.consume('n1', NOW)

    @pytest.mark.skipif(os.geteuid() != 0, reason='needs root to chown')
    def test_foreign_owner_refused(self, store_path):
        os.makedirs(os.path.dirname(store_path))
        with open(store_path, 'wb'):
            pass
        os.chown(store_path, 12345, -1)
        store = HostNonceStore(store_path)
        with pytest.raises(errors.StorageUnavailable) as exc:
            store.add('n1', LATER)
        assert 'uid 12345' in str(exc.value)

    def test_garbage_file(self, store_path):
        os.makedirs(os.path.dirname(store_path))
        with open(store_path, 'wb') as f:
            f.write(b'this is not an sqlite database' * 100)
        store = HostNonceStore(store_path)
        with pytest.raises(errors.StorageUnavailable):
            store.add('n1', LATER)
        # the broken connection is dropped; a repaired file works again
        os.unlink(store_path)
        try:
            store.add('n1', LATER)
            assert store.consume('n1', NOW) is True
        finally:
            store.close()


class TestConcurrency:
    def test_threads_consume_once(self, store):
        names = [_nonce(i) for i in range(200)]
        for name in names:
            store.add(name, LATER)
        barrier = threading.Barrier(8)
        wins = []
        lock = threading.Lock()
        failures = []

        def worker():
            try:
                barrier.wait(30)
                mine = [n for n in names if store.consume(n, NOW)]
                with lock:
                    wins.extend(mine)
            except Exception as e:
                failures.append(e)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        assert not failures
        assert sorted(wins) == names

    def test_processes_consume_once(self, store, store_path):
        """Two (and more) processes consuming the same nonces: exactly one
        consumption succeeds for every nonce (design 20.2)."""
        names = [_nonce(i) for i in range(300)]
        for name in names:
            store.add(name, LATER)
        ctx = multiprocessing.get_context('spawn')
        start = ctx.Event()
        out = ctx.Queue()
        procs = [ctx.Process(target=_consume_all,
                             args=(store_path, names, NOW.isoformat(),
                                   start, out))
                 for _ in range(4)]
        for proc in procs:
            proc.start()
        start.set()
        results = [json.loads(out.get(timeout=120)) for _ in procs]
        for proc in procs:
            proc.join(60)
            assert proc.exitcode == 0
        wins = sorted(n for result in results for n in result)
        assert wins == names
        assert store.count() == 0

    # the child only uses sqlite3 and os (no locks of other threads)
    @pytest.mark.filterwarnings(
        'ignore:This process .* is multi-threaded:DeprecationWarning')
    def test_fork_reopens_connection(self, store):
        store.add('parent', LATER)
        store.add('child', LATER)

        def child():
            # the parent's connection must not be used after fork()
            return [store.consume('child', NOW),
                    store.consume('parent', LATER)]

        result = run_in_child(child)
        assert result == {'ok': True, 'result': [True, False]}
        # the parent's connection keeps working after the child exited
        assert store.consume('child', NOW) is False
        assert store.consume('parent', NOW) is True
