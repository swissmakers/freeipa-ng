#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Host-local ACME nonce store (sqlite3 under ``[paths] run_dir``).

Nonces are valid only on the host that issued them, like Dogtag 11.9 in
IPA (in-memory nonces). The database ``<run_dir>/acme-nonces.sqlite`` is
shared by the mod_wsgi processes of one host; consumption is one atomic
``DELETE`` that succeeds for exactly one caller (``doc/ng/ca-design.md``
8.12, 13.12, D-CA-27). Owner: W2-acme (implemented at the wave-2
integration).

Importing this module opens nothing; the database is created on first use.

Storage layout: table ``nonce(id TEXT PRIMARY KEY, expires INTEGER NOT
NULL)`` with ``expires`` in microseconds since the epoch (UTC), plus an
index on ``expires`` for purging. The store is bounded by ``max_entries``:
every insert removes the rows whose ``rowid`` is more than
``max_entries`` below the newest one (sqlite assigns ``max(rowid) + 1``,
so these are the oldest rows), which keeps at most ``max_entries`` rows
without counting the table.
"""

import datetime
import logging
import os
import re
import sqlite3
import stat
import threading
import weakref

from ipaserver.ca import errors

logger = logging.getLogger(__name__)

__all__ = ['HostNonceStore', 'NONCE_DB_NAME', 'BUSY_TIMEOUT']

#: file name below ``[paths] run_dir``
NONCE_DB_NAME = 'acme-nonces.sqlite'
#: sqlite busy timeout in seconds
BUSY_TIMEOUT = 5
#: bounds of ``max_entries`` (``[acme] max_nonces`` allows 100..10000000;
#: tests use smaller stores)
MIN_ENTRIES = 1
MAX_ENTRIES = 10000000
#: nonce syntax (base64url, as ``acme.protocol`` creates and accepts them)
_NONCE_RE = re.compile(r'\A[A-Za-z0-9_-]{1,128}\Z')

_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_MICROSECOND = datetime.timedelta(microseconds=1)

_SCHEMA = (
    'CREATE TABLE IF NOT EXISTS nonce '
    '(id TEXT PRIMARY KEY, expires INTEGER NOT NULL)',
    'CREATE INDEX IF NOT EXISTS nonce_expires ON nonce (expires)',
)

#: connections inherited through fork(): never used or closed in the child
#: (sqlite: a connection must not cross fork()), only kept referenced so
#: that garbage collection does not close them either
_ABANDONED = []
_ABANDONED_LOCK = threading.Lock()


def _micros(value, what):
    """Aware datetime -> microseconds since the epoch."""
    if not isinstance(value, datetime.datetime) or value.tzinfo is None:
        raise errors.CAValueError("%s must be an aware datetime" % what)
    return (value - _EPOCH) // _MICROSECOND


class _Connection:
    """sqlite3 connection of one thread of one process (weak-referencable
    holder; sqlite3.Connection itself is not)."""

    __slots__ = ('conn', 'pid', '__weakref__')

    def __init__(self, conn, pid):
        self.conn = conn
        self.pid = pid


class HostNonceStore:
    """Bounded, multi-process safe nonce store.

    One sqlite3 connection per thread, opened lazily and re-opened after
    fork; WAL mode; the file is created with mode 0600. Database errors
    are raised as :class:`ipaserver.ca.errors.StorageUnavailable`.

    :param path: database file
    :param max_entries: bound; the oldest rows are evicted on insert
    :param clock: :class:`ipaserver.ca.clock.Clock` (only used by
        :meth:`purge` when it is called without *now*)
    """

    def __init__(self, path, max_entries=100000, clock=None):
        if not isinstance(path, str) or not os.path.isabs(path) or \
                '\x00' in path:
            raise errors.CAValueError("nonce store path must be absolute")
        if isinstance(max_entries, bool) or \
                not isinstance(max_entries, int) or \
                not MIN_ENTRIES <= max_entries <= MAX_ENTRIES:
            raise errors.CAValueError("invalid nonce store bound %r"
                                      % (max_entries,))
        self.path = path
        self.max_entries = max_entries
        self.clock = clock
        self._local = threading.local()
        self._lock = threading.Lock()
        #: holders of every open connection (closed by close())
        self._open = weakref.WeakSet()

    def __repr__(self):
        return '<HostNonceStore %s max=%d>' % (self.path, self.max_entries)

    # -- connections ----------------------------------------------------------

    def _create_file(self):
        """Create (or check) the database file: a regular file of this
        user with mode 0600, never through a symbolic link."""
        directory = os.path.dirname(self.path)
        os.makedirs(directory, mode=0o750, exist_ok=True)
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(self.path, flags, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise errors.StorageUnavailable(
                    "ACME nonce store %s is not a regular file" % self.path)
            if st.st_uid != os.geteuid():
                raise errors.StorageUnavailable(
                    "ACME nonce store %s belongs to uid %d"
                    % (self.path, st.st_uid))
            if stat.S_IMODE(st.st_mode) & 0o077:
                os.fchmod(fd, 0o600)
        finally:
            os.close(fd)

    def _open_connection(self):
        try:
            self._create_file()
            conn = sqlite3.connect(self.path, timeout=BUSY_TIMEOUT,
                                   isolation_level=None,
                                   check_same_thread=False)
        except OSError as e:
            raise errors.StorageUnavailable(
                "cannot open ACME nonce store %s: %s"
                % (self.path, e.strerror or e))
        except sqlite3.Error as e:
            raise errors.StorageUnavailable(
                "cannot open ACME nonce store %s: %s" % (self.path, e))
        try:
            conn.execute('PRAGMA busy_timeout = %d' % (BUSY_TIMEOUT * 1000))
            mode = conn.execute('PRAGMA journal_mode = WAL').fetchone()
            if not mode or str(mode[0]).lower() != 'wal':
                logger.warning("ACME nonce store %s: WAL mode not "
                               "available (%s)", self.path, mode)
            # tmpfs: durability across power loss is irrelevant for nonces
            conn.execute('PRAGMA synchronous = NORMAL')
            # per connection: the file may have been recreated meanwhile
            for statement in _SCHEMA:
                conn.execute(statement)
        except sqlite3.Error as e:
            conn.close()
            raise errors.StorageUnavailable(
                "cannot initialise ACME nonce store %s: %s" % (self.path, e))
        return conn

    def _connection(self):
        holder = getattr(self._local, 'holder', None)
        pid = os.getpid()
        if holder is not None:
            if holder.pid == pid and holder.conn is not None:
                return holder.conn
            if holder.pid != pid:
                # inherited through fork(): neither use nor close it
                with _ABANDONED_LOCK:
                    _ABANDONED.append(holder)
            self._local.holder = None
        conn = self._open_connection()
        holder = _Connection(conn, pid)
        self._local.holder = holder
        with self._lock:
            self._open.add(holder)
        return conn

    def _drop_connection(self):
        """Close this thread's connection after a database error (the next
        call opens a fresh one)."""
        holder = getattr(self._local, 'holder', None)
        self._local.holder = None
        if holder is None or holder.pid != os.getpid():
            return
        with self._lock:
            self._open.discard(holder)
        conn, holder.conn = holder.conn, None
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    def _run(self, what, fn):
        """Run ``fn(conn)``; sqlite errors -> StorageUnavailable."""
        conn = self._connection()
        try:
            return fn(conn)
        except sqlite3.Error as e:
            logger.error("ACME nonce store %s: %s failed: %s", self.path,
                         what, e)
            self._drop_connection()
            raise errors.StorageUnavailable(
                "ACME nonce store unavailable: %s" % e)

    # -- operations -----------------------------------------------------------

    def add(self, nonce, expires):
        """Store *nonce* (str) valid until *expires* (aware datetime).

        Rows more than ``max_entries`` older than the new one are evicted
        in the same transaction.
        """
        if not isinstance(nonce, str) or not _NONCE_RE.match(nonce):
            raise errors.CAValueError("invalid nonce")
        expires_us = _micros(expires, 'expires')

        def add(conn):
            conn.execute('BEGIN IMMEDIATE')
            done = False
            try:
                try:
                    cursor = conn.execute(
                        'INSERT INTO nonce (id, expires) VALUES (?, ?)',
                        (nonce, expires_us))
                except sqlite3.IntegrityError:
                    # 128 random bits never collide; a caller reused one
                    raise errors.CAValueError("nonce already stored")
                conn.execute('DELETE FROM nonce WHERE rowid <= ?',
                             (cursor.lastrowid - self.max_entries,))
                done = True
            finally:
                conn.execute('COMMIT' if done else 'ROLLBACK')

        self._run('add', add)

    def consume(self, nonce, now):
        """Delete *nonce* if it exists and is unexpired.

        :returns: True for exactly one caller, False for unknown, expired
            or already consumed nonces
        """
        now_us = _micros(now, 'now')
        if not isinstance(nonce, str) or not _NONCE_RE.match(nonce):
            return False

        def consume(conn):
            cursor = conn.execute(
                'DELETE FROM nonce WHERE id = ? AND expires > ?',
                (nonce, now_us))
            return cursor.rowcount == 1

        return self._run('consume', consume)

    def purge(self, now=None):
        """Delete expired rows; returns the number removed."""
        if now is None:
            if self.clock is None:
                now = datetime.datetime.now(datetime.timezone.utc)
            else:
                now = self.clock.now()
        now_us = _micros(now, 'now')

        def purge(conn):
            cursor = conn.execute('DELETE FROM nonce WHERE expires <= ?',
                                  (now_us,))
            return max(cursor.rowcount, 0)

        removed = self._run('purge', purge)
        if removed:
            logger.debug("ACME nonce store %s: %d expired nonces purged",
                         self.path, removed)
        return removed

    def count(self):
        """Number of stored nonces (diagnostics and tests)."""
        return self._run('count', lambda conn: conn.execute(
            'SELECT COUNT(*) FROM nonce').fetchone()[0])

    def close(self):
        """Close the connections of this process (idempotent).

        Call it only when no other thread uses the store any more
        (service shutdown, tests).
        """
        pid = os.getpid()
        with self._lock:
            holders = [h for h in self._open if h.pid == pid]
            for holder in holders:
                self._open.discard(holder)
        for holder in holders:
            conn, holder.conn = holder.conn, None
            if conn is None:
                continue
            try:
                conn.close()
            except sqlite3.Error as e:
                logger.debug("closing ACME nonce store connection: %s", e)
        holder = getattr(self._local, 'holder', None)
        if holder is not None and holder.pid == pid:
            self._local.holder = None
