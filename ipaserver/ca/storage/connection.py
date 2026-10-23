#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""LDAPI connection pool and LDAP error translation.

Connections are :class:`ipapython.ipaldap.LDAPClient` objects bound with
SASL EXTERNAL over the local LDAPI socket (autobind as ``ipa-ca/<fqdn>``),
or with a simple bind for tests. See ``doc/ng/ca-design.md`` section 13.2.

Owner: W1-storage. Thread-safe; refuses use after ``fork()``.
"""

import contextlib
import logging
import os
import threading
import time
import weakref

import ldap

from ipalib import errors as ipa_errors
from ipapython import ipaldap
from ipapython.dn import DN

from ipaserver.ca import errors

logger = logging.getLogger(__name__)

BIND_EXTERNAL = 'external'
BIND_SIMPLE = 'simple'
BIND_METHODS = (BIND_EXTERNAL, BIND_SIMPLE)

MAX_POOL_SIZE = 64
MAX_TIMEOUT = 600

__all__ = ['BIND_EXTERNAL', 'BIND_SIMPLE', 'LDAPConnectionPool',
           'translate_ldap_error', 'is_connection_error']

#: python-ldap exceptions after which a connection is unusable
_BROKEN_LDAP = (ldap.SERVER_DOWN, ldap.CONNECT_ERROR, ldap.TIMEOUT,
                ldap.UNAVAILABLE, ldap.BUSY)
#: ipalib exceptions raised by LDAPClient for the same conditions
_BROKEN_IPA = (ipa_errors.NetworkError, ipa_errors.DatabaseTimeout)


#: every pool of this process (for the fork handler)
_POOLS = weakref.WeakSet()
#: LDAP handles inherited through fork(); kept alive for the life of the
#: child because deallocating a python-ldap object sends an unbind on the
#: socket the child shares with its parent
_INHERITED = []


def _after_fork_in_child():
    """Park the inherited connections of every pool (never freed)."""
    for pool in list(_POOLS):
        pool._park_inherited()


if hasattr(os, 'register_at_fork'):
    os.register_at_fork(after_in_child=_after_fork_in_child)


class ConnectionLost(errors.StorageUnavailable):
    """The LDAP connection broke during an operation (retry is safe for
    reads only)."""


def is_connection_error(exc):
    """True if *exc* means the connection it came from is unusable."""
    return isinstance(exc, (ConnectionLost,) + _BROKEN_LDAP + _BROKEN_IPA)


def _ldap_info(exc):
    try:
        args = exc.args[0]
        desc = str(args.get('desc', '')).strip()
        info = str(args.get('info', '')).strip()
    except (IndexError, AttributeError, TypeError):
        return str(exc)
    if info:
        return '%s (%s)' % (desc, info)
    return desc


def translate_ldap_error(exc):
    """Map an ``ipalib.errors``/``ldap`` exception to ``errors.StorageError``.

    :returns: an exception instance (never raises) or None for
        ``EmptyModlist``
    """
    if isinstance(exc, errors.StorageError):
        return exc
    if isinstance(exc, ipa_errors.EmptyModlist):
        return None
    # python-ldap exceptions
    if isinstance(exc, ldap.NO_SUCH_OBJECT):
        return errors.EntryNotFound('no such entry')
    if isinstance(exc, ldap.ALREADY_EXISTS):
        return errors.EntryExists('entry already exists')
    if isinstance(exc, ldap.NO_SUCH_ATTRIBUTE):
        return errors.ConcurrentModification(
            'attribute value changed concurrently')
    if isinstance(exc, (ldap.SIZELIMIT_EXCEEDED, ldap.TIMELIMIT_EXCEEDED,
                        ldap.ADMINLIMIT_EXCEEDED)):
        return errors.StorageLimitExceeded(_ldap_info(exc))
    if isinstance(exc, _BROKEN_LDAP):
        return ConnectionLost('LDAP server unavailable: %s'
                              % _ldap_info(exc))
    if isinstance(exc, ldap.LDAPError):
        return errors.StorageError('LDAP error: %s: %s'
                                   % (type(exc).__name__, _ldap_info(exc)))
    # ipalib exceptions (LDAPClient.error_handler)
    if isinstance(exc, ipa_errors.NotFound):
        return errors.EntryNotFound('no such entry')
    if isinstance(exc, ipa_errors.DuplicateEntry):
        return errors.EntryExists('entry already exists')
    if isinstance(exc, ipa_errors.MidairCollision):
        return errors.ConcurrentModification(
            'attribute value changed concurrently')
    if isinstance(exc, ipa_errors.LimitsExceeded):
        return errors.StorageLimitExceeded(str(exc))
    if isinstance(exc, _BROKEN_IPA):
        return ConnectionLost('LDAP server unavailable: %s' % exc)
    if isinstance(exc, ipa_errors.DatabaseError):
        return errors.StorageError('LDAP error: %s' % exc)
    return errors.StorageError('LDAP failure: %s: %s'
                               % (type(exc).__name__, exc))


def _validate_int(value, what, low, high):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise errors.CAValueError("%s must be a number" % what)
    if not low <= value <= high:
        raise errors.CAValueError("%s must be between %s and %s"
                                  % (what, low, high))


class LDAPConnectionPool:
    """Bounded per-process pool of LDAP connections.

    :param uri: LDAP URI (``ldapi://...``)
    :param size: maximum number of connections (1..64)
    :param timeout: seconds to wait for a free connection and per operation
    :param bind_method: :data:`BIND_EXTERNAL` or :data:`BIND_SIMPLE`
    :param bind_dn: DN for simple binds
    :param bind_password: password for simple binds
    """

    def __init__(self, uri, size=8, timeout=30, bind_method=BIND_EXTERNAL,
                 bind_dn=None, bind_password=None):
        if not isinstance(uri, str) or '://' not in uri:
            raise errors.CAValueError("invalid LDAP URI")
        scheme = uri.split('://', 1)[0].lower()
        if scheme not in ('ldapi', 'ldap', 'ldaps'):
            raise errors.CAValueError("unsupported LDAP URI scheme %r"
                                      % scheme)
        _validate_int(size, 'size', 1, MAX_POOL_SIZE)
        _validate_int(timeout, 'timeout', 1, MAX_TIMEOUT)
        if bind_method not in BIND_METHODS:
            raise errors.CAValueError("unknown bind method %r"
                                      % (bind_method,))
        if bind_method == BIND_SIMPLE:
            if bind_dn is None or bind_password is None:
                raise errors.CAValueError("simple bind needs a DN and a "
                                          "password")
            if scheme == 'ldap':
                raise errors.CAValueError("simple bind requires ldapi:// "
                                          "or ldaps://")
            bind_dn = DN(bind_dn)
        elif bind_dn is not None or bind_password is not None:
            raise errors.CAValueError("bind credentials are only used for "
                                      "simple binds")
        self._uri = uri
        self._size = int(size)
        self._timeout = float(timeout)
        self._bind_method = bind_method
        self._bind_dn = bind_dn
        self._bind_password = bind_password
        self._cond = threading.Condition(threading.Lock())
        self._idle = []
        #: strong references to every open connection (idle or checked
        #: out), so a forked child can keep them from being deallocated
        self._clients = []
        self._count = 0
        self._closed = False
        self._pid = os.getpid()
        _POOLS.add(self)

    def __repr__(self):
        return '<LDAPConnectionPool %s size=%d bind=%s>' % (
            self._uri, self._size, self._bind_method)

    @classmethod
    def from_config(cls, config, size=None):
        """Create a pool from ``[global] ldap_uri/ldap_pool_size/...``.

        :param size: override of ``ldap_pool_size`` (the worker uses a
            smaller pool)
        """
        general = config.general
        return cls(config.ldap_uri,
                   size=size if size is not None else general.ldap_pool_size,
                   timeout=general.ldap_timeout,
                   bind_method=BIND_EXTERNAL)

    @property
    def uri(self):
        """LDAP URI of the pool."""
        return self._uri

    @property
    def size(self):
        """Maximum number of connections."""
        return self._size

    @property
    def timeout(self):
        """Checkout and per-operation timeout in seconds."""
        return self._timeout

    @property
    def closed(self):
        """True after :meth:`close`."""
        return self._closed

    def _check_pid(self):
        if os.getpid() != self._pid:
            raise errors.CAError("LDAP pool used after fork")

    def _park_inherited(self):
        """Fork handler (child): keep the parent's handles alive and
        replace the lock, which another thread may have held at fork."""
        _INHERITED.extend(self._clients)
        self._cond = threading.Condition(threading.Lock())

    def _connect(self):
        """Open and bind one connection (called without the pool lock)."""
        try:
            client = ipaldap.LDAPClient(self._uri, no_schema=True,
                                        decode_attrs=False)
            conn = client.conn
            conn.set_option(ldap.OPT_TIMEOUT, self._timeout)
            conn.set_option(ldap.OPT_NETWORK_TIMEOUT, self._timeout)
            conn.set_option(ldap.OPT_REFERRALS, 0)
            conn.set_option(ldap.OPT_RESTART, ldap.OPT_ON)
            if self._bind_method == BIND_EXTERNAL:
                try:
                    client.external_bind()
                except KeyError:
                    # no passwd entry for the uid (authzid unknown): bind
                    # without an authorization id; autobind maps the uid
                    conn.sasl_external_bind_s()
            else:
                client.simple_bind(self._bind_dn, self._bind_password)
        except (ldap.LDAPError, ipa_errors.PublicError) as e:
            err = translate_ldap_error(e)
            if isinstance(e, (ldap.INVALID_CREDENTIALS,
                              ldap.INAPPROPRIATE_AUTH,
                              ipa_errors.ACIError)):
                err = errors.StorageUnavailable('LDAP bind failed')
            elif not isinstance(err, errors.StorageUnavailable):
                err = errors.StorageUnavailable(
                    'cannot connect to LDAP: %s' % err)
            logger.error("LDAP connection to %s failed: %s",
                         self._uri, e)
            raise err from None
        return client

    def _acquire(self):
        deadline = time.monotonic() + self._timeout
        with self._cond:
            while True:
                if self._closed:
                    raise errors.StorageUnavailable("LDAP pool closed")
                if self._idle:
                    return self._idle.pop()
                if self._count < self._size:
                    self._count += 1
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise errors.StorageUnavailable(
                        "no LDAP connection available within %ds"
                        % self._timeout)
                self._cond.wait(remaining)
        try:
            client = self._connect()
        except BaseException:
            with self._cond:
                self._count -= 1
                self._cond.notify()
            raise
        with self._cond:
            self._clients.append(client)
        return client

    def _release(self, client, discard):
        close = None
        with self._cond:
            if discard or self._closed or os.getpid() != self._pid:
                self._count -= 1
                close = client
                if os.getpid() == self._pid:
                    self._forget(client)
            else:
                self._idle.append(client)
            self._cond.notify()
        if close is not None and os.getpid() == self._pid:
            self._unbind(close)

    def _forget(self, client):
        """Drop the strong reference of a closed connection (owner pid,
        pool lock held)."""
        for index, item in enumerate(self._clients):
            if item is client:
                del self._clients[index]
                return

    @staticmethod
    def _unbind(client):
        try:
            client.conn.unbind_s()
        except Exception as e:
            logger.debug("unbind failed: %s", e)
        client.close()

    @contextlib.contextmanager
    def connection(self):
        """Check out a connection for the duration of the ``with`` block.

        A connection is used by one thread at a time. Connections whose
        block raised a connection error are discarded.

        :raises StorageUnavailable: when no connection is available within
            the timeout or LDAP is unreachable
        :raises CAError: when used in a forked child process
        """
        self._check_pid()
        client = self._acquire()
        discard = False
        try:
            yield client
        except BaseException as e:
            # GeneratorExit: a paged search was closed early; the search
            # helper abandoned its operation, the connection stays usable
            discard = is_connection_error(e) or not isinstance(
                e, (Exception, GeneratorExit))
            raise
        finally:
            self._release(client, discard)

    def close(self):
        """Unbind every idle connection; idempotent.

        In a forked child nothing is unbound (the sockets belong to the
        parent) and the handles are kept alive (:data:`_INHERITED`).
        """
        with self._cond:
            self._closed = True
            idle = self._idle
            self._idle = []
            self._count -= len(idle)
            if os.getpid() == self._pid:
                for client in idle:
                    self._forget(client)
            self._cond.notify_all()
        if os.getpid() != self._pid:
            return
        for client in idle:
            self._unbind(client)

    def stats(self):
        """Return ``{'size', 'open', 'idle'}`` (monitoring and tests)."""
        with self._cond:
            return {'size': self._size, 'open': self._count,
                    'idle': len(self._idle)}
