#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Bounded, thread-safe TTL/LRU cache (no third-party dependency).

Owner: W1-storage. See ``doc/ng/ca-design.md`` sections 11 and 13.4.
"""

import collections
import logging
import threading
import time

from ipaserver.ca import errors

logger = logging.getLogger(__name__)

__all__ = ['TTLCache']

#: design 4.6: caches hold at most 10000 entries each
MAX_CACHE_SIZE = 10000


class _MonotonicClock:
    """Default time source (``time.monotonic``)."""

    @staticmethod
    def monotonic():
        return time.monotonic()


class TTLCache:
    """LRU cache whose entries expire after *ttl* seconds.

    :param maxsize: maximum number of entries (>= 1)
    :param ttl: lifetime in seconds (0 disables caching)
    :param clock: optional object with ``monotonic()``; defaults to
        :func:`time.monotonic`
    """

    _MISSING = object()

    def __init__(self, maxsize=10000, ttl=10, clock=None):
        if isinstance(maxsize, bool) or not isinstance(maxsize, int) or \
                not 1 <= maxsize <= MAX_CACHE_SIZE:
            raise errors.CAValueError("maxsize must be an int in 1..%d"
                                      % MAX_CACHE_SIZE)
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or \
                ttl < 0:
            raise errors.CAValueError("ttl must be a non-negative number")
        if clock is None:
            clock = _MonotonicClock()
        elif not callable(getattr(clock, 'monotonic', None)):
            raise errors.CAValueError("clock needs a monotonic() method")
        self._maxsize = maxsize
        self._ttl = float(ttl)
        self._clock = clock
        self._lock = threading.Lock()
        self._data = collections.OrderedDict()

    @property
    def maxsize(self):
        """Maximum number of entries."""
        return self._maxsize

    @property
    def ttl(self):
        """Entry lifetime in seconds."""
        return self._ttl

    def _lookup(self, key, now):
        item = self._data.get(key, self._MISSING)
        if item is self._MISSING:
            return self._MISSING
        expires, value = item
        if expires <= now:
            del self._data[key]
            return self._MISSING
        self._data.move_to_end(key)
        return value

    def get(self, key, default=None):
        """Return the cached value or *default* (expired entries dropped)."""
        if self._ttl == 0:
            return default
        now = self._clock.monotonic()
        with self._lock:
            value = self._lookup(key, now)
        return default if value is self._MISSING else value

    def set(self, key, value):
        """Store *value*, evicting the least recently used entry if full."""
        if self._ttl == 0:
            return
        now = self._clock.monotonic()
        with self._lock:
            self._data[key] = (now + self._ttl, value)
            self._data.move_to_end(key)
            while len(self._data) > self._maxsize:
                self._data.popitem(last=False)

    def get_or_load(self, key, loader):
        """Return the cached value or ``loader()`` (called without lock).

        Concurrent loads of the same key may run in parallel; the last
        writer wins. Exceptions of *loader* are not cached.
        """
        value = self.get(key, self._MISSING)
        if value is not self._MISSING:
            return value
        value = loader()
        self.set(key, value)
        return value

    def invalidate(self, key=None):
        """Drop *key*, or everything when *key* is None."""
        with self._lock:
            if key is None:
                self._data.clear()
            else:
                self._data.pop(key, None)

    def purge(self):
        """Drop expired entries; returns the number removed."""
        now = self._clock.monotonic()
        with self._lock:
            expired = [k for k, (expires, _v) in self._data.items()
                       if expires <= now]
            for key in expired:
                del self._data[key]
        return len(expired)

    def __len__(self):
        with self._lock:
            return len(self._data)

    def __contains__(self, key):
        return self.get(key, self._MISSING) is not self._MISSING
