#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.storage.cache` (design 11, 13.4)."""

import threading

import pytest

from ipaserver.ca import errors
from ipaserver.ca.storage.cache import TTLCache


class FakeClock:
    """Manually advanced monotonic clock."""

    def __init__(self):
        self.value = 1000.0

    def monotonic(self):
        return self.value


def test_get_set_and_expiry():
    clock = FakeClock()
    cache = TTLCache(maxsize=10, ttl=5, clock=clock)
    cache.set('a', 1)
    assert cache.get('a') == 1
    assert 'a' in cache
    clock.value += 4.9
    assert cache.get('a') == 1
    clock.value += 0.2
    assert cache.get('a') is None
    assert cache.get('a', 'dflt') == 'dflt'
    assert len(cache) == 0


def test_lru_eviction():
    clock = FakeClock()
    cache = TTLCache(maxsize=2, ttl=60, clock=clock)
    cache.set('a', 1)
    cache.set('b', 2)
    assert cache.get('a') == 1          # a is now most recently used
    cache.set('c', 3)
    assert cache.get('b') is None
    assert cache.get('a') == 1
    assert cache.get('c') == 3
    assert len(cache) == 2


def test_ttl_zero_disables():
    cache = TTLCache(maxsize=2, ttl=0)
    cache.set('a', 1)
    assert cache.get('a') is None
    calls = []
    assert cache.get_or_load('a', lambda: calls.append(1) or 7) == 7
    assert cache.get_or_load('a', lambda: calls.append(1) or 7) == 7
    assert len(calls) == 2


def test_get_or_load_and_errors_not_cached():
    cache = TTLCache(maxsize=4, ttl=60, clock=FakeClock())
    calls = []

    def loader():
        calls.append(1)
        return 'v'

    assert cache.get_or_load('k', loader) == 'v'
    assert cache.get_or_load('k', loader) == 'v'
    assert len(calls) == 1

    def failing():
        raise errors.StorageUnavailable('down')

    with pytest.raises(errors.StorageUnavailable):
        cache.get_or_load('x', failing)
    assert 'x' not in cache
    # cached None is a value, not a miss
    cache.set('none', None)
    assert cache.get_or_load('none', loader) is None
    assert len(calls) == 1


def test_invalidate_and_purge():
    clock = FakeClock()
    cache = TTLCache(maxsize=4, ttl=10, clock=clock)
    cache.set('a', 1)
    cache.set('b', 2)
    cache.invalidate('a')
    assert cache.get('a') is None
    cache.invalidate('missing')
    cache.invalidate()
    assert len(cache) == 0
    cache.set('c', 3)
    clock.value += 11
    cache.set('d', 4)
    assert cache.purge() == 1
    assert len(cache) == 1


@pytest.mark.parametrize('kwargs', [
    dict(maxsize=0), dict(maxsize=10001), dict(maxsize=True),
    dict(ttl=-1), dict(ttl='1'), dict(clock=object())])
def test_validation(kwargs):
    with pytest.raises(errors.CAValueError):
        TTLCache(**kwargs)


def test_thread_safety():
    cache = TTLCache(maxsize=50, ttl=60)
    failures = []

    def work(offset):
        try:
            for i in range(2000):
                key = (offset + i) % 120
                cache.set(key, i)
                cache.get(key)
                if i % 97 == 0:
                    cache.invalidate(key)
                assert len(cache) <= 50
        except Exception as e:  # collected for the assertion below
            failures.append(e)

    threads = [threading.Thread(target=work, args=(n * 7,))
               for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not failures
    assert len(cache) <= 50
