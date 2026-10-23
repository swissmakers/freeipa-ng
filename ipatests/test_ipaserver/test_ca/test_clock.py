#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.clock`."""

import datetime
import threading

import pytest

from ipaserver.ca import clock

UTC = datetime.timezone.utc


def test_system_clock_is_aware_utc():
    now = clock.SystemClock().now()
    assert now.tzinfo is not None
    assert now.utcoffset() == datetime.timedelta(0)


def test_fixed_clock_set_and_advance():
    start = datetime.datetime(2026, 10, 23, 12, 0, tzinfo=UTC)
    c = clock.FixedClock(start)
    assert c.now() == start
    assert c.advance(90) == start + datetime.timedelta(seconds=90)
    assert c.advance(days=1) == start + datetime.timedelta(days=1,
                                                           seconds=90)
    other = datetime.datetime(2030, 1, 1, tzinfo=UTC)
    c.set(other)
    assert c.now() == other


def test_fixed_clock_default():
    assert clock.FixedClock().now() == datetime.datetime(2026, 1, 1,
                                                         tzinfo=UTC)


def test_fixed_clock_converts_offsets():
    zone = datetime.timezone(datetime.timedelta(hours=2))
    c = clock.FixedClock(datetime.datetime(2026, 1, 1, 2, 0, tzinfo=zone))
    assert c.now() == datetime.datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
    assert c.now().tzinfo is UTC


def test_naive_rejected():
    with pytest.raises(ValueError):
        clock.FixedClock(datetime.datetime(2026, 1, 1))
    with pytest.raises(TypeError):
        clock.ensure_aware_utc('2026-01-01')


def test_epoch_ms_round_trip():
    value = datetime.datetime(2026, 10, 23, 0, 39, 19, 587000, tzinfo=UTC)
    ms = clock.to_epoch_ms(value)
    assert ms == 1792715959587
    assert clock.from_epoch_ms(ms) == value
    assert clock.FixedClock(value).now_ms() == ms
    with pytest.raises(TypeError):
        clock.from_epoch_ms(1.5)
    with pytest.raises(TypeError):
        clock.from_epoch_ms(True)


def test_fixed_clock_thread_safe():
    c = clock.FixedClock()
    start = c.now()

    def worker():
        for _ in range(1000):
            c.advance(1)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert c.now() == start + datetime.timedelta(seconds=4000)
