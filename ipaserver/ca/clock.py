#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Injectable clock for the native CA.

All CA logic obtains "now" from a :class:`Clock` so that validity periods,
CRL schedules, OCSP timestamps and ACME expiry can be tested
deterministically. Values are always timezone-aware UTC datetimes.
"""

import datetime
import logging
import threading

logger = logging.getLogger(__name__)

UTC = datetime.timezone.utc

__all__ = ['Clock', 'SystemClock', 'FixedClock', 'ensure_aware_utc',
           'to_epoch_ms', 'from_epoch_ms', 'UTC']


def ensure_aware_utc(value):
    """Return *value* converted to an aware UTC datetime.

    :param value: an aware :class:`datetime.datetime`
    :raises TypeError: if *value* is not a datetime
    :raises ValueError: if *value* is naive
    """
    if not isinstance(value, datetime.datetime):
        raise TypeError("expected datetime, got %s" % type(value).__name__)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("naive datetime is not allowed: %r" % (value,))
    return value.astimezone(UTC)


def to_epoch_ms(value):
    """Convert an aware datetime to integer milliseconds since the epoch."""
    value = ensure_aware_utc(value)
    delta = value - datetime.datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86400 + delta.seconds) * 1000 + \
        delta.microseconds // 1000


def from_epoch_ms(value):
    """Convert integer milliseconds since the epoch to an aware datetime.

    :raises TypeError: if *value* is not an integer
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("expected int, got %s" % type(value).__name__)
    return datetime.datetime(1970, 1, 1, tzinfo=UTC) + \
        datetime.timedelta(milliseconds=value)


class Clock:
    """Abstract time source."""

    def now(self):
        """Return the current time as an aware UTC datetime."""
        raise NotImplementedError

    def now_ms(self):
        """Return the current time as epoch milliseconds."""
        return to_epoch_ms(self.now())


class SystemClock(Clock):
    """Clock backed by the system real-time clock."""

    def now(self):
        """Return the current wall-clock time in UTC."""
        return datetime.datetime.now(UTC)

    def __repr__(self):
        return 'SystemClock()'


class FixedClock(Clock):
    """Clock that only moves when told to; for tests.

    Thread-safe: :meth:`now`, :meth:`set` and :meth:`advance` may be called
    from several threads.
    """

    def __init__(self, value=None):
        """
        :param value: initial aware datetime; defaults to
            2026-01-01T00:00:00Z
        """
        if value is None:
            value = datetime.datetime(2026, 1, 1, tzinfo=UTC)
        self._lock = threading.Lock()
        self._value = ensure_aware_utc(value)

    def now(self):
        """Return the frozen time."""
        with self._lock:
            return self._value

    def set(self, value):
        """Set the frozen time to the aware datetime *value*."""
        value = ensure_aware_utc(value)
        with self._lock:
            self._value = value

    def advance(self, seconds=0, **kwargs):
        """Move the clock forward.

        :param seconds: number of seconds (int or float, may be negative)
        :param kwargs: further :class:`datetime.timedelta` keyword arguments
        :returns: the new time
        """
        delta = datetime.timedelta(seconds=seconds, **kwargs)
        with self._lock:
            self._value = self._value + delta
            return self._value

    def __repr__(self):
        return 'FixedClock(%r)' % (self.now(),)


DEFAULT_CLOCK = SystemClock()
