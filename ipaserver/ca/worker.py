#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``ipa-ca.service`` scheduler daemon (``python3 -m ipaserver.ca.worker``).

Jobs (``doc/ng/ca-design.md`` 19.2):

* :class:`TimezoneCheckJob`: R-T1 at start and hourly; while it reports a
  mismatch in ``enforce`` mode (or has not succeeded yet) no job other than
  itself and :class:`TokenReloadJob` runs.
* :class:`TokenReloadJob`: picks up NSS DB changes written by certmonger.
* :class:`CRLJob`, :class:`CertStatusJob`: only on the server flagged
  ``crlGenerationMaster`` (re-read from LDAP before every run, so role
  moves need no restart); generation itself is serialised per host by the
  generator's ``flock``.
* :class:`LWCARenewalJob`: only on the LWCA renewer (renewal master if it
  is an ng server, else the smallest ng CA, D-CA-32), under
  ``[paths] run_dir/lwca-renew.lock``.
* :class:`LWCAKeySyncJob`: every server; exponential back-off up to
  ``[worker] lwca_key_sync_max_backoff``.
* :class:`ACMEMaintenanceJob`: host nonce store and expired ACME objects.
* :class:`PruningJob`: ``[pruning] schedule`` (5-field cron), only when
  ``[pruning] enabled``; the engine refuses without RSNv3 or while Dogtag
  CA servers exist.

Periodic jobs get a random delay of up to ``[worker] jitter`` seconds so
that the servers of a topology do not hit LDAP at the same moment. A
failing job is logged and retried with exponential back-off; it never
stops the scheduler. Jobs run sequentially in one job thread; the main
thread handles signals (``SIGTERM``/``SIGINT`` stop after the current
job, ``SIGHUP`` reloads the configuration), ``sd_notify`` (``READY=1``,
``WATCHDOG=1``, ``RELOADING=1``, ``STOPPING=1`` through the
``NOTIFY_SOCKET`` datagram socket, implemented with the stdlib) and the
health file ``[paths] run_dir/worker.health`` read by ``ipa-ca status``
and healthcheck. A per-host lock (``[paths] run_dir/worker.lock``) keeps a
second worker instance from running; ``ipa-ca`` uses it to detect a
running service without ``systemctl``.

Owner: W3-ops.
"""

import argparse
import contextlib
import datetime
import fcntl
import json
import logging
import os
import random
import signal
import socket
import stat
import sys
import tempfile
import threading
import time

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import config as config_mod
from ipaserver.ca import errors

logger = logging.getLogger(__name__)

__all__ = ['Job', 'CRLJob', 'CertStatusJob', 'LWCARenewalJob',
           'LWCAKeySyncJob', 'ACMEMaintenanceJob', 'PruningJob',
           'TokenReloadJob', 'TimezoneCheckJob', 'JobFailed', 'Scheduler',
           'SystemdNotifier', 'FileLock', 'default_jobs', 'cron_matches',
           'worker_running', 'read_health', 'build_runtime', 'main']

#: LDAP connections of the worker process (design 4.6)
WORKER_POOL_SIZE = 4
#: files below ``[paths] run_dir``
LOCK_FILE_NAME = 'worker.lock'
HEALTH_FILE_NAME = 'worker.health'
LWCA_RENEW_LOCK_NAME = 'lwca-renew.lock'
#: largest health file read back (bytes)
MAX_HEALTH_SIZE = 256 * 1024
#: retry delay of the first failure is ``min(interval, RETRY_BASE)``
RETRY_BASE = 60
#: default upper bound of the failure back-off (seconds)
DEFAULT_MAX_BACKOFF = 900
#: R-T1 check interval (engine caches the result for the same time)
TIMEZONE_INTERVAL = 3600
#: gated jobs wait at most this long for the next R-T1 verdict
TIMEZONE_GATE_RETRY = 60
#: cron is evaluated at least twice per minute
PRUNING_TICK = 30
#: longest sleep of the job thread and the main loop (seconds); stop and
#: reload requests are noticed within POLL_INTERVAL
MAX_SLEEP = 60
POLL_INTERVAL = 1.0
#: a job running longer stops the watchdog pings (systemd restarts the
#: service when ``WatchdogSec`` is configured)
MAX_JOB_RUNTIME = 3600
#: bounded length of error texts kept in memory and in the health file
MAX_ERROR_TEXT = 512
#: health file permissions (no secrets inside)
HEALTH_FILE_MODE = 0o640

_UTC = clock_mod.UTC


class JobFailed(errors.CAError):
    """A job finished with errors; the scheduler backs off.

    :ivar summary: the job's partial result (dict)
    """

    def __init__(self, message, summary=None):
        super().__init__(message)
        self.summary = dict(summary or {})


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _seconds(value, what):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise errors.CAValueError("%s must be a number" % what)
    if value < 0:
        raise errors.CAValueError("%s must not be negative" % what)
    return float(value)


def _error_text(exc):
    text = str(exc) or type(exc).__name__
    return text[:MAX_ERROR_TEXT]


def _iso(value):
    if value is None:
        return None
    return clock_mod.ensure_aware_utc(value).strftime(
        '%Y-%m-%dT%H:%M:%SZ')


def _json_default(value):
    if isinstance(value, datetime.datetime):
        return _iso(value)
    if isinstance(value, (set, frozenset, tuple)):
        return sorted(value) if isinstance(value, (set, frozenset)) \
            else list(value)
    if isinstance(value, bytes):
        return value.hex()
    return str(value)


def cron_matches(schedule, when):
    """True if the 5-field cron *schedule* selects the minute of *when*.

    :param schedule: parsed ``[pruning] schedule`` (tuple of five tuples,
        ``None`` for ``*``; :func:`ipaserver.ca.config.parse_cron`) or
        None (never matches)
    :param when: aware datetime already in the wanted time zone
    Day of month and day of week follow standard cron: when both are
    restricted either may match, otherwise the restricted one decides.
    """
    if schedule is None:
        return False
    if len(schedule) != 5:
        raise errors.CAValueError("cron schedule needs five fields")
    minute, hour, dom, month, dow = schedule

    def ok(field, value):
        return field is None or value in field

    if not (ok(minute, when.minute) and ok(hour, when.hour) and
            ok(month, when.month)):
        return False
    weekday = (when.weekday() + 1) % 7      # cron: 0 = Sunday
    if dom is not None and dow is not None:
        return when.day in dom or weekday in dow
    return ok(dom, when.day) and ok(dow, weekday)


class FileLock:
    """Non-blocking exclusive ``flock`` on a lock file.

    Usable as a context manager; :attr:`acquired` tells whether the lock
    is held. The file is created (0600) when missing; symbolic links are
    refused (``O_NOFOLLOW``).

    :param path: lock file
    :param record_pid: write this process id into the file once locked
    """

    def __init__(self, path, record_pid=False):
        self.path = path
        self.record_pid = record_pid
        self._fd = None

    @property
    def acquired(self):
        """True while this object holds the lock."""
        return self._fd is not None

    def acquire(self):
        """Try to take the lock; returns True on success.

        :raises OSError: when the file cannot be opened
        """
        if self._fd is not None:
            return True
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, mode=0o750, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW |
                     os.O_CLOEXEC, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("lock file %s is not a regular file"
                              % self.path)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        except BaseException:
            os.close(fd)
            raise
        if self.record_pid:
            try:
                os.ftruncate(fd, 0)
                os.pwrite(fd, ('%d\n' % os.getpid()).encode('ascii'), 0)
            except OSError as e:
                logger.debug("cannot record the pid in %s: %s",
                             self.path, e)
        self._fd = fd
        return True

    def release(self):
        """Release the lock (idempotent)."""
        fd, self._fd = self._fd, None
        if fd is None:
            return
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *exc_info):
        self.release()


def _lock_path(config, name):
    return os.path.join(config.paths.run_dir, name)


def worker_running(config):
    """True while a worker of this host holds ``worker.lock``.

    Used by ``ipa-ca`` instead of asking systemd.
    """
    path = _lock_path(config, LOCK_FILE_NAME)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except OSError:
        return False
    finally:
        os.close(fd)
    return False


def read_health(config):
    """Return the parsed health file or None when absent or invalid."""
    path = _lock_path(config, HEALTH_FILE_NAME)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        data = os.read(fd, MAX_HEALTH_SIZE + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_HEALTH_SIZE:
        return None
    try:
        value = json.loads(data.decode('utf-8'))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _write_atomically(path, data, mode):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, mode=0o750, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.%s.' % os.path.basename(path),
                               dir=directory)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb') as f:
            fd = None
            f.write(data)
        os.replace(tmp, path)
        tmp = None
    finally:
        if fd is not None:
            os.close(fd)
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


# ---------------------------------------------------------------------------
# sd_notify
# ---------------------------------------------------------------------------

class SystemdNotifier:
    """Minimal ``sd_notify`` client over the ``NOTIFY_SOCKET`` socket.

    Filesystem sockets (``/run/...``) and abstract sockets (``@...``) are
    supported; without a socket every call is a no-op returning False.

    :param address: socket address (str path, or str starting with NUL
        for the abstract namespace) or None
    :param watchdog_usec: ``WATCHDOG_USEC`` value or None
    """

    def __init__(self, address=None, watchdog_usec=None):
        self.address = address
        self.watchdog_usec = watchdog_usec
        self._lock = threading.Lock()

    @classmethod
    def from_environment(cls, environ=None, pid=None):
        """Build from ``NOTIFY_SOCKET``, ``WATCHDOG_USEC`` and
        ``WATCHDOG_PID`` (the watchdog applies only to that pid)."""
        if environ is None:
            environ = os.environ
        if pid is None:
            pid = os.getpid()
        raw = environ.get('NOTIFY_SOCKET') or ''
        address = None
        if raw.startswith('/'):
            address = raw
        elif raw.startswith('@') and len(raw) > 1:
            address = '\0' + raw[1:]
        elif raw:
            logger.warning("unsupported NOTIFY_SOCKET %r ignored", raw[:64])
        watchdog = None
        usec = environ.get('WATCHDOG_USEC')
        if usec:
            owner = environ.get('WATCHDOG_PID')
            try:
                value = int(usec)
                if owner and int(owner) != pid:
                    value = 0
            except ValueError:
                logger.warning("invalid WATCHDOG_USEC/WATCHDOG_PID ignored")
                value = 0
            if value > 0:
                watchdog = value
        return cls(address, watchdog)

    @property
    def enabled(self):
        """True when a notification socket is configured."""
        return self.address is not None

    @property
    def watchdog_interval(self):
        """Seconds between ``WATCHDOG=1`` pings (half the timeout) or
        None when the watchdog is off."""
        if not self.watchdog_usec:
            return None
        return max(self.watchdog_usec / 2e6, 0.5)

    def notify(self, *items):
        """Send ``KEY=VALUE`` items as one datagram; returns True when
        sent."""
        if self.address is None:
            return False
        for item in items:
            if not isinstance(item, str) or '\n' in item or '=' not in item:
                raise errors.CAValueError("invalid sd_notify item %r"
                                          % (item,))
        data = '\n'.join(items).encode('utf-8')
        with self._lock:
            try:
                with socket.socket(socket.AF_UNIX,
                                   socket.SOCK_DGRAM |
                                   socket.SOCK_CLOEXEC) as sock:
                    sock.connect(self.address)
                    sock.sendall(data)
            except OSError as e:
                logger.debug("sd_notify failed: %s", e)
                return False
        return True

    def ready(self, status=None):
        """``READY=1`` (plus ``STATUS=``)."""
        items = ['READY=1']
        if status:
            items.append('STATUS=%s' % _status_text(status))
        return self.notify(*items)

    def status(self, text):
        """``STATUS=<text>``."""
        return self.notify('STATUS=%s' % _status_text(text))

    def watchdog(self):
        """``WATCHDOG=1``."""
        return self.notify('WATCHDOG=1')

    def reloading(self):
        """``RELOADING=1`` with ``MONOTONIC_USEC``."""
        usec = int(time.clock_gettime(time.CLOCK_MONOTONIC) * 1e6)
        return self.notify('RELOADING=1', 'MONOTONIC_USEC=%d' % usec)

    def stopping(self):
        """``STOPPING=1``."""
        return self.notify('STOPPING=1')


def _status_text(text):
    return ' '.join(str(text).split())[:200]


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------

class Job:
    """Periodic job.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`

    Class attributes: :attr:`name`; :attr:`interval` (seconds, usually a
    property reading the configuration); :attr:`jitter` (add the
    configured random delay); :attr:`immediate` (first run at start
    instead of after a random delay); :attr:`timezone_gated` (skipped
    while R-T1 does not hold).
    """

    name = None
    interval = 60
    jitter = True
    immediate = False
    timezone_gated = True

    def __init__(self, runtime):
        self.runtime = runtime

    @property
    def config(self):
        """The runtime configuration."""
        return self.runtime.config

    @property
    def max_backoff(self):
        """Upper bound of the failure back-off (seconds)."""
        return max(float(self.interval), DEFAULT_MAX_BACKOFF)

    def retry_delay(self, failures):
        """Delay before the next attempt after *failures* consecutive
        failures (exponential, bounded by :attr:`max_backoff`)."""
        base = min(float(self.interval), RETRY_BASE) or RETRY_BASE
        exponent = max(0, min(int(failures) - 1, 30))
        return min(base * (2 ** exponent), self.max_backoff)

    def enabled(self):
        """Role and configuration check, re-evaluated before every run."""
        return True

    def run(self, now):
        """Run once; returns a summary dict.

        :raises JobFailed: partial failure (the scheduler backs off)
        """
        raise NotImplementedError

    def __repr__(self):
        return '<%s %s>' % (type(self).__name__, self.name)


class TimezoneCheckJob(Job):
    """Hourly time-zone consistency check R-T1 (runs first)."""

    name = 'timezone-check'
    interval = TIMEZONE_INTERVAL
    jitter = False
    immediate = True
    timezone_gated = False

    def enabled(self):
        return self.config.general.timezone_check != 'off'

    def run(self, now):
        return self.runtime.ca.check_timezone(force=True)


class TokenReloadJob(Job):
    """Pick up NSS DB changes written by certmonger."""

    name = 'token-reload'
    jitter = False
    immediate = True
    timezone_gated = False

    @property
    def interval(self):
        return self.config.token.reload_check_interval

    def run(self, now):
        token = self.runtime.token_if_open()
        if token is None:
            return {'reloaded': False, 'open': False}
        reloaded = bool(token.reload_if_changed())
        if reloaded:
            logger.info("token changed on disk, certificates reloaded")
            try:
                self.runtime.authorities.invalidate()
            except Exception as e:
                logger.warning("cannot drop the authority cache: %s", e)
        return {'reloaded': reloaded, 'open': True}


class CRLJob(Job):
    """Generate MasterCRL when due (CRL generation master)."""

    name = 'crl'
    immediate = True

    @property
    def interval(self):
        return self.config.crl.check_interval

    def enabled(self):
        return self.runtime.crl.is_generation_master()

    def run(self, now):
        from ipaserver.ca import crl as crl_mod
        generator = self.runtime.crl
        if not generator.due(now):
            return {'generated': False, 'due': False}
        try:
            result = generator.generate(reason='scheduled', now=now)
        except crl_mod.ForeignCRLWriter as e:
            logger.error("CRL generation blocked: %s (acknowledge with "
                         "'ipa-ca crl-generate --takeover')", e)
            return {'generated': False, 'due': True,
                    'refused': _error_text(e), 'foreign_writer': True}
        except crl_mod.CRLUpdateInProgress:
            logger.info("CRL generation already in progress on this host")
            return {'generated': False, 'due': True, 'in_progress': True}
        except crl_mod.CRLGenerationRefused as e:
            logger.warning("CRL generation refused: %s", e)
            return {'generated': False, 'due': True,
                    'refused': _error_text(e)}
        summary = {'generated': True, 'crl_number': result.crl_number,
                   'entries': result.entries,
                   'this_update': result.this_update,
                   'published': result.published_path}
        if result.publish_error:
            summary['publish_error'] = result.publish_error
        return summary


class CertStatusJob(Job):
    """Certificate status transitions (CRL generation master)."""

    name = 'cert-status'

    @property
    def interval(self):
        return self.config.ca.cert_status_update_interval or 600

    def enabled(self):
        if not self.config.ca.cert_status_update_interval:
            return False
        return self.runtime.crl.is_generation_master()

    def run(self, now):
        return self.runtime.ca.update_status(now=now)


class LWCARenewalJob(Job):
    """Renew expiring LWCA certificates (the LWCA renewer, design 18.2)."""

    name = 'lwca-renewal'

    @property
    def interval(self):
        return self.config.worker.lwca_renewal_check_interval

    def enabled(self):
        return self.runtime.authorities.is_lwca_renewer()

    def run(self, now):
        from ipaserver.ca.profile.context import SYSTEM_AUTH_TOKEN
        lock = FileLock(_lock_path(self.config, LWCA_RENEW_LOCK_NAME))
        if not lock.acquire():
            return {'skipped': 'another LWCA renewal runs on this host'}
        try:
            authorities = self.runtime.authorities
            due = authorities.renewals_due(now)
            renewed = []
            failed = []
            for aid in due:
                try:
                    authorities.renew(aid, SYSTEM_AUTH_TOKEN)
                except Exception as e:
                    logger.error("renewal of authority %s failed: %s",
                                 aid, e)
                    failed.append(aid)
                    continue
                renewed.append(aid)
        finally:
            lock.release()
        summary = {'due': len(due), 'renewed': renewed, 'failed': failed}
        if failed:
            raise JobFailed("%d of %d LWCA renewals failed"
                            % (len(failed), len(due)), summary)
        return summary


class LWCAKeySyncJob(Job):
    """Import missing LWCA keys and renewed LWCA certificates."""

    name = 'lwca-key-sync'
    immediate = True

    @property
    def interval(self):
        return self.config.worker.lwca_key_sync_interval

    @property
    def max_backoff(self):
        return max(float(self.config.worker.lwca_key_sync_max_backoff),
                   float(self.interval))

    def retry_delay(self, failures):
        base = float(self.interval)
        exponent = max(0, min(int(failures), 30))
        return min(base * (2 ** exponent), self.max_backoff)

    def run(self, now):
        result = self.runtime.authorities.sync_keys(now)
        return {key: list(value) for key, value in result.items()}


class ACMEMaintenanceJob(Job):
    """Purge the host nonce store; remove expired ACME objects."""

    name = 'acme-maintenance'

    @property
    def interval(self):
        return self.config.acme.maintenance_interval

    def run(self, now):
        result = self.runtime.acme.maintenance(now)
        if result.get('errors'):
            raise JobFailed("ACME maintenance steps failed: %s"
                            % ', '.join(result['errors']), result)
        return result


class PruningJob(Job):
    """Certificate and request pruning on the ``[pruning] schedule``.

    The cron expression is evaluated in ``[global] dogtag_timezone``
    (Dogtag's JVM zone); each scheduled minute runs at most once.
    """

    name = 'pruning'
    interval = PRUNING_TICK
    jitter = False

    def __init__(self, runtime):
        super().__init__(runtime)
        self._last_minute = None

    @property
    def max_backoff(self):
        return DEFAULT_MAX_BACKOFF

    def enabled(self):
        pruning = self.config.pruning
        return bool(pruning.enabled) and pruning.schedule is not None

    def run(self, now):
        local = clock_mod.ensure_aware_utc(now).astimezone(
            self.config.timezone)
        minute = local.strftime('%Y%m%d%H%M')
        if minute == self._last_minute or \
                not cron_matches(self.config.pruning.schedule, local):
            return {'scheduled': False}
        self._last_minute = minute
        result = dict(self.runtime.ca.prune(now=now))
        result['scheduled'] = True
        return result


def default_jobs(runtime):
    """Return the job list of ``ipa-ca.service`` (R-T1 check first)."""
    classes = (TimezoneCheckJob, TokenReloadJob, CRLJob, CertStatusJob,
               LWCAKeySyncJob, LWCARenewalJob, ACMEMaintenanceJob,
               PruningJob)
    return [cls(runtime) for cls in classes]


# ---------------------------------------------------------------------------
# Scheduler
# ---------------------------------------------------------------------------

class _JobState:
    """Book-keeping of one job (monotonic and wall times)."""

    __slots__ = ('job', 'next_run', 'failures', 'runs', 'last_run',
                 'last_success', 'last_error', 'last_result',
                 'last_duration', 'enabled')

    def __init__(self, job, next_run):
        self.job = job
        self.next_run = next_run
        self.failures = 0
        self.runs = 0
        self.last_run = None
        self.last_success = None
        self.last_error = None
        self.last_result = None
        self.last_duration = None
        self.enabled = None


class Scheduler:
    """Runs jobs sequentially; a failing job never stops the scheduler.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`
    :param jobs: job objects (default :func:`default_jobs`); names must
        be unique; :class:`TimezoneCheckJob` always runs first
    :param clock: wall clock for job ``now`` values and cron (default:
        ``runtime.clock``)
    :param monotonic: ``callable() -> seconds`` used for intervals
        (default ``time.monotonic``; tests pass a fake)
    :param rng: object with ``uniform(a, b)`` for the jitter (default
        ``random.SystemRandom()``)
    """

    def __init__(self, runtime, jobs=None, clock=None, monotonic=None,
                 rng=None):
        self.runtime = runtime
        self.clock = clock or getattr(runtime, 'clock', None) or \
            clock_mod.DEFAULT_CLOCK
        self._monotonic = monotonic or time.monotonic
        self._rng = rng or random.SystemRandom()
        if jobs is None:
            jobs = default_jobs(runtime)
        jobs = list(jobs)
        names = [job.name for job in jobs]
        if any(not isinstance(n, str) or not n for n in names):
            raise errors.CAValueError("every job needs a name")
        if len(set(names)) != len(names):
            raise errors.CAValueError("job names must be unique")
        jobs.sort(key=lambda j: 0 if isinstance(j, TimezoneCheckJob)
                  else 1)
        self._lock = threading.Lock()
        self.started = self.clock.now()
        start = self._monotonic()
        self._states = []
        for job in jobs:
            delay = 0.0 if job.immediate else self._jitter(job)
            self._states.append(_JobState(job, start + delay))
        #: without a TimezoneCheckJob there is no verdict and no gating
        self._timezone_job = any(isinstance(j, TimezoneCheckJob)
                                 for j in jobs)
        #: R-T1 verdict: None (not checked yet), True or False
        self.timezone_ok = None
        self.timezone_result = None
        self.current_job = None
        self._current_since = None
        self.heartbeat = start

    # -- configuration -----------------------------------------------------

    @property
    def jobs(self):
        """The jobs in execution order."""
        return [state.job for state in self._states]

    def _jitter(self, job):
        if not job.jitter:
            return 0.0
        try:
            limit = float(self.runtime.config.worker.jitter)
        except (AttributeError, KeyError):
            limit = 0.0
        if limit <= 0:
            return 0.0
        return self._rng.uniform(0.0, limit)

    def _timezone_mode(self):
        try:
            return self.runtime.config.general.timezone_check
        except (AttributeError, KeyError):
            return 'off'

    def timezone_allows(self):
        """True when gated jobs may run (R-T1 holds or is not enforced)."""
        if not self._timezone_job or self._timezone_mode() != 'enforce':
            return True
        return self.timezone_ok is True

    # -- running -------------------------------------------------------------

    def seconds_until_next(self):
        """Seconds until the earliest job is due (>= 0)."""
        now = self._monotonic()
        with self._lock:
            if not self._states:
                return float(MAX_SLEEP)
            earliest = min(state.next_run for state in self._states)
        return max(0.0, earliest - now)

    def _schedule(self, state, delay):
        state.next_run = self._monotonic() + delay

    def run_once(self, now=None, stop_event=None):
        """Run every due job once, in order; returns ``{job: summary}``.

        Jobs that are not due are left out of the summary.

        :param now: aware datetime passed to the jobs (default: the
            clock at the start of each job)
        :param stop_event: ``threading.Event`` checked between jobs
        """
        summary = {}
        for state in self._states:
            if stop_event is not None and stop_event.is_set():
                break
            if state.next_run > self._monotonic():
                continue
            summary[state.job.name] = self._run_job(state, now)
        return summary

    def _run_job(self, state, now):
        job = state.job
        if job.timezone_gated and not self.timezone_allows():
            delay = min(float(job.interval), TIMEZONE_GATE_RETRY)
            self._schedule(state, delay)
            reason = ('time zone check pending' if self.timezone_ok is None
                      else 'time zone mismatch (R-T1)')
            state.last_result = {'skipped': reason}
            logger.debug("job %s skipped: %s", job.name, reason)
            return {'skipped': reason}
        try:
            enabled = bool(job.enabled())
        except Exception as e:
            return self._failed(state, e, 'role check')
        state.enabled = enabled
        if not enabled:
            # the role check itself succeeded: an earlier role-check
            # failure must not stay reported for a job this host skips
            state.failures = 0
            state.last_error = None
            self._schedule(state, float(job.interval) + self._jitter(job))
            state.last_result = {'skipped': 'not enabled on this host'}
            return {'skipped': 'not enabled on this host'}
        when = now if now is not None else self.clock.now()
        start = self._monotonic()
        with self._lock:
            self.current_job = job.name
            self._current_since = start
        try:
            result = job.run(when)
        except Exception as e:
            return self._failed(state, e, 'run', when)
        finally:
            with self._lock:
                self.current_job = None
                self._current_since = None
                self.heartbeat = self._monotonic()
            state.last_duration = self._monotonic() - start
        if result is None:
            result = {}
        state.runs += 1
        state.failures = 0
        state.last_run = when
        state.last_success = when
        state.last_error = None
        state.last_result = result
        if isinstance(job, TimezoneCheckJob):
            self._timezone_verdict(result)
        self._schedule(state, float(job.interval) + self._jitter(job))
        logger.debug("job %s finished: %s", job.name, result)
        return result

    def _timezone_verdict(self, result):
        ok = bool(result.get('ok')) if isinstance(result, dict) else False
        previous = self.timezone_ok
        self.timezone_ok = ok
        self.timezone_result = result
        if not ok and previous is not False:
            logger.error("R-T1: stored Dogtag dates do not match [global] "
                         "dogtag_timezone (offsets %s s); jobs are "
                         "suspended while timezone_check = enforce",
                         result.get('offsets'))
        elif ok and previous is False:
            logger.warning("R-T1: time zone check passes again; jobs "
                           "resume")

    def _failed(self, state, exc, phase, when=None):
        job = state.job
        state.failures += 1
        state.last_error = _error_text(exc)
        state.last_run = when if when is not None else self.clock.now()
        delay = job.retry_delay(state.failures)
        self._schedule(state, delay)
        summary = {'error': state.last_error, 'phase': phase,
                   'failures': state.failures, 'retry_in': delay}
        if isinstance(exc, JobFailed):
            summary.update(exc.summary)
            summary['error'] = state.last_error
        # a failed R-T1 check keeps the previous verdict: gated jobs stay
        # suspended until a first check succeeded (fail closed)
        state.last_result = summary
        log = logger.warning if isinstance(exc, JobFailed) else \
            logger.error
        log("job %s failed (%s, attempt %d, retry in %ds): %s", job.name,
            phase, state.failures, int(delay), state.last_error)
        logger.debug("job %s failure details", job.name, exc_info=True)
        return summary

    # -- health --------------------------------------------------------------

    def healthy(self, max_job_runtime=MAX_JOB_RUNTIME):
        """False when the current job runs longer than *max_job_runtime*
        (the watchdog then stops pinging)."""
        with self._lock:
            since = self._current_since
        if since is None:
            return True
        return self._monotonic() - since <= max_job_runtime

    def health(self):
        """Return the health report (JSON-ready dict)."""
        mono = self._monotonic()
        wall = self.clock.now()
        jobs = {}
        for state in self._states:
            jobs[state.job.name] = {
                'enabled': state.enabled,
                'interval': float(state.job.interval),
                'runs': state.runs,
                'failures': state.failures,
                'last_run': _iso(state.last_run),
                'last_success': _iso(state.last_success),
                'last_error': state.last_error,
                'last_duration': state.last_duration,
                'last_result': state.last_result,
                'next_run': _iso(wall + datetime.timedelta(
                    seconds=max(0.0, state.next_run - mono))),
            }
        with self._lock:
            current = self.current_job
        try:
            host = self.runtime.config.general.host
        except (AttributeError, KeyError):
            host = None
        return {
            'pid': os.getpid(),
            'host': host,
            'started': _iso(self.started),
            'updated': _iso(wall),
            'timezone_ok': self.timezone_ok,
            'timezone_mode': self._timezone_mode(),
            'current_job': current,
            'jobs': jobs,
        }

    def write_health(self, path=None):
        """Write :meth:`health` to ``[paths] run_dir/worker.health``.

        Errors are logged, never raised.
        """
        if path is None:
            path = _lock_path(self.runtime.config, HEALTH_FILE_NAME)
        try:
            data = json.dumps(self.health(), sort_keys=True,
                              default=_json_default).encode('utf-8')
            _write_atomically(path, data, HEALTH_FILE_MODE)
        except (OSError, ValueError, TypeError) as e:
            logger.warning("cannot write the health file %s: %s", path, e)

    # -- service loop ------------------------------------------------------

    def _job_loop(self, stop_event, reload_event):
        while not stop_event.is_set() and \
                not (reload_event is not None and reload_event.is_set()):
            try:
                self.run_once(stop_event=stop_event)
            except Exception:
                logger.exception("scheduler iteration failed")
            self.write_health()
            remaining = min(self.seconds_until_next(), MAX_SLEEP)
            deadline = self._monotonic() + remaining
            while not stop_event.is_set() and \
                    not (reload_event is not None and reload_event.is_set()):
                left = deadline - self._monotonic()
                if left <= 0:
                    break
                stop_event.wait(min(left, POLL_INTERVAL))
            with self._lock:
                self.heartbeat = self._monotonic()

    def run_forever(self, stop_event, notifier=None, reload_event=None,
                    max_job_runtime=MAX_JOB_RUNTIME):
        """Run until *stop_event* (or *reload_event*) is set.

        Jobs run in one job thread; this (main) thread sends watchdog
        pings while the job thread is alive and no job exceeds
        *max_job_runtime*. A stop or reload request lets the current job
        finish.

        :returns: ``'stop'``, ``'reload'`` or ``'failed'`` (the job thread
            died; the service exits non-zero so systemd restarts it)
        """
        if notifier is None:
            notifier = SystemdNotifier()
        interval = notifier.watchdog_interval
        thread = threading.Thread(target=self._job_loop,
                                  args=(stop_event, reload_event),
                                  name='ipa-ca-jobs', daemon=True)
        thread.start()
        try:
            while thread.is_alive():
                wait = POLL_INTERVAL if interval is None else \
                    min(POLL_INTERVAL, interval)
                thread.join(wait)
                if not thread.is_alive():
                    break
                if interval is not None and self.healthy(max_job_runtime):
                    notifier.watchdog()
        finally:
            if thread.is_alive():
                stop_event.set()
                thread.join()
        self.write_health()
        if stop_event.is_set():
            return 'stop'
        if reload_event is not None and reload_event.is_set():
            return 'reload'
        # the job thread ended without a request: never report success
        logger.error("the job thread terminated unexpectedly")
        return 'failed'


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def build_runtime(config):
    """Return the worker's :class:`~ipaserver.ca.runtime.Runtime`
    (smaller LDAP pool, design 4.6)."""
    from ipaserver.ca.runtime import Runtime

    def pool_factory(conf):
        from ipaserver.ca.storage.connection import LDAPConnectionPool
        size = min(WORKER_POOL_SIZE, conf.general.ldap_pool_size)
        return LDAPConnectionPool.from_config(conf, size=size)

    return Runtime(config, pool_factory=pool_factory)


def _setup_logging(debug):
    root = logging.getLogger()
    if root.handlers:
        return
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter(
        '%(name)s: %(levelname)s: %(message)s'))
    root.addHandler(handler)
    root.setLevel(logging.DEBUG if debug else logging.INFO)


def _parser():
    parser = argparse.ArgumentParser(
        prog='ipa-ca-worker',
        description='Scheduled jobs of the freeipa-ng native CA '
                    '(ipa-ca.service).')
    parser.add_argument('--config', default=config_mod.DEFAULT_CONFIG_PATH,
                        help='ipa-ca.conf path (default: %(default)s)')
    parser.add_argument('--once', action='store_true',
                        help='run the due jobs once and exit')
    parser.add_argument('--debug', action='store_true',
                        help='debug logging')
    return parser


def _install_signal_handlers(stop_event, reload_event):
    if threading.current_thread() is not threading.main_thread():
        return {}

    def on_stop(signum, _frame):
        logger.info("received signal %d, stopping after the current job",
                    signum)
        stop_event.set()

    def on_reload(_signum, _frame):
        logger.info("received SIGHUP, reloading the configuration")
        reload_event.set()

    previous = {}
    for signum, handler in ((signal.SIGTERM, on_stop),
                            (signal.SIGINT, on_stop),
                            (signal.SIGHUP, on_reload)):
        previous[signum] = signal.signal(signum, handler)
    return previous


def _restore_signal_handlers(previous):
    for signum, handler in previous.items():
        with contextlib.suppress(ValueError, TypeError):
            signal.signal(signum, handler)


def main(argv=None, runtime_factory=None, notifier=None):
    """Service entry point; returns the exit code.

    :param runtime_factory: ``callable(config) -> Runtime`` (tests)
    :param notifier: :class:`SystemdNotifier` (default from the
        environment)
    """
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 2
    _setup_logging(args.debug)
    try:
        config = config_mod.load_config(args.config)
    except errors.ConfigError as e:
        logger.error("invalid configuration: %s", e)
        return 1
    if config.general.debug:
        logging.getLogger('ipaserver.ca').setLevel(logging.DEBUG)
    factory = runtime_factory or build_runtime
    if notifier is None:
        notifier = SystemdNotifier.from_environment()
    lock = FileLock(_lock_path(config, LOCK_FILE_NAME), record_pid=True)
    try:
        if not lock.acquire():
            logger.error("another ipa-ca worker is running on this host "
                         "(%s is locked)", lock.path)
            return 1
    except OSError as e:
        logger.error("cannot take the worker lock %s: %s", lock.path, e)
        return 1
    stop_event = threading.Event()
    reload_event = threading.Event()
    previous = _install_signal_handlers(stop_event, reload_event)
    runtime = None
    try:
        from ipaserver.ca import runtime as runtime_mod
        while True:
            runtime = factory(config)
            if isinstance(runtime, runtime_mod.Runtime):
                runtime_mod.set_runtime(runtime)
            scheduler = Scheduler(runtime)
            if args.once:
                summary = scheduler.run_once()
                scheduler.write_health()
                for name, result in summary.items():
                    logger.info("%s: %s", name, json.dumps(
                        result, sort_keys=True, default=_json_default))
                failed = any(isinstance(r, dict) and 'error' in r
                             for r in summary.values())
                return 1 if failed else 0
            notifier.ready('ipa-ca worker running (%d jobs)'
                           % len(scheduler.jobs))
            outcome = scheduler.run_forever(stop_event, notifier,
                                            reload_event)
            if isinstance(runtime, runtime_mod.Runtime):
                runtime_mod.set_runtime(None)
            runtime.close()
            runtime = None
            if outcome == 'failed':
                return 1
            if outcome != 'reload' or stop_event.is_set():
                break
            reload_event.clear()
            notifier.reloading()
            try:
                config = config_mod.load_config(args.config)
            except errors.ConfigError as e:
                logger.error("reload failed, keeping the previous "
                             "configuration: %s", e)
        logger.info("ipa-ca worker stopped")
        return 0
    except Exception as e:
        logger.exception("ipa-ca worker failed: %s", e)
        return 1
    finally:
        notifier.stopping()
        _restore_signal_handlers(previous)
        if runtime is not None:
            from ipaserver.ca import runtime as runtime_mod
            if isinstance(runtime, runtime_mod.Runtime):
                runtime_mod.set_runtime(None)
            try:
                runtime.close()
            except Exception as e:
                logger.error("closing the runtime failed: %s", e)
        lock.release()


if __name__ == '__main__':
    sys.exit(main())
