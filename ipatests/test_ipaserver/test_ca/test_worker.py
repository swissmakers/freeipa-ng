#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``ipa-ca.service`` scheduler (``ipaserver.ca.worker``).

The scheduling logic runs against a fake runtime with a fake wall clock
and a fake monotonic clock: role checks before every run, jitter, R-T1
gating, exponential back-off, the per-host LWCA renewal lock, cron
pruning, the health file, ``sd_notify`` over a real ``AF_UNIX`` datagram
socket and the service loop (``SIGTERM``/``SIGHUP`` through ``main``).
"""

import datetime
import json
import os
import signal
import socket
import threading
import time

import pytest

from ipaserver.ca import config as config_mod
from ipaserver.ca import crl as crl_mod
from ipaserver.ca import errors, worker
from ipaserver.ca.clock import FixedClock

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 10, 23, 12, 0, 0, tzinfo=UTC)


# ---------------------------------------------------------------------------
# fakes
# ---------------------------------------------------------------------------

class Clocks:
    """Wall clock and monotonic clock moving together."""

    def __init__(self, start=NOW):
        self.wall = FixedClock(start)
        self.mono = 1000.0

    def monotonic(self):
        return self.mono

    def advance(self, seconds):
        self.mono += seconds
        self.wall.advance(seconds)


class FixedRandom:
    def __init__(self, value=0.0):
        self.value = value
        self.calls = []

    def uniform(self, low, high):
        self.calls.append((low, high))
        return min(max(self.value, low), high)


class FakeCRL:
    def __init__(self):
        self.master = True
        self.is_due = True
        self.generated = []
        self.fail = None

    def is_generation_master(self):
        if isinstance(self.master, Exception):
            raise self.master
        return self.master

    def due(self, now=None):
        return self.is_due

    def generate(self, reason='scheduled', now=None, subject=None,
                 force=False):
        if self.fail is not None:
            raise self.fail
        self.generated.append((reason, now))
        result = crl_mod.CRLGenerationResult(len(self.generated), now, None,
                                             2, b'crl')
        result.published_path = '/publish/MasterCRL.der'
        return result


class FakeCA:
    def __init__(self):
        self.tz = {'ok': True, 'mode': 'enforce', 'offsets': []}
        self.tz_calls = 0
        self.status_runs = []
        self.prunes = []

    def check_timezone(self, force=False):
        self.tz_calls += 1
        if isinstance(self.tz, Exception):
            raise self.tz
        return dict(self.tz)

    def update_status(self, now=None):
        self.status_runs.append(now)
        return {'VALID': 0, 'EXPIRED': 1}

    def prune(self, now=None):
        self.prunes.append(now)
        return {'certificates': 3, 'requests': 4, 'skipped': None}


class FakeAuthorities:
    def __init__(self):
        self.renewer = True
        self.due = []
        self.renewed = []
        self.fail_renew = set()
        self.sync_calls = 0
        self.sync_fail = None
        self.invalidated = 0

    def is_lwca_renewer(self):
        return self.renewer

    def renewals_due(self, now=None):
        return list(self.due)

    def renew(self, aid, agent):
        if aid in self.fail_renew:
            raise errors.CAError('renewal of %s broke' % aid)
        self.renewed.append((aid, agent.uid))

    def sync_keys(self, now=None):
        self.sync_calls += 1
        if self.sync_fail is not None:
            raise self.sync_fail
        return {'imported': ['a'], 'failed': [], 'certs_updated': [],
                'removed': []}

    def invalidate(self):
        self.invalidated += 1


class FakeACME:
    def __init__(self):
        self.result = {'nonces': 1, 'orders': 0, 'authorizations': 0,
                       'challenges': 0, 'errors': []}
        self.calls = []

    def maintenance(self, now=None):
        self.calls.append(now)
        return dict(self.result)


class FakeToken:
    def __init__(self):
        self.changed = False

    def reload_if_changed(self):
        return self.changed


class FakeRuntime:
    def __init__(self, config, clock):
        self.config = config
        self.clock = clock
        self.crl = FakeCRL()
        self.ca = FakeCA()
        self.authorities = FakeAuthorities()
        self.acme = FakeACME()
        self.token = None
        self.closed = False

    def token_if_open(self):
        return self.token

    def close(self):
        self.closed = True


@pytest.fixture
def clocks():
    return Clocks()


@pytest.fixture
def make_runtime(ca_config_factory, clocks):
    def make(**sections):
        overrides = {'worker': {'jitter': '10'}}
        for name, values in sections.items():
            overrides.setdefault(name, {}).update(values)
        config = ca_config_factory(overrides)
        return FakeRuntime(config, clocks.wall)
    return make


def scheduler(runtime, clocks, jobs=None, jitter=0.0):
    return worker.Scheduler(runtime, jobs=jobs, clock=clocks.wall,
                            monotonic=clocks.monotonic,
                            rng=FixedRandom(jitter))


def job(sched, name):
    for state in sched._states:
        if state.job.name == name:
            return state
    raise KeyError(name)


# ---------------------------------------------------------------------------
# cron
# ---------------------------------------------------------------------------

def _when(text):
    return datetime.datetime.fromisoformat(text).replace(tzinfo=UTC)


@pytest.mark.parametrize('cron, when, expected', [
    ('* * * * *', '2026-10-23T12:00', True),
    ('0 12 * * *', '2026-10-23T12:00', True),
    ('0 12 * * *', '2026-10-23T12:01', False),
    ('0,30 0 1 * *', '2026-11-01T00:30', True),
    ('0 0 * 11 *', '2026-10-01T00:00', False),
    # 2026-10-23 is a Friday (5), 2026-10-25 a Sunday (0)
    ('0 0 * * 5', '2026-10-23T00:00', True),
    ('0 0 * * 0', '2026-10-25T00:00', True),
    ('0 0 * * 0', '2026-10-24T00:00', False),
    # day of month and day of week both restricted: either matches
    ('0 0 1 * 5', '2026-10-23T00:00', True),
    ('0 0 1 * 5', '2026-10-01T00:00', True),
    ('0 0 1 * 5', '2026-10-03T00:00', False),
])
def test_cron_matches(cron, when, expected):
    assert worker.cron_matches(config_mod.parse_cron(cron),
                               _when(when)) is expected


def test_cron_matches_edge_cases():
    assert worker.cron_matches(None, NOW) is False
    with pytest.raises(errors.CAValueError):
        worker.cron_matches(((0,), None), NOW)


# ---------------------------------------------------------------------------
# scheduling
# ---------------------------------------------------------------------------

def test_default_jobs_order_and_names(make_runtime, clocks):
    runtime = make_runtime()
    names = [j.name for j in worker.default_jobs(runtime)]
    assert names == ['timezone-check', 'token-reload', 'crl', 'cert-status',
                     'lwca-key-sync', 'lwca-renewal', 'acme-maintenance',
                     'pruning']
    sched = scheduler(runtime, clocks)
    assert [j.name for j in sched.jobs] == names


def test_scheduler_rejects_duplicate_names(make_runtime, clocks):
    runtime = make_runtime()
    with pytest.raises(errors.CAValueError):
        scheduler(runtime, clocks, jobs=[worker.CRLJob(runtime),
                                         worker.CRLJob(runtime)])


def test_timezone_check_always_first(make_runtime, clocks):
    runtime = make_runtime()
    jobs = [worker.CRLJob(runtime), worker.TimezoneCheckJob(runtime)]
    sched = scheduler(runtime, clocks, jobs=jobs)
    assert [j.name for j in sched.jobs] == ['timezone-check', 'crl']


def test_first_run_immediate_or_jittered(make_runtime, clocks):
    runtime = make_runtime()
    sched = scheduler(runtime, clocks, jitter=7.0)
    summary = sched.run_once()
    # immediate jobs run at start, jittered ones 7 s later
    assert set(summary) == {'timezone-check', 'token-reload', 'crl',
                            'lwca-key-sync', 'pruning'}
    clocks.advance(7)
    summary = sched.run_once()
    assert {'cert-status', 'lwca-renewal', 'acme-maintenance'} <= \
        set(summary)
    assert runtime.ca.status_runs == [NOW + datetime.timedelta(seconds=7)]


def test_jitter_is_bounded_by_configuration(make_runtime, clocks):
    runtime = make_runtime(worker={'jitter': '0'})
    rng = FixedRandom(99.0)
    worker.Scheduler(runtime, clock=clocks.wall, monotonic=clocks.monotonic,
                     rng=rng)
    assert rng.calls == []
    runtime = make_runtime(worker={'jitter': '20'})
    rng = FixedRandom(99.0)
    sched = worker.Scheduler(runtime, clock=clocks.wall,
                             monotonic=clocks.monotonic, rng=rng)
    assert rng.calls and all(c == (0.0, 20.0) for c in rng.calls)
    assert job(sched, 'acme-maintenance').next_run == clocks.mono + 20.0


def test_crl_job_runs_only_on_master(make_runtime, clocks):
    runtime = make_runtime()
    sched = scheduler(runtime, clocks)
    runtime.crl.master = False
    assert sched.run_once()['crl'] == {'skipped': 'not enabled on this host'}
    assert runtime.crl.generated == []
    # the role is re-read before every run: a role move needs no restart
    runtime.crl.master = True
    clocks.advance(runtime.config.crl.check_interval)
    result = sched.run_once()['crl']
    assert result['generated'] is True and result['crl_number'] == 1
    assert runtime.crl.generated == [('scheduled', clocks.wall.now())]
    runtime.crl.is_due = False
    clocks.advance(runtime.config.crl.check_interval)
    assert sched.run_once()['crl'] == {'generated': False, 'due': False}


@pytest.mark.parametrize('exc, key', [
    (crl_mod.ForeignCRLWriter('Dogtag writes'), 'foreign_writer'),
    (crl_mod.CRLUpdateInProgress('busy'), 'in_progress'),
    (crl_mod.CRLGenerationRefused('flag removed'), 'refused'),
])
def test_crl_job_refusals_are_not_failures(make_runtime, clocks, exc, key):
    runtime = make_runtime()
    runtime.crl.fail = exc
    sched = scheduler(runtime, clocks, jobs=[worker.CRLJob(runtime)])
    result = sched.run_once()['crl']
    assert result[key]
    assert job(sched, 'crl').failures == 0


def test_cert_status_job(make_runtime, clocks):
    runtime = make_runtime()
    sched = scheduler(runtime, clocks,
                      jobs=[worker.CertStatusJob(runtime)])
    result = sched.run_once()
    assert result['cert-status'] == {'VALID': 0, 'EXPIRED': 1}
    runtime = make_runtime(ca={'cert_status_update_interval': '0'})
    sched = scheduler(runtime, clocks,
                      jobs=[worker.CertStatusJob(runtime)])
    assert sched.run_once()['cert-status']['skipped']


def test_failures_back_off_exponentially(make_runtime, clocks):
    runtime = make_runtime()
    runtime.crl.fail = errors.StorageUnavailable('LDAP down')
    sched = scheduler(runtime, clocks, jobs=[worker.CRLJob(runtime)])
    delays = []
    for _attempt in range(6):
        result = sched.run_once()['crl']
        assert result['error'] == 'LDAP down'
        delays.append(result['retry_in'])
        # not due before the back-off expired
        clocks.advance(result['retry_in'] - 1)
        assert sched.run_once() == {}
        clocks.advance(1)
    # check_interval 60: 60, 120, ... bounded by 900 s
    assert delays == [60, 120, 240, 480, 900, 900]
    runtime.crl.fail = None
    assert sched.run_once()['crl']['generated'] is True
    state = job(sched, 'crl')
    assert state.failures == 0 and state.last_error is None
    assert state.next_run == clocks.mono + 60


def test_role_check_failure_backs_off(make_runtime, clocks):
    runtime = make_runtime()
    runtime.crl.master = errors.StorageUnavailable('no LDAP')
    sched = scheduler(runtime, clocks, jobs=[worker.CRLJob(runtime)])
    result = sched.run_once()['crl']
    assert result['phase'] == 'role check'
    assert result['retry_in'] == 60


def test_role_check_recovery_clears_error_on_disabled_host(make_runtime,
                                                          clocks):
    # R4-T2-1: once the role check works again and the job is simply not
    # enabled here, the earlier failure must not stay reported
    runtime = make_runtime()
    runtime.crl.master = errors.StorageUnavailable('no LDAP')
    sched = scheduler(runtime, clocks, jobs=[worker.CRLJob(runtime)])
    retry = sched.run_once()['crl']['retry_in']
    runtime.crl.master = False
    clocks.advance(retry)
    assert sched.run_once()['crl'] == {'skipped': 'not enabled on this host'}
    state = job(sched, 'crl')
    assert state.failures == 0 and state.last_error is None


def test_key_sync_backoff_up_to_configured_maximum(make_runtime, clocks):
    runtime = make_runtime(worker={'lwca_key_sync_interval': '60',
                                   'lwca_key_sync_max_backoff': '300'})
    runtime.authorities.sync_fail = errors.CustodiaError('no keys')
    sched = scheduler(runtime, clocks,
                      jobs=[worker.LWCAKeySyncJob(runtime)])
    delays = []
    for _attempt in range(4):
        delays.append(sched.run_once()['lwca-key-sync']['retry_in'])
        clocks.advance(delays[-1])
    assert delays == [120, 240, 300, 300]
    runtime.authorities.sync_fail = None
    assert sched.run_once()['lwca-key-sync']['imported'] == ['a']


def test_timezone_gating_enforce(make_runtime, clocks):
    runtime = make_runtime()
    runtime.ca.tz = {'ok': False, 'mode': 'enforce', 'offsets': [3600]}
    sched = scheduler(runtime, clocks)
    summary = sched.run_once()
    assert summary['timezone-check']['ok'] is False
    assert summary['crl'] == {'skipped': 'time zone mismatch (R-T1)'}
    assert summary['token-reload'] == {'reloaded': False, 'open': False}
    assert sched.timezone_ok is False
    assert runtime.crl.generated == []
    # the hourly check passes again: jobs resume
    runtime.ca.tz = {'ok': True, 'mode': 'enforce', 'offsets': []}
    clocks.advance(worker.TIMEZONE_INTERVAL)
    summary = sched.run_once()
    assert summary['timezone-check']['ok'] is True
    assert summary['crl']['generated'] is True


def test_timezone_gating_until_first_check(make_runtime, clocks):
    runtime = make_runtime()
    runtime.ca.tz = errors.StorageUnavailable('LDAP down')
    sched = scheduler(runtime, clocks)
    summary = sched.run_once()
    assert summary['timezone-check']['error'] == 'LDAP down'
    assert summary['crl'] == {'skipped': 'time zone check pending'}
    runtime.ca.tz = {'ok': True, 'mode': 'enforce'}
    clocks.advance(60)
    summary = sched.run_once()
    assert summary['timezone-check']['ok']
    assert summary['crl']['generated'] is True
    # a later failure of the check keeps the last verdict
    runtime.ca.tz = errors.StorageUnavailable('LDAP down')
    clocks.advance(worker.TIMEZONE_INTERVAL)
    sched.run_once()
    assert sched.timezone_ok is True


def test_timezone_warn_and_off_modes(make_runtime, clocks):
    runtime = make_runtime(**{'global': {'timezone_check': 'warn'}})
    runtime.ca.tz = {'ok': False, 'mode': 'warn'}
    sched = scheduler(runtime, clocks)
    assert sched.run_once()['crl']['generated'] is True
    runtime = make_runtime(**{'global': {'timezone_check': 'off'}})
    sched = scheduler(runtime, clocks)
    summary = sched.run_once()
    assert summary['timezone-check'] == {
        'skipped': 'not enabled on this host'}
    assert runtime.ca.tz_calls == 0
    assert summary['crl']['generated'] is True


def test_lwca_renewal_job(make_runtime, clocks):
    runtime = make_runtime()
    runtime.authorities.due = ['a1', 'a2']
    jobs = [worker.LWCARenewalJob(runtime)]
    sched = scheduler(runtime, clocks, jobs=jobs)
    result = sched.run_once()['lwca-renewal']
    assert result == {'due': 2, 'renewed': ['a1', 'a2'], 'failed': []}
    assert runtime.authorities.renewed == [('a1', 'system'),
                                           ('a2', 'system')]
    # partial failure: retried earlier than the 1 h interval
    runtime.authorities.renewed = []
    runtime.authorities.fail_renew = {'a1'}
    clocks.advance(runtime.config.worker.lwca_renewal_check_interval)
    result = sched.run_once()['lwca-renewal']
    assert result['renewed'] == ['a2'] and result['failed'] == ['a1']
    assert result['retry_in'] == 60
    # not the renewer: nothing happens
    runtime.authorities.renewer = False
    clocks.advance(60)
    assert sched.run_once()['lwca-renewal']['skipped']


def test_lwca_renewal_lock(make_runtime, clocks):
    runtime = make_runtime()
    runtime.authorities.due = ['a1']
    path = os.path.join(runtime.config.paths.run_dir,
                        worker.LWCA_RENEW_LOCK_NAME)
    held = worker.FileLock(path)
    assert held.acquire()
    try:
        sched = scheduler(runtime, clocks,
                          jobs=[worker.LWCARenewalJob(runtime)])
        result = sched.run_once()['lwca-renewal']
        assert 'another LWCA renewal' in result['skipped']
        assert runtime.authorities.renewed == []
    finally:
        held.release()
    clocks.advance(runtime.config.worker.lwca_renewal_check_interval)
    assert sched.run_once()['lwca-renewal']['renewed'] == ['a1']


def test_acme_maintenance_job(make_runtime, clocks):
    runtime = make_runtime()
    sched = scheduler(runtime, clocks,
                      jobs=[worker.ACMEMaintenanceJob(runtime)])
    assert sched.run_once()['acme-maintenance']['nonces'] == 1
    runtime.acme.result['errors'] = ['orders']
    clocks.advance(runtime.config.acme.maintenance_interval)
    result = sched.run_once()['acme-maintenance']
    assert result['errors'] == ['orders']
    assert 'ACME maintenance steps failed' in result['error']
    assert job(sched, 'acme-maintenance').failures == 1


def test_pruning_job_follows_cron(make_runtime, clocks):
    runtime = make_runtime(pruning={'enabled': 'true',
                                    'schedule': '1 12 * * *'})
    sched = scheduler(runtime, clocks, jobs=[worker.PruningJob(runtime)])
    assert sched.run_once()['pruning'] == {'scheduled': False}
    clocks.advance(30)
    assert sched.run_once()['pruning'] == {'scheduled': False}
    clocks.advance(30)          # 12:01:00
    result = sched.run_once()['pruning']
    assert result['scheduled'] is True and result['certificates'] == 3
    clocks.advance(30)          # 12:01:30: same minute, runs once
    assert sched.run_once()['pruning'] == {'scheduled': False}
    assert runtime.ca.prunes == [NOW + datetime.timedelta(minutes=1)]


def test_pruning_job_uses_dogtag_timezone(make_runtime, clocks):
    # 12:00 UTC is 14:00 in Zurich (CEST)
    runtime = make_runtime(
        pruning={'enabled': 'true', 'schedule': '0 14 * * *'},
        **{'global': {'dogtag_timezone': 'Europe/Zurich'}})
    sched = scheduler(runtime, clocks, jobs=[worker.PruningJob(runtime)])
    assert sched.run_once()['pruning']['scheduled'] is True


def test_pruning_job_disabled(make_runtime, clocks):
    runtime = make_runtime(pruning={'enabled': 'true'})
    sched = scheduler(runtime, clocks, jobs=[worker.PruningJob(runtime)])
    assert sched.run_once()['pruning']['skipped']
    runtime = make_runtime(pruning={'enabled': 'false',
                                    'schedule': '* * * * *'})
    sched = scheduler(runtime, clocks, jobs=[worker.PruningJob(runtime)])
    assert sched.run_once()['pruning']['skipped']
    assert runtime.ca.prunes == []


def test_token_reload_job(make_runtime, clocks):
    runtime = make_runtime()
    sched = scheduler(runtime, clocks,
                      jobs=[worker.TokenReloadJob(runtime)])
    assert sched.run_once()['token-reload'] == {'reloaded': False,
                                                'open': False}
    runtime.token = FakeToken()
    runtime.token.changed = True
    clocks.advance(runtime.config.token.reload_check_interval)
    assert sched.run_once()['token-reload'] == {'reloaded': True,
                                                'open': True}
    assert runtime.authorities.invalidated == 1


def test_stop_event_between_jobs(make_runtime, clocks):
    runtime = make_runtime()
    stop = threading.Event()

    class Stopper(worker.Job):
        name = 'stopper'
        immediate = True

        def run(self, now):
            stop.set()
            return {'stopped': True}

    jobs = [Stopper(runtime), worker.CRLJob(runtime)]
    sched = scheduler(runtime, clocks, jobs=jobs)
    assert set(sched.run_once(stop_event=stop)) == {'stopper'}


# ---------------------------------------------------------------------------
# health file and locks
# ---------------------------------------------------------------------------

def test_health_file(make_runtime, clocks):
    runtime = make_runtime()
    runtime.crl.fail = errors.StorageUnavailable('down')
    sched = scheduler(runtime, clocks)
    sched.run_once()
    sched.write_health()
    path = os.path.join(runtime.config.paths.run_dir,
                        worker.HEALTH_FILE_NAME)
    assert oct(os.stat(path).st_mode & 0o777) == oct(worker.HEALTH_FILE_MODE)
    health = worker.read_health(runtime.config)
    assert health['pid'] == os.getpid()
    assert health['host'] == 'ca1.ipa.test'
    assert health['timezone_ok'] is True
    crl = health['jobs']['crl']
    assert crl['failures'] == 1 and crl['last_error'] == 'down'
    assert crl['next_run'] == '2026-10-23T12:01:00Z'
    assert health['jobs']['lwca-key-sync']['last_success'] == \
        '2026-10-23T12:00:00Z'
    with open(path, 'w') as f:
        f.write('not json')
    assert worker.read_health(runtime.config) is None
    os.unlink(path)
    assert worker.read_health(runtime.config) is None


def test_file_lock_and_worker_running(make_runtime):
    runtime = make_runtime()
    config = runtime.config
    assert worker.worker_running(config) is False
    path = os.path.join(config.paths.run_dir, worker.LOCK_FILE_NAME)
    first = worker.FileLock(path, record_pid=True)
    second = worker.FileLock(path)
    with first:
        assert first.acquired
        assert worker.worker_running(config) is True
        assert second.acquire() is False
        with open(path) as f:
            assert f.read().strip() == str(os.getpid())
    assert worker.worker_running(config) is False
    assert second.acquire() is True
    second.release()
    second.release()
    link = path + '.link'
    os.symlink(path, link)
    with pytest.raises(OSError):
        worker.FileLock(link).acquire()


# ---------------------------------------------------------------------------
# sd_notify
# ---------------------------------------------------------------------------

@pytest.fixture
def notify_socket(ca_tmpdir):
    path = os.path.join(ca_tmpdir, 'notify.sock')
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.bind(path)
    sock.settimeout(5)
    try:
        yield path, sock
    finally:
        sock.close()


def _messages(sock):
    result = []
    sock.setblocking(False)
    try:
        while True:
            result.append(sock.recv(4096).decode())
    except BlockingIOError:
        pass
    finally:
        sock.settimeout(5)
    return result


def test_sd_notify_filesystem_socket(notify_socket):
    path, sock = notify_socket
    notifier = worker.SystemdNotifier.from_environment(
        {'NOTIFY_SOCKET': path, 'WATCHDOG_USEC': '10000000'})
    assert notifier.enabled and notifier.watchdog_interval == 5.0
    assert notifier.ready('running\nnow')
    assert sock.recv(4096) == b'READY=1\nSTATUS=running now'
    assert notifier.watchdog()
    assert sock.recv(4096) == b'WATCHDOG=1'
    assert notifier.reloading()
    message = sock.recv(4096).decode()
    assert message.startswith('RELOADING=1\nMONOTONIC_USEC=')
    assert notifier.stopping()
    assert sock.recv(4096) == b'STOPPING=1'
    with pytest.raises(errors.CAValueError):
        notifier.notify('READY=1\nX=1')


def test_sd_notify_abstract_socket():
    name = 'ipa-ca-test-%d' % os.getpid()
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.bind('\0' + name)
    sock.settimeout(5)
    try:
        notifier = worker.SystemdNotifier.from_environment(
            {'NOTIFY_SOCKET': '@' + name})
        assert notifier.status('ok')
        assert sock.recv(4096) == b'STATUS=ok'
    finally:
        sock.close()


def test_sd_notify_disabled_and_watchdog_pid():
    notifier = worker.SystemdNotifier.from_environment({})
    assert not notifier.enabled
    assert notifier.ready() is False
    assert notifier.watchdog_interval is None
    other = worker.SystemdNotifier.from_environment(
        {'WATCHDOG_USEC': '2000000', 'WATCHDOG_PID': str(os.getpid() + 1)})
    assert other.watchdog_interval is None
    mine = worker.SystemdNotifier.from_environment(
        {'WATCHDOG_USEC': '2000000', 'WATCHDOG_PID': str(os.getpid())})
    assert mine.watchdog_interval == 1.0
    assert worker.SystemdNotifier.from_environment(
        {'NOTIFY_SOCKET': 'vsock:2:1'}).enabled is False
    gone = worker.SystemdNotifier('/nonexistent/notify.sock')
    assert gone.notify('READY=1') is False


# ---------------------------------------------------------------------------
# service loop
# ---------------------------------------------------------------------------

class TickJob(worker.Job):
    """Fast job for the real-time loop tests."""

    jitter = False
    immediate = True
    timezone_gated = False

    def __init__(self, runtime, name, interval=0.05, sleep=0.0):
        super().__init__(runtime)
        self.name = name
        self.interval = interval
        self.sleep = sleep
        self.runs = 0

    def run(self, now):
        self.runs += 1
        if self.sleep:
            time.sleep(self.sleep)
        return {'runs': self.runs}


class RecordingNotifier(worker.SystemdNotifier):
    def __init__(self, watchdog_usec=None):
        super().__init__('/unused', watchdog_usec)
        self.sent = []

    def notify(self, *items):
        self.sent.append(items)
        return True


def test_run_forever_stop_and_watchdog(make_runtime):
    runtime = make_runtime()
    tick = TickJob(runtime, 'tick')
    sched = worker.Scheduler(runtime, jobs=[tick])
    stop = threading.Event()
    notifier = RecordingNotifier(watchdog_usec=200000)
    timer = threading.Timer(0.6, stop.set)
    timer.start()
    try:
        assert sched.run_forever(stop, notifier) == 'stop'
    finally:
        timer.cancel()
    assert tick.runs >= 3
    assert ('WATCHDOG=1',) in notifier.sent
    health = worker.read_health(runtime.config)
    assert health['jobs']['tick']['runs'] == tick.runs


def test_run_forever_reload_waits_for_the_current_job(make_runtime):
    runtime = make_runtime()
    slow = TickJob(runtime, 'slow', interval=10, sleep=0.5)
    sched = worker.Scheduler(runtime, jobs=[slow])
    stop = threading.Event()
    reload_event = threading.Event()
    timer = threading.Timer(0.1, reload_event.set)
    timer.start()
    start = time.monotonic()
    try:
        assert sched.run_forever(stop, RecordingNotifier(), reload_event) \
            == 'reload'
    finally:
        timer.cancel()
    assert slow.runs == 1
    assert time.monotonic() - start >= 0.5


def test_run_forever_reports_a_dead_job_thread(make_runtime, monkeypatch):
    runtime = make_runtime()
    sched = worker.Scheduler(runtime, jobs=[TickJob(runtime, 'tick')])

    def broken(stop_event, reload_event):
        # the loop ends although neither stop nor reload was requested
        return None

    monkeypatch.setattr(sched, '_job_loop', broken)
    assert sched.run_forever(threading.Event(), RecordingNotifier()) == \
        'failed'


def test_watchdog_health_of_long_jobs(make_runtime, clocks):
    """A job running longer than max_job_runtime stops the pings."""
    runtime = make_runtime()
    seen = []

    class Long(worker.Job):
        name = 'long'
        immediate = True
        timezone_gated = False

        def run(self, now):
            seen.append(sched.healthy(max_job_runtime=100))
            clocks.advance(101)
            seen.append(sched.healthy(max_job_runtime=100))
            return {}

    sched = scheduler(runtime, clocks, jobs=[Long(runtime)])
    assert sched.healthy()
    sched.run_once()
    assert seen == [True, False]
    assert sched.healthy(max_job_runtime=100)
    assert job(sched, 'long').last_duration == 101


def _write_config(ca_config_factory):
    return ca_config_factory().source_path


def test_main_once(ca_config_factory, clocks):
    path = _write_config(ca_config_factory)
    created = []

    def factory(config):
        runtime = FakeRuntime(config, clocks.wall)
        created.append(runtime)
        return runtime

    assert worker.main(['--config', path, '--once'],
                       runtime_factory=factory) == 0
    (runtime,) = created
    assert runtime.closed
    assert runtime.crl.generated
    health = worker.read_health(runtime.config)
    assert health['jobs']['crl']['runs'] == 1
    # a failing job makes --once exit 1
    created.clear()

    def failing(config):
        runtime = factory(config)
        runtime.crl.fail = errors.StorageUnavailable('down')
        return runtime
    assert worker.main(['--config', path, '--once'],
                       runtime_factory=failing) == 1


def test_main_errors(ca_config_factory, ca_tmpdir):
    assert worker.main(['--config', os.path.join(ca_tmpdir, 'none.conf'),
                        '--once']) == 1
    assert worker.main(['--bogus']) == 2
    path = _write_config(ca_config_factory)
    config = config_mod.load_config(path, default_conf=None)
    lock = worker.FileLock(os.path.join(config.paths.run_dir,
                                        worker.LOCK_FILE_NAME))
    assert lock.acquire()
    try:
        assert worker.main(['--config', path, '--once'],
                           runtime_factory=lambda c: None) == 1
    finally:
        lock.release()


def test_main_sigterm_and_sighup(ca_config_factory, clocks):
    """Graceful SIGTERM and SIGHUP reload through the real handlers."""
    path = _write_config(ca_config_factory)
    created = []

    def factory(config):
        runtime = FakeRuntime(config, clocks.wall)
        created.append(runtime)
        return runtime

    notifier = RecordingNotifier()
    pid = os.getpid()

    def signals():
        time.sleep(0.5)
        os.kill(pid, signal.SIGHUP)
        time.sleep(1.5)
        os.kill(pid, signal.SIGTERM)

    previous = signal.getsignal(signal.SIGTERM)
    thread = threading.Thread(target=signals)
    thread.start()
    try:
        assert worker.main(['--config', path], runtime_factory=factory,
                           notifier=notifier) == 0
    finally:
        thread.join()
    assert signal.getsignal(signal.SIGTERM) is previous
    assert len(created) == 2 and all(r.closed for r in created)
    sent = [items[0] for items in notifier.sent]
    assert sent.count('READY=1') == 2
    assert 'RELOADING=1' in sent
    assert sent[-1] == 'STOPPING=1'
    config = created[0].config
    assert worker.worker_running(config) is False
    health = json.loads(open(os.path.join(
        config.paths.run_dir, worker.HEALTH_FILE_NAME)).read())
    assert health['pid'] == pid


def test_build_runtime_uses_small_pool(ca_config_factory):
    config = ca_config_factory()
    runtime = worker.build_runtime(config)
    try:
        pool = runtime._pool_factory(config)
        assert pool.size == worker.WORKER_POOL_SIZE
        pool.close()
    finally:
        runtime.close()
