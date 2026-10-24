#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""MasterCRL generation, schedule and file publishing.

Reproduces Dogtag 11.9 ``CRLIssuingPoint`` (``getFilter:1945``,
``findNextUpdate:1694``, ``updateCRLNow:2606``, ``generateFullCRL:3018``,
``getRequiredEntryExtensions:2210``), ``CertRecordProcessor.process:209``
and ``FileBasedPublisher.java:255-420``; ``doc/ng/ca-design.md`` 8.5,
11, 18.4. Owner: W2-crl.

Every CRL is rebuilt from the certificate records (no Java cache): the
entries are the host CA's ``REVOKED`` records (plus ``REVOKED_EXPIRED``
with ``[crl] include_expired_certs``), ``revocationDate`` is the
``revInfo`` date, CRLReason only for reason codes > 0, InvalidityDate when
present. The CRL number is ``max(cn=MasterCRL crlNumber, local high
water) + 1`` (G3: monotonic across master moves) and is stored with a
compare-and-set on ``crlNumber``. The generation master is the LDAP flag
``crlGenerationMaster`` (ADR-0001 4.10); a per-host ``flock`` serialises
the processes of one host and the foreign-writer guard R-C3 refuses to
run next to a Dogtag generator.

The record's dates are DateMapper wall times, and a wall time in the
repeated hour of a DST end decodes (R-T2) up to an hour late. The schedule,
the future-thisUpdate check and the guard therefore use the exact times of
the stored CRL. Entry dates of the repeated hour keep the date of the
stored CRL, as Dogtag's cache does.
"""

import contextlib
import datetime
import fcntl
import grp
import json
import logging
import os
import pwd
import re
import stat
import threading
import time

from cryptography import x509 as crypto_x509

from ipapython.dn import DN

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.x509 import algorithms
from ipaserver.ca.x509 import crl as x509_crl
from ipaserver.ca.x509 import der
from ipaserver.ca.x509 import verify

logger = logging.getLogger(__name__)

__all__ = ['CRLGenerator', 'CRLGenerationResult', 'CRLUpdateOutcome',
           'CRLGenerationRefused', 'ForeignCRLWriter',
           'CRLUpdateInProgress', 'schedule_next_update']

CRL_UPDATE_SUCCESS = 'Success'
CRL_UPDATE_SCHEDULED = 'Scheduled'
CRL_UPDATE_DISABLED = 'Disabled'
CRL_UPDATE_FAILURE = 'Failure'
CRL_UPDATE_IN_PROGRESS = 'inProgress'

#: ``[paths] state_dir`` file of the foreign-writer guard (R-C3)
STATE_FILE_NAME = 'crl.state'
#: ``[paths] run_dir`` lock serialising the generators of one host
LOCK_FILE_NAME = 'crl.lock'
#: ``[paths] run_dir`` marker of a scheduled update (``updateCRL``
#: ``waitForUpdate=false``), consumed by the worker's next CRL job run
TRIGGER_FILE_NAME = 'crl.update'
MAX_STATE_SIZE = 4096
#: R-C4: a CRL whose nextUpdate passed by more than this is stale
STALE_AFTER = datetime.timedelta(hours=1)

_UTC = clock_mod.UTC
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=_UTC)
_MS_PER_DAY = 86400 * 1000
_REASON_RE = re.compile(r'[a-z][a-z0-9-]{0,31}', re.ASCII)
_PUBLISHED_RE = re.compile(
    re.escape(constants.CRL_PUBLISH_FILE_PREFIX) +
    r'[0-9]{8}-[0-9]{6}\.der', re.ASCII)
_STATE_TIME_FORMAT = '%Y-%m-%dT%H:%M:%SZ'
_TIME_TAGS = (bytes((der.TAG_UTC_TIME,)), bytes((der.TAG_GENERALIZED_TIME,)))
_FUTURE_THIS_UPDATE = "Unable to update CRL: Future thisUpdate already set"


class CRLGenerationRefused(errors.CAError):
    """The CRL was not generated (role, configuration or time checks)."""


class ForeignCRLWriter(CRLGenerationRefused):
    """The foreign-writer guard R-C3 found another (Dogtag) generator."""


class CRLUpdateInProgress(errors.CAError):
    """Another thread or process of this host is generating a CRL."""


class CRLGenerationResult:
    """Outcome of one CRL generation.

    :ivar crl_number: number of the new CRL
    :ivar this_update: thisUpdate (aware UTC, seconds)
    :ivar next_update: nextUpdate written into the CRL (schedule slot plus
        ``[crl] next_update_grace_period``) or None
    :ivar entries: number of CRL entries
    :ivar der: DER of the CRL
    :ivar published_path: published file or None (publishing disabled or
        failed)
    :ivar next_scheduled: schedule slot stored as the record's
        ``nextUpdate`` (Dogtag stores the slot without the grace period)
    :ivar publish_error: message of a publishing failure or None
    """

    __slots__ = ('crl_number', 'this_update', 'next_update', 'entries',
                 'der', 'published_path', 'next_scheduled', 'publish_error')

    def __init__(self, crl_number, this_update, next_update, entries, der,
                 published_path=None, next_scheduled=None,
                 publish_error=None):
        self.crl_number = crl_number
        self.this_update = this_update
        self.next_update = next_update
        self.entries = entries
        self.der = der
        self.published_path = published_path
        self.next_scheduled = next_scheduled
        self.publish_error = publish_error

    def __repr__(self):
        return 'CRLGenerationResult(#%d, %d entries, %s)' % (
            self.crl_number, self.entries, self.this_update.isoformat())


class CRLUpdateOutcome:
    """Result of :meth:`CRLGenerator.update` (``updateCRL`` servlet).

    :ivar status: one of the ``CRL_UPDATE_*`` values
    :ivar error: error text for ``Failure`` (``<errorDetails>``) or None
    :ivar elapsed_ms: duration of a synchronous generation (``<time>``)
    :ivar result: :class:`CRLGenerationResult` on ``Success``
    """

    __slots__ = ('status', 'error', 'elapsed_ms', 'result')

    def __init__(self, status, error=None, elapsed_ms=None, result=None):
        self.status = status
        self.error = error
        self.elapsed_ms = elapsed_ms
        self.result = result

    def __repr__(self):
        return 'CRLUpdateOutcome(%s)' % self.status


class _CRLState:
    """Last CRL written or acknowledged by this host (``crl.state``).

    ``high_water`` is the highest number this host ever wrote; it is kept
    when a foreign CRL is acknowledged (:meth:`CRLGenerator.take_over`),
    so a writer with a stale, lower counter cannot make the sequence go
    back (G3).
    """

    __slots__ = ('crl_number', 'this_update', 'host', 'high_water')

    def __init__(self, crl_number, this_update, host, high_water=None):
        self.crl_number = crl_number
        self.this_update = this_update
        self.host = host
        self.high_water = max(crl_number, high_water or 0)

    def matches(self, record, tz):
        """True if *record* still holds the CRL this host wrote.

        The thisUpdate values are compared as DateMapper wall times in
        *tz*: a value in the repeated hour of a DST change decodes (R-T2)
        to another instant than the one this host wrote.
        """
        return (record.crl_number == self.crl_number and
                record.this_update is not None and
                _same_wall_time(record.this_update, self.this_update, tz))


def _seconds(value):
    """Aware UTC datetime truncated to seconds (CRL time precision)."""
    return clock_mod.ensure_aware_utc(value).replace(microsecond=0)


def _same_wall_time(first, second, tz):
    """True if both instants have the same DateMapper value in *tz*."""
    return codec.date_to_db(first, tz) == codec.date_to_db(second, tz)


def _resolve_wall_time(stored, exact, tz):
    """Instant of a decoded DateMapper value, using a known instant.

    *stored* was decoded with R-T2, so a wall time in the repeated hour of
    a DST change yields the later of its two instants. *exact* is the real
    instant the value may have been written from, such as a time in the
    stored CRL. *exact* is returned when it has the same wall time in
    *tz*, otherwise *stored*.
    """
    if stored is None or exact is None:
        return stored
    if _same_wall_time(stored, exact, tz):
        return _seconds(exact)
    return stored


def _earlier_instant(value, tz):
    """The first-pass instant with the wall time of *value* in *tz*.

    Returns None unless *value* falls into the second pass of a repeated
    hour (DST end).
    """
    local = value.astimezone(tz)
    if not local.fold:
        return None
    earlier = local.replace(fold=0).astimezone(_UTC)
    if earlier < value and _same_wall_time(earlier, value, tz):
        return earlier
    return None


def _epoch_ms(value):
    return (value - _EPOCH) // datetime.timedelta(milliseconds=1)


def _utc_offset_ms(tz, instant):
    offset = instant.astimezone(tz).utcoffset()
    if offset is None:
        return 0
    return offset // datetime.timedelta(milliseconds=1)


def schedule_next_update(when, tz, daily_updates, update_interval):
    """Return the next CRL schedule slot after *when* (or None).

    Port of ``CRLIssuingPoint.findNextUpdate(false, false)``
    (``CRLIssuingPoint.java:1694-1925``) without delta CRLs and with
    ``minUpdateInterval=0``. Like Dogtag the local day is derived with the
    UTC offset of *when* (``TimeZone.getOffset(now)``), so a slot on a
    DST change day is shifted by the offset difference exactly as the JVM
    shifts it.

    * one daily time and an interval ("interval updates with starting
      time", the IPA default ``1:00`` + 240 min): ``first + k * interval``
      of the current local day while below 24 h, else the first time of
      the next day;
    * several daily times (the interval is ignored, as in Dogtag): the
      next listed time of the day, else the first time of the next day;
    * no daily time but an interval: ``when + interval``;
    * neither: None (no scheduled updates).

    Dogtag's list mode uses the day of the previous CRL instead of the
    current day once a day boundary was crossed (a past nextUpdate); ng
    always uses the current local day.

    :param when: aware datetime (thisUpdate of the new CRL)
    :param tz: tzinfo of ``[global] dogtag_timezone``
    :param daily_updates: ``((hour, minute), ...)`` (``[crl]
        daily_updates``)
    :param update_interval: seconds (``[crl] update_interval``, 0 off)
    :returns: aware UTC datetime or None
    """
    when = clock_mod.ensure_aware_utc(when)
    if isinstance(update_interval, bool) or \
            not isinstance(update_interval, int) or update_interval < 0:
        raise errors.CAValueError("update_interval must be seconds >= 0")
    times = []
    for item in daily_updates or ():
        try:
            hour, minute = item
        except (TypeError, ValueError):
            raise errors.CAValueError("daily update times must be "
                                      "(hour, minute) pairs")
        if not (isinstance(hour, int) and isinstance(minute, int) and
                0 <= hour < 24 and 0 <= minute < 60):
            raise errors.CAValueError("invalid daily update time %r"
                                      % (item,))
        times.append((hour * 60 + minute) * 60 * 1000)
    times.sort()
    interval = update_interval * 1000
    now = _epoch_ms(when)
    offset = _utc_offset_ms(tz, when)
    last = (now + offset) % _MS_PER_DAY
    last_day = now - last
    if times:
        first = times[0]
        if len(times) == 1 and interval > 0:
            slot = first
            while slot < _MS_PER_DAY:
                if slot > last:
                    break
                slot += interval
            if slot <= _MS_PER_DAY:
                result = last_day + slot
            else:
                result = last_day + _MS_PER_DAY + first
        else:
            for slot in times:
                if slot > last:
                    result = last_day + slot
                    break
            else:
                result = last_day + _MS_PER_DAY + first
    elif interval > 0:
        result = now + interval
    else:
        return None
    return _EPOCH + datetime.timedelta(milliseconds=result)


def _write_file(path, data, mode):
    """Write *data* to a new file (refuses to follow symlinks)."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)


def _service_ids():
    """``(uid, gid)`` of the ipaca account or ``(None, None)``."""
    try:
        return (pwd.getpwnam(constants.IPA_CA_UNIX_USER).pw_uid,
                grp.getgrnam(constants.IPA_CA_UNIX_GROUP).gr_gid)
    except KeyError:
        return None, None


def open_lock_file(path):
    """Open (create) a ``[paths] run_dir`` lock file for ``flock``.

    The file always belongs to the ipaca account: a root process (``ipa-ca
    crl-release``, ``ipa-crlgen-manage``) hands a new file over to it, and
    a lock file that a root process of an earlier version left behind
    (``root:root 0600``, unreadable for the service, which then failed
    with EACCES until the next reboot: ``/run`` is a tmpfs but not the
    unit's RuntimeDirectory) is replaced, as the run directory belongs to
    ipaca. Only a root tool of such a version that holds the old file at
    this very moment could then run in parallel.

    :returns: file descriptor (close it to release the lock)
    """
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
    for _attempt in range(3):
        try:
            fd = os.open(path, flags, 0o600)
            break
        except PermissionError:
            info = os.lstat(path)
            if info.st_uid == os.geteuid() or not stat.S_ISREG(info.st_mode):
                raise
            logger.warning("replacing lock file %s owned by uid %d",
                           path, info.st_uid)
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
    else:
        raise PermissionError("cannot open the lock file %s" % path)
    try:
        if os.geteuid() == 0:
            uid, gid = _service_ids()
            if uid is not None and os.fstat(fd).st_uid != uid:
                os.fchown(fd, uid, gid)
    except OSError as e:
        logger.warning("cannot hand %s over to %s: %s", path,
                       constants.IPA_CA_UNIX_USER, e)
    return fd


def _fsync_dir(directory):
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY |
                     os.O_CLOEXEC)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _replace_atomically(path, data, mode, temp_path=None):
    """Write *data* to *path* through a temporary file + rename."""
    if temp_path is None:
        temp_path = path + '.tmp'
    try:
        _write_file(temp_path, data, mode)
        os.replace(temp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp_path)
        raise
    _fsync_dir(os.path.dirname(path) or '.')


def _replace_symlink(target, link):
    """Point *link* at *target* atomically (``<link>.new`` + rename)."""
    new = link + '.new'
    try:
        os.unlink(new)
    except FileNotFoundError:
        pass
    os.symlink(target, new)
    try:
        os.replace(new, link)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(new)
        raise


def _tbs_cert_list_fields(crl_der):
    """Fields of a CRL's TBSCertList after the optional version."""
    fields = der.split_sequence(verify.split_signed(crl_der)[0])
    if fields and fields[0][:1] == b'\x02':
        fields = fields[1:]
    return fields


def _crl_issuer_der(crl_der):
    """DER issuer Name of a CRL (TBSCertList with optional version)."""
    return _tbs_cert_list_fields(crl_der)[1]


def _same_dn(first, second):
    """``issuerName`` equality as the directory compares it (DN rules,
    case-insensitive); falls back to the plain strings for a value that
    does not parse as a DN."""
    try:
        return DN(first) == DN(second)
    except (ValueError, TypeError):
        return first.lower() == second.lower()


def _crl_times(crl_der):
    """``(thisUpdate, nextUpdate)`` of a DER CRL as aware UTC datetimes.

    nextUpdate is None when the CRL has none.

    :raises ASN1Error: *crl_der* is not a CRL
    """
    fields = _tbs_cert_list_fields(crl_der)
    if len(fields) < 3:
        raise errors.ASN1Error("CRL without thisUpdate")
    this_update = der.decode_time(fields[2])
    next_update = None
    if len(fields) > 3 and fields[3][:1] in _TIME_TAGS:
        next_update = der.decode_time(fields[3])
    return this_update, next_update


def _issuing_distribution_point(url):
    """DER IssuingDistributionPoint with ``fullName = URI:<url>``."""
    uri = url.encode('ascii')
    general_name = der.encode_implicit(6, uri)
    full_name = der.encode_implicit(0, general_name, constructed=True)
    return der.encode_sequence([der.encode_explicit(0, full_name)])


class CRLGenerator:
    """CRL service: generation on the master, serving everywhere.

    Thread-safe; the processes of one host are serialised with ``flock``
    on ``[paths] run_dir/crl.lock``.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`
    """

    def __init__(self, runtime):
        self.runtime = runtime
        self._thread_lock = threading.Lock()
        self._last_refusal = None

    # -- configuration helpers ----------------------------------------------

    @property
    def _config(self):
        return self.runtime.config

    @property
    def _host(self):
        return self._config.general.host

    @property
    def _repo(self):
        return self.runtime.repositories.crl

    def _path(self, section_key, name):
        return os.path.join(getattr(self._config.paths, section_key), name)

    def _now(self, now=None):
        if now is None:
            now = self.runtime.clock.now()
        return _seconds(now)

    def _audit(self, event, subject, outcome, **attrs):
        try:
            self.runtime.audit.log(event, subject, outcome, **attrs)
        except Exception as e:
            logger.error("CRL: cannot write audit event %s: %s", event, e)

    # -- role and schedule --------------------------------------------------

    def is_generation_master(self):
        """True if this host carries ``crlGenerationMaster`` and ``[crl]
        allow_generation`` is set (role re-read from LDAP every call)."""
        if not self._config.crl.allow_generation:
            return False
        roles = self.runtime.repositories.roles
        return roles.is_crl_generation_master(self._host)

    def next_update_after(self, when):
        """Return the next schedule slot after *when* (aware UTC) or None.

        See :func:`schedule_next_update`; slots are computed in
        ``[global] dogtag_timezone`` (design 4.4).
        """
        conf = self._config.crl
        return schedule_next_update(when, self._config.timezone,
                                    conf.daily_updates,
                                    conf.update_interval)

    def due(self, now=None):
        """True when a new CRL must be generated.

        Due when no record or no CRL exists yet, an update was scheduled
        through :meth:`update` (``waitForUpdate=false``), or *now* reached
        the record's ``nextUpdate`` (the schedule slot, as Dogtag's
        scheduler), read as a real instant (:meth:`_record_times`). The
        role is not checked here (the worker job checks
        :meth:`is_generation_master`).
        """
        now = self._now(now)
        if os.path.exists(self._path('run_dir', TRIGGER_FILE_NAME)):
            return True
        record = self.current()
        if record is None or record.crl_der is None:
            return True
        this_update, when = self._record_times(record)
        if when is None:
            if this_update is None:
                return True
            when = self.next_update_after(this_update)
            if when is None:
                return False
        return now >= when

    def _record_times(self, record):
        """``(thisUpdate, nextUpdate)`` of a CRL record as real instants.

        The record holds DateMapper wall times. A wall time in the
        repeated hour of a DST change decodes (R-T2) to the later of its
        two instants, which can be up to an hour after the real one. The
        stored CRL has the exact instants: its thisUpdate, and its
        nextUpdate, which is the schedule slot plus ``[crl]
        next_update_grace_period``. A DER instant with the same wall time
        replaces the decoded value. Dogtag likewise schedules from the
        exact in-memory ``mLastUpdate`` and ``mNextUpdate``
        (``CRLIssuingPoint.java:2651,2676``). Without a readable CRL, or
        when the times differ (another grace period), the decoded values
        are returned.

        :returns: ``(this_update, next_update)``, aware UTC or None
        """
        this_update = record.this_update
        next_update = record.next_update
        if not record.crl_der or (this_update is None and
                                  next_update is None):
            return this_update, next_update
        try:
            der_this, der_next = _crl_times(record.crl_der)
        except (ValueError, TypeError) as e:
            logger.debug("CRL: cannot read the times of the stored CRL: "
                         "%s", e)
            return this_update, next_update
        tz = self._config.timezone
        this_update = _resolve_wall_time(this_update, der_this, tz)
        if der_next is not None:
            grace = datetime.timedelta(
                seconds=self._config.crl.next_update_grace_period)
            next_update = _resolve_wall_time(next_update, der_next - grace,
                                             tz)
        return this_update, next_update

    # -- locking and state ----------------------------------------------------

    @contextlib.contextmanager
    def _generation_lock(self):
        if not self._thread_lock.acquire(blocking=False):
            raise CRLUpdateInProgress("CRL update in progress")
        try:
            run_dir = self._config.paths.run_dir
            os.makedirs(run_dir, mode=0o750, exist_ok=True)
            fd = open_lock_file(os.path.join(run_dir, LOCK_FILE_NAME))
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise CRLUpdateInProgress("CRL update in progress")
                yield
            finally:
                os.close(fd)
        finally:
            self._thread_lock.release()

    def _locked(self):
        """True while a generator of this host holds the lock."""
        if self._thread_lock.locked():
            return True
        path = self._path('run_dir', LOCK_FILE_NAME)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        finally:
            os.close(fd)
        return False

    def _read_state(self):
        path = self._path('state_dir', STATE_FILE_NAME)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError as e:
            logger.warning("CRL: cannot open %s: %s", path, e)
            return None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or \
                    info.st_size > MAX_STATE_SIZE:
                logger.warning("CRL: ignoring invalid state file %s", path)
                return None
            data = os.read(fd, MAX_STATE_SIZE + 1)
        finally:
            os.close(fd)
        try:
            value = json.loads(data.decode('utf-8'))
            number = value['crl_number']
            if isinstance(number, bool) or not isinstance(number, int) or \
                    number < 0:
                raise ValueError("crl_number")
            this_update = datetime.datetime.strptime(
                value['this_update'], _STATE_TIME_FORMAT).replace(
                    tzinfo=_UTC)
            host = value.get('host')
            if host is not None and not isinstance(host, str):
                raise ValueError("host")
            high_water = value.get('high_water', number)
            if isinstance(high_water, bool) or \
                    not isinstance(high_water, int) or high_water < 0:
                raise ValueError("high_water")
        except (ValueError, KeyError, TypeError, UnicodeDecodeError,
                RecursionError) as e:
            logger.warning("CRL: ignoring malformed state file %s: %s",
                           path, e)
            return None
        return _CRLState(number, this_update, host, high_water)

    def _write_state(self, crl_number, this_update, high_water=None):
        path = self._path('state_dir', STATE_FILE_NAME)
        state = _CRLState(crl_number, _seconds(this_update), self._host,
                          high_water)
        data = json.dumps({
            'crl_number': state.crl_number,
            'this_update': state.this_update.strftime(_STATE_TIME_FORMAT),
            'host': state.host,
            'high_water': state.high_water,
        }, sort_keys=True).encode('utf-8')
        _replace_atomically(path, data, 0o600)

    def _clear_trigger(self):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self._path('run_dir', TRIGGER_FILE_NAME))

    # -- records --------------------------------------------------------------

    def current(self):
        """Return the stored ``cn=MasterCRL`` record, or None if absent
        (``getCRL`` servlet, any server)."""
        try:
            return self._repo.get(constants.MASTER_CRL_ID)
        except errors.EntryNotFound:
            return None

    def current_der(self):
        """Return the DER of the stored MasterCRL (``getCRL``).

        :raises ServiceUnavailableException: when no CRL exists yet
        """
        record = self.current()
        if record is None or not record.crl_der:
            raise errors.ServiceUnavailableException(
                "CRL %s is not available yet" % constants.MASTER_CRL_ID)
        return record.crl_der

    def _load_record(self):
        repo = self._repo
        try:
            return repo.get(constants.MASTER_CRL_ID)
        except errors.EntryNotFound:
            pass
        try:
            repo.create(constants.MASTER_CRL_ID,
                        constants.CRL_STARTING_NUMBER)
            logger.info("CRL: created the %s issuing point record",
                        constants.MASTER_CRL_ID)
        except errors.EntryExists:
            pass
        return repo.get(constants.MASTER_CRL_ID)

    def _is_ng_identity(self, dn):
        """True for ``krbprincipalname=ipa-ca/<host>@REALM,cn=services,
        cn=accounts,<basedn>`` (the LDAPI identity of ng CA servers)."""
        if dn is None:
            return False
        try:
            dn = DN(dn)
            rdn = dn[0]
            parent = dn[1:]
        except (ValueError, IndexError, TypeError):
            return False
        if rdn.attr.lower() != 'krbprincipalname':
            return False
        principal = rdn.value
        if not principal.startswith(constants.IPA_CA_SERVICE_NAME + '/'):
            return False
        services = DN(constants.SERVICES_CONTAINER,
                      self._config.general.basedn)
        return parent == services

    def check_foreign_writer(self, record=None, now=None):
        """Foreign-writer guard R-C3 (design 8.5).

        The record is accepted when it still holds the CRL this host
        wrote (``crl.state``), when its last writer is an ng CA identity
        (``ipa-ca/*``: a role move between ng servers), when it never held
        a CRL, or when its thisUpdate is older than ``[crl]
        takeover_quiet_period``.

        :returns: a reason text when a non-ng generator is active, else None
        """
        now = self._now(now)
        if record is None:
            record = self.current()
            if record is None:
                return None
        if record.crl_der is None and record.this_update is None:
            return None
        state = self._read_state()
        if state is not None and state.matches(record,
                                               self._config.timezone):
            return None
        if self._is_ng_identity(record.modifiers_name):
            return None
        quiet = datetime.timedelta(
            seconds=self._config.crl.takeover_quiet_period)
        this_update = self._record_times(record)[0]
        if this_update is not None and now - this_update >= quiet:
            return None
        writer = str(record.modifiers_name) if record.modifiers_name \
            else 'an unknown writer'
        when = this_update.isoformat() if this_update else 'unknown'
        return ("CRL #%d (thisUpdate %s) was written by %s, not by an ng "
                "CA server: another CRL generator (Dogtag) may be active. "
                "Disable it and run 'ipa-ca crl-generate --takeover'"
                % (record.crl_number, when, writer))

    # -- generation -----------------------------------------------------------

    def _host_ca(self):
        host = self.runtime.authorities.host_authority()
        cert = host.certificate
        if not cert:
            raise errors.TokenNotReady("host CA certificate not available")
        return host, bytes(cert)

    def _signing_algorithm(self, public_key):
        conf = self._config
        return algorithms.select_signing_algorithm(
            public_key, requested=conf.crl.signing_algorithm or None,
            configured=conf.ca.signing_algorithm)

    def _entry(self, record, this_update):
        info = record.revocation
        reason = None
        invalidity = None
        if info is not None:
            when = info.revocation_date
            reason = info.reason
            invalidity = info.invalidity_date
        else:
            when = record.revoked_on or record.modified
            logger.warning("CRL: revoked certificate 0x%x has no revInfo; "
                           "using revokedOn", record.serial)
            if when is None:
                logger.error("CRL: revoked certificate 0x%x has no "
                             "revocation date; listing it with "
                             "thisUpdate", record.serial)
                when = this_update
        if reason is not None and reason not in x509_crl.VALID_REASONS:
            logger.warning("CRL: certificate 0x%x has the invalid reason "
                           "%r; listing it without reason", record.serial,
                           reason)
            reason = None
        return x509_crl.RevokedEntry(record.serial, when, reason,
                                     invalidity)

    def _collect_entries(self, issuer_der, this_update, previous_der=None):
        """CRL entries of the host CA (``getFilter`` +
        ``CertRecordProcessor``).

        :param previous_der: the stored CRL, for :meth:`_resolve_dates`
        """
        conf = self._config.crl
        include_expired = conf.include_expired_certs
        entries = {}
        expired = 0
        for record in self.runtime.repositories.certs.iter_revoked(
                codec.dn_string(issuer_der),
                include_expired=include_expired,
                page_size=conf.page_size):
            if not include_expired and record.not_after <= this_update:
                # CertStatusUpdateTask moves it to REVOKED_EXPIRED; drop
                # it now instead of waiting for the status job
                expired += 1
                continue
            if record.serial <= 0:
                logger.error("CRL: skipping record with serial %d",
                             record.serial)
                continue
            entries[record.serial] = self._entry(record, this_update)
        if expired:
            logger.debug("CRL: %d expired revoked certificates not listed",
                         expired)
        result = [entries[s] for s in sorted(entries)]
        self._resolve_dates(result, previous_der, this_update)
        return result

    def _resolve_dates(self, entries, previous_der, this_update):
        """Correct entry dates decoded in the repeated hour of a DST end.

        Revocation and invalidity dates are DateMapper values of
        ``revInfo``. R-T2 decodes a wall time of the repeated hour to its
        second-pass instant, but the revocation may have happened an hour
        earlier, in the first pass. Dogtag lists the exact date from its
        CRL cache (MANIFEST 6.1). For entries with such a wall time:

        * an entry already on the stored CRL with a date of the same wall
          time keeps that date, as the cache Dogtag recovers from the
          stored CRL does;
        * a revocation date after the collection of the records cannot be
          the real one, so the first-pass instant is used.
        """
        tz = self._config.timezone
        pending = {}
        for entry in entries:
            if _earlier_instant(entry.revocation_date, tz) is not None or (
                    entry.invalidity_date is not None and
                    _earlier_instant(entry.invalidity_date, tz) is not None):
                pending[entry.serial] = entry
        if not pending:
            return
        previous = self._previous_entries(previous_der, pending)
        collected = max(this_update, self._now())
        for serial, entry in pending.items():
            old = previous.get(serial)
            if old is not None:
                entry.revocation_date = _resolve_wall_time(
                    entry.revocation_date, old.revocation_date, tz)
                entry.invalidity_date = _resolve_wall_time(
                    entry.invalidity_date, old.invalidity_date, tz)
            if entry.revocation_date > collected:
                earlier = _earlier_instant(entry.revocation_date, tz)
                if earlier is not None and earlier <= collected:
                    entry.revocation_date = earlier
        logger.debug("CRL: %d entries with dates in a repeated hour",
                     len(pending))

    @staticmethod
    def _previous_entries(crl_der, serials):
        """``{serial: RevokedEntry}`` of the stored CRL for *serials*."""
        if not crl_der:
            return {}
        try:
            entries = x509_crl.entries_from_crl(crl_der)
        except Exception as e:
            # best effort: a broken stored CRL must not block a new one
            logger.warning("CRL: cannot read the entries of the stored "
                           "CRL: %s", e)
            return {}
        return {entry.serial: entry for entry in entries
                if entry.serial in serials}

    def _authority_key_identifier(self, ca_cert):
        ski = verify.subject_key_identifier(ca_cert)
        if ski:
            return ski
        # CMSAuthorityKeyIdentifierExtension.getCRLExtension: without an
        # SKI Dogtag writes the CA's own name and the CA certificate's
        # serial number
        logger.warning("CRL: the host CA certificate has no subject key "
                       "identifier; the AuthorityKeyIdentifier carries the "
                       "CA name and serial number")
        serial = crypto_x509.load_der_x509_certificate(
            ca_cert).serial_number
        return (codec.cert_name_ders(ca_cert)[1], serial)

    def _build(self, host, ca_cert, number, this_update, next_update,
               previous_der=None):
        conf = self._config.crl
        issuer_der = codec.cert_name_ders(ca_cert)[1]
        public_key = crypto_x509.load_der_x509_certificate(
            ca_cert).public_key()
        algorithm = self._signing_algorithm(public_key)
        entries = self._collect_entries(issuer_der, this_update,
                                        previous_der)
        idp = None
        if conf.ext_issuing_distribution_point:
            idp = _issuing_distribution_point(self._config.crl_url)
        signer = host.signer(algorithm.name)
        crl_der = x509_crl.CRLAssembler().assemble(
            issuer_der, this_update, next_update, entries, number,
            self._authority_key_identifier(ca_cert)
            if conf.ext_authority_key_identifier else None,
            signer,
            include_reason=conf.ext_crl_reason,
            include_invalidity_date=conf.ext_invalidity_date,
            include_aki=conf.ext_authority_key_identifier,
            include_crl_number=conf.ext_crl_number,
            issuing_distribution_point=idp)
        # the token key must belong to the CA certificate
        verify.verify_crl(crl_der, public_key)
        return crl_der, len(entries)

    def generate(self, reason='scheduled', now=None, subject=None,
                 force=False):
        """Generate, store and publish a CRL (generation master only).

        :param reason: short label for logs and audit (``scheduled``,
            ``manual``, ``release``, ...)
        :param now: thisUpdate (default: the runtime clock)
        :param subject: audit subject (default ``system``)
        :param force: generate although this host does not carry the
            ``crlGenerationMaster`` flag (``ipa-ca crl-generate --force``)
        :returns: :class:`CRLGenerationResult`
        :raises CRLGenerationRefused: generation disabled, not the master
            or a future thisUpdate in the record
        :raises ForeignCRLWriter: guard R-C3
        :raises CRLUpdateInProgress: another generator of this host runs
        :raises ConcurrentModification: the record changed twice while
            generating
        """
        if not isinstance(reason, str) or not _REASON_RE.fullmatch(reason):
            raise errors.CAValueError("invalid CRL generation reason")
        subject = subject or constants.SYSTEM_UID
        if not self._config.crl.allow_generation:
            raise CRLGenerationRefused(
                "CRL generation is disabled on this server ([crl] "
                "allow_generation)")
        if not force and not self.is_generation_master():
            raise CRLGenerationRefused(
                "%s is not the CRL generation master" % self._host)
        with self._generation_lock():
            try:
                return self._generate_locked(reason, now, subject, force)
            except (CRLUpdateInProgress, ForeignCRLWriter):
                raise
            except Exception as e:
                self._audit('FULL_CRL_GENERATION', subject,
                            'Failure', IssuingPoint=constants.MASTER_CRL_ID,
                            Reason=reason, Info=str(e)[:256])
                raise

    def _generate_locked(self, reason, now, subject, force):
        self._clear_trigger()
        this_update = self._now(now)
        repo = self._repo
        masters = self.runtime.repositories.roles.crl_generation_masters()
        if len(masters) > 1:
            logger.warning("CRL: several CRL generation masters: %s",
                           ', '.join(masters))
        record = self._load_record()
        for attempt in (1, 2):
            refusal = self.check_foreign_writer(record, this_update)
            if refusal is not None:
                if refusal != self._last_refusal:
                    logger.error("CRL: %s", refusal)
                    self._last_refusal = refusal
                self._audit('FULL_CRL_GENERATION', subject, 'Failure',
                            IssuingPoint=constants.MASTER_CRL_ID,
                            Reason=reason, Info='foreign CRL writer')
                raise ForeignCRLWriter(refusal)
            self._last_refusal = None
            # the stored CRL's exact thisUpdate: the record's value of the
            # repeated hour decodes up to an hour late (R-T2)
            last_update = self._record_times(record)[0]
            if last_update is not None and this_update < last_update:
                raise CRLGenerationRefused(_FUTURE_THIS_UPDATE)
            state = self._read_state()
            high_water = state.high_water if state is not None else 0
            number = max(record.crl_number, high_water) + 1
            slot = self.next_update_after(this_update)
            if slot is None:
                # Dogtag with neither daily nor interval updates: the CRL
                # has no nextUpdate and is only generated on demand
                # (updateCRL, ipa-ca crl-generate)
                next_update = None
                logger.warning("CRL: [crl] daily_updates and "
                               "update_interval are both disabled; CRL "
                               "#%d has no nextUpdate", number)
            else:
                next_update = slot + datetime.timedelta(
                    seconds=self._config.crl.next_update_grace_period)
            host, ca_cert = self._host_ca()
            crl_der, size = self._build(host, ca_cert, number, this_update,
                                        next_update, record.crl_der)
            if not force and not self.is_generation_master():
                raise CRLGenerationRefused(
                    "the crlGenerationMaster flag of %s was removed during "
                    "the CRL generation" % self._host)
            try:
                repo.store(constants.MASTER_CRL_ID, crl_der, number, size,
                           this_update, slot,
                           expected_number=record.crl_number)
                break
            except errors.ConcurrentModification:
                if attempt == 2:
                    raise
                logger.warning("CRL: cn=%s changed while generating CRL "
                               "#%d; retrying", constants.MASTER_CRL_ID,
                               number)
                record = repo.get(constants.MASTER_CRL_ID)
        try:
            self._write_state(number, this_update, high_water)
        except OSError as e:
            logger.error("CRL: cannot write %s: %s", STATE_FILE_NAME, e)
        logger.info("CRL: generated CRL #%d with %d entries (%s)", number,
                    size, reason)
        self._audit('FULL_CRL_GENERATION', subject, 'Success',
                    CRLnum=str(number), IssuingPoint=constants.MASTER_CRL_ID,
                    Entries=size, Reason=reason)
        result = CRLGenerationResult(number, this_update, next_update, size,
                                     crl_der, next_scheduled=slot)
        try:
            result.published_path = self.publish(crl_der, this_update)
        except (OSError, errors.CAError) as e:
            result.publish_error = str(e)
            logger.error("CRL: publishing CRL #%d failed: %s", number, e)
            self._audit('FULL_CRL_PUBLISHING', subject, 'Failure',
                        CRLnum=str(number),
                        IssuingPoint=constants.MASTER_CRL_ID,
                        Info=str(e)[:256])
        else:
            if result.published_path is not None:
                self._audit('FULL_CRL_PUBLISHING', subject, 'Success',
                            CRLnum=str(number),
                            IssuingPoint=constants.MASTER_CRL_ID,
                            Path=result.published_path)
        return result

    # -- publishing -----------------------------------------------------------

    def publish(self, crl_der, this_update):
        """Write ``MasterCRL-<yyyyMMdd-HHmmss>.der`` and update the link.

        ``FileBasedPublisher``: the file name carries thisUpdate in
        ``[global] dogtag_timezone`` (``[crl] timestamp = local``, Dogtag
        ``timeStamp=LocalTime``) or UTC; the file is written through
        ``<name>.temp`` and renamed, then ``MasterCRL.<link_extension>``
        is replaced atomically by a symlink to the absolute file path.
        With ``[crl] max_published`` > 0 the oldest files beyond that
        count are removed (Dogtag never prunes).

        :returns: the published path, or None when ``[crl] publish`` is off
        """
        conf = self._config.crl
        if not conf.publish:
            return None
        if not isinstance(crl_der, (bytes, bytearray)) or not crl_der:
            raise errors.CAValueError("crl_der must be non-empty bytes")
        this_update = clock_mod.ensure_aware_utc(this_update)
        directory = os.path.abspath(self._config.paths.publish_dir)
        if not os.path.isdir(directory):
            raise errors.CAError("CRL publish directory %s does not exist"
                                 % directory)
        tz = self._config.timezone if conf.timestamp == 'local' else _UTC
        stamp = this_update.astimezone(tz).strftime(
            constants.CRL_PUBLISH_TIMESTAMP_FORMAT)
        base = os.path.join(directory,
                            constants.CRL_PUBLISH_FILE_PREFIX + stamp)
        path = base + '.der'
        _replace_atomically(path, bytes(crl_der), 0o644,
                            temp_path=base + '.temp')
        if conf.latest_link:
            link = os.path.join(directory, '%s.%s' % (
                constants.CRL_PUBLISH_LINK_NAME, conf.link_extension))
            _replace_symlink(path, link)
            _fsync_dir(directory)
        if conf.max_published:
            self._prune_published(directory, path, conf.max_published)
        logger.info("CRL: published %s", path)
        return path

    @staticmethod
    def _prune_published(directory, keep, max_published):
        files = []
        for name in os.listdir(directory):
            if not _PUBLISHED_RE.fullmatch(name):
                continue
            path = os.path.join(directory, name)
            if path == keep:
                continue
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                continue
            if stat.S_ISREG(info.st_mode):
                files.append((info.st_mtime, name, path))
        files.sort()
        excess = len(files) - (max_published - 1)
        for _mtime, _name, path in files[:max(excess, 0)]:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
                logger.debug("CRL: removed old CRL file %s", path)

    # -- servlet and CLI entry points ---------------------------------------

    def update(self, wait=True, subject=None):
        """``updateCRL`` servlet behaviour (design 9.6.4).

        ``Disabled`` when this host is not the generation master;
        ``inProgress`` while another generation of this host runs;
        ``wait=False`` schedules an immediate run of the worker's CRL job
        and answers ``Scheduled``; ``wait=True`` generates synchronously
        and answers ``Success`` or ``Failure`` (with the error text).

        :returns: :class:`CRLUpdateOutcome`
        """
        try:
            master = self.is_generation_master()
        except errors.StorageError as e:
            logger.error("CRL: cannot read the CRL generation role: %s", e)
            return CRLUpdateOutcome(CRL_UPDATE_FAILURE,
                                    error="Unable to update CRL")
        if not master:
            return CRLUpdateOutcome(CRL_UPDATE_DISABLED)
        if self._locked():
            return CRLUpdateOutcome(CRL_UPDATE_IN_PROGRESS)
        if not wait:
            run_dir = self._config.paths.run_dir
            try:
                os.makedirs(run_dir, mode=0o750, exist_ok=True)
                _replace_atomically(os.path.join(run_dir,
                                                 TRIGGER_FILE_NAME),
                                    b'', 0o600)
            except OSError as e:
                logger.error("CRL: cannot schedule an update: %s", e)
                return CRLUpdateOutcome(CRL_UPDATE_FAILURE,
                                        error="Unable to schedule the CRL "
                                              "update")
            logger.info("CRL: update scheduled")
            return CRLUpdateOutcome(CRL_UPDATE_SCHEDULED)
        start = time.monotonic()
        try:
            result = self.generate(reason='manual', subject=subject)
        except CRLUpdateInProgress:
            return CRLUpdateOutcome(CRL_UPDATE_IN_PROGRESS)
        except CRLGenerationRefused as e:
            return CRLUpdateOutcome(CRL_UPDATE_FAILURE, error=str(e))
        except Exception as e:
            logger.error("CRL: manual update failed: %s", e, exc_info=True)
            return CRLUpdateOutcome(CRL_UPDATE_FAILURE,
                                    error="Unable to update CRL")
        elapsed = int((time.monotonic() - start) * 1000)
        return CRLUpdateOutcome(CRL_UPDATE_SUCCESS, elapsed_ms=elapsed,
                                result=result)

    def update_now(self, wait=True):
        """``updateCRL`` servlet behaviour; returns the crlUpdate value
        (see :meth:`update` for the error details)."""
        return self.update(wait=wait).status

    def take_over(self):
        """Acknowledge a foreign writer after the Dogtag master was
        disabled (R-C2): store the record's values in ``crl.state`` so
        that the next CRL continues from its number."""
        record = self.current()
        if record is None or record.this_update is None:
            logger.info("CRL: no stored CRL, nothing to take over")
            return
        state = self._read_state()
        self._write_state(record.crl_number, self._record_times(record)[0],
                          state.high_water if state is not None else None)
        logger.warning("CRL: took over CRL generation after CRL #%d "
                       "written by %s", record.crl_number,
                       record.modifiers_name)

    def release(self, mark_new_only=False, subject=None, remove_flag=None):
        """Hand the CRL role to a Dogtag server (R-C1 steps 1-3).

        A final CRL is generated, this host's ``crlGenerationMaster`` flag
        is removed (needs a privileged LDAP connection: the root CLI) and
        ``firstUnsaved: -2`` is written with a compare-and-set on the
        final CRL number, so the Dogtag master rebuilds its cache when it
        starts. With *mark_new_only* only ``firstUnsaved: -2`` is written
        (repair).

        The final CRL and the marker must be written through the CA's own
        LDAPI identity (``ipa-ca/<host>``): a later ng master's
        foreign-writer guard (R-C3) accepts the role move by the record's
        ``modifiersName`` (T2-F3). ``ipa-ca crl-release`` therefore runs
        this as ipaca and passes *remove_flag*, which removes the flag
        through root's connection.

        :param remove_flag: ``callable(host)`` that removes the flag
            (default: this runtime's connection)
        :returns: ``{'crl_number', 'this_update', 'flag_removed',
            'marked_new', 'published_path'}``
        :raises CRLGenerationRefused: a newer CRL was written meanwhile
        """
        repo = self._repo
        if mark_new_only:
            record = self.current()
            if record is None:
                raise CRLGenerationRefused("no %s record exists"
                                           % constants.MASTER_CRL_ID)
            repo.mark_new_cache(constants.MASTER_CRL_ID,
                                expected_number=record.crl_number)
            return {'crl_number': record.crl_number,
                    'this_update': self._record_times(record)[0],
                    'flag_removed': False, 'marked_new': True,
                    'published_path': None}
        result = self.generate(reason='release', subject=subject)
        if remove_flag is None:
            self.runtime.repositories.roles.set_crl_generation_master(
                self._host, False)
        else:
            remove_flag(self._host)
        logger.warning("CRL: removed crlGenerationMaster from %s",
                       self._host)
        record = repo.get(constants.MASTER_CRL_ID)
        newer = ("CRL #%d was written after the final CRL #%d; the cache "
                 "marker was not set" % (record.crl_number,
                                         result.crl_number))
        if record.crl_number != result.crl_number or \
                self._record_times(record)[0] != result.this_update:
            raise CRLGenerationRefused(newer)
        try:
            repo.mark_new_cache(constants.MASTER_CRL_ID,
                                expected_number=result.crl_number)
        except errors.ConcurrentModification:
            raise CRLGenerationRefused(newer)
        return {'crl_number': result.crl_number,
                'this_update': result.this_update, 'flag_removed': True,
                'marked_new': True,
                'published_path': result.published_path}

    def verify_published(self):
        """Check that every in-validity host-CA REVOKED record is on the
        current MasterCRL with its reason (R-C1 step 5).

        Records revoked after the CRL's thisUpdate are reported as
        ``pending`` (not an error), entries of certificates expired at
        thisUpdate as ``expired`` (``include_expired_certs`` off).

        Listed serials whose certificate record names another issuer (a
        lightweight sub-CA) are reported as ``other_issuer`` and are not
        an error: Dogtag 11.9's ``RetrieveModificationsTask`` adds
        replicated revocations to MasterCRL regardless of their issuer, so
        a CRL a Dogtag server signed before the CRL takeover can carry them
        (design 18; T3-F6). The ng generator lists the host CA only.

        :returns: ``{'ok', 'crl_number', 'this_update', 'checked',
            'missing', 'reason_mismatch', 'unexpected', 'other_issuer',
            'pending', 'expired', 'unknown'}`` (lists of serial numbers)
        """
        report = {'ok': False, 'crl_number': None, 'this_update': None,
                  'checked': 0, 'missing': [], 'reason_mismatch': [],
                  'unexpected': [], 'other_issuer': [], 'pending': [],
                  'expired': [], 'unknown': []}
        record = self.current()
        if record is None or not record.crl_der:
            report['error'] = "no CRL is stored"
            return report
        try:
            crl = crypto_x509.load_der_x509_crl(record.crl_der)
        except ValueError as e:
            report['error'] = "the stored CRL does not parse: %s" % e
            return report
        this_update = _seconds(crl.last_update_utc
                               if hasattr(crl, 'last_update_utc')
                               else crl.last_update.replace(tzinfo=_UTC))
        report['crl_number'] = record.crl_number
        report['this_update'] = this_update
        listed = {e.serial: e for e in
                  x509_crl.entries_from_crl(record.crl_der)}
        issuer = codec.dn_string(_crl_issuer_der(record.crl_der))
        include_expired = self._config.crl.include_expired_certs
        check_reason = self._config.crl.ext_crl_reason
        seen = set()
        for rec in self.runtime.repositories.certs.iter_revoked(
                issuer, include_expired=True,
                page_size=self._config.crl.page_size):
            seen.add(rec.serial)
            report['checked'] += 1
            expired = rec.status == constants.CERT_STATUS_REVOKED_EXPIRED \
                or rec.not_after <= this_update
            if expired and not include_expired:
                if rec.serial in listed:
                    report['expired'].append(rec.serial)
                continue
            revoked_at = rec.revoked_on or (
                rec.revocation.revocation_date if rec.revocation else None)
            entry = listed.get(rec.serial)
            if entry is None:
                if revoked_at is not None and revoked_at > this_update:
                    report['pending'].append(rec.serial)
                else:
                    report['missing'].append(rec.serial)
                continue
            if check_reason:
                expected = rec.revocation_reason
                if not expected:
                    expected = None
                if entry.reason != expected:
                    report['reason_mismatch'].append(rec.serial)
        for serial in sorted(set(listed) - seen):
            try:
                rec = self.runtime.repositories.certs.get(serial)
            except errors.EntryNotFound:
                report['unknown'].append(serial)
                continue
            if rec.issuer_name and not _same_dn(rec.issuer_name, issuer):
                report['other_issuer'].append(serial)
                continue
            if rec.modified is not None and rec.modified > this_update:
                report['pending'].append(serial)
            else:
                report['unexpected'].append(serial)
        for key in ('missing', 'reason_mismatch', 'unexpected',
                    'other_issuer', 'pending', 'expired', 'unknown'):
            report[key].sort()
        report['ok'] = not (report['missing'] or report['reason_mismatch']
                            or report['unexpected'])
        return report

    def status(self, now=None):
        """Return the CRL state for ``ipa-ca crl-status`` and healthcheck.

        :returns: ``{'crl_number', 'this_update', 'next_update',
            'crl_size', 'last_writer', 'generation_master',
            'foreign_writer' (reason or None), 'stale' (R-C4),
            'published_path'}``
        """
        now = self._now(now)
        record = self.current()
        result = {'crl_number': None, 'this_update': None,
                  'next_update': None, 'crl_size': None,
                  'last_writer': None, 'generation_master': None,
                  'foreign_writer': None, 'stale': None,
                  'published_path': None}
        try:
            result['generation_master'] = self.is_generation_master()
        except errors.StorageError as e:
            logger.warning("CRL: cannot read the role: %s", e)
        if record is not None:
            this_update, next_update = self._record_times(record)
            result.update(
                crl_number=record.crl_number,
                this_update=this_update,
                next_update=next_update,
                crl_size=record.crl_size,
                last_writer=(str(record.modifiers_name)
                             if record.modifiers_name else None),
                foreign_writer=self.check_foreign_writer(record, now),
                stale=(next_update is not None and
                       now > next_update + STALE_AFTER))
        conf = self._config.crl
        link = os.path.join(self._config.paths.publish_dir, '%s.%s' % (
            constants.CRL_PUBLISH_LINK_NAME, conf.link_extension))
        if os.path.islink(link):
            result['published_path'] = os.path.realpath(link)
        return result
