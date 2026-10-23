#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Signed audit log (JSON lines, per-process and per-host signature chains).

Format and events: ``doc/ng/ca-design.md`` section 12, API 19.5.

Every record is one JSON object per line in ``[paths] audit_log``::

    {"ts": "2026-10-23T00:39:19.123Z", "host": "ca1.ipa.test", "pid": 4711,
     "seq": 42, "gseq": 1042, "event": "CERT_REQUEST_PROCESSED",
     "subject": "ipara", "outcome": "Success", "attrs": {...}}

* ``seq`` counts the lines of one process (``AUDIT_LOG_STARTUP`` is
  ``seq`` 1, so a new process run starts a new chain even when the pid is
  reused); ``gseq`` counts the lines of the host across processes,
  restarts and log rotation. ``gseq`` and the global chain anchor live in
  ``[paths] state_dir/audit.state`` (``{"gseq", "last_sig_sha256",
  "inode", "size"}``, 0600) and are updated under ``fcntl.flock`` on the
  log file, inside which the line is appended (``O_APPEND``).
* With ``[audit] signed`` every process appends an ``AUDIT_LOG_SIGNING``
  record after ``sign_every`` records or ``sign_interval`` seconds
  (background timer), on :meth:`AuditLog.flush` and on
  :meth:`AuditLog.close`. Its ``sig`` signs, with ``[audit]
  signing_nickname``, the exact bytes of this process's lines
  ``first_seq..last_seq`` (LF terminated) followed by the ASCII hex
  ``prev_sig_sha256`` (SHA-256 of this process's previous signing line,
  empty at the start of a process) and ``prev_global_sig_sha256`` (SHA-256
  of the previous signing line of any process of the host, from
  ``audit.state``; empty for the first one). Hashes are taken over the
  whole line including its LF.
* Attributes are allow-listed per event (:data:`EVENT_ATTRIBUTES`) and
  must be JSON scalars; long strings are truncated.
* Running as root (the ``ipa-ca`` CLI), new files are handed to the
  ``ipaca`` account (or the owner of their directory) so that the service
  can keep appending.

:func:`verify_log` checks every per-process chain, the global chain of
signing records, ``seq``/``gseq`` contiguity and, with the state file,
that no records were removed at the end. A rotated file starts with the
anchor of the previous one: its first ``gseq`` and the first chain links
refer to the earlier file and are accepted unchecked. Residual risk (also
true for Dogtag): truncating the newest lines together with
``audit.state`` is only detectable with an external copy.

Thread- and multi-process-safe. Owner: W3-ops (implemented by the
integrator after wave 3).
"""

import atexit
import base64
import binascii
import contextlib
import errno
import fcntl
import grp
import hashlib
import hmac
import json
import logging
import math
import os
import pwd
import re
import stat
import sys
import tempfile
import threading
import time
import weakref

from cryptography import x509 as crypto_x509

from ipaserver.ca import __version__
from ipaserver.ca import clock as clock_mod
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.x509 import algorithms
from ipaserver.ca.x509 import verify as x509_verify

logger = logging.getLogger(__name__)

__all__ = [
    'EVENTS', 'EVENT_ATTRIBUTES', 'OUTCOME_SUCCESS', 'OUTCOME_FAILURE',
    'SEVERITY_HIGH', 'SIGNING_EVENT', 'STATE_FILE_NAME', 'AuditLog',
    'verify_log', 'line_digest', 'signing_input',
]

EVENTS = frozenset((
    'AUTH', 'AUTHZ', 'CERT_REQUEST_PROCESSED',
    'CERT_STATUS_CHANGE_REQUEST_PROCESSED', 'PROFILE_CERT_REQUEST',
    'CERT_PROFILE_APPROVAL', 'CONFIG_CERT_PROFILE', 'AUTHORITY_CONFIG',
    'SECURITY_DOMAIN_UPDATE', 'SECURITY_DATA_ARCHIVAL_REQUEST',
    'SECURITY_DATA_RECOVERY_REQUEST', 'KEY_STATUS_CHANGE',
    'FULL_CRL_GENERATION', 'FULL_CRL_PUBLISHING', 'CERT_SIGNING_INFO',
    'OCSP_SIGNING_INFO', 'KEY_GEN_ASYMMETRIC', 'SECURITY_DATA_EXPORT_KEY',
    'SECURITY_DATA_IMPORT_KEY', 'ACME_ACCOUNT', 'ACME_ORDER_FINALIZE',
    'ACME_REVOKE', 'ACME_CONFIG', 'PRUNING', 'AUDIT_LOG_STARTUP',
    'AUDIT_LOG_SHUTDOWN', 'AUDIT_LOG_SIGNING',
))

OUTCOME_SUCCESS = 'Success'
OUTCOME_FAILURE = 'Failure'
SEVERITY_HIGH = 'high'

_COMMON = ('Info', 'ClientAddress')

#: event -> attribute names a caller may pass (allow-list, design 12).
#: Values must be JSON scalars; certificates, CSRs, keys, PINs, passwords,
#: nonces and vault data are never logged. New names are added here by the
#: owner of this module.
EVENT_ATTRIBUTES = {
    'AUTH': frozenset(_COMMON + (
        'AuthMgr', 'AttemptedCred', 'CertSerialNum', 'Reason', 'Route')),
    'AUTHZ': frozenset(_COMMON + ('Route', 'Op', 'RequiredGroups')),
    'CERT_REQUEST_PROCESSED': frozenset(_COMMON + (
        'ReqID', 'CertSerialNum', 'ProfileID', 'AuthorityID', 'SubjectDN',
        'InfoName', 'InfoValue', 'Offline')),
    'CERT_STATUS_CHANGE_REQUEST_PROCESSED': frozenset(_COMMON + (
        'ReqID', 'CertSerialNum', 'RequestType', 'RevokeReasonNum',
        'Endpoint')),
    'PROFILE_CERT_REQUEST': frozenset(_COMMON + (
        'ReqID', 'ProfileID', 'AuthorityID', 'SubjectDN', 'Status')),
    'CERT_PROFILE_APPROVAL': frozenset(_COMMON + ('ProfileID', 'Op')),
    'CONFIG_CERT_PROFILE': frozenset(_COMMON + (
        'ProfileID', 'Op', 'ClassID')),
    'AUTHORITY_CONFIG': frozenset(_COMMON + (
        'AuthorityID', 'Op', 'SubjectDN', 'ParentID', 'Enabled',
        'CertSerialNum')),
    'SECURITY_DOMAIN_UPDATE': frozenset(_COMMON + ('Op', 'HostID')),
    'SECURITY_DATA_ARCHIVAL_REQUEST': frozenset(_COMMON + (
        'ClientKeyID', 'KeyID', 'RequestID', 'DataType', 'AlgorithmOID')),
    'SECURITY_DATA_RECOVERY_REQUEST': frozenset(_COMMON + (
        'ClientKeyID', 'KeyID', 'RequestID', 'WrappingName')),
    'KEY_STATUS_CHANGE': frozenset(_COMMON + (
        'KeyID', 'Nickname', 'OldStatus', 'NewStatus')),
    'FULL_CRL_GENERATION': frozenset(_COMMON + (
        'CRLnum', 'IssuingPoint', 'Entries', 'Reason')),
    'FULL_CRL_PUBLISHING': frozenset(_COMMON + (
        'CRLnum', 'IssuingPoint', 'Path')),
    'CERT_SIGNING_INFO': frozenset(_COMMON + (
        'Nickname', 'SKI', 'CertSerialNum', 'AuthorityID')),
    'OCSP_SIGNING_INFO': frozenset(_COMMON + (
        'Nickname', 'SKI', 'CertSerialNum', 'AuthorityID')),
    'KEY_GEN_ASYMMETRIC': frozenset(_COMMON + (
        'Nickname', 'KeyType', 'KeySize', 'Curve', 'AuthorityID')),
    'SECURITY_DATA_EXPORT_KEY': frozenset(_COMMON + (
        'Nickname', 'Format', 'Peer', 'AuthorityID')),
    'SECURITY_DATA_IMPORT_KEY': frozenset(_COMMON + (
        'Nickname', 'Format', 'Source', 'AuthorityID')),
    'ACME_ACCOUNT': frozenset(_COMMON + ('AccountID', 'Op', 'Status')),
    'ACME_ORDER_FINALIZE': frozenset(_COMMON + (
        'AccountID', 'OrderID', 'CertSerialNum', 'Identifiers')),
    'ACME_REVOKE': frozenset(_COMMON + (
        'AccountID', 'CertSerialNum', 'RevokeReasonNum', 'Authorization')),
    'ACME_CONFIG': frozenset(_COMMON + ('Enabled',)),
    'PRUNING': frozenset(_COMMON + ('Certificates', 'Requests', 'Cutoff')),
    'AUDIT_LOG_STARTUP': frozenset(_COMMON + ('Version', 'Process')),
    'AUDIT_LOG_SHUTDOWN': frozenset(_COMMON + ('Process',)),
    'AUDIT_LOG_SIGNING': frozenset(),
}


#: the internal event of signing records (never passed to log())
SIGNING_EVENT = 'AUDIT_LOG_SIGNING'
#: name of the state file below ``[paths] state_dir``
STATE_FILE_NAME = 'audit.state'
#: hash of the chain links (``prev_sig_sha256``...)
CHAIN_DIGEST = 'sha256'

#: longest attribute string kept (longer values are truncated)
MAX_STRING = 2048
TRUNCATED_MARK = '...[truncated]'
#: longest subject (uid, ``offline:<login>``, ACME account id)
MAX_SUBJECT = 256
#: integers are bounded so that a record stays small
MAX_INT_BITS = 512
#: longest line, writer and verifier
MAX_LINE = 65536
#: unsigned lines a process keeps while the signing key is unavailable
#: (beyond, they leave the chain and audit-verify reports them)
MAX_PENDING_BYTES = 16 * 1024 * 1024
MAX_PENDING_FACTOR = 10
#: bytes read from the end of the log to recover a lost state file
RECOVERY_SCAN = 16 * 1024 * 1024
MAX_STATE_SIZE = 4096
#: verifier bounds
VERIFY_MAX_PENDING = 64 * 1024 * 1024
VERIFY_MAX_MESSAGES = 1000

LOG_MODE = 0o640
STATE_MODE = 0o600
DIR_MODE = 0o750
_OPEN_ATTEMPTS = 5
_HEX64 = re.compile(r'[0-9a-f]{64}\Z')
_SIGNING_FIELDS = ('first_seq', 'last_seq', 'prev_sig_sha256',
                   'prev_global_sig_sha256', 'digest', 'sig_alg', 'sig')


# ---------------------------------------------------------------------------
# Encoding helpers
# ---------------------------------------------------------------------------

def _timestamp(value):
    """``2026-10-23T00:39:19.123Z``."""
    value = clock_mod.ensure_aware_utc(value)
    return '%s.%03dZ' % (value.strftime('%Y-%m-%dT%H:%M:%S'),
                         value.microsecond // 1000)


def _encode(record):
    """One LF-terminated ASCII JSON line (no raw control characters)."""
    try:
        text = json.dumps(record, ensure_ascii=True, allow_nan=False,
                          separators=(', ', ': '))
    except (TypeError, ValueError) as e:
        raise errors.CAValueError("audit record cannot be encoded: %s" % e)
    return text.encode('ascii') + b'\n'


def line_digest(line):
    """SHA-256 (hex) of one log line including its LF."""
    return hashlib.sha256(bytes(line)).hexdigest()


def signing_input(lines, prev_sig, prev_global):
    """The octets a signing record signs: the lines (LF terminated), then
    the ASCII hex of the previous per-process and global signing lines."""
    return b''.join(bytes(line) for line in lines) + \
        prev_sig.encode('ascii') + prev_global.encode('ascii')


def _process_name():
    name = os.path.basename(sys.argv[0]) if sys.argv and sys.argv[0] \
        else ''
    name = re.sub(r'[^\w.@:-]', '_', name)[:64]
    return name or 'python'


def _scalar(name, value):
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value.bit_length() > MAX_INT_BITS:
            raise errors.CAValueError("audit attribute %s is too large"
                                      % name)
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise errors.CAValueError("audit attribute %s is not finite"
                                      % name)
        return value
    if isinstance(value, str):
        if len(value) > MAX_STRING:
            return value[:MAX_STRING] + TRUNCATED_MARK
        return value
    raise errors.CAValueError("audit attribute %s is not a JSON scalar "
                              "(%s)" % (name, type(value).__name__))


def _validate(event, subject, outcome, severity, attrs):
    """Check one record; returns the attributes (sorted, bounded)."""
    if not isinstance(event, str) or event not in EVENTS or \
            event == SIGNING_EVENT:
        raise errors.CAValueError("unknown audit event %r" % (event,))
    if not isinstance(subject, str) or not subject or \
            len(subject) > MAX_SUBJECT:
        raise errors.CAValueError("audit subject must be a string of 1 to "
                                  "%d characters" % MAX_SUBJECT)
    if outcome not in (OUTCOME_SUCCESS, OUTCOME_FAILURE):
        raise errors.CAValueError("audit outcome must be %s or %s"
                                  % (OUTCOME_SUCCESS, OUTCOME_FAILURE))
    if severity is not None and severity != SEVERITY_HIGH:
        raise errors.CAValueError("audit severity must be None or %r"
                                  % SEVERITY_HIGH)
    allowed = EVENT_ATTRIBUTES[event]
    result = {}
    for name in sorted(attrs):
        if name not in allowed:
            raise errors.CAValueError("attribute %s is not allowed for "
                                      "audit event %s" % (name, event))
        result[name] = _scalar(name, attrs[name])
    return result


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

def _service_owner(directory):
    """``(uid, gid)`` for files written by root: the ``ipaca`` account,
    else the owner of *directory*."""
    try:
        return (pwd.getpwnam(constants.IPA_CA_UNIX_USER).pw_uid,
                grp.getgrnam(constants.IPA_CA_UNIX_GROUP).gr_gid)
    except KeyError:
        info = os.stat(directory)
        return info.st_uid, info.st_gid


def _fix_owner(fd, directory):
    """Running as root: hand the file to the service account so that
    ``ipa-ca.service`` can keep writing it (design 19.5)."""
    if os.geteuid() != 0:
        return
    uid, gid = _service_owner(directory)
    info = os.fstat(fd)
    if (info.st_uid, info.st_gid) != (uid, gid):
        os.fchown(fd, uid, gid)


def _ensure_dir(path):
    if os.path.isdir(path):
        return
    parent = os.path.dirname(path.rstrip(os.sep)) or os.sep
    os.makedirs(path, mode=DIR_MODE, exist_ok=True)
    if os.geteuid() == 0:
        uid, gid = _service_owner(parent)
        os.chown(path, uid, gid, follow_symlinks=False)


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError(errno.EIO, "short write")
        view = view[written:]


def _os_error(e):
    return e.strerror or str(e)


class _State:
    """Content of ``audit.state``."""

    __slots__ = ('gseq', 'last_sig', 'inode', 'size')

    def __init__(self, gseq=0, last_sig='', inode=None, size=0):
        self.gseq = gseq
        self.last_sig = last_sig
        self.inode = inode
        self.size = size

    def to_bytes(self):
        """Serialized state (one JSON line)."""
        return json.dumps({'gseq': self.gseq,
                           'last_sig_sha256': self.last_sig,
                           'inode': self.inode, 'size': self.size},
                          sort_keys=True).encode('ascii') + b'\n'

    @classmethod
    def from_bytes(cls, data):
        """Parse and validate; ``ValueError`` when invalid."""
        obj = json.loads(data.decode('ascii'))
        if not isinstance(obj, dict):
            raise ValueError("not an object")
        gseq = obj.get('gseq')
        last = obj.get('last_sig_sha256', '')
        inode = obj.get('inode')
        size = obj.get('size', 0)
        if isinstance(gseq, bool) or not isinstance(gseq, int) or gseq < 0:
            raise ValueError("invalid gseq")
        if not isinstance(last, str) or (last and not _HEX64.match(last)):
            raise ValueError("invalid last_sig_sha256")
        for value in (inode, size):
            if value is not None and (isinstance(value, bool) or
                                      not isinstance(value, int) or
                                      value < 0):
                raise ValueError("invalid inode or size")
        return cls(gseq, last, inode, size or 0)


def read_state(path):
    """Read ``audit.state``; None when it does not exist.

    :raises CAError: unreadable or invalid state file
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise errors.CAError("cannot read the audit state %s: %s"
                             % (path, _os_error(e)))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise errors.CAError("%s is not a regular file" % path)
        data = os.read(fd, MAX_STATE_SIZE + 1)
    except OSError as e:
        raise errors.CAError("cannot read the audit state %s: %s"
                             % (path, _os_error(e)))
    finally:
        os.close(fd)
    try:
        if len(data) > MAX_STATE_SIZE:
            raise ValueError("too large")
        return _State.from_bytes(data)
    except (ValueError, UnicodeDecodeError) as e:
        raise errors.CAError("%s is not a valid audit state file (%s)"
                             % (path, e))


def _scan_tail(fd, start, end):
    """``(highest gseq, digest of the last signing line or None)`` of the
    complete lines between *start* and *end* (at most
    :data:`RECOVERY_SCAN` bytes from the end)."""
    partial = False
    if end - start > RECOVERY_SCAN:
        start = end - RECOVERY_SCAN
        partial = True
    chunks = []
    offset = start
    while offset < end:
        data = os.pread(fd, min(1 << 20, end - offset), offset)
        if not data:
            break
        chunks.append(data)
        offset += len(data)
    lines = b''.join(chunks).split(b'\n')
    if partial and lines:
        lines = lines[1:]
    gseq = 0
    last_sig = None
    for line in lines[:-1]:
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        value = record.get('gseq')
        if isinstance(value, int) and not isinstance(value, bool):
            gseq = max(gseq, value)
        if record.get('event') == SIGNING_EVENT:
            last_sig = line_digest(line + b'\n')
    return gseq, last_sig


class _Locked:
    """The log file while this process holds its lock."""

    __slots__ = ('fd', 'size', 'state')

    def __init__(self, fd, size, state):
        self.fd = fd
        self.size = size
        self.state = state


class _Process:
    """Per-process chain state (reset after ``fork()``)."""

    __slots__ = ('pid', 'seq', 'pending', 'pending_bytes', 'prev_sig',
                 'pending_since', 'retry_at')

    def __init__(self, pid):
        self.pid = pid
        self.seq = 0
        self.pending = []
        self.pending_bytes = 0
        self.prev_sig = ''
        self.pending_since = None
        self.retry_at = 0.0


# ---------------------------------------------------------------------------
# Process exit
# ---------------------------------------------------------------------------

_LIVE = weakref.WeakSet()
_LIVE_LOCK = threading.Lock()
_HOOKS = []


def _after_fork_in_child():
    """A forked child never closes (signs for) the parent's logs."""
    global _LIVE, _LIVE_LOCK
    _LIVE = weakref.WeakSet()
    _LIVE_LOCK = threading.Lock()


def _register(audit_log):
    with _LIVE_LOCK:
        if not _HOOKS:
            atexit.register(_close_all)
            if hasattr(os, 'register_at_fork'):
                os.register_at_fork(after_in_child=_after_fork_in_child)
            _HOOKS.append(True)
        _LIVE.add(audit_log)


def _unregister(audit_log):
    with _LIVE_LOCK:
        _LIVE.discard(audit_log)


def _close_all():
    """Sign and close the logs of this process at interpreter exit
    (mod_wsgi daemons are never closed explicitly)."""
    with _LIVE_LOCK:
        logs = list(_LIVE)
    for audit_log in logs:
        try:
            audit_log.close()
        except Exception as e:
            logger.error("audit: closing at exit failed: %s", e)


def _timer_loop(ref, stop):
    while True:
        audit_log = ref()
        if audit_log is None:
            return
        try:
            delay = audit_log._timer_tick()
        except Exception as e:
            logger.error("audit: signing timer failed: %s", e)
            delay = 60.0
        del audit_log
        if delay is None or stop.wait(delay):
            return


# ---------------------------------------------------------------------------
# Writer
# ---------------------------------------------------------------------------

class AuditLog:
    """Append-only signed audit log.

    :param config: :class:`ipaserver.ca.config.CAConfig`
    :param token: token holding the audit signing key, a callable
        returning it (opened on the first signature), or None
    :param clock: :class:`ipaserver.ca.clock.Clock` (record timestamps)
    :param monotonic: ``callable() -> float`` for the signing interval
        (tests; default :func:`time.monotonic`)
    :param timer: sign pending records in a background thread when
        ``sign_interval`` elapses (default True)
    """

    def __init__(self, config, token=None, clock=None, monotonic=None,
                 timer=True):
        if config is None:
            raise errors.CAValueError("AuditLog requires a configuration")
        section = config.audit
        self.config = config
        self.token = token
        self.clock = clock or clock_mod.DEFAULT_CLOCK
        self.enabled = bool(section.enabled)
        self.signed = bool(section.signed)
        self.nickname = section.signing_nickname
        self.sign_every = int(section.sign_every)
        self.sign_interval = float(section.sign_interval)
        self.path = config.paths.audit_log
        self.state_path = os.path.join(config.paths.state_dir,
                                       STATE_FILE_NAME)
        self.host = config.general.host
        self.process_name = _process_name()
        self._monotonic = monotonic or time.monotonic
        self._use_timer = bool(timer)
        self._lock = threading.RLock()
        self._proc = None
        self._timer = None
        self._closed = False
        _register(self)

    # -- public API ----------------------------------------------------------

    def log(self, event, subject, outcome, severity=None, **attrs):
        """Append one record.

        :param severity: None or :data:`SEVERITY_HIGH`
        :raises CAValueError: unknown event, or an attribute that is not in
            :data:`EVENT_ATTRIBUTES` for it, or a non-scalar value
        :raises CAError: when the record cannot be written
        """
        attrs = _validate(event, subject, outcome, severity, attrs)
        if not self.enabled:
            return
        with self._lock:
            if self._closed:
                raise errors.CAError("the audit log is closed")
            proc = self._process()
            self._append(proc, event, subject, outcome, severity, attrs)
            if self.signed:
                if self._sign_due(proc):
                    self._sign(proc, strict=False)
                if proc.pending:
                    self._ensure_timer()

    def flush(self):
        """Write a signing record for pending lines.

        :raises CAError: when the records cannot be signed
        """
        with self._lock:
            proc = self._proc
            if self._closed or not (self.enabled and self.signed) or \
                    proc is None or proc.pid != os.getpid():
                return
            self._sign(proc, strict=True)

    def close(self):
        """Write ``AUDIT_LOG_SHUTDOWN`` and the final signing record of this
        process, stop the timer (idempotent; never raises)."""
        timer = None
        with self._lock:
            if self._closed:
                return
            try:
                proc = self._proc
                if self.enabled and proc is not None and \
                        proc.pid == os.getpid():
                    try:
                        self._append(proc, 'AUDIT_LOG_SHUTDOWN', 'system',
                                     OUTCOME_SUCCESS, None,
                                     {'Process': self.process_name})
                    except errors.CAError as e:
                        logger.error("audit: %s", e)
                    if self.signed:
                        self._sign(proc, strict=False)
            finally:
                self._closed = True
                timer, self._timer = self._timer, None
        _unregister(self)
        if timer is not None and timer[0] == os.getpid():
            timer[2].set()
            if timer[1] is not threading.current_thread():
                timer[1].join(5)

    @property
    def closed(self):
        """True after :meth:`close`."""
        return self._closed

    # -- records -------------------------------------------------------------

    def _process(self):
        pid = os.getpid()
        proc = self._proc
        if proc is not None and proc.pid == pid:
            return proc
        if proc is not None:
            # forked child: the parent's chain, pending lines and timer
            # belong to the parent
            self._timer = None
        proc = _Process(pid)
        self._append(proc, 'AUDIT_LOG_STARTUP', 'system', OUTCOME_SUCCESS,
                     None, {'Version': __version__,
                            'Process': self.process_name})
        self._proc = proc
        return proc

    def _append(self, proc, event, subject, outcome, severity, attrs):
        seq = proc.seq + 1
        ts = _timestamp(self.clock.now())
        line = None
        try:
            with self._locked() as locked:
                gseq = locked.state.gseq + 1
                record = {'ts': ts, 'host': self.host, 'pid': proc.pid,
                          'seq': seq, 'gseq': gseq, 'event': event,
                          'subject': subject, 'outcome': outcome,
                          'attrs': attrs}
                if severity is not None:
                    record['severity'] = severity
                data = _encode(record)
                if len(data) > MAX_LINE:
                    raise errors.CAValueError("audit record of %d bytes is "
                                              "too large" % len(data))
                self._write(locked, data)
                line = data
                locked.state.gseq = gseq
                self._save_state(locked, durable=False)
        except OSError as e:
            if line is None:
                logger.error("audit: cannot write %s: %s", self.path,
                             _os_error(e))
                raise errors.CAError("cannot write the audit log: %s"
                                     % _os_error(e))
            logger.error("audit: cannot update %s: %s", self.state_path,
                         _os_error(e))
        except errors.CAValueError:
            raise
        except errors.CAError as e:
            if line is None:
                logger.error("audit: %s", e)
                raise
            logger.error("audit: %s", e)
        proc.seq = seq
        if not proc.pending:
            proc.pending_since = self._monotonic()
        proc.pending.append((seq, line))
        proc.pending_bytes += len(line)

    # -- signing --------------------------------------------------------------

    def _sign_due(self, proc):
        if not proc.pending:
            return False
        now = self._monotonic()
        if now < proc.retry_at:
            return False
        return (len(proc.pending) >= self.sign_every or
                proc.pending_bytes >= MAX_PENDING_BYTES or
                now - proc.pending_since >= self.sign_interval)

    def _get_token(self):
        token = self.token
        if callable(token):
            token = token()
        if token is None:
            raise errors.TokenNotReady("no token holds the audit signing "
                                       "key")
        return token

    def _signer(self):
        token = self._get_token()
        cert = token.get_certificate(self.nickname)
        public_key = crypto_x509.load_der_x509_certificate(
            bytes(cert)).public_key()
        algorithm = algorithms.select_signing_algorithm(
            public_key, configured=self.config.ca.signing_algorithm)
        return token.signer(self.nickname, algorithm.name), algorithm

    def _sign(self, proc, strict):
        """Append the signing record of the pending lines; True on
        success."""
        if not proc.pending:
            return True
        try:
            signer, algorithm = self._signer()
        except Exception as e:
            return self._sign_failed(proc, e, strict)
        lines = [line for _seq, line in proc.pending]
        first_seq = proc.pending[0][0]
        last_seq = proc.pending[-1][0]
        seq = proc.seq + 1
        line = None
        try:
            with self._locked() as locked:
                prev_global = locked.state.last_sig
                signature = signer.sign(
                    signing_input(lines, proc.prev_sig, prev_global))
                gseq = locked.state.gseq + 1
                data = _encode({
                    'event': SIGNING_EVENT, 'host': self.host,
                    'pid': proc.pid, 'seq': seq, 'gseq': gseq,
                    'ts': _timestamp(self.clock.now()),
                    'first_seq': first_seq, 'last_seq': last_seq,
                    'prev_sig_sha256': proc.prev_sig,
                    'prev_global_sig_sha256': prev_global,
                    'digest': CHAIN_DIGEST, 'sig_alg': algorithm.name,
                    'sig': base64.b64encode(signature).decode('ascii')})
                self._write(locked, data)
                line = data
                os.fsync(locked.fd)
                locked.state.gseq = gseq
                locked.state.last_sig = line_digest(line)
                self._save_state(locked, durable=True)
        except Exception as e:
            if line is None:
                return self._sign_failed(proc, e, strict)
            logger.error("audit: cannot update %s after signing: %s",
                         self.state_path, e)
        proc.seq = seq
        proc.prev_sig = line_digest(line)
        proc.pending = []
        proc.pending_bytes = 0
        proc.pending_since = None
        proc.retry_at = 0.0
        return True

    def _sign_failed(self, proc, exc, strict):
        logger.error("audit: cannot sign %d records of %s: %s",
                     len(proc.pending), self.path, exc)
        if len(proc.pending) >= self.sign_every * MAX_PENDING_FACTOR or \
                proc.pending_bytes >= MAX_PENDING_BYTES:
            logger.error("audit: records seq %d..%d stay unsigned (the "
                         "signing key is unavailable)", proc.pending[0][0],
                         proc.pending[-1][0])
            proc.pending = []
            proc.pending_bytes = 0
            proc.pending_since = None
        proc.retry_at = self._monotonic() + max(1.0, min(self.sign_interval,
                                                         60.0))
        if strict:
            raise errors.CAError("cannot sign the audit log: %s" % exc)
        return False

    def _ensure_timer(self):
        if not self._use_timer:
            return
        pid = os.getpid()
        timer = self._timer
        if timer is not None and timer[0] == pid and timer[1].is_alive():
            return
        stop = threading.Event()
        thread = threading.Thread(target=_timer_loop,
                                  args=(weakref.ref(self), stop),
                                  name='ipa-ca-audit-signer', daemon=True)
        self._timer = (pid, thread, stop)
        thread.start()

    def _timer_tick(self):
        """Sign when the oldest pending record is ``sign_interval`` old;
        returns the delay until the next check or None to stop."""
        with self._lock:
            proc = self._proc
            if self._closed or proc is None or proc.pid != os.getpid():
                return None
            if self._sign_due(proc):
                self._sign(proc, strict=False)
            if not proc.pending:
                return self.sign_interval
            now = self._monotonic()
            due = max(proc.pending_since + self.sign_interval,
                      proc.retry_at)
            return min(max(due - now, 0.5), self.sign_interval)

    # -- files ----------------------------------------------------------------

    @contextlib.contextmanager
    def _locked(self):
        """Open the log, take ``flock`` and load the state."""
        directory = os.path.dirname(self.path) or '.'
        _ensure_dir(directory)
        flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC | \
            os.O_NOFOLLOW
        for _attempt in range(_OPEN_ATTEMPTS):
            fd = os.open(self.path, flags, LOG_MODE)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise errors.CAError("%s is not a regular file"
                                         % self.path)
                try:
                    current = os.stat(self.path, follow_symlinks=False)
                except FileNotFoundError:
                    current = None
                if current is None or (current.st_dev, current.st_ino) != \
                        (info.st_dev, info.st_ino):
                    # rotated between open() and flock()
                    continue
                _fix_owner(fd, directory)
                state = self._load_state(fd, info)
                yield _Locked(fd, info.st_size, state)
                return
            finally:
                os.close(fd)
        raise errors.CAError("the audit log %s keeps being replaced"
                             % self.path)

    def _load_state(self, fd, info):
        try:
            state = read_state(self.state_path)
        except errors.CAError as e:
            logger.error("audit: %s; recovering from the log", e)
            state = None
        if state is None:
            gseq, last_sig = (_scan_tail(fd, 0, info.st_size)
                              if info.st_size else (0, None))
            if info.st_size:
                logger.warning("audit: %s is missing; continuing at gseq %d "
                               "from %s", self.state_path, gseq + 1,
                               self.path)
            state = _State(gseq, last_sig or '', info.st_ino, info.st_size)
        elif state.inode == info.st_ino:
            if info.st_size > state.size:
                gseq, last_sig = _scan_tail(fd, state.size, info.st_size)
                if gseq > state.gseq:
                    logger.warning("audit: %s has records after the last "
                                   "state update (interrupted writer); "
                                   "continuing at gseq %d", self.path,
                                   gseq + 1)
                    state.gseq = gseq
                    if last_sig:
                        state.last_sig = last_sig
            elif info.st_size < state.size:
                logger.warning("audit: %s is shorter than recorded "
                               "(truncated by rotation?); continuing at "
                               "gseq %d", self.path, state.gseq + 1)
        state.inode = info.st_ino
        state.size = info.st_size
        return state

    @staticmethod
    def _write(locked, data):
        if locked.size and os.pread(locked.fd, 1, locked.size - 1) != b'\n':
            # an interrupted writer left a partial line: terminate it
            data = b'\n' + data
        _write_all(locked.fd, data)
        locked.size += len(data)
        locked.state.size = locked.size

    def _save_state(self, locked, durable):
        directory = os.path.dirname(self.state_path) or '.'
        _ensure_dir(directory)
        fd, tmp = tempfile.mkstemp(prefix='.audit.state.', dir=directory)
        try:
            os.fchmod(fd, STATE_MODE)
            _fix_owner(fd, directory)
            _write_all(fd, locked.state.to_bytes())
            if durable:
                os.fsync(fd)
            os.close(fd)
            fd = -1
            os.replace(tmp, self.state_path)
            tmp = None
        finally:
            if fd >= 0:
                os.close(fd)
            if tmp is not None:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)

    def __repr__(self):
        return 'AuditLog(%r, enabled=%s, signed=%s)' % (
            self.path, self.enabled, self.signed)


# ---------------------------------------------------------------------------
# Verifier
# ---------------------------------------------------------------------------

class _Report:
    def __init__(self):
        self.data = {'chains': 0, 'records': 0, 'signatures': 0,
                     'unsigned': 0, 'gseq_gaps': [], 'errors': [],
                     'warnings': []}

    def _add(self, key, message):
        items = self.data[key]
        if len(items) < VERIFY_MAX_MESSAGES:
            items.append(message)
        elif len(items) == VERIFY_MAX_MESSAGES:
            items.append('... further %s omitted' % key)

    def error(self, message):
        self._add('errors', message)

    def warning(self, message):
        self._add('warnings', message)

    def gap(self, after, following):
        self._add('gseq_gaps', [after, following])


class _Chain:
    __slots__ = ('pid', 'last_seq', 'pending', 'pending_bytes', 'prev_sig',
                 'started', 'signed')

    def __init__(self, pid, started):
        self.pid = pid
        self.last_seq = 0
        self.pending = []
        self.pending_bytes = 0
        self.prev_sig = None
        self.started = started
        self.signed = False


class _Host:
    __slots__ = ('first_gseq', 'last_gseq', 'last_sig')

    def __init__(self, gseq):
        self.first_gseq = gseq
        self.last_gseq = None
        self.last_sig = None


def _positive_int(record, name):
    value = record.get(name)
    return (isinstance(value, int) and not isinstance(value, bool) and
            value > 0)


def _check_record(record):
    """Return an error text for a malformed record, else None."""
    for name in ('pid', 'seq', 'gseq'):
        if not _positive_int(record, name):
            return "invalid %s" % name
    for name in ('ts', 'host', 'event'):
        if not isinstance(record.get(name), str):
            return "invalid %s" % name
    if record['event'] == SIGNING_EVENT:
        for name in ('first_seq', 'last_seq'):
            if not _positive_int(record, name):
                return "invalid %s" % name
        for name in ('prev_sig_sha256', 'prev_global_sig_sha256'):
            value = record.get(name)
            if not isinstance(value, str) or (value and
                                              not _HEX64.match(value)):
                return "invalid %s" % name
        if record.get('digest') != CHAIN_DIGEST:
            return "unsupported digest"
        if not isinstance(record.get('sig_alg'), str) or \
                not isinstance(record.get('sig'), str):
            return "invalid signature fields"
        return None
    if record['event'] not in EVENTS:
        return "unknown event"
    if not isinstance(record.get('subject'), str) or \
            record.get('outcome') not in (OUTCOME_SUCCESS, OUTCOME_FAILURE) \
            or not isinstance(record.get('attrs'), dict):
        return "invalid subject, outcome or attrs"
    return None


class _Verifier:
    def __init__(self, public_key):
        self.public_key = public_key
        self.report = _Report()
        self.chains = {}
        self.hosts = {}
        self.last_host = None

    def finish_chain(self, chain, superseded):
        if not chain.pending:
            return
        self.report.data['unsigned'] += len(chain.pending)
        self.report.warning(
            "pid %d: records seq %d..%d are not signed%s"
            % (chain.pid, chain.pending[0][0], chain.pending[-1][0],
               ' (the process ended before signing them)' if superseded
               else ' yet'))
        chain.pending = []
        chain.pending_bytes = 0

    def line(self, lineno, line, record):
        problem = _check_record(record)
        if problem:
            self.report.error("line %d: %s" % (lineno, problem))
            return
        host_name, pid = record['host'], record['pid']
        seq, gseq = record['seq'], record['gseq']
        host = self.hosts.get(host_name)
        if host is None:
            host = self.hosts[host_name] = _Host(gseq)
        elif gseq == host.last_gseq + 1:
            pass
        elif gseq > host.last_gseq + 1:
            self.report.gap(host.last_gseq, gseq)
        else:
            self.report.error("line %d: gseq %d after %d (duplicate or "
                              "reordered record)"
                              % (lineno, gseq, host.last_gseq))
        if host.last_gseq is None or gseq > host.last_gseq:
            host.last_gseq = gseq
        self.last_host = host_name
        key = (host_name, pid)
        chain = self.chains.get(key)
        if chain is None or seq == 1:
            if chain is not None:
                self.finish_chain(chain, superseded=True)
            chain = self.chains[key] = _Chain(pid, seq == 1)
            self.report.data['chains'] += 1
        elif seq != chain.last_seq + 1:
            self.report.error("line %d: pid %d seq %d follows %d"
                              % (lineno, pid, seq, chain.last_seq))
        chain.last_seq = seq
        if record['event'] == SIGNING_EVENT:
            self.signing(lineno, line, record, chain, host)
            return
        chain.pending.append((seq, line))
        chain.pending_bytes += len(line)
        if chain.pending_bytes > VERIFY_MAX_PENDING:
            self.report.error("pid %d: more than %d bytes of unsigned "
                              "records" % (pid, VERIFY_MAX_PENDING))
            chain.pending = []
            chain.pending_bytes = 0

    def signing(self, lineno, line, record, chain, host):
        first, last = record['first_seq'], record['last_seq']
        digest = line_digest(line)
        before = [s for s, _l in chain.pending if s < first]
        covered = [(s, l) for s, l in chain.pending if first <= s <= last]
        after = [s for s, _l in chain.pending if s > last]
        if before:
            self.report.error("pid %d: records seq %d..%d are not covered "
                              "by a signature" % (chain.pid, before[0],
                                                  before[-1]))
        if after or last >= record['seq'] or first > last:
            self.report.error("line %d: signing range %d..%d does not fit "
                              "the records of pid %d"
                              % (lineno, first, last, chain.pid))
        complete = [s for s, _l in covered] == list(range(first, last + 1))
        if not complete:
            if chain.started or chain.signed:
                self.report.error("line %d: records seq %d..%d of pid %d "
                                  "are missing" % (lineno, first, last,
                                                   chain.pid))
            else:
                self.report.warning("line %d: the signature of pid %d "
                                    "covers records of an earlier file"
                                    % (lineno, chain.pid))
        else:
            self.check_links(lineno, record, chain, host)
            try:
                signature = base64.b64decode(record['sig'], validate=True)
                x509_verify.verify_signature(
                    self.public_key, signature,
                    signing_input([l for _s, l in covered],
                                  record['prev_sig_sha256'],
                                  record['prev_global_sig_sha256']),
                    record['sig_alg'])
            except (binascii.Error, ValueError, errors.CAError) as e:
                self.report.error("line %d: signature of pid %d records "
                                  "%d..%d does not verify (%s)"
                                  % (lineno, chain.pid, first, last, e))
            else:
                self.report.data['signatures'] += 1
        chain.pending = [(s, l) for s, l in chain.pending if s > last]
        chain.pending_bytes = sum(len(l) for _s, l in chain.pending)
        chain.prev_sig = digest
        chain.signed = True
        host.last_sig = digest

    def check_links(self, lineno, record, chain, host):
        prev = record['prev_sig_sha256']
        if chain.signed:
            if not hmac.compare_digest(prev, chain.prev_sig):
                self.report.error("line %d: the signature chain of pid %d "
                                  "is broken" % (lineno, chain.pid))
        elif chain.started and prev:
            self.report.error("line %d: the first signature of pid %d does "
                              "not start a chain" % (lineno, chain.pid))
        prev_global = record['prev_global_sig_sha256']
        if host.last_sig is not None:
            if not hmac.compare_digest(prev_global, host.last_sig):
                self.report.error("line %d: the global signature chain is "
                                  "broken" % lineno)
        elif host.first_gseq == 1 and prev_global:
            self.report.error("line %d: the first signature of the log "
                              "refers to an earlier one" % lineno)

    def check_state(self, state, inode):
        host = self.hosts.get(self.last_host) if self.last_host else None
        last = host.last_gseq if host is not None else 0
        if state.inode == inode:
            if state.gseq > last:
                self.report.error("records were removed from the end of the "
                                  "log (audit.state gseq %d, the log ends "
                                  "at %d)" % (state.gseq, last))
            elif state.gseq < last:
                self.report.warning("the log has records after the audit "
                                    "state (gseq %d < %d, interrupted "
                                    "writer)" % (state.gseq, last))
            elif host is not None and host.last_sig is not None and \
                    state.last_sig and \
                    not hmac.compare_digest(state.last_sig, host.last_sig):
                self.report.error("the last signing record does not match "
                                  "audit.state")
        elif state.gseq < last:
            self.report.error("audit.state (gseq %d) is behind this log "
                              "(gseq %d)" % (state.gseq, last))


def verify_log(path, certificate_der, state_path=None):
    """Verify a log file; returns a report dict.

    Checks every per-process chain, the per-host chain of signing records
    and ``gseq`` contiguity: ``{'chains', 'records', 'gseq_gaps',
    'errors'}`` plus ``signatures`` (verified signing records),
    ``unsigned`` (records not signed yet or never) and ``warnings``. The
    log is intact when ``errors`` and ``gseq_gaps`` are empty.

    :param certificate_der: the audit signing certificate (DER)
    :param state_path: ``audit.state`` of the host that writes *path*
        (detects records removed at the end)
    :raises CAValueError: invalid certificate
    :raises CAError: unreadable log file
    """
    if not isinstance(certificate_der, (bytes, bytearray, memoryview)):
        raise errors.CAValueError("the audit signing certificate must be "
                                  "DER bytes")
    try:
        cert = crypto_x509.load_der_x509_certificate(bytes(certificate_der))
    except ValueError as e:
        raise errors.CAValueError("invalid audit signing certificate: %s"
                                  % e)
    verifier = _Verifier(cert.public_key())
    report = verifier.report
    try:
        f = open(path, 'rb')
    except OSError as e:
        raise errors.CAError("cannot read %s: %s" % (path, _os_error(e)))
    with f:
        inode = os.fstat(f.fileno()).st_ino
        lineno = 0
        while True:
            line = f.readline(MAX_LINE + 1)
            if not line:
                break
            lineno += 1
            if not line.endswith(b'\n'):
                if len(line) <= MAX_LINE:
                    report.error("line %d: incomplete last line" % lineno)
                    break
                report.error("line %d: longer than %d bytes"
                             % (lineno, MAX_LINE))
                while line and not line.endswith(b'\n'):
                    line = f.readline(MAX_LINE + 1)
                continue
            report.data['records'] += 1
            try:
                record = json.loads(line)
            except ValueError:
                report.error("line %d: not a JSON record" % lineno)
                continue
            if not isinstance(record, dict):
                report.error("line %d: not a JSON object" % lineno)
                continue
            verifier.line(lineno, line, record)
    for chain in verifier.chains.values():
        verifier.finish_chain(chain, superseded=False)
    if state_path is not None:
        try:
            state = read_state(state_path)
        except errors.CAError as e:
            report.error(str(e))
        else:
            if state is None:
                report.warning("no audit state file %s" % state_path)
            else:
                verifier.check_state(state, inode)
    return report.data
