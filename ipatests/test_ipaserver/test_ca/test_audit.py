#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.audit` (signed audit log, design 12, 19.5)."""

import base64
import json
import os
import pwd
import stat
import time

import pytest

from ipaserver.ca import audit
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca import runtime as runtime_mod
from ipaserver.ca.token.softtoken import SoftToken
from ipaserver.ca.x509 import algorithms
from ipaserver.ca.x509 import verify as x509_verify

AUDIT_NICK = constants.CA_AUDIT_SIGNING_NICKNAME


class FakeMonotonic:
    """Monotonic clock moved by the test."""

    def __init__(self):
        self.value = 1000.0

    def __call__(self):
        return self.value


@pytest.fixture
def audit_keypair(ca_keypair_factory):
    return ca_keypair_factory(subject='CN=CA Audit,O=IPA.TEST',
                              nickname=AUDIT_NICK)


@pytest.fixture
def audit_token(audit_keypair):
    return SoftToken.from_keys({
        AUDIT_NICK: (audit_keypair.private_key, audit_keypair.der)})


@pytest.fixture
def make_log(ca_config_factory, audit_token, fixed_clock):
    """``make(sign_every=3, token=<audit token>, **audit_settings)``."""
    created = []

    def make(sign_every=3, token=audit_token, timer=False, monotonic=None,
             **settings):
        values = {'sign_every': str(sign_every), 'sign_interval': '60'}
        values.update({k: str(v) for k, v in settings.items()})
        config = ca_config_factory({'audit': values})
        log = audit.AuditLog(config, token=token, clock=fixed_clock,
                             monotonic=monotonic or FakeMonotonic(),
                             timer=timer)
        created.append(log)
        return log

    yield make
    for log in created:
        log.close()


def read_records(path):
    with open(path, 'rb') as f:
        return [json.loads(line) for line in f]


def read_lines(path):
    with open(path, 'rb') as f:
        return f.read().splitlines(keepends=True)


def write_lines(path, lines):
    with open(path, 'wb') as f:
        f.write(b''.join(lines))


def verify(log, keypair, state=True):
    return audit.verify_log(log.path, keypair.der,
                            state_path=log.state_path if state else None)


def assert_intact(report):
    assert report['errors'] == [], report
    assert report['gseq_gaps'] == [], report


# -- tables and validation ---------------------------------------------------

def test_event_tables_cover_every_event():
    assert set(audit.EVENT_ATTRIBUTES) == set(audit.EVENTS)
    assert audit.SIGNING_EVENT in audit.EVENTS
    for names in audit.EVENT_ATTRIBUTES.values():
        assert isinstance(names, frozenset)


@pytest.mark.parametrize('args, kwargs', [
    (('NO_SUCH_EVENT', 'ipara', 'Success'), {}),
    (('AUDIT_LOG_SIGNING', 'ipara', 'Success'), {}),
    (('AUTH', 'ipara', 'Success'), {'Password': 'secret'}),
    (('AUTH', 'ipara', 'Success'), {'Reason': ['not', 'scalar']}),
    (('AUTH', 'ipara', 'Success'), {'Reason': b'bytes'}),
    (('AUTH', 'ipara', 'Success'), {'Reason': float('nan')}),
    (('AUTH', 'ipara', 'Success'), {'CertSerialNum': 1 << 600}),
    (('AUTH', 'ipara', 'maybe'), {}),
    (('AUTH', '', 'Success'), {}),
    (('AUTH', 'x' * 257, 'Success'), {}),
    (('AUTH', None, 'Success'), {}),
])
def test_invalid_records_rejected(make_log, args, kwargs):
    log = make_log()
    with pytest.raises(errors.CAValueError):
        log.log(*args, **kwargs)
    assert not os.path.exists(log.path)


def test_invalid_severity_rejected(make_log):
    log = make_log()
    with pytest.raises(errors.CAValueError):
        log.log('AUTH', 'ipara', 'Failure', severity='low')


def test_disabled_log_validates_but_writes_nothing(make_log):
    log = make_log(enabled='false')
    log.log('AUTH', 'ipara', 'Failure', Reason='x')
    with pytest.raises(errors.CAValueError):
        log.log('AUTH', 'ipara', 'Failure', Unknown='x')
    log.close()
    assert not os.path.exists(log.path)


# -- writer ------------------------------------------------------------------

def test_record_format(make_log, fixed_clock):
    log = make_log(sign_every=100)
    log.log('CERT_REQUEST_PROCESSED', 'ipara', 'Success',
            ReqID='0x10', CertSerialNum='0xabc', ProfileID='caIPAserviceCert',
            SubjectDN='CN=x\n"injected": true', Offline=False)
    log.log('CERT_STATUS_CHANGE_REQUEST_PROCESSED', 'ipara', 'Success',
            severity=audit.SEVERITY_HIGH, RevokeReasonNum=1)
    lines = read_lines(log.path)
    assert len(lines) == 3
    for line in lines:
        assert line.endswith(b'\n') and line.count(b'\n') == 1
        line.decode('ascii')
    startup, first, second = [json.loads(line) for line in lines]
    assert startup['event'] == 'AUDIT_LOG_STARTUP'
    assert startup['seq'] == 1 and startup['gseq'] == 1
    assert startup['attrs']['Version']
    assert list(first) == ['ts', 'host', 'pid', 'seq', 'gseq', 'event',
                           'subject', 'outcome', 'attrs']
    assert first['ts'] == '2026-10-23T12:00:00.000Z'
    assert first['host'] == 'ca1.ipa.test' and first['pid'] == os.getpid()
    assert (first['seq'], first['gseq']) == (2, 2)
    assert first['attrs'] == {
        'CertSerialNum': '0xabc', 'Offline': False,
        'ProfileID': 'caIPAserviceCert', 'ReqID': '0x10',
        'SubjectDN': 'CN=x\n"injected": true'}
    assert second['severity'] == 'high' and second['seq'] == 3
    assert 'severity' not in first


def test_long_strings_are_truncated(make_log):
    log = make_log(sign_every=100)
    log.log('AUTH', 'ipara', 'Failure', Reason='r' * 10000)
    value = read_records(log.path)[-1]['attrs']['Reason']
    assert value == 'r' * audit.MAX_STRING + audit.TRUNCATED_MARK


def test_file_modes_and_state(make_log):
    log = make_log(sign_every=100)
    log.log('AUTH', 'ipara', 'Failure')
    assert stat.S_IMODE(os.stat(log.path).st_mode) == audit.LOG_MODE
    assert stat.S_IMODE(os.stat(log.state_path).st_mode) == audit.STATE_MODE
    state = audit.read_state(log.state_path)
    assert state.gseq == 2 and state.last_sig == ''
    assert state.inode == os.stat(log.path).st_ino
    assert state.size == os.path.getsize(log.path)


def test_missing_directories_are_created(make_log):
    log = make_log()
    os.rmdir(os.path.dirname(log.path))
    os.rmdir(os.path.dirname(log.state_path))
    log.log('AUTH', 'ipara', 'Failure')
    assert stat.S_IMODE(os.stat(os.path.dirname(log.path)).st_mode) == \
        audit.DIR_MODE


def test_symlinked_log_refused(make_log, ca_tmpdir):
    log = make_log()
    target = os.path.join(ca_tmpdir, 'elsewhere')
    open(target, 'w').close()
    os.symlink(target, log.path)
    with pytest.raises(errors.CAError):
        log.log('AUTH', 'ipara', 'Failure')
    assert os.path.getsize(target) == 0


def test_write_failure_raises(make_log):
    log = make_log()
    os.rmdir(os.path.dirname(log.path))
    with open(os.path.dirname(log.path), 'w'):
        pass
    with pytest.raises(errors.CAError):
        log.log('AUTH', 'ipara', 'Failure')


def test_closed_log_refuses_records(make_log):
    log = make_log()
    log.close()
    log.close()
    assert log.closed
    with pytest.raises(errors.CAError):
        log.log('AUTH', 'ipara', 'Failure')


# -- signing -----------------------------------------------------------------

def test_signing_every_n_records(make_log, audit_keypair, audit_token):
    log = make_log(sign_every=3)
    for i in range(7):
        log.log('AUTH', 'ipara', 'Failure', Reason=str(i))
    records = read_records(log.path)
    events = [r['event'] for r in records]
    # STARTUP + 2 records -> signature, 3 records -> signature, 2 pending
    assert events == ['AUDIT_LOG_STARTUP', 'AUTH', 'AUTH',
                      'AUDIT_LOG_SIGNING', 'AUTH', 'AUTH', 'AUTH',
                      'AUDIT_LOG_SIGNING', 'AUTH', 'AUTH']
    first_sig, second_sig = records[3], records[7]
    assert (first_sig['first_seq'], first_sig['last_seq']) == (1, 3)
    assert first_sig['seq'] == 4 and first_sig['gseq'] == 4
    assert first_sig['prev_sig_sha256'] == ''
    assert first_sig['prev_global_sig_sha256'] == ''
    assert first_sig['sig_alg'] == 'SHA256withRSA'
    assert first_sig['digest'] == 'sha256'
    lines = read_lines(log.path)
    assert second_sig['prev_sig_sha256'] == audit.line_digest(lines[3])
    assert second_sig['prev_global_sig_sha256'] == \
        audit.line_digest(lines[3])
    assert audit_token.sign_count == 2
    report = verify(log, audit_keypair)
    assert_intact(report)
    assert report['signatures'] == 2 and report['unsigned'] == 2
    assert report['records'] == 10 and report['chains'] == 1
    log.close()
    records = read_records(log.path)
    assert [r['event'] for r in records[-2:]] == ['AUDIT_LOG_SHUTDOWN',
                                                  'AUDIT_LOG_SIGNING']
    report = verify(log, audit_keypair)
    assert_intact(report)
    assert report['unsigned'] == 0 and report['warnings'] == []
    assert report['signatures'] == 3


def test_signature_input_is_exact(make_log, audit_keypair):
    log = make_log(sign_every=2)
    log.log('AUTH', 'ipara', 'Failure')
    lines = read_lines(log.path)
    record = json.loads(lines[2])
    data = audit.signing_input(lines[:2], '', '')
    x509_verify.verify_signature(audit_keypair.public_key,
                                 base64.b64decode(record['sig']), data,
                                 'SHA256withRSA')


def test_signing_interval(make_log, audit_keypair):
    mono = FakeMonotonic()
    log = make_log(sign_every=100, monotonic=mono)
    log.log('AUTH', 'ipara', 'Failure')
    mono.value += 30
    log.log('AUTH', 'ipara', 'Failure')
    assert [r['event'] for r in read_records(log.path)][-1] == 'AUTH'
    # the timer sees the oldest pending record 60 s old
    assert log._timer_tick() == pytest.approx(30)
    mono.value += 30
    assert log._timer_tick() == 60
    assert read_records(log.path)[-1]['event'] == 'AUDIT_LOG_SIGNING'
    mono.value += 100
    log.log('AUTH', 'ipara', 'Failure')
    assert read_records(log.path)[-1]['event'] == 'AUTH'
    mono.value += 60
    log.log('AUTH', 'ipara', 'Failure')
    assert read_records(log.path)[-1]['event'] == 'AUDIT_LOG_SIGNING'
    assert_intact(verify(log, audit_keypair))


def test_background_timer_signs(make_log, audit_keypair):
    log = make_log(sign_every=100, sign_interval=1, timer=True,
                   monotonic=time.monotonic)
    log.log('AUTH', 'ipara', 'Failure')
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if read_records(log.path)[-1]['event'] == 'AUDIT_LOG_SIGNING':
            break
        time.sleep(0.1)
    assert read_records(log.path)[-1]['event'] == 'AUDIT_LOG_SIGNING'
    timer = log._timer
    log.close()
    assert not timer[1].is_alive()
    assert_intact(verify(log, audit_keypair))


def test_flush(make_log, audit_keypair):
    log = make_log(sign_every=100)
    log.flush()
    assert not os.path.exists(log.path)
    log.log('AUTH', 'ipara', 'Failure')
    log.flush()
    assert read_records(log.path)[-1]['event'] == 'AUDIT_LOG_SIGNING'
    log.flush()
    assert len(read_records(log.path)) == 3


def test_unsigned_log(make_log, audit_keypair):
    log = make_log(sign_every=1, signed='false')
    log.log('AUTH', 'ipara', 'Failure')
    log.close()
    assert 'AUDIT_LOG_SIGNING' not in [
        r['event'] for r in read_records(log.path)]
    report = verify(log, audit_keypair)
    assert_intact(report)
    assert report['unsigned'] == 3


def test_ec_audit_key(make_log, ca_keypair_factory):
    keypair = ca_keypair_factory(key_type='ec', curve='secp256r1',
                                 subject='CN=CA Audit,O=IPA.TEST',
                                 nickname=AUDIT_NICK)
    token = SoftToken.from_keys({AUDIT_NICK: (keypair.private_key,
                                              keypair.der)})
    log = make_log(sign_every=2, token=token)
    log.log('AUTH', 'ipara', 'Failure')
    log.close()
    assert read_records(log.path)[2]['sig_alg'] == 'SHA256withEC'
    assert_intact(verify(log, keypair))


def test_token_provider_called_lazily(make_log, audit_token, audit_keypair):
    calls = []

    def provider():
        calls.append(1)
        return audit_token

    log = make_log(sign_every=100, token=provider)
    log.log('AUTH', 'ipara', 'Failure')
    assert calls == []
    log.flush()
    assert calls == [1]
    assert_intact(verify(log, audit_keypair))


def test_signing_failure_keeps_records(make_log, audit_keypair,
                                       audit_token):
    mono = FakeMonotonic()
    log = make_log(sign_every=2, token=None, monotonic=mono)
    log.log('AUTH', 'ipara', 'Failure')
    log.log('AUTH', 'ipara', 'Failure')
    assert [r['event'] for r in read_records(log.path)] == [
        'AUDIT_LOG_STARTUP', 'AUTH', 'AUTH']
    with pytest.raises(errors.CAError):
        log.flush()
    # the key comes back: the pending records are signed later
    log.token = audit_token
    log.log('AUTH', 'ipara', 'Failure')
    assert read_records(log.path)[-1]['event'] == 'AUTH'
    mono.value += 61
    log.log('AUTH', 'ipara', 'Failure')
    record = read_records(log.path)[-1]
    assert record['event'] == 'AUDIT_LOG_SIGNING'
    assert (record['first_seq'], record['last_seq']) == (1, 5)
    assert_intact(verify(log, audit_keypair))


def test_unsignable_records_leave_the_chain(make_log, audit_keypair,
                                            audit_token):
    mono = FakeMonotonic()
    log = make_log(sign_every=1, token=None, monotonic=mono)
    for _i in range(audit.MAX_PENDING_FACTOR + 2):
        mono.value += 61
        log.log('AUTH', 'ipara', 'Failure')
    log.token = audit_token
    mono.value += 61
    log.log('AUTH', 'ipara', 'Failure')
    report = verify(log, audit_keypair)
    assert report['signatures'] == 1
    assert any('not covered by a signature' in e for e in report['errors'])


# -- processes, rotation, recovery -------------------------------------------

def _child(parent, count):
    """Fork a process that writes *count* records with its own AuditLog
    (same configuration and token as *parent*)."""
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            log = audit.AuditLog(parent.config, token=parent.token,
                                 clock=parent.clock, timer=False)
            for i in range(count):
                log.log('AUTH', 'ipara', 'Failure', Reason='%d' % i)
            log.close()
            code = 0
        finally:
            os._exit(code)
    return pid


def test_processes_share_gseq_and_global_chain(make_log, audit_keypair):
    log = make_log(sign_every=4)
    log.log('AUTH', 'parent', 'Failure')
    pids = [_child(log, 9) for _i in range(3)]
    log.log('AUTH', 'parent', 'Failure')
    for pid in pids:
        _pid, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 0
    log.close()
    records = read_records(log.path)
    assert [r['gseq'] for r in records] == list(range(1, len(records) + 1))
    assert {r['pid'] for r in records} == set(pids) | {os.getpid()}
    report = verify(log, audit_keypair)
    assert_intact(report)
    assert report['chains'] == 4 and report['unsigned'] == 0
    signing = [i for i, r in enumerate(records)
               if r['event'] == 'AUDIT_LOG_SIGNING']
    lines = read_lines(log.path)
    for before, after in zip(signing, signing[1:]):
        assert records[after]['prev_global_sig_sha256'] == \
            audit.line_digest(lines[before])


def test_forked_child_starts_a_new_chain(make_log, audit_keypair):
    log = make_log(sign_every=100)
    log.log('AUTH', 'parent', 'Failure')
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            log.log('AUTH', 'child', 'Failure')
            log.close()
            code = 0
        finally:
            os._exit(code)
    _pid, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0
    log.close()
    records = read_records(log.path)
    child = [r for r in records if r['pid'] == pid]
    assert [r['event'] for r in child] == [
        'AUDIT_LOG_STARTUP', 'AUTH', 'AUDIT_LOG_SHUTDOWN',
        'AUDIT_LOG_SIGNING']
    assert child[0]['seq'] == 1
    report = verify(log, audit_keypair)
    assert_intact(report)
    assert report['chains'] == 2


def test_rotation_continues_gseq(make_log, audit_keypair):
    log = make_log(sign_every=3)
    for _i in range(4):
        log.log('AUTH', 'ipara', 'Failure')
    os.rename(log.path, log.path + '.1')
    for _i in range(4):
        log.log('AUTH', 'ipara', 'Failure')
    log.close()
    old = read_records(log.path + '.1')
    new = read_records(log.path)
    assert new[0]['gseq'] == old[-1]['gseq'] + 1
    report = verify(log, audit_keypair)
    assert_intact(report)
    # the first signature of the new file covers records of the old one
    assert report['warnings']
    old_report = audit.verify_log(log.path + '.1', audit_keypair.der,
                                  state_path=log.state_path)
    assert_intact(old_report)


def test_interrupted_writer_is_recovered(make_log, audit_keypair):
    log = make_log(sign_every=100)
    log.log('AUTH', 'ipara', 'Failure')
    state = audit.read_state(log.state_path)
    # a writer appended a line (and half of another) but died before
    # updating the state
    record = read_records(log.path)[-1]
    record.update(seq=3, gseq=state.gseq + 1)
    with open(log.path, 'ab') as f:
        f.write(json.dumps(record).encode() + b'\n{"ts": "2026')
    log.log('AUTH', 'ipara', 'Failure')
    lines = read_lines(log.path)
    assert lines[-2] == b'{"ts": "2026\n'
    assert json.loads(lines[-1])['gseq'] == state.gseq + 2


def test_lost_state_is_recovered_from_the_log(make_log, audit_keypair):
    log = make_log(sign_every=2)
    for _i in range(3):
        log.log('AUTH', 'ipara', 'Failure')
    last = read_records(log.path)[-1]['gseq']
    os.unlink(log.state_path)
    log.log('AUTH', 'ipara', 'Failure')
    log.close()
    records = read_records(log.path)
    assert [r['gseq'] for r in records] == list(range(1, len(records) + 1))
    assert records[last]['gseq'] == last + 1
    assert_intact(verify(log, audit_keypair))


def test_corrupt_state_is_recovered(make_log):
    log = make_log(sign_every=100)
    log.log('AUTH', 'ipara', 'Failure')
    with open(log.state_path, 'w') as f:
        f.write('{"gseq": -1}')
    with pytest.raises(errors.CAError):
        audit.read_state(log.state_path)
    log.log('AUTH', 'ipara', 'Failure')
    assert read_records(log.path)[-1]['gseq'] == 3


def test_runtime_signs_on_close(ca_config_factory, audit_token,
                                audit_keypair):
    config = ca_config_factory({'audit': {'sign_every': '100'}})
    rt = runtime_mod.Runtime(config, token_factory=lambda c, k: audit_token,
                             pool_factory=lambda c: None)
    rt.audit.log('AUTH', 'ipara', 'Failure')
    assert rt.token_if_open() is None
    rt.close()
    records = read_records(config.paths.audit_log)
    assert [r['event'] for r in records] == [
        'AUDIT_LOG_STARTUP', 'AUTH', 'AUDIT_LOG_SHUTDOWN',
        'AUDIT_LOG_SIGNING']
    report = audit.verify_log(config.paths.audit_log, audit_keypair.der)
    assert_intact(report)


@pytest.mark.skipif(os.geteuid() != 0, reason='needs root')
def test_root_hands_files_to_the_service_account(make_log):
    log = make_log(sign_every=100)
    try:
        expected = pwd.getpwnam(constants.IPA_CA_UNIX_USER).pw_uid
    except KeyError:
        expected = 4242
        for directory in (os.path.dirname(log.path),
                          os.path.dirname(log.state_path)):
            os.chown(directory, expected, expected)
    log.log('AUTH', 'ipara', 'Failure')
    assert os.stat(log.path).st_uid == expected
    assert os.stat(log.state_path).st_uid == expected


# -- verifier ----------------------------------------------------------------

@pytest.fixture
def signed_log(make_log):
    log = make_log(sign_every=3)
    for i in range(8):
        log.log('AUTH', 'ipara', 'Failure', Reason=str(i))
    log.close()
    return log


def test_intact_log(signed_log, audit_keypair):
    report = verify(signed_log, audit_keypair)
    assert_intact(report)
    assert report['warnings'] == [] and report['unsigned'] == 0


def test_modified_record_detected(signed_log, audit_keypair):
    lines = read_lines(signed_log.path)
    lines[1] = lines[1].replace(b'"Reason": "0"', b'"Reason": "X"')
    write_lines(signed_log.path, lines)
    report = verify(signed_log, audit_keypair)
    assert any('does not verify' in e for e in report['errors'])


def test_deleted_record_detected(signed_log, audit_keypair):
    lines = read_lines(signed_log.path)
    del lines[2]
    write_lines(signed_log.path, lines)
    report = verify(signed_log, audit_keypair, state=False)
    assert report['gseq_gaps'] == [[2, 4]]
    assert report['errors']


def test_deleted_signing_record_detected(signed_log, audit_keypair):
    lines = read_lines(signed_log.path)
    index = [i for i, line in enumerate(lines)
             if b'AUDIT_LOG_SIGNING' in line][0]
    del lines[index]
    write_lines(signed_log.path, lines)
    report = verify(signed_log, audit_keypair, state=False)
    assert report['gseq_gaps']
    assert report['errors']


def test_truncated_end_detected_with_state(signed_log, audit_keypair):
    lines = read_lines(signed_log.path)
    write_lines(signed_log.path, lines[:-2])
    assert_intact(verify(signed_log, audit_keypair, state=False))
    report = verify(signed_log, audit_keypair)
    assert any('removed from the end' in e for e in report['errors'])


def test_reordered_records_detected(signed_log, audit_keypair):
    lines = read_lines(signed_log.path)
    lines[1], lines[2] = lines[2], lines[1]
    write_lines(signed_log.path, lines)
    report = verify(signed_log, audit_keypair)
    assert report['errors']


def test_forged_signing_record_detected(signed_log, audit_keypair,
                                        ca_keypair_factory):
    other = ca_keypair_factory(key_type='ec')
    report = verify(signed_log, other)
    assert any('does not verify' in e for e in report['errors'])


def test_broken_global_chain_detected(signed_log, audit_keypair):
    lines = read_lines(signed_log.path)
    index = [i for i, line in enumerate(lines)
             if b'AUDIT_LOG_SIGNING' in line][1]
    record = json.loads(lines[index])
    record['prev_global_sig_sha256'] = 'a' * 64
    lines[index] = json.dumps(record).encode() + b'\n'
    write_lines(signed_log.path, lines)
    report = verify(signed_log, audit_keypair, state=False)
    assert any('global signature chain' in e for e in report['errors'])
    assert any('does not verify' in e for e in report['errors'])


def test_garbage_and_long_lines(signed_log, audit_keypair):
    lines = read_lines(signed_log.path)
    lines.insert(1, b'not json\n')
    lines.insert(2, b'"x"\n')
    lines.insert(3, b'{"event": "AUTH"}\n')
    lines.insert(4, b'x' * (audit.MAX_LINE + 10) + b'\n')
    lines.append(b'{"partial')
    write_lines(signed_log.path, lines)
    report = verify(signed_log, audit_keypair, state=False)
    text = '\n'.join(report['errors'])
    assert 'line 2: not a JSON record' in text
    assert 'line 3: not a JSON object' in text
    assert 'line 4: invalid pid' in text
    assert 'line 5: longer than' in text
    assert 'incomplete last line' in text


def test_verify_input_errors(signed_log, audit_keypair, ca_tmpdir):
    with pytest.raises(errors.CAValueError):
        audit.verify_log(signed_log.path, b'not a certificate')
    with pytest.raises(errors.CAValueError):
        audit.verify_log(signed_log.path, 'text')
    with pytest.raises(errors.CAError) as e:
        audit.verify_log(os.path.join(ca_tmpdir, 'missing'),
                         audit_keypair.der)
    assert not isinstance(e.value, errors.CAValueError)


def test_missing_state_is_a_warning(signed_log, audit_keypair):
    os.unlink(signed_log.state_path)
    report = verify(signed_log, audit_keypair)
    assert_intact(report)
    assert any('no audit state' in w for w in report['warnings'])


def test_default_signing_algorithm_matches_key(audit_keypair):
    assert algorithms.default_signing_algorithm(
        audit_keypair.public_key).name == 'SHA256withRSA'
