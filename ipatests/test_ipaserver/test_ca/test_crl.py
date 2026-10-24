#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.crl` (design 8.5, 11, 18.4).

Schedule tests are pure unit tests; everything else runs against the
throwaway 389-ds (``ldapserver.py``) with a SoftToken CA key, so the
``cn=MasterCRL`` record, the certificate records and the CRL-master flag
are the real LDAP data. CRLs are checked with python-cryptography and
the ``openssl`` CLI.
"""

import datetime
import fcntl
import json
import os
import stat
import zoneinfo

import ldap
import pytest

from cryptography import x509

from ipapython.dn import DN

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import constants
from ipaserver.ca import crl as crl_mod
from ipaserver.ca import errors
from ipaserver.ca.token.softtoken import SoftToken
from ipaserver.ca.x509 import crl as x509_crl
from ipaserver.ca.x509 import verify

from ipatests.test_ipaserver.test_ca.conftest import FIXED_NOW
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory, make_leaf_certificate)
from ipatests.test_ipaserver.test_ca.test_crl_support import (
    FakeAuthorities, FakeAuthority, RecordingAudit, add_identity,
    add_identity_acis, add_master, identity_dn, identity_pool,
    make_runtime, master_crl_entry, remove_identity_acis, revoke,
    set_crl_master, store_certificate)
from ipatests.test_ipaserver.test_ca.test_token_helpers import (
    openssl, pem_file)

UTC = datetime.timezone.utc
ZURICH = zoneinfo.ZoneInfo('Europe/Zurich')
HOST = 'ca1.ipa.test'
HOST2 = 'ca2.ipa.test'
IPA_DAILY = ((1, 0),)
IPA_INTERVAL = 240 * 60


def _utc(*args):
    return datetime.datetime(*args, tzinfo=UTC)


# ---------------------------------------------------------------------------
# schedule (CRLIssuingPoint.findNextUpdate)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('now, expected', [
    (_utc(2026, 10, 23, 0, 30), _utc(2026, 10, 23, 1, 0)),
    (_utc(2026, 10, 23, 1, 0, 0), _utc(2026, 10, 23, 5, 0)),
    (_utc(2026, 10, 23, 1, 26, 49), _utc(2026, 10, 23, 5, 0)),
    (_utc(2026, 10, 23, 4, 59, 59), _utc(2026, 10, 23, 5, 0)),
    (_utc(2026, 10, 23, 12, 0), _utc(2026, 10, 23, 13, 0)),
    (_utc(2026, 10, 23, 20, 59, 59), _utc(2026, 10, 23, 21, 0)),
    (_utc(2026, 10, 23, 21, 0), _utc(2026, 10, 24, 1, 0)),
    (_utc(2026, 10, 23, 23, 59, 59), _utc(2026, 10, 24, 1, 0)),
    (_utc(2026, 12, 31, 22, 0), _utc(2027, 1, 1, 1, 0)),
])
def test_schedule_ipa_default_utc(now, expected):
    """dailyUpdates=1:00 + autoUpdateInterval=240: 01, 05, ... 21 h."""
    assert crl_mod.schedule_next_update(now, UTC, IPA_DAILY,
                                        IPA_INTERVAL) == expected


def test_schedule_zurich_golden():
    """The Zurich JVM CRL at 01:20:52 UTC has nextUpdate 03:00 UTC
    (05:00 local, ``GOLD/crl/MasterCRL-20261023-032052.txt``)."""
    assert crl_mod.schedule_next_update(
        _utc(2026, 10, 23, 1, 20, 52), ZURICH, IPA_DAILY,
        IPA_INTERVAL) == _utc(2026, 10, 23, 3, 0)


def test_schedule_dst_uses_offset_of_now():
    """Dogtag derives the day from ``TimeZone.getOffset(now)``: on the
    CEST -> CET day a slot after the change keeps the CEST offset."""
    # 2026-10-25 01:30 CEST = 2026-10-24 23:30 UTC; the 05:00 slot is
    # computed with +02:00 (03:00 UTC = 04:00 CET wall time)
    assert crl_mod.schedule_next_update(
        _utc(2026, 10, 24, 23, 30), ZURICH, IPA_DAILY,
        IPA_INTERVAL) == _utc(2026, 10, 25, 3, 0)
    # after the change the CET offset applies again
    assert crl_mod.schedule_next_update(
        _utc(2026, 10, 25, 2, 0), ZURICH, IPA_DAILY,
        IPA_INTERVAL) == _utc(2026, 10, 25, 4, 0)
    # spring: 2026-03-29 01:30 CET = 00:30 UTC; the slot is 05:00 CET
    assert crl_mod.schedule_next_update(
        _utc(2026, 3, 29, 0, 30), ZURICH, IPA_DAILY,
        IPA_INTERVAL) == _utc(2026, 3, 29, 4, 0)


def test_schedule_interval_does_not_wrap_midnight():
    """Slots of "interval with starting time" stop at 24 h (Dogtag)."""
    assert crl_mod.schedule_next_update(
        _utc(2026, 10, 23, 23, 30), UTC, ((23, 0),),
        IPA_INTERVAL) == _utc(2026, 10, 24, 23, 0)
    assert crl_mod.schedule_next_update(
        _utc(2026, 10, 23, 22, 0), UTC, ((0, 0),),
        IPA_INTERVAL) == _utc(2026, 10, 24, 0, 0)


def test_schedule_list_mode_and_interval_only():
    times = ((1, 0), (13, 30))
    assert crl_mod.schedule_next_update(
        _utc(2026, 10, 23, 12, 0), UTC, times,
        IPA_INTERVAL) == _utc(2026, 10, 23, 13, 30)
    assert crl_mod.schedule_next_update(
        _utc(2026, 10, 23, 14, 0), UTC, times,
        IPA_INTERVAL) == _utc(2026, 10, 24, 1, 0)
    # a single daily time without interval: once a day
    assert crl_mod.schedule_next_update(
        _utc(2026, 10, 23, 14, 0), UTC, ((1, 0),),
        0) == _utc(2026, 10, 24, 1, 0)
    # no daily time: thisUpdate + interval
    assert crl_mod.schedule_next_update(
        _utc(2026, 10, 23, 14, 0, 7), UTC, (),
        3600) == _utc(2026, 10, 23, 15, 0, 7)
    assert crl_mod.schedule_next_update(
        _utc(2026, 10, 23, 14, 0), UTC, (), 0) is None


@pytest.mark.parametrize('daily, interval', [
    (((24, 0),), 60), (((1, 60),), 60), (('1:00',), 60),
    (((1, 0),), -1), (((1, 0),), True), (((1, 0),), 1.5),
])
def test_schedule_validation(daily, interval):
    with pytest.raises(errors.CAValueError):
        crl_mod.schedule_next_update(FIXED_NOW, UTC, daily, interval)
    with pytest.raises((ValueError, TypeError)):
        crl_mod.schedule_next_update(datetime.datetime(2026, 1, 1), UTC,
                                     IPA_DAILY, IPA_INTERVAL)


# ---------------------------------------------------------------------------
# environment on the 389-ds fixture
# ---------------------------------------------------------------------------

class CRLEnv:
    """One ng CA host on the shared 389-ds."""

    def __init__(self, server, config, pool, ca, clock, host=HOST):
        self.server = server
        self.config = config
        self.pool = pool
        self.ca = ca
        self.clock = clock
        self.host = host
        self.token = SoftToken.from_keys({
            constants.CA_SIGNING_NICKNAME: (ca.private_key, ca.der)})
        self.authority = FakeAuthority(ca.der, self.token,
                                       constants.CA_SIGNING_NICKNAME,
                                       is_host=True)
        self.audit = RecordingAudit()
        self.runtime = make_runtime(config, pool, self.token,
                                    FakeAuthorities(self.authority), clock,
                                    audit=self.audit)

    @property
    def generator(self):
        return self.runtime.crl

    @property
    def certs(self):
        return self.runtime.repositories.certs

    def issue(self, serial, issuer=None, not_before=None, days=731,
              subject=None):
        cert = make_leaf_certificate(
            issuer or self.ca, subject=subject or 'CN=h%x.ipa.test,'
            'O=IPA.TEST' % serial, serial=serial, not_before=not_before,
            days=days)
        return store_certificate(self.runtime, cert)

    def revoke(self, serial, reason=0, when=None, invalidity=None):
        return revoke(self.runtime, serial, reason, when, invalidity)

    def crl(self):
        record = self.generator.current()
        return x509.load_der_x509_crl(record.crl_der)


def _sections(base, host=HOST, crl=None):
    sections = {'global': {'host': host}}
    if base is not None:
        for name in ('state', 'run', 'publish'):
            os.makedirs(os.path.join(base, name), exist_ok=True)
        sections['paths'] = {
            'state_dir': os.path.join(base, 'state'),
            'run_dir': os.path.join(base, 'run'),
            'publish_dir': os.path.join(base, 'publish')}
    if crl:
        sections['crl'] = crl
    return sections


@pytest.fixture
def make_env(ipaca_conn, ipaca_config_factory, ldap_server, ca_keypair,
             ca_tmpdir):
    """``make(host=HOST, crl=None, timezone='UTC', pool=None, master=True,
    clock=None)`` -> :class:`CRLEnv`; hosts get private state dirs."""
    created = set()

    def make(host=HOST, crl=None, timezone='UTC', pool=None, master=True,
             clock=None):
        base = os.path.join(ca_tmpdir, host)
        config = ipaca_config_factory(timezone=timezone,
                                      sections=_sections(base, host, crl))
        if host not in created:
            flags = [constants.CONFIG_ENABLED_SERVICE, constants.CONFIG_NG_CA]
            if master:
                flags.append(constants.CONFIG_CRL_GENERATION_MASTER)
            add_master(ldap_server, host, flags)
            created.add(host)
        return CRLEnv(ldap_server, config, pool or ipaca_conn, ca_keypair,
                      clock or clock_mod.FixedClock(FIXED_NOW), host=host)
    return make


@pytest.fixture
def env(make_env):
    return make_env()


def _verify_with_openssl(env, crl_der, directory):
    ca_pem = pem_file(directory, 'ca.pem', env.ca.der)
    path = os.path.join(directory, 'crl.der')
    with open(path, 'wb') as f:
        f.write(crl_der)
    result = openssl('crl', '-inform', 'DER', '-in', path, '-CAfile',
                     ca_pem, '-noout', '-text')
    assert result.returncode == 0, result.stderr
    assert b'verify OK' in result.stderr + result.stdout
    return result.stdout.decode()


# ---------------------------------------------------------------------------
# first CRL, record encoding, structure
# ---------------------------------------------------------------------------

@pytest.mark.ldapserver
def test_first_crl_creates_record(env, ldap_server, ca_tmpdir):
    assert env.generator.current() is None
    assert env.generator.due()
    result = env.generator.generate()
    assert result.crl_number == 1
    assert result.entries == 0
    assert result.this_update == FIXED_NOW
    assert result.next_update == _utc(2026, 10, 23, 13, 0)
    assert result.next_scheduled == result.next_update
    raw = master_crl_entry(ldap_server)
    assert sorted(raw['objectClass']) == [b'crlIssuingPointRecord', b'top']
    assert raw['cn'] == [b'MasterCRL']
    assert raw['crlNumber'] == [b'011']
    assert raw['crlSize'] == [b'010']
    assert raw['thisUpdate'] == [b'20261023120000Z']
    assert raw['nextUpdate'] == [b'20261023130000Z']
    assert raw['deltaNumber'] == [b'010']
    assert raw['deltaSize'] == [b'02-1']
    assert raw['firstUnsaved'] == [b'-2']
    assert raw['certificateRevocationList'] == [result.der]
    for attr in constants.CRL_JAVA_CACHE_ATTRIBUTES:
        assert attr not in raw
    crl = x509.load_der_x509_crl(result.der)
    assert crl.issuer == env.ca.certificate.subject
    assert crl.last_update_utc == FIXED_NOW
    assert crl.next_update_utc == _utc(2026, 10, 23, 13, 0)
    assert crl.extensions.get_extension_for_class(
        x509.CRLNumber).value.crl_number == 1
    assert crl.extensions.get_extension_for_class(
        x509.AuthorityKeyIdentifier).value.key_identifier == \
        verify.subject_key_identifier(env.ca.der)
    assert [e.oid.dotted_string for e in crl.extensions] == [
        constants.OID_AUTHORITY_KEY_IDENTIFIER, constants.OID_CRL_NUMBER]
    assert all(not e.critical for e in crl.extensions)
    assert crl.is_signature_valid(env.ca.public_key)
    text = _verify_with_openssl(env, result.der, ca_tmpdir)
    assert 'No Revoked Certificates' in text
    assert not env.generator.due()
    events = env.audit.named('FULL_CRL_GENERATION')
    assert events[-1][2] == 'Success' and events[-1][3]['CRLnum'] == '1'
    assert env.audit.named('FULL_CRL_PUBLISHING')[-1][2] == 'Success'


@pytest.mark.ldapserver
def test_entries_reasons_hold_invalidity(env, ca_keypair_factory, ca_tmpdir):
    when = _utc(2026, 10, 23, 10, 0, 0)
    serials = {
        'unspecified': 0x81, 'keycompromise': 0x82, 'hold': 0x83,
        'superseded': 0x84, 'valid': 0x85, 'aacompromise': 0x86,
    }
    for name, serial in serials.items():
        env.issue(serial)
    env.revoke(serials['unspecified'], 0, when)
    env.revoke(serials['keycompromise'], 1,
               when + datetime.timedelta(minutes=1))
    env.revoke(serials['hold'], 6, when)
    env.revoke(serials['superseded'], 4, when,
               invalidity=_utc(2026, 10, 20, 0, 0, 0))
    env.revoke(serials['aacompromise'], 10, when)
    # an LWCA-issued certificate is never on the host CA's CRL
    sub = ca_keypair_factory(key_type='ec', subject='CN=Sub One,O=IPA.TEST')
    env.issue(0x91, issuer=sub)
    env.revoke(0x91, 5, when)
    result = env.generator.generate()
    assert result.entries == 5
    crl = x509.load_der_x509_crl(result.der)
    entries = {r.serial_number: r for r in crl}
    assert sorted(entries) == sorted(
        s for n, s in serials.items() if n != 'valid')
    # entries are sorted by serial
    assert [r.serial_number for r in crl] == sorted(entries)
    unspecified = entries[serials['unspecified']]
    assert len(unspecified.extensions) == 0
    assert unspecified.revocation_date_utc == when
    key = entries[serials['keycompromise']]
    assert key.extensions.get_extension_for_class(
        x509.CRLReason).value.reason == x509.ReasonFlags.key_compromise
    assert key.revocation_date_utc == when + datetime.timedelta(minutes=1)
    hold = entries[serials['hold']]
    assert hold.extensions.get_extension_for_class(
        x509.CRLReason).value.reason == x509.ReasonFlags.certificate_hold
    superseded = entries[serials['superseded']]
    assert [e.oid.dotted_string for e in superseded.extensions] == [
        constants.OID_CRL_REASON, constants.OID_INVALIDITY_DATE]
    assert superseded.extensions.get_extension_for_class(
        x509.InvalidityDate).value.invalidity_date == \
        datetime.datetime(2026, 10, 20)
    text = _verify_with_openssl(env, result.der, ca_tmpdir)
    assert 'Certificate Hold' in text and 'Key Compromise' in text
    raw = master_crl_entry(env.server)
    assert raw['crlSize'] == [b'015']


@pytest.mark.ldapserver
def test_unrevoke_removes_entry(env):
    env.issue(0xA1)
    env.revoke(0xA1, constants.REASON_CERTIFICATE_HOLD)
    first = env.generator.generate()
    assert [e.serial for e in x509_crl.entries_from_crl(first.der)] == [0xA1]
    env.certs.mark_unrevoked(0xA1)
    env.clock.advance(60)
    second = env.generator.generate()
    assert second.crl_number == first.crl_number + 1
    assert x509_crl.entries_from_crl(second.der) == []


@pytest.mark.ldapserver
def test_expired_certificates(make_env, ldap_server):
    env = make_env()
    old = FIXED_NOW - datetime.timedelta(days=10)
    env.issue(0xB1, not_before=old, days=5)        # expired, still REVOKED
    env.issue(0xB2, not_before=old, days=5)        # REVOKED_EXPIRED
    env.issue(0xB3)                                 # in validity
    for serial in (0xB1, 0xB2, 0xB3):
        env.revoke(serial, 1, old + datetime.timedelta(days=1))
    env.certs.set_status(0xB2, constants.CERT_STATUS_REVOKED_EXPIRED,
                         expected=constants.CERT_STATUS_REVOKED)
    result = env.generator.generate()
    assert [e.serial for e in x509_crl.entries_from_crl(result.der)] == \
        [0xB3]
    other = make_env(host='ca1.ipa.test', crl={'include_expired_certs':
                                                'true'})
    other.clock.advance(60)
    result = other.generator.generate()
    assert sorted(e.serial for e in x509_crl.entries_from_crl(
        result.der)) == [0xB1, 0xB2, 0xB3]


@pytest.mark.ldapserver
def test_records_without_issuer_name(env, ldap_server):
    """``(!(issuerName=*))`` records belong to the host CA (getFilter)."""
    env.issue(0xC1)
    env.revoke(0xC1, 4)
    dn = 'cn=%d,%s' % (0xC1, constants.CERT_REPOSITORY_DN)
    with ldap_server.admin() as conn:
        conn.modify_s(dn, [(ldap.MOD_DELETE, 'issuerName', None)])
    result = env.generator.generate()
    assert [e.serial for e in x509_crl.entries_from_crl(result.der)] == \
        [0xC1]


@pytest.mark.ldapserver
def test_extension_switches_and_idp(make_env):
    env = make_env(crl={'ext_authority_key_identifier': 'false',
                        'ext_crl_reason': 'false',
                        'ext_invalidity_date': 'false',
                        'ext_issuing_distribution_point': 'true',
                        'signing_algorithm': 'SHA384withRSA'})
    env.issue(0xD1)
    env.revoke(0xD1, 1, invalidity=_utc(2026, 10, 1))
    crl = x509.load_der_x509_crl(env.generator.generate().der)
    assert crl.signature_hash_algorithm.name == 'sha384'
    oids = [e.oid.dotted_string for e in crl.extensions]
    assert oids == [constants.OID_CRL_NUMBER,
                    constants.OID_ISSUING_DISTRIBUTION_POINT]
    idp = crl.extensions.get_extension_for_class(
        x509.IssuingDistributionPoint)
    assert idp.critical
    assert idp.value.full_name == [x509.UniformResourceIdentifier(
        'http://ipa-ca.ipa.test/ipa/crl/MasterCRL.bin')]
    assert len(crl[0].extensions) == 0


@pytest.mark.ldapserver
def test_grace_period_not_stored_in_record(make_env, ldap_server):
    """The record keeps the schedule slot, the CRL slot + grace
    (``updateCRLNow``: ``mNextUpdate`` is set before the grace period)."""
    env = make_env(crl={'next_update_grace_period': '30m'})
    result = env.generator.generate()
    assert result.next_scheduled == _utc(2026, 10, 23, 13, 0)
    assert result.next_update == _utc(2026, 10, 23, 13, 30)
    crl = x509.load_der_x509_crl(result.der)
    assert crl.next_update_utc == _utc(2026, 10, 23, 13, 30)
    assert master_crl_entry(ldap_server)['nextUpdate'] == \
        [b'20261023130000Z']
    env.clock.set(_utc(2026, 10, 23, 13, 0))
    assert env.generator.due()


# ---------------------------------------------------------------------------
# numbering, guard, master moves
# ---------------------------------------------------------------------------

def _state(env):
    with open(os.path.join(env.config.paths.state_dir,
                           crl_mod.STATE_FILE_NAME)) as f:
        return json.load(f)


@pytest.mark.ldapserver
def test_numbers_are_monotonic_and_state_written(env):
    numbers = []
    for _ in range(3):
        numbers.append(env.generator.generate().crl_number)
        env.clock.advance(1)
    assert numbers == [1, 2, 3]
    state = _state(env)
    assert state == {'crl_number': 3, 'host': HOST, 'high_water': 3,
                     'this_update': '2026-10-23T12:00:02Z'}
    path = os.path.join(env.config.paths.state_dir, crl_mod.STATE_FILE_NAME)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert env.generator.current().crl_number == 3


@pytest.mark.ldapserver
def test_number_seeded_from_dogtag_record(env, ldap_server):
    """G3: the first ng CRL continues from Dogtag's crlNumber."""
    with ldap_server.admin() as conn:
        conn.add_s(str(constants.MASTER_CRL_DN), [
            ('objectClass', [b'top', b'crlIssuingPointRecord']),
            ('cn', [b'MasterCRL']), ('crlNumber', [b'0241']),
            ('crlSize', [b'010']), ('deltaNumber', [b'010']),
            ('deltaSize', [b'02-1']), ('firstUnsaved', [b'-1']),
            ('thisUpdate', [b'20261023090000Z']),
            ('nextUpdate', [b'20261023130000Z']),
            ('revokedCerts', [b'\xac\xed\x00\x05sr']),
            ('expiredCerts', [b'\xac\xed\x00\x05sr']),
            ('certificateRevocationList', [b'0\x00'])])
    # Dogtag wrote it 3 h ago: the guard waits for the acknowledgement
    with pytest.raises(crl_mod.ForeignCRLWriter) as exc:
        env.generator.generate()
    assert 'crl-generate --takeover' in str(exc.value)
    assert env.audit.named('FULL_CRL_GENERATION')[-1][2] == 'Failure'
    outcome = env.generator.update(wait=True)
    assert outcome.status == crl_mod.CRL_UPDATE_FAILURE
    assert 'another CRL generator' in outcome.error
    env.generator.take_over()
    assert _state(env)['crl_number'] == 41
    result = env.generator.generate()
    assert result.crl_number == 42
    raw = master_crl_entry(ldap_server)
    assert raw['crlNumber'] == [b'0242']
    assert raw['firstUnsaved'] == [b'-2']
    assert 'revokedCerts' not in raw and 'expiredCerts' not in raw


@pytest.mark.ldapserver
def test_guard_quiet_period(env, ldap_server):
    env.generator.generate()
    # another (non-ng) writer replaces the CRL
    record = env.generator.current()
    env.runtime.repositories.crl.store(
        'MasterCRL', record.crl_der, 7, 0, FIXED_NOW, None,
        expected_number=record.crl_number)
    assert env.generator.check_foreign_writer() is not None
    assert env.generator.status()['foreign_writer'] is not None
    env.clock.advance(hours=24)
    assert env.generator.check_foreign_writer() is None
    assert env.generator.generate().crl_number == 8


@pytest.mark.ldapserver
def test_guard_disabled_with_zero_quiet_period(make_env):
    env = make_env(crl={'takeover_quiet_period': '0'})
    record = env.runtime.repositories.crl.create()
    env.runtime.repositories.crl.store(
        'MasterCRL', b'0\x00', 5, 0, FIXED_NOW, None,
        expected_number=record.crl_number)
    assert env.generator.generate().crl_number == 6


@pytest.mark.ldapserver
def test_future_this_update_refused(env):
    env.generator.generate()
    env.clock.advance(-3600)
    with pytest.raises(crl_mod.CRLGenerationRefused) as exc:
        env.generator.generate()
    assert 'Future thisUpdate already set' in str(exc.value)


@pytest.fixture
def ng_identities(ldap_server):
    add_identity_acis(ldap_server)
    add_identity(ldap_server, HOST)
    add_identity(ldap_server, HOST2)
    pools = [identity_pool(ldap_server, HOST),
             identity_pool(ldap_server, HOST2)]
    try:
        yield pools
    finally:
        for pool in pools:
            pool.close()
        remove_identity_acis(ldap_server)


@pytest.mark.ldapserver
def test_master_moves_keep_numbers_monotonic(make_env, ldap_server,
                                             ng_identities):
    """G3 + R-C3: role moves between ng servers are accepted (their
    ``ipa-ca/<fqdn>`` modifiersName) and the number never goes back."""
    pool1, pool2 = ng_identities
    clock = clock_mod.FixedClock(FIXED_NOW)
    ca1 = make_env(HOST, pool=pool1, clock=clock)
    ca2 = make_env(HOST2, pool=pool2, clock=clock, master=False)
    assert ca1.generator.generate().crl_number == 1
    clock.advance(60)
    assert ca1.generator.generate().crl_number == 2
    raw = master_crl_entry(ldap_server)
    assert DN(raw['modifiersName'][0].decode()) == DN(identity_dn(HOST))
    with pytest.raises(crl_mod.CRLGenerationRefused):
        ca2.generator.generate()
    assert ca2.generator.update(wait=True).status == \
        crl_mod.CRL_UPDATE_DISABLED
    # ipa-crlgen-manage moves the role to ca2
    set_crl_master(ldap_server, HOST, False)
    set_crl_master(ldap_server, HOST2, True)
    assert not ca1.generator.is_generation_master()
    clock.advance(60)
    assert ca2.generator.check_foreign_writer() is None
    assert ca2.generator.generate().crl_number == 3
    # and back to ca1, whose local high water is 2
    set_crl_master(ldap_server, HOST2, False)
    set_crl_master(ldap_server, HOST, True)
    clock.advance(60)
    assert _state(ca1)['crl_number'] == 2
    assert ca1.generator.generate().crl_number == 4
    # a writer with a stale, lower counter (a Dogtag master that was
    # never restarted) is detected; after the acknowledgement the local
    # high water keeps the sequence monotonic
    with ldap_server.admin() as conn:
        conn.modify_s(str(constants.MASTER_CRL_DN), [
            (ldap.MOD_REPLACE, 'crlNumber', [b'012'])])
    clock.advance(60)
    with pytest.raises(crl_mod.ForeignCRLWriter):
        ca1.generator.generate()
    ca1.generator.take_over()
    assert _state(ca1)['crl_number'] == 2
    assert _state(ca1)['high_water'] == 4
    assert ca1.generator.generate().crl_number == 5
    assert ca1.generator.current().crl_number == 5


@pytest.mark.ldapserver
def test_high_water_protects_against_lower_record(env, ldap_server):
    for _ in range(4):
        env.generator.generate()
        env.clock.advance(1)
    assert _state(env)['crl_number'] == 4
    # an ng peer (or a restore) wrote a lower number: the CAS still
    # works and the local high water keeps the sequence monotonic
    with ldap_server.admin() as conn:
        conn.modify_s(str(constants.MASTER_CRL_DN), [
            (ldap.MOD_REPLACE, 'crlNumber', [b'012'])])
    assert env.generator.current().crl_number == 2
    env.clock.advance(hours=25)        # past the quiet period
    assert env.generator.generate().crl_number == 5


@pytest.mark.ldapserver
def test_concurrent_writer_retry(env, monkeypatch, ldap_server):
    """A CAS conflict re-reads the record and retries once."""
    env.generator.generate()
    env.clock.advance(60)
    real_store = env.runtime.repositories.crl.store
    calls = []

    def racing_store(issuing_point, crl_der, crl_number, crl_size,
                     this_update, next_update, expected_number):
        calls.append((crl_number, expected_number))
        if len(calls) == 1:
            # another ng generator wins the race with #2
            real_store(issuing_point, crl_der, 2, crl_size, this_update,
                       next_update, expected_number=expected_number)
            with ldap_server.admin() as conn:
                conn.modify_s(str(constants.MASTER_CRL_DN), [
                    (ldap.MOD_REPLACE, 'thisUpdate',
                     [b'20261023115900Z'])])
        return real_store(issuing_point, crl_der, crl_number, crl_size,
                          this_update, next_update,
                          expected_number=expected_number)

    monkeypatch.setattr(env.runtime.repositories.crl, 'store',
                        racing_store)
    monkeypatch.setattr(env.generator, 'check_foreign_writer',
                        lambda record=None, now=None: None)
    result = env.generator.generate()
    assert calls == [(2, 1), (3, 2)]
    assert result.crl_number == 3
    assert env.generator.current().crl_number == 3


@pytest.mark.ldapserver
def test_flag_removed_during_generation(env, monkeypatch):
    env.generator.generate()
    env.clock.advance(60)
    answers = iter([True, False])
    monkeypatch.setattr(env.generator, 'is_generation_master',
                        lambda: next(answers))
    with pytest.raises(crl_mod.CRLGenerationRefused) as exc:
        env.generator.generate()
    assert 'was removed' in str(exc.value)
    assert env.generator.current().crl_number == 1


@pytest.mark.ldapserver
def test_not_master_and_kill_switch(make_env):
    env = make_env(master=False)
    assert not env.generator.is_generation_master()
    with pytest.raises(crl_mod.CRLGenerationRefused):
        env.generator.generate()
    assert env.generator.update_now() == crl_mod.CRL_UPDATE_DISABLED
    assert env.generator.update(wait=False).status == \
        crl_mod.CRL_UPDATE_DISABLED
    # ipa-ca crl-generate --force
    assert env.generator.generate(force=True).crl_number == 1
    off = make_env(crl={'allow_generation': 'false'})
    assert not off.generator.is_generation_master()
    with pytest.raises(crl_mod.CRLGenerationRefused):
        off.generator.generate(force=True)
    with pytest.raises(errors.CAValueError):
        off.generator.generate(reason='Bad Reason')


@pytest.mark.ldapserver
def test_no_schedule_crl_without_next_update(make_env, ldap_server):
    """Neither daily nor interval updates (Dogtag ``enableDailyUpdates=
    false``, ``autoUpdateInterval=0``): CRLs without nextUpdate, generated
    on demand only."""
    env = make_env(crl={'daily_updates': '', 'update_interval': '0'})
    assert env.generator.due()
    result = env.generator.generate()
    assert result.next_update is None and result.next_scheduled is None
    crl = x509.load_der_x509_crl(result.der)
    assert crl.next_update_utc is None
    assert 'nextUpdate' not in master_crl_entry(ldap_server)
    assert not env.generator.due()
    env.clock.advance(86400 * 30)
    assert not env.generator.due()
    assert not env.generator.status()['stale']
    outcome = env.generator.update(wait=True)
    assert outcome.status == crl_mod.CRL_UPDATE_SUCCESS
    assert outcome.result.crl_number == 2
    assert outcome.result.next_update is None


@pytest.mark.ldapserver
def test_aki_without_ca_ski(env, monkeypatch, ca_keypair):
    """A host CA certificate without SKI: Dogtag's AKI with the CA name
    and the CA certificate serial (CMSAuthorityKeyIdentifierExtension)."""
    monkeypatch.setattr(crl_mod.verify, 'subject_key_identifier',
                        lambda cert_der: None)
    crl = x509.load_der_x509_crl(env.generator.generate().der)
    aki = crl.extensions.get_extension_for_class(
        x509.AuthorityKeyIdentifier).value
    assert aki.key_identifier is None
    assert aki.authority_cert_issuer == [
        x509.DirectoryName(ca_keypair.certificate.subject)]
    assert aki.authority_cert_serial_number == \
        ca_keypair.certificate.serial_number


# ---------------------------------------------------------------------------
# updateCRL behaviour, due(), locking
# ---------------------------------------------------------------------------

@pytest.mark.ldapserver
def test_update_scheduled_and_due(env):
    env.generator.generate()
    assert not env.generator.due()
    outcome = env.generator.update(wait=False)
    assert outcome.status == crl_mod.CRL_UPDATE_SCHEDULED
    assert env.generator.due()
    env.clock.advance(5)
    env.generator.generate()
    assert not env.generator.due()
    env.clock.set(_utc(2026, 10, 23, 13, 0, 0))
    assert env.generator.due()
    outcome = env.generator.update(wait=True)
    assert outcome.status == crl_mod.CRL_UPDATE_SUCCESS
    assert outcome.elapsed_ms >= 0
    assert outcome.result.crl_number == 3
    assert outcome.result.next_update == _utc(2026, 10, 23, 17, 0)
    assert env.generator.update_now(wait=True) == crl_mod.CRL_UPDATE_SUCCESS


@pytest.mark.ldapserver
def test_update_in_progress(env):
    with env.generator._generation_lock():
        assert env.generator.update(wait=True).status == \
            crl_mod.CRL_UPDATE_IN_PROGRESS
        assert env.generator.update(wait=False).status == \
            crl_mod.CRL_UPDATE_IN_PROGRESS
        with pytest.raises(crl_mod.CRLUpdateInProgress):
            env.generator.generate()
    other = CRLEnv(env.server, env.config, env.pool, env.ca, env.clock)
    with other.generator._generation_lock():
        # another process (separate generator, same lock file)
        with pytest.raises(crl_mod.CRLUpdateInProgress):
            env.generator.generate()
    assert env.generator.generate().crl_number == 1


@pytest.mark.ldapserver
def test_due_without_next_update(env):
    env.generator.generate()
    record = env.generator.current()
    env.runtime.repositories.crl.store(
        'MasterCRL', record.crl_der, 2, 0, FIXED_NOW, None,
        expected_number=1)
    env.generator.take_over()
    assert not env.generator.due()
    env.clock.set(_utc(2026, 10, 23, 13, 0))
    assert env.generator.due()


@pytest.mark.ldapserver
def test_current_der(env):
    with pytest.raises(errors.ServiceUnavailableException):
        env.generator.current_der()
    result = env.generator.generate()
    assert env.generator.current_der() == result.der


# ---------------------------------------------------------------------------
# publishing (FileBasedPublisher)
# ---------------------------------------------------------------------------

@pytest.mark.ldapserver
def test_publish_files_and_link(make_env):
    env = make_env(timezone='Europe/Zurich')
    publish = env.config.paths.publish_dir
    result = env.generator.generate()
    # thisUpdate 12:00 UTC = 14:00 CEST
    name = 'MasterCRL-20261023-140000.der'
    assert result.published_path == os.path.join(publish, name)
    with open(result.published_path, 'rb') as f:
        assert f.read() == result.der
    assert stat.S_IMODE(os.stat(result.published_path).st_mode) == 0o644
    link = os.path.join(publish, 'MasterCRL.bin')
    assert os.path.islink(link)
    assert os.readlink(link) == result.published_path
    assert os.path.isabs(os.readlink(link))
    env.clock.advance(61)
    second = env.generator.generate()
    assert os.readlink(link) == second.published_path
    assert sorted(os.listdir(publish)) == [
        'MasterCRL-20261023-140000.der', 'MasterCRL-20261023-140101.der',
        'MasterCRL.bin']
    assert env.generator.status()['published_path'] == \
        second.published_path


@pytest.mark.ldapserver
def test_publish_options(make_env):
    env = make_env(crl={'timestamp': 'utc', 'link_extension': 'crl',
                        'max_published': '2'})
    publish = env.config.paths.publish_dir
    paths = []
    for _ in range(4):
        paths.append(env.generator.generate().published_path)
        env.clock.advance(1)
    assert os.path.basename(paths[0]) == 'MasterCRL-20261023-120000.der'
    assert sorted(os.listdir(publish)) == [
        'MasterCRL-20261023-120002.der', 'MasterCRL-20261023-120003.der',
        'MasterCRL.crl']
    assert os.readlink(os.path.join(publish, 'MasterCRL.crl')) == paths[-1]
    off = make_env(crl={'publish': 'false'})
    off.clock.advance(10)
    assert off.generator.generate().published_path is None
    nolink = make_env(crl={'latest_link': 'false'})
    nolink.clock.advance(20)
    nolink.generator.publish(b'0\x00', nolink.clock.now())
    assert 'MasterCRL-20261023-120020.der' in os.listdir(publish)


@pytest.mark.ldapserver
def test_publish_failure_keeps_ldap(env):
    os.rmdir(env.config.paths.publish_dir)
    result = env.generator.generate()
    assert result.published_path is None
    assert 'does not exist' in result.publish_error
    assert env.generator.current().crl_number == 1
    assert env.audit.named('FULL_CRL_PUBLISHING')[-1][2] == 'Failure'


@pytest.mark.ldapserver
def test_publish_replaces_stale_temp_and_symlink(env):
    publish = env.config.paths.publish_dir
    victim = os.path.join(env.config.paths.state_dir, 'victim')
    with open(victim, 'w') as f:
        f.write('keep')
    # a planted symlink at the temp name must not be followed
    os.symlink(victim, os.path.join(publish,
                                    'MasterCRL-20261023-120000.temp'))
    os.symlink(victim, os.path.join(publish, 'MasterCRL.bin.new'))
    result = env.generator.generate()
    with open(victim) as f:
        assert f.read() == 'keep'
    assert os.readlink(os.path.join(publish, 'MasterCRL.bin')) == \
        result.published_path
    assert not os.path.lexists(os.path.join(
        publish, 'MasterCRL-20261023-120000.temp'))


# ---------------------------------------------------------------------------
# handover (R-C1) and verification
# ---------------------------------------------------------------------------

@pytest.mark.ldapserver
def test_release(env, ldap_server):
    env.issue(0xE1)
    env.revoke(0xE1, 1)
    report = env.generator.release()
    assert report['crl_number'] == 1
    assert report['flag_removed'] and report['marked_new']
    raw = master_crl_entry(ldap_server)
    assert raw['firstUnsaved'] == [b'-2']
    assert raw['crlNumber'] == [b'011']
    assert not env.generator.is_generation_master()
    with pytest.raises(crl_mod.CRLGenerationRefused):
        env.generator.generate()
    # repair mode only rewrites firstUnsaved
    with ldap_server.admin() as conn:
        conn.modify_s(str(constants.MASTER_CRL_DN), [
            (ldap.MOD_REPLACE, 'firstUnsaved', [b'-1'])])
    report = env.generator.release(mark_new_only=True)
    assert report == {'crl_number': 1, 'this_update': FIXED_NOW,
                      'flag_removed': False, 'marked_new': True,
                      'published_path': None}
    assert master_crl_entry(ldap_server)['firstUnsaved'] == [b'-2']


@pytest.mark.ldapserver
def test_release_detects_newer_crl(env, monkeypatch):
    real = env.runtime.repositories.roles.set_crl_generation_master

    def remove_and_race(fqdn, enabled):
        real(fqdn, enabled)
        record = env.generator.current()
        env.runtime.repositories.crl.store(
            'MasterCRL', record.crl_der, 2, 0, FIXED_NOW, None,
            expected_number=1)

    monkeypatch.setattr(env.runtime.repositories.roles,
                        'set_crl_generation_master', remove_and_race)
    with pytest.raises(crl_mod.CRLGenerationRefused) as exc:
        env.generator.release()
    assert 'was written after the final CRL' in str(exc.value)


@pytest.mark.ldapserver
def test_release_removes_the_flag_through_the_hook(env, ldap_server):
    """ipa-ca crl-release writes the final CRL as the CA service and
    removes the flag through root's connection (T2-F3)."""
    calls = []
    real = env.runtime.repositories.roles.set_crl_generation_master

    def remove_flag(host):
        calls.append(host)
        real(host, False)

    report = env.generator.release(remove_flag=remove_flag)
    assert calls == [env.config.general.host]
    assert report['flag_removed'] and report['marked_new']
    assert not env.generator.is_generation_master()


def test_lock_file_left_by_root_is_replaced(ca_tmpdir, monkeypatch,
                                            caplog):
    """T8-F4: a root:root 0600 crl.lock of an earlier root run must not
    lock the service out of CRL generation for good."""
    path = os.path.join(ca_tmpdir, crl_mod.LOCK_FILE_NAME)
    with open(path, 'w') as f:
        f.write('left by root')
    real_open = os.open
    real_lstat = os.lstat
    denied = []

    def fake_open(name, flags, *args):
        # the first open meets the foreign file (inode numbers may be
        # reused after the unlink)
        if name == path and not denied:
            denied.append(name)
            raise PermissionError(13, 'Permission denied', name)
        return real_open(name, flags, *args)

    def fake_lstat(name, *args, **kwargs):
        result = real_lstat(name, *args, **kwargs)
        if name == path:
            values = list(result)
            values[stat.ST_UID] = 0 if os.geteuid() else 4242
            return os.stat_result(values)
        return result

    monkeypatch.setattr(os, 'open', fake_open)
    monkeypatch.setattr(os, 'lstat', fake_lstat)
    monkeypatch.setattr(crl_mod, '_service_ids', lambda: (None, None))
    fd = crl_mod.open_lock_file(path)
    try:
        assert denied == [path]
        assert os.fstat(fd).st_size == 0
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(fd)
    assert 'replacing lock file' in caplog.text


def test_lock_file_created_by_root_belongs_to_ipaca(ca_tmpdir,
                                                    monkeypatch):
    path = os.path.join(ca_tmpdir, crl_mod.LOCK_FILE_NAME)
    owners = []
    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    monkeypatch.setattr(crl_mod, '_service_ids', lambda: (991, 992))
    monkeypatch.setattr(os, 'fchown',
                        lambda fd, uid, gid: owners.append((uid, gid)))
    os.close(crl_mod.open_lock_file(path))
    assert owners == [(991, 992)]


@pytest.mark.ldapserver
def test_verify_published(env, ldap_server):
    for serial in (0xF1, 0xF2, 0xF3):
        env.issue(serial)
    env.revoke(0xF1, 0, FIXED_NOW - datetime.timedelta(hours=1))
    env.revoke(0xF2, 6, FIXED_NOW - datetime.timedelta(hours=1))
    report = env.generator.verify_published()
    assert not report['ok'] and report['error'] == 'no CRL is stored'
    env.generator.generate()
    report = env.generator.verify_published()
    assert report['ok'], report
    assert report['checked'] == 2 and report['crl_number'] == 1
    # revoked after the CRL: pending, not an error
    env.clock.advance(60)
    env.revoke(0xF3, 1)
    report = env.generator.verify_published()
    assert report['ok'] and report['pending'] == [0xF3]
    # a CRL that misses an entry and carries a wrong reason (what a
    # Dogtag master with a stale cache would publish)
    entries = [x509_crl.RevokedEntry(0xF2, FIXED_NOW, 1)]
    bad = x509_crl.CRLAssembler().assemble(
        env.authority.subject, FIXED_NOW, FIXED_NOW + datetime.timedelta(1),
        entries, 9, verify.subject_key_identifier(env.ca.der),
        env.token.signer(constants.CA_SIGNING_NICKNAME, 'SHA256withRSA'))
    env.runtime.repositories.crl.store('MasterCRL', bad, 9, 1, FIXED_NOW,
                                       None, expected_number=1)
    report = env.generator.verify_published()
    assert not report['ok']
    assert report['missing'] == [0xF1]
    assert report['reason_mismatch'] == [0xF2]
    # an entry whose certificate is valid again (hold removed before the
    # CRL) is unexpected
    env.certs.mark_unrevoked(0xF2)
    with ldap_server.admin() as conn:
        conn.modify_s('cn=%d,%s' % (0xF2, constants.CERT_REPOSITORY_DN), [
            (ldap.MOD_REPLACE, 'dateOfModify', [b'20261023100000Z'])])
    report = env.generator.verify_published()
    assert report['unexpected'] == [0xF2]


@pytest.mark.ldapserver
def test_verify_published_sub_ca_entry(env, ca_keypair_factory):
    """T3-F6: a MasterCRL signed by Dogtag 11.9 can list revoked
    certificates of a lightweight sub-CA (``RetrieveModificationsTask``
    adds replicated revocations regardless of issuer). They are reported
    as ``other_issuer``, not ``unexpected``, and the check passes."""
    when = FIXED_NOW - datetime.timedelta(hours=1)
    env.issue(0xE1)
    env.revoke(0xE1, 1, when)
    sub = ca_keypair_factory(key_type='ec', subject='CN=Sub One,O=IPA.TEST')
    env.issue(0xE2, issuer=sub)
    env.revoke(0xE2, 5, when)
    env.generator.generate()
    # what the Dogtag master published: host CA and sub-CA entries,
    # signed by the host CA
    entries = [x509_crl.RevokedEntry(0xE1, when, 1),
               x509_crl.RevokedEntry(0xE2, when, 5)]
    dogtag_crl = x509_crl.CRLAssembler().assemble(
        env.authority.subject, FIXED_NOW, FIXED_NOW + datetime.timedelta(1),
        entries, 4, verify.subject_key_identifier(env.ca.der),
        env.token.signer(constants.CA_SIGNING_NICKNAME, 'SHA256withRSA'))
    env.runtime.repositories.crl.store('MasterCRL', dogtag_crl, 4, 2,
                                       FIXED_NOW, None, expected_number=1)
    report = env.generator.verify_published()
    assert report['ok'], report
    assert report['other_issuer'] == [0xE2]
    assert report['unexpected'] == [] and report['missing'] == []
    assert report['checked'] == 1
    # after the takeover the ng generator lists the host CA only
    env.clock.advance(60)
    env.generator.take_over()
    env.generator.generate()
    report = env.generator.verify_published()
    assert report['ok'] and report['other_issuer'] == []
    assert sorted(r.serial_number for r in env.crl()) == [0xE1]


@pytest.mark.ldapserver
def test_status_staleness(env):
    status = env.generator.status()
    assert status['crl_number'] is None and status['generation_master']
    env.generator.generate()
    status = env.generator.status()
    assert status['crl_number'] == 1 and status['crl_size'] == 0
    assert status['stale'] is False and status['foreign_writer'] is None
    env.clock.set(_utc(2026, 10, 23, 14, 0, 1))
    assert env.generator.status()['stale'] is True


@pytest.mark.ldapserver
def test_corrupt_state_file_ignored(env):
    env.generator.generate()
    path = os.path.join(env.config.paths.state_dir, crl_mod.STATE_FILE_NAME)
    with open(path, 'w') as f:
        f.write('{"crl_number": "x"}')
    # the guard no longer recognises this host's CRL (DM wrote it in the
    # test fixture) and refuses within the quiet period
    env.clock.advance(60)
    assert env.generator.check_foreign_writer() is not None
    os.unlink(path)
    os.symlink('/etc/passwd', path)
    assert env.generator._read_state() is None


# ---------------------------------------------------------------------------
# DST end: DateMapper wall times of the repeated hour (R-T2)
# ---------------------------------------------------------------------------

def _revocation_dates(crl_der):
    return {e.serial: (e.revocation_date, e.invalidity_date)
            for e in x509_crl.entries_from_crl(crl_der)}


@pytest.mark.ldapserver
@pytest.mark.parametrize('zone, generated, slot, stored', [
    # 21:00:05 EDT; the 01:00 slot is the first 01:00 EDT of the day
    ('America/New_York', _utc(2026, 11, 1, 1, 0, 5),
     _utc(2026, 11, 1, 5, 0), b'20261101010000Z'),
    # 22:00:05 BST; the 01:00 slot is 01:00 BST, the start of the overlap
    ('Europe/London', _utc(2026, 10, 24, 21, 0, 5),
     _utc(2026, 10, 25, 0, 0), b'20261025010000Z'),
])
def test_due_at_slot_in_repeated_hour(make_env, ldap_server, zone,
                                      generated, slot, stored):
    """The IPA default 01:00 slot falls on the first pass of the repeated
    hour. The record's wall time decodes an hour late; the CRL is due at
    the real slot, the DER nextUpdate (Dogtag's ``mNextUpdate``)."""
    env = make_env(timezone=zone, clock=clock_mod.FixedClock(generated))
    result = env.generator.generate()
    assert result.next_update == slot
    assert x509.load_der_x509_crl(result.der).next_update_utc == slot
    assert master_crl_entry(ldap_server)['nextUpdate'] == [stored]
    hour = datetime.timedelta(hours=1)
    assert env.generator.current().next_update == slot + hour
    env.clock.set(slot - datetime.timedelta(seconds=1))
    assert not env.generator.due()
    env.clock.set(slot)
    assert env.generator.due()
    env.clock.set(slot + datetime.timedelta(seconds=30))
    assert env.generator.due()
    status = env.generator.status()
    assert status['next_update'] == slot and status['stale'] is False
    env.clock.set(slot + crl_mod.STALE_AFTER + datetime.timedelta(seconds=1))
    assert env.generator.status()['stale'] is True
    env.clock.set(slot + datetime.timedelta(seconds=30))
    assert env.generator.generate().crl_number == 2
    assert not env.generator.due()


@pytest.mark.ldapserver
def test_due_with_grace_period_in_repeated_hour(make_env, ldap_server):
    """The record keeps the slot, the DER the slot plus the grace
    period; the slot is still taken from the DER."""
    env = make_env(timezone='America/New_York',
                   crl={'next_update_grace_period': '30m'},
                   clock=clock_mod.FixedClock(_utc(2026, 11, 1, 1, 0, 5)))
    result = env.generator.generate()
    assert result.next_scheduled == _utc(2026, 11, 1, 5, 0)
    assert result.next_update == _utc(2026, 11, 1, 5, 30)
    assert master_crl_entry(ldap_server)['nextUpdate'] == \
        [b'20261101010000Z']
    env.clock.set(_utc(2026, 11, 1, 5, 0))
    assert env.generator.due()


@pytest.mark.ldapserver
def test_generate_again_in_repeated_hour(make_env, ldap_server):
    """A CRL of the first pass of the repeated hour (Europe/Zurich 02:30
    CEST) does not block the next one with "Future thisUpdate already
    set", nor trip the foreign-writer guard (the fixture writes as
    Directory Manager, so only ``crl.state`` identifies this host)."""
    clock = clock_mod.FixedClock(_utc(2026, 10, 25, 0, 30))
    env = make_env(timezone='Europe/Zurich', clock=clock)
    first = env.generator.generate()
    assert master_crl_entry(ldap_server)['thisUpdate'] == \
        [b'20261025023000Z']
    assert env.generator.current().this_update == _utc(2026, 10, 25, 1, 30)
    assert env.generator.status()['this_update'] == first.this_update
    clock.set(_utc(2026, 10, 25, 0, 50))
    assert env.generator.check_foreign_writer() is None
    second = env.generator.generate()
    assert second.crl_number == 2
    assert env.generator.update(wait=True).status == \
        crl_mod.CRL_UPDATE_SUCCESS
    # a thisUpdate that is really in the future is still refused
    clock.set(_utc(2026, 10, 25, 0, 40))
    with pytest.raises(crl_mod.CRLGenerationRefused) as exc:
        env.generator.generate()
    assert 'Future thisUpdate already set' in str(exc.value)


@pytest.mark.ldapserver
def test_release_in_repeated_hour(make_env):
    """The final CRL of the first pass is recognised as the one just
    written (no "written after the final CRL")."""
    when = _utc(2026, 10, 25, 0, 30)
    env = make_env(timezone='Europe/Zurich',
                   clock=clock_mod.FixedClock(when))
    report = env.generator.release()
    assert report['this_update'] == when
    assert report['flag_removed'] and report['marked_new']
    report = env.generator.release(mark_new_only=True)
    assert report['this_update'] == when


@pytest.mark.ldapserver
def test_revocation_dates_in_repeated_hour(make_env, ldap_server):
    """``revInfo`` dates of the first pass decode an hour late; Dogtag
    lists the real date from its cache. A date after the collection is
    impossible, and a listed date of the same wall time is kept."""
    clock = clock_mod.FixedClock(_utc(2026, 11, 1, 5, 40))
    env = make_env(timezone='America/New_York', clock=clock)
    first_pass = _utc(2026, 11, 1, 5, 30)           # 01:30 EDT
    second_pass = _utc(2026, 11, 1, 6, 10)          # 01:10 EST
    env.issue(0x1A1)
    env.issue(0x1A2)
    env.revoke(0x1A1, 1, first_pass)
    raw = env.server.entry('cn=%d,%s' % (0x1A1, constants.CERT_REPOSITORY_DN),
                           ['revInfo'])
    assert raw['revInfo'][0].startswith(b'20261101013000Z')
    first = env.generator.generate()
    assert _revocation_dates(first.der) == {0x1A1: (first_pass, None)}
    clock.set(second_pass)
    env.revoke(0x1A2, 1)
    for when in (_utc(2026, 11, 1, 6, 45), _utc(2026, 11, 1, 7, 30)):
        clock.set(when)
        result = env.generator.generate()
        assert _revocation_dates(result.der) == {
            0x1A1: (first_pass, None), 0x1A2: (second_pass, None)}


@pytest.mark.ldapserver
def test_take_over_dogtag_crl_in_repeated_hour(make_env, ldap_server):
    """A Dogtag CRL of the first pass of the repeated hour: the takeover
    records its real thisUpdate, and the dates of its entries are kept
    when ``revInfo`` has the same wall time (Dogtag's cache)."""
    this_update = _utc(2026, 10, 25, 0, 30)          # 02:30 CEST
    clock = clock_mod.FixedClock(this_update)
    env = make_env(timezone='Europe/Zurich', clock=clock)
    revoked = _utc(2026, 10, 25, 0, 20)              # 02:20 CEST
    invalid = _utc(2026, 10, 25, 0, 10)              # 02:10 CEST
    rerevoked = _utc(2026, 10, 25, 1, 25)            # 02:25 CET
    env.issue(0x1B1)
    env.issue(0x1B2)
    env.revoke(0x1B1, 1, revoked, invalidity=invalid)
    entries = [x509_crl.RevokedEntry(0x1B1, revoked, 1, invalid),
               x509_crl.RevokedEntry(0x1B2, _utc(2026, 10, 25, 0, 5), 6)]
    dogtag_der = x509_crl.CRLAssembler().assemble(
        env.authority.subject, this_update, _utc(2026, 10, 25, 3, 0),
        entries, 40, verify.subject_key_identifier(env.ca.der),
        env.token.signer(constants.CA_SIGNING_NICKNAME, 'SHA256withRSA'))
    repo = env.runtime.repositories.crl
    record = repo.create()
    repo.store('MasterCRL', dogtag_der, 40, 2, this_update,
               _utc(2026, 10, 25, 3, 0), expected_number=record.crl_number)
    assert master_crl_entry(ldap_server)['thisUpdate'] == \
        [b'20261025023000Z']
    # the held certificate was revoked again in the second pass
    env.revoke(0x1B2, 1, rerevoked)
    clock.set(_utc(2026, 10, 25, 1, 45))
    with pytest.raises(crl_mod.ForeignCRLWriter):
        env.generator.generate()
    env.generator.take_over()
    assert _state(env)['this_update'] == '2026-10-25T00:30:00Z'
    result = env.generator.generate()
    assert result.crl_number == 41
    assert _revocation_dates(result.der) == {
        0x1B1: (revoked, invalid), 0x1B2: (rerevoked, None)}
