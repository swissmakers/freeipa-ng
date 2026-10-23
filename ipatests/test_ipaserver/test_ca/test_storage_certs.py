#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.storage.certs` (design 8.3, 13.5)."""

import datetime
import zoneinfo

import ldap
import pytest
from cryptography import x509

from ipapython.dn import DN

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.clock import FixedClock
from ipaserver.ca.storage.base import RawEntry
from ipaserver.ca.storage.certs import CertRecord, CertificateRepository
from ipaserver.ca.storage.filters import CertSearchCriteria
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    golden_attr, golden_records, ipaca_config_factory, ldap_modifies,
    make_leaf_certificate, record_zone, strip_operational)

pytestmark = pytest.mark.ldapserver

UTC = datetime.timezone.utc
ZURICH = zoneinfo.ZoneInfo('Europe/Zurich')
NOW = datetime.datetime(2026, 10, 23, 12, 0, 0, tzinfo=UTC)
HOST_CA = 'CN=Certificate Authority,O=IPA.TEST'


@pytest.fixture
def clock():
    return FixedClock(NOW)


@pytest.fixture
def certs(ipaca_conn, ipaca_config_factory, clock):
    return CertificateRepository(ipaca_conn, ipaca_config_factory(),
                                 clock=clock)


def _add(certs, ca, serial, **kwargs):
    der = make_leaf_certificate(ca, serial=serial, **kwargs)
    return certs.add(der, 'ipara', serial + 1000, 'caIPAserviceCert')


def test_add_and_get(certs, ca_keypair, ldap_server):
    serial = (1 << 127) | 4242
    der = make_leaf_certificate(ca_keypair, serial=serial,
                                subject='CN=web1.ipa.test,O=IPA.TEST')
    record = certs.add(der, 'ipara', 77, 'caIPAserviceCert',
                       extra_meta={'oldCertSerialNo': '5'})
    assert record.serial == serial
    assert record.status == constants.CERT_STATUS_VALID
    assert record.request_id == 77
    assert record.profile_id == 'caIPAserviceCert'
    assert record.meta_info['oldCertSerialNo'] == '5'
    assert record.issued_by == 'ipara'
    assert record.subject_name == 'CN=web1.ipa.test,O=IPA.TEST'
    assert record.issuer_name == HOST_CA
    assert record.created == NOW
    assert record.dn == DN(('cn', str(serial)), constants.CERT_REPOSITORY_DN)
    stored = certs.get(serial)
    assert stored.certificate == der
    assert stored.created == NOW and stored.modified == NOW
    assert stored.not_before == datetime.datetime(2026, 10, 23, 1,
                                                  tzinfo=UTC)
    assert stored.not_after - stored.not_before == \
        datetime.timedelta(days=731)
    assert not stored.is_revoked and not stored.is_ca
    assert stored.revocation is None and stored.revocation_reason is None
    assert isinstance(stored.x509, x509.Certificate)
    assert certs.exists(serial)
    assert not certs.exists(serial + 1)
    with pytest.raises(errors.EntryExists):
        certs.add(der, 'ipara', 77, 'caIPAserviceCert')
    with pytest.raises(errors.EntryNotFound):
        certs.get(serial + 1)
    with pytest.raises(errors.CAValueError):
        certs.get(-1)
    # exactly the Dogtag objectClass set (LDAPRegistry, design R-D2)
    raw = ldap_server.entry(record.dn)
    assert sorted(raw['objectClass']) == [b'certificateRecord', b'top']


def test_ca_certificate_and_not_yet_valid(certs, ca_keypair):
    record = certs.add(ca_keypair.der, 'system', 1, 'caCACert')
    assert record.is_ca
    future = make_leaf_certificate(
        ca_keypair, serial=99,
        not_before=datetime.datetime(2027, 1, 1, tzinfo=UTC))
    assert certs.add(future, 'ipara', 2, 'p').status == \
        constants.CERT_STATUS_INVALID


def test_ng_record_equals_dogtag_record(certs, ldap_server, clock):
    """An ng-written record is attribute-identical to the Dogtag one."""
    for dn, attrs in golden_records('ldif/o=ipaca.ldif',
                                    'certificateRecord')[:12]:
        if golden_attr(attrs, 'revInfo'):
            continue
        der = golden_attr(attrs, 'userCertificate;binary')[0]
        meta = codec.metainfo_from_db(golden_attr(attrs, 'metaInfo'))
        clock.set(codec.date_from_db(golden_attr(attrs, 'dateOfCreate')[0],
                                     UTC))
        record = certs.add(der, golden_attr(attrs, 'issuedBy')[0].decode(),
                           int(meta['requestId']), meta['profileId'])
        stored = strip_operational(ldap_server.entry(record.dn))
        golden = strip_operational(attrs)
        assert {k.lower() for k in stored} == {k.lower() for k in golden}
        for name, values in golden.items():
            assert sorted(stored[name]) == sorted(values), (dn, name)


def test_mark_revoked_and_unrevoked(certs, ca_keypair, clock):
    record = _add(certs, ca_keypair, 1001)
    when = datetime.datetime(2026, 10, 23, 1, 0, 39, tzinfo=UTC)
    clock.set(when + datetime.timedelta(seconds=5))
    info = codec.RevocationInfo(when, constants.REASON_CERTIFICATE_HOLD)
    revoked = certs.mark_revoked(record.serial, info, 'ipara', None)
    assert revoked.status == constants.CERT_STATUS_REVOKED
    assert revoked.revocation == info
    assert revoked.revocation_reason == 6
    assert revoked.revoked_by == 'ipara'
    assert revoked.revoked_on == when + datetime.timedelta(seconds=5)
    assert revoked.modified == when + datetime.timedelta(seconds=5)
    assert revoked.is_revoked
    with pytest.raises(errors.ConcurrentModification):
        certs.mark_revoked(record.serial, info, 'ipara', None)
    # an on-hold certificate can be revoked for good (replace=True)
    final = codec.RevocationInfo(when, constants.REASON_KEY_COMPROMISE)
    assert certs.mark_revoked(record.serial, final, 'admin', when,
                              replace=True).revocation_reason == 1
    with pytest.raises(errors.ConcurrentModification):
        certs.mark_unrevoked(record.serial)
    # hold again and release
    certs.mark_revoked(record.serial, info, 'ipara', when, replace=True)
    released = certs.mark_unrevoked(record.serial)
    assert released.status == constants.CERT_STATUS_VALID
    assert released.revocation is None
    assert released.revoked_by is None and released.revoked_on is None
    with pytest.raises(errors.ConcurrentModification):
        certs.mark_unrevoked(record.serial)
    with pytest.raises(errors.EntryNotFound):
        certs.mark_revoked(4711, info, 'ipara', when)
    with pytest.raises(errors.CAValueError):
        certs.mark_revoked(record.serial, codec.RevocationInfo(when), 'x',
                           when)


def test_revinfo_written_in_datemapper_zone(ipaca_conn,
                                            ipaca_config_factory,
                                            ca_keypair, ldap_server):
    certs = CertificateRepository(
        ipaca_conn, ipaca_config_factory(timezone='Europe/Zurich'),
        clock=FixedClock(datetime.datetime(2026, 10, 23, 1, 20, 45,
                                           tzinfo=UTC)))
    der = make_leaf_certificate(
        ca_keypair, serial=12345,
        not_before=datetime.datetime(2026, 10, 23, 1, 20, 42, tzinfo=UTC))
    record = certs.add(der, 'ipara', 1, 'caIPAserviceCert')
    when = datetime.datetime(2026, 10, 23, 1, 20, 45, tzinfo=UTC)
    certs.mark_revoked(record.serial, codec.RevocationInfo(when, 1),
                       'ipara', when)
    raw = ldap_server.entry(record.dn)
    # the values the Zurich JVM wrote for tzprobe-zurich (MANIFEST 6.1)
    assert raw['notBefore'] == [b'20261023032042Z']
    assert raw['revokedOn'] == [b'20261023032045Z']
    assert raw['revInfo'] == [b'20261023032045Z;CRLReasonExtension=1']
    assert raw['dateOfCreate'] == [b'20261023032045Z']
    assert certs.get(record.serial).revoked_on == when


def test_set_status_with_compare_and_swap(certs, ca_keypair):
    record = _add(certs, ca_keypair, 2001)
    certs.set_status(record.serial, constants.CERT_STATUS_EXPIRED,
                     expected=constants.CERT_STATUS_VALID)
    assert certs.get(record.serial).status == constants.CERT_STATUS_EXPIRED
    with pytest.raises(errors.ConcurrentModification):
        certs.set_status(record.serial, constants.CERT_STATUS_EXPIRED,
                         expected=constants.CERT_STATUS_VALID)
    certs.set_status(record.serial, constants.CERT_STATUS_VALID)
    with pytest.raises(errors.CAValueError):
        certs.set_status(record.serial, 'BOGUS')


def _store_status(ldap_server, record, *values):
    """Write several ``certStatus`` values, as replication leaves them
    after two servers swapped the status concurrently (DATA-3)."""
    with ldap_server.admin() as conn:
        conn.modify_s(str(record.dn), [(ldap.MOD_REPLACE, 'certStatus',
                                        [v.encode() for v in values])])


def _stored_status(ldap_server, record):
    return sorted(ldap_server.entry(record.dn, ['certStatus'])['certStatus'])


@pytest.mark.parametrize('values, expected', [
    (('EXPIRED', 'REVOKED'), 'REVOKED'),
    (('REVOKED', 'EXPIRED'), 'REVOKED'),
    (('REVOKED_EXPIRED', 'REVOKED'), 'REVOKED'),
    (('VALID', 'REVOKED_EXPIRED'), 'REVOKED_EXPIRED'),
    (('VALID', 'EXPIRED'), 'EXPIRED'),
    (('INVALID', 'VALID'), 'VALID'),
    (('BOGUS', 'VALID'), 'VALID'),
    (('ZZZ', 'AAA'), 'AAA'),
])
def test_several_status_values_resolve_deterministically(ca_keypair, values,
                                                         expected):
    der = make_leaf_certificate(ca_keypair, serial=5)
    for order in (values, values[::-1]):
        entry = RawEntry('cn=5,ou=certificateRepository,ou=ca,o=ipaca', {
            'userCertificate;binary': [der],
            'certStatus': [v.encode() for v in order]})
        assert CertRecord.from_entry(entry, UTC).status == expected


def test_get_repairs_several_status_values(certs, ca_keypair, ldap_server):
    record = _add(certs, ca_keypair, 2101)
    _store_status(ldap_server, record, 'EXPIRED', 'REVOKED')
    assert certs.get(record.serial).status == constants.CERT_STATUS_REVOKED
    assert _stored_status(ldap_server, record) == [b'REVOKED']


def test_status_changes_of_several_values(certs, ca_keypair, ldap_server,
                                          clock):
    # the next status transition collapses the values (PROBE-R4 left
    # [REVOKED, REVOKED_EXPIRED] behind)
    record = _add(certs, ca_keypair, 2201)
    _store_status(ldap_server, record, 'REVOKED', 'REVOKED_EXPIRED')
    certs.set_status(record.serial, constants.CERT_STATUS_REVOKED_EXPIRED,
                     expected=constants.CERT_STATUS_REVOKED)
    assert _stored_status(ldap_server, record) == [b'REVOKED_EXPIRED']
    # the swap compares with the status as read, not with one of the
    # values: a revoked record never becomes EXPIRED
    past = datetime.datetime(2020, 1, 1, tzinfo=UTC)
    old = _add(certs, ca_keypair, 2202, not_before=past, days=30)
    _store_status(ldap_server, old, 'VALID', 'REVOKED')
    with pytest.raises(errors.ConcurrentModification):
        certs.set_status(old.serial, constants.CERT_STATUS_EXPIRED,
                         expected=constants.CERT_STATUS_VALID)
    due = [(r.serial, new) for r, new in
           certs.iter_status_transitions(NOW, 100, 10)]
    assert due == [(old.serial, constants.CERT_STATUS_REVOKED_EXPIRED)]
    # a revocation removes every stored value
    other = _add(certs, ca_keypair, 2203)
    _store_status(ldap_server, other, 'EXPIRED', 'VALID')
    when = datetime.datetime(2026, 10, 23, 1, 0, 39, tzinfo=UTC)
    certs.mark_revoked(other.serial, codec.RevocationInfo(when, 1), 'ipara',
                       when)
    assert _stored_status(ldap_server, other) == [b'REVOKED']


def _status_modifies(calls, record):
    return [mods for dn, mods in calls if DN(dn) == record.dn]


def test_status_swaps_are_followed_by_replace(certs, ca_keypair, clock,
                                              ldap_modifies):
    """DATA-3: a compare-and-swap (MOD_DELETE + MOD_ADD) alone leaves two
    values when two servers swap within the replication delay; a second
    modify MOD_REPLACE makes replication converge to one value."""
    record = _add(certs, ca_keypair, 2301)
    certs.set_status(record.serial, constants.CERT_STATUS_EXPIRED,
                     expected=constants.CERT_STATUS_VALID)
    swap, replace = _status_modifies(ldap_modifies, record)
    assert swap[:2] == [(ldap.MOD_DELETE, 'certStatus', [b'VALID']),
                        (ldap.MOD_ADD, 'certStatus', [b'EXPIRED'])]
    assert replace == [(ldap.MOD_REPLACE, 'certStatus', [b'EXPIRED'])]
    del ldap_modifies[:]
    when = datetime.datetime(2026, 10, 23, 1, 0, 39, tzinfo=UTC)
    hold = codec.RevocationInfo(when, constants.REASON_CERTIFICATE_HOLD)
    certs.mark_revoked(record.serial, hold, 'ipara', when)
    swap, replace = _status_modifies(ldap_modifies, record)
    assert swap[0] == (ldap.MOD_DELETE, 'certStatus', [b'EXPIRED'])
    assert replace == [(ldap.MOD_REPLACE, 'certStatus', [b'REVOKED'])]
    del ldap_modifies[:]
    certs.mark_unrevoked(record.serial)
    swap, replace = _status_modifies(ldap_modifies, record)
    assert replace == [(ldap.MOD_REPLACE, 'certStatus', [b'VALID'])]
    # a lost swap is not followed by a replace
    del ldap_modifies[:]
    with pytest.raises(errors.ConcurrentModification):
        certs.mark_unrevoked(record.serial)
    with pytest.raises(errors.ConcurrentModification):
        certs.set_status(record.serial, constants.CERT_STATUS_VALID,
                         expected=constants.CERT_STATUS_EXPIRED)
    assert _status_modifies(ldap_modifies, record) == []
    # an unconditional status write is one MOD_REPLACE already
    certs.set_status(record.serial, constants.CERT_STATUS_EXPIRED)
    [single] = _status_modifies(ldap_modifies, record)
    assert single[0] == (ldap.MOD_REPLACE, 'certStatus', [b'EXPIRED'])


def test_link_renewal(certs, ca_keypair, ldap_server):
    old = _add(certs, ca_keypair, 3001)
    certs.link_renewal(old.serial, 3002)
    record = certs.get(old.serial)
    assert record.auto_renew == constants.AUTO_RENEW_DONE
    assert record.meta_info['renewedCertSerialNo'] == '3002'
    certs.link_renewal(old.serial, 3003)
    raw = ldap_server.entry(old.dn)
    assert sorted(raw['metaInfo']) == sorted([
        b'requestId:4001', b'profileId:caIPAserviceCert',
        b'renewedCertSerialNo:3003'])


def test_iter_revoked_filter(certs, ca_keypair, ca_keypair_factory, clock):
    sub = ca_keypair_factory(subject='CN=Sub One,O=IPA.TEST')
    when = NOW - datetime.timedelta(hours=1)
    host = [_add(certs, ca_keypair, 5000 + i) for i in range(4)]
    other = make_leaf_certificate(sub, serial=6000)
    other = certs.add(other, 'ipara', 1, 'p')
    for record in host[:3] + [other]:
        certs.mark_revoked(record.serial, codec.RevocationInfo(when, 4),
                           'ipara', when)
    certs.set_status(host[2].serial, constants.CERT_STATUS_REVOKED_EXPIRED)
    found = {r.serial for r in certs.iter_revoked(HOST_CA, page_size=1)}
    assert found == {host[0].serial, host[1].serial}
    found = {r.serial for r in certs.iter_revoked(HOST_CA,
                                                  include_expired=True)}
    assert found == {host[0].serial, host[1].serial, host[2].serial}
    found = {r.serial for r in certs.iter_revoked('CN=Sub One,O=IPA.TEST')}
    assert found == {other.serial}


def test_iter_status_transitions(certs, ca_keypair, clock):
    past = datetime.datetime(2020, 1, 1, tzinfo=UTC)
    expired = _add(certs, ca_keypair, 7001, not_before=past, days=30)
    valid = _add(certs, ca_keypair, 7002)
    future = _add(certs, ca_keypair, 7003,
                  not_before=NOW + datetime.timedelta(days=1))
    revoked = _add(certs, ca_keypair, 7004, not_before=past, days=30)
    certs.mark_revoked(revoked.serial, codec.RevocationInfo(past, 1),
                       'ipara', past)
    assert future.status == constants.CERT_STATUS_INVALID
    due = {r.serial: new for r, new in certs.iter_status_transitions(
        NOW, max_records=100, page_size=2)}
    assert due == {expired.serial: constants.CERT_STATUS_EXPIRED,
                   revoked.serial: constants.CERT_STATUS_REVOKED_EXPIRED}
    later = NOW + datetime.timedelta(days=2)
    due = dict((r.serial, new) for r, new in
               certs.iter_status_transitions(later, 100, 10))
    assert due[future.serial] == constants.CERT_STATUS_VALID
    assert valid.serial not in due
    # applying the transitions with CAS, as the worker does (at most
    # max_records per transition kind)
    for record, new in certs.iter_status_transitions(NOW, 1, 10):
        certs.set_status(record.serial, new, expected=record.status)
    assert list(certs.iter_status_transitions(NOW, 100, 10)) == []
    assert certs.get(expired.serial).status == \
        constants.CERT_STATUS_EXPIRED
    assert certs.get(revoked.serial).status == \
        constants.CERT_STATUS_REVOKED_EXPIRED


def test_search_sorted_paging(certs, ca_keypair):
    serials = [(1 << 127) | n for n in (90, 5, 77, 31, 12, 64, 3)]
    for serial in serials:
        _add(certs, ca_keypair, serial)
    _add(certs, ca_keypair, 8, subject='CN=other.ipa.test,O=IPA.TEST')
    empty = CertSearchCriteria.from_json({})
    everything = [r.serial for r in certs.search(empty, size=100)]
    assert everything == sorted(serials + [8])
    page = certs.search(empty, start=2, size=3)
    assert [r.serial for r in page] == sorted(serials + [8])[2:5]
    assert certs.search(empty, start=100, size=3) == []
    assert certs.search(empty, size=0) == []
    criteria = CertSearchCriteria.from_json(
        {'commonName': 'other.ipa.test', 'subjectInUse': True})
    assert [r.serial for r in certs.search(criteria)] == [8]
    criteria = CertSearchCriteria.from_json(
        {'serialFrom': str(serials[1]), 'serialTo': str(serials[0])})
    assert [r.serial for r in certs.search(criteria, size=100)] == \
        sorted(s for s in serials if serials[1] <= s <= serials[0])
    with pytest.raises(errors.CAValueError):
        certs.search(empty, start=-1)


def test_search_cap(ipaca_conn, ipaca_config_factory, ca_keypair):
    certs = CertificateRepository(ipaca_conn,
                                  ipaca_config_factory(search_size_limit=3))
    for serial in (50, 40, 30, 20, 10):
        _add(certs, ca_keypair, serial)
    assert [r.serial for r in certs.find('(certStatus=*)', size=10)] == \
        [10, 20, 30]
    assert [r.serial for r in certs.find('(certStatus=*)', start=2,
                                         size=10)] == [30]


def test_search_skips_undecodable_records(certs, ca_keypair, ldap_server):
    good = _add(certs, ca_keypair, 9001)
    with ldap_server.admin() as conn:
        conn.add_s('cn=9002,' + str(constants.CERT_REPOSITORY_DN), [
            ('objectClass', [b'top', b'certificateRecord']),
            ('cn', [b'9002']), ('serialno', [b'049002']),
            ('certStatus', [b'VALID']),
            ('userCertificate;binary', [b'\x30\x03\x02\x01\x01'])])
    found = certs.find('(certStatus=VALID)', size=10)
    assert [r.serial for r in found] == [good.serial]
    with pytest.raises(errors.CodecError):
        certs.get(9002)


def test_find_by_public_key_and_subject(certs, ca_keypair):
    record = _add(certs, ca_keypair, 9101,
                  subject='CN=key.ipa.test,O=IPA.TEST')
    spki = codec.cert_record_attributes(
        record.certificate, UTC, NOW, 'x', None, None)['publicKeyData'][0]
    assert [r.serial for r in certs.find_by_public_key(spki)] == [9101]
    assert certs.find_by_public_key(b'\x30\x00') == []
    assert [r.serial for r in certs.find_by_subject(
        'CN=key.ipa.test,O=IPA.TEST')] == [9101]
    assert [r.serial for r in certs.find_by_subject(
        'cn=KEY.ipa.test,o=IPA.TEST')] == [9101]
    with pytest.raises(errors.CAValueError):
        certs.find_by_public_key('x')


def test_iter_expired_before_and_delete(certs, ca_keypair):
    old = _add(certs, ca_keypair, 9201,
               not_before=datetime.datetime(2020, 1, 1, tzinfo=UTC),
               days=10)
    _add(certs, ca_keypair, 9202)
    cutoff = datetime.datetime(2025, 1, 1, tzinfo=UTC)
    assert [r.serial for r in certs.iter_expired_before(cutoff, 10, 0)] == \
        [old.serial]
    # notAfter equal to the cutoff is not "before" it (PruningJob)
    exact = old.not_after
    assert list(certs.iter_expired_before(exact, 10, None)) == []
    certs.delete(old.serial)
    assert not certs.exists(old.serial)
    with pytest.raises(errors.EntryNotFound):
        certs.delete(old.serial)


def test_sample_stored_dates(certs, ca_keypair):
    for serial in (1, 2, 3):
        _add(certs, ca_keypair, 9300 + serial)
    sample = certs.sample_stored_dates(limit=2)
    assert len(sample) == 2
    stored, der_not_before, creator, created = sample[0]
    assert stored == '20261023010000Z'
    assert der_not_before == datetime.datetime(2026, 10, 23, 1, tzinfo=UTC)
    assert creator == DN('cn=Directory Manager')
    assert created.tzinfo is not None
    assert sample[0][3] >= sample[1][3]
    assert certs.sample_stored_dates(
        exclude_creator='cn=Directory Manager') == []
    assert len(certs.sample_stored_dates(
        creator='cn=directory manager', limit=10)) == 3
    future = datetime.datetime(2100, 1, 1, tzinfo=UTC)
    assert certs.sample_stored_dates(created_after=future) == []
    with pytest.raises(errors.CAValueError):
        certs.sample_stored_dates(limit=0)


def test_from_entry_reads_usercertificate_without_binary(ca_keypair):
    der = make_leaf_certificate(ca_keypair, serial=17)
    entry = RawEntry('cn=17,' + str(constants.CERT_REPOSITORY_DN), {
        'userCertificate': [der], 'certStatus': ['REVOKED'],
        'revInfo': ['20261023010039Z;CRLReasonExtension=0'],
        'metaInfo': ['requestId:abc']})
    record = CertRecord.from_entry(entry, UTC)
    assert record.serial == 17
    assert record.revocation_reason == 0
    assert record.request_id is None
    assert record.is_revoked
    with pytest.raises(errors.CodecError):
        CertRecord.from_entry(RawEntry('cn=1,o=ipaca', {}), UTC)


def test_golden_zones_decode(ipaca_conn, ipaca_config_factory):
    """Decoding with the configured zone yields the DER validity."""
    for _dn, attrs in golden_records('tzprobe/tzprobe-records.ldif',
                                     'certificateRecord'):
        tz = record_zone(attrs)
        record = CertRecord.from_entry(RawEntry(_dn, attrs), tz)
        assert codec.date_from_db(golden_attr(attrs, 'notBefore')[0],
                                  tz) == record.not_before
        if golden_attr(attrs, 'revokedOn'):
            assert record.revoked_on == record.revocation.revocation_date
