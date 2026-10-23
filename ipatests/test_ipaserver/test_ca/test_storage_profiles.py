#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.storage.profiles` (design 8.7, 13.9)."""

import pytest

from ipaserver.ca import errors
from ipaserver.ca.storage.base import RawEntry
from ipaserver.ca.storage.profiles import (
    ProfileRecord, ProfileRepository, property_value)
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    golden_records, ipaca_config_factory, strip_operational)

CONFIG = b'''auth.instance_id=raCertAuth
classId=caEnrollImpl
desc=This certificate profile is for enrolling server certificates.
enable=true
enableBy=ipara
name=IPA-RA Agent-Authenticated Server Certificate Enrollment
'''


def test_property_value():
    assert property_value(CONFIG, 'enable') == 'true'
    assert property_value(CONFIG, 'enableBy') == 'ipara'
    assert property_value(CONFIG, 'missing') is None
    text = ('# comment\n! other\n  enable : false\nkey value\n'
            'multi=a\\\n   b\nenable=true\nenable\n')
    assert property_value(text, 'key') == 'value'
    assert property_value(text, 'multi') == 'ab'
    # last occurrence wins (java.util.Properties); a bare key is empty
    assert property_value(text, 'enable') == ''
    assert property_value('enable=true\nenable = false', 'enable') == \
        'false'
    assert property_value('a\\=b=c', 'a\\=b') == 'c'


def test_record_flags():
    record = ProfileRecord('caIPAserviceCert', 'caEnrollImpl', CONFIG)
    assert record.enabled and record.enabled_by == 'ipara'
    record = ProfileRecord('x', 'caEnrollImpl', b'enable=false\n')
    assert not record.enabled and record.enabled_by is None
    assert not ProfileRecord('x', 'caEnrollImpl', b'').enabled


def test_golden_profiles_parse():
    records = [ProfileRecord.from_entry(RawEntry(dn, attrs))
               for dn, attrs in golden_records('ldif/o=ipaca.ldif',
                                               'certProfile')]
    assert len(records) == 103
    by_id = {r.profile_id: r for r in records}
    user = by_id['IPAuserCert']
    assert user.enabled and user.enabled_by == 'ipara'
    assert user.class_id == 'caEnrollImpl'
    assert by_id['caIPAserviceCert'].enabled
    assert any(not r.enabled for r in records)
    assert all(r.config for r in records)


@pytest.fixture
def profiles(ipaca_conn, ipaca_config_factory):
    return ProfileRepository(ipaca_conn, ipaca_config_factory())


@pytest.mark.ldapserver
def test_crud(profiles, ldap_server):
    profiles.add('caTestProfile', 'caEnrollImpl', CONFIG)
    assert profiles.exists('caTestProfile')
    record = profiles.get('caTestProfile')
    assert record.config == CONFIG and record.enabled
    assert record.entry_usn > 0
    raw = ldap_server.entry(record.dn)
    assert sorted(raw['objectClass']) == [b'certProfile', b'top']
    with pytest.raises(errors.EntryExists):
        profiles.add('caTestProfile', 'caEnrollImpl', CONFIG)
    profiles.update('caTestProfile', b'enable=false\n',
                    class_id='caUserCertEnrollImpl')
    record = profiles.get('caTestProfile')
    assert not record.enabled
    assert record.class_id == 'caUserCertEnrollImpl'
    profiles.add('aOther', 'caEnrollImpl', 'enable=true\n')
    assert [r.profile_id for r in profiles.list()] == ['caTestProfile',
                                                       'aOther']
    profiles.delete('caTestProfile')
    assert not profiles.exists('caTestProfile')
    with pytest.raises(errors.EntryNotFound):
        profiles.get('caTestProfile')
    with pytest.raises(errors.EntryNotFound):
        profiles.update('caTestProfile', CONFIG)


@pytest.mark.ldapserver
def test_dogtag_entries_round_trip(profiles, ldap_server):
    golden = golden_records('ldif/o=ipaca.ldif', 'certProfile')[:10]
    for dn, attrs in golden:
        record = ProfileRecord.from_entry(RawEntry(dn, attrs))
        profiles.add(record.profile_id, record.class_id, record.config)
        stored = strip_operational(ldap_server.entry(dn))
        assert {k.lower(): sorted(v) for k, v in stored.items()} == \
            {k.lower(): sorted(v) for k, v in
             strip_operational(attrs).items()}
    assert len(profiles.list()) == 10


@pytest.mark.ldapserver
def test_list_keeps_directory_order(profiles):
    """W2-1: Dogtag lists its profiles in LDAP load order (a
    LinkedHashMap filled from the directory search), not by id."""
    ids = ['zLast', 'caTestProfile', 'AdminCert', 'mid', 'aFirst']
    for profile_id in ids:
        profiles.add(profile_id, 'caEnrollImpl', CONFIG)
    assert [r.profile_id for r in profiles.list()] == ids
    # an update keeps the position, a re-added profile goes to the end
    profiles.update('caTestProfile', b'enable=false\n')
    assert [r.profile_id for r in profiles.list()] == ids
    profiles.delete('AdminCert')
    profiles.add('AdminCert', 'caEnrollImpl', CONFIG)
    assert [r.profile_id for r in profiles.list()] == [
        'zLast', 'caTestProfile', 'mid', 'aFirst', 'AdminCert']


@pytest.mark.ldapserver
def test_validation(profiles):
    with pytest.raises(errors.CAValueError):
        profiles.add('1bad', 'caEnrollImpl', CONFIG)
    with pytest.raises(errors.CAValueError):
        profiles.add('good', 'unknownImpl', CONFIG)
    with pytest.raises(errors.CAValueError):
        profiles.add('good', 'caEnrollImpl', b'')
    with pytest.raises(errors.CAValueError):
        profiles.add('good', 'caEnrollImpl', b'x' * (1024 * 1024 + 1))
    with pytest.raises(errors.CAValueError):
        profiles.get('a,b')
    # stored Dogtag ids that IPA would not accept are still readable
    with pytest.raises(errors.EntryNotFound):
        profiles.get('estFullcmcDeviceCert')
