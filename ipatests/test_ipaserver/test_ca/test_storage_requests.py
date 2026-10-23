#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.storage.requests` (design 8.4, 13.6)."""

import datetime

import ldap
import pytest

from ipapython.dn import DN

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.clock import FixedClock
from ipaserver.ca.storage.base import RawEntry
from ipaserver.ca.storage.requests import (
    ExtData, ORDER_ID, ORDER_SERVER, RequestRecord, RequestRepository)
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    golden_records, ipaca_config_factory, ldap_modifies, record_zone,
    strip_operational)

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 10, 23, 1, 1, 1, tzinfo=UTC)


# ---------------------------------------------------------------------------
# ExtData
# ---------------------------------------------------------------------------

def test_extdata_basics():
    ext = ExtData({'profileId': ' caIPAserviceCert ', 'Empty': '  '})
    assert ext.get('PROFILEID') == 'caIPAserviceCert'
    assert 'profileid' in ext and 'empty' not in ext
    ext.set('auth_token', {'uid': 'ipara', 'UserDN': 'uid=ipara', 'x': ''})
    assert ext.get('auth_token') == {'uid': 'ipara', 'userdn': 'uid=ipara'}
    value = ext.get('auth_token')
    value['uid'] = 'changed'
    assert ext.get('auth_token')['uid'] == 'ipara'
    ext.set('profileId', '')
    assert 'profileId' not in ext
    ext.delete('auth_token')
    ext.delete('missing')
    assert len(ext) == 0
    assert ext.get('missing', 'd') == 'd'
    with pytest.raises(errors.CAValueError):
        ext.set('x', 5)
    with pytest.raises(errors.CAValueError):
        ext.set('', 'x')
    with pytest.raises(errors.CAValueError):
        ext.set('k', {'sub': 1})


def test_extdata_typed_helpers():
    ext = ExtData()
    der = bytes(range(200))
    ext.set_bytes('req_issued_cert', der)
    assert ext.get_bytes('req_issued_cert') == der
    assert '\r\n' in ext.get('req_issued_cert')
    ext.set_int('result', 1)
    assert ext.get('result') == '1' and ext.get_int('result') == 1
    ext.set_list('old_serials', ['5', '7'])
    assert ext.get('old_serials') == {'0': '5', '1': '7'}
    assert ext.get_list('old_serials') == ['5', '7']
    assert ext.get_list('result') == ['1']
    assert ext.get_list('missing') == []
    assert ext.get_bytes('missing') is None and ext.get_int('nope') is None
    ext.set('bad', {'a': 'x'})
    with pytest.raises(errors.CodecError):
        ext.get_list('bad')
    with pytest.raises(errors.CodecError):
        ext.get_bytes('bad')
    ext.set('text', 'abc')
    with pytest.raises(errors.CodecError):
        ext.get_int('text')
    with pytest.raises(errors.CAValueError):
        ext.set_int('x', '1')
    copy = ext.copy()
    assert copy == ext
    copy.set('text', 'other')
    assert ext.get('text') == 'abc'


def test_extdata_ldap_mapping():
    ext = ExtData()
    ext.set('req_subject_name.cn', 'web1.ipa.test')
    ext.set('auth_token', {'uid': 'ipara'})
    ext.set('auth_token-uid', 'ipara')
    attrs = ext.to_ldap()
    assert attrs == {
        'extdata-req--005fsubject--005fname--002ecn': [b'web1.ipa.test'],
        'extdata-auth--005ftoken;uid': [b'ipara'],
        'extdata-auth--005ftoken-uid': [b'ipara'],
    }
    entry = RawEntry('cn=1,o=ipaca', dict(attrs, requestState=['begin']))
    assert ExtData.from_ldap(entry) == ext


@pytest.mark.parametrize('attrs', [
    {'extdata-a': [b'1', b'2']},
    {'extdata-a': [b'1'], 'extdata-a;b': [b'2']},
    {'extdata-a;b;c': [b'1']},
    {'extdata-a--zz': [b'1']},
    {'extdata-a': [b'\xff']},
])
def test_extdata_from_ldap_rejects(attrs):
    with pytest.raises(errors.CodecError):
        ExtData.from_ldap(RawEntry('cn=1,o=ipaca', attrs))


def test_golden_extdata_round_trip():
    """Decoding and re-encoding every Dogtag request is byte-identical."""
    count = 0
    for dn, attrs in golden_records('ldif/o=ipaca.ldif', 'request'):
        entry = RawEntry(dn, attrs)
        ext = ExtData.from_ldap(entry)
        golden = {k.lower(): v for k, v in attrs.items()
                  if k.lower().startswith('extdata-')}
        assert {k.lower(): v for k, v in ext.to_ldap().items()} == golden
        record = RequestRecord.from_entry(entry, record_zone(attrs))
        assert record.request_id == int(dn.split(',')[0][3:])
        assert record.ext.get('requestId') == str(record.request_id)
        count += 1
    assert count >= 90


def test_golden_request_shapes():
    """The three auth token spellings of design 8.4 are all readable."""
    seen = set()
    for dn, attrs in golden_records('ldif/o=ipaca.ldif', 'request'):
        ext = ExtData.from_ldap(RawEntry(dn, attrs))
        if ext.get('auth_token.uid'):
            seen.add('dotted')
        token = ext.get('auth_token')
        if isinstance(token, dict):
            seen.add('dict')
            if 'sslclientcert' in token:
                cert = codec.extdata_bytes_decode(token['sslclientcert'])
                assert cert[0] == 0x30
        if ext.get('auth_token-uid'):
            seen.add('flat')
        if ext.get('requesttype') == 'revocation':
            assert ext.get_list('old_certs')
            assert ext.get_list('cert_info')
    assert seen == {'dotted', 'dict', 'flat'}


# ---------------------------------------------------------------------------
# repository
# ---------------------------------------------------------------------------

@pytest.fixture
def clock():
    return FixedClock(NOW)


@pytest.fixture
def requests_repo(ipaca_conn, ipaca_config_factory, clock):
    return RequestRepository(ipaca_conn, ipaca_config_factory(),
                             clock=clock)


def _enrollment_ext():
    ext = ExtData()
    ext.set('profileId', 'caIPAserviceCert')
    ext.set('requestType', 'enrollment')
    ext.set('auth_token.uid', 'ipara')
    ext.set_bytes('req_extensions', codec.request_extensions_to_db([]))
    return ext


@pytest.mark.ldapserver
def test_create_get_update(requests_repo, clock, ldap_server):
    record = requests_repo.create(constants.REQUEST_TYPE_ENROLLMENT,
                                  constants.REQUEST_STATE_BEGIN,
                                  _enrollment_ext())
    assert record.request_id.bit_length() == 128
    assert record.ext.get('requestid') == str(record.request_id)
    assert record.created == NOW and record.modified == NOW
    raw = ldap_server.entry(record.dn)
    assert sorted(raw['objectClass']) == [b'extensibleObject', b'request',
                                          b'top']
    assert raw['requestId'] == [codec.bigint_to_db(
        record.request_id).encode()]
    assert raw['extdata-req--005fextensions'] == [b'owIwAA==']
    assert 'requestOwner' not in raw

    stored = requests_repo.get(record.request_id)
    assert stored.request_type == 'enrollment'
    assert stored.request_state == 'begin'
    assert stored.ext == record.ext
    stored.request_state = constants.REQUEST_STATE_COMPLETE
    stored.ext.set('requestStatus', 'complete')
    stored.ext.delete('auth_token.uid')
    stored.ext.set('auth_token', {'uid': 'ipara', 'userid': 'ipara'})
    stored.owner = 'ipara'
    clock.advance(5)
    updated = requests_repo.update(stored)
    assert updated.request_state == 'complete'
    assert updated.owner == 'ipara'
    assert updated.created == NOW
    assert updated.modified == NOW + datetime.timedelta(seconds=5)
    raw = ldap_server.entry(record.dn)
    assert 'extdata-auth--005ftoken--002euid' not in raw
    assert raw['extdata-auth--005ftoken;userid'] == [b'ipara']
    assert raw['extdata-requeststatus'] == [b'complete']
    assert raw['requestOwner'] == [b'ipara']


@pytest.mark.ldapserver
def test_update_without_loaded_snapshot(requests_repo):
    created = requests_repo.create('enrollment', 'pending',
                                   _enrollment_ext())
    record = RequestRecord(created.request_id, 'enrollment', 'rejected',
                           ExtData({'errorCode': '3'}))
    updated = requests_repo.update(record)
    assert updated.ext.keys() == ['errorcode', 'requestid']


@pytest.mark.ldapserver
def test_update_writes_realm(requests_repo, ldap_server):
    created = requests_repo.create('enrollment', 'begin',
                                   _enrollment_ext())
    assert 'realm' not in ldap_server.entry(created.dn)
    record = requests_repo.get(created.request_id)
    record.request_state = 'complete'
    updated = requests_repo.update(record)
    assert updated.realm is None
    assert 'realm' not in ldap_server.entry(created.dn)
    updated.realm = 'IPA.TEST'
    updated = requests_repo.update(updated)
    assert updated.realm == 'IPA.TEST'
    assert ldap_server.entry(created.dn)['realm'] == [b'IPA.TEST']
    updated.realm = ''
    with pytest.raises(errors.CAValueError):
        requests_repo.update(updated)


@pytest.mark.ldapserver
def test_update_state_compare_and_swap(requests_repo):
    record = requests_repo.create('enrollment', 'pending',
                                  _enrollment_ext())
    first = requests_repo.get(record.request_id)
    second = requests_repo.get(record.request_id)
    first.request_state = 'approved'
    requests_repo.update(first, expected_state='pending')
    second.request_state = 'rejected'
    with pytest.raises(errors.ConcurrentModification):
        requests_repo.update(second, expected_state='pending')
    assert requests_repo.get(record.request_id).request_state == 'approved'


@pytest.mark.ldapserver
def test_state_swap_is_followed_by_replace(requests_repo, ldap_modifies):
    """DATA-3: the compare-and-swap of ``requestState`` (not SINGLE-VALUE)
    is followed by a MOD_REPLACE, so that replication keeps one value."""
    record = requests_repo.create('enrollment', 'pending',
                                  _enrollment_ext())
    record.request_state = 'complete'
    requests_repo.update(record, expected_state='pending')
    mods = [m for dn, m in ldap_modifies if DN(dn) == record.dn]
    assert len(mods) == 2
    assert mods[0][:2] == [(ldap.MOD_DELETE, 'requestState', [b'pending']),
                           (ldap.MOD_ADD, 'requestState', [b'complete'])]
    assert mods[1] == [(ldap.MOD_REPLACE, 'requestState', [b'complete'])]
    # a plain update is one modify with MOD_REPLACE
    del ldap_modifies[:]
    requests_repo.update(requests_repo.get(record.request_id))
    [single] = [m for dn, m in ldap_modifies if DN(dn) == record.dn]
    assert single[0] == (ldap.MOD_REPLACE, 'requestState', [b'complete'])


@pytest.mark.parametrize('values, expected', [
    (('complete', 'rejected'), 'complete'),
    (('canceled', 'rejected'), 'rejected'),
    (('pending', 'approved'), 'approved'),
    (('begin', 'svc_pending'), 'svc_pending'),
    (('pending', 'unknown'), 'pending'),
])
def test_several_states_resolve_deterministically(values, expected):
    for order in (values, values[::-1]):
        entry = RawEntry('cn=7,ou=ca,ou=requests,o=ipaca', {
            'requestId': [b'017'],
            'requestState': [v.encode() for v in order]})
        assert RequestRecord.from_entry(entry, UTC).request_state == \
            expected


@pytest.mark.ldapserver
def test_get_repairs_several_states(requests_repo, ldap_server):
    """PROBE-R3: approval on one server and rejection on another left
    ``requestState: complete`` and ``rejected``; every server reads
    ``complete`` and the first read repairs the entry."""
    record = requests_repo.create('enrollment', 'pending',
                                  _enrollment_ext())
    stale = requests_repo.get(record.request_id)
    with ldap_server.admin() as conn:
        conn.modify_s(str(record.dn), [(ldap.MOD_REPLACE, 'requestState',
                                        [b'rejected', b'complete'])])
    assert requests_repo.get(record.request_id).request_state == 'complete'
    assert ldap_server.entry(record.dn)['requestState'] == [b'complete']
    # a swap from a state that is no longer the only one loses cleanly
    with ldap_server.admin() as conn:
        conn.modify_s(str(record.dn), [(ldap.MOD_REPLACE, 'requestState',
                                        [b'pending', b'complete'])])
    stale.request_state = 'complete'
    with pytest.raises(errors.ConcurrentModification):
        requests_repo.update(stale, expected_state='pending')


@pytest.mark.ldapserver
def test_create_with_id_and_collisions(requests_repo):
    record = requests_repo.create('revocation', 'complete', ExtData(),
                                  request_id=12345)
    assert record.request_id == 12345
    with pytest.raises(errors.EntryExists):
        requests_repo.create('revocation', 'complete', ExtData(),
                             request_id=12345)
    for kwargs in (dict(request_type=''), dict(request_state='done'),
                   dict(ext={'a': 'b'}), dict(request_id=0)):
        args = dict(request_type='enrollment', request_state='begin',
                    ext=ExtData())
        args.update(kwargs)
        with pytest.raises(errors.CAValueError):
            requests_repo.create(**args)


@pytest.mark.ldapserver
def test_find_stale_delete(requests_repo, clock):
    ids = []
    for state in ('pending', 'complete', 'pending', 'rejected'):
        ids.append(requests_repo.create('enrollment', state,
                                        ExtData()).request_id)
        clock.advance(60)
    pending = requests_repo.find(state='pending')
    assert [r.request_id for r in pending] == sorted([ids[0], ids[2]])
    assert len(requests_repo.find()) == 4
    assert [r.request_id for r in requests_repo.find(start=1, size=2)] == \
        sorted(ids)[1:3]
    assert requests_repo.find(size=0) == []
    cutoff = NOW + datetime.timedelta(seconds=150)
    stale = {r.request_id for r in requests_repo.iter_stale(cutoff, 10, 0)}
    assert stale == {ids[0], ids[2]}
    requests_repo.delete(ids[0])
    with pytest.raises(errors.EntryNotFound):
        requests_repo.get(ids[0])
    with pytest.raises(errors.EntryNotFound):
        requests_repo.delete(ids[0])


@pytest.mark.ldapserver
def test_find_orders_min_id_and_count(requests_repo):
    """The two Dogtag listing orders (W2-6): ORDER_SERVER is the
    directory's order (v2 ``pagedSearch``), ORDER_ID ascending ids with an
    optional first id (v1 VLV target; past the end: the highest id
    only); ``count`` is ``getTotalRequestsByFilter``."""
    added = [(50, 'complete'), (10, 'pending'), (30, 'complete'),
             (20, 'complete'), (40, 'rejected')]
    for request_id, state in added:
        requests_repo.create('enrollment', state, ExtData(),
                             request_id=request_id)

    def ids(**kwargs):
        return [r.request_id for r in requests_repo.find(**kwargs)]

    # directory order is the order of the adds
    assert ids(order=ORDER_SERVER) == [50, 10, 30, 20, 40]
    assert ids(order=ORDER_SERVER, start=1, size=2) == [10, 30]
    assert ids(order=ORDER_SERVER, start=5) == []
    assert ids(order=ORDER_SERVER, state='complete', start=1) == [30, 20]
    assert ids() == [10, 20, 30, 40, 50]
    assert ids(order=ORDER_ID) == ids()
    assert ids(min_id=25, size=2) == [30, 40]
    assert ids(min_id=30) == [30, 40, 50]
    assert ids(min_id=-5, size=1) == [10]
    assert ids(min_id=0) == ids()
    # past the end: VLV positions at the last entry
    assert ids(min_id=51) == [50]
    assert ids(min_id=1 << 200, state='complete') == [50]
    assert ids(min_id=51, size=0) == []
    assert ids(min_id=51, state='canceled') == []
    assert ids(min_id=15, state='complete', size=1) == [20]
    assert requests_repo.count() == 5
    assert requests_repo.count(state='complete') == 3
    assert requests_repo.count(state='complete',
                               request_type='enrollment') == 3
    assert requests_repo.count(request_type='renewal') == 0
    for kwargs in (dict(order='bogus'), dict(order=ORDER_SERVER, min_id=1),
                   dict(min_id='1'), dict(min_id=True), dict(start=-1),
                   dict(size=-1)):
        with pytest.raises(errors.CAValueError):
            requests_repo.find(**kwargs)


@pytest.mark.ldapserver
def test_kra_request_base(ipaca_conn, ipaca_config_factory):
    repo = RequestRepository(ipaca_conn, ipaca_config_factory(),
                             base_dn=constants.KRA_REQUESTS_DN)
    record = repo.create('securityDataEnrollment', 'complete', ExtData())
    assert record.dn == DN(('cn', str(record.request_id)),
                           constants.KRA_REQUESTS_DN)


@pytest.mark.ldapserver
def test_ng_request_equals_dogtag_request(requests_repo, clock,
                                          ldap_server):
    """Writing a Dogtag request's data back yields the same attributes."""
    count = 0
    for dn, attrs in golden_records('ldif/o=ipaca.ldif', 'request')[:20]:
        entry = RawEntry(dn, attrs)
        golden = RequestRecord.from_entry(entry, UTC)
        clock.set(golden.created)
        record = requests_repo.create(golden.request_type,
                                      golden.request_state, golden.ext,
                                      request_id=golden.request_id)
        if golden.modified != golden.created:
            clock.set(golden.modified)
            requests_repo.update(requests_repo.get(record.request_id))
        stored = strip_operational(ldap_server.entry(record.dn))
        expected = strip_operational(attrs)
        assert {k.lower(): sorted(v) for k, v in stored.items()} == \
            {k.lower(): sorted(v) for k, v in expected.items()}, dn
        count += 1
    assert count == 20
