#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.codec` (design 8.2, 13.1).

Every encoder is checked byte for byte against the values Dogtag 11.9
wrote on the reference oracle (``data/golden/ldif/o=ipaca.ldif`` and
``data/golden/tzprobe/tzprobe-records.ldif``, MANIFEST section 6).
"""

import base64
import datetime
import zoneinfo

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage.requests import EXTDATA_PREFIX
from ipatests.test_ipaserver.test_ca.ldapserver import (
    golden_attr, golden_records, record_zone)

UTC = datetime.timezone.utc
ZURICH = zoneinfo.ZoneInfo('Europe/Zurich')
MAIN = 'ldif/o=ipaca.ldif'
TZPROBE = 'tzprobe/tzprobe-records.ldif'

#: DateMapper attributes of Dogtag records
DATE_ATTRS = ('notBefore', 'notAfter', 'dateOfCreate', 'dateOfModify',
              'revokedOn', 'thisUpdate', 'nextUpdate')


def _text(value):
    return value.decode('utf-8')


def _all_records():
    return golden_records(MAIN) + golden_records(TZPROBE)


def _cert_records():
    return (golden_records(MAIN, 'certificateRecord') +
            golden_records(TZPROBE, 'certificateRecord'))


def _request_records():
    return (golden_records(MAIN, 'request') +
            golden_records(TZPROBE, 'request'))


# ---------------------------------------------------------------------------
# numbers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('value,encoded', [
    (0, '010'), (1, '011'), (31, '0231'), (8, '018'), (10, '0210'),
    (123456789, '09123456789'), (1234567890, '101234567890'),
])
def test_bigint_vectors(value, encoded):
    assert codec.bigint_to_db(value) == encoded
    assert codec.bigint_from_db(encoded) == value
    assert codec.bigint_from_db(encoded.encode()) == value


def test_bigint_rsn_serial():
    serial = 10278117889311788991555306948035378302
    assert codec.bigint_to_db(serial) == \
        '3810278117889311788991555306948035378302'
    assert codec.bigint_from_db('39' + str((1 << 128) - 1)) == \
        (1 << 128) - 1


@pytest.mark.parametrize('bad', [-1, True, 1.0, '1', None, 10 ** 99])
def test_bigint_to_db_rejects(bad):
    with pytest.raises(errors.CAValueError):
        codec.bigint_to_db(bad)


@pytest.mark.parametrize('bad', ['', '1', '01', '021', '0312', 'ab1',
                                 '02-1', '01١', b'\xff\xfe1'])
def test_bigint_from_db_rejects(bad):
    with pytest.raises(errors.CodecError):
        codec.bigint_from_db(bad)


@pytest.mark.parametrize('value,encoded', [
    (-1, '02-1'), (0, '010'), (19, '0219'),
    (63158400000, '1163158400000'), (604800000, '09604800000'),
    ((1 << 63) - 1, '19' + str((1 << 63) - 1)),
    (-(1 << 63), '20' + str(-(1 << 63))),
])
def test_long_vectors(value, encoded):
    assert codec.long_to_db(value) == encoded
    assert codec.long_from_db(encoded) == value


def test_long_range():
    with pytest.raises(errors.CAValueError):
        codec.long_to_db(1 << 63)
    with pytest.raises(errors.CodecError):
        codec.long_from_db('19' + str(1 << 63))
    with pytest.raises(errors.CodecError):
        codec.long_from_db('03-1')


def test_golden_numbers_round_trip():
    seen = set()
    for _dn, attrs in _all_records():
        for name, decode, encode in (
                ('serialno', codec.bigint_from_db, codec.bigint_to_db),
                ('requestId', codec.bigint_from_db, codec.bigint_to_db),
                ('crlNumber', codec.bigint_from_db, codec.bigint_to_db),
                ('deltaNumber', codec.bigint_from_db, codec.bigint_to_db),
                ('crlSize', codec.long_from_db, codec.long_to_db),
                ('deltaSize', codec.long_from_db, codec.long_to_db),
                ('duration', codec.long_from_db, codec.long_to_db)):
            for value in golden_attr(attrs, name):
                assert encode(decode(value)) == _text(value), name
                seen.add(name)
    assert seen == {'serialno', 'requestId', 'crlNumber', 'deltaNumber',
                    'crlSize', 'deltaSize', 'duration'}


def test_golden_record_ids_match_rdn():
    for object_class, attr in (('certificateRecord', 'serialno'),
                               ('request', 'requestId'),
                               ('keyRecord', 'serialno')):
        records = golden_records(MAIN, object_class)
        assert records
        for dn, attrs in records:
            rdn = int(dn.split(',', 1)[0][3:])
            assert codec.bigint_from_db(golden_attr(attrs, attr)[0]) == rdn


# ---------------------------------------------------------------------------
# dates
# ---------------------------------------------------------------------------

def test_date_to_db_utc():
    value = datetime.datetime(2026, 10, 23, 0, 39, 19, 999999, tzinfo=UTC)
    assert codec.date_to_db(value, UTC) == '20261023003919Z'


def test_date_to_db_is_local_wall_time():
    # MANIFEST 6.1: tzprobe-zurich notBefore 01:20:42 UTC -> 03:20:42 "Z"
    value = datetime.datetime(2026, 10, 23, 1, 20, 42, tzinfo=UTC)
    assert codec.date_to_db(value, ZURICH) == '20261023032042Z'
    assert codec.date_from_db('20261023032042Z', ZURICH) == value


def test_date_to_db_pads_years():
    value = datetime.datetime(950, 1, 2, 3, 4, 5, tzinfo=UTC)
    assert codec.date_to_db(value, UTC) == '09500102030405Z'


def test_date_rejects_naive_and_bad_tz():
    with pytest.raises(errors.CAValueError):
        codec.date_to_db(datetime.datetime(2026, 1, 1), UTC)
    with pytest.raises(errors.CAValueError):
        codec.date_to_db(datetime.datetime(2026, 1, 1, tzinfo=UTC), 'UTC')
    with pytest.raises(errors.CAValueError):
        codec.date_from_db('20260101000000Z', None)


@pytest.mark.parametrize('bad', [None, '', 'garbage', '2026102300391Z',
                                 '20261023003919', '20261023003919+0000',
                                 b'\xff' * 15])
def test_date_from_db_unparsable_is_none(bad):
    assert codec.date_from_db(bad, UTC) is None


def test_date_from_db_is_lenient_like_java():
    # GregorianCalendar is lenient: field overflow rolls over
    assert codec.date_from_db('20261301000000Z', UTC) == \
        datetime.datetime(2027, 1, 1, tzinfo=UTC)
    assert codec.date_from_db('20260230000000Z', UTC) == \
        datetime.datetime(2026, 3, 2, tzinfo=UTC)
    assert codec.date_from_db('20261023246000Z', UTC) == \
        datetime.datetime(2026, 10, 24, 1, 0, tzinfo=UTC)


#: design 4.4 R-T2 (oracle JVM, OpenJDK 21.0.12.1)
RT2_VECTORS = [
    ('Europe/Zurich', '20260329023000Z', (2026, 3, 29, 1, 30, 0)),
    ('Europe/Zurich', '20260329030000Z', (2026, 3, 29, 1, 0, 0)),
    ('Europe/Zurich', '20261025020000Z', (2026, 10, 25, 1, 0, 0)),
    ('Europe/Zurich', '20261025023000Z', (2026, 10, 25, 1, 30, 0)),
    ('Europe/Zurich', '20261025015959Z', (2026, 10, 24, 23, 59, 59)),
    ('Europe/Zurich', '20460325023000Z', (2046, 3, 25, 1, 30, 0)),
    ('Europe/Zurich', '20461028023000Z', (2046, 10, 28, 1, 30, 0)),
    ('America/New_York', '20260308023000Z', (2026, 3, 8, 7, 30, 0)),
    ('America/New_York', '20261101013000Z', (2026, 11, 1, 6, 30, 0)),
    ('Australia/Lord_Howe', '20261004021500Z', (2026, 10, 3, 15, 45, 0)),
    ('Australia/Lord_Howe', '20260405014500Z', (2026, 4, 4, 15, 15, 0)),
]


@pytest.mark.parametrize('zone,stored,expected', RT2_VECTORS)
def test_date_from_db_java_wall_time_resolution(zone, stored, expected):
    tz = zoneinfo.ZoneInfo(zone)
    assert codec.date_from_db(stored, tz) == \
        datetime.datetime(*expected, tzinfo=UTC)


def test_date_round_trip_across_dst():
    start = datetime.datetime(2026, 3, 28, 22, 0, tzinfo=UTC)
    for minutes in range(0, 24 * 60, 7):
        value = start + datetime.timedelta(minutes=minutes)
        text = codec.date_to_db(value, ZURICH)
        decoded = codec.date_from_db(text, ZURICH)
        # writing is unambiguous; reading is too except in the overlap
        assert decoded == value


def test_golden_dates_round_trip():
    count = 0
    for _dn, attrs in _all_records():
        classes = {_text(v).lower() for v in golden_attr(attrs,
                                                         'objectClass')}
        if 'securitydomainsessionentry' in classes:
            continue  # dateOfCreate is epoch ms there, not a DateMapper
        tz = record_zone(attrs)
        for name in DATE_ATTRS:
            for value in golden_attr(attrs, name):
                decoded = codec.date_from_db(value, tz)
                assert decoded is not None, (name, value)
                assert codec.date_to_db(decoded, tz) == _text(value)
                count += 1
    assert count > 500


def test_golden_validity_matches_der_in_both_zones():
    zones = set()
    for _dn, attrs in _cert_records():
        tz = record_zone(attrs)
        zones.add(str(tz))
        cert = x509.load_der_x509_certificate(
            golden_attr(attrs, 'userCertificate;binary')[0])
        not_before, not_after = codec.cert_validity(cert)
        assert codec.date_from_db(golden_attr(attrs, 'notBefore')[0],
                                  tz) == not_before
        assert codec.date_from_db(golden_attr(attrs, 'notAfter')[0],
                                  tz) == not_after
    assert zones == {'UTC', 'Europe/Zurich'}


def test_acme_time():
    value = datetime.datetime(2026, 10, 23, 1, 5, 19, 123000, tzinfo=UTC)
    assert codec.acme_time_to_db(value) == '20261023010519+0000'
    assert codec.acme_time_to_db(value.astimezone(ZURICH)) == \
        '20261023010519+0000'
    expected = value.replace(microsecond=0)
    assert codec.acme_time_from_db('20261023010519+0000') == expected
    assert codec.acme_time_from_db('20261023010519Z') == expected
    assert codec.acme_time_from_db('20261023030519+0200') == expected
    assert codec.acme_time_from_db('20261023010519.123Z') == value
    for bad in ('', '2026102301051+0000', '20261023010519', 'x',
                '20261323010519Z', '20261023010519+2400'):
        with pytest.raises(errors.CodecError):
            codec.acme_time_from_db(bad)


def test_golden_acme_times_round_trip():
    count = 0
    for _dn, attrs in golden_records(MAIN):
        for name in ('acmeCreated', 'acmeExpires', 'acmeValidatedAt'):
            for value in golden_attr(attrs, name):
                decoded = codec.acme_time_from_db(value)
                assert codec.acme_time_to_db(decoded) == _text(value)
                count += 1
    assert count > 20


def test_generalized_time():
    assert codec.generalized_time_from_db(b'20261023012042Z') == \
        datetime.datetime(2026, 10, 23, 1, 20, 42, tzinfo=UTC)


# ---------------------------------------------------------------------------
# booleans
# ---------------------------------------------------------------------------

def test_bool():
    assert codec.bool_to_db(True) == 'TRUE'
    assert codec.bool_to_db(False) == 'FALSE'
    assert codec.bool_from_db('TRUE') is True
    assert codec.bool_from_db(b'false') is False
    assert codec.bool_from_db(' True ') is True
    with pytest.raises(errors.CodecError):
        codec.bool_from_db('yes')
    with pytest.raises(errors.CAValueError):
        codec.bool_to_db(1)


def test_golden_booleans():
    for _dn, attrs in golden_records(MAIN):
        for name in ('authorityEnabled', 'acmeEnabled',
                     'acmeAuthorizationWildcard', 'DomainManager',
                     'Clone'):
            for value in golden_attr(attrs, name):
                assert codec.bool_to_db(codec.bool_from_db(value)) == \
                    _text(value)


# ---------------------------------------------------------------------------
# revInfo
# ---------------------------------------------------------------------------

def test_revinfo_vectors():
    date = datetime.datetime(2026, 10, 23, 1, 0, 39, tzinfo=UTC)
    info = codec.RevocationInfo(date, 0)
    assert codec.revinfo_to_db(info, UTC) == \
        '20261023010039Z;CRLReasonExtension=0'
    invalidity = datetime.datetime(2026, 10, 23, tzinfo=UTC)
    info = codec.RevocationInfo(date, 3, invalidity)
    text = '20261023010039Z;CRLReasonExtension=3;' \
        'InvalidityDateExtension=20261023000000Z'
    assert codec.revinfo_to_db(info, UTC) == text
    assert codec.revinfo_from_db(text, UTC) == info
    assert codec.revinfo_to_db(codec.RevocationInfo(date), UTC) == \
        '20261023010039Z'
    assert codec.revinfo_from_db('20261023010039Z', UTC) == \
        codec.RevocationInfo(date)


def test_revinfo_zurich():
    text = '20261023032045Z;CRLReasonExtension=1'
    info = codec.revinfo_from_db(text, ZURICH)
    assert info.revocation_date == \
        datetime.datetime(2026, 10, 23, 1, 20, 45, tzinfo=UTC)
    assert codec.revinfo_to_db(info, ZURICH) == text


def test_revinfo_ignores_unknown_parts():
    info = codec.revinfo_from_db(
        '20261023010039Z;Foo=1;;CRLReasonExtension=6', UTC)
    assert info.reason == 6


@pytest.mark.parametrize('bad', [
    'garbage', ';CRLReasonExtension=1', '20261023010039Z;CRLReasonExtension=x',
    '20261023010039Z;CRLReasonExtension=7',
    '20261023010039Z;InvalidityDateExtension=bad'])
def test_revinfo_from_db_rejects(bad):
    with pytest.raises(errors.CodecError):
        codec.revinfo_from_db(bad, UTC)


def test_revinfo_to_db_rejects():
    date = datetime.datetime(2026, 10, 23, tzinfo=UTC)
    with pytest.raises(errors.CAValueError):
        codec.revinfo_to_db(codec.RevocationInfo(date, 7), UTC)
    with pytest.raises(errors.CAValueError):
        codec.revinfo_to_db('x', UTC)


def test_golden_revinfo_round_trip():
    count = 0
    for _dn, attrs in _cert_records():
        tz = record_zone(attrs)
        for value in golden_attr(attrs, 'revInfo'):
            info = codec.revinfo_from_db(value, tz)
            assert info.reason is not None
            assert codec.revinfo_to_db(info, tz) == _text(value)
            count += 1
    assert count >= 20


# ---------------------------------------------------------------------------
# metaInfo
# ---------------------------------------------------------------------------

def test_metainfo():
    values = codec.metainfo_to_db([('requestId', '123'),
                                   ('profileId', 'caIPAserviceCert')])
    assert values == ['requestId:123', 'profileId:caIPAserviceCert']
    assert codec.metainfo_to_db({'requestId': 5}) == ['requestId:5']
    assert codec.metainfo_from_db(values) == {
        'requestId': '123', 'profileId': 'caIPAserviceCert'}


def test_metainfo_string_tokenizer_semantics():
    # StringTokenizer(s, ":"): empty tokens are skipped, extra dropped;
    # MetaInfo.set is Hashtable.put, so the last value of a name wins
    # (MetaInfoMapper.java:121-124, MetaInfo.java:91-92)
    assert codec.metainfo_from_db(['::a:b:c', 'k:v', 'k:w', 'broken']) == {
        'a': 'b', 'k': 'w'}
    assert codec.metainfo_from_db(
        [b'payloadEncryptionIV:AQEBAQEBAQE=']) == {
            'payloadEncryptionIV': 'AQEBAQEBAQE='}


@pytest.mark.parametrize('items', [
    {'a:b': 'c'}, {'a': 'b:c'}, {'': 'x'}, {'a': ''}, [('a', 'b', 'c')],
    [('a', '1'), ('a', '2')], {'a': 'x\ny'}])
def test_metainfo_to_db_rejects(items):
    with pytest.raises((errors.CodecError, errors.CAValueError)):
        codec.metainfo_to_db(items)


def test_golden_metainfo_round_trip():
    count = 0
    for _dn, attrs in _all_records():
        values = golden_attr(attrs, 'metaInfo')
        if not values:
            continue
        decoded = codec.metainfo_from_db(values)
        assert len(decoded) == len(values)
        assert sorted(codec.metainfo_to_db(list(decoded.items()))) == \
            sorted(_text(v) for v in values)
        count += 1
    assert count >= 80


# ---------------------------------------------------------------------------
# ExtData keys and byte values
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('key,encoded', [
    ('req_subject_name.cn', 'req--005fsubject--005fname--002ecn'),
    ('auth_token', 'auth--005ftoken'),
    ('auth_token-authmgrinstname', 'auth--005ftoken-authmgrinstname'),
    ('profileRemoteAddr', 'profileremoteaddr'),
    ('Foo-Bar', 'foo-bar'),
    ('foo-', 'foo-'),
    ('-foo', '-foo'),
    ('a--b', 'a--002d--002db'),
    ('a-_b', 'a--002d--005fb'),
    ('a b', 'a--0020b'),
    ('été', '--00e9t--00e9'),
    ('x\U0001f600', 'x--d83d--de00'),
    ('cert_info', 'cert--005finfo'),
])
def test_extdata_key_vectors(key, encoded):
    assert codec.extdata_key_encode(key) == encoded
    assert codec.extdata_key_decode(encoded) == key.lower()


@pytest.mark.parametrize('bad', ['a--00', 'a--zzzz', '--', 'a--d83d'])
def test_extdata_key_decode_rejects(bad):
    with pytest.raises(errors.CodecError):
        codec.extdata_key_decode(bad)


def test_extdata_key_encode_rejects():
    with pytest.raises(errors.CAValueError):
        codec.extdata_key_encode('')
    with pytest.raises(errors.CAValueError):
        codec.extdata_key_encode(None)


def test_golden_extdata_keys_round_trip():
    names = set()
    for _dn, attrs in _request_records():
        for name in attrs:
            if name.lower().startswith(EXTDATA_PREFIX):
                names.add(name)
    assert len(names) > 60
    for name in names:
        parts = name[len(EXTDATA_PREFIX):].split(';')
        for part in parts:
            decoded = codec.extdata_key_decode(part)
            assert codec.extdata_key_encode(decoded) == part.lower()


def test_extdata_bytes_framing():
    assert codec.extdata_bytes_encode(b'') == ''
    data = bytes(range(256)) * 3
    text = codec.extdata_bytes_encode(data)
    lines = text.split('\r\n')
    assert all(len(line) == 76 for line in lines[:-1])
    assert 0 < len(lines[-1]) <= 76
    assert not text.endswith('\r\n')
    assert codec.extdata_bytes_decode(text) == data
    # 57 bytes -> exactly one 76 character line, no line break
    assert '\r\n' not in codec.extdata_bytes_encode(b'x' * 57)
    assert codec.extdata_bytes_encode(b'x' * 58).count('\r\n') == 1


def test_extdata_bytes_decode_lenient():
    data = b'\xfb\xff\xfe' * 10
    standard = base64.b64encode(data).decode()
    assert codec.extdata_bytes_decode(' %s\n' % standard) == data
    urlsafe = base64.urlsafe_b64encode(data).decode().rstrip('=')
    assert codec.extdata_bytes_decode(urlsafe) == data
    for bad in ('***', 'abc=d', '+-ab', 'a'):
        with pytest.raises(errors.CodecError):
            codec.extdata_bytes_decode(bad)


#: request ExtData keys that hold Utils.base64encode() byte values
_BYTE_KEYS = ('req_key', 'req_subject_name', 'req_extensions',
              'req_x509info', 'req_issued_cert')
_BYTE_DICTS = ('old_certs', 'cert_info')


def test_golden_extdata_bytes_framing():
    count = 0
    for _dn, attrs in _request_records():
        for name, values in attrs.items():
            base, _, sub = name[len(EXTDATA_PREFIX):].partition(';')
            if not name.lower().startswith(EXTDATA_PREFIX):
                continue
            key = codec.extdata_key_decode(base)
            if key in _BYTE_DICTS or (key == 'auth_token' and
                                      sub == 'sslclientcert'):
                pass
            elif key not in _BYTE_KEYS:
                continue
            text = _text(values[0])
            if key == 'req_key' and text.startswith('algorithm'):
                continue  # install-time Java toString() (R-D1)
            data = codec.extdata_bytes_decode(text)
            assert codec.extdata_bytes_encode(data) == text, name
            count += 1
    assert count > 100


# ---------------------------------------------------------------------------
# req_extensions
# ---------------------------------------------------------------------------

def _extension_der(ext, critical=False):
    """DER of one Extension (cryptography value, pyasn1 framing)."""
    from pyasn1.codec.der import encoder
    from pyasn1.type import univ
    from pyasn1_modules import rfc5280
    extension = rfc5280.Extension()
    extension['extnID'] = univ.ObjectIdentifier(ext.oid.dotted_string)
    extension['critical'] = critical
    extension['extnValue'] = univ.OctetString(ext.public_bytes())
    return encoder.encode(extension)


def test_request_extensions_empty():
    assert codec.request_extensions_to_db([]) == b'\xa3\x02\x30\x00'
    assert base64.b64encode(codec.request_extensions_to_db([])) == \
        b'owIwAA=='
    assert codec.request_extensions_from_db(b'\xa3\x02\x30\x00') == []
    assert codec.request_extensions_from_db(b'\x30\x00') == []


def test_request_extensions_round_trip():
    ext = _extension_der(x509.SubjectAlternativeName(
        [x509.DNSName('web1.ipa.test')]))
    ext2 = _extension_der(x509.BasicConstraints(ca=False, path_length=None),
                          critical=True)
    data = codec.request_extensions_to_db([ext, ext2])
    assert data[0] == 0xa3
    assert codec.request_extensions_from_db(data) == [ext, ext2]
    # bare SEQUENCE OF Extension (UserExtensionDefault reader)
    assert codec.request_extensions_from_db(data[2:]) == [ext, ext2]


@pytest.mark.parametrize('bad', [
    b'', b'\xa3\x02\x30', b'\xa3\x02\x30\x00\x00', b'\x04\x00',
    b'\xa3\x04\x30\x02\x05\x00', b'\xa3\x80\x30\x00\x00\x00',
    b'\x30\x06\x30\x04\x02\x01\x01\x04'])
def test_request_extensions_from_db_rejects(bad):
    with pytest.raises(errors.CodecError):
        codec.request_extensions_from_db(bad)


def test_request_extensions_to_db_rejects():
    with pytest.raises(errors.CAValueError):
        codec.request_extensions_to_db([b'\x04\x00'])
    with pytest.raises(errors.CAValueError):
        codec.request_extensions_to_db(['x'])


def test_golden_request_extensions_round_trip():
    seen = set()
    for _dn, attrs in _request_records():
        values = golden_attr(attrs, 'extdata-req--005fextensions')
        if not values:
            continue
        data = codec.extdata_bytes_decode(values[0])
        extensions = codec.request_extensions_from_db(data)
        assert codec.request_extensions_to_db(extensions) == data
        seen.add(len(extensions))
    assert 0 in seen and max(seen) >= 1


# ---------------------------------------------------------------------------
# users and DN strings
# ---------------------------------------------------------------------------

def test_cms_user_description():
    assert codec.cms_user_description(
        139359473547745650451762826171392699859,
        'CN=Certificate Authority,O=IPA.TEST', 'CN=IPA RA,O=IPA.TEST') == (
        '2;139359473547745650451762826171392699859;'
        'CN=Certificate Authority,O=IPA.TEST;CN=IPA RA,O=IPA.TEST')
    with pytest.raises(errors.CAValueError):
        codec.cms_user_description(-1, 'a', 'b')
    with pytest.raises(errors.CAValueError):
        codec.cms_user_description(1, None, 'b')


def test_golden_user_descriptions():
    count = 0
    for _dn, attrs in golden_records(MAIN, 'cmsuser'):
        certs = golden_attr(attrs, 'userCertificate') or \
            golden_attr(attrs, 'userCertificate;binary')
        if not certs:
            continue
        der = certs[-1]
        cert = x509.load_der_x509_certificate(der)
        issuer, subject = codec.cert_name_ders(der)
        expected = codec.cms_user_description(
            cert.serial_number, codec.dn_string(issuer),
            codec.dn_string(subject))
        assert _text(golden_attr(attrs, 'description')[0]) == expected
        count += 1
    assert count >= 8


def test_dn_string_inputs():
    name = x509.Name.from_rfc4514_string('CN=web1.ipa.test,O=IPA.TEST')
    der = name.public_bytes()
    assert codec.dn_string(name) == 'CN=web1.ipa.test,O=IPA.TEST'
    assert codec.dn_string(der) == 'CN=web1.ipa.test,O=IPA.TEST'
    assert codec.dn_string(bytearray(der)) == 'CN=web1.ipa.test,O=IPA.TEST'
    with pytest.raises(errors.CAValueError):
        codec.dn_string('CN=x')


def test_golden_dn_strings():
    for _dn, attrs in _cert_records():
        der = golden_attr(attrs, 'userCertificate;binary')[0]
        issuer, subject = codec.cert_name_ders(der)
        assert codec.dn_string(subject) == \
            _text(golden_attr(attrs, 'subjectName')[0])
        assert codec.dn_string(issuer) == \
            _text(golden_attr(attrs, 'issuerName')[0])


# ---------------------------------------------------------------------------
# certificate records
# ---------------------------------------------------------------------------

def _make_cert(extensions=(), not_before=None, days=10, serial=None,
               key=None):
    key = key or rsa.generate_private_key(public_exponent=65537,
                                          key_size=1024)
    name = x509.Name.from_rfc4514_string('CN=t.ipa.test,O=IPA.TEST')
    not_before = not_before or datetime.datetime(2026, 10, 23, tzinfo=UTC)
    builder = (x509.CertificateBuilder()
               .subject_name(name).issuer_name(name)
               .public_key(key.public_key())
               .serial_number(serial or (1 << 127) | 77)
               .not_valid_before(not_before)
               .not_valid_after(not_before + datetime.timedelta(days=days)))
    for ext, critical in extensions:
        builder = builder.add_extension(ext, critical=critical)
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def test_extension_values_decorations():
    der = _make_cert([
        (x509.BasicConstraints(ca=True, path_length=0), True),
        (x509.SubjectKeyIdentifier(b'\x01' * 20), False),
        (x509.UnrecognizedExtension(
            x509.ObjectIdentifier(constants.OID_NS_CERT_TYPE),
            b'\x03\x02\x02\xc4'), False),
    ])
    values = codec.cert_record_extension_values(der)
    assert values == [
        '2.5.29.14',
        '2.16.840.1.113730.1.1;SSLServer=true,SSLClient=true,Email=false,'
        'SSLCA=true,EmailCA=false,objectSigning=false',
        '2.5.29.19;isCA=true,pathLen=0',
    ]
    cert = x509.load_der_x509_certificate(der)
    assert codec.cert_record_extension_values(cert) == values


def test_extension_values_basic_constraints_defaults():
    der = _make_cert([(x509.BasicConstraints(ca=False, path_length=None),
                       False)])
    assert codec.cert_record_extension_values(der) == \
        ['2.5.29.19;isCA=false,pathLen=-1']
    assert codec.cert_record_extension_values(_make_cert()) == []


def test_extension_values_undecodable_ns_cert_type_is_bare_oid():
    der = _make_cert([(x509.UnrecognizedExtension(
        x509.ObjectIdentifier(constants.OID_NS_CERT_TYPE), b'\x05\x00'),
        False)])
    assert codec.cert_record_extension_values(der) == \
        [constants.OID_NS_CERT_TYPE]


def test_cert_record_attributes_shape():
    not_before = datetime.datetime(2026, 10, 23, 0, 39, 19, tzinfo=UTC)
    der = _make_cert(not_before=not_before, days=731)
    now = datetime.datetime(2026, 10, 23, 0, 39, 20, tzinfo=UTC)
    attrs = codec.cert_record_attributes(
        der, UTC, now, 'ipara', 232245000416229716394800949018775985500,
        'caIPAserviceCert', extra_meta={'oldCertSerialNo': '5'})
    serial = (1 << 127) | 77
    assert attrs['objectClass'] == [b'top', b'certificateRecord']
    assert attrs['cn'] == [str(serial).encode()]
    assert attrs['serialno'] == [codec.bigint_to_db(serial).encode()]
    assert attrs['metaInfo'] == [
        b'requestId:232245000416229716394800949018775985500',
        b'profileId:caIPAserviceCert', b'oldCertSerialNo:5']
    assert attrs['notBefore'] == [b'20261023003919Z']
    assert attrs['notAfter'] == [b'20281023003919Z']
    assert attrs['duration'] == [b'1163158400000']
    assert attrs['subjectName'] == [b'CN=t.ipa.test,O=IPA.TEST']
    assert attrs['version'] == [b'2']
    assert attrs['algorithmId'] == [b'1.2.840.113549.1.1.1']
    assert attrs['signingAlgorithmId'] == [b'1.2.840.113549.1.1.11']
    assert attrs['certStatus'] == [b'VALID']
    assert attrs['autoRenew'] == [b'ENABLED']
    assert attrs['issuedBy'] == [b'ipara']
    assert attrs['dateOfCreate'] == attrs['dateOfModify'] == \
        [b'20261023003920Z']
    assert attrs['userCertificate;binary'] == [der]
    cert = x509.load_der_x509_certificate(der)
    assert attrs['publicKeyData'] == [cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)]
    assert 'extension' not in attrs


def test_cert_record_attributes_not_yet_valid_is_invalid():
    der = _make_cert(not_before=datetime.datetime(2027, 1, 1, tzinfo=UTC))
    attrs = codec.cert_record_attributes(
        der, UTC, datetime.datetime(2026, 1, 1, tzinfo=UTC), 'system',
        None, None)
    assert attrs['certStatus'] == [b'INVALID']
    assert 'metaInfo' not in attrs


def test_cert_record_attributes_rejects():
    now = datetime.datetime(2026, 1, 1, tzinfo=UTC)
    der = _make_cert()
    with pytest.raises(errors.CAValueError):
        codec.cert_record_attributes(der, UTC, now, '', 1, 'p')
    with pytest.raises(errors.CAValueError):
        codec.cert_record_attributes(der, UTC, now.replace(tzinfo=None),
                                     'x', 1, 'p')
    with pytest.raises(errors.CodecError):
        codec.cert_record_attributes(b'\x30\x03\x02\x01\x01', UTC, now, 'x',
                                     1, 'p')
    with pytest.raises(errors.CodecError):
        codec.cert_record_attributes(der, UTC, now, 'x', 1, 'p',
                                     extra_meta={'a': 'b:c'})


#: attributes compared byte for byte with the Dogtag records
_RECORD_ATTRS = ('objectClass', 'cn', 'serialno', 'notBefore', 'notAfter',
                 'duration', 'subjectName', 'issuerName', 'version',
                 'algorithmId', 'signingAlgorithmId', 'dateOfCreate',
                 'issuedBy', 'userCertificate;binary', 'publicKeyData',
                 'autoRenew')


def test_golden_cert_record_attributes_byte_for_byte():
    """ng builds exactly the attributes Dogtag 11.9 stored (both zones)."""
    count = 0
    for dn, attrs in _cert_records():
        tz = record_zone(attrs)
        der = golden_attr(attrs, 'userCertificate;binary')[0]
        meta = codec.metainfo_from_db(golden_attr(attrs, 'metaInfo'))
        extra = [(k, v) for k, v in meta.items()
                 if k not in ('requestId', 'profileId')]
        now = codec.date_from_db(golden_attr(attrs, 'dateOfCreate')[0], tz)
        built = codec.cert_record_attributes(
            der, tz, now, _text(golden_attr(attrs, 'issuedBy')[0]),
            int(meta['requestId']), meta['profileId'], extra_meta=extra)
        for name in _RECORD_ATTRS:
            golden = golden_attr(attrs, name)
            if name == 'objectClass':
                assert sorted(built[name]) == sorted(golden), dn
            else:
                assert built[name] == golden, (dn, name)
        assert sorted(built['metaInfo']) == \
            sorted(golden_attr(attrs, 'metaInfo')), dn
        assert sorted(built['extension']) == \
            sorted(golden_attr(attrs, 'extension')), dn
        status = _text(golden_attr(attrs, 'certStatus')[0])
        if status != constants.CERT_STATUS_REVOKED:
            assert built['certStatus'] == [status.encode()]
        count += 1
    assert count >= 57
