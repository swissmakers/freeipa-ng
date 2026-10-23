#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Minimal DER reader/writer (design 14.6)."""

import datetime

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ipaserver.ca import errors
from ipaserver.ca.x509 import der

UTC = datetime.timezone.utc


@pytest.mark.parametrize('value, encoded', [
    (0, '020100'), (1, '020101'), (127, '02017f'), (128, '02020080'),
    (255, '020200ff'), (256, '02020100'), (-1, '0201ff'), (-128, '020180'),
    (-129, '0202ff7f'),
    ((1 << 127) | 5, '021100' + '80' + '00' * 14 + '05'),
])
def test_integer(value, encoded):
    assert der.encode_integer(value).hex() == encoded
    tlv = der.read_single(bytes.fromhex(encoded), der.TAG_INTEGER)
    assert der.decode_integer(tlv.content(bytes.fromhex(encoded))) == value


def test_rsnv3_serial_has_17_octets():
    serial = (1 << 127) | 0x1234
    encoded = der.encode_integer(serial)
    assert encoded[1] == 17 and encoded[2] == 0


def test_integer_errors():
    for bad in (True, 1.0, '1', None):
        with pytest.raises(errors.ASN1Error):
            der.encode_integer(bad)
    for content in (b'', b'\x00\x01', b'\xff\x80'):
        with pytest.raises(errors.ASN1Error):
            der.decode_integer(content)


@pytest.mark.parametrize('length, encoded', [
    (0, '00'), (127, '7f'), (128, '8180'), (255, '81ff'), (256, '820100'),
    (65536, '83010000')])
def test_length(length, encoded):
    assert der.encode_length(length).hex() == encoded


def test_length_limits():
    with pytest.raises(errors.ASN1Error):
        der.encode_length(der.MAX_LENGTH + 1)
    with pytest.raises(errors.ASN1Error):
        der.encode_length(-1)


@pytest.mark.parametrize('data, reason', [
    (b'', 'truncated'), (b'\x30', 'truncated'),
    (b'\x30\x80\x00\x00', 'indefinite'),
    (b'\x30\x81\x05\x00\x00\x00\x00\x00', 'non-minimal'),
    (b'\x30\x82\x00\x80' + b'\x00' * 128, 'non-minimal'),
    (b'\x30\x84\x01\x00\x00\x00', 'too large'),
    (b'\x30\x83\xff\xff\xff', 'truncated'),
    (b'\x30\x05\x00', 'truncated'),
    (b'\x1f\x81\x01\x00', 'multi-octet'),
])
def test_read_tlv_rejects(data, reason):
    with pytest.raises(errors.ASN1Error, match=reason):
        der.read_tlv(data)


def test_read_tlv_and_children():
    data = bytes.fromhex('3006020101020102')
    tlv = der.read_single(data, der.TAG_SEQUENCE)
    assert (tlv.tag, tlv.header_length, tlv.length, tlv.end) == \
        (0x30, 2, 6, 8)
    assert tlv.constructed
    kids = der.children(data)
    assert [k.raw(data) for k in kids] == [b'\x02\x01\x01', b'\x02\x01\x02']
    assert der.split_sequence(data) == [b'\x02\x01\x01', b'\x02\x01\x02']
    with pytest.raises(errors.ASN1Error, match='trailing'):
        der.read_single(data + b'\x00')
    with pytest.raises(errors.ASN1Error):
        der.read_single(data, der.TAG_SET)
    with pytest.raises(errors.ASN1Error):
        der.split_sequence(b'\x02\x01\x01')
    with pytest.raises(errors.ASN1Error):
        der.children(b'\x02\x01\x01')
    with pytest.raises(errors.ASN1Error):
        der.read_tlv('text')
    with pytest.raises(errors.ASN1Error):
        der.read_tlv(data, -1)
    # child exceeding its parent
    with pytest.raises(errors.ASN1Error):
        der.split_sequence(bytes.fromhex('3003020301'))


@pytest.mark.parametrize('dotted, encoded', [
    ('1.2.840.113549.1.1.11', '06092a864886f70d01010b'),
    ('2.5.4.3', '0603550403'),
    ('0.9.2342.19200300.100.1.25', '060a0992268993f22c640119'),
    ('2.999.3', '0603883703'),
    ('1.3.6.1.4.1.311.20.2', '06092b0601040182371402'),
])
def test_oid(dotted, encoded):
    assert der.encode_oid(dotted).hex() == encoded
    assert der.read_oid(bytes.fromhex(encoded)) == dotted


def test_oid_errors():
    for bad in ('1', '3.1', '1.40', '1.2.', '01.2', 'a.b', '', None):
        with pytest.raises(errors.ASN1Error):
            der.encode_oid(bad)
    for content in (b'', b'\x2a\x86', b'\x2a\x80\x01'):
        with pytest.raises(errors.ASN1Error):
            der.decode_oid(content)


def test_simple_types():
    assert der.encode_null() == b'\x05\x00'
    assert der.encode_boolean(True) == b'\x01\x01\xff'
    assert der.encode_boolean(False) == b'\x01\x01\x00'
    with pytest.raises(errors.ASN1Error):
        der.encode_boolean(1)
    assert der.encode_octet_string(b'ab') == b'\x04\x02ab'
    assert der.encode_bit_string(b'\xff') == b'\x03\x02\x00\xff'
    assert der.encode_bit_string(b'\xf0', 4) == b'\x03\x02\x04\xf0'
    with pytest.raises(errors.ASN1Error):
        der.encode_bit_string(b'\xf1', 4)
    with pytest.raises(errors.ASN1Error):
        der.encode_bit_string(b'', 1)
    with pytest.raises(errors.ASN1Error):
        der.encode_bit_string(b'\x00', 8)
    assert der.decode_bit_string(b'\x00ab') == (b'ab', 0)
    with pytest.raises(errors.ASN1Error):
        der.decode_bit_string(b'\x08')
    assert der.encode_enumerated(1) == b'\x0a\x01\x01'
    assert der.encode_enumerated(128) == b'\x0a\x02\x00\x80'
    assert der.encode_explicit(3, b'\x05\x00') == b'\xa3\x02\x05\x00'
    assert der.encode_implicit(0, b'') == b'\x80\x00'
    assert der.encode_implicit(1, b'ab', constructed=True) == b'\xa1\x02ab'
    with pytest.raises(errors.ASN1Error):
        der.encode_explicit(31, b'')
    with pytest.raises(errors.ASN1Error):
        der.encode_tlv(0x1f, b'')
    assert der.encode_set([b'\x02\x01\x02', b'\x02\x01\x01']) == \
        bytes.fromhex('3106020101020102')
    assert der.encode_set([b'\x02\x01\x02', b'\x02\x01\x01'],
                          sort=False) == bytes.fromhex('3106020102020101')


@pytest.mark.parametrize('when, utc, encoded', [
    (datetime.datetime(2026, 10, 23, 1, 20, 52, 999999, tzinfo=UTC), True,
     '170d3236313032333031323035325a'),
    (datetime.datetime(2049, 12, 31, 23, 59, 59, tzinfo=UTC), True,
     '170d3439313233313233353935395a'),
    (datetime.datetime(2050, 1, 1, tzinfo=UTC), False,
     '180f32303530303130313030303030305a'),
    (datetime.datetime(1949, 12, 31, tzinfo=UTC), False,
     '180f31393439313233313030303030305a'),
])
def test_time(when, utc, encoded):
    assert der.encode_time(when).hex() == encoded
    assert der.decode_time(bytes.fromhex(encoded)) == \
        when.replace(microsecond=0)
    if utc:
        assert der.encode_utc_time(when).hex() == encoded
    else:
        with pytest.raises(errors.CAValueError):
            der.encode_utc_time(when)


def test_time_zones_and_errors():
    zurich = datetime.timezone(datetime.timedelta(hours=2))
    local = datetime.datetime(2026, 10, 23, 3, 20, 52, tzinfo=zurich)
    assert der.encode_generalized_time(local) == \
        b'\x18\x0f20261023012052Z'
    with pytest.raises(errors.CAValueError):
        der.encode_time(datetime.datetime(2026, 1, 1))
    with pytest.raises(errors.CAValueError):
        der.encode_time('2026')
    for bad in ('170c3236313032333031323035', '180d323032363130323330315a',
                '0201ff'):
        with pytest.raises(errors.ASN1Error):
            der.decode_time(bytes.fromhex(bad))


def test_replace_element(ca_keypair):
    cert = ca_keypair.certificate
    tbs = cert.tbs_certificate_bytes
    fields = der.split_sequence(tbs)
    new_serial = der.encode_integer(42)
    replaced = der.replace_element(tbs, 1, new_serial)
    assert der.split_sequence(replaced)[1] == new_serial
    assert der.split_sequence(replaced)[2:] == fields[2:]
    assert der.replace_element(replaced, 1, fields[1]) == tbs
    with pytest.raises(errors.ASN1Error):
        der.replace_element(tbs, 99, new_serial)
    with pytest.raises(errors.ASN1Error):
        der.replace_element(tbs, 1, b'\x02\x01')
    # the outer tag is kept (context-specific wrapper)
    wrapped = der.encode_explicit(3, der.encode_integer(1))
    assert der.replace_element(wrapped, 0, der.encode_integer(2)) == \
        der.encode_explicit(3, der.encode_integer(2))
    # the certificate still parses after a round trip of all elements
    rebuilt = der.encode_sequence(der.split_sequence(
        cert.public_bytes(serialization.Encoding.DER)))
    assert x509.load_der_x509_certificate(rebuilt) == cert
