#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Strict DER helpers of ``ipaserver.ca.asn1`` (design 16.1)."""

import pytest

from pyasn1.type import namedtype, univ

from ipaserver.ca import errors
from ipaserver.ca import asn1


class _Pair(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('a', univ.Integer()),
        namedtype.NamedType('b', univ.OctetString()),
    )


def _pair(a=1, b=b'x'):
    value = _Pair()
    value['a'] = a
    value['b'] = b
    return value


class TestDerDecode:
    """:func:`asn1.der_decode`."""

    def test_round_trip(self):
        der = asn1.der_encode(_pair(5, b'abc'))
        assert der == bytes.fromhex('3008 020105 0403616263')
        value = asn1.der_decode(der, _Pair())
        assert int(value['a']) == 5
        assert bytes(value['b']) == b'abc'

    def test_accepts_bytes_like(self):
        der = asn1.der_encode(_pair())
        assert int(asn1.der_decode(bytearray(der), _Pair())['a']) == 1
        assert int(asn1.der_decode(memoryview(der), _Pair())['a']) == 1

    @pytest.mark.parametrize('data, message', [
        (b'', 'empty'),
        (bytes.fromhex('0401000000'), 'trailing'),
        (bytes.fromhex('0402'), 'truncated'),
        (bytes.fromhex('048101' + '00'), 'non-minimal'),
        (bytes.fromhex('04820001' + '00'), 'non-minimal'),
        (bytes.fromhex('3080020101040000' + '0000'), 'indefinite'),
        (bytes.fromhex('1f2200'), 'multi-octet'),
        (bytes.fromhex('0485') + b'\x00' * 5, 'too long'),
    ])
    def test_framing_errors(self, data, message):
        with pytest.raises(errors.ASN1Error, match=message):
            asn1.der_decode(data, univ.OctetString())

    def test_wrong_type_for_spec(self):
        with pytest.raises(errors.ASN1Error, match='malformed DER'):
            asn1.der_decode(bytes.fromhex('020105'), univ.OctetString())

    def test_non_canonical_boolean(self):
        with pytest.raises(errors.ASN1Error, match='non-canonical'):
            asn1.der_decode(bytes.fromhex('010101'), univ.Boolean())
        assert asn1.der_decode(bytes.fromhex('0101ff'), univ.Boolean())

    def test_unsorted_set_of_is_not_der(self):
        spec = univ.SetOf(componentType=univ.Integer())
        sorted_der = bytes.fromhex('3106020101020102')
        assert len(asn1.der_decode(sorted_der, spec)) == 2
        with pytest.raises(errors.ASN1Error, match='non-canonical'):
            asn1.der_decode(bytes.fromhex('3106020102020101'), spec)

    def test_constructed_octet_string_is_not_der(self):
        with pytest.raises(errors.ASN1Error):
            asn1.der_decode(bytes.fromhex('24050403616263'),
                            univ.OctetString())

    def test_constructed_content_must_be_tlvs(self):
        with pytest.raises(errors.ASN1Error):
            asn1.der_decode(bytes.fromhex('3003ffffff'), _Pair())

    def test_size_limit(self):
        der = asn1.der_encode(univ.OctetString(b'\x00' * 100))
        assert asn1.der_decode(der, univ.OctetString(), max_size=len(der))
        with pytest.raises(errors.ASN1Error, match='too large'):
            asn1.der_decode(der, univ.OctetString(), max_size=len(der) - 1)
        big = asn1.der_encode(univ.OctetString(b'\x00' * asn1.MAX_DER_SIZE))
        with pytest.raises(errors.ASN1Error, match='too large'):
            asn1.der_decode(big, univ.OctetString())

    def test_nesting_limit(self):
        der = b''
        for _ in range(asn1.MAX_DEPTH + 2):
            der = asn1.encode_tlv(0x30, der)
        with pytest.raises(errors.ASN1Error, match='too deep'):
            asn1.der_decode(der, univ.Sequence())

    @pytest.mark.parametrize('kwargs', [
        {'data': 'text', 'spec': univ.OctetString()},
        {'data': None, 'spec': univ.OctetString()},
        {'data': b'\x04\x00', 'spec': object()},
        {'data': b'\x04\x00', 'spec': univ.OctetString(), 'max_size': 0},
        {'data': b'\x04\x00', 'spec': univ.OctetString(),
         'max_size': True},
    ])
    def test_argument_errors(self, kwargs):
        with pytest.raises(errors.CAValueError):
            asn1.der_decode(**kwargs)

    def test_errors_are_value_errors(self):
        with pytest.raises(ValueError):
            asn1.der_decode(b'\x00', univ.OctetString())


class TestDerEncode:
    """:func:`asn1.der_encode`."""

    def test_rejects_non_pyasn1(self):
        with pytest.raises(errors.CAValueError):
            asn1.der_encode(b'raw')

    def test_incomplete_value(self):
        value = _Pair()
        value['a'] = 1
        with pytest.raises(errors.ASN1Error):
            asn1.der_encode(value)


class TestTLV:
    """TLV reader and writer."""

    @pytest.mark.parametrize('length', [0, 1, 127, 128, 255, 256, 65535,
                                        65536, 1 << 20])
    def test_length_round_trip(self, length):
        der = asn1.encode_tlv(0x04, b'\x00' * length)
        tlv = asn1.read_tlv(der)
        assert tlv.tag == 0x04
        assert tlv.length == length
        assert tlv.end == len(der)
        assert tlv.content(der) == b'\x00' * length
        assert tlv.raw(der) == der
        assert not tlv.constructed
        assert tlv.header_length == len(der) - length

    def test_encode_length(self):
        assert asn1.encode_length(0) == b'\x00'
        assert asn1.encode_length(127) == b'\x7f'
        assert asn1.encode_length(128) == b'\x81\x80'
        assert asn1.encode_length(256) == b'\x82\x01\x00'
        for bad in (-1, True, 1.0, 1 << 32):
            with pytest.raises(errors.CAValueError):
                asn1.encode_length(bad)

    def test_encode_tlv_errors(self):
        for bad in (-1, 256, 0x1f, 0x3f, True):
            with pytest.raises(errors.CAValueError):
                asn1.encode_tlv(bad, b'')
        with pytest.raises(errors.CAValueError):
            asn1.encode_tlv(0x04, 'text')

    def test_iter_elements(self):
        content = asn1.encode_tlv(0x02, b'\x01') + asn1.encode_tlv(
            0x04, b'ab')
        der = asn1.encode_tlv(0x30, content)
        outer = asn1.read_tlv(der)
        assert outer.constructed
        tags = [t.tag for t in asn1.iter_elements(
            der, outer.content_offset, outer.end)]
        assert tags == [0x02, 0x04]
        with pytest.raises(errors.ASN1Error, match='truncated'):
            list(asn1.iter_elements(der, outer.content_offset,
                                    outer.end - 1))

    def test_read_tlv_limits(self):
        der = asn1.encode_tlv(0x04, b'abc')
        with pytest.raises(errors.ASN1Error, match='exceeds'):
            asn1.read_tlv(der, 0, len(der) - 1)
        with pytest.raises(errors.ASN1Error, match='missing identifier'):
            asn1.read_tlv(der, len(der))
        with pytest.raises(errors.ASN1Error, match='missing length'):
            asn1.read_tlv(b'\x04')
        with pytest.raises(errors.CAValueError):
            asn1.read_tlv(der, -1)
        with pytest.raises(errors.CAValueError):
            asn1.read_tlv(der, 0, len(der) + 1)
        assert 'tag=0x04' in repr(asn1.read_tlv(der))

    def test_check_size(self):
        asn1.check_size(b'ab', 2)
        with pytest.raises(errors.ASN1Error, match='empty thing'):
            asn1.check_size(b'', 2, 'thing')
        with pytest.raises(errors.ASN1Error, match='thing too large'):
            asn1.check_size(b'abc', 2, 'thing')
        for bad in (0, -5, True, None, '2'):
            with pytest.raises(errors.CAValueError):
                asn1.check_size(b'a', bad)

    def test_ensure_bytes(self):
        assert asn1.ensure_bytes(b'a') == b'a'
        assert asn1.ensure_bytes(bytearray(b'a')) == b'a'
        with pytest.raises(errors.CAValueError, match='thing must be'):
            asn1.ensure_bytes('a', 'thing')
