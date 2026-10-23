#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Profile text parser, definition model and Java emulation helpers.

``SimpleProperties.load``/``ConfigStore.store`` semantics, raw REST
text, ``Profile.init`` structure rules, ``Hashtable`` order, Java
``Calendar.add`` and the Java regex subset (W1-profile).
"""

import datetime
import zoneinfo

import pytest

from ipaserver.ca import errors
from ipaserver.ca.profile import _java, model, parser

UTC = datetime.timezone.utc
ZURICH = zoneinfo.ZoneInfo('Europe/Zurich')


def _utc(*args):
    return datetime.datetime(*args, tzinfo=UTC)


# ---------------------------------------------------------------------------
# parse_properties
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('text,expected', [
    ('a=b\n', [('a', 'b')]),
    ('a = b\n', [('a', 'b')]),
    ('a:b', [('a', 'b')]),
    ('a b', [('a', 'b')]),
    ('a\tb', [('a', 'b')]),
    ('a', [('a', '')]),
    ('a=', [('a', '')]),
    # one strict separator only; a second one is part of the value
    ('a==b', [('a', '=b')]),
    ('a= =b', [('a', '=b')]),
    ('a = : b', [('a', ': b')]),
    # value keeps trailing blanks, key keeps escapes uninterpreted
    ('a=b  ', [('a', 'b  ')]),
    ('a\\=b=c', [('a\\=b', 'c')]),
    ('k=\\u0041\\n', [('k', '\\u0041\\n')]),
    # comments only when the FIRST character is # or !
    ('#c=1\n!d=2\ne=3', [('e', '3')]),
    ('  #c=1', [('#c', '1')]),
    # blank lines are skipped; whitespace-only lines give an empty key
    ('\n\na=1\n', [('a', '1')]),
    ('   \n', [('', '')]),
    # continuation lines: odd number of trailing backslashes
    ('a=b\\\n   c', [('a', 'bc')]),
    ('a=b\\\\\nc=d', [('a', 'b\\\\'), ('c', 'd')]),
    ('a=b\\', [('a', 'b')]),
    # CR, LF and CRLF line ends
    ('a=1\rb=2\r\nc=3', [('a', '1'), ('b', '2'), ('c', '3')]),
    # duplicates kept in order
    ('a=1\na=2', [('a', '1'), ('a', '2')]),
])
def test_parse_properties(text, expected):
    assert parser.parse_properties(text) == expected
    assert parser.parse_properties(text.encode('utf-8')) == expected


def test_parse_last_value_wins():
    assert parser.properties_dict(
        parser.parse_properties('a=1\na=2\n')) == {'a': '2'}


def test_parse_xml_is_properties():
    """XML bodies are not special: Dogtag parses them as properties."""
    pairs = parser.parse_properties('<?xml version="1.0"?><Profile id="x"/>')
    assert pairs == [('<?xml', 'version="1.0"?><Profile id="x"/>')]


@pytest.mark.parametrize('data', [
    b'\xff\xfe',
    b'a=' + b'x' * parser.MAX_PROFILE_SIZE,
    'a=1\n' * (parser.MAX_PROFILE_LINES + 1),
    12,
])
def test_parse_bounds(data):
    with pytest.raises(errors.ProfileSyntaxError):
        parser.parse_properties(data)


def test_serialize_sorted_by_utf16_units():
    data = parser.serialize_properties({'b': '2', 'a': '1', 'B': '3',
                                        '\U0001f600': 'x', '￿': 'y'})
    # String.compareTo: surrogate pairs (D83D..) sort before U+FFFF
    assert data == ('B=3\na=1\nb=2\n\U0001f600=x\n￿=y\n').encode(
        'utf-8', 'surrogatepass')


@pytest.mark.parametrize('mapping', [{'a': 'x\ny'}, {'a\r': 'x'},
                                     {'a': 1}])
def test_serialize_rejects(mapping):
    with pytest.raises(errors.CAValueError):
        parser.serialize_properties(mapping)


@pytest.mark.parametrize('text', [
    'a=b\nc = d  \n#x\ne\\=f=g\nh=\\\\\n',
    'policyset.list=a,b\npolicyset.a.list=1\n',
    'k=v=w:x y\n',
])
def test_round_trip(text):
    first = parser.properties_dict(parser.parse_properties(text))
    again = parser.properties_dict(parser.parse_properties(
        parser.serialize_properties(first)))
    assert again == first


# ---------------------------------------------------------------------------
# raw REST text
# ---------------------------------------------------------------------------

def test_raw_create_requires_ids():
    with pytest.raises(errors.BadRequestException) as e:
        parser.parse_raw_profile(b'classId=caEnrollImpl\n')
    assert e.value.message == 'Unable to create profile: Missing profile ID'
    with pytest.raises(errors.BadRequestException) as e:
        parser.parse_raw_profile(b'profileId=p\n')
    assert e.value.message == 'Unable to create profile: Missing class ID'
    with pytest.raises(errors.BadRequestException) as e:
        parser.parse_raw_profile(None)
    assert e.value.message == \
        'Unable to create profile: Missing profile data'


@pytest.mark.parametrize('profile_id', ['1abc', 'a-b', 'a b', 'a.b',
                                        'été', 'x' * 256])
def test_raw_create_profile_id_syntax(profile_id):
    data = ('profileId=%s\nclassId=caEnrollImpl\n' % profile_id).encode(
        'utf-8')
    with pytest.raises(errors.BadRequestException):
        parser.parse_raw_profile(data)


def test_raw_update_ignores_ids():
    raw = parser.parse_raw_profile(b'profileId=other\nclassId=x\nname=n\n',
                                   profile_id='mine')
    assert raw.profile_id == 'mine'
    assert raw.properties == {'name': 'n'}
    assert raw.stored_text() == b'name=n\n'


def test_render_raw_profile():
    text = parser.render_raw_profile(
        'p1', 'caEnrollImpl', b'profileId=stale\nname=x\nclassId=y\n')
    assert text == b'classId=caEnrollImpl\nname=x\nprofileId=p1\n'


def test_stored_profile_drops_virtual_keys():
    assert parser.parse_stored_profile(
        b'profileId=a\nclassId=b\nname=c\n') == {'name': 'c'}


# ---------------------------------------------------------------------------
# ProfileDefinition
# ---------------------------------------------------------------------------

BASE = {
    'name': 'n', 'desc': 'd', 'visible': 'true', 'enable': 'true',
    'enableBy': 'admin', 'auth.instance_id': 'raCertAuth',
    'input.list': 'i1', 'input.i1.class_id': 'certReqInputImpl',
    'output.list': 'o1', 'output.o1.class_id': 'certOutputImpl',
    'policyset.list': 'set1',
    'policyset.set1.list': '1,2',
    'policyset.set1.1.default.class_id': 'noDefaultImpl',
    'policyset.set1.1.default.name': 'No Default',
    'policyset.set1.1.default.params.x': 'y',
    'policyset.set1.1.constraint.class_id': 'noConstraintImpl',
    'policyset.set1.2.default.class_id': 'noDefaultImpl',
    'policyset.set1.2.constraint.class_id': 'noConstraintImpl',
}


def _definition(**changes):
    props = dict(BASE)
    for key, value in changes.items():
        key = key.replace('__', '.')
        if value is None:
            props.pop(key, None)
        else:
            props[key] = value
    return model.ProfileDefinition('p', 'caEnrollImpl', props)


def test_definition_fields():
    definition = _definition()
    assert definition.name == 'n'
    assert definition.description == 'd'
    assert definition.visible and definition.enabled
    assert definition.enabled_by == 'admin'
    assert definition.auth_instance_id == 'raCertAuth'
    assert not definition.renewal
    assert [i.input_id for i in definition.inputs] == ['i1']
    assert [o.class_id for o in definition.outputs] == ['certOutputImpl']
    policies = definition.policy_sets['set1'].policies
    assert [p.policy_id for p in policies] == ['1', '2']
    assert policies[0].default_params == {'x': 'y'}
    assert policies[0].qualified_id == 'set1.1'
    assert definition.class_ids() == {
        'caEnrollImpl', 'certReqInputImpl', 'certOutputImpl',
        'noDefaultImpl', 'noConstraintImpl'}


@pytest.mark.parametrize('value,expected', [
    ('true', True), ('TRUE', True), ('false', False), ('yes', False),
    (None, False), ('', False),
])
def test_enable_is_boolean_value_of(value, expected):
    assert _definition(enable=value).enabled is expected


def test_list_semantics():
    definition = _definition(**{'policyset__set1__list': '1,,2,1'})
    # empty items dropped, duplicates kept (Dogtag runs them twice)
    assert [p.policy_id for p in
            definition.policy_sets['set1'].policies] == ['1', '2', '1']
    assert not definition.lint()
    blanks = _definition(**{'policyset__set1__list': '1, 2',
                            'input__list': ' i1'})
    assert [p.policy_id for p in
            blanks.policy_sets['set1'].policies] == ['1', '2']
    assert len(blanks.lint()) == 2


def test_empty_policy_set_does_not_exist():
    definition = _definition(**{'policyset__list': 'set1,set2',
                                'policyset__set2__list': ''})
    assert definition.policy_set_ids() == ['set1']
    with pytest.raises(errors.ProfileError) as e:
        definition.policy_set_for(1)
    assert str(e.value) == 'Policy Set Not Found'


@pytest.mark.parametrize('missing', [
    'input.i1.class_id', 'output.o1.class_id',
    'policyset.set1.2.default.class_id',
    'policyset.set1.1.constraint.class_id',
])
def test_missing_class_id(missing):
    with pytest.raises(errors.ProfileSyntaxError):
        _definition(**{missing.replace('.', '__'): None})


def test_definition_bounds():
    ids = ','.join(str(i) for i in range(model.MAX_LIST_ITEMS + 1))
    with pytest.raises(errors.ProfileSyntaxError):
        _definition(**{'input__list': ids})


def test_policy_set_order_is_hashtable_order():
    props = dict(BASE)
    props['policyset.list'] = 'signingCertSet,encryptionCertSet'
    for set_id in ('signingCertSet', 'encryptionCertSet'):
        props['policyset.%s.list' % set_id] = '1'
        props['policyset.%s.1.default.class_id' % set_id] = 'noDefaultImpl'
        props['policyset.%s.1.constraint.class_id' % set_id] = \
            'noConstraintImpl'
    definition = model.ProfileDefinition('p', 'caEnrollImpl', props)
    # "encryptionCertSet" hashes to bucket 5 of 11, "signingCertSet" to
    # bucket 0; Hashtable.keys() enumerates from the last bucket
    assert definition.policy_set_ids() == ['encryptionCertSet',
                                           'signingCertSet']
    assert definition.policy_set_for(0).set_id == 'encryptionCertSet'
    assert definition.policy_set_for(1).set_id == 'signingCertSet'


def test_with_enabled_keeps_enable_by_on_disable():
    definition = _definition()
    props = definition.with_enabled(False, 'someone')
    assert props['enable'] == 'false'
    assert props['enableBy'] == 'admin'
    props = definition.with_enabled(True, 'bob')
    assert (props['enable'], props['enableBy']) == ('true', 'bob')
    with pytest.raises(errors.CAValueError):
        definition.with_enabled(True, 'a\nb')


def test_config_digest_tracks_text():
    assert _definition().config_digest == _definition().config_digest
    assert _definition(name='x').config_digest != \
        _definition().config_digest


# ---------------------------------------------------------------------------
# Java helpers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('text,expected', [
    # well-known java.lang.String.hashCode() values
    ('hello', 99162322), ('', 0), ('Aa', 2112), ('BB', 2112),
    ('polygenelubricants', -2147483648),
    # surrogate pair D83D DE00: 0xD83D * 31 + 0xDE00
    ('\U0001f600', 1772899),
])
def test_string_hash(text, expected):
    assert _java.string_hash(text) == expected


def test_hashtable_order_and_rehash():
    order = _java.HashtableOrder()
    for key in ('a', 'b', 'c'):
        order.put(key)
    # buckets 9, 10, 0 -> enumeration 10, 9, 0
    assert order.keys() == ['b', 'a', 'c']
    many = _java.HashtableOrder()
    keys = ['k%d' % i for i in range(20)]
    for key in keys:
        many.put(key)
    assert sorted(many.keys()) == sorted(keys)
    many.put('k1')
    assert len(many.keys()) == 20


@pytest.mark.parametrize('text,bits,expected', [
    ('42', 32, 42), ('-7', 32, -7), ('+3', 32, 3),
    ('2147483647', 32, 2147483647), ('9223372036854775807', 64,
                                     9223372036854775807),
])
def test_parse_int(text, bits, expected):
    assert _java.parse_int(text, bits) == expected


@pytest.mark.parametrize('text', ['', ' 1', '1 ', '0x1', '2147483648',
                                  '١', None, '1.0'])
def test_parse_int_rejects(text):
    with pytest.raises(ValueError):
        _java.parse_int(text)


def test_message_format():
    assert _java.message('a {0} b {1}', 'x', None) == 'a x b null'
    assert _java.message("it''s {0}", 'y') == "it's y"
    assert _java.message("'{0}' {0}", 'z') == '{0} z'
    assert _java.message('{2}', 'a') == '{2}'


@pytest.mark.parametrize('start,unit,amount,tz,expected', [
    # UTC: plain arithmetic
    (_utc(2026, 10, 23, 1, 1, 0), 'day', 731, UTC,
     _utc(2028, 10, 23, 1, 1, 0)),
    (_utc(2024, 2, 29, 12), 'year', 1, UTC, _utc(2025, 2, 28, 12)),
    (_utc(2026, 1, 31, 0), 'month', 1, UTC, _utc(2026, 2, 28, 0)),
    (_utc(2026, 1, 1), 'hour', 25, UTC, _utc(2026, 1, 2, 1)),
    (_utc(2026, 1, 1), 'minute', -1, UTC, _utc(2025, 12, 31, 23, 59)),
    # Zurich: 7 days from CEST into CET keep the wall time (+1 h real)
    (_utc(2026, 10, 23, 1, 20, 41), 'day', 7, ZURICH,
     _utc(2026, 10, 30, 2, 20, 41)),
    # month/year: wall fields, then the smaller offset (later instant)
    (_utc(2026, 3, 1, 0, 30), 'month', 1, ZURICH,
     _utc(2026, 4, 1, 0, 30) - datetime.timedelta(hours=1)),
    # into the spring gap (02:30 CET + 1 day): GregorianCalendar.add
    # applies the offset change (-1 h) because the date stays the same,
    # 01:30 CET = 00:30 UTC
    (_utc(2026, 3, 28, 1, 30), 'day', 1, ZURICH, _utc(2026, 3, 29, 0, 30)),
    # across the autumn change at a time that exists once
    (_utc(2026, 10, 24, 10), 'day', 1, ZURICH, _utc(2026, 10, 25, 11)),
    # hours are absolute
    (_utc(2026, 10, 24, 23), 'hour', 24, ZURICH, _utc(2026, 10, 25, 23)),
])
def test_calendar_add(start, unit, amount, tz, expected):
    assert _java.calendar_add(start, unit, amount, tz) == expected


def test_calendar_add_rejects_naive():
    with pytest.raises(errors.CAValueError):
        _java.calendar_add(datetime.datetime(2026, 1, 1), 'day', 1, UTC)


def test_range_unit():
    assert _java.range_unit('') == 'day'
    assert _java.range_unit('year') == 'year'
    assert _java.range_unit('Day') is None
    assert _java.range_unit('week') is None


def test_date_strings():
    value = _utc(2026, 10, 23, 1, 16, 45)
    assert _java.java_date_string(value, UTC) == \
        'Fri Oct 23 01:16:45 UTC 2026'
    assert _java.java_date_string(value, ZURICH) == \
        'Fri Oct 23 03:16:45 CEST 2026'
    assert _java.simple_date_string(value, UTC) == '2026-10-23 01:16:45'


@pytest.mark.parametrize('pattern,text,matches', [
    ('CN=[^,]+,.+', 'CN=a,O=b', True),
    ('CN=[^,]+,.+', 'O=b,CN=a', False),
    ('.*CN=.*', 'UID=x,CN=y', True),
    # Java '.' does not match line terminators
    ('.*', 'a\nb', False),
    ('UID=.*', 'UID=é', True),
    ('\\w+', 'é', False),
    ('(?i)cn=a', 'CN=A', True),
    ('a{2,3}', 'aaa', True),
    ('[a-c&&b]', 'b', None),
    ('\\p{L}+', 'a', None),
    ('\\Qa.b\\E', 'a.b', None),
    ('(?<n>a)', 'a', None),
    ('[a-', 'a', None),
])
def test_java_regex(pattern, text, matches):
    if matches is None:
        with pytest.raises(ValueError):
            _java.compile_java_regex(pattern)
        return
    regex = _java.compile_java_regex(pattern)
    assert bool(regex.fullmatch(text)) is matches
