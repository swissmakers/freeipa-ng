#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``$request.x$`` substitution contexts (D-CA-7) and general names.

Encodings are the JSS 5.9 ones verified against the oracle's classes
(W1-profile).
"""

import ipaddress

import pytest

from cryptography import x509 as crypto_x509

from ipaserver.ca import constants, errors
from ipaserver.ca.profile import generalnames as gn
from ipaserver.ca.profile import pattern
from ipaserver.ca.x509 import der, names
from ipaserver.ca.x509.cert import Extension


def _decode_gn(gn_der):
    """Decode one GeneralName with python-cryptography."""
    ext = Extension(constants.OID_SUBJECT_ALT_NAME, False,
                    gn.encode_general_names([gn_der]))
    return list(ext.decoded())[0]


# ---------------------------------------------------------------------------
# tokens and substitution
# ---------------------------------------------------------------------------

def test_tokens():
    assert pattern.tokens('CN=$request.req_subject_name.cn$, O=X') == \
        [('request', 'req_subject_name.cn')]
    assert pattern.tokens('no tokens') == []
    assert pattern.tokens('$server.source$-$request.a$') == \
        [('server', 'source'), ('request', 'a')]


@pytest.mark.parametrize('text', ['CN=$request.a', '$nodot$', '$$'])
def test_check_pattern_rejects(text):
    with pytest.raises(errors.ProfileSyntaxError):
        pattern.check_pattern(text)


def test_substitute_semantics():
    values = {'a': 'x', 'b': '$request.a$'}
    # keys are case-insensitive
    assert pattern.substitute('$request.A$', values,
                              pattern.CONTEXT_TEXT) == 'x'
    # missing keys stay verbatim
    assert pattern.substitute('$request.missing$', values,
                              pattern.CONTEXT_TEXT) == '$request.missing$'
    # other scopes stay verbatim
    assert pattern.substitute('$server.a$', values,
                              pattern.CONTEXT_TEXT) == '$server.a$'
    # substituted values are not rescanned
    assert pattern.substitute('$request.b$', values,
                              pattern.CONTEXT_TEXT) == '$request.a$'
    assert pattern.substituted('$request.a$', values)
    assert not pattern.substituted('$request.c$', values)
    assert pattern.has_unresolved('x $request.c$')
    assert not pattern.has_unresolved('x')


def test_substitute_requires_context():
    with pytest.raises(errors.CAValueError):
        pattern.substitute('$request.a$', {'a': 'x'}, 'raw')


@pytest.mark.parametrize('context', sorted(pattern.CONTEXTS))
@pytest.mark.parametrize('value', ['a\x00b', 'a\nb', 'a\rb', 'a\x1bb',
                                   'a\x85b', 'a\x7fb'])
def test_every_context_rejects_controls(context, value):
    with pytest.raises(errors.PolicyRejected):
        pattern.escape_value(value, context)


@pytest.mark.parametrize('value,expected', [
    ('web1.ipa.test', 'web1.ipa.test'),
    ('a,O=Evil', 'a\\,O\\=Evil'),
    ('a+UID=x', 'a\\+UID\\=x'),
    (' lead', '\\ lead'),
    ('#hash', '\\#hash'),
    ('back\\slash', 'back\\\\slash'),
    ('quote"', 'quote\\"'),
])
def test_dn_context_escapes(value, expected):
    escaped = pattern.escape_value(value, pattern.CONTEXT_DN)
    assert escaped == expected
    # the escaped value is one attribute value: no extra RDN or AVA
    name = names.name_from_dogtag_string('CN=%s,O=IPA.TEST' % escaped)
    rdns = names.parse_name(name)
    assert len(rdns) == 2
    assert [len(r) for r in rdns] == [1, 1]
    assert rdns[1][0].value == value.strip()


@pytest.mark.parametrize('context,value', [
    (pattern.CONTEXT_DNS, 'a b'), (pattern.CONTEXT_DNS, 'a,b'),
    (pattern.CONTEXT_DNS, 'xé'), (pattern.CONTEXT_DNS, ''),
    (pattern.CONTEXT_EMAIL, 'a@b@c'), (pattern.CONTEXT_EMAIL, 'a b@c'),
    (pattern.CONTEXT_EMAIL, 'a,DNSName:x'),
    (pattern.CONTEXT_URI, 'http://a b'), (pattern.CONTEXT_URI, 'x<y'),
    (pattern.CONTEXT_URI, 'http://é'),
    (pattern.CONTEXT_IP, '10.0.0.1/8,x'), (pattern.CONTEXT_IP, 'a b'),
    (pattern.CONTEXT_HEX, 'abc'), (pattern.CONTEXT_HEX, '0g'),
    (pattern.CONTEXT_HEX, ''),
])
def test_contexts_reject(context, value):
    with pytest.raises(errors.PolicyRejected):
        pattern.escape_value(value, context)


@pytest.mark.parametrize('context,value', [
    (pattern.CONTEXT_DNS, 'web-1.ipa.test'),
    (pattern.CONTEXT_EMAIL, 'alice@ipa.test'),
    (pattern.CONTEXT_URI, 'http://ipa-ca.ipa.test/ca/ocsp'),
    (pattern.CONTEXT_IP, '2001:db8::1'),
    (pattern.CONTEXT_HEX, '1E080055'),
    (pattern.CONTEXT_TEXT, 'any text, with: punctuation'),
])
def test_contexts_accept(context, value):
    assert pattern.escape_value(value, context) == value


def test_value_length_bound():
    with pytest.raises(errors.PolicyRejected):
        pattern.escape_value('a' * (pattern.MAX_VALUE_LENGTH + 1),
                             pattern.CONTEXT_TEXT)


# ---------------------------------------------------------------------------
# general names
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('text,expected', [
    ('DNSName:web1.ipa.test', crypto_x509.DNSName('web1.ipa.test')),
    ('dnsname: web1.ipa.test ', crypto_x509.DNSName('web1.ipa.test')),
    ('RFC822Name:alice@ipa.test',
     crypto_x509.RFC822Name('alice@ipa.test')),
    ('URIName:http://x/y', crypto_x509.UniformResourceIdentifier(
        'http://x/y')),
    ('IPAddress:10.89.150.21', crypto_x509.IPAddress(
        ipaddress.ip_address('10.89.150.21'))),
    ('IPAddress:2001:db8::1', crypto_x509.IPAddress(
        ipaddress.ip_address('2001:db8::1'))),
    ('OIDName:1.2.3.4', crypto_x509.RegisteredID(
        crypto_x509.ObjectIdentifier('1.2.3.4'))),
])
def test_general_names(text, expected):
    assert _decode_gn(gn.parse_general_name(text)) == expected


def test_directory_name_keeps_jss_string_types():
    gn_der = gn.parse_general_name(
        'DirectoryName:CN=Certificate Authority,o=ipaca')
    tlv = der.read_single(gn_der)
    assert tlv.tag == gn.TAG_DIRECTORY_NAME
    name = tlv.content(gn_der)
    assert name == bytes.fromhex(
        '3030310e300c060355040a0c05697061636131'
        '1e301c06035504030c1543657274696669636174'
        '6520417574686f72697479')


def test_ip_subnets():
    assert der.read_single(gn.parse_general_name(
        'IPAddress:10.0.0.0/8')).content(
        gn.parse_general_name('IPAddress:10.0.0.0/8')) == \
        bytes([10, 0, 0, 0, 255, 0, 0, 0])
    value = gn.parse_general_name('IPAddress:10.0.0.0,255.255.0.0')
    assert der.read_single(value).length == 8
    assert not gn.valid_single(value)
    assert gn.valid_subtree(value)
    single = gn.parse_general_name('IPAddress:10.0.0.1')
    assert gn.valid_single(single) and not gn.valid_subtree(single)
    for bad in ('IPAddress:10.0.0.0/33', 'IPAddress:fe80::1%eth0',
                'IPAddress:10.0.0.0,ffff::', 'IPAddress:x'):
        with pytest.raises(gn.GeneralNameError):
            gn.parse_general_name(bad)


def test_other_names():
    upn = gn.parse_general_name(
        'OtherName:(UTF8String)1.3.6.1.4.1.311.20.2.3,alice@IPA.TEST')
    decoded = _decode_gn(upn)
    assert isinstance(decoded, crypto_x509.OtherName)
    assert decoded.type_id.dotted_string == '1.3.6.1.4.1.311.20.2.3'
    assert decoded.value == bytes.fromhex('0c0e') + b'alice@IPA.TEST'
    krb = gn.parse_general_name(
        'OtherName:(KerberosName)IPA.TEST|1|HTTP,web1.ipa.test')
    decoded = _decode_gn(krb)
    assert decoded.type_id.dotted_string == constants.OID_KRB5_PRINCIPAL_NAME
    # KRB5PrincipalName ::= SEQUENCE { realm [0], principalName [1] }
    realm, principal = der.split_sequence(decoded.value)
    assert b'IPA.TEST' in realm
    assert b'HTTP' in principal and b'web1.ipa.test' in principal
    printable = gn.parse_general_name(
        'OtherName:(PrintableString)1.2.3,abc')
    assert _decode_gn(printable).value == bytes.fromhex('1303') + b'abc'
    anyval = gn.parse_general_name('OtherName:(Any)1.2.3,0101ff')
    assert _decode_gn(anyval).value == bytes.fromhex('0101ff')


def test_edi_party_name_jss_layout():
    value = gn.parse_general_name('EDIPartyName:party')
    assert value == bytes.fromhex('a509') + bytes.fromhex('8107') + \
        bytes.fromhex('1305') + b'party'


@pytest.mark.parametrize('text', ['x400:foo', 'Unknown:x',
                                  'OIDName:not-an-oid', 'no colon',
                                  'OtherName:(Foo)1.2,x'])
def test_null_names(text):
    assert gn.parse_general_name(text, strict=False) is None
    with pytest.raises(errors.PolicyRejected):
        gn.parse_general_name(text)


@pytest.mark.parametrize('text', ['DNSName:é.test',
                                  'OtherName:(PrintableString)1.2,a@b',
                                  'OtherName:(KerberosName)R|x|a',
                                  'OtherName:(Any)1.2,abc'])
def test_invalid_names(text):
    with pytest.raises(gn.GeneralNameError):
        gn.parse_general_name(text)


@pytest.mark.parametrize('name,wildcard,valid', [
    # CommonNameToSANDefault.isValidDNSName needs two labels
    ('web1.ipa.test', False, True), ('a', False, False),
    ('-a.test', False, False), ('a-.test', False, False),
    ('a..test', False, False), ('*.ipa.test', False, False),
    ('*.ipa.test', True, True), ('a_b.test', False, False),
    ('a.test.', False, True), ('1.2.3.4', False, True),
])
def test_dns_name_validation(name, wildcard, valid):
    assert gn.is_valid_dns_name(name, allow_wildcard=wildcard) is valid


# ---------------------------------------------------------------------------
# injection through general-name patterns (D-CA-7)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('name_type,value_pattern,value', [
    ('DNSName', '$request.x$', 'a.test,DNSName:evil.test'),
    ('DNSName', '$request.x$', 'evil\ncom'),
    ('DNSName', '$request.x$', '-bad.test'),
    ('RFC822Name', '$request.x$', 'a@b.test\r\nDNSName:x'),
    ('RFC822Name', '$request.x$@ipa.test', 'evil@other.test'),
    ('URIName', '$request.x$', 'not a uri'),
    ('IPAddress', '$request.x$', '10.0.0.1 x'),
    ('OtherName', '(UTF8String)1.3.6.1.4.1.311.20.2.3,$request.x$',
     'a\x00b'),
    ('OtherName', '(KerberosName)$request.x$|1|HTTP', 'EVIL|2|x'),
    ('OtherName', '(KerberosName)IPA.TEST|1|$request.x$', 'a|b'),
    # a value fills one principal component, it cannot add components
    ('OtherName', '(KerberosName)IPA.TEST|1|$request.x$',
     'host,evil.ipa.test'),
    ('OtherName', '(KerberosName)IPA.TEST|1|$request.x$', 'krbtgt,IPA.TEST'),
    ('OtherName', '(KerberosName)IPA.TEST|1|HTTP,$request.x$', 'a,b'),
    ('OtherName', '(KerberosName)IPA.TEST|$request.x$|HTTP', '1,x'),
    ('OtherName', '(PrintableString)$request.x$,v', '1.2.3,7'),
    ('OtherName', '(Any)1.2.3,$request.x$', '0101,ff'),
])
def test_general_name_injection(name_type, value_pattern, value):
    with pytest.raises(errors.PolicyRejected):
        gn.substitute_value(name_type, value_pattern, {'x': value})


def test_general_name_substitution():
    assert gn.substitute_value('DNSName', '$request.x$',
                               {'x': 'web1.ipa.test'}) == 'web1.ipa.test'
    assert gn.substitute_value(
        'DirectoryName', 'CN=$request.x$,O=IPA.TEST',
        {'x': 'a,O=evil'}) == 'CN=a\\,O\\=evil,O=IPA.TEST'
    assert gn.substitute_value(
        'OtherName', '(KerberosName)IPA.TEST|1|HTTP,$request.x$',
        {'x': 'web1.ipa.test'}) == \
        '(KerberosName)IPA.TEST|1|HTTP,web1.ipa.test'
    # an unresolved token stays (the default then skips the name)
    assert gn.substitute_value('DNSName', '$request.missing$', {}) == \
        '$request.missing$'


def _principal_components(gn_der):
    """Principal name components of a KRB5PrincipalName OtherName."""
    decoded = _decode_gn(gn_der)
    assert decoded.type_id.dotted_string == constants.OID_KRB5_PRINCIPAL_NAME
    _realm, principal = der.split_sequence(decoded.value)
    principal_name = der.read_single(principal).content(principal)
    _name_type, strings = der.split_sequence(principal_name)
    sequence = der.read_single(strings).content(strings)
    return [der.read_single(c).content(c).decode('ascii')
            for c in der.split_sequence(sequence)]


def test_kerberos_name_substitution_components():
    """Separators written in the pattern still build several components,
    each request value fills exactly one."""
    pattern_ = '(KerberosName)IPA.TEST|1|host,$request.h$'
    value = gn.substitute_value('OtherName', pattern_,
                                {'h': 'web1.ipa.test'})
    assert value == '(KerberosName)IPA.TEST|1|host,web1.ipa.test'
    assert _principal_components(gn.parse_general_name(
        'OtherName:' + value)) == ['host', 'web1.ipa.test']
    value = gn.substitute_value(
        'OtherName', '(KerberosName)IPA.TEST|1|$request.u$', {'u': 'alice'})
    assert _principal_components(gn.parse_general_name(
        'OtherName:' + value)) == ['alice']
    with pytest.raises(errors.PolicyRejected):
        gn.substitute_value('OtherName', pattern_,
                            {'h': 'web1.ipa.test,extra'})
