#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""X.500 names in the Dogtag/JSS string form (design 8.2, 14.8).

The vectors were measured on the oracle JVM (JSS 5.9 / Dogtag 11.9,
``org.mozilla.jss.netscape.security.x509.X500Name``) on 2026-10-23:
``toString()`` of DER names and ``getEncoded()`` of ``new
X500Name(String)``. The one deliberate difference (a non-printable value of
an attribute type without keyword: JSS writes a BMPString with a byte
order mark, ng a UTF8String) is tested separately.
"""

import pytest

from cryptography import x509

from ipaserver.ca import errors
from ipaserver.ca.x509 import der, names

#: (DER hex, JSS X500Name.toString()) measured on the oracle JVM
JSS_DER_TO_STRING = (
    ('30333111300f060355040a0c084950412e54455354311e301c0603550403'
     '0c15436572746966696361746520417574686f72697479',
     'CN=Certificate Authority,O=IPA.TEST'),
    ('301d311b300806035504030c0161300f060a0992268993f22c6401010c01'
     '62',
     'CN=a+UID=b'),
    ('300e310c300a06035504030c03612c62',
     'CN=a\\,b'),
    ('300e310c300a06035504030c03612b62',
     'CN=a\\+b'),
    ('300e310c300a06035504030c03613d62',
     'CN=a\\=b'),
    ('300f310d300b06035504030c04613c623e',
     'CN=a\\<b\\>'),
    ('300e310c300a06035504030c03612362',
     'CN=a\\#b'),
    ('300e310c300a06035504030c03236162',
     'CN=\\#ab'),
    ('300e310c300a06035504030c03613b62',
     'CN=a\\;b'),
    ('300e310c300a06035504030c03612262',
     'CN=a\\"b'),
    ('300e310c300a06035504030c03615c62',
     'CN=a\\\\b'),
    ('30133111300f06035504030c08206c656164696e67',
     'CN=\\ leading'),
    ('30143112301006035504030c09747261696c696e6720',
     'CN=trailing\\ '),
    ('3010310e300c06035504030c05202074776f',
     'CN=\\ \\ two'),
    ('3010310e300c06035504030c0574776f2020',
     'CN=two\\ \\ '),
    ('30153113301106035504030c0a6d696420207370616365',
     'CN=mid  space'),
    ('300b3109300706035504030c00',
     'CN='),
    ('300e310c300a06035504030c03610a62',
     'CN=a\nb'),
    ('300e310c300a06035504030c03610062',
     'CN=a\x00b'),
    ('30123110300e06035504030c074dc3bc6c6c6572',
     'CN=Müller'),
    ('30123110300e06035504030c07e282ac2075726f',
     'CN=€ uro'),
    ('300e310c300a06035504030c03612f62',
     'CN=a/b'),
    ('300e310c300a06035504030c03612762',
     "CN=a'b"),
    ('300e310c300a06035504030c03612a62',
     'CN=a*b'),
    ('300e310c300a06035504030c03612062',
     'CN=a b'),
    ('300d310b300906035504030c020978',
     'CN=\tx'),
    ('300c310a300806035504030c0178',
     'CN=x'),
    ('300c310a3008060355040b0c0178',
     'OU=x'),
    ('300c310a3008060355040a0c0178',
     'O=x'),
    ('300c310a300806035504060c0178',
     'C=x'),
    ('300c310a300806035504070c0178',
     'L=x'),
    ('300c310a300806035504080c0178',
     'ST=x'),
    ('300c310a300806035504090c0178',
     'STREET=x'),
    ('300c310a3008060355040c0c0178',
     'TITLE=x'),
    ('30133111300f060a0992268993f22c6401010c0178',
     'UID=x'),
    ('30133111300f060a0992268993f22c6401030c0178',
     'MAIL=x'),
    ('30123110300e06092a864886f70d0109010c0178',
     'E=x'),
    ('30133111300f060a0992268993f22c6401190c0178',
     'DC=x'),
    ('300c310a300806035504040c0178',
     'SN=x'),
    ('300c310a3008060355042a0c0178',
     'GIVENNAME=x'),
    ('300c310a3008060355042b0c0178',
     'INITIALS=x'),
    ('300c310a3008060355042c0c0178',
     'GENERATIONQUALIFIER=x'),
    ('300c310a3008060355042e0c0178',
     'DNQUALIFIER=x'),
    ('300c310a300806035504050c0178',
     'SERIALNUMBER=x'),
    ('30123110300e06092a864886f70d0109020c0178',
     'UNSTRUCTUREDNAME=x'),
    ('30123110300e06092a864886f70d0109080c0178',
     'UNSTRUCTUREDADDRESS=x'),
    ('300c310a300806035504410c0178',
     '2.5.4.65=x'),
    ('300c310a300806035504110c0178',
     '2.5.4.17=x'),
    ('301431123010060b2b0601040182373c0201030c0178',
     '1.3.6.1.4.1.311.60.2.1.3=x'),
    ('300c310a3008060355040f0c0178',
     '2.5.4.15=x'),
    ('300c310a300806035504290c0178',
     '2.5.4.41=x'),
    ('300c310a3008060355042d0c0178',
     '2.5.4.45=x'),
    ('300c310a300806035504610c0178',
     '2.5.4.97=x'),
    ('300c310a300806032a03040c0178',
     '1.2.3.4=x'),
    ('301431123010060355040313097072696e7461626c65',
     'CN=printable'),
    ('300f310d300b06035504031404636166e9',
     'CN=café'),
    ('300e310c300a06035504031603696135',
     'CN=ia5'),
    ('30133111300f06035504031e080062006d007000e9',
     'CN=bmpé'),
    ('301b3119301706035504031c10000000750000006e00000069000000e9',
     'CN=unié'),
    ('30123110300e06035504031a0776697369626c65',
     'CN=visible'),
    ('300e310c300a06035504031203313233',
     'CN=#1203313233'),
    ('300c310a30080603550403020105',
     'CN=#020105'),
    ('300d310b3009060355040304020102',
     'CN=#04020102'),
    ('300c310a300806032a0304020105',
     '1.2.3.4=#020105'),
    ('300d310b3009060355040613024348',
     'C=CH'),
    ('302b31133011060a0992268993f22c640119160369706131143012060a09'
     '92268993f22c640119160474657374',
     'DC=test,DC=ipa'),
    ('30163114301206092a864886f70d01090116056140622e63',
     'E=a@b.c'),
    ('3018310a300806035504030c0178310a300806035504030c0179',
     'CN=y,CN=x'),
    ('3000',
     ''),
    ('301a3118300a06035504030c03612c62300a060355040a0c03632b64',
     'CN=a\\,b+O=c\\+d'),
    ('300e310c300a06035504031403612c62',
     'CN=a\\,b'),
    ('300c310a300806035504030c015c',
     'CN=\\\\'),
    ('300d310b300906035504030c02615c',
     'CN=a\\\\'),
    ('300c310a300806035504030c013d',
     'CN=\\='),
    ('300c310a300806035504030c0123',
     'CN=\\#'),
    ('300c310a300806035504030c0120',
     'CN=\\ '),
    ('300e310c300a0603550403040300ab0f',
     'CN=#040300AB0F'),
)

#: (input, DER hex of new X500Name(input), None: error)
JSS_STRING_TO_DER = (
    ('CN=foo,O=bar',
     '301c310c300a060355040a0c03626172310c300a06035504030c03666f6f'),
    ('CN=foo, O=bar',
     '301c310c300a060355040a0c03626172310c300a06035504030c03666f6f'),
    ('CN = foo , O = bar ',
     '301c310c300a060355040a0c03626172310c300a06035504030c03666f6f'),
    ('cn=foo,o=bar',
     '301c310c300a060355040a0c03626172310c300a06035504030c03666f6f'),
    ('C=US',
     '300d310b3009060355040613025553'),
    ('C=us',
     '300d310b3009060355040613027573'),
    ('DC=ipa,DC=test',
     '302b31143012060a0992268993f22c64011916047465737431133011060a'
     '0992268993f22c6401191603697061'),
    ('E=a@b.c',
     '30163114301206092a864886f70d01090116056140622e63'),
    ('EMAIL=a@b.c', None),
    ('EMAILADDRESS=a@b.c', None),
    ('MAIL=a@b.c',
     '301731153013060a0992268993f22c64010316056140622e63'),
    ('UID=x',
     '30133111300f060a0992268993f22c6401010c0178'),
    ('SERIALNUMBER=123',
     '300e310c300a06035504051303313233'),
    ('SERIALNUMBER=abc def',
     '30123110300e0603550405130761626320646566'),
    ('DNQUALIFIER=x',
     '300c310a3008060355042e0c0178'),
    ('SN=x',
     '300c310a300806035504040c0178'),
    ('GIVENNAME=x',
     '300c310a3008060355042a0c0178'),
    ('STREET=x',
     '300c310a300806035504090c0178'),
    ('TITLE=x',
     '300c310a3008060355040c0c0178'),
    ('L=x',
     '300c310a300806035504070c0178'),
    ('ST=x',
     '300c310a300806035504080c0178'),
    ('OU=x',
     '300c310a3008060355040b0c0178'),
    ('2.5.4.3=foo',
     '300e310c300a06035504030c03666f6f'),
    ('OID.2.5.4.3=foo',
     '300e310c300a06035504030c03666f6f'),
    ('oid.2.5.4.3=foo',
     '300e310c300a06035504030c03666f6f'),
    ('CN=a+UID=b',
     '301d311b300806035504030c0161300f060a0992268993f22c6401010c01'
     '62'),
    ('UID=b+CN=a',
     '301d311b300f060a0992268993f22c6401010c0162300806035504030c01'
     '61'),
    ('CN=a\\,b',
     '300e310c300a06035504030c03612c62'),
    ('CN="a,b"',
     '300e310c300a06035504030c03612c62'),
    ('CN=#0c03616263',
     '300e310c300a06035504030c03616263'),
    ('CN=a;O=b',
     '3018310a3008060355040a0c0162310a300806035504030c0161'),
    ('CN=Müller',
     '30123110300e06035504030c074dc3bc6c6c6572'),
    ('C=CH,O=x',
     '3019310a3008060355040a0c0178310b3009060355040613024348'),
    ('CN=a\\2cb',
     '300e310c300a06035504030c03612c62'),
    ('CN=', None),
    ('CN= leading',
     '30123110300e06035504030c076c656164696e67'),
    ('CN=\\ leading',
     '30123110300e06035504030c076c656164696e67'),
    ('CN=trailing\\ ',
     '30133111300f06035504030c08747261696c696e67'),
    ('CN=trailing ',
     '30133111300f06035504030c08747261696c696e67'),
    ('C=USA',
     '300e310c300a06035504061303555341'),
    ('C=Ü', None),
    ('CN=a*b',
     '300e310c300a06035504030c03612a62'),
    ('CN=a&b',
     '300e310c300a06035504030c03612662'),
    ('CN=a@b',
     '300e310c300a06035504030c03614062'),
    ('UNSTRUCTUREDNAME=x',
     '30123110300e06092a864886f70d010902160178'),
    ('UNSTRUCTUREDADDRESS=x',
     '30123110300e06092a864886f70d010908130178'),
    ('GENERATIONQUALIFIER=x',
     '300c310a3008060355042c0c0178'),
    ('INITIALS=x',
     '300c310a3008060355042b0c0178'),
    ('postalCode=1234', None),
    ('2.5.4.17=1234',
     '300f310d300b0603550411130431323334'),
    ('CN=a  b',
     '300f310d300b06035504030c0461202062'),
    ('CN=a\\\\b',
     '300e310c300a06035504030c03615c62'),
    ('CN=a\\#b',
     '300e310c300a06035504030c03612362'),
    ('CN=#ab', None),
    ('CN=\\#ab',
     '300e310c300a06035504030c03236162'),
    ('CN=a=b',
     '300e310c300a06035504030c03613d62'),
    ('CN=a"b',
     '300e310c300a06035504030c03612262'),
    ('CN=a<b',
     '300e310c300a06035504030c03613c62'),
    ('CN=a+b', None),
    ('CN=x,', None),
    (',CN=x', None),
    ('CN=x,,O=y', None),
    ('CN', None),
    ('=x', None),
    ('FOO=x', None),
    ('CN=x+', None),
    ('CN=$request.req_subject_name.cn$, O=IPA.TEST',
     '303b3111300f060355040a0c084950412e54455354312630240603550403'
     '0c1d24726571756573742e7265715f7375626a6563745f6e616d652e636e'
     '24'),
    ('CN=host1.ipa.test,O=IPA.TEST',
     '302c3111300f060355040a0c084950412e54455354311730150603550403'
     '0c0e686f7374312e6970612e74657374'),
    ('CN=Certificate Authority,O=IPA.TEST',
     '30333111300f060355040a0c084950412e54455354311e301c0603550403'
     '0c15436572746966696361746520417574686f72697479'),
    ('UID=admin,O=IPA.TEST',
     '302a3111300f060355040a0c084950412e5445535431153013060a099226'
     '8993f22c6401010c0561646d696e'),
    ('CN=a\\', None),
    ('CN=\\4d\\c3\\bcller',
     '30123110300e06035504030c074dc3bc6c6c6572'),
    ('1.2.840.113549.1.9.1=a@b',
     '30143112301006092a864886f70d0109011603614062'),
    ('0.9.2342.19200300.100.1.25=ipa',
     '301531133011060a0992268993f22c6401191603697061'),
    ('2.5.4.6=US',
     '300d310b3009060355040613025553'),
    ('2.5.4.5=12',
     '300d310b3009060355040513023132'),
    ('DC=ipa+DC=test',
     '302931273011060a0992268993f22c64011916036970613012060a099226'
     '8993f22c640119160474657374'),
    ('CN=x;', None),
    ('O=Example, Inc.', None),
    ('O="Example, Inc."',
     '301831163014060355040a0c0d4578616d706c652c20496e632e'),
    ('CN=ab\\', None),
    ('CN="a"b', None),
    ('CN=a"b"',
     '300f310d300b06035504030c0461226222'),
    ('CN=" padded "',
     '3011310f300d06035504030c06706164646564'),
    ('E=Müller@x', None),
    ('DC=Müller', None),
    ('CN=tab\tx',
     '3010310e300c06035504030c057461620978'),
    ('1.2.3.4=a*b',
     '300e310c300a06032a03041603612a62'),
    ('1.2.3.4=a b',
     '300e310c300a06032a03041303612062'),
    ('1.2.3.4=ab',
     '300d310b300906032a030413026162'),
    ('CN=a#b',
     '300e310c300a06035504030c03612362'),
    ('CN=\\a', None),
    ('CN=\\zz', None),
    ('CN="a\\"b"',
     '300e310c300a06035504030c03612262'),
    ('CN=a + UID=b',
     '301d311b300806035504030c0161300f060a0992268993f22c6401010c01'
     '62'),
    ('CN=a ; O=b',
     '3018310a3008060355040a0c0162310a300806035504030c0161'),
    ('CN=#0C03616263',
     '300e310c300a06035504030c03616263'),
    ('CN=😀',
     '300f310d300b06035504030c04f09f9880'),
    ('X=1', None),
    ('CN=a\\,',
     '300d310b300906035504030c02612c'),
    ('CN=\\,',
     '300c310a300806035504030c012c'),
    ('CN=a"',
     '300d310b300906035504030c026122'),
    ('CN="', None),
    ('CN=""',
     '300b3109300706035504030c00'),
    ('CN=" "',
     '300b3109300706035504030c00'),
    ('2.5.4.3 = x',
     '300c310a300806035504030c0178'),
    ('OID.2.5.4.6=ch',
     '300d310b3009060355040613026368'),
    ('1.2.840.113549.1.9.2=x',
     '30123110300e06092a864886f70d010902160178'),
    ('1.2.840.113549.1.9.8=x',
     '30123110300e06092a864886f70d010908130178'),
    ('0.9.2342.19200300.100.1.3=x',
     '30133111300f060a0992268993f22c640103160178'),
    ('2.5.4.46=x',
     '300c310a3008060355042e0c0178'),
    ('2.5.4.5=x',
     '300c310a30080603550405130178'),
    ('1.2.3.4=#020105',
     '300c310a300806032a0304020105'),
    ('CN=\\00',
     '300b3109300706035504030c00'),
    ('CN=a\\0', None),
    ('CN=\\c3', None),
    ('CN=a/b',
     '300e310c300a06035504030c03612f62'),
    ('CN==',
     '300c310a300806035504030c013d'),
    ('CN=a=',
     '300d310b300906035504030c02613d'),
    ('UID=1+UID=2',
     '30243122300f060a0992268993f22c6401010c0131300f060a0992268993'
     'f22c6401010c0132'),
    ('cN=x',
     '300c310a300806035504030c0178'),
    ('Cn=x',
     '300c310a300806035504030c0178'),
    ('st=x',
     '300c310a300806035504080c0178'),
    ('Street=x',
     '300c310a300806035504090c0178'),
    ('CN=\tlead',
     '300f310d300b06035504030c046c656164'),
    ('CN=trail\t',
     '3010310e300c06035504030c05747261696c'),
    ('CN=x,\tO=y',
     '3018310a3008060355040a0c0179310a300806035504030c0178'),
    ('CN=a"b,O=c',
     '301a310a3008060355040a0c0163310c300a06035504030c03612262'),
    ('CN=a"b,O=c"',
     '301b310b3009060355040a0c026322310c300a06035504030c03612262'),
    ('CN="a,b" ,O=c',
     '301a310a3008060355040a0c0163310c300a06035504030c03612c62'),
    ('CN= "a,b"',
     '300e310c300a06035504030c03612c62'),
    ('CN="a+b"+UID=c',
     '301f311d300a06035504030c03612b62300f060a0992268993f22c640101'
     '0c0163'),
    ('CN=a\\"b,O=c',
     '301a310a3008060355040a0c0163310c300a06035504030c03612262'),
    ('CN="a"',
     '300c310a300806035504030c0161'),
    ('CN="a" x', None),
    ('CN=#0c0161 ', None),
    ('CN= #0c0161',
     '300c310a300806035504030c0161'),
    ('CN=#0c0161x', None),
    ('CN=#', None),
    ('CN=#zz', None),
    ('CN=#0c016162', None),
    ('CN=#130161',
     '300c310a30080603550403130161'),
    ('CN=x+CN=y',
     '30163114300806035504030c0178300806035504030c0179'),
    ('CN=a\\+b',
     '300e310c300a06035504030c03612b62'),
    ('CN=a\\;b',
     '300e310c300a06035504030c03613b62'),
    ('CN=a\\<b',
     '300e310c300a06035504030c03613c62'),
    ('CN=a\\>b',
     '300e310c300a06035504030c03613e62'),
    ('CN=a\\=b',
     '300e310c300a06035504030c03613d62'),
    ('CN=\\"',
     '300c310a300806035504030c0122'),
    ('CN=\\ ',
     '300b3109300706035504030c00'),
    ('CN=a\\ b',
     '300e310c300a06035504030c03612062'),
    ('CN=\\61',
     '300c310a300806035504030c0161'),
    ('CN=\\4', None),
    ('CN=\\e2\\82\\ac',
     '300e310c300a06035504030c03e282ac'),
    ('CN=\\E2\\82\\AC',
     '300e310c300a06035504030c03e282ac'),
    ('CN=a,O=b,', None),
    (' CN=a',
     '300c310a300806035504030c0161'),
    ('CN=a  ',
     '300c310a300806035504030c0161'),
)


@pytest.mark.parametrize('der_hex, expected', JSS_DER_TO_STRING)
def test_name_to_dogtag_string_matches_jss(der_hex, expected):
    assert names.name_to_dogtag_string(bytes.fromhex(der_hex)) == expected


@pytest.mark.parametrize('text, der_hex', JSS_STRING_TO_DER)
def test_name_from_dogtag_string_matches_jss(text, der_hex):
    if der_hex is None:
        with pytest.raises(errors.CAValueError):
            names.name_from_dogtag_string(text)
    else:
        assert names.name_from_dogtag_string(text).hex() == der_hex


def test_unknown_attribute_type_non_ascii():
    """Deviation: UTF8String instead of JSS's BMPString with a BOM."""
    value = names.name_from_dogtag_string('2.5.4.17=Müller')
    assert value.hex() == '30123110300e06035504110c074dc3bc6c6c6572'
    assert names.name_to_dogtag_string(value) == '2.5.4.17=Müller'


def test_cryptography_name_input():
    name = x509.Name.from_rfc4514_string('CN=host1.ipa.test,O=IPA.TEST')
    assert names.name_to_dogtag_string(name) == \
        'CN=host1.ipa.test,O=IPA.TEST'
    assert names.name_der(name) == name.public_bytes()
    assert names.common_names(name) == ['host1.ipa.test']
    assert names.to_cryptography_name(name) is name


def test_golden_subjects(golden):
    """``subjectName``/``issuerName`` of the oracle's certificate records
    equal ``name_to_dogtag_string`` of the stored certificate, and the
    string parses back to an equal name (``dn_string``, design 8.2)."""
    count = 0
    for _dn, attrs in golden.ldif('ldif/o=ipaca.ldif'):
        cert_der = attrs.get('userCertificate;binary')
        if not cert_der or 'subjectName' not in attrs:
            continue
        cert = x509.load_der_x509_certificate(cert_der[0])
        subject = attrs['subjectName'][0].decode('utf-8')
        assert names.name_to_dogtag_string(cert.subject) == subject
        assert names.name_to_dogtag_string(cert.issuer) == \
            attrs['issuerName'][0].decode('utf-8')
        # requester-chosen string types (the RA certificate request uses
        # PrintableString) compare equal under RFC 5280 7.1
        assert names.names_equal(names.name_from_dogtag_string(subject),
                                 cert.subject.public_bytes())
        count += 1
    assert count > 20


def test_round_trip_ipa_profiles():
    for text in ('CN=$request.req_subject_name.cn$, O=IPA.TEST',
                 'CN=Certificate Authority,O=IPA.TEST',
                 'CN=IPA RA,O=IPA.TEST', 'UID=admin,O=IPA.TEST',
                 'CN=web1.ipa.test,OU=Web+UID=x,O=IPA.TEST,C=CH'):
        encoded = names.name_from_dogtag_string(text)
        assert names.name_from_dogtag_string(
            names.name_to_dogtag_string(encoded)) == encoded


@pytest.mark.parametrize('value', [
    'plain', 'a,b', 'a+b', 'a;b', 'a=b', 'a<b>c', '#start', 'mid#dle',
    'quo"te', 'back\\slash', 'Müller €', 'tab\tinside',
    'x' * 64])
def test_escape_rdn_value_round_trip(value):
    escaped = names.escape_rdn_value(value)
    encoded = names.name_from_dogtag_string('CN=' + escaped + ',O=IPA.TEST')
    assert names.common_names(encoded) == [value]


def test_escape_rdn_value_trimming_and_controls():
    assert names.escape_rdn_value(' a ') == '\\ a\\ '
    # JSS (and ng) trim blanks and control characters of the value
    assert names.common_names(names.name_from_dogtag_string(
        'CN=' + names.escape_rdn_value(' a '))) == ['a']
    assert names.escape_rdn_value('a\x00b\nc') == 'a\\00b\\0Ac'
    assert names.common_names(names.name_from_dogtag_string(
        'CN=' + names.escape_rdn_value('a\x00b'))) == ['a\x00b']
    with pytest.raises(errors.CAValueError):
        names.escape_rdn_value(b'bytes')


def test_injection_is_contained():
    """An escaped value never adds RDNs or AVAs."""
    hostile = 'evil,CN=admin+UID=root;O=Other'
    encoded = names.name_from_dogtag_string(
        'CN=%s,O=IPA.TEST' % names.escape_rdn_value(hostile))
    rdns = names.parse_name(encoded)
    assert len(rdns) == 2
    assert [len(r) for r in rdns] == [1, 1]
    assert names.common_names(encoded) == [hostile]


def test_parse_name_and_common_names():
    encoded = bytes.fromhex(
        '30333111300f060355040a0c084950412e54455354311e301c060355040'
        '30c15436572746966696361746520417574686f72697479')
    rdns = names.parse_name(encoded)
    assert [(a.oid, a.value) for r in rdns for a in r] == [
        ('2.5.4.10', 'IPA.TEST'), ('2.5.4.3', 'Certificate Authority')]
    two = names.name_from_dogtag_string('CN=b,CN=a,O=x')
    assert names.common_names(two) == ['a', 'b']
    assert names.common_names(names.name_from_dogtag_string('O=x')) == []
    with pytest.raises(errors.CAValueError):
        names.common_names(names.name_from_dogtag_string('CN=#020105'))
    for bad in (b'\x30\x03\x02\x01\x01', b'\x31\x00', b'junk',
                bytes.fromhex('3004310230 00'.replace(' ', '')), 5):
        with pytest.raises(errors.CAValueError):
            names.parse_name(bad)
    assert names.name_from_dogtag_string('') == b'\x30\x00'
    assert names.name_to_dogtag_string(b'\x30\x00') == ''
    with pytest.raises(errors.CAValueError):
        names.name_from_dogtag_string(b'CN=x')
    with pytest.raises(errors.CAValueError):
        names.name_from_dogtag_string('CN=' + 'x' * 70000)


def test_to_cryptography_name():
    encoded = names.name_from_dogtag_string('CN=Test,O=IPA.TEST,C=CH')
    name = names.to_cryptography_name(encoded)
    assert name.rfc4514_string() == 'CN=Test,O=IPA.TEST,C=CH'
    with pytest.raises(errors.CAValueError):
        names.to_cryptography_name(names.name_from_dogtag_string(
            'CN=#020105'))


@pytest.mark.parametrize('a, b, equal', [
    ('CN=Test,O=IPA.TEST', 'CN=test,O=ipa.test', True),
    ('CN=Test  Two,O=X', 'CN= test two ,O=X', True),
    ('CN=a,O=X', 'CN=b,O=X', False),
    ('CN=a,O=X', 'CN=a,OU=X', False),
    ('CN=a+UID=b,O=X', 'UID=b+CN=a,O=X', True),
    ('CN=a,O=X', 'O=X', False),
    ('C=CH,O=X', 'C=ch,O=X', True),
    ('CN=#020101', 'CN=#020101', True),
    ('CN=#020101', 'CN=#020102', False),
])
def test_names_equal(a, b, equal):
    assert names.names_equal(names.name_from_dogtag_string(a),
                             names.name_from_dogtag_string(b)) is equal


def test_names_equal_across_string_types():
    utf8 = names.name_from_dogtag_string('CN=abc')
    printable = der.encode_sequence([der.encode_set([der.encode_sequence([
        der.encode_oid('2.5.4.3'),
        der.encode_tlv(der.TAG_PRINTABLE_STRING, b'ABC')])])])
    assert names.names_equal(utf8, printable)
    assert not names.names_equal(utf8, b'junk')
