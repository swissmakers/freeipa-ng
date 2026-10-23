#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Profile defaults: Dogtag 11.9 semantics, JSS encodings, injection.

Every default that substitutes ``$request.x$`` has injection tests
(D-CA-7, ``doc/ng/ca-design.md`` 10.4): request values never add RDNs,
general names, attribute values or extension structure (W1-profile).
"""

import datetime
import hashlib
import ipaddress
import zoneinfo

import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import constants, errors
from ipaserver.ca.profile import context, defaults, inputs, model
from ipaserver.ca.storage.requests import ExtData
from ipaserver.ca.x509 import csr as csr_mod
from ipaserver.ca.x509 import algorithms, der, names
from ipaserver.ca.x509.cert import CertInfo, Extension

from ipatests.test_ipaserver.test_ca import test_profile_support as sup

NOW = sup.utc(2026, 10, 23, 12, 0, 0)
ZURICH = zoneinfo.ZoneInfo('Europe/Zurich')
EMPTY_PROFILE = model.ProfileDefinition('p', 'caEnrollImpl', {})


@pytest.fixture
def ca(golden):
    return sup.authority(golden)


@pytest.fixture
def make_ctx(ca_config, ca, make_csr):
    """``make(subject=..., dns_names=(), request=None, ...)`` -> ctx with
    the CSR already filled in (``fill_pkcs10``)."""
    def make(subject='CN=web1.ipa.test,O=IPA.TEST', dns_names=(),
             request=None, extensions=(), config=None, authority=ca,
             flags=(), key=None, now=NOW):
        ext = ExtData(request or {})
        ctx = context.EnrollmentContext(
            EMPTY_PROFILE, authority, ext,
            CertInfo(issuer=authority.subject if authority else None,
                     subject=b'\x30\x00'),
            None, config or ca_config, clock_mod.FixedClock(now),
            flags=flags)
        if subject is not None:
            csr_der, _key = make_csr(subject, dns_names=dns_names,
                                     extensions=extensions, key=key)
            inputs.fill_pkcs10(ctx, csr_mod.parse_csr(csr_der))
        return ctx
    return make


def run(class_id, params, ctx, policy_id='set.1'):
    plugin = defaults.DEFAULTS[class_id](params, policy_id, 'name')
    plugin.populate(ctx)
    return plugin


def ext_of(ctx, oid):
    for ext in ctx.certinfo.extensions:
        if ext.oid == oid:
            return ext
    return None


def subject_rdns(ctx):
    return [[(a.oid, a.tag, a.value) for a in rdn]
            for rdn in names.parse_name(ctx.certinfo.subject)]


# ---------------------------------------------------------------------------
# subject names
# ---------------------------------------------------------------------------

def test_subject_name_default(make_ctx):
    ctx = make_ctx()
    run('subjectNameDefaultImpl',
        {'name': 'CN=$request.req_subject_name.cn$, O=IPA.TEST'}, ctx)
    # JSS DirStrConverter: UTF8String for CN and O, DER order O, CN
    assert subject_rdns(ctx) == [
        [(names.OID_O, der.TAG_UTF8_STRING, 'IPA.TEST')],
        [(names.OID_CN, der.TAG_UTF8_STRING, 'web1.ipa.test')]]


@pytest.mark.parametrize('cn', [
    'a,O=Evil', 'a+UID=root', 'x,CN=admin', '#3003', ' lead', 'q"uote',
    'back\\slash', 'semi;colon',
])
def test_subject_name_injection_escaped(make_ctx, cn):
    ctx = make_ctx(subject=None, request={'req_subject_name.cn': cn})
    run('subjectNameDefaultImpl',
        {'name': 'CN=$request.req_subject_name.cn$, O=IPA.TEST'}, ctx)
    rdns = subject_rdns(ctx)
    assert len(rdns) == 2 and [len(r) for r in rdns] == [1, 1]
    assert rdns[1][0][2] == cn.strip()


@pytest.mark.parametrize('cn', ['a\x00b', 'a\nO=evil', 'a\rb', '\x1b'])
def test_subject_name_injection_controls_rejected(make_ctx, cn):
    ctx = make_ctx(subject=None, request={'req_subject_name.cn': cn})
    with pytest.raises(errors.PolicyRejected):
        run('subjectNameDefaultImpl',
            {'name': 'CN=$request.req_subject_name.cn$, O=IPA.TEST'}, ctx)


def test_subject_name_default_uses_last_cn(make_ctx):
    """``req_subject_name.cn`` is the last CN (the one IPA authorised)."""
    ctx = make_ctx(subject='CN=evil.test,CN=web1.ipa.test,O=IPA.TEST')
    assert ctx.request_ext.get('req_subject_name.cn') == 'evil.test'
    ctx = make_ctx(subject='O=IPA.TEST+CN=web1.ipa.test')
    run('subjectNameDefaultImpl',
        {'name': 'CN=$request.req_subject_name.cn$, O=IPA.TEST'}, ctx)
    assert subject_rdns(ctx)[1][0][2] == 'web1.ipa.test'


def test_subject_name_unresolved_and_invalid(make_ctx):
    ctx = make_ctx(subject=None)
    with pytest.raises(defaults.PopulateError):
        # an unresolved token keeps the '$' text, which is no valid DN
        run('subjectNameDefaultImpl', {'name': '$request.missing$'}, ctx)
    ctx = make_ctx(subject=None)
    before = ctx.certinfo.subject
    run('subjectNameDefaultImpl', {'name': ''}, ctx)
    assert ctx.certinfo.subject == before


def test_user_subject_name_keeps_encoding(make_ctx, ca_keypair):
    subject = crypto_x509.Name([
        crypto_x509.NameAttribute(
            crypto_x509.NameOID.ORGANIZATION_NAME, 'IPA.TEST',
            crypto_x509.name._ASN1Type.PrintableString),
        crypto_x509.NameAttribute(
            crypto_x509.NameOID.COMMON_NAME, 'host.ipa.test',
            crypto_x509.name._ASN1Type.PrintableString)])
    ctx = make_ctx(subject=None)
    ctx.request_ext.set_bytes('req_subject_name', subject.public_bytes())
    run('userSubjectNameDefaultImpl', {}, ctx)
    assert ctx.certinfo.subject == subject.public_bytes()
    run('userSubjectNameDefaultImpl', {'useSysEncoding': 'true'}, ctx)
    assert {a[1] for r in subject_rdns(ctx) for a in r} == \
        {der.TAG_UTF8_STRING}


def test_user_subject_name_missing(make_ctx):
    with pytest.raises(defaults.PopulateError):
        run('userSubjectNameDefaultImpl', {}, make_ctx(subject=None))


def test_auth_token_subject_name(make_ctx):
    ctx = make_ctx(subject=None,
                   request={'authenticatedName': 'CN=x,O=IPA.TEST'})
    run('authTokenSubjectNameDefaultImpl', {}, ctx)
    assert subject_rdns(ctx)[1][0][2] == 'x'


def test_san_to_cn(make_ctx):
    ctx = make_ctx(subject='O=IPA.TEST', dns_names=['a.ipa.test'])
    ctx.certinfo.subject = b'\x30\x00'
    run('userExtensionDefaultImpl', {'userExtOID': '2.5.29.17'}, ctx)
    run('sanToCNDefaultImpl', {}, ctx)
    assert subject_rdns(ctx) == [[(names.OID_CN, der.TAG_UTF8_STRING,
                                   'a.ipa.test')]]
    with pytest.raises(defaults.PopulateError):
        run('sanToCNDefaultImpl', {}, make_ctx(subject='O=X'))


# ---------------------------------------------------------------------------
# key, version, signing algorithm
# ---------------------------------------------------------------------------

def test_user_key_default(make_ctx):
    ctx = make_ctx()
    spki = ctx.certinfo.public_key_info
    ctx.certinfo.public_key_info = None
    plugin = run('userKeyDefaultImpl', {}, ctx)
    assert ctx.certinfo.public_key_info == spki
    values = {a['name']: a['Value'] for a in plugin.value_attributes(ctx)}
    assert values['TYPE'] == 'RSA - 1.2.840.113549.1.1.1'
    assert values['LEN'] == '2048'
    assert values['KEY'].startswith('30:82:01:0A:02:82:01:01:00:')


def test_user_key_default_adds_rsa_null(make_ctx, make_csr):
    """``req_key`` reaches the certificate in the JSS encoding."""
    ctx = make_ctx()
    _csr, key = make_csr()
    spki = sup.spki_of(key)
    ctx.request_ext.set_bytes('req_key', sup.strip_algid_params(spki))
    ctx.certinfo.public_key_info = None
    run('userKeyDefaultImpl', {}, ctx)
    assert ctx.certinfo.public_key_info == spki


def test_canonical_key(make_csr, ca_keypair_factory):
    _csr, key = make_csr()
    spki = sup.spki_of(key)
    # JSS AlgorithmId.derEncode: NULL for absent rsaEncryption parameters
    assert defaults.canonical_key(sup.strip_algid_params(spki)) == spki
    assert defaults.canonical_key(spki) == spki
    assert defaults.canonical_key(bytearray(spki)) == spki
    ec_spki = sup.spki_of(ca_keypair_factory('ec').private_key)
    assert defaults.canonical_key(ec_spki) == ec_spki
    # keys whose parameters must stay absent are not touched
    ml_dsa = der.encode_sequence([
        der.encode_sequence([der.encode_oid(constants.OID_ML_DSA_44)]),
        der.encode_bit_string(b'\x00' * 1312)])
    assert defaults.canonical_key(ml_dsa) == ml_dsa
    for bad in (b'\x30\x00', b'\x04\x00',
                der.encode_sequence([der.encode_sequence([])])):
        with pytest.raises(errors.ASN1Error):
            defaults.canonical_key(bad)


def test_certificate_version_default(make_ctx):
    ctx = make_ctx()
    run('certificateVersionDefaultImpl', {'certVersionNum': '1'}, ctx)
    assert ctx.certinfo.version == 1


@pytest.mark.parametrize('config,expected', [
    ('-', 'SHA256withRSA'), ('', 'SHA256withRSA'),
    ('SHA512withRSA', 'SHA512withRSA'),
])
def test_signing_alg_default(make_ctx, config, expected):
    ctx = make_ctx()
    plugin = run('signingAlgDefaultImpl', {'signingAlg': config}, ctx)
    assert ctx.certinfo.signature_algorithm == expected
    assert plugin.context_text(ctx).endswith('Algorithm=%s' % expected)


def test_signing_alg_follows_ca_key(make_ctx, ca_keypair_factory):
    ec_ca = ca_keypair_factory(key_type='ec')
    authority = context.AuthorityInfo.from_certificate(ec_ca.der)
    ctx = make_ctx(authority=authority)
    plugin = run('signingAlgDefaultImpl', {'signingAlg': '-'}, ctx)
    assert ctx.certinfo.signature_algorithm == 'SHA256withEC'
    assert 'SHA256withEC' in \
        plugin.value_descriptors(ctx)[0][1].constraint


# ---------------------------------------------------------------------------
# validity
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('params,before,after', [
    ({'range': '731', 'startTime': '0'}, NOW,
     sup.utc(2028, 10, 23, 12)),
    ({'range': '2', 'rangeUnit': 'year', 'startTime': '0'}, NOW,
     sup.utc(2028, 10, 23, 12)),
    ({'range': '1', 'rangeUnit': 'month', 'startTime': '0'}, NOW,
     sup.utc(2026, 11, 23, 12)),
    ({'range': '3', 'rangeUnit': 'hour', 'startTime': '0'}, NOW,
     sup.utc(2026, 10, 23, 15)),
    ({'range': '5', 'rangeUnit': 'minute', 'startTime': '0'}, NOW,
     sup.utc(2026, 10, 23, 12, 5)),
    # empty startTime means 60 seconds
    ({'range': '1', 'startTime': ''}, NOW + datetime.timedelta(seconds=60),
     sup.utc(2026, 10, 24, 12, 1)),
    ({'range': '1', 'startTime': '-3600'},
     NOW - datetime.timedelta(hours=1), sup.utc(2026, 10, 24, 11)),
])
def test_validity_default(make_ctx, params, before, after):
    ctx = make_ctx(now=NOW + datetime.timedelta(milliseconds=999))
    run('validityDefaultImpl', params, ctx)
    assert (ctx.certinfo.not_before, ctx.certinfo.not_after) == \
        (before, after)


def test_validity_default_zurich(ca_config_factory, make_ctx):
    config = ca_config_factory({'global': {'dogtag_timezone':
                                           'Europe/Zurich'}})
    ctx = make_ctx(config=config, now=sup.utc(2026, 10, 23, 1, 20, 41))
    run('validityDefaultImpl', {'range': '7', 'startTime': '0'}, ctx)
    assert ctx.certinfo.not_after - ctx.certinfo.not_before == \
        datetime.timedelta(days=7, hours=1)


def test_validity_default_errors(make_ctx):
    with pytest.raises(errors.ProfileSyntaxError):
        defaults.DEFAULTS['validityDefaultImpl']({'rangeUnit': 'week'},
                                                 'set.1')
    with pytest.raises(errors.ProfileSyntaxError):
        defaults.DEFAULTS['validityDefaultImpl']({'range': 'x'}, 'set.1')
    ctx = make_ctx(request={'days': '1e3'})
    with pytest.raises(errors.ProfileError):
        run('validityDefaultImpl', {'range': '$request.days$'}, ctx)
    ctx = make_ctx(request={'days': '3\n'})
    run('validityDefaultImpl', {'range': '$request.days$',
                                'startTime': '0'}, ctx)
    # ExtData strips values (ExtAttrDynMapper)
    assert ctx.certinfo.not_after == sup.utc(2026, 10, 26, 12)


def test_ca_validity_default_clamps(make_ctx, ca):
    ctx = make_ctx()
    run('caValidityDefaultImpl', {'range': '36500', 'startTime': '0'}, ctx)
    assert ctx.certinfo.not_after == ca.not_after
    ctx = make_ctx()
    run('caValidityDefaultImpl', {'range': '36500', 'startTime': '0',
                                  'bypassCAnotafter': 'true'}, ctx)
    assert ctx.certinfo.not_after > ca.not_after
    ctx = make_ctx(flags=[context.FLAG_BYPASS_CA_NOTAFTER])
    run('caValidityDefaultImpl', {'range': '36500', 'startTime': '0'}, ctx)
    assert ctx.certinfo.not_after > ca.not_after


def test_randomized_validity_default(make_ctx):
    ctx = make_ctx()
    run('randomizedValidityDefaultImpl',
        {'range': '10', 'startTime': '0', 'notBeforeRandomBits': '4',
         'startTimeRandomBits': '4'}, ctx)
    assert NOW - datetime.timedelta(seconds=15) <= \
        ctx.certinfo.not_before <= NOW
    end = NOW + datetime.timedelta(days=10)
    assert end <= ctx.certinfo.not_after <= \
        end + datetime.timedelta(seconds=15)


def test_user_validity_default_without_request(make_ctx):
    ctx = make_ctx()
    ctx.certinfo.not_before = NOW
    ctx.certinfo.not_after = NOW
    run('userValidityDefaultImpl', {}, ctx)
    assert ctx.certinfo.not_after == NOW


def test_private_key_usage_period(make_ctx):
    ctx = make_ctx()
    run('privateKeyPeriodExtDefaultImpl',
        {'puCritical': 'false', 'puStartTime': '0',
         'puDurationInDays': '10'}, ctx)
    ext = ext_of(ctx, constants.OID_PRIVATE_KEY_USAGE_PERIOD)
    first, second = der.split_sequence(ext.value)
    assert first[:1] == b'\x80' and second[:1] == b'\x81'
    assert first[2:] == b'20261023120000Z'
    assert second[2:] == b'20261102120000Z'


# ---------------------------------------------------------------------------
# key identifiers, key usage, EKU, basic constraints, netscape
# ---------------------------------------------------------------------------

def test_authority_key_identifier(make_ctx, ca):
    ctx = make_ctx()
    run('authorityKeyIdentifierExtDefaultImpl', {}, ctx)
    ext = ext_of(ctx, constants.OID_AUTHORITY_KEY_IDENTIFIER)
    assert not ext.critical
    assert ext.value == der.encode_sequence(
        [der.encode_tlv(0x80, ca.ski)])


def test_subject_key_identifier(make_ctx):
    ctx = make_ctx()
    run('subjectKeyIdentifierExtDefaultImpl', {}, ctx)
    key = serialization.load_der_public_key(ctx.certinfo.public_key_info)
    expected = crypto_x509.SubjectKeyIdentifier.from_public_key(key).digest
    assert ext_of(ctx, constants.OID_SUBJECT_KEY_IDENTIFIER).value == \
        der.encode_octet_string(expected)
    ctx = make_ctx()
    run('subjectKeyIdentifierExtDefaultImpl',
        {'messageDigest': 'SHA-256'}, ctx)
    value = ext_of(ctx, constants.OID_SUBJECT_KEY_IDENTIFIER).value
    assert len(der.read_single(value).content(value)) == 32
    _oid, _params, bits = algorithms.spki_key_bits(
        ctx.certinfo.public_key_info)
    assert der.read_single(value).content(value) == \
        hashlib.sha256(bits).digest()


def test_subject_key_identifier_from_request(make_ctx):
    ski = crypto_x509.SubjectKeyIdentifier(b'\x01' * 20)
    ctx = make_ctx(extensions=[(ski, False)])
    run('subjectKeyIdentifierExtDefaultImpl',
        {'useSKIFromCertRequest': 'true'}, ctx)
    assert ext_of(ctx, constants.OID_SUBJECT_KEY_IDENTIFIER).value == \
        der.encode_octet_string(b'\x01' * 20)


@pytest.mark.parametrize('bits,expected', [
    (('DigitalSignature', 'NonRepudiation', 'KeyEncipherment',
      'DataEncipherment'), '030204f0'),
    (('DigitalSignature', 'NonRepudiation', 'KeyCertSign', 'CrlSign'),
     '030201c6'),
    (('KeyCertSign', 'CrlSign'), '03020106'),
    (('DigitalSignature',), '03020780'),
    (('DecipherOnly',), '0303070080'),
    ((), '030100'),
])
def test_key_usage_encoding(make_ctx, bits, expected):
    params = {'keyUsageCritical': 'true'}
    for name in bits:
        params['keyUsage' + name] = 'true'
    ctx = make_ctx()
    run('keyUsageExtDefaultImpl', params, ctx)
    ext = ext_of(ctx, constants.OID_KEY_USAGE)
    assert ext.critical
    assert ext.value.hex() == expected


def test_extended_key_usage(make_ctx):
    ctx = make_ctx()
    run('extendedKeyUsageExtDefaultImpl',
        {'exKeyUsageCritical': 'false',
         'exKeyUsageOIDs': '1.3.6.1.5.5.7.3.1,1.3.6.1.5.5.7.3.2,'
                           '1.3.6.1.5.5.7.3.1'}, ctx)
    ext = ext_of(ctx, constants.OID_EXTENDED_KEY_USAGE)
    assert ext.value.hex() == \
        '301406082b0601050507030106082b06010505070302'


@pytest.mark.parametrize('is_ca,path_len,expected', [
    ('true', '-1', '30030101ff'),
    ('true', '0', '30060101ff020100'),
    ('true', '', '30030101ff'),
    ('false', '-1', '3000'),
])
def test_basic_constraints(make_ctx, is_ca, path_len, expected):
    ctx = make_ctx()
    run('basicConstraintsExtDefaultImpl',
        {'basicConstraintsCritical': 'true', 'basicConstraintsIsCA': is_ca,
         'basicConstraintsPathLen': path_len}, ctx)
    assert ext_of(ctx, constants.OID_BASIC_CONSTRAINTS).value.hex() == \
        expected


def test_ns_cert_type(make_ctx):
    ctx = make_ctx()
    run('nsCertTypeExtDefaultImpl',
        {'nsCertSSLClient': 'true', 'nsCertSSLServer': 'true'}, ctx)
    value = ext_of(ctx, constants.OID_NS_CERT_TYPE).value
    tlv = der.read_single(value)
    assert tlv.tag == der.TAG_BIT_STRING
    assert tlv.content(value)[1] == 0xc0


def test_duplicate_extension_fails(make_ctx):
    ctx = make_ctx()
    run('ocspNoCheckExtDefaultImpl', {}, ctx)
    with pytest.raises(errors.ProfileError) as e:
        run('ocspNoCheckExtDefaultImpl', {}, ctx)
    assert 'Duplicate extension' in str(e.value)


def test_ocsp_no_check_and_comment(make_ctx):
    ctx = make_ctx()
    run('ocspNoCheckExtDefaultImpl', {'ocspNoCheckCritical': 'false'}, ctx)
    assert ext_of(ctx, constants.OID_OCSP_NOCHECK).value == b'\x05\x00'
    run('nscCommentExtDefaultImpl', {'nscCommentContent': 'hello'}, ctx)
    assert ext_of(ctx, constants.OID_NS_COMMENT).value == \
        der.encode_tlv(der.TAG_IA5_STRING, b'hello')


# ---------------------------------------------------------------------------
# subject alternative names
# ---------------------------------------------------------------------------

def _san_params(*entries):
    params = {'subjAltNameExtCritical': 'false',
              'subjAltNameNumGNs': str(len(entries))}
    for i, (name_type, value) in enumerate(entries):
        params['subjAltExtType_%d' % i] = name_type
        params['subjAltExtPattern_%d' % i] = value
        params['subjAltExtGNEnable_%d' % i] = 'true'
    return params


def _san(ctx):
    ext = ext_of(ctx, constants.OID_SUBJECT_ALT_NAME)
    return None if ext is None else list(ext.decoded())


def test_san_default(make_ctx):
    ctx = make_ctx(request={'mail': 'alice@ipa.test', 'host': 'h.ipa.test'})
    run('subjectAltNameExtDefaultImpl', _san_params(
        ('RFC822Name', '$request.mail$'), ('DNSName', '$request.host$'),
        ('DNSName', '$request.req_san_pattern_0$'),
        ('URIName', 'http://x/$request.host$'),
        ('IPAddress', '10.0.0.1'),
        ('DirectoryName', 'CN=$request.host$,O=IPA.TEST')), ctx)
    san = _san(ctx)
    assert san[:4] == [crypto_x509.RFC822Name('alice@ipa.test'),
                       crypto_x509.DNSName('h.ipa.test'),
                       crypto_x509.UniformResourceIdentifier(
                           'http://x/h.ipa.test'),
                       crypto_x509.IPAddress(
                           ipaddress.ip_address('10.0.0.1'))]
    assert isinstance(san[4], crypto_x509.DirectoryName)


def test_san_default_skips_and_uuid(make_ctx):
    ctx = make_ctx()
    params = _san_params(('DNSName', '$request.missing$'))
    params.update({'subjAltNameNumGNs': '2', 'subjAltExtType_1': 'OtherName',
                   'subjAltExtPattern_1': '$server.source$',
                   'subjAltExtSource_1': 'UUID4',
                   'subjAltExtGNEnable_1': 'true'})
    run('subjectAltNameExtDefaultImpl', params, ctx)
    # Dogtag copies an unresolved token verbatim (only
    # $request.req_san_pattern_* is skipped); UUID4 yields no name in 11.9
    assert _san(ctx) == [crypto_x509.DNSName('$request.missing$')]
    ctx = make_ctx()
    run('subjectAltNameExtDefaultImpl',
        _san_params(('DNSName', '$request.req_san_pattern_0$')), ctx)
    assert ext_of(ctx, constants.OID_SUBJECT_ALT_NAME) is None


def test_san_default_subnet_fails(make_ctx):
    with pytest.raises(errors.PolicyRejected):
        run('subjectAltNameExtDefaultImpl',
            _san_params(('IPAddress', '10.0.0.0/8')), make_ctx())


@pytest.mark.parametrize('name_type,value_pattern,value', [
    ('DNSName', '$request.x$', 'a.test,DNSName:evil.test'),
    ('DNSName', '$request.x$', 'a.test\r\nDNSName:evil.test'),
    ('RFC822Name', '$request.x$', 'a@b.test,c@d.test'),
    ('URIName', '$request.x$', 'http://a b'),
    ('IPAddress', '$request.x$', '10.0.0.0/8'),
    ('DirectoryName', 'CN=$request.x$', 'a\x00b'),
    ('OtherName', '(UTF8String)1.3.6.1.4.1.311.20.2.3,$request.x$',
     'a\nb'),
    ('OtherName', '(KerberosName)IPA.TEST|1|$request.x$', 'x|y'),
    ('OtherName', '(KerberosName)IPA.TEST|1|$request.x$',
     'host,evil.ipa.test'),
    ('OtherName', '(IA5String)$request.x$,v', '1.2,3'),
])
def test_san_default_injection(make_ctx, name_type, value_pattern, value):
    ctx = make_ctx(request={'x': value})
    with pytest.raises(errors.PolicyRejected):
        run('subjectAltNameExtDefaultImpl',
            _san_params((name_type, value_pattern)), ctx)
    assert ext_of(ctx, constants.OID_SUBJECT_ALT_NAME) is None


def test_san_default_directory_name_escaped(make_ctx):
    ctx = make_ctx(request={'x': 'a,O=evil'})
    run('subjectAltNameExtDefaultImpl',
        _san_params(('DirectoryName', 'CN=$request.x$,O=IPA.TEST')), ctx)
    dirname = _san(ctx)[0].value
    assert len(dirname.rdns) == 2
    assert [a.value for a in dirname.rdns[1]] == ['a,O=evil']


def test_issuer_alt_name_injection(make_ctx):
    ctx = make_ctx(request={'x': 'a.test,DNSName:evil'})
    with pytest.raises(errors.PolicyRejected):
        run('issuerAltNameExtDefaultImpl',
            {'issuerAltExtType': 'DNSName',
             'issuerAltExtPattern': '$request.x$'}, ctx)
    ctx = make_ctx(request={'x': 'ca.ipa.test'})
    run('issuerAltNameExtDefaultImpl',
        {'issuerAltExtType': 'DNSName',
         'issuerAltExtPattern': '$request.x$'}, ctx)
    ext = ext_of(ctx, constants.OID_ISSUER_ALT_NAME)
    assert list(ext.decoded()) == [crypto_x509.DNSName('ca.ipa.test')]


def test_user_extension_default(make_ctx):
    san = crypto_x509.SubjectAlternativeName(
        [crypto_x509.DNSName('a.ipa.test')])
    ctx = make_ctx(extensions=[(san, True)])
    run('userExtensionDefaultImpl', {'userExtOID': '2.5.29.17'}, ctx)
    ext = ext_of(ctx, constants.OID_SUBJECT_ALT_NAME)
    assert ext.critical
    assert ext == Extension.from_extension_type(san, True)
    # absent in the CSR: nothing happens
    run('userExtensionDefaultImpl', {'userExtOID': '2.5.29.9'}, ctx)
    assert len(ctx.certinfo.extensions) == 1


def test_common_name_to_san(make_ctx):
    ctx = make_ctx(subject='CN=web1.ipa.test,O=IPA.TEST')
    ctx.certinfo.subject = ctx.csr.subject
    run('commonNameToSANDefaultImpl', {}, ctx)
    assert _san(ctx) == [crypto_x509.DNSName('web1.ipa.test')]
    # an existing SAN gets the CN appended in place; duplicates skipped
    ctx = make_ctx(subject='CN=web1.ipa.test,O=IPA.TEST',
                   dns_names=['www1.ipa.test'])
    ctx.certinfo.subject = ctx.csr.subject
    run('userExtensionDefaultImpl', {'userExtOID': '2.5.29.17'}, ctx)
    run('ocspNoCheckExtDefaultImpl', {}, ctx)
    run('commonNameToSANDefaultImpl', {}, ctx)
    assert [e.oid for e in ctx.certinfo.extensions] == \
        [constants.OID_SUBJECT_ALT_NAME, constants.OID_OCSP_NOCHECK]
    assert _san(ctx) == [crypto_x509.DNSName('www1.ipa.test'),
                         crypto_x509.DNSName('web1.ipa.test')]
    run('commonNameToSANDefaultImpl', {}, ctx)
    assert len(_san(ctx)) == 2
    # not a DNS name
    ctx = make_ctx(subject='CN=alice,O=IPA.TEST')
    ctx.certinfo.subject = ctx.csr.subject
    run('commonNameToSANDefaultImpl', {}, ctx)
    assert _san(ctx) is None


# ---------------------------------------------------------------------------
# AIA, SIA, CRL distribution points
# ---------------------------------------------------------------------------

def _aia_params(location=''):
    return {'authInfoAccessCritical': 'false', 'authInfoAccessNumADs': '1',
            'authInfoAccessADMethod_0': '1.3.6.1.5.5.7.48.1',
            'authInfoAccessADLocationType_0': 'URIName',
            'authInfoAccessADLocation_0': location,
            'authInfoAccessADEnable_0': 'true'}


def test_aia_default(make_ctx, ca_config):
    ctx = make_ctx()
    run('authInfoAccessExtDefaultImpl',
        _aia_params('http://ipa-ca.ipa.test/ca/ocsp'), ctx)
    aia = ext_of(ctx, constants.OID_AUTHORITY_INFO_ACCESS).decoded()
    assert aia[0].access_location.value == 'http://ipa-ca.ipa.test/ca/ocsp'
    ctx = make_ctx()
    run('authInfoAccessExtDefaultImpl', _aia_params(), ctx)
    aia = ext_of(ctx, constants.OID_AUTHORITY_INFO_ACCESS).decoded()
    assert aia[0].access_location.value == ca_config.ocsp_url


def test_sia_default_location(make_ctx, ca_config):
    params = {k.replace('authInfoAccess', 'subjInfoAccess'): v
              for k, v in _aia_params().items()}
    ctx = make_ctx()
    run('subjectInfoAccessExtDefaultImpl', params, ctx)
    ext = ext_of(ctx, constants.OID_SUBJECT_INFO_ACCESS)
    assert b'http://%s:8080/ocsp' % \
        ca_config.general.host.encode('ascii') in ext.value


def test_crl_distribution_points_golden(make_ctx, golden):
    """IPA's CRLDP (URI + cRLIssuer DirectoryName) as Dogtag encodes it."""
    ctx = make_ctx()
    run('crlDistributionPointsExtDefaultImpl', {
        'crlDistPointsCritical': 'false', 'crlDistPointsNum': '1',
        'crlDistPointsEnable_0': 'true',
        'crlDistPointsIssuerName_0': 'CN=Certificate Authority,o=ipaca',
        'crlDistPointsIssuerType_0': 'DirectoryName',
        'crlDistPointsPointName_0':
            'http://ipa-ca.ipa.test/ipa/crl/MasterCRL.bin',
        'crlDistPointsPointType_0': 'URIName',
        'crlDistPointsReasons_0': ''}, ctx)
    cert = crypto_x509.load_pem_x509_certificate(
        golden.read_bytes('certs/svc-web1.pem'))
    expected = cert.extensions.get_extension_for_oid(
        crypto_x509.ExtensionOID.CRL_DISTRIBUTION_POINTS)
    assert ext_of(ctx, constants.OID_CRL_DISTRIBUTION_POINTS) == \
        Extension.from_cryptography(expected)


def test_crl_distribution_points_reasons(make_ctx):
    ctx = make_ctx()
    run('crlDistributionPointsExtDefaultImpl', {
        'crlDistPointsNum': '1', 'crlDistPointsEnable_0': 'true',
        'crlDistPointsPointName_0': 'http://x/crl',
        'crlDistPointsPointType_0': 'URIName',
        'crlDistPointsReasons_0': 'keyCompromise,cACompromise'}, ctx)
    value = ext_of(ctx, constants.OID_CRL_DISTRIBUTION_POINTS).value
    # reasons [1] IMPLICIT BIT STRING with the full byte (JSS)
    assert bytes.fromhex('81020060') in value


# ---------------------------------------------------------------------------
# policies, name constraints, misc extensions
# ---------------------------------------------------------------------------

def test_certificate_policies_golden(make_ctx, golden):
    """IPAuserCert: the CPS is not encoded without PolicyQualifiers.num."""
    record = sup.golden_profile_records(golden)['IPAuserCert']
    definition = sup.definition_from_record(record)
    policy = [p for p in definition.iter_policies()
              if p.default_class == 'certificatePoliciesExtDefaultImpl'][0]
    ctx = make_ctx()
    run('certificatePoliciesExtDefaultImpl', policy.default_params, ctx)
    cert = crypto_x509.load_pem_x509_certificate(
        golden.read_bytes('certs/user-alice.pem'))
    expected = cert.extensions.get_extension_for_oid(
        crypto_x509.ExtensionOID.CERTIFICATE_POLICIES)
    assert ext_of(ctx, constants.OID_CERTIFICATE_POLICIES) == \
        Extension.from_cryptography(expected)


def test_generic_extension(make_ctx):
    ctx = make_ctx(request={'x': '0101FF'})
    run('genericExtDefaultImpl',
        {'genericExtOID': '1.3.6.1.4.1.311.20.2',
         'genericExtData': '1E080055007300650072'}, ctx)
    assert ext_of(ctx, '1.3.6.1.4.1.311.20.2').value == \
        bytes.fromhex('1E080055007300650072')
    run('genericExtDefaultImpl', {'genericExtOID': '1.2.3.4',
                                  'genericExtData': '$request.x$'}, ctx)
    assert ext_of(ctx, '1.2.3.4').value == b'\x01\x01\xff'


@pytest.mark.parametrize('value', ['01,02', '0g', 'abc', '01\n02'])
def test_generic_extension_injection(make_ctx, value):
    ctx = make_ctx(request={'x': value})
    with pytest.raises(errors.PolicyRejected):
        run('genericExtDefaultImpl', {'genericExtOID': '1.2.3.4',
                                      'genericExtData': '30$request.x$'},
            ctx)


def test_generic_extension_not_der(make_ctx):
    with pytest.raises(errors.ProfileError):
        run('genericExtDefaultImpl', {'genericExtOID': '1.2.3.4',
                                      'genericExtData': '0102'},
            make_ctx())


def test_policy_constraints_and_inhibit(make_ctx):
    ctx = make_ctx()
    run('policyConstraintsExtDefaultImpl',
        {'policyConstraintsCritical': 'true',
         'policyConstraintsReqExplicitPolicy': '0',
         'policyConstraintsInhibitPolicyMapping': '-1'}, ctx)
    assert ext_of(ctx, constants.OID_POLICY_CONSTRAINTS).value.hex() == \
        '3003800100'
    run('inhibitAnyPolicyExtDefaultImpl', {'critical': 'true',
                                           'skipCerts': '2'}, ctx)
    assert ext_of(ctx, constants.OID_INHIBIT_ANY_POLICY).value.hex() == \
        '020102'


def test_policy_mappings(make_ctx):
    ctx = make_ctx()
    run('policyMappingsExtDefaultImpl', {
        'policyMappingsNum': '1', 'policyMappingsEnable_0': 'true',
        'policyMappingsIssuerDomainPolicy_0': '1.2.3',
        'policyMappingsSubjectDomainPolicy_0': '1.2.4'}, ctx)
    value = ext_of(ctx, constants.OID_POLICY_MAPPINGS).value
    assert value == der.encode_sequence([der.encode_sequence(
        [der.encode_oid('1.2.3'), der.encode_oid('1.2.4')])])


def test_name_constraints(make_ctx):
    ctx = make_ctx()
    run('nameConstraintsExtDefaultImpl', {
        'nameConstraintsCritical': 'true',
        'nameConstraintsNumPermittedSubtrees': '1',
        'nameConstraintsPermittedSubtreeEnable_0': 'true',
        'nameConstraintsPermittedSubtreeNameChoice_0': 'DNSName',
        'nameConstraintsPermittedSubtreeNameValue_0': 'ipa.test',
        'nameConstraintsPermittedSubtreeMinValue_0': '0',
        'nameConstraintsPermittedSubtreeMaxValue_0': '-1',
        'nameConstraintsNumExcludedSubtrees': '0'}, ctx)
    decoded = ext_of(ctx, constants.OID_NAME_CONSTRAINTS).decoded()
    assert decoded.permitted_subtrees == [crypto_x509.DNSName('ipa.test')]
    assert decoded.excluded_subtrees is None


def test_subject_directory_attributes(make_ctx):
    ctx = make_ctx(request={'title': 'boss'})
    run('subjectDirAttributesExtDefaultImpl', {
        'subjDirAttrsNum': '1', 'subjDirAttrEnable_0': 'true',
        'subjDirAttrName_0': 'TITLE',
        'subjDirAttrPattern_0': '$request.title$'}, ctx)
    value = ext_of(ctx, constants.OID_SUBJECT_DIRECTORY_ATTRIBUTES).value
    assert value == der.encode_sequence([der.encode_sequence([
        der.encode_oid('2.5.4.12'),
        der.encode_set([der.encode_tlv(der.TAG_UTF8_STRING, b'boss')],
                       sort=False)])])


@pytest.mark.parametrize('value', ['a,b', 'a\nb', '\x00'])
def test_subject_directory_attributes_injection(make_ctx, value):
    ctx = make_ctx(request={'title': value})
    with pytest.raises(errors.PolicyRejected):
        run('subjectDirAttributesExtDefaultImpl', {
            'subjDirAttrsNum': '1', 'subjDirAttrEnable_0': 'true',
            'subjDirAttrName_0': 'TITLE',
            'subjDirAttrPattern_0': '$request.title$'}, ctx)


# ---------------------------------------------------------------------------
# request owner and realm
# ---------------------------------------------------------------------------

def test_auto_assign_and_realm(make_ctx):
    ctx = make_ctx(request={'owner': 'bob', 'realm': 'R1'})
    run('autoAssignDefaultImpl', {'assignTo': '$request.owner$'}, ctx)
    run('authzRealmDefaultImpl', {'realm': '$request.realm$'}, ctx)
    assert (ctx.request_owner, ctx.realm) == ('bob', 'R1')


def test_auto_assign_injection(make_ctx):
    ctx = make_ctx(request={'owner': 'bob\nadmin'})
    # Dogtag logs populate failures of AutoAssignDefault
    run('autoAssignDefaultImpl', {'assignTo': '$request.owner$'}, ctx)
    assert ctx.request_owner is None


def test_authz_realm_injection(make_ctx):
    ctx = make_ctx(request={'realm': 'R1\x00R2'})
    with pytest.raises(errors.PolicyRejected):
        run('authzRealmDefaultImpl', {'realm': '$request.realm$'}, ctx)


def test_no_op_defaults(make_ctx):
    ctx = make_ctx()
    before = (ctx.certinfo.subject, list(ctx.certinfo.extensions))
    for class_id in ('noDefaultImpl', 'imageDefaultImpl',
                     'userSigningAlgDefaultImpl'):
        run(class_id, {}, ctx)
    assert (ctx.certinfo.subject, ctx.certinfo.extensions) == before


def test_every_default_has_dogtag_text():
    for class_id, cls in defaults.DEFAULTS.items():
        plugin = cls({}, 'set.1')
        assert isinstance(plugin.text(), str)
        assert plugin.java_class
        for name, desc in plugin.value_descriptors(None):
            assert desc.to_dict()['Syntax']
