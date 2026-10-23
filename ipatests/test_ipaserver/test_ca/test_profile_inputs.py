#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Profile inputs: the canonical CSR parse and request value storage.

``certReqInputImpl`` is the single CSR parse of an enrollment (design
10.4); the other inputs only store values under their value names, and
framework keys can never be written by them (W1-profile).
"""

import base64

import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import codec, errors
from ipaserver.ca.profile import context, defaults, inputs, model
from ipaserver.ca.storage.requests import ExtData
from ipaserver.ca.x509 import der, names
from ipaserver.ca.x509.cert import CertInfo

from ipatests.test_ipaserver.test_ca import test_profile_support as sup

PROFILE = model.ProfileDefinition('p', 'caEnrollImpl', {})


@pytest.fixture
def ctx(ca_config):
    return context.EnrollmentContext(
        PROFILE, None, ExtData(), CertInfo(), None, ca_config,
        clock_mod.FixedClock(sup.utc(2026, 10, 23)))


def _input(class_id, params=None, input_id='i1'):
    return inputs.INPUTS[class_id](input_id, params or {})


def _apply(item, ctx, values):
    stored = item.store_values(ctx.request_ext, values)
    item.populate(ctx, stored)
    return stored


# ---------------------------------------------------------------------------
# certReqInputImpl
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('form', ['pem', 'base64', 'der'])
def test_cert_req_input_forms(ctx, make_csr, form):
    csr_der, _key = make_csr('CN=web1.ipa.test,O=IPA.TEST',
                             dns_names=['web1.ipa.test'])
    if form == 'pem':
        request = sup.pem_csr(csr_der)
    elif form == 'base64':
        request = base64.b64encode(csr_der).decode('ascii')
    else:
        request = csr_der.decode('latin-1')
    item = _input('certReqInputImpl')
    if form == 'der':
        # DER is accepted by parse_csr; the REST value is always text
        with pytest.raises(errors.ProfileError):
            _apply(item, ctx, {'cert_request_type': 'pkcs10',
                               'cert_request': request})
        return
    _apply(item, ctx, {'cert_request_type': 'pkcs10',
                       'cert_request': request})
    ext = ctx.request_ext
    assert ctx.csr.der == csr_der
    assert ext.get_bytes('req_key') == ctx.csr.spki
    assert ctx.certinfo.public_key_info == ctx.csr.spki
    assert ext.get_bytes('req_subject_name') == ctx.csr.subject
    assert ext.get('req_subject_name.cn') == 'web1.ipa.test'
    assert ext.get('cert_request_type') == 'pkcs10'
    stored = codec.request_extensions_from_db(ext.get_bytes(
        'req_extensions'))
    assert len(stored) == 1
    assert crypto_x509.load_der_x509_csr(csr_der).extensions[0].oid \
        .dotted_string in [der.read_oid(der.split_sequence(e)[0])
                           for e in stored]


def test_cert_req_input_golden_extensions(ctx, golden):
    """req_extensions is stored like Dogtag (``GOLD/requests``)."""
    stored, _attrs = sup.golden_request(golden, 'enrollment-svc-web1')
    item = _input('certReqInputImpl')
    _apply(item, ctx, {'cert_request_type': 'pkcs10',
                       'cert_request': stored.get('cert_request')})
    for key in ('req_extensions', 'req_subject_name', 'req_key'):
        assert ctx.request_ext.get_bytes(key) == stored.get_bytes(key), key
    assert ctx.request_ext.get('req_subject_name.cn') == \
        stored.get('req_subject_name.cn')


def test_cert_req_input_uid(ctx, make_csr):
    csr_der, _key = make_csr('UID=alice,UID=bob,CN=Alice,O=IPA.TEST')
    _apply(_input('certReqInputImpl'), ctx,
           {'cert_request_type': 'pkcs10',
            'cert_request': sup.pem_csr(csr_der)})
    # X500Name.getUserID: first UID in DER order (the RFC 4514 string
    # lists the most specific RDN first)
    assert ctx.request_ext.get('req_subject_name.uid') == 'bob'
    assert ctx.request_ext.get('req_subject_name.cn') == 'Alice'


def test_cert_req_input_rsa_key_without_null(ctx, make_csr):
    """An RSA key without NULL parameters is stored and issued with them
    (JSS ``CertificateX509Key`` re-encoding, RFC 3279 2.3.1)."""
    csr_der, key = make_csr('CN=web1.ipa.test,O=IPA.TEST',
                            dns_names=['web1.ipa.test'])
    bare = sup.strip_algid_params(sup.spki_of(key))
    assert bare != sup.spki_of(key)
    csr_der = sup.resign_csr(csr_der, key, bare)
    _apply(_input('certReqInputImpl'), ctx,
           {'cert_request_type': 'pkcs10',
            'cert_request': sup.pem_csr(csr_der)})
    # the request (and the signature verified over it) is unchanged
    assert ctx.csr.der == csr_der
    assert ctx.csr.spki == bare
    assert ctx.request_ext.get_bytes('req_key') == sup.spki_of(key)
    assert ctx.certinfo.public_key_info == sup.spki_of(key)


def test_cert_req_input_ec_key_kept(ctx, make_csr):
    """Other keys are stored as submitted (a compressed point stays)."""
    csr_der, key = make_csr('CN=web1.ipa.test,O=IPA.TEST',
                            key=ec.generate_private_key(ec.SECP256R1()))
    point = key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint)
    algid = der.split_sequence(sup.spki_of(key))[0]
    compressed = der.encode_sequence([algid, der.encode_bit_string(point)])
    csr_der = sup.resign_csr(csr_der, key, compressed)
    _apply(_input('certReqInputImpl'), ctx,
           {'cert_request_type': 'pkcs10',
            'cert_request': sup.pem_csr(csr_der)})
    assert ctx.request_ext.get_bytes('req_key') == compressed
    assert ctx.certinfo.public_key_info == compressed


def test_cert_req_input_ambiguous_csr(ctx):
    """Two extension requests: rejected by the canonical parse."""
    key = rsa.generate_private_key(65537, 2048)
    builder = crypto_x509.CertificateSigningRequestBuilder().subject_name(
        crypto_x509.Name.from_rfc4514_string('CN=a.ipa.test'))
    builder = builder.add_attribute(
        crypto_x509.ObjectIdentifier('1.3.6.1.4.1.311.2.1.14'),
        der.encode_sequence([]))
    builder = builder.add_extension(crypto_x509.SubjectAlternativeName(
        [crypto_x509.DNSName('a.ipa.test')]), critical=False)
    try:
        csr = builder.sign(key, hashes.SHA256())
    except (TypeError, ValueError):
        pytest.skip('cryptography cannot build this CSR')
    data = csr.public_bytes(serialization.Encoding.PEM).decode('ascii')
    with pytest.raises(errors.ProfileError) as e:
        _apply(_input('certReqInputImpl'), ctx,
               {'cert_request_type': 'pkcs10', 'cert_request': data})
    assert str(e.value) == 'Invalid Request'


@pytest.mark.parametrize('values,error,message', [
    ({'cert_request': 'x'}, errors.ProfileError, None),
    ({'cert_request_type': 'pkcs10'}, errors.ProfileError, None),
    ({'cert_request_type': 'bogus', 'cert_request': 'x'},
     errors.ProfileError, None),
    ({'cert_request_type': 'crmf', 'cert_request': 'x'},
     errors.BadRequestException,
     'Certificate request type crmf is not supported'),
    ({'cert_request_type': 'pkcs10', 'cert_request': 'garbage'},
     errors.ProfileError, 'Invalid Request'),
])
def test_cert_req_input_errors(ctx, values, error, message):
    with pytest.raises(error) as e:
        _apply(_input('certReqInputImpl'), ctx, values)
    if message is not None:
        assert str(e.value) == message


def test_cert_req_input_descriptor():
    entry = _input('certReqInputImpl').descriptor()
    assert entry['ClassID'] == 'certReqInputImpl'
    assert [a['name'] for a in entry['Attribute']] == \
        ['cert_request_type', 'cert_request']


# ---------------------------------------------------------------------------
# value storage
# ---------------------------------------------------------------------------

def test_submitter_info(ctx):
    item = _input('submitterInfoInputImpl')
    _apply(item, ctx, {'requestor_name': 'Alice',
                       'requestor_email': 'alice@ipa.test',
                       'profileSetId': 'evil'})
    assert ctx.request_ext.get('requestor_name') == 'Alice'
    assert ctx.request_ext.get('profileSetId') is None
    review = item.review_entry(ctx.request_ext)
    assert review == {
        'ClassID': 'SubmitterInfoInput', 'Name': 'Requestor Information',
        'ConfigAttribute': [],
        'Attribute': [{'name': 'requestor_name', 'Value': 'Alice'},
                      {'name': 'requestor_email',
                       'Value': 'alice@ipa.test'}]}


def test_subject_name_input(ctx):
    item = _input('subjectNameInputImpl')
    _apply(item, ctx, {'sn_cn': 'Alice', 'sn_uid': 'alice',
                       'sn_o': 'IPA.TEST', 'sn_c': 'CH'})
    subject = ctx.request_ext.get_bytes('req_subject_name')
    assert names.name_to_dogtag_string(subject) == \
        'UID=alice,CN=Alice,O=IPA.TEST,C=CH'


@pytest.mark.parametrize('value', ['a,O=evil', 'a+UID=root', 'x=y'])
def test_subject_name_input_injection(ctx, value):
    _apply(_input('subjectNameInputImpl'), ctx, {'sn_cn': value})
    rdns = names.parse_name(ctx.request_ext.get_bytes('req_subject_name'))
    assert len(rdns) == 1 and len(rdns[0]) == 1
    assert rdns[0][0].value == value


def test_subject_name_input_controls(ctx):
    with pytest.raises(errors.PolicyRejected):
        _apply(_input('subjectNameInputImpl'), ctx, {'sn_cn': 'a\nb'})


def test_subject_name_input_disabled_fields():
    item = _input('subjectNameInputImpl', {'sn_uid': 'false',
                                           'sn_ou3': 'false'})
    assert 'sn_uid' not in item.value_names()
    assert 'sn_cn' in item.value_names()


def test_subject_dn_input(ctx):
    _apply(_input('subjectDNInputImpl'), ctx,
           {'subject': 'CN=x,OU=y,O=IPA.TEST'})
    assert names.name_to_dogtag_string(ctx.request_ext.get_bytes(
        'req_subject_name')) == 'CN=x,OU=y,O=IPA.TEST'
    with pytest.raises(errors.PolicyRejected):
        _apply(_input('subjectDNInputImpl'), ctx, {'subject': ''})


def test_san_input_feeds_san_default(ctx):
    _apply(_input('subjectAltNameExtInputImpl'), ctx,
           {'req_san_pattern_0': 'a.ipa.test',
            'req_san_pattern_1': 'evil.test,DNSName:x'})
    default = defaults.DEFAULTS['subjectAltNameExtDefaultImpl']({
        'subjAltNameNumGNs': '1', 'subjAltExtType_0': 'DNSName',
        'subjAltExtPattern_0': '$request.req_san_pattern_0$',
        'subjAltExtGNEnable_0': 'true'}, 'set.1')
    default.populate(ctx)
    assert list(ctx.certinfo.extensions[0].decoded()) == \
        [crypto_x509.DNSName('a.ipa.test')]
    evil = defaults.DEFAULTS['subjectAltNameExtDefaultImpl']({
        'subjAltNameNumGNs': '1', 'subjAltExtType_0': 'DNSName',
        'subjAltExtPattern_0': '$request.req_san_pattern_1$',
        'subjAltExtGNEnable_0': 'true'}, 'set.2')
    with pytest.raises(errors.PolicyRejected):
        evil.populate(ctx)


def test_serial_num_renew_input(ctx):
    _apply(_input('serialNumRenewInputImpl'), ctx, {'serial_num': '0x10'})
    assert ctx.request_ext.get('serial_num') == '0x10'


def test_generic_input(ctx):
    params = {'gi_num': '2', 'gi_param_enable0': 'true',
              'gi_param_name0': 'device_id',
              'gi_display_name0': 'Device', 'gi_param_enable1': 'false',
              'gi_param_name1': 'other'}
    item = _input('genericInputImpl', params)
    assert item.value_names() == ['device_id']
    assert item.descriptor()['Attribute'][0]['Descriptor'][
        'Description'] == 'Device'
    _apply(item, ctx, {'device_id': 'abc', 'other': 'x'})
    assert ctx.request_ext.get('device_id') == 'abc'
    assert ctx.request_ext.get('other') is None


@pytest.mark.parametrize('name', ['profileSetId', 'auth_token.uid',
                                  'req_key', 'requestOwner', 'requestType',
                                  'isencryptioncert', 'origNotAfter',
                                  'realm'])
def test_generic_input_reserved_names(name):
    with pytest.raises(errors.ProfileSyntaxError):
        _input('genericInputImpl', {'gi_num': '1',
                                    'gi_param_enable0': 'true',
                                    'gi_param_name0': name})


@pytest.mark.parametrize('value', [b'bytes', 12, ['x']])
def test_input_value_types(ctx, value):
    with pytest.raises(errors.BadRequestException):
        _apply(_input('submitterInfoInputImpl'), ctx,
               {'requestor_name': value})


def test_input_value_length(ctx):
    with pytest.raises(errors.BadRequestException):
        _apply(_input('submitterInfoInputImpl'), ctx,
               {'requestor_name': 'a' * (inputs.MAX_VALUE_LENGTH + 1)})
