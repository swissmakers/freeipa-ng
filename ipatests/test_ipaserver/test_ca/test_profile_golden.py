#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Profiles against Dogtag 11.9 golden data (W1-profile).

* every shipped profile parses, round-trips and compiles: the IPA
  templates (``install/share/profiles``), the 103 profiles stored in the
  golden ``o=ipaca`` and, when available, the Dogtag stock ``.cfg`` files;
* the golden request records are replayed through
  :class:`ProfileEngine.process` and the produced template is compared
  byte for byte with the certificate Dogtag issued: subject and issuer
  DER (string types), validity, SPKI, signature algorithm and every
  extension in order with its criticality and DER value; the request keys
  written by the engine are compared with the stored request.
"""

import datetime
import os

import pytest

from cryptography import x509 as crypto_x509

from ipaserver.ca import codec, errors
from ipaserver.ca.profile import model, parser, registry
from ipaserver.ca.profile.engine import CompiledProfile, ProfileEngine
from ipaserver.ca.storage.requests import ExtData
from ipaserver.ca.x509 import algorithms
from ipaserver.ca.x509.cert import certinfo_from_certificate

from ipatests.test_ipaserver.test_ca import test_profile_support as sup

#: (request record, issuing CA certificate, host CA?, Dogtag JVM zone)
ISSUED = [
    ('enrollment-svc-web1', 'ipa-ca', True, 'UTC'),
    ('enrollment-host-web1', 'ipa-ca', True, 'UTC'),
    ('enrollment-user-alice', 'ipa-ca', True, 'UTC'),
    ('enrollment-user-bob', 'ipa-ca', True, 'UTC'),
    ('enrollment-sub1-web2', 'sub1-ca', False, 'UTC'),
    ('enrollment-sub1-rev-cessation', 'sub1-ca', False, 'UTC'),
    ('enrollment-rev-unspecified', 'ipa-ca', True, 'UTC'),
    ('enrollment-rev-keycompromise', 'ipa-ca', True, 'UTC'),
    ('enrollment-rev-affiliation', 'ipa-ca', True, 'UTC'),
    ('enrollment-rev-superseded', 'ipa-ca', True, 'UTC'),
    ('enrollment-rev-hold', 'ipa-ca', True, 'UTC'),
    ('enrollment-rev-holdremoved', 'ipa-ca', True, 'UTC'),
    ('enrollment-rev-privwithdrawn', 'ipa-ca', True, 'UTC'),
    ('enrollment-web3-nodns', 'ipa-ca', True, 'UTC'),
    ('enrollment-tzprobe-utc', 'ipa-ca', True, 'UTC'),
    ('enrollment-tzprobe7d-utc', 'ipa-ca', True, 'UTC'),
    ('enrollment-tzprobe-zurich', 'ipa-ca', True, 'Europe/Zurich'),
    ('enrollment-tzprobe7d-zurich', 'ipa-ca', True, 'Europe/Zurich'),
    ('enrollment-acme', 'ipa-ca', True, 'UTC'),
    ('enrollment-agent-approved-caServerCert', 'ipa-ca', True, 'UTC'),
    ('enrollment-agent-approved-caSubsystemCert', 'ipa-ca', True, 'UTC'),
    ('enrollment-lwca-caCACert', 'ipa-ca', True, 'UTC'),
]
#: (request record, expected rejection)
REJECTED = [
    ('enrollment-rejected-caIPAserviceCert', 'Key Type RSA Not Matched'),
    ('enrollment-rejected-acmeIPAServerCert', 'Key Type RSA Not Matched'),
]
#: request keys the profile engine writes and Dogtag stored identically
COMPARED_KEYS = (
    'cert_request_type', 'profile', 'profileid', 'profilesetid',
    'profileapprovedby', 'req_subject_name.cn', 'requestowner',
)
COMPARED_BYTES = ('req_key', 'req_subject_name', 'req_extensions')


@pytest.fixture(scope='module')
def records(golden):
    return sup.golden_profile_records(golden)


@pytest.fixture
def engine_factory(ca_config_factory, records):
    def make(zone='UTC'):
        config = ca_config_factory({'global': {'dogtag_timezone': zone}})
        repo = sup.FakeProfileRepository(records.values())
        return ProfileEngine(sup.make_runtime(config, repo)), config
    return make


# ---------------------------------------------------------------------------
# parsing every shipped profile
# ---------------------------------------------------------------------------

def _check_definition(definition, compile_strict=True):
    """Round trip and compilation checks of one definition."""
    text = parser.serialize_properties(definition.properties)
    again = model.ProfileDefinition.from_text(
        definition.profile_id, definition.class_id, text)
    assert again.properties == definition.properties
    assert again.config_digest == definition.config_digest
    # renewal profiles (caSSLClientSelfRenewal ...) carry no policy sets
    assert definition.policy_set_ids() or definition.renewal
    unsupported = registry.unsupported_classes(definition)
    if compile_strict and not unsupported:
        compiled = CompiledProfile(definition)
        for set_id in definition.policy_set_ids():
            assert len(compiled.policy_sets[set_id]) == \
                len(definition.policy_sets[set_id].policies)
    else:
        CompiledProfile(definition, strict=False)
    return unsupported


def test_golden_ldap_profiles_parse(records):
    """All 103 stored profiles load; only documented classes fail."""
    unsupported_profiles = {}
    for record in records.values():
        definition = sup.definition_from_record(record)
        unsupported = _check_definition(definition)
        if unsupported:
            unsupported_profiles[record.profile_id] = unsupported
        for class_id, reason in unsupported:
            assert class_id in registry.UNSUPPORTED, (record.profile_id,
                                                      class_id, reason)
    # IPA profiles and the common Dogtag ones are fully supported
    for profile_id in ('caIPAserviceCert', 'IECUserRoles',
                       'KDCs_PKINIT_Certs', 'acmeIPAServerCert',
                       'IPAuserCert', 'tzProbe7d', 'caCACert',
                       'caOCSPCert', 'caSubsystemCert', 'caServerCert',
                       'caAuditSigningCert', 'caSignedLogCert',
                       'caInstallCACert', 'caCrossSignedCACert',
                       'caStorageCert', 'caTransportCert',
                       'caInternalAuthServerCert', 'acmeServerCert',
                       'caManualRenewal', 'caECServerCert',
                       'caMLDSAServerCert'):
        assert profile_id not in unsupported_profiles, profile_id
    assert len(records) - len(unsupported_profiles) == 54
    # CMC, key generation, TPS, CT and updaters fail closed
    for profile_id, class_id in (
            ('caFullCMCUserSignedCert', 'cmcCertReqInputImpl'),
            ('caServerKeygen_UserCert', 'serverKeygenInputImpl'),
            ('caUserCert', 'keyGenInputImpl'),
            ('caTokenDeviceKeyEnrollment', 'nsHKeyCertReqInputImpl'),
            ('caServerCertWithSCT',
             'SignedCertificateTimestampListExtDefaultImpl'),
            ('caInternalAuthSubsystemCert', 'subsystemGroupUpdaterImpl'),
            ('estServiceCert', 'raClientAuthInfoInputImpl')):
        assert class_id in dict(unsupported_profiles[profile_id])


def test_golden_ldap_profile_raw_round_trip(records, golden):
    """Stored text renders as the raw GET of Dogtag (``rest/profiles/05``)."""
    record = records['caIPAserviceCert']
    rendered = parser.render_raw_profile(
        record.profile_id, record.class_id,
        parser.parse_stored_profile(record.config))
    expected = golden.json('rest/profiles/05-get-raw.json')
    assert rendered.decode('utf-8') == expected['response']['body']
    record = records['IPAuserCert']
    rendered = parser.render_raw_profile(
        record.profile_id, record.class_id,
        parser.parse_stored_profile(record.config))
    expected = golden.json('rest/profiles/06-get-raw-custom.json')
    assert rendered.decode('utf-8') == expected['response']['body']


@pytest.mark.parametrize('name,text', sup.ipa_profile_templates(),
                         ids=[n for n, _t in sup.ipa_profile_templates()])
def test_ipa_profile_templates_parse(name, text):
    props = parser.properties_dict(parser.parse_properties(text))
    class_id = props.pop('classId', 'caEnrollImpl')
    profile_id = props.pop('profileId', name)
    definition = model.ProfileDefinition.from_properties(
        profile_id, class_id, props)
    assert not definition.lint()
    assert _check_definition(definition) == []


def test_ipa_template_matches_stored_profile(records):
    """The rendered caIPAserviceCert template has the stored structure.

    Values may differ (the tree's template is newer than 4.13.4's), the
    policies and their classes do not.
    """
    templates = dict(sup.ipa_profile_templates())
    props = parser.properties_dict(
        parser.parse_properties(templates['caIPAserviceCert']))
    rendered = model.ProfileDefinition.from_properties(
        props.pop('profileId'), props.pop('classId'), props)
    stored = sup.definition_from_record(records['caIPAserviceCert'])
    assert rendered.policy_set_ids() == stored.policy_set_ids()
    for set_id in stored.policy_set_ids():
        assert [(p.policy_id, p.default_class, p.constraint_class)
                for p in rendered.policy_sets[set_id].policies] == \
            [(p.policy_id, p.default_class, p.constraint_class)
             for p in stored.policy_sets[set_id].policies]
    assert stored.properties[
        'policyset.serverCertSet.1.default.params.name'] == \
        'CN=$request.req_subject_name.cn$, O=IPA.TEST'
    assert rendered.properties[
        'policyset.serverCertSet.1.default.params.name'] == \
        'CN=$request.req_subject_name.cn$, O=IPA.TEST'


def _stock_profiles():
    path = sup.pki_profile_dir()
    if path is None:
        return []
    return sorted(n for n in os.listdir(path) if n.endswith('.cfg'))


@pytest.mark.skipif(sup.pki_profile_dir() is None,
                    reason='Dogtag stock profiles not available (set %s)'
                    % sup.PKI_PROFILES_ENV)
@pytest.mark.parametrize('filename', _stock_profiles() or ['none'])
def test_dogtag_stock_profiles_parse(filename):
    path = os.path.join(sup.pki_profile_dir(), filename)
    with open(path, 'rb') as f:
        props = parser.properties_dict(parser.parse_properties(f.read()))
    class_id = props.pop('classId', 'caEnrollImpl')
    definition = model.ProfileDefinition.from_properties(
        props.pop('profileId', filename[:-4]), class_id, props)
    for class_id, reason in _check_definition(definition):
        assert class_id in registry.UNSUPPORTED, (filename, class_id,
                                                  reason)


# ---------------------------------------------------------------------------
# replaying golden requests
# ---------------------------------------------------------------------------

def _replay(golden, records, engine_factory, request_name, ca_name,
            is_host, zone, now):
    stored, _attrs = sup.golden_request(golden, request_name)
    profile_id = stored.get('profileid')
    engine, config = engine_factory(zone)
    definition = engine.load(profile_id)
    ext = ExtData()
    ext.set('req_seq_num', stored.get('req_seq_num') or '0')
    ctx = sup.make_context(definition, config, now,
                           authority_info=sup.authority(golden, ca_name,
                                                        is_host),
                           auth_token=sup.token_from_extdata(stored),
                           request_ext=ext)
    inputs = {'cert_request_type': stored.get('cert_request_type'),
              'cert_request': stored.get('cert_request')}
    return engine, ctx, stored, inputs


def _issued(stored):
    return stored.get_bytes('req_issued_cert')


@pytest.mark.parametrize('request_name,ca_name,is_host,zone', ISSUED,
                         ids=[i[0][len('enrollment-'):] for i in ISSUED])
def test_replay_issued(golden, records, engine_factory, request_name,
                       ca_name, is_host, zone):
    stored, _attrs = sup.golden_request(golden, request_name)
    cert_der = _issued(stored)
    cert = crypto_x509.load_der_x509_certificate(cert_der)
    expected = certinfo_from_certificate(cert_der)
    now = cert.not_valid_before_utc + datetime.timedelta(milliseconds=250)
    engine, ctx, stored, inputs = _replay(
        golden, records, engine_factory, request_name, ca_name, is_host,
        zone, now)
    engine.process(ctx, inputs)
    if 'agent-approved' in request_name:
        # pending profile, approved by an agent with the unchanged review
        engine.apply_approval(ctx)
    info = ctx.certinfo
    issuer, subject = codec.cert_name_ders(cert_der)
    assert info.issuer == issuer
    assert info.subject == subject
    assert info.public_key_info == expected.public_key_info
    assert info.not_before == expected.not_before
    assert info.not_after == expected.not_after
    alg = algorithms.get_signature_algorithm(info.signature_algorithm)
    assert alg.algorithm_identifier == \
        expected.signature_algorithm.algorithm_identifier
    assert [(e.oid, e.critical) for e in info.extensions] == \
        [(e.oid, e.critical) for e in expected.extensions]
    for mine, theirs in zip(info.extensions, expected.extensions):
        assert mine.value == theirs.value, mine.oid
    # request keys
    for key in COMPARED_KEYS:
        assert ctx.request_ext.get(key) == stored.get(key), key
    for key in COMPARED_BYTES:
        assert ctx.request_ext.get_bytes(key) == stored.get_bytes(key), key
    for key, value in stored.items():
        if key.startswith('auth_token.'):
            assert ctx.request_ext.get(key) == value, key
    assert ctx.policy_set.set_id == stored.get('profilesetid')


@pytest.mark.parametrize('request_name,message', REJECTED,
                         ids=[r[0][len('enrollment-rejected-'):]
                              for r in REJECTED])
def test_replay_rejected(golden, records, engine_factory, request_name,
                         message):
    now = sup.utc(2026, 10, 23, 1, 0, 0)
    engine, ctx, stored, inputs = _replay(
        golden, records, engine_factory, request_name, 'ipa-ca', True,
        'UTC', now)
    assert stored.get('error') == message
    with pytest.raises(errors.PolicyRejected) as e:
        engine.process(ctx, inputs)
    assert str(e.value) == message
    assert ctx.request_ext.get('profilesetid') == stored.get('profilesetid')
    assert ctx.request_ext.get_bytes('req_key') == stored.get_bytes('req_key')


def test_replay_install_ocsp_cert(golden, records, engine_factory):
    """The install-time OCSP signing certificate (system request, no
    auth token) matches the stored caOCSPCert profile; the other install
    certificates were issued from ``conf/*.profile`` files, not LDAP."""
    stored, _attrs = sup.golden_request(golden,
                                        'enrollment-install-caOCSPCert')
    cert_der = _issued(stored)
    cert = crypto_x509.load_der_x509_certificate(cert_der)
    expected = certinfo_from_certificate(cert_der)
    engine, config = engine_factory()
    ctx = sup.make_context(
        engine.load('caOCSPCert'), config,
        cert.not_valid_before_utc + datetime.timedelta(milliseconds=250),
        authority_info=sup.authority(golden),
        request_ext=ExtData({'req_seq_num': '0'}))
    engine.process(ctx, {'cert_request_type': 'pkcs10',
                         'cert_request': stored.get('cert_request')})
    info = ctx.certinfo
    assert info.subject == codec.cert_name_ders(cert_der)[1]
    assert (info.not_before, info.not_after) == \
        (expected.not_before, expected.not_after)
    assert info.extensions == expected.extensions
    assert ctx.request_ext.get('profilesetid') == stored.get('profilesetid')
    assert not [k for k in ctx.request_ext.keys()
                if k.startswith('auth_token.')]


def test_zurich_seven_days_cross_dst(golden, records, engine_factory):
    """7 days issued in CEST end 7 d + 1 h later (Calendar.add, R-T2)."""
    stored, _attrs = sup.golden_request(golden,
                                        'enrollment-tzprobe7d-zurich')
    cert = crypto_x509.load_der_x509_certificate(_issued(stored))
    delta = cert.not_valid_after_utc - cert.not_valid_before_utc
    assert delta == datetime.timedelta(days=7, hours=1)
