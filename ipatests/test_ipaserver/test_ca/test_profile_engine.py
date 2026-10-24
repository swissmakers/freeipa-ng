#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ProfileEngine: REST semantics, descriptions, templates, processing.

Compared with the Dogtag 11.9 answers in ``GOLD/rest/profiles`` and
``GOLD/rest/certrequests`` (W1-profile).
"""

import datetime

import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization

from ipaserver.ca import constants, errors
from ipaserver.ca.profile import context, engine as engine_mod, model, parser
from ipaserver.ca.profile.engine import ProfileEngine
from ipaserver.ca.storage.profiles import ProfileRecord
from ipaserver.ca.storage.requests import ExtData
from ipaserver.ca.x509 import der
from ipaserver.ca.x509.cert import CertificateAssembler

from ipatests.test_ipaserver.test_ca import test_profile_support as sup

AGENT = 'ipara'
RA_TOKEN = context.AuthToken('raCertAuth', 'ipara',
                             user_dn='uid=ipara,ou=People,o=ipaca',
                             cert_der=b'\x30\x00', auth_time=1)


@pytest.fixture(scope='module')
def records(golden):
    return sup.golden_profile_records(golden)


@pytest.fixture
def repo(records):
    return sup.FakeProfileRepository(records.values())


@pytest.fixture
def engine(ca_config, repo):
    return ProfileEngine(sup.make_runtime(ca_config, repo))


def _rest(golden, name):
    return golden.json('rest/profiles/%s.json' % name)


def _body(golden, name, directory='profiles'):
    return golden.json('rest/%s/%s.json' % (directory, name))['response']


def _assert_pki_error(exc, response):
    body = response['body']
    assert exc.code == response['status'] == body['Code']
    assert exc.class_name == body['ClassName']
    assert exc.message == body['Message']
    assert exc.to_dict()['Attributes'] == body['Attributes']


# ---------------------------------------------------------------------------
# raw CRUD replayed against GOLD/rest/profiles/09..28
# ---------------------------------------------------------------------------

def test_raw_crud_sequence(golden, engine, repo):
    created = _rest(golden, '09-create-raw')
    text = engine.create_raw(created['request']['body'].encode('utf-8'),
                             AGENT)
    assert text.decode('utf-8') == created['response']['body']
    assert created['response']['status'] == 201
    assert not repo.get('goldenRest').enabled

    existing = _rest(golden, '10-create-raw-existing')
    with pytest.raises(errors.ConflictingOperationException) as e:
        engine.create_raw(existing['request']['body'].encode('utf-8'),
                          AGENT)
    _assert_pki_error(e.value, existing['response'])

    shown = _rest(golden, '15-get-raw-created-disabled')
    assert engine.get_raw('goldenRest').decode('utf-8') == \
        shown['response']['body']

    updated = _rest(golden, '16-update-raw-disabled')
    stored = engine.update_raw('goldenRest',
                               updated['request']['body'].encode('utf-8'),
                               AGENT)
    # Dogtag answers with Properties.store() text (date comment, hash
    # order) that clients ignore; ng answers with the stored text
    expected = sorted(line for line in
                      updated['response']['body'].splitlines()
                      if line and not line.startswith('#'))
    assert sorted(stored.decode('utf-8').splitlines()) == \
        sorted(expected + ['enable=false'])
    assert engine.load('goldenRest').name == 'Golden REST profile v2'

    engine.set_enabled('goldenRest', True, AGENT)
    again = _rest(golden, '18-enable-again')
    with pytest.raises(errors.ConflictingOperationException) as e:
        engine.set_enabled('goldenRest', True, AGENT)
    _assert_pki_error(e.value, again['response'])

    enabled = _rest(golden, '19-get-raw-enabled')
    assert engine.get_raw('goldenRest').decode('utf-8') == \
        enabled['response']['body']

    update_enabled = _rest(golden, '20-update-raw-enabled')
    with pytest.raises(errors.ConflictingOperationException) as e:
        engine.update_raw(
            'goldenRest',
            update_enabled['request']['body'].encode('utf-8'), AGENT)
    _assert_pki_error(e.value, update_enabled['response'])

    delete_enabled = _rest(golden, '21-delete-enabled')
    with pytest.raises(errors.ConflictingOperationException) as e:
        engine.delete('goldenRest', AGENT)
    _assert_pki_error(e.value, delete_enabled['response'])

    engine.set_enabled('goldenRest', False, AGENT)
    disable_again = _rest(golden, '24-disable-again')
    with pytest.raises(errors.ConflictingOperationException) as e:
        engine.set_enabled('goldenRest', False, AGENT)
    _assert_pki_error(e.value, disable_again['response'])
    # disabling keeps enableBy (AbstractProfileSubsystem.disableProfile)
    assert parser.parse_stored_profile(
        repo.get('goldenRest').config)['enableBy'] == AGENT

    engine.delete('goldenRest', AGENT)
    delete_again = _rest(golden, '26-delete-again')
    with pytest.raises(errors.ProfileNotFoundException) as e:
        engine.delete('goldenRest', AGENT)
    _assert_pki_error(e.value, delete_again['response'])
    assert ('delete', 'goldenRest') in repo.writes


@pytest.mark.parametrize('name', ['11-create-raw-no-profileid',
                                  '12-create-raw-no-classid',
                                  '13-create-raw-xml'])
def test_raw_create_errors(golden, engine, name):
    exchange = _rest(golden, name)
    with pytest.raises(errors.BadRequestException) as e:
        engine.create_raw(exchange['request']['body'].encode('utf-8'),
                          AGENT)
    _assert_pki_error(e.value, exchange['response'])


def test_raw_create_bad_class_is_400(golden, engine):
    """Dogtag answers 500 (NPE); ng a clear 400 (design 9.3)."""
    exchange = _rest(golden, '14-create-raw-bad-class')
    assert exchange['response']['status'] == 500
    with pytest.raises(errors.BadRequestException) as e:
        engine.create_raw(exchange['request']['body'].encode('utf-8'),
                          AGENT)
    assert e.value.message == \
        'Unable to create profile: Invalid profile data: Unsupported ' \
        'profile class noSuchImpl'


@pytest.mark.parametrize('name,call', [
    ('07-get-raw-unknown', lambda eng: eng.get_raw('noSuch')),
    ('08-get-json-unknown', lambda eng: eng.describe('noSuch')),
    ('27-enable-unknown', lambda eng: eng.set_enabled('noSuch', True,
                                                      AGENT)),
])
def test_unknown_profile(golden, engine, name, call):
    with pytest.raises(errors.ProfileNotFoundException) as e:
        call(engine)
    _assert_pki_error(e.value, _rest(golden, name)['response'])


def test_update_unknown_profile_is_404(golden, engine):
    """Dogtag answers 500 (NPE); ng 404 (design 9.3)."""
    exchange = _rest(golden, '28-update-raw-unknown')
    with pytest.raises(errors.ProfileNotFoundException) as e:
        engine.update_raw('noSuch',
                          exchange['request']['body'].encode('utf-8'),
                          AGENT)
    assert e.value.message == 'Profile ID noSuch not found'


def test_invalid_operation(engine):
    with pytest.raises(errors.BadRequestException) as e:
        engine.set_enabled('caIPAserviceCert', 'bogus', AGENT)
    assert e.value.message == 'Invalid operation'


def test_update_ignores_class_and_disables(engine, repo, records):
    text = parser.render_raw_profile(
        'caIPAserviceCert', 'caCACertEnrollImpl',
        parser.parse_stored_profile(records['caIPAserviceCert'].config))
    engine.set_enabled('caIPAserviceCert', False, AGENT)
    stored = engine.update_raw('caIPAserviceCert',
                               text.replace(b'enable=false',
                                            b'enable=true'), AGENT)
    assert b'enable=false\n' in stored
    assert b'classId' not in stored and b'profileId' not in stored
    assert repo.get('caIPAserviceCert').class_id == 'caEnrollImpl'
    assert not engine.load('caIPAserviceCert').enabled


# ---------------------------------------------------------------------------
# import validation
# ---------------------------------------------------------------------------

def _profile_text(records, profile_id, changes=(), remove=()):
    props = parser.parse_stored_profile(records[profile_id].config)
    for key in remove:
        props.pop(key, None)
    props.update(dict(changes))
    props['profileId'] = 'imported'
    props['classId'] = 'caEnrollImpl'
    return parser.serialize_properties(props)


@pytest.mark.parametrize('changes,message', [
    ({'policyset.serverCertSet.3.constraint.class_id':
      'externalProcessConstraintImpl'},
     'uses unsupported class externalProcessConstraintImpl'),
    ({'policyset.serverCertSet.3.default.class_id': 'noSuchDefaultImpl'},
     'noSuchDefaultImpl (unknown)'),
    ({'input.i1.class_id': 'cmcCertReqInputImpl'},
     'cmcCertReqInputImpl (CMC is not supported)'),
    ({'policyset.serverCertSet.list': '1, 2,3,4,5,6,7,8,9,10,11,12'},
     'contains blanks'),
    ({'policyset.serverCertSet.2.default.params.range': 'abc'},
     'range must be an integer'),
    ({'policyset.serverCertSet.1.default.params.name': 'CN=$request.a'},
     '$ token in pattern'),
    ({'policyset.serverCertSet.3.constraint.params.allowedKeys.RSA.2048':
      'true'},
     'allowedKeys cannot be mixed'),
])
def test_import_rejects(engine, records, changes, message):
    with pytest.raises(errors.BadRequestException) as e:
        engine.create_raw(_profile_text(records, 'caIPAserviceCert',
                                        changes), AGENT)
    assert e.value.message.startswith(
        'Unable to create profile: Invalid profile data: ')
    assert message in e.value.message


def test_update_rejects_with_dogtag_wording(engine, records):
    """T5-F2: Dogtag modifyProfileRaw answers 'Invalid profile data' for
    a configuration that does not initialise (the web UI matches on it);
    ng keeps that text and appends the reason."""
    engine.set_enabled('caIPAserviceCert', False, AGENT)
    text = _profile_text(records, 'caIPAserviceCert', {
        'policyset.serverCertSet.1.constraint.class_id':
        'noSuchConstraintImpl'})
    with pytest.raises(errors.BadRequestException) as e:
        engine.update_raw('caIPAserviceCert', text, AGENT)
    assert e.value.message == (
        'Invalid profile data: Profile caIPAserviceCert uses unsupported '
        'class noSuchConstraintImpl (unknown)')


def test_import_allowed_keys_requires_no_dogtag_peers(ca_config, records):
    text = _profile_text(
        records, 'caIPAserviceCert',
        {'policyset.serverCertSet.3.constraint.params.allowedKeys.RSA.ALL':
         'true'},
        remove=('policyset.serverCertSet.3.constraint.params.keyType',
                'policyset.serverCertSet.3.constraint.params.keyParameters'))
    with_peers = ProfileEngine(sup.make_runtime(
        ca_config, sup.FakeProfileRepository(records.values()),
        dogtag_servers=['dogtag1.ipa.test']))
    with pytest.raises(errors.BadRequestException) as e:
        with_peers.create_raw(text, AGENT)
    assert 'allowedKeys requires Dogtag 11.10' in e.value.message
    alone = ProfileEngine(sup.make_runtime(
        ca_config, sup.FakeProfileRepository(records.values())))
    assert b'profileId=imported\n' in alone.create_raw(text, AGENT)


def test_import_fails_closed_without_topology(ca_config, records):
    runtime = sup.make_runtime(ca_config,
                               sup.FakeProfileRepository(records.values()))

    def broken():
        raise errors.StorageUnavailable('down')
    runtime.repositories.roles.dogtag_ca_servers = broken
    text = _profile_text(
        records, 'caIPAserviceCert',
        {'policyset.serverCertSet.3.constraint.params.allowedKeys.RSA.ALL':
         'true'},
        remove=('policyset.serverCertSet.3.constraint.params.keyType',
                'policyset.serverCertSet.3.constraint.params.keyParameters'))
    with pytest.raises(errors.BadRequestException):
        ProfileEngine(runtime).create_raw(text, AGENT)


def test_import_rejects_bad_profile_id(engine):
    with pytest.raises(errors.BadRequestException) as e:
        engine.create_raw(b'profileId=bad-id\nclassId=caEnrollImpl\n',
                          AGENT)
    assert 'Invalid profile ID' in e.value.message


def test_import_rejects_too_large(engine):
    data = b'profileId=big\nclassId=caEnrollImpl\n' + \
        b'x=' + b'a' * parser.MAX_PROFILE_SIZE + b'\n'
    with pytest.raises(errors.BadRequestException):
        engine.create_raw(data, AGENT)


# ---------------------------------------------------------------------------
# list, describe, template
# ---------------------------------------------------------------------------

def test_list_summaries_match_dogtag(golden, engine, records):
    entries = []
    for name in ('02-list-start0-size100', '03-list-start20-size20'):
        entries.extend(_body(golden, name)['body']['entries'])
    assert entries
    for entry in entries:
        expected = dict(entry)
        del expected['profileURL']
        record = records[entry['profileId']]
        assert engine.summary(record) == expected


def test_list_paging_and_filters(engine, records):
    page, total = engine.list(0, 20)
    assert total == len(records)
    assert len(page) == 20
    # the repository's (directory) order, as Dogtag pages its profiles
    assert [r.profile_id for r in page] == list(records)[:20]
    assert page[0].profile_id == 'acmeServerCert'
    page, total = engine.list(100, 20)
    assert len(page) == len(records) - 100
    _page, enabled = engine.list(0, 1000, enabled=True)
    _page, disabled = engine.list(0, 1000, enabled=False)
    assert enabled + disabled == total
    page, visible = engine.list(0, 1000, visible=True)
    assert all(engine.load(r.profile_id).visible for r in page)
    _page, by_ipara = engine.list(0, 1000, enabled_by='ipara')
    assert by_ipara >= 3
    with pytest.raises(errors.CAValueError):
        engine.list(-1, 20)


def test_describe_matches_dogtag(golden, engine):
    expected = _body(golden, '04-get-json')['body']
    assert engine.describe('caIPAserviceCert') == expected


def test_describe_unsupported_profile(engine):
    data = engine.describe('caFullCMCUserSignedCert')
    assert data['inputs'][0]['ClassID'] == 'cmcCertReqInputImpl'
    assert data['inputs'][0]['Attribute'] == []
    policies = data['policySets']['cmcUserCertSet']
    assert policies[0]['def']['classId'] == \
        'cmcUserSignedSubjectNameDefaultImpl'
    assert policies[0]['def']['text'] == ''


@pytest.mark.parametrize('name,profile_id', [
    ('01-enrollment-template', 'caIPAserviceCert'),
    ('18-enrollment-template-caServerCert', 'caServerCert'),
])
def test_enrollment_template(golden, engine, name, profile_id):
    expected = _body(golden, name, 'certrequests')['body']
    assert engine.enrollment_template(profile_id) == expected


def test_enrollment_template_unknown(golden, engine):
    response = _body(golden, '02-enrollment-template-unknown-profile',
                     'certrequests')
    with pytest.raises(errors.BadRequestException) as e:
        engine.enrollment_template('noSuchProfile')
    _assert_pki_error(e.value, response)


def test_enrollment_template_unsupported_input(engine):
    with pytest.raises(errors.UnsupportedProfileClass):
        engine.enrollment_template('caFullCMCUserCert')


# ---------------------------------------------------------------------------
# review of a pending request (GOLD/rest/certrequests/21)
# ---------------------------------------------------------------------------

def test_review_matches_dogtag(golden, ca_config, engine):
    stored, _attrs = sup.golden_request(
        golden, 'enrollment-agent-approved-caServerCert')
    response = _body(golden, '21-agent-review-pending', 'certrequests')
    now = datetime.datetime(2026, 10, 23, 1, 16, 45, 300000,
                            tzinfo=datetime.timezone.utc)
    ctx = sup.make_context(engine.load('caServerCert'), ca_config, now,
                           authority_info=sup.authority(golden),
                           request_ext=ExtData({'req_seq_num': '0'}))
    engine.process(ctx, {'cert_request_type': 'pkcs10',
                         'cert_request': stored.get('cert_request')})
    assert engine.review_inputs(ctx) == response['body']['Input']
    assert engine.review_policy_sets(ctx) == \
        response['body']['ProfilePolicySet']


# ---------------------------------------------------------------------------
# processing
# ---------------------------------------------------------------------------

def _svc_ctx(golden, engine, ca_config, request_ext=None, token=RA_TOKEN,
             profile_id='caIPAserviceCert'):
    return sup.make_context(
        engine.load(profile_id), ca_config, sup.utc(2026, 10, 23, 12),
        authority_info=sup.authority(golden), auth_token=token,
        request_ext=request_ext if request_ext is not None else ExtData())


def _svc_inputs(golden):
    return {'cert_request_type': 'pkcs10',
            'cert_request': golden.read_text('certs/svc-web1.csr')}


def test_process_writes_framework_keys(golden, ca_config, engine):
    ctx = _svc_ctx(golden, engine, ca_config)
    engine.process(ctx, _svc_inputs(golden))
    ext = ctx.request_ext
    assert ext.get('profile') == 'true'
    assert ext.get('profileId') == 'caIPAserviceCert'
    assert ext.get('profileApprovedBy') == 'ipara'
    assert ext.get('profileSetId') == 'serverCertSet'
    assert ext.get('requestOwner') == 'ipara'
    assert ext.get('auth_token.group') == 'Registration Manager Agents'
    assert ctx.policy_set.set_id == 'serverCertSet'
    assert ctx.csr is not None


def test_process_issues_rsa_key_with_null(golden, ca_config, engine,
                                          make_csr, soft_token):
    """A CSR whose rsaEncryption AlgorithmIdentifier lacks the NULL
    parameters yields a certificate with them (RFC 3279 2.3.1; JSS
    re-encodes the key, Go's crypto/x509 rejects it without)."""
    csr_der, key = make_csr('CN=web1.ipa.test,O=IPA.TEST',
                            dns_names=['web1.ipa.test'])
    spki = sup.spki_of(key)
    csr_der = sup.resign_csr(csr_der, key, sup.strip_algid_params(spki))
    ctx = _svc_ctx(golden, engine, ca_config)
    engine.process(ctx, {'cert_request_type': 'pkcs10',
                         'cert_request': sup.pem_csr(csr_der)})
    assert ctx.request_ext.get_bytes('req_key') == spki
    assert ctx.certinfo.public_key_info == spki
    ctx.certinfo.serial_number = 0x1234
    signer = soft_token.signer(constants.CA_SIGNING_NICKNAME,
                               ctx.certinfo.signature_algorithm)
    cert_der = CertificateAssembler().assemble(ctx.certinfo, signer)
    cert = crypto_x509.load_der_x509_certificate(cert_der)
    assert cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo) == spki
    tbs = der.split_sequence(cert.tbs_certificate_bytes)
    assert tbs[6] == spki


def test_process_without_token_has_no_owner(golden, ca_config, engine):
    ctx = _svc_ctx(golden, engine, ca_config, token=None)
    engine.process(ctx, _svc_inputs(golden))
    assert ctx.request_ext.get('requestOwner') is None
    assert not [k for k in ctx.request_ext.keys()
                if k.startswith('auth_token.')]


def test_process_policy_set_not_found(golden, ca_config, engine):
    ctx = _svc_ctx(golden, engine, ca_config,
                   request_ext=ExtData({'req_seq_num': '1'}))
    with pytest.raises(errors.ProfileError) as e:
        engine.process(ctx, _svc_inputs(golden))
    assert str(e.value) == 'Policy Set Not Found'


def test_process_invalid_request(golden, ca_config, engine):
    ctx = _svc_ctx(golden, engine, ca_config)
    with pytest.raises(errors.ProfileError) as e:
        engine.process(ctx, {'cert_request_type': 'pkcs10',
                             'cert_request': 'garbage'})
    assert not isinstance(e.value, errors.PolicyRejected)
    assert str(e.value) == 'Invalid Request'


@pytest.mark.parametrize('request_type', ['crmf', 'cmc', 'keygen'])
def test_process_unsupported_request_type(golden, ca_config, engine,
                                          request_type):
    ctx = _svc_ctx(golden, engine, ca_config)
    with pytest.raises(errors.BadRequestException) as e:
        engine.process(ctx, {'cert_request_type': request_type,
                             'cert_request': 'AAAA'})
    assert e.value.message == \
        'Certificate request type %s is not supported' % request_type


def test_process_unsupported_profile_fails_closed(golden, ca_config,
                                                  engine):
    ctx = _svc_ctx(golden, engine, ca_config,
                   profile_id='caFullCMCUserSignedCert')
    with pytest.raises(errors.UnsupportedProfileClass):
        engine.process(ctx, _svc_inputs(golden))


def test_process_empty_key(ca_config, golden):
    """A profile without a key default is rejected (EMPTY_KEY)."""
    props = {
        'input.list': 'i1', 'input.i1.class_id': 'submitterInfoInputImpl',
        'policyset.list': 's',
        'policyset.s.list': '1',
        'policyset.s.1.default.class_id': 'noDefaultImpl',
        'policyset.s.1.constraint.class_id': 'noConstraintImpl',
        'enable': 'true', 'enableBy': 'admin',
    }
    repo = sup.FakeProfileRepository([ProfileRecord(
        'nokey', 'caEnrollImpl', parser.serialize_properties(props))])
    eng = ProfileEngine(sup.make_runtime(ca_config, repo))
    ctx = sup.make_context(eng.load('nokey'), ca_config,
                           sup.utc(2026, 1, 1))
    with pytest.raises(errors.PolicyRejected) as e:
        eng.process(ctx, {})
    assert str(e.value) == engine_mod.MSG_EMPTY_KEY


def test_process_rejects_reserved_input_values(golden, ca_config, engine):
    """Submitted values only reach the request through value names."""
    ctx = _svc_ctx(golden, engine, ca_config)
    inputs = dict(_svc_inputs(golden))
    inputs['profileSetId'] = 'evil'
    inputs['auth_token.group'] = 'Certificate Manager Agents'
    engine.process(ctx, inputs)
    assert ctx.request_ext.get('profileSetId') == 'serverCertSet'
    assert ctx.request_ext.get('auth_token.group') == \
        'Registration Manager Agents'


def test_process_rejects_non_text_input(golden, ca_config, engine):
    ctx = _svc_ctx(golden, engine, ca_config)
    with pytest.raises(errors.BadRequestException):
        engine.process(ctx, {'cert_request_type': 'pkcs10',
                             'cert_request': b'binary'})


# ---------------------------------------------------------------------------
# cache
# ---------------------------------------------------------------------------

class _CountingRepository(sup.FakeProfileRepository):
    """Fake repository that counts the reads of each profile."""

    def __init__(self, records=()):
        super().__init__(records)
        self.reads = []

    def get(self, profile_id):
        self.reads.append(profile_id)
        return super().get(profile_id)


def _changed(repo, profile_id, **changes):
    """Rewrite the stored text as another process or server would."""
    props = parser.parse_stored_profile(repo.get(profile_id).config)
    props.update(changes)
    repo.update(profile_id, parser.serialize_properties(props))


RANGE_KEY = 'policyset.serverCertSet.2.default.params.range'


@pytest.mark.parametrize('ttl', ['0', '10', '3600'])
def test_profile_read_per_request(ca_config_factory, records, ttl):
    """Every load reads the entry; ``[ca] profile_cache_ttl`` no longer
    delays changes of another process or server (T1-R3-01)."""
    config = ca_config_factory({'ca': {'profile_cache_ttl': ttl}})
    repo = _CountingRepository(records.values())
    eng = ProfileEngine(sup.make_runtime(config, repo))
    pid = 'caIPAserviceCert'
    first = eng.load(pid)
    compiled = eng.compile(first)
    assert first.enabled
    # an unchanged entry reuses the parsed definition and its plugins
    assert eng.load(pid) is first
    assert eng.compile(eng.load(pid)) is compiled
    assert repo.reads.count(pid) == 3
    # constraints changed by another writer apply to the next request
    _changed(repo, pid, **{RANGE_KEY: '30'})
    second = eng.load(pid)
    assert second is not first
    assert second.properties[RANGE_KEY] == '30'
    assert eng.compile(second) is not compiled
    assert eng.compile(eng.load(pid)) is eng.compile(second)
    # the enable state is never cached
    _changed(repo, pid, enable='false')
    assert not eng.load(pid).enabled
    _changed(repo, pid, enable='true')
    assert eng.load(pid).enabled
    # a deleted profile is gone at once
    repo.delete(pid)
    with pytest.raises(errors.ProfileNotFoundException):
        eng.load(pid)
    assert pid not in eng._cache._data


def test_profile_class_change_is_not_reused(ca_config, records):
    repo = sup.FakeProfileRepository(records.values())
    eng = ProfileEngine(sup.make_runtime(ca_config, repo))
    pid = 'caIPAserviceCert'
    first = eng.load(pid)
    repo.update(pid, repo.get(pid).config, class_id='caServerCertEnrollImpl')
    second = eng.load(pid)
    assert second is not first
    assert second.class_id == 'caServerCertEnrollImpl'


def test_profile_unparsable_entry_not_served_from_cache(ca_config, records):
    """Stored text that no longer parses fails; the old definition is
    not used for it."""
    repo = sup.FakeProfileRepository(records.values())
    eng = ProfileEngine(sup.make_runtime(ca_config, repo))
    pid = 'caIPAserviceCert'
    eng.load(pid)
    _changed(repo, pid, **{'policyset.serverCertSet.list': '1,99'})
    with pytest.raises(errors.ProfileError):
        eng.load(pid)
    assert pid not in eng._cache._data


def test_compile_other_version_not_reused(ca_config, records):
    repo = sup.FakeProfileRepository(records.values())
    eng = ProfileEngine(sup.make_runtime(ca_config, repo))
    pid = 'caIPAserviceCert'
    compiled = eng.compile(eng.load(pid))
    props = parser.parse_stored_profile(records[pid].config)
    props[RANGE_KEY] = '30'
    other = model.ProfileDefinition.from_properties(
        pid, records[pid].class_id, props)
    assert eng.compile(other) is not compiled
    # the same text parsed elsewhere shares the compiled plugins
    same = model.ProfileDefinition.from_text(
        pid, records[pid].class_id, records[pid].config)
    assert eng.compile(same) is compiled


def test_cache_is_bounded():
    cache = engine_mod._ProfileCache(maxsize=3)
    for index in range(10):
        cache.put('p%d' % index, b'digest', object())
    assert list(cache._data) == ['p7', 'p8', 'p9']
    # the least recently used entry goes first
    cache.get('p7')
    cache.put('p10', b'digest', object())
    assert list(cache._data) == ['p9', 'p7', 'p10']
