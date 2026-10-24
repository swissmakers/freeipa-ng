#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.engine` (design 18.1).

The issuance lifecycle runs on the throwaway 389-ds with golden Dogtag
profiles and a SoftToken; request and certificate records are compared
with the oracle's records (``GOLD/requests``, ``GOLD/ldif``).
"""

import base64
import datetime
import zoneinfo

import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives.asymmetric import ec

from ipaserver.ca import codec, constants, engine, errors
from ipaserver.ca.clock import FixedClock
from ipaserver.ca.profile.context import (
    AuthToken, FLAG_BYPASS_CA_NOTAFTER, SYSTEM_AUTH_TOKEN)
from ipaserver.ca.storage.filters import CertSearchCriteria
from ipaserver.ca.storage.requests import ExtData
from ipaserver.ca.token.softtoken import SoftToken
from ipaserver.ca.x509 import der, verify
from ipaserver.ca.x509.cert import certinfo_from_certificate

from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory, make_leaf_certificate)

UTC = datetime.timezone.utc
NOW = sup.NOW
HOST = 'CN=Certificate Authority,O=IPA.TEST'


# ---------------------------------------------------------------------------
# pure unit tests
# ---------------------------------------------------------------------------

def test_new_serial_number():
    serials = {engine.new_serial_number() for _i in range(64)}
    assert len(serials) == 64
    for serial in serials:
        assert serial.bit_length() == 128
        # positive DER INTEGER with a leading 0x00: 17 content octets
        assert len(der.encode_integer(serial)) == 2 + 17


def _token(groups=(), uid='alice'):
    return AuthToken('certUserDBAuthMgr', uid, groups=groups)


@pytest.mark.parametrize('acl,groups,uid,expected', [
    ('group="Enterprise ACME Administrators"',
     ('Enterprise ACME Administrators',), 'acme', True),
    ('group="Enterprise ACME Administrators"', ('Other',), 'acme', False),
    ('group!="Blocked"', ('Other',), 'x', True),
    ('group!="Blocked"', ('Blocked',), 'x', False),
    ('user="anybody"', (), 'x', True),
    ('user="everybody"', (), 'x', True),
    ('user="ALICE"', (), 'alice', True),
    ('user="bob"', (), 'alice', False),
    ('user!="bob"', (), 'alice', True),
    ('group="A" || user="alice"', (), 'alice', True),
    ('group="A" && user="alice"', (), 'alice', False),
    ('group="A" && user="alice"', ('A',), 'alice', True),
    # Dogtag folds left to right: (true || false) && false = false
    ('user="alice" || group="A" && group="B"', (), 'alice', False),
    ('ipaddress="10.0.0.1"', ('A',), 'alice', False),
    ('nonsense', ('A',), 'alice', False),
    ('group="A" ||', ('A',), 'alice', False),
    ('', ('A',), 'alice', False),
])
def test_evaluate_authz_acl(acl, groups, uid, expected):
    assert engine.evaluate_authz_acl(acl, _token(groups, uid)) is expected


def test_evaluate_authz_acl_user_origreq():
    ext = ExtData({'auth_token.uid': 'Alice'})
    acl = 'user_origreq="auth_token.uid"'
    assert engine.evaluate_authz_acl(acl, _token(uid='alice'), ext)
    assert not engine.evaluate_authz_acl(acl, _token(uid='bob'), ext)
    assert not engine.evaluate_authz_acl(acl, _token(uid='alice'), None)
    assert engine.evaluate_authz_acl('user_origreq="anybody"',
                                     _token(uid='bob'), None)
    assert not engine.evaluate_authz_acl('x' * 5000, _token())
    with pytest.raises(errors.CAValueError):
        engine.evaluate_authz_acl(acl, 'alice')


def test_revoked_entry_der_matches_dogtag(golden):
    """``CERT_INFO`` is Dogtag's RevokedCertImpl (``GOLD/ldif``)."""
    expected = base64.b64decode(
        'MEoCEQCEfXdQORrbU9+hmOifcNCWFw0yNjEwMjMwMTE2NDZaMCYwCgYDVR0VBAMKAQM'
        'wGAYDVR0YBBEYDzIwMjYxMDIzMDAwMDAwWg==')
    serial = 0x847d7750391adb53dfa198e89f70d096
    when = datetime.datetime(2026, 10, 23, 1, 16, 46, tzinfo=UTC)
    invalid = datetime.datetime(2026, 10, 23, 0, 0, 0, tzinfo=UTC)
    assert engine._revoked_entry_der(serial, when, 3, invalid) == expected
    # reason 0 is written as well (rev-unspecified)
    stored, _attrs = _golden_request(golden, 'revocation-rev-unspecified')
    data = codec.extdata_bytes_decode(stored.get('cert_info')['0'])
    cert = crypto_x509.load_der_x509_certificate(
        codec.extdata_bytes_decode(stored.get('old_certs')['0']))
    revoked = datetime.datetime(2026, 10, 23, 1, 1, 22, tzinfo=UTC)
    assert engine._revoked_entry_der(cert.serial_number, revoked, 0,
                                     None) == data


def _golden_request(golden, name):
    from ipaserver.ca.storage.base import RawEntry
    records = golden.ldif('requests/%s.ldif' % name)
    dn, attrs = records[0]
    return ExtData.from_ldap(RawEntry(dn, attrs)), attrs


def test_x509info_round_trip(ca_keypair):
    leaf = make_leaf_certificate(ca_keypair)
    info = certinfo_from_certificate(leaf)
    data = engine._encode_x509info(engine.CertificateAssembler(), info,
                                   info.signature_algorithm)
    fields = der.split_sequence(data)
    assert fields[1] == der.encode_integer(0)
    back = engine._decode_x509info(data)
    assert back.serial_number is None
    assert back.extensions == info.extensions
    assert (back.not_before, back.not_after) == (info.not_before,
                                                 info.not_after)
    assert back.subject == info.subject and back.issuer == info.issuer


class _Record:
    def __init__(self, ext, state='complete', request_type='enrollment'):
        self.ext = ExtData(ext)
        self.request_state = state
        self.request_type = request_type
        self.request_id = 1


def test_request_outcome_and_cert_id(ca_keypair):
    assert engine.request_outcome(_Record({})) == ('success', None)
    assert engine.request_outcome(_Record({'error': 'Key Type RSA Not '
                                           'Matched'})) == \
        ('success', 'Key Type RSA Not Matched')
    assert engine.request_outcome(_Record({
        'result': '2', 'error': engine.MSG_UNREVOKE_FAILED})) == \
        ('error', engine.MSG_UNREVOKE_FAILED)
    leaf = make_leaf_certificate(ca_keypair, serial=0x1234)
    encoded = codec.extdata_bytes_encode(leaf)
    assert engine.request_cert_id(_Record({'req_issued_cert': encoded})) \
        == 0x1234
    assert engine.request_cert_id(_Record({'req_issued_cert': encoded},
                                          state='pending')) is None
    assert engine.request_cert_id(_Record({'old_certs': {'0': encoded}},
                                          request_type='revocation')) == \
        0x1234
    assert engine.request_cert_id(_Record({'old_certs': {'0': encoded}},
                                          request_type='unrevocation')) \
        is None


# ---------------------------------------------------------------------------
# lifecycle on 389-ds
# ---------------------------------------------------------------------------

class Env:
    """Runtime plus the objects the tests need."""

    def __init__(self, runtime, server, keypair, ra_cert):
        self.runtime = runtime
        self.server = server
        self.keypair = keypair
        self.ra_cert = ra_cert
        self.ca = runtime.ca
        self.audit = runtime.test_audit
        self.clock = runtime.clock

    def agent(self, groups=sup.RA_GROUPS, uid='ipara'):
        return sup.agent_token(self.ra_cert, uid=uid, groups=groups)

    @property
    def host_id(self):
        return self.runtime.authorities.host_authority().authority_id


def _make_env(ldap_server, ipaca_conn, config, keypair, clock=None):
    sup.load_profiles(ldap_server)
    token = SoftToken.from_keys({
        constants.CA_SIGNING_NICKNAME: (keypair.private_key, keypair.der)})
    runtime = sup.make_runtime(config, ipaca_conn, token,
                               clock or FixedClock(NOW))
    runtime.authorities.ensure_host_authority_entry()
    ra_cert = make_leaf_certificate(keypair, subject='CN=IPA RA,O=IPA.TEST')
    return Env(runtime, ldap_server, keypair, ra_cert)


@pytest.fixture
def env(ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair):
    config = sup.make_config(ipaca_config_factory)
    yield _make_env(ldap_server, ipaca_conn, config, ca_keypair)


def _inputs(csr_der):
    return {'cert_request_type': 'pkcs10',
            'cert_request': sup.csr_pem(csr_der)}


def _enroll(env, make_csr, subject='CN=web1.ipa.test,O=IPA.TEST',
            dns=('web1.ipa.test',), profile='caIPAserviceCert', token=None,
            **kwargs):
    csr_der, _key = make_csr(subject, dns_names=dns,
                             **{k: v for k, v in kwargs.items()
                                if k == 'key'})
    kwargs.pop('key', None)
    if token is None:
        token = env.agent()
    results = env.ca.enroll(profile, _inputs(csr_der), token, **kwargs)
    assert len(results) == 1
    return results[0]


@pytest.mark.ldapserver
def test_enroll_caIPAserviceCert(env, make_csr, golden):
    result = _enroll(env, make_csr, authority_id=env.host_id,
                     remote_host='10.89.150.10', remote_addr='10.89.150.10')
    record, cert_record = result.request, result.certificate
    assert record.request_state == constants.REQUEST_STATE_COMPLETE
    assert record.request_type == constants.REQUEST_TYPE_ENROLLMENT
    assert record.request_id.bit_length() == 128
    cert = cert_record.x509
    assert cert.serial_number == cert_record.serial
    assert cert.serial_number.bit_length() == 128
    assert cert_record.issued_by == 'ipara'
    assert cert_record.profile_id == 'caIPAserviceCert'
    assert cert_record.request_id == record.request_id
    assert cert_record.status == constants.CERT_STATUS_VALID
    verify.verify_certificate(cert_record.certificate,
                              env.keypair.public_key)
    assert cert.not_valid_after_utc - cert.not_valid_before_utc == \
        datetime.timedelta(days=731)
    assert cert_record.subject_name == 'CN=web1.ipa.test,O=IPA.TEST'
    # the request record carries exactly the keys Dogtag writes
    attrs = sup.request_entry(env.server, record.request_id)
    assert sup.extdata_names(attrs) == \
        sup.golden_extdata_names(golden, 'enrollment-svc-web1')
    ext = record.ext
    assert ext.get('requeststatus') == 'complete'
    assert ext.get('isencryptioncert') == 'true'
    assert ext.get('auth_token.authmgrinstname') == 'raCertAuth'
    assert ext.get('auth_token.group') == 'Registration Manager Agents'
    assert ext.get('auth_token.user') == sup.RA_DN
    assert ext.get('auth_token.authtime') == '1792717260180'
    assert ext.get('requestowner') == 'ipara'
    assert ext.get('updatedby') == 'ipara'
    assert ext.get('req_authority_id') == env.host_id
    assert ext.get_bytes('req_issued_cert') == cert_record.certificate
    # req_x509info: the template with serial 0 (Dogtag)
    x509info = ext.get_bytes('req_x509info')
    tbs = der.split_sequence(cert.tbs_certificate_bytes)
    stored = der.split_sequence(x509info)
    assert stored[1] == der.encode_integer(0)
    assert stored[:1] + stored[2:] == tbs[:1] + tbs[2:]
    assert engine.request_cert_id(record) == cert_record.serial
    assert engine.request_outcome(record) == ('success', None)
    # audit
    (event,) = env.audit.events('CERT_REQUEST_PROCESSED')
    assert event[1] == 'ipara' and event[2] == 'Success'
    assert event[4]['CertSerialNum'] == '0x%x' % cert_record.serial
    # reads
    assert env.ca.get_request(record.request_id).request_state == \
        'complete'
    assert env.ca.get_certificate(cert_record.serial).certificate == \
        cert_record.certificate
    assert env.ca.certificate_chain(cert_record) == \
        [cert_record.certificate, env.keypair.der]
    assert env.ca.certificate_chain(env.ca.get_certificate(
        cert_record.serial)) == [cert_record.certificate, env.keypair.der]


@pytest.mark.ldapserver
def test_enroll_without_issuer_id(env, make_csr):
    result = _enroll(env, make_csr)
    assert result.request.ext.get('req_authority_id') is None
    assert result.request.ext.get('profileremotehost') is None
    assert result.certificate.issuer_name == HOST


@pytest.mark.ldapserver
def test_enroll_errors(env, make_csr, golden):
    csr_der, _key = make_csr('CN=web1.ipa.test,O=IPA.TEST')
    inputs = _inputs(csr_der)
    token = env.agent()
    cases = [
        (dict(profile_id='noSuchProfile'), errors.BadRequestException,
         'Bad request data: Profile noSuchProfile Not Found'),
        (dict(authority_id='not-a-uuid'), errors.BadRequestException,
         'Invalid authority ID: not-a-uuid'),
        (dict(authority_id='00000000-0000-0000-0000-000000000000'),
         errors.ResourceNotFoundException,
         'CA not found: 00000000-0000-0000-0000-000000000000'),
    ]
    for kwargs, exc, message in cases:
        args = dict(profile_id='caIPAserviceCert', inputs=inputs,
                    auth_token=token)
        args.update(kwargs)
        with pytest.raises(exc) as e:
            env.ca.enroll(**args)
        assert e.value.message == message
    expected = golden.json('rest/certrequests/13-enroll-garbage-csr.json')
    with pytest.raises(errors.PKIException) as e:
        env.ca.enroll('caIPAserviceCert',
                      {'cert_request_type': 'pkcs10',
                       'cert_request': 'garbage'}, token)
    assert type(e.value) is errors.PKIException
    assert e.value.message == expected['response']['body']['Message']
    with pytest.raises(errors.BadRequestException):
        env.ca.enroll('caIPAserviceCert',
                      {'cert_request_type': 'crmf', 'cert_request': 'x'},
                      token)
    sup.set_profile_enabled(env.server, 'caIPAserviceCert', False)
    env.runtime.profiles.invalidate()
    with pytest.raises(errors.BadRequestException) as e:
        env.ca.enroll('caIPAserviceCert', inputs, token)
    assert e.value.message == \
        'Bad request data: Profile caIPAserviceCert not enabled'
    with pytest.raises(errors.CAValueError):
        env.ca.enroll('caIPAserviceCert', inputs, token, flags=['bogus'])
    with pytest.raises(errors.CAValueError):
        env.ca.enroll('caIPAserviceCert', 'inputs', token)
    with pytest.raises(errors.CAValueError):
        env.ca.enroll('caIPAserviceCert', inputs, token,
                      remote_host='a\nb')


@pytest.mark.ldapserver
def test_enroll_rejected_ec_key(env, make_csr, golden):
    key = ec.generate_private_key(ec.SECP256R1())
    result = _enroll(env, make_csr, key=key)
    record = result.request
    assert result.certificate is None
    assert record.request_state == constants.REQUEST_STATE_REJECTED
    assert record.ext.get('errorcode') == '3'
    assert record.ext.get('error') == 'Key Type RSA Not Matched'
    assert engine.request_outcome(record) == ('success',
                                              'Key Type RSA Not Matched')
    attrs = sup.request_entry(env.server, record.request_id)
    expected = sup.golden_extdata_names(
        golden, 'enrollment-rejected-caIPAserviceCert')
    # the oracle's request was submitted with issuer-id and remote host
    assert sup.extdata_names(attrs) == expected - {
        'extdata-req--005fauthority--005fid',
        'extdata-profileremotehost', 'extdata-profileremoteaddr'}
    (event,) = env.audit.events('PROFILE_CERT_REQUEST')
    assert event[2] == 'Failure' and event[4]['Status'] == 'rejected'


@pytest.mark.ldapserver
def test_enroll_authentication(env, make_csr):
    csr_der, _key = make_csr('CN=web1.ipa.test,O=IPA.TEST')
    inputs = _inputs(csr_der)
    # raCertAuth needs a Registration Manager Agent with a certificate
    for token in (None, env.agent(groups=(
            constants.GROUP_CERT_MANAGER_AGENTS,)),
            sup.acme_token()):
        with pytest.raises(errors.UnauthorizedException) as e:
            env.ca.enroll('caIPAserviceCert', inputs, token)
        assert e.value.message == \
            'Authentication failed: Invalid Credential.'
    assert env.audit.events('AUTH')
    with pytest.raises(errors.CAValueError):
        env.ca.enroll('caIPAserviceCert', inputs, 'ipara')


@pytest.mark.ldapserver
def test_enroll_acme(env, make_csr, golden):
    """SessionAuthentication + authz.acl, keys of ``enrollment-acme``."""
    csr_der, _key = make_csr('CN=acme1.ipa.test',
                             dns_names=('acme1.ipa.test',))
    b64 = base64.b64encode(csr_der).decode('ascii')
    (result,) = env.ca.enroll(
        'acmeIPAServerCert', {'cert_request_type': 'pkcs10',
                              'cert_request': b64},
        sup.acme_token(), remote_host='10.89.150.10',
        remote_addr='10.89.150.10')
    assert result.certificate is not None
    assert result.certificate.issued_by == 'acme-dogtag1.ipa.test'
    record = result.request
    assert record.ext.get('cert_request') == b64
    attrs = sup.request_entry(env.server, record.request_id)
    assert sup.extdata_names(attrs) == \
        sup.golden_extdata_names(golden, 'enrollment-acme')
    assert record.ext.get('auth_token.authmanagerid') == \
        'passwdUserDBAuthMgr'
    assert record.ext.get('updatedby') == 'acme-dogtag1.ipa.test'
    # authz.acl group="Enterprise ACME Administrators"
    with pytest.raises(errors.UnauthorizedException) as e:
        env.ca.enroll('acmeIPAServerCert',
                      {'cert_request_type': 'pkcs10', 'cert_request': b64},
                      sup.acme_token(groups=('Other',)))
    assert 'acmeIPAServerCert.authz.acl' in e.value.message
    assert env.audit.events('AUTHZ')


@pytest.mark.ldapserver
def test_pending_review_approve(env, make_csr, golden):
    """A submitter that cannot approve gets a pending request."""
    rma = env.agent(groups=(constants.GROUP_REGISTRATION_MANAGER_AGENTS,),
                    uid='ra2')
    result = _enroll(env, make_csr, subject='CN=web3.ipa.test,O=IPA.TEST',
                     dns=('web3.ipa.test',), profile='caServerCert',
                     token=rma, authority_id=env.host_id,
                     remote_host='10.89.150.10', remote_addr='10.89.150.10')
    record = result.request
    assert result.certificate is None
    assert record.request_state == constants.REQUEST_STATE_PENDING
    assert record.ext.get('errorcode') == '2'
    assert record.ext.get_bytes('req_x509info') is not None
    assert not [k for k in record.ext.keys() if k.startswith('auth_token')]
    review = env.ca.review_request(record.request_id)
    assert review['requestStatus'] == 'pending'
    assert review['ProfileID'] == 'caServerCert'
    assert review['profileApprovedBy'] == 'admin'
    assert review['profileSetId'] == 'serverCertSet'
    assert review['profileIsVisible'] == 'true'
    assert review['requestOwner'] == ''
    assert review['profileRemoteHost'] == '10.89.150.10'
    assert review['profileRemoteAddr'] == '10.89.150.10'
    assert review['Renewal'] is False
    assert review['Input'][0]['ClassID'] == 'CertReqInput'
    assert review['ProfilePolicySet'][0]['policies']
    assert review['requestCreationTime'] == NOW
    listed, total = env.ca.list_requests(state='pending')
    assert [r.request_id for r in listed] == [record.request_id]
    assert total == 1
    # only Certificate Manager Agents approve
    with pytest.raises(errors.ForbiddenException):
        env.ca.approve_request(record.request_id, rma)
    approved = env.ca.approve_request(record.request_id, env.agent())
    assert approved.request.request_state == 'complete'
    assert approved.certificate.issued_by == 'ipara'
    attrs = sup.request_entry(env.server, record.request_id)
    assert sup.extdata_names(attrs) == sup.golden_extdata_names(
        golden, 'enrollment-agent-approved-caServerCert')
    ext = approved.request.ext
    assert ext.get('auth_token-authmgrinstname') == 'certUserDBAuthMgr'
    assert ext.get('auth_token')['sslclientcert']
    with pytest.raises(errors.BadRequestException) as e:
        env.ca.approve_request(record.request_id, env.agent())
    assert e.value.message == \
        'Bad request data: Request Not In Pending State'
    review = env.ca.review_request(record.request_id)
    assert review['requestStatus'] == 'complete'
    with pytest.raises(errors.PKIException) as e:
        env.ca.review_request(31)
    assert e.value.message == engine.MSG_REVIEW_FAILED
    with pytest.raises(errors.RequestNotFoundException) as e:
        env.ca.get_request(31, raw_id='31')
    assert e.value.message == 'Request ID 0x1f not found'
    assert e.value.attributes == [('requestId', '31')]


@pytest.mark.ldapserver
def test_review_omits_unset_request_values(env, make_csr):
    """CertReviewResponseFactory: profileApprovedBy, profileSetId,
    profileRemoteHost and profileRemoteAddr are getExtDataInString values
    and absent when unset (Jackson NON_NULL; oracle, requests issued
    without a remote host); requestOwner and requestNotes default to ""."""
    record = _enroll(env, make_csr).request
    assert 'profileRemoteHost' not in record.ext
    review = env.ca.review_request(record.request_id)
    # key list and order of the oracle's review of such a request
    assert list(review) == [
        'requestId', 'requestType', 'requestStatus', 'requestOwner',
        'requestCreationTime', 'requestModificationTime', 'requestNotes',
        'profileApprovedBy', 'profileSetId', 'profileIsVisible',
        'profileName', 'profileDescription', 'ProfileID', 'Renewal',
        'Input', 'Output', 'ProfilePolicySet', 'Attributes']
    assert review['requestOwner'] == '' and review['requestNotes'] == ''
    # stored values are passed through, missing ones stay absent
    requests = env.runtime.repositories.requests
    stored = requests.get(record.request_id)
    stored.ext.set('requestNotes', 'checked by ra2')
    stored.ext.delete('profileApprovedBy')
    requests.update(stored)
    review = env.ca.review_request(record.request_id)
    assert review['requestNotes'] == 'checked by ra2'
    assert 'profileApprovedBy' not in review
    assert review['profileSetId'] == record.ext.get('profileSetId')


@pytest.mark.ldapserver
def test_reject_and_cancel(env, make_csr):
    rma = env.agent(groups=(constants.GROUP_REGISTRATION_MANAGER_AGENTS,),
                    uid='ra2')
    first = _enroll(env, make_csr, profile='caServerCert', token=rma)
    second = _enroll(env, make_csr, profile='caServerCert', token=rma)
    rejected = env.ca.reject_request(first.request.request_id, env.agent())
    assert rejected.request_state == 'rejected'
    canceled = env.ca.cancel_request(second.request.request_id,
                                     env.agent())
    assert canceled.request_state == 'canceled'
    for request_id in (first.request.request_id,
                       second.request.request_id):
        with pytest.raises(errors.BadRequestException):
            env.ca.approve_request(request_id, env.agent())


@pytest.mark.ldapserver
def test_list_requests_filter_values(env, make_csr):
    """Dogtag puts requestState/requestType into the LDAP filter: values
    compare case-insensitively and an unknown value matches nothing
    (oracle: HTTP 200 without entries in v2 and v1, not a 400)."""
    rma = env.agent(groups=(constants.GROUP_REGISTRATION_MANAGER_AGENTS,),
                    uid='ra2')
    rejected = _enroll(env, make_csr, profile='caServerCert', token=rma)
    env.ca.reject_request(rejected.request.request_id, env.agent())
    issued = _enroll(env, make_csr)

    def ids(**kwargs):
        records, total = env.ca.list_requests(**kwargs)
        assert total == len(records)
        return [r.request_id for r in records]

    for value in ('bogus', '', 'pending)(requestState=*', 7):
        assert ids(state=value) == []
        assert ids(state='complete', request_type=value) == []
    assert ids(request_type='x' * 65) == []
    assert ids(state='complete') == [issued.request.request_id]
    assert ids(state='REJECTED') == [rejected.request.request_id]
    assert ids(state='Complete', request_type='ENROLLMENT') == \
        [issued.request.request_id]
    # a type ng never writes is still searched (records stored by Dogtag)
    repos = env.runtime.repositories
    other = repos.requests.create('CMCRevReq',
                                  constants.REQUEST_STATE_COMPLETE,
                                  ExtData({'requestType': 'CMCRevReq'}))
    assert ids(request_type='cmcrevreq') == [other.request_id]
    assert ids(state='complete', request_type='CMCRevReq') == \
        [other.request_id]


@pytest.mark.ldapserver
def test_list_requests_paging_by_flavour(env):
    """W2-6, oracle ``/ca/{v2,rest}/agent/certrequests``: v2 pages the
    directory order by offset and counts every match; v1 pages the
    ``vlvFilters`` by first request id (past the end: the highest id)
    and returns every other match up to ``maxResults`` with
    ``total`` = number returned."""
    repos = env.runtime.repositories
    added = [(0x50, 'complete', 'enrollment'),
             (0x10, 'pending', 'enrollment'),
             (0x30, 'complete', 'revocation'),
             (0x20, 'complete', 'enrollment'),
             (0x40, 'rejected', 'enrollment'),
             (0x60, 'complete', 'revocation')]
    for request_id, state, request_type in added:
        repos.requests.create(request_type, state, ExtData(),
                              request_id=request_id)

    def listing(**kwargs):
        records, total = env.ca.list_requests(**kwargs)
        return [r.request_id for r in records], total

    v2 = dict(order=engine.ORDER_SERVER)
    assert listing(size=2, **v2) == ([0x50, 0x10], 6)
    assert listing(start=2, size=2, **v2) == ([0x30, 0x20], 6)
    assert listing(start=-1, size=1, **v2) == ([0x50], 6)
    assert listing(start=6, **v2) == ([], 6)
    assert listing(size=0, **v2) == ([], 6)
    assert listing(size=-1, **v2) == ([r[0] for r in added], 6)
    # maxResults means nothing to v2
    assert listing(max_results=1, **v2) == ([r[0] for r in added], 6)
    assert listing(state='complete', start=1, size=2, **v2) == \
        ([0x30, 0x20], 4)
    assert listing(request_type='revocation', size=1, **v2) == ([0x30], 2)
    # v1 with a filter of vlvFilters: ascending ids from the first id >=
    # start, maxResults ignored
    everything = sorted(r[0] for r in added)
    assert listing() == (everything, 6)
    assert listing(size=2) == ([0x10, 0x20], 6)
    assert listing(start=0x25, size=2) == ([0x30, 0x40], 6)
    assert listing(start=-1, size=1) == ([0x10], 6)
    assert listing(start=1 << 200, size=3) == ([0x60], 6)
    assert listing(size=0) == ([], 6)
    assert listing(size=-1) == ([], 6)
    assert listing(max_results=1) == (everything, 6)
    assert listing(state='COMPLETE', start=0x21) == ([0x30, 0x50, 0x60], 4)
    assert listing(state='rejected', start=0x41) == ([0x40], 1)
    assert listing(request_type='Enrollment', size=3) == \
        ([0x10, 0x20, 0x40], 4)
    assert engine.v1_paged_filter(None, 'Recovery')
    assert not engine.v1_paged_filter('pending', None)
    # v1 with any other filter: directory order up to maxResults (100),
    # start and pageSize ignored, total = number returned
    assert listing(request_type='revocation', start=1 << 200, size=1) == \
        ([0x30, 0x60], 2)
    assert listing(request_type='revocation', max_results=1) == ([0x30], 1)
    for unlimited in (0, -1):
        assert listing(request_type='revocation',
                       max_results=unlimited) == ([0x30, 0x60], 2)
    assert listing(state='complete', request_type='revocation') == \
        ([0x30, 0x60], 2)
    assert listing(state='pending', size=0) == ([0x10], 1)
    assert listing(state='bogus') == ([], 0)
    assert listing(request_type='bogus', **v2) == ([], 0)
    with pytest.raises(errors.CAValueError):
        env.ca.list_requests(order='bogus')


@pytest.mark.ldapserver
def test_approve_canonicalises_stored_template_key(env, make_csr):
    """CRYPTO-2 follow-up: a request stored pending before request keys
    were re-encoded holds an RSA key without NULL parameters in its
    ``req_x509info``; approval issues the JSS encoding (with NULL)."""
    rma = env.agent(groups=(constants.GROUP_REGISTRATION_MANAGER_AGENTS,),
                    uid='ra2')
    pending = _enroll(env, make_csr, subject='CN=web5.ipa.test,O=IPA.TEST',
                      dns=('web5.ipa.test',), profile='caServerCert',
                      token=rma)
    record = env.runtime.repositories.requests.get(
        pending.request.request_id)
    tbs = record.ext.get_bytes('req_x509info')
    fields = der.split_sequence(tbs)
    index = 6 if fields[0][:1] == b'\xa0' else 5
    spki = fields[index]
    algid, bits = der.split_sequence(spki)
    oid = der.split_sequence(algid)[0]
    fields[index] = der.encode_sequence([der.encode_sequence([oid]), bits])
    record.ext.set_bytes('req_x509info', der.encode_sequence(fields))
    env.runtime.repositories.requests.update(record)
    approved = env.ca.approve_request(record.request_id, env.agent())
    cert = approved.certificate.x509
    assert der.split_sequence(cert.tbs_certificate_bytes)[6] == spki
    verify.verify_certificate(approved.certificate.certificate,
                              env.keypair.public_key)

@pytest.mark.ldapserver
def test_pending_profile_completes_for_cma(env, make_csr, golden):
    """Dogtag leaves caServerCert pending; a CMA submitter completes it
    at once, writing the agent-approval record."""
    result = _enroll(env, make_csr, subject='CN=web3.ipa.test,O=IPA.TEST',
                     dns=('web3.ipa.test',), profile='caServerCert',
                     authority_id=env.host_id,
                     remote_host='10.89.150.10', remote_addr='10.89.150.10')
    record = result.request
    assert record.request_state == constants.REQUEST_STATE_COMPLETE
    assert result.certificate is not None
    attrs = sup.request_entry(env.server, record.request_id)
    assert sup.extdata_names(attrs) == sup.golden_extdata_names(
        golden, 'enrollment-agent-approved-caServerCert')
    assert record.ext.get('errorcode') == '2'
    assert record.ext.get('auth_token-uid') == 'ipara'


@pytest.mark.ldapserver
def test_issue_direct_system(env, make_csr, golden):
    """Install path: system token, no auth_token keys (``install-*``)."""
    csr_der, _key = make_csr('CN=OCSP Subsystem,O=IPA.TEST')
    cert_record = env.ca.issue_direct('caOCSPCert', csr_der)
    assert cert_record.issued_by == 'system'
    record = env.ca.get_request(cert_record.request_id)
    assert not [k for k in record.ext.keys() if k.startswith('auth_token')]
    assert record.ext.get('updatedby') is None
    with pytest.raises(errors.CAValueError):
        env.ca.issue_direct('caOCSPCert', 42)


def _ca_csr(make_csr, keypair, subject=HOST):
    csr_der, _key = make_csr(subject, key=keypair.private_key)
    return csr_der


@pytest.mark.ldapserver
def test_host_ca_self_renewal_not_clamped(env, make_csr):
    """critic P0-3: caCACert for the host CA's own subject and key keeps
    its full validity; another CA certificate is clamped."""
    host_not_after = env.keypair.certificate.not_valid_after_utc
    (result,) = env.ca.enroll('caCACert', _inputs(
        _ca_csr(make_csr, env.keypair)), env.agent())
    cert = result.certificate.x509
    assert cert.not_valid_after_utc > host_not_after
    assert cert.subject == env.keypair.certificate.subject
    assert verify.is_self_signed(result.certificate.certificate)
    other = ec.generate_private_key(ec.SECP384R1())
    csr_der, _key = make_csr('CN=Sub X,O=IPA.TEST', key=other)
    (result,) = env.ca.enroll('caCACert', _inputs(csr_der), env.agent())
    assert result.certificate.x509.not_valid_after_utc == host_not_after
    # the engine-internal bypass flag (install paths)
    (result,) = env.ca.enroll('caCACert', _inputs(csr_der), env.agent(),
                              flags=[FLAG_BYPASS_CA_NOTAFTER])
    assert result.certificate.x509.not_valid_after_utc > host_not_after


@pytest.mark.ldapserver
def test_clamp_and_enable_past_ca_time(ldap_server, ipaca_conn,
                                       ipaca_config_factory, make_csr,
                                       ca_keypair_factory):
    keypair = ca_keypair_factory(days=365)
    config = sup.make_config(ipaca_config_factory)
    env = _make_env(ldap_server, ipaca_conn, config, keypair)
    result = _enroll(env, make_csr)
    assert result.certificate.x509.not_valid_after_utc == \
        keypair.certificate.not_valid_after_utc
    config = sup.make_config(ipaca_config_factory,
                             ca={'enable_past_ca_time': 'true'})
    env2 = sup.make_runtime(config, ipaca_conn, env.runtime.token,
                            FixedClock(NOW))
    (result,) = env2.ca.enroll('caIPAserviceCert', _inputs(make_csr(
        'CN=web1.ipa.test,O=IPA.TEST')[0]), env.agent())
    cert = result.certificate.x509
    assert cert.not_valid_after_utc - cert.not_valid_before_utc == \
        datetime.timedelta(days=731)


@pytest.mark.ldapserver
def test_begin_after_ca_rejected(ldap_server, ipaca_conn,
                                 ipaca_config_factory, make_csr,
                                 ca_keypair_factory):
    keypair = ca_keypair_factory(days=2)
    config = sup.make_config(ipaca_config_factory)
    env = _make_env(ldap_server, ipaca_conn, config, keypair,
                    clock=FixedClock(NOW + datetime.timedelta(days=5)))
    result = _enroll(env, make_csr)
    assert result.certificate is None
    assert result.request.ext.get('error') == engine.MSG_BEGIN_AFTER_CA


# ---------------------------------------------------------------------------
# revocation
# ---------------------------------------------------------------------------

@pytest.mark.ldapserver
def test_revoke_and_dogtag_rules(env, make_csr, golden):
    serial = _enroll(env, make_csr).certificate.serial
    agent = env.agent()
    record = env.ca.revoke_certificate(serial, 'Key_Compromise', agent)
    assert record.request_type == 'revocation'
    assert record.request_state == 'complete'
    assert engine.request_cert_id(record) == serial
    assert engine.request_outcome(record) == ('success', None)
    attrs = sup.request_entry(env.server, record.request_id)
    assert sup.extdata_names(attrs) == sup.golden_extdata_names(
        golden, 'revocation-rev-keycompromise')
    assert record.ext.get('revocationreason') == '1'
    assert record.ext.get('profileapprovedby') == 'system'
    stored = env.ca.get_certificate(serial)
    assert stored.status == constants.CERT_STATUS_REVOKED
    assert stored.revocation_reason == 1
    assert stored.revoked_by == 'ipara'
    assert stored.revocation.revocation_date == NOW
    entry = sup.cert_entry(env.server, serial)
    assert entry['revInfo'] == [b'20261023120000Z;CRLReasonExtension=1']
    # already revoked
    with pytest.raises(errors.BadRequestException) as e:
        env.ca.revoke_certificate(serial, 'Superseded', agent)
    assert e.value.message == \
        'certificate #%x has already been revoked' % serial
    # unrevoke of a revoked, not on hold certificate: HTTP 200, error
    record = env.ca.unrevoke_certificate(serial, agent)
    assert record.request_state == 'complete'
    assert engine.request_outcome(record) == (
        'error', 'One or more certificates could not be unrevoked')
    assert record.ext.get_list('serviceerrors') == [
        'Certificate %d has to be on-hold to perform this operation'
        % serial]
    events = env.audit.events('CERT_STATUS_CHANGE_REQUEST_PROCESSED')
    assert [e[2] for e in events] == ['Success', 'Failure']


@pytest.mark.ldapserver
def test_hold_and_release(env, make_csr, golden):
    serial = _enroll(env, make_csr).certificate.serial
    agent = env.agent()
    env.ca.revoke_certificate(serial, 'Certificate_Hold', agent)
    assert env.ca.get_certificate(serial).revocation_reason == 6
    # an on-hold certificate cannot be re-revoked (critic P1-6)
    with pytest.raises(errors.BadRequestException):
        env.ca.revoke_certificate(serial, 'Key_Compromise', agent)
    record = env.ca.unrevoke_certificate(serial, agent)
    assert engine.request_outcome(record) == ('success', None)
    assert engine.request_cert_id(record) is None
    attrs = sup.request_entry(env.server, record.request_id)
    assert sup.extdata_names(attrs) == sup.golden_extdata_names(
        golden, 'unrevocation-rev-holdremoved')
    assert record.ext.get_list('old_serials') == [str(serial)]
    stored = env.ca.get_certificate(serial)
    assert stored.status == constants.CERT_STATUS_VALID
    entry = sup.cert_entry(env.server, serial)
    assert 'revInfo' not in entry and 'revokedBy' not in entry
    # Remove_from_CRL acts as unrevoke
    env.ca.revoke_certificate(serial, 6, agent)
    record = env.ca.revoke_certificate(serial, 'Remove_from_CRL', agent)
    assert record.request_type == 'unrevocation'
    assert env.ca.get_certificate(serial).status == 'VALID'
    # unrevoke of a valid certificate (golden unrevocation-svc-web1)
    record = env.ca.unrevoke_certificate(serial, agent)
    attrs = sup.request_entry(env.server, record.request_id)
    assert sup.extdata_names(attrs) == sup.golden_extdata_names(
        golden, 'unrevocation-svc-web1')


@pytest.mark.ldapserver
def test_revoke_reasons_dates_and_comments(env, make_csr):
    agent = env.agent()
    serial = _enroll(env, make_csr).certificate.serial
    invalid = datetime.datetime(2026, 10, 23, 0, 0, 0, tzinfo=UTC)
    record = env.ca.revoke_certificate(
        serial, 'Affiliation_Changed', agent,
        invalidity_date=1792713600000, comments='golden')
    assert record.ext.get('csrrequestorcomments') == 'golden'
    data = codec.extdata_bytes_decode(record.ext.get('cert_info')['0'])
    assert data == engine._revoked_entry_der(serial, NOW, 3, invalid)
    stored = env.ca.get_certificate(serial)
    assert stored.revocation.invalidity_date == invalid
    entry = sup.cert_entry(env.server, serial)
    assert entry['revInfo'] == [b'20261023120000Z;CRLReasonExtension=3;'
                                b'InvalidityDateExtension=20261023000000Z']
    # unknown labels and code 7 count as Unspecified (JSS valueOf)
    for reason in ('Bogus', 7):
        serial = _enroll(env, make_csr).certificate.serial
        env.ca.revoke_certificate(serial, reason, agent)
        assert env.ca.get_certificate(serial).revocation_reason == 0
    serial = _enroll(env, make_csr).certificate.serial
    with pytest.raises(errors.BadRequestException):
        env.ca.revoke_certificate(serial, 0, agent, invalidity_date='x')
    with pytest.raises(errors.CAValueError):
        env.ca.revoke_certificate(serial, 0, agent, comments='x' * 2000)
    with pytest.raises(errors.CertNotFoundException) as e:
        env.ca.revoke_certificate(31, 1, agent, raw_id='31')
    assert e.value.message == 'Certificate ID 0x1f not found'
    assert e.value.attributes == [('certId', '31')]
    with pytest.raises(errors.CertNotFoundException):
        env.ca.unrevoke_certificate(31, agent)


@pytest.mark.ldapserver
def test_revoke_host_ca_certificate(env, make_csr):
    serial = env.keypair.certificate.serial_number
    env.runtime.repositories.certs.add(env.keypair.der, 'system', None,
                                       'caCACert')
    agent = env.agent()
    with pytest.raises(errors.UnauthorizedException) as e:
        env.ca.revoke_certificate(serial, 0, agent)
    assert e.value.message == \
        'Certificate 0x%x is a CA signing certificate' % serial
    other = _enroll(env, make_csr).certificate.serial
    with pytest.raises(errors.UnauthorizedException) as e:
        env.ca.revoke_certificate(other, 0, agent, allow_ca=True,
                                  require_ca=True)
    assert e.value.message == \
        'Certificate 0x%x is not a CA signing certificate' % other
    env.ca.revoke_certificate(serial, 2, agent, allow_ca=True,
                              require_ca=True)
    events = env.audit.events('CERT_STATUS_CHANGE_REQUEST_PROCESSED')
    assert events[-1][3] == 'high'
    assert events[-1][4]['Endpoint'] == 'revoke-ca'


@pytest.mark.ldapserver
def test_audit_failure_fails_closed(env, make_csr):
    env.audit.fail = True
    with pytest.raises(errors.CAError):
        _enroll(env, make_csr)


# ---------------------------------------------------------------------------
# search, status update, pruning
# ---------------------------------------------------------------------------

@pytest.mark.ldapserver
def test_search_certificates(env, make_csr):
    agent = env.agent()
    serials = [_enroll(env, make_csr,
                       subject='CN=s%d.ipa.test,O=IPA.TEST' % i,
                       dns=('s%d.ipa.test' % i,)).certificate.serial
               for i in range(4)]
    env.ca.revoke_certificate(serials[0], 'Key_Compromise', agent)
    env.ca.revoke_certificate(serials[1], 'Superseded', agent)
    env.ca.revoke_certificate(serials[2], 'Certificate_Hold', agent)

    def search(criteria, **kwargs):
        return [r.serial for r in env.ca.search_certificates(criteria,
                                                             **kwargs)]

    everything = search({})
    assert everything == sorted(everything)
    assert set(serials) <= set(everything)
    assert set(search({'status': 'REVOKED'})) == set(serials[:3])
    assert search({'revocationReason': '1,4',
                   'revocationReasonInUse': True}) == sorted(serials[:2])
    assert search({'commonName': 's3.ipa.test', 'subjectInUse': True,
                   'matchExactly': True}) == [serials[3]]
    assert set(search({'issuerDN': HOST})) >= set(serials)
    # issuedBy naming a CA DN is treated as issuerDN (design 9.4.4)
    assert set(search({'issuedBy': HOST, 'issuedByInUse': True})) >= \
        set(serials)
    assert set(search({'issuedBy': 'ipara', 'issuedByInUse': True})) == \
        set(serials)
    assert search({'revokedBy': 'ipara', 'revokedByInUse': True}) == \
        sorted(serials[:3])
    low = min(serials)
    assert search({'serialFrom': hex(low), 'serialTo': str(low),
                   'serialNumberRangeInUse': True}) == [low]
    assert search({}, start=1, size=2) == everything[1:3]
    assert search({}, size=0) == everything[:20]
    assert search({}, size=-1) == everything[:20]
    server = search({}, order=engine.ORDER_SERVER)
    assert set(server) == set(everything)
    criteria = CertSearchCriteria(status='VALID')
    assert search(criteria) == [serials[3]]
    with pytest.raises(errors.BadRequestException):
        search({'serialFrom': 'zz'})
    with pytest.raises(errors.CAValueError):
        search({}, order='random')


@pytest.mark.ldapserver
def test_update_status(env, make_csr):
    agent = env.agent()
    serials = [_enroll(env, make_csr).certificate.serial for _i in range(3)]
    env.ca.revoke_certificate(serials[0], 1, agent)
    counters = env.ca.update_status()
    assert counters == {'VALID': 0, 'EXPIRED': 0, 'REVOKED_EXPIRED': 0,
                        'skipped': 0}
    later = NOW + datetime.timedelta(days=800)
    counters = env.ca.update_status(now=later)
    assert counters['EXPIRED'] >= 2 and counters['REVOKED_EXPIRED'] == 1
    assert env.ca.get_certificate(serials[0]).status == 'REVOKED_EXPIRED'
    assert env.ca.get_certificate(serials[1]).status == 'EXPIRED'


@pytest.mark.ldapserver
def test_revoke_revoked_expired_refused(env, make_csr, golden):
    """CAService.revokeCert refuses a REVOKED_EXPIRED certificate: the
    record keeps its revocation, the request stores the service error and
    the call fails like RevocationProcessor (HTTP 500)."""
    agent = env.agent()
    serial = _enroll(env, make_csr).certificate.serial
    env.ca.revoke_certificate(serial, 'Key_Compromise', agent)
    later = NOW + datetime.timedelta(days=800)
    assert env.ca.update_status(now=later)['REVOKED_EXPIRED'] == 1
    before = sup.cert_entry(env.server, serial)
    assert before['certStatus'] == [b'REVOKED_EXPIRED']
    assert before['revInfo'] == [b'20261023120000Z;CRLReasonExtension=1']
    with pytest.raises(errors.PKIException) as e:
        env.ca.revoke_certificate(serial, 'Superseded', agent)
    assert type(e.value) is errors.PKIException and e.value.code == 500
    assert e.value.message == (
        'Unable to revoke certificate: Error encountered while marking '
        'certificate revoked.')
    after = sup.cert_entry(env.server, serial)
    for name in ('certStatus', 'revInfo', 'revokedBy', 'revokedOn',
                 'dateOfModify', 'modifyTimestamp'):
        assert after.get(name) == before.get(name), name
    assert env.ca.get_certificate(serial).revocation_reason == 1
    # the refused request: complete, Result 2, CMS_CA_CERT_ALREADY_REVOKED
    # with the low 64 bits of the serial (Long.toHexString(longValue()))
    refused = [r for r in env.ca.list_requests(request_type='revocation')[0]
               if r.ext.get('result') == '2']
    assert len(refused) == 1
    record = refused[0]
    assert record.request_state == constants.REQUEST_STATE_COMPLETE
    low = serial & ((1 << 64) - 1)
    assert '%x' % low != '%x' % serial
    assert record.ext.get_list('serviceerrors') == [
        'Certificate Serial Number 0x%x is already revoked' % low]
    assert engine.request_outcome(record) == (
        'error', 'One or more certificates could not be revoked')
    assert record.ext.get('revocationreason') == '4'
    attrs = sup.request_entry(env.server, record.request_id)
    assert sup.extdata_names(attrs) == sup.golden_extdata_names(
        golden, 'revocation-rev-superseded') | {
            'extdata-serviceerrors;0', 'extdata-error'}
    events = env.audit.events('CERT_STATUS_CHANGE_REQUEST_PROCESSED')
    assert [e[2] for e in events] == ['Success', 'Failure']
    assert events[-1][4]['RevokeReasonNum'] == 4
    assert events[-1][4]['ReqID'] == '0x%x' % record.request_id


@pytest.mark.ldapserver
def test_prune(env, make_csr, ldap_server):
    _enroll(env, make_csr)
    later = NOW + datetime.timedelta(days=900)
    assert env.ca.prune(now=later)['skipped'] == 'pruning is disabled'


@pytest.mark.ldapserver
def test_prune_enabled(ldap_server, ipaca_conn, ipaca_config_factory,
                       make_csr, ca_keypair):
    config = sup.make_config(ipaca_config_factory,
                             pruning={'enabled': 'true'})
    env = _make_env(ldap_server, ipaca_conn, config, ca_keypair)
    serial = _enroll(env, make_csr).certificate.serial
    request_id = env.ca.get_certificate(serial).request_id
    later = NOW + datetime.timedelta(days=900)
    assert 'RSNv3' in env.ca.prune(now=later)['skipped']
    with ldap_server.admin() as conn:
        conn.add_s('cn=ipa,cn=cas,cn=ca,dc=ipa,dc=test', [
            ('objectClass', [b'top', b'ipaca']),
            ('cn', [b'ipa']), ('ipaCaId', [env.host_id.encode()]),
            ('ipaCaSubjectDN', [HOST.encode()]),
            ('ipaCaIssuerDN', [HOST.encode()]),
            ('ipaCaRandomSerialNumberVersion', [b'3'])])
    sup.add_master(ldap_server, 'dogtag.ipa.test')
    assert 'Dogtag' in env.ca.prune(now=later)['skipped']
    with ldap_server.admin() as conn:
        conn.delete_s('cn=CA,cn=dogtag.ipa.test,cn=masters,cn=ipa,cn=etc,'
                      'dc=ipa,dc=test')
    sup.add_master(ldap_server, 'ca1.ipa.test', flags=('ngCA',))
    # a stale incomplete request
    stale = env.runtime.repositories.requests.create(
        'enrollment', 'begin', ExtData())
    result = env.ca.prune(now=later)
    assert result['certificates'] >= 1
    assert result['requests'] >= 2
    with pytest.raises(errors.CertNotFoundException):
        env.ca.get_certificate(serial)
    for rid in (request_id, stale.request_id):
        with pytest.raises(errors.RequestNotFoundException):
            env.ca.get_request(rid)
    assert env.audit.events('PRUNING')


# ---------------------------------------------------------------------------
# renewal
# ---------------------------------------------------------------------------

@pytest.mark.ldapserver
def test_renewal_with_caManualRenewal(env, make_csr):
    original = _enroll(env, make_csr).certificate
    env.clock.advance(days=30)
    (result,) = env.ca.enroll('caManualRenewal', {}, env.agent(),
                              renewal=True, serial_number=original.serial)
    new = result.certificate
    assert new is not None and new.serial != original.serial
    assert new.x509.public_key().public_numbers() == \
        original.x509.public_key().public_numbers()
    assert new.x509.subject == original.x509.subject
    assert new.meta_info['oldCertSerialNo'] == str(original.serial)
    assert new.profile_id == 'caIPAserviceCert'
    record = result.request
    assert record.request_type == 'renewal'
    assert record.ext.get('rprofileid') == 'caManualRenewal'
    assert record.ext.get('orignotafter') == str(
        int(original.not_after.timestamp() * 1000))
    assert record.ext.get('authenticatedname') == original.subject_name
    old = env.ca.get_certificate(original.serial)
    assert old.auto_renew == constants.AUTO_RENEW_DONE
    assert old.meta_info['renewedCertSerialNo'] == str(new.serial)
    # serial from the serial_num input; revoked certificates are refused
    env.ca.revoke_certificate(new.serial, 1, env.agent())
    with pytest.raises(errors.BadRequestException) as e:
        env.ca.enroll('caManualRenewal', {'serial_num': hex(new.serial)},
                      env.agent(), renewal=True)
    assert 'Cannot renew a revoked certificate' in e.value.message
    with pytest.raises(errors.BadRequestException):
        env.ca.enroll('caManualRenewal', {}, env.agent(), renewal=True)
    with pytest.raises(errors.BadRequestException):
        env.ca.enroll('caIPAserviceCert', {}, env.agent(), renewal=True,
                      serial_number=original.serial)
    with pytest.raises(errors.BadRequestException):
        env.ca.enroll('caManualRenewal', {}, env.agent())


# ---------------------------------------------------------------------------
# time zone check R-T1
# ---------------------------------------------------------------------------

class _Certs:
    def __init__(self, samples):
        self.samples = samples
        self.calls = []

    def sample_stored_dates(self, limit=10, created_after=None,
                            exclude_creator=None, creator=None):
        self.calls.append(created_after)
        if created_after is not None and self.samples and \
                self.samples[0] == 'old':
            return []
        return [s for s in self.samples if s != 'old']


class _FakeRuntime:
    def __init__(self, config, certs):
        import types
        self.config = config
        self.clock = FixedClock(NOW)
        self.repositories = types.SimpleNamespace(certs=certs)


def _sample(stored, nb, creator='uid=pkidbuser,ou=People,o=ipaca'):
    from ipapython.dn import DN
    return (stored, nb, DN(creator), nb)


def test_check_timezone_majority(ca_config_factory):
    nb = datetime.datetime(2026, 10, 23, 1, 20, 42, tzinfo=UTC)
    zurich = ca_config_factory({'global': {
        'dogtag_timezone': 'Europe/Zurich', 'timezone_check': 'enforce'}})
    utc = ca_config_factory({'global': {'dogtag_timezone': 'UTC',
                                        'timezone_check': 'enforce'}})
    samples = [_sample('20261023012042Z', nb)] * 3 + \
        [_sample('20261023032042Z', nb)]
    ca = engine.CertificateAuthority(_FakeRuntime(utc, _Certs(samples)))
    result = ca.check_timezone()
    assert result['ok'] and result['offsets'] == [7200]
    assert result['warnings'] and result['evidence'] == 'dogtag'
    ca = engine.CertificateAuthority(_FakeRuntime(zurich,
                                                  _Certs(samples)))
    result = ca.check_timezone()
    assert not result['ok'] and result['offsets'] == [-7200]
    with pytest.raises(errors.ServiceUnavailableException) as e:
        ca._check_writable()
    assert e.value.message == engine.MSG_TIMEZONE
    assert not ca.is_ready()
    # tie -> mismatch; Dogtag evidence wins over ng evidence
    tie = [_sample('20261023012042Z', nb), _sample('20261023032042Z', nb)]
    ca = engine.CertificateAuthority(_FakeRuntime(utc, _Certs(tie)))
    assert not ca.check_timezone()['ok']
    mixed = [_sample('20261023032042Z', nb),
             _sample('20261023012042Z', nb, 'cn=directory manager'),
             _sample('20261023012042Z', nb, 'cn=directory manager')]
    ca = engine.CertificateAuthority(_FakeRuntime(utc, _Certs(mixed)))
    assert not ca.check_timezone()['ok']
    # no evidence passes; the window falls back to all records
    certs = _Certs(['old', _sample('20261023012042Z', nb)])
    ca = engine.CertificateAuthority(_FakeRuntime(utc, certs))
    assert ca.check_timezone()['checked'] == 1
    assert len(certs.calls) == 2
    ca = engine.CertificateAuthority(_FakeRuntime(utc, _Certs([])))
    assert ca.check_timezone() == {
        'ok': True, 'mode': 'enforce', 'checked': 0, 'offsets': [],
        'warnings': [], 'evidence': 'none'}
    off = ca_config_factory({'global': {'timezone_check': 'off'}})
    ca = engine.CertificateAuthority(_FakeRuntime(off, None))
    assert ca.check_timezone()['ok']


def test_check_timezone_cached_and_warn(ca_config_factory):
    nb = datetime.datetime(2026, 10, 23, 1, 20, 42, tzinfo=UTC)
    warn = ca_config_factory({'global': {'dogtag_timezone': 'Europe/Zurich',
                                         'timezone_check': 'warn'}})
    certs = _Certs([_sample('20261023012042Z', nb)])
    ca = engine.CertificateAuthority(_FakeRuntime(warn, certs))
    assert not ca.check_timezone()['ok']
    ca._check_writable()
    calls = len(certs.calls)
    ca.check_timezone()
    assert len(certs.calls) == calls
    ca.check_timezone(force=True)
    assert len(certs.calls) > calls


@pytest.mark.ldapserver
def test_timezone_enforced_on_ldap(ldap_server, ipaca_conn,
                                   ipaca_config_factory, make_csr,
                                   ca_keypair):
    """Records written in UTC block a CA configured for Europe/Zurich."""
    env = _make_env(ldap_server, ipaca_conn,
                    sup.make_config(ipaca_config_factory), ca_keypair)
    for _i in range(3):
        _enroll(env, make_csr)
    zurich = sup.make_config(ipaca_config_factory,
                             timezone='Europe/Zurich', check='enforce')
    other = sup.make_runtime(zurich, ipaca_conn, env.runtime.token,
                             FixedClock(NOW))
    result = other.ca.check_timezone()
    # stored 12:00 (UTC wall time) vs. expected 14:00 (Zurich wall time)
    assert not result['ok'] and result['offsets'] == [-7200]
    with pytest.raises(errors.ServiceUnavailableException):
        other.ca.enroll('caIPAserviceCert', _inputs(make_csr(
            'CN=web1.ipa.test,O=IPA.TEST')[0]), env.agent())
    assert not other.ca.is_ready()
    utc = sup.make_config(ipaca_config_factory, check='enforce')
    same = sup.make_runtime(utc, ipaca_conn, env.runtime.token,
                            FixedClock(NOW))
    assert same.ca.check_timezone()['ok']
    assert same.ca.is_ready()


@pytest.mark.ldapserver
def test_zurich_dates_written_local(ldap_server, ipaca_conn,
                                    ipaca_config_factory, make_csr,
                                    ca_keypair):
    """DateMapper values are wall time of dogtag_timezone (R-T1/R-T2)."""
    config = sup.make_config(ipaca_config_factory, timezone='Europe/Zurich')
    env = _make_env(ldap_server, ipaca_conn, config, ca_keypair)
    cert = _enroll(env, make_csr).certificate
    entry = sup.cert_entry(ldap_server, cert.serial)
    local = cert.not_before.astimezone(zoneinfo.ZoneInfo('Europe/Zurich'))
    assert entry['notBefore'] == [local.strftime('%Y%m%d%H%M%SZ').encode()]
    env.ca.revoke_certificate(cert.serial, 1, env.agent())
    entry = sup.cert_entry(ldap_server, cert.serial)
    assert entry['revokedOn'] == [b'20261023140000Z']


# ---------------------------------------------------------------------------
# misc
# ---------------------------------------------------------------------------

@pytest.mark.ldapserver
def test_enrollment_template_and_ready(env):
    template = env.ca.enrollment_template('caIPAserviceCert')
    assert template['ProfileID'] == 'caIPAserviceCert'
    with pytest.raises(errors.BadRequestException) as e:
        env.ca.enrollment_template('noSuchProfile')
    assert e.value.message == ('Unable to get enrollment template for '
                               'noSuchProfile: Profile not found')
    assert env.ca.is_ready()
    assert env.ca.check_timezone()['mode'] == 'off'


@pytest.mark.ldapserver
def test_system_token_approves_pending_request(env, make_csr):
    rma = env.agent(groups=(constants.GROUP_REGISTRATION_MANAGER_AGENTS,))
    pending = _enroll(env, make_csr, profile='caServerCert', token=rma)
    result = env.ca.approve_request(pending.request.request_id,
                                    SYSTEM_AUTH_TOKEN)
    assert result.certificate.issued_by == 'system'


# ---------------------------------------------------------------------------
# two mod_wsgi processes (or servers) on one 389-ds (T1-R3-01)
# ---------------------------------------------------------------------------

def _two_processes(ldap_server, ipaca_conn, ipaca_config_factory, keypair):
    """Two runtimes on one LDAP: separate profile and authority caches.

    ``profile_cache_ttl`` is long, so only a per-request read can make
    B see what A changed.
    """
    config = sup.make_config(ipaca_config_factory,
                             ca={'profile_cache_ttl': '3600'})
    a = _make_env(ldap_server, ipaca_conn, config, keypair)
    token = SoftToken.from_keys({
        constants.CA_SIGNING_NICKNAME: (keypair.private_key, keypair.der)})
    b = Env(sup.make_runtime(config, ipaca_conn, token, FixedClock(NOW)),
            ldap_server, keypair, a.ra_cert)
    assert a.runtime.profiles is not b.runtime.profiles
    return a, b


def _validity_days(result):
    cert = result.certificate.x509
    return (cert.not_valid_after_utc - cert.not_valid_before_utc).days


@pytest.mark.ldapserver
def test_profile_changes_of_another_process_apply_at_once(
        ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair,
        make_csr):
    """certprofile-mod/-del handled by one process, cert-request by the
    other right after: B issues with what is stored, never with the
    profile it parsed before (T1-R3-01)."""
    a, b = _two_processes(ldap_server, ipaca_conn, ipaca_config_factory,
                          ca_keypair)
    pid = 'caIPAserviceCert'
    # B has parsed and compiled the profile
    assert _validity_days(_enroll(b, make_csr)) == 731
    # disabled through A: B refuses at once
    a.runtime.profiles.set_enabled(pid, False, 'admin')
    with pytest.raises(errors.BadRequestException) as e:
        _enroll(b, make_csr)
    assert e.value.message == 'Bad request data: Profile %s not enabled' \
        % pid
    # new validity imported through A and enabled again: B uses it
    raw = a.runtime.profiles.get_raw(pid)
    assert b'policyset.serverCertSet.2.default.params.range=731' in raw
    raw = raw.replace(b'policyset.serverCertSet.2.default.params.range=731',
                      b'policyset.serverCertSet.2.default.params.range=30')
    a.runtime.profiles.update_raw(pid, raw, 'admin',
                                  dogtag_compatible=False)
    a.runtime.profiles.set_enabled(pid, True, 'admin')
    assert _validity_days(_enroll(b, make_csr)) == 30
    # and A, which also holds the old parse, issues alike
    assert _validity_days(_enroll(a, make_csr)) == 30
    # disabled by B, deleted by A: B reports it unknown at once
    b.runtime.profiles.set_enabled(pid, False, 'admin')
    with pytest.raises(errors.BadRequestException):
        _enroll(a, make_csr)
    a.runtime.profiles.delete(pid, 'admin')
    with pytest.raises(errors.BadRequestException) as e:
        _enroll(b, make_csr)
    assert e.value.message == 'Bad request data: Profile %s Not Found' % pid


@pytest.mark.ldapserver
def test_profile_enable_toggles_through_alternating_processes(
        ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair):
    """certprofile enable/disable must never be refused as a no-op because
    the handling process parsed the opposite state."""
    a, b = _two_processes(ldap_server, ipaca_conn, ipaca_config_factory,
                          ca_keypair)
    pid = 'caServerCert'
    envs = (a, b)
    for env in envs:
        assert env.runtime.profiles.load(pid).enabled
    for i in range(6):
        env = envs[i % 2]
        enabled = bool(i % 2)
        env.runtime.profiles.set_enabled(pid, enabled, 'admin')
        other = envs[(i + 1) % 2]
        assert other.runtime.profiles.load(pid).enabled is enabled
        assert other.runtime.profiles.describe(pid)['enabled'] is enabled
        with pytest.raises(errors.ConflictingOperationException):
            other.runtime.profiles.set_enabled(pid, enabled, 'admin')
