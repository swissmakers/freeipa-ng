#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Profile constraints: Dogtag 11.9 acceptance rules and messages.

Rejection messages are Dogtag's English ``UserMessages`` texts, which
clients show and tests of the IPA framework compare (W1-profile).
"""

import datetime
import types

import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import constants, errors
from ipaserver.ca.profile import constraints, context, model
from ipaserver.ca.storage.requests import ExtData
from ipaserver.ca.x509 import der, names
from ipaserver.ca.x509.cert import CertInfo, Extension

from ipatests.test_ipaserver.test_ca import test_profile_support as sup

NOW = sup.utc(2026, 10, 23, 12)
PROFILE = model.ProfileDefinition('p', 'caEnrollImpl', {})


def _spki(key):
    return key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)


@pytest.fixture(scope='module')
def rsa2048():
    return _spki(rsa.generate_private_key(65537, 2048))


@pytest.fixture
def make_ctx(ca_config, golden, rsa2048):
    authority = sup.authority(golden)

    def make(subject='CN=web1.ipa.test,O=IPA.TEST', spki=None,
             not_before=NOW, days=365, extensions=(), request=None,
             repositories=None, realm=None, now=NOW):
        certinfo = CertInfo(
            issuer=authority.subject,
            subject=names.name_from_dogtag_string(subject)
            if subject else None,
            public_key_info=spki if spki is not None else rsa2048,
            not_before=not_before,
            not_after=not_before + datetime.timedelta(days=days)
            if not_before else None,
            extensions=list(extensions))
        ctx = context.EnrollmentContext(
            PROFILE, authority, ExtData(request or {}), certinfo, None,
            ca_config, clock_mod.FixedClock(now),
            repositories=repositories)
        ctx.realm = realm
        return ctx
    return make


def check(class_id, params, ctx):
    constraints.CONSTRAINTS[class_id](params, 'set.1', 'name').validate(ctx)


def rejects(class_id, params, ctx):
    with pytest.raises(errors.PolicyRejected) as e:
        check(class_id, params, ctx)
    return str(e.value)


# ---------------------------------------------------------------------------
# subject name
# ---------------------------------------------------------------------------

def test_subject_name_constraint(make_ctx):
    params = {'pattern': 'CN=[^,]+,.+'}
    check('subjectNameConstraintImpl', params, make_ctx())
    assert rejects('subjectNameConstraintImpl', params,
                   make_ctx(subject='O=IPA.TEST,CN=x')) == \
        'Subject Name Not Matched O=IPA.TEST,CN=x'
    # the JSS string escapes specials: an escaped comma is no separator
    check('subjectNameConstraintImpl', {'pattern': 'CN=a\\\\,b,O=X'},
          make_ctx(subject='CN=a\\,b,O=X'))


def test_subject_name_constraint_lengths(make_ctx):
    long_cn = 'a' * 65
    message = rejects('subjectNameConstraintImpl', {'pattern': '.*'},
                      make_ctx(subject='CN=%s,O=IPA.TEST' % long_cn))
    assert message.startswith('Invalid Subject Name CN=%s' % long_cn)
    assert message.endswith(' [ Invalid fields:  Common Name  ] ')


def test_subject_name_constraint_java_dot(make_ctx):
    """Java '.' does not match line terminators."""
    params = {'pattern': 'CN=.*'}
    assert rejects('subjectNameConstraintImpl', params,
                   make_ctx(subject='CN=a\\0Ab')).startswith(
        'Subject Name Not Matched')


def test_subject_name_constraint_missing(make_ctx):
    assert rejects('subjectNameConstraintImpl', {'pattern': '.*'},
                   make_ctx(subject=None)) == 'Subject Name Not Found'


def test_user_subject_name_constraint(make_ctx):
    ctx = make_ctx()
    ctx.request_ext.set_bytes('req_subject_name', b'\x30\x00')
    check('userSubjectNameConstraintImpl', {}, ctx)
    assert ctx.certinfo.subject == b'\x30\x00'
    assert rejects('userSubjectNameConstraintImpl', {}, make_ctx()) == \
        'Subject Name Not Found'


class _Certs:
    def __init__(self, records):
        self.records = records
        self.calls = []

    def find_by_subject(self, text, limit):
        self.calls.append(('subject', text, limit))
        return list(self.records)

    def find_by_public_key(self, spki, limit):
        self.calls.append(('key', spki, limit))
        return list(self.records)


def _record(serial, status, cert_der=b'', reason=None, not_after=NOW,
            subject=None):
    return types.SimpleNamespace(
        serial=serial, status=status, certificate=cert_der,
        revocation_reason=reason, not_after=not_after, subject=subject)


def test_unique_subject_name(make_ctx, golden):
    cert = sup.load_cert(golden, 'svc-web1')
    certs = _Certs([_record(1, constants.CERT_STATUS_EXPIRED, cert),
                    _record(2, constants.CERT_STATUS_REVOKED, cert,
                            reason=1)])
    repos = types.SimpleNamespace(certs=certs)
    ctx = make_ctx(repositories=repos)
    check('uniqueSubjectNameConstraintImpl',
          {'enableKeyUsageExtensionChecking': 'false'}, ctx)
    assert certs.calls[0][1] == 'CN=web1.ipa.test,O=IPA.TEST'
    # on hold (reason 6) still counts
    certs.records.append(_record(3, constants.CERT_STATUS_REVOKED, cert,
                                 reason=6))
    assert rejects('uniqueSubjectNameConstraintImpl',
                   {'enableKeyUsageExtensionChecking': 'false'}, ctx) == \
        'Subject Name Not Unique CN=web1.ipa.test,O=IPA.TEST'
    # with key usage checking only certificates with the same bits count
    check('uniqueSubjectNameConstraintImpl',
          {'enableKeyUsageExtensionChecking': 'true'}, ctx)
    ku = Extension(constants.OID_KEY_USAGE, True, bytes.fromhex('030204f0'))
    ctx = make_ctx(repositories=repos, extensions=[ku])
    assert rejects('uniqueSubjectNameConstraintImpl',
                   {'enableKeyUsageExtensionChecking': 'true'}, ctx)


def test_unique_subject_name_needs_repository(make_ctx):
    with pytest.raises(errors.ProfileError):
        check('uniqueSubjectNameConstraintImpl', {}, make_ctx())


# ---------------------------------------------------------------------------
# validity
# ---------------------------------------------------------------------------

def test_validity_constraint(make_ctx):
    params = {'range': '740'}
    check('validityConstraintImpl', params, make_ctx(days=731))
    message = rejects('validityConstraintImpl', params, make_ctx(days=741))
    assert message == ('Validity Out of Range: Thu Nov 02 12:00:00 UTC '
                       '2028 is after Wed Nov 01 12:00:00 UTC 2028')
    assert rejects('validityConstraintImpl', params,
                   make_ctx(days=-1)) == \
        'Not After is earlier than Not Before'
    assert rejects('validityConstraintImpl', params,
                   make_ctx(not_before=None)) == 'Validity Not Found'
    assert rejects('validityConstraintImpl',
                   {'range': '1', 'rangeUnit': 'week'},
                   make_ctx()) == 'Invalid Range Unit: week'


def test_validity_constraint_checks_now(make_ctx):
    future = NOW + datetime.timedelta(hours=1)
    params = {'range': '400', 'notBeforeCheck': 'true',
              'notBeforeGracePeriod': '60'}
    assert rejects('validityConstraintImpl', params,
                   make_ctx(not_before=future)) == \
        'Not Before is later than current time'
    params['notBeforeGracePeriod'] = '7200'
    check('validityConstraintImpl', params, make_ctx(not_before=future))
    past = NOW - datetime.timedelta(days=10)
    with pytest.raises(errors.PolicyRejected):
        check('validityConstraintImpl',
              {'range': '400', 'notAfterCheck': 'true'},
              make_ctx(not_before=past, days=1))


def test_ca_validity_constraint(make_ctx):
    ctx = make_ctx(days=365)
    check('caValidityConstraintImpl', {}, ctx)
    ctx = make_ctx(days=365 * 40)
    assert rejects('caValidityConstraintImpl', {}, ctx) == \
        'Not After Invalid'
    ctx = make_ctx(not_before=sup.utc(2000, 1, 1))
    assert rejects('caValidityConstraintImpl', {}, ctx) == \
        'Not Before Invalid'


def test_renew_grace_period(make_ctx):
    params = {'renewal.graceBefore': '30', 'renewal.graceAfter': '30'}
    check('renewGracePeriodConstraintImpl', params, make_ctx())
    soon = clock_mod.to_epoch_ms(NOW + datetime.timedelta(days=10))
    check('renewGracePeriodConstraintImpl', params,
          make_ctx(request={'origNotAfter': str(soon)}))
    late = clock_mod.to_epoch_ms(NOW + datetime.timedelta(days=60))
    assert rejects('renewGracePeriodConstraintImpl', params,
                   make_ctx(request={'origNotAfter': str(late)})) == \
        ('Outside of Renewal Grace Period: 30 days before and 30 days '
         'after original cert expiration date')
    expired = clock_mod.to_epoch_ms(NOW - datetime.timedelta(days=31))
    with pytest.raises(errors.PolicyRejected):
        check('renewGracePeriodConstraintImpl', params,
              make_ctx(request={'origNotAfter': str(expired)}))


# ---------------------------------------------------------------------------
# keys and signing algorithms
# ---------------------------------------------------------------------------

@pytest.fixture(scope='module')
def keys():
    return {
        'rsa1024': _spki(rsa.generate_private_key(65537, 1024)),
        'p256': _spki(ec.generate_private_key(ec.SECP256R1())),
        'p384': _spki(ec.generate_private_key(ec.SECP384R1())),
        'k256': _spki(ec.generate_private_key(ec.SECP256K1())),
    }


IPA_KEYS = {'keyType': 'RSA', 'keyParameters': '1024,2048,3072,4096,8192'}


def test_key_constraint_rsa(make_ctx, keys):
    check('keyConstraintImpl', IPA_KEYS, make_ctx())
    check('keyConstraintImpl', IPA_KEYS, make_ctx(spki=keys['rsa1024']))
    assert rejects('keyConstraintImpl',
                   {'keyType': 'RSA', 'keyParameters': '2048,3072'},
                   make_ctx(spki=keys['rsa1024'])) == \
        'Key Parameters 2048,3072 Not Matched'
    # golden rejected requests: EC key against an RSA profile
    assert rejects('keyConstraintImpl', IPA_KEYS,
                   make_ctx(spki=keys['p256'])) == 'Key Type RSA Not Matched'


def test_key_constraint_ec(make_ctx, keys):
    params = {'keyType': 'EC', 'keyParameters': 'nistp256,nistp384'}
    check('keyConstraintImpl', params, make_ctx(spki=keys['p256']))
    check('keyConstraintImpl', params, make_ctx(spki=keys['p384']))
    # CryptoUtil.ecOIDs names: P-256 is nistp256/secp256r1, not prime256v1
    with pytest.raises(errors.PolicyRejected):
        check('keyConstraintImpl',
              {'keyType': 'EC', 'keyParameters': 'prime256v1'},
              make_ctx(spki=keys['p256']))
    with pytest.raises(errors.PolicyRejected):
        check('keyConstraintImpl', params, make_ctx(spki=keys['k256']))
    # keyType '-' accepts every known EC curve
    check('keyConstraintImpl', {'keyType': '-', 'keyParameters': ''},
          make_ctx(spki=keys['k256']))


def test_key_constraint_allowed_keys(make_ctx, keys):
    params = {'allowedKeys.RSA.ALL': 'true', 'allowedKeys.RSA.1024': 'false',
              'allowedKeys.EC.nistp256': 'true'}
    check('keyConstraintImpl', params, make_ctx())
    check('keyConstraintImpl', params, make_ctx(spki=keys['p256']))
    with pytest.raises(errors.PolicyRejected):
        check('keyConstraintImpl', params, make_ctx(spki=keys['rsa1024']))
    with pytest.raises(errors.PolicyRejected):
        check('keyConstraintImpl', params, make_ctx(spki=keys['p384']))
    with pytest.raises(errors.ProfileSyntaxError):
        constraints.CONSTRAINTS['keyConstraintImpl'](
            dict(params, keyType='RSA'), 'set.1')
    with pytest.raises(errors.ProfileSyntaxError):
        constraints.CONSTRAINTS['keyConstraintImpl'](
            {'allowedKeys.FOO.1': 'true'}, 'set.1')


def test_key_constraint_missing_key(make_ctx):
    ctx = make_ctx()
    ctx.certinfo.public_key_info = None
    assert rejects('keyConstraintImpl', IPA_KEYS, ctx) == 'Key Not Found'


def test_signing_alg_constraint(make_ctx):
    params = {'signingAlgsAllowed': 'SHA256withRSA,SHA512withRSA'}
    ctx = make_ctx()
    ctx.certinfo.signature_algorithm = 'SHA256withRSA'
    check('signingAlgConstraintImpl', params, ctx)
    ctx.certinfo.signature_algorithm = 'SHA384withRSA'
    with pytest.raises(errors.PolicyRejected):
        check('signingAlgConstraintImpl', params, ctx)
    ctx.certinfo.signature_algorithm = None
    with pytest.raises(errors.PolicyRejected):
        check('signingAlgConstraintImpl', params, ctx)


def test_unique_key_constraint(make_ctx, golden):
    cert = sup.load_cert(golden, 'svc-web1')
    certs = _Certs([])
    repos = types.SimpleNamespace(certs=certs)
    check('uniqueKeyConstraintImpl', {}, make_ctx(repositories=repos))
    certs.records.append(_record(7, constants.CERT_STATUS_VALID, cert,
                                 not_after=NOW))
    message = rejects('uniqueKeyConstraintImpl', {},
                      make_ctx(repositories=repos))
    assert 'found existing cert with same key' in message
    # same key renewal of the same subject is allowed and sets origNotAfter
    subject = crypto_x509.load_der_x509_certificate(cert).subject
    ctx = make_ctx(repositories=repos, subject=names.name_to_dogtag_string(
        subject.public_bytes()))
    check('uniqueKeyConstraintImpl', {'allowSameKeyRenewal': 'true'}, ctx)
    assert ctx.request_ext.get('origNotAfter') == \
        str(clock_mod.to_epoch_ms(NOW))
    ctx = make_ctx(repositories=repos, subject='CN=other,O=IPA.TEST')
    assert 'subject name not match' in rejects(
        'uniqueKeyConstraintImpl', {'allowSameKeyRenewal': 'true'}, ctx)


# ---------------------------------------------------------------------------
# extensions
# ---------------------------------------------------------------------------

KU = Extension(constants.OID_KEY_USAGE, True, bytes.fromhex('030204f0'))
EKU = Extension(constants.OID_EXTENDED_KEY_USAGE, False, bytes.fromhex(
    '301406082b0601050507030106082b06010505070302'))
BC = Extension(constants.OID_BASIC_CONSTRAINTS, True,
               bytes.fromhex('30060101ff020100'))


def test_key_usage_constraint(make_ctx):
    ctx = make_ctx(extensions=[KU])
    check('keyUsageExtConstraintImpl',
          {'keyUsageCritical': 'true', 'keyUsageDigitalSignature': 'true',
           'keyUsageKeyCertSign': 'false', 'keyUsageCrlSign': '-'}, ctx)
    assert rejects('keyUsageExtConstraintImpl',
                   {'keyUsageKeyCertSign': 'true'}, ctx) == \
        'Key CertSign Not Matched true'
    assert rejects('keyUsageExtConstraintImpl',
                   {'keyUsageCritical': 'false'}, ctx) == \
        'Criticality Not Matched'
    assert rejects('keyUsageExtConstraintImpl', {}, make_ctx()) == \
        'Extension 2.5.29.15 Not Found'


def test_eku_constraint(make_ctx):
    ctx = make_ctx(extensions=[EKU])
    check('extendedKeyUsageExtConstraintImpl',
          {'exKeyUsageOIDs': '1.3.6.1.5.5.7.3.1,1.3.6.1.5.5.7.3.2,'
                             '1.3.6.1.5.5.7.3.4'}, ctx)
    assert rejects('extendedKeyUsageExtConstraintImpl',
                   {'exKeyUsageOIDs': '1.3.6.1.5.5.7.3.1'}, ctx) == \
        'OID 1.3.6.1.5.5.7.3.2 Not Matched'


def test_basic_constraints_constraint(make_ctx):
    ctx = make_ctx(extensions=[BC])
    check('basicConstraintsExtConstraintImpl',
          {'basicConstraintsCritical': 'true',
           'basicConstraintsIsCA': 'true',
           'basicConstraintsMinPathLen': '-1',
           'basicConstraintsMaxPathLen': '0'}, ctx)
    with pytest.raises(errors.PolicyRejected):
        check('basicConstraintsExtConstraintImpl',
              {'basicConstraintsIsCA': 'false'}, ctx)
    with pytest.raises(errors.PolicyRejected):
        check('basicConstraintsExtConstraintImpl',
              {'basicConstraintsMinPathLen': '1'}, ctx)


def test_extension_constraint(make_ctx):
    ctx = make_ctx(extensions=[KU])
    check('extensionConstraintImpl', {'extOID': '2.5.29.15',
                                      'extCritical': 'true'}, ctx)
    assert rejects('extensionConstraintImpl',
                   {'extOID': '2.5.29.15', 'extCritical': 'false'},
                   ctx) == 'Criticality Not Matched'
    assert rejects('extensionConstraintImpl', {'extOID': '1.2.3'},
                   ctx) == 'Extension 1.2.3 Not Found'


def test_ns_cert_type_constraint(make_ctx):
    value = der.encode_tlv(der.TAG_BIT_STRING, b'\x06\xc0')
    ctx = make_ctx(extensions=[Extension(constants.OID_NS_CERT_TYPE, False,
                                         value)])
    check('nsCertTypeExtConstraintImpl',
          {'nsCertSSLClient': 'true', 'nsCertSSLServer': 'true',
           'nsCertEmail': 'false'}, ctx)
    with pytest.raises(errors.PolicyRejected):
        check('nsCertTypeExtConstraintImpl', {'nsCertEmail': 'true'}, ctx)


def test_authz_realm_constraint(make_ctx):
    params = {'realmsAllowed': 'R1, R2'}
    check('authzRealmConstraintImpl', params, make_ctx(realm='R2'))
    assert rejects('authzRealmConstraintImpl', params,
                   make_ctx(realm='R3')) == \
        'Authorization realm not matched R3'
    assert rejects('authzRealmConstraintImpl', params, make_ctx()) == \
        'Authorization realm not matched null'


def test_no_constraint(make_ctx):
    check('noConstraintImpl', {}, make_ctx(subject=None))


def test_every_constraint_has_text():
    for cls in constraints.CONSTRAINTS.values():
        plugin = cls({}, 'set.1')
        assert isinstance(plugin.text(), str) and plugin.java_class
        for entry in plugin.config_entries():
            assert set(entry) == {'name', 'descriptor', 'value'}
