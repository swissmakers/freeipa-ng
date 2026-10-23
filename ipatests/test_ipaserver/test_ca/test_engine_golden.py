#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""The engine reproduces Dogtag 11.9 issuance byte for byte (W2-engine).

The oracle's host CA key (``GOLD/private-TEST-ONLY/ca-signing.p12``) and
the ``sub1`` LWCA key (unwrapped from the golden Custodia export) are put
on a SoftToken; the golden profiles and authority entries are stored in
the throwaway 389-ds. Every golden request is replayed through
:meth:`CertificateAuthority.enroll` (or ``issue_direct`` for the LWCA
creation) with the clock at Dogtag's issuance time and the serial
generator returning Dogtag's serial. RSA PKCS#1 v1.5 signatures are
deterministic, so the issued certificate must equal Dogtag's DER; the
request and certificate records are compared attribute by attribute.
"""

import datetime

import pytest

from cryptography import x509 as crypto_x509

from ipapython.dn import DN

from ipaserver.ca import codec, constants, custodia, engine
from ipaserver.ca.clock import FixedClock
from ipaserver.ca.lwca import AuthorityManager
from ipaserver.ca.storage.base import RawEntry
from ipaserver.ca.storage.requests import ExtData
from ipaserver.ca.token.softtoken import SoftToken
from ipaserver.ca.x509 import der

from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory)
from ipatests.test_ipaserver.test_ca.test_token_helpers import load_p12

pytestmark = pytest.mark.ldapserver

#: (golden request, Dogtag JVM zone)
REPLAYED = [
    ('enrollment-svc-web1', 'UTC'),
    ('enrollment-host-web1', 'UTC'),
    ('enrollment-user-alice', 'UTC'),
    ('enrollment-user-bob', 'UTC'),
    ('enrollment-sub1-web2', 'UTC'),
    ('enrollment-sub1-rev-cessation', 'UTC'),
    ('enrollment-rev-hold', 'UTC'),
    ('enrollment-web3-nodns', 'UTC'),
    ('enrollment-tzprobe7d-utc', 'UTC'),
    ('enrollment-tzprobe-zurich', 'Europe/Zurich'),
    ('enrollment-tzprobe7d-zurich', 'Europe/Zurich'),
    ('enrollment-acme', 'UTC'),
    ('enrollment-agent-approved-caServerCert', 'UTC'),
    ('enrollment-agent-approved-caSubsystemCert', 'UTC'),
]
#: request keys whose values are random or depend on the agent
#: certificate of the capture
RANDOM_KEYS = frozenset(('requestid',))
#: certificate record attributes compared with the oracle's record
CERT_ATTRS = ('serialno', 'notBefore', 'notAfter', 'duration',
              'subjectName', 'issuerName', 'version', 'algorithmId',
              'signingAlgorithmId', 'autoRenew', 'issuedBy',
              'userCertificate;binary', 'publicKeyData', 'objectClass')


def _golden_request(golden, name):
    dn, attrs = golden.ldif('requests/%s.ldif' % name)[0]
    return ExtData.from_ldap(RawEntry(dn, attrs)), attrs


def _golden_cert_record(golden, serial):
    wanted = DN(('cn', str(serial)), constants.CERT_REPOSITORY_DN)
    for dn, attrs in golden.ldif('ldif/o=ipaca.ldif'):
        if DN(dn) == wanted:
            return {k.lower(): v for k, v in attrs.items()}
    raise AssertionError('no golden record for %d' % serial)


@pytest.fixture(scope='module')
def oracle_keys():
    key, cert = load_p12('ca-signing.p12')
    return key, sup.der(cert)


@pytest.fixture
def make_env(ldap_server, ipaca_conn, ipaca_config_factory, golden,
             oracle_keys, monkeypatch):
    def make(zone, now):
        sup.load_profiles(ldap_server)
        sup.load_golden_authorities(ldap_server)
        key, cert_der = oracle_keys
        token = SoftToken.from_keys({
            constants.CA_SIGNING_NICKNAME: (key, cert_der)})
        payload = golden.json('custodia/ca_wrapped-sub1-aes128cbc.json')
        custodia.import_wrapped_key(
            token, constants.lwca_nickname(sup.SUB1_AID), payload)
        config = sup.make_config(ipaca_config_factory, timezone=zone)
        return sup.make_runtime(config, ipaca_conn, token, FixedClock(now))
    return make


def _ra_cert(golden):
    return sup.der(crypto_x509.load_pem_x509_certificate(
        golden.read_bytes('certs/ra-agent.pem')))


def _token(golden, stored):
    """The token Dogtag saw for a golden request."""
    mgr = stored.get('auth_token.authmgrinstname')
    if mgr == constants.AUTHMGR_PASSWD_USERDB:
        return sup.acme_token(
            auth_time=int(stored.get('auth_token.authtime')))
    if mgr is not None:
        return sup.agent_token(_ra_cert(golden), auth_time=int(
            stored.get('auth_token.authtime')))
    approver = stored.get('auth_token-authtime')
    if approver is not None:
        # the approving agent's certificate chain (SEQUENCE OF Certificate)
        chain = codec.extdata_bytes_decode(
            stored.get('auth_token')['sslclientcert'])
        (cert_der,) = der.split_sequence(chain)
        return sup.agent_token(cert_der, uid=stored.get('auth_token-uid'),
                               user_dn=stored.get('auth_token-userdn'),
                               auth_time=int(approver))
    raise AssertionError('no token in the golden request')


def _compare_request(golden_ext, golden_attrs, ldap_server, record):
    stored = sup.request_entry(ldap_server, record.request_id)
    assert sup.extdata_names(stored) == sup.extdata_names(golden_attrs)
    mine = record.ext
    for key, value in golden_ext.items():
        if key in RANDOM_KEYS:
            continue
        assert mine.get(key) == value, key
    assert record.request_type == golden_ext.get('requesttype')
    assert record.request_state == golden_ext.get('requeststatus')


def _compare_cert_record(golden, ldap_server, serial):
    expected = _golden_cert_record(golden, serial)
    stored = {k.lower(): v for k, v in
              sup.cert_entry(ldap_server, serial).items()}
    for name in CERT_ATTRS:
        assert sorted(stored.get(name.lower(), [])) == \
            sorted(expected.get(name.lower(), [])), name
    assert sorted(stored['extension']) == sorted(expected['extension'])
    assert sorted(v for v in stored['metainfo']
                  if v.startswith(b'profileId:')) == \
        sorted(v for v in expected['metainfo']
               if v.startswith(b'profileId:'))


@pytest.mark.parametrize('name,zone', REPLAYED,
                         ids=[r[0][len('enrollment-'):] for r in REPLAYED])
def test_reproduce_dogtag_certificate(golden, make_env, ldap_server,
                                      monkeypatch, name, zone):
    stored, attrs = _golden_request(golden, name)
    expected_der = stored.get_bytes('req_issued_cert')
    cert = crypto_x509.load_der_x509_certificate(expected_der)
    now = cert.not_valid_before_utc + datetime.timedelta(milliseconds=250)
    runtime = make_env(zone, now)
    monkeypatch.setattr(engine, 'new_serial_number',
                        lambda: cert.serial_number)
    inputs = {'cert_request_type': stored.get('cert_request_type'),
              'cert_request': stored.get('cert_request')}
    (result,) = runtime.ca.enroll(
        stored.get('profileid'), inputs, _token(golden, stored),
        authority_id=stored.get('req_authority_id'),
        remote_host=stored.get('profileremotehost') or '',
        remote_addr=stored.get('profileremoteaddr') or '')
    assert result.certificate is not None
    assert result.certificate.certificate == expected_der
    _compare_request(stored, attrs, ldap_server, result.request)
    _compare_cert_record(golden, ldap_server, cert.serial_number)


def test_reproduce_lwca_signing_certificate(golden, make_env, ldap_server,
                                            monkeypatch):
    """The LWCA creation request (``generateSigningCert``)."""
    stored, attrs = _golden_request(golden, 'enrollment-lwca-caCACert')
    expected_der = stored.get_bytes('req_issued_cert')
    assert expected_der == sup.der(crypto_x509.load_pem_x509_certificate(
        golden.read_bytes('certs/sub1-ca.pem')))
    cert = crypto_x509.load_der_x509_certificate(expected_der)
    runtime = make_env('UTC', cert.not_valid_before_utc +
                       datetime.timedelta(milliseconds=250))
    monkeypatch.setattr(engine, 'new_serial_number',
                        lambda: cert.serial_number)
    agent = sup.agent_token(_ra_cert(golden), auth_time=int(
        stored.get('auth_token.authtime')))
    record = runtime.ca.issue_direct(
        'caCACert', stored.get('cert_request'), authority_id=sup.HOST_AID,
        auth_token=AuthorityManager._agent_token(agent))
    assert record.certificate == expected_der
    request = runtime.ca.get_request(record.request_id)
    _compare_request(stored, attrs, ldap_server, request)
    _compare_cert_record(golden, ldap_server, cert.serial_number)


def test_golden_authorities(golden, make_env):
    """The golden authority entries and keys form ready authorities."""
    runtime = make_env('UTC', sup.NOW)
    manager = runtime.authorities
    host = manager.host_authority()
    assert host.authority_id == sup.HOST_AID and host.ready
    assert host.description == 'Host authority'
    sub1 = manager.get(sup.SUB1_AID)
    assert sub1.ready and sub1.enabled
    assert sub1.dn == 'CN=Sub One,O=IPA.TEST'
    assert sub1.issuer_dn == 'CN=Certificate Authority,O=IPA.TEST'
    # ``ipa ca-show --chain`` prints the root first
    assert sub1.chain == [sup.der(c) for c in reversed(
        crypto_x509.load_pem_x509_certificates(
            golden.read_bytes('certs/sub1-chain.pem')))]
    expected = golden.json('rest/authorities/05-get-sub1.json')
    body = expected['response']['body']
    assert sub1.serial == body['serial']
    assert sub1.parent_id == body['parentID']
    assert manager.get('host-authority') is host
    assert [a.authority_id for a in manager.list()] == [sup.HOST_AID,
                                                        sup.SUB1_AID]


@pytest.mark.oracle
def test_oracle_authorities_match(make_env):
    """ng reads the oracle's authority entries as Dogtag reports them.

    Needs ``IPA_NG_ORACLE=1`` and the oracle's RA credentials
    (``IPA_NG_ORACLE_RA_CERT``, ``IPA_NG_ORACLE_RA_KEY``,
    ``IPA_NG_ORACLE_CA_BUNDLE``); run with ``RUN_TESTS_PODMAN_ARGS=
    '--network ipang-test --add-host dogtag1.ipa.test:10.89.150.10 ...'``.
    """
    import os
    import requests
    names = ('IPA_NG_ORACLE_RA_CERT', 'IPA_NG_ORACLE_RA_KEY',
             'IPA_NG_ORACLE_CA_BUNDLE')
    paths = [os.environ.get(n) for n in names]
    if not all(paths) or not all(os.path.exists(p) for p in paths):
        pytest.skip('RA credentials of the oracle not available (%s)'
                    % ', '.join(names))
    base = os.environ.get('IPA_NG_ORACLE_URL', 'https://dogtag1.ipa.test')
    session = requests.Session()
    session.cert = (paths[0], paths[1])
    session.verify = paths[2]
    session.get(base + '/ca/v2/account/login', timeout=30).raise_for_status()
    manager = make_env('UTC', sup.NOW).authorities
    for aid in (sup.HOST_AID, sup.SUB1_AID):
        response = session.get(base + '/ca/v2/authorities/' + aid,
                               timeout=30)
        response.raise_for_status()
        data = response.json()
        mine = manager.get(aid)
        assert (mine.is_host, mine.authority_id, mine.dn, mine.issuer_dn,
                mine.serial, mine.enabled, mine.description,
                mine.parent_id) == \
            (data['isHostAuthority'], data['id'], data['dn'],
             data['issuerDN'], data['serial'], data['enabled'],
             data['description'], data.get('parentID'))
        response = session.get(base + '/ca/v2/authorities/%s/cert' % aid,
                               timeout=30)
        response.raise_for_status()
        assert response.content == mine.certificate
