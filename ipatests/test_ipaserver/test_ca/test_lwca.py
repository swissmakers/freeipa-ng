#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.lwca` (design 18.2).

LWCA lifecycle on the throwaway 389-ds: host authority entry, creation
(key in the token, ``caCACert`` issuance, Dogtag-compatible entry with
``authorityKeyHost``), enable/disable, deletion (revocation), renewal
inside the CA, renewal scheduling and key synchronisation between two
servers through the Custodia ``ca_wrapped`` format.
"""

import datetime
import hashlib
import uuid

import pytest

from cryptography import x509 as crypto_x509
from cryptography.x509 import ocsp as crypto_ocsp
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ipapython.dn import DN

from ipaserver.ca import constants, custodia, errors, lwca
from ipaserver.ca.clock import FixedClock
from ipaserver.ca.profile.context import SYSTEM_AUTH_TOKEN
from ipaserver.ca.token.softtoken import SoftToken
from ipaserver.ca.x509 import ocsp as x509_ocsp, verify

from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca.conftest import make_ca_certificate
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory, make_leaf_certificate)

pytestmark = pytest.mark.ldapserver

NOW = sup.NOW
HOST = 'CN=Certificate Authority,O=IPA.TEST'
SUB = 'CN=Sub One,O=IPA.TEST'


class Server:
    """One CA server: runtime, token and agent."""

    def __init__(self, runtime, ldap_server, keypair, ra_cert):
        self.runtime = runtime
        self.ldap_server = ldap_server
        self.keypair = keypair
        self.ra_cert = ra_cert
        self.manager = runtime.authorities
        self.token = runtime.token
        self.audit = runtime.test_audit

    def agent(self, groups=sup.RA_GROUPS):
        return sup.agent_token(self.ra_cert, groups=groups)


def _server(ldap_server, pool, config, keypair, clock=None, ensure=True):
    token = SoftToken.from_keys({
        constants.CA_SIGNING_NICKNAME: (keypair.private_key, keypair.der)})
    runtime = sup.make_runtime(config, pool, token,
                               clock or FixedClock(NOW))
    if ensure:
        runtime.authorities.ensure_host_authority_entry()
    ra_cert = make_leaf_certificate(keypair, subject='CN=IPA RA,O=IPA.TEST')
    return Server(runtime, ldap_server, keypair, ra_cert)


@pytest.fixture
def server(ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair):
    sup.load_profiles(ldap_server)
    return _server(ldap_server, ipaca_conn,
                   sup.make_config(ipaca_config_factory), ca_keypair)


def _entry(ldap_server, aid):
    return ldap_server.entry(DN(('cn', aid), constants.AUTHORITIES_DN))


def _golden_entry(golden, aid):
    wanted = DN(('cn', aid), constants.AUTHORITIES_DN)
    for dn, attrs in golden.ldif('ldif/o=ipaca.ldif'):
        if DN(dn) == wanted:
            return attrs
    raise AssertionError(aid)


_OPERATIONAL = frozenset(a.lower() for a in (
    'creatorsName', 'modifiersName', 'createTimestamp', 'modifyTimestamp',
    'nsUniqueId', 'parentid', 'entryid', 'entryUUID', 'entryusn',
    'dsEntryDN', 'entrydn'))


def _names(attrs):
    return {k.lower() for k in attrs} - _OPERATIONAL


def test_host_authority_entry(server, golden, ldap_server):
    host = server.manager.host_authority()
    assert host.is_host and host.ready and host.enabled
    assert host.authority_id is not None
    assert host.description == 'Host authority'
    assert host.dn == HOST and host.issuer_dn == HOST
    assert host.serial == server.keypair.certificate.serial_number
    assert host.chain == [server.keypair.der]
    assert host.parent_id is None
    entry = _entry(ldap_server, host.authority_id)
    assert _names(entry) == _names(_golden_entry(golden, sup.HOST_AID))
    assert entry['authorityKeyNickname'] == [b'caSigningCert cert-pki-ca']
    assert entry['description'] == [b'Host authority']
    assert 'authorityKeyHost' not in entry
    assert 'authoritySerial' not in entry
    record = server.manager.ensure_host_authority_entry()
    assert record.authority_id == host.authority_id
    assert server.manager.get('host-authority') is \
        server.manager.host_authority()
    info = host.info()
    assert info.is_host and info.subject == host.subject


def test_host_authority_without_entry(ldap_server, ipaca_conn,
                                      ipaca_config_factory, ca_keypair):
    srv = _server(ldap_server, ipaca_conn,
                  sup.make_config(ipaca_config_factory), ca_keypair,
                  ensure=False)
    host = srv.manager.host_authority()
    assert host.authority_id is None and host.ready
    assert srv.manager.list() == [host]
    record = srv.manager.ensure_host_authority_entry()
    assert record.authority_id is not None
    assert srv.manager.host_authority().authority_id == record.authority_id


def _create(server, dn=SUB, parent='host-authority', description=None):
    return server.manager.create(dn, parent,
                                 dn if description is None else description,
                                 server.agent())


def test_create_lwca(server, golden, ldap_server, make_csr):
    sub = _create(server)
    aid = sub.authority_id
    assert sub.ready and sub.enabled and not sub.is_host
    assert sub.dn == SUB and sub.issuer_dn == HOST
    assert sub.description == SUB
    host = server.manager.host_authority()
    assert sub.parent_id == host.authority_id
    assert sub.key_nickname == 'caSigningCert cert-pki-ca %s' % aid
    entry = _entry(ldap_server, aid)
    assert _names(entry) == _names(_golden_entry(golden, sup.SUB1_AID))
    assert entry['authorityKeyHost'] == [b'ca1.ipa.test:443']
    assert entry['authoritySerial'] == [str(sub.serial).encode()]
    assert entry['authorityParentID'] == [host.authority_id.encode()]
    assert entry['authorityParentDN'] == [HOST.encode()]
    assert entry['authorityEnabled'] == [b'TRUE']
    assert entry['authorityDN'] == [SUB.encode()]
    # key and certificate in the token
    cert_der = server.token.get_certificate(sub.key_nickname)
    assert cert_der == sub.certificate
    assert server.token.has_private_key(sub.key_nickname)
    verify.verify_certificate(cert_der, server.keypair.public_key)
    cert = crypto_x509.load_der_x509_certificate(cert_der)
    assert cert.extensions.get_extension_for_class(
        crypto_x509.BasicConstraints).value.ca
    # validity clamped to the parent (caValidityDefault)
    assert cert.not_valid_after_utc == \
        server.keypair.certificate.not_valid_after_utc
    assert isinstance(cert.public_key(), rsa.RSAPublicKey)
    assert cert.public_key().key_size == 2048
    assert sub.chain == [cert_der, server.keypair.der]
    # request record like Dogtag's generateSigningCert
    record = server.runtime.ca.get_certificate(sub.serial)
    assert record.issued_by == 'ipara'
    request = server.runtime.ca.get_request(record.request_id)
    stored = sup.request_entry(ldap_server, request.request_id)
    assert sup.extdata_names(stored) == sup.golden_extdata_names(
        golden, 'enrollment-lwca-caCACert')
    assert request.ext.get('auth_token.authmgrinstname') == \
        'certUserDBAuthMgr'
    assert request.ext.get('req_authority_id') == host.authority_id
    events = [r[0] for r in server.audit.records]
    assert 'KEY_GEN_ASYMMETRIC' in events and 'AUTHORITY_CONFIG' in events
    # lookups
    assert server.manager.get(aid).serial == sub.serial
    assert server.manager.get(aid.upper()).authority_id == aid
    assert [a.authority_id for a in server.manager.list()] == \
        [host.authority_id, aid]
    assert [a.authority_id for a in server.manager.list(
        parent_id=host.authority_id)] == [aid]
    assert [a.authority_id for a in server.manager.list(dn=SUB)] == [aid]
    assert [a.authority_id for a in server.manager.list(
        issuer_dn=HOST)] == [host.authority_id, aid]
    assert server.manager.list(authority_id=aid)[0].authority_id == aid
    assert server.manager.find_by_subject(sub.subject).authority_id == aid
    digest = hashlib.sha1(sub.subject).digest()
    assert server.manager.find_by_name_hash('sha1', digest) \
        .authority_id == aid
    digest = hashlib.sha256(sub.subject).digest()
    assert server.manager.find_by_name_hash(
        constants.OID_SHA256, digest).authority_id == aid
    assert server.manager.find_by_name_hash('sha1', b'x' * 20) is None
    with pytest.raises(errors.CAValueError):
        server.manager.find_by_name_hash('md4', digest)
    # issuance from the LWCA
    csr_der, _key = make_csr('CN=web2.ipa.test,O=IPA.TEST',
                             dns_names=('web2.ipa.test',))
    (result,) = server.runtime.ca.enroll(
        'caIPAserviceCert', {'cert_request_type': 'pkcs10',
                             'cert_request': sup.csr_pem(csr_der)},
        server.agent(), authority_id=aid)
    leaf = result.certificate
    assert leaf.issuer_name == SUB
    verify.verify_certificate(leaf.certificate, cert.public_key())
    assert server.runtime.ca.certificate_chain(leaf) == \
        [leaf.certificate, cert_der, server.keypair.der]
    assert result.request.ext.get('req_authority_id') == aid


def test_create_follows_parent_key(ldap_server, ipaca_conn,
                                   ipaca_config_factory,
                                   ca_keypair_factory):
    sup.load_profiles(ldap_server)
    keypair = ca_keypair_factory('ec', curve='secp384r1')
    srv = _server(ldap_server, ipaca_conn,
                  sup.make_config(ipaca_config_factory), keypair)
    sub = _create(srv)
    key = crypto_x509.load_der_x509_certificate(sub.certificate).public_key()
    assert isinstance(key, ec.EllipticCurvePublicKey)
    assert key.curve.name == 'secp384r1'
    child = _create(srv, dn='CN=Sub Child,O=IPA.TEST',
                    parent=sub.authority_id)
    assert child.parent_id == sub.authority_id
    assert child.chain == [child.certificate, sub.certificate, keypair.der]


def test_create_errors(server, ldap_server):
    agent = server.agent()
    cases = [
        (('CN=X,O=IPA.TEST', 'not-a-uuid'), errors.BadRequestException,
         'Bad Authority ID: not-a-uuid'),
        (('CN=X,O=IPA.TEST', '00000000-0000-0000-0000-000000000000'),
         errors.ResourceNotFoundException,
         'Parent CA "00000000-0000-0000-0000-000000000000" does not exist'),
        ((HOST, 'host-authority'), errors.ConflictingOperationException,
         "DN 'CN=Certificate Authority,O=IPA.TEST' is used by an existing "
         "authority"),
    ]
    for (dn, parent), exc, message in cases:
        with pytest.raises(exc) as e:
            server.manager.create(dn, parent, 'x', agent)
        assert e.value.message == message
    with pytest.raises(errors.BadRequestException):
        server.manager.create('bogus', None, 'x', agent)
    with pytest.raises(errors.BadRequestException):
        server.manager.create(42, None, 'x', agent)
    sub = _create(server)
    with pytest.raises(errors.ConflictingOperationException):
        _create(server, dn='cn=sub one, o=ipa.test')
    server.manager.modify(sub.authority_id, agent, enabled=False)
    with pytest.raises(errors.ConflictingOperationException) as e:
        _create(server, dn='CN=Sub Child,O=IPA.TEST',
                parent=sub.authority_id)
    assert e.value.message == 'Authority is disabled'


def test_create_rollback(server, ldap_server):
    """A failed issuance leaves no entry, key or certificate behind."""
    sup.set_profile_enabled(ldap_server, 'caCACert', False)
    server.runtime.profiles.invalidate()
    with pytest.raises(errors.BadRequestException):
        _create(server)
    assert len(server.manager.list()) == 1
    assert server.token.list_private_keys() == \
        [constants.CA_SIGNING_NICKNAME]
    assert [n for n, _d in server.token.list_certificates()] == \
        [constants.CA_SIGNING_NICKNAME]


def test_modify_enable_disable(server, make_csr):
    agent = server.agent()
    sub = _create(server)
    aid = sub.authority_id
    disabled = server.manager.modify(aid, agent, enabled=False)
    assert not disabled.enabled
    # Dogtag answers 200 for a repeated disable/enable
    assert not server.manager.modify(aid, agent, enabled=False).enabled
    csr_der, _key = make_csr('CN=web2.ipa.test,O=IPA.TEST')
    inputs = {'cert_request_type': 'pkcs10',
              'cert_request': sup.csr_pem(csr_der)}
    with pytest.raises(errors.ConflictingOperationException) as e:
        server.runtime.ca.enroll('caIPAserviceCert', inputs, agent,
                                 authority_id=aid)
    assert e.value.message == 'CA not enabled: %s' % aid
    assert server.manager.modify(aid, agent, enabled=True).enabled
    assert server.manager.modify(aid, agent, enabled=True).enabled
    changed = server.manager.modify(aid, agent, description='new text')
    assert changed.description == 'new text'
    removed = server.manager.modify(aid, agent, description='')
    assert removed.description is None
    host = server.manager.host_authority()
    with pytest.raises(errors.ForbiddenException) as e:
        server.manager.modify(host.authority_id, agent, enabled=False)
    assert e.value.message == 'Cannot disable the host CA'
    with pytest.raises(errors.BadRequestException) as e:
        server.manager.modify('host-authority', agent, enabled=False)
    assert e.value.message == 'Bad AuthorityID: host-authority'
    with pytest.raises(errors.ResourceNotFoundException) as e:
        server.manager.modify('00000000-0000-0000-0000-000000000001',
                              agent, enabled=False)
    assert e.value.message == \
        'CA "00000000-0000-0000-0000-000000000001" not found'
    with pytest.raises(errors.BadRequestException):
        server.manager.modify(aid, agent, enabled='yes')


def test_delete(server, ldap_server):
    agent = server.agent()
    sub = _create(server)
    aid = sub.authority_id
    child = _create(server, dn='CN=Sub Child,O=IPA.TEST', parent=aid)
    with pytest.raises(errors.ConflictingOperationException) as e:
        server.manager.delete(aid, agent)
    assert e.value.message == 'Must disable CA before deletion'
    host = server.manager.host_authority()
    with pytest.raises(errors.ForbiddenException) as e:
        server.manager.delete(host.authority_id, agent)
    assert e.value.message == 'Cannot delete the host CA'
    server.manager.modify(aid, agent, enabled=False)
    with pytest.raises(errors.ConflictingOperationException) as e:
        server.manager.delete(aid, agent)
    assert e.value.message == lwca.MSG_NOT_LEAF
    server.manager.modify(child.authority_id, agent, enabled=False)
    server.manager.delete(child.authority_id, agent)
    server.manager.delete(aid, agent)
    record = server.runtime.ca.get_certificate(sub.serial)
    assert record.status == constants.CERT_STATUS_REVOKED
    assert record.revocation_reason == 0
    assert _entry(ldap_server, aid) is None
    assert not server.token.has_private_key(sub.key_nickname)
    with pytest.raises(errors.KeyNotFound):
        server.token.get_certificate(sub.key_nickname)
    for action in (server.manager.get, ):
        with pytest.raises(errors.ResourceNotFoundException) as e:
            action(aid)
        assert e.value.message == 'CA "%s" not found' % aid
    with pytest.raises(errors.ResourceNotFoundException):
        server.manager.delete(aid, agent)


def test_renew(server, ldap_server):
    agent = server.agent()
    sub = _create(server)
    aid = sub.authority_id
    server.runtime.clock.advance(days=10)
    renewed = server.manager.renew(aid, agent)
    assert renewed.serial != sub.serial
    old = crypto_x509.load_der_x509_certificate(sub.certificate)
    new = crypto_x509.load_der_x509_certificate(renewed.certificate)
    assert new.public_key().public_numbers() == \
        old.public_key().public_numbers()
    assert new.subject == old.subject
    assert new.not_valid_before_utc > old.not_valid_before_utc
    assert new.not_valid_after_utc == old.not_valid_after_utc  # clamped
    assert server.token.get_certificate(sub.key_nickname) == \
        renewed.certificate
    entry = _entry(ldap_server, aid)
    assert entry['authoritySerial'] == [str(renewed.serial).encode()]
    old_record = server.runtime.ca.get_certificate(sub.serial)
    assert old_record.auto_renew == constants.AUTO_RENEW_DONE
    new_record = server.runtime.ca.get_certificate(renewed.serial)
    assert new_record.meta_info['oldCertSerialNo'] == str(sub.serial)
    request = server.runtime.ca.get_request(new_record.request_id)
    assert request.request_type == 'renewal'
    assert request.ext.get('profileid') == 'caCACert'
    # without caManualRenewal a caCACert request of the same key is used
    sup.set_profile_enabled(ldap_server, 'caManualRenewal', False)
    server.runtime.profiles.invalidate()
    again = server.manager.renew(aid, SYSTEM_AUTH_TOKEN)
    third = server.runtime.ca.get_certificate(again.serial)
    assert third.issued_by == 'system'
    assert server.runtime.ca.get_request(third.request_id).request_type \
        == 'enrollment'
    assert server.runtime.ca.get_certificate(renewed.serial).auto_renew \
        == constants.AUTO_RENEW_DONE
    with pytest.raises(errors.BadRequestException):
        server.manager.renew(server.manager.host_authority().authority_id,
                             agent)
    with pytest.raises(errors.BadRequestException):
        server.manager.renew('host-authority', agent)


def test_renewals_due(ldap_server, ipaca_conn, ipaca_config_factory,
                      ca_keypair_factory):
    """After a host CA renewal the clamped LWCA becomes renewable."""
    sup.load_profiles(ldap_server)
    keypair = ca_keypair_factory(days=730)
    srv = _server(ldap_server, ipaca_conn,
                  sup.make_config(ipaca_config_factory), keypair)
    sub = _create(srv)
    near_end = keypair.certificate.not_valid_after_utc - \
        datetime.timedelta(days=10)
    assert srv.manager.renewals_due(now=NOW) == []
    # clamped to the parent: renewing gains nothing
    assert srv.manager.renewals_due(now=near_end) == []
    renewed_host = make_ca_certificate(
        keypair.private_key, HOST,
        serial=keypair.certificate.serial_number + 1,
        not_before=NOW, days=7305)
    srv.token.import_certificate(constants.CA_SIGNING_NICKNAME,
                                 sup.der(renewed_host))
    srv.manager.invalidate()
    assert srv.manager.renewals_due(now=near_end) == [sub.authority_id]
    srv.runtime.clock.set(near_end)
    renewed = srv.manager.renew(sub.authority_id, SYSTEM_AUTH_TOKEN)
    assert renewed.not_after == renewed_host.not_valid_after_utc
    assert srv.manager.renewals_due(now=near_end) == []


def test_is_lwca_renewer(server, ldap_server):
    assert not server.manager.is_lwca_renewer()
    sup.add_master(ldap_server, 'ca0.ipa.test', flags=('enabledService',))
    sup.add_master(ldap_server, 'ca1.ipa.test',
                   flags=('enabledService', 'ngCA'))
    # renewal master is a Dogtag server: smallest ng fqdn renews
    with ldap_server.admin() as conn:
        import ldap
        conn.modify_s('cn=CA,cn=ca0.ipa.test,cn=masters,cn=ipa,cn=etc,'
                      'dc=ipa,dc=test',
                      [(ldap.MOD_ADD, 'ipaConfigString',
                        [b'caRenewalMaster'])])
    assert server.manager.is_lwca_renewer()
    sup.add_master(ldap_server, 'ca00.ipa.test',
                   flags=('hiddenService', 'ngCA'))
    assert not server.manager.is_lwca_renewer()


class FakeKeyClient:
    """Routes Custodia fetches to another server's token."""

    def __init__(self, servers, fail=False):
        self.servers = servers
        self.calls = []
        self.fail = fail

    def fetch_wrapped_key(self, server, nickname):
        self.calls.append((server, nickname))
        if self.fail:
            raise errors.CustodiaError('connection refused')
        token = self.servers[server]
        return custodia.export_wrapped_key(token, nickname,
                                           constants.OID_AES128_CBC)


def test_lookup_finds_an_authority_created_after_the_snapshot(
        ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair):
    """ca-add creates the authority in one mod_wsgi process and reads it
    back in another; that one loaded its snapshot (the authority list of
    ca-add) less than MISS_RELOAD_INTERVAL earlier."""
    sup.load_profiles(ldap_server)
    config = sup.make_config(ipaca_config_factory)
    a = _server(ldap_server, ipaca_conn, config, ca_keypair)
    b = _server(ldap_server, ipaca_conn, config, ca_keypair, ensure=False)
    assert len(b.manager.list()) == 1
    sub = _create(a)
    assert b.manager.get(sub.authority_id).dn == SUB
    # an unknown id within the interval stays a miss without a reload
    loaded = b.manager._loaded_at
    with pytest.raises(errors.ResourceNotFoundException):
        b.manager.get(str(uuid.uuid4()))
    assert b.manager._loaded_at == loaded


def _two_processes(ldap_server, ipaca_conn, ipaca_config_factory,
                   ca_keypair):
    """Two mod_wsgi processes of one server: one LDAP, separate caches."""
    sup.load_profiles(ldap_server)
    config = sup.make_config(ipaca_config_factory)
    a = _server(ldap_server, ipaca_conn, config, ca_keypair)
    b = _server(ldap_server, ipaca_conn, config, ca_keypair, ensure=False)
    sub = _create(a)
    # B holds a snapshot with the new (enabled) authority
    assert b.manager.get(sub.authority_id).enabled
    assert b.manager._cache.ttl >= 10
    return a, b, sub


def test_disable_in_one_process_delete_in_another(
        ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair):
    """ca-disable handled by one process, ca-del right after by the other
    (T1-F1): the deletion sees the stored authorityEnabled."""
    a, b, sub = _two_processes(ldap_server, ipaca_conn,
                               ipaca_config_factory, ca_keypair)
    aid = sub.authority_id
    assert not a.manager.modify(aid, a.agent(), enabled=False).enabled
    assert not b.manager.get(aid).enabled
    assert not [x.enabled for x in b.manager.list(authority_id=aid)][0]
    b.manager.delete(aid, b.agent())
    assert _entry(ldap_server, aid) is None
    # and A, whose snapshot still lists it, reports it gone at once
    with pytest.raises(errors.ResourceNotFoundException):
        a.manager.get(aid)
    assert [x.authority_id for x in a.manager.list()] == \
        [a.manager.host_authority().authority_id]


def test_disabled_in_one_process_refuses_issuance_in_another(
        ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair,
        make_csr):
    a, b, sub = _two_processes(ldap_server, ipaca_conn,
                               ipaca_config_factory, ca_keypair)
    aid = sub.authority_id
    a.manager.modify(aid, a.agent(), enabled=False)
    csr_der, _key = make_csr('CN=web3.ipa.test,O=IPA.TEST')
    inputs = {'cert_request_type': 'pkcs10',
              'cert_request': sup.csr_pem(csr_der)}
    with pytest.raises(errors.ConflictingOperationException) as e:
        b.runtime.ca.enroll('caIPAserviceCert', inputs, b.agent(),
                            authority_id=aid)
    assert e.value.message == 'CA not enabled: %s' % aid
    # enabled again through B: A (which holds the key) issues at once
    b.manager.modify(aid, b.agent(), enabled=True)
    (result,) = a.runtime.ca.enroll('caIPAserviceCert', inputs, a.agent(),
                                    authority_id=aid)
    assert result.certificate is not None


def test_toggles_through_alternating_processes_reach_ldap(
        ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair):
    """ca-disable/ca-enable must never be dropped as a no-op because the
    handling process cached the opposite state (T7-F1)."""
    a, b, sub = _two_processes(ldap_server, ipaca_conn,
                               ipaca_config_factory, ca_keypair)
    aid = sub.authority_id
    # both processes hold the authority as enabled
    assert a.manager.get(aid).enabled and b.manager.get(aid).enabled
    managers = (a, b)
    for i in range(6):
        srv = managers[i % 2]
        enabled = bool(i % 2)
        assert srv.manager.modify(aid, srv.agent(),
                                  enabled=enabled).enabled is enabled
        assert _entry(ldap_server, aid)['authorityEnabled'] == \
            [b'TRUE' if enabled else b'FALSE']
        other = managers[(i + 1) % 2]
        assert other.manager.get(aid).enabled is enabled
    a.manager.modify(aid, a.agent(), description='changed by A')
    assert b.manager.get(aid).description == 'changed by A'
    b.manager.modify(aid, b.agent(), description='')
    assert a.manager.get(aid).description is None
    assert 'description' not in _entry(ldap_server, aid)


def test_subject_lookups_see_other_processes(
        ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair):
    """find_by_subject/find_by_name_hash (OCSP dispatch, agent issuer
    check, certificate chains) report the stored state (T1-R3-01
    review)."""
    a, b, sub = _two_processes(ldap_server, ipaca_conn,
                               ipaca_config_factory, ca_keypair)
    aid = sub.authority_id
    digest = hashlib.sha1(sub.subject).digest()
    assert a.manager.find_by_subject(sub.subject).enabled
    assert a.manager.find_by_name_hash('sha1', digest).enabled
    b.manager.modify(aid, b.agent(), enabled=False)
    assert not a.manager.find_by_subject(sub.subject).enabled
    assert not a.manager.find_by_name_hash('sha1', digest).enabled
    b.manager.delete(aid, b.agent())
    assert a.manager.find_by_subject(sub.subject) is None
    assert a.manager.find_by_name_hash('sha1', digest) is None
    host = a.manager.host_authority()
    assert a.manager.find_by_subject(host.subject) is host


def test_ocsp_refuses_for_authority_disabled_elsewhere(
        ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair,
        make_csr):
    """ca-disable through B: A, which holds the LWCA key, stops answering
    OCSP for it at once and answers again after ca-enable."""
    a, b, sub = _two_processes(ldap_server, ipaca_conn,
                               ipaca_config_factory, ca_keypair)
    aid = sub.authority_id
    csr_der, _key = make_csr('CN=web4.ipa.test,O=IPA.TEST',
                             dns_names=('web4.ipa.test',))
    inputs = {'cert_request_type': 'pkcs10',
              'cert_request': sup.csr_pem(csr_der)}
    (result,) = a.runtime.ca.enroll('caIPAserviceCert', inputs, a.agent(),
                                    authority_id=aid)
    request = x509_ocsp.build_request([x509_ocsp.make_cert_id(
        sub.certificate, result.certificate.serial, 'sha1')])
    successful = crypto_ocsp.OCSPResponseStatus.SUCCESSFUL

    def status():
        return crypto_ocsp.load_der_ocsp_response(
            a.runtime.ocsp.respond(request)).response_status

    assert status() == successful
    b.manager.modify(aid, b.agent(), enabled=False)
    assert status() == crypto_ocsp.OCSPResponseStatus.INTERNAL_ERROR
    b.manager.modify(aid, b.agent(), enabled=True)
    assert status() == successful


def test_lookup_hit_costs_one_base_read(server, monkeypatch):
    """A validated hit reuses the snapshot (no token reload)."""
    sub = _create(server)
    server.manager.get(sub.authority_id)
    loads = []
    original = server.manager._load_state
    monkeypatch.setattr(server.manager, '_load_state',
                        lambda: loads.append(1) or original())
    for _i in range(3):
        assert server.manager.get(sub.authority_id).ready
    assert server.manager.list()
    assert loads == []


def test_sync_keys_between_servers(ldap_server, ipaca_conn,
                                   ipaca_config_factory, ca_keypair,
                                   make_csr):
    sup.load_profiles(ldap_server)
    a = _server(ldap_server, ipaca_conn,
                sup.make_config(ipaca_config_factory), ca_keypair)
    config_b = sup.make_config(ipaca_config_factory,
                               **{'global': {'host': 'ca2.ipa.test'}})
    clock_b = FixedClock(NOW)
    b = _server(ldap_server, ipaca_conn, config_b, ca_keypair,
                clock=clock_b)
    sub = _create(a)
    aid = sub.authority_id
    b.manager.invalidate()
    seen = b.manager.get(aid)
    assert not seen.ready and seen.certificate == sub.certificate
    with pytest.raises(errors.ServiceUnavailableException):
        b.runtime.ca.enroll('caIPAserviceCert', {}, b.agent(),
                            authority_id=aid)
    # retrieval failure: back-off, no immediate retry
    failing = FakeKeyClient({}, fail=True)
    b.manager.key_client = failing
    assert b.manager.sync_keys()['failed'] == [aid]
    assert b.manager.sync_keys()['failed'] == []
    assert len(failing.calls) == 1
    b.manager._retry.clear()
    client = FakeKeyClient({'ca1.ipa.test': a.token})
    b.manager.key_client = client
    result = b.manager.sync_keys()
    assert result == {'imported': [aid], 'failed': [], 'certs_updated': [],
                      'removed': []}
    assert client.calls == [('ca1.ipa.test', sub.key_nickname)]
    assert _entry(ldap_server, aid)['authorityKeyHost'] == \
        [b'ca1.ipa.test:443', b'ca2.ipa.test:443']
    assert b.manager.get(aid).ready
    imports = b.audit.events('SECURITY_DATA_IMPORT_KEY')
    assert imports and imports[0][4]['Source'] == 'ca1.ipa.test'
    csr_der, _key = make_csr('CN=web9.ipa.test,O=IPA.TEST')
    (result,) = b.runtime.ca.enroll(
        'caIPAserviceCert', {'cert_request_type': 'pkcs10',
                             'cert_request': sup.csr_pem(csr_der)},
        b.agent(), authority_id=aid)
    verify.verify_certificate(result.certificate.certificate,
                              crypto_x509.load_der_x509_certificate(
                                  sub.certificate).public_key())
    assert b.manager.sync_keys() == {'imported': [], 'failed': [],
                                     'certs_updated': [], 'removed': []}
    # renewal on A reaches B through authoritySerial
    renewed = a.manager.renew(aid, a.agent())
    result = b.manager.sync_keys()
    assert result['certs_updated'] == [aid]
    assert b.token.get_certificate(sub.key_nickname) == renewed.certificate
    assert b.manager.get(aid).serial == renewed.serial
    # deletion on A: B removes its copy after the grace period
    a.manager.modify(aid, a.agent(), enabled=False)
    a.manager.delete(aid, a.agent())
    assert b.manager.sync_keys()['removed'] == []
    assert b.token.has_private_key(sub.key_nickname)
    clock_b.advance(minutes=11)
    assert b.manager.sync_keys()['removed'] == [aid]
    assert not b.token.has_private_key(sub.key_nickname)
    assert b.audit.events('KEY_STATUS_CHANGE')


def test_lwca_lifecycle_on_nss(ldap_server, ipaca_conn, ipaca_config_factory,
                               make_csr):
    """Create, use, renew, export and delete an LWCA on the NSS softoken
    (PKCS#11) with the oracle's host CA key."""
    from ipaserver.ca.token import nss
    from ipatests.test_ipaserver.test_ca.test_token_helpers import (
        load_p12, make_nss_config, read_golden)
    sup.load_profiles(ldap_server)
    config = make_nss_config(lambda overrides=None: sup.make_config(
        ipaca_config_factory))
    nss.import_pkcs12(config.paths.token_dir,
                      read_golden('private-TEST-ONLY', 'ca-signing.p12'),
                      'Secret123', config.paths.password_file)
    token = nss.NSSSoftToken(config)
    try:
        runtime = sup.make_runtime(config, ipaca_conn, token,
                                   FixedClock(NOW))
        manager = runtime.authorities
        manager.ensure_host_authority_entry()
        host_key, host_cert = load_p12('ca-signing.p12')
        agent = sup.agent_token(sup.der(host_cert))
        sub = manager.create(SUB, None, SUB, agent)
        assert sub.ready
        key = token.get_private_key(sub.key_nickname)
        assert key.key_type == 'RSA' and key.key_size == 3072
        verify.verify_certificate(sub.certificate, host_cert.public_key())
        csr_der, _key = make_csr('CN=web5.ipa.test,O=IPA.TEST',
                                 dns_names=('web5.ipa.test',))
        (result,) = runtime.ca.enroll(
            'caIPAserviceCert', {'cert_request_type': 'pkcs10',
                                 'cert_request': sup.csr_pem(csr_der)},
            agent, authority_id=sub.authority_id)
        sub_cert = crypto_x509.load_der_x509_certificate(sub.certificate)
        verify.verify_certificate(result.certificate.certificate,
                                  sub_cert.public_key())
        renewed = manager.renew(sub.authority_id, agent)
        assert token.get_certificate(sub.key_nickname) == \
            renewed.certificate
        # a Dogtag peer (or another ng server) can fetch the key
        payload = custodia.export_wrapped_key(token, sub.key_nickname,
                                              constants.OID_AES128_CBC)
        peer = SoftToken.from_keys({constants.CA_SIGNING_NICKNAME: (
            host_key, sup.der(host_cert))})
        custodia.import_wrapped_key(peer, sub.key_nickname, payload)
        assert peer.get_certificate(sub.key_nickname) == renewed.certificate
        manager.modify(sub.authority_id, agent, enabled=False)
        manager.delete(sub.authority_id, agent)
        assert not token.has_private_key(sub.key_nickname)
        assert token.list_private_keys() == [constants.CA_SIGNING_NICKNAME]
    finally:
        token.close()
