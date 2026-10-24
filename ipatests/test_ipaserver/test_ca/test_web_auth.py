#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Agent authentication of the web layer (design 10.2, D-CA-14/23/31).

The client certificate comes only from ``SSL_CLIENT_CERT`` with
``SSL_CLIENT_VERIFY=SUCCESS``; it must be byte-identical to the
``userCertificate`` of exactly one user, and its own certificate record
must exist in this CA with status ``VALID`` on every request. Negative
tests cover a certificate with the agent's subject (and even its serial
and issuer), revoked/held/unknown/expired/foreign agent certificates,
disabled users, missing groups and forged headers.
"""

import datetime

import ldap
import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.web import auth as auth_mod

from ipatests.test_ipaserver.test_ca import conftest
from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca import test_web_support as web
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory, make_leaf_certificate)

pytestmark = pytest.mark.ldapserver

UTC = datetime.timezone.utc
FORBIDDEN = 'com.netscape.certsrv.base.ForbiddenException'
AGENT_PATH = '/ca/v2/agent/certs/0x1f'
LOGIN = '/ca/v2/account/login'


@pytest.fixture
def env(ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair):
    config = sup.make_config(ipaca_config_factory)
    return web.make_web_env(ldap_server, ipaca_conn, config, ca_keypair)


def _auth_failures(env):
    return [r for r in env.audit.events('AUTH') if r[2] == 'Failure']


def assert_unauthorized(response):
    assert response.status == 401, response
    assert response.content_type == 'text/plain'
    assert response.body == b'Unauthorized'


def assert_forbidden(response):
    web.assert_error(response, 403, FORBIDDEN, 'Authorization Error')


def test_agent_success_and_audit(env):
    response = env.call('GET', LOGIN)
    assert response.status == 200
    success = [r for r in env.audit.events('AUTH') if r[2] == 'Success']
    assert success
    event, subject, outcome, severity, attrs = success[-1]
    assert subject == 'ipara'
    agent = crypto_x509.load_der_x509_certificate(env.agent_der)
    assert attrs == {'AuthMgr': 'certUserDBAuthMgr',
                     'CertSerialNum': '0x%x' % agent.serial_number,
                     'Route': 'ca-v2 login',
                     'ClientAddress': web.CLIENT_ADDR}


@pytest.mark.parametrize('verify', ['NONE', 'GENEROUS', 'FAILED:certificate '
                                    'has expired', 'success', ''])
def test_unverified_certificate(env, verify):
    response = env.call('GET', LOGIN, verify=verify)
    assert_unauthorized(response)
    assert _auth_failures(env)[-1][4]['Reason'] == \
        'no verified client certificate'


def test_no_certificate(env):
    assert_unauthorized(env.call('GET', LOGIN, cert=None))
    assert_unauthorized(env.call('GET', '/kra/v2/agent/keys', cert=None))
    golden = web.golden_exchange('certs/26-agent-get-anonymous.json')
    response = env.call('GET', AGENT_PATH, cert=None)
    assert response.status == golden['response']['status']
    assert_unauthorized(response)


def test_forged_headers_ignored(env):
    """httpd turns client headers into ``HTTP_*`` keys only (design 9.9)."""
    headers = {'SSL-Client-Cert': web.der_to_pem(env.agent_der),
               'SSL-Client-Verify': 'SUCCESS',
               'X-SSL-Client-Cert': web.der_to_pem(env.agent_der)}
    assert_unauthorized(env.call('GET', LOGIN, cert=None, headers=headers))
    # an explicit environ entry without verification is ignored too
    response = env.call('GET', LOGIN, cert=None, environ_extra={
        'SSL_CLIENT_CERT': web.der_to_pem(env.agent_der),
        'SSL_CLIENT_VERIFY': 'NONE'})
    assert_unauthorized(response)


def test_same_subject_other_key(env):
    """A certificate with the agent's subject is not the agent (G2/G15)."""
    other = env.add_agent_certificate(subject=web.AGENT_SUBJECT,
                                      key=web.rsa_key(7))
    assert_unauthorized(env.call('GET', LOGIN, cert=other))


def test_same_serial_subject_and_issuer_other_key(env):
    """Even with serial, issuer and subject equal (identical
    ``description``) only the exact DER maps."""
    agent = crypto_x509.load_der_x509_certificate(env.agent_der)
    twin = make_leaf_certificate(env.keypair, subject=web.AGENT_SUBJECT,
                                 serial=agent.serial_number,
                                 key=web.rsa_key(8))
    assert twin != env.agent_der
    from ipaserver.ca.storage.users import certificate_description
    assert certificate_description(twin) == \
        certificate_description(env.agent_der)
    assert_unauthorized(env.call('GET', LOGIN, cert=twin))
    assert _auth_failures(env)[-1][4]['Reason'] == \
        'certificate maps to no ca user'


@pytest.mark.parametrize('reason', ['Key_Compromise', 'Certificate_Hold'])
def test_revoked_agent_certificate(env, reason):
    """Revocation is effective at once, although the DER -> user mapping
    is cached (the status is read on every request)."""
    assert env.call('GET', LOGIN).status == 200
    agent = crypto_x509.load_der_x509_certificate(env.agent_der)
    env.runtime.ca.revoke_certificate(agent.serial_number, reason,
                                      'admin')
    assert_forbidden(env.call('GET', LOGIN))
    assert_forbidden(env.call('GET', '/kra/v2/agent/keys'))
    failure = _auth_failures(env)[-1]
    assert failure[1] == 'ipakra'
    assert failure[4]['Reason'] == 'certificate status is REVOKED'
    if reason == 'Certificate_Hold':
        env.runtime.ca.unrevoke_certificate(agent.serial_number, 'admin')
        assert env.call('GET', LOGIN).status == 200


def test_agent_certificate_without_record(env):
    cert_der = env.add_agent_certificate(subject='CN=agent3,O=IPA.TEST',
                                         key=web.rsa_key(9), record=False)
    users = env.runtime.repositories.users
    user = users.add_user('agent3', constants.USER_TYPE_AGENT,
                          cert_der=cert_der)
    users.add_member(constants.GROUP_CERT_MANAGER_AGENTS, user.dn)
    assert_forbidden(env.call('GET', LOGIN, cert=cert_der))
    assert _auth_failures(env)[-1][4]['Reason'] == \
        'certificate is unknown to this CA'


def test_expired_agent_certificate(env):
    old = datetime.datetime(2024, 1, 1, tzinfo=UTC)
    cert_der = env.add_agent_certificate(subject='CN=agent4,O=IPA.TEST',
                                         key=web.rsa_key(9), days=30,
                                         not_before=old)
    users = env.runtime.repositories.users
    user = users.add_user('agent4', constants.USER_TYPE_AGENT,
                          cert_der=cert_der)
    users.add_member(constants.GROUP_CERT_MANAGER_AGENTS, user.dn)
    assert_forbidden(env.call('GET', LOGIN, cert=cert_der))


def test_foreign_issuer(env, ca_keypair_factory):
    """An agent certificate from a CA that is not one of ours (D-CA-14),
    even with a record and a mapped user."""
    other_ca = ca_keypair_factory(key_type='ec', subject='CN=Other CA,'
                                  'O=EXAMPLE')
    cert_der = make_leaf_certificate(other_ca, subject='CN=agent5,O=IPA.TEST',
                                     key=web.rsa_key(9))
    env.runtime.repositories.certs.add(cert_der, 'system', None, None)
    users = env.runtime.repositories.users
    user = users.add_user('agent5', constants.USER_TYPE_AGENT,
                          cert_der=cert_der)
    users.add_member(constants.GROUP_CERT_MANAGER_AGENTS, user.dn)
    assert_forbidden(env.call('GET', LOGIN, cert=cert_der))
    assert _auth_failures(env)[-1][4]['Reason'] == \
        'issuer is not an authority of this CA'


def test_forged_issuer_signature(env, ca_keypair_factory):
    """Issuer name of our CA, signed by another key: refused even when a
    user holds it and a record exists (defence in depth)."""
    forger = ca_keypair_factory(key_type='ec',
                                subject=conftest.TEST_CA_SUBJECT)
    cert = crypto_x509.load_der_x509_certificate(make_leaf_certificate(
        forger, subject='CN=agent6,O=IPA.TEST', key=web.rsa_key(9)))
    cert_der = web.der(cert)
    env.runtime.repositories.certs.add(cert_der, 'system', None, None)
    users = env.runtime.repositories.users
    user = users.add_user('agent6', constants.USER_TYPE_AGENT,
                          cert_der=cert_der)
    users.add_member(constants.GROUP_CERT_MANAGER_AGENTS, user.dn)
    assert_forbidden(env.call('GET', LOGIN, cert=cert_der))
    assert _auth_failures(env)[-1][4]['Reason'] == \
        'certificate is not signed by its issuing authority'


def test_disabled_user(env, ldap_server):
    with ldap_server.admin() as conn:
        conn.modify_s(str(constants.RA_AGENT_DN),
                      [(ldap.MOD_REPLACE, 'userstate', [b'0'])])
    assert_unauthorized(env.call('GET', LOGIN))


def test_missing_group(env):
    cert_der = env.add_agent_certificate(subject='CN=agent7,O=IPA.TEST',
                                         key=web.rsa_key(9))
    users = env.runtime.repositories.users
    user = users.add_user('agent7', constants.USER_TYPE_AGENT,
                          cert_der=cert_der)
    # mapped, but no agent group at all
    assert_forbidden(env.call('GET', LOGIN, cert=cert_der))
    authz = env.audit.events('AUTHZ')[-1]
    assert authz[1] == 'agent7' and authz[2] == 'Failure'
    assert 'Certificate Manager Agents' in authz[4]['RequiredGroups']
    users.add_member(constants.GROUP_REGISTRATION_MANAGER_AGENTS, user.dn)
    auth = env.app._components.authenticator
    auth.invalidate()
    assert env.call('GET', LOGIN, cert=cert_der).status == 200
    assert env.call('GET', '/ca/v2/certs/0x1f', cert=cert_der).status == 404
    # Certificate Manager Agents only
    assert_forbidden(env.call('GET', AGENT_PATH, cert=cert_der))
    assert_forbidden(env.call('DELETE', '/ca/v2/profiles/x', cert=cert_der))
    # ACME administration requires an ACME administrator
    assert_forbidden(env.call('POST', '/acme/disable', cert=cert_der))
    # the CA user is no KRA agent
    assert_unauthorized(env.call('GET', '/kra/v2/agent/keys', cert=cert_der))


def test_ambiguous_mapping(env):
    users = env.runtime.repositories.users
    user = users.add_user('twin', constants.USER_TYPE_AGENT,
                          cert_der=env.agent_der)
    users.add_member(constants.GROUP_CERT_MANAGER_AGENTS, user.dn)
    assert_unauthorized(env.call('GET', LOGIN))


def test_kra_requires_kra_user(ldap_server, ipaca_conn, ipaca_config_factory,
                               ca_keypair):
    config = sup.make_config(ipaca_config_factory)
    env = web.make_web_env(ldap_server, ipaca_conn, config, ca_keypair,
                           agent=False)
    web.add_agent(env.runtime, env.agent_der, kra=False)
    assert env.call('GET', LOGIN).status == 200
    assert_unauthorized(env.call('GET', '/kra/v2/account/login'))
    assert_unauthorized(env.call('GET', '/kra/rest/agent/keys'))


def test_mapping_cache(ldap_server, ipaca_conn, ipaca_config_factory,
                       ca_keypair):
    """Group changes take effect after ``[ca] agent_cache_ttl`` (0: at
    once); the certificate status never depends on the cache."""
    config = sup.make_config(ipaca_config_factory,
                             ca={'agent_cache_ttl': '0'})
    env = web.make_web_env(ldap_server, ipaca_conn, config, ca_keypair)
    assert env.call('GET', AGENT_PATH).status == 404
    env.runtime.repositories.users.remove_member(
        constants.GROUP_CERT_MANAGER_AGENTS, constants.RA_AGENT_DN)
    assert_forbidden(env.call('GET', AGENT_PATH))
    assert env.call('GET', LOGIN).status == 200


def test_mapping_cache_ttl(ldap_server, ipaca_conn, ipaca_config_factory,
                           ca_keypair):
    """An operator-set ``agent_cache_ttl`` delays group changes."""
    config = sup.make_config(ipaca_config_factory,
                             ca={'agent_cache_ttl': '30'})
    env = web.make_web_env(ldap_server, ipaca_conn, config, ca_keypair)
    assert env.call('GET', AGENT_PATH).status == 404
    env.runtime.repositories.users.remove_member(
        constants.GROUP_CERT_MANAGER_AGENTS, constants.RA_AGENT_DN)
    # still cached (30 s)
    assert env.call('GET', AGENT_PATH).status == 404
    env.app._components.authenticator.invalidate()
    assert_forbidden(env.call('GET', AGENT_PATH))


def _agent_request(cert_der):
    from ipaserver.ca.web.request import Request
    return Request(conftest.make_wsgi_environ(client_cert_der=cert_der), 0)


def test_mapping_read_per_request_by_default(env, ldap_server):
    """Two processes (one authenticator each) on one 389-ds: user and
    group changes made by one of them, or by another server, apply to
    the next request of both (T1-R3-01 review, Dogtag reads them on
    every request)."""
    assert env.runtime.config.ca.agent_cache_ttl == 0
    first = auth_mod.AgentAuthenticator(env.runtime)
    second = auth_mod.AgentAuthenticator(env.runtime)
    both = (first, second)
    agents = constants.GROUP_CERT_MANAGER_AGENTS
    for authenticator in both:
        token = authenticator.authenticate(_agent_request(env.agent_der))
        assert agents in token.groups
    # removed from a group elsewhere
    env.runtime.repositories.users.remove_member(agents,
                                                 constants.RA_AGENT_DN)
    for authenticator in both:
        token = authenticator.authenticate(_agent_request(env.agent_der))
        assert agents not in token.groups
        with pytest.raises(errors.ForbiddenException):
            authenticator.require(token, {agents})
    # disabled elsewhere
    with ldap_server.admin() as conn:
        conn.modify_s(str(constants.RA_AGENT_DN),
                      [(ldap.MOD_REPLACE, 'userstate', [b'0'])])
    for authenticator in both:
        with pytest.raises(auth_mod.AuthenticationRequired):
            authenticator.authenticate(_agent_request(env.agent_der))
    # a user created right after a failed mapping (an installer adding
    # its agent) is mapped at once
    cert_der = env.add_agent_certificate(subject='CN=New Agent,O=IPA.TEST')
    for authenticator in both:
        with pytest.raises(auth_mod.AuthenticationRequired):
            authenticator.authenticate(_agent_request(cert_der))
    users = env.runtime.repositories.users
    user = users.add_user('newagent', constants.USER_TYPE_AGENT,
                          cert_der=cert_der)
    users.add_member(agents, user.dn)
    for authenticator in both:
        token = authenticator.authenticate(_agent_request(cert_der))
        assert token.uid == 'newagent' and agents in token.groups


def test_authenticator_api(env):
    from ipaserver.ca.web.request import Request
    authenticator = auth_mod.AgentAuthenticator(env.runtime)
    request = Request(conftest.make_wsgi_environ(
        client_cert_der=env.agent_der), 0)
    token = authenticator.authenticate(request)
    assert token.uid == 'ipara'
    assert token.authenticator == constants.AUTHMGR_CERT_USERDB
    assert token.cert_der == env.agent_der
    assert token.user_dn == str(constants.RA_AGENT_DN)
    assert token.groups == frozenset(web.RA_GROUPS)
    assert token.auth_time == env.clock.now_ms()
    assert request.agent.full_name == 'ipara'
    kra_token = authenticator.authenticate(request, 'kra')
    assert kra_token.uid == 'ipakra'
    assert kra_token.groups == {constants.GROUP_DRM_AGENTS}
    authenticator.require(token, {constants.GROUP_CERT_MANAGER_AGENTS})
    with pytest.raises(errors.ForbiddenException):
        authenticator.require(token, {'Administrators'})
    with pytest.raises(errors.ForbiddenException):
        authenticator.require(None, {'Administrators'})
    with pytest.raises(errors.CAValueError):
        authenticator.authenticate(request, 'tps')
    request = Request(conftest.make_wsgi_environ(), 0)
    with pytest.raises(auth_mod.AuthenticationRequired) as e:
        authenticator.authenticate(request)
    assert e.value.code == 401


def test_ldap_outage_fails_closed(env, monkeypatch):
    def down(serial):
        raise errors.StorageUnavailable('LDAP is down')
    monkeypatch.setattr(env.runtime.repositories.certs, 'get', down)
    response = env.call('GET', LOGIN)
    web.assert_error(response, 503, 'com.netscape.certsrv.base.PKIException',
                     'Service temporarily unavailable')


def test_injection_in_certificate_subject(env):
    """An agent certificate whose subject holds filter metacharacters is
    looked up with an escaped ``description`` filter (design 10.8)."""
    subject = crypto_x509.Name([
        crypto_x509.NameAttribute(crypto_x509.oid.NameOID.COMMON_NAME,
                                  '*)(uid=*'),
        crypto_x509.NameAttribute(
            crypto_x509.oid.NameOID.ORGANIZATION_NAME, 'IPA.TEST')])
    builder = (crypto_x509.CertificateBuilder()
               .subject_name(subject)
               .issuer_name(env.keypair.certificate.subject)
               .public_key(web.rsa_key(9).public_key())
               .serial_number((1 << 127) | 0x515151)
               .not_valid_before(web.NOW - datetime.timedelta(days=1))
               .not_valid_after(web.NOW + datetime.timedelta(days=30)))
    cert_der = web.der(builder.sign(env.keypair.private_key,
                                    hashes.SHA256()))
    env.runtime.repositories.certs.add(cert_der, 'system', None, None)
    assert '*)(uid' in codec.dn_string(codec.cert_name_ders(cert_der)[1])
    assert_unauthorized(env.call('GET', LOGIN, cert=cert_der))
