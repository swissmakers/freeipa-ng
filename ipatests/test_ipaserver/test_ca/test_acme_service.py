#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.acme.service` (design 9.7, 10.6, 17.4).

A scripted jwcrypto client (``test_acme_service_support.ACMEClient``)
drives the service like the ``/acme`` routes of the web layer. The CA
engine, the audit log and the nonce store are fakes; the ACME repository
is an in-memory fake (``env``) or the real ``ACMERepository`` on the
throwaway 389-ds (``any_env``, ``ldapserver``). Validators are stubs that
behave like a provisioned web server / DNS zone, or the real validators
against a local HTTP server and a fake resolver ("served locally").
No real ACME client (certbot) is part of the builder image; the flows
below follow the requests certbot and mod_md send.
"""

import base64
import datetime
import http.client
import http.server
import ipaddress
import json
import os
import ssl
import threading
import urllib.parse

import dns.resolver
import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from jwcrypto import jwk as jwcrypto_jwk

from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.acme import protocol
from ipaserver.ca.acme import service as service_mod
from ipaserver.ca.acme import validators as validators_mod
from ipaserver.ca.acme import nonces as nonces_mod
from ipaserver.ca.acme.service import ACMERequest, ACMEResponse
from ipaserver.ca.profile.context import AuthToken
from ipaserver.ca.runtime import Runtime

from ipatests.test_ipaserver.test_ca.test_acme_service_support import (
    ACME_TEST_SECTION, CLIENT_ADDR, DNSChallengeStub, FakeAudit, FakeCA,
    FakeRepositories, FakeRoles, HTTPChallengeStub, b64url, cached_rsa_key,
    complete_challenge, issue, jwk_from_private_key, jwk_key, make_csr,
    make_env, pem_to_ders)

UTC = datetime.timezone.utc
BASE = 'https://ca1.ipa.test/acme'
PROBLEM = constants.CONTENT_TYPE_PROBLEM_JSON


def problem_type(response):
    """Short problem type of a problem response."""
    assert response.content_type == PROBLEM, (response.status,
                                              response.body)
    return response.body['type'].rsplit(':', 1)[-1]


def assert_problem(response, ptype, status=None, detail=None):
    """Check a problem response (type, status, detail substring)."""
    assert problem_type(response) == ptype, response.body
    if status is not None:
        assert response.status == status, response.body
        assert response.body['status'] == status
    if detail is not None:
        assert detail in response.body['detail'], response.body
    # every ACME error carries a fresh nonce and the index link
    assert response.header('Replay-Nonce')
    assert response.header('Link') == '<%s/directory>;rel="index"' % BASE


@pytest.fixture
def acme_config_factory(ca_config_factory):
    """``make(**acme_options)`` -> CAConfig."""
    def make(**options):
        section = dict(ACME_TEST_SECTION)
        section.update({k: str(v) for k, v in options.items()})
        return ca_config_factory(overrides={'acme': section})
    return make


@pytest.fixture
def env(acme_config_factory, fixed_clock, ca_keypair):
    """ACME service on the in-memory repository."""
    return make_env(acme_config_factory(), fixed_clock, ca_keypair)


@pytest.fixture
def env_factory(acme_config_factory, fixed_clock, ca_keypair):
    """``make(roles=None, **acme_options)`` -> ACMEEnv (in memory)."""
    def make(roles=None, validators=None, **options):
        return make_env(acme_config_factory(**options), fixed_clock,
                        ca_keypair, roles=roles, validators=validators)
    return make


@pytest.fixture(params=['memory',
                        pytest.param('ldap', marks=pytest.mark.ldapserver)])
def any_env(request, acme_config_factory, fixed_clock, ca_keypair):
    """ACME service on the fake and on the real (389-ds) repository."""
    if request.param == 'memory':
        return make_env(acme_config_factory(), fixed_clock, ca_keypair)
    pool = request.getfixturevalue('ipaca_conn')
    factory = request.getfixturevalue('ipaca_config_factory')
    config = factory(sections={'acme': ACME_TEST_SECTION})
    return make_env(config, fixed_clock, ca_keypair, ldap_pool=pool)


@pytest.fixture
def client(env):
    """Registered client (P-256 account key)."""
    c = env.client()
    assert c.register(contact=['mailto:admin@ipa.test']).status == 201
    return c


def ready_order(env, client, names=('web1.ipa.test',), kind='dns-01'):
    """Create an order and validate every authorization."""
    response = client.new_order(list(names))
    assert response.status == 201, response.body
    for authz_url in response.json()['authorizations']:
        result = complete_challenge(env, client, authz_url, kind)
        assert result.json()['status'] == 'valid', result.body
    url = response.header('Location')
    order = client.get(url).json()
    assert order['status'] == 'ready'
    return url, order


# ---------------------------------------------------------------------------
# Value objects
# ---------------------------------------------------------------------------

class TestValueObjects:
    def test_request_validation(self):
        req = ACMERequest(bytearray(b'{}'), BASE + '/new-order', '10.0.0.1')
        assert req.body == b'{}' and req.remote_addr == '10.0.0.1'
        assert 'new-order' in repr(req)
        assert ACMERequest(b'', BASE, '').remote_addr is None
        for args in ((u'{}', BASE), (b'', ''), (b'', 'x' * 9000),
                     (b'', 'https://h/\n'), (b'', BASE, 5),
                     (b'', BASE, 'a' * 200)):
            with pytest.raises(errors.CAValueError):
                ACMERequest(*args)

    def test_response_helpers(self):
        response = ACMEResponse(200, {'b': 1, 'a': [2]},
                                [('Link', 'x'), ('link', 'y'),
                                 ('Replay-Nonce', 'n')], 'application/json')
        assert response.header('LINK') == 'x'
        assert response.header_values('Link') == ['x', 'y']
        assert response.header('Location') is None
        assert response.body_bytes() == b'{"b":1,"a":[2]}'
        assert response.json() == {'b': 1, 'a': [2]}
        assert ACMEResponse(204).body_bytes() == b''
        raw = ACMEResponse(200, b'["x"]')
        assert raw.body_bytes() == b'["x"]' and raw.json() == ['x']
        assert '200' in repr(raw)

    def test_service_rejects_unknown_validator(self, acme_config_factory,
                                               fixed_clock, ca_keypair):
        with pytest.raises(errors.CAValueError):
            make_env(acme_config_factory(), fixed_clock, ca_keypair,
                     validators={'tls-alpn-01': object()})


# ---------------------------------------------------------------------------
# Directory, nonces, enable switch
# ---------------------------------------------------------------------------

class TestDirectoryAndSwitch:
    def test_directory(self, env):
        response = env.service.directory()
        assert response.status == 200
        assert response.content_type == 'application/json'
        assert response.body == {
            'newNonce': BASE + '/new-nonce',
            'newAccount': BASE + '/new-account',
            'newOrder': BASE + '/new-order',
            'revokeCert': BASE + '/revoke-cert',
            'meta': {
                'termsOfService': 'https://www.example.com/acme/tos.pdf',
                'website': 'https://www.example.com',
                'caaIdentities': ['example.com'],
                'externalAccountRequired': False,
            },
        }
        assert 'keyChange' not in response.body

    def test_base_url_from_config(self, env_factory):
        env = env_factory(base_url='https://ipa-ca.ipa.test/acme/')
        assert env.service.base_url == 'https://ipa-ca.ipa.test/acme'
        assert env.service.directory().body['newOrder'] == \
            'https://ipa-ca.ipa.test/acme/new-order'

    def test_new_nonce(self, env):
        head = env.service.new_nonce('HEAD')
        get = env.service.new_nonce('GET')
        assert (head.status, get.status) == (200, 204)
        for response in (head, get):
            assert response.body is None
            nonce = response.header('Replay-Nonce')
            assert len(nonce) == 22
            assert response.header('Cache-Control') == 'no-store'
            assert response.header('Link') == \
                '<%s/directory>;rel="index"' % BASE
        assert head.header('Replay-Nonce') != get.header('Replay-Nonce')
        assert len(env.nonce_store.rows) == 2
        with pytest.raises(errors.CAValueError):
            env.service.new_nonce('POST')

    def test_disabled(self, env, client):
        env.service.set_enabled(False, None)
        assert env.repo.get_enabled() is False
        assert not env.service.is_enabled()
        for response in (env.service.directory(),
                         env.service.new_nonce('GET'),
                         client.post(BASE + '/new-order', {})):
            assert response.status == 503
            assert response.body == b'ACME service is disabled'
            assert response.content_type == 'text/plain'
            assert response.header('Replay-Nonce') is None
        head = env.service.new_nonce('HEAD')
        assert head.status == 503 and head.body == b''
        env.service.set_enabled(True, None)
        assert env.service.directory().status == 200

    def test_absent_flag_means_disabled(self, env):
        env.repo.set_enabled(None)
        assert env.service.directory().status == 503

    def test_set_enabled_audit(self, env):
        agent = AuthToken('certUserDBAuthMgr', 'ipara',
                          groups=('Enterprise ACME Administrators',))
        env.service.set_enabled(False, agent)
        env.service.set_enabled(True, agent)
        records = env.audit.events('ACME_CONFIG')
        assert records[-2:] == [
            ('ACME_CONFIG', 'ipara', 'Success', {'Enabled': False}),
            ('ACME_CONFIG', 'ipara', 'Success', {'Enabled': True})]
        assert records[0][1] == 'system'
        with pytest.raises(errors.CAValueError):
            env.service.set_enabled('yes', agent)

    def test_set_enabled_failure_is_audited(self, env):
        env.repo.fail = errors.StorageUnavailable('down')
        with pytest.raises(errors.StorageUnavailable):
            env.service.set_enabled(False, None)
        assert env.audit.events('ACME_CONFIG')[-1][2] == 'Failure'

    def test_storage_unavailable(self, env, client):
        env.repo.fail = errors.StorageUnavailable('down')
        response = env.service.directory()
        assert response.status == 503
        assert problem_type(response) == 'serverInternal'
        assert response.body['detail'] == 'Service temporarily unavailable'

    def test_audit_failure_does_not_break_requests(self, env):
        env.audit.fail = RuntimeError('disk full')
        c = env.client()
        assert c.register().status == 201


# ---------------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------------

class TestAccounts:
    def test_new_account(self, env):
        c = env.client()
        response = c.register(contact=['mailto:admin@ipa.test'])
        assert response.status == 201
        assert response.content_type == 'application/json'
        location = BASE + '/acct/' + c.thumbprint
        assert response.header('Location') == location
        assert response.header('Replay-Nonce')
        assert response.header('Link') == '<%s/directory>;rel="index"' % BASE
        assert response.body == {
            'status': 'valid', 'contact': ['mailto:admin@ipa.test'],
            'termsOfServiceAgreed': True, 'orders': location + '/orders'}
        # member order of Dogtag's Jackson output
        assert list(response.body) == ['status', 'contact',
                                       'termsOfServiceAgreed', 'orders']
        record = env.repo.get_account(c.thumbprint)
        assert record.status == 'valid'
        assert record.jwk_json == protocol.jwk_to_json(c.public_jwk)
        assert record.created == env.clock.now()
        assert env.audit.events('ACME_ACCOUNT') == [
            ('ACME_ACCOUNT', c.thumbprint, 'Success',
             {'AccountID': c.thumbprint, 'Op': 'create', 'Status': 'valid',
              'ClientAddress': CLIENT_ADDR})]

    def test_new_account_without_contact(self, env):
        c = env.client(key=jwk_key('rsa'))
        response = c.register()
        assert response.status == 201
        assert 'contact' not in response.body

    def test_existing_account(self, env, client):
        response = client.register(contact=['mailto:other@ipa.test'])
        assert response.status == 200
        assert response.header('Location') == client.kid
        # the existing account is returned unchanged (Dogtag)
        assert response.body['contact'] == ['mailto:admin@ipa.test']

    def test_only_return_existing(self, env, client):
        response = client.register(agree=None, only_existing=True)
        assert response.status == 200
        assert response.header('Location') == client.kid
        other = env.client()
        response = other.register(agree=None, only_existing=True)
        assert_problem(response, 'accountDoesNotExist', 400,
                       'Account does not exist on the server: %s'
                       % other.thumbprint)
        with pytest.raises(errors.EntryNotFound):
            env.repo.get_account(other.thumbprint)

    def test_terms_of_service_required(self, env):
        c = env.client()
        assert_problem(c.register(agree=None), 'malformed', 400,
                       'Missing terms of service agreement')
        assert_problem(c.register(agree=False), 'malformed', 400)

    @pytest.mark.parametrize('payload, ptype', [
        ({'termsOfServiceAgreed': 'yes'}, 'malformed'),
        ({'termsOfServiceAgreed': True, 'onlyReturnExisting': 1},
         'malformed'),
        ({'termsOfServiceAgreed': True, 'contact': 'mailto:a@ipa.test'},
         'malformed'),
        ({'termsOfServiceAgreed': True, 'contact': ['tel:+41000']},
         'unsupportedContact'),
        ({'termsOfServiceAgreed': True, 'contact': ['admin@ipa.test']},
         'unsupportedContact'),
        ({'termsOfServiceAgreed': True, 'contact': ['mailto:admin']},
         'invalidContact'),
        ({'termsOfServiceAgreed': True,
          'contact': ['mailto:a@ipa.test?subject=x']}, 'invalidContact'),
        ({'termsOfServiceAgreed': True,
          'contact': ['mailto:a@ipa.test,b@ipa.test']}, 'invalidContact'),
        ({'termsOfServiceAgreed': True, 'contact': ['mailto:a..b@ipa.test']},
         'invalidContact'),
        ({'termsOfServiceAgreed': True, 'contact': ['mailto:a b@ipa.test']},
         'invalidContact'),
        ({'termsOfServiceAgreed': True, 'contact': [5]}, 'invalidContact'),
        ({'termsOfServiceAgreed': True,
          'contact': ['mailto:a%d@ipa.test' % i for i in range(11)]},
         'invalidContact'),
        ({'termsOfServiceAgreed': True,
          'contact': ['mailto:' + 'a' * 65 + '@ipa.test']},
         'invalidContact'),
    ])
    def test_new_account_payload_errors(self, env, payload, ptype):
        c = env.client()
        response = c.post(BASE + '/new-account', payload, use_jwk=True)
        assert_problem(response, ptype, 400)
        assert not env.repo.accounts

    def test_contact_duplicates_collapsed(self, env):
        c = env.client()
        response = c.register(contact=['mailto:a@ipa.test',
                                       'mailto:a@ipa.test',
                                       'MAILTO:b@sub.ipa.test'])
        assert response.body['contact'] == ['mailto:a@ipa.test',
                                            'MAILTO:b@sub.ipa.test']

    def test_new_account_needs_jwk_and_payload(self, env, client):
        response = client.post(BASE + '/new-account',
                               {'termsOfServiceAgreed': True})
        assert_problem(response, 'malformed', 400, "'jwk'")
        other = env.client()
        response = other.post(BASE + '/new-account', None, use_jwk=True)
        assert_problem(response, 'malformed', 400, 'JSON payload')

    def test_dogtag_compatible_keys_true(self, env_factory):
        env = env_factory(dogtag_compatible_keys='true')
        response = env.client(key=jwk_key('p384')).register()
        assert_problem(response, 'badPublicKey', 400, 'P-256')
        assert env.client(key=jwk_key('p256')).register().status == 201
        assert env.client(key=jwk_key('rsa')).register().status == 201
        rsa_client = env.client(key=jwk_key('rsa'), alg='RS384')
        assert_problem(rsa_client.register(), 'badSignatureAlgorithm', 400)

    def test_dogtag_compatible_keys_auto(self, env_factory):
        roles = FakeRoles(dogtag=['dogtag1.ipa.test'])
        env = env_factory(roles=roles, dogtag_compatible_keys='auto')
        assert_problem(env.client(key=jwk_key('ed25519')).register(),
                       'badPublicKey')
        assert_problem(env.client(key=jwk_key('p384')).register(),
                       'badPublicKey')
        assert roles.calls == 1     # cached
        env = env_factory(roles=FakeRoles(), dogtag_compatible_keys='auto')
        assert env.client(key=jwk_key('p384')).register().status == 201
        assert env.client(key=jwk_key('ed25519')).register().status == 201

    def test_dogtag_compatible_keys_auto_fails_closed(self, env_factory):
        roles = FakeRoles()
        roles.fail = errors.StorageUnavailable('down')
        env = env_factory(roles=roles, dogtag_compatible_keys='auto')
        assert_problem(env.client(key=jwk_key('p384')).register(),
                       'badPublicKey')

    def test_existing_keys_keep_working_under_the_policy(self, env,
                                                          monkeypatch):
        c = env.client(key=jwk_key('p384'))
        assert c.register().status == 201
        # a Dogtag ACME server joins: the policy applies to new accounts
        monkeypatch.setattr(env.service, '_dogtag_compatible', lambda: True)
        assert c.get(c.kid).status == 200
        assert c.register().status == 200
        assert c.new_order(['p384.ipa.test']).status == 201
        assert_problem(env.client(key=jwk_key('p384')).register(),
                       'badPublicKey')

    def test_post_as_get(self, env, client):
        response = client.get(client.kid)
        assert response.status == 200
        assert response.body['status'] == 'valid'
        assert response.header('Location') is None
        # {} is treated like POST-as-GET
        assert client.post(client.kid, {}).body == response.body

    def test_update_contact(self, env, client):
        response = client.post(client.kid,
                               {'contact': ['mailto:new@ipa.test']})
        assert response.status == 200
        assert response.body['contact'] == ['mailto:new@ipa.test']
        assert env.repo.get_account(client.thumbprint).contacts == \
            ['mailto:new@ipa.test']
        response = client.post(client.kid, {'contact': []})
        assert 'contact' not in response.body
        assert env.repo.get_account(client.thumbprint).contacts == []
        assert_problem(client.post(client.kid, {'contact': ['tel:1']}),
                       'unsupportedContact')
        ops = [r[3]['Op'] for r in env.audit.events('ACME_ACCOUNT')]
        assert ops == ['create', 'update', 'update']

    def test_update_ignores_unknown_and_same_status(self, env, client):
        writes = env.repo.writes
        response = client.post(client.kid, {'status': 'valid',
                                            'termsOfServiceAgreed': True,
                                            'orders': 'x'})
        assert response.status == 200
        assert env.repo.writes == writes

    @pytest.mark.parametrize('status', ['revoked', 'pending', 5])
    def test_update_status_rejected(self, env, client, status):
        assert_problem(client.post(client.kid, {'status': status}),
                       'malformed', 400)
        assert env.repo.get_account(client.thumbprint).status == 'valid'

    def test_deactivate(self, env, client):
        _url, ready = ready_order(env, client)
        pending = client.new_order(['web2.ipa.test']).json()
        response = client.post(client.kid, {'status': 'deactivated'})
        assert response.status == 200
        assert response.body['status'] == 'deactivated'
        assert env.repo.get_account(client.thumbprint).status == \
            'deactivated'
        # RFC 8555 7.3.6: pending operations are cancelled
        assert {o.status for o in env.repo.orders.values()} == {'invalid'}
        assert {a.status for a in env.repo.authorizations.values()} == \
            {'deactivated'}
        # every further request is refused (Dogtag 401, exchange 61)
        assert_problem(client.new_order(['web3.ipa.test']), 'unauthorized',
                       401, 'Invalid account: %s' % client.thumbprint)
        assert_problem(client.get(pending['authorizations'][0]),
                       'unauthorized', 401)
        assert_problem(client.register(), 'unauthorized', 401)
        assert [r[3]['Op'] for r in env.audit.events('ACME_ACCOUNT')] == \
            ['create', 'deactivate']
        assert ready['status'] == 'ready'

    def test_kid_must_match_path(self, env, client):
        other = env.client()
        other.register()
        response = client.post(other.kid, None)
        assert_problem(response, 'unauthorized', 403, 'Invalid KID')
        response = client.post(BASE + '/acct/%s/orders' % other.thumbprint)
        assert_problem(response, 'unauthorized', 403)

    def test_unknown_account(self, env):
        c = env.client()
        c.kid = BASE + '/acct/' + c.thumbprint
        assert_problem(c.new_order(['web1.ipa.test']),
                       'accountDoesNotExist', 400)

    def test_kid_of_another_server(self, env, client):
        """Accounts registered on a Dogtag peer keep working (9.7)."""
        client.kid = 'https://dogtag1.ipa.test/acme/acct/' + \
            client.thumbprint
        assert client.new_order(['web1.ipa.test']).status == 201
        client.kid = BASE + '/account/' + client.thumbprint
        assert_problem(client.new_order(['web1.ipa.test']), 'malformed')

    def test_account_orders(self, env, client):
        first = client.new_order(['a.ipa.test'])
        env.clock.advance(1)
        second = client.new_order(['b.ipa.test'])
        failed = client.new_order(['c.ipa.test']).json()
        authz = client.get(failed['authorizations'][0]).json()
        client.post(client.challenge(authz, 'dns-01')['url'], {})
        response = client.get(client.kid + '/orders')
        assert response.status == 200
        # invalid orders are left out (RFC 8555 7.1.2.1)
        assert response.body == {'orders': [first.header('Location'),
                                            second.header('Location')]}
        assert_problem(client.post(client.kid + '/orders',
                                   {'cursor': 1}), 'malformed')


# ---------------------------------------------------------------------------
# JWS, nonce and URL processing
# ---------------------------------------------------------------------------

class TestRequestProcessing:
    def test_bad_nonce_and_retry(self, env, client):
        response = client.post(BASE + '/new-order',
                               {'identifiers': [{'type': 'dns',
                                                 'value': 'a.ipa.test'}]},
                               nonce='AAAAbadnonceAAAA')
        assert_problem(response, 'badNonce', 400)
        # retry with the Replay-Nonce of the error (RFC 8555 6.5)
        assert client.nonce == response.header('Replay-Nonce')
        assert client.new_order(['a.ipa.test']).status == 201

    def test_nonce_is_single_use(self, env, client):
        nonce = client.get_nonce()
        first = client.post(client.kid, None, nonce=nonce)
        second = client.post(client.kid, None, nonce=nonce)
        assert first.status == 200
        assert_problem(second, 'badNonce', 400)

    def test_expired_nonce(self, env, client):
        nonce = client.get_nonce()
        env.clock.advance(1801)
        assert_problem(client.post(client.kid, None, nonce=nonce),
                       'badNonce')

    def test_missing_nonce(self, env, client):
        request = client.sign(client.kid, None, nonce='x')
        body = json.loads(request.body)
        header = json.loads(protocol.b64url_decode(body['protected']))
        del header['nonce']
        body['protected'] = b64url(json.dumps(header).encode())
        response = env.service.update_account(
            ACMERequest(json.dumps(body).encode(), request.url),
            client.thumbprint)
        assert_problem(response, 'badNonce', 400)

    def test_url_must_match(self, env, client):
        request = client.sign(client.kid, None)
        response = env.service.get_order(
            ACMERequest(request.body, BASE + '/order/abcdefghij'),
            'abcdefghij')
        assert_problem(response, 'unauthorized', 403, "JWS 'url'")
        client.request_host = 'evil.example.com'
        response = client.post(BASE + '/new-order', {'identifiers': []},
                               header_extra={'url': 'https://evil.example'
                                             '.com/acme/new-order'})
        assert_problem(response, 'unauthorized', 403)

    def test_header_host_alias_allowed(self, env, client):
        response = client.post(
            BASE + '/new-order',
            {'identifiers': [{'type': 'dns', 'value': 'a.ipa.test'}]},
            header_extra={'url': 'https://ipa-ca.ipa.test/acme/new-order'})
        assert response.status == 201

    def test_bad_signature(self, env, client):
        other = jwk_key()
        response = client.post(client.kid, None, key=other, alg='ES256',
                               kid=client.kid)
        assert_problem(response, 'malformed', 400, 'signature')

    def test_algorithm_must_match_key(self, env, client):
        response = client.post(client.kid, None, alg='RS256',
                               key=jwk_key('rsa'), kid=client.kid)
        assert_problem(response, 'badSignatureAlgorithm', 400)
        assert 'algorithms' in response.body

    def test_body_limits(self, env, client):
        response = env.service.new_order(ACMERequest(
            b' ' * (64 * 1024 + 1), BASE + '/new-order'))
        assert_problem(response, 'malformed', 413)
        response = env.service.new_order(ACMERequest(b'',
                                                     BASE + '/new-order'))
        assert_problem(response, 'malformed', 400)
        response = env.service.new_order(ACMERequest(b'[1]',
                                                     BASE + '/new-order'))
        assert_problem(response, 'malformed', 400)

    def test_both_jwk_and_kid(self, env, client):
        response = client.post(BASE + '/new-order', {},
                               header_extra={'jwk': client.public_jwk})
        assert_problem(response, 'malformed', 400)

    def test_programming_errors_are_internal(self, env):
        response = env.service.new_order(b'{}')
        assert response.status == 500
        assert problem_type(response) == 'serverInternal'
        assert response.body['detail'] == 'Internal server error'

    def test_nonce_store_failure(self, env, client):
        def broken(*args):
            raise errors.StorageUnavailable('sqlite locked')
        nonce = client.get_nonce()
        env.nonce_store.add = broken
        env.nonce_store.consume = broken
        response = client.post(client.kid, None, nonce=nonce)
        assert response.status == 503
        # no nonce could be created for the error either
        assert response.header('Replay-Nonce') is None


# ---------------------------------------------------------------------------
# Orders and authorizations
# ---------------------------------------------------------------------------

class TestOrders:
    def test_new_order(self, env, client):
        response = client.new_order(['Web1.IPA.test', 'web2.ipa.test',
                                     'web1.ipa.test'])
        assert response.status == 201
        order = response.body
        location = response.header('Location')
        order_id = location.rsplit('/', 1)[1]
        assert len(order_id) == 10 and order_id.isalnum()
        assert list(order) == ['status', 'expires', 'identifiers',
                               'authorizations', 'finalize']
        assert order['status'] == 'pending'
        expires = env.clock.now() + datetime.timedelta(minutes=30)
        assert order['expires'] == expires.strftime('%Y-%m-%dT%H:%M:%SZ')
        assert order['identifiers'] == [
            {'type': 'dns', 'value': 'web1.ipa.test'},
            {'type': 'dns', 'value': 'web2.ipa.test'}]
        assert order['finalize'] == location + '/finalize'
        assert len(order['authorizations']) == 2
        tokens = set()
        for url in order['authorizations']:
            authz = client.get(url).json()
            assert authz['status'] == 'pending'
            assert [c['type'] for c in authz['challenges']] == \
                ['dns-01', 'http-01']
            # both challenges of an authorization share the token
            assert len({c['token'] for c in authz['challenges']}) == 1
            tokens.add(authz['challenges'][0]['token'])
            assert 'wildcard' not in authz
        assert len(tokens) == 2
        stored = env.repo.get_order(order_id)
        assert stored.identifiers == [('dns', 'web1.ipa.test'),
                                      ('dns', 'web2.ipa.test')]
        assert stored.account_id == client.thumbprint

    def test_wildcard_rejected_by_default(self, env, client):
        response = client.new_order(['*.ipa.test'])
        assert_problem(response, 'rejectedIdentifier', 400, 'wildcard')
        assert not env.repo.orders and not env.repo.authorizations

    def test_wildcard_allowed(self, env_factory):
        env = env_factory(wildcard='true')
        c = env.client()
        c.register()
        response = c.new_order(['*.Apps.ipa.test', 'apps.ipa.test'])
        assert response.status == 201
        assert response.body['identifiers'] == [
            {'type': 'dns', 'value': '*.apps.ipa.test'},
            {'type': 'dns', 'value': 'apps.ipa.test'}]
        wild = c.get(response.body['authorizations'][0]).json()
        assert wild['identifier'] == {'type': 'dns',
                                      'value': 'apps.ipa.test'}
        assert wild['wildcard'] is True
        # RFC 8555 8.3: no http-01 for wildcards
        assert [x['type'] for x in wild['challenges']] == ['dns-01']
        plain = c.get(response.body['authorizations'][1]).json()
        assert 'wildcard' not in plain
        assert len(plain['challenges']) == 2
        stored = env.repo.get_authorization(
            response.body['authorizations'][0].rsplit('/', 1)[1])
        assert stored.wildcard is True
        assert stored.identifier == ('dns', 'apps.ipa.test')

    def test_ip_identifier(self, env, client):
        response = client.post(BASE + '/new-order', {
            'identifiers': [{'type': 'ip', 'value': '10.89.150.10'}]})
        assert_problem(response, 'unsupportedIdentifier', 400,
                       'Unsupported identifier type: ip')

    @pytest.mark.parametrize('payload', [
        {},
        {'identifiers': []},
        {'identifiers': 'web1.ipa.test'},
        {'identifiers': [{'type': 'dns', 'value': 'web1.ipa.test.'}]},
        {'identifiers': [{'type': 'dns', 'value': 'we_b.ipa.test'}]},
        {'identifiers': [{'type': 'dns'}]},
        {'identifiers': [{'type': 'dns', 'value': 'a.ipa.test'}],
         'notAfter': '2027-01-01T00:00:00Z'},
        {'identifiers': [{'type': 'dns', 'value': 'a.ipa.test'}],
         'notBefore': '2026-01-01T00:00:00Z'},
    ])
    def test_new_order_malformed(self, env, client, payload):
        assert_problem(client.post(BASE + '/new-order', payload),
                       'malformed', 400)
        assert not env.repo.orders

    def test_new_order_limits(self, env, client, monkeypatch):
        names = ['h%d.ipa.test' % i for i in range(101)]
        assert_problem(client.new_order(names), 'rejectedIdentifier')
        assert_problem(client.post(BASE + '/new-order', None), 'malformed')
        monkeypatch.setattr(service_mod, 'MAX_PENDING_ORDERS', 2)
        assert client.new_order(['a.ipa.test']).status == 201
        assert client.new_order(['b.ipa.test']).status == 201
        assert_problem(client.new_order(['c.ipa.test']), 'rateLimited', 429)

    def test_id_collision_retry(self, env, client, monkeypatch):
        ids = iter(['AAAAAAAAAA', 'AAAAAAAAAA', 'AAAAAAAAAA',
                    'BBBBBBBBBB', 'CCCCCCCCCC'])
        monkeypatch.setattr(protocol, 'random_id', lambda: next(ids))
        response = client.new_order(['a.ipa.test'])
        assert response.status == 201
        assert set(env.repo.authorizations) == {'AAAAAAAAAA'}
        assert set(env.repo.challenges) == {'AAAAAAAAAA', 'BBBBBBBBBB'}
        assert set(env.repo.orders) == {'CCCCCCCCCC'}
        monkeypatch.setattr(protocol, 'random_id', lambda: 'CCCCCCCCCC')
        response = client.new_order(['b.ipa.test'])
        assert response.status == 500
        assert response.body['detail'] == \
            'Unable to allocate an ACME object id'

    def test_get_order(self, env, client):
        response = client.new_order(['web1.ipa.test'])
        url = response.header('Location')
        got = client.get(url)
        assert got.status == 200 and got.body == response.body
        assert got.header('Location') is None
        assert_problem(client.post(url, {'x': 1}), 'malformed', 400)

    def test_order_ownership(self, env, client):
        url = client.new_order(['web1.ipa.test']).header('Location')
        authz = client.last.body['authorizations'][0]
        other = env.client()
        other.register()
        assert_problem(other.get(url), 'unauthorized', 403,
                       'Unable to access order')
        assert_problem(other.get(authz), 'unauthorized', 403,
                       'Unable to access authorization')
        challenge = client.get(authz).json()['challenges'][0]['url']
        assert_problem(other.post(challenge, {}), 'unauthorized', 403,
                       'Unable to access challenge')
        assert_problem(other.post(url + '/finalize', {'csr': 'AAAA'}),
                       'unauthorized', 403)
        assert not env.http.calls and not env.dns.calls

    @pytest.mark.parametrize('kind', ['order', 'authz', 'chall'])
    def test_not_found(self, env, client, kind):
        url = '%s/%s/doesnotexist' % (BASE, kind)
        response = client.post(url, None if kind != 'chall' else {})
        assert_problem(response, 'malformed', 404, 'not found')
        response = env.service.get_order(client.sign(url), 'bad id!')
        assert_problem(response, 'malformed', 404)

    def test_authorization_deactivation(self, env, client):
        order_url, order = ready_order(env, client)
        authz_url = order['authorizations'][0]
        response = client.post(authz_url, {'status': 'deactivated'})
        assert response.status == 200
        assert response.body['status'] == 'deactivated'
        # a ready order using it becomes invalid (RFC 8555 7.1.6)
        assert client.get(order_url).body['status'] == 'invalid'
        assert_problem(client.post(authz_url, {'status': 'deactivated'}),
                       'malformed', 400, 'deactivated')
        fresh = client.new_order(['x.ipa.test']).body
        assert_problem(client.post(fresh['authorizations'][0],
                                   {'status': 'valid'}), 'malformed')
        assert_problem(client.post(fresh['authorizations'][0],
                                   {'status': 'deactivated', 'x': 1}),
                       'malformed')

    def test_expiry(self, env, client):
        response = client.new_order(['web1.ipa.test'])
        url = response.header('Location')
        authz_url = response.body['authorizations'][0]
        env.clock.advance(minutes=30)
        client.nonce = None     # the cached nonce expired as well
        assert client.get(url).body['status'] == 'invalid'
        authz = client.get(authz_url).json()
        assert authz['status'] == 'expired'
        challenge = authz['challenges'][0]
        assert_problem(client.post(challenge['url'], {}), 'malformed',
                       400, 'expired')
        assert client.get(client.kid + '/orders').body == {'orders': []}


# ---------------------------------------------------------------------------
# Challenges
# ---------------------------------------------------------------------------

class TestChallenges:
    @pytest.mark.parametrize('kind', ['dns-01', 'http-01'])
    def test_validation(self, env, client, kind):
        response = client.new_order(['web1.ipa.test'])
        order_url = response.header('Location')
        authz_url = response.body['authorizations'][0]
        env.clock.advance(5)
        result = complete_challenge(env, client, authz_url, kind)
        assert result.status == 200
        assert result.header_values('Link') == [
            '<%s>;rel="up"' % authz_url,
            '<%s/directory>;rel="index"' % BASE]
        body = result.body
        assert body['type'] == kind and body['status'] == 'valid'
        assert body['validated'] == '2026-10-23T12:00:05Z'
        assert list(body) == ['type', 'url', 'token', 'status',
                              'validated']
        stub = env.dns if kind == 'dns-01' else env.http
        call = stub.calls[-1]
        assert call[0] == 'web1.ipa.test'
        assert call[-1] == client.key_authorization(body['token'])
        authz = client.get(authz_url).json()
        assert authz['status'] == 'valid'
        # only the challenge that was used is listed
        assert [c['type'] for c in authz['challenges']] == [kind]
        assert authz['expires'] == '2026-10-23T12:30:05Z'
        order = client.get(order_url).json()
        assert order['status'] == 'ready'
        assert order['expires'] == '2026-10-23T12:30:05Z'

    def test_failed_validation(self, env, client):
        response = client.new_order(['web1.ipa.test', 'web2.ipa.test'])
        order_url = response.header('Location')
        authz_url = response.body['authorizations'][0]
        authz = client.get(authz_url).json()
        challenge = client.challenge(authz, 'dns-01')
        result = client.post(challenge['url'], {})
        assert result.status == 200
        assert result.body['status'] == 'invalid'
        assert result.body['error']['type'] == \
            'urn:ietf:params:acme:error:dns'
        assert 'no TXT record' in result.body['error']['detail']
        assert 'validated' not in result.body
        authz = client.get(authz_url).json()
        assert authz['status'] == 'invalid'
        assert [c['status'] for c in authz['challenges']] == ['invalid']
        assert client.get(order_url).body['status'] == 'invalid'
        # an invalid challenge is final; re-posting returns it unchanged
        again = client.post(challenge['url'], {})
        assert again.body == result.body
        assert len(env.dns.calls) == 1
        stored = env.repo.get_challenge(challenge['url'].rsplit('/', 1)[1])
        assert json.loads(stored.error)['type'] == \
            'urn:ietf:params:acme:error:dns'

    def test_post_as_get_does_not_validate(self, env, client):
        authz_url = client.new_order(['web1.ipa.test']).body[
            'authorizations'][0]
        challenge = client.get(authz_url).json()['challenges'][0]
        response = client.get(challenge['url'])
        assert response.status == 200 and response.body['status'] == \
            'pending'
        assert not env.dns.calls and not env.http.calls

    def test_valid_challenge_is_idempotent(self, env, client):
        authz_url = client.new_order(['web1.ipa.test']).body[
            'authorizations'][0]
        first = complete_challenge(env, client, authz_url)
        again = client.post(first.body['url'], {})
        assert again.body == first.body
        assert len(env.dns.calls) == 1
        assert len(client.get(authz_url).json()['challenges']) == 1

    def test_other_challenge_after_completion(self, env, client):
        authz_url = client.new_order(['web1.ipa.test']).body[
            'authorizations'][0]
        authz = client.get(authz_url).json()
        complete_challenge(env, client, authz_url, 'dns-01')
        http = client.challenge(authz, 'http-01')
        assert_problem(client.post(http['url'], {}), 'malformed', 400,
                       'is valid')
        assert not env.http.calls

    def test_ready_only_when_all_authorizations_valid(self, env, client):
        response = client.new_order(['a.ipa.test', 'b.ipa.test'])
        url = response.header('Location')
        first, second = response.body['authorizations']
        complete_challenge(env, client, first)
        assert client.get(url).body['status'] == 'pending'
        complete_challenge(env, client, second, 'http-01')
        assert client.get(url).body['status'] == 'ready'

    def test_validation_updates_every_pending_order(self, env, client):
        response = client.new_order(['a.ipa.test'])
        url = response.header('Location')
        other_url = client.new_order(['a.ipa.test']).header('Location')
        complete_challenge(env, client, response.body['authorizations'][0])
        assert client.get(url).body['status'] == 'ready'
        # the second order has its own authorization (Dogtag semantics)
        assert client.get(other_url).body['status'] == 'pending'

    def test_concurrent_validation_is_guarded(self, env_factory):
        started = threading.Event()
        release = threading.Event()

        class SlowDNS(DNSChallengeStub):
            def validate(self, identifier, key_authorization):
                started.set()
                release.wait(10)
                return super().validate(identifier, key_authorization)

        dns = SlowDNS()
        env = env_factory(validators={'dns-01': dns,
                                      'http-01': HTTPChallengeStub()})
        env.dns = dns
        c = env.client()
        c.register()
        authz_url = c.new_order(['a.ipa.test']).body['authorizations'][0]
        authz = c.get(authz_url).json()
        challenge = c.challenge(authz, 'dns-01')
        dns.provision('a.ipa.test', c.key_authorization(challenge['token']))
        second = env.client(key=c.key)
        second.kid = c.kid
        result = {}
        worker = threading.Thread(target=lambda: result.update(
            r=c.post(challenge['url'], {})))
        worker.start()
        assert started.wait(10)
        busy = second.post(challenge['url'], {})
        assert busy.status == 200 and busy.body['status'] == 'processing'
        assert busy.header('Retry-After') == '1'
        release.set()
        worker.join(10)
        assert result['r'].body['status'] == 'valid'
        assert len(dns.calls) == 1

    def test_validation_concurrency_is_bounded(self, env_factory):
        """At most ``[acme] max_concurrent_validations`` validations run
        at once per process (both challenge types share the slots); a
        challenge POST beyond that is ``rateLimited`` at once, carries
        ``Retry-After`` and leaves the challenge pending (validation holds
        a request thread for up to the validator timeout, SEC2-3)."""
        release = threading.Event()
        cond = threading.Condition()
        state = {'active': 0, 'peak': 0, 'calls': 0}

        class Tarpit:
            """Validator target that never answers until released."""

            def validate(self, identifier, *args):
                with cond:
                    state['active'] += 1
                    state['calls'] += 1
                    state['peak'] = max(state['peak'], state['active'])
                    cond.notify_all()
                try:
                    release.wait(10)
                    return validators_mod.ValidationResult(
                        False, errors.ConnectionProblem(
                            "Unable to validate %s: timed out"
                            % identifier))
                finally:
                    with cond:
                        state['active'] -= 1

        tarpit = Tarpit()
        env = env_factory(validators={'dns-01': tarpit, 'http-01': tarpit},
                          max_concurrent_validations=2, http01_timeout=7,
                          dns01_timeout=3)
        c = env.client()
        c.register()
        authz_urls = c.new_order(['a.ipa.test', 'b.ipa.test',
                                  'c.ipa.test']).body['authorizations']
        challenges = [c.challenge(c.get(url).json(), kind) for url, kind in
                      zip(authz_urls, ('dns-01', 'http-01', 'dns-01'))]
        results = {}

        def answer(index):
            other = env.client(key=c.key)
            other.kid = c.kid
            results[index] = other.post(challenges[index]['url'], {})

        workers = [threading.Thread(target=answer, args=(i,))
                   for i in (0, 1)]
        try:
            for worker in workers:
                worker.start()
            with cond:
                assert cond.wait_for(lambda: state['active'] == 2, 10)
            limited = c.post(challenges[2]['url'], {})
            assert_problem(limited, 'rateLimited', 429,
                           'Too many challenge validations')
            assert limited.header('Retry-After') == '7'
            assert state['calls'] == 2 and state['active'] == 2
            challenge_id = challenges[2]['url'].rsplit('/', 1)[1]
            assert env.repo.get_challenge(challenge_id).status == 'pending'
            assert c.get(authz_urls[2]).json()['status'] == 'pending'
            # reads are never limited
            read = c.get(challenges[2]['url'])
            assert read.status == 200 and read.body['status'] == 'pending'
            # a challenge being validated is reported as processing
            busy = c.post(challenges[0]['url'], {})
            assert busy.status == 200
            assert busy.body['status'] == 'processing'
        finally:
            release.set()
            for worker in workers:
                worker.join(10)
        assert [results[i].body['status'] for i in (0, 1)] == \
            ['invalid', 'invalid']
        # the slots are free again: the limited challenge can be retried
        retried = c.post(challenges[2]['url'], {})
        assert retried.status == 200, retried.body
        assert retried.body['status'] == 'invalid'
        assert state['calls'] == 3 and state['peak'] == 2

    def test_validation_slot_released_after_failure(self, env_factory):
        """A validation that fails with an exception frees its slot."""
        dns = DNSChallengeStub()
        env = env_factory(validators={'dns-01': dns,
                                      'http-01': HTTPChallengeStub()},
                          max_concurrent_validations=1)
        env.dns = dns
        c = env.client()
        c.register()
        authz_url = c.new_order(['web1.ipa.test']).body['authorizations'][0]
        original = env.repo.update_challenge

        def failing(record, expected_status=None):
            if record.status == 'valid':
                raise errors.StorageUnavailable('down')
            return original(record, expected_status=expected_status)

        env.repo.update_challenge = failing
        assert complete_challenge(env, c, authz_url).status == 503
        env.repo.update_challenge = original
        result = complete_challenge(env, c, authz_url)
        assert result.status == 200, result.body
        assert result.body['status'] == 'valid'

    def test_validation_lost_to_another_server(self, env, client):
        """Another process or server moved the challenge to processing
        first (LDAP compare-and-swap): this one does not validate."""
        response = client.new_order(['web1.ipa.test'])
        authz_url = response.body['authorizations'][0]
        challenge = client.challenge(client.get(authz_url).json(), 'dns-01')
        challenge_id = challenge['url'].rsplit('/', 1)[1]
        env.dns.provision('web1.ipa.test',
                          client.key_authorization(challenge['token']))
        original = env.repo.update_challenge

        def racing(record, expected_status=None):
            if expected_status == 'pending':
                stored = env.repo.get_challenge(challenge_id)
                stored.status = 'processing'
                original(stored)
            return original(record, expected_status=expected_status)

        env.repo.update_challenge = racing
        result = client.post(challenge['url'], {})
        assert result.status == 200
        assert result.body['status'] == 'processing'
        assert result.header('Retry-After') == '1'
        assert not env.dns.calls
        assert client.get(authz_url).json()['status'] == 'pending'

    def test_storage_failure_resets_processing(self, env, client):
        """A challenge never stays processing after a failed write."""
        response = client.new_order(['web1.ipa.test'])
        authz_url = response.body['authorizations'][0]
        challenge = client.challenge(client.get(authz_url).json(), 'dns-01')
        challenge_id = challenge['url'].rsplit('/', 1)[1]
        env.dns.provision('web1.ipa.test',
                          client.key_authorization(challenge['token']))
        original = env.repo.update_challenge
        seen = []

        def failing(record, expected_status=None):
            seen.append((record.status, expected_status))
            if record.status == 'valid':
                raise errors.StorageUnavailable('down')
            return original(record, expected_status=expected_status)

        env.repo.update_challenge = failing
        result = client.post(challenge['url'], {})
        assert result.status == 503, result.body
        assert seen == [('processing', 'pending'),
                        ('valid', 'processing'),
                        ('pending', 'processing')]
        assert env.repo.get_challenge(challenge_id).status == 'pending'
        env.repo.update_challenge = original
        result = client.post(challenge['url'], {})
        assert result.body['status'] == 'valid'

    def test_validator_exception(self, env_factory):
        class Broken:
            def validate(self, *args):
                raise RuntimeError('boom')

        class Garbage:
            def validate(self, *args):
                return None

        env = env_factory(validators={'dns-01': Broken(),
                                      'http-01': Garbage()})
        c = env.client()
        c.register()
        for kind, ptype in (('dns-01', 'serverInternal'),
                            ('http-01', 'incorrectResponse')):
            authz_url = c.new_order(['%s.ipa.test' % kind[:3]]).body[
                'authorizations'][0]
            challenge = c.challenge(c.get(authz_url).json(), kind)
            response = c.post(challenge['url'], {})
            assert response.body['status'] == 'invalid'
            assert response.body['error']['type'].endswith(ptype)

    def test_wildcard_needs_dns01(self, env, client):
        """A wildcard authorization of a Dogtag peer with http-01."""
        now = env.clock.now()
        authz = service_mod.ACMEAuthorizationRecord(
            id='WiLdCaRd01', account_id=client.thumbprint, created=now,
            expires=now + datetime.timedelta(minutes=30),
            identifier=('dns', 'ipa.test'), wildcard=True, status='pending')
        env.repo.add_authorization(authz)
        env.repo.add_challenge(service_mod.ACMEChallengeRecord(
            id='HtTp010000', account_id=client.thumbprint,
            authorization_id='WiLdCaRd01', challenge_type='http-01',
            status='pending', token=protocol.new_token(), validated_at=None,
            error=None))
        response = client.post(BASE + '/chall/HtTp010000', {})
        assert_problem(response, 'malformed', 400, 'dns-01')
        assert not env.http.calls


# ---------------------------------------------------------------------------
# Finalize
# ---------------------------------------------------------------------------

class TestFinalize:
    def test_issue(self, env, client):
        url, order = ready_order(env, client, ('web1.ipa.test',
                                               'www.ipa.test'))
        csr = make_csr(['web1.ipa.test', 'www.ipa.test'])
        env.clock.advance(10)
        response = client.finalize(order, csr)
        assert response.status == 200
        assert response.header('Location') == url
        body = response.body
        assert body['status'] == 'valid'
        assert body['expires'] == '2026-10-23T12:30:10Z'
        assert body['authorizations'] == order['authorizations']
        cert_url = body['certificate']
        cert_id = cert_url.rsplit('/', 1)[1]
        record = list(env.ca.records.values())[0]
        assert cert_id == protocol.certificate_id(record.serial)
        assert client.get(url).body == body
        call, = env.ca.calls
        assert call['profile_id'] == 'acmeIPAServerCert'
        assert call['inputs'] == {
            'cert_request_type': 'pkcs10',
            'cert_request': base64.b64encode(csr).decode('ascii')}
        token = call['auth_token']
        assert token.authenticator == 'passwdUserDBAuthMgr'
        assert token.uid == 'acme-ca1.ipa.test'
        assert token.user_dn == 'uid=acme-ca1.ipa.test,ou=people,o=ipaca'
        assert token.groups == frozenset(['Enterprise ACME Administrators'])
        assert token.auth_time == env.clock.now_ms()
        # the auth_token.* keys of GOLD/requests/enrollment-acme.ldif
        assert token.to_extdata() == {
            'auth_token.authmgrinstname': 'passwdUserDBAuthMgr',
            'auth_token.authmanagerid': 'passwdUserDBAuthMgr',
            'auth_token.uid': 'acme-ca1.ipa.test',
            'auth_token.userid': 'acme-ca1.ipa.test',
            'auth_token.userdn': 'uid=acme-ca1.ipa.test,ou=people,o=ipaca',
            'auth_token.authtime': str(env.clock.now_ms())}
        assert call['remote_addr'] == CLIENT_ADDR
        audit, = env.audit.events('ACME_ORDER_FINALIZE')
        assert audit[2] == 'Success'
        assert audit[3]['CertSerialNum'] == '0x%x' % record.serial
        assert audit[3]['Identifiers'] == 'web1.ipa.test,www.ipa.test'

    def test_certbot_style_csr(self, env, client):
        """certbot sends an empty subject and SANs only."""
        _url, order = ready_order(env, client, ('web1.ipa.test',))
        response = client.finalize(order, make_csr(['web1.ipa.test'],
                                                   subject=''))
        assert response.body['status'] == 'valid'

    def test_csr_cn_only(self, env, client):
        _url, order = ready_order(env, client, ('web1.ipa.test',))
        csr = make_csr(subject='CN=WEB1.ipa.test', san=[])
        assert client.finalize(order, csr).body['status'] == 'valid'

    def test_padded_standard_base64(self, env, client):
        _url, order = ready_order(env, client)
        csr = base64.b64encode(make_csr(['web1.ipa.test'])).decode()
        response = client.post(order['finalize'], {'csr': csr})
        assert response.body['status'] == 'valid'

    def test_not_ready(self, env, client):
        response = client.new_order(['web1.ipa.test'])
        order_id = response.header('Location').rsplit('/', 1)[1]
        result = client.finalize(response.body,
                                 make_csr(['web1.ipa.test']))
        assert_problem(result, 'orderNotReady', 403,
                       'Order not ready: %s' % order_id)
        assert env.repo.get_order(order_id).status == 'pending'
        assert not env.ca.calls

    def test_finalize_twice(self, env, client):
        _url, order = ready_order(env, client)
        assert client.finalize(order, make_csr(['web1.ipa.test'])).status \
            == 200
        assert_problem(client.finalize(order, make_csr(['web1.ipa.test'])),
                       'orderNotReady', 403)
        assert len(env.ca.calls) == 1

    @pytest.mark.parametrize('csr_args, detail', [
        ((['web1.ipa.test', 'evil.ipa.test'],), 'Unauthorized DNS names: '
         'evil.ipa.test'),
        ((['web1.ipa.test'], 'CN=other.ipa.test'), 'Unauthorized DNS names'),
        (([], ''), 'Missing DNS names from order: web1.ipa.test'),
        ((['web1.ipa.test'], 'CN=web1.ipa.test,O=IPA.TEST'),
         'CSR subject may only contain common names'),
    ])
    def test_csr_names(self, env, client, csr_args, detail):
        url, order = ready_order(env, client)
        response = client.finalize(order, make_csr(*csr_args))
        assert_problem(response, 'badCSR', 400, detail)
        stored = client.get(url).json()
        assert stored['status'] == 'invalid'
        assert stored['error']['type'] == 'urn:ietf:params:acme:error:badCSR'
        assert detail in stored['error']['detail']
        assert not env.ca.calls

    def test_csr_non_dns_san(self, env, client):
        _url, order = ready_order(env, client)
        csr = make_csr(subject='', san=[
            x509.DNSName('web1.ipa.test'),
            x509.IPAddress(ipaddress.ip_address('10.0.0.1'))])
        assert_problem(client.finalize(order, csr), 'badCSR', 400,
                       'Unsupported identifier')

    def test_csr_with_account_key(self, env):
        key = cached_rsa_key(1)
        c = env.client(key=jwk_from_private_key(key))
        c.register()
        _url, order = ready_order(env, c)
        assert_problem(c.finalize(order, make_csr(['web1.ipa.test'],
                                                  key=key)),
                       'badCSR', 400, 'account key')

    @pytest.mark.parametrize('encoding', ['rsa-without-null',
                                          'ec-compressed'])
    def test_csr_with_account_key_other_encoding(self, env, encoding):
        """The keys are compared as keys: a CSR that encodes the account
        key otherwise than the JWK (RSA without NULL parameters, a
        compressed EC point) is refused too (CRYPTO-2 follow-up)."""
        from cryptography.hazmat.primitives.asymmetric import ec
        from ipaserver.ca.x509 import der
        from ipatests.test_ipaserver.test_ca.test_profile_support import (
            resign_csr, spki_of, strip_algid_params)
        if encoding == 'rsa-without-null':
            key = cached_rsa_key(1)
            spki = strip_algid_params(spki_of(key))
        else:
            key = ec.generate_private_key(ec.SECP256R1())
            algid, _bits = der.split_sequence(spki_of(key))
            point = key.public_key().public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.CompressedPoint)
            spki = der.encode_sequence([algid, der.encode_bit_string(point)])
        assert spki != spki_of(key)
        c = env.client(key=jwk_from_private_key(key))
        c.register()
        _url, order = ready_order(env, c)
        csr = resign_csr(make_csr(['web1.ipa.test'], key=key), key, spki)
        assert_problem(c.finalize(order, csr), 'badCSR', 400, 'account key')
        assert not env.ca.calls

    @pytest.mark.parametrize('csr', [None, 5, '', 'AA=A', '!!!!', 'A',
                                     b64url(b'\x30\x03\x02\x01\x00')])
    def test_csr_encoding(self, env, client, csr):
        url, order = ready_order(env, client)
        payload = {} if csr is None else {'csr': csr}
        assert_problem(client.post(order['finalize'], payload), 'badCSR')
        assert client.get(url).body['status'] == 'invalid'

    def test_csr_bad_signature(self, env, client):
        _url, order = ready_order(env, client)
        csr = bytearray(make_csr(['web1.ipa.test']))
        csr[-5] ^= 0xff
        assert_problem(client.finalize(order, bytes(csr)), 'badCSR', 400,
                       'Invalid certificate request')

    def test_payload_required(self, env, client):
        _url, order = ready_order(env, client)
        assert_problem(client.post(order['finalize'], None), 'malformed')

    def test_rejected_by_profile(self, env, client):
        url, order = ready_order(env, client)
        env.ca.reject = 'Key Type RSA Not Matched'
        response = client.finalize(order, make_csr(['web1.ipa.test']))
        assert_problem(response, 'badCSR', 400,
                       'Unable to generate certificate: Key Type RSA Not '
                       'Matched')
        assert client.get(url).body['status'] == 'invalid'
        audit, = env.audit.events('ACME_ORDER_FINALIZE')
        assert audit[2] == 'Failure'
        assert 'Key Type RSA' in audit[3]['Info']

    @pytest.mark.parametrize('error, ptype, status', [
        (errors.BadRequestException('Invalid key size'), 'badCSR', 400),
        (errors.PKIException('Unable to create enrollment request'),
         'serverInternal', 500),
        (errors.StorageUnavailable('down'), 'serverInternal', 503),
        (errors.ProfileError('unexpected'), 'serverInternal', 500),
    ])
    def test_engine_errors(self, env, client, error, ptype, status):
        url, order = ready_order(env, client)
        env.ca.enroll_error = error
        response = client.finalize(order, make_csr(['web1.ipa.test']))
        assert response.status == status
        assert problem_type(response) == ptype
        # never stuck in processing
        assert client.get(url).body['status'] == 'invalid'

    def test_pending_request_is_approved(self, env, client):
        _url, order = ready_order(env, client)
        env.ca.pending = True
        response = client.finalize(order, make_csr(['web1.ipa.test']))
        assert response.body['status'] == 'valid'
        (_rid, agent), = env.ca.approvals
        assert agent.uid == 'acme-ca1.ipa.test'

    def test_wildcard_certificate(self, env_factory):
        env = env_factory(wildcard='true')
        c = env.client()
        c.register()
        _url, order = ready_order(env, c, ('*.apps.ipa.test',))
        response = c.finalize(order, make_csr(['*.apps.ipa.test']))
        assert response.body['status'] == 'valid'
        _url, order = ready_order(env, c, ('*.web.ipa.test',))
        assert_problem(c.finalize(order, make_csr(['web.ipa.test'])),
                       'badCSR', 400, 'Unauthorized DNS names: web.ipa.test')

    def test_expired_authorization(self, env, client):
        url, order = ready_order(env, client)
        authz_id = order['authorizations'][0].rsplit('/', 1)[1]
        stored = env.repo.get_authorization(authz_id)
        stored.expires = env.clock.now()
        env.repo.update_authorization(stored)
        response = client.finalize(order, make_csr(['web1.ipa.test']))
        assert_problem(response, 'orderNotReady', 403, 'expired')
        assert client.get(url).body['status'] == 'invalid'

    def test_finalize_lost_to_another_server(self, env, client):
        """ready -> processing is a compare-and-swap in LDAP: of two
        servers finalizing one order only one issues."""
        url, order = ready_order(env, client)
        order_id = url.rsplit('/', 1)[1]
        original = env.repo.update_order

        def racing(record, expected_status=None):
            if expected_status == 'ready':
                stored = env.repo.get_order(order_id)
                stored.status = 'processing'
                original(stored)
            return original(record, expected_status=expected_status)

        env.repo.update_order = racing
        response = client.finalize(order, make_csr(['web1.ipa.test']))
        assert_problem(response, 'orderNotReady', 403, 'being processed')
        assert not env.ca.calls
        assert env.repo.get_order(order_id).status == 'processing'

    def test_processing_order_has_retry_after(self, env, client):
        url, order = ready_order(env, client)
        order_id = url.rsplit('/', 1)[1]
        stored = env.repo.get_order(order_id)
        stored.status = 'processing'
        env.repo.update_order(stored)
        response = client.get(url)
        assert response.body['status'] == 'processing'
        assert response.header('Retry-After') == '1'
        assert_problem(client.finalize(order, make_csr(['web1.ipa.test'])),
                       'orderNotReady')


# ---------------------------------------------------------------------------
# Certificate download
# ---------------------------------------------------------------------------

class TestCertificate:
    def test_download(self, env, client, ca_keypair):
        order, _response = issue(env, client, ['web1.ipa.test'])
        response = client.get(order['certificate'])
        assert response.status == 200
        assert response.content_type == 'application/pem-certificate-chain'
        assert response.header('Replay-Nonce')
        record = list(env.ca.records.values())[0]
        text = response.body.decode('ascii')
        assert pem_to_ders(text) == [record.certificate, ca_keypair.der]
        # RFC 7468 strict: 64 character lines, LF
        lines = text.splitlines()
        assert '\r' not in text
        assert all(len(line) <= 64 for line in lines)
        x509.load_pem_x509_certificates(response.body)

    def test_chain_deduplicated(self, env, client, ca_keypair):
        env.ca.chain_extra = [ca_keypair.der]
        order, _response = issue(env, client, ['web1.ipa.test'])
        ders = pem_to_ders(client.get(order['certificate']).body)
        assert len(ders) == 2

    def test_ownership(self, env, client):
        order, _response = issue(env, client, ['web1.ipa.test'])
        other = env.client()
        other.register()
        assert_problem(other.get(order['certificate']), 'unauthorized',
                       403)

    @pytest.mark.parametrize('cert_id', [
        'AA', 'AAAA', '_w', 'x' * 30, 'a!b',
        # 161 bit serial: more than RFC 5280 allows
        protocol.certificate_id(1 << 160)])
    def test_not_found(self, env, client, cert_id):
        response = client.get(BASE + '/cert/' + cert_id)
        assert_problem(response, 'malformed', 404)

    def test_certificate_without_order(self, env, client, ca_keypair):
        record = env.ca.add_record(ca_keypair.der)
        cert_id = protocol.certificate_id(record.serial)
        assert_problem(client.get(BASE + '/cert/' + cert_id), 'malformed',
                       404)

    def test_record_gone(self, env, client):
        order, _response = issue(env, client, ['web1.ipa.test'])
        env.ca.records.clear()
        assert_problem(client.get(order['certificate']), 'malformed', 404)

    def test_payload_rejected(self, env, client):
        order, _response = issue(env, client, ['web1.ipa.test'])
        assert_problem(client.post(order['certificate'], {'a': 1}),
                       'malformed', 400)


# ---------------------------------------------------------------------------
# Revocation
# ---------------------------------------------------------------------------

def issued(env, client, names=('web1.ipa.test',)):
    """Issue a certificate; returns ``(der, record)``."""
    key = cached_rsa_key(2)
    issue(env, client, list(names), csr=make_csr(list(names), key=key))
    record = list(env.ca.records.values())[-1]
    return record.certificate, record, key


class TestRevocation:
    def test_by_account_that_ordered(self, env, client):
        der, record, _key = issued(env, client)
        response = client.revoke(der, reason=4)
        assert response.status == 200
        assert response.body is None
        assert response.header('Replay-Nonce')
        (serial, reason, agent), = env.ca.revocations
        assert (serial, reason) == (record.serial, 4)
        assert agent.uid == 'acme-ca1.ipa.test'
        audit, = env.audit.events('ACME_REVOKE')
        assert audit[1] == client.thumbprint
        assert audit[3] == {'CertSerialNum': '0x%x' % record.serial,
                            'RevokeReasonNum': 4, 'Authorization': 'order',
                            'AccountID': client.thumbprint,
                            'ClientAddress': CLIENT_ADDR}
        assert_problem(client.revoke(der), 'alreadyRevoked', 400)

    def test_default_reason(self, env, client):
        der, _record, _key = issued(env, client)
        assert client.revoke(der).status == 200
        assert env.ca.revocations[0][1] == 0

    def test_by_certificate_key(self, env, client):
        der, _record, key = issued(env, client)
        stranger = env.client()
        response = stranger.revoke(der, reason=1,
                                   key=jwk_from_private_key(key))
        assert response.status == 200
        audit, = env.audit.events('ACME_REVOKE')
        assert audit[1] == 'certificate-key'
        assert audit[3]['Authorization'] == 'certificate-key'
        assert 'AccountID' not in audit[3]

    def test_wrong_certificate_key(self, env, client):
        der, _record, _key = issued(env, client)
        response = env.client().revoke(der, key=jwk_key())
        assert_problem(response, 'unauthorized', 403, 'certificate key')
        assert not env.ca.revocations

    def test_by_account_with_authorizations(self, env, client):
        der, _record, _key = issued(env, client, ('web1.ipa.test',
                                                  'www.ipa.test'))
        other = env.client()
        other.register()
        assert_problem(other.revoke(der), 'unauthorized', 403,
                       'no authorizations')
        ready_order(env, other, ('web1.ipa.test',))
        assert_problem(other.revoke(der), 'unauthorized', 403,
                       'www.ipa.test')
        ready_order(env, other, ('www.ipa.test',))
        assert other.revoke(der).status == 200
        audit, = env.audit.events('ACME_REVOKE')
        assert audit[3]['Authorization'] == 'authorizations'

    def test_expired_authorizations_do_not_count(self, env, client):
        der, _record, _key = issued(env, client)
        other = env.client()
        other.register()
        ready_order(env, other)
        env.clock.advance(minutes=31)
        other.nonce = None
        assert_problem(other.revoke(der), 'unauthorized', 403)

    def test_wildcard_matching_is_strict(self, env_factory):
        env = env_factory(wildcard='true')
        owner = env.client()
        owner.register()
        der, _record, _key = issued(env, owner, ('*.apps.ipa.test',))
        other = env.client()
        other.register()
        ready_order(env, other, ('apps.ipa.test',))
        assert_problem(other.revoke(der), 'unauthorized', 403,
                       '*.apps.ipa.test')
        ready_order(env, other, ('*.apps.ipa.test',))
        assert other.revoke(der).status == 200

    def test_non_dns_names_never_authorized(self, env, client, ca_keypair):
        now = env.clock.now()
        key = cached_rsa_key(3)
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name.from_rfc4514_string(
                    'CN=web1.ipa.test'))
                .issuer_name(ca_keypair.certificate.subject)
                .public_key(key.public_key()).serial_number(1 << 127 | 5)
                .not_valid_before(now)
                .not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([
                    x509.DNSName('web1.ipa.test'),
                    x509.RFC822Name('admin@ipa.test')]), critical=False)
                .sign(ca_keypair.private_key, hashes.SHA256()))
        der = cert.public_bytes(serialization.Encoding.DER)
        env.ca.add_record(der)
        ready_order(env, client)
        assert_problem(client.revoke(der), 'unauthorized', 403)

    @pytest.mark.parametrize('reason', [7, 8, 11, -1, True, '1', 1.0])
    def test_reason(self, env, client, reason):
        der, _record, _key = issued(env, client)
        assert_problem(client.revoke(der, reason=reason),
                       'badRevocationReason', 400)
        assert not env.ca.revocations

    def test_unknown_or_forged_certificate(self, env, client, ca_keypair):
        der, record, _key = issued(env, client)
        forged = make_forged(ca_keypair, record.serial)
        assert_problem(client.revoke(forged), 'malformed', 404,
                       'not issued by this CA')
        env.ca.records.clear()
        assert_problem(client.revoke(der), 'malformed', 404)
        assert not env.ca.revocations

    def test_ca_certificate(self, env, client, ca_keypair):
        env.ca.add_record(ca_keypair.der)
        response = env.client().revoke(
            ca_keypair.der, key=jwk_from_private_key(ca_keypair.private_key))
        assert_problem(response, 'unauthorized', 403, 'CA certificates')
        assert not env.ca.revocations

    @pytest.mark.parametrize('payload', [
        None, {}, {'certificate': 5}, {'certificate': '!!!'},
        {'certificate': b64url(b'not a certificate')}])
    def test_payload(self, env, client, payload):
        response = client.post(BASE + '/revoke-cert', payload)
        assert_problem(response, 'malformed', 400)

    def test_deactivated_account(self, env, client):
        der, _record, _key = issued(env, client)
        client.post(client.kid, {'status': 'deactivated'})
        assert_problem(client.revoke(der), 'unauthorized', 401)

    @pytest.mark.parametrize('error, ptype', [
        (errors.UnauthorizedException('Certificate 0x1 is a CA signing '
                                      'certificate'), 'unauthorized'),
        (errors.BadRequestException('Invalid revocation'), 'malformed'),
        (errors.PKIException('Internal error'), 'serverInternal'),
    ])
    def test_engine_errors(self, env, client, error, ptype):
        der, _record, _key = issued(env, client)
        env.ca.revoke_error = error
        assert problem_type(client.revoke(der)) == ptype
        audit, = env.audit.events('ACME_REVOKE')
        assert audit[2] == 'Failure'

    def test_engine_already_revoked_race(self, env, client):
        der, record, _key = issued(env, client)

        def revoke(serial, *args, **kwargs):
            env.ca.records[serial] = type(record)(
                serial=serial, certificate=der, status='REVOKED')
            raise errors.BadRequestException('certificate #%x has already '
                                             'been revoked' % serial)
        env.ca.revoke_certificate = revoke
        assert_problem(client.revoke(der), 'alreadyRevoked')


def make_forged(ca_keypair, serial):
    """A certificate with the serial of an issued one, other content."""
    now = datetime.datetime(2026, 10, 23, tzinfo=UTC)
    key = cached_rsa_key(4)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name.from_rfc4514_string('CN=web1.ipa.test'))
            .issuer_name(ca_keypair.certificate.subject)
            .public_key(key.public_key()).serial_number(serial)
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(ca_keypair.private_key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


# ---------------------------------------------------------------------------
# Maintenance
# ---------------------------------------------------------------------------

class TestMaintenance:
    def test_prunes_expired_objects(self, env, client):
        issue(env, client, ['web1.ipa.test'])
        client.new_order(['web2.ipa.test'])
        env.service.new_nonce()
        assert env.repo.orders and env.repo.challenges
        result = env.service.maintenance()
        assert result == {'nonces': 0, 'orders': 0, 'authorizations': 0,
                          'challenges': 0, 'errors': []}
        later = env.clock.now() + datetime.timedelta(minutes=31)
        result = env.service.maintenance(later)
        assert result['orders'] == 2
        # two authorizations and their four challenges
        assert result['authorizations'] == 6
        assert result['nonces'] >= 1
        assert result['errors'] == []
        assert not env.repo.orders and not env.repo.authorizations
        assert not env.repo.challenges
        # accounts are never pruned (Dogtag)
        assert env.repo.accounts

    def test_batches(self, env, client, monkeypatch):
        monkeypatch.setattr(service_mod, 'MAINTENANCE_BATCH', 1)
        monkeypatch.setattr(service_mod, 'MAINTENANCE_ROUNDS', 2)
        for i in range(3):
            client.new_order(['h%d.ipa.test' % i])
        later = env.clock.now() + datetime.timedelta(hours=1)
        assert env.service.maintenance(later)['orders'] == 2
        assert env.service.maintenance(later)['orders'] == 1

    def test_errors_are_reported(self, env):
        env.repo.fail = errors.StorageUnavailable('down')

        def broken(now):
            raise errors.StorageUnavailable('sqlite')
        env.nonce_store.purge = broken
        result = env.service.maintenance()
        assert result['errors'] == ['nonces', 'orders', 'authorizations',
                                    'challenges']

    def test_runs_while_disabled(self, env, client):
        client.new_order(['web1.ipa.test'])
        env.service.set_enabled(False, None)
        later = env.clock.now() + datetime.timedelta(hours=1)
        assert env.service.maintenance(later)['orders'] == 1

    @pytest.mark.parametrize('now', ['now', datetime.datetime(2026, 1, 1)])
    def test_invalid_now(self, env, now):
        with pytest.raises(errors.CAValueError):
            env.service.maintenance(now)


# ---------------------------------------------------------------------------
# Full flows on both repositories (fake and 389-ds)
# ---------------------------------------------------------------------------

class TestFlows:
    def test_dns01_issue_download_revoke(self, any_env, ca_keypair):
        env = any_env
        c = env.client()
        assert c.register(contact=['mailto:acme@ipa.test']).status == 201
        assert c.register(only_existing=True, agree=None).status == 200
        assert c.post(c.kid, {'contact': ['mailto:acme2@ipa.test']}).body[
            'contact'] == ['mailto:acme2@ipa.test']
        order, response = issue(env, c, ['acme1.ipa.test'])
        assert response.status == 200 and order['status'] == 'valid'
        chain = c.get(order['certificate'])
        record = env.ca.get_certificate(
            protocol.serial_from_certificate_id(
                order['certificate'].rsplit('/', 1)[1]))
        assert pem_to_ders(chain.body) == [record.certificate,
                                           ca_keypair.der]
        assert c.get(c.kid + '/orders').body == {
            'orders': [order['finalize'][:-len('/finalize')]]}
        assert c.revoke(record.certificate, reason=4).status == 200
        assert_problem(c.revoke(record.certificate), 'alreadyRevoked')

    def test_http01_and_failures(self, any_env):
        env = any_env
        c = env.client(key=jwk_key('rsa'))
        c.register()
        order, response = issue(env, c, ['web1.ipa.test', 'www.ipa.test'],
                                challenge_type='http-01')
        assert order['status'] == 'valid'
        failing = c.new_order(['acme4.ipa.test'])
        authz_url = failing.body['authorizations'][0]
        challenge = c.challenge(c.get(authz_url).json(), 'http-01')
        assert c.post(challenge['url'], {}).body['status'] == 'invalid'
        assert c.get(authz_url).body['status'] == 'invalid'
        assert c.get(failing.header('Location')).body['status'] == \
            'invalid'
        not_ready = c.new_order(['acme5.ipa.test'])
        assert_problem(c.finalize(not_ready.body,
                                  make_csr(['acme5.ipa.test'])),
                       'orderNotReady', 403)

    def test_deactivation_and_maintenance(self, any_env):
        env = any_env
        c = env.client()
        c.register()
        pending = c.new_order(['acme3.ipa.test'])
        authz_url = pending.body['authorizations'][0]
        assert c.post(c.kid, {'status': 'deactivated'}).body['status'] == \
            'deactivated'
        assert_problem(c.new_order(['acme3.ipa.test']), 'unauthorized', 401)
        stored = env.repo.get_authorization(authz_url.rsplit('/', 1)[1])
        assert stored.status == 'deactivated'
        later = env.clock.now() + datetime.timedelta(minutes=31)
        result = env.service.maintenance(later)
        assert result['orders'] == 1 and result['errors'] == []
        with pytest.raises(errors.EntryNotFound):
            env.repo.get_authorization(authz_url.rsplit('/', 1)[1])
        assert env.repo.get_account(c.thumbprint).status == 'deactivated'

    def test_enable_switch(self, any_env):
        env = any_env
        assert env.service.is_enabled()
        env.service.set_enabled(False, None)
        assert env.service.directory().status == 503
        assert env.repo.get_enabled() is False
        env.service.set_enabled(True, None)
        assert env.service.directory().status == 200


# ---------------------------------------------------------------------------
# Validators served locally
# ---------------------------------------------------------------------------

class _ChallengeHandler(http.server.BaseHTTPRequestHandler):
    files = {}

    def do_GET(self):
        host = self.headers.get('Host', '').rsplit(':', 1)[0]
        body = self.files.get((host, self.path))
        if body is None:
            self.send_response(404)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        data = body.encode('ascii')
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture
def challenge_server():
    """Local HTTP server answering http-01 requests by Host and path."""
    handler = type('Handler', (_ChallengeHandler,), {'files': {}})
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, handler.files
    finally:
        server.shutdown()
        server.server_close()


class FakeTXTResolver:
    """dnspython-like resolver answering TXT queries from a dict."""

    class _Rdata:
        def __init__(self, value):
            self.strings = [value.encode('ascii')]

    class _Answer:
        def __init__(self, rrset):
            self.rrset = rrset

    def __init__(self):
        self.records = {}
        self.queries = []

    def resolve(self, qname, rdtype, search=False, raise_on_no_answer=True,
                lifetime=None):
        """dnspython ``Resolver.resolve`` subset."""
        name = str(qname).rstrip('.')
        self.queries.append((name, rdtype))
        values = self.records.get(name)
        if not values:
            raise dns.resolver.NXDOMAIN()
        return self._Answer([self._Rdata(v) for v in values])


class TestServedLocally:
    def _env(self, acme_config_factory, fixed_clock, ca_keypair, port,
             resolver, **options):
        config = acme_config_factory(
            validation_allow_networks='127.0.0.0/8', **options)

        def connector(address, port_, host, path, tls, timeout, max_body):
            if port_ == 80:
                port_ = port
            return validators_mod.fetch(address, port_, host, path, tls,
                                        timeout, max_body)
        http01 = validators_mod.HTTP01Validator(
            config, resolver=lambda name: ['127.0.0.1'],
            connector=connector)
        dns01 = validators_mod.DNS01Validator(config, resolver=resolver)
        return make_env(config, fixed_clock, ca_keypair,
                        validators={'http-01': http01, 'dns-01': dns01})

    def test_http01_and_dns01(self, acme_config_factory, fixed_clock,
                              ca_keypair, challenge_server):
        server, files = challenge_server
        resolver = FakeTXTResolver()
        env = self._env(acme_config_factory, fixed_clock, ca_keypair,
                        server.server_address[1], resolver)
        c = env.client()
        c.register()
        response = c.new_order(['web1.ipa.test', 'www.ipa.test'])
        http_authz, dns_authz = response.body['authorizations']
        challenge = c.challenge(c.get(http_authz).json(), 'http-01')
        files[('web1.ipa.test', '/.well-known/acme-challenge/' +
               challenge['token'])] = c.key_authorization(
                   challenge['token']) + '\n'
        result = c.post(challenge['url'], {})
        assert result.body['status'] == 'valid', result.body
        challenge = c.challenge(c.get(dns_authz).json(), 'dns-01')
        resolver.records['_acme-challenge.www.ipa.test'] = [
            'unrelated', protocol.dns01_digest(
                c.key_authorization(challenge['token']))]
        result = c.post(challenge['url'], {})
        assert result.body['status'] == 'valid', result.body
        assert resolver.queries == [('_acme-challenge.www.ipa.test',
                                     'TXT')]
        order = c.get(response.header('Location')).json()
        assert order['status'] == 'ready'
        finalized = c.finalize(order, make_csr(['web1.ipa.test',
                                                'www.ipa.test']))
        assert finalized.body['status'] == 'valid'

    def test_http01_wrong_answer(self, acme_config_factory, fixed_clock,
                                 ca_keypair, challenge_server):
        server, files = challenge_server
        env = self._env(acme_config_factory, fixed_clock, ca_keypair,
                        server.server_address[1], FakeTXTResolver())
        c = env.client()
        c.register()
        authz_url = c.new_order(['web1.ipa.test']).body['authorizations'][0]
        challenge = c.challenge(c.get(authz_url).json(), 'http-01')
        files[('web1.ipa.test', '/.well-known/acme-challenge/' +
               challenge['token'])] = 'wrong'
        result = c.post(challenge['url'], {})
        assert result.body['status'] == 'invalid'
        assert result.body['error']['type'].endswith('incorrectResponse')
        # the response body is never echoed
        assert 'wrong' not in result.body['error']['detail']

    def test_http01_ssrf_refused(self, acme_config_factory, fixed_clock,
                                 ca_keypair, challenge_server):
        """Without the allow-list a name resolving to loopback is
        refused before any connection is made."""
        server, files = challenge_server
        config = acme_config_factory()
        calls = []

        def connector(*args):
            calls.append(args)
            raise AssertionError("must not connect")
        http01 = validators_mod.HTTP01Validator(
            config, resolver=lambda name: ['127.0.0.1'], connector=connector)
        env = make_env(config, fixed_clock, ca_keypair,
                       validators={'http-01': http01,
                                   'dns-01': DNSChallengeStub()})
        c = env.client()
        c.register()
        authz_url = c.new_order(['web1.ipa.test']).body['authorizations'][0]
        challenge = c.challenge(c.get(authz_url).json(), 'http-01')
        result = c.post(challenge['url'], {})
        assert result.body['status'] == 'invalid'
        assert not calls

    def test_default_validators_built_from_config(self, acme_config_factory,
                                                  fixed_clock, ca_keypair):
        env = make_env(acme_config_factory(), fixed_clock, ca_keypair,
                       validators={})
        validator = env.service._validator('dns-01')
        assert isinstance(validator, validators_mod.DNS01Validator)
        assert env.service._validator('dns-01') is validator
        assert isinstance(env.service._validator('http-01'),
                          validators_mod.HTTP01Validator)


def test_default_nonce_store(ca_config_factory, fixed_clock, ca_keypair):
    """Without an injected store the host-local sqlite store is used."""
    config = ca_config_factory(overrides={'acme': ACME_TEST_SECTION})
    runtime = Runtime(config, clock=fixed_clock, builders={
        'repositories': lambda rt: FakeRepositories(),
        'ca': lambda rt: FakeCA(fixed_clock, ca_keypair),
        'audit': lambda rt: FakeAudit()})
    service = runtime.acme
    store = service.nonces.store
    assert isinstance(store, nonces_mod.HostNonceStore)
    assert store.path.endswith('/run/' + nonces_mod.NONCE_DB_NAME)
    assert store.max_entries == 100000


def test_account_key_rsa_and_eddsa(env):
    """Every allowed account key type works end to end."""
    for kind in ('rsa', 'p384', 'ed25519'):
        c = env.client(key=jwk_key(kind))
        assert c.register().status == 201, kind
        assert c.new_order(['%s.ipa.test' % kind]).status == 201


def test_stored_account_key_is_revalidated(env):
    """A stored key that ng refuses (e.g. RSA-1024 from Dogtag) gives a
    problem document, not a 500."""
    c = env.client()
    c.register()
    small = jwcrypto_jwk.JWK.generate(kty='RSA', size=1024)
    record = env.repo.accounts[c.thumbprint]
    record.jwk_json = json.dumps(json.loads(small.export_public()),
                                 sort_keys=True, separators=(',', ':'))
    response = c.get(c.kid)
    assert_problem(response, 'badPublicKey', 400)


# ---------------------------------------------------------------------------
# Oracle comparison (read only: nothing is written on dogtag1)
# ---------------------------------------------------------------------------

#: the oracle's address on the ipang-test network (names are not resolved)
ORACLE_ADDRESS_ENV = 'IPA_NG_ORACLE_ADDRESS'
DEFAULT_ORACLE_ADDRESS = '10.89.150.10'


@pytest.fixture
def oracle(oracle_url, golden):
    """``request(method, path, body=None) -> (status, headers, body)``
    against dogtag1, TLS verified with the golden IPA CA."""
    parts = urllib.parse.urlsplit(oracle_url)
    address = os.environ.get(ORACLE_ADDRESS_ENV, DEFAULT_ORACLE_ADDRESS)
    context = ssl.create_default_context(
        cadata=golden.read_text('certs/ipa-ca.pem'))
    context.check_hostname = False

    def request(method, path, body=None):
        conn = http.client.HTTPSConnection(address, parts.port or 443,
                                           timeout=30, context=context)
        try:
            headers = {'Host': parts.hostname}
            if body is not None:
                headers['Content-Type'] = 'application/jose+json'
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            return (response.status, response.getheaders(),
                    response.read())
        finally:
            conn.close()
    request.base = 'https://%s/acme' % parts.hostname
    return request


@pytest.mark.oracle
class TestOracleComparison:
    """The same request against dogtag1 and against ng."""

    @pytest.fixture
    def ng(self, acme_config_factory, fixed_clock, ca_keypair, oracle):
        return make_env(acme_config_factory(base_url=oracle.base),
                        fixed_clock, ca_keypair)

    def test_directory(self, oracle, ng):
        status, _headers, body = oracle('GET', '/acme/directory')
        response = ng.service.directory()
        assert response.status == status == 200
        assert response.body == json.loads(body)

    @pytest.mark.parametrize('method, expected', [('HEAD', 200),
                                                  ('GET', 204)])
    def test_new_nonce(self, oracle, ng, method, expected):
        status, headers, _body = oracle(method, '/acme/new-nonce')
        headers = dict(headers)
        response = ng.service.new_nonce(method)
        assert response.status == status == expected
        for name in ('Cache-Control', 'Link'):
            assert response.header(name) == headers[name]

    def test_only_return_existing(self, oracle, ng):
        """onlyReturnExisting with an unknown key (writes nothing)."""
        key = jwk_key()
        ng_client = ng.client(key=key, request_host='dogtag1.ipa.test')
        thumbprint = ng_client.thumbprint
        for _attempt in range(3):
            _s, headers, _b = oracle('HEAD', '/acme/new-nonce')
            request = ng_client.sign(
                oracle.base + '/new-account', {'onlyReturnExisting': True},
                use_jwk=True, nonce=dict(headers)['Replay-Nonce'])
            status, _headers, answer = oracle('POST', '/acme/new-account',
                                              request.body)
            if status != 500:
                # Dogtag's ES256 r||s conversion fails for ~1/256
                # signatures; retry with a new signature
                break
        response = ng_client.register(agree=None, only_existing=True)
        assert response.status == status == 400
        expected = json.loads(answer)
        assert response.body['type'] == expected['type']
        assert response.body['detail'] == expected['detail']
        assert thumbprint in expected['detail']
