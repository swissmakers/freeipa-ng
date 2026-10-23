#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Data and wire compatibility of the ACME service with Dogtag 11.9.

* ng serves the ACME records Dogtag wrote on the oracle (``GOLD/ldif``,
  loaded into the throwaway 389-ds) and answers with exactly the JSON
  bodies the oracle sent (``GOLD/acme/acme-exchanges.json``), including
  the problem documents Dogtag produced as RFC 8555 problems;
* ng completes, finalizes and revokes objects that Dogtag created (mixed
  topology: the client switches from a Dogtag server to an ng server);
* the entries ng writes carry exactly Dogtag's objectClass sets and
  attribute names and encodings, so a Dogtag peer can read them.

The oracle's account private keys are not part of the golden data: the
tests replace ``acmeAccountKey`` of two golden accounts with a test key
(the account id stays the RFC 7638 thumbprint Dogtag computed; ng looks
the key up by id, as Dogtag does).
"""

import base64
import datetime
import json
import re

import ldap
import pytest

from cryptography.hazmat.primitives.asymmetric import ec

from ipapython.dn import DN

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import constants
from ipaserver.ca.acme import protocol

from ipatests.test_ipaserver.test_ca.ldapserver import golden_records
from ipatests.test_ipaserver.test_ca.test_acme_service_support import (
    ACME_TEST_SECTION, ACMEClient, ACMEEnv, FakeAudit, cached_rsa_key,
    issue, jwk_from_private_key, jwk_key, make_csr, make_env, pem_to_ders)

UTC = datetime.timezone.utc
GOLDEN_BASE = 'https://dogtag1.ipa.test/acme'
ACCOUNT = '4EcEl0HBhX4kAC4BqBBlMG57OwsGRocmJegjRPaj3Ag'
DEACTIVATED = 'ryMc1LmSdyraS7XHhie85rN4ErJyDGn6T4r92ZAb1Vo'
#: shortly after the oracle capture: every golden object is unexpired
GOLDEN_NOW = datetime.datetime(2026, 10, 23, 1, 20, 0, tzinfo=UTC)
ACME_TIME_RE = re.compile(rb'\A[0-9]{14}\+0000\Z')

pytestmark = pytest.mark.ldapserver


def exchanges(golden):
    """The oracle's ACME exchanges (list, index = exchange number)."""
    return golden.json('acme/acme-exchanges.json')


def golden_body(golden, number):
    """Response body of one golden exchange."""
    return exchanges(golden)[number]['response']['body']


def golden_request_payload(golden, number):
    """Decoded JWS payload of one golden request."""
    body = exchanges(golden)[number]['request']['body']
    return json.loads(protocol.b64url_decode(body['payload']))


def golden_chain(golden, name):
    """DER certificates of a golden PEM chain file."""
    return pem_to_ders(golden.read_text('acme/%s-chain.pem' % name))


def _account_dn(account_id):
    return 'acmeAccountId=%s,%s' % (account_id, constants.ACME_ACCOUNTS_DN)


@pytest.fixture
def golden_env(ipaca_conn, ldap_server, ipaca_config_factory, ca_keypair):
    """ACME service on the oracle's ``ou=acme`` records."""
    def keep(dn, attrs):
        return DN(dn).endswith(constants.ACME_DN) and \
            len(DN(dn)) > len(constants.ACME_DN) + 1
    # 4 accounts, 8 orders, 8 authorizations, 9 challenges
    assert ldap_server.load_golden('ldif/o=ipaca.ldif', keep=keep) == 29
    key = jwk_key()
    stale = jwk_key()
    with ldap_server.admin() as conn:
        for account_id, account_key in ((ACCOUNT, key),
                                        (DEACTIVATED, stale)):
            conn.modify_s(_account_dn(account_id), [
                (ldap.MOD_REPLACE, 'acmeAccountKey',
                 [protocol.jwk_to_json(json.loads(
                     account_key.export_public())).encode('ascii')])])
    section = dict(ACME_TEST_SECTION, base_url=GOLDEN_BASE)
    config = ipaca_config_factory(sections={'acme': section})
    clock = clock_mod.FixedClock(GOLDEN_NOW)
    env = make_env(config, clock, ca_keypair, ldap_pool=ipaca_conn)
    env.golden_client = ACMEClient(env.service, key=key,
                                   request_host='dogtag1.ipa.test')
    env.golden_client.kid = GOLDEN_BASE + '/acct/' + ACCOUNT
    env.deactivated_client = ACMEClient(env.service, key=stale,
                                        request_host='dogtag1.ipa.test')
    env.deactivated_client.kid = GOLDEN_BASE + '/acct/' + DEACTIVATED
    return env


class TestServingDogtagRecords:
    def test_directory(self, golden_env, golden):
        assert golden_env.service.directory().body == golden_body(golden, 0)

    def test_account(self, golden_env, golden):
        client = golden_env.golden_client
        response = client.get(client.kid)
        assert response.status == 200
        assert response.body == golden_body(golden, 8)
        assert list(response.body) == list(golden_body(golden, 8))

    @pytest.mark.parametrize('number, path', [
        (17, 'order/fLcr6zXb1l'),
        (27, 'order/pu5y4X6yNu'),
        (13, 'authz/8zhTI26klG'),
        (23, 'authz/b1S9SBq1zU'),
        (14, 'chall/14Qss8EFPH'),
        (24, 'chall/Nv5S8IyIDS'),
    ])
    def test_objects(self, golden_env, golden, number, path):
        exchange = exchanges(golden)[number]
        assert exchange['request']['path'] == '/acme/' + path
        client = golden_env.golden_client
        response = client.get(GOLDEN_BASE + '/' + path)
        assert response.status == exchange['response']['status']
        assert response.body == exchange['response']['body']
        assert list(response.body) == list(exchange['response']['body'])
        golden_links = [v for k, v in exchange['response']['headers']
                        if k == 'Link']
        assert response.header_values('Link') == golden_links

    def test_finalize_not_ready(self, golden_env, golden):
        """Exchange 46 (Dogtag already answered this with a problem)."""
        client = golden_env.golden_client
        payload = golden_request_payload(golden, 46)
        response = client.post(GOLDEN_BASE + '/order/hmv8Ytirug/finalize',
                               payload)
        expected = golden_body(golden, 46)
        assert response.status == 403
        assert response.body['type'] == expected['type']
        assert response.body['detail'] == expected['detail']

    def test_deactivated_account(self, golden_env, golden):
        """Exchange 61: 401 unauthorized ``Invalid account: <id>``."""
        payload = golden_request_payload(golden, 61)
        response = golden_env.deactivated_client.post(
            GOLDEN_BASE + '/new-order', payload)
        expected = golden_body(golden, 61)
        assert response.status == 401
        assert response.body['type'] == expected['type']
        assert response.body['detail'] == expected['detail']

    def test_unsupported_identifier(self, golden_env, golden):
        """Exchange 54."""
        response = golden_env.golden_client.post(
            GOLDEN_BASE + '/new-order', golden_request_payload(golden, 54))
        expected = golden_body(golden, 54)
        assert response.status == 400
        assert response.body['type'] == expected['type']
        assert response.body['detail'] == expected['detail']

    def test_wildcard_rejected(self, golden_env, golden):
        """Exchange 52 (Dogtag: HTML 500)."""
        response = golden_env.golden_client.post(
            GOLDEN_BASE + '/new-order', golden_request_payload(golden, 52))
        assert response.status == 400
        assert response.body['type'] == \
            'urn:ietf:params:acme:error:rejectedIdentifier'

    def test_account_orders(self, golden_env):
        client = golden_env.golden_client
        response = client.get(client.kid + '/orders')
        assert response.body == {'orders': [
            GOLDEN_BASE + '/order/' + order_id for order_id in (
                'fLcr6zXb1l', 'pu5y4X6yNu', '7lxL9S2DNj', 'hmv8Ytirug')]}

    def test_stuck_processing_order(self, golden_env):
        """Dogtag left 7lxL9S2DNj in processing (EC CSR rejected)."""
        client = golden_env.golden_client
        response = client.get(GOLDEN_BASE + '/order/7lxL9S2DNj')
        assert response.body['status'] == 'processing'
        assert response.header('Retry-After') == '1'
        golden_env.clock.set(datetime.datetime(2026, 10, 23, 1, 39, 20,
                                               tzinfo=UTC))
        client.nonce = None
        response = client.get(GOLDEN_BASE + '/order/7lxL9S2DNj')
        assert response.body['status'] == 'invalid'

    def test_certificate_download(self, golden_env, golden):
        chain = golden_chain(golden, 'dns01')
        golden_env.ca.add_record(chain[0])
        golden_env.ca.certificate_chain = lambda record: list(chain)
        response = golden_env.golden_client.get(
            GOLDEN_BASE + '/cert/SBwF6hv9iAGoR0ewuV8K2Q')
        assert response.status == 200
        assert response.content_type == 'application/pem-certificate-chain'
        assert pem_to_ders(response.body) == chain
        assert pem_to_ders(golden_body(golden, 18)) == chain

    def test_revocation_by_order_owner(self, golden_env, golden):
        """Exchange 56 replayed on ng; exchange 57 as RFC problem."""
        chain = golden_chain(golden, 'http01')
        record = golden_env.ca.add_record(chain[0])
        payload = golden_request_payload(golden, 56)
        client = golden_env.golden_client
        response = client.post(GOLDEN_BASE + '/revoke-cert', payload)
        assert response.status == 200 and response.body is None
        (serial, reason, _agent), = golden_env.ca.revocations
        assert (serial, reason) == (record.serial, 4)
        audit, = golden_env.audit.events('ACME_REVOKE')
        assert audit[3]['Authorization'] == 'order'
        response = client.post(GOLDEN_BASE + '/revoke-cert', payload)
        assert response.status == 400
        assert response.body['type'] == \
            'urn:ietf:params:acme:error:alreadyRevoked'

    def test_complete_dogtag_order_on_ng(self, golden_env, ldap_server):
        """A client moves from the Dogtag server to ng mid-order."""
        env = golden_env
        client = env.golden_client
        authz = client.get(GOLDEN_BASE + '/authz/wSnWRDwD5i').json()
        assert authz['status'] == 'pending'
        assert [c['type'] for c in authz['challenges']] == ['dns-01',
                                                            'http-01']
        # Dogtag shared one token between the challenges
        token = authz['challenges'][0]['token']
        assert token == 'hDPbSQ2k7oCwGmP_v45gVw'
        env.http.provision('acme4.ipa.test', token,
                           client.key_authorization(token))
        response = client.post(authz['challenges'][1]['url'], {})
        assert response.body['status'] == 'valid'
        order = client.get(GOLDEN_BASE + '/order/hmv8Ytirug').json()
        assert order['status'] == 'ready'
        response = client.finalize(order, make_csr(['acme4.ipa.test']))
        assert response.body['status'] == 'valid'
        entry = ldap_server.entry(
            'acmeOrderId=hmv8Ytirug,%s' % constants.ACME_ORDERS_DN)
        assert entry['acmeStatus'] == [b'valid']
        assert entry['acmeCertificateId'] == [
            response.body['certificate'].rsplit('/', 1)[1].encode()]
        challenge = ldap_server.entry(
            'acmeChallengeId=rPHe3od88P,%s' % constants.ACME_CHALLENGES_DN)
        assert challenge['acmeStatus'] == [b'valid']
        assert ACME_TIME_RE.match(challenge['acmeValidatedAt'][0])

    def test_maintenance_prunes_dogtag_records(self, golden_env):
        later = datetime.datetime(2026, 10, 23, 2, 0, 0, tzinfo=UTC)
        result = golden_env.service.maintenance(later)
        assert result['errors'] == []
        assert result['orders'] == 8
        assert golden_env.repo.find_orders(limit=100) == []
        # accounts stay (Dogtag never prunes them)
        assert golden_env.repo.get_account(ACCOUNT).status == 'valid'


# ---------------------------------------------------------------------------
# Entries written by ng are Dogtag entries
# ---------------------------------------------------------------------------

def _golden_attribute_names(object_class):
    names = set()
    for _dn, attrs in golden_records('ldif/o=ipaca.ldif', object_class):
        names.update(a.lower() for a in attrs
                     if not a.lower().startswith(('nsuniqueid', 'entry',
                                                  'parentid', 'creators',
                                                  'modifiers', 'create',
                                                  'modify', 'dsentrydn',
                                                  'numsub', 'tombstone')))
    return names


def _names(entry):
    return {a.lower() for a in entry}


@pytest.fixture
def ldap_env(ipaca_conn, ipaca_config_factory, ca_keypair, fixed_clock):
    """ACME service on the empty 389-ds base DIT."""
    config = ipaca_config_factory(sections={'acme': ACME_TEST_SECTION})
    return make_env(config, fixed_clock, ca_keypair, ldap_pool=ipaca_conn)


class TestWrittenEntries:
    def test_entries_match_dogtag(self, ldap_env, ldap_server):
        env = ldap_env
        client = env.client()
        client.register(contact=['mailto:acme@ipa.test'])
        order, _response = issue(env, client, ['acme1.ipa.test'])
        order_id = order['finalize'].split('/')[-2]
        authz_id = order['authorizations'][0].rsplit('/', 1)[1]

        account = ldap_server.entry(_account_dn(client.thumbprint))
        assert account['objectClass'] == [b'acmeAccount']
        assert _names(account) == _golden_attribute_names('acmeAccount')
        assert ACME_TIME_RE.match(account['acmeCreated'][0])
        assert account['acmeStatus'] == [b'valid']
        key = account['acmeAccountKey'][0].decode()
        assert key == json.dumps(json.loads(key), sort_keys=True,
                                 separators=(',', ':'))
        assert list(json.loads(key)) == ['crv', 'kty', 'x', 'y']

        entry = ldap_server.entry('acmeOrderId=%s,%s'
                                  % (order_id, constants.ACME_ORDERS_DN))
        assert entry['objectClass'] == [b'acmeOrder']
        assert _names(entry) == _golden_attribute_names('acmeOrder')
        assert entry['acmeIdentifier'] == [b'dns:acme1.ipa.test']
        assert entry['acmeStatus'] == [b'valid']
        assert ACME_TIME_RE.match(entry['acmeExpires'][0])
        assert re.fullmatch(rb'[A-Za-z0-9]{10}', entry['acmeOrderId'][0])

        entry = ldap_server.entry(
            'acmeAuthorizationId=%s,%s'
            % (authz_id, constants.ACME_AUTHORIZATIONS_DN))
        assert entry['objectClass'] == [b'acmeAuthorization']
        assert _names(entry) == _golden_attribute_names('acmeAuthorization')
        assert entry['acmeAuthorizationWildcard'] == [b'FALSE']

        challenges = {}
        for challenge in env.repo.find_challenges(authz_id):
            dn = 'acmeChallengeId=%s,%s' % (challenge.id,
                                            constants.ACME_CHALLENGES_DN)
            challenges[challenge.challenge_type] = ldap_server.entry(dn)
        dns01 = challenges['dns-01']
        http01 = challenges['http-01']
        assert sorted(dns01['objectClass']) == [b'acmeChallenge',
                                                b'acmeChallengeDns01']
        assert sorted(http01['objectClass']) == [b'acmeChallenge',
                                                 b'acmeChallengeHttp01']
        golden_names = _golden_attribute_names('acmeChallenge')
        assert _names(http01) == golden_names
        # ng also records the validation time (Dogtag schema attribute)
        assert _names(dns01) == golden_names | {'acmevalidatedat'}
        assert dns01['acmeToken'] == http01['acmeToken']
        assert re.fullmatch(rb'[A-Za-z0-9_-]{22}', dns01['acmeToken'][0])

    def test_failed_challenge_error(self, ldap_env, ldap_server):
        env = ldap_env
        client = env.client()
        client.register()
        response = client.new_order(['acme9.ipa.test'])
        authz = client.get(response.body['authorizations'][0]).json()
        challenge = client.challenge(authz, 'dns-01')
        assert client.post(challenge['url'], {}).body['status'] == \
            'invalid'
        entry = ldap_server.entry('acmeChallengeId=%s,%s' % (
            challenge['url'].rsplit('/', 1)[1],
            constants.ACME_CHALLENGES_DN))
        error = json.loads(entry['acmeError'][0])
        assert error['type'] == 'urn:ietf:params:acme:error:dns'
        assert 'detail' in error
        order = ldap_server.entry('acmeOrderId=%s,%s' % (
            response.header('Location').rsplit('/', 1)[1],
            constants.ACME_ORDERS_DN))
        assert order['acmeStatus'] == [b'invalid']

    def test_enable_flag(self, ldap_env, ldap_server):
        entry = ldap_server.entry(constants.ACME_CONFIG_DN)
        assert entry['acmeEnabled'] == [b'TRUE']
        ldap_env.service.set_enabled(False, None)
        entry = ldap_server.entry(constants.ACME_CONFIG_DN)
        assert entry['acmeEnabled'] == [b'FALSE']
        assert sorted(entry['objectClass']) == [
            b'extensibleObject', b'organizationalUnit', b'top']

    def test_flag_written_by_dogtag(self, ldap_env, ldap_server):
        """Values written by another server are honoured at once."""
        with ldap_server.admin() as conn:
            conn.modify_s(str(constants.ACME_CONFIG_DN),
                          [(ldap.MOD_REPLACE, 'acmeEnabled', [b'FALSE'])])
        assert ldap_env.service.directory().status == 503
        with ldap_server.admin() as conn:
            conn.modify_s(str(constants.ACME_CONFIG_DN),
                          [(ldap.MOD_REPLACE, 'acmeEnabled', [b'TRUE'])])
        assert ldap_env.service.directory().status == 200


# ---------------------------------------------------------------------------
# End to end with the real CA engine
# ---------------------------------------------------------------------------

PROFILE_DN = 'cn=acmeIPAServerCert,ou=certificateProfiles,ou=ca,o=ipaca'


@pytest.fixture
def engine_env(ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair,
               fixed_clock):
    """ACME service on the real engine: SoftToken host CA, the oracle's
    ``acmeIPAServerCert`` profile (4.13.4: RSA keys only) in 389-ds."""
    from ipaserver.ca.token.softtoken import SoftToken
    assert ldap_server.load_golden(
        'ldif/o=ipaca.ldif',
        keep=lambda dn, _attrs: DN(dn) == DN(PROFILE_DN)) == 1
    token = SoftToken.from_keys({constants.CA_SIGNING_NICKNAME: (
        ca_keypair.private_key, ca_keypair.der)})
    config = ipaca_config_factory(sections={
        'acme': ACME_TEST_SECTION, 'global': {'timezone_check': 'off'}})
    env = ACMEEnv(config, fixed_clock, None, FakeAudit(), pool=ipaca_conn,
                  token=token)
    try:
        env.runtime.authorities.ensure_host_authority_entry()
    except NotImplementedError:
        pytest.skip('the CA engine is not implemented')
    env.enable()
    return env


class TestRealEngine:
    def test_issue_download_revoke(self, engine_env, ldap_server, golden,
                                   ca_keypair):
        env = engine_env
        client = env.client()
        client.register(contact=['mailto:acme@ipa.test'])
        key = cached_rsa_key(5)
        csr = make_csr(['acme1.ipa.test'], key=key)
        order, response = issue(env, client, ['acme1.ipa.test'], csr=csr)
        assert response.status == 200, response.body
        assert order['status'] == 'valid'
        serial = protocol.serial_from_certificate_id(
            order['certificate'].rsplit('/', 1)[1])
        record = env.ca.get_certificate(serial)
        assert record.profile_id == 'acmeIPAServerCert'
        assert record.issued_by == 'acme-ca1.ipa.test'
        cert = record.x509
        assert cert.subject.rfc4514_string() == 'CN=acme1.ipa.test'

        # the request record carries the ACME keys of the oracle's
        # enrollment-acme record
        entry = ldap_server.entry('cn=%d,ou=ca,ou=requests,o=ipaca'
                                  % record.request_id)
        names = {n.lower() for n in entry if
                 n.lower().startswith('extdata-auth--005ftoken')}
        (_dn, gold), = golden.ldif('requests/enrollment-acme.ldif')
        assert names == {n.lower() for n in gold if
                         n.lower().startswith('extdata-auth--005ftoken')}
        assert entry['extdata-cert--005frequest'] == [
            base64.b64encode(csr)]
        assert entry['extdata-profileid'] == [b'acmeIPAServerCert']
        assert entry['extdata-profileremoteaddr'] == [b'10.89.150.20']

        chain = pem_to_ders(client.get(order['certificate']).body)
        assert chain == [record.certificate, ca_keypair.der]

        response = client.revoke(record.certificate, reason=4,
                                 key=jwk_from_private_key(key))
        assert response.status == 200, response.body
        assert env.ca.get_certificate(serial).status == 'REVOKED'
        response = client.revoke(record.certificate)
        assert response.body['type'] == \
            'urn:ietf:params:acme:error:alreadyRevoked'

    def test_profile_rejection(self, engine_env):
        """The 4.13.4 profile accepts RSA keys only (oracle exchange
        43: ``Key Type RSA Not Matched``)."""
        env = engine_env
        client = env.client()
        client.register()
        key = ec.generate_private_key(ec.SECP256R1())
        _body, response = issue(env, client, ['acme2.ipa.test'],
                                csr=make_csr(['acme2.ipa.test'], key=key))
        assert response.status == 400
        assert response.body['type'] == 'urn:ietf:params:acme:error:badCSR'
        assert response.body['detail'].startswith(
            'Unable to generate certificate: ')
        # the failed order is invalid and no longer listed
        assert client.get(client.kid + '/orders').body == {'orders': []}
