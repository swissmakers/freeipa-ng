#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``/acme/*`` through the WSGI application (design 9.7, 19.1).

The scripted RFC 8555 client of ``test_acme_service_support`` signs every
request; here its requests travel through the WSGI application (HTTP
status, headers, content types, the raw request URL the JWS ``url`` is
checked against) instead of calling the service directly. The
administration resources (``enable``, ``disable``, ``login``, ``logout``)
run on the 389-ds environment with the agent certificate and are compared
with the oracle captures (``GOLD/rest/acme-admin``).
"""

import json
import urllib.parse

import pytest

from ipaserver.ca import constants
from ipaserver.ca.web.app import CAApplication

from ipatests.test_ipaserver.test_ca import test_acme_service_support as \
    acme_sup
from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca import test_web_support as web
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory)

PROBLEM = 'application/problem+json'


class _Reply:
    """``ACMEResponse``-like view of a WSGI response for the client."""

    def __init__(self, response):
        self.response = response
        self.status = response.status
        self.body = response.body
        self.content_type = response.content_type

    def header(self, name):
        return self.response.header(name)

    def header_values(self, name):
        return self.response.header_values(name)

    def json(self):
        return json.loads(self.body)


class WebACMEClient(acme_sup.ACMEClient):
    """The scripted client, sending its JWS requests over WSGI."""

    def __init__(self, app, service, scheme='https', host='ca1.ipa.test',
                 **kwargs):
        super().__init__(service, request_host=host, **kwargs)
        self.app = app
        self.scheme = scheme
        self.responses = []

    def http(self, method, url, body=b'', content_type=None):
        parts = urllib.parse.urlsplit(url)
        response = web.call_app(
            self.app, method, parts.path, query=parts.query, body=body,
            content_type=content_type, scheme=self.scheme,
            headers={'Host': self.request_host},
            request_uri=parts.path + ('?' + parts.query
                                      if parts.query else ''))
        self.responses.append(response)
        return response

    def get_nonce(self):
        response = self.http('HEAD', self.base + '/new-nonce')
        assert response.status == 200, response
        return response.header('Replay-Nonce')

    def dispatch(self, url, request):
        return _Reply(self.http('POST', url, body=request.body,
                                content_type='application/jose+json'))


@pytest.fixture
def acme_env(ca_config_factory, fixed_clock, ca_keypair):
    config = ca_config_factory(overrides={
        'acme': dict(acme_sup.ACME_TEST_SECTION),
        'global': {'timezone_check': 'off'}})
    env = acme_sup.make_env(config, fixed_clock, ca_keypair)
    env.app = CAApplication(runtime_factory=lambda: env.runtime)
    return env


def _client(env, **kwargs):
    return WebACMEClient(env.app, env.service, **kwargs)


def test_directory(acme_env):
    response = web.call_app(acme_env.app, 'GET', '/acme/directory')
    golden = web.golden_exchange('acme-admin/01-directory-https.json')
    assert response.status == 200
    assert response.content_type == 'application/json'
    expected = json.loads(json.dumps(golden['response']['body']).replace(
        'dogtag1.ipa.test', 'ca1.ipa.test'))
    assert response.json() == expected


def test_new_nonce(acme_env):
    head = web.call_app(acme_env.app, 'HEAD', '/acme/new-nonce')
    assert head.status == 200 and head.body == b''
    assert head.header('Replay-Nonce')
    assert head.header('Cache-Control') == 'no-store'
    assert head.header('Link') == \
        '<https://ca1.ipa.test/acme/directory>;rel="index"'
    get = web.call_app(acme_env.app, 'GET', '/acme/new-nonce')
    assert get.status == 204 and get.body == b''
    assert get.header('Replay-Nonce') != head.header('Replay-Nonce')
    post = web.call_app(acme_env.app, 'POST', '/acme/new-nonce')
    assert post.status == 405


def test_issue_and_revoke_over_wsgi(acme_env):
    client = _client(acme_env)
    response = client.register(contact=['mailto:admin@ipa.test'])
    assert response.status == 201
    assert response.content_type == 'application/json'
    assert response.header('Location').startswith(
        'https://ca1.ipa.test/acme/acct/')
    order, response = acme_sup.issue(acme_env, client, ['www.ipa.test'])
    assert response.status == 200, response.body
    assert order['status'] == 'valid'
    assert response.header('Location').startswith(
        'https://ca1.ipa.test/acme/order/')
    cert = client.get(order['certificate'])
    assert cert.status == 200
    assert cert.content_type == constants.CONTENT_TYPE_PEM_CHAIN
    ders = acme_sup.pem_to_ders(cert.body)
    assert len(ders) >= 1
    revoke = client.revoke(ders[0], reason=4)
    assert revoke.status == 200, revoke.body
    for reply in client.responses:
        if reply.status_line.startswith(('200', '201')) and \
                reply.header('Content-Type') != 'text/plain':
            assert reply.header('Link'), reply
    posts = [r for r in client.responses if r.header('Replay-Nonce')]
    assert len(posts) == len(client.responses)


def test_problem_documents(acme_env):
    client = _client(acme_env)
    client.register()
    response = client.post(client.base + '/order/doesnotexist', None)
    assert response.status in (403, 404), response.body
    assert response.content_type == PROBLEM
    assert response.header('Replay-Nonce')
    body = response.json()
    assert body['type'].startswith('urn:ietf:params:acme:error:')
    # a JWS signed for another host (the request reaches this one)
    response = client.post('https://evil.example/acme/new-order', {
        'identifiers': [{'type': 'dns', 'value': 'www.ipa.test'}]})
    assert response.status == 403
    assert response.json()['type'] == 'urn:ietf:params:acme:error:' \
        'unauthorized'
    # garbage
    response = web.call_app(acme_env.app, 'POST', '/acme/new-order',
                            body=b'{', content_type='application/jose+json')
    assert response.status == 400 and response.content_type == PROBLEM
    response = web.call_app(acme_env.app, 'POST', '/acme/new-order',
                            body=b' ' * (64 * 1024 + 1),
                            content_type='application/jose+json')
    assert response.status == 413 and response.content_type == PROBLEM
    assert response.json()['type'] == 'urn:ietf:params:acme:error:malformed'


def test_plain_http_refused(acme_env):
    for method, path in (('GET', '/acme/directory'),
                         ('POST', '/acme/new-account')):
        response = web.call_app(acme_env.app, method, path, scheme='http')
        assert response.status == 403
        assert response.content_type == PROBLEM
        assert response.json()['detail'] == 'HTTPS required'


def test_disabled(acme_env):
    acme_env.service.set_enabled(False, None)
    golden = web.golden_exchange('acme-admin/05-directory-while-disabled.'
                                 'json')
    response = web.call_app(acme_env.app, 'GET', '/acme/directory')
    assert response.status == golden['response']['status'] == 503
    assert response.body == b'ACME service is disabled'
    golden = web.golden_exchange('acme-admin/06-new-nonce-while-disabled.'
                                 'json')
    response = web.call_app(acme_env.app, 'HEAD', '/acme/new-nonce')
    assert response.status == golden['response']['status']
    assert response.body == b''
    response = web.call_app(acme_env.app, 'POST', '/acme/new-account',
                            body=b'{}')
    assert response.status == 503


# ---------------------------------------------------------------------------
# administration (389-ds, agent certificate)
# ---------------------------------------------------------------------------

@pytest.fixture
def env(ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair):
    config = sup.make_config(ipaca_config_factory,
                             acme=dict(acme_sup.ACME_TEST_SECTION))
    return web.make_web_env(ldap_server, ipaca_conn, config, ca_keypair)


@pytest.mark.ldapserver
def test_admin_enable_disable(env):
    golden = web.golden_exchange('acme-admin/03-disable-anonymous.json')
    response = env.call('POST', '/acme/disable', cert=None)
    assert response.status == golden['response']['status'] == 401
    assert response.body == b'Unauthorized'
    assert env.call('GET', '/acme/directory', cert=None).status == 503
    for name in ('acme-admin/07-enable.json', 'acme-admin/08-enable-again.'
                 'json'):
        golden = web.golden_exchange(name)
        response = env.call('POST', '/acme/enable')
        assert response.status == golden['response']['status'] == 200
        assert response.body == b''
        assert response.content_type == 'application/json'
    assert env.call('GET', '/acme/directory', cert=None).status == 200
    response = env.call('POST', '/acme/disable')
    assert response.status == 200
    assert env.call('GET', '/acme/directory', cert=None).status == 503
    events = [r[4]['Enabled'] for r in env.audit.events('ACME_CONFIG')]
    assert events == [True, True, False]
    client = env.client()
    assert client.acme_status() is False
    client.acme_enable()
    assert client.acme_status() is True
    client.acme_disable()
    assert client.acme_status() is False


@pytest.mark.ldapserver
def test_admin_login_logout(env):
    golden = web.golden_exchange('acme-admin/11-login.json')
    for method in ('GET', 'POST'):
        response = env.call(method, '/acme/login')
        assert response.status == 200
        assert response.json() == golden['response']['body']
    golden = web.golden_exchange('acme-admin/12-logout.json')
    response = env.call('GET', '/acme/logout')
    assert response.status == golden['response']['status'] == 405
    assert response.header('Allow') == 'POST'
    response = env.call('POST', '/acme/logout')
    assert response.status == 204
    assert env.call('POST', '/acme/logout', cert=None).status == 401
