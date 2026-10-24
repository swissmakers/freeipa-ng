#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Test freeipa-ng Windows enrollment (design 7.3): the admin path through
JSON-RPC and the unauthenticated /ipa/session/winjoin endpoint for the OTP
and token paths, against a live freeipa-ng server.  Skipped when no server
is configured.
"""

import pytest
import requests

from ipalib import api, errors
from ipaplatform.paths import paths

if not hasattr(api, 'Backend'):
    pytest.skip('no IPA client configuration (~/.ipa/default.conf)',
                allow_module_level=True)

from ipatests.test_xmlrpc.xmlrpc_test import XMLRPC_test  # noqa: E402
from ipatests.test_xmlrpc.tracker.winhost_plugin import (  # noqa: E402
    WinHostTracker)

pytestmark = pytest.mark.tier1

JOIN = dict(device_id='4C4C4544-0042-3510-8051-B4C04F4D3233',
            os_version='Windows 11 Enterprise 24H2',
            os_build='10.0.26100.2314', edition='Enterprise', arch='x64',
            agent_version='1.0.0', macaddress=['AA:BB:CC:DD:EE:01'])


def session_join(auth, params, referer=True, server=None):
    server = server or api.env.host
    headers = {'Content-Type': 'application/json',
               'Accept': 'application/json'}
    if referer:
        headers['Referer'] = 'https://%s/ipa' % server
    body = {'auth': auth, 'params': params, 'version': '2.258'}
    response = requests.post('https://%s/ipa/session/winjoin' % server,
                             json=body, headers=headers,
                             verify=paths.IPA_CA_CRT, timeout=60)
    return response


def params(fqdn, **kw):
    p = dict(JOIN, fqdn=fqdn)
    p.update(kw)
    return p


@pytest.fixture
def cleanup_hosts(request, xmlrpc_setup):
    names = []

    def cleanup():
        for fqdn in names:
            try:
                api.Command.winhost_del(fqdn, purge_escrow=True)
            except errors.NotFound:
                pass
    request.addfinalizer(cleanup)
    return names


class TestWinJoinAdmin(XMLRPC_test):
    def test_admin_join_creates_host(self, cleanup_hosts):
        fqdn = 'ws-join1.%s' % api.env.domain
        cleanup_hosts.append(fqdn)
        result = api.Command.winjoin(fqdn, **JOIN)['result']
        assert result['enrolled_via'] == 'admin'
        assert result['host_principal'] == 'host/%s@%s' % (fqdn,
                                                           api.env.realm)
        assert len(result['machine_password']) == 120
        assert result['kvno'] >= 1
        assert set(result['enctypes']) <= {'aes256-cts-hmac-sha1-96',
                                           'aes128-cts-hmac-sha1-96'}
        assert api.env.host in result['servers']
        assert result['ca_chain_pem'].startswith('-----BEGIN CERTIFICATE')
        entry = api.Command.winhost_show(fqdn, all=True)['result']
        assert entry['has_keytab'] is True
        assert list(entry['fngwinenrolledvia']) == [
            'admin:admin@%s' % api.env.realm]
        assert entry['enrollment_state'] == 'joined'
        with pytest.raises(errors.DuplicateEntry):
            api.Command.winjoin(fqdn, **JOIN)
        result = api.Command.winjoin(fqdn, rejoin=True,
                                     machine_password='R' * 100,
                                     **JOIN)['result']
        assert 'machine_password' not in result

    def test_admin_join_refuses_plain_host(self, cleanup_hosts):
        fqdn = 'linux-join1.%s' % api.env.domain
        api.Command.host_add(fqdn, force=True)
        try:
            with pytest.raises(errors.ValidationError):
                api.Command.winjoin(fqdn, **JOIN)
        finally:
            api.Command.host_del(fqdn)

    def test_password_rules(self):
        with pytest.raises(errors.ValidationError):
            api.Command.winjoin('ws-join2.%s' % api.env.domain,
                                machine_password='short', **JOIN)


class TestWinJoinSession(XMLRPC_test):
    def test_bad_referer(self):
        response = session_join({'type': 'otp', 'otp': 'x'},
                                params('x.%s' % api.env.domain),
                                referer=False)
        assert response.status_code == 403

    def test_malformed(self):
        response = requests.post(
            'https://%s/ipa/session/winjoin' % api.env.host, data='{',
            headers={'Content-Type': 'application/json',
                     'Referer': 'https://%s/ipa' % api.env.host},
            verify=paths.IPA_CA_CRT, timeout=60)
        assert response.status_code == 400

    def test_otp(self, cleanup_hosts):
        tracker = WinHostTracker('ws-otp1', random=True)
        cleanup_hosts.append(tracker.fqdn)
        otp = api.Command.winhost_add(tracker.fqdn, force=True,
                                      random=True)['result']['randompassword']
        bad = session_join({'type': 'otp', 'otp': otp + 'x'},
                           params(tracker.fqdn)).json()
        assert bad['error']['name'] == 'InvalidCredentials'
        unknown = session_join({'type': 'otp', 'otp': otp},
                               params('nohost.%s' % api.env.domain)).json()
        assert unknown['error']['name'] == 'InvalidCredentials'
        ok = session_join({'type': 'otp', 'otp': otp},
                          params(tracker.fqdn,
                                 machine_password='P' * 80)).json()
        assert ok['error'] is None, ok
        assert ok['result']['enrolled_via'] == 'otp'
        assert 'machine_password' not in ok['result']
        entry = api.Command.winhost_show(tracker.fqdn, all=True)['result']
        assert list(entry['fngwinenrolledvia']) == ['otp']
        assert entry['has_password'] is False
        again = session_join({'type': 'otp', 'otp': otp},
                             params(tracker.fqdn)).json()
        assert again['error']['name'] == 'InvalidCredentials'

    def test_token_single_use(self, cleanup_hosts):
        fqdn = 'ws-tok-join1.%s' % api.env.domain
        cleanup_hosts.append(fqdn)
        token = api.Command.winenrolltoken_add(
            fngwinenrolltokensubject=fqdn)['result']
        try:
            ok = session_join({'type': 'token', 'token': token['token']},
                              params(fqdn)).json()
            assert ok['error'] is None, ok
            assert ok['result']['enrolled_via'] == 'token'
            assert len(ok['result']['machine_password']) == 120
            entry = api.Command.winhost_show(fqdn, all=True)['result']
            assert list(entry['fngwinenrolledvia']) == [
                'token:%s' % token['cn'][0]]
            shown = api.Command.winenrolltoken_show(token['cn'][0])['result']
            # INTEGER syntax: returned as a string, like every IPA object
            assert list(shown['fngwinenrolltokenusesleft']) == ['0']
            assert len(shown['fngwinenrolltokenredeemed']) == 1
            again = session_join({'type': 'token', 'token': token['token']},
                                 params('ws-tok-join2.%s' %
                                        api.env.domain)).json()
            assert again['error']['name'] in ('TokenConsumed',
                                              'NotAllowedByToken')
        finally:
            api.Command.winenrolltoken_del(token['cn'][0])

    def test_token_rules(self, cleanup_hosts):
        existing = 'ws-tok-exists.%s' % api.env.domain
        cleanup_hosts.append(existing)
        api.Command.winhost_add(existing, force=True)
        token = api.Command.winenrolltoken_add(
            associateddomain=[api.env.domain],
            fngwinenrolltokenmaxuses=2)['result']
        try:
            exists = session_join({'type': 'token', 'token': token['token']},
                                  params(existing)).json()
            assert exists['error']['name'] == 'HostExists'
            deep = session_join({'type': 'token', 'token': token['token']},
                                params('a.b.%s' % api.env.domain)).json()
            assert deep['error']['name'] == 'NotAllowedByToken'
            forged = token['token'][:-6] + 'AAAAAA'
            bad = session_join({'type': 'token', 'token': forged},
                               params('ws-x.%s' % api.env.domain)).json()
            assert bad['error']['name'] == 'InvalidCredentials'
            shown = api.Command.winenrolltoken_show(token['cn'][0])['result']
            assert list(shown['fngwinenrolltokenusesleft']) == ['2']
        finally:
            api.Command.winenrolltoken_del(token['cn'][0])

    def test_revoked_token(self):
        token = api.Command.winenrolltoken_add(
            fngwinenrolltokensubject='ws-rev.%s' % api.env.domain)['result']
        api.Command.winenrolltoken_del(token['cn'][0])
        res = session_join({'type': 'token', 'token': token['token']},
                           params('ws-rev.%s' % api.env.domain)).json()
        assert res['error']['name'] == 'InvalidCredentials'
