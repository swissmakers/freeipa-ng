#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Unit tests of the unauthenticated enrollment endpoint /ipa/session/winjoin
(design 7.3.1, 7.3.2, 7.3.4, 7.3.7): request parsing and limits, the
Referer check, the OTP bind, token redemption with refund on failure, and
the response envelope.  The directory is FakeLDAP; no server is needed.
"""

import contextlib
import datetime
import io
import json
import types

import pytest

from ipalib import api, errors
from ipalib.request import context
from ipapython.dn import DN

from ipatests.test_ipaserver.test_winbase import FakeLDAP, ensure_test_env

ensure_test_env()

from ipaserver.plugins import winbase  # noqa: E402
from ipaserver.plugins import wincrypto as wc  # noqa: E402
from ipaserver.plugins import winjoin  # noqa: E402
from ipaserver.plugins.winconfig import key_dn  # noqa: E402

pytestmark = pytest.mark.tier0

B = api.env.basedn
HOSTNAME = api.env.host
OTP = 'one-time-secret'


class FakeClient(FakeLDAP):
    """LDAPClient double for the OTP simple bind."""

    def __init__(self, world):
        super(FakeClient, self).__init__()
        self.entries = world.entries
        self.bound = None

    def simple_bind(self, dn, password):
        entry = self.entries.get(self._key(dn))
        if entry is None or entry.get('userpassword') != [password]:
            raise errors.ACIError(info='Invalid credentials')
        self.bound = DN(dn)


@pytest.fixture
def endpoint(monkeypatch):
    world = FakeLDAP()
    calls = []

    def winjoin_cmd(fqdn, **options):
        auth = getattr(context, 'fng_winjoin_auth', None)
        calls.append((fqdn, options, auth))
        if options.get('device_id') == 'fail':
            raise errors.ValidationError(name='device_id', error='boom')
        return {'result': {'fqdn': fqdn, 'enrolled_via': auth.kind}}

    fake_api = types.SimpleNamespace(
        env=api.env,
        Backend=types.SimpleNamespace(),
        Command=types.SimpleNamespace(winjoin=winjoin_cmd))

    @contextlib.contextmanager
    def no_install(*args, **kwargs):
        yield None

    monkeypatch.setattr(winbase, 'bound_context', no_install)
    monkeypatch.setattr(winbase, 'privileged_context', no_install)
    monkeypatch.setattr(winbase, '_open_privileged', lambda: world)
    monkeypatch.setattr(winjoin, 'LDAPClient',
                        lambda uri: FakeClient(world))
    ep = winjoin.winjoin_session(fake_api)
    return types.SimpleNamespace(ep=ep, world=world, calls=calls)


def call(ep, body=None, raw=None, referer='https://%s/ipa' % HOSTNAME,
         method='POST', ctype='application/json', length=None):
    data = raw if raw is not None else json.dumps(body).encode()
    environ = {
        'REQUEST_METHOD': method, 'CONTENT_TYPE': ctype,
        'CONTENT_LENGTH': str(len(data) if length is None else length),
        'wsgi.input': io.BytesIO(data), 'REMOTE_ADDR': '192.0.2.1',
    }
    if referer:
        environ['HTTP_REFERER'] = referer
    status = []

    def start_response(s, headers):
        status.append((s, dict(headers)))

    out = b''.join(ep(environ, start_response))
    return status[0][0], status[0][1], json.loads(out)


def body(auth, **params):
    p = {'fqdn': 'ws1.corp.example', 'device_id': 'D'}
    p.update(params)
    return {'auth': auth, 'params': p, 'version': '2.258'}


class TestRequestHandling:
    def test_referer(self, endpoint):
        status, _h, out = call(endpoint.ep, body({'type': 'otp',
                                                  'otp': 'x'}),
                               referer=None)
        assert status == '403 Forbidden'
        assert out['error']['name'] == 'InvalidCredentials'

    @pytest.mark.parametrize('kw,problem', [
        ({'method': 'GET'}, 'POST'),
        ({'ctype': 'text/plain'}, 'Content-Type'),
        ({'raw': b'{'}, 'JSON'),
        ({'raw': b'[]'}, 'object'),
        ({'raw': json.dumps({'auth': {}, 'params': {}}).encode()},
         'auth.type'),
        ({'raw': json.dumps({'auth': {'type': 'otp'},
                             'params': {'fqdn': 'x'}}).encode()},
         'auth.otp'),
        ({'raw': json.dumps({'auth': {'type': 'pw', 'pw': 'x'},
                             'params': {}}).encode()}, 'auth.type'),
        ({'raw': json.dumps({'auth': {'type': 'otp', 'otp': 'x'},
                             'params': {'fqdn': 'x', 'rejoin': True}}
                            ).encode()}, 'unknown parameter'),
        ({'raw': b'{}', 'length': 70000}, '64 KiB'),
    ])
    def test_malformed(self, endpoint, kw, problem):
        status, headers, out = call(endpoint.ep, **kw)
        assert status == '400 Bad Request'
        assert problem in out['error']['message']
        assert headers['Content-Type'].startswith('application/json')

    def test_envelope_shape(self, endpoint):
        status, headers, out = call(endpoint.ep,
                                    body({'type': 'otp', 'otp': 'x'}))
        assert status == '200 OK'
        assert set(out) == {'result', 'error', 'id', 'principal', 'version'}
        assert headers['Cache-Control'] == 'no-store'


class TestOtp:
    def add_host(self, endpoint, **attrs):
        values = dict(fqdn='ws1.corp.example',
                      objectclass=['ipahost', 'fngwindowshost'],
                      userpassword=OTP, fngwinnetbiosname='WS1')
        values.update(attrs)
        endpoint.world.add(winbase.host_dn('ws1.corp.example'), **values)

    def test_success(self, endpoint):
        self.add_host(endpoint)
        status, _h, out = call(endpoint.ep, body({'type': 'otp',
                                                  'otp': OTP}))
        assert status == '200 OK' and out['error'] is None
        assert out['result'] == {'fqdn': 'ws1.corp.example',
                                 'enrolled_via': 'otp'}
        [(fqdn, options, auth)] = endpoint.calls
        assert options == {'device_id': 'D', 'version': '2.258'}
        assert auth.kind == 'otp'

    def test_uniform_invalid_credentials(self, endpoint):
        self.add_host(endpoint)
        _s, _h, wrong = call(endpoint.ep, body({'type': 'otp',
                                                'otp': 'wrong'}))
        _s, _h, unknown = call(endpoint.ep, body(
            {'type': 'otp', 'otp': OTP}, fqdn='nohost.corp.example'))
        assert wrong['error']['name'] == unknown['error']['name'] == \
            'InvalidCredentials'
        assert wrong['error']['message'] == unknown['error']['message']
        assert endpoint.calls == []

    def test_not_enrollable(self, endpoint):
        self.add_host(endpoint, objectclass=['ipahost'])
        _s, _h, out = call(endpoint.ep, body({'type': 'otp', 'otp': OTP}))
        assert out['error']['name'] == 'HostNotEnrollable'

    def test_already_keyed(self, endpoint):
        self.add_host(endpoint, krblastpwdchange=datetime.datetime(2026, 1,
                                                                   1))
        _s, _h, out = call(endpoint.ep, body({'type': 'otp', 'otp': OTP}))
        assert out['error']['name'] == 'HostNotEnrollable'

    def test_netbios_must_match(self, endpoint):
        self.add_host(endpoint)
        _s, _h, out = call(endpoint.ep, body({'type': 'otp', 'otp': OTP},
                                             netbios_name='OTHER'))
        assert out['error']['name'] == 'ValidationError'
        assert out['error']['data']['name'] == 'netbios_name'

    def test_command_errors_are_mapped(self, endpoint):
        self.add_host(endpoint)
        _s, _h, out = call(endpoint.ep, body({'type': 'otp', 'otp': OTP},
                                             device_id='fail'))
        assert out['error']['name'] == 'ValidationError'
        assert out['error']['data'] == {'name': 'device_id',
                                        'error': 'boom'}
        assert out['error']['code'] == 3009

    def test_secret_not_logged(self, endpoint, caplog):
        self.add_host(endpoint)
        with caplog.at_level('DEBUG'):
            call(endpoint.ep, body({'type': 'otp', 'otp': OTP}))
            call(endpoint.ep, body({'type': 'otp', 'otp': OTP + 'x'}))
        assert OTP not in caplog.text
        assert 'kind=otp' in caplog.text


class TestToken:
    def setup_token(self, endpoint, uses=1):
        key = wc.generate_key(wc.KEY_PURPOSE_ENROLL)
        world = endpoint.world
        world.add(key_dn(wc.key_id(key)), cn=wc.key_id(key),
                  fngwinkeypurpose='enroll-signing',
                  fngwinkeypublic=wc.public_jwk_json(key))
        world.add(DN(api.env.container_realm_domains, B),
                  associateddomain=['corp.example'])
        now = wc.utcnow()
        exp = now + datetime.timedelta(hours=1)
        jti = '11111111-2222-3333-4444-555555555555'
        claims = {'iss': 'https://%s/ipa' % HOSTNAME, 'srv': HOSTNAME,
                  'aud': 'fng-winjoin', 'jti': jti, 'iat': wc.to_epoch(now),
                  'nbf': wc.to_epoch(now), 'exp': wc.to_epoch(exp),
                  'realm': api.env.realm, 'sub': '*',
                  'dom': ['corp.example'], 'max': uses, 'ucl': [], 'hg': [],
                  'ca': 'sha256:' + '1' * 64}
        token = wc.sign_token(key, claims)
        world.add(DN(('cn', jti), winjoin.tokens_base()), cn=jti,
                  fngwinenrolltokensubject='*',
                  associateddomain=['corp.example'],
                  fngwinenrolltokenexpiry=exp,
                  fngwinenrolltokenmaxuses=uses,
                  fngwinenrolltokenusesleft=uses,
                  fngwinenrolltokenserver=HOSTNAME,
                  fngwinenrolltokendigest=wc.token_digest(token))
        return token, DN(('cn', jti), winjoin.tokens_base())

    def test_success_consumes(self, endpoint):
        token, dn = self.setup_token(endpoint)
        _s, _h, out = call(endpoint.ep, body({'type': 'token',
                                              'token': token}))
        assert out['error'] is None
        assert endpoint.calls[0][2].kind == 'token'
        assert endpoint.calls[0][2].jti == dn[0].value
        entry = endpoint.world.get_entry(dn)
        assert entry['fngwinenrolltokenusesleft'] == [0]
        _s, _h, again = call(endpoint.ep, body(
            {'type': 'token', 'token': token}, fqdn='ws2.corp.example'))
        assert again['error']['name'] == 'TokenConsumed'

    def test_refund_on_failure(self, endpoint):
        token, dn = self.setup_token(endpoint)
        _s, _h, out = call(endpoint.ep, body({'type': 'token',
                                              'token': token},
                                             device_id='fail'))
        assert out['error']['name'] == 'ValidationError'
        entry = endpoint.world.get_entry(dn)
        assert entry['fngwinenrolltokenusesleft'] == [1]
        assert 'fngwinenrolltokenredeemed' not in entry

    def test_half_created_host_removed(self, endpoint):
        token, _dn = self.setup_token(endpoint)
        host = winbase.host_dn('ws1.corp.example')

        def failing(fqdn, **options):
            endpoint.world.add(host, objectclass=['fngwindowshost'])
            context.fng_winjoin_auth.created = True
            raise errors.DatabaseError(desc='x', info='y')

        endpoint.ep.api.Command.winjoin = failing
        _s, _h, out = call(endpoint.ep, body({'type': 'token',
                                              'token': token}))
        assert out['error']['name'] == 'InternalError'
        with pytest.raises(errors.NotFound):
            endpoint.world.get_entry(host)

    def test_no_refund_once_keyed(self, endpoint):
        """Regression: a failure after the keys were set must not refund
        the use (one single-use token enrolled any number of hosts)."""
        token, dn = self.setup_token(endpoint)
        host = winbase.host_dn('ws1.corp.example')

        def fails_after_keys(fqdn, **options):
            auth = context.fng_winjoin_auth
            endpoint.world.add(host, objectclass=['fngwindowshost'],
                               krblastpwdchange=datetime.datetime(2026, 1, 1))
            auth.created = auth.keyed = True
            raise errors.InvalidSyntax(attr='fngWinOSBuild')

        endpoint.ep.api.Command.winjoin = fails_after_keys
        _s, _h, out = call(endpoint.ep, body({'type': 'token',
                                              'token': token}))
        assert out['error']['name'] == 'InternalError'
        entry = endpoint.world.get_entry(dn)
        assert entry['fngwinenrolltokenusesleft'] == [0]
        endpoint.world.get_entry(host)   # the enrolled host is kept
        _s, _h, again = call(endpoint.ep, body(
            {'type': 'token', 'token': token}, fqdn='ws2.corp.example'))
        assert again['error']['name'] == 'TokenConsumed'

    def test_no_refund_when_keys_exist(self, endpoint):
        """Keys stored by the server although the command did not see the
        reply (no keyed flag): the host is kept and the use is spent."""
        token, dn = self.setup_token(endpoint)
        host = winbase.host_dn('ws1.corp.example')

        def keys_but_no_reply(fqdn, **options):
            endpoint.world.add(host, objectclass=['fngwindowshost'],
                               krblastpwdchange=datetime.datetime(2026, 1, 1))
            context.fng_winjoin_auth.created = True
            raise errors.DatabaseError(desc='x', info='y')

        endpoint.ep.api.Command.winjoin = keys_but_no_reply
        call(endpoint.ep, body({'type': 'token', 'token': token}))
        assert endpoint.world.get_entry(dn)[
            'fngwinenrolltokenusesleft'] == [0]
        endpoint.world.get_entry(host)

    def test_foreign_host_not_removed(self, endpoint):
        """Regression: the cleanup removes only an entry this request
        created, never a keyless host that someone else added meanwhile."""
        token, dn = self.setup_token(endpoint)
        host = winbase.host_dn('ws1.corp.example')

        def lost_race(fqdn, **options):
            endpoint.world.add(host, objectclass=['fngwindowshost'])
            raise errors.DuplicateEntry()

        endpoint.ep.api.Command.winjoin = lost_race
        _s, _h, out = call(endpoint.ep, body({'type': 'token',
                                              'token': token}))
        assert out['error']['name'] == 'HostExists'
        endpoint.world.get_entry(host)
        assert endpoint.world.get_entry(dn)[
            'fngwinenrolltokenusesleft'] == [1]

    def test_netbios_mismatch_keeps_token(self, endpoint):
        token, dn = self.setup_token(endpoint)
        _s, _h, out = call(endpoint.ep, body({'type': 'token',
                                              'token': token},
                                             netbios_name='FILESRV'))
        assert out['error']['name'] == 'NotAllowedByToken'
        assert endpoint.calls == []
        assert endpoint.world.get_entry(dn)[
            'fngwinenrolltokenusesleft'] == [1]

    def test_wrong_server(self, endpoint, monkeypatch):
        token, _dn = self.setup_token(endpoint)
        monkeypatch.setattr(winjoin, 'prepare_token', lambda *a: (
            _ for _ in ()).throw(winjoin.WinJoinError(
                'TokenWrongServer', 'home', server='ipa2.x')))
        _s, _h, out = call(endpoint.ep, body({'type': 'token',
                                              'token': token}))
        assert out['error']['name'] == 'TokenWrongServer'
        assert out['error']['data'] == {'server': 'ipa2.x'}

    def test_failures_log_jti(self, endpoint, caplog):
        """Regression: failures after the token verification were logged
        with jti=None, so they could not be traced to the token."""
        token, dn = self.setup_token(endpoint)
        jti = dn[0].value
        with caplog.at_level('INFO'):
            # command failure (token refunded)
            call(endpoint.ep, body({'type': 'token', 'token': token},
                                   device_id='fail'))
            # rejected after verification, before consumption
            call(endpoint.ep, body({'type': 'token', 'token': token},
                                   netbios_name='FILESRV'))
        lines = [r.getMessage() for r in caplog.records
                 if r.getMessage().startswith('winjoin: kind=token')]
        assert len(lines) == 2
        assert all('jti=%s ' % jti in line for line in lines), lines
        assert 'ValidationError' in lines[0]
        assert 'NotAllowedByToken' in lines[1]
        assert getattr(context, 'fng_winjoin_jti', None) is None

    def test_unverified_token_logs_no_jti(self, endpoint, caplog):
        token, dn = self.setup_token(endpoint)
        head, payload, _sig = token.split('.')
        forged = '%s.%s.%s' % (head, payload, 'A' * 86)
        with caplog.at_level('INFO'):
            _s, _h, out = call(endpoint.ep, body({'type': 'token',
                                                  'token': forged}))
        assert out['error']['name'] == 'InvalidCredentials'
        assert 'jti=None ' in caplog.text
        assert dn[0].value not in caplog.text

    def test_token_not_logged(self, endpoint, caplog):
        token, _dn = self.setup_token(endpoint)
        with caplog.at_level('DEBUG'):
            call(endpoint.ep, body({'type': 'token', 'token': token}))
        assert token not in caplog.text
        assert token.split('.')[2] not in caplog.text


class TestErrorCatalogue:
    def test_names_and_codes(self):
        assert set(winjoin.WINJOIN_ERRORS) == {
            'InvalidCredentials', 'TokenExpired', 'TokenConsumed',
            'TokenWrongServer', 'HostExists', 'HostNotEnrollable',
            'NotAllowedByToken', 'ValidationError', 'RealmEnctypes',
            'InternalError'}
        assert len(set(winjoin.WINJOIN_ERRORS.values())) == len(
            winjoin.WINJOIN_ERRORS)

    def test_error_requires_known_name(self):
        with pytest.raises(AssertionError):
            winjoin.WinJoinError('Bogus', 'x')
