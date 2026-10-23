#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Unit tests of the sensitive-data decisions of the Windows review
(windows-design 19.6, integration plan 4.6 deliverable 4):

* the ``no_log`` parameter flag: the value never reaches the framework
  log lines or the API audit record in the journal, which show
  ``<N bytes, sha256:...>`` instead; ``winpolicy-import-bundle`` marks its
  ``bundle`` option with it without changing API.txt;
* ``winenrolltoken-add`` returns the token exactly once (``token``); the
  ``msiexec_command`` names the token file instead of the secret;
* ``--userclass`` of ``winenrolltoken-add`` requires write access to
  ``userClass`` of Windows hosts (ACIError otherwise).

No server is needed.
"""

import hashlib
import logging
import os
import sys
import types

import pytest

from ipalib import errors, output
from ipalib.frontend import Command
from ipalib.parameters import Bytes, Password, Str
from ipalib.request import context
from ipapython.dn import DN

import ipaserver
from ipatests.test_ipaserver.test_winbase import FakeLDAP, ensure_test_env
from ipatests.util import create_test_api

ensure_test_env()

from ipalib import api  # noqa: E402
from ipaserver.plugins import winbase  # noqa: E402
from ipaserver.plugins import wincrypto  # noqa: E402
from ipaserver.plugins import winenrolltoken as wet  # noqa: E402
from ipaserver.plugins import winpolicy  # noqa: E402

pytestmark = pytest.mark.tier0

TREE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(
    ipaserver.__file__)))

BUNDLE = b'PK\x03\x04' + b'secret registry policy content ' * 64


def _digest(data):
    return '<%d bytes, sha256:%s>' % (len(data),
                                      hashlib.sha256(data).hexdigest())


class TestNoLogFlag:
    def test_bytes(self):
        p = Bytes('bundle', flags=['no_log'])
        assert p.safe_value(BUNDLE) == _digest(BUNDLE)

    def test_str_is_hashed_as_utf8(self):
        p = Str('envelope', flags=['no_log'])
        assert p.safe_value(u'gr\xfc\xdfe') == _digest(
            u'gr\xfc\xdfe'.encode('utf-8'))

    def test_multivalue(self):
        p = Bytes('blobs*', flags=['no_log'])
        assert p.safe_value((b'a', b'bc')) == (_digest(b'a'),
                                               _digest(b'bc'))

    def test_none(self):
        assert Bytes('bundle?', flags=['no_log']).safe_value(None) is None

    def test_unflagged_and_password_unchanged(self):
        assert Bytes('data').safe_value(b'abc') == b'abc'
        assert Password('pw', flags=['no_log']).safe_value(
            u'secret') == u'********'

    def test_flag_does_not_change_api_repr(self):
        # makeapi drops ``flags`` (PARAM_IGNORED_KW_ATTRIBUTES)
        with open(os.path.join(TREE_ROOT, 'makeapi.in'),
                  encoding='utf-8') as f:
            source = f.read()
        ignored = source.split('PARAM_IGNORED_KW_ATTRIBUTES = (', 1)[1]
        ignored = ignored.split(')', 1)[0]
        assert "'flags'," in ignored


class bundle_cmd(Command):
    """A command with a ``no_log`` option, run in the server context."""

    takes_args = (Str('cn'),)
    takes_options = (
        Bytes('bundle', flags=['no_log']),
        Str('note?'),
    )
    has_output = output.standard_boolean

    def execute(self, cn, **options):
        return dict(result=True, value=cn)


@pytest.fixture
def server_api():
    test_api, _home = create_test_api(in_server=True)
    test_api.add_plugin(bundle_cmd)
    test_api.finalize()
    return test_api


@pytest.fixture
def journal(monkeypatch):
    sent = []
    module = types.ModuleType('systemd.journal')
    module.LOG_NOTICE = 5

    def send(message, **fields):
        sent.append((message, fields))

    module.send = send
    package = types.ModuleType('systemd')
    package.journal = module
    monkeypatch.setitem(sys.modules, 'systemd', package)
    monkeypatch.setitem(sys.modules, 'systemd.journal', module)
    return sent


class TestCommandLogging:
    def test_repr_iter(self, server_api):
        cmd = server_api.Command.bundle_cmd
        out = list(cmd._repr_iter(cn=u'p1', bundle=BUNDLE, note=u'n'))
        assert out == ["'p1'", 'bundle=%r' % _digest(BUNDLE), "note='n'"]

    def test_safe_args_and_params(self, server_api):
        cmd = server_api.Command.bundle_cmd
        values = dict(cmd._safe_args_and_params(cn=u'p1', bundle=BUNDLE))
        assert values == {'cn': u'p1', 'bundle': _digest(BUNDLE)}

    def test_call_logs_and_journal(self, server_api, journal, caplog):
        caplog.set_level(logging.DEBUG)
        context.principal = 'admin@IPA.TEST'
        try:
            result = server_api.Command.bundle_cmd(u'p1', bundle=BUNDLE)
        finally:
            del context.principal
        assert result['result'] is True
        logged = '\n'.join(r.getMessage() for r in caplog.records)
        assert _digest(BUNDLE) in logged
        assert len(journal) == 1
        message, fields = journal[0]
        assert fields['IPA_API_COMMAND'] == 'bundle_cmd'
        assert _digest(BUNDLE) in fields['IPA_API_PARAMS']
        for text in (logged, message, fields['IPA_API_PARAMS']):
            assert 'secret registry policy' not in text
            assert 'c2VjcmV0' not in text        # base64 of b'secret'
            assert 'UEsDB' not in text           # base64 of the ZIP magic


class TestWinpolicyBundle:
    @staticmethod
    def _option():
        options = {p.name: p for p in
                   winpolicy.winpolicy_import_bundle.takes_options
                   if not isinstance(p, str)}
        return options['bundle']

    def test_bundle_is_no_log(self):
        option = self._option()
        assert 'no_log' in option.flags
        assert option.safe_value(BUNDLE) == _digest(BUNDLE)

    def test_digest_matches_bundle_digest(self):
        # the logged digest equals the stored fngWinPolicyBundleDigest
        logged = self._option().safe_value(BUNDLE)
        assert logged.endswith(
            'sha256:%s>' % hashlib.sha256(BUNDLE).hexdigest())

    def test_api_txt_unchanged(self):
        with open(os.path.join(TREE_ROOT, 'API.txt'), encoding='utf-8') as f:
            api_txt = f.read()
        section = api_txt.split('command: winpolicy_import_bundle/1\n', 1)[1]
        section = section.split('command: ', 1)[0]
        assert "option: Bytes('bundle')\n" in section


TOKEN = 'eyJhbGciOiJFUzM4NCJ9.eyJqdGkiOiJ4In0.c2lnbmF0dXJl'
CA_HEX = 'ab' * 32
URL = 'https://%s/ipa/session/winjoin' % api.env.host


def _token_command(conn):
    fake_api = types.SimpleNamespace(
        env=api.env, Backend=types.SimpleNamespace(ldap2=conn), Object={})
    fake_api.Object['winenrolltoken', '1'] = wet.winenrolltoken(fake_api)
    cmd = wet.winenrolltoken_add(fake_api)
    return cmd


class TestMsiexecCommand:
    def test_no_secret(self):
        command = wet.msiexec_command(URL, CA_HEX)
        assert 'ENROLL_TOKEN=' not in command
        assert 'ENROLL_TOKEN_FILE=%s' % wet.TOKEN_FILE in command
        assert 'ENROLL_URL=%s' % URL in command
        assert 'CA_SHA256=%s' % CA_HEX in command

    def test_token_file_matches_agent_default(self):
        assert wet.TOKEN_FILE == (
            r'C:\ProgramData\FreeIPA-ng\Bootstrap\enroll.jws')

    def test_documentation_names_both_shells(self):
        doc = str(wet.__doc__)
        assert wet.TOKEN_FILE in doc
        assert 'cmd.exe:' in doc and 'PowerShell:' in doc
        assert 'Automember host rules apply to token-enrolled hosts' in doc

    def test_post_callback_returns_token_once(self):
        cmd = _token_command(FakeLDAP())
        context.fng_enroll_token = dict(
            token=TOKEN, expiry=wincrypto.utcnow(), ca=CA_HEX)
        entry = {'cn': ['jti']}
        cmd.post_callback(None, DN('cn=jti'), entry, 'jti')
        assert 'fng_enroll_token' not in context.__dict__
        values = [v for value in entry.values()
                  for v in (value if isinstance(value, list) else [value])]
        assert sum(str(v).count(TOKEN) for v in values) == 1
        assert entry['token'] == TOKEN
        assert entry['msiexec_command'] == wet.msiexec_command(URL, CA_HEX)


class WhoamiLDAP(FakeLDAP):
    """FakeLDAP with a bound identity and effective write rights."""

    def __init__(self, bound_dn, writable=()):
        super(WhoamiLDAP, self).__init__()
        self.bound_dn = bound_dn
        self.writable = {DN(dn) for dn in writable}
        self.rights_checked = []

    def whoami_s(self):
        return 'dn: %s' % self.bound_dn

    def can_write(self, dn, attr):
        self.rights_checked.append((DN(dn), attr))
        return DN(dn) in self.writable


B = api.env.basedn
ADMINS = DN(('cn', 'admins'), api.env.container_group, B)
IPASERVERS = DN(('cn', 'ipaservers'), api.env.container_hostgroup, B)
USER = DN(('uid', 'wea'), api.env.container_user, B)


def _host(conn, fqdn, windows=False, server=False):
    ocs = ['top', 'ipaobject', 'nshost', 'ipahost', 'ipaservice']
    if windows:
        ocs.append('fngwindowshost')
    attrs = {'objectclass': ocs, 'fqdn': [fqdn]}
    if server:
        attrs['memberof'] = [IPASERVERS]
    return conn.add(DN(('fqdn', fqdn), api.env.container_host, B),
                    **attrs).dn


class TestUserclassRight:
    def test_admins(self):
        conn = WhoamiLDAP(USER)
        conn.add(USER, memberof=[ADMINS])
        assert wet.can_set_windows_host_userclass(conn)
        assert conn.rights_checked == []

    def test_directory_manager(self):
        assert wet.can_set_windows_host_userclass(
            WhoamiLDAP('cn=Directory Manager'))

    def test_windows_host_rights(self):
        conn = WhoamiLDAP(USER)
        conn.add(USER, memberof=[])
        _host(conn, 'ipa1.' + api.env.domain, windows=True, server=True)
        _host(conn, 'linux1.' + api.env.domain)
        win = _host(conn, 'ws1.' + api.env.domain, windows=True)
        assert not wet.can_set_windows_host_userclass(conn)
        assert conn.rights_checked == [(win, 'userclass')]
        conn.writable.add(win)
        assert wet.can_set_windows_host_userclass(conn)

    def test_other_host_when_no_windows_host(self):
        conn = WhoamiLDAP(USER)
        conn.add(USER, memberof=[])
        _host(conn, 'ipa1.' + api.env.domain, server=True)
        linux = _host(conn, 'linux1.' + api.env.domain)
        conn.writable.add(linux)
        assert wet.can_set_windows_host_userclass(conn)
        assert conn.rights_checked == [(linux, 'userclass')]

    def test_no_host_to_evaluate(self):
        conn = WhoamiLDAP(USER)
        conn.add(USER, memberof=[])
        _host(conn, 'ipa1.' + api.env.domain, windows=True, server=True)
        assert not wet.can_set_windows_host_userclass(conn)

    def test_unknown_identity(self):
        conn = WhoamiLDAP(USER)
        assert not wet.can_set_windows_host_userclass(conn)


@pytest.fixture
def mint(monkeypatch):
    """Run winenrolltoken_add.pre_callback with every collaborator faked."""
    conn = FakeLDAP()
    cmd = _token_command(conn)
    allowed = []

    monkeypatch.setattr(wet, 'can_set_windows_host_userclass',
                        lambda ldap: bool(allowed))
    monkeypatch.setattr(winbase, 'ca_certificates',
                        lambda ldap: [(b'ca-der', 'IPA CA')])

    class Priv:
        def __enter__(self):
            return conn

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(winbase, 'privileged_ldap', Priv)
    monkeypatch.setattr(winbase, 'load_config', lambda ldap: {
        'fngwintokenmaxlifetime': 2160, 'fngwinenrollkeyid': 'kid1'})
    monkeypatch.setattr(wet, 'get_private_key', lambda *a: object())
    monkeypatch.setattr(wincrypto, 'sign_token', lambda key, claims: TOKEN)
    monkeypatch.setattr(wincrypto, 'token_digest', lambda token: 'digest')

    def run(**attrs):
        entry = dict(fngwinenrolltokensubject=['ws1.' + api.env.domain])
        entry.update(attrs)
        cmd.pre_callback(conn, DN(('cn', 'jti1'), B), entry, [], 'jti1')
        context.__dict__.pop('fng_enroll_token', None)
        return entry

    run.allowed = allowed
    return run


class TestUserclassOnMint:
    def test_refused_without_right(self, mint):
        with pytest.raises(errors.ACIError) as e:
            mint(userclass=['windows-std'])
        assert 'userClass' in str(e.value)

    def test_allowed_with_right(self, mint):
        mint.allowed.append(True)
        entry = mint(userclass=['windows-std'])
        assert entry['userclass'] == ['windows-std']
        assert entry['fngwinenrolltokendigest'] == ['digest']

    def test_no_userclass_needs_no_right(self, mint):
        entry = mint()
        assert 'userclass' not in entry

    def test_unchecked_hostgroups_are_dropped(self, mint):
        # --setattr/--addattr cannot bypass the --hostgroup member check
        rogue = DN(('cn', 'admins-hosts'), api.env.container_hostgroup, B)
        entry = mint(fngwinenrolltokenhostgroup=[rogue])
        assert 'fngwinenrolltokenhostgroup' not in entry
