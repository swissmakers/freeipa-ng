# Copyright (C) 2015  FreeIPA Project Contributors - see LICENSE file
"""Key store of the IPA Custodia server (``ipaserver.secrets.store``).

``keys/ca`` and ``keys/ca_wrapped`` always use the handlers of the native
CA (integration decision D-INT-12); freeipa-ng ships no handler for the
Dogtag NSS database. The handler scripts receive exactly the arguments
``ipaserver.ca.custodia.handler_main`` parses.
"""
import os

import pytest

from ipaplatform.paths import paths
from ipaserver.ca import custodia as ca_custodia
from ipaserver.custodia.plugin import CSStoreUnsupported
from ipaserver.secrets import store

AES = '2.16.840.1.101.3.4.1.2'
DES3 = '1.2.840.113549.3.7'
CA_NICK = 'caSigningCert cert-pki-ca'
SUB_NICK = 'caSigningCert cert-pki-ca 6aff87d0-0743-4dce-8e34-a0985fe8b468'


@pytest.fixture
def handler_calls(monkeypatch):
    calls = []

    def fake_run(self, extra_args=(), stdin=None):
        calls.append((os.path.basename(self.command), self.runas,
                      list(extra_args), stdin))
        return '{"ok":1}'

    monkeypatch.setattr(store.DBMAPCommandHandler, 'run_handler', fake_run)
    return calls


@pytest.mark.parametrize('name, command, handler', [
    ('ca', 'ipa-custodia-ipa-ca', store.NSSCertDB),
    ('ca_wrapped', 'ipa-custodia-ipa-ca-wrapped', store.NSSWrappedCertDB),
])
def test_ca_stores_are_native(name, command, handler):
    # no fallback to the Dogtag handlers (they are not shipped)
    assert not hasattr(store, 'NG_CA_DB_MAP')
    assert not hasattr(store, 'is_ng_ca_server')
    dbmap = store.get_dbmap(name)
    assert dbmap['command'] == command
    assert dbmap['handler'] is handler
    assert dbmap['runas'] == 'ipaca'
    assert dbmap['type'] == 'NSSDB'
    installed = os.path.join('install', 'custodia', command + '.in')
    tree = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(store.__file__))))
    if os.path.isdir(os.path.join(tree, 'install', 'custodia')):
        assert os.path.isfile(os.path.join(tree, installed))
        for gone in ('ipa-custodia-pki-tomcat.in',
                     'ipa-custodia-pki-tomcat-wrapped.in'):
            assert not os.path.exists(
                os.path.join(tree, 'install', 'custodia', gone))


def test_other_stores_unchanged():
    assert store.get_dbmap('ra') == {
        'type': 'PEM', 'handler': store.PEMFileHandler,
        'command': 'ipa-custodia-ra-agent', 'runas': None}
    assert store.get_dbmap('dm') == {
        'type': 'DMLDAP', 'handler': store.DMLDAP,
        'command': 'ipa-custodia-dmldap', 'runas': None}
    assert sorted(store.NAME_DB_MAP) == ['ca', 'ca_wrapped', 'dm', 'ra']
    with pytest.raises(store.UnknownKeyName):
        store.get_dbmap('pki-tomcat')


def test_command_path():
    handler = store.NSSCertDB({}, store.get_dbmap('ca'), CA_NICK)
    assert handler.command == os.path.join(paths.IPA_CUSTODIA_HANDLER,
                                           'ipa-custodia-ipa-ca')
    assert handler.runas == 'ipaca'


def test_get_ca_key(handler_calls):
    secstore = store.IPASecStore({})
    assert secstore.get('keys/ca/%s' % CA_NICK) == '{"ok":1}'
    command, runas, args, stdin = handler_calls[0]
    assert (command, runas, stdin) == ('ipa-custodia-ipa-ca', 'ipaca', None)
    parsed = ca_custodia._parser(command).parse_args(args + ['--export', '-'])
    assert parsed.nickname == CA_NICK


def test_set_ca_key(handler_calls):
    secstore = store.IPASecStore({})
    secstore.set('keys/ca/%s' % CA_NICK, '{"x": 1}')
    command, _runas, args, stdin = handler_calls[0]
    assert command == 'ipa-custodia-ipa-ca'
    assert stdin == '{"x": 1}'
    parsed = ca_custodia._parser(command).parse_args(args + ['--import', '-'])
    assert parsed.nickname == CA_NICK


@pytest.mark.parametrize('key, algorithm', [
    ('keys/ca_wrapped/%s/%s' % (SUB_NICK, AES), AES),
    # 4.x clients before the AES support send no algorithm
    ('keys/ca_wrapped/%s' % SUB_NICK, DES3),
])
def test_get_wrapped_key(handler_calls, key, algorithm):
    secstore = store.IPASecStore({})
    assert secstore.get(key) == '{"ok":1}'
    command, runas, args, _stdin = handler_calls[0]
    assert (command, runas) == ('ipa-custodia-ipa-ca-wrapped', 'ipaca')
    parsed = ca_custodia._parser(command).parse_args(args + ['--export', '-'])
    assert (parsed.nickname, parsed.algorithm) == (SUB_NICK, algorithm)


def test_invalid_keys(handler_calls, capsys):
    secstore = store.IPASecStore({})
    for key in ('keys/nope/x', 'secrets/ca/x', 'keys/ca',
                # only ca_wrapped takes an argument
                'keys/ca/%s/%s' % (CA_NICK, AES),
                'keys/dm/other'):
        assert secstore.get(key) is None
    assert handler_calls == []
    assert 'Error retrieving key' in capsys.readouterr().err


def test_wrapped_key_arguments():
    dbmap = store.get_dbmap('ca_wrapped')
    with pytest.raises(store.InvalidKeyArguments):
        store.NSSWrappedCertDB({}, dbmap, SUB_NICK, AES, AES)
    assert store.NSSWrappedCertDB({}, dbmap, SUB_NICK).alg == DES3
    assert store.NSSWrappedCertDB({}, dbmap, SUB_NICK, AES).alg == AES


def test_wrapped_key_cannot_be_imported(handler_calls, capsys):
    secstore = store.IPASecStore({})
    secstore.set('keys/ca_wrapped/%s' % SUB_NICK, '{}')
    assert handler_calls == []
    assert 'cannot import keys' in capsys.readouterr().err


def test_handler_base_is_unsupported():
    class Plain(store.DBMAPHandler):
        dbtype = 'PEM'

    handler = Plain({}, {'type': 'PEM'}, 'x')
    with pytest.raises(CSStoreUnsupported):
        handler.export_key()
    with pytest.raises(CSStoreUnsupported):
        handler.import_key('{}')
    with pytest.raises(ValueError):
        Plain({}, {'type': 'NSSDB'}, 'x')


def test_compat_alias():
    assert store.iSecStore is store.IPASecStore
