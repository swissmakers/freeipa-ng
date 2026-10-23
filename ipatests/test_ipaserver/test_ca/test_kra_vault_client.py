#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Vault round trips with the real IPA vault client (``ipaclient/plugins/
vault.py``) against the native KRA.

``vault_archive.forward`` and ``vault_retrieve.forward`` of the client
run unchanged: session key generation, transport wrapping (PKCS#1 v1.5,
OAEP-SHA256 retry), payload wrapping, response unwrapping with the
returned nonce, Fernet/PBKDF2 (symmetric) and RSA-OAEP (asymmetric) vault
encryption. Only the server side commands are emulated, the way
``ipaserver/plugins/vault.py`` drives the KRA (deactivate + archive,
list active + retrieve with the keyset wrap name, errors mapped with
``ipaserver.ca.client.ipa_error``).

The client module reads ``api.env`` at import time, so everything runs in
a client-context subprocess; the results come back as JSON.
"""

import base64
import json
import os
import subprocess
import sys

import pytest

from ipatests.test_ipaserver.test_ca.test_kra_support import (
    golden_file, read_golden_json)

HERE = os.path.dirname(os.path.abspath(__file__))
TREE_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
VAULT_BASE = 'ipa:/users/admin/'
GOLDEN_SYMMETRIC_PASSWORD = 'Secret123'


# ---------------------------------------------------------------------------
# subprocess side
# ---------------------------------------------------------------------------

class _Namespace:
    """Attribute bag."""

    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class _Commands:
    """``api.Command``: attribute and item access to callables."""

    def __init__(self):
        self._commands = {}

    def add(self, name, function):
        self._commands[name] = function

    def __getitem__(self, name):
        return self._commands[name]

    def __getattr__(self, name):
        try:
            return self._commands[name]
        except KeyError:
            raise AttributeError(name) from None


class _Backend:
    """``api.Backend.rpcclient`` stand-in (always connected)."""

    def isconnected(self):
        return True

    def connect(self):
        raise AssertionError("unexpected connect")


class FakeServer:
    """Server side of the vault commands on top of a KRA.

    Mirrors ``vault_archive_internal``/``vault_retrieve_internal`` of
    ``ipaserver/plugins/vault.py`` (4.13.4 semantics).
    """

    def __init__(self, kra, transport_der, vaults):
        from ipalib import errors as ipa_errors
        from ipaserver.ca import client as ca_client
        self.ipa_errors = ipa_errors
        self.ca_client = ca_client
        self.kra = kra
        self.transport_der = transport_der
        self.vaults = vaults
        self.calls = []

    def _oid(self, wrapping_algo):
        from ipaserver.ca import constants
        # StrEnum('wrapping_algo?', default=VAULT_WRAPPING_3DES,
        # autofill=True)
        if wrapping_algo in (None, 'des-ede3-cbc'):
            return constants.oid_to_brace(constants.OID_DES_EDE3_CBC)
        if wrapping_algo == 'aes-128-cbc':
            return constants.oid_to_brace(constants.OID_AES128_CBC)
        raise self.ipa_errors.ValidationError(name='wrapping_algo',
                                              error='unsupported')

    def vault_show(self, *args, **options):
        return {'result': dict(self.vaults[args[-1]], cn=[args[-1]])}

    def vaultconfig_show(self, *args, **options):
        return {'result': {
            'transport_cert': self.transport_der,
            'wrapping_supported_algorithms': ('aes-128-cbc',
                                              'des-ede3-cbc'),
            'wrapping_default_algorithm': 'aes-128-cbc'}}

    def vault_archive_internal(self, *args, **options):
        from ipaserver.ca import errors
        client_key_id = VAULT_BASE + args[-1]
        oid = self._oid(options.get('wrapping_algo'))
        self.calls.append(('archive', options.get('wrapping_algo'),
                           len(options['session_key'])))
        try:
            for record in self.kra.list_keys(client_key_id, 'active')[0]:
                self.kra.set_key_status(record.key_id, 'inactive', 'ipakra')
            self.kra.archive(client_key_id, 'passPhrase',
                             options['session_key'], options['vault_data'],
                             oid, options['nonce'], 'ipakra')
        except errors.CAError as e:
            self.calls.append(('archive-error', str(e)))
            raise self.ca_client.ipa_error(e, 'archive_key') from None
        return {'result': {}, 'value': args[-1], 'summary': None}

    def vault_retrieve_internal(self, *args, **options):
        from ipaserver.ca import errors
        client_key_id = VAULT_BASE + args[-1]
        oid = self._oid(options.get('wrapping_algo'))
        self.calls.append(('retrieve', options.get('wrapping_algo')))
        records = self.kra.list_keys(client_key_id, 'active')[0]
        if not records:
            raise self.ipa_errors.NotFound(reason='No archived data.')
        try:
            key_data = self.kra.recover(
                records[0].key_id, options['session_key'], oid,
                # keyset 1 wrap name (pki KeyClient), whatever the cipher
                'AES/CBC/PKCS5Padding', 'ipakra')
        except errors.CAError as e:
            raise self.ca_client.ipa_error(e, 'retrieve_key') from None
        return {'result': {'vault_data': key_data.wrapped_private_data,
                           'nonce': key_data.nonce_data},
                'value': args[-1], 'summary': None}


def _client_commands(server):
    """Client command objects whose forward() is the real one."""
    from ipaclient.plugins import vault as client

    commands = _Commands()
    api = _Namespace(
        env=_Namespace(in_server=False, domain='ipa.test'),
        Backend=_Namespace(rpcclient=_Backend()),
        Command=commands)

    class vault_archive(client.vault_archive):
        pass

    class vault_retrieve(client.vault_retrieve):
        pass

    for cls in (vault_archive, vault_retrieve):
        cls.api = api
    archive = object.__new__(vault_archive)
    retrieve = object.__new__(vault_retrieve)
    commands.add('vault_show', server.vault_show)
    commands.add('vaultconfig_show', server.vaultconfig_show)
    commands.add('vault_archive_internal', server.vault_archive_internal)
    commands.add('vault_retrieve_internal', server.vault_retrieve_internal)
    commands.add('vault_retrieve', retrieve.forward)
    return archive, retrieve


def _build_kra(config_path, golden=False):
    from ipaserver.ca import config as config_mod
    from ipatests.test_ipaserver.test_ca import test_kra_support as support
    config = config_mod.load_config(config_path, default_conf=None)
    keys = support.golden_kra_keys()
    repo = support.FakeKeyRepository()
    if golden:
        for _dn, attrs in support.golden_key_records():
            repo.load_entry(attrs)
    runtime = support.make_runtime(config, support.soft_token(keys),
                                   repository=repo, clock=repo.clock)
    return runtime.kra, repo, keys[support.TRANSPORT][1]


def _b64(value):
    return base64.b64encode(value).decode('ascii')


def _run(record, function):
    from ipalib import errors as ipa_errors
    try:
        record.update(function())
    except ipa_errors.PublicError as e:
        record['error'] = {'class': type(e).__name__, 'message': str(e)}


def subprocess_main(work_dir, out):
    """Entry point of the client-context subprocess."""
    from ipalib import api
    confdir = os.path.join(work_dir, 'ipa')
    os.makedirs(confdir, exist_ok=True)
    api.bootstrap(context='cli', in_server=False, confdir=confdir,
                  realm='IPA.TEST', domain='ipa.test',
                  basedn='dc=ipa,dc=test', host='client1.ipa.test',
                  server='ca1.ipa.test', log=None)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from ipaclient.plugins import vault as client

    with open(os.path.join(work_dir, 'params.json'), encoding='utf-8') as f:
        params = json.load(f)
    results = {}

    # standard, symmetric and asymmetric vaults on a fresh KRA
    kra, repo, transport = _build_kra(params['config'])
    vault_key = rsa.generate_private_key(public_exponent=65537,
                                         key_size=2048)
    private_pem = vault_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    public_pem = vault_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    salt = os.urandom(16)
    vaults = {
        'vstd': {'ipavaulttype': ['standard']},
        'v3des': {'ipavaulttype': ['standard']},
        'vbig': {'ipavaulttype': ['standard']},
        'vempty': {'ipavaulttype': ['standard']},
        'vsym': {'ipavaulttype': ['symmetric'], 'ipavaultsalt': [salt]},
        'vasym': {'ipavaulttype': ['asymmetric'],
                  'ipavaultpublickey': [public_pem]},
    }
    server = FakeServer(kra, transport, vaults)
    archive, retrieve = _client_commands(server)

    def statuses(name):
        return [s for _k, s in repo.statuses(VAULT_BASE + name)]

    def standard():
        archive.forward('vstd', data=b'standard secret v1')
        archive.forward('vstd', data=b'standard secret v2')
        got = retrieve.forward('vstd')['result']['data']
        return {'data': _b64(got), 'statuses': statuses('vstd')}
    results['standard'] = {}
    _run(results['standard'], standard)

    def des3():
        archive.forward('v3des', data=b'3des secret',
                        wrapping_algo='des-ede3-cbc')
        got = retrieve.forward('v3des', wrapping_algo='des-ede3-cbc')
        record = repo.find(client_key_id=VAULT_BASE + 'v3des')[0]
        return {'data': _b64(got['result']['data']),
                'storage': record.meta_info['sessionKeyType'],
                'calls': [list(c) for c in server.calls
                          if c[0] in ('archive', 'retrieve')][-2:]}
    results['des3'] = {}
    _run(results['des3'], des3)

    def big():
        data = os.urandom(client.MAX_VAULT_DATA_SIZE)
        archive.forward('vbig', data=data)
        got = retrieve.forward('vbig')['result']['data']
        return {'equal': got == data, 'size': len(got)}
    results['big'] = {}
    _run(results['big'], big)

    def empty():
        # vault_add archives b'' right after creating the vault
        archive.forward('vempty', data=b'')
        return {'data': _b64(retrieve.forward('vempty')['result']['data'])}
    results['empty'] = {}
    _run(results['empty'], empty)

    def no_data():
        retrieve.forward('vsym', password='x')
        return {}
    results['no_data'] = {}
    _run(results['no_data'], no_data)

    def symmetric():
        # first archival: vault_retrieve verifies the password (NotFound)
        archive.forward('vsym', data=b'symmetric secret', password='pw1')
        got = retrieve.forward('vsym', password='pw1')['result']['data']
        stored = json.loads(kra.decrypt_record(repo.get(
            repo.find(client_key_id=VAULT_BASE + 'vsym',
                      status='active')[0].key_id)))
        return {'data': _b64(got), 'stored_keys': sorted(stored),
                'fernet': stored['data'] != _b64(b'symmetric secret')}
    results['symmetric'] = {}
    _run(results['symmetric'], symmetric)

    def wrong_password():
        retrieve.forward('vsym', password='wrong')
        return {}
    results['wrong_password'] = {}
    _run(results['wrong_password'], wrong_password)

    def asymmetric():
        archive.forward('vasym', data=b'asymmetric secret')
        got = retrieve.forward('vasym', private_key=private_pem)
        return {'data': _b64(got['result']['data'])}
    results['asymmetric'] = {}
    _run(results['asymmetric'], asymmetric)

    # a KRA that refuses PKCS#1 v1.5: the client retries with OAEP
    kra, repo, transport = _build_kra(params['config_oaep'])
    server = FakeServer(kra, transport, {'vstd': {
        'ipavaulttype': ['standard']}})
    archive, retrieve = _client_commands(server)

    def oaep_retry():
        archive.forward('vstd', data=b'oaep secret')
        got = retrieve.forward('vstd')['result']['data']
        return {'data': _b64(got),
                'calls': [list(c) for c in server.calls],
                'statuses': statuses('vstd')}
    results['oaep_retry'] = {}
    _run(results['oaep_retry'], oaep_retry)

    # records archived by Dogtag 11.9 (the oracle), retrieved by the client
    kra, repo, transport = _build_kra(params['config'], golden=True)
    vaults = {
        'vstd': {'ipavaulttype': ['standard']},
        'vsym': {'ipavaulttype': ['symmetric'],
                 'ipavaultsalt': [base64.b64decode(params['vsym_salt'])]},
    }
    server = FakeServer(kra, transport, vaults)
    archive, retrieve = _client_commands(server)

    def golden():
        std = retrieve.forward('vstd')['result']['data']
        sym = retrieve.forward(
            'vsym', password=GOLDEN_SYMMETRIC_PASSWORD)['result']['data']
        return {'vstd': _b64(std), 'vsym': _b64(sym)}
    results['golden'] = {}
    _run(results['golden'], golden)

    def golden_rearchive():
        # vault_mod style: retrieve with the old password, archive anew
        archive.forward('vsym', data=b'rotated', password='Secret123')
        got = retrieve.forward('vsym', password='Secret123')['result']
        return {'data': _b64(got['data']),
                'statuses': sorted(statuses('vsym'))}
    results['golden_rearchive'] = {}
    _run(results['golden_rearchive'], golden_rearchive)

    with open(out, 'w', encoding='utf-8') as f:
        json.dump(results, f)


# ---------------------------------------------------------------------------
# pytest side
# ---------------------------------------------------------------------------

def _vsym_salt():
    path = golden_file('vault', 'vsym.show.txt')
    if path is None:
        pytest.skip('golden vault/vsym.show.txt not captured')
    with open(path, encoding='utf-8') as f:
        for line in f:
            name, _sep, value = line.strip().partition(': ')
            if name == 'ipavaultsalt':
                return value
    raise AssertionError('no ipavaultsalt in vsym.show.txt')


@pytest.fixture(scope='module')
def results(tmp_path_factory):
    """Run the scenarios once in a client-context subprocess."""
    from ipatests.test_ipaserver.test_ca.conftest import write_ca_config
    work = str(tmp_path_factory.mktemp('kra-vault-client'))
    os.makedirs(os.path.join(work, 'home'), exist_ok=True)
    configs = {}
    for name, kra_options in (
            ('config', None),
            ('config_oaep', {'transport_padding': 'oaep',
                             'oaep_hashes': 'sha256'})):
        configs[name] = write_ca_config(
            work, overrides={'kra': kra_options} if kra_options else None,
            name='%s.conf' % name)
    with open(os.path.join(work, 'params.json'), 'w',
              encoding='utf-8') as f:
        json.dump(dict(configs, vsym_salt=_vsym_salt()), f)
    out = os.path.join(work, 'results.json')
    code = ("import sys, importlib\n"
            "sys.modules['pki'] = None\n"
            "importlib.import_module(sys.argv[1]).subprocess_main(\n"
            "    sys.argv[2], sys.argv[3])\n")
    env = dict(os.environ)
    env['PYTHONPATH'] = os.pathsep.join(
        p for p in (TREE_ROOT, env.get('PYTHONPATH')) if p)
    # the client caches the KRA config below ~/.cache
    env['HOME'] = os.path.join(work, 'home')
    env.pop('XDG_CACHE_HOME', None)
    proc = subprocess.run(
        [sys.executable, '-c', code, __name__, work, out], env=env,
        cwd=work, capture_output=True, timeout=900, check=False)
    if proc.returncode != 0:
        pytest.fail('vault client runner failed:\n%s\n%s' % (
            proc.stdout.decode('utf-8', 'replace')[-4000:],
            proc.stderr.decode('utf-8', 'replace')[-8000:]))
    with open(out, encoding='utf-8') as f:
        return json.load(f)


def _data(result):
    assert 'error' not in result, result.get('error')
    return base64.b64decode(result['data'])


def test_standard_vault(results):
    result = results['standard']
    assert _data(result) == b'standard secret v2'
    # same dateOfCreate (fixed clock): order by random key id
    assert sorted(result['statuses']) == ['active', 'inactive']


def test_des3_session_keys(results):
    """A 3DES client sends no wrapping_algo; the server falls back to
    DES-EDE3-CBC; the KRA stores AES-128 records whatever the client."""
    result = results['des3']
    assert _data(result) == b'3des secret'
    assert result['storage'] == 'AES'
    assert result['calls'] == [['archive', None, 256], ['retrieve', None]]


def test_largest_vault(results):
    assert results['big'] == {'equal': True, 'size': 1048576}


def test_empty_vault(results):
    assert _data(results['empty']) == b''


def test_retrieve_without_data(results):
    assert results['no_data']['error'] == {
        'class': 'NotFound', 'message': 'No archived data.'}


def test_symmetric_vault(results):
    result = results['symmetric']
    assert _data(result) == b'symmetric secret'
    assert result['stored_keys'] == ['data'] and result['fernet']
    assert results['wrong_password']['error'] == {
        'class': 'AuthenticationError', 'message': 'Invalid credentials'}


def test_asymmetric_vault(results):
    assert _data(results['asymmetric']) == b'asymmetric secret'


def test_client_retries_with_oaep(results):
    """Refused PKCS#1 v1.5 -> EncodingError -> the client retries with
    RSA-OAEP(SHA-256) (AN/dogtag-api-contract.md 5.4)."""
    result = results['oaep_retry']
    assert _data(result) == b'oaep secret'
    archives = [c for c in result['calls'] if c[0] == 'archive']
    errors_ = [c for c in result['calls'] if c[0] == 'archive-error']
    assert len(archives) >= 2
    assert {e[1] for e in errors_} == {'Unable to unwrap session key'}
    assert result['statuses'] == ['active']


def test_dogtag_records_with_ipa_client(results):
    """Dogtag-archived vaults decrypt with the client (incl. PBKDF2 +
    Fernet of the symmetric vault, password from MANIFEST)."""
    result = results['golden']
    assert 'error' not in result, result.get('error')
    assert base64.b64decode(result['vstd']) == \
        b'golden standard vault payload v2\n'
    expected = golden_file('vault', 'vsym.txt')
    with open(expected, 'rb') as f:
        assert base64.b64decode(result['vsym']) == f.read()


def test_rearchive_dogtag_vault(results):
    result = results['golden_rearchive']
    assert _data(result) == b'rotated'
    assert result['statuses'] == ['active', 'inactive', 'inactive']


def test_rest_secrets_present():
    """The REST capture secrets used by test_kra.py exist."""
    secrets = read_golden_json('rest', 'kra', 'secrets-TEST-ONLY.json')
    assert set(secrets) == {'archive_v2', 'retrieve_v2', 'archive_rest'}
