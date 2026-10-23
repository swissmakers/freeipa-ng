#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Server side vault commands (``ipaserver/plugins/vault.py``) on the client.

The commands run in a server-context subprocess (``pki`` blocked) against
the Dogtag 11.9 KRA answers recorded while 4.13.4 ran them
(``data/golden/ipa-wire/63-72``), with the session keys and payloads the
capture recorded (``secrets_TEST_ONLY``). The KRA requests must equal the
4.13.4 ones, results and errors too. Fixed: one logout per KRA session,
also on errors (4.13.4 logged out twice or not at all,
``AN/dogtag-api-contract.md`` 11.1-5).
"""

import base64

import pytest

from ipapython.dn import DN

from ipatests.test_ipaserver.test_ca.test_client import (
    execute_scenarios, golden_calls, golden_json, ng_calls, run_scenarios,
    unjson)

SCENARIOS = {}
VAULT_BASE = 'cn=admin,cn=users,cn=vaults,cn=kra,dc=ipa,dc=test'


def _kra_rest_to_v2(fake):
    """Serve the recorded ``/kra/rest`` answers on ``/kra/v2``.

    4.13.4 sent the vault calls to ``/kra/rest``; the ng client uses the
    detected API, ``/kra/v2`` (both are first-class on Dogtag 11.9 and ng,
    ``doc/ng/ca-design.md`` 9.1 and 17.1).
    """
    for (method, path) in list(fake.routes):
        if path.startswith('/kra/rest/'):
            fake.routes[(method, '/kra/v2/' + path[len('/kra/rest/'):])] = \
                fake.routes.pop((method, path))


def scenario(golden, *routes):
    """Register ``function(api, golden, fake)`` as a scenario."""
    def decorator(function):
        SCENARIOS[function.__name__] = (
            golden, (_kra_rest_to_v2,) + routes, function)
        return function
    return decorator


def _patch_vault(api):
    """Replace the LDAP parts of the vault commands."""
    from ipaserver.plugins import vault
    vault.is_service_enabled = lambda *args, **kwargs: True

    def vault_show_execute(self, *keys, **options):
        return {'result': {'dn': DN(('cn', keys[-1]), VAULT_BASE),
                           'cn': [keys[-1]]},
                'value': keys[-1], 'summary': None}

    def show_servroles(self, entry, *roles, **options):
        entry['kra_server_server'] = ('dogtag1.ipa.test',)

    vault.vault_show.execute = vault_show_execute
    type(api.Object.config).show_servroles_attributes = show_servroles


def subprocess_main(confdir, out):
    """Entry point of the scenario subprocess."""
    execute_scenarios(SCENARIOS, confdir, out, setup=_patch_vault)


def _secrets(golden):
    return unjson(golden['secrets_TEST_ONLY'])


def _archive_options(golden):
    secrets = _secrets(golden)
    options = {'session_key': secrets['wrapped_session_key'],
               'vault_data': secrets['vault_data'],
               'nonce': secrets['nonce']}
    if secrets['algorithm'] != 'des-ede3-cbc':
        # 4.13.4 clients omit the option for 3DES (old servers)
        options['wrapping_algo'] = secrets['algorithm']
    return options


def _retrieve_options(golden):
    secrets = _secrets(golden)
    options = {'session_key': secrets['wrapped_session_key']}
    if secrets['algorithm'] != 'des-ede3-cbc':
        options['wrapping_algo'] = secrets['algorithm']
    return options


@scenario('ipa-wire/63-vaultconfig_show.json')
def vaultconfig_show(api, golden, fake):
    return api.Command.vaultconfig_show()['result']


@scenario('ipa-wire/65-vault_retrieve_internal-no-data.json')
def retrieve_no_data(api, golden, fake):
    return api.Command.vault_retrieve_internal(
        'vempty', session_key=b'\x00' * 256, wrapping_algo='aes-128-cbc')


@scenario('ipa-wire/66-vault_archive_internal-aes-pkcs1.json')
def archive_aes_pkcs1(api, golden, fake):
    return api.Command.vault_archive_internal(
        'vwire', **_archive_options(golden))


@scenario('ipa-wire/67-vault_retrieve_internal-aes-pkcs1.json')
def retrieve_aes_pkcs1(api, golden, fake):
    return api.Command.vault_retrieve_internal(
        'vwire', **_retrieve_options(golden))


@scenario('ipa-wire/68-vault_archive_internal-aes-oaep.json')
def archive_aes_oaep(api, golden, fake):
    return api.Command.vault_archive_internal(
        'vwire', **_archive_options(golden))


@scenario('ipa-wire/69-vault_retrieve_internal-aes-oaep.json')
def retrieve_aes_oaep(api, golden, fake):
    return api.Command.vault_retrieve_internal(
        'vwire', **_retrieve_options(golden))


@scenario('ipa-wire/70-vault_archive_internal-3des-pkcs1.json')
def archive_3des(api, golden, fake):
    return api.Command.vault_archive_internal(
        'vwire', **_archive_options(golden))


@scenario('ipa-wire/71-vault_retrieve_internal-3des-pkcs1.json')
def retrieve_3des(api, golden, fake):
    return api.Command.vault_retrieve_internal(
        'vwire', **_retrieve_options(golden))


@scenario('ipa-wire/72-vault_del.json')
def vault_del(api, golden, fake):
    return api.Command.vault_del.post_callback(
        None, DN(('cn', 'vwire'), VAULT_BASE))


def _list_error(fake):
    fake.add('GET', '/kra/v2/agent/keys?clientKeyID=ipa%3A%2Fusers%2Fadmin'
             '%2Fvwire&status=active', status=500, json_body={
                 'Attributes': {'Attribute': []},
                 'ClassName': 'com.netscape.certsrv.base.PKIException',
                 'Code': 500, 'Message': 'database unavailable'})


@scenario(None, _list_error)
def retrieve_list_error(api, golden, fake):
    return api.Command.vault_retrieve_internal(
        'vwire', session_key=b'\x00' * 256, wrapping_algo='aes-128-cbc')


@scenario(None, lambda fake: fake.add(
    'GET', '/kra/v2/account/login', status=401, body=b'<html>401</html>'))
def archive_login_failure(api, golden, fake):
    return api.Command.vault_archive_internal(
        'vwire', session_key=b'k', vault_data=b'v', nonce=b'n',
        wrapping_algo='aes-128-cbc')


# ---------------------------------------------------------------------------
# tests (parent process)
# ---------------------------------------------------------------------------

@pytest.fixture(scope='module')
def results(tmp_path_factory):
    """Run all scenarios once in a server-context subprocess."""
    return run_scenarios(__name__, tmp_path_factory.mktemp('vault'))


def ok(results, name):
    record = results[name]
    assert 'error' not in record, record.get('error')
    return unjson(record['result'])


def failed(results, name):
    record = results[name]
    assert 'error' in record, record.get('result')
    return record['error']


def kra_calls(results, name):
    """KRA requests of a scenario with the API flavour normalised.

    4.13.4 sent every vault call to ``/kra/rest`` (its KRAClient was built
    from a bare connection); the ng client uses the detected API (v2).
    """
    return [(m, p.replace('/kra/v2/', '/kra/rest/'), b)
            for m, p, b in ng_calls(results[name])]


def logins(results, name):
    paths = [c['path'] for c in results[name]['calls']]
    return (paths.count('/kra/v2/account/login'),
            paths.count('/kra/v2/account/logout'))


def test_vaultconfig_show(results):
    result = ok(results, 'vaultconfig_show')
    golden = unjson(golden_json('ipa-wire/63-vaultconfig_show.json'))
    expected = golden['result']['result']
    assert result['transport_cert'] == expected['transport_cert']
    assert result['wrapping_default_algorithm'] == 'aes-128-cbc'
    assert 'aes-128-cbc' in result['wrapping_supported_algorithms']
    assert result['kra_server_server'] == ['dogtag1.ipa.test']


def test_retrieve_no_data(results):
    error = failed(results, 'retrieve_no_data')
    golden = golden_json('ipa-wire/65-vault_retrieve_internal-no-data.json')
    assert (error['class'], error['message']) == (
        golden['error']['class'], golden['error']['message'])
    # fixed: the session is closed although NotFound is raised
    assert logins(results, 'retrieve_no_data') == (1, 1)


@pytest.mark.parametrize('name,golden_name', [
    ('archive_aes_pkcs1', 'ipa-wire/66-vault_archive_internal-aes-pkcs1.json'),
    ('archive_3des', 'ipa-wire/70-vault_archive_internal-3des-pkcs1.json'),
])
def test_archive(results, name, golden_name):
    result = ok(results, name)
    golden = golden_json(golden_name)
    assert result['value'] == 'vwire'
    assert result['result'] == {}
    assert result['summary'] == golden['result']['summary']
    assert kra_calls(results, name) == golden_calls(golden, ['/kra/'])
    assert logins(results, name) == (1, 1)


def test_archive_algorithm_oids(results):
    def oid(name):
        post = [c for c in results[name]['calls']
                if c['path'].endswith('/agent/keyrequests')][0]
        attrs = {a['name']: a['value']
                 for a in post['body']['Attributes']['Attribute']}
        return attrs['algorithmOID']
    assert oid('archive_aes_pkcs1') == '{2 16 840 1 101 3 4 1 2}'
    assert oid('archive_3des') == '{1 2 840 113549 3 7}'


def test_archive_oaep_rejected_by_dogtag(results):
    error = failed(results, 'archive_aes_oaep')
    golden = golden_json('ipa-wire/68-vault_archive_internal-aes-oaep.json')
    # EncodingError makes the ipa client retry with OAEP / a fresh cert
    assert (error['class'], error['message']) == (
        golden['error']['class'], golden['error']['message'])
    assert kra_calls(results, 'archive_aes_oaep') == golden_calls(
        golden, ['/kra/'])
    # fixed: 4.13.4 logged out twice here
    assert logins(results, 'archive_aes_oaep') == (1, 1)


@pytest.mark.parametrize('name,golden_name', [
    ('retrieve_aes_pkcs1',
     'ipa-wire/67-vault_retrieve_internal-aes-pkcs1.json'),
    ('retrieve_3des', 'ipa-wire/71-vault_retrieve_internal-3des-pkcs1.json'),
])
def test_retrieve(results, name, golden_name):
    result = ok(results, name)
    golden = golden_json(golden_name)
    expected = unjson(golden['result'])
    assert result['result'] == expected['result']
    assert result['value'] == 'vwire'
    assert kra_calls(results, name) == golden_calls(golden, ['/kra/'])
    assert logins(results, name) == (1, 1)


def test_retrieve_3des_decrypts(results):
    """The 3DES payload decrypts with the recorded session key."""
    from ipaserver.ca import client
    golden = golden_json('ipa-wire/71-vault_retrieve_internal-3des-pkcs1.json')
    secrets = unjson(golden['secrets_TEST_ONLY'])
    result = ok(results, 'retrieve_3des')['result']
    plain = client.decrypt_payload(result['vault_data'],
                                   secrets['session_key'], result['nonce'],
                                   client.DES_EDE3_CBC_OID)
    assert plain.startswith(b'{"data": ')


def test_retrieve_oaep(results):
    error = failed(results, 'retrieve_aes_oaep')
    golden = golden_json('ipa-wire/69-vault_retrieve_internal-aes-oaep.json')
    assert (error['class'], error['message']) == (
        golden['error']['class'], golden['error']['message'])


def test_vault_del(results):
    assert ok(results, 'vault_del') is True
    golden = golden_json('ipa-wire/72-vault_del.json')
    assert kra_calls(results, 'vault_del') == golden_calls(golden, ['/kra/'])
    assert logins(results, 'vault_del') == (1, 1)


def test_kra_errors(results):
    error = failed(results, 'retrieve_list_error')
    assert (error['class'], error['message']) == (
        'RemoteRetrieveError', 'database unavailable')
    assert logins(results, 'retrieve_list_error') == (1, 1)
    error = failed(results, 'archive_login_failure')
    assert (error['class'], error['message']) == (
        'RemoteRetrieveError',
        'PKI API login failed: invalid authentication')


def test_transport_cert_is_der(results):
    der = ok(results, 'vaultconfig_show')['transport_cert']
    assert der[:1] == b'\x30'
    assert base64.b64encode(der)
