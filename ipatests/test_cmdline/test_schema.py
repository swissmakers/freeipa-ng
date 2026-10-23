#
# Copyright (C) 2021  FreeIPA Contributors see COPYING for license
#
import pytest
import sys
import time
from types import SimpleNamespace

from ipaclient import remote_plugins
from ipaclient.remote_plugins import ServerInfo, schema
from ipalib import errors


class AServerInfo(ServerInfo):
    """Simplified ServerInfo class with hardcoded values"""
    def __init__(self, fingerprint='deadbeef', hostname='ipa.example.test',
                 force_check=False, language='en_US',
                 version='2.0', expiration=None):
        self._force_check = force_check
        self._language = language
        self._now = time.time()
        self._dict = {
            'fingerprint': fingerprint,
            'expiration': expiration or time.time() + 3600,
            'language': language,
            'version': version,
        }

    def _read(self):
        """Running on test controller, this is a no-op"""

    def _write(self):
        """Running on test controller, this is a no-op"""


@pytest.mark.tier0
class TestIPAServerInfo:
    """Test that ServerInfo detects changes in remote configuration"""

    def test_valid(self):
        server_info = AServerInfo()
        assert server_info.is_valid() is True

    def test_force_check(self):
        server_info = AServerInfo(force_check=True)
        assert server_info.is_valid() is False

    def test_language_change(self):
        server_info = AServerInfo()
        assert server_info.is_valid() is True
        server_info._language = 'fr_FR'
        assert server_info.is_valid() is False
        server_info._language = 'en_US'

    def test_expired(self):
        server_info = AServerInfo(expiration=time.time() + 2)
        assert server_info.is_valid() is True

        # skip past the expiration time
        server_info._now = time.time() + 5
        assert server_info.is_valid() is False

        # set a new expiration time in the future
        server_info.update_validity(10)
        assert server_info.is_valid() is True

        # move to the future beyond expiration
        server_info._now = time.time() + 15
        assert server_info.is_valid() is False

    def test_update_validity(self):
        server_info = AServerInfo(expiration=time.time() + 1)

        # Expiration and time are one second off so the cache is ok
        assert server_info.is_valid() is True

        # Simulate time passing by
        server_info._now = time.time() + 2

        # the validity should be updated because it is now expired
        server_info.update_validity(3600)

        # the cache is now valid for another hour
        assert server_info.is_valid() is True


class FakeClient:
    """rpcclient stand-in that answers 'schema' from canned data

    With schema_result=None it behaves like a server without the 'schema'
    command (FreeIPA < 4.4).
    """
    def __init__(self, cache_dir, schema_result=None):
        self.api = SimpleNamespace(env=SimpleNamespace(cache_dir=cache_dir))
        self.schema_result = schema_result
        self.connected = False
        self.calls = []

    def finalize(self):
        pass

    def isconnected(self):
        return self.connected

    def connect(self, verbose=False):
        self.connected = True

    def disconnect(self):
        self.connected = False

    def forward(self, name, *args, **kw):
        self.calls.append(name)
        if name != 'schema' or self.schema_result is None:
            raise errors.CommandError(name=name)
        return {'result': dict(self.schema_result)}


@pytest.mark.tier0
class TestSchemaNotAvailable:
    """Servers without the 'schema' command are rejected"""

    def test_schema_get_package_not_available(self, tmp_path):
        server_info = AServerInfo(force_check=True)
        client = FakeClient(str(tmp_path))
        with pytest.raises(schema.NotAvailable):
            schema.get_package(server_info, client)
        assert client.calls == ['schema']
        # the negative answer is cached for an hour
        assert server_info['fingerprint'] is None

    def test_schema_get_package_cached_not_available(self, tmp_path):
        server_info = AServerInfo(fingerprint=None)
        client = FakeClient(str(tmp_path))
        with pytest.raises(schema.NotAvailable):
            schema.get_package(server_info, client)
        assert client.calls == []

    def test_get_package_old_server(self, tmp_path, monkeypatch):
        client = FakeClient(str(tmp_path))
        monkeypatch.setattr(remote_plugins, 'rpcclient', lambda api: client)
        monkeypatch.setattr(remote_plugins, 'ServerInfo',
                            lambda api: AServerInfo(force_check=True))
        api = SimpleNamespace(
            env=SimpleNamespace(in_tree=False, cache_dir=str(tmp_path)))

        with pytest.raises(errors.RemoteRetrieveError) as e:
            remote_plugins.get_package(api)
        assert 'older than FreeIPA 4.4' in str(e.value)
        assert client.calls == ['schema']
        assert client.isconnected() is False
        assert not hasattr(api, '_remote_plugins')


@pytest.fixture
def schema_package_cleanup():
    fingerprint = 'cleanup-a-test-fingerprint'
    yield fingerprint
    package_name = '{}${}'.format(schema.__name__, fingerprint)
    for name in list(sys.modules):
        if name == package_name or name.startswith(package_name + '.'):
            del sys.modules[name]


@pytest.mark.tier0
class TestSchemaAvailable:
    """Servers with the 'schema' command get the generated package"""

    def test_get_package(self, tmp_path, monkeypatch,
                         schema_package_cleanup):
        fingerprint = schema_package_cleanup
        clients = []

        def fake_rpcclient(api):
            client = FakeClient(str(tmp_path), schema_result={
                'fingerprint': fingerprint,
                'ttl': 3600,
                'version': '2.251',
                'classes': [],
                'commands': [],
                'topics': [
                    {'full_name': 'ping/1', 'name': 'ping',
                     'doc': 'Ping the remote IPA server.'},
                ],
            })
            clients.append(client)
            return client

        monkeypatch.setattr(remote_plugins, 'rpcclient', fake_rpcclient)
        monkeypatch.setattr(remote_plugins, 'ServerInfo',
                            lambda api: AServerInfo(force_check=True))
        api = SimpleNamespace(
            env=SimpleNamespace(in_tree=False, cache_dir=str(tmp_path)))

        package = remote_plugins.get_package(api)
        assert package.__name__ == '{}${}'.format(schema.__name__,
                                                  fingerprint)
        assert package.modules == ['plugins']
        topic = sys.modules['{}.ping'.format(package.__name__)]
        assert topic.__doc__ == 'Ping the remote IPA server.'
        assert topic.topic is None
        assert len(clients) == 1
        assert clients[0].calls == ['schema']
        assert clients[0].isconnected() is False

        # the package is cached on the api object
        assert remote_plugins.get_package(api) is package
        assert len(clients) == 1
