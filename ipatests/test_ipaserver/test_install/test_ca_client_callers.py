#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Installer callers of the Dogtag REST client (``ipaserver/ca/client.py``).

``ipa-acme-manage``, ``ipa-kra-install`` (``is_installing_replica``),
``ipaserver/install/ca.py`` and ``ipa-pki-wait-running`` used the
``python3-pki`` library; freeipa-ng ships none (ADR-0001 4.7). The
modules must import with ``pki`` blocked and use
:class:`ipaserver.ca.client.DogtagClient` instead.
"""

import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import textwrap

import pytest

import ipaserver
from ipalib import errors as ipa_errors
from ipaserver.ca import client as ca_client
from ipaserver.ca import errors as ca_errors

TREE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(
    ipaserver.__file__)))
GOLDEN_REST = os.path.join(TREE_ROOT, 'ipatests', 'test_ipaserver',
                           'test_ca', 'data', 'golden', 'rest')
WAIT_RUNNING = os.path.join(TREE_ROOT, 'install', 'tools',
                            'ipa-pki-wait-running.in')

MODULES = (
    'ipaserver.install.ca',
    'ipaserver.install.dogtaginstance',
    'ipaserver.install.ipa_acme_manage',
    'ipaserver.install.ipa_kra_install',
)

CHECK = textwrap.dedent('''
    import importlib
    import json
    import sys

    sys.modules['pki'] = None
    for name in sys.argv[1:]:
        importlib.import_module(name)
    sys.stdout.write(json.dumps(sorted(
        m for m in sys.modules if m == 'pki' or m.startswith('pki.'))))
''')


def _golden_body(name):
    with open(os.path.join(GOLDEN_REST, name), encoding='utf-8') as f:
        return json.load(f)['response']['body']


def _load_wait_running():
    loader = importlib.machinery.SourceFileLoader(
        'ipa_pki_wait_running', WAIT_RUNNING)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def test_installer_modules_import_without_pki(tmp_path):
    env = dict(os.environ)
    env['PYTHONPATH'] = os.pathsep.join(
        p for p in (TREE_ROOT, env.get('PYTHONPATH')) if p)
    proc = subprocess.run(
        [sys.executable, '-c', CHECK] + list(MODULES), env=env,
        cwd=str(tmp_path), capture_output=True, timeout=600, check=False)
    assert proc.returncode == 0, proc.stderr.decode('utf-8', 'replace')
    loaded = json.loads(proc.stdout.decode('utf-8').splitlines()[-1])
    assert loaded == ['pki']


def test_wait_running_has_no_pki_import():
    with open(WAIT_RUNNING, encoding='utf-8') as f:
        source = f.read()
    assert 'import pki' not in source
    assert 'from pki' not in source


class TestSecurityDomain:
    """``dogtaginstance.get_security_domain`` / ``is_installing_replica``."""

    def test_get_security_domain_uses_443_anonymously(self, monkeypatch):
        from ipaserver.install import dogtaginstance
        seen = []
        body = _golden_body('securitydomain/02-domaininfo-443.json')

        def fake_info(client):
            seen.append(client)
            return body

        monkeypatch.setattr(ca_client.DogtagClient,
                            'get_security_domain_info', fake_info)
        fake_api = type('FakeAPI', (), {
            'env': type('FakeEnv', (), {'ca_host': 'dogtag1.ipa.test'})})
        monkeypatch.setattr(dogtaginstance, 'api', fake_api)
        assert dogtaginstance.get_security_domain() is body
        client = seen[0]
        assert client.host == 'dogtag1.ipa.test'
        assert client.port == 443
        assert client.client_cert is None

    @pytest.mark.parametrize('sys_type, expected', [
        ('CA', True), ('KRA', True), ('OCSP', False), ('TKS', False),
    ])
    def test_is_installing_replica(self, monkeypatch, sys_type, expected):
        from ipaserver.install import dogtaginstance
        body = _golden_body('securitydomain/02-domaininfo-443.json')
        monkeypatch.setattr(dogtaginstance, 'get_security_domain',
                            lambda: body)
        assert dogtaginstance.is_installing_replica(sys_type) is expected

    def test_is_installing_replica_empty_domain(self, monkeypatch):
        from ipaserver.install import dogtaginstance
        monkeypatch.setattr(dogtaginstance, 'get_security_domain',
                            lambda: {'id': 'IPA', 'subsystemArray': []})
        assert dogtaginstance.is_installing_replica('KRA') is False


class _FakeACMEClient:
    def __init__(self, error=None):
        self.calls = []
        self.error = error

    def _call(self, name):
        self.calls.append(name)
        if self.error is not None:
            raise self.error

    def acme_enable(self):
        self._call('acme_enable')

    def acme_disable(self):
        self._call('acme_disable')


class TestACMEState:
    """``ipa-acme-manage enable|disable`` through the REST client."""

    def _state(self, client):
        from ipaserver.install import ipa_acme_manage
        state = object.__new__(ipa_acme_manage.acme_state)
        object.__setattr__(state, 'client', client)
        return state

    def test_enable_disable(self):
        client = _FakeACMEClient()
        state = self._state(client)
        state.enable()
        state.disable()
        assert client.calls == ['acme_enable', 'acme_disable']

    def test_connection_error_mapped(self):
        error = ca_errors.CAConnectionError('Unable to connect')
        error.url = 'https://ca1.ipa.test:8443/acme/enable'
        state = self._state(_FakeACMEClient(error))
        with pytest.raises(ipa_errors.NetworkError):
            state.enable()

    def test_http_error_mapped(self):
        error = ca_client.HTTPStatusError('403 Client Error', code=403)
        state = self._state(_FakeACMEClient(error))
        with pytest.raises(ipa_errors.CertificateOperationError):
            state.disable()


class TestCAVersionChecks:
    """``ipaserver/install/ca.py`` no longer asks ``pki`` for a version."""

    def test_random_serial_numbers(self):
        from ipaserver.install import ca
        assert ca.random_serial_numbers_version(False) == (None, None)
        supported, version = ca.random_serial_numbers_version(True)
        assert supported is True
        assert version == ipaserver.ca.__version__
        ca.random_serial_numbers_validator(True)

    def test_hsm(self):
        from ipaserver.install import ca
        assert ca.hsm_version()[0] is True


class _FakeStatusClient:
    def __init__(self, result):
        self.result = result
        self.subsystems = []

    def get_status(self, subsystem):
        self.subsystems.append(subsystem)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class TestWaitRunning:
    """``ipa-pki-wait-running`` on :meth:`DogtagClient.get_status`."""

    def test_client(self):
        module = _load_wait_running()
        client = module.get_client('ca1.ipa.test')
        assert isinstance(client, ca_client.DogtagClient)
        assert client.base_url == 'https://ca1.ipa.test:8443'
        assert client.client_cert is None
        assert client.timeout == module.CONNECTION_TIMEOUT

    def test_running(self):
        module = _load_wait_running()
        client = _FakeStatusClient('running')
        assert module.get_status(client) == ('running', None)
        assert client.subsystems == ['ca']

    def test_starting(self):
        module = _load_wait_running()
        assert module.get_status(_FakeStatusClient('starting')) == (
            'starting', None)

    def test_error_response(self):
        module = _load_wait_running()
        status, error = module.get_status(_FakeStatusClient(
            ca_client.ResponseError('invalid getStatus response')))
        assert status is None
        assert 'invalid getStatus response' in error

    def test_transport_errors_propagate(self):
        module = _load_wait_running()
        with pytest.raises(ca_errors.CAConnectionError):
            module.get_status(_FakeStatusClient(
                ca_errors.CAConnectionError('refused')))
