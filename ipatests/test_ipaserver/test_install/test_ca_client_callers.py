#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Installer callers of the Dogtag REST client (``ipaserver/ca/client.py``).

``ipa-acme-manage``, ``ipa-kra-install`` and the CA installer modules
used the ``python3-pki`` library; freeipa-ng ships none (ADR-0001 4.7).
The modules must import with ``pki`` blocked and use
:class:`ipaserver.ca.client.DogtagClient` or the native CA instead.
"""

import json
import os
import subprocess
import sys
import textwrap

import pytest

import ipaserver
from ipalib import errors
from ipapython.dn import DN
from ipaserver.ca import client as ca_client

TREE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(
    ipaserver.__file__)))
GOLDEN_REST = os.path.join(TREE_ROOT, 'ipatests', 'test_ipaserver',
                           'test_ca', 'data', 'golden', 'rest')

MODULES = (
    'ipaserver.install.ca',
    'ipaserver.install.cainstance',
    'ipaserver.install.certs',
    'ipaserver.install.dogtag',
    'ipaserver.install.dogtaginstance',
    'ipaserver.install.installutils',
    'ipaserver.install.server.install',
    'ipaserver.install.server.replicainstall',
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

BASEDN = DN('dc=ipa,dc=test')
MASTERS = DN(('cn', 'masters'), ('cn', 'ipa'), ('cn', 'etc'), BASEDN)


def _golden_body(name):
    with open(os.path.join(GOLDEN_REST, name), encoding='utf-8') as f:
        return json.load(f)['response']['body']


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


class _Entry:
    def __init__(self, dn):
        self.dn = dn


class _RolesConn:
    """``get_entries`` of ``cn=<type>,cn=<fqdn>,cn=masters`` entries."""

    SCOPE_SUBTREE = 2
    MATCH_ALL = '&'

    def __init__(self, hosts):
        self.hosts = hosts
        self.filters = []

    def make_filter(self, attrs, rules='|'):
        return '(%s%s)' % (rules, ''.join(
            '(%s=%s)' % (k, v) for k, v in sorted(attrs.items())))

    def get_entries(self, base_dn, scope, filter, attrs_list):
        self.filters.append(filter)
        if not self.hosts:
            raise errors.EmptyResult(reason='no entries')
        kind = 'KRA' if '(cn=KRA)' in filter else 'CA'
        return [_Entry(DN(('cn', kind), ('cn', host), base_dn))
                for host in self.hosts]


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

    def _fake_api(self, monkeypatch, hosts):
        from ipaserver.install import dogtaginstance
        conn = _RolesConn(hosts)
        fake_api = type('FakeAPI', (), {
            'env': type('FakeEnv', (), {
                'host': 'ng1.ipa.test',
                'container_masters': DN(('cn', 'masters'), ('cn', 'ipa'),
                                        ('cn', 'etc')),
                'basedn': BASEDN}),
            'Backend': type('FakeBackend', (), {'ldap2': conn})})
        monkeypatch.setattr(dogtaginstance, 'api', fake_api)
        return dogtaginstance, conn

    @pytest.mark.parametrize('hosts, expected', [
        (['dogtag1.ipa.test'], True),
        (['ng1.ipa.test', 'ng2.ipa.test'], True),
        (['NG1.ipa.test'], False),
        ([], False),
    ])
    def test_is_installing_replica(self, monkeypatch, hosts, expected):
        dogtaginstance, conn = self._fake_api(monkeypatch, hosts)
        assert dogtaginstance.is_installing_replica('KRA') is expected
        assert '(cn=KRA)' in conn.filters[0]
        assert '(objectClass=ipaConfigObject)' in conn.filters[0]

    def test_is_installing_replica_unknown_type(self, monkeypatch):
        dogtaginstance, _conn = self._fake_api(monkeypatch, [])
        with pytest.raises(ValueError):
            dogtaginstance.is_installing_replica('TPS')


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
