#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Every ``ipaserver.ca`` module imports cleanly and without side effects."""

import importlib
import sys

import pytest

MODULES = (
    'ipaserver.ca',
    'ipaserver.ca.constants',
    'ipaserver.ca.errors',
    'ipaserver.ca.config',
    'ipaserver.ca.clock',
    'ipaserver.ca.runtime',
    'ipaserver.ca.codec',
    'ipaserver.ca.storage',
    'ipaserver.ca.storage.connection',
    'ipaserver.ca.storage.filters',
    'ipaserver.ca.storage.base',
    'ipaserver.ca.storage.cache',
    'ipaserver.ca.storage.certs',
    'ipaserver.ca.storage.requests',
    'ipaserver.ca.storage.crl',
    'ipaserver.ca.storage.authorities',
    'ipaserver.ca.storage.profiles',
    'ipaserver.ca.storage.users',
    'ipaserver.ca.storage.kra',
    'ipaserver.ca.storage.acme',
    'ipaserver.ca.storage.securitydomain',
    'ipaserver.ca.storage.ngconfig',
    'ipaserver.ca.token',
    'ipaserver.ca.token.pkcs11',
    'ipaserver.ca.token.module',
    'ipaserver.ca.token.token',
    'ipaserver.ca.token.nss',
    'ipaserver.ca.token.hsm',
    'ipaserver.ca.token.softtoken',
    'ipaserver.ca.x509',
    'ipaserver.ca.x509.der',
    'ipaserver.ca.x509.algorithms',
    'ipaserver.ca.x509.names',
    'ipaserver.ca.x509.cert',
    'ipaserver.ca.x509.crl',
    'ipaserver.ca.x509.ocsp',
    'ipaserver.ca.x509.csr',
    'ipaserver.ca.x509.verify',
    'ipaserver.ca.profile',
    'ipaserver.ca.profile.parser',
    'ipaserver.ca.profile.model',
    'ipaserver.ca.profile.context',
    'ipaserver.ca.profile.pattern',
    'ipaserver.ca.profile.generalnames',
    'ipaserver.ca.profile.defaults',
    'ipaserver.ca.profile.constraints',
    'ipaserver.ca.profile.inputs',
    'ipaserver.ca.profile.outputs',
    'ipaserver.ca.profile.registry',
    'ipaserver.ca.profile.engine',
    'ipaserver.ca.asn1',
    'ipaserver.ca.asn1.crmf',
    'ipaserver.ca.asn1.kra',
    'ipaserver.ca.asn1.pkcs7',
    'ipaserver.ca.client',
    'ipaserver.ca.acme',
    'ipaserver.ca.acme.protocol',
    'ipaserver.ca.acme.nonces',
    'ipaserver.ca.acme.validators',
    'ipaserver.ca.acme.service',
    'ipaserver.ca.engine',
    'ipaserver.ca.lwca',
    'ipaserver.ca.custodia',
    'ipaserver.ca.crl',
    'ipaserver.ca.ocsp',
    'ipaserver.ca.kra',
    'ipaserver.ca.web',
    'ipaserver.ca.web.app',
    'ipaserver.ca.web.routing',
    'ipaserver.ca.web.request',
    'ipaserver.ca.web.response',
    'ipaserver.ca.web.auth',
    'ipaserver.ca.web.serializers',
    'ipaserver.ca.web.ca_rest',
    'ipaserver.ca.web.kra_rest',
    'ipaserver.ca.web.legacy',
    'ipaserver.ca.web.acme_routes',
    'ipaserver.ca.worker',
    'ipaserver.ca.cli',
    'ipaserver.ca.install',
    'ipaserver.ca.audit',
    'ipaserver.ca.migrate',
)

#: modules the IPA framework process may import (layering rule 4.2)
CLIENT_ALLOWED = frozenset((
    'ipaserver.ca', 'ipaserver.ca.constants', 'ipaserver.ca.errors',
    'ipaserver.ca.config', 'ipaserver.ca.clock', 'ipaserver.ca.client',
))


@pytest.mark.parametrize('name', MODULES)
def test_import(name):
    module = importlib.import_module(name)
    assert module.__doc__, "%s has no module docstring" % name


def test_no_pki_import():
    """No module may import the Dogtag ``pki`` package (critic P0-4)."""
    import subprocess
    code = (
        "import sys, importlib\n"
        "for name in ('pki', 'pki.client', 'pki.cert', 'pki.key'):\n"
        "    sys.modules[name] = None\n"
        "for name in sys.argv[1:]:\n"
        "    importlib.import_module(name)\n"
    )
    result = subprocess.run([sys.executable, '-c', code] + list(MODULES),
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_client_layering():
    """client.py must only pull L0 modules of ipaserver.ca."""
    import subprocess
    code = (
        "import sys, ipaserver.ca.client;"
        "print('\\n'.join(sorted(m for m in sys.modules "
        "if m.startswith('ipaserver.ca'))))"
    )
    result = subprocess.run([sys.executable, '-c', code],
                            capture_output=True, text=True, check=True)
    loaded = set(result.stdout.split())
    assert loaded <= CLIENT_ALLOWED, sorted(loaded - CLIENT_ALLOWED)


def test_runtime_import_is_lazy():
    """Importing the runtime must not import the service modules."""
    import subprocess
    code = (
        "import sys, ipaserver.ca.runtime;"
        "print('\\n'.join(sorted(m for m in sys.modules "
        "if m.startswith('ipaserver.ca'))))"
    )
    result = subprocess.run([sys.executable, '-c', code],
                            capture_output=True, text=True, check=True)
    loaded = set(result.stdout.split())
    for forbidden in ('ipaserver.ca.engine', 'ipaserver.ca.web',
                      'ipaserver.ca.token', 'ipaserver.ca.storage'):
        assert forbidden not in loaded


def test_web_import_has_no_side_effects():
    """Importing the WSGI package starts nothing (design 5.2, 9.9).

    mod_wsgi may import the application before the first request; the
    token (PKCS#11 ``C_Initialize``), LDAP and threads must only appear
    when the runtime is built.
    """
    import subprocess
    code = (
        "import sys, threading\n"
        "import ipaserver.ca.web\n"
        "import ipaserver.ca.web.app\n"
        "assert threading.active_count() == 1, threading.enumerate()\n"
        "from ipaserver.ca import runtime\n"
        "assert runtime._runtime is None\n"
        "maps = open('/proc/self/maps').read()\n"
        "assert 'softokn' not in maps and 'libsofthsm' not in maps\n"
        "loaded = [m for m in sys.modules if m.startswith("
        "('ipaserver.ca.token.module', 'ipaserver.ca.storage.connection'))]\n"
        "assert not loaded, loaded\n"
    )
    result = subprocess.run([sys.executable, '-c', code],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
