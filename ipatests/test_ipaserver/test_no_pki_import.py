#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""The server API must not need ``python3-pki`` (critic P0-4, ADR 4.7).

freeipa-ng ships no ``pki`` library. The server plugins reach
``ipaserver/install/certs.py`` through ``installutils`` (``cert``,
``config``, ``server``) and the RA/KRA backends live in
``ipaserver/plugins/dogtag.py``; all of them must import and the API must
finalize while ``import pki`` fails. The check runs in a fresh interpreter
with ``sys.modules['pki'] = None`` so that nothing imported earlier by the
test session can mask a regression.
"""

import os
import re
import subprocess
import sys
import textwrap

import pytest

import ipaserver

TREE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(
    ipaserver.__file__)))

CHECK = textwrap.dedent('''
    import json
    import sys

    sys.modules['pki'] = None
    from ipalib import api

    api.bootstrap(in_server=True, context='server', confdir=sys.argv[1],
                  ra_plugin=sys.argv[2], realm='IPA.TEST',
                  domain='ipa.test', basedn='dc=ipa,dc=test',
                  host='ipa1.ipa.test', log=None)
    api.finalize()

    from ipaserver.install import certs, installutils  # noqa: F401
    loaded = sorted(m for m in sys.modules
                    if m == 'pki' or m.startswith('pki.'))
    sys.stdout.write(json.dumps({
        'backends': sorted(n for n in dir(api.Backend)
                           if not n.startswith('_')),
        'commands': sorted(n for n in dir(api.Command)
                           if not n.startswith('_')),
        'pki_modules': loaded,
        'pki_blocked': sys.modules.get('pki', 'missing') is None,
        'dogtag_loaded': 'ipaserver.plugins.dogtag' in sys.modules,
    }))
''')

BACKENDS = ('ra', 'kra', 'ra_certprofile', 'ra_lightweight_ca',
            'ra_securitydomain')
COMMANDS = ('cert_show', 'cert_request', 'cert_find', 'cert_revoke',
            'ca_add', 'ca_show', 'certprofile_import', 'config_show',
            'server_del', 'vault_archive_internal',
            'vault_retrieve_internal', 'vaultconfig_show')


def _run(tmp_path, ra_plugin):
    env = dict(os.environ)
    env['PYTHONPATH'] = os.pathsep.join(
        p for p in (TREE_ROOT, env.get('PYTHONPATH')) if p)
    proc = subprocess.run(
        [sys.executable, '-c', CHECK, str(tmp_path), ra_plugin],
        env=env, cwd=str(tmp_path), capture_output=True, timeout=600,
        check=False)
    assert proc.returncode == 0, proc.stderr.decode('utf-8', 'replace')
    import json
    return json.loads(proc.stdout.decode('utf-8').strip().splitlines()[-1])


@pytest.mark.parametrize('ra_plugin', ['dogtag', 'ipaca'])
def test_server_api_finalizes_without_pki(tmp_path, ra_plugin):
    """``ra_plugin`` ``dogtag`` (4.x) and ``ipaca`` load the backends."""
    result = _run(tmp_path, ra_plugin)
    assert result['pki_blocked']
    assert result['pki_modules'] == ['pki']
    assert result['dogtag_loaded']
    for name in BACKENDS:
        assert name in result['backends'], name
    for name in COMMANDS:
        assert name in result['commands'], name


def test_other_ra_plugin_skips_backends(tmp_path):
    result = _run(tmp_path, 'none')
    assert result['pki_blocked']
    assert 'ra' not in result['backends']
    assert 'kra' not in result['backends']


IMPORT_RE = re.compile(r'^\s*(import\s+pki\b|from\s+pki\b)', re.MULTILINE)


@pytest.mark.parametrize('relpath', [
    'ipaserver/plugins',
    'ipaserver/ca',
])
def test_no_pki_import_in_server_packages(relpath):
    """No module of the server API packages imports ``pki``."""
    offenders = []
    top = os.path.join(TREE_ROOT, relpath)
    for dirpath, _dirnames, filenames in os.walk(top):
        for filename in filenames:
            if not filename.endswith('.py'):
                continue
            path = os.path.join(dirpath, filename)
            with open(path, 'r', encoding='utf-8') as f:
                if IMPORT_RE.search(f.read()):
                    offenders.append(os.path.relpath(path, TREE_ROOT))
    assert offenders == []


def test_certs_imports_pki_only_lazily():
    """``certs.py`` keeps ``pki`` only inside the Dogtag bootstrap path."""
    path = os.path.join(TREE_ROOT, 'ipaserver', 'install', 'certs.py')
    with open(path, 'r', encoding='utf-8') as f:
        source = f.read()
    module_level = re.findall(r'^(?:import\s+pki\b|from\s+pki\b)', source,
                              re.MULTILINE)
    assert module_level == []
