#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Import hygiene of the framework plugins (critic P0-4, integration plan
4.6 deliverable 3, D-INT-7).

* The server API finalizes while ``pki``, the CA/KRA installer modules
  (``cainstance``, ``dogtaginstance``, ``krainstance``) and the native CA
  install primitives (``ipaserver.ca.install``) cannot be imported, and it
  loads no ``ipaserver.install`` module at all: the plugins import
  installer code inside the functions that need it.
* No module of ``ipaserver/plugins``, ``ipaclient/plugins`` or the server
  helpers the plugins use imports installer code at module level.
* ``ra_plugin`` is compared only through ``ipalib.constants.RA_PLUGINS``
  (``dogtag`` and ``ipaca`` load the CA backends).

The API check runs in a fresh interpreter so that modules imported earlier
by the test session cannot mask a regression.
"""

import ast
import json
import os
import subprocess
import sys
import textwrap

import pytest

import ipaserver
from ipalib import constants

pytestmark = pytest.mark.tier0

TREE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(
    ipaserver.__file__)))

BLOCKED = (
    'pki',
    'ipaserver.install.cainstance',
    'ipaserver.install.dogtaginstance',
    'ipaserver.install.krainstance',
    'ipaserver.ca.install',
)

CHECK = textwrap.dedent('''
    import json
    import sys

    for name in sys.argv[3].split(','):
        sys.modules[name] = None
    from ipalib import api

    api.bootstrap(in_server=True, context='server', confdir=sys.argv[1],
                  ra_plugin=sys.argv[2], realm='IPA.TEST',
                  domain='ipa.test', basedn='dc=ipa,dc=test',
                  host='ipa1.ipa.test', log=None)
    api.finalize()

    sys.stdout.write(json.dumps({
        'installer_modules': sorted(
            m for m, mod in sys.modules.items()
            if mod is not None and (m.startswith('ipaserver.install.') or
                                    m == 'ipaserver.ca.install')),
        'backends': sorted(n for n in dir(api.Backend)
                           if not n.startswith('_')),
        'commands': len([n for n in dir(api.Command)
                         if not n.startswith('_')]),
        'plugin_modules': sorted(m for m in sys.modules
                                 if m.startswith('ipaserver.plugins.')),
    }))
''')


def _finalize(tmp_path, ra_plugin):
    env = dict(os.environ)
    env['PYTHONPATH'] = os.pathsep.join(
        p for p in (TREE_ROOT, env.get('PYTHONPATH')) if p)
    proc = subprocess.run(
        [sys.executable, '-c', CHECK, str(tmp_path), ra_plugin,
         ','.join(BLOCKED)],
        env=env, cwd=str(tmp_path), capture_output=True, timeout=600,
        check=False)
    assert proc.returncode == 0, proc.stderr.decode('utf-8', 'replace')
    return json.loads(proc.stdout.decode('utf-8').strip().splitlines()[-1])


@pytest.mark.parametrize('ra_plugin', ['dogtag', 'ipaca'])
def test_server_api_loads_no_installer_module(tmp_path, ra_plugin):
    result = _finalize(tmp_path, ra_plugin)
    assert result['installer_modules'] == []
    for name in ('ra', 'kra', 'ra_certprofile', 'ra_lightweight_ca',
                 'ra_securitydomain'):
        assert name in result['backends'], name
    for module in ('ipaserver.plugins.cert', 'ipaserver.plugins.config',
                   'ipaserver.plugins.server', 'ipaserver.plugins.dogtag',
                   'ipaserver.plugins.vault', 'ipaserver.plugins.dns',
                   'ipaserver.plugins.winenrolltoken'):
        assert module in result['plugin_modules'], module


def test_other_ra_plugin_skips_backends(tmp_path):
    result = _finalize(tmp_path, 'selfsign')
    assert result['installer_modules'] == []
    assert 'ra' not in result['backends']
    assert 'ra_securitydomain' not in result['backends']


#: module-level imports a framework module must not make
INSTALLER_PREFIXES = ('ipaserver.install', 'ipaserver.ca.install', 'pki')


def _module_level_imports(tree):
    """Imports executed when the module is imported.

    Statements inside function and class bodies are skipped; the bodies of
    module-level ``if``/``try``/``with`` blocks are followed.
    """
    pending = list(tree.body)
    while pending:
        node = pending.pop(0)
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ''
            if node.level:
                continue
            for alias in node.names:
                yield node.lineno, '%s.%s' % (module, alias.name)
        elif isinstance(node, (ast.If, ast.Try, ast.With)):
            for field in ('body', 'orelse', 'finalbody'):
                pending.extend(getattr(node, field, []))
            for handler in getattr(node, 'handlers', []):
                pending.extend(handler.body)


def _framework_modules():
    for relpath in ('ipaserver/plugins', 'ipaclient/plugins'):
        top = os.path.join(TREE_ROOT, relpath)
        for name in sorted(os.listdir(top)):
            if name.endswith('.py'):
                yield '%s/%s' % (relpath, name)
    for relpath in ('ipaserver/dns_data_management.py',
                    'ipaserver/servroles.py', 'ipaserver/rpcserver.py',
                    'ipalib/frontend.py', 'ipalib/parameters.py'):
        yield relpath


def test_no_installer_import_at_module_level():
    offenders = []
    for relpath in _framework_modules():
        with open(os.path.join(TREE_ROOT, relpath), encoding='utf-8') as f:
            tree = ast.parse(f.read(), relpath)
        for lineno, name in _module_level_imports(tree):
            if any(name == p or name.startswith(p + '.')
                   for p in INSTALLER_PREFIXES):
                offenders.append('%s:%d %s' % (relpath, lineno, name))
    assert offenders == []


def test_module_level_import_scan():
    tree = ast.parse(textwrap.dedent('''
        import os
        from ipaserver.install import installutils
        try:
            from ipaserver.install.certs import validate_key_type_size
        except ImportError:
            import pki
        def f():
            from ipaserver.install import cainstance
        class C:
            from ipaserver.install import krainstance
    '''))
    assert [name for _lineno, name in _module_level_imports(tree)] == [
        'os', 'ipaserver.install.installutils',
        'ipaserver.install.certs.validate_key_type_size', 'pki']


def test_ra_plugins_constant():
    """The CA backends module uses the shared constant (D-INT-7)."""
    assert constants.RA_PLUGINS == ('dogtag', 'ipaca')
    path = os.path.join(TREE_ROOT, 'ipaserver', 'plugins', 'dogtag.py')
    with open(path, encoding='utf-8') as f:
        tree = ast.parse(f.read(), path)
    imported = [
        alias.name for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and
        node.module == 'ipalib.constants'
        for alias in node.names
    ]
    assert 'RA_PLUGINS' in imported
    assigned = [
        target.id for node in ast.walk(tree) if isinstance(node, ast.Assign)
        for target in node.targets if isinstance(target, ast.Name)
    ]
    assert 'RA_PLUGINS' not in assigned


def test_no_literal_ra_plugin_comparison():
    """``ra_plugin`` is never compared with a literal in the framework."""
    offenders = []
    for relpath in _framework_modules():
        with open(os.path.join(TREE_ROOT, relpath), encoding='utf-8') as f:
            tree = ast.parse(f.read(), relpath)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Compare):
                continue
            operands = [node.left] + list(node.comparators)
            names_ra_plugin = any(
                isinstance(o, ast.Attribute) and o.attr == 'ra_plugin'
                for o in operands)
            literal = any(
                isinstance(o, ast.Constant) or
                (isinstance(o, (ast.Tuple, ast.List, ast.Set)) and
                 any(isinstance(e, ast.Constant) for e in o.elts))
                for o in operands)
            if names_ra_plugin and literal:
                offenders.append('%s:%d' % (relpath, node.lineno))
    assert offenders == []
