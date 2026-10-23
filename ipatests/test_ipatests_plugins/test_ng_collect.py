#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""The integration and xmlrpc test modules collect without an IPA server.

Integration plan 4.9: import-time server contacts must skip cleanly, so
that ``pytest --collect-only`` of ``ipatests/test_integration`` and
``ipatests/test_xmlrpc`` works on any machine with a client configuration
whose server cannot be reached (the tests themselves then skip).
"""

import importlib.util
import os
import re
import subprocess
import sys

import pytest

pytestmark = pytest.mark.tier0

TOP = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
COLLECTED_DIRS = ('ipatests/test_integration', 'ipatests/test_xmlrpc',
                  'ipatests/test_cmdline')

# a client configuration whose server cannot be reached: there is no
# ~/.ipa/ca.crt, so the RPC client fails before it opens a connection
DEFAULT_CONF = """\
[global]
basedn = dc=ipa,dc=test
realm = IPA.TEST
domain = ipa.test
server = localhost
host = localhost
xmlrpc_uri = https://localhost:9/ipa/xml
ldap_uri = ldap://localhost:9
enable_ra = True
ra_plugin = dogtag
dogtag_version = 10
mode = production
"""

_PARAMIKO_RE = re.compile(r'^(import paramiko|from paramiko )', re.MULTILINE)


def _paramiko_modules():
    """Modules that need python3-paramiko (absent from some test images),
    directly or through another test module."""
    sources = {}
    for directory in COLLECTED_DIRS:
        for name in sorted(os.listdir(os.path.join(TOP, directory))):
            path = os.path.join(TOP, directory, name)
            if name.endswith('.py') and os.path.isfile(path):
                with open(path, encoding='utf-8') as f:
                    sources[os.path.join(directory, name)] = f.read()
    needs = {path for path, text in sources.items()
             if _PARAMIKO_RE.search(text)}
    changed = True
    while changed:
        changed = False
        dotted = {path[:-3].replace('/', '.') for path in needs}
        for path, text in sources.items():
            if path not in needs and any(
                    re.search(r'\bfrom %s import|\bimport %s\b'
                              % (re.escape(d), re.escape(d)), text)
                    for d in dotted):
                needs.add(path)
                changed = True
    return sorted(needs)


def test_collect_without_server(tmp_path):
    pytest.importorskip('pytest_multihost')
    pytest.importorskip('pytest_sourceorder')
    home = tmp_path / 'home'
    (home / '.ipa').mkdir(parents=True)
    (home / '.ipa' / 'default.conf').write_text(DEFAULT_CONF)
    env = dict(os.environ, HOME=str(home), PYTHONDONTWRITEBYTECODE='1')
    env['PYTHONPATH'] = os.pathsep.join(
        p for p in (TOP, os.environ.get('PYTHONPATH')) if p)
    args = [sys.executable, '-m', 'pytest', '--collect-only', '-q',
            '-p', 'no:cacheprovider']
    if importlib.util.find_spec('paramiko') is None:
        for module in _paramiko_modules():
            args.append('--ignore=%s' % module)
    args.extend(COLLECTED_DIRS)
    result = subprocess.run(args, cwd=TOP, env=env, capture_output=True,
                            text=True, timeout=900, check=False)
    output = result.stdout + result.stderr
    errors = [line for line in output.splitlines()
              if line.startswith('ERROR ')]
    assert result.returncode == 0 and not errors, '\n'.join(
        errors or output.splitlines()[-40:])
    assert re.search(r'\d+ tests collected', output), output[-2000:]
