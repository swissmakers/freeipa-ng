#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Runner behaviour that freeipa-ng relies on: sources that cannot be
loaded or initialized do not abort the run, and the Dogtag checks of a
still installed idm-pki-server package are skipped once the local CA is
the native one (registry attribute pki_configured)."""

import json
import sys

from unittest.mock import patch

from ipahealthcheck.core import constants
from ipahealthcheck.core import core
from ipahealthcheck.core.core import LOAD_ERROR_CHECK, RunChecks
from ipahealthcheck.core.plugin import Plugin, Registry, Result, duration


class FakeEntryPoint:
    def __init__(self, name, value, target=None, error=None):
        self.name = name
        self.value = value
        self.target = target
        self.error = error

    def load(self):
        if self.error is not None:
            raise self.error
        return self.target


class FakeEntryPoints:
    def __init__(self, groups):
        self.groups = groups

    def select(self, group):
        return self.groups.get(group, [])


class CARegistry(Registry):
    """Stands in for ipahealthcheck.ca / ipahealthcheck.ipa"""
    def __init__(self, pki_configured):
        super().__init__()
        self.ca_configured = True
        self.pki_configured = pki_configured


class BrokenRegistry(Registry):
    def initialize(self, framework, config, options=None):
        raise RuntimeError('cannot bootstrap')


def make_check(registry, name):
    @duration
    def check(self):
        yield Result(self, constants.SUCCESS, key=name)

    cls = type(name, (Plugin,), {'check': check, '__module__': name})
    registry(cls)
    return cls


def run_checks(tmp_path, groups, argv=()):
    output = tmp_path / 'out.json'
    with patch.object(core.importlib_metadata, 'entry_points',
                      lambda: FakeEntryPoints(groups)), \
            patch.object(sys, 'argv', ['ipa-healthcheck', '--output-file',
                                       str(output)] + list(argv)):
        run = RunChecks(['test.registry'], str(tmp_path / 'missing.conf'))
        rval = run.run_healthcheck()
    return rval, json.loads(output.read_text())


def groups_for(pki_configured, extra=()):
    ca = CARegistry(pki_configured)
    make_check(ca, 'test.ca')
    pki = Registry()
    make_check(pki, 'pki.server.healthcheck.meta')
    groups = {
        'test.registry': [
            FakeEntryPoint('test.ca', 'test.ca.plugin:registry', ca),
            FakeEntryPoint('pkihealthcheck.meta',
                           'pki.server.healthcheck.meta.plugin:registry',
                           pki),
        ],
        'test.ca': [],
        'pkihealthcheck.meta': [],
    }
    for group, entries in extra:
        groups.setdefault(group, []).extend(entries)
    return groups


def checks(results):
    return [(r['source'], r['check'], r['result']) for r in results]


def test_pki_checks_skipped_without_dogtag(tmp_path):
    """A converted server runs no pki-healthcheck checks"""
    rval, results = run_checks(tmp_path, groups_for(False))
    assert rval == 0
    assert checks(results) == [('test.ca', 'test.ca', 'SUCCESS')]


def test_pki_checks_run_with_dogtag(tmp_path):
    """While the local Dogtag CA is not converted its checks still run"""
    rval, results = run_checks(tmp_path, groups_for(None))
    assert rval == 0
    assert ('pki.server.healthcheck.meta', 'pki.server.healthcheck.meta',
            'SUCCESS') in checks(results)


def test_unloadable_registry(tmp_path):
    """A registry that fails to import is a CRITICAL result"""
    groups = groups_for(False, extra=[('test.registry', [
        FakeEntryPoint('broken.source', 'broken.source.plugin:registry',
                       error=ImportError("No module named 'pki'"))])])
    rval, results = run_checks(tmp_path, groups)
    assert rval == 1
    assert ('test.ca', 'test.ca', 'SUCCESS') in checks(results)
    errors = [r for r in results if r['check'] == LOAD_ERROR_CHECK]
    assert len(errors) == 1
    assert errors[0]['source'] == 'broken.source'
    assert errors[0]['result'] == 'CRITICAL'
    assert errors[0]['kw']['exception'] == "No module named 'pki'"


def test_unloadable_plugin_module(tmp_path):
    """A check module that fails to import does not hide the others"""
    groups = groups_for(False, extra=[('test.ca', [
        FakeEntryPoint('broken', 'test.ca.broken',
                       error=SyntaxError('invalid syntax'))])])
    rval, results = run_checks(tmp_path, groups)
    assert rval == 1
    assert ('test.ca', 'test.ca', 'SUCCESS') in checks(results)
    assert ('test.ca.broken', LOAD_ERROR_CHECK, 'CRITICAL') in \
        checks(results)


def test_registry_initialize_fails(tmp_path):
    """No deprecated two-argument retry; the registry's checks are not
       run and one CRITICAL result names it"""
    broken = BrokenRegistry()
    make_check(broken, 'broken.check')
    groups = groups_for(False, extra=[
        ('test.registry', [FakeEntryPoint(
            'broken.registry', 'broken.plugin:registry', broken)]),
        ('broken.registry', []),
    ])
    rval, results = run_checks(tmp_path, groups)
    assert rval == 1
    sources = {r['source'] for r in results}
    assert 'broken.check' not in sources
    errors = [r for r in results if r['check'] == LOAD_ERROR_CHECK]
    assert len(errors) == 1
    assert errors[0]['source'] == 'broken.registry'
    assert errors[0]['kw']['exception'] == 'cannot bootstrap'


def test_load_errors_follow_source_filter(tmp_path):
    groups = groups_for(False, extra=[('test.ca', [
        FakeEntryPoint('broken', 'test.ca.broken',
                       error=ImportError('x'))])])
    rval, results = run_checks(tmp_path, groups,
                               argv=['--source', 'test.ca'])
    assert ('test.ca.broken', LOAD_ERROR_CHECK, 'CRITICAL') in \
        checks(results)
    rval, results = run_checks(tmp_path, groups,
                               argv=['--source', 'test.ca.broken'])
    assert checks(results) == [('test.ca.broken', LOAD_ERROR_CHECK,
                                'CRITICAL')]
