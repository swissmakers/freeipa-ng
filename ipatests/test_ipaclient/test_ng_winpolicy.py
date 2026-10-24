#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Client-side winpolicy-import-bundle options (ipaclient.plugins)."""

import types

import pytest

from ipalib import Bytes, Str
from ipalib.config import Env

from ipaclient.plugins import winpolicy as client_winpolicy

pytestmark = pytest.mark.tier0


def _options(server_options):
    cmd = object.__new__(client_winpolicy.winpolicy_import_bundle)
    # CommandOverride takes the server command's options from self.next
    object.__setattr__(cmd, 'next', types.SimpleNamespace(
        options=lambda: server_options))
    object.__setattr__(cmd, 'has_output', ())
    return {o.name: o for o in cmd.get_options()}


def test_bundle_stays_in_cli_context():
    """Regression: 'bundle' was cloned with exclude='cli', which removed it
    from every cli-context API (Python API, ansible-freeipa), so
    api.Command.winpolicy_import_bundle(name, bundle=data) failed with
    OptionError "Unknown option: bundle"."""
    options = _options([Bytes('bundle', flags=['no_log']),
                        Str('scope?')])
    bundle = options['bundle']
    env = Env()
    env._bootstrap(context='cli')
    assert bundle.use_in_context(env)
    assert not bundle.required
    # hidden from the command line parser only: --in replaces it there
    assert 'no_option' in bundle.flags
    assert 'no_log' in bundle.flags
    assert 'no_option' not in options['in'].flags
    assert 'no_option' not in options['scope'].flags
