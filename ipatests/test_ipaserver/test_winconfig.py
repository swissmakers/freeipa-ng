#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Unit tests of winconfig-mod key handling (design 10.2): the selected key
IDs are output only, and a key rotation returns the new key IDs.
"""

import contextlib

import pytest

from ipalib import errors
from ipalib.request import context

from ipatests.test_ipaserver.test_winbase import ensure_test_env

ensure_test_env()

from ipaserver.plugins import winbase  # noqa: E402
from ipaserver.plugins import wincrypto  # noqa: E402
from ipaserver.plugins import winconfig  # noqa: E402

pytestmark = pytest.mark.tier0

CONFIG_DN = winbase.config_dn()


class TestKeyIdParams:
    def test_key_ids_are_output_only(self):
        params = {p.name: p for p in winconfig.winconfig.takes_params}
        for attr in winconfig.KEY_ID_ATTRS:
            flags = params[attr].flags
            # no_update keeps them out of winconfig-mod and makes
            # --setattr/--addattr/--delattr refuse them
            assert {'no_option', 'no_create', 'no_update'} <= flags, attr

    @pytest.mark.parametrize('attr', winconfig.KEY_ID_ATTRS)
    def test_pre_callback_refuses_key_ids(self, attr):
        """Regression: winconfig_mod(fngwinescrowkeyid='x') and
        --setattr fngwinescrowkeyid=x replaced the selected key ID."""
        cmd = object.__new__(winconfig.winconfig_mod)
        with pytest.raises(errors.ValidationError) as e:
            winconfig.winconfig_mod.pre_callback(
                cmd, None, CONFIG_DN, {attr: 'x'}, [])
        assert e.value.name == attr


class CachingLDAP:
    """Caller connection with the per-request entry cache of ldap2: a read
    of a subset of cached attributes is served from the cache."""

    def __init__(self, directory):
        self.directory = directory
        self.cache = {}

    def get_entry(self, dn, attrs_list=None):
        cached = self.cache.get(dn)
        if cached is not None and set(attrs_list or ()) <= set(cached):
            return {a: cached[a] for a in attrs_list if a in cached}
        values = dict(self.directory)
        self.cache[dn] = values
        return {a: values[a] for a in (attrs_list or values) if a in values}

    def remove_cache_entry(self, dn):
        self.cache.pop(dn, None)


class TestRotationResult:
    def test_rotation_returns_new_key_ids(self, monkeypatch):
        """Regression: --rotate-escrow-key / --rotate-enrollment-key
        returned the old key IDs (stale ldap2 cache entry of cn=windows,
        the new IDs are written through the fng-winenroll connection)."""
        directory = {'fngwinescrowkeyid': ['old-escrow'],
                     'fngwinenrollkeyid': ['old-enroll']}
        ldap = CachingLDAP(directory)
        # LDAPUpdate.execute reads the entry before the post-callback
        ldap.get_entry(CONFIG_DN, ['fngwinescrowkeyid', 'fngwinenrollkeyid',
                                   'fngwinescrowmode'])
        new = iter(['new-escrow', 'new-enroll'])

        def store_key(client, key, purpose, with_private=True):
            return next(new)

        def select_key(client, purpose, kid):
            attr = ('fngwinescrowkeyid'
                    if purpose == wincrypto.KEY_PURPOSE_ESCROW
                    else 'fngwinenrollkeyid')
            directory[attr] = [kid]

        monkeypatch.setattr(winconfig, 'store_key', store_key)
        monkeypatch.setattr(winconfig, 'select_key', select_key)
        monkeypatch.setattr(winconfig, 'prune_enrollment_keys',
                            lambda *a: [])
        monkeypatch.setattr(winconfig, 'add_computed_fields',
                            lambda *a: None)
        monkeypatch.setattr(wincrypto, 'generate_key', lambda purpose: None)
        monkeypatch.setattr(winbase, 'load_config',
                            lambda conn: {'fngwintokenmaxlifetime': 720})
        monkeypatch.setattr(winbase, 'privileged_ldap',
                            lambda: contextlib.nullcontext(object()))
        monkeypatch.setattr(winbase, 'caller_principal', lambda: 'admin@X')
        context.fng_winconfig_mod = dict(key_change=True,
                                         modes=('server', 'server'))
        entry_attrs = {'fngwinescrowkeyid': ['old-escrow'],
                       'fngwinenrollkeyid': ['old-enroll']}
        cmd = object.__new__(winconfig.winconfig_mod)
        winconfig.winconfig_mod.post_callback(
            cmd, ldap, CONFIG_DN, entry_attrs, rotate_escrow_key=True,
            rotate_enrollment_key=True)
        assert entry_attrs == {'fngwinescrowkeyid': ['new-escrow'],
                               'fngwinenrollkeyid': ['new-enroll']}


def test_escrow_public_key_accepts_pem_newline():
    """Regression: winconfig_mod(escrow_public_key=<PEM file content>)
    failed with "Leading and trailing spaces are not allowed"."""
    [param] = [o for o in winconfig.winconfig_mod.takes_options
               if o.name == 'escrow_public_key']
    pem = '-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n'
    assert param(pem) == pem
