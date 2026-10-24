#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""winpolicy-import-bundle reads the stored bundle it may delete."""

import pytest

from ipatests.test_ipaserver.test_winbase import ensure_test_env

ensure_test_env()

from ipaserver.plugins import winpolicy  # noqa: E402

pytestmark = pytest.mark.tier0


class _Stop(Exception):
    pass


def test_import_reads_stored_bundle(monkeypatch):
    """Regression: a bare Registry.pol import after a ZIP import kept the
    old original ZIP: fngwinpolicybundle was set to None on an entry read
    without it, and the LDAPEntry modlist only deletes attributes it read.
    """
    seen = {}

    def get_entry_attrs(ldap, dn, keys, attrs=None):
        seen['attrs'] = attrs
        raise _Stop()

    cmd = object.__new__(winpolicy.winpolicy_import_bundle)
    obj = type('Obj', (), {
        'backend': None,
        'get_dn': staticmethod(lambda *keys: None),
        'get_entry_attrs': staticmethod(get_entry_attrs)})()
    monkeypatch.setattr(winpolicy.winpolicy_import_bundle, 'obj', obj,
                        raising=False)
    with pytest.raises(_Stop):
        winpolicy.winpolicy_import_bundle.execute(cmd, 'p', bundle=b'x')
    assert {'fngwinpolicybundle', 'fngwinpolicybundledigest',
            'fngwinpolicyitem'} <= set(seen['attrs'])
