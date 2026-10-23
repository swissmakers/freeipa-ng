# Copyright (C) 2016  Custodia Project Contributors - see LICENSE file
"""The plugins IPA's ipa-custodia configuration names must load."""
import configparser
import os

import pytest

import ipaserver
from ipaserver.custodia.plugin import (
    CSStore, CSStoreUnsupported, HTTPAuthenticator, HTTPAuthorizer,
    HTTPConsumer
)
from ipaserver.custodia.server import _load_plugin_class

TREE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(
    ipaserver.__file__)))
TEMPLATE = os.path.join(TREE_ROOT, 'install', 'share',
                        'custodia.conf.template')

MENUS = {
    'auth': ('authenticators', HTTPAuthenticator),
    'authz': ('authorizers', HTTPAuthorizer),
    'store': ('stores', CSStore),
}


def _template_sections():
    if not os.path.isfile(TEMPLATE):
        pytest.skip("source tree not available")
    parser = configparser.RawConfigParser()
    parser.read(TEMPLATE)
    result = []
    for section in parser.sections():
        if section == 'global':
            continue
        if section.startswith('/'):
            menu, base = 'consumers', HTTPConsumer
        else:
            menu, base = MENUS[section.split(':', 1)[0]]
        result.append((section, menu, base, parser.get(section, 'handler')))
    return result


class TestCustodiaPlugins:

    def test_template_handlers_load(self):
        sections = _template_sections()
        menus = {menu for _section, menu, _base, _handler in sections}
        # IPA configures one plugin of each kind; /keys is the only path
        assert menus == {'authenticators', 'authorizers', 'stores',
                         'consumers'}
        assert [s for s, menu, _b, _h in sections
                if menu == 'consumers'] == ['/keys']
        for section, menu, base, handler in sections:
            cls = _load_plugin_class(menu, handler)
            assert issubclass(cls, base), (section, handler)

    def test_unknown_plugin_name(self):
        with pytest.raises(ValueError):
            _load_plugin_class('consumers', 'Root')

    def test_store_optional_operations_unsupported(self):
        from ipaserver.secrets.store import IPASecStore
        store = IPASecStore({})
        for call in (lambda: store.list('keys/'),
                     lambda: store.span('keys/ca/'),
                     lambda: store.cut('keys/ca/x')):
            with pytest.raises(CSStoreUnsupported):
                call()
