#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Test the freeipa-ng `winconfig` plugin (design 7.2, 10.1) against a live
freeipa-ng server.  Skipped when no server is configured.
"""

import pytest

from ipalib import api, errors

if not hasattr(api, 'Backend'):
    pytest.skip('no IPA client configuration (~/.ipa/default.conf)',
                allow_module_level=True)

from ipatests.test_xmlrpc.xmlrpc_test import XMLRPC_test  # noqa: E402
from ipatests.test_xmlrpc.tracker.winconfig_plugin import (  # noqa: E402
    WinConfigTracker)

pytestmark = pytest.mark.tier1

# Results are checked as the JSON-RPC client receives them: lists held by a
# dict arrive as tuples and INTEGER attributes as strings (see
# tracker/winbase_plugin.py); compare with list(...) or assert_deepequal.


@pytest.fixture(scope='class')
def winconfig(request, xmlrpc_setup):
    tracker = WinConfigTracker()
    return tracker.make_fixture(request)


@pytest.mark.usefixtures('winconfig')
class TestWinConfig(XMLRPC_test):
    def test_show_defaults_and_computed(self, winconfig):
        result = api.Command.winconfig_show(all=True)['result']
        assert result['fngwinenctypes']
        assert set(result['fngwinenctypes']) <= {
            'aes256-cts-hmac-sha1-96', 'aes128-cts-hmac-sha1-96'}
        assert list(result['fngwinescrowmode']) in (['server'], ['offline'])
        assert result.get('escrow_key', '').startswith('{')
        assert result.get('enroll_key_kid')
        assert api.env.host in result.get('api_servers', [])
        assert api.env.host in result.get('effective_kdcs', [])
        assert result.get('realm_aes_sha1_supported') is True
        # the default realm (krbDefaultEncSaltTypes aes*-cts:special) gives
        # users aes-sha1 keys (T1-R2-01)
        assert result.get('realm_aes_sha1_default') is True

    def test_mod_and_validation(self, winconfig):
        winconfig.update({'fngwincheckininterval': 600},
                         {'fngwincheckininterval': ['600']})
        winconfig.update({'fngwinhbacenforce': False},
                         {'fngwinhbacenforce': [False]})
        winconfig.update({'fngwinhbacenforce': True},
                         {'fngwinhbacenforce': [True]})
        for bad in ({'fngwincheckininterval': 299},
                    {'fngwinlapsmaxage': 0},
                    {'fngwintokenmaxlifetime': 2161},
                    {'fngwinenctypes': ['arcfour-hmac']},
                    {'fngwinkdcproxyurl': 'http://x/KdcProxy'},
                    {'fngwinagentupdatesha256': ['x86:' + 'a' * 64]}):
            with pytest.raises(errors.ValidationError):
                api.Command.winconfig_mod(**bad)

    def test_key_ids_are_not_writable(self, winconfig):
        with pytest.raises((errors.ValidationError, errors.OptionError)):
            api.Command.winconfig_mod(fngwinescrowkeyid='x')

    def test_rotate_escrow_key(self, winconfig):
        before = api.Command.winconfig_show()['result']['fngwinescrowkeyid']
        result = api.Command.winconfig_mod(rotate_escrow_key=True)['result']
        assert result['fngwinescrowkeyid'] != before

    def test_rotate_enrollment_key(self, winconfig):
        before = api.Command.winconfig_show()['result']['fngwinenrollkeyid']
        result = api.Command.winconfig_mod(
            rotate_enrollment_key=True)['result']
        assert result['fngwinenrollkeyid'] != before

    def test_offline_mode(self, winconfig):
        from jwcrypto import jwk
        with pytest.raises(errors.ValidationError, match='public-key'):
            api.Command.winconfig_mod(fngwinescrowmode='offline')
        offline = jwk.JWK.generate(kty='EC', crv='P-384')
        pem = offline.export_to_pem().decode()
        result = api.Command.winconfig_mod(
            fngwinescrowmode='offline', escrow_public_key=pem)['result']
        assert list(result['fngwinescrowkeyid']) == [offline.thumbprint()]
        with pytest.raises(errors.ValidationError):
            api.Command.winconfig_mod(rotate_escrow_key=True)
        p256 = jwk.JWK.generate(kty='EC', crv='P-256')
        with pytest.raises(errors.ValidationError):
            api.Command.winconfig_mod(
                escrow_public_key=p256.export_to_pem().decode())
        result = api.Command.winconfig_mod(
            fngwinescrowmode='server')['result']
        assert result['fngwinescrowkeyid']
        assert list(result['fngwinescrowkeyid']) != [offline.thumbprint()]
