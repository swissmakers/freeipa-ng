#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Test the freeipa-ng `winpolicy` plugin (design 8, 9) against a live
freeipa-ng server.  Skipped when no server is configured.
"""

import io
import json
import os
import zipfile

import pytest

from ipalib import api, errors

if not hasattr(api, 'Backend'):
    pytest.skip('no IPA client configuration (~/.ipa/default.conf)',
                allow_module_level=True)

from ipatests.test_xmlrpc.xmlrpc_test import XMLRPC_test  # noqa: E402
from ipatests.test_xmlrpc.tracker.winpolicy_plugin import (  # noqa: E402
    WinPolicyTracker)
from ipatests.test_xmlrpc.tracker.winhost_plugin import (  # noqa: E402
    WinHostTracker)
from ipatests.util import (  # noqa: E402
    change_principal, unlock_principal_password)

pytestmark = pytest.mark.tier1

DATA = os.path.join(os.path.dirname(__file__), '..', 'test_ipaserver',
                    'data', 'winbundle')
POLADMIN = 'tuser-winpoladmin'
PASSWORD = 'Secret123'

RESTRICTED = {'type': 'registry', 'key': 'SOFTWARE\\Policies\\Test',
              'name': 'Value', 'vtype': 'REG_DWORD', 'data': 1}
UNRESTRICTED = {'type': 'registry', 'key': 'SOFTWARE\\Contoso',
                'name': 'Value', 'vtype': 'REG_SZ', 'data': 'x'}
LOCK = {'id': 'lock', 'type': 'inactivity-lock', 'seconds': 600}


def bundle(name):
    with open(os.path.join(DATA, name), 'rb') as f:
        return f.read()


@pytest.fixture(scope='class')
def policy(request, xmlrpc_setup):
    tracker = WinPolicyTracker('tpol-workstations', priority=100,
                               description='test policy')
    return tracker.make_fixture(request)


@pytest.fixture(scope='class')
def policy2(request, xmlrpc_setup):
    tracker = WinPolicyTracker('tpol-override', priority=10)
    return tracker.make_fixture(request)


@pytest.fixture(scope='class')
def winhost(request, xmlrpc_setup):
    tracker = WinHostTracker('ws-tpol1')
    return tracker.make_fixture(request)


@pytest.fixture(scope='class')
def policy_admin(request, xmlrpc_setup):
    try:
        api.Command.user_del(POLADMIN)
    except errors.NotFound:
        pass
    api.Command.user_add(POLADMIN, givenname='P', sn='Admin',
                         userpassword=PASSWORD)
    unlock_principal_password(POLADMIN, PASSWORD, PASSWORD)
    api.Command.role_add_member('Windows Administrator', user=POLADMIN)

    def cleanup():
        try:
            api.Command.user_del(POLADMIN)
        except errors.NotFound:
            pass
    request.addfinalizer(cleanup)


@pytest.mark.usefixtures('policy', 'policy2', 'winhost')
class TestWinPolicy(XMLRPC_test):
    def test_create(self, policy, policy2, winhost):
        policy.create()
        policy2.create()
        winhost.create()

    def test_retrieve_find(self, policy):
        policy.retrieve()
        policy.find()

    def test_unrestricted_not_on_add(self):
        with pytest.raises((errors.OptionError, errors.ValidationError)):
            api.Command.winpolicy_add('tpol-x', fngwinpolicyunrestricted=True)

    def test_add_items(self, policy):
        result = api.Command.winpolicy_add_item(
            policy.cn, item=[json.dumps(RESTRICTED), json.dumps(LOCK)])
        assert len(result['item_ids']) == 2 and 'lock' in result['item_ids']
        assert result['result']['item_count'] == 2
        # INTEGER syntax: returned as a string, like every IPA object
        assert list(result['result']['fngwinpolicyrevision']) == ['1']

    def test_item_validation(self, policy):
        for bad in ('{', '[]', json.dumps({'type': 'script'}),
                    json.dumps(dict(RESTRICTED, key='SAM\\X')),
                    json.dumps(dict(LOCK))):
            with pytest.raises((errors.ValidationError,
                                errors.DuplicateEntry)):
                api.Command.winpolicy_add_item(policy.cn, item=[bad])

    def test_unrestricted_items_need_flag(self, policy):
        with pytest.raises(errors.ValidationError, match='unrestricted'):
            api.Command.winpolicy_add_item(policy.cn,
                                           item=[json.dumps(UNRESTRICTED)])
        api.Command.winpolicy_mod(policy.cn, fngwinpolicyunrestricted=True)
        api.Command.winpolicy_add_item(policy.cn,
                                       item=[json.dumps(UNRESTRICTED)])
        with pytest.raises(errors.ValidationError):
            api.Command.winpolicy_mod(policy.cn,
                                      fngwinpolicyunrestricted=False)

    def test_show_items(self, policy):
        result = api.Command.winpolicy_show(policy.cn, items=True)['result']
        assert len(result['items']) == 3
        expanded = [json.loads(i) for i in result['expanded_items']]
        assert expanded[0]['origin'] == 'preset:inactivity-lock'

    def test_remove_item(self, policy):
        result = api.Command.winpolicy_remove_item(policy.cn,
                                                   item_id=['lock'])
        assert result['result']['item_count'] == 2
        with pytest.raises(errors.AttrValueNotFound):
            api.Command.winpolicy_remove_item(policy.cn, item_id=['lock'])

    def test_import_bundle(self, policy2):
        with pytest.raises(errors.ValidationError, match='unsupported'):
            api.Command.winpolicy_import_bundle(
                policy2.cn, bundle=bundle('unsupported.zip'))
        result = api.Command.winpolicy_import_bundle(
            policy2.cn, bundle=bundle('lgpo-backup.zip'))
        assert result['items_added'] == 22
        assert result['bundle_digest'].startswith('sha256:')
        assert any('SecureKey' in w for w in result['warnings'])
        again = api.Command.winpolicy_import_bundle(
            policy2.cn, bundle=bundle('lgpo-backup.zip'), replace=True)
        assert again['result']['item_count'] == 22

    def test_import_unrestricted_bundle_refused(self, policy2):
        with pytest.raises(errors.ValidationError, match='unrestricted'):
            api.Command.winpolicy_import_bundle(
                policy2.cn, bundle=bundle('GptTmpl.inf'))

    def test_export_bundle(self, policy2):
        result = api.Command.winpolicy_export_bundle(policy2.cn)['result']
        with zipfile.ZipFile(io.BytesIO(result['bundle'])) as zf:
            assert 'Machine/Registry.pol' in zf.namelist()
        original = api.Command.winpolicy_export_bundle(
            policy2.cn, original=True)['result']
        assert original['bundle'] == bundle('lgpo-backup.zip')

    def test_bare_registry_pol_needs_scope(self, policy2):
        with pytest.raises(errors.ValidationError, match='scope'):
            api.Command.winpolicy_import_bundle(
                policy2.cn, bundle=bundle('user-registry.pol'))
        api.Command.winpolicy_import_bundle(
            policy2.cn, bundle=bundle('user-registry.pol'), scope='user')
        # a bare file is not a ZIP: no original bundle is kept
        with pytest.raises(errors.NotFound):
            api.Command.winpolicy_export_bundle(policy2.cn, original=True)

    def test_resultant(self, policy, policy2, winhost):
        api.Command.winpolicy_add_host(policy.cn, host=[winhost.fqdn])
        api.Command.winpolicy_add_host(policy2.cn, host=[winhost.fqdn])
        res = api.Command.winpolicy_resultant(winhost.fqdn)['result']
        assert [p['cn'] for p in res['policies']] == [
            '__baseline__', policy2.cn, policy.cn]
        assert res['digest']['machine'].startswith('sha256:')
        keys = [e['key'] for e in res['machine']]
        assert len(keys) == len(set(keys))
        res = api.Command.winpolicy_resultant(winhost.fqdn,
                                              user='admin')['result']
        assert res['user'] == 'admin'
        policy2_disabled = api.Command.winpolicy_disable(policy2.cn)
        assert policy2_disabled['result'] is True
        res = api.Command.winpolicy_resultant(winhost.fqdn)['result']
        assert policy2.cn not in [p['cn'] for p in res['policies']]
        api.Command.winpolicy_enable(policy2.cn)

    def test_priority_bumps_revision(self, policy):
        before = int(api.Command.winpolicy_show(policy.cn)['result'][
            'fngwinpolicyrevision'][0])
        result = api.Command.winpolicy_mod(policy.cn,
                                           fngwinpolicypriority=5)['result']
        assert list(result['fngwinpolicyrevision']) == [str(before + 1)]
        assert list(result['fngwinpolicypriority']) == ['5']

    def test_delete(self, policy, policy2, winhost):
        policy.delete()
        policy2.delete()
        winhost.delete()


@pytest.mark.usefixtures('policy_admin')
class TestWinPolicyRestrictedAdmin(XMLRPC_test):
    def test_restricted_admin(self):
        name = 'tpol-restricted'
        try:
            with change_principal(POLADMIN, PASSWORD):
                api.Command.winpolicy_add(name)
                api.Command.winpolicy_add_item(
                    name, item=[json.dumps(RESTRICTED)])
                with pytest.raises(errors.ACIError):
                    api.Command.winpolicy_mod(name,
                                              fngwinpolicyunrestricted=True)
            api.Command.winpolicy_mod(name, fngwinpolicyunrestricted=True)
            with change_principal(POLADMIN, PASSWORD):
                with pytest.raises(errors.ACIError):
                    api.Command.winpolicy_mod(name, description='x')
                with pytest.raises(errors.ACIError):
                    api.Command.winpolicy_del(name)
        finally:
            try:
                api.Command.winpolicy_del(name)
            except errors.NotFound:
                pass
