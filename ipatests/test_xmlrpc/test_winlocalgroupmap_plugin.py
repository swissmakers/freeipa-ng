#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Test the freeipa-ng `winlocalgroupmap` plugin (design 12.3) against a live
freeipa-ng server.  Skipped when no server is configured.
"""

import pytest

from ipalib import api, errors

if not hasattr(api, 'Backend'):
    pytest.skip('no IPA client configuration (~/.ipa/default.conf)',
                allow_module_level=True)

from ipatests.test_xmlrpc.xmlrpc_test import XMLRPC_test  # noqa: E402
from ipatests.test_xmlrpc.tracker.winlocalgroupmap_plugin import (  # noqa
    WinLocalGroupMapTracker)
from ipatests.test_xmlrpc.tracker.group_plugin import GroupTracker  # noqa

pytestmark = pytest.mark.tier1


@pytest.fixture(scope='class')
def admins_map(request, xmlrpc_setup):
    tracker = WinLocalGroupMapTracker('tmap-admins',
                                      fngwinlocalgroupsid='S-1-5-32-544')
    return tracker.make_fixture(request)


@pytest.fixture(scope='class')
def custom_map(request, xmlrpc_setup):
    tracker = WinLocalGroupMapTracker('tmap-custom',
                                      fngwinlocalgroupname='App Users',
                                      usercategory='all')
    return tracker.make_fixture(request)


@pytest.fixture(scope='class')
def group(request, xmlrpc_setup):
    tracker = GroupTracker('tmap-group')
    return tracker.make_fixture(request)


@pytest.mark.usefixtures('admins_map', 'custom_map', 'group')
class TestWinLocalGroupMap(XMLRPC_test):
    def test_create(self, admins_map, custom_map):
        admins_map.create()
        custom_map.create()

    def test_retrieve_find(self, admins_map):
        admins_map.retrieve()
        admins_map.find()

    def test_sid_allow_list(self):
        for sid in ('S-1-5-32-546', 'S-1-5-21-1-2-3-500', 'S-1-1-0'):
            with pytest.raises(errors.ValidationError):
                api.Command.winlocalgroupmap_add('tmap-bad',
                                                 fngwinlocalgroupsid=sid)

    def test_exactly_one_target(self):
        with pytest.raises(errors.MutuallyExclusiveError):
            api.Command.winlocalgroupmap_add('tmap-bad')
        with pytest.raises(errors.MutuallyExclusiveError):
            api.Command.winlocalgroupmap_add(
                'tmap-bad', fngwinlocalgroupsid='S-1-5-32-544',
                fngwinlocalgroupname='X')

    def test_group_name_validation(self):
        for name in ('Administrators', 'a/b', 'x' * 257, 'dots.'):
            with pytest.raises(errors.ValidationError):
                api.Command.winlocalgroupmap_add(
                    'tmap-bad', fngwinlocalgroupname=name)

    def test_users_group_not_authoritative(self):
        with pytest.raises(errors.ValidationError, match='545'):
            api.Command.winlocalgroupmap_add(
                'tmap-bad', fngwinlocalgroupsid='S-1-5-32-545',
                fngwinlocalgroupauthoritative=True)

    def test_authoritative_update(self, admins_map):
        admins_map.update({'fngwinlocalgroupauthoritative': True},
                          {'fngwinlocalgroupauthoritative': [True]})

    def test_membership(self, admins_map, group):
        group.create()
        result = api.Command.winlocalgroupmap_add_user(
            admins_map.cn, group=group.cn)
        assert result['completed'] == 1
        result = api.Command.winlocalgroupmap_add_host(
            admins_map.cn, hostgroup='ipaservers')
        assert result['completed'] == 1
        result = api.Command.winlocalgroupmap_remove_host(
            admins_map.cn, hostgroup='ipaservers')
        assert result['completed'] == 1

    def test_category_conflicts(self, custom_map, group):
        with pytest.raises(errors.MutuallyExclusiveError):
            api.Command.winlocalgroupmap_add_user(custom_map.cn,
                                                  group=group.cn)

    def test_enable_disable(self, admins_map):
        admins_map.disable()
        admins_map.enable()

    def test_delete(self, admins_map, custom_map):
        admins_map.delete()
        custom_map.delete()
