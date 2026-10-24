#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Test the freeipa-ng `winhost` plugin (design 7.2, 6.2) against a live
freeipa-ng server.  Skipped when no server is configured.
"""

import pytest

from ipalib import api, errors

if not hasattr(api, 'Backend'):
    pytest.skip('no IPA client configuration (~/.ipa/default.conf)',
                allow_module_level=True)

from ipatests.test_xmlrpc.xmlrpc_test import XMLRPC_test  # noqa: E402
from ipatests.test_xmlrpc.tracker.host_plugin import HostTracker  # noqa
from ipatests.test_xmlrpc.tracker.winhost_plugin import (  # noqa: E402
    WinHostTracker, windows_principals)
from ipatests.util import (  # noqa: E402
    change_principal, unlock_principal_password)

pytestmark = pytest.mark.tier1

WINADMIN = 'tuser-winadmin'
HELPDESK = 'tuser-winhelpdesk'
PASSWORD = 'Secret123'


@pytest.fixture(scope='class')
def winhost(request, xmlrpc_setup):
    tracker = WinHostTracker('ws-test1', random=True)
    return tracker.make_fixture(request)


@pytest.fixture(scope='class')
def winhost2(request, xmlrpc_setup):
    tracker = WinHostTracker('ws-test2', netbios='WSTWO')
    return tracker.make_fixture(request)


@pytest.fixture(scope='class')
def plain_host(request, xmlrpc_setup):
    tracker = HostTracker('linux-test1')
    return tracker.make_fixture(request)


@pytest.fixture(scope='class')
def users(request, xmlrpc_setup):
    for uid, role in ((WINADMIN, 'Windows Administrator'),
                      (HELPDESK, 'Windows Helpdesk')):
        try:
            api.Command.user_del(uid)
        except errors.NotFound:
            pass
        api.Command.user_add(uid, givenname='T', sn='User',
                             userpassword=PASSWORD)
        unlock_principal_password(uid, PASSWORD, PASSWORD)
        api.Command.role_add_member(role, user=uid)

    def cleanup():
        for uid in (WINADMIN, HELPDESK):
            try:
                api.Command.user_del(uid)
            except errors.NotFound:
                pass
    request.addfinalizer(cleanup)


@pytest.mark.usefixtures('winhost', 'winhost2', 'plain_host')
class TestWinHostCRUD(XMLRPC_test):
    def test_create(self, winhost):
        winhost.create()

    def test_retrieve(self, winhost):
        winhost.retrieve()
        winhost.retrieve(all=True)

    def test_aliases_and_state(self, winhost):
        entry = api.Command.winhost_show(winhost.fqdn)['result']
        assert sorted(entry['krbprincipalname']) == sorted(
            windows_principals(winhost.fqdn, winhost.netbios))
        assert entry['enrollment_state'] == 'pending'
        assert 'fngwincheckindata' not in entry

    def test_netbios_collision(self, winhost):
        dup = WinHostTracker('ws-test1-dup', netbios=winhost.netbios)
        try:
            with pytest.raises(errors.DuplicateEntry,
                               match='NetBIOS name or service principal'):
                dup.make_create_command()()
        finally:
            # a wrongly accepted duplicate must not break the next runs
            try:
                dup.make_delete_command()()
            except errors.NotFound:
                pass

    def test_netbios_required_for_long_labels(self):
        with pytest.raises(errors.ValidationError, match='netbios'):
            api.Command.winhost_add('a-very-long-hostname-x.%s' %
                                    api.env.domain, force=True)

    def test_netbios_validation(self):
        with pytest.raises(errors.ValidationError):
            api.Command.winhost_add('ws-bad.%s' % api.env.domain, force=True,
                                    fngwinnetbiosname='12345')

    def test_create_second(self, winhost2):
        winhost2.create()

    def test_find_only_windows_hosts(self, winhost, plain_host):
        plain_host.create()
        result = api.Command.winhost_find()['result']
        fqdns = [e['fqdn'][0] for e in result]
        assert winhost.fqdn in fqdns
        assert plain_host.fqdn not in fqdns
        winhost.find()
        result = api.Command.winhost_find(
            fngwinnetbiosname=winhost.netbios)['result']
        assert [e['fqdn'][0] for e in result] == [winhost.fqdn]
        assert api.Command.winhost_find(stale_checkin=1)['count'] >= 2

    def test_not_a_windows_host(self, plain_host):
        for cmd in ('winhost_show', 'winhost_mod', 'winhost_disable'):
            with pytest.raises(errors.NotFound):
                api.Command[cmd](plain_host.fqdn)

    def test_update(self, winhost):
        winhost.update({'fngwinagentaction': ['resync', 'rotate-laps']})
        # INTEGER syntax: returned as a string, like every IPA object
        winhost.update({'fngwinmachinepwdmaxage': 7},
                       {'fngwinmachinepwdmaxage': ['7']})
        with pytest.raises(errors.ValidationError):
            winhost.make_update_command({'fngwinmachinepwdmaxage': 366})()
        with pytest.raises(errors.ValidationError):
            winhost.make_update_command(
                {'fngwinagentaction': ['reboot']})()

    def test_rename_netbios_before_enrollment(self, winhost2):
        api.Command.winhost_mod(winhost2.fqdn, fngwinnetbiosname='WSTHREE')
        entry = api.Command.winhost_show(winhost2.fqdn)['result']
        assert sorted(entry['krbprincipalname']) == sorted(
            windows_principals(winhost2.fqdn, 'WSTHREE'))
        winhost2.netbios = 'WSTHREE'
        winhost2.attrs['fngwinnetbiosname'] = ['WSTHREE']

    def test_policy_status(self, winhost):
        entry = api.Command.winhost_show(winhost.fqdn,
                                         policy_status=True)['result']
        assert entry['expected_policy_digest'].startswith('sha256:')
        assert entry.get('policy_in_sync', False) is False

    def test_disable_without_keys(self, winhost2):
        with pytest.raises(errors.AlreadyInactive):
            api.Command.winhost_disable(winhost2.fqdn)

    def test_delete(self, winhost, winhost2, plain_host):
        winhost.delete()
        winhost2.delete()
        plain_host.delete()


@pytest.mark.usefixtures('users')
class TestWinHostPermissions(XMLRPC_test):
    FQDN = 'ws-perm1.%s' % api.env.domain

    def test_windows_admin_can_manage(self):
        with change_principal(WINADMIN, PASSWORD):
            api.Command.winhost_add(self.FQDN, force=True, random=True)
            api.Command.winhost_mod(self.FQDN,
                                    fngwinagentaction=['resync'])
            api.Command.winhost_del(self.FQDN)

    def test_helpdesk_cannot_add(self):
        with change_principal(HELPDESK, PASSWORD):
            with pytest.raises(errors.ACIError):
                api.Command.winhost_add(self.FQDN, force=True)

    def test_inventory_readable_by_all(self):
        api.Command.winhost_add(self.FQDN, force=True)
        try:
            with change_principal(HELPDESK, PASSWORD):
                entry = api.Command.winhost_show(self.FQDN)['result']
                assert list(entry['fngwinnetbiosname']) == ['WS-PERM1']
        finally:
            api.Command.winhost_del(self.FQDN)
