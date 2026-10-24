#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Test the freeipa-ng `winenrolltoken` plugin (design 7.3.3) against a live
freeipa-ng server.  Skipped when no server is configured.
"""

import pytest

from ipalib import api, errors

if not hasattr(api, 'Backend'):
    pytest.skip('no IPA client configuration (~/.ipa/default.conf)',
                allow_module_level=True)

from ipatests.test_xmlrpc.xmlrpc_test import XMLRPC_test  # noqa: E402
from ipatests.test_xmlrpc.tracker.winenrolltoken_plugin import (  # noqa
    WinEnrollTokenTracker)
from ipatests.test_xmlrpc.tracker.hostgroup_plugin import (  # noqa: E402
    HostGroupTracker)
from ipatests.util import (  # noqa: E402
    change_principal, unlock_principal_password)

pytestmark = pytest.mark.tier1

ENROLLER = 'tuser-winenroller'
PASSWORD = 'Secret123'
WEA_USER = 'tuser-wea'
WEA_ROLE = 'ttok-wea-role'
USERCLASS_HOST = 'ttok-userclass'


@pytest.fixture(scope='class')
def token(request, xmlrpc_setup):
    tracker = WinEnrollTokenTracker(fngwinenrolltokensubject='ws-tok1.%s' %
                                    api.env.domain, description='test')
    return tracker.make_fixture(request)


@pytest.fixture(scope='class')
def domain_token(request, xmlrpc_setup):
    tracker = WinEnrollTokenTracker(associateddomain=[api.env.domain],
                                    fngwinenrolltokenmaxuses=5, lifetime=2)
    return tracker.make_fixture(request)


@pytest.fixture(scope='class')
def hostgroup(request, xmlrpc_setup):
    tracker = HostGroupTracker('ttok-hostgroup')
    return tracker.make_fixture(request)


@pytest.fixture(scope='class')
def enroller(request, xmlrpc_setup):
    try:
        api.Command.user_del(ENROLLER)
    except errors.NotFound:
        pass
    api.Command.user_add(ENROLLER, givenname='E', sn='Nroller',
                         userpassword=PASSWORD)
    unlock_principal_password(ENROLLER, PASSWORD, PASSWORD)
    api.Command.privilege_add_member('Windows Enrollment Administrators',
                                     role='Windows Administrator')
    api.Command.role_add_member('Windows Administrator', user=ENROLLER)

    def cleanup():
        try:
            api.Command.user_del(ENROLLER)
        except errors.NotFound:
            pass
    request.addfinalizer(cleanup)


@pytest.mark.usefixtures('token', 'domain_token', 'hostgroup')
class TestWinEnrollToken(XMLRPC_test):
    def test_create(self, token, domain_token):
        token.create()
        domain_token.create()

    def test_retrieve_find(self, token):
        token.retrieve()
        token.find()

    def test_find_filters(self, domain_token):
        result = api.Command.winenrolltoken_find(expired=False,
                                                 exhausted=False)
        assert any(list(e['cn']) == [domain_token.jti]
                   for e in result['result'])
        result = api.Command.winenrolltoken_find(exhausted=True)
        assert all(list(e['cn']) != [domain_token.jti]
                   for e in result['result'])

    def test_validation(self):
        with pytest.raises(errors.MutuallyExclusiveError):
            api.Command.winenrolltoken_add()
        with pytest.raises(errors.MutuallyExclusiveError):
            api.Command.winenrolltoken_add(
                fngwinenrolltokensubject='a.%s' % api.env.domain,
                associateddomain=[api.env.domain])
        with pytest.raises(errors.ValidationError, match='realm domain'):
            api.Command.winenrolltoken_add(
                associateddomain=['not-a-realm-domain.example'])
        with pytest.raises(errors.ValidationError):
            api.Command.winenrolltoken_add(
                fngwinenrolltokensubject='a.%s' % api.env.domain,
                fngwinenrolltokenmaxuses=1001)
        with pytest.raises(errors.ValidationError):
            api.Command.winenrolltoken_add(
                fngwinenrolltokensubject='a.%s' % api.env.domain,
                lifetime=2000)

    def test_hostgroup(self, hostgroup):
        hostgroup.create()
        result = api.Command.winenrolltoken_add(
            fngwinenrolltokensubject='ws-tok2.%s' % api.env.domain,
            hostgroup=[hostgroup.cn])['result']
        assert list(result['hostgroup']) == [hostgroup.cn]
        api.Command.winenrolltoken_del(result['cn'][0])
        with pytest.raises(errors.NotFound):
            api.Command.winenrolltoken_add(
                fngwinenrolltokensubject='ws-tok2.%s' % api.env.domain,
                hostgroup=['no-such-group'])

    def test_delete(self, token, domain_token):
        token.delete()
        domain_token.delete()


@pytest.mark.usefixtures('enroller', 'hostgroup')
class TestWinEnrollTokenAuthorization(XMLRPC_test):
    def test_hostgroup_needs_member_write(self, hostgroup):
        hostgroup.ensure_exists()
        with change_principal(ENROLLER, PASSWORD):
            result = api.Command.winenrolltoken_add(
                fngwinenrolltokensubject='ws-tok3.%s' % api.env.domain)
            api.Command.winenrolltoken_del(result['value'])
            # Windows Administrator includes Host Group Administrators
            result = api.Command.winenrolltoken_add(
                fngwinenrolltokensubject='ws-tok3.%s' % api.env.domain,
                hostgroup=[hostgroup.cn])
            api.Command.winenrolltoken_del(result['value'])
            with pytest.raises(errors.ACIError):
                api.Command.winenrolltoken_add(
                    fngwinenrolltokensubject='ws-tok3.%s' % api.env.domain,
                    hostgroup=['ipaservers'])

    def test_normal_user_cannot_mint(self):
        api.Command.role_remove_member('Windows Administrator',
                                       user=ENROLLER)
        with change_principal(ENROLLER, PASSWORD):
            with pytest.raises(errors.ACIError):
                api.Command.winenrolltoken_add(
                    fngwinenrolltokensubject='ws-tok4.%s' % api.env.domain)


@pytest.fixture(scope='class')
def wea(request, xmlrpc_setup):
    """A user whose only Windows privilege is Windows Enrollment
    Administrators, and a non-server host the userClass right is checked
    on."""
    fqdn = '%s.%s' % (USERCLASS_HOST, api.env.domain)

    def cleanup():
        for command, args in (('user_del', (WEA_USER,)),
                              ('role_del', (WEA_ROLE,)),
                              ('host_del', (fqdn,))):
            try:
                api.Command[command](*args)
            except errors.NotFound:
                pass

    cleanup()
    request.addfinalizer(cleanup)
    api.Command.user_add(WEA_USER, givenname='W', sn='Ea',
                         userpassword=PASSWORD)
    unlock_principal_password(WEA_USER, PASSWORD, PASSWORD)
    api.Command.role_add(WEA_ROLE)
    api.Command.role_add_privilege(
        WEA_ROLE, privilege='Windows Enrollment Administrators')
    api.Command.role_add_member(WEA_ROLE, user=WEA_USER)
    api.Command.host_add(fqdn, force=True)


@pytest.mark.usefixtures('wea')
class TestWinEnrollTokenUserclass(XMLRPC_test):
    """--userclass requires write access to userClass of Windows hosts
    (windows-design 19.6)."""

    def test_userclass_needs_userclass_write(self):
        with change_principal(WEA_USER, PASSWORD):
            result = api.Command.winenrolltoken_add(
                fngwinenrolltokensubject='ws-tok5.%s' % api.env.domain)
            api.Command.winenrolltoken_del(result['value'])
            with pytest.raises(errors.ACIError, match='userClass'):
                api.Command.winenrolltoken_add(
                    fngwinenrolltokensubject='ws-tok5.%s' % api.env.domain,
                    userclass=['ttok-class'])
            with pytest.raises(errors.ACIError, match='userClass'):
                api.Command.winenrolltoken_add(
                    fngwinenrolltokensubject='ws-tok5.%s' % api.env.domain,
                    addattr=['userclass=ttok-class'])

    def test_userclass_with_host_administrators(self):
        api.Command.role_add_privilege(WEA_ROLE,
                                       privilege='Host Administrators')
        with change_principal(WEA_USER, PASSWORD):
            result = api.Command.winenrolltoken_add(
                fngwinenrolltokensubject='ws-tok6.%s' % api.env.domain,
                userclass=['ttok-class'])
            assert list(result['result']['userclass']) == ['ttok-class']
            api.Command.winenrolltoken_del(result['value'])

    def test_admin_userclass(self):
        result = api.Command.winenrolltoken_add(
            fngwinenrolltokensubject='ws-tok7.%s' % api.env.domain,
            userclass=['ttok-class'])
        assert list(result['result']['userclass']) == ['ttok-class']
        api.Command.winenrolltoken_del(result['value'])
