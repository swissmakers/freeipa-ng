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
        assert any(e['cn'] == [domain_token.jti] for e in result['result'])
        result = api.Command.winenrolltoken_find(exhausted=True)
        assert all(e['cn'] != [domain_token.jti] for e in result['result'])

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
        assert result['hostgroup'] == [hostgroup.cn]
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
