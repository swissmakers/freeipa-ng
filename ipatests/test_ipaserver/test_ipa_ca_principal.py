#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
The framework side of the native CA identity ``ipa-ca/<fqdn>``
(doc/ng/ca-design.md section 8.14): ``service-add`` refuses the principal
for a host that is not an IPA server, and ``server-del`` removes the
server's principal from the group that holds the CA's LDAP rights. The
directory is a double; the 389-ds side is in
``test_ca/test_install.py``.
"""

import types

import ldap
import pytest

from ipalib import api, errors
from ipalib import messages as ipa_messages
from ipapython.dn import DN
from ipapython.kerberos import Principal

if 'realm' not in api.env and not api.env.__islocked__():
    # bootstrapped but not finalized without ~/.ipa/default.conf
    api.env.realm = api.env.domain.upper()

from ipaserver.ca import errors as ca_errors  # noqa: E402
from ipaserver.ca import install as ca_install  # noqa: E402
from ipaserver.plugins import server as server_plugin  # noqa: E402
from ipaserver.plugins import service as service_plugin  # noqa: E402

pytestmark = pytest.mark.tier0

REALM = api.env.realm
MASTER = 'master.%s' % api.env.domain
CLIENT = 'client.%s' % api.env.domain


class MastersLDAP:
    """``get_entry`` double that knows the ``cn=masters`` entries."""

    def __init__(self, masters=()):
        self.masters = {
            DN(('cn', m), api.env.container_masters, api.env.basedn)
            for m in masters}
        self.lookups = []

    def get_entry(self, dn, attrs_list=None):
        self.lookups.append(DN(dn))
        if DN(dn) in self.masters:
            return {'objectclass': ['top', 'nsContainer']}
        raise errors.NotFound(reason='no such entry')


@pytest.mark.parametrize('name', [
    'ipa-ca/%s@%s' % (CLIENT, REALM), 'IPA-CA/%s@%s' % (CLIENT, REALM)])
def test_ipa_ca_principal_of_other_host_is_refused(name):
    ldap2 = MastersLDAP([MASTER])
    with pytest.raises(errors.ValidationError) as exc:
        service_plugin.check_server_only_principal(ldap2, Principal(name))
    assert 'IPA server' in str(exc.value)


@pytest.mark.parametrize('name', [
    'ipa-ca/%s@%s' % (MASTER, REALM),     # the server's own identity
    'HTTP/%s@%s' % (CLIENT, REALM),       # other services are not limited
    'dogtag/%s@%s' % (CLIENT, REALM),
    'host/%s@%s' % (CLIENT, REALM),
    'ipa-ca@%s' % REALM])                 # a user, not a service
def test_other_principals_are_accepted(name):
    service_plugin.check_server_only_principal(MastersLDAP([MASTER]),
                                               Principal(name))


def test_service_add_checks_before_host_and_force_options():
    """Neither --force nor --skip-host-check bypasses the check."""

    def unreachable(*args, **kwargs):
        raise AssertionError('service-add went past the check')

    fake = types.SimpleNamespace(
        api=types.SimpleNamespace(Command={'host_show': unreachable}),
        obj=types.SimpleNamespace(validate_ipakrbauthzdata=unreachable))
    principal = Principal('ipa-ca/%s@%s' % (CLIENT, REALM))
    dn = DN(('krbprincipalname', str(principal)),
            api.env.container_service, api.env.basedn)
    for force, skip in ((False, False), (True, True)):
        with pytest.raises(errors.ValidationError):
            service_plugin.service_add.pre_callback(
                fake, MastersLDAP(), dn, {'objectclass': []}, [],
                principal, force=force, skip_host_check=skip)


def test_service_add_principal_checks_the_aliases(monkeypatch):
    class Reached(Exception):
        pass

    def reached(*args, **kwargs):
        raise Reached()

    monkeypatch.setattr(service_plugin.util, 'ensure_krbcanonicalname_set',
                        reached)
    fake = types.SimpleNamespace(api=types.SimpleNamespace(
        env=types.SimpleNamespace(realm=REALM),
        Command=types.SimpleNamespace(
            trust_find=lambda *args, **kwargs: {'result': []})))
    service = Principal('HTTP/%s@%s' % (CLIENT, REALM))
    dn = DN(('krbprincipalname', str(service)),
            api.env.container_service, api.env.basedn)
    ldap2 = MastersLDAP([MASTER])
    for aliases in (['ipa-ca/%s@%s' % (CLIENT, REALM)],
                    ['HTTP/alias.%s@%s' % (api.env.domain, REALM),
                     'ipa-ca/%s' % CLIENT]):
        with pytest.raises(errors.ValidationError):
            service_plugin.service_add_principal.pre_callback(
                fake, ldap2, dn, {}, [], service, aliases)
    # the check passed: the command went on
    with pytest.raises(Reached):
        service_plugin.service_add_principal.pre_callback(
            fake, ldap2, dn, {}, [], service,
            ['ipa-ca/%s@%s' % (MASTER, REALM)])


class ServerDelLDAP:
    """``ldap2`` double: no s4u2proxy, DNA or profile entries."""

    def __init__(self):
        self.conn = self

    def modify_s(self, dn, mods):
        raise ldap.NO_SUCH_OBJECT({'desc': 'No such object'})

    def get_entries(self, *args, **kwargs):
        raise errors.NotFound(reason='no such entry')

    def get_entry(self, *args, **kwargs):
        raise errors.NotFound(reason='no such entry')


def _server_del_self():
    messages = []
    fake = types.SimpleNamespace(
        Backend=types.SimpleNamespace(ldap2=ServerDelLDAP()),
        api=types.SimpleNamespace(env=types.SimpleNamespace(
            container_s4u2proxy=api.env.container_s4u2proxy,
            basedn=api.env.basedn, realm=REALM)),
        add_message=messages.append)
    return fake, messages


def test_server_del_removes_the_ca_servers_group_member(monkeypatch):
    calls = []
    monkeypatch.setattr(ca_install, 'remove_ca_server_principal',
                        lambda *args: calls.append(args) or True)
    fake, messages = _server_del_self()
    server_plugin.server_del._remove_server_principal_references(fake,
                                                                 MASTER)
    assert calls == [(fake.Backend.ldap2, api.env.basedn, REALM, MASTER)]
    assert messages == []


def test_server_del_warns_when_the_removal_fails(monkeypatch):
    def fail(*args):
        raise ca_errors.StorageError('LDAP error: INSUFFICIENT_ACCESS')

    monkeypatch.setattr(ca_install, 'remove_ca_server_principal', fail)
    fake, messages = _server_del_self()
    server_plugin.server_del._remove_server_principal_references(fake,
                                                                 MASTER)
    assert len(messages) == 1
    assert isinstance(messages[0], ipa_messages.ServerRemovalWarning)
    text = str(messages[0].msg)
    assert 'ipa-ca/%s@%s' % (MASTER, REALM) in text
    assert 'INSUFFICIENT_ACCESS' in text
