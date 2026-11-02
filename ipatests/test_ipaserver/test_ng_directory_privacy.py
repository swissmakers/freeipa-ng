#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Directory privacy mode: on for new realms, opt-in for existing ones."""

from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from ipalib import errors
from ipapython.dn import DN
from ipapython.ipaldap import LDAPClient
from ipaserver.install import directory_privacy

ROOT = Path(__file__).resolve().parents[2]
SUFFIX = DN('dc=privacy,dc=test')
READERS = DN('cn=Directory Readers,cn=privileges,cn=pbac', SUFFIX)
CUSTOM = DN('cn=Custom Readers,cn=privileges,cn=pbac', SUFFIX)


class FakeLDAP:
    """Just enough of ldap2 for the mode helpers: entries keyed by DN."""

    def __init__(self):
        self.client = LDAPClient('ldap://localhost', no_schema=True)
        self.entries = {}
        self.writes = []

    def make_entry(self, dn, *args, **kwargs):
        return self.client.make_entry(dn, *args, **kwargs)

    def get_entry(self, dn, attrs_list=None):
        try:
            stored = self.entries[DN(dn)]
        except KeyError:
            raise errors.NotFound(reason=str(dn))
        return self.client.make_entry(DN(dn), {k: list(v)
                                               for k, v in stored.items()})

    def add_entry(self, entry):
        self.entries[entry.dn] = {k: list(entry[k]) for k in entry}
        self.writes.append(('add', entry.dn))

    def update_entry(self, entry):
        new = {k: list(entry[k]) for k in entry if entry[k]}
        if new == self.entries[entry.dn]:
            raise errors.EmptyModlist()
        self.entries[entry.dn] = new
        self.writes.append(('modify', entry.dn))


def config(ldap, value=None):
    ldap.entries[directory_privacy.CONFIG_DN] = (
        {directory_privacy.ANONYMOUS_ACCESS: [value]} if value else {})


def test_mode_is_replicated_flag_entry():
    ldap = FakeLDAP()
    assert not directory_privacy.is_enabled(ldap, SUFFIX)
    assert directory_privacy.set_enabled(ldap, SUFFIX, True)
    assert directory_privacy.is_enabled(ldap, SUFFIX)
    assert not directory_privacy.set_enabled(ldap, SUFFIX, True)
    assert directory_privacy.set_enabled(ldap, SUFFIX, False)
    assert not directory_privacy.is_enabled(ldap, SUFFIX)
    assert list(ldap.entries) == [
        DN('cn=Directory Privacy,cn=ipa,cn=etc', SUFFIX)]


@pytest.mark.parametrize('current, enabled, result', [
    (None, True, 'rootdse'),       # unset is the upstream "on"
    ('on', True, 'rootdse'),
    ('rootdse', True, 'rootdse'),
    ('off', True, 'off'),          # stricter setting is kept
    ('rootdse', False, 'on'),
    ('on', False, 'on'),
    ('off', False, 'off'),
])
def test_local_anonymous_access(current, enabled, result):
    ldap = FakeLDAP()
    config(ldap, current)
    changed = directory_privacy.apply_local_anonymous_access(ldap, enabled)
    assert directory_privacy.local_anonymous_access(ldap) == result
    assert changed == (result != (current or 'on'))


def permission_entry(bind_type, members):
    client = LDAPClient('ldap://localhost', no_schema=True)
    entry = client.make_entry(
        DN('cn=System: Read Users,cn=permissions,cn=pbac', SUFFIX))
    if bind_type:
        entry['ipapermbindruletype'] = [bind_type]
    entry['member'] = list(members)
    return entry


def update(entry, is_new=False, **mode):
    from ipaserver.install.plugins.update_managed_permissions import (
        update_managed_permissions)
    from ipaserver.plugins.permission import permission
    template = dict(privacy_read=True, ipapermbindruletype='all',
                    ipapermright={'read', 'search', 'compare'},
                    ipapermdefaultattr={'uid'},
                    ipapermtargetfilter={'(objectclass=posixaccount)'},
                    ipapermlocation=SUFFIX,
                    default_privileges={'Directory Readers'})
    fake = NS(api=NS(Object={permission: NS(object_class=['top'])},
                     env=NS(container_privilege=DN('cn=privileges,cn=pbac'),
                            basedn=SUFFIX)))
    update_managed_permissions.update_entry(
        fake, None, entry, template, None, is_new=is_new, **mode)
    return entry


def test_upgrade_without_mode_keeps_upstream_access():
    entry = update(permission_entry('all', [CUSTOM]))
    assert entry.single_value['ipapermbindruletype'] == 'all'
    assert entry['member'] == [CUSTOM]


def test_new_permission_without_mode_gets_upstream_bind_type():
    entry = update(permission_entry(None, []), is_new=True)
    assert entry.single_value['ipapermbindruletype'] == 'all'


def test_mode_restricts_and_merges_members_idempotently():
    entry = permission_entry('anonymous', [CUSTOM])
    for _ in range(2):
        update(entry, directory_privacy=True)
    assert entry.single_value['ipapermbindruletype'] == 'permission'
    assert set(entry['member']) == {CUSTOM, READERS}


def test_disabling_restores_upstream_bind_type_and_keeps_members():
    entry = update(permission_entry('permission', [CUSTOM, READERS]),
                   restore_public=True)
    assert entry.single_value['ipapermbindruletype'] == 'all'
    assert set(entry['member']) == {CUSTOM, READERS}


def test_updater_applies_anonymous_access_only_in_mode():
    from ipaserver.install.plugins.update_directory_privacy import (
        update_directory_privacy)
    for enabled, result in ((False, 'on'), (True, 'rootdse')):
        ldap = FakeLDAP()
        config(ldap)
        directory_privacy.set_enabled(ldap, SUFFIX, enabled)
        fake = NS(api=NS(Backend=NS(ldap2=ldap), env=NS(basedn=SUFFIX)))
        assert update_directory_privacy.execute(fake) == (False, [])
        assert directory_privacy.local_anonymous_access(ldap) == result


def test_private_templates_keep_upstream_bind_types():
    from ipaserver.plugins.group import group
    from ipaserver.plugins.idviews import idoverridegroup, idoverrideuser
    from ipaserver.plugins.user import user
    private = {
        name: template
        for obj in (user, group, idoverrideuser, idoverridegroup)
        for name, template in obj.managed_permissions.items()
        if template.get('privacy_read')}
    assert len(private) == 15
    for name, template in private.items():
        assert template['ipapermbindruletype'] in {'all', 'anonymous'}, name
        assert 'Directory Readers' in template['default_privileges'], name


def test_only_new_realms_start_with_the_mode():
    bootstrap = (ROOT / 'install' / 'share' /
                 'bootstrap-template.ldif').read_text()
    stanza = bootstrap.split(
        'dn: cn=Directory Privacy,cn=ipa,cn=etc,$SUFFIX\n', 1)[1]
    assert 'ipaConfigString: enabled' in stanza.split('\n\n', 1)[0]
    update = (ROOT / 'install' / 'updates' /
              '89-directory-privacy.update').read_text()
    assert 'nsslapd-allow-anonymous-access' not in update
    assert 'dn: cn=config' not in update
    post = (ROOT / 'install' / 'updates' /
            '90-post_upgrade_plugins.update').read_text().splitlines()
    assert (post.index('plugin: update_directory_privacy') ==
            post.index('plugin: update_managed_permissions') + 1)


def test_tool_is_packaged():
    spec = (ROOT / 'freeipa.spec.in').read_text()
    assert '%{_sbindir}/ipa-directory-privacy-manage\n' in spec
    assert '%{_mandir}/man1/ipa-directory-privacy-manage.1*\n' in spec
    tools = (ROOT / 'install' / 'tools' / 'Makefile.am').read_text()
    assert '\tipa-directory-privacy-manage.in\t\\' in tools
    assert '\tipa-directory-privacy-manage\t\\' in tools
    assert (ROOT / 'install' / 'tools' / 'man' /
            'ipa-directory-privacy-manage.1').exists()


IDENTITIES = (
    'ldap:///fqdn=*,cn=computers,cn=accounts,$SUFFIX',
    'ldap:///uid=*,cn=sysaccounts,cn=etc,$SUFFIX',
    'ldap:///krbprincipalname=*,cn=services,cn=accounts,$SUFFIX',
)


def identity_acis():
    import re
    update = (ROOT / 'install' / 'updates' /
              '89-directory-privacy.update').read_text()
    acis = {}
    for line in update.splitlines():
        if line.startswith('add:aci:'):
            name = re.search(r'acl "([^"]+)"', line).group(1)
            attrs = re.search(r'targetattr = "([^"]+)"', line).group(1)
            acis[name] = (
                {a.strip().lower() for a in attrs.split('||')}, line)
    return update, acis


def private_permissions(obj, compat_name=None):
    attrs = set()
    for name, template in obj.managed_permissions.items():
        if not template.get('privacy_read'):
            continue
        if compat_name is None and 'Compat Tree' in name:
            continue
        if compat_name is not None and name != compat_name:
            continue
        attrs |= {a.lower() for a in template['ipapermdefaultattr']}
    assert attrs
    return attrs


def identity_cases():
    from ipaserver.plugins.group import group
    from ipaserver.plugins.idviews import idoverridegroup, idoverrideuser
    from ipaserver.plugins.user import user
    return [
        ('users', user, None),
        ('groups', group, None),
        ('ipaUserOverride', idoverrideuser, None),
        ('ipaGroupOverride', idoverridegroup, None),
        ('user compat tree', user, 'System: Read User Compat Tree'),
        ('user views compat tree', user,
         'System: Read User Views Compat Tree'),
        ('group compat tree', group, 'System: Read Group Compat Tree'),
        ('group views compat tree', group,
         'System: Read Group Views Compat Tree'),
    ]


def test_machine_and_service_identities_read_like_before():
    # Hosts, system accounts (cn=sysaccounts) and Kerberos services keep at
    # least the reads the upstream all/anonymous permissions gave them.
    _update, acis = identity_acis()
    for target, obj, compat_name in identity_cases():
        attrs, line = acis['Machine and service identities read ' + target]
        missing = private_permissions(obj, compat_name) - attrs
        assert not missing, (target, sorted(missing))
        for identity in IDENTITIES:
            assert identity in line, (target, identity)


def test_host_only_read_acis_are_replaced():
    update, acis = identity_acis()
    assert not [name for name in acis if name.startswith('Enrolled hosts')]
    removed = [line for line in update.splitlines()
               if line.startswith('remove:aci:')]
    assert len(removed) == 4
    assert all('acl "Enrolled hosts read ' in line for line in removed)
