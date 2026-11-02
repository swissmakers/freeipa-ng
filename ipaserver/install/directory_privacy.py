#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Directory privacy mode.

With the mode enabled, user and group data can be read only by the user
itself, enrolled hosts, trust agents and members of the ``LDAP Reader`` role
(or of management privileges), and anonymous binds can read the RootDSE only
(``doc/ng/privacy-defaults.md``).

New realms start with the mode enabled (``bootstrap-template.ldif``).
Existing realms keep the upstream access rules on upgrade until an
administrator runs ``ipa-directory-privacy-manage enable``.

The mode itself is replicated (``cn=Directory Privacy,cn=ipa,cn=etc``), and
so are the managed permissions it converts. The anonymous access setting
lives in each server's ``cn=config``: the ``update_directory_privacy``
updater applies it on replica installation and upgrade, the tool on the
server it runs on.
"""

import logging

from ipalib import errors
from ipapython.dn import DN

logger = logging.getLogger(__name__)

ENABLED = 'enabled'
DISABLED = 'disabled'
ANONYMOUS_ACCESS = 'nsslapd-allow-anonymous-access'
CONFIG_DN = DN(('cn', 'config'))


def mode_dn(basedn):
    return DN(('cn', 'Directory Privacy'), ('cn', 'ipa'), ('cn', 'etc'),
              basedn)


def is_enabled(ldap, basedn):
    """True when the replicated directory privacy mode is enabled."""
    try:
        entry = ldap.get_entry(mode_dn(basedn), ['ipaConfigString'])
    except errors.NotFound:
        return False
    return any(value.lower() == ENABLED
               for value in entry.get('ipaConfigString', ()))


def set_enabled(ldap, basedn, enabled):
    """Store the replicated mode; return True when it changed."""
    value = ENABLED if enabled else DISABLED
    dn = mode_dn(basedn)
    try:
        entry = ldap.get_entry(dn, ['ipaConfigString'])
    except errors.NotFound:
        ldap.add_entry(ldap.make_entry(
            dn,
            objectclass=['top', 'nsContainer', 'ipaConfigObject'],
            cn=['Directory Privacy'],
            ipaConfigString=[value]))
        return True
    entry['ipaConfigString'] = [value]
    try:
        ldap.update_entry(entry)
    except errors.EmptyModlist:
        return False
    return True


def local_anonymous_access(ldap):
    """This server's nsslapd-allow-anonymous-access (``on`` when unset)."""
    entry = ldap.get_entry(CONFIG_DN, [ANONYMOUS_ACCESS])
    return (entry.single_value.get(ANONYMOUS_ACCESS) or 'on').lower()


def apply_local_anonymous_access(ldap, enabled):
    """Set this server's anonymous access for the mode.

    ``rootdse`` with the mode enabled, the upstream default ``on`` without.
    A stricter ``off`` set by an administrator is left alone either way.
    Requires a Directory Manager connection (LDAPI autobind as root).

    :returns: True when the setting changed
    """
    current = local_anonymous_access(ldap)
    wanted = 'rootdse' if enabled else 'on'
    if current in ('off', wanted):
        return False
    entry = ldap.get_entry(CONFIG_DN, [ANONYMOUS_ACCESS])
    entry.single_value[ANONYMOUS_ACCESS] = wanted
    ldap.update_entry(entry)
    logger.debug("%s changed from %s to %s", ANONYMOUS_ACCESS, current,
                 wanted)
    return True


def private_read_permissions(api):
    """(name, template, obj) of the managed reads the mode restricts."""
    updater = api.Updater['update_managed_permissions']
    for name, template, obj in updater.get_templates():
        if template.get('privacy_read'):
            yield str(name), template, obj


def apply_permissions(api, enabled):
    """Convert the managed read permissions to the mode.

    Enabled: bind type ``permission`` plus the default reader privileges.
    Disabled: the upstream bind types again; members are kept, so granted
    readers return when the mode is enabled later.
    """
    updater = api.Updater['update_managed_permissions']
    ldap = api.Backend.ldap2
    for name, template, obj in private_read_permissions(api):
        updater.update_permission(
            ldap, obj, name, template, None,
            directory_privacy=enabled, restore_public=not enabled)


def permission_bind_types(api):
    """{permission name: bind type} of the managed reads the mode restricts."""
    ldap = api.Backend.ldap2
    permission = api.Object['permission']
    result = {}
    for name, _template, _obj in private_read_permissions(api):
        try:
            entry = ldap.get_entry(permission.get_dn(name),
                                   ['ipapermbindruletype'])
        except errors.NotFound:
            result[name] = None
        else:
            result[name] = entry.single_value.get('ipapermbindruletype')
    return result
