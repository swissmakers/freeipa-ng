#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

import re

from ipalib import errors, output
from ipalib import Bool, Str, StrEnum
from ipalib import _, ngettext
from ipalib.plugable import Registry
from ipapython.dn import DN

from . import winbase
from .baseldap import (
    pkey_to_value,
    LDAPObject,
    LDAPCreate,
    LDAPDelete,
    LDAPRetrieve,
    LDAPUpdate,
    LDAPSearch,
    LDAPQuery,
    LDAPAddMember,
    LDAPRemoveMember,
)

__doc__ = _("""
Windows local group maps

A local group map puts the IPA users provisioned on a Windows host into a
local group of that host: a BUILTIN alias such as Administrators
(S-1-5-32-544) or Remote Desktop Users (S-1-5-32-555), or a custom local
group that the agent creates.  A map applies to hosts and host groups (or
all hosts) and selects users and groups (or all provisioned users).

An authoritative map removes members that it does not list (well-known
accounts, the built-in Administrator and the LAPS account are kept).

EXAMPLES:

 Make the helpdesk group local administrators on all workstations:
   ipa winlocalgroupmap-add helpdesk-admins --sid=S-1-5-32-544
   ipa winlocalgroupmap-add-user helpdesk-admins --groups=helpdesk
   ipa winlocalgroupmap-add-host helpdesk-admins \\
       --hostgroups=windows-workstations

 Create a custom local group for all provisioned users of a server:
   ipa winlocalgroupmap-add app-users --group-name="App Users" --usercat=all
""")

register = Registry()

topic = 'windows'

#: BUILTIN aliases a map may target (section 12.3)
ALLOWED_SIDS = tuple('S-1-5-32-%d' % rid for rid in (
    544, 545, 547, 551, 555, 556, 558, 559, 562, 569, 573, 578, 579, 580,
    583))
USERS_SID = 'S-1-5-32-545'

_GROUP_NAME_INVALID = re.compile(r'["/\\\[\]:;|=,+*?<>@\x00-\x1f]')


def validate_sid(ugettext, value):
    if value.upper() not in ALLOWED_SIDS:
        return _('must be one of the allowed BUILTIN alias SIDs: %s') % (
            ', '.join(ALLOWED_SIDS))
    return None


def validate_group_name(ugettext, value):
    if not 0 < len(value) <= 256:
        return _('must have 1-256 characters')
    if _GROUP_NAME_INVALID.search(value):
        return _('must not contain " / \\ [ ] : ; | = , + * ? < > @ or '
                 'control characters')
    if value.endswith('.') or not value.strip('. '):
        return _('must not end with "." or consist of dots and spaces')
    if value.lower() in winbase.RESERVED_LOCAL_NAMES:
        return _('must not be a built-in account or group name')
    return None


def _is_all(options, attribute):
    value = options.get(attribute)
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    return isinstance(value, str) and value.lower() == 'all'


def check_target(sid, name, authoritative):
    """Exactly one of SID/name; no authoritative Users map."""
    if bool(sid) == bool(name):
        raise errors.MutuallyExclusiveError(
            reason=_('exactly one of --sid and --group-name is required'))
    if authoritative and sid and sid.upper() == USERS_SID:
        raise errors.ValidationError(
            name='authoritative',
            error=_('the Users group (S-1-5-32-545) cannot be '
                    'authoritative'))


_MAP_ATTRS = {
    'cn', 'description', 'ipaenabledflag', 'ipauniqueid', 'objectclass',
    'usercategory', 'hostcategory', 'memberuser', 'memberhost', 'member',
    'externalhost', 'fngwinlocalgroupsid', 'fngwinlocalgroupname',
    'fngwinlocalgroupauthoritative',
}


@register()
class winlocalgroupmap(LDAPObject):
    """
    Windows local group map object.
    """
    container_dn = winbase.CONTAINER_WINLOCALGROUPMAP
    object_name = _('Windows local group map')
    object_name_plural = _('Windows local group maps')
    object_class = ['ipaassociation', 'fngwinlocalgroupmap']
    permission_filter_objectclasses = ['fngwinlocalgroupmap']
    default_attributes = [
        'cn', 'description', 'ipaenabledflag', 'usercategory',
        'hostcategory', 'memberuser', 'memberhost', 'fngwinlocalgroupsid',
        'fngwinlocalgroupname', 'fngwinlocalgroupauthoritative',
    ]
    search_attributes = ['cn', 'description', 'fngwinlocalgroupsid',
                         'fngwinlocalgroupname', 'ipaenabledflag']
    uuid_attribute = 'ipauniqueid'
    rdn_attribute = 'ipauniqueid'
    allow_rename = True
    attribute_members = {
        'memberuser': ['user', 'group'],
        'memberhost': ['host', 'hostgroup'],
    }
    managed_permissions = {
        'System: Read Windows Local Group Maps': {
            'ipapermbindruletype': 'all',
            'ipapermright': {'read', 'search', 'compare'},
            'ipapermdefaultattr': _MAP_ATTRS,
        },
        'System: Add Windows Local Group Maps': {
            'ipapermright': {'add'},
            'default_privileges': {'Windows Local Group Administrators'},
        },
        'System: Delete Windows Local Group Maps': {
            'ipapermright': {'delete'},
            'default_privileges': {'Windows Local Group Administrators'},
        },
        'System: Modify Windows Local Group Maps': {
            'ipapermright': {'write'},
            'ipapermdefaultattr': {
                'cn', 'description', 'ipaenabledflag',
                'fngwinlocalgroupsid', 'fngwinlocalgroupname',
                'fngwinlocalgroupauthoritative', 'usercategory',
                'hostcategory',
            },
            'default_privileges': {'Windows Local Group Administrators'},
        },
        'System: Manage Windows Local Group Map Membership': {
            'ipapermright': {'write'},
            'ipapermdefaultattr': {'memberuser', 'memberhost'},
            'default_privileges': {'Windows Local Group Administrators'},
        },
    }

    label = _('Windows Local Group Maps')
    label_singular = _('Windows Local Group Map')

    takes_params = (
        Str('cn',
            cli_name='name',
            label=_('Map name'),
            primary_key=True,
        ),
        Str('description?',
            cli_name='desc',
            label=_('Description'),
        ),
        Str('fngwinlocalgroupsid?', validate_sid,
            cli_name='sid',
            label=_('Local group SID'),
            doc=_('BUILTIN alias SID, e.g. S-1-5-32-544 (Administrators)'),
            normalizer=lambda value: value.upper(),
        ),
        Str('fngwinlocalgroupname?', validate_group_name,
            cli_name='group_name',
            label=_('Local group name'),
            doc=_('Name of a custom local group managed by the agent'),
        ),
        Bool('fngwinlocalgroupauthoritative?',
             cli_name='authoritative',
             label=_('Authoritative'),
             doc=_('Remove members that the map does not list'),
             default=False,
        ),
        StrEnum('usercategory?',
            cli_name='usercat',
            label=_('User category'),
            doc=_('User category the map applies to'),
            values=(u'all', ),
        ),
        StrEnum('hostcategory?',
            cli_name='hostcat',
            label=_('Host category'),
            doc=_('Host category the map applies to'),
            values=(u'all', ),
        ),
        Bool('ipaenabledflag?',
             label=_('Enabled'),
             flags=['no_option'],
        ),
        Str('memberuser_user?',
            label=_('Users'),
            flags=['no_create', 'no_update', 'no_search'],
        ),
        Str('memberuser_group?',
            label=_('User Groups'),
            flags=['no_create', 'no_update', 'no_search'],
        ),
        Str('memberhost_host?',
            label=_('Hosts'),
            flags=['no_create', 'no_update', 'no_search'],
        ),
        Str('memberhost_hostgroup?',
            label=_('Host Groups'),
            flags=['no_create', 'no_update', 'no_search'],
        ),
    )


@register()
class winlocalgroupmap_add(LDAPCreate):
    __doc__ = _('Create a new Windows local group map.')

    msg_summary = _('Added Windows local group map "%(value)s"')

    def pre_callback(self, ldap, dn, entry_attrs, attrs_list, *keys,
                     **options):
        assert isinstance(dn, DN)
        check_target(
            winbase.single(entry_attrs, 'fngwinlocalgroupsid'),
            winbase.single(entry_attrs, 'fngwinlocalgroupname'),
            winbase.as_bool(winbase.single(
                entry_attrs, 'fngwinlocalgroupauthoritative'), False))
        entry_attrs['ipaenabledflag'] = True
        return dn


@register()
class winlocalgroupmap_del(LDAPDelete):
    __doc__ = _('Delete a Windows local group map.')

    msg_summary = _('Deleted Windows local group map "%(value)s"')


@register()
class winlocalgroupmap_mod(LDAPUpdate):
    __doc__ = _('Modify a Windows local group map.')

    msg_summary = _('Modified Windows local group map "%(value)s"')

    def pre_callback(self, ldap, dn, entry_attrs, attrs_list, *keys,
                     **options):
        assert isinstance(dn, DN)
        try:
            old = ldap.get_entry(dn, list(_MAP_ATTRS - {'member'}))
        except errors.NotFound:
            raise self.obj.handle_not_found(*keys)
        dn = old.dn
        if _is_all(options, 'usercategory') and 'memberuser' in old:
            raise errors.MutuallyExclusiveError(
                reason=_("user category cannot be set to 'all' while there "
                         "are allowed users"))
        if _is_all(options, 'hostcategory') and 'memberhost' in old:
            raise errors.MutuallyExclusiveError(
                reason=_("host category cannot be set to 'all' while there "
                         "are allowed hosts"))

        def effective(attr):
            if attr in entry_attrs:
                return winbase.single(entry_attrs, attr)
            return winbase.single(old, attr)

        check_target(effective('fngwinlocalgroupsid'),
                     effective('fngwinlocalgroupname'),
                     winbase.as_bool(effective(
                         'fngwinlocalgroupauthoritative'), False))
        return dn


@register()
class winlocalgroupmap_find(LDAPSearch):
    __doc__ = _('Search for Windows local group maps.')

    msg_summary = ngettext(
        '%(count)d Windows local group map matched',
        '%(count)d Windows local group maps matched', 0
    )


@register()
class winlocalgroupmap_show(LDAPRetrieve):
    __doc__ = _('Display the properties of a Windows local group map.')


class _winlocalgroupmap_toggle(LDAPQuery):
    has_output = output.standard_value
    enabled = None

    def execute(self, cn, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(cn)
        try:
            entry_attrs = ldap.get_entry(dn, ['ipaenabledflag'])
        except errors.NotFound:
            raise self.obj.handle_not_found(cn)
        entry_attrs['ipaenabledflag'] = [self.enabled]
        try:
            ldap.update_entry(entry_attrs)
        except errors.EmptyModlist:
            pass
        return dict(result=True, value=pkey_to_value(cn, options))


@register()
class winlocalgroupmap_enable(_winlocalgroupmap_toggle):
    __doc__ = _('Enable a Windows local group map.')

    msg_summary = _('Enabled Windows local group map "%(value)s"')
    enabled = True


@register()
class winlocalgroupmap_disable(_winlocalgroupmap_toggle):
    __doc__ = _('Disable a Windows local group map.')

    msg_summary = _('Disabled Windows local group map "%(value)s"')
    enabled = False


def _guard(obj, ldap, dn, keys, category, what):
    try:
        entry = ldap.get_entry(dn, [category])
    except errors.NotFound:
        raise obj.handle_not_found(*keys)
    if _is_all({category: winbase.single(entry, category)}, category):
        raise errors.MutuallyExclusiveError(
            reason=_("%(what)s cannot be added when %(cat)s='all'") % dict(
                what=what, cat=category))
    return entry.dn


@register()
class winlocalgroupmap_add_user(LDAPAddMember):
    __doc__ = _('Add users and groups to a Windows local group map.')

    member_attributes = ['memberuser']
    member_count_out = ('%i object added.', '%i objects added.')

    def pre_callback(self, ldap, dn, found, not_found, *keys, **options):
        return _guard(self.obj, ldap, dn, keys, 'usercategory', _('users'))


@register()
class winlocalgroupmap_remove_user(LDAPRemoveMember):
    __doc__ = _('Remove users and groups from a Windows local group map.')

    member_attributes = ['memberuser']
    member_count_out = ('%i object removed.', '%i objects removed.')


@register()
class winlocalgroupmap_add_host(LDAPAddMember):
    __doc__ = _('Add hosts and host groups to a Windows local group map.')

    member_attributes = ['memberhost']
    member_count_out = ('%i object added.', '%i objects added.')

    def pre_callback(self, ldap, dn, found, not_found, *keys, **options):
        return _guard(self.obj, ldap, dn, keys, 'hostcategory', _('hosts'))


@register()
class winlocalgroupmap_remove_host(LDAPRemoveMember):
    __doc__ = _('Remove hosts and host groups from a Windows local group '
                'map.')

    member_attributes = ['memberhost']
    member_count_out = ('%i object removed.', '%i objects removed.')
