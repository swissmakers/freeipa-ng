#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ipa-directory-privacy-manage: switch the directory privacy mode.

``enable`` restricts the managed user/group read permissions to the reader
privileges (replicated) and sets RootDSE-only anonymous access on this
server. Run it on every server, or upgrade them: the anonymous access
setting is local to each Directory Server. ``disable`` restores the
upstream access rules. See doc/ng/privacy-defaults.md.
"""

import logging

from ipalib import api, errors
from ipaplatform.paths import paths
from ipapython.admintool import AdminTool
from ipapython.dn import DN
from ipaserver.install import directory_privacy
from ipaserver.install import installutils

logger = logging.getLogger(__name__)


def reader_role_members(api):
    """DNs of the direct members of the ``LDAP Reader`` role."""
    dn = DN(('cn', 'LDAP Reader'), api.env.container_rolegroup,
            api.env.basedn)
    try:
        entry = api.Backend.ldap2.get_entry(dn, ['member'])
    except errors.NotFound:
        return []
    return sorted(str(member) for member in entry.get('member', ()))


class DirectoryPrivacyManage(AdminTool):
    command_name = "ipa-directory-privacy-manage"
    usage = "%prog <enable|disable|status>"
    description = "Manage the directory privacy mode."

    def validate_options(self):
        super(DirectoryPrivacyManage, self).validate_options(needs_root=True)
        installutils.check_server_configuration()

        if not self.args:
            self.option_parser.error("action not specified")
        elif len(self.args) > 1:
            self.option_parser.error("too many arguments")
        if self.args[0] not in {'enable', 'disable', 'status'}:
            self.option_parser.error(
                "unrecognized action '{}'".format(self.args[0]))

    def run(self):
        # The updates context loads the managed permission templates.
        api.bootstrap(in_server=True, context='updates',
                      confdir=paths.ETC_IPA)
        api.finalize()
        try:
            api.Backend.ldap2.connect()
        except errors.NetworkError as e:
            logger.debug("Unable to connect to the local instance: %s", e)
            raise RuntimeError("IPA must be running, please run ipactl start")

        try:
            action = self.args[0]
            if action == 'status':
                self.status()
            else:
                self.switch(action == 'enable')
        finally:
            api.Backend.ldap2.disconnect()
        return 0

    def switch(self, enabled):
        ldap = api.Backend.ldap2
        directory_privacy.set_enabled(ldap, api.env.basedn, enabled)
        directory_privacy.apply_permissions(api, enabled)
        directory_privacy.apply_local_anonymous_access(ldap, enabled)
        self.status()
        if enabled:
            print("Users see only their own entry. Enrolled hosts, system "
                  "accounts and Kerberos services read users and groups as "
                  "before; other user accounts need the 'LDAP Reader' role, "
                  "for example:\n"
                  "  ipa role-add-member 'LDAP Reader' --users=<account>")
        print("Run 'ipa-directory-privacy-manage {}' on the other servers as "
              "well: anonymous access is configured per server.".format(
                  'enable' if enabled else 'disable'))

    def status(self):
        ldap = api.Backend.ldap2
        enabled = directory_privacy.is_enabled(ldap, api.env.basedn)
        anonymous = directory_privacy.local_anonymous_access(ldap)
        bind_types = directory_privacy.permission_bind_types(api)
        expected = 'permission' if enabled else None
        deviating = sorted(
            name for name, bind_type in bind_types.items()
            if (bind_type == 'permission') != (expected == 'permission'))

        print("Directory privacy: {}".format(
            'enabled' if enabled else 'disabled'))
        print("Anonymous LDAP access on this server: {}".format(anonymous))
        members = reader_role_members(api)
        print("LDAP Reader role members: {}".format(
            ', '.join(members) if members else '(none)'))
        if enabled and anonymous == 'on':
            print("This server still allows anonymous searches; run "
                  "'ipa-directory-privacy-manage enable' here.")
        elif not enabled and anonymous == 'rootdse':
            print("This server still restricts anonymous access to the "
                  "RootDSE; if that is left over from the mode, run "
                  "'ipa-directory-privacy-manage disable' here.")
        for name in deviating:
            print("Permission '{}' has bind type {}, not as the mode "
                  "expects.".format(name, bind_types[name]))
