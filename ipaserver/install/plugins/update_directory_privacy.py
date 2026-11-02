#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

import logging

from ipalib import Registry, Updater
from ipaserver.install import directory_privacy

logger = logging.getLogger(__name__)

register = Registry()


@register()
class update_directory_privacy(Updater):
    """Apply this server's anonymous access for the directory privacy mode.

    cn=config is not replicated: a replica of a private realm, or a server
    upgraded after ``ipa-directory-privacy-manage enable`` ran on another
    one, gets RootDSE-only anonymous access here. Without the mode nothing
    changes, so an upgrade keeps the access an existing realm had.
    """

    def execute(self, **options):
        ldap = self.api.Backend.ldap2
        if (directory_privacy.is_enabled(ldap, self.api.env.basedn) and
                directory_privacy.apply_local_anonymous_access(ldap, True)):
            logger.info("Directory privacy: anonymous LDAP access of this "
                        "server restricted to the RootDSE")
        return False, []
