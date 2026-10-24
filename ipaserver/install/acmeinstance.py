#
# Copyright (C) 2024  FreeIPA Contributors see COPYING for license
#

"""Per-host ACME state of the native CA.

The ACME service is part of the native CA (``ipaserver.ca.acme``); the
CA installer creates its DIT and the issuer user of the host with
``ipaserver.ca.install.setup_acme``. The ACME data under ``ou=acme,o=ipaca``
(accounts, orders, ``acmeEnabled``) is replicated and shared by every CA
server; only the issuer user ``uid=acme-<fqdn>,ou=people,o=ipaca`` (and its
group memberships) belongs to one host.
"""

import logging

from ipalib import api
from ipalib import errors
from ipapython import ipaldap
from ipapython.dn import DN
from ipaserver.ca import constants as ca_constants

logger = logging.getLogger(__name__)


class ACMEInstance:
    """ACME state of one CA server, removed by the CA uninstallation."""

    def __init__(self, realm=None, host_name=None):
        self.realm = realm or api.env.realm
        self.fqdn = host_name or api.env.host

    @property
    def acme_user_dn(self):
        return DN(('uid', ca_constants.acme_user_uid(self.fqdn)),
                  ca_constants.PEOPLE_DN)

    def _connect(self):
        """``(connection, owned)``: the framework's LDAP connection, or a
        root LDAPI autobind connection (uninstallation)."""
        ldap2 = getattr(api.Backend, 'ldap2', None)
        if ldap2 is not None and ldap2.isconnected():
            return ldap2, False
        conn = ipaldap.LDAPClient(ipaldap.realm_to_ldapi_uri(self.realm))
        conn.external_bind()
        return conn, True

    def is_installed(self):
        """True when the ACME DIT (``ou=acme,o=ipaca``) exists."""
        conn, owned = self._connect()
        try:
            conn.get_entry(ca_constants.ACME_DN, ['ou'])
        except errors.NotFound:
            return False
        finally:
            if owned:
                conn.close()
        return True

    def uninstall(self):
        """Remove the issuer user of this host and its group memberships.

        Shared ACME data stays (other CA servers serve it).

        Best effort, never aborts the server uninstallation: the
        uninstallation of a server that was already removed with
        ``ipa server-del`` runs without a Directory Server (``ipactl
        start`` refuses a host that is not in ``cn=masters``) and the
        removal of a still registered server already deleted the user in
        ``uninstall_check`` (``cleanup_ca_server_specific_data``). Upstream
        (Dogtag) removes ACME files only here; the user of a server
        removed with ``server-del`` is then left to the remaining servers.

        :returns: True when the user existed and was removed
        """
        try:
            conn, owned = self._connect()
        except errors.PublicError as e:
            logger.warning(
                "Cannot connect to the Directory Server, the ACME issuer "
                "user %s is not removed: %s", self.acme_user_dn, e)
            return False
        try:
            return self._remove_user(conn)
        except errors.PublicError as e:
            logger.warning("Failed to remove the ACME issuer user %s: %s",
                           self.acme_user_dn, e)
            return False
        finally:
            if owned:
                conn.close()

    def _remove_user(self, conn):
        user_dn = self.acme_user_dn
        try:
            groups = conn.get_entries(
                ca_constants.GROUPS_DN, conn.SCOPE_ONELEVEL,
                conn.make_filter({'uniqueMember': str(user_dn)}),
                ['uniqueMember'])
        except errors.NotFound:
            groups = []
        for group in groups:
            group['uniqueMember'] = [
                v for v in group.get('uniqueMember', [])
                if DN(v) != user_dn]
            try:
                conn.update_entry(group)
            except errors.EmptyModlist:
                pass
        try:
            conn.delete_entry(user_dn)
        except errors.NotFound:
            return False
        logger.debug("Removed the ACME issuer user %s", user_dn)
        return True
