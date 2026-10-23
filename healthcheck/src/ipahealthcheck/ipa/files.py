#
# Copyright (C) 2019 FreeIPA Contributors see COPYING for license
#

import glob
import logging
import os

from ipahealthcheck.core.files import FileCheck
from ipahealthcheck.ipa.plugin import IPAPlugin, registry

from ipalib import api, errors

from ipaplatform.paths import paths
from ipaplatform.constants import constants
from ipapython.certdb import NSS_SQL_FILES
from ipapython.dn import DN

from ipaserver.install import dsinstance
from ipaserver.install import krbinstance


logger = logging.getLogger()


@registry
class IPAFileNSSDBCheck(IPAPlugin, FileCheck):

    def collect_files(self, basedir, filelist, owner, group, perms):
        for file in filelist:
            self.files.append((os.path.join(basedir, file), owner, group,
                              perms))

    def check(self):
        self.files = []

        self.collect_files(dsinstance.config_dirname(self.serverid),
                           NSS_SQL_FILES, constants.DS_USER, 'root', '0640')

        # There always has to be a special one. pkcs11.txt has a different
        # group so pop off the auto-generated one and add a replacement.
        old = (os.path.join(dsinstance.config_dirname(self.serverid),
               'pkcs11.txt'), constants.DS_USER, 'root', '0640')
        self.files.remove(old)
        new = (os.path.join(dsinstance.config_dirname(self.serverid),
               'pkcs11.txt'), constants.DS_USER, constants.DS_GROUP, '0640')
        self.files.append(new)

        if self.ca.is_configured():
            # NSS database of the native CA token (doc/ng/ca-design.md 8.15)
            self.collect_files(paths.IPA_CA_TOKEN_DIR, NSS_SQL_FILES,
                               constants.IPA_CA_USER, constants.IPA_CA_GROUP,
                               '0600')

        return FileCheck.check(self)


@registry
class IPAFileCheck(IPAPlugin, FileCheck):
    def dns_container_exists(self):
        try:
            self.conn.get_entry(DN(api.env.container_dns,
                                api.env.basedn), [])
        except errors.NotFound:
            return False
        except AttributeError:
            logger.debug("LDAP is down, can't tell whether DNS is available."
                         " Skipping those file checks.")
            return False
        return True

    def check(self):
        self.files = []

        if self.ca.is_configured():
            self.files.append(
                (paths.RA_AGENT_PEM, 'root', constants.IPAAPI_GROUP, '0440')
            )
            self.files.append(
                (paths.RA_AGENT_KEY, 'root', constants.IPAAPI_GROUP, '0440')
            )

        if krbinstance.is_pkinit_enabled():
            self.files.append((paths.KDC_CERT, 'root', 'root', '0644'))
            self.files.append((paths.KDC_KEY, 'root', 'root', '0600'))

        if self.dns_container_exists():
            self.files.append((paths.NAMED_KEYTAB,
                              constants.NAMED_USER,
                              constants.NAMED_GROUP, '0400'))
            if os.path.exists(paths.IPA_DNSKEYSYNCD_KEYTAB):
                self.files.append((paths.IPA_DNSKEYSYNCD_KEYTAB,
                                  'root', constants.ODS_GROUP, '0440'))

        self.files.append((paths.GSSAPI_SESSION_KEY,
                          'root', 'root', '0600'))
        self.files.append((paths.DS_KEYTAB,
                           constants.DS_USER, constants.DS_GROUP, '0600'))
        self.files.append((paths.IPA_CA_CRT, 'root', 'root', '0644'))
        self.files.append((paths.IPA_CUSTODIA_KEYS, 'root', 'root', '0600'))

        self.files.append((paths.RESOLV_CONF, ('root', 'systemd-resolve'),
                          ('root', 'systemd-resolve'), '0644'))
        self.files.append((paths.HOSTS, 'root', 'root', '0644'))

        self.files.append((paths.OPENSSL_CERTS_DIR, 'root', 'root', '0755'))

        # IPA log files that may vary by installation. Only verify
        # those that exist
        for filename in (
            paths.IPABACKUP_LOG,
            paths.IPARESTORE_LOG,
            paths.IPACLIENT_INSTALL_LOG,
            paths.IPACLIENT_UNINSTALL_LOG,
            paths.IPAREPLICA_CA_INSTALL_LOG,
            paths.IPAREPLICA_CONNCHECK_LOG,
            paths.IPAREPLICA_INSTALL_LOG,
            paths.IPASERVER_INSTALL_LOG,
            paths.IPASERVER_KRA_INSTALL_LOG,
            paths.IPASERVER_UNINSTALL_LOG,
            paths.IPAUPGRADE_LOG,
            paths.IPATRUSTENABLEAGENT_LOG,
        ):
            if os.path.exists(filename):
                self.files.append((filename, 'root', 'root', '0600'))

        self.files.append((paths.IPA_CUSTODIA_AUDIT_LOG,
                          'root', 'root', ('0644', '0640')))

        self.files.append((paths.KADMIND_LOG, 'root', 'root',
                          ('0600', '0640')))
        self.files.append((paths.KRB5KDC_LOG, 'root', 'root', '0640'))

        inst = api.env.realm.replace('.', '-')
        self.files.append((paths.SLAPD_INSTANCE_ACCESS_LOG_TEMPLATE % inst,
                           constants.DS_USER, constants.DS_GROUP, '0600'))
        self.files.append((paths.SLAPD_INSTANCE_ERROR_LOG_TEMPLATE % inst,
                           constants.DS_USER, constants.DS_GROUP, '0600'))

        self.files.append((paths.VAR_LOG_HTTPD_ERROR, 'root', 'root',
                           ('0644', '0640')))

        # Logs of the native CA: the signed audit log and its rotated
        # copies (logrotate creates them 0640 ipaca:ipaca)
        for globpath in glob.glob(
            os.path.join(paths.IPA_CA_LOG_DIR, '*.log*')
        ):
            self.files.append(
                (globpath, constants.IPA_CA_USER, constants.IPA_CA_GROUP,
                 ('0640', '0600'))
            )

        self.files.append((paths.IPA_CCACHES,
                           constants.IPAAPI_USER, constants.IPAAPI_GROUP,
                           '6770'))
        self.files.append((paths.IPA_RENEWAL_LOCK, 'root', 'root', '0600'))
        self.files.append((paths.SVC_LIST_FILE, 'root', 'root', '0644'))

        return FileCheck.check(self)


@registry
class TomcatFileCheck(IPAPlugin, FileCheck):
    """Owner, group and permissions of the native CA's files.

       The name is kept for monitoring and [excludes] compatibility; it
       checked the Dogtag (Tomcat) configuration before freeipa-ng
       (doc/ng/ca-design.md 8.15, integration plan D-INT-17).
    """
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            self.files = []
        else:
            # names of the state files of the native CA; imported here so
            # that the other file checks do not load the CA modules
            # pylint: disable=import-outside-toplevel
            from ipaserver.ca import audit as ca_audit
            from ipaserver.ca import crl as ca_crl
            # pylint: enable=import-outside-toplevel
            ca_user = constants.IPA_CA_USER
            ca_group = constants.IPA_CA_GROUP
            self.files = [
                # directories
                (paths.IPA_CA_CONF_DIR, 'root', ca_group, '0750'),
                (paths.IPA_CA_STATE_DIR, ca_user, ca_group, '0750'),
                (paths.IPA_CA_TOKEN_DIR, ca_user, ca_group, '0750'),
                (paths.IPA_CA_LOG_DIR, ca_user, ca_group, '0750'),
                (paths.IPA_CA_RUN_DIR, ca_user, ca_group, '0750'),
                (paths.PKI_CA_PUBLISH_DIR, 'root', ca_group, '0775'),
                # configuration and secrets
                (paths.IPA_CA_CONF, 'root', ca_group, '0640'),
                (paths.IPA_CA_PASSWORD_CONF, ca_user, ca_group, '0600'),
                (paths.IPA_CA_KEYTAB, ca_user, ca_group, '0600'),
                (paths.IPA_CA_CUSTODIA_KEYS, ca_user, ca_group, '0600'),
                (paths.IPA_CA_TOKEN_GENERATION, 'root', ca_group, '0664'),
                (os.path.join(paths.IPA_CA_STATE_DIR,
                              ca_crl.STATE_FILE_NAME),
                 ca_user, ca_group, '0600'),
                (os.path.join(paths.IPA_CA_STATE_DIR,
                              ca_audit.STATE_FILE_NAME),
                 ca_user, ca_group, '0600'),
                # httpd front end
                (paths.HTTPD_IPA_CA_CONF, 'root', 'root', '0640'),
                (paths.IPA_CA_WSGI, 'root', 'root', '0644'),
            ]

        return FileCheck.check(self)
