#
# Copyright (C) 2015  FreeIPA Contributors see COPYING for license
#

import errno
import logging
import re
import os
import glob
import shutil
import fileinput
import stat
import sys
import tempfile
from contextlib import contextmanager
from augeas import Augeas
from packaging.version import parse as parse_version
from urllib3.util import ssl_match_hostname

from ipalib import api, x509
from ipalib.constants import IPA_CA_RECORD
from ipalib.install import certmonger
from ipalib import sysrestore
from ipalib.facts import is_ipa_configured
import SSSDConfig
import ipalib.util
import ipalib.errors
from ipaclient.install import timeconf
from ipaclient.install.client import sssd_enable_ifp
from ipalib.install.dnsforwarders import detect_resolve1_resolv_conf
from ipaplatform import services
from ipaplatform.tasks import tasks
from ipapython import ipautil, version
from ipapython import ipaldap
from ipapython.dn import DN
from ipapython.version import KRB5_BUILD_VERSION
from ipaplatform.constants import constants
from ipaplatform.paths import paths
from ipaserver import masters
from ipaserver import servroles
from ipaserver.install import installutils
from ipaserver.install import dsinstance
from ipaserver.install import httpinstance
from ipaserver.install import bindinstance
from ipaserver.install import service
from ipaserver.install import cainstance
from ipaserver.install import krainstance
from ipaserver.install import certs
from ipaserver.install import otpdinstance
from ipaserver.install import custodiainstance
from ipaserver.install import sysupgrade
from ipaserver.install import dnskeysyncinstance
from ipaserver.install import krbinstance
from ipaserver.install import adtrustinstance
from ipaserver.install import replication
from ipaserver.install.upgradeinstance import IPAUpgrade
from ipaserver.install.ldapupdate import BadSyntax


logger = logging.getLogger(__name__)

#: sysupgrade section of the native CA (doc/ng/integration-plan.md 3.2)
NG_CA_STATE = 'ng_ca'
#: certmonger nickname prefix of lightweight CA signing certificates
LWCA_NICKNAME_PREFIX = 'caSigningCert cert-pki-ca '


class KpasswdInstance(service.SimpleServiceInstance):
    def __init__(self):
        service.SimpleServiceInstance.__init__(self, "ipa_kpasswd")


def uninstall_ipa_kpasswd():
    """
    We can't use the full service uninstaller because that will attempt
    to stop and disable the service which by now doesn't exist. We just
    want to clean up sysrestore.state to remove all references to
    ipa_kpasswd.
    """
    ipa_kpasswd = KpasswdInstance()

    enabled = not ipa_kpasswd.restore_state("enabled")

    if enabled is not None and not enabled:
        ipa_kpasswd.remove()


def uninstall_ipa_memcached():
    """
    We can't use the full service uninstaller because that will attempt
    to stop and disable the service which by now doesn't exist. We just
    want to clean up sysrestore.state to remove all references to
    ipa_memcached.
    """
    ipa_memcached = service.SimpleServiceInstance('ipa_memcached')

    if ipa_memcached.is_configured():
        ipa_memcached.uninstall()


def backup_file(filename, ext):
    """Make a backup of filename using ext as the extension. Do not overwrite
       previous backups."""
    if not os.path.isabs(filename):
        raise ValueError("Absolute path required")

    backupfile = filename + ".bak"

    while os.path.exists(backupfile):
        backupfile = backupfile + "." + str(ext)

    try:
        shutil.copy2(filename, backupfile)
    except IOError as e:
        if e.errno == 2: # No such file or directory
            pass
        else:
            raise e


def update_conf(sub_dict, filename, template_filename):
    template = ipautil.template_file(template_filename, sub_dict)
    fd = open(filename, "w")
    fd.write(template)
    fd.close()


def find_autoredirect(fqdn):
    """
    When upgrading ipa-rewrite.conf we need to see if the automatic redirect
    was disabled during install time (or afterward). So sift through the
    configuration file and see if we can determine the status.

    Returns True if autoredirect is enabled, False otherwise
    """
    filename = paths.HTTPD_IPA_REWRITE_CONF
    if os.path.exists(filename):
        pattern = r"^RewriteRule \^/\$ https://%s/ipa/ui \[L,NC,R=301\]" % fqdn
        p = re.compile(pattern)
        for line in fileinput.input(filename):
            if p.search(line):
                fileinput.close()
                return True
        fileinput.close()
        return False
    return True


def find_version(filename):
    """Find the version of a configuration file

    If no VERSION entry exists in the file, returns 0.
    If the file does not exist, returns -1.
    """
    if os.path.exists(filename):
        pattern = r"^[\s#]*VERSION\s+([0-9]+)\s+.*"
        p = re.compile(pattern)
        for line in fileinput.input(filename):
            if p.search(line):
                fileinput.close()
                return p.search(line).group(1)
        fileinput.close()

        # no VERSION found
        return 0
    else:
        return -1


def upgrade_file(sub_dict, filename, template, add=False, force=False):
    """
    Get the version from the current and template files and update the
    installed configuration file if there is a new template.

    If add is True then create a new configuration file.

    If force is True then the version comparison is skipped. This should
    be used judiciously. It does not override add nor will it affect
    files that don't exist (version == -1).
    """
    old = int(find_version(filename))
    new = int(find_version(template))

    if old < 0 and not add:
        logger.error("%s not found.", filename)
        raise RuntimeError("%s not found." % filename)

    if new < 0:
        logger.error("%s not found.", template)

    if new == 0:
        logger.error("Template %s is not versioned.", template)

    if old == 0:
        # The original file does not have a VERSION entry. This means it's now
        # managed by IPA, but previously was not.
        logger.warning("%s is now managed by IPA. It will be "
                       "overwritten. A backup of the original will be made.",
                       filename)

    if force:
        logger.error("Forcing update of template %s", template)

    if ((old < new) or (add and old == 0)) or force:
        backup_file(filename, new)
        update_conf(sub_dict, filename, template)
        logger.info("Upgraded %s to version %d", filename, new)


def check_certs():
    """Check ca.crt is in the right place, and try to fix if not"""
    logger.info('[Verifying that root certificate is published]')
    if not os.path.exists(paths.CA_CRT):
        ca_file = paths.IPA_CA_CRT
        if os.path.exists(ca_file):
            old_umask = os.umask(0o22)   # make sure its readable by httpd
            try:
                shutil.copyfile(ca_file, paths.CA_CRT)
            finally:
                os.umask(old_umask)
        else:
            logger.error("Missing Certification Authority file.")
            logger.error("You should place a copy of the CA certificate in "
                         "/usr/share/ipa/html/ca.crt")
    else:
        logger.debug('Certificate file exists')


def update_dbmodules(realm, filename=paths.KRB5_CONF):
    logger.info('[Verifying that KDC configuration is using ipa-kdb backend]')
    aug = Augeas(flags=Augeas.NO_LOAD | Augeas.NO_MODL_AUTOLOAD,
                 loadpath=paths.USR_SHARE_IPA_DIR)
    try:
        aug.transform('IPAKrb5', filename)
        aug.load()

        path = "/files{}/dbmodules/{}/db_library"
        path = path.format(filename, realm)
        if aug.match(path):
            if aug.get(path) == "ipadb.so":
                logger.debug('dbmodules already updated in %s', filename)
                return
            aug.remove(path)

        aug.set(path, "ipadb.so")
        aug.save()

    finally:
        aug.close()

    logger.debug('%s updated', filename)


def cleanup_kdc(fstore):
    """
    Clean up old KDC files if they exist. We need to remove the actual
    file and any references in the uninstall configuration.
    """
    logger.info('[Checking for deprecated KDC configuration files]')
    for file in ['kpasswd.keytab', 'ldappwd']:
        filename = os.path.join(paths.VAR_KERBEROS_KRB5KDC_DIR, file)
        ipautil.remove_file(filename)
        if fstore.has_file(filename):
            fstore.untrack_file(filename)
            logger.debug('Uninstalling %s', filename)


def cleanup_adtrust(fstore):
    """
    Clean up any old Samba backup files that were deprecated.
    """

    logger.info('[Checking for deprecated backups of Samba '
                'configuration files]')

    for backed_up_file in [paths.SMB_CONF]:
        if fstore.has_file(backed_up_file):
            fstore.untrack_file(backed_up_file)
            logger.debug('Removing %s from backup', backed_up_file)


def cleanup_kdcinfo():
    """ Remove stale kdcinfo.*|kpasswdinfo.* files generated by SSSD """

    for pattern in ('kdcinfo.*', 'kpasswdinfo.*'):
        for fname in glob.glob(os.path.join(paths.SSSD_PUBCONF_DIR, pattern)):
            logger.debug('Removing stale info file %s', fname)
            os.unlink(fname)


def upgrade_adtrust_config():
    """
    Upgrade 'dedicated keytab file' in smb.conf to omit FILE: prefix
    """

    if not adtrustinstance.ipa_smb_conf_exists():
        return

    logger.info("[Remove FILE: prefix from 'dedicated keytab file' "
                "in Samba configuration]")

    args = [paths.NET, "conf", "setparm", "global",
            "dedicated keytab file", paths.SAMBA_KEYTAB]

    try:
        ipautil.run(args)
    except ipautil.CalledProcessError as e:
        logger.warning("Error updating Samba registry: %s", e)

    logger.info("[Update 'max smbd processes' in Samba configuration "
                "to prevent unlimited SMBLoris attack amplification]")

    args = [paths.NET, "conf", "getparm", "global", "max smbd processes"]

    try:
        ipautil.run(args)
    except ipautil.CalledProcessError as e:
        if e.returncode == 255:
            # 'max smbd processes' does not exist
            args = [paths.NET, "conf", "setparm", "global",
                    "max smbd processes", "1000"]
            try:
                ipautil.run(args)
            except ipautil.CalledProcessError as e2:
                logger.warning("Error updating Samba registry: %s", e2)
        else:
            logger.warning("Error updating Samba registry: %s", e)

    logger.info("[Change 'server role' from "
                "'CLASSIC PRIMARY DOMAIN CONTROLLER' "
                "to 'IPA PRIMARY DOMAIN CONTROLLER' in Samba configuration]")

    args = [paths.NET, "conf", "setparm", "global",
            "server role", "IPA PRIMARY DOMAIN CONTROLLER"]

    try:
        ipautil.run(args)
    except ipautil.CalledProcessError as e:
        # Only report an error if return code is not 255
        # which indicates that the new server role is not supported
        # and we don't need to do anything
        if e.returncode != 255:
            logger.warning("Error updating Samba registry: %s", e)


def ca_import_included_profiles(ca):
    logger.info('[Ensuring presence of included profiles]')

    if not ca.is_configured():
        logger.info('CA is not configured')
        return False

    return cainstance.import_included_profiles()


def tracking_criteria(request):
    """certmonger D-Bus criteria matching a tracking request.

    :param request: keyword dict of ``certmonger.start_tracking()``, as
        returned by ``cainstance.ca_tracking_requests()`` and
        ``krainstance.kra_tracking_requests()`` (D-INT-4)
    """
    template = paths.CERTMONGER_COMMAND_TEMPLATE
    criteria = tracking_location(request)
    criteria['ca-name'] = request.get('ca', 'IPA')
    if request.get('profile'):
        criteria['template-profile'] = request['profile']
    for key, name in (('pre_command', 'cert-presave-command'),
                      ('post_command', 'cert-postsave-command')):
        command = request.get(key)
        if command:
            if not os.path.isabs(command):
                command = template % command
            criteria[name] = command
    return criteria


def tracking_location(request):
    """certmonger D-Bus criteria naming the certificate of a request."""
    if request.get('storage', 'NSSDB') == 'FILE':
        certfile, keyfile = request['certpath']
        return {'cert-file': certfile, 'key-file': keyfile}
    return {'cert-database': request['certpath'],
            'cert-nickname': request['nickname']}


def conversion_timezone(options):
    """Dogtag time zone given by ``--dogtag-timezone`` or the
    ``IPA_NG_DOGTAG_TIMEZONE`` environment variable (D-INT-16)."""
    from ipaserver.ca import migrate
    zone = getattr(options, 'dogtag_timezone', None)
    if not zone:
        zone = os.environ.get(migrate.TIMEZONE_ENV, '').strip() or None
    return zone


def ca_kra_instances():
    """The CA and KRA instances of this server, with the sysrestore state
    as it is now (``Service`` reads it once, when it is created)."""
    ca = cainstance.CAInstance(api.env.realm, host_name=api.env.host)
    kra = krainstance.KRAInstance(api.env.realm)
    return ca, kra


# migration-only: in-place conversion of a 4.x Dogtag CA (D-INT-16)
def ca_convert_dogtag(fstore, sstore, options=None):
    """Convert a local Dogtag CA to the native CA.

    Runs as the first CA step of the configuration upgrade, after the LDAP
    data updates (``74-ipa-ca-service.update``, ``73-custodia.update``).

    :returns: True when a conversion was committed
    :raises RuntimeError: on blocking preflight findings or a rolled back
        conversion (fails ``ipa-server-upgrade``)
    """
    from ipaserver.ca import migrate
    logger.info('[Converting the Dogtag CA to the native CA]')
    try:
        result = migrate.convert(api, fstore, sstore,
                                 conversion_timezone(options))
    except migrate.ConversionError as e:
        if e.report:
            print(e.report)
        raise RuntimeError('The Dogtag CA could not be converted: %s' % e)
    if result is None:
        logger.info('No Dogtag CA to convert')
        return False
    print(result.report)
    return True


# migration-only: dry run of the in-place conversion
def check_dogtag_conversion(options):
    """Print the conversion plan (``--check-dogtag-conversion``).

    Changes nothing. Returns the exit code: 0 when the conversion can
    run (or there is nothing to convert), 1 when it is blocked.
    """
    from ipaserver.ca import migrate
    fstore = sysrestore.FileStore(paths.SYSRESTORE)
    sstore = sysrestore.StateFile(paths.SYSRESTORE)
    try:
        result = migrate.convert(api, fstore, sstore,
                                 conversion_timezone(options), dry_run=True)
    except migrate.ConversionError as e:
        print(e.report or str(e))
        return 1
    if result is None:
        print('There is no Dogtag CA to convert on this server.')
        return 0
    print(result.report)
    return 0


# migration-only: state of a Dogtag CA that awaits its conversion
def dogtag_ca_running():
    """True when ``pki-tomcatd@pki-tomcat`` runs."""
    try:
        return services.service('pki_tomcatd', api).is_running('pki-tomcat')
    except Exception as e:
        logger.debug('Cannot query pki-tomcatd: %s', e)
        return False


def ca_configure_httpd(ca):
    """Re-render ``/etc/httpd/conf.d/ipa-ca.conf`` (D-INT-10).

    Removes the httpd files of the native CA and of Dogtag on servers
    without a CA. Returns True when a file changed (httpd restarts later
    in the upgrade).
    """
    logger.info('[Updating the httpd configuration of the CA]')
    if not ca.is_configured():
        logger.info('CA is not configured')
        changed = any(os.path.exists(p) for p in (
            paths.HTTPD_IPA_CA_CONF, paths.HTTPD_IPA_PKI_PROXY_CONF))
        httpinstance.unconfigure_ipa_ca_httpd()
        return changed
    return httpinstance.configure_ipa_ca_httpd(
        api.env.host,
        masters.is_crl_generation_master(api.env.host, api=api),
        force=True)


def ca_remove_lwca_tracking():
    """Stop certmonger tracking of lightweight CA certificates once
    (D-INT-6, D-CA-17: the ``ipa-ca`` worker renews them)."""
    if sysupgrade.get_upgrade_state(NG_CA_STATE, 'lwca_tracking_removed'):
        return False
    logger.info('[Removing lightweight CA certificate tracking]')
    removed = False
    # the Dogtag NSS database only matters for an unconverted server
    for directory in (paths.IPA_CA_TOKEN_DIR, paths.PKI_TOMCAT_ALIAS_DIR):
        for request_id in certmonger.get_requests_for_dir(directory):
            nickname = certmonger.get_request_value(request_id,
                                                    'cert-nickname')
            if nickname and nickname.startswith(LWCA_NICKNAME_PREFIX):
                logger.info('Stop tracking %s:%s', directory, nickname)
                certmonger.stop_tracking(request_id=request_id)
                removed = True
    sysupgrade.set_upgrade_state(NG_CA_STATE, 'lwca_tracking_removed', True)
    return removed


def ca_ensure_indexes(ca):
    """Dogtag indexes of the ``ipaca`` backend (only missing ones)."""
    logger.info('[Ensuring the CA indexes]')
    if not ca.is_configured():
        logger.info('CA is not configured')
        return False
    from ipaserver.ca import install as ca_install
    return bool(ca_install.create_indexes(api.Backend.ldap2))


def ca_setup_acme(ca):
    """ACME containers, agent group and ``acme-<fqdn>`` user (idempotent)."""
    logger.info('[Ensuring the ACME service entries]')
    if not ca.is_configured():
        logger.info('CA is not configured')
        return False
    from ipaserver.ca import install as ca_install
    ca_install.setup_acme(api.Backend.ldap2, api.env.host)
    return True


def ca_mark_ng_server(ca, kra):
    """``ipaConfigString: ngCA`` on this server's CA (and KRA) role."""
    logger.info('[Marking the native CA roles]')
    if not ca.is_configured():
        logger.info('CA is not configured')
        return False
    from ipaserver.ca import errors as ca_errors
    from ipaserver.ca import install as ca_install
    services_ = ['CA']
    if kra.is_installed():
        services_.append('KRA')
    for name in services_:
        try:
            ca_install.mark_ng_server(api.Backend.ldap2, api.env.basedn,
                                      api.env.host, services=(name,))
        except ca_errors.EntryNotFound as e:
            logger.warning('Cannot mark the %s role: %s', name, e)
    return True


def ca_ensure_ca_server_member(ca):
    """``ipa-ca/<fqdn>`` in the CA servers group that the service ACIs
    grant their rights to (SEC2-1, ca-design 8.14). Installs and the
    conversion add it; this repairs servers of earlier ng builds."""
    logger.info('[Ensuring the CA servers group membership]')
    if not ca.is_configured():
        logger.info('CA is not configured')
        return False
    from ipaserver.ca import errors as ca_errors
    from ipaserver.ca import install as ca_install
    try:
        return ca_install.add_ca_server_principal(
            api.Backend.ldap2, api.env.basedn, api.env.realm, api.env.host)
    except ca_errors.EntryNotFound as e:
        logger.warning('Cannot add the ipa-ca principal to the CA servers '
                       'group: %s', e)
        return False


def ca_record_ca_certificate(ca):
    """The certificate record of the CA signing certificate in o=ipaca
    (first masters of earlier ng builds did not create it)."""
    logger.info('[Ensuring the CA certificate record]')
    if not ca.is_configured():
        logger.info('CA is not configured')
        return False
    from ipaserver.ca import constants as ca_constants
    from ipaserver.ca import install as ca_install
    with cainstance.ca_runtime() as runtime:
        return ca_install.record_ca_certificate(
            runtime,
            runtime.token.get_certificate(ca_constants.CA_SIGNING_NICKNAME))


def dnssec_set_openssl_provider(dnskeysyncd):
    """
    Setup OpenSSL engine or provider for BIND
    """
    if all([constants.NAMED_OPENSSL_ENGINE is None,
            constants.NAMED_OPENSSL_PROVIDER is None]):
        return False

    # Nothing to do if we are using OpenSSL provider already and not on the OS
    # that requires OpenSSL provider instead.
    if all([sysupgrade.get_upgrade_state('dns', 'openssl_provider'),
            constants.NAMED_OPENSSL_PROVIDER is None]):
        return False

    logger.info('[Set OpenSSL engine or provider for BIND]')
    dnskeysyncd.setup_named_openssl_conf()
    dnskeysyncd.setup_named_sysconfig()
    dnskeysyncd.setup_ipa_dnskeysyncd_sysconfig()
    sysupgrade.set_upgrade_state('dns', 'openssl_provider', True)

    return True


def _service_cert_requests(ds, http):
    """Tracking requests of the HTTP and LDAP certificates (CA ``IPA``)."""
    template = paths.CERTMONGER_COMMAND_TEMPLATE
    serverid = ipaldap.realm_to_serverid(api.env.realm)
    requests = []
    cert = x509.load_certificate_from_file(paths.HTTPD_CERT_FILE)
    if certs.is_ipa_issued_cert(api, cert):
        requests.append(
            {
                'cert-file': paths.HTTPD_CERT_FILE,
                'key-file': paths.HTTPD_KEY_FILE,
                'ca-name': 'IPA',
                'cert-postsave-command': template % 'restart_httpd',
                'template-hostname': [
                    http.fqdn,
                    f'{IPA_CA_RECORD}.{ipautil.format_netloc(api.env.domain)}',
                ],
            }
        )
    ds_nickname = ds.get_server_cert_nickname(serverid)
    ds_db_dirname = dsinstance.config_dirname(serverid)
    ds_db = certs.CertDB(api.env.realm, nssdir=ds_db_dirname)
    if ds_db.is_ipa_issued_cert(api, ds_nickname):
        requests.append(
            {
                'cert-database': ds_db_dirname[:-1],
                'cert-nickname': ds_nickname,
                'ca-name': 'IPA',
                'cert-postsave-command':
                    '%s %s' % (template % 'restart_dirsrv', serverid),
            }
        )
    return requests


def certificate_renewal_update(ca, kra, ds, http):
    """
    Update certmonger certificate renewal configuration.

    Enforces the tracking table of ``cainstance.ca_tracking_requests()``
    and ``krainstance.kra_tracking_requests()`` (D-INT-4) plus the HTTP and
    LDAP requests, and stops the LWCA requests once (D-INT-6).
    """
    logger.info("[Update certmonger certificate renewal configuration]")
    if not ca.is_configured():
        logger.info('CA is not configured')
        return False

    # First ensure the renewal helpers are defined.
    cainstance.configure_certmonger_renewal_helpers()

    changed = ca_remove_lwca_tracking()

    token_name = ca.token_name if ca.hsm_enabled else None
    requests = list(cainstance.ca_tracking_requests(token_name))
    if kra.is_installed():
        requests.extend(krainstance.kra_tracking_requests(token_name))

    missing = [r for r in requests
               if certmonger.get_request_id(tracking_criteria(r)) is None]
    service_missing = [r for r in _service_cert_requests(ds, http)
                       if certmonger.get_request_id(r) is None]

    if not missing and not service_missing:
        logger.info("Certmonger certificate renewal configuration already "
                    "up-to-date")
        return changed

    logger.info("Missing or incorrect tracking request for certificates:")
    for request in missing:
        location = tracking_location(request)
        logger.info("  %s", ':'.join(location.values()))
    for request in service_missing:
        logger.info("  %s", request.get('cert-file') or '{}:{}'.format(
            request.get('cert-database'), request.get('cert-nickname')))

    for request in missing:
        existing = certmonger.get_request_id(tracking_location(request))
        if existing is not None:
            certmonger.stop_tracking(request_id=existing)
        certmonger.start_tracking(**request)

    if service_missing:
        serverid = ipaldap.realm_to_serverid(api.env.realm)
        ds.stop_tracking_certificates(serverid)
        http.stop_tracking_certificates()
        ds.start_tracking_certificates(serverid)
        http.start_tracking_certificates()

    logger.info("Certmonger certificate renewal configuration updated")
    return True


def http_certificate_ensure_ipa_ca_dnsname(http):
    """
    Ensure the HTTP service certificate has the ipa-ca.$DOMAIN SAN dNSName.

    This subroutine should be executed *after* ``certificate_renewal_update``,
    which adds the name to the tracking request.  It assumes that the tracking
    request already has the ipa-ca.$DOMAIN DNS name set, and all that is needed
    is to resubmit the request.

    If HTTP certificate is issued by a third party, print manual remediation
    steps.

    """
    logger.info('[Adding ipa-ca alias to HTTP certificate]')

    expect = f'{IPA_CA_RECORD}.{ipautil.format_netloc(api.env.domain)}'
    cert = x509.load_certificate_from_file(paths.HTTPD_CERT_FILE)

    try:
        cert.match_hostname(expect)
    except ssl_match_hostname.CertificateError:
        if certs.is_ipa_issued_cert(api, cert):
            request_id = certmonger.get_request_id(
                {'cert-file': paths.HTTPD_CERT_FILE})
            if request_id is None:
                # shouldn't happen
                logger.error('Could not find HTTP cert tracking request.')
            else:
                logger.info('Resubmitting HTTP cert tracking request')
                certmonger.resubmit_request(request_id)
                # NOTE: due to https://pagure.io/certmonger/issue/143, the
                # resubmitted request, if it does not immediately succeed
                # (fairly likely during ipa-server-upgrade) and if the notAfter
                # date of the current cert is still far off (also likely), then
                # Certmonger will wait 7 days before trying again (unless
                # restarted).  There is not much we can do about that here, in
                # the middle of ipa-server-upgrade.
        else:
            logger.error('HTTP certificate is issued by third party.')
            logger.error(
                'Obtain a new certificate with the following DNS names, \n'
                'and install via ipa-server-certinstall(1):\n'
                ' - %s\n'
                ' - %s',
                http.fqdn,
                expect,
            )
    else:
        logger.info('Certificate is OK; nothing to do')


def add_ca_dns_records(bind):
    logger.info('[Add missing CA DNS records]')

    if sysupgrade.get_upgrade_state('dns', 'ipa_ca_records'):
        logger.info('IPA CA DNS records already processed')
        return False

    ret = api.Command['dns_is_enabled']()
    if not ret['result']:
        logger.info('DNS is not configured')
        sysupgrade.set_upgrade_state('dns', 'ipa_ca_records', True)
        return False

    bind.remove_ipa_ca_cnames(api.env.domain)
    bind.update_system_records()

    sysupgrade.set_upgrade_state('dns', 'ipa_ca_records', True)
    return True


def find_subject_base():
    """
    Try to find the current value of certificate subject base.
    See the docstring in dsinstance.DsInstance for details.
    """
    subject_base =  dsinstance.DsInstance().find_subject_base()

    if subject_base:
        sysupgrade.set_upgrade_state(
            'certmap.conf',
            'subject_base',
            subject_base
        )
        return subject_base

    logger.error('Unable to determine certificate subject base. '
                 'certmap.conf will not be updated.')
    return None


def fix_schema_file_syntax():
    """Fix syntax errors in schema files

    https://fedorahosted.org/freeipa/ticket/3578
    """
    logger.info('[Fix DS schema file syntax]')

    # This is not handled by normal schema updates, because pre-1.3.2 DS will
    # ignore (auto-fix) these syntax errors, and 1.3.2 and above will choke on
    # them before checking dynamic schema updates.

    if sysupgrade.get_upgrade_state('ds', 'fix_schema_syntax'):
        logger.info('Syntax already fixed')
        return

    serverid = ipaldap.realm_to_serverid(api.env.realm)
    ds_dir = dsinstance.config_dirname(serverid)

    # 1. 60ipadns.ldif: Add parenthesis to idnsRecord

    filename = os.path.join(ds_dir, 'schema', '60ipadns.ldif')
    result_lines = []
    with open(filename) as file:
        for line in file:
            line = line.strip('\n')
            if (line.startswith('objectClasses:') and
                    "NAME 'idnsRecord'" in line and
                    line.count('(') == 2 and
                    line.count(')') == 1):
                logger.debug('Add closing parenthesis in idnsRecord')
                line += ' )'
            result_lines.append(line)

    with open(filename, 'w') as file:
        file.write('\n'.join(result_lines))

    # 2. 65ipasudo.ldif: Remove extra dollar from ipaSudoRule

    filename = os.path.join(ds_dir, 'schema', '65ipasudo.ldif')
    result_lines = []
    with open(filename) as file:
        for line in file:
            line = line.strip('\n')
            if (line.startswith('objectClasses:') and
                    "NAME 'ipaSudoRule'" in line):
                logger.debug('Remove extra dollar sign in ipaSudoRule')
                line = line.replace('$$', '$')
            result_lines.append(line)

    with open(filename, 'w') as file:
        file.write('\n'.join(result_lines))

    # Done

    sysupgrade.set_upgrade_state('ds', 'fix_schema_syntax', True)


def sssd_update():
    sssdconfig = SSSDConfig.SSSDConfig()
    sssdconfig.import_config()
    # upgrade domain
    domain = sssdconfig.get_domain(str(api.env.domain))
    domain.set_option('ipa_server_mode', 'True')
    domain.set_option('ipa_server', api.env.host)
    sssdconfig.save_domain(domain)
    # check if service has ok_to_auth_as_delegate
    service = 'HTTP/{}'.format(api.env.host)
    result = api.Command.service_show(service, all=True)
    flag = result['result'].get('ipakrboktoauthasdelegate', False)
    if flag:
        logger.debug(
            "%s has ok_to_auth_as_delegate, allow Apache to access IFP",
            services
        )
    # enable and configure IFP plugin
    sssd_enable_ifp(sssdconfig, allow_httpd=flag)
    # clean stale files generated by sssd
    cleanup_kdcinfo()
    # write config and restart service
    sssdconfig.write(paths.SSSD_CONF)
    sssd = services.service('sssd', api)
    sssd.restart()


def update_ipa_httpd_service_conf(http):
    logger.info('[Updating HTTPD service IPA configuration]')
    http.update_httpd_service_ipa_conf()


def update_ipa_http_wsgi_conf(http):
    logger.info('[Updating HTTPD service IPA WSGI configuration]')
    http.update_httpd_wsgi_conf()


def update_http_keytab(http):
    logger.info('[Moving HTTPD service keytab to gssproxy]')
    if os.path.exists(paths.OLD_IPA_KEYTAB):
        # ensure proper SELinux context by using copy operation
        shutil.copy(paths.OLD_IPA_KEYTAB, http.keytab)
        try:
            os.remove(paths.OLD_IPA_KEYTAB)
        except OSError as e:
            logger.error(
                'Cannot remove file %s (%s). Please remove the file manually.',
                paths.OLD_IPA_KEYTAB, e
            )
    http.keytab_user.chown(http.keytab)
    tasks.restore_context(http.keytab)


def ds_enable_sidgen_extdom_plugins(ds):
    """For AD trust agents, make sure we enable sidgen and extdom plugins
    """
    logger.info('[Enable sidgen and extdom plugins by default]')

    if sysupgrade.get_upgrade_state('ds', 'enable_ds_sidgen_extdom_plugins'):
        logger.debug('sidgen and extdom plugins are enabled already')
        return False

    ds.add_sidgen_plugin(api.env.basedn)
    ds.add_extdom_plugin(api.env.basedn)
    sysupgrade.set_upgrade_state('ds', 'enable_ds_sidgen_extdom_plugins', True)
    return True


def ds_enable_graceperiod_plugin(ds):
    """Graceperiod is a newer DS plugin so needs to be enabled on upgrade"""
    if sysupgrade.get_upgrade_state('ds', 'enable_ds_graceperiod_plugin'):
        logger.debug('graceperiod is enabled already')
        return False

    ds.config_graceperiod_module()
    sysupgrade.set_upgrade_state('ds', 'enable_ds_graceperiod_plugin', True)
    return True


def ds_enable_krbprinc_mr_plugin(ds):
    """krbPrincipalMatch matching rule plugin needs to be enabled on upgrade"""
    if sysupgrade.get_upgrade_state('ds', 'enable_ds_krbprinc_mr_plugin'):
        logger.debug('krbPrincipalMatch plugin is enabled already')
        return False

    ds.config_krbprinc_mr_module()
    sysupgrade.set_upgrade_state('ds', 'enable_ds_krbprinc_mr_plugin', True)
    return True


def ca_upgrade_schema(ca):
    """Add missing Dogtag schema elements from the files freeipa-ng ships
    byte-identical below ``/usr/share/ipa/ng/dogtag`` (C-P1-7; never from
    the files of the Dogtag packages)."""
    logger.info('[Upgrading CA schema]')
    if not ca.is_configured():
        logger.info('CA is not configured')
        return False

    from ipaserver.ca import install as ca_install
    try:
        added = ca_install.install_schema(api.Backend.ldap2)
    except Exception as e:
        logger.error("%s", e)
        raise RuntimeError('CA schema upgrade failed.', 1)
    if added:
        logger.info('CA schema update complete')
        return True
    logger.info('CA schema update complete (no changes)')
    return False


def add_default_caacl(ca):
    logger.info('[Add default CA ACL]')

    if sysupgrade.get_upgrade_state('caacl', 'add_default_caacl'):
        logger.info('Default CA ACL already added')
        return

    if ca.is_configured():
        cainstance.ensure_default_caacl()

    sysupgrade.set_upgrade_state('caacl', 'add_default_caacl', True)


def setup_pkinit(krb):
    logger.info("[Setup PKINIT]")

    if not krbinstance.is_pkinit_enabled():
        krb.issue_selfsigned_pkinit_certs()

    aug = Augeas(flags=Augeas.NO_LOAD | Augeas.NO_MODL_AUTOLOAD,
                 loadpath=paths.USR_SHARE_IPA_DIR)
    try:
        aug.transform('IPAKrb5', paths.KRB5KDC_KDC_CONF)
        aug.load()

        path = '/files{}/realms/{}'.format(paths.KRB5KDC_KDC_CONF, krb.realm)
        modified = False

        value = 'FILE:{},{}'.format(paths.KDC_CERT, paths.KDC_KEY)
        expr = '{}[count(pkinit_identity)=1][pkinit_identity="{}"]'.format(
            path, value)
        if not aug.match(expr):
            aug.remove('{}/pkinit_identity'.format(path))
            aug.set('{}/pkinit_identity'.format(path), value)
            modified = True

        for value in  ['FILE:{}'.format(paths.KDC_CERT),
                       'FILE:{}'.format(paths.CACERT_PEM)]:
            expr = '{}/pkinit_anchors[.="{}"]'.format(path, value)
            if not aug.match(expr):
                aug.set('{}/pkinit_anchors[last()+1]'.format(path), value)
                modified = True

        value = 'FILE:{}'.format(paths.CA_BUNDLE_PEM)
        expr = '{}/pkinit_pool[.="{}"]'.format(path, value)
        if not aug.match(expr):
            aug.set('{}/pkinit_pool[last()+1]'.format(path), value)
            modified = True

        if modified:
            try:
                aug.save()
            except IOError:
                for error_path in aug.match('/augeas//error'):
                    logger.error('augeas: %s', aug.get(error_path))
                raise

            if krb.is_running():
                krb.stop()
            krb.start()
    finally:
        aug.close()


def setup_spake(krb):
    logger.info("[Setup SPAKE]")

    aug = Augeas(flags=Augeas.NO_LOAD | Augeas.NO_MODL_AUTOLOAD,
                 loadpath=paths.USR_SHARE_IPA_DIR)
    try:
        aug.transform("IPAKrb5", paths.KRB5KDC_KDC_CONF)
        aug.load()

        path = "/files{}/libdefaults/spake_preauth_kdc_challenge"
        path = path.format(paths.KRB5KDC_KDC_CONF)
        value = "edwards25519"
        if aug.match(path):
            return

        aug.remove(path)
        aug.set(path, value)
        try:
            aug.save()
        except IOError:
            for error_path in aug.match('/augeas//error'):
                logger.error('augeas: %s', aug.get(error_path))
                raise

        if krb.is_running():
            krb.stop()
            krb.start()
    finally:
        aug.close()


def enable_server_snippet():
    logger.info("[Enable server krb5.conf snippet]")
    template = os.path.join(
        paths.USR_SHARE_IPA_DIR,
        os.path.basename(paths.KRB5_FREEIPA_SERVER) + ".template"
    )
    shutil.copy(template, paths.KRB5_FREEIPA_SERVER)
    os.chmod(paths.KRB5_FREEIPA_SERVER, 0o644)

    tasks.restore_context(paths.KRB5_FREEIPA_SERVER)


def setup_kpasswd_server(krb):
    logger.info("[Setup kpasswd_server]")
    aug = Augeas(
        flags=Augeas.NO_LOAD | Augeas.NO_MODL_AUTOLOAD,
        loadpath=paths.USR_SHARE_IPA_DIR,
    )
    try:
        aug.transform("IPAKrb5", paths.KRB5_CONF)
        aug.load()

        kpass_srv_path = "/files{}/realms/{}/kpasswd_server"
        kpass_srv_path = kpass_srv_path.format(paths.KRB5_CONF, krb.realm)

        if aug.match(kpass_srv_path):
            return

        aug.set(kpass_srv_path, f"{krb.fqdn}:464")
        aug.save()

    finally:
        aug.close()


def ntpd_cleanup(fqdn, fstore):
    sstore = sysrestore.StateFile(paths.SYSRESTORE)
    timeconf.restore_forced_timeservices(sstore, 'ntpd')
    if sstore.has_state('ntp'):
        instance = services.service('ntpd', api)
        sstore.restore_state(instance.service_name, 'enabled')
        sstore.restore_state(instance.service_name, 'running')
        sstore.restore_state(instance.service_name, 'step-tickers')
        try:
            instance.disable()
            instance.stop()
        except Exception:
            logger.debug("Service ntpd was not disabled or stopped")

    for ntpd_file in [paths.NTP_CONF, paths.NTP_STEP_TICKERS,
                      paths.SYSCONFIG_NTPD]:
        try:
            fstore.restore_file(ntpd_file)
        except ValueError as e:
            logger.debug(e)

    try:
        api.Backend.ldap2.delete_entry(DN(('cn', 'NTP'), ('cn', fqdn),
                                       api.env.container_masters))
    except ipalib.errors.NotFound:
        logger.debug("NTP service entry was not found in LDAP.")

    ntp_role_instance = servroles.ServiceBasedRole(
         u"ntp_server_server",
         u"NTP server",
         component_services=['NTP']
    )

    updated_role_instances = tuple()
    for role_instance in servroles.role_instances:
        if role_instance is not ntp_role_instance:
            updated_role_instances += tuple([role_instance])

    servroles.role_instances = updated_role_instances
    sysupgrade.set_upgrade_state('ntpd', 'ntpd_cleaned', True)


def update_replica_config(db_suffix):
    dn = DN(
        ('cn', 'replica'), ('cn', db_suffix), ('cn', 'mapping tree'),
        ('cn', 'config')
    )
    try:
        entry = api.Backend.ldap2.get_entry(dn)
    except ipalib.errors.NotFound:
        return  # entry does not exist until a replica is installed

    for key, value in replication.REPLICA_FINAL_SETTINGS.items():
        entry[key] = value
    try:
        api.Backend.ldap2.update_entry(entry)
    except ipalib.errors.EmptyModlist:
        pass
    else:
        logger.info("Updated entry %s", dn)


def migrate_to_authselect():
    logger.info('[Migrating to authselect profile]')
    if sysupgrade.get_upgrade_state('authcfg', 'migrated_to_authselect'):
        logger.info("Already migrated to authselect profile")
        return

    statestore = sysrestore.StateFile(paths.IPA_CLIENT_SYSRESTORE)
    try:
        tasks.migrate_auth_configuration(statestore)
    except ipautil.CalledProcessError as e:
        raise RuntimeError(
            "Failed to migrate to authselect profile: %s" % e, 1)
    sysupgrade.set_upgrade_state('authcfg', 'migrated_to_authselect', True)


def add_systemd_user_hbac():
    logger.info('[Create systemd-user hbac service and rule]')
    rule = u'allow_systemd-user'
    service = u'systemd-user'
    try:
        api.Command.hbacsvc_add(
            service,
            description=u'pam_systemd and systemd user@.service'
        )
    except ipalib.errors.DuplicateEntry:
        logger.info('hbac service %s already exists', service)
        # Don't create hbac rule when hbacsvc already exists, so the rule
        # does not get re-created after it has been deleted by an admin.
        return
    else:
        logger.info('Created hbacsvc %s', service)

    try:
        api.Command.hbacrule_add(
            rule,
            description=(u'Allow pam_systemd to run user@.service to create '
                         'a system user session'),
            usercategory=u'all',
            hostcategory=u'all',
        )
    except ipalib.errors.DuplicateEntry:
        logger.info('hbac rule %s already exists', rule)
    else:
        api.Command.hbacrule_add_service(
            rule,
            hbacsvc=(service,)
        )
        logger.info('Created hbac rule %s with hbacsvc=%s', rule, service)


def add_admin_root_alias():
    """Make root principal an alias of admin

    Fix for CVE-2020-10747
    """
    rootprinc = "root@{}".format(api.env.realm)
    logger.info("[Add %s alias to admin account]", rootprinc)
    try:
        api.Command.user_add_principal("admin", rootprinc)
    except ipalib.errors.DuplicateEntry:
        results = api.Command.user_find(krbprincipalname=rootprinc)
        uid = results["result"][0]["uid"][0]
        logger.warning(
            "WARN: '%s' alias is assigned to user '%s'!", rootprinc, uid
        )
    except ipalib.errors.AlreadyContainsValueError:
        logger.info("Alias already exists")
    else:
        logger.info("Added '%s' alias to admin account", rootprinc)


def fix_permissions():
    """Fix permission of public accessible files and directories

    In case IPA was installed with restricted umask, some public files and
    directories may not be readable and accessible.

    See https://codeberg.org/freeipa/freeipa/issues/7594
    """
    candidates = [
        os.path.dirname(paths.GSSAPI_SESSION_KEY),
        paths.CA_BUNDLE_PEM,
        paths.KDC_CA_BUNDLE_PEM,
        paths.IPA_CA_CRT,
        paths.IPA_P11_KIT,
    ]
    for filename in candidates:
        try:
            s = os.stat(filename)
        except OSError as e:
            if e.errno != errno.ENOENT:
                raise
            continue
        mode = 0o755 if stat.S_ISDIR(s.st_mode) else 0o644
        if mode != stat.S_IMODE(s.st_mode):
            logger.debug("Fix permission of %s to %o", filename, mode)
            os.chmod(filename, mode)


def upgrade_bind(fstore):
    """Update BIND named DNS server instance
    """
    bind = bindinstance.BindInstance(fstore, api=api)
    bind.setup_templating(
        fqdn=api.env.host,
        realm_name=api.env.realm,
        domain_name=api.env.domain
    )

    # always executed
    add_ca_dns_records(bind)

    if not bindinstance.named_conf_exists():
        logger.info("DNS service is not configured")
        return False

    bind_switch_service(bind)

    # get rid of old states
    bind_old_states(bind)
    bind_old_upgrade_states()

    # only upgrade with drop-in is missing and /etc/resolv.conf is a link to
    # resolve1's stub resolver config file.
    has_resolved_ipa_conf = os.path.isfile(paths.SYSTEMD_RESOLVED_IPA_CONF)
    if not has_resolved_ipa_conf and detect_resolve1_resolv_conf():
        ip_addresses = installutils.resolve_ip_addresses_nss(
            api.env.host
        )
        bind.ip_addresses = ip_addresses
        bind.setup_resolv_conf()
        logger.info("Updated systemd-resolved configuration")

    # named may refuse to start with configuration that the installed BIND
    # no longer supports, so update it before named is started below
    bind_upgrade_configuration()

    if bind.is_configured() and not bind.is_running():
        # some upgrade steps may require bind running
        bind_started = True
        bind.start()
    else:
        bind_started = False

    # create or update autobind entry
    bind.setup_autobind()

    try:
        changed = bind.setup_named_conf(backup=True)
        if changed:
            logger.info("named.conf has been modified, restarting named")
        try:
            if bind.is_running():
                bind.restart()
        except ipautil.CalledProcessError as e:
            logger.error("Failed to restart %s: %s", bind.service_name, e)
    finally:
        if bind_started:
            bind.stop()

    return changed


def bind_switch_service(bind):
    """
    Mask either named or named-pkcs11, we need to run only one,
    running both can cause unexpected errors.
    """
    named_conflict_name = bind.named_conflict.systemd_name
    named_conflict_old = sysupgrade.get_upgrade_state('dns', 'conflict_named')

    # nothing changed
    if named_conflict_old and named_conflict_old == named_conflict_name:
        return False

    bind.switch_service()

    sysupgrade.set_upgrade_state('dns', 'conflict_named', named_conflict_name)
    return True


def bind_old_states(bind):
    """Remove old states
    """
    # no longer used states
    old_states = [
        "enabled",
        "running",
        "named-regular-enabled",
        "named-regular-running",
    ]
    for state in old_states:
        bind.delete_state(state)


def bind_old_upgrade_states():
    """Remove old upgrade states
    """
    named_conf_states = (
        # old states before 4.8.7
        "gssapi_updated",
        "pid-file_updated",
        "dnssec-enabled_remove",
        "bindkey-file_removed",
        "managed-keys-directory_updated",
        "root_key_updated",
        "forward_policy_conflict_with_empty_zones_handled",
        "add_server_id",
        "add_crypto_policy",
    )
    dns_states = (
        "regular_named_masked",
        "dyndb_ipa_workdir_perm"
    )
    for state in named_conf_states:
        sysupgrade.remove_upgrade_state("named.conf", state)
    for state in dns_states:
        sysupgrade.remove_upgrade_state("dns", state)


def bind_upgrade_configuration():
    """Update the named configuration for the installed BIND version

    setup_named_conf() only creates some configuration files when they are
    missing, so files created by older IPA versions, or while an older BIND
    was installed, may contain configuration that the installed BIND
    rejects. Must run before named is started.

    :returns: True if any file was modified, else False
    """
    named_version = bindinstance.get_named_version()
    if named_version is None:
        # BIND is not installed on servers without the DNS role
        return False

    modified = False

    # BIND 9.20 removed the delegation-only logging category and named
    # refuses to start when it is configured. If ipa-logging-ext.conf is
    # missing, setup_named_conf() creates it from the template.
    if (
        named_version >= tasks.parse_ipa_version("9.20")
        and os.path.exists(paths.NAMED_LOGGING_OPTIONS_CONF)
    ):
        with open(paths.NAMED_LOGGING_OPTIONS_CONF) as f:
            old_txt = f.read()
        txt = re.sub(
            r'^[ \t]*category\s+"?delegation-only"?\s*\{[^}]*\}\s*;[ \t]*\n?',
            "", old_txt, flags=re.MULTILINE
        )
        if txt != old_txt:
            # rewrite in place to keep owner, mode and SELinux context
            with open(paths.NAMED_LOGGING_OPTIONS_CONF, "w") as f:
                f.write(txt)
            logger.info("Removed delegation-only logging category from %s",
                        paths.NAMED_LOGGING_OPTIONS_CONF)
            modified = True

    return modified


def set_default_grace_time():
    dn = DN(
        ('cn', 'global_policy'), ('cn', api.env.realm),
        ('cn', 'kerberos'), api.env.basedn
    )
    entry = api.Backend.ldap2.get_entry(dn)
    for (a,_v) in entry.items():
        if a.lower() == 'passwordgracelimit':
            return

    entry['objectclass'].append('ipapwdpolicy')
    entry['passwordgracelimit'] = -1
    api.Backend.ldap2.update_entry(entry)


def upgrade_configuration(options=None):
    """
    Execute configuration upgrade of the IPA services

    :param options: ``ipa-server-upgrade`` options (``dogtag_timezone``)
    """

    logger.debug('IPA version %s', version.VENDOR_VERSION)

    fstore = sysrestore.FileStore(paths.SYSRESTORE)
    sstore = sysrestore.StateFile(paths.SYSRESTORE)

    if not sstore.has_state('installation'):
        if is_ipa_configured():
            sstore.backup_state('installation', 'complete', True)
        else:
            sstore.backup_state('installation', 'complete', False)

    fqdn = api.env.host

    # Ok, we are an IPA server, do the additional tests
    ds = dsinstance.DsInstance(realm_name=api.env.realm)

    # start DS, the CA steps need a running DS
    ds_running = ds.is_running()
    if not ds_running:
        ds.start(ds.serverid)

    if not sysupgrade.get_upgrade_state('ntpd', 'ntpd_cleaned'):
        ntpd_cleanup(fqdn, fstore)

    if tasks.configure_pkcs11_modules(fstore):
        print("Disabled p11-kit-proxy")

    check_certs()
    fix_permissions()

    auto_redirect = find_autoredirect(fqdn)
    sub_dict = dict(
        REALM=api.env.realm,
        FQDN=fqdn,
        AUTOREDIR='' if auto_redirect else '#',
        CRL_PUBLISH_PATH=paths.PKI_CA_PUBLISH_DIR,
        WSGI_PREFIX_DIR=paths.WSGI_PREFIX_DIR,
        WSGI_PROCESSES=constants.WSGI_PROCESSES,
        GSSAPI_SESSION_KEY=paths.GSSAPI_SESSION_KEY,
        FONTS_DIR=paths.FONTS_DIR,
        FONTS_OPENSANS_DIR=paths.FONTS_OPENSANS_DIR,
        FONTS_FONTAWESOME_DIR=paths.FONTS_FONTAWESOME_DIR,
        IPA_CCACHES=paths.IPA_CCACHES,
        IPA_CUSTODIA_SOCKET=paths.IPA_CUSTODIA_SOCKET,
        KDCPROXY_CONFIG=paths.KDCPROXY_CONFIG,
        DOMAIN=api.env.domain,
    )

    subject_base = find_subject_base()
    if subject_base:
        sub_dict['ISSUER_DN'] = 'CN=Certificate Authority,' + subject_base

    ca, kra = ca_kra_instances()

    # migration-only: a Dogtag CA that awaits its conversion
    from ipaserver.ca import migrate
    dogtag_pending = migrate.dogtag_ca_pending()
    ca_running = ca.is_running() or (dogtag_pending and dogtag_ca_running())

    ds_dirname = dsinstance.config_dirname(ds.serverid)

    upgrade_file(sub_dict, paths.HTTPD_IPA_CONF,
                 os.path.join(paths.USR_SHARE_IPA_DIR,
                              "ipa.conf.template"))
    upgrade_file(sub_dict, paths.HTTPD_IPA_REWRITE_CONF,
                 os.path.join(paths.USR_SHARE_IPA_DIR,
                              "ipa-rewrite.conf.template"))
    upgrade_file(sub_dict, paths.HTTPD_IPA_KDCPROXY_CONF,
                 os.path.join(paths.USR_SHARE_IPA_DIR,
                              "ipa-kdc-proxy.conf.template"))
    if subject_base:
        upgrade_file(
            sub_dict,
            os.path.join(ds_dirname, "certmap.conf"),
            os.path.join(paths.USR_SHARE_IPA_DIR, "certmap.conf.template")
        )

    # The LDAP data updates switch the Kerberos uniqueness check to the
    # krbPrincipalMatch rule (10-uniqueness.update). Until its plugin is
    # loaded every new principal is refused, and the conversion creates
    # ipa-ca/<fqdn>: servers upgraded from 4.13.1 failed exactly there.
    if dogtag_pending:
        ds.fqdn = fqdn
        ds.realm = api.env.realm
        ds.suffix = ipautil.realm_to_suffix(api.env.realm)
        if ds_enable_krbprinc_mr_plugin(ds):
            ds.restart(ds.serverid)

    # The first CA step: convert a Dogtag CA in place (D-INT-16). It runs
    # after the LDAP data updates and before every native CA step.
    if dogtag_pending and ca_convert_dogtag(fstore, sstore, options):
        # the conversion rewrote the sysrestore state (module pki-tomcatd
        # became ipa-ca); the instances read it when they are created
        ca, kra = ca_kra_instances()

    ca_configure_httpd(ca)

    certmonger_service = services.knownservices.certmonger
    if ca.is_configured() and not certmonger_service.is_running():
        certmonger_service.start()

    update_dbmodules(api.env.realm)
    uninstall_ipa_kpasswd()
    uninstall_ipa_memcached()

    removed_sysconfig_file = paths.SYSCONFIG_HTTPD
    if fstore.has_file(removed_sysconfig_file):
        logger.info('Restoring %s as it is no longer required',
                    removed_sysconfig_file)
        fstore.restore_file(removed_sysconfig_file)

    http = httpinstance.HTTPInstance(fstore)
    http.fqdn = fqdn
    http.realm = api.env.realm
    http.suffix = ipautil.realm_to_suffix(api.env.realm)
    http.configure_selinux_for_httpd()
    http.set_mod_ssl_protocol()

    http.configure_certmonger_renewal_guard()

    http.enable_and_start_oddjobd()

    ds.configure_systemd_ipa_env()

    update_replica_config(ipautil.realm_to_suffix(api.env.realm))
    if ca.is_configured():
        update_replica_config(DN(('o', 'ipaca')))

    ds.stop(ds.serverid)
    fix_schema_file_syntax()
    ds.start(ds.serverid)

    ds.fqdn = fqdn
    ds.realm = api.env.realm
    ds.suffix = ipautil.realm_to_suffix(api.env.realm)

    if any([
        ds_enable_sidgen_extdom_plugins(ds),
        ds_enable_graceperiod_plugin(ds),
        ds_enable_krbprinc_mr_plugin(ds),
    ]):
        ds.restart(ds.serverid)

    set_default_grace_time()

    if not http.is_kdcproxy_configured():
        logger.info('[Enabling KDC Proxy]')
        http.create_kdcproxy_conf()
        http.enable_kdcproxy()

    http.stop()
    update_ipa_httpd_service_conf(http)
    update_ipa_http_wsgi_conf(http)
    update_http_keytab(http)
    http.configure_gssproxy()
    http.start()

    # the native CA is served by httpd; several CA steps below use it
    if ca.is_configured() and not ca.is_running():
        ca.start()

    simple_service_list = (
        (otpdinstance.OtpdInstance(), 'OTPD'),
    )

    for svc, ldap_name in simple_service_list:
        try:
            if not svc.is_configured():
                svc.create_instance(ldap_name, fqdn,
                                    ipautil.realm_to_suffix(api.env.realm),
                                    realm=api.env.realm)
        except ipalib.errors.DuplicateEntry:
            pass

    # install DNSKeySync service only if DNS is configured on server
    if bindinstance.named_conf_exists():
        dnskeysyncd = dnskeysyncinstance.DNSKeySyncInstance(fstore)
        if not dnskeysyncd.is_configured():
            dnskeysyncd.create_instance(fqdn, api.env.realm)
            dnskeysyncd.start_dnskeysyncd()
        else:
            if dnssec_set_openssl_provider(dnskeysyncd):
                dnskeysyncd.start_dnskeysyncd()
        dnskeysyncd.set_dyndb_ldap_workdir_permissions()

    cleanup_kdc(fstore)
    cleanup_adtrust(fstore)
    upgrade_adtrust_config()

    upgrade_bind(fstore)

    custodia = custodiainstance.CustodiaInstance(api.env.host, api.env.realm)
    custodia.upgrade_instance()

    # Don't include schema upgrades in restart consideration, see
    # https://codeberg.org/freeipa/freeipa/issues/9204
    ca_upgrade_schema(ca)
    ca_ensure_indexes(ca)

    certificate_renewal_update(ca, kra, ds, http)

    ca_import_included_profiles(ca)
    add_default_caacl(ca)

    if ca.is_configured():
        cainstance.ensure_ipa_authority_entry()
        ca_setup_acme(ca)
        ca_mark_ng_server(ca, kra)
        ca_ensure_ca_server_member(ca)
        ca_record_ca_certificate(ca)

    migrate_to_authselect()
    add_systemd_user_hbac()
    add_admin_root_alias()

    sssd_update()

    krb = krbinstance.KrbInstance(fstore)
    krb.fqdn = fqdn
    krb.realm = api.env.realm
    krb.suffix = ipautil.realm_to_suffix(krb.realm)
    krb.subject_base = subject_base
    krb.sub_dict = dict(FQDN=krb.fqdn,
                        SUFFIX=krb.suffix,
                        DOMAIN=api.env.domain,
                        HOST=api.env.host,
                        SERVER_ID=ipaldap.realm_to_serverid(krb.realm),
                        REALM=krb.realm,
                        KRB5KDC_KADM5_ACL=paths.KRB5KDC_KADM5_ACL,
                        DICT_WORDS=paths.DICT_WORDS,
                        KRB5KDC_KADM5_KEYTAB=paths.KRB5KDC_KADM5_KEYTAB,
                        KDC_CERT=paths.KDC_CERT,
                        KDC_KEY=paths.KDC_KEY,
                        CACERT_PEM=paths.CACERT_PEM,
                        KDC_CA_BUNDLE_PEM=paths.KDC_CA_BUNDLE_PEM,
                        CA_BUNDLE_PEM=paths.CA_BUNDLE_PEM)
    krb.add_anonymous_principal()
    setup_spake(krb)
    setup_pkinit(krb)
    enable_server_snippet()
    setup_kpasswd_server(krb)

    if KRB5_BUILD_VERSION >= parse_version('1.20'):
        krb.pac_tkt_sign_support_enable()

    # Must be executed after certificate_renewal_update
    # (see function docstring for details)
    http_certificate_ensure_ipa_ca_dnsname(http)

    # Convert configuredService to either enabledService or hiddenService
    # depending on the state of the server role.  This is to fix situations
    # when deployment has happened before introduction of hidden replicas
    # as those services will stay as configuredService and will not get
    # started after upgrade, rendering the system non-functioning
    service.sync_services_state(fqdn)

    # ipa-ca needs LDAP to become ready: restore its state while the
    # directory server still runs, and stop the directory server last
    # (T4R3-F1)
    restore_ca_state(ca, ca_running)

    if not ds_running:
        ds.stop(ds.serverid)


def restore_ca_state(ca, ca_running):
    """Leave ipa-ca in the state it had before the upgrade.

    A CA that ran is restarted, not only started when it is stopped: it
    kept running while the upgrade stopped and started the directory
    server, and its background jobs (CRL, LWCA key sync, ACME
    maintenance) failed with "LDAP server unavailable" and back off. The
    restart resets them, as the restart of pki-tomcatd did for the Dogtag
    CA, so a healthcheck right after the upgrade or the conversion is
    clean (T4R2-F2). The restart waits until the CA is ready, as the
    start does, so it must run while the directory server is up.

    A CA that did not run (the upgrade started it for its CA steps) is
    stopped unconditionally: ``ca.is_running()`` waits up to
    ``startup_timeout`` for a CA that is still starting, and stopping an
    inactive unit does nothing (T4R3-F1). ``ipactl start`` then starts
    it after the directory server, with fresh worker jobs.
    """
    if not ca.is_configured():
        return
    if ca_running:
        logger.info('[Restarting ipa-ca after the directory server upgrade]')
        # systemctl restart starts a stopped unit as well
        ca.restart()
    else:
        ca.stop()


def upgrade_check(options):
    try:
        installutils.check_server_configuration()
        tasks.check_ipv6_stack_enabled()
    except RuntimeError as e:
        logger.error("%s", e)
        sys.exit(1)

    if not options.skip_version_check:
        # check IPA version and data version
        try:
            installutils.check_version()
        except (installutils.UpgradePlatformError,
                installutils.UpgradeDataNewerVersionError) as e:
            raise RuntimeError(
                'Unable to execute IPA upgrade: %s' % e, 1)
        except installutils.UpgradeMissingVersionError as e:
            logger.info("Missing version: %s", e)
        except installutils.UpgradeVersionError:
            # Ignore other errors
            pass
    else:
        logger.info("Skipping version check")
        logger.warning("Upgrade without version check may break your system")


@contextmanager
def empty_ccache():
    # Create temporary directory and use it as a DIR: ccache collection
    # instead of whatever is a default in /etc/krb5.conf
    #
    # In Fedora 28 KCM: became a default credentials cache collection
    # but if KCM daemon (part of SSSD) is not running, libkrb5 will fail
    # to initialize. This causes kadmin.local to fail.
    # Since we are in upgrade, we cannot kinit anyway (KDC is offline).
    # Bug https://bugzilla.redhat.com/show_bug.cgi?id=1558818
    kpath_dir = tempfile.mkdtemp(prefix="upgrade_ccaches",
                                 dir=paths.IPA_CCACHES)
    kpath = "DIR:{}".format(kpath_dir)
    old_path = os.environ.get('KRB5CCNAME')
    try:
        os.environ['KRB5CCNAME'] = kpath
        yield
    finally:
        if old_path:
            os.environ['KRB5CCNAME'] = old_path
        else:
            os.environ.pop('KRB5CCNAME', None)
        shutil.rmtree(kpath_dir)


def upgrade(options=None):
    realm = api.env.realm
    schema_files = [os.path.join(paths.USR_SHARE_IPA_DIR, f) for f
                    in dsinstance.ALL_SCHEMA_FILES]

    schema_files.extend(dsinstance.get_all_external_schema_files(
                        paths.EXTERNAL_SCHEMA_DIR))
    data_upgrade = IPAUpgrade(realm, schema_files=schema_files)

    try:
        data_upgrade.create_instance()
    except BadSyntax:
        raise RuntimeError(
            'Bad syntax detected in upgrade file(s).', 1)
    except RuntimeError:
        raise RuntimeError('IPA upgrade failed.', 1)
    else:
        if data_upgrade.modified:
            logger.info('Update complete')
        else:
            logger.info('Update complete, no data were modified')

    print('Upgrading IPA services')
    logger.info('Upgrading the configuration of the IPA services')
    with empty_ccache():
        upgrade_configuration(options)
    logger.info('The IPA services were upgraded')

    # store new data version after upgrade
    installutils.store_version()
