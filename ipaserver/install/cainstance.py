# Authors: Rob Crittenden <rcritten@redhat.com>
#          Ade Lee <alee@redhat.com>
#          Andrew Wnuk <awnuk@redhat.com>
#
# Copyright (C) 2009  Red Hat
# see file 'COPYING' for use and warranty information
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#

"""Installer of the IPA certificate authority.

freeipa-ng runs the native CA ``ipaserver.ca`` (requests in the mod_wsgi
daemon ``ipa-ca`` of httpd, scheduled jobs in ``ipa-ca.service``). This
module orchestrates the idempotent primitives of ``ipaserver.ca.install``
(``doc/ng/ca-design.md`` 19.4) for the first CA of a realm, CA replicas of
native or Dogtag (4.13) masters and the external CA two-step install, and
keeps the module interface other code uses (``doc/ng/integration-plan.md``
3.5): renewal master and CRL generation master helpers, certmonger
tracking (:func:`ca_tracking_requests`), the ``cn=ca_renewal`` and
``o=ipaca`` people helpers of the renewal scripts and the IPA profile and
CA entry helpers of ``ipa-server-upgrade``.

Local state:

* ``/etc/ipa/ca/ipa-ca.conf`` (``paths.IPA_CA_CONF``), written only by
  ``ipaserver.ca.install.write_config``; its existence means "a native CA
  is installed here" (:func:`is_ca_installed_locally`);
* the key token ``/var/lib/ipa/ca/alias`` with ``password.conf`` (or an
  HSM, ``[token] type = pkcs11``), the ``ipa-ca/<fqdn>`` keytab and
  Custodia KEM keys below ``/var/lib/ipa/ca``;
* sysrestore module ``ipa-ca`` (``installed``, ``enabled``,
  ``external_ca_step``).
"""

import grp
import logging
import os
import pwd
import shutil
import sys
import syslog
import tempfile
import time
import zoneinfo
from configparser import RawConfigParser

import dbus
from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization
from urllib3.util import ssl_match_hostname

from ipalib import api
from ipalib import x509
from ipalib import errors
import ipalib.constants
from ipalib.install import certmonger
from ipaplatform import services
from ipaplatform.constants import constants as platform_constants
from ipaplatform.paths import paths
from ipaplatform.tasks import tasks

from ipapython import dogtag
from ipapython import ipautil
from ipapython.certdb import get_ca_nickname
from ipapython.dn import DN
from ipaserver import masters
from ipaserver.ca import constants as ca_constants
from ipaserver.secrets.kem import IPAKEMKeys

from ipaserver.install import installutils
from ipaserver.install import replication
from ipaserver.install import service
from ipaserver.install import sysupgrade
from ipaserver.install.dogtaginstance import INTERNAL_TOKEN, PKIIniLoader
from ipaserver.masters import (
    CONFIGURED_SERVICE, ENABLED_SERVICE, HIDDEN_SERVICE,
    CA_RENEWAL_MASTER, CRL_GENERATION_MASTER, NG_CA)

logger = logging.getLogger(__name__)

#: systemd unit and sysrestore module of the native CA
SERVICE_NAME = ca_constants.IPA_CA_SERVICE_NAME

ACME_AGENT_GROUP = 'Enterprise ACME Administrators'

PROFILES_DN = DN(('ou', 'certificateProfiles'), ('ou', 'ca'), ('o', 'ipaca'))

#: environment variable naming the time zone of the stored Dogtag dates
#: (``[global] dogtag_timezone``) when it differs from the host zone
TIMEZONE_ENV = 'IPA_NG_DOGTAG_TIMEZONE'

#: certmonger pre-save command of the CA system certificates
STOP_IPACA = 'stop_ipaca'

#: sysrestore key: '1' between external CA step 1 and step 2
EXTERNAL_CA_STEP = 'external_ca_step'

#: sysupgrade section of the native CA
SYSUPGRADE_SECTION = 'ng_ca'

#: keys and certificates of /root/cacert.p12 (DL 3.1 #15)
CA_BACKUP_NICKNAMES = (
    ca_constants.CA_SIGNING_NICKNAME,
    ca_constants.OCSP_SIGNING_NICKNAME,
    ca_constants.SUBSYSTEM_NICKNAME,
    ca_constants.CA_AUDIT_SIGNING_NICKNAME,
)

# migration-only: the Tomcat certificate of a converted Dogtag server; the
# native CA neither creates nor tracks it (D-CA-10)
DOGTAG_SERVER_CERT_NICKNAME = 'Server-Cert cert-pki-ca'

#: zone of the host (``_host_timezone``)
_LOCALTIME = '/etc/localtime'

#: signature algorithm OID of a CA certificate -> issuance algorithm of a
#: CA replica (4.x replicas sign with the algorithm of the CA certificate)
_SIGNATURE_ALGORITHMS = {
    '1.2.840.113549.1.1.11': 'SHA256withRSA',
    '1.2.840.113549.1.1.12': 'SHA384withRSA',
    '1.2.840.113549.1.1.13': 'SHA512withRSA',
    '1.2.840.10045.4.3.2': 'SHA256withEC',
    '1.2.840.10045.4.3.3': 'SHA384withEC',
    '1.2.840.10045.4.3.4': 'SHA512withEC',
}

#: certmonger CA names and the arguments of the renewal helper
RENEWAL_HELPERS = (
    (ipalib.constants.RENEWAL_CA_NAME, ''),
    (ipalib.constants.RENEWAL_REUSE_CA_NAME, ' --reuse-existing'),
    (ipalib.constants.RENEWAL_SELFSIGNED_CA_NAME, ' --force-self-signed'),
)

PHASE_IN_MESSAGE = """\
The topology still contains Dogtag CA servers: {peers}.
The CA and KRA services of {fqdn} are hidden, so 4.x servers do not route
certificate or vault requests to them and the ipa-ca DNS records do not
list them. Validate this server, then make it visible with

    ipa server-state {fqdn} --state=enabled

After unhiding, never run ipa-ca-install or ipa-kra-install on a 4.x
server again: further CA and KRA replicas must be freeipa-ng servers."""


class InconsistentCRLGenConfigException(Exception):
    pass


# ---------------------------------------------------------------------------
# local CA state
# ---------------------------------------------------------------------------

def get_crl_files(path=None):
    """
    Traverse the CRL files in default CRL publish directory or in chosen
    target directory.

    @param path Custom target directory
    """
    if path is None:
        path = paths.PKI_CA_PUBLISH_DIR

    if not os.path.exists(path):
        return

    files = os.listdir(path)
    for f in files:
        if f == "MasterCRL.bin":
            yield os.path.join(path, f)
        elif f.endswith(".der"):
            yield os.path.join(path, f)


def is_step_one_done():
    """Determine if step one of an external CA install is done
    (sysrestore ``ipa-ca``/``external_ca_step``)."""
    from ipalib.install import sysrestore
    sstore = sysrestore.StateFile(paths.SYSRESTORE)
    return sstore.get_state(SERVICE_NAME, EXTERNAL_CA_STEP) == '1'


def is_ca_installed_locally():
    """Check if the CA is installed locally (``ipa-ca.conf`` exists)
    :return:True/False
    """
    return os.path.exists(paths.IPA_CA_CONF)


def lookup_ldap_backend(api):
    """Look up the LDAP backend database value and return it"""
    dn = DN("cn=config,cn=ldbm database,cn=plugins,cn=config")
    try:
        entry = api.Backend.ldap2.get_entry(dn)
    except errors.NotFound:
        ldap_backend = 'bdb'
    else:
        ldap_backend = entry.get('nsslapd-backend-implement', ['bdb'])[0]
    return ldap_backend


class TokenSettings:
    """``[token]`` of ``ipa-ca.conf``."""

    __slots__ = ('type', 'token_name', 'module')

    def __init__(self, type='nss', token_name=INTERNAL_TOKEN, module=''):
        self.type = type
        self.token_name = token_name
        self.module = module

    @property
    def hsm(self):
        return self.type == 'pkcs11'


def token_settings(path=None):
    """Return the :class:`TokenSettings` of ``ipa-ca.conf`` or None when
    the CA is not installed locally.

    The file is read without validating the other sections, so a damaged
    configuration still reports its token (healthcheck, uninstall).
    """
    path = path or paths.IPA_CA_CONF
    parser = RawConfigParser()
    try:
        with open(path) as f:
            parser.read_file(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        logger.debug("Cannot read %s: %s", path, e)
        return None
    if not parser.has_section('token'):
        return TokenSettings()
    kind = parser.get('token', 'type', fallback='nss').strip() or 'nss'
    name = parser.get('token', 'token_name',
                      fallback=INTERNAL_TOKEN).strip() or INTERNAL_TOKEN
    module = parser.get('token', 'module', fallback='').strip()
    return TokenSettings(kind, name, module)


def read_password_conf(path=None):
    """Return ``{entry: PIN}`` of the CA token ``password.conf``
    (``internal=<pin>``, ``hardware-<token>=<pin>``).

    :raises OSError: when the file cannot be read
    """
    path = path or paths.IPA_CA_PASSWORD_CONF
    entries = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#') or '=' not in line:
                continue
            name, pin = line.split('=', 1)
            entries[name.strip()] = pin.strip()
    return entries


def token_pin(token_name=None, path=None):
    """PIN of the NSS softoken or of HSM token *token_name*, or None.

    :raises OSError: when ``password.conf`` cannot be read
    """
    if token_name in (None, INTERNAL_TOKEN):
        key = INTERNAL_TOKEN
    else:
        key = 'hardware-' + token_name
    return read_password_conf(path).get(key)


def load_ca_config():
    """Load and validate ``ipa-ca.conf``."""
    from ipaserver.ca import config as ca_config
    return ca_config.load_config(paths.IPA_CA_CONF)


def ca_runtime(config=None):
    """Return a :class:`ipaserver.ca.runtime.Runtime` of the local CA.

    The caller closes it (``with ca_runtime() as runtime:``). Running as
    root it binds to the local 389-ds through the LDAPI root autobind.
    """
    from ipaserver.ca.runtime import Runtime
    return Runtime(config if config is not None else load_ca_config())


def _ipaca_ids():
    """``(uid, gid)`` of the ipaca account.

    :raises RuntimeError: when the account does not exist
    """
    user = platform_constants.IPA_CA_USER
    group = platform_constants.IPA_CA_GROUP
    try:
        return pwd.getpwnam(str(user)).pw_uid, grp.getgrnam(str(group)).gr_gid
    except KeyError:
        raise RuntimeError(
            "The system account {} of the CA does not exist (it is created "
            "by systemd-sysusers from the ipa-server package)".format(user))


def _chown_ipaca(path, mode):
    uid, gid = _ipaca_ids()
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def _host_timezone():
    """IANA name of the host time zone (``TZ``, ``/etc/localtime``) or
    None when it cannot be determined."""
    candidates = []
    tz = os.environ.get('TZ', '').lstrip(':')
    if tz:
        candidates.append(tz)
    try:
        target = os.readlink(_LOCALTIME)
    except OSError:
        target = None
    if target:
        marker = 'zoneinfo/'
        index = target.find(marker)
        if index >= 0:
            candidates.append(target[index + len(marker):])
    for name in candidates:
        try:
            zoneinfo.ZoneInfo(name)
        except (zoneinfo.ZoneInfoNotFoundError, ValueError):
            continue
        return name
    return None


def _explicit_timezone():
    """Time zone given by the operator (:data:`TIMEZONE_ENV`) or None.

    :raises RuntimeError: for a name that is not an IANA zone
    """
    name = os.environ.get(TIMEZONE_ENV, '').strip()
    if not name:
        return None
    try:
        zoneinfo.ZoneInfo(name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        raise RuntimeError(
            "{}={} is not an IANA time zone name".format(TIMEZONE_ENV, name))
    return name


def choose_dogtag_timezone(detected, host_zone, explicit=None):
    """Decide ``[global] dogtag_timezone`` (R-T1, ca-design 19.4).

    :param detected: zone of the stored certificate records (None: no
        records)
    :param host_zone: IANA zone of this host (None: unknown)
    :param explicit: zone given by the operator
    :raises RuntimeError: when the stored dates use another zone than the
        host and no zone was given explicitly
    """
    if explicit:
        if detected and detected != explicit:
            logger.warning(
                "The stored certificate dates match the time zone %s, "
                "%s=%s is used as requested", detected, TIMEZONE_ENV,
                explicit)
        return explicit
    if detected is None:
        return host_zone or 'UTC'
    if host_zone is None or detected == host_zone:
        return detected
    raise RuntimeError(
        "The certificate records of the CA were written in the time zone "
        "{detected}, but this server uses {host}. Run the installation "
        "again with {env}={detected} in the environment (the native CA "
        "then stores dates like the existing CA servers), or set the "
        "system time zone to {detected}.".format(
            detected=detected, host=host_zone, env=TIMEZONE_ENV))


# ---------------------------------------------------------------------------
# certmonger
# ---------------------------------------------------------------------------

def ca_tracking_requests(token_name=None):
    """Return the certmonger tracking requests of a CA server.

    The rows 1-5 of the tracking table (integration plan 3.4): the CA
    system certificates in the CA token and the IPA RA certificate. Each
    row is a dict of :func:`ipalib.install.certmonger.start_tracking`
    keyword arguments. ``Server-Cert cert-pki-ca`` and lightweight CA
    certificates are not tracked (D-CA-10, D-CA-17).

    :param token_name: HSM token name; None reads ``ipa-ca.conf`` (the
        NSS softoken when the CA is not installed)
    """
    if token_name is None:
        settings = token_settings()
        if settings is not None and settings.hsm:
            token_name = settings.token_name
        else:
            token_name = INTERNAL_TOKEN
    hsm = token_name != INTERNAL_TOKEN
    try:
        pin = token_pin(token_name)
    except OSError as e:
        logger.debug("Cannot read the CA token PIN: %s", e)
        pin = None
    nss_user = str(platform_constants.IPA_CA_USER) if hsm else None
    requests = []
    for nickname, profile in CAInstance.tracking_reqs.items():
        requests.append(dict(
            certpath=paths.IPA_CA_TOKEN_DIR,
            ca=ipalib.constants.RENEWAL_CA_NAME,
            nickname=nickname,
            token_name=token_name,
            pin=pin,
            pre_command=STOP_IPACA,
            post_command='renew_ca_cert "%s"' % nickname,
            profile=profile,
            storage='NSSDB',
            nss_user=nss_user,
        ))
    requests.append(dict(
        certpath=(paths.RA_AGENT_PEM, paths.RA_AGENT_KEY),
        ca=ipalib.constants.RENEWAL_CA_NAME,
        profile=ipalib.constants.RA_AGENT_PROFILE,
        pre_command='renew_ra_cert_pre',
        post_command='renew_ra_cert',
        storage='FILE',
    ))
    return requests


def _certmonger_interface():
    cmonger = services.knownservices.certmonger
    if not services.knownservices.dbus.is_running():
        # some platforms protect dbus with RefuseManualStart=True
        services.knownservices.dbus.start()
    cmonger.start()
    bus = dbus.SystemBus()
    obj = bus.get_object('org.fedorahosted.certmonger',
                         '/org/fedorahosted/certmonger')
    return bus, dbus.Interface(obj, 'org.fedorahosted.certmonger')


def configure_certmonger_renewal_helpers():
    """Register the certmonger CAs of the CA system certificates.

    ``dogtag-ipa-ca-renew-agent`` (``-reuse``, ``-selfsigned``) run the
    native renewal helper ``paths.IPA_CA_RENEW_AGENT_SUBMIT``; existing
    CAs that still point to another helper (Dogtag servers, older
    installations) are switched to it (D-INT-3).

    :returns: the names of the CAs that were added or changed
    """
    services.knownservices.certmonger.enable()
    bus, iface = _certmonger_interface()
    helper = paths.IPA_CA_RENEW_AGENT_SUBMIT
    changed = []
    for name, args in RENEWAL_HELPERS:
        command = helper + args
        path = iface.find_ca_by_nickname(name)
        if not path:
            iface.add_known_ca(
                name,
                command,
                dbus.Array([], dbus.Signature('s')),
                # the helper may wait for the renewal master
                timeout=ipalib.constants.CA_DBUS_TIMEOUT)
            changed.append(name)
            continue
        ca_obj = bus.get_object('org.fedorahosted.certmonger', path)
        props = dbus.Interface(ca_obj, 'org.freedesktop.DBus.Properties')
        current = props.Get('org.fedorahosted.certmonger.ca',
                            'external-helper')
        if str(current) != command:
            props.Set('org.fedorahosted.certmonger.ca', 'external-helper',
                      command, timeout=ipalib.constants.CA_DBUS_TIMEOUT)
            changed.append(name)
    sysupgrade.set_upgrade_state(SYSUPGRADE_SECTION, 'renewal_helpers',
                                 helper)
    if changed:
        logger.debug("certmonger CAs configured: %s", ', '.join(changed))
    return changed


def remove_certmonger_renewal_helpers():
    """Remove the certmonger CAs of :func:`configure_certmonger_renewal_
    helpers` (CA uninstall)."""
    _bus, iface = _certmonger_interface()
    removed = []
    for name, _args in RENEWAL_HELPERS:
        path = iface.find_ca_by_nickname(name)
        if path:
            iface.remove_known_ca(path)
            removed.append(name)
    return removed


# ---------------------------------------------------------------------------
# hidden phase-in (D-INT-8)
# ---------------------------------------------------------------------------

def dogtag_ca_peers(conn=None, api=api):
    """Return the CA servers without ``ngCA`` other than this host."""
    own = api.env.host.lower()
    return [fqdn for fqdn in masters.find_dogtag_ca_servers(conn=conn,
                                                            api=api)
            if fqdn != own]


def ng_phase_in_hidden(conn=None, api=api):
    """True when ng CA and KRA installations must stay hidden.

    That is the case while the topology contains a CA server without the
    ``ngCA`` marker (a Dogtag peer, D-INT-8): hidden services receive no
    RA or clone traffic from 4.x servers and are not in the ``ipa-ca``
    DNS records. This host does not count.
    """
    return bool(dogtag_ca_peers(conn=conn, api=api))


def apply_ng_phase_in(fqdn, conn=None, api=api):
    """Hide the ng CA and KRA service entries of *fqdn* while Dogtag CA
    servers exist and print the unhide command and the 4.x freeze rule.

    Run after the services of the new server were enabled
    (``service.enable_services``), before the DNS records are updated.
    Only entries that carry ``ngCA`` are changed.

    :returns: the hidden service names (empty: no Dogtag peer)
    """
    if conn is None:
        conn = api.Backend.ldap2
    peers = dogtag_ca_peers(conn=conn, api=api)
    peers = [p for p in peers if p != fqdn.lower()]
    if not peers:
        return []
    states = {CONFIGURED_SERVICE.lower(), ENABLED_SERVICE.lower(),
              HIDDEN_SERVICE.lower()}
    hidden = []
    for name in ('CA', 'KRA'):
        dn = DN(('cn', name), ('cn', fqdn), api.env.container_masters,
                api.env.basedn)
        try:
            entry = conn.get_entry(dn, ['ipaConfigString'])
        except errors.NotFound:
            continue
        values = list(entry.get('ipaConfigString', []))
        if NG_CA.lower() not in {v.lower() for v in values}:
            continue
        new = [v for v in values if v.lower() not in states]
        new.append(HIDDEN_SERVICE)
        hidden.append(name)
        if sorted(v.lower() for v in new) == sorted(v.lower()
                                                    for v in values):
            continue
        entry['ipaConfigString'] = new
        conn.update_entry(entry)
        logger.debug("Service %s of %s is hidden (Dogtag CA servers: %s)",
                     name, fqdn, ', '.join(peers))
    service.print_msg(PHASE_IN_MESSAGE.format(peers=', '.join(peers),
                                              fqdn=fqdn), sys.stdout)
    return hidden


# ---------------------------------------------------------------------------
# key backup (D-INT-18)
# ---------------------------------------------------------------------------

def export_token_pkcs12(path, password, nicknames, token_dir=None,
                        password_conf=None):
    """Write the keys and certificates *nicknames* of the NSS softoken of
    the CA into one PKCS#12 file (0600) protected by *password*.

    ``pk12util`` exports each key (encrypted with *password*);
    ``ipaserver.secrets.pkcs12.merge_pkcs12`` combines the exports
    without decrypting a key.
    """
    from ipaserver.secrets import pkcs12
    token_dir = token_dir or paths.IPA_CA_TOKEN_DIR
    pin = token_pin(INTERNAL_TOKEN, path=password_conf)
    if pin is None:
        raise RuntimeError("The NSS database PIN of the CA token was not "
                           "found")
    tmpdir = tempfile.mkdtemp(prefix='ipa-ca-p12-')
    try:
        os.chmod(tmpdir, 0o700)
        pinfile = os.path.join(tmpdir, 'pin')
        pwfile = os.path.join(tmpdir, 'password')
        for name, value in ((pinfile, pin), (pwfile, password)):
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as f:
                f.write(value)
        blobs = []
        for index, nickname in enumerate(nicknames):
            out = os.path.join(tmpdir, '%d.p12' % index)
            ipautil.run([paths.PK12UTIL, '-o', out, '-n', nickname,
                         '-d', 'sql:' + token_dir, '-k', pinfile,
                         '-w', pwfile])
            with open(out, 'rb') as f:
                blobs.append(f.read())
        data = pkcs12.merge_pkcs12(blobs, password)
        pkcs12.write_pkcs12_file(path, data, mode=0o600)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    logger.debug("Wrote %s (%s)", path, ', '.join(nicknames))


def write_ca_key_backup(path, password):
    """Back up the shared CA keys into *path* (``/root/cacert.p12``).

    The PKCS#12 file holds the CA signing, OCSP signing, subsystem and CA
    audit keys and certificates, protected by *password* (the Directory
    Manager password), mode 0600 root. Nothing is written for an HSM:
    its keys never leave the HSM.

    :returns: True when the file was written
    """
    settings = token_settings()
    if settings is None or settings.hsm:
        logger.debug("No CA key backup for an HSM token")
        return False
    export_token_pkcs12(path, password, CA_BACKUP_NICKNAMES)
    return True


# ---------------------------------------------------------------------------
# HSM
# ---------------------------------------------------------------------------

def _token_password_file(directory, token_name=None):
    """Write an NSS tool password file (``<token>:<pin>`` lines) for the
    CA token into *directory*; the caller removes the directory."""
    if tasks.is_fips_enabled():
        dbname = 'NSS FIPS 140-2 Certificate DB'
    else:
        dbname = 'NSS Certificate DB'
    pwd_file = os.path.join(directory, 'pwd_file')
    entries = read_password_conf()
    fd = os.open(pwd_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        for name, pin in entries.items():
            if name.startswith('hardware-'):
                f.write('{}:{}\n'.format(name[len('hardware-'):], pin))
            elif name == INTERNAL_TOKEN:
                f.write('{}:{}\n'.format(dbname, pin))
    return pwd_file


def configure_hsm_nssdb(token_name, library_path, token_dir=None):
    """Make the system certificates on the HSM visible to certmonger.

    certmonger reaches HSM keys through the NSS database of the CA token:
    the PKCS#11 module is registered in it (``modutil``) and the system
    certificates on the HSM get the trust flags of the softoken copies
    (CA ``CT,C,C``, audit ``u,u,Pu``). A no-op for the NSS softoken.

    :returns: True when anything was done
    """
    if not token_name or token_name == INTERNAL_TOKEN:
        return False
    from ipaserver.ca import install as ca_install
    token_dir = token_dir or paths.IPA_CA_TOKEN_DIR
    dbdir = 'sql:' + token_dir
    result = ipautil.run([paths.MODUTIL, '-dbdir', dbdir, '-list',
                          '-force'], capture_output=True, raiseonerr=False)
    if 'token: {}'.format(token_name) not in (result.output or ''):
        module_name = os.path.basename(library_path).split('.', 1)[0]
        ipautil.run([paths.MODUTIL, '-dbdir', dbdir, '-nocertdb', '-add',
                     module_name, '-libfile', library_path, '-force'],
                    stdin='\n', raiseonerr=False)
    tmpdir = tempfile.mkdtemp(prefix='ipa-ca-hsm-')
    try:
        os.chmod(tmpdir, 0o700)
        pwd_file = _token_password_file(tmpdir)
        for nickname in CA_BACKUP_NICKNAMES + tuple(
                ipalib.constants.KRA_TRACKING_REQS):
            flags = ca_install.system_trust_flags(nickname)
            result = ipautil.run(
                [paths.CERTUTIL, '-M', '-d', dbdir,
                 '-n', '{}:{}'.format(token_name, nickname),
                 '-t', flags, '-f', pwd_file],
                raiseonerr=False, capture_error=True)
            if result.returncode != 0:
                logger.debug("Setting the trust of %s on %s failed: %s",
                             nickname, token_name, result.error_output)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    return True


# ---------------------------------------------------------------------------
# o=ipaca and main suffix helpers
# ---------------------------------------------------------------------------

def _update_entry_from_cert(make_filter, make_entry, cert):
    """
    Given a certificate and functions to make a filter based on the
    cert, and make a new entry based on the cert, update database
    accordingly.

    :param make_filter:
        function that takes a certificate in DER format and
        returns an LDAP search filter

    :param make_entry:
        function that takes a certificate in DER format and an
        LDAP entry, and returns the new state of the LDAP entry.
        Return the input unchanged to skip an entry.

    :param cert:
        An IPACertificate object

    Logging is done via syslog.

    Return ``True`` if all updates were successful (zero updates is
    vacuously successful) otherwise ``False``.

    """
    base_dn = DN(('o', 'ipaca'))
    conn = api.Backend.ldap2

    attempts = 0
    updated = False

    while attempts < 10:
        try:
            db_filter = make_filter(cert)
            try:
                entries = conn.get_entries(base_dn, conn.SCOPE_SUBTREE,
                                           db_filter)
            except errors.NotFound:
                entries = []

            updated = True

            for entry in entries:
                syslog.syslog(
                    syslog.LOG_NOTICE, 'Updating entry %s' % str(entry.dn))

                try:
                    entry = make_entry(cert, entry)
                    conn.update_entry(entry)
                except errors.EmptyModlist:
                    pass
                except Exception as e:
                    syslog.syslog(
                        syslog.LOG_ERR,
                        'Updating entry %s failed: %s' % (str(entry.dn), e))
                    updated = False

            break
        except errors.NetworkError:
            syslog.syslog(
                syslog.LOG_ERR,
                'Connection to %s failed, sleeping 30s' % api.env.ldap_uri)
            time.sleep(30)
            attempts += 1
        except Exception as e:
            syslog.syslog(syslog.LOG_ERR, 'Caught unhandled exception: %s' % e)
            break

    if not updated:
        syslog.syslog(syslog.LOG_ERR, 'Update failed.')
        return False

    return True


def update_people_entry(cert):
    """
    Update the userCerticate for an entry in the ou=People of o=ipaca.
    This is needed when a certificate is renewed.
    """
    def make_filter(cert):
        ldap = api.Backend.ldap2
        subject = DN(cert.subject)
        issuer = DN(cert.issuer)
        return ldap.combine_filters(
            [
                ldap.make_filter({'objectClass': 'inetOrgPerson'}),
                ldap.make_filter(
                    {'description': ';%s;%s' % (issuer, subject)},
                    exact=False, trailing_wildcard=False),
            ],
            ldap.MATCH_ALL)

    def make_entry(cert, entry):
        serial_number = cert.serial_number
        subject = DN(cert.subject)
        issuer = DN(cert.issuer)
        entry['usercertificate'].append(cert)
        entry['description'] = '2;%d;%s;%s' % (serial_number, issuer, subject)
        return entry

    return _update_entry_from_cert(make_filter, make_entry, cert)


def update_authority_entry(cert):
    """
    Find the authority entry for the given cert, and update the
    serial number to match the given cert.
    """
    def make_filter(cert):
        ldap = api.Backend.ldap2
        subject = str(DN(cert.subject))
        return ldap.make_filter(
            dict(objectclass='authority', authoritydn=subject),
            rules=ldap.MATCH_ALL,
        )

    def make_entry(cert, entry):
        entry['authoritySerial'] = cert.serial_number
        return entry

    return _update_entry_from_cert(make_filter, make_entry, cert)


def get_ca_renewal_nickname(subject_base, ca_subject_dn, sdn):
    """
    Get the nickname for storage in the cn_renewal container.

    :param subject_base: Certificate subject base
    :param ca_subject_dn: IPA CA subject DN
    :param sdn: Subject DN
    :return: string, or None if nickname cannot be determined.

    """
    assert isinstance(sdn, DN)
    nickname_by_subject_dn = installutils.get_nickname_by_subject_dn(
        subject_base, ca_subject_dn
    )
    return nickname_by_subject_dn.get(sdn)


def update_ca_renewal_entry(conn, nickname, cert):
    """
    Update the ca_renewal entry for the given nickname.

    :param conn: A *connected* LDAP handle
    :param nickname: NSSDB nickname
    :param cert: python-cryptography X509Certificate

    """
    dn = DN(('cn', nickname), api.env.container_ca_renewal, api.env.basedn)
    try:
        entry = conn.get_entry(dn, ['usercertificate'])
        entry['usercertificate'] = [cert]
        conn.update_entry(entry)
    except errors.NotFound:
        entry = conn.make_entry(
            dn,
            objectclass=['top', 'pkiuser', 'nscontainer'],
            cn=[nickname],
            usercertificate=[cert])
        conn.add_entry(entry)
    except errors.EmptyModlist:
        pass


def ensure_entry(dn, **attrs):
    """Ensure an entry exists.

    If an entry with the given DN already exists, return ``False``,
    otherwise add the entry and return ``True``.

    """
    conn = api.Backend.ldap2
    try:
        conn.get_entry(dn)
        return False
    except errors.NotFound:
        # entry doesn't exist; add it
        entry = conn.make_entry(dn, **attrs)
        conn.add_entry(entry)
        return True


def ensure_ldap_profiles_container():
    ensure_entry(
        PROFILES_DN,
        objectclass=['top', 'organizationalUnit'],
        ou=['certificateProfiles'],
    )


def remove_ipaca_user(uid, suffix=DN(('o', 'ipaca'))):
    """Delete ``uid=<uid>,ou=people,<suffix>`` and its group memberships.

    :returns: True when the user existed
    """
    conn = api.Backend.ldap2
    dn = DN(('uid', uid), ('ou', 'people'), suffix)
    try:
        entries = conn.get_entries(
            DN(('ou', 'groups'), suffix),
            filter=conn.make_filter({'uniqueMember': str(dn)}))
    except errors.NotFound:
        entries = []
    for entry in entries:
        entry['uniquemember'] = [
            v for v in entry.get('uniquemember', []) if DN(v) != dn]
        try:
            conn.update_entry(entry)
        except errors.EmptyModlist:
            pass
    try:
        conn.delete_entry(dn)
    except errors.NotFound:
        return False
    return True


# Dogtag peer: a converted or Dogtag-installed server is registered as
# "<TYPE> <fqdn> 8443" with a subsystem user; both go with the server
def remove_security_domain_hosts(fqdn):
    """Remove every security domain registration of *fqdn* (native
    ``<TYPE> <fqdn> 443`` and Dogtag ``... 8443`` entries) and the Dogtag
    subsystem users ``uid=<TYPE>-<fqdn>-<port>`` of them.

    :returns: the removed entry DNs
    """
    conn = api.Backend.ldap2
    base_dn = ca_constants.SECURITY_DOMAIN_DN
    try:
        entries = conn.get_entries(
            base_dn, conn.SCOPE_SUBTREE,
            conn.make_filter({'objectClass': 'pkiSubsystem',
                              'host': fqdn}, rules=conn.MATCH_ALL),
            ['cn'])
    except errors.NotFound:
        return []
    removed = []
    for entry in entries:
        # cn=<host>:<port>,cn=<TYPE>List,ou=Security Domain,o=ipaca
        kind = entry.dn[1].value
        if kind.endswith('List'):
            kind = kind[:-len('List')]
        port = entry.dn[0].value.rsplit(':', 1)[-1]
        try:
            conn.delete_entry(entry.dn)
        except errors.NotFound:
            continue
        removed.append(entry.dn)
        remove_ipaca_user('{}-{}-{}'.format(kind, fqdn, port))
    return removed


def cleanup_server_specific_data(fqdn):
    """Remove the ``o=ipaca`` data that belongs to the CA of *fqdn*
    (server uninstall): the ACME account ``uid=acme-<fqdn>`` and the
    security domain registrations. Range assignments and other shared
    data stay."""
    remove_ipaca_user(CAInstance.acme_uid(fqdn))
    remove_security_domain_hosts(fqdn)


def _profile_substitutions():
    subject_base = installutils.find_subject_base()
    if subject_base is None:
        raise RuntimeError("The certificate subject base is unknown")
    return dict(
        DOMAIN=ipautil.format_netloc(api.env.domain),
        IPA_CA_RECORD=ipalib.constants.IPA_CA_RECORD,
        CRL_ISSUER='CN=Certificate Authority,o=ipaca',
        SUBJECT_DN_O=subject_base,
        ACME_AGENT_GROUP=ACME_AGENT_GROUP,
    )


def _get_profile_config(profile_id):
    profile_filename = os.path.join(
        paths.USR_SHARE_IPA_DIR, 'profiles', '{}.cfg'.format(profile_id))
    return ipautil.template_file(profile_filename, _profile_substitutions())


def _import_profiles_locally(profile_ids):
    """Import IPA profiles into the local native CA (LDAP)."""
    from ipaserver.ca import errors as ca_errors
    from ipaserver.ca import install as ca_install
    try:
        with ca_runtime() as runtime:
            ca_install.import_profiles(
                runtime, ca_install.IPA_PROFILE_DIR,
                _profile_substitutions(), profile_ids=profile_ids,
                overwrite=True)
    except ca_errors.CAError as e:
        raise RuntimeError(str(e)) from e


def _create_dogtag_profile(profile_id, profile_data, overwrite):
    with api.Backend.ra_certprofile as profile_api:
        # import the profile
        try:
            profile_api.create_profile(profile_data)
            logger.debug("Profile '%s' successfully imported", profile_id)
        except errors.RemoteRetrieveError as e:
            logger.debug("Error importing '%s': %s", profile_id, e)

            # profile already exists
            if overwrite:
                try:
                    profile_api.disable_profile(profile_id)
                except errors.RemoteRetrieveError:
                    logger.debug(
                        "Failed to disable profile '%s' "
                        "(it is probably already disabled)",
                        profile_id)
                profile_api.update_profile(profile_id, profile_data)

        # enable the profile
        try:
            profile_api.enable_profile(profile_id)
        except errors.RemoteRetrieveError:
            logger.debug(
                "Failed to enable profile '%s' "
                "(it is probably already enabled)",
                profile_id)


def import_included_profiles():
    """Add the IPA certificate profiles (``dogtag.INCLUDED_PROFILES``).

    A profile whose ``cn=<id>,cn=certprofiles,cn=ca`` entry is missing is
    created in the CA, replacing a profile of the same name: through the
    local native CA when it is installed here, else through the REST API
    of a CA server on port 443 (``ra_certprofile``). Existing entries are
    kept (replicas, upgrades).
    """
    conn = api.Backend.ldap2

    ensure_entry(
        DN(('cn', 'ca'), api.env.basedn),
        objectclass=['top', 'nsContainer'],
        cn=['ca'],
    )
    ensure_entry(
        DN(api.env.container_certprofile, api.env.basedn),
        objectclass=['top', 'nsContainer'],
        cn=['certprofiles'],
    )

    local = is_ca_installed_locally()
    for (profile_id, desc, store_issued) in dogtag.INCLUDED_PROFILES:
        dn = DN(('cn', profile_id),
                api.env.container_certprofile, api.env.basedn)
        try:
            conn.get_entry(dn)
        except errors.NotFound:
            pass
        else:
            logger.debug(
                "Profile '%s' is already in LDAP; skipping", profile_id
            )
            continue
        # profile not found; add it
        entry = conn.make_entry(
            dn,
            objectclass=['ipacertprofile'],
            cn=[profile_id],
            description=[desc],
            ipacertprofilestoreissued=[store_issued],
        )
        conn.add_entry(entry)
        try:
            if local:
                _import_profiles_locally([profile_id])
            else:
                _create_dogtag_profile(
                    profile_id, _get_profile_config(profile_id),
                    overwrite=True)
        except (errors.HTTPRequestError, RuntimeError) as e:
            logger.warning("Failed to import profile '%s': %s. Running "
                           "ipa-server-upgrade when installation is "
                           "completed may resolve this issue.",
                           profile_id, e)
            conn.delete_entry(entry)
        else:
            logger.debug("Imported profile '%s'", profile_id)


def ensure_ipa_authority_entry():
    """Add the IPA CA ``ipaCa`` object (``cn=ipa,cn=cas,cn=ca``) if
    missing.

    The authority id, issuer and subject come from the host authority of
    the local native CA, or from a CA server of the topology
    (``ra_lightweight_ca`` on port 443) when no CA is installed here.
    """
    if is_ca_installed_locally():
        from ipaserver.ca import install as ca_install
        with ca_runtime() as runtime:
            record = ca_install.create_host_authority(runtime)
            authority_id = record.authority_id
            cert_data = runtime.token.get_certificate(
                ca_constants.CA_SIGNING_NICKNAME)
    else:
        with api.Backend.ra_lightweight_ca as lwca:
            authority_id = lwca.read_ca('host-authority')['id']
            cert_data = lwca.read_ca_cert('host-authority')
    # Loading certificate to properly re-parse issuer and subject DNs in
    # case CA doesn't recognize some of the OIDs. DN class will re-access
    # the OIDs based on ATTR_NAME_BY_OID list.
    cert = x509.load_der_x509_certificate(cert_data)
    attrs = dict(
        ipacaid=authority_id,
        ipacaissuerdn=DN(cert.issuer),
        ipacasubjectdn=DN(cert.subject),
    )

    ensure_entry(
        DN(api.env.container_ca, api.env.basedn),
        objectclass=['top', 'nsContainer'],
        cn=['cas'],
    )
    ensure_entry(
        DN(('cn', ipalib.constants.IPA_CA_CN), api.env.container_ca,
           api.env.basedn),
        objectclass=['top', 'ipaca'],
        cn=[ipalib.constants.IPA_CA_CN],
        description=['IPA CA'],
        **attrs
    )


def ensure_default_caacl():
    """Add the default CA ACL if missing."""
    ensure_entry(
        DN(('cn', 'ca'), api.env.basedn),
        objectclass=['top', 'nsContainer'],
        cn=['ca'],
    )
    ensure_entry(
        DN(api.env.container_caacl, api.env.basedn),
        objectclass=['top', 'nsContainer'],
        cn=['certprofiles'],
    )

    if not api.Command.caacl_find()['result']:
        api.Command.caacl_add('hosts_services_caIPAserviceCert',
                              hostcategory='all', servicecategory='all')
        api.Command.caacl_add_profile('hosts_services_caIPAserviceCert',
                                      certprofile=('caIPAserviceCert',))


def update_ipa_conf(ca_host=None):
    """
    Update IPA configuration file to ensure that RA plugins are enabled and
    that CA host points to specified server (or localhost if ca_host=None).

    ``ra_plugin=dogtag`` and ``dogtag_version=10`` stay as 4.x and
    ansible-freeipa write them (D-INT-7).
    """
    parser = RawConfigParser()
    parser.read(paths.IPA_DEFAULT_CONF)
    parser.set('global', 'enable_ra', 'True')
    parser.set('global', 'ra_plugin', 'dogtag')
    parser.set('global', 'dogtag_version', '10')
    parser.set('global', 'startup_timeout', str(api.env.startup_timeout))
    if ca_host is None:
        parser.remove_option('global', 'ca_host')
    else:
        parser.set('global', 'ca_host', ca_host)
    with open(paths.IPA_DEFAULT_CONF, 'w') as f:
        parser.write(f)


def import_ra_key(custodia):
    custodia.import_ra_key()
    CAInstance._set_ra_cert_perms()
    CAInstance.configure_agent_renewal()


def check_ipa_ca_san(cert):
    """
    Test whether the certificate has an ipa-ca SAN

    :param cert: x509.IPACertificate

    This SAN is necessary for ACME.

    The caller is responsible for initializing the api.

    On success returns None, on failure raises ValidationError
    """
    expect = f'{ipalib.constants.IPA_CA_RECORD}.' \
             f'{ipautil.format_netloc(api.env.domain)}'

    try:
        cert.match_hostname(expect)
    except ssl_match_hostname.CertificateError:
        raise errors.ValidationError(
            name='certificate',
            error='Does not have a \'{}\' SAN'.format(expect)
        )


# ---------------------------------------------------------------------------
# the CA instance
# ---------------------------------------------------------------------------

class CAInstance(service.Service):
    """The native CA of this server (``ipaserver.ca``).

    external is a state machine:
       0 = not an externally signed CA
       1 = generating CSR to be signed
       2 = have signed cert, continue installation
    """

    service_name = SERVICE_NAME

    # Mapping of nicknames for tracking requests, and the profile to
    # use for that certificate.  'configure_renewal()' reads this
    # dict.  The profile MUST be specified.
    tracking_reqs = {
        nickname: profile
        for nickname, profile in ipalib.constants.CA_TRACKING_REQS.items()
        if nickname != DOGTAG_SERVER_CERT_NICKNAME
    }

    def __init__(self, realm=None, host_name=None, custodia=None):
        super(CAInstance, self).__init__(
            SERVICE_NAME,
            service_desc="certificate server",
            realm_name=realm,
            service_prefix=SERVICE_NAME,
        )
        if host_name is not None:
            self.fqdn = host_name
        if realm is not None:
            self.suffix = ipautil.realm_to_suffix(realm)
            self.canickname = get_ca_nickname(realm)
        else:
            self.canickname = None
        # Custodia instance for the replica key and RA key retrieval
        self._custodia = custodia
        self._config = None
        self._runtime = None

        # filled out by configure_instance
        self.external = 0
        self.replica = False
        self.ra_only = False
        self.standalone = False
        self.subject_base = None
        self.ca_subject = None
        self.ra_cert = None
        self.master_host = None
        self.master_replication_port = 389
        self.csr_file = None
        self.cert_file = None
        self.cert_chain_file = None
        self.ca_type = x509.ExternalCAType.GENERIC.value
        self.external_ca_profile = None
        self.override = None
        self.ca_key = None
        self.ca_cert_signing_algorithm = None
        self.signing_algorithm = None
        self.system_keys = {}
        self.dogtag_timezone = None
        self.hsm_token_name = None
        self.token_library_path = None
        self.token_password = None
        self.random_serial_numbers = True

    # -- state ---------------------------------------------------------

    def is_installed(self):
        """True when a native CA is installed here (``ipa-ca.conf``)."""
        return is_ca_installed_locally()

    @property
    def hsm_enabled(self):
        """Is HSM support enabled? (``ipa-ca.conf [token] type``)"""
        settings = token_settings()
        return bool(settings is not None and settings.hsm)

    @property
    def token_name(self):
        """Token of the CA keys: the HSM token name, ``internal`` for the
        NSS softoken, None when no CA is installed here."""
        settings = token_settings()
        if settings is None:
            return None
        return settings.token_name if settings.hsm else INTERNAL_TOKEN

    def get_token_pwd_file(self, dir):
        """
        Create a temp password file in the provided directory.

        The file contains the password for the internal token and
        for the HSM.
        The directory dir must already exist, and the caller must
        delete the file after use.
        """
        return _token_password_file(dir)

    @staticmethod
    def acme_uid(fqdn):
        """Compute ACME RA account uid."""
        return ca_constants.acme_user_uid(fqdn)

    def is_crlgen_enabled(self):
        """Check if this server is the CRL generation master.

        The role is the LDAP flag ``crlGenerationMaster`` on
        ``cn=CA,cn=<host>,cn=masters`` (ADR-0001 4.10); the httpd
        configuration of the CA must agree: the generator serves
        ``/ipa/crl/MasterCRL.bin`` from the publish directory, the other
        servers redirect it.

        :returns: True/False
        :raises: InconsistentCRLGenConfigException if the flag and the
                 httpd configuration disagree
        """
        from ipaserver.install import httpinstance
        flag = masters.is_crl_generation_master(api.env.host, api=api)
        mode = httpinstance.ipa_ca_httpd_mode()
        if mode is None:
            raise InconsistentCRLGenConfigException(
                "Unable to read {}".format(paths.HTTPD_IPA_CA_CONF))
        if (mode == 'generator') != flag:
            raise InconsistentCRLGenConfigException(
                "Configuration is inconsistent, please check the "
                "{flag} flag of {host} and the RewriteRule "
                "^/ipa/crl/MasterCRL.bin in {conf} and run "
                "ipa-crlgen-manage [enable|disable] to repair".format(
                    flag=CRL_GENERATION_MASTER, host=api.env.host,
                    conf=paths.HTTPD_IPA_CA_CONF))
        return flag

    def is_renewal_master(self, fqdn=None):
        if fqdn is None:
            fqdn = api.env.host

        dn = DN(('cn', 'CA'), ('cn', fqdn), api.env.container_masters,
                api.env.basedn)
        renewal_filter = '(ipaConfigString=caRenewalMaster)'
        try:
            api.Backend.ldap2.get_entries(base_dn=dn, filter=renewal_filter,
                                          attrs_list=[])
        except errors.NotFound:
            return False

        return True

    def set_renewal_master(self, fqdn=None):
        if fqdn is None:
            fqdn = api.env.host

        base_dn = DN(api.env.container_masters, api.env.basedn)
        filter = '(&(cn=CA)(ipaConfigString=caRenewalMaster))'
        try:
            entries = api.Backend.ldap2.get_entries(
                base_dn=base_dn, filter=filter, attrs_list=['ipaConfigString'])
        except errors.NotFound:
            entries = []

        dn = DN(('cn', 'CA'), ('cn', fqdn), base_dn)
        master_entry = api.Backend.ldap2.get_entry(dn, ['ipaConfigString'])

        for entry in entries:
            if master_entry is not None and entry.dn == master_entry.dn:
                master_entry = None
                continue

            entry['ipaConfigString'] = [x for x in entry['ipaConfigString']
                                        if x.lower() != 'carenewalmaster']
            api.Backend.ldap2.update_entry(entry)

        if master_entry is not None:
            master_entry['ipaConfigString'].append(CA_RENEWAL_MASTER)
            api.Backend.ldap2.update_entry(master_entry)

    # -- service -------------------------------------------------------

    def start(self, instance_name="", capture_output=True, wait=True):
        super(CAInstance, self).start(
            capture_output=capture_output, wait=wait)

    def stop(self, instance_name="", capture_output=True):
        super(CAInstance, self).stop(capture_output=capture_output)

    def restart(self, instance_name="", capture_output=True, wait=True):
        super(CAInstance, self).restart(
            capture_output=capture_output, wait=wait)

    # -- certmonger ----------------------------------------------------

    @staticmethod
    def configure_agent_renewal():
        try:
            certmonger.start_tracking(
                certpath=(paths.RA_AGENT_PEM, paths.RA_AGENT_KEY),
                ca=ipalib.constants.RENEWAL_CA_NAME,
                profile=ipalib.constants.RA_AGENT_PROFILE,
                pre_command='renew_ra_cert_pre',
                post_command='renew_ra_cert',
                storage='FILE')
        except RuntimeError as e:
            logger.error(
                "certmonger failed to start tracking certificate: %s", e)

    @staticmethod
    def _set_ra_cert_perms():
        """
        Sets the correct permissions for the RA_AGENT_PEM, RA_AGENT_KEY files
        """
        group = ipalib.constants.IPAAPI_GROUP
        for fname in (paths.RA_AGENT_PEM, paths.RA_AGENT_KEY):
            group.chgrp(fname)
            os.chmod(fname, 0o440)
            tasks.restore_context(fname)

    def configure_renewal(self):
        """Configure certmonger to renew the CA system certificates and
        the RA certificate (:func:`ca_tracking_requests`)."""
        for request in ca_tracking_requests(self.hsm_token_name):
            if request['storage'] == 'FILE':
                criteria = {'cert-file': request['certpath'][0]}
                label = request['certpath'][0]
            else:
                if request['pin'] is None:
                    raise RuntimeError(
                        "The PIN of the CA token was not found in "
                        "{}".format(paths.IPA_CA_PASSWORD_CONF))
                criteria = {'cert-database': request['certpath'],
                            'cert-nickname': request['nickname']}
                label = request['nickname']
            if certmonger.get_request_id(criteria) is not None:
                logger.debug("%s is already tracked", label)
                continue
            try:
                certmonger.start_tracking(**request)
            except RuntimeError as e:
                logger.error(
                    "certmonger failed to start tracking certificate: %s", e)
            except dbus.exceptions.DBusException as e:
                if e._dbus_error_name == "org.freedesktop.DBus.Error.NoReply":
                    logger.error(
                        "Timeout encountered starting tracking of '%s'."
                        "This timeout can be tuned using "
                        "certmonger_wait_timeout in /etc/ipa/installer.conf.",
                        label
                    )
                raise

    def stop_tracking_certificates(self):
        """
        Stop tracking our certificates. Called on uninstall.  Also called
        during upgrade to fix discrepancies.

        Stops the CA system certificates, lightweight CA certificates and
        a ``Server-Cert cert-pki-ca`` left in the CA token, and the RA
        certificate.
        """
        logger.debug(
            "Configuring certmonger to stop tracking system certificates "
            "for the CA")

        cmonger = services.knownservices.certmonger
        if not services.knownservices.dbus.is_running():
            # some platforms protect dbus with RefuseManualStart=True
            services.knownservices.dbus.start()
        cmonger.start()

        token_dir = paths.IPA_CA_TOKEN_DIR
        for nickname in self.tracking_reqs:
            try:
                certmonger.stop_tracking(token_dir, nickname=nickname)
            except RuntimeError as e:
                logger.error(
                    "certmonger failed to stop tracking certificate: %s", e)

        for request_id in certmonger.get_requests_for_dir(token_dir):
            nickname = certmonger.get_request_value(request_id,
                                                    'key-nickname')
            if nickname == DOGTAG_SERVER_CERT_NICKNAME or (
                    nickname and nickname.startswith(
                        ipalib.constants.IPA_CA_NICKNAME + ' ')):
                try:
                    certmonger.stop_tracking(request_id=request_id)
                except RuntimeError as e:
                    logger.error(
                        "certmonger failed to stop tracking certificate: "
                        "%s", e)

        try:
            certmonger.stop_tracking(certfile=paths.RA_AGENT_PEM)
        except RuntimeError as e:
            logger.error(
                "certmonger failed to stop tracking certificate: %s", e)

    # -- installation --------------------------------------------------

    def configure_instance(self, host_name, dm_password, admin_password=None,
                           subject_base=None, ca_subject=None,
                           ca_signing_algorithm=None, ca_key_type=None,
                           ca_type=None, external_ca_profile=None,
                           csr_file=None, cert_file=None,
                           cert_chain_file=None, master_host=None,
                           master_replication_port=389, replica=False,
                           ra_only=False, standalone=False,
                           pki_config_override=None,
                           random_serial_numbers=True,
                           token_name=None, token_library_path=None,
                           token_password=None):
        """Install the CA.

        * first CA of the realm (*replica* False): token, CA key, CA
          certificate (self-signed, or external CA step 1 with *csr_file*
          and step 2 with *cert_file*/*cert_chain_file*), ``o=ipaca``,
          system and RA certificates; the server becomes renewal master
          and CRL generation master;
        * CA replica (*replica* True): ``o=ipaca`` replication from
          *master_host* first, then the shared keys through Custodia
          (works against native and Dogtag masters);
        * *ra_only*: only the RA key (a replica without CA in a CA-ful
          topology).
        """
        self.fqdn = host_name
        self.dm_password = dm_password
        self.suffix = ipautil.realm_to_suffix(self.realm)
        self.subject_base = DN(
            subject_base or installutils.default_subject_base(self.realm))
        self.ca_subject = DN(
            ca_subject or installutils.default_ca_subject_dn(
                self.subject_base))
        self.replica = bool(replica)
        self.ra_only = bool(ra_only)
        self.standalone = bool(standalone)
        self.master_host = master_host
        self.master_replication_port = master_replication_port
        self.random_serial_numbers = random_serial_numbers
        if ca_type is not None:
            self.ca_type = ca_type
        self.external_ca_profile = external_ca_profile
        self.hsm_token_name = token_name or None
        if self.hsm_token_name == INTERNAL_TOKEN:
            self.hsm_token_name = None
        self.token_library_path = token_library_path
        self.token_password = token_password

        # Determine if we are installing as an externally-signed CA and
        # what stage we're in.
        if csr_file is not None:
            self.csr_file = csr_file
            self.external = 1
        elif cert_file is not None:
            self.cert_file = cert_file
            self.cert_chain_file = cert_chain_file
            self.external = 2

        self.override = PKIIniLoader.load_pki_config_override(
            pki_config_override)
        self._resolve_key_settings(ca_key_type, ca_signing_algorithm)
        if not self.replica:
            self.dogtag_timezone = (
                _explicit_timezone() or _host_timezone() or 'UTC')

        if not api.Backend.ldap2.isconnected():
            api.Backend.ldap2.connect()

        if self.ra_only:
            if not os.path.exists(paths.RA_AGENT_PEM):
                self.step("configure certmonger for renewals",
                          configure_certmonger_renewal_helpers)
                self.step("Importing RA key", self._import_ra_key)
        elif self.replica:
            self._add_replica_steps()
        else:
            self._add_first_master_steps()

        if self.ra_only:
            runtime = None
        elif self.hsm_token_name:
            runtime = "HSM dependent"
        else:
            runtime = 60

        try:
            self.start_creation(runtime=runtime)
        finally:
            self._close_runtime()

    def _resolve_key_settings(self, ca_key_type, ca_signing_algorithm):
        """CA key, CA certificate and issuance algorithms: command line
        options first, then ``--pki-config-override``, then defaults."""
        from ipaserver.install.certs import get_key_type_and_strength
        from ipaserver.install.dogtaginstance import KeySpec
        override = self.override
        ca_key_type = getattr(ca_key_type, 'value', ca_key_type)
        ca_signing_algorithm = getattr(ca_signing_algorithm, 'value',
                                       ca_signing_algorithm)
        if ca_key_type and not override.is_overridden('ca_key'):
            key_type, size = get_key_type_and_strength(ca_key_type, True)
            if key_type != 'rsa':
                raise RuntimeError(
                    "The IPA CA cannot generate {} CA keys".format(
                        ca_key_type))
            self.ca_key = KeySpec('rsa', key_size=int(size))
        else:
            self.ca_key = override.ca_key
        if self.ca_key.key_type == 'ec':
            default = {'P-256': 'SHA256withEC', 'P-384': 'SHA384withEC',
                       'P-521': 'SHA512withEC'}[self.ca_key.curve]
        else:
            default = 'SHA256withRSA'
        if ca_signing_algorithm:
            self.ca_cert_signing_algorithm = ca_signing_algorithm
            self.signing_algorithm = ca_signing_algorithm
        elif self.replica:
            # the shared CA key is imported, not generated: sign like the
            # existing CA servers
            self.ca_cert_signing_algorithm = None
            self.signing_algorithm = self._replica_signing_algorithm()
        else:
            self.ca_cert_signing_algorithm = (
                override.ca_cert_signing_algorithm
                if override.is_overridden('ca_cert_signing_algorithm')
                else default)
            self.signing_algorithm = (
                override.ca_signing_algorithm
                if override.is_overridden('ca_signing_algorithm')
                else default)
        self.system_keys = dict(override.ca_keys)

    def _replica_signing_algorithm(self):
        """Signing algorithm of the CA certificate (``/etc/ipa/ca.crt``)
        or None (the CA default for the key)."""
        try:
            certs = x509.load_certificate_list_from_file(paths.IPA_CA_CRT)
        except (OSError, ValueError) as e:
            logger.debug("Cannot read %s: %s", paths.IPA_CA_CRT, e)
            return None
        for cert in certs:
            if DN(cert.subject) == self.ca_subject:
                return _SIGNATURE_ALGORITHMS.get(
                    cert.signature_algorithm_oid.dotted_string)
        return None

    def _add_first_master_steps(self):
        self.step("recording the CA installation state",
                  self._backup_state_installed)
        self.step("writing the CA configuration", self._write_config)
        self.step("creating the CA key token", self._create_token)
        self.step("configure certmonger for renewals",
                  configure_certmonger_renewal_helpers)
        self.step("creating the ipa-ca service principal",
                  self._create_principal)
        self.step("publishing the Custodia keys of ipa-ca",
                  self._setup_custodia_keys)
        self.step("generating the CA signing key", self._generate_ca_key)
        if self.external == 1:
            self.step("creating the CA certificate signing request",
                      self._create_ca_csr)
            return
        if self.external == 2:
            self.step("importing the externally signed CA certificate",
                      self._import_external_ca_certificate)
        else:
            self.step("creating the self-signed CA certificate",
                      self._create_self_signed_ca)
        self.step("creating the o=ipaca database", self._create_backend)
        self.step("installing the CA schema", self._install_schema)
        self.step("creating the o=ipaca tree", self._create_dit)
        self.step("indexing the o=ipaca database", self._create_indexes)
        self.step("creating the host authority", self._create_host_authority)
        self.step("recording the CA certificate",
                  self._record_ca_certificate)
        self.step("importing the CA system profiles",
                  self._import_system_profiles)
        self.step("issuing the CA system certificates",
                  self._issue_system_certificates)
        self.step("requesting RA certificate from CA",
                  self._issue_ra_certificate)
        self.step("adding RA agent as a trusted user", self._create_ra_agent)
        self.step("setting up ACME", self._setup_acme)
        self._add_common_steps()
        self.step("publishing the CA certificate", self._export_ca_chain)
        self.step("updating IPA configuration", update_ipa_conf)
        self._add_renewal_steps()
        self.step("importing IPA certificate profiles",
                  import_included_profiles)
        self.step("adding default CA ACL", ensure_default_caacl)
        self.step("adding 'ipa' CA entry", ensure_ipa_authority_entry)
        self.step("Recording random serial number state",
                  self._store_random_serial_number_state)
        if self.hsm_token_name:
            self.step("Recording HSM configuration state",
                      self._store_hsm_configuration_state)
        else:
            self.step("backing up the CA keys", self._backup_ca_keys)
        self.step("setting SELinux contexts", self._restore_file_contexts)

    def _add_replica_steps(self):
        self.step("recording the CA installation state",
                  self._backup_state_installed)
        self.step("creating the o=ipaca database", self._create_backend)
        # byte-identical Dogtag schema; usually replicated already
        self.step("installing the CA schema", self._install_schema)
        self.step("waiting for the domain replication topology",
                  self._wait_for_domain_topology)
        self.step("ignore time skew for initial replication",
                  self.replica_ignore_initial_time_skew)
        self.step("setting up initial replication", self._setup_replication)
        self.step("revert time skew after initial replication",
                  self.replica_revert_time_skew)
        self.step("creating the o=ipaca tree", self._create_dit)
        self.step("indexing the o=ipaca database", self._create_indexes)
        self.step("setting up ACME", self._setup_acme)
        self.step("detecting the time zone of the CA records",
                  self._detect_timezone)
        self.step("writing the CA configuration", self._write_config)
        self.step("creating the CA key token", self._create_token)
        self.step("configure certmonger for renewals",
                  configure_certmonger_renewal_helpers)
        self.step("creating the ipa-ca service principal",
                  self._create_principal)
        self.step("publishing the Custodia keys of ipa-ca",
                  self._setup_custodia_keys)
        self.step("importing the shared CA keys", self._import_replica_keys)
        self.step("checking the host authority", self._create_host_authority)
        if not os.path.exists(paths.RA_AGENT_PEM):
            self.step("Importing RA key", self._import_ra_key)
        self._add_common_steps()
        self.step("updating IPA configuration", update_ipa_conf)
        self._add_renewal_steps()
        self.step("importing IPA certificate profiles",
                  import_included_profiles)
        self.step("Finalize replication settings",
                  self._finalize_replication)
        self.step("setting SELinux contexts", self._restore_file_contexts)

    def _add_common_steps(self):
        self.step("configuring the LDAPI autobind of ipa-ca",
                  self._configure_autobind)
        self.step("adding the ipa-ca access rules",
                  self._install_service_acis)
        self.step("registering in the security domain",
                  self._register_security_domain)
        self.step("enabling CA instance", self._enable_instance)
        self.step("setting up CRL publishing", self._setup_crl_publish_dir)

    def _add_renewal_steps(self):
        if self.hsm_token_name:
            self.step("registering the HSM for certmonger",
                      self._configure_hsm_nssdb)
        self.step("configure certificate renewals", self.configure_renewal)
        self.step("Configure HTTP to serve the CA", self._configure_httpd)

    # -- runtime -------------------------------------------------------

    def _get_runtime(self):
        if self._runtime is None:
            if self._config is None:
                self._config = load_ca_config()
            self._runtime = ca_runtime(self._config)
        return self._runtime

    def _close_runtime(self):
        if self._runtime is not None:
            try:
                self._runtime.close()
            finally:
                self._runtime = None

    # -- steps ---------------------------------------------------------

    def _backup_state_installed(self):
        self.backup_state('installed', True)

    def _write_config(self):
        from ipaserver.ca import install as ca_install
        values = {
            'global': {
                'realm': self.realm,
                'domain': api.env.domain,
                'host': self.fqdn,
                'basedn': str(self.suffix),
                'dogtag_timezone': self.dogtag_timezone,
            },
        }
        ca_values = {}
        if self.signing_algorithm:
            ca_values['signing_algorithm'] = self.signing_algorithm
        if self.override.default_ocsp_uri:
            ca_values['default_ocsp_uri'] = self.override.default_ocsp_uri
        if ca_values:
            values['ca'] = ca_values
        if self.hsm_token_name:
            values['token'] = {
                'type': 'pkcs11',
                'module': self.token_library_path,
                'token_name': self.hsm_token_name,
            }
        self._close_runtime()
        self._config = ca_install.write_config(values, path=paths.IPA_CA_CONF)

    def _create_token(self):
        from ipaserver.ca import install as ca_install
        try:
            pin = token_pin(INTERNAL_TOKEN)
        except FileNotFoundError:
            pin = None
        if pin is None:
            # a PIN that is valid for an NSS database in FIPS mode
            pin = ipautil.ipa_generate_password()
        hsm_pin = self.token_password if self.hsm_token_name else None
        ca_install.create_token(self._config, pin, hsm_pin=hsm_pin)

    def _create_principal(self):
        """``ipa-ca/<fqdn>`` service principal and its keytab (the LDAPI
        autobind identity and the Custodia client of ipa-ca).

        The principal joins the CA servers group, which the service ACIs
        grant their rights to (SEC2-1, ca-design 8.14); on a replica this
        must happen before the shared keys are fetched, because the
        Custodia client reads ``cn=custodia`` as that principal.
        """
        from ipaserver.ca import install as ca_install
        principal = self.principal
        dn = self.get_principal_dn(principal)
        try:
            api.Backend.ldap2.get_entry(dn, ['krbprincipalname'])
        except errors.NotFound:
            installutils.kadmin_addprinc(principal)
            self.move_service(principal)
        installutils.create_keytab(paths.IPA_CA_KEYTAB, principal)
        _chown_ipaca(paths.IPA_CA_KEYTAB, 0o600)
        ca_install.add_ca_server_principal(api.Backend.ldap2, self.suffix,
                                           self.realm, self.fqdn)

    def _setup_custodia_keys(self):
        """KEM keys of ``ipa-ca/<fqdn>`` below ``cn=ipa-ca,cn=custodia``."""
        custodia_basedn = DN(
            ('cn', 'custodia'), ('cn', 'ipa'), ('cn', 'etc'), api.env.basedn)
        ensure_entry(
            custodia_basedn,
            objectclass=['top', 'nsContainer'],
            cn=['custodia'],
        )
        ensure_entry(
            DN(('cn', SERVICE_NAME), custodia_basedn),
            objectclass=['top', 'nsContainer'],
            cn=[SERVICE_NAME],
        )
        keystore = IPAKEMKeys({'server_keys': paths.IPA_CA_CUSTODIA_KEYS})
        keystore.generate_keys(SERVICE_NAME)
        _chown_ipaca(paths.IPA_CA_CUSTODIA_KEYS, 0o600)

    def _generate_ca_key(self):
        from ipaserver.ca import install as ca_install
        token = self._get_runtime().token
        spec = self.ca_key
        ca_install.generate_ca_key(
            token, key_type=spec.key_type,
            key_size=spec.key_size or 3072, curve=spec.curve)

    def _ms_template(self):
        if self.ca_type == x509.ExternalCAType.MS_CS.value:
            if self.external_ca_profile is not None:
                return self.external_ca_profile
            # default template name
            return x509.MSCSTemplateV1("SubCA")
        return None

    def _create_ca_csr(self):
        """External CA step 1: write the CSR, keep the token key, stop."""
        from ipaserver.ca import install as ca_install
        token = self._get_runtime().token
        csr_der = ca_install.create_ca_csr(
            token, ca_constants.CA_SIGNING_NICKNAME, self.ca_subject,
            self.ca_cert_signing_algorithm, ms_template=self._ms_template())
        csr = crypto_x509.load_der_x509_csr(csr_der)
        data = csr.public_bytes(serialization.Encoding.PEM)
        fd = os.open(self.csr_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     0o644)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        os.chmod(self.csr_file, 0o644)
        self.backup_state(EXTERNAL_CA_STEP, '1')
        self._close_runtime()
        print("The next step is to get %s signed by your CA and re-run %s as:"
              % (self.csr_file, sys.argv[0]))
        print("%s --external-cert-file=/path/to/signed_certificate "
              "--external-cert-file=/path/to/external_ca_certificate"
              % sys.argv[0])
        sys.exit(0)

    def _import_external_ca_certificate(self):
        """External CA step 2: validate and import the CA certificate."""
        from ipaserver.ca import install as ca_install
        from ipaserver.ca import errors as ca_errors
        cert = x509.load_certificate_from_file(self.cert_file)
        chain = []
        if self.cert_chain_file:
            chain = x509.load_certificate_list_from_file(
                self.cert_chain_file)
        cert_der = cert.public_bytes(x509.Encoding.DER)
        chain_der = [c.public_bytes(x509.Encoding.DER) for c in chain
                     if c.public_bytes(x509.Encoding.DER) != cert_der]
        token = self._get_runtime().token
        try:
            ca_install.import_ca_certificate(token, cert_der, chain_der)
        except ca_errors.CAError as e:
            raise RuntimeError(
                "The external CA certificate cannot be used: {}".format(e))
        self.delete_state(EXTERNAL_CA_STEP)

    def _create_self_signed_ca(self):
        from ipaserver.ca import install as ca_install
        token = self._get_runtime().token
        cert_der = ca_install.create_self_signed_ca(
            token, ca_constants.CA_SIGNING_NICKNAME, self.ca_subject,
            self.ca_cert_signing_algorithm)
        ca_install.import_ca_certificate(token, cert_der)

    def _create_backend(self):
        from ipaserver.install import dsinstance
        dsinstance.ensure_ipaca_backend(api.Backend.ldap2)

    def _wait_for_domain_topology(self):
        """Let the topology plugin finish the domain segment merge.

        The total init of o=ipaca takes that backend offline. A domain
        segment merge running meanwhile (queued 20 s after the last DS
        restart of the replica install) fails its referint search of
        o=ipaca, so the obsolete one-way segment survives forever.
        pkispawn gave Dogtag replicas minutes between the DS restart and
        the init; the native CA reaches the init within seconds.
        """
        replication.wait_for_segment_merge(
            api.Backend.ldap2, api.env.basedn, 'domain', self.fqdn,
            self.master_host)

    def _setup_replication(self):
        repl = replication.CAReplicationManager(self.realm, self.fqdn)
        repl.setup_cs_replication(self.master_host)
        self._update_topology()

    def _update_topology(self):
        """Activate the topology management of the o=ipaca segments."""
        self._ldap_update([paths.CA_TOPOLOGY_ULDIF], basedir=None)

    def _finalize_replication(self):
        repl = replication.CAReplicationManager(self.realm, self.fqdn)
        repl.finalize_replica_config(self.master_host)

    def _install_schema(self):
        from ipaserver.ca import install as ca_install
        ca_install.install_schema(api.Backend.ldap2)

    def _create_dit(self):
        """``o=ipaca`` containers, default groups and the ACL resources.

        On a replica this runs after the replication of ``o=ipaca`` was
        initialised and only adds what is missing (no replication
        conflicts).
        """
        from ipaserver.ca import config as ca_config
        from ipaserver.ca import install as ca_install
        conn = api.Backend.ldap2
        config = self._config
        if config is None:
            # replica: ipa-ca.conf is written after the time zone of the
            # replicated records is known; the defaults serve create_dit
            config = ca_config.load_config(None)
        ca_install.create_dit(conn, config)
        ca_install.create_default_groups(conn)
        ca_install.add_acl_resources(conn)

    def _create_indexes(self):
        from ipaserver.ca import install as ca_install
        ca_install.create_indexes(api.Backend.ldap2)

    def _setup_acme(self):
        from ipaserver.ca import install as ca_install
        ca_install.setup_acme(api.Backend.ldap2, self.fqdn)

    def _detect_timezone(self):
        """R-T1: the zone of the stored Dogtag dates decides
        ``[global] dogtag_timezone``."""
        from ipaserver.ca import install as ca_install
        from ipaserver.ca import errors as ca_errors
        host_zone = _host_timezone()
        try:
            detected = ca_install.detect_dogtag_timezone(
                api.Backend.ldap2, host_zone=host_zone)
        except ca_errors.CAError as e:
            if _explicit_timezone() is None:
                raise RuntimeError(
                    "{} Run the installation again with {}=<IANA zone> "
                    "in the environment.".format(e, TIMEZONE_ENV))
            detected = None
        self.dogtag_timezone = choose_dogtag_timezone(
            detected, host_zone, _explicit_timezone())
        logger.debug("dogtag_timezone: %s (detected %s, host %s)",
                     self.dogtag_timezone, detected, host_zone)

    def _import_replica_keys(self):
        from ipaserver.ca import install as ca_install
        from ipaserver.ca import errors as ca_errors
        if self._custodia is None:
            raise RuntimeError("A Custodia peer is required to install a "
                               "CA replica")
        runtime = self._get_runtime()
        try:
            imported = ca_install.install_replica_keys(
                self._config, runtime.token, self._custodia.fetch_ca_key)
        except ca_errors.NotSupported as e:
            raise RuntimeError(str(e))
        logger.debug("Imported the shared keys %s", imported)
        # the keys were written by pk12util: open the token again
        self._close_runtime()

    def _create_host_authority(self):
        from ipaserver.ca import install as ca_install
        ca_install.create_host_authority(self._get_runtime())

    def _record_ca_certificate(self):
        """The CA certificate record in o=ipaca (pkispawn imports it):
        cert-show and OCSP of the CA certificate need it."""
        from ipaserver.ca import install as ca_install
        runtime = self._get_runtime()
        ca_install.record_ca_certificate(
            runtime,
            runtime.token.get_certificate(ca_constants.CA_SIGNING_NICKNAME))

    def _import_system_profiles(self):
        from ipaserver.ca import install as ca_install
        ca_install.import_profiles(self._get_runtime(),
                                   ca_install.NG_PROFILE_DIR, None)

    def _issue_system_certificates(self):
        from ipaserver.ca import install as ca_install
        runtime = self._get_runtime()
        token = runtime.token
        # keys of an individual type or size (--pki-config-override) are
        # generated first; issue_system_certificates reuses them
        for nickname, spec in self.system_keys.items():
            ca_install.generate_ca_key(
                token, key_type=spec.key_type,
                key_size=spec.key_size or 2048, curve=spec.curve,
                nickname=nickname)
        ca_install.issue_system_certificates(runtime, self.subject_base)

    def _issue_ra_certificate(self):
        from ipaserver.ca import install as ca_install
        from ipaserver.install.certs import get_key_type_and_strength
        keytype, keysize = get_key_type_and_strength(api.env.key_type_size)
        if keytype == 'rsa':
            key_size = int(keysize)
        else:
            logger.info("The RA key is an RSA-2048 key (the CA does not "
                        "generate %s keys)", keytype)
            key_size = 2048
        cert_der = ca_install.issue_ra_agent_certificate(
            self._get_runtime(), self.subject_base, key_size=key_size)
        self.ra_cert = x509.load_der_x509_certificate(cert_der)
        self._set_ra_cert_perms()

    def _create_ra_agent(self):
        """``uid=ipara,ou=people,o=ipaca`` with the RA certificate."""
        from ipaserver.ca import install as ca_install
        ca_install.create_agent(
            api.Backend.ldap2, ca_constants.RA_AGENT_UID,
            self.ra_cert.public_bytes(x509.Encoding.DER),
            ca_install.RA_AGENT_GROUPS)

    def _import_ra_key(self):
        import_ra_key(self._custodia)

    def _configure_autobind(self):
        from ipaserver.ca import install as ca_install
        uid, gid = _ipaca_ids()
        principal_dn = ca_constants.service_principal_dn(
            self.fqdn, self.realm, self.suffix)
        ca_install.configure_ldapi_autobind(api.Backend.ldap2, uid, gid,
                                            principal_dn)

    def _install_service_acis(self):
        from ipaserver.ca import install as ca_install
        ca_install.install_service_acis(api.Backend.ldap2, self.suffix,
                                        self.realm)

    def _register_security_domain(self):
        from ipaserver.ca import install as ca_install
        ca_install.register_security_domain(
            self._get_runtime(), self.fqdn, 'CA', domain_manager=True)

    def _enable_instance(self):
        """``cn=CA,cn=<fqdn>,cn=masters`` with the ``ngCA`` marker; the
        first CA is renewal master and CRL generation master."""
        from ipaserver.ca import install as ca_install
        self.backup_state('enabled', self.is_enabled())
        if self.replica:
            config = []
        else:
            config = [CA_RENEWAL_MASTER, CRL_GENERATION_MASTER]
        self.ldap_configure('CA', self.fqdn, None, self.suffix, config)
        ca_install.mark_ng_server(api.Backend.ldap2, self.suffix, self.fqdn,
                                  (ca_constants.SERVICE_CA,))
        if not self.replica:
            self._update_topology()

    def _setup_crl_publish_dir(self):
        from ipaserver.ca import install as ca_install
        ca_install.setup_crl_publish_dir(paths.PKI_CA_PUBLISH_DIR)

    def _export_ca_chain(self):
        """Write the CA certificate (and an external chain) to
        ``/etc/ipa/ca.crt`` and the client bundles; certificates already
        in ``/etc/ipa/ca.crt`` are kept."""
        token = self._get_runtime().token
        ca_der = token.get_certificate(ca_constants.CA_SIGNING_NICKNAME)
        certlist = [x509.load_der_x509_certificate(ca_der)]
        if self.external == 2 and self.cert_chain_file:
            certlist.extend(
                x509.load_certificate_list_from_file(self.cert_chain_file))
        if os.path.isfile(paths.IPA_CA_CRT):
            certlist.extend(
                x509.load_certificate_list_from_file(paths.IPA_CA_CRT))
        unique = []
        seen = set()
        for cert in certlist:
            der = cert.public_bytes(x509.Encoding.DER)
            if der in seen:
                continue
            seen.add(der)
            unique.append(cert)
        for path in [paths.IPA_CA_CRT,
                     paths.KDC_CA_BUNDLE_PEM,
                     paths.CA_BUNDLE_PEM]:
            x509.write_certificate_list(unique, path, mode=0o644)

    def _configure_hsm_nssdb(self):
        configure_hsm_nssdb(self.hsm_token_name, self.token_library_path)

    def _configure_httpd(self):
        from ipaserver.install import httpinstance
        httpinstance.configure_ipa_ca_httpd(
            self.fqdn, crl_generator=not self.replica)

    def _store_random_serial_number_state(self):
        """
        Save the Random Serial Number (RSN) version.

        The native CA issues random (RSNv3) serial numbers only.
        """
        if not self.random_serial_numbers:
            logger.info("The IPA CA always issues random serial numbers")
        value = 3
        dn = DN(('cn', ipalib.constants.IPA_CA_CN), api.env.container_ca,
                api.env.basedn)
        entry_attrs = api.Backend.ldap2.get_entry(dn)
        version = entry_attrs.single_value.get(
            "ipaCaRandomSerialNumberVersion", "-"
        )
        if str(version) == str(value):
            return
        entry_attrs['ipaCaRandomSerialNumberVersion'] = value
        api.Backend.ldap2.update_entry(entry_attrs)

    def _store_hsm_configuration_state(self):
        """
        Save the HSM token configuration.

        This data is used during replica install to determine whether
        the remote server uses an HSM.
        """
        if not self.hsm_token_name:
            return
        dn = DN(('cn', ipalib.constants.IPA_CA_CN), api.env.container_ca,
                api.env.basedn)
        entry_attrs = api.Backend.ldap2.get_entry(dn)
        entry_attrs['ipaCaHSMConfiguration'] = '{};{}'.format(
            self.hsm_token_name, self.token_library_path)
        api.Backend.ldap2.update_entry(entry_attrs)

    def _backup_ca_keys(self):
        if not self.override.backup_keys:
            logger.info("The CA keys are not backed up "
                        "(pki_backup_keys=False)")
            return
        password = self.override.backup_password or self.dm_password
        self._close_runtime()
        write_ca_key_backup(paths.CACERT_P12, password)

    def _restore_file_contexts(self):
        for top in (paths.IPA_CA_CONF_DIR, paths.IPA_CA_STATE_DIR):
            if not os.path.isdir(top):
                continue
            tasks.restore_context(top)
            for root, dirs, files in os.walk(top):
                for name in dirs + files:
                    tasks.restore_context(os.path.join(root, name))

    # -- uninstallation ------------------------------------------------

    def uninstall(self):
        """Remove the CA configuration, the token and the CRL files.

        The caller stops certmonger tracking first
        (:meth:`stop_tracking_certificates`) and removes the RA files.
        """
        from ipaserver.install import httpinstance

        if self.is_configured():
            self.print_msg("Unconfiguring CA")

        if self.is_installed():
            try:
                self.stop()
            except Exception as e:
                logger.debug("Stopping %s failed: %s", SERVICE_NAME, e)

        # just eat state
        self.restore_state("enabled")
        self.restore_state(EXTERNAL_CA_STEP)
        # the KRA shares the CA module (krainstance); it cannot outlive
        # the CA
        self.restore_state("kra_installed")
        self.restore_state("installed")

        try:
            remove_certmonger_renewal_helpers()
        except Exception as e:
            logger.warning("Failed to remove the certmonger CAs: %s", e)

        httpinstance.unconfigure_ipa_ca_httpd()

        # remove CRL files
        logger.debug("Remove old CRL files")
        try:
            for f in get_crl_files():
                logger.debug("Remove %s", f)
                ipautil.remove_file(f)
        except OSError as e:
            logger.warning("Error while removing old CRL files: %s", e)

        # remove CRL directory
        logger.debug("Remove CRL directory")
        if os.path.exists(paths.PKI_CA_PUBLISH_DIR):
            try:
                shutil.rmtree(paths.PKI_CA_PUBLISH_DIR)
            except OSError as e:
                logger.warning("Error while removing CRL publish "
                               "directory: %s", e)

        for directory in (paths.IPA_CA_CONF_DIR, paths.IPA_CA_STATE_DIR):
            if os.path.lexists(directory):
                ipautil.rmtree(directory)
        if os.path.isdir(paths.IPA_CA_LOG_DIR):
            for name in os.listdir(paths.IPA_CA_LOG_DIR):
                path = os.path.join(paths.IPA_CA_LOG_DIR, name)
                if os.path.isdir(path) and not os.path.islink(path):
                    ipautil.rmtree(path)
                else:
                    ipautil.remove_file(path)

        ipautil.remove_file(paths.CACERT_P12)
