#
# Copyright (C) 2019  FreeIPA Contributors see COPYING for license
#

# ipa-cert-fix performs the following steps:
#
# 1. Confirm running as root (AdminTool.validate_options does this)
#
# 2. Confirm that the CA is installed and that DS is up.
#
# 3. Determine which of following certs (if any) need renewing
#     - CA system certificates in the CA token (audit, OCSP, subsystem,
#       KRA transport, storage and audit)
#     - IPA RA
#     - Apache HTTPS
#     - 389 LDAPS
#     - Kerberos KDC (PKINIT)
#
# 4. Stop ipa-ca.service and renew the CA system and RA certificates with
#    `ipa-ca cert-fix`, which signs them with the CA key in the token (no
#    running CA needed).
#
# 5. Renew the HTTPS, LDAPS and KDC certificates with
#    `ipa-ca offline-sign --serial-from` (same subject, key and extensions)
#    and install them.
#
# 6. Publish the renewed shared certificates in cn=ca_renewal and become
#    the CA renewal master.
#
# 7. ipactl restart

import datetime
from enum import Enum
import json
import logging
import os
import shutil
import tempfile

from ipalib import api
from ipalib import x509
from ipalib.constants import (
    CA_TRACKING_REQS, IPA_CA_NICKNAME, KRA_TRACKING_REQS)
from ipalib.facts import is_ipa_configured
from ipaplatform import services
from ipaplatform.paths import paths
from ipapython.admintool import AdminTool
from ipapython.certdb import NSSDatabase, EMPTY_TRUST_FLAGS
from ipapython.dn import DN
from ipapython.ipaldap import realm_to_serverid
from ipaserver.install import ca, ca_renewal, cainstance, dsinstance
from ipaserver.install.certs import is_ipa_issued_cert
from ipapython import ipautil

msg = """
                          WARNING

ipa-cert-fix is intended for recovery when expired certificates
prevent the normal operation of IPA.  It should ONLY be used
in such scenarios, and backup of the system, especially certificates
and keys, is STRONGLY RECOMMENDED.

"""

renewal_note = """
Note: Monitor the certmonger-initiated renewal of
certificates after ipa-cert-fix and wait for its completion before
any other administrative task.
"""

logger = logging.getLogger(__name__)

#: renewal window: certificates expiring within it are renewed
RENEWAL_WINDOW = datetime.timedelta(weeks=2)

#: cn=ca_renewal / ipa-ca cert-fix name of the IPA RA certificate
RA_NICKNAME = 'ipaCert'


def system_cert_nicknames():
    """CA system certificates renewed by ``ipa-ca cert-fix`` (the CA
    certificate is renewed with ipa-cacert-manage)."""
    nicknames = [n for n in CA_TRACKING_REQS if n != IPA_CA_NICKNAME]
    nicknames.extend(KRA_TRACKING_REQS)
    return nicknames


class IPACertType(Enum):
    IPARA = "IPA RA"
    HTTPS = "Apache HTTPS"
    LDAPS = "LDAP"
    KDC = "KDC"


#: profiles recorded for the certificates renewed by offline-sign
OFFLINE_SIGN_PROFILES = {
    IPACertType.HTTPS: 'caIPAserviceCert',
    IPACertType.LDAPS: 'caIPAserviceCert',
    IPACertType.KDC: 'KDCs_PKINIT_Certs',
}


class IPACertFix(AdminTool):
    command_name = "ipa-cert-fix"
    usage = "%prog"
    description = "Renew expired certificates."

    def validate_options(self):
        super(IPACertFix, self).validate_options(needs_root=True)

    def run(self):
        if not is_ipa_configured():
            print("IPA is not configured.")
            return 2

        if not cainstance.is_ca_installed_locally():
            print("CA is not installed on this server.")
            return 1

        if not os.path.exists(paths.IPA_CA_TOOL):
            print(
                "The '{}' tool is not available; cannot proceed.".format(
                    paths.IPA_CA_TOOL)
            )
            return 1

        api.bootstrap(in_server=True, confdir=paths.ETC_IPA)
        api.finalize()

        if not dsinstance.is_ds_running(realm_to_serverid(api.env.realm)):
            print(
                "The LDAP server is not running; cannot proceed."
            )
            return 1

        api.Backend.ldap2.connect()  # ensure DS is up

        subject_base = dsinstance.DsInstance().find_subject_base()
        if not subject_base:
            raise RuntimeError("Cannot determine certificate subject base.")

        ca_subject_dn = ca.lookup_ca_subject(api, subject_base)

        now = datetime.datetime.now(tz=datetime.timezone.utc) + \
            RENEWAL_WINDOW
        ca_cert = ca_renewal.read_token_certificate(IPA_CA_NICKNAME)
        if ca_cert.not_valid_after_utc <= now:
            logger.debug("CA signing cert is expired, exiting!")
            print(
                "The CA signing certificate is expired or will expire within "
                "the next two weeks.\n\nipa-cert-fix cannot proceed, please "
                "refer to the ipa-cacert-manage tool to renew the CA "
                "certificate before proceeding."
            )
            return 1

        certs, extra_certs, non_renewed = expired_certs(now)

        if not certs and not extra_certs:
            print("Nothing to do.")
            return 0

        print(msg)

        print_intentions(certs, extra_certs, non_renewed)

        response = ipautil.user_input('Enter "yes" to proceed')
        if response.lower() != 'yes':
            print("Not proceeding.")
            return 0
        print("Proceeding.")

        stop_ca_service()

        renewed = run_cert_fix(certs, extra_certs)
        replicate_system_certs(subject_base, ca_subject_dn, renewed)
        install_ipa_certs(subject_base, ca_subject_dn, extra_certs)

        if renewed:
            # we renewed a "shared" certificate, therefore we must
            # become the renewal master
            print("Becoming renewal master.")
            cainstance.CAInstance().set_renewal_master()

        print("Restarting IPA")
        ipautil.run(['ipactl', 'restart'], raiseonerr=True)

        print(renewal_note)
        return 0


def renew_expired_for_conversion(now=None):
    """Renew the expired CA system and RA certificates while a Dogtag CA is
    converted, before ipa-ca and httpd start with them.

    A Dogtag server whose RA certificate expired cannot be repaired with
    the 4.x ipa-cert-fix any more once the freeipa-ng packages replaced
    Dogtag, and the converted server could not talk to its own CA. The
    certificates are renewed offline with the token, like ipa-cert-fix
    does, and published in cn=ca_renewal; the server becomes the renewal
    master. Expired HTTP, LDAP and KDC certificates are left to
    ipa-cert-fix.

    :returns: the renewed nicknames (``ipaCert`` for the RA certificate)
    """
    if now is None:
        now = datetime.datetime.now(tz=datetime.timezone.utc)
    certs = expired_system_certs(now)
    extra = []
    ra_cert = x509.load_certificate_from_file(paths.RA_AGENT_PEM)
    if ra_cert.not_valid_after_utc <= now:
        extra.append((IPACertType.IPARA, ra_cert))
    if not certs and not extra:
        return []
    for nickname, cert in certs:
        logger.warning("Renewing the expired CA certificate %s (expired "
                       "%s)", nickname, cert.not_valid_after_utc)
    if extra:
        logger.warning("Renewing the expired IPA RA certificate (expired "
                       "%s)", ra_cert.not_valid_after_utc)
    renewed = run_cert_fix(certs, extra)
    subject_base = dsinstance.DsInstance().find_subject_base()
    if not subject_base:
        raise RuntimeError("Cannot determine certificate subject base.")
    ca_subject_dn = ca.lookup_ca_subject(api, subject_base)
    for nickname in renewed:
        if nickname == RA_NICKNAME:
            cert = x509.load_certificate_from_file(paths.RA_AGENT_PEM)
        else:
            cert = ca_renewal.read_token_certificate(nickname)
        replicate_cert(subject_base, ca_subject_dn, cert)
    if renewed:
        cainstance.CAInstance().set_renewal_master()
    return renewed


def expired_certs(now):
    expired_ipa, non_renew_ipa = expired_ipa_certs(now)
    return expired_system_certs(now), expired_ipa, non_renew_ipa


def expired_system_certs(now):
    """
    Determine which CA system certificates of the token are expired, or
    close to expiry.

    Return a list of (nickname, cert) pairs.

    """
    certs = []
    for nickname in system_cert_nicknames():
        try:
            cert = ca_renewal.read_token_certificate(nickname)
        except RuntimeError as e:
            logger.debug("%s", e)  # not on this server (e.g. no KRA)
            continue
        if cert.not_valid_after_utc <= now:
            certs.append((nickname, cert))

    return certs


def expired_ipa_certs(now):
    """
    Determine which IPA certs are expired, or close to expiry.

    Return a list of (IPACertType, cert) pairs.

    """
    certs = []
    non_renewed = []

    # IPA RA
    cert = x509.load_certificate_from_file(paths.RA_AGENT_PEM)
    if cert.not_valid_after_utc <= now:
        certs.append((IPACertType.IPARA, cert))

    # Apache HTTPD
    cert = x509.load_certificate_from_file(paths.HTTPD_CERT_FILE)
    if cert.not_valid_after_utc <= now:
        if not is_ipa_issued_cert(api, cert):
            non_renewed.append((IPACertType.HTTPS, cert))
        else:
            certs.append((IPACertType.HTTPS, cert))

    # LDAPS
    serverid = realm_to_serverid(api.env.realm)
    ds = dsinstance.DsInstance(realm_name=api.env.realm)
    ds_dbdir = dsinstance.config_dirname(serverid)
    ds_nickname = ds.get_server_cert_nickname(serverid)
    db = NSSDatabase(nssdir=ds_dbdir)
    cert = db.get_cert(ds_nickname)
    if cert.not_valid_after_utc <= now:
        if not is_ipa_issued_cert(api, cert):
            non_renewed.append((IPACertType.LDAPS, cert))
        else:
            certs.append((IPACertType.LDAPS, cert))

    # KDC
    cert = x509.load_certificate_from_file(paths.KDC_CERT)
    if cert.not_valid_after_utc <= now:
        if not is_ipa_issued_cert(api, cert):
            non_renewed.append((IPACertType.KDC, cert))
        else:
            certs.append((IPACertType.KDC, cert))

    return certs, non_renewed


def print_intentions(system_certs, ipa_certs, non_renewed):
    print("The following certificates will be renewed:")
    print()

    for nickname, cert in system_certs:
        print_cert_info("CA", nickname, cert)

    for certtype, cert in ipa_certs:
        print_cert_info("IPA", certtype.value, cert)

    if non_renewed:
        print(
            "The following certificates will NOT be renewed because "
            "they were not issued by the IPA CA:"
        )
        print()

        for certtype, cert in non_renewed:
            print_cert_info("IPA", certtype.value, cert)


def print_cert_info(context, desc, cert):
    print("{} {} certificate:".format(context, desc))
    print("  Subject: {}".format(DN(cert.subject)))
    print("  Serial:  {}".format(cert.serial_number))
    print("  Expires: {}".format(cert.not_valid_after_utc))
    print()


def stop_ca_service():
    """``ipa-ca cert-fix`` and ``offline-sign`` refuse to run while
    ipa-ca.service runs (the CA key is used offline).

    Stopped unconditionally: ``is_running()`` is the readiness check
    (unit active and getStatus ``running``), which fails exactly when
    the certificates have expired or httpd is down, while the unit still
    runs.
    """
    ca_service = services.knownservices.ipa_ca
    print("Stopping %s" % ca_service.service_name)
    ca_service.stop()


def cert_fix_args(certs, extra_certs):
    """``ipa-ca cert-fix`` arguments for the system and RA certificates."""
    args = ['cert-fix', '--json']
    for nickname, _cert in certs:
        args.extend(['--renew', nickname])
    if any(certtype is IPACertType.IPARA for certtype, _ in extra_certs):
        args.extend(['--renew', RA_NICKNAME])
    return args


def run_cert_fix(certs, extra_certs):
    """Renew the CA system and RA certificates with ``ipa-ca cert-fix``.

    :returns: nicknames renewed (``ipaCert`` for the RA certificate)
    :raises RuntimeError: when a certificate was not renewed
    """
    args = cert_fix_args(certs, extra_certs)
    if len(args) == 2:
        return []
    result = ipautil.run([paths.IPA_CA_TOOL] + args, raiseonerr=False,
                         capture_output=True, capture_error=True)
    try:
        report = json.loads(result.output)
    except (TypeError, ValueError):
        raise RuntimeError(
            "ipa-ca cert-fix failed: {}".format(
                (result.error_output or result.output).strip()))
    renewed = []
    failures = []
    for entry in report.get('renewed', []):
        if 'error' in entry:
            failures.append('{}: {}'.format(entry['nickname'],
                                            entry['error']))
        else:
            renewed.append(entry['nickname'])
            if not entry.get('stored', True):
                logger.warning(
                    "The certificate record of %s was not stored in LDAP; "
                    "replay the LDIF printed by ipa-ca", entry['nickname'])
    if failures or result.returncode != 0:
        raise RuntimeError(
            "ipa-ca cert-fix failed to renew: {}".format(
                '; '.join(failures) or result.error_output.strip()))
    return renewed


def replicate_system_certs(subject_base, ca_subject_dn, renewed):
    """Print and publish the renewed CA system and RA certificates."""
    for nickname in renewed:
        if nickname == RA_NICKNAME:
            cert = x509.load_certificate_from_file(paths.RA_AGENT_PEM)
            print_cert_info("Renewed IPA", IPACertType.IPARA.value, cert)
        else:
            cert = ca_renewal.read_token_certificate(nickname)
            print_cert_info("Renewed CA", nickname, cert)
        replicate_cert(subject_base, ca_subject_dn, cert)


def offline_sign(old_cert, profile, tmpdir):
    """Renew *old_cert* (same subject, key and extensions) with
    ``ipa-ca offline-sign --serial-from``; returns the new certificate."""
    serial = old_cert.serial_number
    old_path = os.path.join(tmpdir, '{}.pem'.format(serial))
    new_path = os.path.join(tmpdir, '{}-renewed.pem'.format(serial))
    with open(old_path, 'wb') as f:
        f.write(old_cert.public_bytes(x509.Encoding.PEM))
    ipautil.run([paths.IPA_CA_TOOL, 'offline-sign',
                 '--serial-from', old_path, '--profile', profile,
                 '--out', new_path], raiseonerr=True)
    return x509.load_certificate_from_file(new_path), new_path


def install_ipa_certs(subject_base, ca_subject_dn, certs):
    """Renew, print and install the HTTPS, LDAPS and KDC certificates."""
    tmpdir = tempfile.mkdtemp(prefix='ipa-cert-fix-')
    try:
        for certtype, oldcert in certs:
            if certtype is IPACertType.IPARA:
                continue  # renewed by ipa-ca cert-fix
            cert, cert_path = offline_sign(
                oldcert, OFFLINE_SIGN_PROFILES[certtype], tmpdir)
            print_cert_info("Renewed IPA", certtype.value, cert)

            if certtype is IPACertType.HTTPS:
                shutil.copyfile(cert_path, paths.HTTPD_CERT_FILE)
            elif certtype is IPACertType.LDAPS:
                serverid = realm_to_serverid(api.env.realm)
                ds = dsinstance.DsInstance(realm_name=api.env.realm)
                ds_dbdir = dsinstance.config_dirname(serverid)
                db = NSSDatabase(nssdir=ds_dbdir)
                ds_nickname = ds.get_server_cert_nickname(serverid)
                db.delete_cert(ds_nickname)
                db.import_pem_cert(ds_nickname, EMPTY_TRUST_FLAGS, cert_path)
            elif certtype is IPACertType.KDC:
                shutil.copyfile(cert_path, paths.KDC_CERT)
    finally:
        shutil.rmtree(tmpdir)


def replicate_cert(subject_base, ca_subject_dn, cert):
    nickname = cainstance.get_ca_renewal_nickname(
        subject_base, ca_subject_dn, DN(cert.subject))
    if nickname:
        cainstance.update_ca_renewal_entry(api.Backend.ldap2, nickname, cert)
