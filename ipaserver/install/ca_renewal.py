#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""certmonger renewal of the IPA CA system certificates.

The system certificates of a CA server stay on certmonger. The three
certmonger CAs ``dogtag-ipa-ca-renew-agent``, ``-reuse`` and
``-selfsigned`` run the helper
``/usr/libexec/certmonger/ipa-ca-renew-agent-submit``
(:func:`renew_agent_main`; the old path ``dogtag-ipa-ca-renew-agent-submit``
is a symbolic link to it, so tracking requests of upgraded servers keep
working). The helper keeps the FreeIPA 4.13 decision tree:

* ``caSigningCert cert-pki-ca``: a self-signed CA certificate (or
  ``--force-self-signed``) is issued again with profile ``caCACert`` on the
  CA renewal master and published in ``cn=ca_renewal``; the other CA servers
  retrieve it from there. An externally signed CA certificate is renewed
  with ``ipa-cacert-manage``.
* the other shared certificates (CA audit, OCSP, subsystem, KRA transport,
  storage and audit, and the IPA RA certificate ``ipaCert``): the renewal
  master issues and publishes them in ``cn=ca_renewal``, the other CA
  servers poll ``cn=ca_renewal`` every 8 hours (with an HSM the token
  already holds the renewed certificate).
* lightweight CA certificates are renewed by ``ipa-ca.service``, never by
  certmonger; their requests are rejected, like every other subject (the
  native CA has no ``Server-Cert cert-pki-ca``).

Certificates are issued by certmonger's ``dogtag-ipa-renew-agent-submit
--jsonrpc-url https://<fqdn>/ipa/json``, i.e. by the IPA ``cert_request``
command. No approval option is passed: the native CA never clamps the
validity of a renewed host CA certificate to the old ``notAfter``.

The pre-save command ``stop_ipaca`` (:func:`stop_ca_main`) only takes the
renewal lock, because the native CA re-reads its token when the token
generation file changes. The post-save command ``renew_ca_cert <nickname>``
(:func:`renew_ca_cert_main`) publishes the renewed certificate to the CA
agent and authority entries on the renewal master, restores the NSS trust
flags, refreshes the external CA chain after a CA certificate renewal,
tells the CA processes to reload the token and releases the lock.
"""

import json
import logging
import os
import shutil
import sys
import syslog
import tempfile

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ipalib import api, errors, x509
from ipalib.constants import IPA_CA_CN, IPA_CA_NICKNAME
from ipalib.install import certmonger, certstore, sysrestore
from ipalib.install.kinit import kinit_keytab
from ipaplatform import services
from ipaplatform.paths import paths
from ipaplatform.tasks import tasks
from ipapython import ipautil
from ipapython.certdb import (
    NSSDatabase, TrustFlags, get_ca_nickname, parse_trust_flags)
from ipapython.dn import DN
from ipaserver.install import cainstance, certs, installutils

logger = logging.getLogger(__name__)

# Return codes of certmonger CA helpers (certmonger src/submit-e.h)
ISSUED = 0
WAIT = 1
REJECTED = 2
UNREACHABLE = 3
UNCONFIGURED = 4
WAIT_WITH_DELAY = 5
OPERATION_NOT_SUPPORTED_BY_HELPER = 6

#: how long a CA server waits for the renewal master to publish a renewed
#: shared certificate in cn=ca_renewal (seconds)
RETRIEVE_DELAY = 8 * 60 * 60
#: attempts and delay to publish a renewed certificate in cn=ca_renewal
STORE_ATTEMPTS = 10
STORE_RETRY_DELAY = 30

#: cn=ca_renewal name of the IPA RA certificate
RA_NICKNAME = 'ipaCert'
#: systemd unit of the native CA (renews lightweight CA certificates)
CA_SERVICE_UNIT = 'ipa-ca.service'
#: renewal lock owner shared by stop_ipaca and renew_ca_cert
CA_LOCK_OWNER = 'renew_ca_cert'

NSS_INTERNAL_TOKEN = 'internal'
NSS_INTERNAL_TOKEN_LABEL = 'NSS Certificate DB'
NSS_FIPS_TOKEN_LABEL = 'NSS FIPS 140-2 Certificate DB'


# ---------------------------------------------------------------------------
# CA token (NSS database of the CA, HSM)
# ---------------------------------------------------------------------------

def ng_ca_configured():
    """True when the native CA is configured on this server."""
    return cainstance.is_ca_installed_locally()


def ca_token_dir():
    """NSS database holding the CA system certificates."""
    if ng_ca_configured():
        return paths.IPA_CA_TOKEN_DIR
    # migration-only: a Dogtag CA that has not been converted yet (between
    # the RPM upgrade and ipa-server-upgrade) keeps its NSS database.
    return paths.PKI_TOMCAT_ALIAS_DIR


def _load_ca_config():
    from ipaserver.ca import config as ca_config
    return ca_config.load_config(paths.IPA_CA_CONF)


def hsm_token_name():
    """Name of the HSM token holding the CA keys, None for the softoken."""
    if ng_ca_configured():
        config = _load_ca_config()
        if config.token.type == 'pkcs11':
            return config.token.token_name
        return None
    # migration-only: Dogtag records its HSM in sysrestore module pki_hsm.
    sstore = sysrestore.StateFile(paths.SYSRESTORE)
    if sstore.get_state('pki_hsm', 'enabled'):
        return sstore.get_state('pki_hsm', 'token_name') or None
    return None


def token_nickname(nickname, token_name=None):
    """certutil nickname of a system certificate (``token:`` on an HSM)."""
    if token_name and token_name != NSS_INTERNAL_TOKEN:
        return '%s:%s' % (token_name, nickname)
    return nickname


def write_token_password_file(directory, token_name=None):
    """Write an NSS tools password file for the CA token.

    The file has one ``<token label>:<PIN>`` line per token: the NSS
    softoken and, with an HSM, the HSM token. It is created with mode 0600
    in *directory*, which the caller removes.

    :returns: path of the file
    :raises RuntimeError: when a PIN is not stored in ``password.conf``
    """
    if tasks.is_fips_enabled():
        internal_label = NSS_FIPS_TOKEN_LABEL
    else:
        internal_label = NSS_INTERNAL_TOKEN_LABEL
    lines = []
    pin = certmonger.get_pin(NSS_INTERNAL_TOKEN)
    if pin is not None:
        lines.append('%s:%s' % (internal_label, pin))
    if token_name and token_name != NSS_INTERNAL_TOKEN:
        hsm_pin = certmonger.get_pin(token_name)
        if hsm_pin is None:
            raise RuntimeError(
                "No PIN for the HSM token '%s' is stored" % token_name)
        lines.append('%s:%s' % (token_name, hsm_pin))
    path = os.path.join(directory, 'pwdfile.txt')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(''.join('%s\n' % line for line in lines))
    return path


def read_token_certificate(nickname, db=None, token_name=None):
    """Return the newest certificate stored under *nickname* in the CA
    token (python-cryptography based ``IPACertificate``).

    The native CA token is read with ``ipa-ca token show``, which knows
    the configured token (NSS softoken or HSM) and picks the newest of
    several certificates with the same nickname.

    :param db: NSSDatabase of a Dogtag CA (migration-only)
    :raises RuntimeError: when the certificate cannot be read
    """
    if ng_ca_configured():
        result = ipautil.run(
            [paths.IPA_CA_TOOL, 'token', 'show', nickname, '--json',
             '--pem'],
            raiseonerr=False, capture_output=True, capture_error=True)
        if result.returncode != 0:
            raise RuntimeError(
                "Cannot read certificate '%s' from the CA token: %s"
                % (nickname, result.error_output.strip()))
        try:
            pem = json.loads(result.output)['pem']
        except (ValueError, KeyError, TypeError) as e:
            raise RuntimeError(
                "Unexpected 'ipa-ca token show' output: %s" % e)
        return x509.load_pem_x509_certificate(pem.encode('ascii'))
    # migration-only: Dogtag NSS database before the conversion
    if db is None:
        db = NSSDatabase(nssdir=paths.PKI_TOMCAT_ALIAS_DIR)
    return db.get_cert(token_nickname(nickname, token_name))


def system_trust_flags(nickname):
    """NSS trust flags of a CA system certificate (``CT,C,C`` for the CA,
    ``u,u,Pu`` for the audit certificates, ``u,u,u`` otherwise)."""
    from ipaserver.ca import install as ca_install
    return ca_install.system_trust_flags(nickname)


def set_token_trust(db, nickname, token_name=None, flags=None):
    """Set the trust flags of a system certificate; False on failure."""
    if flags is None:
        flags = system_trust_flags(nickname)
    name = token_nickname(nickname, token_name)
    try:
        db.trust_root_cert(name, parse_trust_flags(flags))
    except RuntimeError as e:
        syslog.syslog(syslog.LOG_ERR,
                      "Updating trust on certificate %s failed in %s: %s"
                      % (name, db.secdir, e))
        return False
    syslog.syslog(syslog.LOG_NOTICE,
                  "Updated trust on certificate %s in %s to %s"
                  % (name, db.secdir, flags))
    return True


def update_token_ca_chain(db, ca_certs, realm):
    """Replace the CA certificates without a key in the CA token by
    *ca_certs* from the LDAP certificate store.

    :param ca_certs: ``[(cert, nickname, TrustFlags)]``; the realm
        nickname of the IPA CA is stored as ``caSigningCert cert-pki-ca``
    :returns: number of certificates added
    """
    if not ca_certs:
        logger.debug("no CA certificates to import into %s", db.secdir)
        return 0
    for ca_nick, ca_flags in db.list_certs():
        if ca_flags.has_key or not ca_flags.ca:
            continue
        # Delete *all* certificates that use the nickname
        while True:
            try:
                db.delete_cert(ca_nick)
            except ipautil.CalledProcessError:
                syslog.syslog(syslog.LOG_ERR,
                              "Failed to remove certificate %s" % ca_nick)
                break
            if not db.has_nickname(ca_nick):
                break
    realm_nickname = get_ca_nickname(realm)
    added = 0
    for ca_cert, ca_nick, ca_flags in ca_certs:
        if ca_nick == realm_nickname:
            ca_nick = IPA_CA_NICKNAME
        try:
            db.add_cert(ca_cert, ca_nick, ca_flags)
        except ipautil.CalledProcessError:
            syslog.syslog(syslog.LOG_ERR,
                          "Failed to add certificate %s" % ca_nick)
        else:
            added += 1
    return added


def bump_token_generation():
    """Make ipa-ca.service and the CA web application reload the token."""
    from ipaserver.ca import install as ca_install
    ca_install.bump_token_generation(_load_ca_config())


def find_lightweight_ca(conn, subject, api=api):
    """Return the ``cn=cas,cn=ca`` entry of the lightweight CA whose
    subject is *subject* (a DN), or None."""
    base = DN(api.env.container_ca, api.env.basedn)
    try:
        entries = conn.get_entries(
            base, conn.SCOPE_ONELEVEL, '(objectclass=ipaca)',
            ['cn', 'ipacaid', 'ipacasubjectdn'])
    except errors.NotFound:
        return None
    for entry in entries:
        if IPA_CA_CN in entry.get('cn', []):
            continue
        for value in entry.get('ipacasubjectdn', []):
            if DN(value) == subject:
                return entry
    return None


# ---------------------------------------------------------------------------
# certmonger CA helper (ipa-ca-renew-agent-submit)
# ---------------------------------------------------------------------------

_UNSET = object()


class RenewAgent:
    """One run of the certmonger CA helper.

    :param argv: helper arguments without ``--reuse-existing`` and
        ``--force-self-signed`` (they are forwarded to certmonger's
        ``dogtag-ipa-renew-agent-submit``)
    :param env: the certmonger environment (``CERTMONGER_*``); updated in
        place like ``os.environ`` in the 4.x helper
    """

    def __init__(self, api, argv, env, reuse_existing=False,
                 force_self_signed=False, stderr=None):
        self.api = api
        self.argv = list(argv)
        self.env = env
        self.reuse_existing = reuse_existing
        self.force_self_signed = force_self_signed
        self.stderr = stderr
        self._nickname = _UNSET
        self._renewal_master = None

    # -- request properties ------------------------------------------------

    def csr_subject(self):
        """Subject DN of ``CERTMONGER_CSR`` or None."""
        csr = self.env.get('CERTMONGER_CSR')
        if not csr:
            return None
        # Use the CSR, not CERTMONGER_REQ_SUBJECT: certmonger reverses
        # the RDN order for OpenSSL requests
        # (https://pagure.io/certmonger/issue/62).
        csr_obj = crypto_x509.load_pem_x509_csr(csr.encode('ascii'))
        if not csr_obj.subject:
            return None
        return DN(csr_obj.subject)

    def get_nickname(self):
        """cn=ca_renewal nickname of the request's subject or None."""
        if self._nickname is _UNSET:
            self._nickname = self._lookup_nickname()
        return self._nickname

    def _lookup_nickname(self):
        subject = self.csr_subject()
        if subject is None:
            return None
        subject_base = installutils.find_subject_base()
        if not subject_base:
            return None
        ca_subject_dn = installutils.lookup_ca_subject(self.api,
                                                       subject_base)
        return cainstance.get_ca_renewal_nickname(
            subject_base, ca_subject_dn, subject)

    def is_renewal_master(self):
        if self._renewal_master is None:
            ca = cainstance.CAInstance(host_name=self.api.env.host)
            self._renewal_master = bool(ca.is_renewal_master())
        return self._renewal_master

    def ldap_conn(self):
        return self.api.Backend.ldap2

    # -- dispatch ------------------------------------------------------------

    def select_handler(self):
        """Return the handler for this request (4.13 decision tree)."""
        nickname = self.get_nickname()
        if nickname == IPA_CA_NICKNAME:
            return self.renew_ca_cert
        if nickname:
            if self.is_renewal_master():
                return self.request_and_store_cert
            return self.retrieve_cert_continuous
        return self.reject_cert

    def run(self):
        return self.call_handler(self.select_handler())

    def call_handler(self, handler):
        """
        Request handler call wrapper

        Before calling the handler, get the original profile name and cookie
        from the provided cookie, if there is one. If the profile name does
        not match the requested profile name, drop the cookie and restart
        the request.

        After calling the handler, put the requested profile name and cookie
        returned by the handler in a new cookie and return it.
        """
        env = self.env
        operation = env['CERTMONGER_OPERATION']
        if operation == 'POLL':
            cookie = env.pop('CERTMONGER_CA_COOKIE', None)
            if cookie is None:
                return (UNCONFIGURED, "Cookie not provided")
            if len(cookie) > 0:
                try:
                    context = json.loads(cookie)
                    if not isinstance(context, dict):
                        raise TypeError
                except (TypeError, ValueError):
                    return (UNCONFIGURED, "Invalid cookie: %r" % cookie)
            else:
                # Reconstruct the data for the missing cookie. Sanity
                # checking is done elsewhere, when needed.
                context = dict(cookie=u'')
                profile = env.get('CERTMONGER_CA_PROFILE')
                if profile is not None:
                    profile = profile.encode('ascii').decode(
                        'raw_unicode_escape')
                context['profile'] = profile

            if 'profile' in context:
                profile = context.pop('profile')
                try:
                    if profile is not None:
                        if not isinstance(profile, str):
                            raise TypeError
                        profile = (profile.encode('raw_unicode_escape')
                                   .decode('ascii'))
                except (TypeError, UnicodeEncodeError):
                    return (UNCONFIGURED,
                            "Invalid 'profile' in cookie: %r" % profile)
            else:
                return (UNCONFIGURED, "No 'profile' in cookie")

            # If profile has changed between SUBMIT and POLL, restart request
            if env.get('CERTMONGER_CA_PROFILE') != profile:
                env['CERTMONGER_OPERATION'] = 'SUBMIT'
                context = {}

            if 'cookie' in context:
                cookie = context.pop('cookie')
                try:
                    if not isinstance(cookie, str):
                        raise TypeError
                    cookie = cookie.encode('raw_unicode_escape').decode(
                        'ascii')
                except (TypeError, UnicodeEncodeError):
                    return (UNCONFIGURED,
                            "Invalid 'cookie' in cookie: %r" % cookie)
                env['CERTMONGER_CA_COOKIE'] = cookie
        else:
            context = {}

        result = handler()

        if result[0] in (WAIT, WAIT_WITH_DELAY):
            context['cookie'] = (result[-1].encode('ascii')
                                 .decode('raw_unicode_escape'))

        profile = env.get('CERTMONGER_CA_PROFILE')
        if profile is not None:
            profile = profile.encode('ascii').decode('raw_unicode_escape')
        context['profile'] = profile

        cookie = json.dumps(context)
        env['CERTMONGER_CA_COOKIE'] = cookie
        if result[0] in (WAIT, WAIT_WITH_DELAY):
            result = result[:-1] + (cookie,)

        return result

    # -- handlers ------------------------------------------------------------

    def renewal_agent_args(self):
        """Command line of certmonger's JSON-RPC capable Dogtag helper."""
        return (
            [
                paths.DOGTAG_IPA_RENEW_AGENT_SUBMIT,
                "--cafile", paths.IPA_CA_CRT,
                "--certfile", paths.RA_AGENT_PEM,
                "--keyfile", paths.RA_AGENT_KEY,
            ]
            + self.argv
            + ['--submit-option', "requestor_name=IPA"]
            + ['--force-new']
            + ['--jsonrpc-url', 'https://%s/ipa/json' % self.api.env.host]
        )

    def request_cert(self):
        """
        Request a certificate from the IPA CA (IPA cert_request command).
        """
        if self.reuse_existing:
            cert = self.env.get('CERTMONGER_CERTIFICATE')
            if cert:
                return (ISSUED, cert)
            else:
                return (REJECTED, "New certificate requests not supported")

        syslog.syslog(syslog.LOG_NOTICE,
                      "Forwarding request to dogtag-ipa-renew-agent")

        result = ipautil.run(self.renewal_agent_args(), raiseonerr=False,
                             env=self.env, capture_output=True,
                             capture_error=True)
        stderr = self.stderr if self.stderr is not None else \
            sys.stderr.buffer
        stderr.write(result.raw_error_output)
        stderr.flush()

        syslog.syslog(syslog.LOG_NOTICE,
                      "dogtag-ipa-renew-agent returned %d"
                      % result.returncode)

        stdout = result.output
        if stdout.endswith('\n'):
            stdout = stdout[:-1]

        rc = result.returncode
        if rc == WAIT_WITH_DELAY:
            delay, _sep, cookie = stdout.partition('\n')
            return (rc, delay, cookie)
        else:
            return (rc, stdout)

    def store_cert(self):
        """
        Store the certificate in cn=ca_renewal.
        """
        operation = self.env.get('CERTMONGER_OPERATION')
        if operation == 'SUBMIT':
            attempts = 0
        elif operation == 'POLL':
            cookie = self.env.get('CERTMONGER_CA_COOKIE')
            if not cookie:
                return (UNCONFIGURED, "Cookie not provided")

            try:
                attempts = int(cookie)
            except ValueError:
                return (UNCONFIGURED, "Invalid cookie: %r" % cookie)
        else:
            return (OPERATION_NOT_SUPPORTED_BY_HELPER,)

        nickname = self.get_nickname()
        if not nickname:
            return (REJECTED, "Nickname could not be determined")

        cert = self.env.get('CERTMONGER_CERTIFICATE')
        if not cert:
            return (REJECTED, "New certificate requests not supported")
        cert = x509.load_pem_x509_certificate(cert.encode('ascii'))

        try:
            cainstance.update_ca_renewal_entry(self.ldap_conn(), nickname,
                                               cert)
        except Exception as e:
            attempts += 1
            if attempts < STORE_ATTEMPTS:
                syslog.syslog(
                    syslog.LOG_ERR,
                    "Updating renewal certificate failed: %s. Sleeping %ds"
                    % (e, STORE_RETRY_DELAY))
                return (WAIT_WITH_DELAY, STORE_RETRY_DELAY, str(attempts))
            else:
                syslog.syslog(
                    syslog.LOG_ERR,
                    "Giving up. To retry storing the certificate, resubmit "
                    "the request with CA \"dogtag-ipa-ca-renew-agent-reuse\"")

        return (ISSUED, cert.public_bytes(x509.Encoding.PEM).decode('ascii'))

    def request_and_store_cert(self):
        """
        Request a certificate from the IPA CA and store it in cn=ca_renewal.
        """
        env = self.env
        operation = env.get('CERTMONGER_OPERATION')
        if operation == 'SUBMIT':
            state = 'request'
            cookie = None
        elif operation == 'POLL':
            cookie = env.get('CERTMONGER_CA_COOKIE')
            if not cookie:
                return (UNCONFIGURED, "Cookie not provided")

            state, _sep, cookie = cookie.partition(':')
            if state not in ('request', 'store'):
                return (UNCONFIGURED,
                        "Invalid cookie: %r" % env['CERTMONGER_CA_COOKIE'])
        else:
            return (OPERATION_NOT_SUPPORTED_BY_HELPER,)

        if state == 'request':
            if cookie is None:
                env['CERTMONGER_OPERATION'] = 'SUBMIT'
            else:
                env['CERTMONGER_CA_COOKIE'] = cookie

            result = self.call_handler(self.request_cert)
            if result[0] == WAIT:
                return (result[0], 'request:%s' % result[1])
            elif result[0] == WAIT_WITH_DELAY:
                return (result[0], result[1], 'request:%s' % result[2])
            elif result[0] != ISSUED:
                return result
            else:
                cert = result[1]
                cookie = None
        else:
            cert, _sep, cookie = cookie.partition(':')

        if cookie is None:
            env['CERTMONGER_OPERATION'] = 'SUBMIT'
        else:
            env['CERTMONGER_CA_COOKIE'] = cookie
        env['CERTMONGER_CERTIFICATE'] = cert

        result = self.call_handler(self.store_cert)
        if result[0] == WAIT:
            return (result[0], 'store:%s:%s' % (cert, result[1]))
        elif result[0] == WAIT_WITH_DELAY:
            return (result[0], result[1], 'store:%s:%s' % (cert, result[2]))
        else:
            return result

    def retrieve_or_reuse_cert(self):
        """
        Retrieve the certificate from cn=ca_renewal. If it is not available,
        reuse the current certificate.
        """
        nickname = self.get_nickname()
        if not nickname:
            return (REJECTED, "Nickname could not be determined")

        cert = self.env.get('CERTMONGER_CERTIFICATE')
        if not cert:
            return (REJECTED, "New certificate requests not supported")
        cert = x509.load_pem_x509_certificate(cert.encode('ascii'))

        dn = DN(('cn', nickname), self.api.env.container_ca_renewal,
                self.api.env.basedn)
        try:
            entry = self.ldap_conn().get_entry(dn, ['usercertificate'])
        except errors.NotFound:
            pass
        else:
            cert = entry.single_value['usercertificate']

        return (ISSUED, cert.public_bytes(x509.Encoding.PEM).decode('ascii'))

    def retrieve_cert_continuous(self):
        """
        Retrieve the renewed certificate from cn=ca_renewal. Repeat every
        eight hours until the certificate is available.
        """
        old_cert = self.env.get('CERTMONGER_CERTIFICATE')
        if old_cert:
            old_cert = x509.load_pem_x509_certificate(
                old_cert.encode('ascii'))

        result = self.call_handler(self.retrieve_or_reuse_cert)
        if result[0] != ISSUED or self.reuse_existing:
            return result

        new_cert = x509.load_pem_x509_certificate(result[1].encode('ascii'))
        if new_cert == old_cert:
            if (
                self.get_nickname() != RA_NICKNAME
                and hsm_token_name() is not None
            ):
                # HSMs must be networked so the renewed certificate is
                # already present, except for the RA certificate file.
                return (
                    ISSUED,
                    new_cert.public_bytes(x509.Encoding.PEM).decode("ascii"),
                )
            syslog.syslog(syslog.LOG_INFO,
                          "Updated certificate not available")
            # No cert available yet, tell certmonger to wait another 8 hours
            return (WAIT_WITH_DELAY, RETRIEVE_DELAY, '')

        return result

    def retrieve_cert(self):
        """
        Retrieve the renewed certificate from cn=ca_renewal.
        """
        result = self.call_handler(self.retrieve_cert_continuous)
        if result[0] == WAIT_WITH_DELAY:
            return (REJECTED, "Updated certificate not available")

        return result

    def renew_ca_cert(self):
        """
        Automatic renewal of the IPA CA certificate.
        """
        env = self.env
        csr = env.get('CERTMONGER_CSR')
        if not csr:
            return (UNCONFIGURED, "Certificate request not provided")
        csr = csr.encode('ascii')

        cert = env.get('CERTMONGER_CERTIFICATE')
        if not cert:
            return (REJECTED, "New certificate requests not supported")
        cert = x509.load_pem_x509_certificate(cert.encode('ascii'))
        request = crypto_x509.load_pem_x509_csr(csr)
        requested_key = request.public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        if requested_key != cert.public_key_info_bytes:
            return (REJECTED, "CA renewal must keep the current signing key. "
                    "Use ipa-cacert-manage renew.")
        is_self_signed = cert.is_self_signed()

        operation = env.get('CERTMONGER_OPERATION')
        if operation == 'SUBMIT':
            state = 'retrieve'

            if (
                (is_self_signed or self.force_self_signed)
                and not self.reuse_existing
                and self.is_renewal_master()
            ):
                state = 'request'

            csr_file = paths.IPA_CA_CSR
            try:
                with open(csr_file, 'wb') as f:
                    f.write(csr)
            except Exception as e:
                return (UNREACHABLE, "Failed to write %s: %s" % (csr_file, e))
        elif operation == 'POLL':
            cookie = env.get('CERTMONGER_CA_COOKIE')
            if not cookie:
                return (UNCONFIGURED, "Cookie not provided")

            state, _sep, cookie = cookie.partition(':')
            if state not in ('retrieve', 'request'):
                return (UNCONFIGURED,
                        "Invalid cookie: %r" % env['CERTMONGER_CA_COOKIE'])

            env['CERTMONGER_CA_COOKIE'] = cookie
        else:
            return (OPERATION_NOT_SUPPORTED_BY_HELPER,)

        if state == 'retrieve':
            result = self.call_handler(self.retrieve_cert)
            if (
                result[0] == REJECTED
                and not is_self_signed
                and not self.reuse_existing
            ):
                syslog.syslog(syslog.LOG_ALERT,
                              "Certificate with subject '%s' is about to "
                              "expire, use ipa-cacert-manage to renew it"
                              % (env.get("CERTMONGER_REQ_SUBJECT"),))
        else:
            profile = env.get('CERTMONGER_CA_PROFILE')
            env['CERTMONGER_CA_PROFILE'] = 'caCACert'
            result = self.call_handler(self.request_and_store_cert)
            if profile is not None:
                env['CERTMONGER_CA_PROFILE'] = profile
            else:
                env.pop('CERTMONGER_CA_PROFILE', None)

        if result[0] == WAIT:
            return (result[0], '%s:%s' % (state, result[1]))
        elif result[0] == WAIT_WITH_DELAY:
            return (result[0], result[1], '%s:%s' % (state, result[2]))
        else:
            return result

    def reject_cert(self):
        """Reject a subject that is not a shared system certificate."""
        subject = self.csr_subject()
        lwca = None
        if subject is not None:
            lwca = find_lightweight_ca(self.ldap_conn(), subject, self.api)
        if lwca is not None:
            message = (
                "Certificate of lightweight CA '%s' (%s) is renewed by %s, "
                "not by certmonger; stop tracking this request"
                % (lwca.get('cn', [''])[0], subject, CA_SERVICE_UNIT))
            syslog.syslog(syslog.LOG_WARNING, message)
        else:
            message = ("Subject '%s' is not a system certificate of the IPA "
                       "CA" % (subject,))
            syslog.syslog(syslog.LOG_ERR, message)
        return (REJECTED, message)


def _pop_flag(argv, flag):
    if flag in argv:
        argv.remove(flag)
        return True
    return False


def renew_agent_main(argv=None, env=None, api=api, stdout=None):
    """Entry point of ``ipa-ca-renew-agent-submit``; returns the exit code.

    :param argv: ``sys.argv`` (program name first)
    :param env: certmonger environment (default ``os.environ``)
    """
    argv = list(sys.argv if argv is None else argv)
    env = os.environ if env is None else env
    stdout = stdout if stdout is not None else sys.stdout
    reuse_existing = _pop_flag(argv, '--reuse-existing')
    force_self_signed = _pop_flag(argv, '--force-self-signed')

    operation = env.get('CERTMONGER_OPERATION')
    if operation not in ('SUBMIT', 'POLL'):
        return OPERATION_NOT_SUPPORTED_BY_HELPER

    api.bootstrap(
        in_server=True, context='renew', confdir=paths.ETC_IPA, log=None
    )
    api.finalize()

    tmpdir = tempfile.mkdtemp(prefix="tmp-")
    certs.renewal_lock.acquire()
    try:
        principal = str('host/%s@%s' % (api.env.host, api.env.realm))
        ccache_filename = os.path.join(tmpdir, 'ccache')
        env['KRB5CCNAME'] = ccache_filename
        kinit_keytab(principal, paths.KRB5_KEYTAB, ccache_filename)

        api.Backend.ldap2.connect(ccache=ccache_filename)

        agent = RenewAgent(api, argv[1:], env,
                           reuse_existing=reuse_existing,
                           force_self_signed=force_self_signed)
        res = agent.run()
        for item in res[1:]:
            stdout.write('%s\n' % item)
        stdout.flush()
        return res[0]
    finally:
        if api.Backend.ldap2.isconnected():
            api.Backend.ldap2.disconnect()
        certs.renewal_lock.release()
        shutil.rmtree(tmpdir)


# ---------------------------------------------------------------------------
# certmonger pre-save (stop_ipaca) and post-save (renew_ca_cert) commands
# ---------------------------------------------------------------------------

def _dogtag_service():
    # migration-only: the Dogtag service of a server that is not converted
    return services.knownservices['pki_tomcatd']


def stop_ca_main(api=api):
    """``stop_ipaca``: take the renewal lock before certmonger saves.

    The native CA keeps running: its NSS database is an SQL database, and
    ``renew_ca_cert`` makes the CA processes reload the token afterwards.
    """
    certs.renewal_lock.acquire(CA_LOCK_OWNER)

    if ng_ca_configured():
        return
    # migration-only: Dogtag opens its NSS database read/write, so it is
    # stopped while certmonger saves into it (4.x stop_pkicad).
    api.bootstrap(
        in_server=True, context='restart', confdir=paths.ETC_IPA, log=None
    )
    api.finalize()
    dogtag_service = _dogtag_service()
    syslog.syslog(syslog.LOG_NOTICE,
                  "Stopping %s" % dogtag_service.service_name)
    try:
        dogtag_service.stop('pki-tomcat')
    except Exception as e:
        syslog.syslog(syslog.LOG_ERR, "Cannot stop %s: %s"
                      % (dogtag_service.service_name, e))
    else:
        syslog.syslog(syslog.LOG_NOTICE,
                      "Stopped %s" % dogtag_service.service_name)


def _publish_ca_certificate(api, db, cert, renewal_master):
    """CA certificate renewal: update the LDAP certificate store (renewal
    master) and re-import the CA chain into the CA token."""
    conn = api.Backend.ldap2
    if renewal_master:
        try:
            certstore.update_ca_cert(conn, api.env.basedn, cert)
        except errors.EmptyModlist:
            pass
        except Exception as e:
            syslog.syslog(syslog.LOG_ERR,
                          "Updating CA certificate failed: %s" % e)
    try:
        ca_certs = certstore.get_ca_certs_nss(
            conn, api.env.basedn, api.env.realm, False)
    except Exception as e:
        syslog.syslog(syslog.LOG_ERR,
                      "Failed to get external CA certificates from LDAP: %s"
                      % e)
        return []
    ca_certs = [(c, nick, flags) for c, nick, flags, _serial in ca_certs]
    update_token_ca_chain(db, ca_certs, api.env.realm)
    return ca_certs


def _trust_dogtag_chain(db, nickname, ca_certs):
    # migration-only: Dogtag's self-tests need serverAuth trust on the
    # root of an externally signed CA certificate (4.x renew_ca_cert).
    flags_by_nick = {nick: flags for _cert, nick, flags in ca_certs}
    for ca_nick in db.get_trust_chain(nickname)[-2:-1]:
        ca_flags = flags_by_nick.get(ca_nick)
        if ca_flags is None:
            continue
        usages = ca_flags.usages or set()
        db.trust_root_cert(ca_nick, TrustFlags(
            ca_flags.has_key, True, True, usages | {x509.EKU_SERVER_AUTH}))


def renew_ca_cert(nickname, api=api):
    """Post-save work after certmonger saved a renewed CA system
    certificate *nickname* (see the module documentation)."""
    ng = ng_ca_configured()
    dogtag_service = None
    if not ng:
        # migration-only: make sure Dogtag is stopped (see stop_ca_main)
        dogtag_service = _dogtag_service()
        if dogtag_service.is_running('pki-tomcat'):
            try:
                dogtag_service.stop('pki-tomcat')
            except Exception as e:
                syslog.syslog(syslog.LOG_ERR, "Cannot stop %s: %s"
                              % (dogtag_service.service_name, e))

    tmpdir = tempfile.mkdtemp(prefix="tmp-")
    try:
        token_name = hsm_token_name()
        pwd_file = write_token_password_file(tmpdir, token_name)
        db = NSSDatabase(nssdir=ca_token_dir(), pwd_file=pwd_file)
        cert = read_token_certificate(nickname, db=db, token_name=token_name)

        principal = str('host/%s@%s' % (api.env.host, api.env.realm))
        ccache_filename = os.path.join(tmpdir, 'ccache')
        kinit_keytab(principal, paths.KRB5_KEYTAB, ccache_filename)
        os.environ['KRB5CCNAME'] = ccache_filename

        api.Backend.ldap2.connect(ccache=ccache_filename)

        ca = cainstance.CAInstance(host_name=api.env.host)
        renewal_master = ca.is_renewal_master()
        if renewal_master:
            cainstance.update_people_entry(cert)
            cainstance.update_authority_entry(cert)

        if nickname == IPA_CA_NICKNAME:
            ca_certs = _publish_ca_certificate(api, db, cert,
                                               renewal_master)
            if not ng:
                _trust_dogtag_chain(db, nickname, ca_certs)
        set_token_trust(db, nickname, token_name)
    finally:
        if api.Backend.ldap2.isconnected():
            api.Backend.ldap2.disconnect()
        shutil.rmtree(tmpdir)

    if ng:
        bump_token_generation()
        syslog.syslog(syslog.LOG_NOTICE,
                      "Renewed %s; the CA reloads its token" % nickname)
        return

    # migration-only: start Dogtag again
    syslog.syslog(syslog.LOG_NOTICE,
                  "Starting %s" % dogtag_service.service_name)
    try:
        dogtag_service.start('pki-tomcat')
    except Exception as e:
        syslog.syslog(syslog.LOG_ERR, "Cannot start %s: %s"
                      % (dogtag_service.service_name, e))
    else:
        syslog.syslog(syslog.LOG_NOTICE,
                      "Started %s" % dogtag_service.service_name)


def renew_ca_cert_main(nickname, api=api):
    """``renew_ca_cert <nickname>``; always releases the renewal lock
    taken by ``stop_ipaca``."""
    try:
        if not nickname:
            raise RuntimeError("usage: renew_ca_cert <nickname>")
        api.bootstrap(
            in_server=True, context='restart', confdir=paths.ETC_IPA,
            log=None
        )
        api.finalize()
        renew_ca_cert(nickname, api)
    finally:
        certs.renewal_lock.release(CA_LOCK_OWNER)
