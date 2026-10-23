#
# Copyright (C) 2020  FreeIPA Contributors see COPYING for license
#

"""
Module provides tests for ipa-cert-fix CLI.
"""
from datetime import datetime, date
import pytest
import time

import logging
from ipalib import x509
from ipaplatform.paths import paths
from ipapython.ipaldap import realm_to_serverid
from ipatests.pytest_ipa.integration import ca_backend, tasks
from ipatests.test_integration.base import IntegrationTest
from ipatests.test_integration.test_caless import CALessBase, ipa_certs_cleanup
from ipatests.test_integration.test_cert import get_certmonger_fs_id

logger = logging.getLogger(__name__)


def server_install_teardown(func):
    def wrapped(*args):
        master = args[0].master
        try:
            func(*args)
        finally:
            ipa_certs_cleanup(master)
    return wrapped


def check_status(host, cert_count, state, timeout=600):
    """Helper method to check that if all the certs are in given state
    :param host: the host
    :param cert_count: no of cert to look for
    :param state: state to check for
    :param timeout: max time in seconds to wait for the state
    """
    for _i in range(0, timeout, 10):
        result = host.run_command(['getcert', 'list'])
        count = result.stdout_text.count(f"status: {state}")
        logger.info("cert count in %s state : %s", state, count)
        if int(count) == cert_count:
            break
        time.sleep(10)
    else:
        raise RuntimeError("request timed out")

    return count


def needs_resubmit(host, req_id):
    """Helper method to identify if cert request needs to be resubmitted
    :param host: the host
    :param req_id: request id to perform operation for

    Returns True if resubmit needed else False
    """
    # check if cert is in monitoring state
    tasks.wait_for_certmonger_status(
        host, ('MONITORING'), req_id, timeout=600
    )

    # check if cert is valid and not expired
    cmd = host.run_command(
        'getcert list -i {} | grep expires'.format(req_id)
    )
    cert_expiry = cmd.stdout_text.split(' ')
    cert_expiry = datetime.strptime(cert_expiry[1], '%Y-%m-%d').date()
    if cert_expiry > date.today():
        return False
    else:
        return True


def get_cert_expiry(host, nssdb_path, cert_nick):
    """Method to get cert expiry date of given certificate

    :param host: the host
    :param nssdb_path: nssdb path of certificate
    :param cert_nick: certificate nick name for extracting cert from nssdb
    """
    # get initial expiry date to compare later with renewed cert
    host.run_command([
        'certutil', '-L', '-a',
        '-d', nssdb_path,
        '-n', cert_nick,
        '-o', '/root/cert.pem'
    ])
    data = host.get_file_contents('/root/cert.pem')
    cert = x509.load_pem_x509_certificate(data)
    return cert.not_valid_after_utc


def tracked_cert_count(host, kra=False):
    """Number of certmonger requests of a CA server: the system
    certificates of the CA token plus RA, HTTP, LDAP and KDC."""
    return ca_backend.get_ca_backend(host).tracked_request_count(kra=kra)


def expired_cert_count(host, kra=False):
    """Requests that turn CA_UNREACHABLE after the date moved by three
    years: all but the (20 years valid) CA signing certificate."""
    return tracked_cert_count(host, kra=kra) - 1


def cert_file_expiry(host, path):
    """notAfter of a PEM certificate file on *host*."""
    cert = x509.load_pem_x509_certificate(host.get_file_contents(path))
    return cert.not_valid_after_utc


def replica_followed_cert(replica):
    """``(expiry function, request lookup)`` of the certificate that shows
    that ipa-cert-fix on a replica renewed what it had to.

    Dogtag replicas have their own HTTPS certificate (Server-Cert
    cert-pki-ca) that only ipa-cert-fix on the replica renews. The native
    CA has no per-server CA certificate (D-CA-10); the replica follows
    the shared RA agent certificate renewed on the renewal master.
    """
    backend = ca_backend.get_ca_backend(replica)
    if backend.native:
        return (lambda: cert_file_expiry(replica, paths.RA_AGENT_PEM),
                ['getcert', 'list', '-f', paths.RA_AGENT_PEM])
    return (lambda: get_cert_expiry(replica, backend.token_dir,
                                    ca_backend.SERVER_CERT_NICKNAME),
            ['getcert', 'list', '-d', backend.token_dir,
             '-n', ca_backend.SERVER_CERT_NICKNAME])


def check_replica_cert_fix(master, replica):
    """Renew the expired certificates of *replica* after ipa-cert-fix
    repaired *master* (the renewal master)."""
    expiry, lookup = replica_followed_cert(replica)
    backend = ca_backend.get_ca_backend(replica)
    if not backend.native:
        # 'Server-Cert cert-pki-ca' cert will be in CA_UNREACHABLE state
        cmd = replica.run_command(lookup)
        req_id = get_certmonger_fs_id(cmd.stdout_text)
        tasks.wait_for_certmonger_status(
            replica, ('CA_UNREACHABLE'), req_id, timeout=600
        )
    # get initial expiry date to compare later with renewed cert
    initial_expiry = expiry()

    # check that HTTP,LDAP,PKINIT are renewed and in MONITORING state
    instance = realm_to_serverid(master.domain.realm)
    dirsrv_cert = paths.ETC_DIRSRV_SLAPD_INSTANCE_TEMPLATE % instance
    for cert in (paths.KDC_CERT, paths.HTTPD_CERT_FILE):
        cmd = replica.run_command(
            ['getcert', 'list', '-f', cert]
        )
        req_id = get_certmonger_fs_id(cmd.stdout_text)
        tasks.wait_for_certmonger_status(
            replica, ('MONITORING'), req_id, timeout=600
        )

    cmd = replica.run_command(
        ['getcert', 'list', '-d', dirsrv_cert]
    )
    req_id = get_certmonger_fs_id(cmd.stdout_text)
    tasks.wait_for_certmonger_status(
        replica, ('MONITORING'), req_id, timeout=600
    )

    # check if replication working fine
    testuser = 'testuser1'
    password = 'Secret@123'
    stdin = (f"{master.config.admin_password}\n"
             f"{master.config.admin_password}\n"
             f"{master.config.admin_password}\n")
    master.run_command(['kinit', 'admin'], stdin_text=stdin)
    tasks.user_add(master, testuser, password=password)
    replica.run_command(['kinit', 'admin'], stdin_text=stdin)
    replica.run_command(['ipa', 'user-show', testuser])

    # renew shared certificates by resubmitting to certmonger
    cmd = replica.run_command(
        ['getcert', 'list', '-f', paths.RA_AGENT_PEM]
    )
    req_id = get_certmonger_fs_id(cmd.stdout_text)
    if needs_resubmit(replica, req_id):
        replica.run_command(
            ['getcert', 'resubmit', '-i', req_id]
        )
        tasks.wait_for_certmonger_status(
            replica, ('MONITORING'), req_id, timeout=600
        )
    for cert_nick in (ca_backend.CA_AUDIT_NICKNAME,
                      ca_backend.OCSP_SIGNING_NICKNAME,
                      ca_backend.SUBSYSTEM_NICKNAME):
        cmd = replica.run_command(
            ['getcert', 'list',
             '-d', backend.token_dir,
             '-n', cert_nick]
        )
        req_id = get_certmonger_fs_id(cmd.stdout_text)
        if needs_resubmit(replica, req_id):
            replica.run_command(
                ['getcert', 'resubmit', '-i', req_id]
            )
            tasks.wait_for_certmonger_status(
                replica, ('MONITORING'), req_id, timeout=600
            )

    replica.run_command(
        ['ipa-cert-fix', '-v'], stdin_text='yes\n'
    )

    check_status(replica, tracked_cert_count(replica), "MONITORING")

    # Sometimes certmonger takes time to update the cert status
    # So check the certificate instead of relying on getcert command
    renewed_expiry = expiry()
    assert renewed_expiry > initial_expiry


@pytest.fixture
def expire_cert_critical():
    """
    Fixture to expire the certs by moving the system date using
    date -s command and revert it back
    """

    hosts = dict()

    def _expire_cert_critical(host, setup_kra=False):
        hosts['host'] = host
        # Do not install NTP as the test plays with the date
        tasks.install_master(host, setup_dns=False,
                             extra_args=['--no-ntp'])
        if setup_kra:
            tasks.install_kra(host)

        # move date to expire certs
        tasks.move_date(host, 'stop', '+3Years+1day')

    yield _expire_cert_critical

    host = hosts.pop('host')
    # Prior to uninstall remove all the cert tracking to prevent
    # errors from certmonger trying to check the status of certs
    # that don't matter because we are uninstalling.
    host.run_command(['systemctl', 'stop', 'certmonger'])
    # Important: run_command with a str argument is able to
    # perform shell expansion but run_command with a list of
    # arguments is not
    host.run_command('rm -fv ' + paths.CERTMONGER_REQUESTS_DIR + '*')
    tasks.uninstall_master(host)
    tasks.move_date(host, 'start', '-3Years-1day')


class TestIpaCertFix(IntegrationTest):
    @classmethod
    def uninstall(cls, mh):
        # Uninstall method is empty as the uninstallation is done in
        # the fixture
        pass

    @pytest.fixture
    def expire_ca_cert(self):
        tasks.install_master(self.master, setup_dns=False,
                             extra_args=['--no-ntp'])
        tasks.move_date(self.master, 'stop', '+20Years+1day')

        yield

        # Prior to uninstall remove all the cert tracking to prevent
        # errors from certmonger trying to check the status of certs
        # that don't matter because we are uninstalling.
        self.master.run_command(['systemctl', 'stop', 'certmonger'])
        # Important: run_command with a str argument is able to
        # perform shell expansion but run_command with a list of
        # arguments is not
        self.master.run_command('rm -fv ' + paths.CERTMONGER_REQUESTS_DIR + '*')
        tasks.uninstall_master(self.master)
        tasks.move_date(self.master, 'start', '-20Years-1day')

    def test_renew_expired_cert_on_master(self, expire_cert_critical):
        """Test if ipa-cert-fix renews expired certs

        Test moves system date to expire certs. Then calls ipa-cert-fix
        to renew them. This certs include subsystem, audit-signing,
        OCSP signing, IPA RA agent, LDAP and KDC certs (and the Dogtag
        HTTPS certificate on 4.x servers).

        related: https://codeberg.org/freeipa/freeipa/issues/7885
        """
        expire_cert_critical(self.master)

        # wait for cert expiry
        check_status(self.master, expired_cert_count(self.master),
                     "CA_UNREACHABLE")

        self.master.run_command(['ipa-cert-fix', '-v'], stdin_text='yes\n')

        check_status(self.master, tracked_cert_count(self.master),
                     "MONITORING")

        # second iteration of ipa-cert-fix
        result = self.master.run_command(
            ['ipa-cert-fix', '-v'],
            stdin_text='yes\n'
        )
        assert "Nothing to do" in result.stdout_text
        check_status(self.master, tracked_cert_count(self.master),
                     "MONITORING")

    def test_ipa_cert_fix_non_ipa(self):
        """Test ipa-cert-fix doesn't work on non ipa system

        ipa-cert-fix tool should not work on non ipa system.

        related: https://codeberg.org/freeipa/freeipa/issues/7885
        """
        result = self.master.run_command(['ipa-cert-fix', '-v'],
                                         stdin_text='yes\n',
                                         raiseonerr=False)
        assert result.returncode == 2

    def test_expired_CA_cert(self, expire_ca_cert):
        """Test to check ipa-cert-fix when CA certificate is expired

        In order to fix expired certs using ipa-cert-fix, CA cert should be
        valid. If CA cert expired, ipa-cert-fix won't work.

        related: https://codeberg.org/freeipa/freeipa/issues/8721

        If CA cert is close to expiry, there's no reason to issue new certs
        with short validity period. So, ipa-cert-fix should fail in this case.

        related: https://codeberg.org/freeipa/freeipa/issues/9760
        """
        result = self.master.run_command(['ipa-cert-fix', '-v'],
                                         stdin_text='yes\n',
                                         raiseonerr=False)
        # check that pki-server cert-fix command fails
        err_msg = ("CA signing cert is expired, exiting!")
        assert result.returncode == 1
        assert err_msg in result.stderr_text


class TestIpaCertFixThirdParty(CALessBase):
    """
    Test that ipa-cert-fix works with an installation with custom certs.
    """

    @classmethod
    def install(cls, mh):
        cls.nickname = 'ca1/server'

        super(TestIpaCertFixThirdParty, cls).install(mh)
        tasks.install_master(cls.master, setup_dns=True)

    @server_install_teardown
    def test_third_party_certs(self):
        self.create_pkcs12(self.nickname,
                           password=self.cert_password,
                           filename='server.p12')
        self.prepare_cacert('ca1')

        # We have a chain length of one. If this is extended then the
        # additional cert names will need to be calculated.
        nick_chain = self.nickname.split('/')
        ca_cert = '%s.crt' % nick_chain[0]

        # Add the CA to the IPA store
        self.copy_cert(self.master, ca_cert)
        self.master.run_command(['ipa-cacert-manage', 'install', ca_cert])

        # Apply the new cert chain otherwise ipa-server-certinstall will fail
        self.master.run_command(['ipa-certupdate'])

        # Install the updated certs and restart the world
        self.copy_cert(self.master, 'server.p12')
        args = ['ipa-server-certinstall',
                '-p', self.master.config.dirman_password,
                '--pin', self.master.config.admin_password,
                '-d', 'server.p12']
        self.master.run_command(args)
        self.master.run_command(['ipactl', 'restart'])

        # Run ipa-cert-fix. This is basically a no-op but tests that
        # the DS nickname is used and not a hardcoded value.
        result = self.master.run_command(['ipa-cert-fix', '-v'],)
        assert self.nickname in result.stderr_text


class TestCertFixKRA(IntegrationTest):
    @classmethod
    def uninstall(cls, mh):
        # Uninstall method is empty as the uninstallation is done in
        # the fixture
        pass

    def test_renew_expired_cert_with_kra(self, expire_cert_critical):
        """Test if ipa-cert-fix renews expired certs with kra installed

        This test check if ipa-cert-fix renews certs with kra
        certificate installed.

        related: https://codeberg.org/freeipa/freeipa/issues/7885
        """
        expire_cert_critical(self.master, setup_kra=True)

        # check if all subsystem cert expired
        check_status(self.master, expired_cert_count(self.master, kra=True),
                     "CA_UNREACHABLE")

        self.master.run_command(['ipa-cert-fix', '-v'], stdin_text='yes\n')

        check_status(self.master, tracked_cert_count(self.master, kra=True),
                     "MONITORING")


class TestCertFixReplica(IntegrationTest):

    num_replicas = 1

    @classmethod
    def install(cls, mh):
        tasks.install_master(
            mh.master, setup_dns=False, extra_args=['--no-ntp']
        )
        # Important: this test is date-sensitive and may fail if executed
        # around Feb 28 or Feb 29 on a leap year.
        # The previous tests are playing with the date by jumping in the
        # future and back to the (expected) current date but calling
        # date -s +3Years+1day and then date -s -3Years-1day doesn't
        # bring the date back to the original value if called around Feb 29.
        # As a consequence, client and server are not synchronized any more
        # and client installation may fail with the following error:
        # Joining realm failed: JSON-RPC call failed:
        # SSL peer certificate or SSH remote key was not OK
        # If you see this failure, just ignore and relaunch on March 1.
        tasks.install_replica(
            mh.master, mh.replicas[0],
            setup_dns=False, extra_args=['--no-ntp']
        )

    @classmethod
    def uninstall(cls, mh):
        # Uninstall method is empty as the uninstallation is done in
        # the fixture
        pass

    @pytest.fixture
    def expire_certs(self):
        # move system date to expire certs
        for host in self.master, self.replicas[0]:
            tasks.move_date(host, 'stop', '+3years+1days')
            host.run_command(
                ['ipactl', 'restart', '--ignore-service-failures']
            )

        yield

        # move date back on replica and master
        for host in self.replicas[0], self.master:
            tasks.uninstall_master(host)
            tasks.move_date(host, 'start', '-3years-1days')

    def test_renew_expired_cert_replica(self, expire_certs):
        """Test renewal of certificates on replica with ipa-cert-fix

        This is to check that ipa-cert-fix renews the certificates
        on replica

        related: https://codeberg.org/freeipa/freeipa/issues/7885
        """
        # wait for cert expiry
        check_status(self.master, expired_cert_count(self.master),
                     "CA_UNREACHABLE")

        self.master.run_command(['ipa-cert-fix', '-v'], stdin_text='yes\n')

        check_status(self.master, tracked_cert_count(self.master),
                     "MONITORING")

        # replica operations
        check_replica_cert_fix(self.master, self.replicas[0])
