#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Migration from FreeIPA 4.13.4 (Dogtag) to freeipa-ng (native CA).

doc/ng/migration.md, integration plan D-INT-8/9/16, test strategy 9.7:

* ``TestMixedTopology`` (path A): a freeipa-ng CA and KRA replica joins a
  FreeIPA 4.13.4 Dogtag master (multihost role ``legacy_master``). Both
  implementations serve the same realm: certificates, revocations, OCSP,
  CRL, vaults, profiles, CA ACLs and lightweight CAs work both ways while
  the ng CA is hidden (hidden phase-in). Then the operator steps of path A
  run: unhide, renewal master and CRL generation handover, decommission of
  the 4.13.4 server.
* ``TestInPlaceConversion`` (path B): the 4.13.4 server is upgraded to the
  freeipa-ng packages; ``ipa-server-upgrade`` converts Dogtag in place.
  Needs a freeipa-ng package repository: environment ``IPA_NG_REPO`` (URL or
  path of a dnf repository reachable from the legacy host).

The multihost configuration names the 4.13.4 host with the role
``legacy_master``; ``master`` is a freeipa-ng host that is only installed as
a replica here. ``contrib/ng/acceptance/p9-suites.sh`` (scenario ngmix1)
runs the mixed-topology assertions in podman containers.
"""

import json
import os
import re
import textwrap
import time

import pytest

from ipaplatform.paths import paths
from ipatests.pytest_ipa.integration import ca_backend, tasks
from ipatests.test_integration.base import IntegrationTest

LEGACY_ROLE = 'legacy_master'
SERVICE = 'wave4-svc'
USER = 'wave4-user1'
LWCA_LEGACY = 'wave4-lwca1'
LWCA_NG = 'wave4-lwca2'
VAULT_LEGACY = 'wave4-v1'
VAULT_NG = 'wave4-v2'
#: worker LWCA key sync interval is 60 s, with backoff (ipa-ca.conf)
LWCA_KEY_WAIT = 600


def server_entry_config(host, server, service):
    """ipaConfigString values of cn=<service>,cn=<server>,cn=masters."""
    result = tasks.ldapsearch_dm(
        host,
        'cn={},cn={},cn=masters,cn=ipa,cn=etc,{}'.format(
            service, server.hostname, host.domain.basedn),
        ['ipaConfigString'], scope='base')
    return {
        value.strip() for value in re.findall(
            r'^ipaConfigString:\s*(.*)$', result.stdout_text,
            re.MULTILINE | re.IGNORECASE)
    }


def issue_cert(host, principal, ca=None):
    """Request a certificate for *principal* on *host*; return the
    decimal serial number."""
    key = '/tmp/wave4-{}.key'.format(int(time.time() * 1000))
    csr = key[:-4] + '.csr'
    hostname = principal.split('/', 1)[1].split('@')[0]
    host.run_command([
        'openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', key, '-out', csr, '-subj', '/CN={}'.format(hostname),
    ])
    args = ['ipa', 'cert-request', csr, '--principal', principal]
    if ca:
        args.extend(['--ca', ca])
    result = host.run_command(args)
    host.run_command(['rm', '-f', key, csr])
    return re.search(r'Serial number:\s*(\d+)', result.stdout_text).group(1)


def cert_revoked(host, serial):
    result = host.run_command(['ipa', 'cert-show', serial])
    return re.search(r'Revoked:\s*True', result.stdout_text) is not None


def ocsp_status(host, responder, serial):
    """OCSP status of *serial* from the responder of *responder* (good,
    revoked or unknown), checked with openssl on *host*."""
    result = host.run_command([
        'openssl', 'ocsp', '-issuer', paths.IPA_CA_CRT,
        '-CAfile', paths.IPA_CA_CRT, '-serial', serial,
        '-url', 'http://{}/ca/ocsp'.format(responder.hostname),
        '-no_nonce',
    ], raiseonerr=False)
    match = re.search(r'^{}: (\w+)'.format(serial), result.stdout_text,
                      re.MULTILINE)
    return match.group(1) if match else result.stdout_text


def crl_number(host):
    """CRL number of the published MasterCRL on *host*."""
    result = host.run_command(
        'curl -sf http://{}/ipa/crl/MasterCRL.bin | '
        'openssl crl -inform DER -noout -crlnumber'.format(host.hostname))
    return int(result.stdout_text.strip().split('=', 1)[1], 16)


def wait_for(predicate, timeout, interval=10, description='condition'):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError('timeout waiting for {}'.format(description))


def lwca_key_present(host, name):
    """The token of *host* holds the key of the LWCA *name*."""
    show = host.run_command(['ipa', 'ca-show', name], raiseonerr=False)
    match = re.search(r'Authority ID:\s*(\S+)', show.stdout_text)
    if not match:
        return False
    backend = ca_backend.get_ca_backend(host)
    if backend.native:
        result = host.run_command([paths.IPA_CA_TOOL, 'lwca', 'key-status',
                                   '--json'], raiseonerr=False)
        report = json.loads(result.stdout_text or '{"authorities": []}')
        return any(row['id'] == match.group(1) and row['key_present']
                   for row in report['authorities'])
    nickname = '{} {}'.format(ca_backend.CA_SIGNING_NICKNAME, match.group(1))
    result = backend.certutil(['-K', '-n', nickname], raiseonerr=False)
    return result.returncode == 0


class MixedTopologyBase(IntegrationTest):
    """A 4.13.4 Dogtag master and a freeipa-ng CA/KRA replica."""

    num_replicas = 0
    required_extra_roles = [LEGACY_ROLE]
    topology = None

    @classmethod
    def install(cls, mh):
        cls.legacy = cls.host_by_role(LEGACY_ROLE)
        cls.ng = cls.master
        tasks.install_master(cls.legacy, setup_dns=True, setup_kra=True)
        assert ca_backend.get_ca_backend(cls.legacy, refresh=True).name == \
            ca_backend.DOGTAG
        result = tasks.install_replica(cls.legacy, cls.ng, setup_ca=True,
                                       setup_kra=True)
        cls.replica_install_output = result.stdout_text + result.stderr_text
        assert ca_backend.get_ca_backend(cls.ng, refresh=True).native
        tasks.kinit_admin(cls.legacy)
        tasks.kinit_admin(cls.ng)

    @classmethod
    def uninstall(cls, mh):
        for host in (cls.ng, cls.legacy):
            try:
                tasks.uninstall_master(host)
            except Exception:  # pylint: disable=broad-except
                # the 4.x server may already be decommissioned
                pass


class TestMixedTopology(MixedTopologyBase):
    """Path A of doc/ng/migration.md."""

    def test_ng_ca_and_kra_are_hidden(self):
        """Hidden phase-in (D-INT-8): the ng CA and KRA join hidden and
        carry the ngCA marker; the 4.x server has none."""
        for service in ('CA', 'KRA'):
            values = server_entry_config(self.legacy, self.ng, service)
            assert 'hiddenService' in values, values
            assert 'ngCA' in values, values
            assert 'ngCA' not in server_entry_config(
                self.legacy, self.legacy, service)

    def test_install_printed_the_freeze_rule(self):
        """The installer tells the operator how to unhide and the 4.x
        freeze rule (D-INT-8)."""
        output = self.replica_install_output
        assert 'ipa server-state {} --state=enabled'.format(
            self.ng.hostname) in output
        assert 'never run ipa-ca-install or ipa-kra-install on a 4.x ' \
               'server again' in output

    def test_ipa_ca_record_lists_the_legacy_server_only(self):
        result = self.legacy.run_command(
            ['dig', '+short', '{}.{}'.format(
                'ipa-ca', self.legacy.domain.name), '@127.0.0.1'])
        addresses = set(result.stdout_text.split())
        assert self.legacy.ip in addresses
        assert self.ng.ip not in addresses

    def test_crl_generation_stays_on_the_legacy_server(self):
        """Replica installs never take the CRL generation role (D-INT-9)."""
        assert ca_backend.get_ca_backend(self.legacy).crl_generation_enabled()
        assert not ca_backend.get_ca_backend(self.ng).crl_generation_enabled()
        assert 'crlGenerationMaster' not in server_entry_config(
            self.ng, self.ng, 'CA')

    def test_user_replication_both_ways(self):
        tasks.user_add(self.legacy, USER)
        tasks.wait_for_replication(self.ng.ldap_connect())
        self.ng.run_command(['ipa', 'user-show', USER])
        self.ng.run_command(['ipa', 'user-mod', USER, '--title=ng'])
        tasks.wait_for_replication(self.legacy.ldap_connect())
        result = self.legacy.run_command(['ipa', 'user-show', USER])
        assert 'Job Title: ng' in result.stdout_text

    def test_profiles_and_caacls_are_the_same(self):
        for command in ('certprofile-find', 'caacl-find', 'ca-find'):
            outputs = [
                sorted(re.findall(r'^\s*(?:Profile ID|ACL name|Name):\s*(.*)$',
                                  host.run_command(
                                      ['ipa', command, '--sizelimit=0']
                                  ).stdout_text, re.MULTILINE))
                for host in (self.legacy, self.ng)
            ]
            assert outputs[0] == outputs[1], command

    def test_issue_and_revoke_both_ways(self):
        principal = '{}/{}@{}'.format(SERVICE, self.legacy.hostname,
                                      self.legacy.domain.realm)
        self.legacy.run_command(['ipa', 'service-add', principal])
        tasks.wait_for_replication(self.ng.ldap_connect())
        on_ng = issue_cert(self.ng, principal)
        on_legacy = issue_cert(self.legacy, principal)
        # each server shows the other one's certificate
        self.legacy.run_command(['ipa', 'cert-show', on_ng])
        self.ng.run_command(['ipa', 'cert-show', on_legacy])
        # revoke on the other server
        self.legacy.run_command(['ipa', 'cert-revoke', on_ng,
                                 '--revocation-reason=4'])
        self.ng.run_command(['ipa', 'cert-revoke', on_legacy,
                             '--revocation-reason=4'])
        tasks.wait_for_replication(self.ng.ldap_connect())
        for serial in (on_ng, on_legacy):
            for host in (self.legacy, self.ng):
                assert cert_revoked(host, serial)
                assert ocsp_status(self.ng, host, serial) == 'revoked'

    def test_revocation_on_the_legacy_crl(self):
        """The Dogtag CRL generator publishes the revocations made on the
        ng CA (shared o=ipaca repository)."""
        principal = '{}/{}@{}'.format(SERVICE, self.legacy.hostname,
                                      self.legacy.domain.realm)
        serial = issue_cert(self.ng, principal)
        self.ng.run_command(['ipa', 'cert-revoke', serial,
                             '--revocation-reason=1'])
        before = crl_number(self.legacy)
        # force a new Dogtag CRL (the RA agent is a Dogtag agent)
        self.legacy.run_command([
            'curl', '-sf', '--cacert', paths.IPA_CA_CRT, '--cert',
            paths.RA_AGENT_PEM, '--key', paths.RA_AGENT_KEY,
            'https://{}/ca/agent/ca/updateCRL'.format(self.legacy.hostname),
            '-d', 'crlIssuingPoint=MasterCRL&waitForUpdate=true&xml=true'],
            raiseonerr=False)

        def on_crl():
            result = self.ng.run_command(
                'curl -sf http://{}/ipa/crl/MasterCRL.bin | '
                'openssl crl -inform DER -noout -text'.format(
                    self.legacy.hostname))
            return '{:X}'.format(int(serial)) in result.stdout_text.upper()
        wait_for(on_crl, 300, description='serial %s on the CRL' % serial)
        assert crl_number(self.legacy) > before

    def test_vaults_both_ways(self):
        secret = '/tmp/wave4-secret'
        out = '/tmp/wave4-secret.out'
        for archive_on, retrieve_on, vault in (
                (self.legacy, self.ng, VAULT_LEGACY),
                (self.ng, self.legacy, VAULT_NG)):
            archive_on.put_file_contents(secret, 'wave4 {}\n'.format(vault))
            archive_on.run_command(['ipa', 'vault-add', vault,
                                    '--type', 'standard'])
            archive_on.run_command(['ipa', 'vault-archive', vault,
                                    '--in', secret])
            tasks.wait_for_replication(retrieve_on.ldap_connect())
            retrieve_on.run_command(['ipa', 'vault-retrieve', vault,
                                     '--out', out])
            assert retrieve_on.get_file_contents(out, encoding='utf-8') == \
                'wave4 {}\n'.format(vault)

    def test_lwca_keys_both_ways(self):
        """A sub-CA created on either side becomes usable on the other one
        (Custodia key retrieval in both directions)."""
        self.legacy.run_command(['ipa', 'ca-add', LWCA_LEGACY, '--subject',
                                 'CN=Wave4 LWCA 1,O=IPA.TEST'])
        wait_for(lambda: lwca_key_present(self.ng, LWCA_LEGACY),
                 LWCA_KEY_WAIT, description='LWCA key on the ng CA')
        self.ng.run_command(['ipa', 'ca-add', LWCA_NG, '--subject',
                             'CN=Wave4 LWCA 2,O=IPA.TEST'])
        for lwca in (LWCA_LEGACY, LWCA_NG):
            self.ng.run_command(['ipa', 'caacl-add-ca',
                                 'hosts_services_caIPAserviceCert',
                                 '--cas', lwca])
        principal = '{}/{}@{}'.format(SERVICE, self.legacy.hostname,
                                      self.legacy.domain.realm)
        issue_cert(self.ng, principal, ca=LWCA_LEGACY)
        wait_for(lambda: lwca_key_present(self.legacy, LWCA_NG),
                 LWCA_KEY_WAIT, description='LWCA key on the Dogtag CA')
        issue_cert(self.legacy, principal, ca=LWCA_NG)

    def test_healthcheck_reports_dogtag_peers(self):
        result = self.ng.run_command(
            ['ipa-healthcheck', '--source', 'ipahealthcheck.ca.native',
             '--check', 'NGCAMarkerCheck', '--output-type', 'json'],
            raiseonerr=False)
        data = json.loads(result.stdout_text)
        assert any(check['result'] == 'WARNING'
                   and self.legacy.hostname in json.dumps(check['kw'])
                   for check in data), data

    def test_unhide_the_ng_ca(self):
        """Path A step: unhide the validated ng server."""
        self.legacy.run_command(['ipa', 'server-state', self.ng.hostname,
                                 '--state=enabled'])
        tasks.wait_for_replication(self.ng.ldap_connect())
        for service in ('CA', 'KRA'):
            values = server_entry_config(self.ng, self.ng, service)
            assert 'enabledService' in values
            assert 'ngCA' in values
        self.legacy.run_command(['ipa', 'dns-update-system-records'])
        result = self.legacy.run_command(
            ['dig', '+short', 'ipa-ca.{}'.format(self.legacy.domain.name),
             '@127.0.0.1'])
        assert self.ng.ip in result.stdout_text.split()

    def test_move_the_renewal_master(self):
        self.ng.run_command(['ipa', 'config-mod',
                             '--ca-renewal-master-server', self.ng.hostname])
        result = self.legacy.run_command(['ipa', 'config-show'])
        assert 'IPA CA renewal master: {}'.format(self.ng.hostname) in \
            result.stdout_text

    def test_crl_generation_handover(self):
        """R-C2: disable the Dogtag generator, take over on the ng CA; the
        CRL number continues."""
        before = crl_number(self.legacy)
        self.legacy.run_command(['ipa-crlgen-manage', 'disable'])
        self.ng.run_command(['ipa-crlgen-manage', 'enable', '--force'])
        assert ca_backend.get_ca_backend(self.ng).crl_generation_enabled()
        assert 'crlGenerationMaster' in server_entry_config(
            self.ng, self.ng, 'CA')
        status = ca_backend.get_ca_backend(self.ng).crl_status()
        assert status['crl_number'] > before
        assert not status.get('foreign_writer')
        self.ng.run_command([paths.IPA_CA_TOOL, 'crl-verify'])

    def test_decommission_the_legacy_server(self):
        """The last Dogtag server leaves; the ng server is alone."""
        for lwca in (LWCA_LEGACY, LWCA_NG):
            self.ng.run_command(['ipa', 'ca-disable', lwca],
                                raiseonerr=False)
            self.ng.run_command(['ipa', 'ca-del', lwca], raiseonerr=False)
        tasks.run_server_del(self.ng, self.legacy.hostname, force=True,
                             ignore_topology_disconnect=True,
                             ignore_last_of_role=True)
        result = self.ng.run_command(['ipa', 'server-find'])
        assert self.legacy.hostname not in result.stdout_text
        result = self.ng.run_command(
            ['ipa-healthcheck', '--source', 'ipahealthcheck.ca.native',
             '--check', 'NGCAMarkerCheck', '--failures-only',
             '--output-type', 'json'], raiseonerr=False)
        assert json.loads(result.stdout_text or '[]') == []
        # the vault archived through Dogtag is still readable
        self.ng.run_command(['ipa', 'vault-retrieve', VAULT_LEGACY,
                             '--out', '/tmp/wave4-after'])


class TestInPlaceConversion(IntegrationTest):
    """Path B of doc/ng/migration.md: package upgrade of a 4.13.4 server."""

    num_replicas = 0
    required_extra_roles = [LEGACY_ROLE]
    topology = None

    @classmethod
    def install(cls, mh):
        cls.repo = os.environ.get('IPA_NG_REPO')
        if not cls.repo:
            raise pytest.skip('IPA_NG_REPO (freeipa-ng package repository) '
                              'is not set')
        cls.legacy = cls.host_by_role(LEGACY_ROLE)
        tasks.install_master(cls.legacy, setup_dns=True, setup_kra=True)
        tasks.kinit_admin(cls.legacy)
        principal = '{}/{}@{}'.format(SERVICE, cls.legacy.hostname,
                                      cls.legacy.domain.realm)
        cls.legacy.run_command(['ipa', 'service-add', principal])
        cls.serial_valid = issue_cert(cls.legacy, principal)
        cls.serial_revoked = issue_cert(cls.legacy, principal)
        cls.legacy.run_command(['ipa', 'cert-revoke', cls.serial_revoked,
                                '--revocation-reason=1'])
        cls.legacy.put_file_contents('/tmp/wave4-secret', 'wave4 path B\n')
        cls.legacy.run_command(['ipa', 'vault-add', VAULT_LEGACY,
                                '--type', 'standard'])
        cls.legacy.run_command(['ipa', 'vault-archive', VAULT_LEGACY,
                                '--in', '/tmp/wave4-secret'])
        cls.crl_before = crl_number(cls.legacy)

    @classmethod
    def uninstall(cls, mh):
        if getattr(cls, 'legacy', None) is not None:
            tasks.uninstall_master(cls.legacy)

    def test_dry_run_changes_nothing(self):
        """--check-dogtag-conversion prints the plan and keeps Dogtag."""
        self.legacy.run_command(textwrap.dedent("""
            cat > /etc/yum.repos.d/freeipa-ng.repo <<EOF
            [freeipa-ng]
            name=freeipa-ng
            baseurl={repo}
            gpgcheck=0
            EOF
        """).format(repo=self.repo))
        cscfg = self.legacy.get_file_contents(paths.CA_CS_CFG_PATH)
        # the packages without their scriptlets (%posttrans would run
        # ipa-server-upgrade): the conversion runs by hand below
        self.legacy.run_command(['dnf', '-y', '--setopt=tsflags=noscripts',
                                 'upgrade'])
        result = self.legacy.run_command(
            ['ipa-server-upgrade', '--check-dogtag-conversion'],
            raiseonerr=False)
        assert result.returncode == 0, result.stderr_text
        assert not self.legacy.transport.file_exists(paths.IPA_CA_CONF)
        assert self.legacy.get_file_contents(paths.CA_CS_CFG_PATH) == cscfg

    def test_upgrade_converts_dogtag(self):
        self.legacy.run_command(['ipa-server-upgrade'])
        backend = ca_backend.get_ca_backend(self.legacy, refresh=True)
        assert backend.native
        state = self.legacy.get_file_contents(
            os.path.join(paths.STATEFILE_DIR, 'sysupgrade.state'),
            encoding='utf-8')
        assert ca_backend.ini_get(state, 'ng_ca', 'dogtag_converted') == \
            'True'
        assert backend.status()['healthy']
        result = self.legacy.run_command(
            ['systemctl', 'is-enabled', 'pki-tomcatd@pki-tomcat'],
            raiseonerr=False)
        assert result.stdout_text.strip() == 'masked'
        # the Dogtag NSS database stays as migration input
        assert self.legacy.transport.file_exists(paths.CA_CS_CFG_PATH)

    def test_data_survives(self):
        tasks.kinit_admin(self.legacy)
        assert not cert_revoked(self.legacy, self.serial_valid)
        assert cert_revoked(self.legacy, self.serial_revoked)
        assert ocsp_status(self.legacy, self.legacy,
                           self.serial_revoked) == 'revoked'
        self.legacy.run_command(['ipa-crlgen-manage', 'status'])
        self.legacy.run_command([paths.IPA_CA_TOOL, 'crl-generate'])
        assert crl_number(self.legacy) > self.crl_before
        self.legacy.run_command(['ipa', 'vault-retrieve', VAULT_LEGACY,
                                 '--out', '/tmp/wave4-out'])
        assert self.legacy.get_file_contents(
            '/tmp/wave4-out', encoding='utf-8') == 'wave4 path B\n'

    def test_tracking_matches_the_native_table(self):
        backend = ca_backend.get_ca_backend(self.legacy)
        for nickname, profile in backend.tracking_profiles(kra=True).items():
            result = self.legacy.run_command(
                ['getcert', 'list', '-d', backend.token_dir, '-n', nickname])
            assert 'status: MONITORING' in result.stdout_text
            assert 'profile: {}'.format(profile) in result.stdout_text
            assert 'CA: dogtag-ipa-ca-renew-agent' in result.stdout_text
        result = self.legacy.run_command(
            ['getcert', 'list', '-d', paths.PKI_TOMCAT_ALIAS_DIR],
            raiseonerr=False)
        assert 'Request ID' not in result.stdout_text
