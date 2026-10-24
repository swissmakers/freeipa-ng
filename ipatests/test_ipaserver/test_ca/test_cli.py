#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``ipa-ca`` administration tool (``ipaserver.ca.cli``).

Argument handling, exit codes, privilege rules and every subcommand
against a fake runtime; offline signing and ``cert-fix`` with a real
software token while LDAP is down (replay LDIF), PKCS#12 export with a
real NSS softoken.
"""

import datetime
import io
import json
import logging
import os
import stat

import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from ipapython.dn import DN

from ipaserver.ca import cli, constants, errors, worker
from ipaserver.ca import config as config_mod
from ipaserver.ca import crl as crl_mod
from ipaserver.ca.clock import FixedClock
from ipaserver.ca.token.softtoken import SoftToken

from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca import test_token_helpers as tok
from ipatests.test_ipaserver.test_ca.ldapserver import make_leaf_certificate

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 10, 23, 12, 0, 0, tzinfo=UTC)


# ---------------------------------------------------------------------------
# fakes
# ---------------------------------------------------------------------------

class FakeCRL:
    def __init__(self):
        self.calls = []
        self.fail = None
        self.verify = {'ok': True, 'crl_number': 7, 'missing': [],
                       'reason_mismatch': [], 'unexpected': [],
                       'other_issuer': [], 'pending': [], 'expired': [],
                       'unknown': []}
        self.state = {'crl_number': 7, 'foreign_writer': None,
                      'stale': False, 'this_update': NOW}

    def generate(self, reason='scheduled', now=None, subject=None,
                 force=False):
        self.calls.append(('generate', reason, subject, force))
        if self.fail is not None:
            raise self.fail
        result = crl_mod.CRLGenerationResult(8, NOW, None, 3, b'crl')
        result.published_path = '/publish/MasterCRL-x.der'
        return result

    def update(self, wait=True, subject=None):
        self.calls.append(('update', wait, subject))
        return crl_mod.CRLUpdateOutcome(crl_mod.CRL_UPDATE_SCHEDULED)

    def take_over(self):
        self.calls.append(('take_over',))

    def status(self, now=None):
        return dict(self.state)

    def release(self, mark_new_only=False, subject=None, remove_flag=None):
        self.calls.append(('release', mark_new_only, subject))
        self.release_euid = os.geteuid()
        if remove_flag is not None and not mark_new_only:
            remove_flag('ca1.ipa.test')
        return {'crl_number': 9, 'this_update': NOW, 'flag_removed': True,
                'marked_new': True, 'published_path': None}

    def verify_published(self):
        return dict(self.verify)

    def is_generation_master(self):
        return True


class FakeCA:
    def __init__(self):
        self.tz = {'ok': True, 'mode': 'enforce', 'checked': 3,
                   'offsets': [], 'warnings': [], 'evidence': 'ng'}
        self.issued = []
        self.pruned = []

    def check_timezone(self, force=False):
        return dict(self.tz)

    def issue_direct(self, profile_id, csr, authority_id=None,
                     auth_token=None, flags=()):
        self.issued.append((profile_id, csr, authority_id, auth_token))
        return type('Record', (), {'certificate': self.cert_der})()

    def prune(self, now=None):
        self.pruned.append(now)
        return {'certificates': 1, 'requests': 2, 'skipped': None}


class FakeAuthority:
    def __init__(self, aid, dn, is_host=False, ready=True, hosts=(),
                 serial=None, not_after=None):
        self.authority_id = aid
        self.dn = dn
        self.is_host = is_host
        self.enabled = True
        self.ready = ready
        self.key_hosts = list(hosts)
        self.serial = serial
        self.not_after = not_after


class FakeAuthorities:
    def __init__(self):
        self.items = [
            FakeAuthority('host-id', 'CN=Certificate Authority,O=IPA.TEST',
                          is_host=True, serial=1,
                          not_after=NOW + datetime.timedelta(days=7000)),
            FakeAuthority('sub-id', 'CN=Sub,O=IPA.TEST',
                          hosts=['ca1.ipa.test:443'], serial=2,
                          not_after=NOW + datetime.timedelta(days=3)),
        ]
        self.synced = 0

    def list(self):
        return list(self.items)

    def is_lwca_renewer(self):
        return True

    def sync_keys(self, now=None):
        self.synced += 1
        return {'imported': [], 'failed': [], 'certs_updated': [],
                'removed': []}


class FakeACME:
    def __init__(self):
        self.enabled = False
        self.agents = []

    def is_enabled(self):
        return self.enabled

    def set_enabled(self, enabled, agent):
        self.enabled = enabled
        self.agents.append(agent)


class FakeMirror:
    def __init__(self):
        self.renewal = {}

    def renewal_certificate(self, nickname):
        return self.renewal.get(nickname)


class FakeRoles:
    def __init__(self):
        self.flag_changes = []

    def set_crl_generation_master(self, host, enabled):
        self.flag_changes.append((host, enabled, os.geteuid()))

    def ca_servers(self):
        return {'ca1.ipa.test': frozenset(['ngCA', 'enabledService'])}

    def ng_ca_servers(self):
        return ['ca1.ipa.test']

    def dogtag_ca_servers(self):
        return []

    def renewal_master(self):
        return 'ca1.ipa.test'

    def lwca_renewer(self):
        return 'ca1.ipa.test'


class DownCerts:
    """Certificate repository of an unreachable LDAP server."""

    def add(self, *args, **kwargs):
        raise errors.StorageUnavailable('cannot connect to LDAP')

    def link_renewal(self, *args):
        raise errors.StorageUnavailable('cannot connect to LDAP')


class Repositories:
    def __init__(self):
        self.roles = FakeRoles()
        self.mirror = FakeMirror()
        self.certs = DownCerts()


class FakeRuntime:
    def __init__(self, config, token=None):
        self.config = config
        self.clock = FixedClock(NOW)
        self.crl = FakeCRL()
        self.ca = FakeCA()
        self.authorities = FakeAuthorities()
        self.acme = FakeACME()
        self.repositories = Repositories()
        self.audit = sup.FakeAudit()
        self._token = token
        self.closed = False

    @property
    def token(self):
        if self._token is None:
            raise errors.TokenNotReady('no token in this test')
        return self._token

    def close(self):
        self.closed = True


class CLI:
    """Runs ``ipa-ca`` with a fake runtime and captured output."""

    def __init__(self, config, token=None):
        self.config = config
        self.runtime = FakeRuntime(config, token)
        self.out = io.StringIO()
        self.err = io.StringIO()

    def __call__(self, *argv):
        self.out.seek(0)
        self.out.truncate()
        self.err.seek(0)
        self.err.truncate()
        return cli.main(['--config', self.config.source_path] + list(argv),
                        runtime_factory=lambda _config: self.runtime,
                        stdout=self.out, stderr=self.err)

    @property
    def stdout(self):
        return self.out.getvalue()

    @property
    def stderr(self):
        return self.err.getvalue()

    def json(self):
        return json.loads(self.stdout)


@pytest.fixture(autouse=True)
def restore_logging():
    """``cli.main`` configures logging (``_setup_logging`` sets the
    ``ipaserver.ca`` level); later tests must not inherit that level, they
    capture DEBUG records."""
    root = logging.getLogger()
    ca_logger = logging.getLogger('ipaserver.ca')
    saved = (root.level, list(root.handlers), ca_logger.level)
    yield
    root.setLevel(saved[0])
    for handler in list(root.handlers):
        if handler not in saved[1]:
            root.removeHandler(handler)
    ca_logger.setLevel(saved[2])


@pytest.fixture(autouse=True)
def no_service_account(monkeypatch):
    """Tests never drop privileges (no ipaca account in the container)."""
    monkeypatch.setattr(cli, '_service_ids', lambda: (None, None))


@pytest.fixture
def run(ca_config_factory):
    return CLI(ca_config_factory())


def _der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _aki(keypair):
    ski = keypair.certificate.extensions.get_extension_for_class(
        crypto_x509.SubjectKeyIdentifier).value
    aki = crypto_x509.AuthorityKeyIdentifier
    return aki.from_issuer_subject_key_identifier(ski), False


# ---------------------------------------------------------------------------
# argument handling
# ---------------------------------------------------------------------------

def test_usage_errors(run):
    assert cli.main([], stdout=run.out, stderr=run.err) == 2
    assert run('bogus') == 2
    assert 'invalid choice' in run.stderr
    assert run('crl-generate', '--wait', '--no-wait') == 2
    assert run('token') == 2
    assert run('acme', 'restart') == 2
    assert run('offline-sign', '--out', 'x') == 2


def test_help_exits_zero(run, capsys):
    assert run('--help') == 0
    assert 'crl-generate' in capsys.readouterr().out


def test_every_command_is_registered():
    parser, commands = cli.build_parser()
    assert set(commands) == {
        'status', 'replication-check', 'crl-generate', 'crl-status',
        'crl-release', 'crl-verify',
        'offline-sign', 'cert-fix', 'timezone-check', 'token', 'export-key',
        'lwca-sync', 'lwca', 'audit-verify', 'config-check', 'acme',
        'pruning'}
    assert parser.prog == 'ipa-ca'


def test_config_check(run, ca_tmpdir):
    assert run('config-check') == 0
    assert 'OK (host ca1.ipa.test, realm IPA.TEST, token nss)' in run.stdout
    bad = os.path.join(ca_tmpdir, 'bad.conf')
    with open(bad, 'w') as f:
        f.write('[global]\nbogus = 1\n')
    assert cli.main(['--config', bad, 'config-check'], stdout=run.out,
                    stderr=run.err) == 1
    assert 'invalid configuration' in run.err.getvalue()


def test_privilege_rules(run, monkeypatch):
    monkeypatch.setattr(os, 'geteuid', lambda: 4242)
    assert run('crl-release') == 1
    assert 'must be run as root' in run.stderr
    assert run('crl-generate') == 1
    assert 'must be run as root or ipaca' in run.stderr
    # read-only commands work for everybody
    assert run('crl-status') == 0
    assert run('config-check') == 0
    # the ipaca account itself is privileged
    monkeypatch.setattr(cli, '_service_ids', lambda: (4242, 4242))
    assert run('crl-generate') == 0


def test_privileges_dropped_to_ipaca(run, monkeypatch):
    calls = []
    monkeypatch.setattr(cli, '_service_ids', lambda: (991, 992))
    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    monkeypatch.setattr(os, 'setgroups', lambda g: calls.append(('groups',
                                                                 g)))
    monkeypatch.setattr(os, 'setgid', lambda g: calls.append(('gid', g)))
    monkeypatch.setattr(os, 'setuid', lambda u: calls.append(('uid', u)))
    assert run('crl-status') == 0
    assert calls == [('groups', []), ('gid', 992), ('uid', 991)]
    calls.clear()
    # root-only commands keep root (crl-release switches its effective
    # ids only for a while: test_crl_release_writes_as_the_ca_service)
    assert run('pruning', 'show') == 0
    assert calls == [('groups', []), ('gid', 992), ('uid', 991)]
    calls.clear()
    assert run('pruning', 'set', '--enable') == 0
    assert run('offline-sign', '--csr', 'x', '--out', 'y') == 2
    assert calls == []
    assert run('token', 'generation-bump') == 0
    assert calls == [('groups', []), ('gid', 992), ('uid', 991)]


class FakeIds:
    """Effective-id bookkeeping of a root process (os.set*id mocks)."""

    def __init__(self, monkeypatch):
        self.euid = 0
        self.egid = 0
        self.calls = []
        monkeypatch.setattr(os, 'getuid', lambda: 0)
        monkeypatch.setattr(os, 'getgid', lambda: 0)
        monkeypatch.setattr(os, 'geteuid', lambda: self.euid)
        monkeypatch.setattr(os, 'getegid', lambda: self.egid)
        monkeypatch.setattr(os, 'getgroups', lambda: [0])
        monkeypatch.setattr(os, 'getgrouplist', lambda user, gid: [gid])
        monkeypatch.setattr(os, 'setgroups', self._groups)
        monkeypatch.setattr(os, 'seteuid', self._seteuid)
        monkeypatch.setattr(os, 'setegid', self._setegid)
        monkeypatch.setattr(os, 'chown', lambda *a, **k: None)
        for name in ('setuid', 'setgid'):
            monkeypatch.setattr(os, name, self._irreversible)

    def _groups(self, groups):
        assert self.euid == 0
        self.calls.append(('groups', list(groups)))

    def _seteuid(self, uid):
        assert self.euid == 0 or uid == 0
        self.euid = uid
        self.calls.append(('euid', uid))

    def _setegid(self, gid):
        assert self.euid == 0
        self.egid = gid
        self.calls.append(('egid', gid))

    @staticmethod
    def _irreversible(_value):
        raise AssertionError("crl-release must not drop root for good")


def test_crl_release_writes_as_the_ca_service(run, monkeypatch):
    """T2-F3/T8-F4: the final CRL is generated with the ipaca ids (LDAPI
    autobind as ipa-ca/<host>, crl.lock owned by ipaca); only the flag
    removal runs as root, through root's own runtime."""
    ids = FakeIds(monkeypatch)
    monkeypatch.setattr(cli, '_service_ids', lambda: (991, 992))
    service = FakeRuntime(run.config)
    built = []

    def factory(config):
        built.append(config)
        return run.runtime if len(built) == 1 else service

    assert cli.main(['--config', run.config.source_path, 'crl-release',
                     '--json'], runtime_factory=factory, stdout=run.out,
                    stderr=run.err) == 0, run.stderr
    assert len(built) == 2
    assert service.crl.calls == [('release', False, cli.login_name())]
    assert service.crl.release_euid == 991
    assert run.runtime.crl.calls == []
    assert run.runtime.repositories.roles.flag_changes == [
        ('ca1.ipa.test', False, 0)]
    assert service.closed
    assert (ids.euid, ids.egid) == (0, 0)
    assert ids.calls[:3] == [('groups', [992]), ('egid', 992),
                             ('euid', 991)]
    assert ids.calls[-3:] == [('euid', 0), ('egid', 0), ('groups', [0])]
    assert json.loads(run.stdout)['flag_removed'] is True


def test_token_import_reads_the_file_before_dropping_root(
        ca_config_factory, ca_keypair, ca_tmpdir, monkeypatch):
    """T8-F6: an input file below /root is read as root."""
    config = ca_config_factory()
    token = _soft_token(ca_keypair)
    key = _key()
    token.add_key('lonely key', key)
    leaf = make_leaf_certificate(ca_keypair, key=key)
    path = os.path.join(ca_tmpdir, 'leaf.der')
    with open(path, 'wb') as f:
        f.write(leaf)
    order = []
    monkeypatch.setattr(cli, '_service_ids', lambda: (991, 992))
    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    monkeypatch.setattr(cli, '_drop_privileges',
                        lambda: order.append('drop'))
    read = cli._read_input
    monkeypatch.setattr(cli, '_read_input',
                        lambda p: order.append(('read', p)) or read(p))
    run = CLI(config, token)
    assert run('token', 'import-cert', 'lonely key', path) == 0, run.stderr
    assert order == [('read', path), 'drop']
    assert token.get_certificate('lonely key') == leaf


# ---------------------------------------------------------------------------
# CRL commands
# ---------------------------------------------------------------------------

def test_crl_generate(run):
    assert run('crl-generate') == 0
    assert 'CRL number: 8' in run.stdout
    assert 'published: /publish/MasterCRL-x.der' in run.stdout
    assert run.runtime.crl.calls == [('generate', 'manual',
                                      cli.login_name(), False)]
    run.runtime.crl.calls.clear()
    assert run('crl-generate', '--force', '--takeover') == 0
    assert run.runtime.crl.calls == [
        ('take_over',), ('generate', 'manual', cli.login_name(), True)]
    run.runtime.crl.calls.clear()
    assert run('crl-generate', '--no-wait') == 0
    assert 'CRL update: Scheduled' in run.stdout
    assert run.runtime.crl.calls == [('update', False, cli.login_name())]
    assert run('crl-generate', '--no-wait', '--force') == 2


@pytest.mark.parametrize('exc', [
    crl_mod.ForeignCRLWriter('CRL #12 written by a Dogtag server'),
    crl_mod.CRLUpdateInProgress('CRL update in progress'),
    crl_mod.CRLGenerationRefused('ca1 is not the CRL generation master'),
])
def test_crl_generate_refused(run, exc):
    run.runtime.crl.fail = exc
    assert run('crl-generate') == 1
    assert str(exc) in run.stderr
    if isinstance(exc, crl_mod.ForeignCRLWriter):
        assert '--takeover' in run.stderr


def test_crl_status_verify_release(run):
    assert run('crl-status', '--json') == 0
    assert run.json()['crl_number'] == 7
    run.runtime.crl.state['foreign_writer'] = 'written by pkidbuser'
    assert run('crl-status') == 1
    assert 'foreign_writer: written by pkidbuser' in run.stdout
    assert run('crl-verify') == 0
    run.runtime.crl.verify.update(ok=False, missing=[0x1234])
    assert run('crl-verify') == 1
    assert 'missing: 0x1234' in run.stdout
    assert run('crl-verify', '--json') == 1
    assert run.json()['missing'] == [0x1234]
    # T3-F6: sub-CA entries of a Dogtag-signed CRL are shown, not errors
    run.runtime.crl.verify.update(ok=True, missing=[], other_issuer=[0xab])
    assert run('crl-verify') == 0
    assert 'other_issuer: 0xab' in run.stdout
    assert run('crl-release', '--mark-new') == 0
    assert run.runtime.crl.calls[-1] == ('release', True, cli.login_name())
    assert run('crl-release') == 0
    assert 'crl-verify' in run.stdout


def test_timezone_check(run):
    assert run('timezone-check') == 0
    assert 'ok: True' in run.stdout
    run.runtime.ca.tz.update(ok=False, offsets=[7200])
    assert run('timezone-check', '--json') == 1
    assert run.json()['offsets'] == [7200]


# ---------------------------------------------------------------------------
# replication-check
# ---------------------------------------------------------------------------

class ConflictRepository:
    """``find_multi_valued`` and a repairing ``get`` (design 13.4)."""

    def __init__(self, base, attr, items):
        self.base = base
        self.attr = attr
        self.items = dict(items)
        self.reads = []
        self.limits = []

    def find_multi_valued(self, attr, limit=100, scan_limit=None):
        assert attr == self.attr
        self.limits.append(limit)
        return [(DN(('cn', str(key)), self.base), values)
                for key, values in sorted(self.items.items())
                if len(values) > 1][:limit]

    def get(self, key):
        self.reads.append(key)
        if key not in self.items:
            raise errors.EntryNotFound(key)
        self.items[key] = self.items[key][:1]


def test_replication_check(run):
    repos = run.runtime.repositories
    repos.certs = ConflictRepository(
        constants.CERT_REPOSITORY_DN, 'certStatus',
        {5: [b'VALID', b'REVOKED'], 7: [b'VALID']})
    repos.requests = ConflictRepository(
        DN('ou=ca,ou=requests,o=ipaca'), 'requestState',
        {9: [b'complete', b'pending']})
    repos.crl = ConflictRepository(
        DN('ou=crlIssuingPoints,ou=ca,o=ipaca'), 'crlNumber',
        {'MasterCRL': [b'11', b'12']})
    assert run('replication-check', '--json') == 1
    report = run.json()
    assert report['conflicts'] == 3
    assert report['certificates'] == [{
        'dn': str(DN(('cn', '5'), constants.CERT_REPOSITORY_DN)),
        'values': ['REVOKED', 'VALID']}]
    assert [i['values'] for i in report['requests']] == \
        [['complete', 'pending']]
    assert report['crl'][0]['dn'].startswith('cn=MasterCRL,')
    assert 'next CRL' in report['handling']['crl']
    assert repos.certs.reads == [] and repos.requests.reads == []
    assert run('replication-check') == 1
    assert 'certificates (certStatus): 1' in run.stdout
    assert 'REVOKED, VALID' in run.stdout
    assert 'repaired by a read of the record' in run.stdout
    # --repair reads the certificate and request records (get() repairs
    # them); the CRL record is collapsed by the next CRL only
    assert run('replication-check', '--repair', '--json',
               '--limit', '10') == 1
    report = run.json()
    assert repos.certs.reads == [5] and repos.requests.reads == [9]
    assert report['repaired_from'] == 2
    assert report['certificates'] == [] and report['requests'] == []
    assert report['conflicts'] == 1
    assert repos.certs.limits[-1] == 10
    repos.crl.items['MasterCRL'] = [b'12']
    assert run('replication-check') == 0
    assert 'crl (crlNumber): 0' in run.stdout
    assert run('replication-check', '--limit', '0') == 1


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------

def test_status(run, ca_keypair):
    run.runtime._token = SoftToken.from_keys({
        constants.CA_SIGNING_NICKNAME: (ca_keypair.private_key,
                                        ca_keypair.der)})
    assert run('status', '--json') == 0
    report = run.json()
    assert report['healthy'] is True
    assert report['host_ca']['key_present'] is True
    assert report['host_ca']['valid'] is True
    assert report['roles'] == {'crl_generation_master': True,
                               'renewal_master': 'ca1.ipa.test',
                               'lwca_renewer': 'ca1.ipa.test',
                               'ng_marker': True}
    assert report['ldap']['ng_ca_servers'] == ['ca1.ipa.test']
    assert report['worker']['running'] is False
    assert report['acme'] == {'enabled': False}
    assert report['crl']['crl_number'] == 7
    assert report['crl']['age_seconds'] == 0
    # a failing probe is reported and makes the result unhealthy
    run.runtime.ca.tz['ok'] = False
    assert run('status') == 1
    assert 'healthy: False' in run.stdout


def test_status_without_token_and_with_worker(run):
    lock = worker.FileLock(os.path.join(run.config.paths.run_dir,
                                        worker.LOCK_FILE_NAME))
    assert lock.acquire()
    try:
        assert run('status', '--json') == 1
    finally:
        lock.release()
    report = run.json()
    assert report['host_ca'] == {'error': 'no token in this test'}
    assert report['worker']['running'] is True


class FakeUsers:
    def __init__(self):
        self.holders = {}

    def find_by_certificate(self, cert_der):
        uid = self.holders.get(bytes(cert_der))
        return type('User', (), {'uid': uid})() if uid else None


def test_status_host_ca_and_ra_consistency(ca_config_factory, ca_keypair,
                                           ca_tmpdir):
    """T8-F5: a token CA certificate that differs from cn=ca_renewal or
    is missing in the CA bundle, and an RA certificate no agent holds,
    make the status unhealthy."""
    bundle = os.path.join(ca_tmpdir, 'ca.crt')
    ra_path = os.path.join(ca_tmpdir, 'ra-agent.pem')
    config = ca_config_factory({'paths': {'ca_bundle': bundle,
                                          'ra_agent_cert': ra_path}})
    run = CLI(config, _soft_token(ca_keypair))
    run.runtime.repositories.users = FakeUsers()
    roles = run.runtime.repositories.mirror
    with open(bundle, 'wb') as f:
        f.write(ca_keypair.certificate.public_bytes(
            serialization.Encoding.PEM))
    roles.renewal[constants.CA_SIGNING_NICKNAME] = ca_keypair.der
    assert run('status', '--json') == 0
    report = run.json()
    assert report['host_ca']['ldap_match'] is True
    assert report['host_ca']['bundle_match'] is True
    assert report['host_ca']['problems'] == []
    assert 'ra_agent' not in report
    # cn=ca_renewal holds another (renewed) CA certificate
    other = make_leaf_certificate(ca_keypair, subject='CN=Other,O=IPA.TEST')
    roles.renewal[constants.CA_SIGNING_NICKNAME] = other
    assert run('status', '--json') == 1
    report = run.json()
    assert report['healthy'] is False
    assert report['host_ca']['ldap_match'] is False
    (problem,) = report['host_ca']['problems']
    assert 'cn=ca_renewal' in problem and 'ipa-certupdate' in problem
    roles.renewal.clear()
    # the CA bundle lacks the token's certificate
    with open(bundle, 'wb') as f:
        f.write(crypto_x509.load_der_x509_certificate(other).public_bytes(
            serialization.Encoding.PEM))
    assert run('status', '--json') == 1
    report = run.json()
    assert report['host_ca']['ldap_match'] is None
    assert report['host_ca']['bundle_match'] is False
    with open(bundle, 'wb') as f:
        f.write(ca_keypair.certificate.public_bytes(
            serialization.Encoding.PEM))
    # an RA certificate that no agent holds (desynchronised people entry)
    ra = make_leaf_certificate(ca_keypair, subject='CN=IPA RA,O=IPA.TEST')
    with open(ra_path, 'wb') as f:
        f.write(crypto_x509.load_der_x509_certificate(ra).public_bytes(
            serialization.Encoding.PEM))
    assert run('status', '--json') == 1
    report = run.json()
    assert report['ra_agent']['user'] is None
    assert 'ipa-cert-fix' in report['ra_agent']['problem']
    run.runtime.repositories.users.holders[ra] = 'ipara'
    assert run('status', '--json') == 0
    assert run.json()['ra_agent']['user'] == 'ipara'


# ---------------------------------------------------------------------------
# offline signing and cert-fix
# ---------------------------------------------------------------------------

def _soft_token(ca_keypair):
    return SoftToken.from_keys({constants.CA_SIGNING_NICKNAME: (
        ca_keypair.private_key, ca_keypair.der)})


def test_offline_sign_argument_rules(run, ca_tmpdir):
    out = os.path.join(ca_tmpdir, 'out.pem')
    assert run('offline-sign', '--out', out) == 2
    assert run('offline-sign', '--csr', 'a', '--serial-from', 'b',
               '--out', out) == 2
    assert run('offline-sign', '--csr', 'a', '--out', out) == 2
    assert 'needs --profile' in run.stderr
    assert run('offline-sign', '--csr', 'a', '--profile', 'p',
               '--backdate', '1h', '--out', out) == 2
    assert run('offline-sign', '--serial-from', 'b', '--backdate', '99d',
               '--out', out) == 2
    assert run('offline-sign', '--serial-from', 'b', '--backdate', 'x',
               '--out', out) == 2
    assert run('offline-sign', '--serial-from', 'b', '--validity-days',
               '0', '--out', out) == 2


def test_offline_sign_renewal_without_ldap(ca_config_factory, ca_keypair,
                                          ca_tmpdir):
    run = CLI(ca_config_factory(), _soft_token(ca_keypair))
    key = _key()
    old_der = make_leaf_certificate(
        ca_keypair, subject='CN=web1.ipa.test,O=IPA.TEST', key=key,
        not_before=NOW - datetime.timedelta(days=800), days=731,
        extensions=[(crypto_x509.SubjectAlternativeName(
            [crypto_x509.DNSName('web1.ipa.test')]), False),
            (crypto_x509.AuthorityKeyIdentifier(b'\x01' * 20, None, None),
             False)])
    old_path = os.path.join(ca_tmpdir, 'old.der')
    with open(old_path, 'wb') as f:
        f.write(old_der)
    out = os.path.join(ca_tmpdir, 'new.pem')
    ldif_path = os.path.join(ca_tmpdir, 'replay.ldif')
    # refused while the service runs
    lock = worker.FileLock(os.path.join(run.config.paths.run_dir,
                                        worker.LOCK_FILE_NAME))
    assert lock.acquire()
    try:
        assert run('offline-sign', '--serial-from', old_path, '--out',
                   out) == 1
        assert 'ipa-ca.service is running' in run.stderr
    finally:
        lock.release()
    assert run('offline-sign', '--serial-from', old_path, '--out', out,
               '--profile', 'caIPAserviceCert', '--backdate', '1h',
               '--ldif-out', ldif_path) == 0
    assert 'LDAP is not reachable' in run.stderr
    with open(out, 'rb') as f:
        new = crypto_x509.load_pem_x509_certificate(f.read())
    old = crypto_x509.load_der_x509_certificate(old_der)
    assert new.subject == old.subject and new.issuer == old.issuer
    assert new.public_key().public_numbers() == \
        old.public_key().public_numbers()
    assert new.serial_number != old.serial_number
    assert new.serial_number >> 127 == 1
    assert new.not_valid_before_utc == NOW - datetime.timedelta(hours=1)
    assert new.not_valid_after_utc - new.not_valid_before_utc == \
        old.not_valid_after_utc - old.not_valid_before_utc
    san = new.extensions.get_extension_for_class(
        crypto_x509.SubjectAlternativeName).value
    assert san.get_values_for_type(crypto_x509.DNSName) == ['web1.ipa.test']
    # the AKI points to the current CA key
    ski = ca_keypair.certificate.extensions.get_extension_for_class(
        crypto_x509.SubjectKeyIdentifier).value.digest
    assert new.extensions.get_extension_for_class(
        crypto_x509.AuthorityKeyIdentifier).value.key_identifier == ski
    new.verify_directly_issued_by(ca_keypair.certificate)
    with open(ldif_path) as f:
        text = f.read().replace('\n ', '')
    assert text.startswith('dn: cn=%d,ou=certificateRepository,ou=ca,'
                           'o=ipaca' % new.serial_number)
    assert 'certificateRecord' in text
    assert stat.S_IMODE(os.stat(ldif_path).st_mode) == 0o600
    (event,) = run.runtime.audit.events('CERT_REQUEST_PROCESSED')
    assert event[1] == 'offline:%s' % cli.login_name()
    assert event[3] == 'high'
    assert event[4]['Offline'] is True
    assert event[4]['CertSerialNum'] == '0x%x' % new.serial_number


def test_offline_sign_refuses_foreign_and_ca_certificates(
        ca_config_factory, ca_keypair, ca_keypair_factory, ca_tmpdir):
    run = CLI(ca_config_factory(), _soft_token(ca_keypair))
    other = ca_keypair_factory(subject='CN=Other CA,O=Example')
    path = os.path.join(ca_tmpdir, 'foreign.der')
    with open(path, 'wb') as f:
        f.write(make_leaf_certificate(other))
    out = os.path.join(ca_tmpdir, 'x.pem')
    assert run('offline-sign', '--serial-from', path, '--out', out) == 1
    assert 'not issued by' in run.stderr
    with open(path, 'wb') as f:
        f.write(ca_keypair.der)
    assert run('offline-sign', '--serial-from', path, '--out', out) == 1
    assert 'ipa-cacert-manage' in run.stderr
    assert not os.path.exists(out)
    # an audit failure stops the operation (fail closed)
    with open(path, 'wb') as f:
        f.write(make_leaf_certificate(ca_keypair))
    run.runtime.audit.fail = True
    assert run('offline-sign', '--serial-from', path, '--out', out) == 1
    assert 'audit' in run.stderr
    assert not os.path.exists(out)


def test_offline_sign_csr(run, ca_keypair, ca_tmpdir, make_csr):
    csr_der, _key = make_csr('CN=web9.ipa.test,O=IPA.TEST')
    csr_path = os.path.join(ca_tmpdir, 'req.der')
    with open(csr_path, 'wb') as f:
        f.write(csr_der)
    run.runtime.ca.cert_der = make_leaf_certificate(ca_keypair)
    out = os.path.join(ca_tmpdir, 'issued.pem')
    assert run('offline-sign', '--csr', csr_path, '--profile',
               'caServerCert', '--out', out, '--force') == 0
    (profile, csr, aid, token), = run.runtime.ca.issued
    assert (profile, csr, aid) == ('caServerCert', csr_der, None)
    assert token.is_system and token.uid == 'offline:%s' % cli.login_name()
    assert 'record stored: True' in run.stdout
    assert os.path.exists(out)


def test_cert_fix(ca_config_factory, ca_keypair, ca_tmpdir):
    config = ca_config_factory()
    token = _soft_token(ca_keypair)
    expired_key = _key()
    expired = make_leaf_certificate(
        ca_keypair, subject='CN=CA Subsystem,O=IPA.TEST', key=expired_key,
        not_before=NOW - datetime.timedelta(days=800), days=731,
        extensions=[_aki(ca_keypair)])
    token.add_key(constants.SUBSYSTEM_NICKNAME, expired_key, expired)
    valid_key = _key()
    valid = make_leaf_certificate(
        ca_keypair, subject='CN=OCSP Subsystem,O=IPA.TEST', key=valid_key,
        not_before=NOW - datetime.timedelta(days=10), days=731)
    token.add_key(constants.OCSP_SIGNING_NICKNAME, valid_key, valid)
    ra_key = _key()
    ra = make_leaf_certificate(
        ca_keypair, subject='CN=IPA RA,O=IPA.TEST', key=ra_key,
        not_before=NOW - datetime.timedelta(days=800), days=731)
    with open(config.paths.ra_agent_cert, 'wb') as f:
        f.write(crypto_x509.load_der_x509_certificate(ra).public_bytes(
            serialization.Encoding.PEM))
    run = CLI(config, token)
    assert run('cert-fix', '--dry-run', '--json') == 0
    plan = {item['nickname']: item for item in run.json()['renew']}
    assert set(plan) == {constants.SUBSYSTEM_NICKNAME,
                         constants.RA_AGENT_NICKNAME}
    assert plan[constants.SUBSYSTEM_NICKNAME]['profile'] == 'caSubsystemCert'
    assert run('cert-fix', '--renew', 'Server-Cert cert-pki-ca') == 2
    assert run('cert-fix', '--renew', constants.KRA_STORAGE_NICKNAME) == 1
    assert 'not found' in run.stderr
    ldif_path = os.path.join(ca_tmpdir, 'replay.ldif')
    assert run('cert-fix', '--ldif-out', ldif_path) == 0, run.stderr
    assert 'renewed subsystemCert cert-pki-ca' in run.stdout
    renewed = token.get_certificate(constants.SUBSYSTEM_NICKNAME)
    assert renewed != expired
    cert = crypto_x509.load_der_x509_certificate(renewed)
    assert cert.not_valid_after_utc > NOW
    assert cert.public_key().public_numbers() == \
        expired_key.public_key().public_numbers()
    assert token.get_certificate(constants.OCSP_SIGNING_NICKNAME) == valid
    with open(config.paths.ra_agent_cert, 'rb') as f:
        new_ra = crypto_x509.load_pem_x509_certificate(f.read())
    assert new_ra.not_valid_after_utc > NOW
    assert stat.S_IMODE(os.stat(config.paths.ra_agent_cert).st_mode) == \
        0o440
    events = run.runtime.audit.events('CERT_REQUEST_PROCESSED')
    assert len(events) == 2 and all(e[3] == 'high' for e in events)
    assert os.path.exists(config.paths.token_generation_file)
    # nothing expired any more
    assert run('cert-fix') == 0
    assert 'Nothing to renew' in run.stdout
    # an explicit renewal of a valid certificate
    assert run('cert-fix', '--renew', constants.OCSP_SIGNING_NICKNAME,
               '--ldif-out', ldif_path, '--json') == 0
    (entry,) = run.json()['renewed']
    assert entry['nickname'] == constants.OCSP_SIGNING_NICKNAME
    assert entry['stored'] is False


def test_cert_fix_requires_every_ra_agent_updated(monkeypatch):
    """T8-F3: a renewed RA certificate that reached no agent entry (or
    only the CA's while a KRA exists) fails cert-fix instead of rc 0."""
    from ipaserver.ca import install
    containers = [constants.PEOPLE_DN, constants.KRA_PEOPLE_DN]
    monkeypatch.setattr(install, 'people_containers',
                        lambda pool: list(containers))
    check = cli.CertFixCommand._check_ra_agents
    ipara = DN(('uid', 'ipara'), constants.PEOPLE_DN)
    ipakra = DN(('uid', 'ipakra'), constants.KRA_PEOPLE_DN)
    check(None, [ipara, ipakra])
    with pytest.raises(errors.CAError) as e:
        check(None, [])
    assert str(constants.PEOPLE_DN) in str(e.value)
    with pytest.raises(errors.CAError) as e:
        check(None, [ipara])
    assert str(constants.KRA_PEOPLE_DN) in str(e.value)
    # without a KRA the CA agent is enough
    containers.pop()
    check(None, [ipara])


# ---------------------------------------------------------------------------
# token
# ---------------------------------------------------------------------------

def test_token_commands(ca_config_factory, ca_keypair, ca_tmpdir):
    config = ca_config_factory()
    token = _soft_token(ca_keypair)
    run = CLI(config, token)
    assert run('token', 'list', '--json') == 0
    (row,) = run.json()['certificates']
    assert row['nickname'] == constants.CA_SIGNING_NICKNAME and row['key']
    assert run('token', 'show', constants.CA_SIGNING_NICKNAME, '--pem') == 0
    assert '-----BEGIN CERTIFICATE-----' in run.stdout
    key = _key()
    token.add_key('lonely key', key)
    leaf = make_leaf_certificate(ca_keypair, key=key)
    path = os.path.join(ca_tmpdir, 'leaf.pem')
    with open(path, 'wb') as f:
        f.write(crypto_x509.load_der_x509_certificate(leaf).public_bytes(
            serialization.Encoding.PEM))
    assert run('token', 'list') == 0
    assert 'lonely key  [key, no certificate]' in run.stdout
    # a certificate of another key is refused unless forced
    assert run('token', 'import-cert', constants.CA_SIGNING_NICKNAME,
               path) == 1
    assert 'does not match' in run.stderr
    assert run('token', 'import-cert', 'lonely key', path) == 0
    assert token.get_certificate('lonely key') == leaf
    assert os.path.exists(config.paths.token_generation_file)
    assert run('token', 'delete-cert', constants.CA_SIGNING_NICKNAME) == 1
    # T8-F6: no system certificate is deleted without --force; exchange
    # one with import-cert --replace (the old one returns on failure)
    ocsp_key = _key()
    token.add_key(constants.OCSP_SIGNING_NICKNAME, ocsp_key)
    first = make_leaf_certificate(ca_keypair, key=ocsp_key)
    second = make_leaf_certificate(ca_keypair, key=ocsp_key,
                                   subject='CN=OCSP 2,O=IPA.TEST')
    token.import_certificate(constants.OCSP_SIGNING_NICKNAME, first)
    assert run('token', 'delete-cert', constants.OCSP_SIGNING_NICKNAME) == 1
    assert 'import-cert --replace' in run.stderr
    assert token.get_certificate(constants.OCSP_SIGNING_NICKNAME) == first
    second_path = os.path.join(ca_tmpdir, 'ocsp2.der')
    with open(second_path, 'wb') as f:
        f.write(second)
    assert run('token', 'import-cert', '--replace',
               constants.OCSP_SIGNING_NICKNAME, second_path) == 0, \
        run.stderr
    assert token.get_certificate(constants.OCSP_SIGNING_NICKNAME) == second
    assert run('token', 'delete-cert', '--force',
               constants.OCSP_SIGNING_NICKNAME) == 0
    assert run('token', 'delete-cert', 'lonely key') == 0
    assert run('token', 'delete-cert', 'lonely key') == 1
    os.unlink(config.paths.token_generation_file)
    assert run('token', 'generation-bump') == 0
    assert stat.S_IMODE(os.stat(
        config.paths.token_generation_file).st_mode) == 0o664
    assert run('token', 'show', 'missing') == 1


def test_export_key_needs_nss(ca_config_factory, ca_keypair, ca_tmpdir):
    config = ca_config_factory({'token': {
        'type': 'pkcs11', 'module': tok.SOFTHSM_LIBRARY,
        'token_name': 'hsm'}})
    run = CLI(config, _soft_token(ca_keypair))
    pwfile = os.path.join(ca_tmpdir, 'pw')
    with open(pwfile, 'w') as f:
        f.write('Export.Secret.1\n')
    out = os.path.join(ca_tmpdir, 'ca.p12')
    assert run('export-key', constants.CA_SIGNING_NICKNAME, '--out', out,
               '--password-file', pwfile) == 1
    assert 'NSS softoken' in run.stderr
    assert not os.path.exists(out)
    (event,) = run.runtime.audit.events('SECURITY_DATA_EXPORT_KEY')
    assert event[2:4] == ('Failure', 'high')
    with open(pwfile, 'w') as f:
        f.write('short\n')
    assert run('export-key', constants.CA_SIGNING_NICKNAME, '--out', out,
               '--password-file', pwfile) == 1
    assert run('export-key', 'missing', '--out', out,
               '--password-file', pwfile) == 1


def test_export_key_and_replica_export_nss(nss_config, nss_token, ca_tmpdir):
    from ipaserver.ca import install
    key = install.generate_ca_key(nss_token, key_size=2048)
    ca_der = install.create_self_signed_ca(
        nss_token, key, 'CN=Certificate Authority,O=IPA.TEST', None)
    nss_token.import_certificate(constants.CA_SIGNING_NICKNAME, ca_der)
    run = CLI(nss_config, nss_token)
    pwfile = os.path.join(ca_tmpdir, 'pw')
    with open(pwfile, 'w') as f:
        f.write('Export.Secret.1\n')
    out = os.path.join(ca_tmpdir, 'ca.p12')
    assert run('export-key', constants.CA_SIGNING_NICKNAME, '--out', out,
               '--password-file', pwfile) == 0, run.stderr
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    with open(out, 'rb') as f:
        p12_key, p12_cert, _extra = pkcs12.load_key_and_certificates(
            f.read(), b'Export.Secret.1')
    assert _der(p12_cert) == ca_der
    assert p12_key.public_key().public_numbers() == \
        key.public_key.public_numbers()
    (event,) = run.runtime.audit.events('SECURITY_DATA_EXPORT_KEY')
    assert event[2:4] == ('Success', 'high')
    directory = os.path.join(ca_tmpdir, 'replica-keys')
    assert run('token', 'export-for-replica', '--out-dir', directory,
               '--password-file', pwfile) == 0
    assert os.listdir(directory) == ['caSigningCert_cert-pki-ca.p12']
    assert stat.S_IMODE(os.stat(directory).st_mode) == 0o700
    assert 'no key' in run.stderr
    # the directory must be new
    assert run('token', 'export-for-replica', '--out-dir', directory,
               '--password-file', pwfile) == 1


# ---------------------------------------------------------------------------
# LWCA, audit, ACME, pruning
# ---------------------------------------------------------------------------

def test_lwca_commands(run):
    assert run('lwca', 'key-status', '--json') == 0
    report = run.json()
    rows = {r['id']: r for r in report['authorities']}
    assert rows['sub-id']['renewal_due'] is True
    assert rows['host-id']['renewal_due'] is False
    assert report['lwca_renewer'] is True
    run.runtime.authorities.items[1].ready = False
    assert run('lwca', 'key-status') == 1
    assert 'key_present: False' in run.stdout
    assert run('lwca', 'sync') == 0
    assert run('lwca-sync', '--json') == 0
    assert run.runtime.authorities.synced == 2


def test_audit_verify(run, monkeypatch, ca_keypair, ca_tmpdir):
    from ipaserver.ca import audit
    calls = []

    def verify(path, cert_der, state_path=None):
        calls.append((path, cert_der, state_path))
        return {'chains': 1, 'records': 5, 'gseq_gaps': [], 'errors': []}

    monkeypatch.setattr(audit, 'verify_log', verify)
    cert = os.path.join(ca_tmpdir, 'audit.pem')
    with open(cert, 'wb') as f:
        f.write(ca_keypair.certificate.public_bytes(
            serialization.Encoding.PEM))
    assert run('audit-verify', '--cert', cert) == 0
    path, cert_der, state = calls[0]
    assert path == run.config.paths.audit_log
    assert cert_der == ca_keypair.der
    assert state == os.path.join(run.config.paths.state_dir, 'audit.state')
    monkeypatch.setattr(audit, 'verify_log', lambda *a, **k: {
        'chains': 1, 'records': 5, 'gseq_gaps': [[3, 4]], 'errors': []})
    assert run('audit-verify', '--cert', cert, '--json') == 1
    assert run.json()['gseq_gaps'] == [[3, 4]]


def test_acme_commands(run):
    assert run('acme', 'status') == 0
    assert 'ACME is disabled' in run.stdout
    assert run('acme', 'enable') == 0
    assert run.runtime.acme.enabled is True
    (agent,) = run.runtime.acme.agents
    assert agent.uid == cli.login_name() and agent.is_system
    assert run('acme', 'status') == 0
    assert 'ACME is enabled' in run.stdout
    assert run('acme', 'disable') == 0
    assert run.runtime.acme.enabled is False


def test_pruning_commands(run):
    assert run('pruning', 'show', '--json') == 0
    assert run.json()['enabled'] is False
    assert run('pruning', 'show') == 0
    assert 'schedule: -' in run.stdout
    assert run('pruning', 'set') == 2
    assert run('pruning', 'set', '--enable', '--schedule', '0 0 * * 0',
               '--cert-retention', '60d') == 0
    reloaded = config_mod.load_config(run.config.source_path,
                                      default_conf=None)
    assert reloaded.pruning.enabled is True
    assert reloaded.pruning.schedule == ((0,), (0,), None, None, (0,))
    assert reloaded.pruning.cert_retention == 60 * 86400
    assert reloaded.general.host == 'ca1.ipa.test'
    assert stat.S_IMODE(os.stat(run.config.source_path).st_mode) == 0o640
    assert run('pruning', 'set', '--schedule', 'bogus') == 1
    assert run('pruning', 'run') == 0
    assert 'certificates: 1' in run.stdout
    assert run.runtime.ca.pruned == [None]


def test_runtime_closed_and_errors_reported(run):
    run.runtime.crl.fail = errors.StorageUnavailable('LDAP down')
    assert run('crl-generate') == 1
    assert 'LDAP down' in run.stderr
    assert run.runtime.closed


def test_login_name(monkeypatch):
    monkeypatch.setattr(os, 'getuid', lambda: 0)
    monkeypatch.setenv('SUDO_USER', 'alice')
    assert cli.login_name() == 'alice'
    monkeypatch.setenv('SUDO_USER', 'bad user;rm')
    assert cli.login_name() == 'root'


def test_renew_from_certificate_clamps_to_ca(ca_config_factory,
                                             ca_keypair_factory):
    root = ca_keypair_factory(subject='CN=Short CA,O=IPA.TEST', days=30)
    token = SoftToken.from_keys({constants.CA_SIGNING_NICKNAME: (
        root.private_key, root.der)})
    runtime = FakeRuntime(ca_config_factory(), token)
    authority = cli._TokenAuthority(runtime)
    leaf = make_leaf_certificate(root, days=731)
    now = crypto_x509.load_der_x509_certificate(
        root.der).not_valid_before_utc + datetime.timedelta(days=1)
    new_der = cli.renew_from_certificate(runtime, leaf, authority, now)
    new = crypto_x509.load_der_x509_certificate(new_der)
    assert new.not_valid_after_utc == root.certificate.not_valid_after_utc
    with pytest.raises(errors.CAError):
        cli.renew_from_certificate(
            runtime, leaf, authority,
            root.certificate.not_valid_after_utc)
