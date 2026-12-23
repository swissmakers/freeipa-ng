#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""certmonger renewal of the CA system certificates (``ca_renewal``).

The certmonger CA helper ``ipa-ca-renew-agent-submit`` and the commands
``stop_ipaca`` / ``renew_ca_cert`` run against a fake certmonger
environment: the 4.13 decision tree per nickname (renewal master or not,
self-signed or external CA certificate, HSM), the JSON-RPC forwarding
without approval options, the rejection of lightweight CA requests and the
post-save actions per nickname.
"""

import datetime
import io
import json
import os
import types

import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import ipaserver
from ipalib import errors, x509
from ipaplatform.paths import paths
from ipapython.certdb import TrustFlags, unparse_trust_flags
from ipapython.dn import DN
from ipaserver.install import ca_renewal

TREE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(
    ipaserver.__file__)))

SUBJECT_BASE = 'O=IPA.TEST'
CA_SUBJECT = 'CN=Certificate Authority,O=IPA.TEST'
REALM = 'IPA.TEST'
HOST = 'ng1.ipa.test'
BASEDN = DN('dc=ipa,dc=test')

NICKNAMES = {
    DN(CA_SUBJECT): 'caSigningCert cert-pki-ca',
    DN('CN=CA Audit', SUBJECT_BASE): 'auditSigningCert cert-pki-ca',
    DN('CN=OCSP Subsystem', SUBJECT_BASE): 'ocspSigningCert cert-pki-ca',
    DN('CN=CA Subsystem', SUBJECT_BASE): 'subsystemCert cert-pki-ca',
    DN('CN=KRA Audit', SUBJECT_BASE): 'auditSigningCert cert-pki-kra',
    DN('CN=KRA Transport Certificate', SUBJECT_BASE):
        'transportCert cert-pki-kra',
    DN('CN=KRA Storage Certificate', SUBJECT_BASE):
        'storageCert cert-pki-kra',
    DN('CN=IPA RA', SUBJECT_BASE): 'ipaCert',
}

LWCA_SUBJECT = 'CN=Sub CA,O=IPA.TEST'

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(dn_text):
    rdns = []
    for rdn in reversed(DN(dn_text)):
        attr = rdn.attr.upper()
        oid = {'CN': NameOID.COMMON_NAME, 'O': NameOID.ORGANIZATION_NAME}[
            attr]
        rdns.append(crypto_x509.NameAttribute(oid, rdn.value))
    return crypto_x509.Name(rdns)


def make_cert(subject, issuer=None, days=365, start=None, ca=False):
    """PEM certificate (self-signed when *issuer* is None)."""
    issuer = issuer or subject
    start = start or datetime.datetime(2026, 1, 1,
                                       tzinfo=datetime.timezone.utc)
    builder = (
        crypto_x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(_KEY.public_key())
        .serial_number(crypto_x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=days))
        .add_extension(crypto_x509.BasicConstraints(ca=ca, path_length=None),
                       critical=True)
    )
    cert = builder.sign(_KEY, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.PEM).decode('ascii')


def make_csr(subject, key=_KEY):
    csr = (
        crypto_x509.CertificateSigningRequestBuilder()
        .subject_name(_name(subject))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode('ascii')


class FakeEntry(dict):
    def __init__(self, dn, attrs):
        super().__init__(attrs)
        self.dn = dn

    @property
    def single_value(self):
        return {k: v[0] for k, v in self.items()}


class FakeLDAP:
    SCOPE_ONELEVEL = 1

    def __init__(self):
        self.entries = {}
        self.lwcas = []
        self.connected = False

    def get_entry(self, dn, attrs_list=None):
        try:
            return self.entries[DN(dn)]
        except KeyError:
            raise errors.NotFound(reason='no such entry')

    def get_entries(self, base, scope=None, filter=None, attrs_list=None):
        if not self.lwcas:
            raise errors.NotFound(reason='no entries')
        return self.lwcas

    def connect(self, ccache=None):
        self.connected = True

    def isconnected(self):
        return self.connected

    def disconnect(self):
        self.connected = False


def fake_api(ldap=None):
    env = types.SimpleNamespace(
        host=HOST, realm=REALM, basedn=BASEDN,
        container_ca=DN(('cn', 'cas'), ('cn', 'ca')),
        container_ca_renewal=DN(('cn', 'ca_renewal'), ('cn', 'ipa'),
                                ('cn', 'etc')),
    )
    api = types.SimpleNamespace(
        env=env, Backend=types.SimpleNamespace(ldap2=ldap or FakeLDAP()))
    api.bootstrap = lambda **kw: None
    api.finalize = lambda: None
    return api


class RunResult:
    def __init__(self, returncode=0, output='', error_output=''):
        self.returncode = returncode
        self.output = output
        self.error_output = error_output
        self.raw_error_output = error_output.encode('utf-8')


class Recorder:
    def __init__(self):
        self.calls = []


@pytest.fixture
def helper_env(monkeypatch, tmp_path):
    """Fake framework surface for :class:`ca_renewal.RenewAgent`."""
    state = types.SimpleNamespace(
        renewal_master=True, hsm=None, stored=[], runs=[],
        run_result=None, ldap=FakeLDAP(), syslog=[])

    monkeypatch.setattr(ca_renewal.installutils, 'find_subject_base',
                        lambda: SUBJECT_BASE)
    monkeypatch.setattr(ca_renewal.installutils, 'lookup_ca_subject',
                        lambda api, base: CA_SUBJECT)
    monkeypatch.setattr(
        ca_renewal.cainstance, 'get_ca_renewal_nickname',
        lambda base, ca_subject, sdn: NICKNAMES.get(sdn), raising=False)

    class FakeCAInstance:
        def __init__(self, realm=None, host_name=None, custodia=None):
            self.host_name = host_name

        def is_renewal_master(self, fqdn=None):
            return state.renewal_master

    monkeypatch.setattr(ca_renewal.cainstance, 'CAInstance', FakeCAInstance)

    def update_ca_renewal_entry(conn, nickname, cert):
        if getattr(state, 'store_error', None):
            raise state.store_error
        state.stored.append((nickname, cert))

    monkeypatch.setattr(ca_renewal.cainstance, 'update_ca_renewal_entry',
                        update_ca_renewal_entry, raising=False)
    monkeypatch.setattr(ca_renewal, 'hsm_token_name', lambda: state.hsm)

    def fake_run(args, **kwargs):
        # (argv, kwargs, environment as seen by the child process)
        state.runs.append((list(args), kwargs, dict(kwargs.get('env', {}))))
        return state.run_result

    monkeypatch.setattr(ca_renewal.ipautil, 'run', fake_run)
    monkeypatch.setattr(ca_renewal.syslog, 'syslog',
                        lambda prio, msg: state.syslog.append((prio, msg)))
    monkeypatch.setattr(paths, 'IPA_CA_CSR', str(tmp_path / 'ca.csr'))
    state.api = fake_api(state.ldap)
    return state


def make_agent(state, subject, cert, operation='SUBMIT', argv=(),
               reuse_existing=False, force_self_signed=False, **env):
    environ = {
        'CERTMONGER_OPERATION': operation,
        'CERTMONGER_CSR': make_csr(subject),
        'CERTMONGER_CERTIFICATE': cert,
        'CERTMONGER_REQ_SUBJECT': subject,
    }
    environ.update(env)
    return ca_renewal.RenewAgent(
        state.api, list(argv), environ, reuse_existing=reuse_existing,
        force_self_signed=force_self_signed, stderr=io.BytesIO())


def renewal_entry(nickname, cert_pem):
    dn = DN(('cn', nickname), ('cn', 'ca_renewal'), ('cn', 'ipa'),
            ('cn', 'etc'), BASEDN)
    return dn, FakeEntry(dn, {'usercertificate': [
        x509.load_pem_x509_certificate(cert_pem.encode('ascii'))]})


class TestDecisionTree:
    def test_self_signed_ca_on_renewal_master_is_requested(self,
                                                           helper_env):
        old = make_cert(CA_SUBJECT, ca=True)
        new = make_cert(CA_SUBJECT, ca=True, days=7305)
        helper_env.run_result = RunResult(0, new + '\n')
        agent = make_agent(helper_env, CA_SUBJECT, old,
                           CERTMONGER_CA_PROFILE='caCACert-old')
        assert agent.select_handler() == agent.renew_ca_cert
        result = agent.run()
        assert result[0] == ca_renewal.ISSUED
        assert result[1].strip() == new.strip()
        # the profile is forced to caCACert for the request and restored
        _args, _kwargs, child_env = helper_env.runs[0]
        assert child_env['CERTMONGER_CA_PROFILE'] == 'caCACert'
        assert agent.env['CERTMONGER_CA_PROFILE'] == 'caCACert-old'
        assert helper_env.stored[0][0] == 'caSigningCert cert-pki-ca'
        with open(paths.IPA_CA_CSR) as f:
            assert 'CERTIFICATE REQUEST' in f.read()

    def test_ca_renewal_rejects_changed_key(self, helper_env):
        old = make_cert(CA_SUBJECT, ca=True)
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        agent = make_agent(helper_env, CA_SUBJECT, old,
                           CERTMONGER_CSR=make_csr(CA_SUBJECT, other))
        code, message = agent.run()
        assert code == ca_renewal.REJECTED
        assert 'signing key' in message
        assert not os.path.exists(paths.IPA_CA_CSR)
        assert helper_env.runs == helper_env.stored == []

    def test_profile_forced_without_profile(self, helper_env):
        old = make_cert(CA_SUBJECT, ca=True)
        helper_env.run_result = RunResult(0, old)
        agent = make_agent(helper_env, CA_SUBJECT, old)
        agent.run()
        assert helper_env.runs[0][2]['CERTMONGER_CA_PROFILE'] == 'caCACert'
        assert 'CERTMONGER_CA_PROFILE' not in agent.env

    def test_jsonrpc_forwarding_without_approval_option(self, helper_env):
        cert = make_cert('CN=CA Audit,O=IPA.TEST', CA_SUBJECT)
        helper_env.run_result = RunResult(0, cert)
        agent = make_agent(helper_env, 'CN=CA Audit,O=IPA.TEST', cert,
                           argv=['--some-certmonger-arg'])
        agent.run()
        args, kwargs, _child_env = helper_env.runs[0]
        assert args[:7] == [
            paths.DOGTAG_IPA_RENEW_AGENT_SUBMIT,
            '--cafile', paths.IPA_CA_CRT,
            '--certfile', paths.RA_AGENT_PEM,
            '--keyfile', paths.RA_AGENT_KEY,
        ]
        assert '--some-certmonger-arg' in args
        assert args[args.index('--jsonrpc-url') + 1] == \
            'https://%s/ipa/json' % HOST
        assert '--force-new' in args
        # C-P0-3: the renewal must not depend on approval options
        assert '--approval-option' not in args
        assert not any('bypassCAnotafter' in a for a in args)
        assert kwargs['env'] is agent.env

    def test_self_signed_ca_not_renewal_master_is_retrieved(self,
                                                            helper_env):
        helper_env.renewal_master = False
        old = make_cert(CA_SUBJECT, ca=True)
        new = make_cert(CA_SUBJECT, ca=True, days=7305)
        dn, entry = renewal_entry('caSigningCert cert-pki-ca', new)
        helper_env.ldap.entries[dn] = entry
        result = make_agent(helper_env, CA_SUBJECT, old).run()
        assert result[0] == ca_renewal.ISSUED
        assert x509.load_pem_x509_certificate(result[1].encode()) == \
            entry['usercertificate'][0]
        assert helper_env.runs == []

    def test_external_ca_is_not_renewed_automatically(self, helper_env):
        old = make_cert(CA_SUBJECT, 'CN=External Root,O=Example', ca=True)
        result = make_agent(helper_env, CA_SUBJECT, old).run()
        assert result[0] == ca_renewal.REJECTED
        assert helper_env.runs == []
        assert any('use ipa-cacert-manage' in msg
                   for _prio, msg in helper_env.syslog)

    def test_force_self_signed_requests_external_ca(self, helper_env):
        old = make_cert(CA_SUBJECT, 'CN=External Root,O=Example', ca=True)
        new = make_cert(CA_SUBJECT, ca=True, days=7305)
        helper_env.run_result = RunResult(0, new)
        result = make_agent(helper_env, CA_SUBJECT, old,
                            force_self_signed=True).run()
        assert result[0] == ca_renewal.ISSUED
        assert len(helper_env.runs) == 1

    def test_reuse_existing_returns_current_ca_cert(self, helper_env):
        old = make_cert(CA_SUBJECT, ca=True)
        result = make_agent(helper_env, CA_SUBJECT, old,
                            reuse_existing=True).run()
        assert result[0] == ca_renewal.ISSUED
        assert result[1].strip() == old.strip()
        assert helper_env.runs == []

    @pytest.mark.parametrize('subject', [
        'CN=CA Audit,O=IPA.TEST', 'CN=OCSP Subsystem,O=IPA.TEST',
        'CN=CA Subsystem,O=IPA.TEST', 'CN=KRA Audit,O=IPA.TEST',
        'CN=KRA Transport Certificate,O=IPA.TEST',
        'CN=KRA Storage Certificate,O=IPA.TEST', 'CN=IPA RA,O=IPA.TEST',
    ])
    def test_shared_cert_on_renewal_master_is_requested_and_stored(
            self, helper_env, subject):
        old = make_cert(subject, CA_SUBJECT)
        new = make_cert(subject, CA_SUBJECT, days=730)
        helper_env.run_result = RunResult(0, new)
        agent = make_agent(helper_env, subject, old)
        assert agent.select_handler() == agent.request_and_store_cert
        result = agent.run()
        assert result[0] == ca_renewal.ISSUED
        assert helper_env.stored[0][0] == NICKNAMES[DN(subject)]

    def test_shared_cert_not_renewal_master_waits_8h(self, helper_env):
        helper_env.renewal_master = False
        old = make_cert('CN=CA Subsystem,O=IPA.TEST', CA_SUBJECT)
        agent = make_agent(helper_env, 'CN=CA Subsystem,O=IPA.TEST', old)
        assert agent.select_handler() == agent.retrieve_cert_continuous
        result = agent.run()
        assert result[0] == ca_renewal.WAIT_WITH_DELAY
        assert result[1] == 8 * 60 * 60
        assert json.loads(result[2])['cookie'] == ''
        assert helper_env.runs == []

    def test_shared_cert_not_renewal_master_retrieves(self, helper_env):
        helper_env.renewal_master = False
        subject = 'CN=OCSP Subsystem,O=IPA.TEST'
        old = make_cert(subject, CA_SUBJECT)
        new = make_cert(subject, CA_SUBJECT, days=730)
        dn, entry = renewal_entry('ocspSigningCert cert-pki-ca', new)
        helper_env.ldap.entries[dn] = entry
        result = make_agent(helper_env, subject, old).run()
        assert result[0] == ca_renewal.ISSUED
        assert x509.load_pem_x509_certificate(result[1].encode()) == \
            entry['usercertificate'][0]

    def test_hsm_shared_cert_is_already_on_the_token(self, helper_env):
        helper_env.renewal_master = False
        helper_env.hsm = 'hsm1'
        subject = 'CN=CA Audit,O=IPA.TEST'
        old = make_cert(subject, CA_SUBJECT)
        result = make_agent(helper_env, subject, old).run()
        assert result[0] == ca_renewal.ISSUED
        assert result[1].strip() == old.strip()

    def test_hsm_ra_cert_still_waits(self, helper_env):
        helper_env.renewal_master = False
        helper_env.hsm = 'hsm1'
        subject = 'CN=IPA RA,O=IPA.TEST'
        old = make_cert(subject, CA_SUBJECT)
        result = make_agent(helper_env, subject, old).run()
        assert result[0] == ca_renewal.WAIT_WITH_DELAY

    def test_lightweight_ca_is_rejected(self, helper_env):
        lwca_dn = DN(('cn', 'sub'), ('cn', 'cas'), ('cn', 'ca'), BASEDN)
        helper_env.ldap.lwcas = [
            FakeEntry(DN(('cn', 'ipa'), ('cn', 'cas'), ('cn', 'ca'), BASEDN),
                      {'cn': ['ipa'], 'ipacasubjectdn': [CA_SUBJECT]}),
            FakeEntry(lwca_dn, {'cn': ['sub'],
                                'ipacasubjectdn': [LWCA_SUBJECT]}),
        ]
        old = make_cert(LWCA_SUBJECT, CA_SUBJECT, ca=True)
        agent = make_agent(helper_env, LWCA_SUBJECT, old)
        assert agent.select_handler() == agent.reject_cert
        result = agent.run()
        assert result[0] == ca_renewal.REJECTED == 2
        assert 'ipa-ca.service' in result[1]
        assert "'sub'" in result[1]
        assert helper_env.runs == []
        assert any('ipa-ca.service' in msg
                   for _prio, msg in helper_env.syslog)

    def test_unknown_subject_is_rejected(self, helper_env):
        subject = 'CN=Server-Cert,O=IPA.TEST'
        old = make_cert(subject, CA_SUBJECT)
        result = make_agent(helper_env, subject, old).run()
        assert result[0] == ca_renewal.REJECTED
        assert 'not a system certificate' in result[1]
        assert helper_env.runs == []

    def test_wait_with_delay_from_dogtag_helper_and_poll(self, helper_env):
        subject = 'CN=CA Audit,O=IPA.TEST'
        old = make_cert(subject, CA_SUBJECT)
        helper_env.run_result = RunResult(
            ca_renewal.WAIT_WITH_DELAY, '60\nreq-cookie\n')
        result = make_agent(helper_env, subject, old,
                            CERTMONGER_CA_PROFILE='caSignedLogCert').run()
        assert result[0] == ca_renewal.WAIT_WITH_DELAY
        assert result[1] == '60'
        cookie = result[2]
        context = json.loads(cookie)
        assert context['profile'] == 'caSignedLogCert'
        state, _sep, inner = context['cookie'].partition(':')
        assert state == 'request'
        assert json.loads(inner) == {'cookie': 'req-cookie',
                                     'profile': 'caSignedLogCert'}

        # POLL with that cookie: the helper continues the request state
        new = make_cert(subject, CA_SUBJECT, days=730)
        helper_env.run_result = RunResult(0, new)
        agent = make_agent(helper_env, subject, old, operation='POLL',
                           CERTMONGER_CA_COOKIE=cookie,
                           CERTMONGER_CA_PROFILE='caSignedLogCert')
        result = agent.run()
        assert result[0] == ca_renewal.ISSUED
        child_env = helper_env.runs[-1][2]
        assert child_env['CERTMONGER_OPERATION'] == 'POLL'
        assert child_env['CERTMONGER_CA_COOKIE'] == 'req-cookie'
        assert helper_env.stored[-1][0] == 'auditSigningCert cert-pki-ca'

    def test_poll_without_cookie_is_unconfigured(self, helper_env):
        subject = 'CN=CA Audit,O=IPA.TEST'
        old = make_cert(subject, CA_SUBJECT)
        agent = make_agent(helper_env, subject, old, operation='POLL')
        assert agent.run() == (ca_renewal.UNCONFIGURED,
                               "Cookie not provided")

    def test_poll_with_changed_profile_restarts(self, helper_env):
        subject = 'CN=CA Audit,O=IPA.TEST'
        old = make_cert(subject, CA_SUBJECT)
        helper_env.run_result = RunResult(0, old)
        cookie = json.dumps({'cookie': 'request:x', 'profile': 'other'})
        agent = make_agent(helper_env, subject, old, operation='POLL',
                           CERTMONGER_CA_COOKIE=cookie,
                           CERTMONGER_CA_PROFILE='caSignedLogCert')
        result = agent.run()
        assert result[0] == ca_renewal.ISSUED
        assert helper_env.runs[-1][2]['CERTMONGER_OPERATION'] == 'SUBMIT'

    def test_store_failure_retries_then_gives_up(self, helper_env):
        subject = 'CN=CA Audit,O=IPA.TEST'
        old = make_cert(subject, CA_SUBJECT)
        helper_env.run_result = RunResult(0, old)
        helper_env.store_error = errors.NetworkError(uri='ldapi://',
                                                     error='down')
        result = make_agent(helper_env, subject, old).run()
        assert result[0] == ca_renewal.WAIT_WITH_DELAY
        assert result[1] == ca_renewal.STORE_RETRY_DELAY
        context = json.loads(result[2])
        state, _sep, rest = context['cookie'].partition(':')
        assert state == 'store'
        cert, _sep, inner = rest.partition(':')
        assert cert.strip() == old.strip()
        assert json.loads(inner)['cookie'] == '1'

        inner = json.dumps({'cookie': '9', 'profile': None})
        cookie = json.dumps({'cookie': 'store:%s:%s' % (old.strip(), inner),
                             'profile': None})
        result = make_agent(helper_env, subject, old, operation='POLL',
                            CERTMONGER_CA_COOKIE=cookie).run()
        assert result[0] == ca_renewal.ISSUED
        assert any('Giving up' in msg for _prio, msg in helper_env.syslog)


class TestRenewAgentMain:
    def test_unsupported_operation(self):
        assert ca_renewal.renew_agent_main(
            ['ipa-ca-renew-agent-submit'],
            {'CERTMONGER_OPERATION': 'IDENTIFY'},
            api=None) == ca_renewal.OPERATION_NOT_SUPPORTED_BY_HELPER

    def test_main_runs_agent_under_lock(self, monkeypatch, helper_env):
        events = []
        lock = types.SimpleNamespace(
            acquire=lambda owner=None: events.append('acquire'),
            release=lambda owner=None: events.append('release'))
        monkeypatch.setattr(ca_renewal.certs, 'renewal_lock', lock)
        monkeypatch.setattr(
            ca_renewal, 'kinit_keytab',
            lambda principal, keytab, ccache: events.append(principal))
        subject = 'CN=CA Audit,O=IPA.TEST'
        cert = make_cert(subject, CA_SUBJECT)
        helper_env.run_result = RunResult(0, cert)
        env = {'CERTMONGER_OPERATION': 'SUBMIT',
               'CERTMONGER_CSR': make_csr(subject),
               'CERTMONGER_CERTIFICATE': cert}
        out = io.StringIO()
        rc = ca_renewal.renew_agent_main(
            ['helper', '--reuse-existing', '--extra'], env,
            api=helper_env.api, stdout=out)
        assert rc == ca_renewal.ISSUED
        assert events == ['acquire', 'host/%s@%s' % (HOST, REALM),
                          'release']
        assert out.getvalue().strip() == cert.strip()
        assert 'KRB5CCNAME' in env
        assert not helper_env.ldap.isconnected()
        # --reuse-existing never asks the CA
        assert helper_env.runs == []


# ---------------------------------------------------------------------------
# post-save renew_ca_cert, pre-save stop_ipaca
# ---------------------------------------------------------------------------

class FakeNSSDatabase:
    instances = []

    def __init__(self, nssdir=None, pwd_file=None, **kwargs):
        self.secdir = nssdir
        self.pwd_file = pwd_file
        self.trust = []
        self.deleted = []
        self.added = []
        self.certs = [
            ('caSigningCert cert-pki-ca',
             TrustFlags(True, True, True, frozenset())),
            ('auditSigningCert cert-pki-ca',
             TrustFlags(True, None, None, frozenset())),
            ('CN=Old External Root,O=Example',
             TrustFlags(False, True, True, frozenset())),
        ]
        FakeNSSDatabase.instances.append(self)

    def list_certs(self):
        return tuple(self.certs)

    def delete_cert(self, nick):
        self.deleted.append(nick)
        self.certs = [c for c in self.certs if c[0] != nick]

    def has_nickname(self, nick):
        return any(c[0] == nick for c in self.certs)

    def add_cert(self, cert, nick, flags):
        self.added.append((nick, unparse_trust_flags(flags)))

    def trust_root_cert(self, nick, flags):
        self.trust.append((nick, unparse_trust_flags(flags)))

    def get_trust_chain(self, nickname):
        return ['CN=External Root,O=Example', nickname]


@pytest.fixture
def postsave(monkeypatch, tmp_path):
    state = types.SimpleNamespace(
        ng=True, renewal_master=True, people=[], authority=[],
        certstore_updates=[], bumps=0, hsm=None, service=[],
        ldap=FakeLDAP(), syslog=[])
    FakeNSSDatabase.instances = []
    monkeypatch.setattr(ca_renewal, 'ng_ca_configured', lambda: state.ng)
    monkeypatch.setattr(ca_renewal, 'hsm_token_name', lambda: state.hsm)
    monkeypatch.setattr(ca_renewal.certmonger, 'get_pin',
                        lambda token='internal', password_file=None:
                        'PIN-%s' % token)
    monkeypatch.setattr(ca_renewal.tasks, 'is_fips_enabled', lambda: False)
    monkeypatch.setattr(ca_renewal, 'NSSDatabase', FakeNSSDatabase)
    monkeypatch.setattr(ca_renewal, 'kinit_keytab',
                        lambda principal, keytab, ccache: None)
    monkeypatch.setitem(os.environ, 'KRB5CCNAME', 'FILE:/dev/null')
    monkeypatch.setattr(paths, 'IPA_CA_TOKEN_DIR', '/var/lib/ipa/ca/alias',
                        raising=False)
    cert_pem = {}

    def read_cert(nickname, db=None, token_name=None):
        return x509.load_pem_x509_certificate(cert_pem[nickname].encode())

    monkeypatch.setattr(ca_renewal, 'read_token_certificate', read_cert)

    class FakeCAInstance:
        def __init__(self, realm=None, host_name=None, custodia=None):
            pass

        def is_renewal_master(self, fqdn=None):
            return state.renewal_master

    monkeypatch.setattr(ca_renewal.cainstance, 'CAInstance', FakeCAInstance)
    monkeypatch.setattr(ca_renewal.cainstance, 'update_people_entry',
                        state.people.append, raising=False)
    monkeypatch.setattr(ca_renewal.cainstance, 'update_authority_entry',
                        state.authority.append, raising=False)

    def update_ca_cert(conn, basedn, cert):
        state.certstore_updates.append(cert)

    ipa_ca = x509.load_pem_x509_certificate(
        make_cert(CA_SUBJECT, ca=True).encode())
    root = x509.load_pem_x509_certificate(
        make_cert('CN=External Root,O=Example', ca=True).encode())
    monkeypatch.setattr(ca_renewal.certstore, 'update_ca_cert',
                        update_ca_cert)
    monkeypatch.setattr(
        ca_renewal.certstore, 'get_ca_certs_nss',
        lambda conn, basedn, realm, compat: [
            (ipa_ca, '%s IPA CA' % REALM,
             TrustFlags(False, True, True, None), 1),
            (root, 'CN=External Root,O=Example',
             TrustFlags(False, True, True, None), 2),
        ])

    def bump():
        state.bumps += 1

    monkeypatch.setattr(ca_renewal, 'bump_token_generation', bump)

    class FakeService:
        service_name = 'pki-tomcatd'

        def is_running(self, instance=''):
            state.service.append(('is_running', instance))
            return True

        def stop(self, instance=''):
            state.service.append(('stop', instance))

        def start(self, instance=''):
            state.service.append(('start', instance))

    monkeypatch.setattr(ca_renewal, '_dogtag_service', FakeService)
    monkeypatch.setattr(ca_renewal.syslog, 'syslog',
                        lambda prio, msg: state.syslog.append(msg))
    state.api = fake_api(state.ldap)
    state.cert_pem = cert_pem
    return state


class TestRenewCACert:
    def _run(self, state, nickname, subject, ca=False):
        state.cert_pem[nickname] = make_cert(subject, CA_SUBJECT, ca=ca)
        ca_renewal.renew_ca_cert(nickname, api=state.api)
        return FakeNSSDatabase.instances[-1]

    def test_audit_cert_on_renewal_master(self, postsave):
        db = self._run(postsave, 'auditSigningCert cert-pki-ca',
                       'CN=CA Audit,O=IPA.TEST')
        assert db.secdir == '/var/lib/ipa/ca/alias'
        assert len(postsave.people) == 1
        assert len(postsave.authority) == 1
        assert db.trust == [('auditSigningCert cert-pki-ca', 'u,u,Pu')]
        assert postsave.bumps == 1
        assert postsave.certstore_updates == []
        assert not postsave.ldap.isconnected()
        assert postsave.service == []

    def test_kra_audit_cert_trust(self, postsave):
        db = self._run(postsave, 'auditSigningCert cert-pki-kra',
                       'CN=KRA Audit,O=IPA.TEST')
        assert db.trust == [('auditSigningCert cert-pki-kra', 'u,u,Pu')]

    @pytest.mark.parametrize('nickname, subject', [
        ('ocspSigningCert cert-pki-ca', 'CN=OCSP Subsystem,O=IPA.TEST'),
        ('subsystemCert cert-pki-ca', 'CN=CA Subsystem,O=IPA.TEST'),
        ('transportCert cert-pki-kra',
         'CN=KRA Transport Certificate,O=IPA.TEST'),
        ('storageCert cert-pki-kra', 'CN=KRA Storage Certificate,O=IPA.TEST'),
    ])
    def test_other_system_certs(self, postsave, nickname, subject):
        postsave.renewal_master = False
        db = self._run(postsave, nickname, subject)
        assert postsave.people == []
        assert postsave.authority == []
        assert db.trust == [(nickname, 'u,u,u')]
        assert db.deleted == []
        assert postsave.bumps == 1

    def test_ca_cert_on_renewal_master_refreshes_chain(self, postsave):
        postsave.cert_pem['caSigningCert cert-pki-ca'] = make_cert(
            CA_SUBJECT, ca=True)
        ca_renewal.renew_ca_cert('caSigningCert cert-pki-ca',
                                 api=postsave.api)
        db = FakeNSSDatabase.instances[-1]
        assert len(postsave.certstore_updates) == 1
        # only CA certificates without a key are replaced
        assert db.deleted == ['CN=Old External Root,O=Example']
        assert db.added == [
            ('caSigningCert cert-pki-ca', 'CT,C,C'),
            ('CN=External Root,O=Example', 'CT,C,C'),
        ]
        assert db.trust == [('caSigningCert cert-pki-ca', 'CT,C,C')]
        assert postsave.bumps == 1

    def test_ca_cert_not_renewal_master_keeps_certstore(self, postsave):
        postsave.renewal_master = False
        postsave.cert_pem['caSigningCert cert-pki-ca'] = make_cert(
            CA_SUBJECT, ca=True)
        ca_renewal.renew_ca_cert('caSigningCert cert-pki-ca',
                                 api=postsave.api)
        assert postsave.certstore_updates == []
        assert FakeNSSDatabase.instances[-1].added

    def test_hsm_nickname_and_password_file(self, postsave, tmp_path):
        postsave.hsm = 'hsm1'
        db = self._run(postsave, 'auditSigningCert cert-pki-ca',
                       'CN=CA Audit,O=IPA.TEST')
        assert db.trust == [('hsm1:auditSigningCert cert-pki-ca', 'u,u,Pu')]
        # the password file was removed with the temporary directory
        assert not os.path.exists(db.pwd_file)

    def test_dogtag_window_restarts_pki_tomcatd(self, postsave):
        # migration-only: a Dogtag CA that is not converted yet
        postsave.ng = False
        db = self._run(postsave, 'subsystemCert cert-pki-ca',
                       'CN=CA Subsystem,O=IPA.TEST')
        assert db.secdir == paths.PKI_TOMCAT_ALIAS_DIR
        assert postsave.bumps == 0
        assert ('stop', 'pki-tomcat') in postsave.service
        assert postsave.service[-1] == ('start', 'pki-tomcat')

    def test_main_releases_lock_on_failure(self, monkeypatch, postsave):
        released = []
        lock = types.SimpleNamespace(
            acquire=lambda owner=None: None,
            release=lambda owner=None: released.append(owner))
        monkeypatch.setattr(ca_renewal.certs, 'renewal_lock', lock)

        def broken(nickname, api=None):
            raise RuntimeError('boom')

        monkeypatch.setattr(ca_renewal, 'renew_ca_cert', broken)
        with pytest.raises(RuntimeError):
            ca_renewal.renew_ca_cert_main('auditSigningCert cert-pki-ca',
                                          api=postsave.api)
        assert released == [ca_renewal.CA_LOCK_OWNER]

    def test_main_without_nickname_releases_lock(self, monkeypatch,
                                                 postsave):
        released = []
        lock = types.SimpleNamespace(
            acquire=lambda owner=None: None,
            release=lambda owner=None: released.append(owner))
        monkeypatch.setattr(ca_renewal.certs, 'renewal_lock', lock)
        with pytest.raises(RuntimeError, match='usage'):
            ca_renewal.renew_ca_cert_main(None, api=postsave.api)
        assert released == [ca_renewal.CA_LOCK_OWNER]


class TestStopCA:
    def _lock(self, monkeypatch):
        acquired = []
        lock = types.SimpleNamespace(
            acquire=lambda owner=None: acquired.append(owner),
            release=lambda owner=None: None)
        monkeypatch.setattr(ca_renewal.certs, 'renewal_lock', lock)
        return acquired

    def test_native_ca_only_takes_the_lock(self, monkeypatch, postsave):
        acquired = self._lock(monkeypatch)
        ca_renewal.stop_ca_main(api=postsave.api)
        assert acquired == ['renew_ca_cert']
        assert postsave.service == []

    def test_dogtag_window_stops_pki_tomcatd(self, monkeypatch, postsave):
        postsave.ng = False
        acquired = self._lock(monkeypatch)
        ca_renewal.stop_ca_main(api=postsave.api)
        assert acquired == ['renew_ca_cert']
        assert postsave.service == [('stop', 'pki-tomcat')]


class TestTokenHelpers:
    def test_password_file_softoken(self, monkeypatch, tmp_path):
        monkeypatch.setattr(ca_renewal.certmonger, 'get_pin',
                            lambda token='internal': 'secret')
        monkeypatch.setattr(ca_renewal.tasks, 'is_fips_enabled',
                            lambda: False)
        path = ca_renewal.write_token_password_file(str(tmp_path))
        with open(path) as f:
            assert f.read() == 'NSS Certificate DB:secret\n'
        assert os.stat(path).st_mode & 0o777 == 0o600

    def test_password_file_fips_and_hsm(self, monkeypatch, tmp_path):
        pins = {'internal': 'one', 'hsm1': 'two'}
        monkeypatch.setattr(ca_renewal.certmonger, 'get_pin',
                            lambda token='internal': pins.get(token))
        monkeypatch.setattr(ca_renewal.tasks, 'is_fips_enabled',
                            lambda: True)
        path = ca_renewal.write_token_password_file(str(tmp_path), 'hsm1')
        with open(path) as f:
            assert f.read().splitlines() == [
                'NSS FIPS 140-2 Certificate DB:one', 'hsm1:two']

    def test_password_file_missing_hsm_pin(self, monkeypatch, tmp_path):
        monkeypatch.setattr(ca_renewal.certmonger, 'get_pin',
                            lambda token='internal': None
                            if token != 'internal' else 'one')
        monkeypatch.setattr(ca_renewal.tasks, 'is_fips_enabled',
                            lambda: False)
        with pytest.raises(RuntimeError):
            ca_renewal.write_token_password_file(str(tmp_path), 'hsm1')

    def test_token_nickname(self):
        assert ca_renewal.token_nickname('x') == 'x'
        assert ca_renewal.token_nickname('x', 'internal') == 'x'
        assert ca_renewal.token_nickname('x', 'hsm') == 'hsm:x'

    def test_system_trust_flags(self):
        assert ca_renewal.system_trust_flags(
            'caSigningCert cert-pki-ca') == 'CT,C,C'
        assert ca_renewal.system_trust_flags(
            'auditSigningCert cert-pki-kra') == 'u,u,Pu'
        assert ca_renewal.system_trust_flags(
            'subsystemCert cert-pki-ca') == 'u,u,u'

    def test_update_chain_without_certs_keeps_token(self):
        db = FakeNSSDatabase(nssdir='/x')
        assert ca_renewal.update_token_ca_chain(db, [], REALM) == 0
        assert db.deleted == []

    def test_ca_token_dir(self, monkeypatch):
        monkeypatch.setattr(paths, 'IPA_CA_TOKEN_DIR',
                            '/var/lib/ipa/ca/alias', raising=False)
        monkeypatch.setattr(ca_renewal, 'ng_ca_configured', lambda: True)
        assert ca_renewal.ca_token_dir() == '/var/lib/ipa/ca/alias'
        monkeypatch.setattr(ca_renewal, 'ng_ca_configured', lambda: False)
        assert ca_renewal.ca_token_dir() == paths.PKI_TOMCAT_ALIAS_DIR

    def test_read_token_certificate_uses_ipa_ca_tool(self, monkeypatch):
        pem = make_cert('CN=CA Audit,O=IPA.TEST', CA_SUBJECT)
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            return RunResult(0, json.dumps({'pem': pem, 'serial': '0x1'}))

        monkeypatch.setattr(ca_renewal, 'ng_ca_configured', lambda: True)
        monkeypatch.setattr(paths, 'IPA_CA_TOOL', '/usr/sbin/ipa-ca',
                            raising=False)
        monkeypatch.setattr(ca_renewal.ipautil, 'run', fake_run)
        cert = ca_renewal.read_token_certificate(
            'auditSigningCert cert-pki-ca')
        assert cert == x509.load_pem_x509_certificate(pem.encode())
        assert calls == [['/usr/sbin/ipa-ca', 'token', 'show',
                          'auditSigningCert cert-pki-ca', '--json',
                          '--pem']]

    def test_read_token_certificate_error(self, monkeypatch):
        monkeypatch.setattr(ca_renewal, 'ng_ca_configured', lambda: True)
        monkeypatch.setattr(paths, 'IPA_CA_TOOL', '/usr/sbin/ipa-ca',
                            raising=False)
        monkeypatch.setattr(
            ca_renewal.ipautil, 'run',
            lambda args, **kw: RunResult(1, '', 'not found'))
        with pytest.raises(RuntimeError, match='not found'):
            ca_renewal.read_token_certificate('nope')

    def test_hsm_token_name_from_ca_config(self, monkeypatch):
        monkeypatch.setattr(ca_renewal, 'ng_ca_configured', lambda: True)
        config = types.SimpleNamespace(token=types.SimpleNamespace(
            type='pkcs11', token_name='hsm1'))
        monkeypatch.setattr(ca_renewal, '_load_ca_config', lambda: config)
        assert ca_renewal.hsm_token_name() == 'hsm1'
        config.token.type = 'nss'
        assert ca_renewal.hsm_token_name() is None

    def test_find_lightweight_ca(self):
        ldap = FakeLDAP()
        api = fake_api(ldap)
        assert ca_renewal.find_lightweight_ca(
            ldap, DN(LWCA_SUBJECT), api) is None
        ldap.lwcas = [FakeEntry(DN('cn=x'), {
            'cn': ['x'], 'ipacasubjectdn': [LWCA_SUBJECT]})]
        assert ca_renewal.find_lightweight_ca(
            ldap, DN(LWCA_SUBJECT), api)['cn'] == ['x']
        assert ca_renewal.find_lightweight_ca(
            ldap, DN(CA_SUBJECT), api) is None


class TestScripts:
    """The installed scripts are thin wrappers of ``ca_renewal``."""

    @pytest.mark.parametrize('path, call', [
        (('install', 'certmonger', 'ipa-ca-renew-agent-submit.in'),
         'ca_renewal.renew_agent_main()'),
        (('install', 'restart_scripts', 'stop_ipaca.in'),
         'ca_renewal.stop_ca_main()'),
        (('install', 'restart_scripts', 'renew_ca_cert.in'),
         'ca_renewal.renew_ca_cert_main(sys.argv[1] if len(sys.argv) > 1 '
         'else None)'),
    ])
    def test_wrapper(self, path, call):
        with open(os.path.join(TREE_ROOT, *path)) as f:
            source = f.read()
        assert source.startswith('#!/usr/bin/python3\n')
        assert call in source
        assert 'pki' not in source.replace('stop_pkicad', '').replace(
            'cert-pki', '')

    @pytest.mark.parametrize('path', [
        ('install', 'certmonger', 'dogtag-ipa-ca-renew-agent-submit.in'),
        ('install', 'restart_scripts', 'stop_pkicad.in'),
    ])
    def test_dogtag_scripts_removed(self, path):
        assert not os.path.exists(os.path.join(TREE_ROOT, *path))

    def test_certmonger_makefile_symlink(self):
        with open(os.path.join(TREE_ROOT, 'install', 'certmonger',
                               'Makefile.am')) as f:
            text = f.read()
        assert '\tipa-ca-renew-agent-submit\t' in text
        assert 'ipa-ca-renew-agent-submit.in' in text
        assert 'RENEW_AGENT_ALIAS = dogtag-ipa-ca-renew-agent-submit' in text
        assert '$(LN_S) ipa-ca-renew-agent-submit $(RENEW_AGENT_ALIAS)' in \
            text
        assert 'dogtag-ipa-ca-renew-agent-submit.in' not in text

    def test_restart_scripts_makefile_symlink(self):
        with open(os.path.join(TREE_ROOT, 'install', 'restart_scripts',
                               'Makefile.am')) as f:
            text = f.read()
        assert '\tstop_ipaca\t' in text
        assert 'stop_ipaca.in' in text
        assert 'stop_pkicad.in' not in text
        assert '$(LN_S) stop_ipaca $(STOP_CA_ALIAS)' in text
        assert 'STOP_CA_ALIAS = stop_pkicad' in text
