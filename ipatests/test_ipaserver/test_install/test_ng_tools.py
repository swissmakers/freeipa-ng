#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Maintenance tools on the native CA (work package P5).

``ipa-crlgen-manage`` (R-C1/R-C2 with a fake ``ipa-ca``),
``ipa-acme-manage`` (``ipa-ca acme``/``pruning``), ``ipa-cert-fix``
(``ipa-ca cert-fix``/``offline-sign``), ``ipa-cacert-manage`` (tracking
lookup), ``ipa-backup``/``ipa-restore`` (native CA files, refusal of 4.x
Dogtag backups), ``ipalib.constants``, ``certmonger.get_pin`` and the
install/tools scripts.
"""

import ast
import datetime
import json
import os
import re
import subprocess
import types

import pytest

import ipaserver
from ipalib import constants, x509
from ipalib.install import certmonger
from ipaplatform.paths import paths
from ipaserver.install import cainstance
from ipaserver.install import ipa_acme_manage
from ipaserver.install import ipa_backup
from ipaserver.install import ipa_cacert_manage
from ipaserver.install import ipa_cert_fix
from ipaserver.install import ipa_crlgen_manage
from ipaserver.install import ipa_restore

TREE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(
    ipaserver.__file__)))
HOST = 'ng1.ipa.test'
IPA_CA_TOOL = '/usr/sbin/ipa-ca'


def make_tool(cls, *argv):
    """An AdminTool instance with *argv* parsed by its option parser."""
    cls.make_parser()
    options, args = cls.option_parser.parse_args(list(argv))
    return cls(options, args)


class RunResult:
    def __init__(self, returncode=0, output='', error_output=''):
        self.returncode = returncode
        self.output = output
        self.error_output = error_output


@pytest.fixture(autouse=True)
def ng_paths(monkeypatch):
    """Platform paths added by the platform package (P7)."""
    for name, value in (
            ('IPA_CA_TOOL', IPA_CA_TOOL),
            ('IPA_CA_CONF_DIR', '/etc/ipa/ca'),
            ('IPA_CA_CONF', '/etc/ipa/ca/ipa-ca.conf'),
            ('IPA_CA_TOKEN_DIR', '/var/lib/ipa/ca/alias'),
            ('IPA_CA_PASSWORD_CONF', '/var/lib/ipa/ca/password.conf'),
            ('IPA_CA_LOG_DIR', '/var/log/ipa-ca'),
            ('HTTPD_IPA_CA_CONF', '/etc/httpd/conf.d/ipa-ca.conf'),
            ('SYSTEMD_IPA_CA_SERVICE',
             '/etc/systemd/system/multi-user.target.wants/ipa-ca.service')):
        monkeypatch.setattr(paths, name, value, raising=False)


# ---------------------------------------------------------------------------
# ipa-crlgen-manage
# ---------------------------------------------------------------------------

class FakeTopology:
    """cn=masters flags, ipa-ca.conf mode and the ipa-ca tool."""

    def __init__(self, monkeypatch):
        self.flagged = []
        self.dogtag = []
        self.mode = 'redirect'
        self.tool = []
        self.results = {}
        self.httpd_restarts = 0
        api = types.SimpleNamespace(
            env=types.SimpleNamespace(host=HOST),
            Backend=types.SimpleNamespace(ldap2=object()))
        self.api = api
        m = ipa_crlgen_manage.masters
        monkeypatch.setattr(m, 'find_crl_generation_masters',
                            lambda conn=None, api=None: sorted(self.flagged),
                            raising=False)
        monkeypatch.setattr(m, 'find_dogtag_ca_servers',
                            lambda conn=None, api=None: list(self.dogtag),
                            raising=False)
        monkeypatch.setattr(m, 'set_crl_generation_master',
                            self.set_flag, raising=False)
        h = ipa_crlgen_manage.httpinstance
        monkeypatch.setattr(h, 'ipa_ca_httpd_mode', lambda: self.mode,
                            raising=False)
        monkeypatch.setattr(h, 'configure_ipa_ca_httpd', self.configure,
                            raising=False)
        monkeypatch.setattr(ipa_crlgen_manage, 'run_ca_tool', self.run)
        monkeypatch.setattr(ipa_crlgen_manage, '_restart_httpd',
                            self.restart_httpd)

    def set_flag(self, fqdn, enabled, conn=None, api=None):
        assert conn is self.api.Backend.ldap2
        if enabled and fqdn not in self.flagged:
            self.flagged.append(fqdn)
        elif not enabled and fqdn in self.flagged:
            self.flagged.remove(fqdn)
        return True

    def configure(self, fqdn, crl_generator, force=False):
        assert fqdn == HOST
        mode = 'generator' if crl_generator else 'redirect'
        changed = mode != self.mode
        self.mode = mode
        return changed

    def restart_httpd(self):
        self.httpd_restarts += 1

    def run(self, args):
        self.tool.append(list(args))
        key = args[0]
        if key == 'crl-release' and key not in self.results:
            if HOST in self.flagged:
                self.flagged.remove(HOST)
            return RunResult(0, json.dumps({
                'crl_number': 42, 'flag_removed': True,
                'marked_new': True}))
        return self.results.get(key, RunResult(0, 'CRL number: 7'))


@pytest.fixture
def topology(monkeypatch):
    return FakeTopology(monkeypatch)


class TestCRLGenEnable:
    def test_first_enable_without_dogtag(self, topology):
        result = ipa_crlgen_manage.enable_crl_generation(topology.api)
        assert result['changed'] and not result['repaired']
        assert topology.flagged == [HOST]
        # no Dogtag CA server can write CRLs: the takeover is implicit
        assert topology.tool == [['crl-generate', '--takeover']]
        assert topology.mode == 'generator'
        assert topology.httpd_restarts == 1

    def test_dogtag_peers_need_confirmation(self, topology):
        topology.dogtag = ['dogtag1.ipa.test']
        with pytest.raises(ipa_crlgen_manage.ConfirmationRequired,
                           match='dogtag1.ipa.test'):
            ipa_crlgen_manage.enable_crl_generation(topology.api)
        assert topology.flagged == []
        assert topology.tool == []
        assert topology.mode == 'redirect'

    def test_confirmed_takeover_from_dogtag(self, topology):
        """R-C2: the Dogtag generator was disabled first."""
        topology.dogtag = ['dogtag1.ipa.test']
        ipa_crlgen_manage.enable_crl_generation(topology.api, takeover=True)
        assert topology.flagged == [HOST]
        assert topology.tool == [['crl-generate', '--takeover']]
        assert topology.mode == 'generator'

    def test_no_takeover(self, topology):
        topology.dogtag = ['dogtag1.ipa.test']
        ipa_crlgen_manage.enable_crl_generation(topology.api,
                                                takeover=False)
        assert topology.tool == [['crl-generate']]

    def test_refused_while_other_server_is_flagged(self, topology):
        topology.flagged = ['ng2.ipa.test']
        with pytest.raises(RuntimeError, match='disable.*ng2.ipa.test'):
            ipa_crlgen_manage.enable_crl_generation(topology.api)
        assert topology.flagged == ['ng2.ipa.test']
        assert topology.tool == []

    def test_already_enabled(self, topology):
        topology.flagged = [HOST]
        topology.mode = 'generator'
        result = ipa_crlgen_manage.enable_crl_generation(topology.api)
        assert result['changed'] is False
        assert topology.tool == []

    def test_repair_httpd(self, topology):
        topology.flagged = [HOST.upper()]
        result = ipa_crlgen_manage.enable_crl_generation(topology.api)
        assert result['repaired'] is True
        assert topology.tool == [['crl-generate']]
        assert topology.mode == 'generator'

    def test_first_crl_fails(self, topology):
        topology.results['crl-generate'] = RunResult(
            1, '', 'ipa-ca: error: foreign CRL writer')
        with pytest.raises(RuntimeError, match='foreign CRL writer'):
            ipa_crlgen_manage.enable_crl_generation(topology.api,
                                                    takeover=False)
        # the role is recorded, httpd keeps redirecting to getCRL
        assert topology.flagged == [HOST]
        assert topology.mode == 'redirect'


class TestCRLGenDisable:
    def test_release(self, topology):
        """R-C1: final CRL, flag removed, cache marked new."""
        topology.flagged = [HOST]
        topology.mode = 'generator'
        topology.dogtag = ['dogtag1.ipa.test']
        result = ipa_crlgen_manage.disable_crl_generation(topology.api)
        assert result['changed'] and not result['repaired']
        assert result['release']['crl_number'] == 42
        assert result['dogtag_ca_servers'] == ['dogtag1.ipa.test']
        assert topology.tool == [['crl-release', '--json']]
        assert topology.flagged == []
        assert topology.mode == 'redirect'
        assert topology.httpd_restarts == 1

    def test_already_disabled(self, topology):
        result = ipa_crlgen_manage.disable_crl_generation(topology.api)
        assert result['changed'] is False
        assert topology.tool == []

    def test_repair_httpd(self, topology):
        topology.mode = 'generator'
        result = ipa_crlgen_manage.disable_crl_generation(topology.api)
        assert result['repaired'] is True
        assert topology.tool == []
        assert topology.mode == 'redirect'

    def test_release_fails_flag_kept(self, topology):
        topology.flagged = [HOST]
        topology.mode = 'generator'
        topology.results['crl-release'] = RunResult(1, '', 'LDAP down')
        with pytest.raises(RuntimeError, match='still enabled'):
            ipa_crlgen_manage.disable_crl_generation(topology.api)
        assert topology.mode == 'generator'

    def test_release_fails_after_flag_removal(self, topology, monkeypatch):
        topology.flagged = [HOST]
        topology.mode = 'generator'

        def release(args):
            topology.tool.append(list(args))
            topology.flagged.remove(HOST)
            return RunResult(1, '', 'CRL #9 was written after the final CRL')

        monkeypatch.setattr(ipa_crlgen_manage, 'run_ca_tool', release)
        with pytest.raises(RuntimeError, match='--mark-new'):
            ipa_crlgen_manage.disable_crl_generation(topology.api)
        assert topology.mode == 'redirect'


class TestCRLGenStatus:
    def test_status(self, topology):
        topology.flagged = [HOST]
        topology.mode = 'generator'
        topology.results['crl-status'] = RunResult(1, json.dumps({
            'crl_number': 12, 'this_update': '2026-10-23T10:00:00Z',
            'foreign_writer': None, 'stale': True}))
        status = ipa_crlgen_manage.crl_generation_status(topology.api)
        assert status['enabled'] and status['consistent']
        assert status['crl']['crl_number'] == 12
        assert status['generation_masters'] == [HOST]

    def test_inconsistent(self, topology):
        topology.flagged = [HOST]
        status = ipa_crlgen_manage.crl_generation_status(topology.api)
        assert status['consistent'] is False

    def test_crl_status_failure(self, topology):
        topology.results['crl-status'] = RunResult(2, '', 'usage')
        status = ipa_crlgen_manage.crl_generation_status(topology.api)
        assert status['crl'] is None

    def test_format_crl_time(self):
        assert ipa_crlgen_manage._format_crl_time(
            '2026-10-23T10:00:00Z') == str(datetime.datetime(
                2026, 10, 23, 10, 0, 0))
        assert ipa_crlgen_manage._format_crl_time('bad') == 'bad'


class FakeCommand:
    def __init__(self, ca_enabled=True):
        self.ca_enabled = ca_enabled

    def ca_is_enabled(self):
        return {'result': self.ca_enabled}


@pytest.fixture
def crlgen_tool(monkeypatch, topology):
    topology.api.Command = FakeCommand()
    monkeypatch.setattr(ipa_crlgen_manage, 'api', topology.api)
    monkeypatch.setattr(cainstance, 'is_ca_installed_locally',
                        lambda: True)

    def make(*args, force=False):
        argv = list(args) + (['--force'] if force else [])
        return make_tool(ipa_crlgen_manage.CRLGenManage, *argv)

    return make


class TestCRLGenTool:
    def test_status_output(self, crlgen_tool, topology, capsys):
        topology.flagged = [HOST]
        topology.mode = 'generator'
        topology.results['crl-status'] = RunResult(0, json.dumps({
            'crl_number': 12, 'this_update': '2026-10-23T10:00:00Z'}))
        crlgen_tool('status').status()
        out = capsys.readouterr().out.splitlines()
        assert out[:3] == ['CRL generation: enabled',
                           'Last CRL update: 2026-10-23 10:00:00',
                           'Last CRL Number: 12']
        assert 'CRL generation master: %s' % HOST in out

    def test_status_inconsistent(self, crlgen_tool, topology):
        topology.flagged = [HOST]
        with pytest.raises(cainstance.InconsistentCRLGenConfigException,
                           match='Configuration is inconsistent'):
            crlgen_tool('status').status()

    def test_status_without_local_ca(self, crlgen_tool, monkeypatch, capsys):
        monkeypatch.setattr(cainstance, 'is_ca_installed_locally',
                            lambda: False)
        crlgen_tool('status').status()
        assert capsys.readouterr().out == 'CRL generation: disabled\n'

    def test_enable_without_local_ca(self, crlgen_tool, monkeypatch):
        monkeypatch.setattr(cainstance, 'is_ca_installed_locally',
                            lambda: False)
        with pytest.raises(RuntimeError, match='install a CA first'):
            crlgen_tool('enable').enable()

    def test_enable_force_confirms_takeover(self, crlgen_tool, topology):
        topology.dogtag = ['dogtag1.ipa.test']
        crlgen_tool('enable', force=True).enable()
        assert topology.tool == [['crl-generate', '--takeover']]

    def test_enable_noninteractive_needs_force(self, crlgen_tool, topology,
                                               monkeypatch):
        topology.dogtag = ['dogtag1.ipa.test']
        monkeypatch.setattr(ipa_crlgen_manage.sys.stdin, 'isatty',
                            lambda: False, raising=False)
        with pytest.raises(ipa_crlgen_manage.ScriptError, match='--force'):
            crlgen_tool('enable').enable()
        assert topology.flagged == []

    def test_enable_interactive_confirmation(self, crlgen_tool, topology,
                                             monkeypatch):
        topology.dogtag = ['dogtag1.ipa.test']
        monkeypatch.setattr(ipa_crlgen_manage.sys.stdin, 'isatty',
                            lambda: True, raising=False)
        monkeypatch.setattr(ipa_crlgen_manage.ipautil, 'user_input',
                            lambda prompt, default=None: True)
        crlgen_tool('enable').enable()
        assert topology.flagged == [HOST]


# ---------------------------------------------------------------------------
# ipa-acme-manage
# ---------------------------------------------------------------------------

class TestACMEManage:
    def test_split_duration(self):
        assert ipa_acme_manage.split_duration(30 * 86400) == (30, 'day')
        assert ipa_acme_manage.split_duration(365 * 86400) == (1, 'year')
        assert ipa_acme_manage.split_duration(7200) == (2, 'hour')
        assert ipa_acme_manage.split_duration(120) == (2, 'minute')

    def test_retention_seconds(self):
        day = 86400
        assert ipa_acme_manage.retention_seconds(10, None, 30 * day) == \
            10 * day
        # 4.x semantics: changing only the unit keeps the time
        assert ipa_acme_manage.retention_seconds(None, 'year', 30 * day) \
            == 30 * 365 * day
        assert ipa_acme_manage.retention_seconds(48, 'hour', day) == \
            2 * day

    def _options(self, **kw):
        values = dict(enable=False, disable=False, cron=None,
                      certretention=None, certretentionunit=None,
                      certsearchsizelimit=None, certsearchtimelimit=None,
                      requestretention=None, requestretentionunit=None,
                      requestsearchsizelimit=None,
                      requestsearchtimelimit=None)
        values.update(kw)
        return types.SimpleNamespace(**values)

    CURRENT = {'enabled': False, 'schedule': None,
               'cert_retention': 30 * 86400,
               'request_retention': 30 * 86400,
               'cert_search_size_limit': 1000, 'cert_search_time_limit': 0,
               'request_search_size_limit': 1000,
               'request_search_time_limit': 0, 'owner': 'ipara'}

    def test_pruning_set_args(self):
        options = self._options(
            enable=True, cron='0 0 1 * *', certretention=60,
            requestretentionunit='year', certsearchsizelimit=500,
            requestsearchtimelimit=10)
        assert ipa_acme_manage.pruning_set_args(options, self.CURRENT) == [
            '--enable',
            '--cert-retention', '%ds' % (60 * 86400),
            '--request-retention', '%ds' % (30 * 365 * 86400),
            '--cert-search-size-limit', '500',
            '--request-search-time-limit', '10',
            '--schedule', '0 0 1 * *',
        ]
        assert ipa_acme_manage.pruning_set_args(
            self._options(disable=True), self.CURRENT) == ['--disable']
        assert ipa_acme_manage.pruning_set_args(self._options(),
                                                self.CURRENT) == []

    def test_pruning_display(self):
        values = dict(self.CURRENT, enabled=True,
                      schedule=[[0], [0], [1], None, None])
        enabled, shown = ipa_acme_manage.pruning_display(values)
        assert enabled is True
        assert shown['certRetentionTime'] == '30'
        assert shown['certRetentionUnit'] == 'day'
        assert shown['cron'] == '0 0 1 * *'
        assert ipa_acme_manage.pruning_display(self.CURRENT)[1]['cron'] == ''

    def test_validate_cron(self):
        ipa_acme_manage.validate_cron('0 0 * * 1,3')
        for bad in ('0 0 * *', '60 0 * * *', '0 0 1-2 * *', '0 0 */2 * *'):
            with pytest.raises(ValueError):
                ipa_acme_manage.validate_cron(bad)

    def test_acme_commands(self, monkeypatch):
        calls = []

        def fake_run(args):
            calls.append(args)
            if args == ['acme', 'status']:
                return RunResult(0, 'ACME is enabled\n')
            return RunResult(0, 'ACME enabled\n')

        monkeypatch.setattr(ipa_acme_manage, 'run_ca_tool', fake_run)
        ipa_acme_manage.acme_set_enabled(True)
        ipa_acme_manage.acme_set_enabled(False)
        # healthcheck MetaCheck greps this line
        assert ipa_acme_manage.acme_status_line() == 'ACME is enabled'
        assert calls == [['acme', 'enable'], ['acme', 'disable'],
                         ['acme', 'status']]

    def test_acme_failure(self, monkeypatch):
        monkeypatch.setattr(ipa_acme_manage, 'run_ca_tool',
                            lambda args: RunResult(1, '', 'LDAP down'))
        with pytest.raises(RuntimeError, match='LDAP down'):
            ipa_acme_manage.acme_set_enabled(True)

    def test_run_ca_tool_argv(self, monkeypatch):
        calls = []
        monkeypatch.setattr(ipa_acme_manage, 'run',
                            lambda args, **kw: calls.append(args))
        ipa_acme_manage.run_ca_tool(['pruning', 'show', '--json'])
        assert calls == [[IPA_CA_TOOL, 'pruning', 'show', '--json']]

    def _pruning_tool(self, monkeypatch, *argv):
        calls = []
        shown = dict(self.CURRENT)

        def fake_run(args):
            calls.append(list(args))
            if args[:2] == ['pruning', 'show']:
                return RunResult(0, json.dumps(shown))
            if args[:2] == ['pruning', 'run']:
                return RunResult(0, json.dumps({'certs': 3,
                                                'requests': 1}))
            if args[:2] == ['pruning', 'set']:
                shown['enabled'] = '--enable' in args
            return RunResult(0)

        reloads = []
        service = types.SimpleNamespace(
            is_running=lambda: True,
            reload_or_restart=lambda: reloads.append('reload'))
        monkeypatch.setattr(ipa_acme_manage, 'run_ca_tool', fake_run)
        monkeypatch.setattr(ipa_acme_manage, 'services',
                            types.SimpleNamespace(knownservices=types.
                                                  SimpleNamespace(
                                                      ipa_ca=service)))
        monkeypatch.setattr(ipa_acme_manage,
                            'lookup_random_serial_number_version',
                            lambda api: 3)
        tool = make_tool(ipa_acme_manage.IPAACMEManage, 'pruning', *argv)
        tool.validate_options()
        return tool, calls, reloads

    def test_pruning_enable(self, monkeypatch, capsys):
        tool, calls, reloads = self._pruning_tool(
            monkeypatch, '--enable', '--cron', '0 0 1 * *')
        tool.pruning()
        assert ['pruning', 'set', '--enable', '--schedule',
                '0 0 1 * *'] in calls
        assert reloads == ['reload']
        out = capsys.readouterr().out.splitlines()
        assert out[0] == 'Status: enabled'
        assert 'Certificate Retention Time: 30' in out
        assert 'Request Retention Unit: day' in out

    def test_pruning_config_show_changes_nothing(self, monkeypatch, capsys):
        tool, calls, reloads = self._pruning_tool(monkeypatch,
                                                  '--config-show')
        tool.pruning()
        assert calls == [['pruning', 'show', '--json']]
        assert reloads == []
        assert capsys.readouterr().out.startswith('Status: disabled\n')

    def test_pruning_run(self, monkeypatch, capsys):
        tool, calls, _reloads = self._pruning_tool(monkeypatch, '--run')
        tool.pruning()
        assert calls == [['pruning', 'run', '--json']]
        assert 'certs: 3' in capsys.readouterr().out

    def test_pruning_run_skipped(self, monkeypatch):
        tool, calls, _reloads = self._pruning_tool(monkeypatch, '--run')
        monkeypatch.setattr(
            ipa_acme_manage, 'run_ca_tool',
            lambda args: RunResult(1, json.dumps(
                {'skipped': 'Dogtag CA servers exist'})))
        with pytest.raises(ipa_acme_manage.ScriptError,
                           match='Dogtag CA servers exist'):
            tool.pruning()

    def test_pruning_needs_rsn(self, monkeypatch):
        tool, _calls, _reloads = self._pruning_tool(monkeypatch, '--run')
        monkeypatch.setattr(ipa_acme_manage,
                            'lookup_random_serial_number_version',
                            lambda api: 0)
        with pytest.raises(RuntimeError, match='random serial numbers'):
            tool.pruning()

    def test_no_pki_client(self):
        source = open(ipa_acme_manage.__file__).read()
        assert 'pki-server' not in source
        assert 'ca-job-start' not in source
        assert '8443' not in source


# ---------------------------------------------------------------------------
# ipa-cert-fix
# ---------------------------------------------------------------------------

def _cert(serial=1):
    import datetime as dt
    from cryptography import x509 as cx
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = cx.Name([cx.NameAttribute(cx.oid.NameOID.COMMON_NAME, 'x')])
    start = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    cert = (cx.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(serial)
            .not_valid_before(start)
            .not_valid_after(start + dt.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    return x509.load_pem_x509_certificate(
        cert.public_bytes(serialization.Encoding.PEM))


class TestCertFix:
    def test_system_cert_nicknames(self):
        nicknames = ipa_cert_fix.system_cert_nicknames()
        assert 'caSigningCert cert-pki-ca' not in nicknames
        assert 'Server-Cert cert-pki-ca' not in nicknames
        assert set(nicknames) == {
            'auditSigningCert cert-pki-ca', 'ocspSigningCert cert-pki-ca',
            'subsystemCert cert-pki-ca', 'auditSigningCert cert-pki-kra',
            'transportCert cert-pki-kra', 'storageCert cert-pki-kra'}

    def test_cert_fix_args(self):
        cert = _cert()
        args = ipa_cert_fix.cert_fix_args(
            [('subsystemCert cert-pki-ca', cert)],
            [(ipa_cert_fix.IPACertType.IPARA, cert),
             (ipa_cert_fix.IPACertType.HTTPS, cert)])
        assert args == ['cert-fix', '--json',
                        '--renew', 'subsystemCert cert-pki-ca',
                        '--renew', 'ipaCert']
        assert ipa_cert_fix.cert_fix_args(
            [], [(ipa_cert_fix.IPACertType.KDC, cert)]) == [
                'cert-fix', '--json']

    def test_run_cert_fix(self, monkeypatch):
        calls = []
        report = {'renewed': [
            {'nickname': 'subsystemCert cert-pki-ca', 'stored': True},
            {'nickname': 'ipaCert', 'stored': True}]}

        def fake_run(args, **kw):
            calls.append(args)
            return RunResult(0, json.dumps(report))

        monkeypatch.setattr(ipa_cert_fix.ipautil, 'run', fake_run)
        cert = _cert()
        renewed = ipa_cert_fix.run_cert_fix(
            [('subsystemCert cert-pki-ca', cert)],
            [(ipa_cert_fix.IPACertType.IPARA, cert)])
        assert renewed == ['subsystemCert cert-pki-ca', 'ipaCert']
        assert calls[0][:3] == [IPA_CA_TOOL, 'cert-fix', '--json']
        # nothing for ipa-ca to do
        assert ipa_cert_fix.run_cert_fix(
            [], [(ipa_cert_fix.IPACertType.HTTPS, cert)]) == []
        assert len(calls) == 1

    def test_run_cert_fix_failure(self, monkeypatch):
        report = {'renewed': [
            {'nickname': 'subsystemCert cert-pki-ca', 'error': 'no key'}]}
        monkeypatch.setattr(
            ipa_cert_fix.ipautil, 'run',
            lambda args, **kw: RunResult(1, json.dumps(report)))
        with pytest.raises(RuntimeError, match='no key'):
            ipa_cert_fix.run_cert_fix(
                [('subsystemCert cert-pki-ca', _cert())], [])
        monkeypatch.setattr(
            ipa_cert_fix.ipautil, 'run',
            lambda args, **kw: RunResult(1, '', 'service runs'))
        with pytest.raises(RuntimeError, match='service runs'):
            ipa_cert_fix.run_cert_fix(
                [('subsystemCert cert-pki-ca', _cert())], [])

    def test_expired_system_certs(self, monkeypatch):
        good, old = _cert(1), _cert(2)
        old_until = old.not_valid_after_utc

        def read(nickname, db=None, token_name=None):
            if nickname.endswith('cert-pki-kra'):
                raise RuntimeError('not on the token')
            return old if nickname == 'ocspSigningCert cert-pki-ca' else good

        monkeypatch.setattr(ipa_cert_fix.ca_renewal,
                            'read_token_certificate', read)
        result = ipa_cert_fix.expired_system_certs(old_until)
        assert [n for n, _c in result] == [
            'auditSigningCert cert-pki-ca', 'ocspSigningCert cert-pki-ca',
            'subsystemCert cert-pki-ca']

    def test_offline_sign(self, monkeypatch, tmp_path):
        old, new = _cert(1), _cert(2)
        calls = []

        def fake_run(args, **kw):
            calls.append(args)
            out = args[args.index('--out') + 1]
            with open(out, 'wb') as f:
                f.write(new.public_bytes(x509.Encoding.PEM))
            return RunResult(0)

        monkeypatch.setattr(ipa_cert_fix.ipautil, 'run', fake_run)
        cert, path = ipa_cert_fix.offline_sign(old, 'caIPAserviceCert',
                                               str(tmp_path))
        assert cert == new
        args = calls[0]
        assert args[:2] == [IPA_CA_TOOL, 'offline-sign']
        assert args[args.index('--profile') + 1] == 'caIPAserviceCert'
        with open(args[args.index('--serial-from') + 1], 'rb') as f:
            assert x509.load_pem_x509_certificate(f.read()) == old
        assert os.path.exists(path)

    def test_stop_ca_service(self, monkeypatch):
        events = []
        service = types.SimpleNamespace(
            service_name='ipa-ca', is_running=lambda: True,
            stop=lambda: events.append('stop'))
        monkeypatch.setattr(ipa_cert_fix, 'services', types.SimpleNamespace(
            knownservices=types.SimpleNamespace(ipa_ca=service)))
        ipa_cert_fix.stop_ca_service()
        assert events == ['stop']
        # the readiness check fails with expired certificates while the
        # unit still runs: stop anyway
        service.is_running = lambda: False
        ipa_cert_fix.stop_ca_service()
        assert events == ['stop', 'stop']

    def test_profiles(self):
        assert ipa_cert_fix.OFFLINE_SIGN_PROFILES == {
            ipa_cert_fix.IPACertType.HTTPS: 'caIPAserviceCert',
            ipa_cert_fix.IPACertType.LDAPS: 'caIPAserviceCert',
            ipa_cert_fix.IPACertType.KDC: 'KDCs_PKINIT_Certs',
        }

    def test_no_pki_server(self):
        source = open(ipa_cert_fix.__file__).read()
        assert "'pki-server'" not in source
        assert '/etc/pki/pki-tomcat' not in source


# ---------------------------------------------------------------------------
# ipa-cacert-manage
# ---------------------------------------------------------------------------

class TestCACertManage:
    def test_request_lookup_in_ca_token(self, monkeypatch):
        seen = []
        monkeypatch.setattr(ipa_cacert_manage.ca_renewal,
                            'ng_ca_configured', lambda: True)
        monkeypatch.setattr(ipa_cacert_manage.certmonger, 'get_request_id',
                            lambda criteria: seen.append(criteria) or '42')
        tool = make_tool(ipa_cacert_manage.CACertManage, 'list')
        assert tool._get_ca_request_id(constants.RENEWAL_CA_NAME) == '42'
        assert seen == [{
            'cert-database': '/var/lib/ipa/ca/alias',
            'cert-nickname': 'caSigningCert cert-pki-ca',
            'ca-name': 'dogtag-ipa-ca-renew-agent',
        }]

    def test_ca_cert_from_token(self, monkeypatch):
        cert = _cert()
        monkeypatch.setattr(ipa_cacert_manage.ca_renewal,
                            'read_token_certificate',
                            lambda nickname: cert if nickname ==
                            'caSigningCert cert-pki-ca' else None)
        tool = make_tool(ipa_cacert_manage.CACertManage, 'list')
        assert tool._get_ca_cert() is cert


# ---------------------------------------------------------------------------
# ipa-backup / ipa-restore
# ---------------------------------------------------------------------------

class TestBackup:
    def test_no_dogtag_paths(self):
        listed = ' '.join(str(p) for p in ipa_backup.Backup.dirs +
                          ipa_backup.Backup.files + ipa_backup.Backup.logs +
                          tuple(ipa_backup.Backup.required_dirs))
        for dogtag in ('/etc/pki/pki-tomcat', '/var/lib/pki',
                       '/etc/sysconfig/pki', '/var/log/pki',
                       'ipa-pki-proxy.conf', '/root/.pki',
                       'ca-agent.p12', 'pki-tomcatd'):
            assert dogtag not in listed
        assert paths.CACERT_P12 in ipa_backup.Backup.files
        assert paths.KRACERT_P12 in ipa_backup.Backup.files

    def test_ca_data(self):
        backup = make_tool(ipa_backup.Backup)
        backup.add_ca_data()
        assert '/etc/ipa/ca' in backup.dirs
        assert '/var/log/ipa-ca' in backup.dirs
        assert '/etc/httpd/conf.d/ipa-ca.conf' in backup.files
        assert ('/etc/systemd/system/multi-user.target.wants/'
                'ipa-ca.service') in backup.files
        assert backup.required_dirs == ['/var/log/ipa-ca']
        # class attributes are not modified
        assert '/etc/ipa/ca' not in ipa_backup.Backup.dirs

    def test_conversion_backups_are_excluded(self, tmp_path, monkeypatch):
        """/var/lib/ipa/ng-migration (a copy of the Dogtag keys and PIN
        for the rollback of an unfinished conversion) is not backed up."""
        backup = make_tool(ipa_backup.Backup)
        backup.dir = str(tmp_path)
        backup.required_dirs = [str(tmp_path)]
        calls = []
        monkeypatch.setattr(
            ipa_backup, 'run',
            lambda args, raiseonerr=True: calls.append(args) or
            types.SimpleNamespace(returncode=0, error_log=''))
        backup.file_backup(types.SimpleNamespace(logs=False))
        assert len(calls) == 2
        for args in calls:
            assert '--exclude=%s' % paths.IPA_NG_MIGRATION_DIR in args
            assert paths.IPA_NG_MIGRATION_DIR == '/var/lib/ipa/ng-migration'


class TestRestore:
    def test_major_version(self):
        assert ipa_restore.ipa_major_version('4.13.4') == 4
        assert ipa_restore.ipa_major_version('5.0.0.dev20261023') == 5
        assert ipa_restore.ipa_major_version('') is None

    @pytest.mark.parametrize('version, services, refused', [
        ('4.13.4', ['CA', 'HTTP'], True),
        ('4.13.4', ['HTTP', 'KDC'], False),
        ('5.0.0', ['CA', 'HTTP'], False),
    ])
    def test_header(self, version, services, refused):
        assert ipa_restore.is_dogtag_backup(version, services) is refused

    def _files_tar(self, tmp_path, members):
        root = tmp_path / 'root'
        for member in members:
            path = root / member
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('x')
        tar = tmp_path / 'files.tar'
        subprocess.run(['tar', '-czf', str(tar), '-C', str(root)] +
                       [m.split('/')[0] for m in members], check=True)
        return str(tar)

    def test_files_tar_with_dogtag(self, tmp_path):
        tar = self._files_tar(tmp_path, ['etc/pki/pki-tomcat/ca/CS.cfg',
                                         'etc/ipa/default.conf'])
        assert ipa_restore.is_dogtag_backup('5.0.0', ['CA'], tar)

    def test_files_tar_native(self, tmp_path):
        tar = self._files_tar(tmp_path, ['etc/ipa/ca/ipa-ca.conf',
                                         'var/lib/ipa/ca/alias/cert9.db'])
        assert not ipa_restore.is_dogtag_backup('5.0.0', ['CA'], tar)
        assert not ipa_restore.is_dogtag_backup(
            '5.0.0', ['CA'], str(tmp_path / 'missing.tar'))

    def test_error_message(self):
        message = ipa_restore.DOGTAG_BACKUP_ERROR.format(version='4.13.4')
        assert '4.13.4' in message
        assert 'upgrade' in message

    def test_no_pki_tomcatd_hack(self):
        source = open(ipa_restore.__file__).read()
        assert 'pki_tomcatd' not in source
        assert 'TOMCAT' not in source


# ---------------------------------------------------------------------------
# ipalib.constants, certmonger.get_pin
# ---------------------------------------------------------------------------

class TestConstants:
    def test_tracking_reqs(self):
        assert 'Server-Cert cert-pki-ca' not in constants.CA_TRACKING_REQS
        assert constants.CA_TRACKING_REQS == {
            'auditSigningCert cert-pki-ca': 'caSignedLogCert',
            'ocspSigningCert cert-pki-ca': 'caOCSPCert',
            'subsystemCert cert-pki-ca': 'caSubsystemCert',
            'caSigningCert cert-pki-ca': 'caCACert',
        }
        assert constants.KRA_TRACKING_REQS == {
            'auditSigningCert cert-pki-kra': 'caAuditSigningCert',
            'transportCert cert-pki-kra': 'caTransportCert',
            'storageCert cert-pki-kra': 'caStorageCert',
        }

    def test_ra_plugins(self):
        assert constants.RA_PLUGINS == ('dogtag', 'ipaca')

    def test_renewal_ca_names_unchanged(self):
        assert constants.RENEWAL_CA_NAME == 'dogtag-ipa-ca-renew-agent'
        assert constants.RENEWAL_REUSE_CA_NAME == \
            'dogtag-ipa-ca-renew-agent-reuse'
        assert constants.RENEWAL_SELFSIGNED_CA_NAME == \
            'dogtag-ipa-ca-renew-agent-selfsigned'

    def test_ca_ports(self):
        config = dict(constants.DEFAULT_CONFIG)
        assert config['ca_port'] == 80
        assert config['ca_agent_port'] == 443
        assert 'ca_install_port' not in config


class TestGetPin:
    def _write(self, path, text):
        path.write_text(text)
        return str(path)

    def test_native_password_file(self, monkeypatch, tmp_path):
        ng = self._write(tmp_path / 'password.conf',
                         'internal=softpin\nhardware-hsm1=hsmpin\n')
        monkeypatch.setattr(paths, 'IPA_CA_PASSWORD_CONF', ng,
                            raising=False)
        assert certmonger.get_pin() == 'softpin'
        assert certmonger.get_pin('internal') == 'softpin'
        assert certmonger.get_pin(None) == 'softpin'
        assert certmonger.get_pin('hsm1') == 'hsmpin'
        assert certmonger.get_pin('other') is None

    def test_pin_with_equal_sign(self, monkeypatch, tmp_path):
        ng = self._write(tmp_path / 'password.conf', 'internal=a=b\n')
        monkeypatch.setattr(paths, 'IPA_CA_PASSWORD_CONF', ng,
                            raising=False)
        assert certmonger.get_pin() == 'a=b'

    def test_explicit_password_file(self, tmp_path):
        dogtag = self._write(tmp_path / 'dogtag.conf', 'internal=dogtag\n')
        assert certmonger.get_pin(password_file=dogtag) == 'dogtag'

    def test_dogtag_fallback(self, monkeypatch, tmp_path):
        # migration-only: not converted yet
        dogtag = self._write(tmp_path / 'dogtag.conf', 'internal=dogtag\n')
        monkeypatch.setattr(paths, 'IPA_CA_PASSWORD_CONF',
                            str(tmp_path / 'missing.conf'), raising=False)
        monkeypatch.setattr(paths, 'PKI_TOMCAT_PASSWORD_CONF', dogtag)
        assert certmonger.get_pin() == 'dogtag'

    def test_missing_file(self, monkeypatch, tmp_path):
        monkeypatch.setattr(paths, 'IPA_CA_PASSWORD_CONF',
                            str(tmp_path / 'missing.conf'), raising=False)
        monkeypatch.setattr(paths, 'PKI_TOMCAT_PASSWORD_CONF',
                            str(tmp_path / 'missing2.conf'))
        with pytest.raises(IOError):
            certmonger.get_pin()


# ---------------------------------------------------------------------------
# install/tools
# ---------------------------------------------------------------------------

def _tools(*name):
    return os.path.join(TREE_ROOT, 'install', 'tools', *name)


def _automake_list(text, variable):
    """Values of a multi-line automake variable."""
    match = re.search(r'^%s\s*=((?:[^\n]*\\\n)*[^\n]*)' % variable, text,
                      re.MULTILINE)
    return match.group(1).replace('\\', ' ').split() if match else []


class TestTools:
    def test_makefile(self):
        with open(_tools('Makefile.am')) as f:
            text = f.read()
        assert 'ipa-pki-retrieve-key' not in text
        assert 'ipa-pki-wait-running' not in text
        # test_install_data contract
        assert 'ipa-ca' in _automake_list(text, 'nodist_sbin_SCRIPTS')
        assert 'ipa-ca.in' in _automake_list(text, 'dist_noinst_DATA')

    def test_wait_running_removed(self):
        assert not os.path.exists(_tools('ipa-pki-wait-running.in'))

    @pytest.mark.parametrize('script', [
        'ipa-adtrust-install.in', 'ipa-compat-manage.in',
        'ipa-csreplica-manage.in', 'ipa-custodia-check.in',
        'ipa-dns-install.in', 'ipa-managed-entries.in',
        'ipa-replica-conncheck.in', 'ipa-replica-manage.in',
    ])
    def test_no_python2_compat(self, script):
        with open(_tools(script)) as f:
            source = f.read()
        ast.parse(source)
        assert '__future__' not in source
        assert 'import six' not in source

    def test_custodia_check_keys(self):
        tree = ast.parse(open(_tools('ipa-custodia-check.in')).read())
        keys = None
        for node in tree.body:
            if isinstance(node, ast.Assign) and \
                    getattr(node.targets[0], 'id', None) == 'KEYS':
                keys = ast.literal_eval(node.value)
        assert 'ca/caSigningCert cert-pki-ca' in keys
        assert 'ca_wrapped/caSigningCert cert-pki-ca' in keys
        assert 'ca_wrapped/caSigningCert cert-pki-ca/'\
            '2.16.840.1.101.3.4.1.2' in keys
        # the native Custodia handler wraps only CA signing keys
        assert not any(k.startswith('ca_wrapped/') and
                       'caSigningCert' not in k for k in keys)

    def test_conncheck_ignores_check_ca(self):
        source = open(_tools('ipa-replica-conncheck.in')).read()
        assert '7389' not in source
        assert '--check-ca' in source
        assert 'deprecated and ignored' in source

    def test_csreplica_manage_commands(self):
        tree = ast.parse(open(_tools('ipa-csreplica-manage.in')).read())
        found = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and \
                    getattr(node.targets[0], 'id', None) in (
                        'commands', 'removed_commands'):
                found[node.targets[0].id] = set(ast.literal_eval(
                    node.value))
        assert found['commands'] == {'list', 're-initialize', 'force-sync',
                                     'set-renewal-master'}
        assert found['removed_commands'] == {'connect', 'disconnect', 'del'}
        names = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
        assert not names & {'del_link', 'del_master', 'add_link'}
