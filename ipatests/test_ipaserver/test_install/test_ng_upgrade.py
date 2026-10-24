#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""freeipa-ng changes of ``ipa-server-upgrade`` (P4 upgrade-migrate).

* the Dogtag-only upgrade steps are gone (DL 18.5),
* the in-place conversion is the first CA step (D-INT-16) and has a dry
  run (``--check-dogtag-conversion``),
* the certmonger tracking table is enforced (D-INT-4) and LWCA tracking
  is stopped once (D-INT-6),
* the CA schema comes from the shipped files (C-P1-7),
* ``update_ca_renewal_master`` uses the CRL generation master flag.
"""

import importlib
import inspect
import os
import types

import pytest

from ipalib import errors as ipa_errors
from ipalib.constants import RENEWAL_CA_NAME
from ipaplatform.paths import paths
from ipapython.dn import DN

from ipaserver.ca import errors as ca_errors
from ipaserver.ca import migrate
from ipaserver.install import ipa_server_upgrade
from ipaserver.install.plugins import ca_renewal_master

# ipaserver.install.server exports the function upgrade() under the same
# name as the module
upgrade = importlib.import_module('ipaserver.install.server.upgrade')

FQDN = 'ca1.ipa.test'
TEMPLATE = paths.CERTMONGER_COMMAND_TEMPLATE

#: Dogtag-only upgrade steps removed in freeipa-ng (DL 3.8, 18.5)
REMOVED = (
    'cleanup_dogtag', 'ca_configure_profiles_acl',
    'ca_configure_lightweight_ca_acls', 'ca_enable_ldap_profile_subsystem',
    'ca_ensure_lightweight_cas_container', 'ca_enable_lightweight_ca_monitor',
    'ca_add_default_ocsp_uri', 'ca_disable_publish_cert',
    'ca_initialize_hsm_state', 'copy_crl_file', 'migrate_crl_publish_dir',
    'ca_enable_pkix', 'uninstall_selfsign', 'uninstall_dogtag_9',
    'remove_ds_ra_cert', 'add_agent_to_security_domain_admins',
    'ca_update_acme_configuration',
)


def nss_row(nickname='auditSigningCert cert-pki-ca'):
    return {'certpath': '/var/lib/ipa/ca/alias', 'nickname': nickname,
            'ca': RENEWAL_CA_NAME, 'profile': 'caSignedLogCert',
            'pre_command': 'stop_ipaca',
            'post_command': 'renew_ca_cert "%s"' % nickname, 'pin': 'x'}


def file_row():
    return {'certpath': ('/var/lib/ipa/ra-agent.pem',
                         '/var/lib/ipa/ra-agent.key'),
            'storage': 'FILE', 'ca': RENEWAL_CA_NAME,
            'profile': 'caSubsystemCert',
            'pre_command': 'renew_ra_cert_pre',
            'post_command': '/usr/libexec/ipa/certmonger/renew_ra_cert'}


@pytest.fixture
def fake_api(monkeypatch):
    api = types.SimpleNamespace(
        env=types.SimpleNamespace(host=FQDN, realm='IPA.TEST',
                                  domain='ipa.test',
                                  basedn=DN('dc=ipa,dc=test')),
        Backend=types.SimpleNamespace(ldap2=object()))
    monkeypatch.setattr(upgrade, 'api', api)
    return api


@pytest.fixture
def upgrade_state(monkeypatch):
    """sysupgrade state in memory."""
    state = {}
    monkeypatch.setattr(upgrade.sysupgrade, 'get_upgrade_state',
                        lambda module, key: state.get((module, key)))
    monkeypatch.setattr(upgrade.sysupgrade, 'set_upgrade_state',
                        lambda module, key, value: state.__setitem__(
                            (module, key), value))
    return state


class FakeCA:
    def __init__(self, configured=True, hsm=None):
        self.configured = configured
        self.hsm_enabled = hsm is not None
        self.token_name = hsm or 'internal'

    def is_configured(self):
        return self.configured


class FakeKRA:
    def __init__(self, installed=True):
        self.installed = installed

    def is_installed(self):
        return self.installed


class TestRemovedSteps:
    @pytest.mark.parametrize('name', REMOVED)
    def test_removed(self, name):
        assert not hasattr(upgrade, name)

    def test_no_dogtag_sources(self):
        source = inspect.getsource(upgrade)
        for text in ('/usr/share/pki', 'pkispawn', 'CS_CFG_PATH',
                     'DOGTAG_PORT', 'stop_pkicad', 'dogtaginstance',
                     'import six', '__future__', 'SafeConfigParser',
                     'x509.ssl_match_hostname'):
            assert text not in source

    def test_upgrade_accepts_options(self):
        assert list(inspect.signature(upgrade.upgrade).parameters) == \
            ['options']
        assert list(inspect.signature(
            upgrade.upgrade_configuration).parameters) == ['options']

    def test_instances_follow_the_converted_state(self):
        """After a committed conversion the CA steps see the ipa-ca
        sysrestore module (they skipped the CA and removed ipa-ca.conf
        when the instances kept the state read before the conversion)."""
        source = inspect.getsource(upgrade.upgrade_configuration)
        conversion = source.index(
            'if dogtag_pending and ca_convert_dogtag(fstore, sstore')
        renewed = source.index('ca, kra = ca_kra_instances()', conversion)
        assert renewed < source.index('ca_configure_httpd(ca)')

    def test_ca_kra_instances_read_the_current_state(self, tmp_path,
                                                     monkeypatch, fake_api):
        from ipalib.install import sysrestore
        monkeypatch.setattr(paths, 'SYSRESTORE', str(tmp_path))
        old = sysrestore.StateFile(str(tmp_path))
        old.backup_state('pki-tomcatd', 'installed', True)
        ca, kra = upgrade.ca_kra_instances()
        assert not ca.is_configured()
        # what the conversion does through its own StateFile
        new = sysrestore.StateFile(str(tmp_path))
        new.delete_state('pki-tomcatd', 'installed')
        new.backup_state('ipa-ca', 'installed', True)
        new.backup_state('ipa-ca', 'kra_installed', True)
        assert not ca.is_configured()
        ca, kra = upgrade.ca_kra_instances()
        assert ca.is_configured()
        assert kra.is_installed()

    def test_conversion_is_the_first_ca_step(self):
        source = inspect.getsource(upgrade.upgrade_configuration)
        conversion = source.index('ca_convert_dogtag(fstore, sstore')
        for step in ('ca_configure_httpd(ca)', 'ca_upgrade_schema(ca)',
                     'certificate_renewal_update(', 'ca.start()',
                     'ca_import_included_profiles(ca)',
                     'ca_mark_ng_server(ca, kra)'):
            assert source.index(step) > conversion


class TestTrackingCriteria:
    def test_nssdb(self):
        assert upgrade.tracking_criteria(nss_row()) == {
            'cert-database': '/var/lib/ipa/ca/alias',
            'cert-nickname': 'auditSigningCert cert-pki-ca',
            'ca-name': RENEWAL_CA_NAME,
            'template-profile': 'caSignedLogCert',
            'cert-presave-command': TEMPLATE % 'stop_ipaca',
            'cert-postsave-command':
                TEMPLATE % 'renew_ca_cert "auditSigningCert cert-pki-ca"',
        }

    def test_file(self):
        criteria = upgrade.tracking_criteria(file_row())
        assert criteria['cert-file'] == '/var/lib/ipa/ra-agent.pem'
        assert criteria['key-file'] == '/var/lib/ipa/ra-agent.key'
        assert criteria['cert-presave-command'] == \
            TEMPLATE % 'renew_ra_cert_pre'
        # absolute commands are kept
        assert criteria['cert-postsave-command'] == \
            '/usr/libexec/ipa/certmonger/renew_ra_cert'
        assert upgrade.tracking_location(file_row()) == {
            'cert-file': '/var/lib/ipa/ra-agent.pem',
            'key-file': '/var/lib/ipa/ra-agent.key'}


class TestConversionStep:
    def test_timezone_sources(self, monkeypatch):
        monkeypatch.delenv(migrate.TIMEZONE_ENV, raising=False)
        options = types.SimpleNamespace(dogtag_timezone=None)
        assert upgrade.conversion_timezone(options) is None
        assert upgrade.conversion_timezone(None) is None
        monkeypatch.setenv(migrate.TIMEZONE_ENV, 'Europe/Zurich')
        assert upgrade.conversion_timezone(options) == 'Europe/Zurich'
        options.dogtag_timezone = 'UTC'
        assert upgrade.conversion_timezone(options) == 'UTC'

    def test_nothing_to_convert(self, monkeypatch, fake_api):
        calls = []
        monkeypatch.setattr(migrate, 'convert', lambda *a, **kw: calls.append(
            (a, kw)))
        assert upgrade.ca_convert_dogtag('fstore', 'sstore') is False
        (args, kwargs), = calls
        assert args == (fake_api, 'fstore', 'sstore', None)
        assert kwargs == {}

    def test_converted(self, monkeypatch, fake_api, capsys):
        result = migrate.ConversionResult('/backup', [], [], 'REPORT\n')
        monkeypatch.setattr(migrate, 'convert', lambda *a, **kw: result)
        options = types.SimpleNamespace(dogtag_timezone='UTC')
        assert upgrade.ca_convert_dogtag('f', 's', options) is True
        assert 'REPORT' in capsys.readouterr().out

    def test_failure_fails_the_upgrade(self, monkeypatch, fake_api, capsys):
        def fail(*args, **kwargs):
            raise migrate.ConversionError(
                [migrate.Finding('error', 'NGMIG-007', 'zone mismatch')],
                report='PLAN')
        monkeypatch.setattr(migrate, 'convert', fail)
        with pytest.raises(RuntimeError) as excinfo:
            upgrade.ca_convert_dogtag('f', 's')
        assert 'NGMIG-007' in str(excinfo.value)
        assert 'PLAN' in capsys.readouterr().out

    def test_check(self, monkeypatch, fake_api, capsys):
        seen = {}

        def convert(api, fstore, sstore, timezone, dry_run=False):
            seen['dry_run'] = dry_run
            seen['timezone'] = timezone
            return migrate.ConversionResult(None, [], [], 'PLAN TEXT\n')
        monkeypatch.setattr(migrate, 'convert', convert)
        options = types.SimpleNamespace(dogtag_timezone='UTC')
        assert upgrade.check_dogtag_conversion(options) == 0
        assert seen == {'dry_run': True, 'timezone': 'UTC'}
        assert 'PLAN TEXT' in capsys.readouterr().out

    def test_check_blocked(self, monkeypatch, fake_api, capsys):
        def convert(*args, **kwargs):
            raise migrate.ConversionError([], report='BLOCKED PLAN')
        monkeypatch.setattr(migrate, 'convert', convert)
        assert upgrade.check_dogtag_conversion(None) == 1
        assert 'BLOCKED PLAN' in capsys.readouterr().out

    def test_check_without_dogtag(self, monkeypatch, fake_api, capsys):
        monkeypatch.setattr(migrate, 'convert', lambda *a, **kw: None)
        assert upgrade.check_dogtag_conversion(None) == 0
        assert 'no Dogtag CA' in capsys.readouterr().out


class FakeCertmonger:
    """certmonger requests as criteria dicts."""

    def __init__(self, requests):
        self.requests = dict(requests)
        self.started = []
        self.stopped = []

    def _match(self, request, criteria):
        for key, value in criteria.items():
            have = request.get(key)
            if isinstance(value, (list, tuple)):
                if not set(value) <= set(have or ()):
                    return False
            elif have != value:
                return False
        return True

    def get_request_id(self, criteria):
        found = [i for i, r in self.requests.items()
                 if self._match(r, criteria)]
        return found[0] if found else None

    def stop_tracking(self, request_id=None, **kwargs):
        self.stopped.append(request_id)
        self.requests.pop(request_id, None)

    def start_tracking(self, **kwargs):
        self.started.append(kwargs)
        self.requests['new-%d' % len(self.started)] = \
            upgrade.tracking_criteria(kwargs)

    def get_requests_for_dir(self, directory):
        return [i for i, r in self.requests.items()
                if r.get('cert-database') == directory]

    def get_request_value(self, request_id, name):
        return self.requests[request_id].get(name)


class FakeService:
    def __init__(self):
        self.calls = []

    def stop_tracking_certificates(self, *args):
        self.calls.append(('stop', args))

    def start_tracking_certificates(self, *args):
        self.calls.append(('start', args))


class TestCertificateRenewalUpdate:
    @pytest.fixture
    def setup(self, monkeypatch, fake_api, upgrade_state):
        monkeypatch.setattr(paths, 'IPA_CA_TOKEN_DIR',
                            '/var/lib/ipa/ca/alias', raising=False)

        rows = [nss_row(n) for n in ('auditSigningCert cert-pki-ca',
                                     'caSigningCert cert-pki-ca')]
        kra_rows = [nss_row('transportCert cert-pki-kra')]
        helpers = []
        cainstance = types.SimpleNamespace(
            configure_certmonger_renewal_helpers=lambda: helpers.append(1),
            ca_tracking_requests=lambda token_name: list(rows),
            ensure_ipa_authority_entry=lambda: None)
        krainstance = types.SimpleNamespace(
            kra_tracking_requests=lambda token_name: list(kra_rows))
        monkeypatch.setattr(upgrade, 'cainstance', cainstance)
        monkeypatch.setattr(upgrade, 'krainstance', krainstance)
        monkeypatch.setattr(upgrade, '_service_cert_requests',
                            lambda ds, http: [])
        existing = {
            'audit': upgrade.tracking_criteria(rows[0]),
            # old Dogtag helper configuration of the CA certificate
            'ca': dict(upgrade.tracking_criteria(rows[1]),
                       **{'cert-presave-command':
                          TEMPLATE % 'stop_pkicad'}),
            'lwca': {'cert-database': '/var/lib/ipa/ca/alias',
                     'cert-nickname': upgrade.LWCA_NICKNAME_PREFIX +
                     '6aff87d0-0743-4dce-8e34-a0985fe8b468'},
        }
        cm = FakeCertmonger(existing)
        monkeypatch.setattr(upgrade, 'certmonger', cm)
        return types.SimpleNamespace(cm=cm, helpers=helpers, rows=rows,
                                     kra_rows=kra_rows,
                                     state=upgrade_state)

    def test_enforces_the_table(self, setup):
        ds, http = FakeService(), FakeService()
        assert upgrade.certificate_renewal_update(FakeCA(), FakeKRA(), ds,
                                                  http) is True
        cm = setup.cm
        assert setup.helpers == [1]
        assert 'ca' in cm.stopped and 'lwca' in cm.stopped
        assert 'audit' not in cm.stopped
        started = sorted(r['nickname'] for r in cm.started)
        assert started == ['caSigningCert cert-pki-ca',
                           'transportCert cert-pki-kra']
        assert setup.state[('ng_ca', 'lwca_tracking_removed')] is True
        # HTTP/LDAP requests were fine and stay untouched
        assert ds.calls == [] and http.calls == []

    def test_second_run_is_a_no_op(self, setup):
        ds, http = FakeService(), FakeService()
        upgrade.certificate_renewal_update(FakeCA(), FakeKRA(), ds, http)
        cm = setup.cm
        cm.started.clear()
        cm.stopped.clear()
        assert upgrade.certificate_renewal_update(
            FakeCA(), FakeKRA(), ds, http) is False
        assert cm.started == [] and cm.stopped == []

    def test_without_kra(self, setup):
        upgrade.certificate_renewal_update(FakeCA(), FakeKRA(False),
                                           FakeService(), FakeService())
        assert [r['nickname'] for r in setup.cm.started] == [
            'caSigningCert cert-pki-ca']

    def test_ca_less(self, setup):
        assert upgrade.certificate_renewal_update(
            FakeCA(configured=False), FakeKRA(), FakeService(),
            FakeService()) is False
        assert setup.helpers == []

    def test_hsm_token_name(self, setup, monkeypatch):
        seen = []
        monkeypatch.setattr(upgrade.cainstance, 'ca_tracking_requests',
                            lambda token_name: seen.append(token_name) or [])
        monkeypatch.setattr(upgrade.krainstance, 'kra_tracking_requests',
                            lambda token_name: seen.append(token_name) or [])
        upgrade.certificate_renewal_update(FakeCA(hsm='luna'), FakeKRA(),
                                           FakeService(), FakeService())
        assert seen == ['luna', 'luna']

    def test_service_requests_are_rebuilt(self, setup, monkeypatch):
        monkeypatch.setattr(upgrade, '_service_cert_requests',
                            lambda ds, http: [{'cert-file': '/x.crt',
                                               'ca-name': 'IPA'}])
        ds, http = FakeService(), FakeService()
        monkeypatch.setattr(upgrade.ipaldap, 'realm_to_serverid',
                            lambda realm: 'IPA-TEST')
        upgrade.certificate_renewal_update(FakeCA(), FakeKRA(), ds, http)
        assert ds.calls == [('stop', ('IPA-TEST',)),
                            ('start', ('IPA-TEST',))]
        assert http.calls == [('stop', ()), ('start', ())]


class TestLWCATracking:
    def test_once(self, monkeypatch, upgrade_state):
        monkeypatch.setattr(paths, 'IPA_CA_TOKEN_DIR',
                            '/var/lib/ipa/ca/alias', raising=False)
        cm = FakeCertmonger({
            'lwca': {'cert-database': paths.PKI_TOMCAT_ALIAS_DIR,
                     'cert-nickname': upgrade.LWCA_NICKNAME_PREFIX + 'x'},
            'ca': {'cert-database': '/var/lib/ipa/ca/alias',
                   'cert-nickname': 'caSigningCert cert-pki-ca'},
        })
        monkeypatch.setattr(upgrade, 'certmonger', cm)
        assert upgrade.ca_remove_lwca_tracking() is True
        assert cm.stopped == ['lwca']
        assert upgrade.ca_remove_lwca_tracking() is False
        assert cm.stopped == ['lwca']


class TestSchema:
    def test_shipped_schema(self, monkeypatch, fake_api):
        from ipaserver.ca import install as ca_install
        seen = []
        monkeypatch.setattr(ca_install, 'install_schema',
                            lambda conn: seen.append(conn) or 2)
        assert upgrade.ca_upgrade_schema(FakeCA()) is True
        assert seen == [fake_api.Backend.ldap2]
        monkeypatch.setattr(ca_install, 'install_schema', lambda conn: 0)
        assert upgrade.ca_upgrade_schema(FakeCA()) is False
        assert upgrade.ca_upgrade_schema(FakeCA(configured=False)) is False

    def test_failure(self, monkeypatch, fake_api):
        from ipaserver.ca import install as ca_install

        def fail(conn):
            raise ca_errors.CAError('schema rejected')
        monkeypatch.setattr(ca_install, 'install_schema', fail)
        with pytest.raises(RuntimeError):
            upgrade.ca_upgrade_schema(FakeCA())


class TestNativeCASteps:
    @pytest.fixture
    def httpd(self, monkeypatch, fake_api, tmp_path):
        calls = []
        conf = tmp_path / 'ipa-ca.conf'
        monkeypatch.setattr(paths, 'HTTPD_IPA_CA_CONF', str(conf),
                            raising=False)
        monkeypatch.setattr(paths, 'HTTPD_IPA_PKI_PROXY_CONF',
                            str(tmp_path / 'ipa-pki-proxy.conf'))
        monkeypatch.setattr(upgrade, 'httpinstance', types.SimpleNamespace(
            configure_ipa_ca_httpd=lambda fqdn, crl, force=False:
                calls.append(('configure', fqdn, crl, force)) or True,
            unconfigure_ipa_ca_httpd=lambda: calls.append(('unconfigure',))))
        masters = []
        monkeypatch.setattr(upgrade, 'masters', types.SimpleNamespace(
            is_crl_generation_master=lambda fqdn, api: fqdn.lower() in [
                m.lower() for m in masters]))
        return types.SimpleNamespace(calls=calls, masters=masters,
                                     conf=conf)

    def test_httpd_generator(self, httpd):
        httpd.masters.append(FQDN.upper())
        assert upgrade.ca_configure_httpd(FakeCA()) is True
        assert httpd.calls == [('configure', FQDN, True, True)]

    def test_httpd_redirect(self, httpd):
        httpd.masters.append('other.ipa.test')
        upgrade.ca_configure_httpd(FakeCA())
        assert httpd.calls == [('configure', FQDN, False, True)]

    def test_httpd_ca_less(self, httpd):
        httpd.conf.write_text('left over')
        assert upgrade.ca_configure_httpd(FakeCA(configured=False)) is True
        assert httpd.calls == [('unconfigure',)]

    def test_mark_ng_server(self, monkeypatch, fake_api):
        from ipaserver.ca import install as ca_install
        calls = []

        def mark(conn, basedn, fqdn, services):
            calls.append(services)
            if services == ('KRA',):
                raise ca_errors.EntryNotFound('no cn=KRA')
        monkeypatch.setattr(ca_install, 'mark_ng_server', mark)
        assert upgrade.ca_mark_ng_server(FakeCA(), FakeKRA()) is True
        assert calls == [('CA',), ('KRA',)]
        calls.clear()
        upgrade.ca_mark_ng_server(FakeCA(), FakeKRA(False))
        assert calls == [('CA',)]
        assert upgrade.ca_mark_ng_server(FakeCA(False), FakeKRA()) is False

    def test_ca_server_member(self, monkeypatch, fake_api):
        from ipaserver.ca import install as ca_install
        calls = []

        def add(conn, basedn, realm, fqdn):
            calls.append((conn, basedn, realm, fqdn))
            if len(calls) > 1:
                raise ca_errors.EntryNotFound('no principal entry')
            return True

        monkeypatch.setattr(ca_install, 'add_ca_server_principal', add)
        assert upgrade.ca_ensure_ca_server_member(FakeCA()) is True
        assert calls == [(fake_api.Backend.ldap2, fake_api.env.basedn,
                          'IPA.TEST', FQDN)]
        assert upgrade.ca_ensure_ca_server_member(FakeCA()) is False
        assert upgrade.ca_ensure_ca_server_member(
            FakeCA(configured=False)) is False
        assert len(calls) == 2

    def test_ca_certificate_record(self, monkeypatch, fake_api):
        import contextlib
        from ipaserver.ca import install as ca_install
        calls = []
        token = types.SimpleNamespace(
            get_certificate=lambda nickname: calls.append(nickname) or
            b'der')
        runtime = types.SimpleNamespace(token=token)

        @contextlib.contextmanager
        def ca_runtime():
            yield runtime

        monkeypatch.setattr(upgrade.cainstance, 'ca_runtime', ca_runtime)
        monkeypatch.setattr(
            ca_install, 'record_ca_certificate',
            lambda rt, der: calls.append((rt, der)) or True)
        assert upgrade.ca_record_ca_certificate(FakeCA()) is True
        assert calls == ['caSigningCert cert-pki-ca', (runtime, b'der')]
        assert upgrade.ca_record_ca_certificate(
            FakeCA(configured=False)) is False

    def test_acme_and_indexes(self, monkeypatch, fake_api):
        from ipaserver.ca import install as ca_install
        calls = []
        monkeypatch.setattr(ca_install, 'setup_acme',
                            lambda conn, fqdn: calls.append(fqdn))
        monkeypatch.setattr(ca_install, 'create_indexes',
                            lambda conn: calls.append('indexes') or [])
        assert upgrade.ca_setup_acme(FakeCA()) is True
        assert upgrade.ca_ensure_indexes(FakeCA()) is False
        assert calls == [FQDN, 'indexes']
        assert upgrade.ca_setup_acme(FakeCA(False)) is False


class TestServerUpgradeOptions:
    @pytest.fixture
    def parser(self):
        ipa_server_upgrade.ServerUpgrade.make_parser()
        return ipa_server_upgrade.ServerUpgrade.option_parser

    def test_options(self, parser):
        options, _args = parser.parse_args(
            ['--check-dogtag-conversion', '--dogtag-timezone',
             'Europe/Zurich'])
        assert options.check_dogtag_conversion is True
        assert options.dogtag_timezone == 'Europe/Zurich'
        options, _args = parser.parse_args([])
        assert options.check_dogtag_conversion is False
        assert options.dogtag_timezone is None

    @pytest.fixture
    def validate(self, parser, monkeypatch):
        monkeypatch.setattr(ipa_server_upgrade.admintool.AdminTool,
                            'validate_options',
                            lambda self, needs_root=False: None)
        monkeypatch.setattr(ipa_server_upgrade.installutils,
                            'check_server_configuration', lambda: None)
        monkeypatch.delenv(migrate.TIMEZONE_ENV, raising=False)

        def run(*argv):
            options, args = parser.parse_args(list(argv))
            tool = ipa_server_upgrade.ServerUpgrade(options, args)
            tool.validate_options()
            return tool.options
        return run

    def test_valid_zone(self, validate):
        assert validate('--dogtag-timezone=UTC').dogtag_timezone == 'UTC'

    def test_invalid_zone(self, validate):
        with pytest.raises(SystemExit):
            validate('--dogtag-timezone=Mars/Olympus')

    def test_invalid_zone_from_environment(self, validate, monkeypatch):
        monkeypatch.setenv(migrate.TIMEZONE_ENV, 'local')
        with pytest.raises(SystemExit):
            validate()

    def test_force(self, validate):
        assert validate('--force').skip_version_check is True

    def test_keep_dogtag_startable(self, monkeypatch, caplog):
        """T4-F5: the drop-in is repaired before the upgrade steps run."""
        calls = []
        monkeypatch.setattr(migrate, 'repair_dogtag_dropin',
                            lambda: calls.append('repair') or True)
        ipa_server_upgrade.ServerUpgrade.keep_dogtag_startable()
        assert calls == ['repair']

        def broken():
            raise OSError('read-only file system')
        monkeypatch.setattr(migrate, 'repair_dogtag_dropin', broken)
        ipa_server_upgrade.ServerUpgrade.keep_dogtag_startable()
        assert 'read-only file system' in caplog.text


class TestCheckDogtagConversionExit:
    """T4R2-F1: a blocked ``--check-dogtag-conversion`` fails the command
    (AdminTool logs success for every return value of run())."""

    @pytest.fixture
    def execute(self, monkeypatch):
        tool_cls = ipa_server_upgrade.ServerUpgrade
        tool_cls.make_parser()
        monkeypatch.setattr(tool_cls, '_setup_logging',
                            lambda self, *a, **kw: None)
        monkeypatch.setattr(tool_cls, 'setup_logging', lambda self: None)
        monkeypatch.setattr(tool_cls, 'validate_options', lambda self: None)
        monkeypatch.setattr(ipa_server_upgrade.admintool.AdminTool, 'run',
                            lambda self: None)
        fake = types.SimpleNamespace(bootstrap=lambda **kw: None,
                                     finalize=lambda: None)
        monkeypatch.setattr(ipa_server_upgrade, 'api', fake)
        monkeypatch.setattr(
            ipa_server_upgrade.ServerUpgrade, 'keep_dogtag_startable',
            staticmethod(lambda: pytest.fail('the check must not upgrade')))

        def run(rc):
            monkeypatch.setattr(upgrade, 'check_dogtag_conversion',
                                lambda options: rc)
            options, args = tool_cls.option_parser.parse_args(
                ['--check-dogtag-conversion'])
            return tool_cls(options, args)
        return run

    def test_blocked_raises(self, execute):
        tool = execute(1)
        with pytest.raises(ipa_server_upgrade.admintool.ScriptError) as e:
            tool.run()
        assert e.value.rval == 1
        assert 'blocked' in e.value.msg

    def test_blocked_fails_the_command(self, execute, caplog):
        caplog.set_level('DEBUG')
        assert execute(1).execute() == 1
        assert 'was successful' not in caplog.text
        assert 'The Dogtag conversion is blocked' in caplog.text
        assert 'The ipa-server-upgrade command failed' in caplog.text
        # nothing was upgraded: no hint to rerun the upgrade
        assert 'IPA server upgrade failed' not in caplog.text

    def test_clean_check_succeeds(self, execute, caplog):
        caplog.set_level('INFO')
        assert execute(0).execute() == 0
        assert 'The ipa-server-upgrade command was successful' in caplog.text


class FakeCAService:
    def __init__(self, configured=True, running=True):
        self.configured = configured
        self.running = running
        self.calls = []

    def is_configured(self):
        return self.configured

    def is_running(self):
        # CAInstance.is_running() waits up to startup_timeout for a CA
        # that is starting (T4R3-F1: 90 s against a stopped LDAP)
        self.calls.append('is_running')
        return self.running

    def start(self):
        self.calls.append('start')
        self.running = True

    def stop(self):
        self.calls.append('stop')
        self.running = False

    def restart(self):
        self.calls.append('restart')
        self.running = True


class TestRestoreCAState:
    """T4R2-F2: ipa-ca kept running while the upgrade stopped and started
    dirsrv; its worker jobs back off after "LDAP server unavailable", so a
    CA that ran before the upgrade is restarted at its end (Dogtag: the
    upgrade restarted pki-tomcatd)."""

    def test_running_ca_is_restarted(self, caplog):
        caplog.set_level('INFO')
        ca = FakeCAService(running=True)
        upgrade.restore_ca_state(ca, ca_running=True)
        assert ca.calls == ['restart']
        assert ('[Restarting ipa-ca after the directory server upgrade]'
                in caplog.text)

    def test_stopped_meanwhile_is_started_by_the_restart(self):
        ca = FakeCAService(running=False)
        upgrade.restore_ca_state(ca, ca_running=True)
        assert ca.calls == ['restart']
        assert ca.running

    def test_not_running_before_is_stopped(self):
        ca = FakeCAService(running=True)
        upgrade.restore_ca_state(ca, ca_running=False)
        assert ca.calls == ['stop']

    def test_not_running_is_stopped_without_waiting(self):
        """T4R3-F1: is_running() waited 90 s for a CA that could not
        become ready; stopping an inactive unit does nothing."""
        ca = FakeCAService(running=False)
        upgrade.restore_ca_state(ca, ca_running=False)
        assert ca.calls == ['stop']
        assert not ca.running

    def test_ca_less(self):
        ca = FakeCAService(configured=False)
        upgrade.restore_ca_state(ca, ca_running=True)
        assert ca.calls == []

    def test_last_step_of_the_configuration_upgrade(self):
        source = inspect.getsource(upgrade.upgrade_configuration)
        last = source.index('restore_ca_state(ca, ca_running)')
        assert last > source.index('service.sync_services_state(fqdn)')
        assert last > source.index('ds.stop(ds.serverid)\n    fix_schema')

    def test_before_the_final_directory_server_stop(self):
        """T4R3-F1: an upgrade entered with dirsrv stopped (container
        start, RPM %posttrans) stops it again at the end; the CA restart
        needs LDAP, so it comes first."""
        source = inspect.getsource(upgrade.upgrade_configuration)
        restore = source.index('restore_ca_state(ca, ca_running)')
        final_stop = source.index(
            'if not ds_running:\n        ds.stop(ds.serverid)')
        assert restore < final_stop
        assert source.count('ds.stop(ds.serverid)') == 2


class TestRenewalMasterPlugin:
    @pytest.fixture
    def plugin(self, monkeypatch):
        state = types.SimpleNamespace(configured=True, request=None,
                                      ca_name=None, crl_masters=[],
                                      flagged=[])

        class LDAP:
            def get_entries(self, base_dn, filter, attrs_list):
                if not state.flagged:
                    raise ipa_errors.NotFound(reason='none')
                return [types.SimpleNamespace(dn=DN(
                    ('cn', 'CA'), ('cn', host), base_dn))
                    for host in state.flagged]

        api = types.SimpleNamespace(
            env=types.SimpleNamespace(
                realm='IPA.TEST', host=FQDN, basedn=DN('dc=ipa,dc=test'),
                container_masters=DN(('cn', 'masters'), ('cn', 'ipa'),
                                     ('cn', 'etc'))),
            Backend=types.SimpleNamespace(ldap2=LDAP()))
        monkeypatch.setattr(ca_renewal_master, 'cainstance',
                            types.SimpleNamespace(CAInstance=lambda realm:
                                                  FakeCA(state.configured)))
        monkeypatch.setattr(ca_renewal_master, 'certmonger',
                            types.SimpleNamespace(
                                get_request_id=lambda c: state.request,
                                get_request_value=lambda i, k:
                                    state.ca_name))
        monkeypatch.setattr(ca_renewal_master, 'masters',
                            types.SimpleNamespace(
                                is_crl_generation_master=lambda fqdn, api:
                                    fqdn in state.crl_masters))
        # execute() only uses self.api
        updater = types.SimpleNamespace(api=api)
        execute = ca_renewal_master.update_ca_renewal_master.execute
        return types.SimpleNamespace(state=state, api=api,
                                     run=lambda: execute(updater))

    def test_crl_generation_master_becomes_renewal_master(self, plugin):
        plugin.state.crl_masters = [FQDN]
        restart, updates = plugin.run()
        assert restart is False
        (update,) = updates
        assert update['dn'][1].value == FQDN
        assert update['updates'][0]['value'] == 'caRenewalMaster'

    def test_not_the_crl_generation_master(self, plugin):
        plugin.state.crl_masters = ['other.ipa.test']
        assert plugin.run() == (False, [])

    def test_ra_request_with_renewal_agent(self, plugin):
        plugin.state.crl_masters = [FQDN]
        plugin.state.request = '1'
        plugin.state.ca_name = RENEWAL_CA_NAME
        assert plugin.run() == (False, [])

    @pytest.mark.parametrize('ca_name', ['dogtag-ipa-renew-agent',
                                         'dogtag-ipa-retrieve-agent-submit'])
    def test_pre_41_names_are_not_inferred(self, plugin, ca_name):
        plugin.state.crl_masters = [FQDN]
        plugin.state.request = '1'
        plugin.state.ca_name = ca_name
        assert plugin.run() == (False, [])

    def test_duplicates_removed(self, plugin):
        plugin.state.flagged = [FQDN, 'other.ipa.test']
        restart, updates = plugin.run()
        assert [u['dn'][1].value for u in updates] == ['other.ipa.test']

    def test_ca_not_configured(self, plugin):
        plugin.state.configured = False
        assert plugin.run() == (False, [])


def test_update_files():
    """cn=ipa-ca,cn=custodia and its ACIs (D-INT-12), Dogtag peers kept
    (C-P1-12)."""
    top = os.path.join(os.path.dirname(__file__), '..', '..', '..',
                       'install', 'updates')
    with open(os.path.join(top, '73-custodia.update')) as f:
        custodia = f.read()
    assert 'dn: cn=ipa-ca,cn=custodia,cn=ipa,cn=etc,$SUFFIX' in custodia
    assert 'dn: cn=dogtag,cn=custodia,cn=ipa,cn=etc,$SUFFIX' in custodia
    with open(os.path.join(top, '20-aci.update')) as f:
        acis = f.read()
    for name in ('IPA server hosts can create ipa-ca Custodia secrets for '
                 'same host', 'IPA server hosts can manage ipa-ca Custodia '
                 'secrets for same host',
                 'IPA server hosts can create Dogtag Custodia secrets for '
                 'same host', 'Dogtag service principals can search '
                 'Custodia keys'):
        assert 'acl "%s"' % name in acis
    with open(os.path.join(top, '50-dogtag10-migration.update')) as f:
        assert f.read().startswith('# Dogtag peer:')
