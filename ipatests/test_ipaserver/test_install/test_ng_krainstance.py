#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Native KRA installation (``krainstance``, ``kra``, ``ipa_kra_install``)
and the per-host ACME state (``acmeinstance``).

* step order of the first KRA and of a KRA replica with mocked
  ``ipaserver.ca.install`` primitives (no Dogtag, no pkispawn);
* the certmonger tracking table rows 6-8 (integration plan 3.4);
* sysrestore ``ipa-ca``/``kra_installed`` (D-INT-2), the KRA key backup
  ``/root/kracert.p12`` (D-INT-18), the storage key wrapping of FIPS and
  nShield installations, the hidden phase-in (D-INT-8);
* the ansible-freeipa facade of ``kra.py`` (signatures, knob
  normalisation, ``install_check`` rules).
"""

import inspect
import os
import shutil
import subprocess
import types
from unittest import mock

import pytest

from ipalib import errors
from ipalib.install import certmonger
from ipalib.sysrestore import StateFile
from ipaplatform.constants import constants as platform_constants
from ipaplatform.paths import paths
from ipapython.admintool import ScriptError
from ipapython.dn import DN
from ipaserver.ca import errors as ca_errors
from ipaserver.install import acmeinstance
from ipaserver.install import ipa_kra_install
from ipaserver.install import kra
from ipaserver.install import krainstance
from ipaserver.secrets import pkcs12

REALM = 'IPA.TEST'
HOST = 'ngkra1.ipa.test'
BASEDN = DN('dc=ipa,dc=test')
DM_PASSWORD = 'DMSecret123!'
TOKEN_DIR = '/var/lib/ipa/ca/alias'
KRA_NICKS = ('auditSigningCert cert-pki-kra', 'transportCert cert-pki-kra',
             'storageCert cert-pki-kra')


def fake_api(**env):
    values = dict(realm=REALM, host=HOST, basedn=BASEDN, ca_host=HOST,
                  key_type_size='rsa:2048',
                  container_masters=DN(('cn', 'masters'), ('cn', 'ipa'),
                                       ('cn', 'etc')))
    values.update(env)
    return types.SimpleNamespace(
        env=types.SimpleNamespace(**values),
        Backend=types.SimpleNamespace(ldap2=mock.sentinel.ldap2),
        Command=types.SimpleNamespace(
            kra_is_enabled=lambda: {'result': True}))


@pytest.fixture
def ca_paths(monkeypatch, tmp_path):
    monkeypatch.setattr(paths, 'IPA_CA_TOKEN_DIR', TOKEN_DIR, raising=False)
    monkeypatch.setattr(paths, 'IPA_CA_CONF', str(tmp_path / 'ipa-ca.conf'),
                        raising=False)
    monkeypatch.setattr(paths, 'IPA_CA_TOOL', '/usr/sbin/ipa-ca',
                        raising=False)
    monkeypatch.setattr(platform_constants, 'IPA_CA_USER', 'ipaca',
                        raising=False)
    return tmp_path


# ---------------------------------------------------------------------------
# tracking table
# ---------------------------------------------------------------------------

def test_tracking_table_constants():
    assert list(krainstance.KRAInstance.tracking_reqs.items()) == [
        ('auditSigningCert cert-pki-kra', 'caAuditSigningCert'),
        ('transportCert cert-pki-kra', 'caTransportCert'),
        ('storageCert cert-pki-kra', 'caStorageCert'),
    ]


def fake_cainstance(settings=None, pin='secretpin', pins=None):
    """The ``cainstance`` helpers the KRA uses (token, PIN)."""
    def token_pin(token_name=None, path=None):
        if pins is not None:
            pins.append(token_name)
        if isinstance(pin, Exception):
            raise pin
        return pin

    return types.SimpleNamespace(token_settings=lambda path=None: settings,
                                 token_pin=token_pin)


def token_settings(kind='nss', name='internal', module=''):
    return types.SimpleNamespace(type=kind, token_name=name, module=module,
                                 hsm=kind == 'pkcs11')


def test_kra_tracking_requests_softoken(ca_paths, monkeypatch):
    pins = []
    monkeypatch.setattr(krainstance, '_cainstance',
                        lambda: fake_cainstance(pins=pins))
    rows = krainstance.kra_tracking_requests('internal')
    assert krainstance.kra_tracking_requests() == rows
    assert [r['nickname'] for r in rows] == list(KRA_NICKS)
    for row, profile in zip(rows, ('caAuditSigningCert', 'caTransportCert',
                                   'caStorageCert')):
        assert row == dict(
            certpath=TOKEN_DIR, ca='dogtag-ipa-ca-renew-agent',
            nickname=row['nickname'], token_name='internal',
            pin='secretpin',
            pre_command='stop_ipaca',
            post_command='renew_ca_cert "%s"' % row['nickname'],
            profile=profile, storage='NSSDB', nss_user=None)
        # every row is a valid start_tracking() call
        inspect.signature(certmonger.start_tracking).bind(**row)
    assert pins == ['internal', 'internal']


def test_kra_tracking_requests_hsm_from_config(ca_paths, monkeypatch):
    pins = []
    monkeypatch.setattr(krainstance, '_cainstance', lambda: fake_cainstance(
        token_settings('pkcs11', 'lunatoken', '/opt/luna.so'), 'hsmpin',
        pins))
    rows = krainstance.kra_tracking_requests()
    assert pins == ['lunatoken']
    for row in rows:
        assert row['token_name'] == 'lunatoken'
        assert row['nss_user'] == 'ipaca'
        assert row['pin'] == 'hsmpin'
        assert row['certpath'] == TOKEN_DIR


def test_kra_tracking_requests_without_pin(ca_paths, monkeypatch):
    monkeypatch.setattr(krainstance, '_cainstance', lambda: fake_cainstance(
        pin=FileNotFoundError(2, 'No such file')))
    assert {r['pin'] for r in krainstance.kra_tracking_requests(None)} == \
        {None}


def test_cainstance_interface():
    """The CA installer helpers the KRA installer relies on."""
    from ipaserver.install import cainstance
    expected = {
        'is_ca_installed_locally': [],
        'configure_certmonger_renewal_helpers': [],
        'ng_phase_in_hidden': ['conn', 'api'],
        'apply_ng_phase_in': ['fqdn', 'conn', 'api'],
        'token_settings': ['path'],
        'token_pin': ['token_name', 'path'],
    }
    for name, args in expected.items():
        spec = inspect.getfullargspec(getattr(cainstance, name))
        assert spec.args == args, name


def test_configured_token(ca_paths):
    conf = ca_paths / 'ipa-ca.conf'
    assert krainstance.configured_token() == ('nss', 'internal', '')
    conf.write_text('[global]\nrealm = IPA.TEST\ndomain = ipa.test\n'
                    'host = %s\nbasedn = dc=ipa,dc=test\n'
                    '[token]\ntype = pkcs11\nmodule = /usr/lib64/x.so\n'
                    'token_name = hsm1\n' % HOST)
    assert krainstance.configured_token() == ('pkcs11', 'hsm1',
                                              '/usr/lib64/x.so')
    instance = krainstance.KRAInstance(REALM)
    assert instance.token_name == 'hsm1'
    assert instance.hsm_enabled


# ---------------------------------------------------------------------------
# key parameters and configuration
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('key_type_size, expected', [
    ('rsa:2048', 2048), ('rsa:4096', 4096), ('rsa', 2048),
    ('mldsa:65', 2048), ('mldsa', 2048),
])
def test_kra_key_size(key_type_size, expected):
    assert krainstance.kra_key_size(key_type_size) == expected


def test_kra_key_size_override(tmp_path):
    override = tmp_path / 'override.ini'
    override.write_text('[DEFAULT]\npki_audit_signing_key_size = 3072\n'
                        '[KRA]\npki_transport_key_size = 3072\n'
                        'pki_storage_key_size = 3072\n')
    assert krainstance.kra_key_size('rsa:2048', str(override)) == 3072
    override.write_text('[KRA]\npki_storage_key_size = 4096\n'
                        'pki_transport_key_size = 2048\n')
    with pytest.raises(ValueError, match='one key size'):
        krainstance.kra_key_size('rsa:2048', str(override))
    override.write_text('[KRA]\npki_storage_key_type = ec\n')
    with pytest.raises(ValueError, match='RSA'):
        krainstance.kra_key_size('rsa:2048', str(override))
    override.write_text('[KRA]\npki_storage_key_size = 1024\n')
    with pytest.raises(ValueError, match='range'):
        krainstance.kra_key_size('rsa:2048', str(override))
    override.write_text('[CA]\npki_ca_signing_key_size = 4096\n')
    assert krainstance.kra_key_size('rsa:2048', str(override)) == 2048


@pytest.mark.parametrize('fips, module, expected', [
    (False, '', False), (True, '', True),
    (False, '/opt/nfast/toolkits/pkcs11/libcknfast.so', True),
    (False, '/usr/lib64/libsofthsm2.so', False),
])
def test_needs_oaep_key_wrap(monkeypatch, fips, module, expected):
    monkeypatch.setattr(krainstance.tasks, 'is_fips_enabled', lambda: fips)
    assert krainstance.needs_oaep_key_wrap(module) is expected


def test_update_ca_config(ca_paths):
    conf = ca_paths / 'ipa-ca.conf'
    conf.write_text('[global]\nrealm = IPA.TEST\ndomain = ipa.test\n'
                    'host = %s\nbasedn = dc=ipa,dc=test\n'
                    'dogtag_timezone = Europe/Zurich\n' % HOST)
    change = {'kra': {'storage_session_key_wrap': 'rsa-oaep'}}
    assert krainstance.update_ca_config(change) is True
    from ipaserver.ca.config import load_config
    loaded = load_config(str(conf), default_conf=None)
    assert loaded.kra.storage_session_key_wrap == 'rsa-oaep'
    # explicitly written keys survive, defaults are not written out
    text = conf.read_text()
    assert 'dogtag_timezone = Europe/Zurich' in text
    assert 'transport_padding' not in text
    assert oct(os.stat(conf).st_mode & 0o777) == '0o640'
    assert krainstance.update_ca_config(change) is False
    with pytest.raises(Exception):
        krainstance.update_ca_config({'kra': {'storage_session_key_wrap':
                                              'des'}})
    assert load_config(str(conf), default_conf=None
                       ).kra.storage_session_key_wrap == 'rsa-oaep'


# ---------------------------------------------------------------------------
# /root/kracert.p12
# ---------------------------------------------------------------------------

@pytest.fixture(scope='module')
def kra_token(tmp_path_factory):
    """NSS database with a CA and the three KRA keys."""
    if shutil.which('certutil') is None:
        pytest.skip('NSS tools are not installed')
    directory = str(tmp_path_factory.mktemp('kratoken'))
    db = os.path.join(directory, 'db')
    os.mkdir(db)
    pwfile = os.path.join(directory, 'pw')
    with open(pwfile, 'w') as f:
        f.write('tokenpin')
    noise = os.path.join(directory, 'noise')
    with open(noise, 'wb') as f:
        f.write(os.urandom(2048))
    subprocess.run(['certutil', '-N', '-d', 'sql:' + db, '-f', pwfile],
                   check=True, capture_output=True)
    subprocess.run(['certutil', '-S', '-d', 'sql:' + db, '-f', pwfile,
                    '-z', noise, '-n', 'caSigningCert cert-pki-ca',
                    '-s', 'CN=Certificate Authority,O=X', '-x',
                    '-t', 'CT,C,C', '-m', '1', '-g', '2048'],
                   check=True, capture_output=True)
    for serial, nickname in enumerate(KRA_NICKS, start=2):
        subprocess.run(['certutil', '-S', '-d', 'sql:' + db, '-f', pwfile,
                        '-z', noise, '-n', nickname, '-s', 'CN=%d,O=X' %
                        serial, '-c', 'caSigningCert cert-pki-ca',
                        '-t', 'u,u,u', '-m', str(serial), '-g', '2048'],
                       check=True, capture_output=True)
    return db, pwfile


def test_write_kra_key_backup(kra_token, ca_paths, tmp_path, monkeypatch):
    db, pwfile = kra_token
    calls = []

    def fake_ipa_ca(args, **kwargs):
        # ipa-ca export-key NICK --out FILE --password-file FILE
        calls.append((args, kwargs))
        assert args[:2] == ['/usr/sbin/ipa-ca', 'export-key']
        assert DM_PASSWORD in kwargs['nolog']
        nickname, out, pw = args[2], args[4], args[6]
        assert oct(os.stat(os.path.dirname(out)).st_mode & 0o777) == '0o700'
        with open(pw) as f:
            assert f.read() == DM_PASSWORD
        subprocess.run(['pk12util', '-o', out, '-n', nickname,
                        '-d', 'sql:' + db, '-k', pwfile, '-w', pw],
                       check=True, capture_output=True)
        return types.SimpleNamespace(returncode=0, error_output='')

    monkeypatch.setattr(krainstance.ipautil, 'run', fake_ipa_ca)
    monkeypatch.setattr(pkcs12, 'MAC_ITERATIONS', 2048)
    target = tmp_path / 'kracert.p12'

    krainstance.write_kra_key_backup(str(target), DM_PASSWORD)

    assert [c[0][2] for c in calls] == [
        'transportCert cert-pki-kra', 'storageCert cert-pki-kra',
        'auditSigningCert cert-pki-kra']
    assert oct(os.stat(target).st_mode & 0o777) == '0o600'
    out = subprocess.run(
        ['openssl', 'pkcs12', '-in', str(target), '-passin',
         'pass:' + DM_PASSWORD, '-nocerts', '-nodes', '-info'],
        capture_output=True, text=True, check=True)
    assert out.stdout.count('BEGIN PRIVATE KEY') == 3
    for nickname in KRA_NICKS:
        assert nickname in out.stdout
    # the temporary exports are gone
    assert os.listdir(tmp_path) == ['kracert.p12']


def test_write_kra_key_backup_failure(ca_paths, tmp_path, monkeypatch):
    monkeypatch.setattr(
        krainstance.ipautil, 'run', lambda args, **kw: types.SimpleNamespace(
            returncode=2, error_output='PKCS#12 export needs the NSS '
            'softoken'))
    with pytest.raises(RuntimeError, match='NSS softoken'):
        krainstance.write_kra_key_backup(str(tmp_path / 'x.p12'),
                                         DM_PASSWORD)
    assert not (tmp_path / 'x.p12').exists()


# ---------------------------------------------------------------------------
# KRAInstance
# ---------------------------------------------------------------------------

@pytest.fixture
def kra_instance(ca_paths, tmp_path, monkeypatch):
    instance = krainstance.KRAInstance(REALM)
    instance.sstore = StateFile(str(tmp_path))
    monkeypatch.setattr(krainstance, 'configured_token',
                        lambda: ('nss', 'internal', ''))
    return instance


def test_is_installed(kra_instance):
    assert kra_instance.service_name == 'ipa-ca'
    assert not kra_instance.is_installed()
    assert not kra_instance.is_configured()
    # a CA without a KRA
    kra_instance.sstore.backup_state('ipa-ca', 'installed', True)
    assert not kra_instance.is_installed()
    kra_instance.sstore.backup_state('ipa-ca', 'kra_installed', True)
    assert kra_instance.is_installed()
    assert kra_instance.is_configured()
    assert not kra_instance.hsm_enabled
    assert kra_instance.token_name == 'internal'


class Recorder:
    """Patches the installation primitives and records their order."""

    PRIMITIVES = ('create_dit', 'create_default_groups', 'add_acl_resources',
                  'import_profiles',
                  'issue_system_certificates', 'install_replica_keys',
                  'create_agent', 'mark_ng_server',
                  'register_security_domain')

    def __init__(self, monkeypatch, instance):
        self.calls = mock.Mock()
        self.runtime = mock.Mock(name='runtime')
        self.runtime.config.token = types.SimpleNamespace(
            type='nss', token_name='internal', module='')
        from ipaserver.ca import install as ca_install
        for name in self.PRIMITIVES:
            monkeypatch.setattr(ca_install, name, getattr(self.calls, name))
        monkeypatch.setattr('ipaserver.ca.runtime.Runtime',
                            lambda config: self.runtime)
        monkeypatch.setattr(krainstance, '_load_ca_config',
                            lambda: mock.sentinel.config)
        self.cainstance = fake_cainstance(pin='pin')
        self.cainstance.is_ca_installed_locally = lambda: True
        self.cainstance.configure_certmonger_renewal_helpers = \
            self.calls.helpers
        monkeypatch.setattr(krainstance, '_cainstance',
                            lambda: self.cainstance)
        monkeypatch.setattr(krainstance, 'api', fake_api())
        monkeypatch.setattr(krainstance.certmonger, 'start_tracking',
                            self.calls.start_tracking)
        monkeypatch.setattr(krainstance, 'write_kra_key_backup',
                            self.calls.write_kra_key_backup)
        monkeypatch.setattr(krainstance, 'update_ca_config',
                            self.calls.update_ca_config)
        monkeypatch.setattr(krainstance, 'kinit_keytab', self.calls.kinit)
        monkeypatch.setattr(krainstance.tasks, 'is_fips_enabled',
                            lambda: False)
        ra_cert = mock.Mock()
        ra_cert.public_bytes.return_value = b'RA-DER'
        monkeypatch.setattr(krainstance.x509, 'load_certificate_from_file',
                            lambda path: ra_cert)
        monkeypatch.setattr(instance, '_ldap_mod', self.calls.ldap_mod)
        monkeypatch.setattr(instance, '_ldap_update', self.calls.ldap_update)
        monkeypatch.setattr(instance, 'ldap_configure',
                            self.calls.ldap_configure)
        record = self.calls.record

        def backup_state(module, key, value):
            record(module, key, value)
            StateFile.backup_state(instance.sstore, module, key, value)

        monkeypatch.setattr(instance.sstore, 'backup_state', backup_state)

    def names(self):
        return [c[0] for c in self.calls.mock_calls if '.' not in c[0]]

    def call(self, name):
        return [c for c in self.calls.mock_calls if c[0] == name]


FIRST_ORDER = [
    'create_dit', 'create_default_groups', 'add_acl_resources',
    'import_profiles', 'issue_system_certificates', 'create_agent',
    'ldap_mod', 'ldap_update',
    'ldap_configure', 'mark_ng_server', 'register_security_domain',
    'helpers', 'start_tracking', 'start_tracking', 'start_tracking',
    'record', 'write_kra_key_backup',
]
REPLICA_ORDER = [
    'create_dit', 'create_default_groups', 'add_acl_resources', 'kinit',
    'install_replica_keys', 'ldap_update', 'ldap_configure',
    'mark_ng_server', 'register_security_domain', 'helpers',
    'start_tracking', 'start_tracking', 'start_tracking', 'record',
]


def test_first_kra_step_order(kra_instance, monkeypatch):
    rec = Recorder(monkeypatch, kra_instance)

    kra_instance.configure_instance(REALM, HOST, DM_PASSWORD,
                                    subject_base='O=IPA.TEST')

    assert rec.names() == FIRST_ORDER
    conn = mock.sentinel.ldap2
    assert rec.call('create_dit')[0] == mock.call.create_dit(
        conn, rec.runtime.config, with_kra=True)
    assert rec.call('create_default_groups')[0][2] == {'with_kra': True}
    assert rec.call('add_acl_resources')[0][2] == {'with_kra': True}
    from ipaserver.ca import install as ca_install
    assert rec.call('import_profiles')[0] == mock.call.import_profiles(
        rec.runtime, ca_install.NG_PROFILE_DIR, None,
        profile_ids=['caTransportCert', 'caStorageCert',
                     'caAuditSigningCert'])
    assert rec.call('issue_system_certificates')[0] == \
        mock.call.issue_system_certificates(
            rec.runtime, DN('O=IPA.TEST'), key_type='rsa', key_size=2048,
            kra=True)
    agent = rec.call('create_agent')[0]
    assert agent[1] == (conn, 'ipakra', b'RA-DER',
                        ['Data Recovery Manager Agents'])
    assert agent[2] == dict(user_type='undefined',
                            suffix=DN('o=kra,o=ipaca'),
                            full_name='IPA KRA User', user_state=None)
    assert rec.call('ldap_mod')[0][1][0] == 'vault.ldif'
    assert rec.call('ldap_update')[0][1][0] == ['40-vault.update']
    assert rec.call('ldap_configure')[0][1] == ('KRA', HOST, None, BASEDN)
    assert rec.call('mark_ng_server')[0] == mock.call.mark_ng_server(
        conn, BASEDN, HOST, services=('KRA',))
    assert rec.call('register_security_domain')[0] == \
        mock.call.register_security_domain(
            rec.runtime, HOST, subsystem='KRA', domain_manager=False)
    assert [c[2]['nickname'] for c in rec.call('start_tracking')] == \
        list(KRA_NICKS)
    assert rec.call('record')[0][1] == ('ipa-ca', 'kra_installed', True)
    assert rec.call('write_kra_key_backup')[0][1] == (
        paths.KRACERT_P12, DM_PASSWORD)
    assert kra_instance.is_installed()
    rec.runtime.close.assert_called_once_with()
    # no key wrapping change without FIPS or nShield
    assert rec.call('update_ca_config') == []


def test_replica_kra_step_order(kra_instance, monkeypatch):
    rec = Recorder(monkeypatch, kra_instance)
    custodia = mock.Mock(custodia_peer='dogtag1.ipa.test')
    rec.calls.install_replica_keys.return_value = list(KRA_NICKS)

    kra_instance.configure_instance(REALM, HOST, DM_PASSWORD,
                                    subject_base='O=IPA.TEST', promote=True,
                                    custodia=custodia)

    assert rec.names() == REPLICA_ORDER
    # the shared keys come from the Custodia peer, nothing is issued
    assert rec.call('install_replica_keys')[0] == \
        mock.call.install_replica_keys(
            rec.runtime.config, rec.runtime.token, custodia.fetch_ca_key,
            kra=True)
    principal, keytab, ccache = rec.call('kinit')[0][1]
    assert principal == 'host/%s@%s' % (HOST, REALM)
    assert keytab == paths.KRB5_KEYTAB
    assert os.environ.get('KRB5CCNAME') != ccache


def test_replica_hsm_keys_missing(kra_instance, monkeypatch):
    rec = Recorder(monkeypatch, kra_instance)
    rec.calls.install_replica_keys.side_effect = ca_errors.NotSupported(
        "key transportCert cert-pki-kra is missing on the HSM token")
    with pytest.raises(RuntimeError, match='not on the HSM token'):
        kra_instance.configure_instance(
            REALM, HOST, DM_PASSWORD, subject_base='O=IPA.TEST',
            promote=True, custodia=mock.Mock(custodia_peer='x'))
    assert not kra_instance.is_installed()


@pytest.mark.parametrize('fips, module', [
    (True, ''), (False, '/opt/nfast/toolkits/pkcs11/libcknfast.so')])
def test_oaep_key_wrapping(kra_instance, monkeypatch, fips, module):
    rec = Recorder(monkeypatch, kra_instance)
    rec.runtime.config.token = types.SimpleNamespace(
        type='pkcs11' if module else 'nss', token_name='t', module=module)
    monkeypatch.setattr(krainstance.tasks, 'is_fips_enabled', lambda: fips)
    kra_instance.configure_instance(REALM, HOST, DM_PASSWORD,
                                    subject_base='O=IPA.TEST')
    assert rec.call('update_ca_config')[0][1] == (
        {'kra': {'storage_session_key_wrap': 'rsa-oaep'}},)


def test_no_backup_with_hsm(kra_instance, monkeypatch):
    rec = Recorder(monkeypatch, kra_instance)
    monkeypatch.setattr(krainstance, 'configured_token',
                        lambda: ('pkcs11', 'hsm1', '/usr/lib64/x.so'))
    kra_instance.configure_instance(REALM, HOST, DM_PASSWORD,
                                    subject_base='O=IPA.TEST')
    assert 'write_kra_key_backup' not in rec.names()
    assert {c[2]['token_name'] for c in rec.call('start_tracking')} == \
        {'hsm1'}


def test_configure_instance_preconditions(kra_instance, monkeypatch):
    rec = Recorder(monkeypatch, kra_instance)
    with pytest.raises(RuntimeError, match='Custodia peer'):
        kra_instance.configure_instance(REALM, HOST, DM_PASSWORD,
                                        promote=True)
    rec.cainstance.is_ca_installed_locally = lambda: False
    with pytest.raises(RuntimeError, match='CA must be installed'):
        kra_instance.configure_instance(REALM, HOST, DM_PASSWORD)
    kra_instance.sstore.backup_state('ipa-ca', 'kra_installed', True)
    with pytest.raises(RuntimeError, match='already installed'):
        kra_instance.configure_instance(REALM, HOST, DM_PASSWORD)
    assert rec.names() == ['record']


def test_uninstall(kra_instance, monkeypatch, tmp_path):
    backup = tmp_path / 'kracert.p12'
    backup.write_bytes(b'x')
    monkeypatch.setattr(paths, 'KRACERT_P12', str(backup))
    kra_instance.sstore.backup_state('ipa-ca', 'installed', True)
    kra_instance.sstore.backup_state('ipa-ca', 'kra_installed', True)
    kra_instance.uninstall()
    assert not backup.exists()
    assert not kra_instance.is_installed()
    # the CA state stays for the CA uninstallation
    assert kra_instance.sstore.get_state('ipa-ca', 'installed')


def test_stop_tracking_certificates(kra_instance, monkeypatch):
    started = []
    service = types.SimpleNamespace(is_running=lambda: False,
                                    start=lambda: started.append(1))
    monkeypatch.setattr(krainstance, 'services', types.SimpleNamespace(
        knownservices=types.SimpleNamespace(dbus=service,
                                            certmonger=service)))
    stopped = []
    monkeypatch.setattr(krainstance.certmonger, 'stop_tracking',
                        lambda secdir, nickname: stopped.append(
                            (secdir, nickname)))
    kra_instance.stop_tracking_certificates()
    assert stopped == [(TOKEN_DIR, n) for n in KRA_NICKS]
    assert started == [1, 1]


def test_configure_renewal_tolerates_certmonger_errors(kra_instance,
                                                       monkeypatch):
    monkeypatch.setattr(krainstance, '_cainstance',
                        lambda: fake_cainstance(pin='p'))
    calls = []

    def start_tracking(**kwargs):
        calls.append(kwargs['nickname'])
        raise RuntimeError('dogtag-ipa-ca-renew-agent CA not found')

    monkeypatch.setattr(krainstance.certmonger, 'start_tracking',
                        start_tracking)
    kra_instance.configure_renewal()
    assert calls == list(KRA_NICKS)


# ---------------------------------------------------------------------------
# ipa-kra-install replica detection
# ---------------------------------------------------------------------------

class FakeEntry(dict):
    def __init__(self, dn, **attrs):
        super().__init__(attrs)
        self.dn = dn


class FakeFindConn:
    MATCH_ALL = '&'

    def __init__(self, api, hosts):
        self.entries = [FakeEntry(DN(('cn', 'KRA'), ('cn', h),
                                     api.env.container_masters,
                                     api.env.basedn)) for h in hosts]

    def make_filter(self, attrs, rules=None):
        assert attrs == {'objectClass': 'ipaConfigObject', 'cn': 'KRA'}
        return '(&(objectClass=ipaConfigObject)(cn=KRA))'

    def find_entries(self, filter=None, attrs_list=None, base_dn=None):
        if not self.entries:
            raise errors.NotFound(reason='none')
        return self.entries, False


def test_kra_servers(monkeypatch):
    api = fake_api()
    monkeypatch.setattr(ipa_kra_install, 'api', api)
    conn = FakeFindConn(api, ['B.ipa.test', HOST, 'a.ipa.test'])
    assert ipa_kra_install.kra_servers(conn) == [
        'a.ipa.test', 'b.ipa.test', HOST]
    assert ipa_kra_install.kra_servers(conn, exclude=HOST.upper()) == [
        'a.ipa.test', 'b.ipa.test']
    assert ipa_kra_install.kra_servers(FakeFindConn(api, [])) == []


def test_find_kra_peer(monkeypatch):
    calls = []

    def find(svc, conn, preferred):
        calls.append(preferred)
        return None if len(calls) == 1 else preferred[0]

    monkeypatch.setattr(ipa_kra_install, 'find_providing_server', find)
    # no enabled KRA: fall back to the (hidden) KRA hosts
    assert ipa_kra_install.find_kra_peer(
        'conn', ['hidden.ipa.test'], 'ca.ipa.test') == 'hidden.ipa.test'
    assert calls == [['ca.ipa.test'], ['hidden.ipa.test']]
    monkeypatch.setattr(ipa_kra_install, 'find_providing_server',
                        lambda svc, conn, preferred: 'enabled.ipa.test')
    assert ipa_kra_install.find_kra_peer('conn', [], None) == \
        'enabled.ipa.test'


# ---------------------------------------------------------------------------
# kra.py facade (ansible-freeipa contract)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('name, args, defaults', [
    ('install_check', ['api', 'replica_config', 'options'], None),
    ('install', ['api', 'replica_config', 'options', 'custodia'], (None,)),
    ('uninstall_check', ['options'], None),
    ('uninstall', [], None),
])
def test_kra_signatures(name, args, defaults):
    spec = inspect.getfullargspec(getattr(kra, name))
    assert spec.args == args
    assert spec.defaults == defaults
    assert spec.kwonlyargs == []
    assert spec.annotations == {}


def test_kra_install_interface():
    from ipaserver.install import dogtag
    assert issubclass(kra.KRAInstallInterface, dogtag.DogtagInstallInterface)
    assert kra.KRAInstallInterface.description == 'KRA'
    assert 'pki_config_override' in dir(kra.KRAInstallInterface)


class AnsibleOptions:
    """Options object like ansible-freeipa's (only the knobs it sets)."""

    def __init__(self, **kwargs):
        self.setup_ca = False
        self.setup_kra = True
        self.unattended = True
        self.__dict__.update(kwargs)


@pytest.fixture
def check_env(monkeypatch):
    state = types.SimpleNamespace(installed=False, local_ca=True,
                                  ca_hsm=False, validated=[], hsm=(None, None))
    monkeypatch.setattr(kra.krainstance, 'KRAInstance', lambda realm: types.
                        SimpleNamespace(is_installed=lambda: state.installed))
    monkeypatch.setattr(kra.cainstance, 'is_ca_installed_locally',
                        lambda: state.local_ca, raising=False)
    monkeypatch.setattr(kra.cainstance, 'CAInstance', lambda *a, **kw: types.
                        SimpleNamespace(is_configured=lambda: True,
                                        hsm_enabled=state.ca_hsm))
    monkeypatch.setattr(kra.ca, 'lookup_hsm_configuration',
                        lambda api: state.hsm, raising=False)
    monkeypatch.setattr(kra.ca, 'hsm_validator',
                        lambda *args: state.validated.append(args),
                        raising=False)
    return state


def test_install_check_normalises_knobs(check_env):
    options = AnsibleOptions()
    kra.install_check(fake_api(), None, options)
    for knob in kra.OPTIONAL_KNOBS:
        assert getattr(options, knob) is None
    assert check_env.validated == []


def test_normalisation_skips_knobs_removed_for_the_mode():
    """ipa-replica-install: the HSM knobs (token_name, ...) are master-only,
    the replica installer class replaces them with read-only properties
    that raise (T2-F1/T3-F1: kra.install_check aborted every replica
    install in a domain with a KRA)."""
    from ipaserver.install.server import ServerReplicaInstallInterface

    options = object.__new__(ServerReplicaInstallInterface)
    with pytest.raises(AttributeError):
        options.token_name  # pylint: disable=pointless-statement
    for name, value in vars(AnsibleOptions()).items():
        setattr(options, name, value)
    kra._normalize_options(options)
    assert not hasattr(options, 'token_name')
    # knobs of both modes are still normalised
    assert options.pki_config_override is None


def test_install_check_replica_installer_options(check_env):
    """kra.install_check with the options object of ipa-replica-install."""
    from ipaserver.install.server import ServerReplicaInstallInterface

    options = object.__new__(ServerReplicaInstallInterface)
    for name, value in vars(AnsibleOptions()).items():
        setattr(options, name, value)
    api = fake_api()
    api.Command.kra_is_enabled = lambda: {'result': True}
    kra.install_check(api, types.SimpleNamespace(setup_kra=True), options)
    # a replica without --setup-kra in a domain with a KRA
    kra.install_check(api, types.SimpleNamespace(setup_kra=False), options)


def test_install_check_rules(check_env):
    api = fake_api()
    check_env.local_ca = False
    with pytest.raises(RuntimeError, match='install the CA first'):
        kra.install_check(api, None, AnsibleOptions())
    # with --setup-ca the CA is installed later in the same run
    kra.install_check(api, None, AnsibleOptions(setup_ca=True))
    check_env.local_ca = True
    with pytest.raises(RuntimeError, match="'ca_host' is overriden"):
        kra.install_check(fake_api(ca_host='other.ipa.test'), None,
                          AnsibleOptions())
    check_env.installed = True
    with pytest.raises(RuntimeError, match='already installed'):
        kra.install_check(api, None, AnsibleOptions())


def test_install_check_replica(check_env):
    replica = types.SimpleNamespace(setup_kra=True)
    api = fake_api()
    api.Command.kra_is_enabled = lambda: {'result': False}
    with pytest.raises(RuntimeError, match='not installed on the master'):
        kra.install_check(api, replica, AnsibleOptions())
    # nothing to check when the replica gets no KRA
    kra.install_check(api, types.SimpleNamespace(setup_kra=False),
                      AnsibleOptions())


def test_install_check_hsm(check_env, tmp_path):
    check_env.hsm = ('hsm1', '/usr/lib64/libsofthsm2.so')
    replica = types.SimpleNamespace(setup_kra=True)
    pwfile = tmp_path / 'pin'
    pwfile.write_text('hsmpin\n')
    options = AnsibleOptions(token_password_file=str(pwfile))
    kra.install_check(fake_api(), replica, options)
    assert getattr(options, 'token_password') == 'hsmpin'
    assert check_env.validated == [('hsm1', '/usr/lib64/libsofthsm2.so',
                                    'hsmpin')]
    with pytest.raises(ScriptError, match='HSM token password required'):
        kra.install_check(fake_api(), replica, AnsibleOptions())
    with pytest.raises(ScriptError, match='mutually exclusive'):
        kra.install_check(fake_api(), replica, AnsibleOptions(
            token_password='a', token_password_file=str(pwfile)))


def test_install_check_pki_config_override(check_env, monkeypatch,
                                           tmp_path):
    override = tmp_path / 'override.ini'
    override.write_text('[KRA]\npki_storage_key_size = 4096\n'
                        'pki_transport_key_size = 2048\n')
    verified = []
    monkeypatch.setattr(kra.PKIIniLoader, 'verify_pki_config_override',
                        classmethod(lambda cls, f: verified.append(f)))
    with pytest.raises(ScriptError, match='one key size'):
        kra.install_check(fake_api(), None, AnsibleOptions(
            pki_config_override=str(override)))
    assert verified == [str(override)]

    def reject(cls, filename):
        raise ValueError("unknown key pki_foo")

    monkeypatch.setattr(kra.PKIIniLoader, 'verify_pki_config_override',
                        classmethod(reject))
    with pytest.raises(ScriptError, match='pki_foo'):
        kra.install_check(fake_api(), None, AnsibleOptions(
            pki_config_override=str(override)))


@pytest.fixture
def install_env(monkeypatch):
    configured = []
    instance = types.SimpleNamespace(
        configure_instance=lambda *a, **kw: configured.append((a, kw)))
    monkeypatch.setattr(kra.krainstance, 'KRAInstance',
                        lambda realm: instance)
    restarted = []
    monkeypatch.setattr(kra, 'services', types.SimpleNamespace(
        knownservices=types.SimpleNamespace(httpd=types.SimpleNamespace(
            restart=lambda **kw: restarted.append(kw)))))
    monkeypatch.setattr(kra.dsinstance, 'DsInstance', lambda: types.
                        SimpleNamespace(find_subject_base=lambda: 'O=IPA'))
    return configured, restarted


def test_install_first_kra(install_env):
    configured, restarted = install_env
    options = AnsibleOptions(dm_password=DM_PASSWORD)
    kra.install(fake_api(), None, options, custodia=mock.sentinel.custodia)
    assert configured == [((REALM, HOST, DM_PASSWORD), dict(
        subject_base='O=IPA', promote=False, pki_config_override=None,
        custodia=None))]
    assert restarted == [{'capture_output': True}]
    kra.install(fake_api(), None, AnsibleOptions(setup_kra=False))
    assert len(configured) == 1


def test_install_replica_kra(install_env):
    configured, _restarted = install_env
    replica = types.SimpleNamespace(
        setup_kra=True, realm_name=REALM, dirman_password=DM_PASSWORD,
        host_name='replica.ipa.test', subject_base=DN('O=IPA.TEST'))
    # positional custodia, like ansible-freeipa's ipareplica_setup_kra
    kra.install(fake_api(), replica, AnsibleOptions(),
                mock.sentinel.custodia)
    assert configured == [((REALM, 'replica.ipa.test', DM_PASSWORD), dict(
        subject_base=DN('O=IPA.TEST'), promote=True,
        pki_config_override=None, custodia=mock.sentinel.custodia))]


def test_uninstall_facade(monkeypatch):
    calls = []
    instance = types.SimpleNamespace(
        stop_tracking_certificates=lambda: calls.append('stop'),
        is_installed=lambda: True, uninstall=lambda: calls.append('rm'))
    monkeypatch.setattr(kra.krainstance, 'KRAInstance',
                        lambda realm: instance)
    monkeypatch.setattr(kra, 'api', fake_api())
    kra.uninstall()
    assert calls == ['stop', 'rm']


# ---------------------------------------------------------------------------
# ACMEInstance
# ---------------------------------------------------------------------------

class FakeACMEConn:
    SCOPE_ONELEVEL = 1

    def __init__(self, user_dn, acme_dit=True):
        self.user_dn = user_dn
        self.acme_dit = acme_dit
        self.groups = [
            FakeEntry(DN('cn=Enterprise ACME Administrators,ou=groups,'
                         'o=ipaca'),
                      uniqueMember=[user_dn, DN('uid=acme-other.ipa.test,'
                                                'ou=people,o=ipaca')]),
        ]
        self.deleted = []
        self.updated = []
        self.closed = False

    def isconnected(self):
        return True

    def make_filter(self, attrs):
        assert attrs == {'uniqueMember': str(self.user_dn)}
        return '(uniqueMember=%s)' % self.user_dn

    def get_entries(self, base, scope, flt, attrs):
        assert base == DN('ou=groups,o=ipaca') and scope == 1
        return self.groups

    def get_entry(self, dn, attrs):
        if dn == DN('ou=acme,o=ipaca') and self.acme_dit:
            return FakeEntry(dn)
        raise errors.NotFound(reason=str(dn))

    def update_entry(self, entry):
        self.updated.append(entry)

    def delete_entry(self, dn):
        if dn in self.deleted:
            raise errors.NotFound(reason=str(dn))
        self.deleted.append(dn)


def test_acme_instance(monkeypatch):
    user_dn = DN('uid=acme-%s,ou=people,o=ipaca' % HOST)
    conn = FakeACMEConn(user_dn)
    monkeypatch.setattr(acmeinstance, 'api', types.SimpleNamespace(
        env=types.SimpleNamespace(realm=REALM, host=HOST),
        Backend=types.SimpleNamespace(ldap2=conn)))
    instance = acmeinstance.ACMEInstance(REALM, HOST.upper())
    assert instance.acme_user_dn == user_dn
    assert instance.is_installed()
    assert instance.uninstall() is True
    assert conn.deleted == [user_dn]
    assert conn.updated[0]['uniqueMember'] == [
        DN('uid=acme-other.ipa.test,ou=people,o=ipaca')]
    # idempotent
    assert instance.uninstall() is False
    conn.acme_dit = False
    assert not instance.is_installed()


def test_acme_instance_uninstall_without_ldap(monkeypatch):
    """A server removed with ``ipa server-del`` is uninstalled without a
    Directory Server (ipactl start refuses it): the issuer user removal is
    best effort and never aborts the uninstallation (T2-F2)."""
    attempts = []

    class DownLDAPClient:
        def __init__(self, uri):
            attempts.append(uri)

        def external_bind(self):
            raise errors.NetworkError(uri=attempts[-1],
                                      error='Connection refused')

    monkeypatch.setattr(acmeinstance, 'api', types.SimpleNamespace(
        env=types.SimpleNamespace(realm=REALM, host=HOST),
        Backend=types.SimpleNamespace(ldap2=None)))
    monkeypatch.setattr(acmeinstance.ipaldap, 'LDAPClient', DownLDAPClient)
    instance = acmeinstance.ACMEInstance(REALM, HOST)
    assert instance.uninstall() is False
    assert instance.uninstall() is False
    assert len(attempts) == 2


def test_acme_instance_uninstall_ldap_error(monkeypatch):
    """An LDAP error during the removal is logged, not raised."""
    user_dn = DN('uid=acme-%s,ou=people,o=ipaca' % HOST)
    conn = FakeACMEConn(user_dn)

    def denied(dn):
        raise errors.ACIError(info='Insufficient access')

    conn.delete_entry = denied
    monkeypatch.setattr(acmeinstance, 'api', types.SimpleNamespace(
        env=types.SimpleNamespace(realm=REALM, host=HOST),
        Backend=types.SimpleNamespace(ldap2=conn)))
    assert acmeinstance.ACMEInstance(REALM, HOST).uninstall() is False
