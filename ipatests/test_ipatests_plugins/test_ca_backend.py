#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of ipatests.pytest_ipa.integration.ca_backend (no remote host)."""

import os
import textwrap
from types import SimpleNamespace

import pytest

from ipaplatform.paths import paths
from ipatests.pytest_ipa.integration import ca_backend

pytestmark = pytest.mark.tier0


class FakeTransport:
    def __init__(self, files):
        self.files = files

    def file_exists(self, path):
        return path in self.files


class FakeHost:
    """The parts of an integration Host that the backends use."""

    def __init__(self, files=None, role='master', host_type=None,
                 outputs=None):
        self.files = dict(files or {})
        self.transport = FakeTransport(self.files)
        self.role = role
        self.host_type = host_type
        self.hostname = 'master.ipa.test'
        self.domain = SimpleNamespace(basedn='dc=ipa,dc=test')
        self.config = SimpleNamespace(dirman_dn='cn=Directory Manager',
                                      dirman_password='DMSecret123!')
        self.outputs = dict(outputs or {})
        self.commands = []

    def get_file_contents(self, path, encoding=None):
        data = self.files[path]
        if encoding is None and isinstance(data, str):
            return data.encode('utf-8')
        return data

    def put_file_contents(self, path, content, encoding='utf-8'):
        self.files[path] = content

    def run_command(self, args, raiseonerr=True, stdin_text=None, **kwargs):
        self.commands.append(list(args))
        if args[0] == 'mktemp':
            name = '/tmp/tmp.%d' % len(self.commands)
            return SimpleNamespace(returncode=0, stdout_text=name + '\n',
                                   stderr_text='')
        if args[:2] == ['rm', '-f'] or args[:2] == ['rm', '-rf']:
            for path in args[2:]:
                self.files.pop(path, None)
        key = args[0]
        returncode, stdout = self.outputs.get(key, (0, ''))
        return SimpleNamespace(returncode=returncode, stdout_text=stdout,
                               stderr_text='',
                               stdout_bytes=stdout.encode('utf-8'))


# -- pure helpers --------------------------------------------------------------

def test_split_native_key():
    assert ca_backend.split_native_key('crl.update_interval') == (
        'crl', 'update_interval')
    for key in ('crl', 'crl.', '.x', 'ca.crl.MasterCRL.enableCRLCache'):
        with pytest.raises(ValueError):
            ca_backend.split_native_key(key)


INI = textwrap.dedent("""\
    # ipa-ca.conf
    [global]
    realm = IPA.TEST
    debug=false

    [crl]
    # comment = not an option
    update_interval = 240m
    update_interval = 60m
    publish = true

    [ca]
    signing_algorithm = SHA256withRSA
    """)


def test_ini_get():
    assert ca_backend.ini_get(INI, 'global', 'realm') == 'IPA.TEST'
    assert ca_backend.ini_get(INI, 'global', 'debug') == 'false'
    # the last occurrence wins, comments are not options
    assert ca_backend.ini_get(INI, 'crl', 'update_interval') == '60m'
    assert ca_backend.ini_get(INI, 'crl', 'comment') is None
    # options are scoped to their section
    assert ca_backend.ini_get(INI, 'ca', 'publish') is None
    assert ca_backend.ini_get(INI, 'nope', 'x', default='d') == 'd'


def test_ini_set_replaces_in_place():
    text = ca_backend.ini_set(INI, 'crl', 'update_interval', '5m')
    assert ca_backend.ini_get(text, 'crl', 'update_interval') == '5m'
    assert text.count('update_interval') == 1
    assert '# comment = not an option' in text
    assert text.index('[crl]') < text.index('update_interval = 5m') < \
        text.index('[ca]')


def test_ini_set_adds_to_section_before_blank_lines():
    text = ca_backend.ini_set(INI, 'global', 'host', 'ca1.ipa.test')
    lines = text.splitlines()
    host = lines.index('host = ca1.ipa.test')
    assert lines[host - 1] == 'debug=false'
    assert lines[host + 1] == ''
    assert lines[host + 2] == '[crl]'


def test_ini_set_last_section_and_new_section():
    text = ca_backend.ini_set(INI, 'ca', 'default_ocsp_uri', 'http://x/')
    assert text.rstrip().endswith('default_ocsp_uri = http://x/')
    text = ca_backend.ini_set(INI, 'pruning', 'enabled', 'true')
    assert text.rstrip().endswith('[pruning]\nenabled = true')
    assert ca_backend.ini_get(text, 'pruning', 'enabled') == 'true'
    # idempotent
    assert ca_backend.ini_set(text, 'pruning', 'enabled', 'true') == text


def test_ini_set_removes():
    text = ca_backend.ini_set(INI, 'crl', 'update_interval', None)
    assert 'update_interval' not in text
    assert ca_backend.ini_get(text, 'crl', 'publish') == 'true'
    # removing a missing option changes nothing
    assert ca_backend.ini_set(INI, 'ca', 'nope', None) == INI


def test_cscfg_get_set():
    text = 'a.b=1\n#a.c=2\nca.crl.MasterCRL.enableCRLCache=true\n'
    assert ca_backend.cscfg_get(text, 'a.b') == '1'
    assert ca_backend.cscfg_get(text, 'a.c') is None
    new = ca_backend.cscfg_set(text, 'ca.crl.MasterCRL.enableCRLCache',
                               'false')
    assert ca_backend.cscfg_get(new, 'ca.crl.MasterCRL.enableCRLCache') == \
        'false'
    assert '#a.c=2' in new
    new = ca_backend.cscfg_set(new, 'x.y', 'z')
    assert new.endswith('x.y=z\n')
    new = ca_backend.cscfg_set(new, 'a.b', None)
    assert ca_backend.cscfg_get(new, 'a.b') is None


def test_password_conf():
    entries = ca_backend.parse_password_conf(
        'internal=secret=with=equals\n# c\nhardware-tok=pin2\n\n')
    assert entries == {'internal': 'secret=with=equals',
                       'hardware-tok': 'pin2'}
    assert ca_backend.password_entry(None) == 'internal'
    assert ca_backend.password_entry('NSS Certificate DB') == 'internal'
    assert ca_backend.password_entry('tok') == 'hardware-tok'


def test_expected_system_certs():
    native = ca_backend.expected_system_certs(True)
    assert native == {
        'caSigningCert cert-pki-ca': 'CTu,Cu,Cu',
        'ocspSigningCert cert-pki-ca': 'u,u,u',
        'subsystemCert cert-pki-ca': 'u,u,u',
        'auditSigningCert cert-pki-ca': 'u,u,Pu',
    }
    dogtag = ca_backend.expected_system_certs(False, kra=True)
    assert dogtag['Server-Cert cert-pki-ca'] == 'u,u,u'
    assert dogtag['auditSigningCert cert-pki-kra'] == 'u,u,Pu'
    assert dogtag['transportCert cert-pki-kra'] == 'u,u,u'
    assert len(dogtag) == 8


def test_parse_systemctl_show():
    assert ca_backend.parse_systemctl_show('MainPID=42\nX=a=b\n') == {
        'MainPID': '42', 'X': 'a=b'}


# -- detection -----------------------------------------------------------------

def test_detect_installed_ca():
    assert ca_backend.detect_backend_name(
        FakeHost({paths.IPA_CA_CONF: ''})) == ca_backend.NATIVE
    assert ca_backend.detect_backend_name(
        FakeHost({paths.CA_CS_CFG_PATH: ''})) == ca_backend.DOGTAG
    # a converted server keeps CS.cfg as migration input
    assert ca_backend.detect_backend_name(
        FakeHost({paths.IPA_CA_CONF: '', paths.CA_CS_CFG_PATH: ''},
                 role='legacy_master')) == ca_backend.NATIVE


def test_detect_without_ca_uses_role():
    assert ca_backend.detect_backend_name(FakeHost()) == ca_backend.NATIVE
    assert ca_backend.detect_backend_name(
        FakeHost(role='legacy_master')) == ca_backend.DOGTAG
    assert ca_backend.detect_backend_name(
        FakeHost(host_type='legacy')) == ca_backend.DOGTAG


def test_get_ca_backend_caches():
    host = FakeHost()
    backend = ca_backend.get_ca_backend(host)
    assert isinstance(backend, ca_backend.NativeBackend)
    host.files[paths.CA_CS_CFG_PATH] = ''
    host.role = 'legacy_master'
    assert ca_backend.get_ca_backend(host) is backend
    refreshed = ca_backend.get_ca_backend(host, refresh=True)
    assert isinstance(refreshed, ca_backend.DogtagBackend)


# -- backends ------------------------------------------------------------------

def test_names_and_counts():
    native = ca_backend.NativeBackend(FakeHost())
    dogtag = ca_backend.DogtagBackend(FakeHost())
    assert native.service_name == 'ipa-ca'
    assert native.ipactl_name == 'ipa-ca'
    assert native.unix_user == 'ipaca'
    assert native.token_dir == paths.IPA_CA_TOKEN_DIR
    assert native.renewal_helper == paths.IPA_CA_RENEW_AGENT_SUBMIT
    assert native.issuance_service == 'httpd'
    assert dogtag.ipactl_name == 'pki-tomcatd'
    assert dogtag.token_dir == paths.PKI_TOMCAT_ALIAS_DIR
    # 4 CA system certificates + RA, HTTP, LDAP, KDC (+ Server-Cert)
    assert native.tracked_request_count() == 8
    assert native.tracked_request_count(kra=True) == 11
    assert dogtag.tracked_request_count() == 9
    assert dogtag.tracked_request_count(kra=True) == 12
    assert 'Server-Cert cert-pki-ca' not in native.tracking_profiles()
    assert dogtag.tracking_profiles()['Server-Cert cert-pki-ca'] == \
        'caServerCert'
    assert native.tracking_profiles(kra=True)[
        'transportCert cert-pki-kra'] == 'caTransportCert'


def test_native_config():
    host = FakeHost({paths.IPA_CA_CONF: INI})
    backend = ca_backend.NativeBackend(host)
    assert backend.ca_config_get('crl.update_interval') == '60m'
    # schema default when the file does not set the option
    pytest.importorskip('ipaserver.ca.config')
    assert backend.ca_config_get('pruning.owner') == 'ipara'
    assert backend.ca_config_get('pruning.owner', default='x') == 'x'
    with pytest.raises(KeyError):
        backend.ca_config_get('crl.no_such_option')
    backend.ca_config_set('ocsp.signing_algorithm', 'SHA384withRSA')
    assert ca_backend.ini_get(host.files[paths.IPA_CA_CONF], 'ocsp',
                              'signing_algorithm') == 'SHA384withRSA'


def test_native_kra_installed():
    state = os.path.join(paths.SYSRESTORE, 'sysrestore.state')
    host = FakeHost({state: '[ipa-ca]\ninstalled = True\n'})
    backend = ca_backend.NativeBackend(host)
    assert not backend.kra_installed()
    host.files[state] += 'kra_installed = True\n'
    assert backend.kra_installed()
    assert not ca_backend.NativeBackend(FakeHost()).kra_installed()


def test_dogtag_config_and_rsn():
    cscfg = ('dbs.cert.id.generator=random\n'
             'dbs.request.id.generator=random\n')
    host = FakeHost({paths.CA_CS_CFG_PATH: cscfg,
                     paths.KRA_CS_CFG_PATH: 'dbs.key.id.generator=legacy\n'})
    backend = ca_backend.DogtagBackend(host)
    assert backend.random_serial_numbers_configured()
    assert not backend.random_serial_numbers_configured(kra=True)
    backend.ca_config_set('ca.crl.MasterCRL.enableCRLCache', 'false')
    assert backend.ca_config_get('ca.crl.MasterCRL.enableCRLCache') == \
        'false'
    assert backend.kra_installed()


def test_native_rsn_from_ldap():
    host = FakeHost(outputs={'ldapsearch': (
        0, 'dn: cn=ipa,cn=cas,cn=ca,dc=ipa,dc=test\n'
           'ipaCaRandomSerialNumberVersion: 3\n')})
    backend = ca_backend.NativeBackend(host)
    assert backend.ldap_rsn_version() == '3'
    assert backend.random_serial_numbers_configured(kra=True)
    search = host.commands[-1]
    assert '-b' in search and \
        search[search.index('-b') + 1] == 'cn=ipa,cn=cas,cn=ca,dc=ipa,dc=test'


def test_token_pin_and_pwfile():
    host = FakeHost({paths.IPA_CA_PASSWORD_CONF:
                     'internal=nss\nhardware-tok=hsm\n'})
    backend = ca_backend.NativeBackend(host)
    assert backend.token_pin() == 'nss'
    assert backend.token_pin('tok') == 'hsm'
    with pytest.raises(KeyError):
        backend.token_pin('other')
    with backend.token_pwfile('tok') as name:
        assert host.files[name] == 'hsm'
    assert name not in host.files


def test_dogtag_older_than():
    native_host = FakeHost({paths.IPA_CA_CONF: ''})
    assert not ca_backend.dogtag_older_than(native_host, '99.0')
    dogtag_host = FakeHost({paths.CA_CS_CFG_PATH: '',
                            '/usr/share/pki/VERSION':
                            'Name: pki\nSpecification-Version: 11.9.0\n'})
    assert ca_backend.dogtag_older_than(dogtag_host, '11.10.0')
    assert not ca_backend.dogtag_older_than(dogtag_host, '11.5.0')


def test_pid():
    host = FakeHost(outputs={'systemctl': (0, 'MainPID=1234\n')})
    assert ca_backend.NativeBackend(host).pid() == 1234
    assert host.commands[-1] == ['systemctl', 'show', '-p', 'MainPID',
                                 'ipa-ca']


def test_remove_all_leftovers_forgets_backend():
    host = FakeHost({paths.IPA_CA_CONF: ''})
    ca_backend.get_ca_backend(host)
    ca_backend.remove_all_leftovers(host)
    assert host._ipa_ca_backend is None
    assert paths.IPA_CA_CONF not in host.files
    removed = [c for c in host.commands if c[:2] == ['rm', '-rf']]
    assert len(removed) == 2
    assert ['pkidestroy', '-s', 'CA', '-i', 'pki-tomcat'] in host.commands


def test_instance_files():
    native = ca_backend.NativeBackend(FakeHost()).instance_files()
    assert paths.IPA_CA_CONF in native
    assert paths.HTTPD_IPA_CA_CONF in native
    # the package owns the directories
    assert paths.IPA_CA_CONF_DIR not in native
    assert paths.IPA_CA_STATE_DIR not in native


def test_all_log_files():
    logs = ca_backend.all_log_files()
    assert paths.IPA_CA_LOG_DIR in logs
    assert paths.VAR_LOG_PKI_DIR in logs
