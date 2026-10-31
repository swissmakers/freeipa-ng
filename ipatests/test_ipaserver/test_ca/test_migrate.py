#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""In-place conversion of a Dogtag CA (``ipaserver.ca.migrate``).

The Dogtag server is a file tree below a temporary root built from the
fixtures in ``data/migrate`` (captured read-only from the reference
oracle ``dogtag1``; secrets replaced by test values). Services,
certmonger, Kerberos and LDAP are replaced by :class:`FakeSystem` and
:class:`FakeLDAP`, which record every call and emulate the effects the
real tools have on the file tree. ``test_migrate_cscfg.py`` and
``test_migrate_ldap.py`` import the helpers of this module.
"""

import contextlib
import datetime
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import types

import pytest

from ipalib import errors as ipa_errors
from ipalib import sysrestore
from ipapython.dn import DN

from ipaserver.ca import config as config_mod
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca import migrate

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, 'data', 'migrate')

FQDN = 'dogtag1.ipa.test'
REALM = 'IPA.TEST'
DOMAIN = 'ipa.test'
BASEDN = DN('dc=ipa,dc=test')
#: test values that replace the secrets of the oracle files
PIN = 'Test.NSS.PIN.12345'
REPLICATION_SECRET = 'Test.Replication.Secret.678'

#: Red Hat values of the ipaplatform.paths constants of
#: migrate.LAYOUT_FIELDS (doc/ng/integration-plan.md 3.10)
PLATFORM_PATHS = {
    'CA_CS_CFG_PATH': '/var/lib/pki/pki-tomcat/conf/ca/CS.cfg',
    'KRA_CS_CFG_PATH': '/var/lib/pki/pki-tomcat/conf/kra/CS.cfg',
    'PKI_TOMCAT_ALIAS_DIR': '/etc/pki/pki-tomcat/alias',
    'PKI_TOMCAT_PASSWORD_CONF': '/etc/pki/pki-tomcat/password.conf',
    'PKI_TOMCAT_SERVER_XML': '/etc/pki/pki-tomcat/server.xml',
    'PKI_ACME_CONFIGSOURCES_CONF':
        '/etc/pki/pki-tomcat/acme/configsources.conf',
    'PKI_ACME_DATABASE_CONF': '/etc/pki/pki-tomcat/acme/database.conf',
    'PKI_ACME_ENGINE_CONF': '/etc/pki/pki-tomcat/acme/engine.conf',
    'PKI_ACME_ISSUER_CONF': '/etc/pki/pki-tomcat/acme/issuer.conf',
    'PKI_ACME_REALM_CONF': '/etc/pki/pki-tomcat/acme/realm.conf',
    'HTTPD_IPA_PKI_PROXY_CONF': '/etc/httpd/conf.d/ipa-pki-proxy.conf',
    'SYSTEMD_PKI_TOMCAT_SERVICE':
        '/etc/systemd/system/pki-tomcatd.target.wants/'
        'pki-tomcatd@pki-tomcat.service',
    'SYSTEMD_PKI_TOMCAT_IPA_CONF':
        '/etc/systemd/system/pki-tomcatd@pki-tomcat.service.d/ipa.conf',
    'CERTMONGER_REQUESTS_DIR': '/var/lib/certmonger/requests/',
    'CERTMONGER_CAS_DIR': '/var/lib/certmonger/cas/',
    'SYSRESTORE': '/var/lib/ipa/sysrestore',
    'STATEFILE_DIR': '/var/lib/ipa/sysupgrade',
    'PKI_CA_PUBLISH_DIR': '/var/lib/ipa/pki-ca/publish',
    'RA_AGENT_PEM': '/var/lib/ipa/ra-agent.pem',
    'RA_AGENT_KEY': '/var/lib/ipa/ra-agent.key',
    'IPA_CA_CRT': '/etc/ipa/ca.crt',
    'HTTPD_IPA_CA_CONF': '/etc/httpd/conf.d/ipa-ca.conf',
    'IPA_CA_CONF_DIR': '/etc/ipa/ca',
    'IPA_CA_CONF': '/etc/ipa/ca/ipa-ca.conf',
    'IPA_CA_STATE_DIR': '/var/lib/ipa/ca',
    'IPA_CA_TOKEN_DIR': '/var/lib/ipa/ca/alias',
    'IPA_CA_PASSWORD_CONF': '/var/lib/ipa/ca/password.conf',
    'IPA_CA_TOKEN_GENERATION': '/var/lib/ipa/ca/token.generation',
    'IPA_CA_KEYTAB': '/var/lib/ipa/ca/ipa-ca.keytab',
    'IPA_CA_CUSTODIA_KEYS': '/var/lib/ipa/ca/ipa-ca.keys',
    'IPA_CA_LOG_DIR': '/var/log/ipa-ca',
    'IPA_CA_AUDIT_LOG': '/var/log/ipa-ca/audit.log',
    'IPA_CA_RUN_DIR': '/run/ipa-ca',
    'IPA_NG_MIGRATION_DIR': '/var/lib/ipa/ng-migration',
}

#: what systemctl enable writes for pki-tomcatd@pki-tomcat
PKI_UNIT = '/usr/lib/systemd/system/pki-tomcatd@.service'

CA_NICKNAMES = ('caSigningCert cert-pki-ca', 'ocspSigningCert cert-pki-ca',
                'subsystemCert cert-pki-ca', 'auditSigningCert cert-pki-ca')
KRA_NICKNAMES = ('transportCert cert-pki-kra', 'storageCert cert-pki-kra',
                 'auditSigningCert cert-pki-kra')
LWCA_NICKNAME = ('caSigningCert cert-pki-ca '
                 '6aff87d0-0743-4dce-8e34-a0985fe8b468')


def fixture_text(name):
    """Text of ``data/migrate/<name>``."""
    with open(os.path.join(FIXTURES, name), encoding='utf-8') as f:
        return f.read()


def make_layout(root):
    """:class:`migrate.Layout` with every platform path below *root*."""
    return migrate.Layout(**{
        field: root + PLATFORM_PATHS[constant]
        for field, constant in migrate.LAYOUT_FIELDS})


def _write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(text)
    os.chmod(path, mode)


def cs_cfg_text(overrides=None, name='ca-CS.cfg'):
    """The oracle CS.cfg with ``{key: value or None}`` applied."""
    lines = fixture_text(name).splitlines()
    overrides = dict(overrides or {})
    result = []
    for line in lines:
        key = line.split('=', 1)[0]
        if key in overrides:
            value = overrides.pop(key)
            if value is not None:
                result.append('%s=%s' % (key, value))
            continue
        result.append(line)
    for key, value in sorted(overrides.items()):
        if value is not None:
            result.append('%s=%s' % (key, value))
    return '\n'.join(result) + '\n'


def proxy_text(crl_generator=True):
    """``ipa-pki-proxy.conf`` of the oracle (generator) or a clone."""
    text = fixture_text('ipa-pki-proxy.conf')
    if not crl_generator:
        text = text.replace('#RewriteRule ^/ipa/crl/MasterCRL.bin',
                            'RewriteRule ^/ipa/crl/MasterCRL.bin')
    return text


PUBLISH_DIRECTORY_KEY = \
    'ca.publish.publisher.instance.FileBaseCRLPublisher.directory'

CLONE_CRL = {
    'ca.crl.MasterCRL.enableCRLCache': 'false',
    'ca.crl.MasterCRL.enableCRLUpdates': 'false',
    'ca.listenToCloneModifications': 'false',
    'ca.certStatusUpdateInterval': '0',
}


def build_dogtag_tree(layout, kra=True, crl_generator=True, acme=True,
                      ca_overrides=None, kra_overrides=None,
                      password_text=None):
    """Write the Dogtag server files of the oracle below the layout root."""
    root = layout.ca_cs_cfg[:-len(PLATFORM_PATHS['CA_CS_CFG_PATH'])]
    overrides = dict(ca_overrides or {})
    # the CRL directory of the oracle, below the test root
    overrides.setdefault(PUBLISH_DIRECTORY_KEY, layout.publish_dir)
    if not crl_generator:
        for key, value in CLONE_CRL.items():
            overrides.setdefault(key, value)
    _write(layout.ca_cs_cfg, cs_cfg_text(overrides), 0o660)
    if kra:
        _write(layout.kra_cs_cfg,
               cs_cfg_text(kra_overrides, name='kra-CS.cfg'), 0o660)
    _write(layout.dogtag_password_conf,
           password_text if password_text is not None
           else fixture_text('password.conf'), 0o660)
    _write(layout.dogtag_server_xml, '<Server port="-1"/>\n', 0o660)
    if acme:
        _write(layout.acme_engine, fixture_text('acme-engine.conf'), 0o600)
        _write(layout.acme_issuer, fixture_text('acme-issuer.conf'), 0o600)
    for name in migrate.NSS_DB_FILES:
        _write(os.path.join(layout.dogtag_alias_dir, name),
               'dogtag %s\n' % name, 0o600)
    _write(layout.pki_proxy_conf, proxy_text(crl_generator), 0o640)
    _write(layout.pki_dropin, fixture_text('systemd/ipa.conf'))
    os.makedirs(os.path.dirname(layout.pki_wants_link), exist_ok=True)
    os.symlink(PKI_UNIT, layout.pki_wants_link)
    requests_dir = layout.certmonger_requests_dir
    os.makedirs(requests_dir, exist_ok=True)
    for name in sorted(os.listdir(os.path.join(FIXTURES, 'certmonger',
                                               'requests'))):
        text = fixture_text(os.path.join('certmonger', 'requests', name))
        lines = []
        for line in text.splitlines():
            for key in ('key_storage_location=', 'cert_storage_location='):
                if line.startswith(key + '/'):
                    line = key + root + line[len(key):]
            lines.append(line)
        if not kra and any(n in text for n in KRA_NICKNAMES):
            continue
        _write(os.path.join(requests_dir, name), '\n'.join(lines) + '\n',
               0o600)
    cas_dir = layout.certmonger_cas_dir
    for name in sorted(os.listdir(os.path.join(FIXTURES, 'certmonger',
                                               'cas'))):
        _write(os.path.join(cas_dir, name),
               fixture_text(os.path.join('certmonger', 'cas', name)), 0o600)
    _write(layout.sysrestore_state, fixture_text('sysrestore.state'), 0o644)
    os.makedirs(layout.sysupgrade_dir, exist_ok=True)
    os.makedirs(layout.publish_dir, exist_ok=True)
    os.makedirs(root + '/run', exist_ok=True)
    os.chmod(layout.publish_dir, 0o775)
    _write(layout.ra_agent_pem, 'RA certificate\n', 0o440)
    # directories the freeipa-ng RPM ships (%attr of CAD 20.4)
    for path in (layout.ca_conf_dir, layout.ca_state_dir, layout.ca_log_dir):
        os.makedirs(path, exist_ok=True)
        os.chmod(path, 0o750)


def tracking_rows(token_name=None, kra=True, layout=None):
    """Rows of the tracking table (doc/ng/integration-plan.md 3.4) the
    way cainstance/krainstance return them (start_tracking keywords)."""
    token_dir = layout.ca_token_dir if layout else '/var/lib/ipa/ca/alias'
    profiles = dict(constants.CA_TRACKING_REQS)
    profiles.update(constants.KRA_TRACKING_REQS)
    rows = []
    nicknames = CA_NICKNAMES + (KRA_NICKNAMES if kra else ())
    for nickname in nicknames:
        rows.append({
            'certpath': token_dir, 'ca': 'dogtag-ipa-ca-renew-agent',
            'nickname': nickname, 'pin': PIN, 'pre_command': 'stop_ipaca',
            'post_command': 'renew_ca_cert "%s"' % nickname,
            'profile': profiles[nickname], 'token_name': token_name,
        })
    ra_pem = layout.ra_agent_pem if layout else '/var/lib/ipa/ra-agent.pem'
    rows.append({
        'certpath': (ra_pem, ra_pem[:-4] + '.key'), 'storage': 'FILE',
        'ca': 'dogtag-ipa-ca-renew-agent', 'profile': 'caSubsystemCert',
        'pre_command': 'renew_ra_cert_pre', 'post_command': 'renew_ra_cert',
    })
    return rows


class StepFailure(RuntimeError):
    """Injected failure."""


class Killed(BaseException):
    """Simulates ipa-server-upgrade being killed (no rollback runs)."""


class FakeSystem(migrate.SystemOperations):
    """Records calls and emulates services, certmonger and the tools."""

    def __init__(self, layout):
        self.layout = layout
        self.calls = []
        # pki-tomcatd is enabled exactly when its wants link exists
        self.services = {
            'dogtag': {'running': True, 'masked': False},
            'ipa_ca': {'running': False, 'enabled': False},
            'httpd': {'running': True},
            'certmonger': {'running': True},
        }
        self.listing = migrate.TokenListing(
            dict({n: 'u,u,u' for n in CA_NICKNAMES + KRA_NICKNAMES},
                 **{constants.SERVER_CERT_NICKNAME: 'u,u,u'}),
            frozenset(CA_NICKNAMES + KRA_NICKNAMES +
                      (constants.SERVER_CERT_NICKNAME,)),
            None)
        self.fail_at = None
        self.failure = StepFailure
        self.ipa_ca_results = {}
        self.ids = (os.getuid(), os.getgid())
        self.tracking_error = None
        self.ca_status_value = 'running'
        self.renewed_on_conversion = []
        self.kem = False
        self.tracked = 0

    def _call(self, *args):
        self.calls.append(args)

    @property
    def mutating_calls(self):
        """Calls that change something."""
        readonly = {'begin_step', 'end_step', 'ipaca_ids', 'nssdb_listing',
                    'dogtag_service_state', 'tracking_requests',
                    'httpd_running', 'certmonger_running', 'ca_status',
                    'check_ra_certificate', 'restore_context'}
        return [c for c in self.calls if c[0] not in readonly]

    def call_names(self):
        """Names of the recorded calls."""
        return [c[0] for c in self.calls]

    # -- progress -----------------------------------------------------------

    def begin_step(self, number):
        self._call('begin_step', number)
        if self.fail_at == ('begin', number):
            raise self.failure('injected failure before step %d' % number)

    def end_step(self, number):
        self._call('end_step', number)
        if self.fail_at == ('end', number):
            raise self.failure('injected failure after step %d' % number)

    # -- accounts and files -------------------------------------------------

    def ipaca_ids(self):
        self._call('ipaca_ids')
        return self.ids

    def restore_context(self, path):
        self._call('restore_context', path)

    def daemon_reload(self):
        self._call('daemon_reload')

    # -- services -----------------------------------------------------------

    def dogtag_service_state(self, layout):
        self._call('dogtag_service_state')
        return dict(self.services['dogtag'],
                    enabled=os.path.islink(layout.pki_wants_link))

    def stop_dogtag(self):
        self._call('stop_dogtag')
        self.services['dogtag']['running'] = False

    def start_dogtag(self):
        self._call('start_dogtag')
        if self.services['dogtag']['masked']:
            raise StepFailure('pki-tomcatd is masked')
        self.services['dogtag']['running'] = True

    def disable_dogtag(self):
        self._call('disable_dogtag')
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.layout.pki_wants_link)

    def enable_dogtag(self):
        self._call('enable_dogtag')
        if not os.path.lexists(self.layout.pki_wants_link):
            os.symlink(PKI_UNIT, self.layout.pki_wants_link)

    def mask_dogtag(self):
        self._call('mask_dogtag')
        self.services['dogtag']['masked'] = True

    def unmask_dogtag(self):
        self._call('unmask_dogtag')
        self.services['dogtag']['masked'] = False

    def enable_ipa_ca(self):
        self._call('enable_ipa_ca')
        self.services['ipa_ca']['enabled'] = True

    def disable_ipa_ca(self):
        self._call('disable_ipa_ca')
        self.services['ipa_ca']['enabled'] = False

    def start_ipa_ca(self):
        self._call('start_ipa_ca')
        self.services['ipa_ca']['running'] = True

    def stop_ipa_ca(self):
        self._call('stop_ipa_ca')
        self.services['ipa_ca']['running'] = False

    def httpd_running(self):
        self._call('httpd_running')
        return self.services['httpd']['running']

    def restart_httpd(self):
        self._call('restart_httpd')
        self.services['httpd']['running'] = True

    # -- certmonger ---------------------------------------------------------

    def certmonger_running(self):
        self._call('certmonger_running')
        return self.services['certmonger']['running']

    def start_certmonger(self):
        self._call('start_certmonger')
        self.services['certmonger']['running'] = True

    def stop_certmonger(self):
        self._call('stop_certmonger')
        self.services['certmonger']['running'] = False

    def _request_files(self):
        directory = self.layout.certmonger_requests_dir
        for name in sorted(os.listdir(directory)):
            path = os.path.join(directory, name)
            with open(path, encoding='utf-8') as f:
                yield path, migrate.parse_certmonger_file(f.read())

    def stop_tracking(self, request_id):
        self._call('stop_tracking', request_id)
        assert self.services['certmonger']['running']
        for path, values in list(self._request_files()):
            if values.get('id') == request_id:
                os.unlink(path)

    def ensure_tracking(self, request):
        self._call('ensure_tracking', request.get('nickname') or
                   request['certpath'][0])
        if request.get('storage') == 'FILE':
            location = request['certpath'][0]
            for _path, values in self._request_files():
                if values.get('cert_storage_location') == location:
                    return False
        self.tracked += 1
        name = 'ng-%02d' % self.tracked
        _write(os.path.join(self.layout.certmonger_requests_dir, name),
               'id=%s\ncert_storage_location=%s\ncert_nickname=%s\n'
               'ca_name=%s\n' % (name, request['certpath']
                                 if isinstance(request['certpath'], str)
                                 else request['certpath'][0],
                                 request.get('nickname', ''),
                                 request.get('ca')), 0o600)
        return True

    def configure_renewal_helpers(self):
        self._call('configure_renewal_helpers')
        directory = self.layout.certmonger_cas_dir
        for name in sorted(os.listdir(directory)):
            path = os.path.join(directory, name)
            with open(path, encoding='utf-8') as f:
                text = f.read()
            if 'dogtag-ipa-ca-renew-agent-submit' in text:
                _write(path, text.replace(
                    'dogtag-ipa-ca-renew-agent-submit',
                    'ipa-ca-renew-agent-submit'), 0o600)

    def tracking_requests(self, token_name, kra):
        self._call('tracking_requests', token_name, kra)
        if self.tracking_error:
            raise self.tracking_error
        return tracking_rows(token_name, kra, self.layout)

    # -- httpd --------------------------------------------------------------

    def configure_httpd(self, fqdn, crl_generator):
        self._call('configure_httpd', fqdn, crl_generator)
        _write(self.layout.httpd_ipa_ca_conf,
               '# VERSION 1 - DO NOT REMOVE THIS LINE\n# %s\n'
               % ('generator' if crl_generator else 'redirect'), 0o640)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.layout.pki_proxy_conf)

    def unconfigure_httpd(self):
        self._call('unconfigure_httpd')
        for path in (self.layout.httpd_ipa_ca_conf,
                     self.layout.pki_proxy_conf):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)

    def setup_publish_dir(self, path):
        self._call('setup_publish_dir', path)
        os.chmod(path, 0o770)

    # -- Kerberos and Custodia ----------------------------------------------

    def add_principal(self, principal):
        self._call('add_principal', principal)

    def create_keytab(self, path, principal):
        self._call('create_keytab', path, principal)
        _write(path, 'keytab of %s\n' % principal, 0o600)

    def generate_kem_keys(self, path):
        self._call('generate_kem_keys', path)
        _write(path, '[{"kty": "RSA"}]\n', 0o600)
        self.kem = True

    def remove_kem_keys(self, path):
        self._call('remove_kem_keys', path)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        self.kem = False

    # -- NSS ----------------------------------------------------------------

    def nssdb_listing(self, dbdir, passwords, token_name=None):
        self._call('nssdb_listing', dbdir, token_name)
        assert passwords.get('internal') == PIN
        return self.listing

    def nssdb_delete(self, dbdir, passwords, nickname):
        self._call('nssdb_delete', dbdir, nickname)
        assert dbdir == self.layout.ca_token_dir

    def set_trust(self, dbdir, password_file, nickname):
        self._call('set_trust', dbdir, nickname)
        assert dbdir == self.layout.ca_token_dir

    # -- native CA ----------------------------------------------------------

    def run_ipa_ca(self, args):
        self._call('run_ipa_ca', tuple(args))
        default = {
            'status': (0, json.dumps({'healthy': True}), ''),
            'timezone-check': (0, json.dumps({'ok': True}), ''),
            'crl-generate': (0, 'CRL number: 9', ''),
        }
        return self.ipa_ca_results.get(args[0], default.get(args[0]))

    def ca_status(self, fqdn):
        self._call('ca_status', fqdn)
        return self.ca_status_value

    def renew_expired_system_certs(self):
        self._call('renew_expired_system_certs')
        return list(self.renewed_on_conversion)

    def check_ra_certificate(self, api, ra_pem):
        self._call('check_ra_certificate', ra_pem)


class FakeLDAP:
    """In-memory :class:`migrate.LDAPOperations`."""

    def __init__(self, fqdn=FQDN, kra=True, rsn=3, hsm_config=None,
                 acme_enabled=True, peers=(), timezone='UTC'):
        self.fqdn = fqdn
        self.ca_flags = {fqdn: {'startorder 50', 'carenewalmaster',
                                'enabledservice'}}
        for peer in peers:
            self.ca_flags[peer] = {'enabledservice'}
        self.kra_flags = {fqdn: {'startorder 51', 'enabledservice'}} \
            if kra else {}
        self.rsn = rsn
        self.hsm_config = hsm_config
        self.acme_enabled = acme_enabled
        self.timezone = timezone
        self.principal_entry = False
        self.autobind = False
        self.custodia_container = False
        self.crl_master = False
        self.calls = []
        self.unreachable = None

    principal = 'ipa-ca/%s@%s' % (FQDN, REALM)

    def _call(self, *args):
        self.calls.append(args)

    @property
    def writes(self):
        """Mutating calls."""
        return [c for c in self.calls if c[0] not in (
            'facts', 'detect_timezone', 'principal_exists',
            'autobind_exists')]

    def facts(self):
        self._call('facts')
        if self.unreachable:
            raise self.unreachable
        return migrate.LDAPFacts(
            self.rsn, self.hsm_config, self.acme_enabled,
            {k: frozenset(v) for k, v in self.ca_flags.items()},
            {k: frozenset(v) for k, v in self.kra_flags.items()},
            ['59c87fd5-a119-4cf7-bbba-6bda611c9f59',
             '6aff87d0-0743-4dce-8e34-a0985fe8b468'])

    def detect_timezone(self, host_zone):
        self._call('detect_timezone', host_zone)
        if isinstance(self.timezone, Exception):
            raise self.timezone
        if self.timezone == 'host':
            return host_zone
        return self.timezone

    def principal_exists(self):
        self._call('principal_exists')
        return self.principal_entry

    def autobind_exists(self):
        self._call('autobind_exists')
        return self.autobind

    def move_principal(self, principal):
        self._call('move_principal', principal)
        self.principal_entry = True

    def delete_principal(self):
        self._call('delete_principal')
        self.principal_entry = False

    def ensure_custodia_container(self):
        self._call('ensure_custodia_container')
        self.custodia_container = True

    def configure_autobind(self, uid, gid):
        self._call('configure_autobind', uid, gid)
        self.autobind = True

    def delete_autobind(self):
        self._call('delete_autobind')
        self.autobind = False

    def install_acis(self):
        self._call('install_acis')

    def add_ca_server_member(self):
        self._call('add_ca_server_member')

    def create_indexes(self):
        self._call('create_indexes')

    def mark_ng(self, services):
        self._call('mark_ng', tuple(services))
        for service in services:
            flags = self.ca_flags if service == 'CA' else self.kra_flags
            flags[self.fqdn].add('ngca')

    def unmark_ng(self, services):
        self._call('unmark_ng', tuple(services))
        for service in services:
            flags = self.ca_flags if service == 'CA' else self.kra_flags
            flags[self.fqdn].discard('ngca')

    def set_crl_generation_master(self, enabled):
        self._call('set_crl_generation_master', enabled)
        self.crl_master = enabled


class FakeBackend:
    """``api.Backend.ldap2`` stand-in."""

    def __init__(self):
        self.connected = True

    def isconnected(self):
        return self.connected

    def connect(self):
        self.connected = True


def make_api(ra_plugin='dogtag'):
    """Minimal ``ipalib.api`` stand-in."""
    env = types.SimpleNamespace(host=FQDN, realm=REALM, domain=DOMAIN,
                                basedn=BASEDN, ra_plugin=ra_plugin)
    return types.SimpleNamespace(
        env=env, Backend=types.SimpleNamespace(ldap2=FakeBackend()))


class MigrationEnv:
    """A Dogtag server below a temporary root with fakes installed."""

    def __init__(self, root, monkeypatch, **tree):
        self.root = root
        self.layout = make_layout(root)
        ldap_options = {k: tree.pop(k) for k in
                        ('rsn', 'hsm_config', 'acme_enabled', 'peers',
                         'timezone') if k in tree}
        build_dogtag_tree(self.layout, **tree)
        self.ops = FakeSystem(self.layout)
        self.ldap = FakeLDAP(kra=tree.get('kra', True), **ldap_options)
        self.api = make_api()
        self.host_zone = 'UTC'
        monkeypatch.setattr(migrate, 'current_layout', lambda: self.layout)
        monkeypatch.setattr(migrate, 'system_operations', lambda: self.ops)
        monkeypatch.setattr(migrate, 'ldap_operations',
                            self._ldap_operations)
        monkeypatch.setattr(migrate, 'host_timezone', lambda: self.host_zone)
        # the restored drop-in stays byte-identical (see
        # test_rollback_strips_removed_programs)
        monkeypatch.setattr(migrate, 'REMOVED_4X_PROGRAMS', ())

    def _ldap_operations(self, conn, basedn, realm, fqdn):
        assert conn is self.api.Backend.ldap2
        assert (DN(basedn), realm, fqdn) == (BASEDN, REALM, FQDN)
        return self.ldap

    @property
    def fstore(self):
        return sysrestore.FileStore(self.layout.sysrestore_dir)

    @property
    def sstore(self):
        return sysrestore.StateFile(self.layout.sysrestore_dir)

    def sysrestore_modules(self):
        """Parsed sysrestore modules."""
        return sysrestore.StateFile(self.layout.sysrestore_dir).modules

    def sysupgrade(self, key):
        store = sysrestore.StateFile(self.layout.sysupgrade_dir,
                                     'sysupgrade.state')
        return store.get_state('ng_ca', key)

    def convert(self, timezone=None, dry_run=False):
        return migrate.convert(self.api, self.fstore, self.sstore,
                               timezone=timezone, dry_run=dry_run)

    def snapshot(self):
        """Everything observable except the conversion backups."""
        tree = {}
        skip = self.layout.migration_dir
        for top, dirs, files in os.walk(self.root):
            dirs[:] = [d for d in dirs
                       if os.path.join(top, d) != skip]
            for name in dirs + files:
                path = os.path.join(top, name)
                if '.failed-' in name:
                    continue
                relative = os.path.relpath(path, self.root)
                info = os.lstat(path)
                if stat.S_ISLNK(info.st_mode):
                    tree[relative] = ('link', os.readlink(path))
                elif stat.S_ISDIR(info.st_mode):
                    tree[relative] = ('dir', stat.S_IMODE(info.st_mode))
                elif path == self.layout.sysrestore_state:
                    tree[relative] = ('sysrestore', json.dumps(
                        self.sysrestore_modules(), sort_keys=True))
                else:
                    with open(path, 'rb') as f:
                        digest = hashlib.sha256(f.read()).hexdigest()
                    tree[relative] = ('file', stat.S_IMODE(info.st_mode),
                                      digest)
        return {
            'files': tree,
            'services': json.loads(json.dumps(self.ops.services)),
            'ca_flags': {k: sorted(v) for k, v in
                         self.ldap.ca_flags.items()},
            'kra_flags': {k: sorted(v) for k, v in
                          self.ldap.kra_flags.items()},
            'principal': self.ldap.principal_entry,
            'autobind': self.ldap.autobind,
            'kem': self.ops.kem,
        }


@pytest.fixture
def env(tmp_path, monkeypatch):
    """A converted-to-be Dogtag CA+KRA server (CRL generator, ACME)."""
    monkeypatch.delenv('TZ', raising=False)
    return MigrationEnv(str(tmp_path), monkeypatch)


@pytest.fixture
def env_factory(tmp_path, monkeypatch):
    """``make(**tree)`` builds a :class:`MigrationEnv` with options."""
    monkeypatch.delenv('TZ', raising=False)
    counter = []

    def make(**tree):
        counter.append(None)
        root = str(tmp_path / ('root%d' % len(counter)))
        os.makedirs(root)
        return MigrationEnv(root, monkeypatch, **tree)
    return make


def codes(findings, severity=None):
    """Finding codes (optionally of one severity)."""
    return [f.code for f in findings
            if severity is None or f.severity == severity]


# ---------------------------------------------------------------------------
# detect()
# ---------------------------------------------------------------------------

class TestDetect:
    def test_no_dogtag(self, tmp_path, monkeypatch):
        layout = make_layout(str(tmp_path))
        monkeypatch.setattr(migrate, 'current_layout', lambda: layout)
        assert migrate.detect() is None
        assert migrate.dogtag_ca_pending() is False

    def test_snapshot(self, env):
        state = migrate.detect()
        assert state is not None
        assert migrate.dogtag_ca_pending() is True
        assert state.kra_installed
        assert state.token_name is None
        assert state.password_entries == ['internal', 'replicationdb']
        assert state.token_passwords() == {'internal': PIN}
        assert state.acme_deployed
        assert state.acme_engine['baseURL'] == 'https://%s/acme' % FQDN
        assert state.crl_role() == (True, None)
        assert len(state.requests) == 12
        nicknames = sorted(r['cert_nickname'] for r in
                           state.dogtag_requests)
        assert nicknames == sorted(CA_NICKNAMES + KRA_NICKNAMES +
                                   (constants.SERVER_CERT_NICKNAME,))
        assert 'pki-tomcatd' in state.sysrestore_modules
        assert state.sysrestore_modules['pki_hsm'] == {
            'enabled': False, 'token_name': 'internal'}
        assert state.service == {'running': True, 'enabled': True,
                                 'masked': False}
        os.unlink(env.layout.pki_wants_link)
        assert migrate.detect().service['enabled'] is False

    def test_requests_carry_no_pins(self, env):
        state = migrate.detect()
        for request in state.requests:
            assert 'key_pin' not in request
            assert PIN not in json.dumps(request)
        assert PIN not in repr(state)
        assert REPLICATION_SECRET not in repr(state)

    def test_not_configured_without_sysrestore(self, env):
        store = sysrestore.StateFile(env.layout.sysrestore_dir)
        store.delete_state('pki-tomcatd', 'installed')
        assert migrate.detect() is None

    def test_converted_flag(self, env):
        store = sysrestore.StateFile(env.layout.sysupgrade_dir,
                                     'sysupgrade.state')
        store.backup_state('ng_ca', 'dogtag_converted', True)
        assert migrate.detect() is None
        assert migrate.dogtag_ca_pending() is False

    def test_unreadable_files_become_findings(self, env):
        os.unlink(env.layout.dogtag_password_conf)
        state = migrate.detect()
        assert codes(state.load_findings) == ['NGMIG-008']
        assert state.token.error


# ---------------------------------------------------------------------------
# preflight() and plan()
# ---------------------------------------------------------------------------

class TestPreflight:
    def test_oracle_has_no_blocking_finding(self, env):
        findings = migrate.preflight(env.api, migrate.detect())
        assert codes(findings, 'error') == []
        warnings = codes(findings, 'warning')
        assert 'NGMIG-104' in warnings          # ACME enabled
        assert 'NGMIG-102' not in warnings      # no Dogtag peers
        info = codes(findings, 'info')
        for code in ('NGMIG-201', 'NGMIG-202', 'NGMIG-203', 'NGMIG-204',
                     'NGMIG-205', 'NGMIG-207', 'NGMIG-208', 'NGMIG-209'):
            assert code in info
        # nothing was changed
        assert env.ops.mutating_calls == []
        assert env.ldap.writes == []

    def test_acme_warning_names_deny_self(self, env, monkeypatch):
        """T4-F2: Dogtag validated http-01 against its own addresses; the
        native default refuses them, the warning says how to allow it."""
        def acme_warning():
            findings = migrate.preflight(env.api, migrate.detect())
            return [f.message for f in findings
                    if f.code == 'NGMIG-104'][0]
        option = config_mod.SCHEMA['acme']['validation_deny_self']
        message = acme_warning()
        if config_mod.parse_bool(option.default):
            assert 'validation_allow_networks' in message
        else:
            assert 'validation_allow_networks' not in message
        monkeypatch.setitem(config_mod.SCHEMA['acme'],
                            'validation_deny_self',
                            config_mod.Option(config_mod.parse_bool, 'true'))
        assert 'validation_allow_networks' in acme_warning()
        monkeypatch.setitem(config_mod.SCHEMA['acme'],
                            'validation_deny_self',
                            config_mod.Option(config_mod.parse_bool, 'false'))
        assert 'validation_allow_networks' not in acme_warning()

    def test_findings_are_sorted(self, env):
        env.ldap.rsn = None
        findings = migrate.preflight(env.api, migrate.detect())
        order = [f.severity for f in findings]
        assert order == sorted(order, key=['error', 'warning',
                                           'info'].index)

    def test_sequential_serials(self, env):
        env.ldap.rsn = None
        findings = migrate.preflight(env.api, migrate.detect())
        assert 'NGMIG-101' in codes(findings, 'warning')
        assert 'NGMIG-201' not in codes(findings)

    def test_dogtag_peers(self, env):
        env.ldap.ca_flags['dogtag2.ipa.test'] = {'enabledservice'}
        env.ldap.ca_flags['ng1.ipa.test'] = {'enabledservice', 'ngca'}
        findings = migrate.preflight(env.api, migrate.detect())
        peers = [f for f in findings if f.code == 'NGMIG-102']
        assert len(peers) == 1
        assert 'dogtag2.ipa.test' in peers[0].message
        assert 'ng1.ipa.test' not in peers[0].message
        assert 'ipa-ca-install' in peers[0].message

    @pytest.mark.parametrize('nickname', CA_NICKNAMES + KRA_NICKNAMES)
    def test_missing_key(self, env, nickname):
        listing = env.ops.listing
        env.ops.listing = migrate.TokenListing(
            listing.certs, listing.keys - {nickname}, None)
        findings = migrate.preflight(env.api, migrate.detect())
        errors_ = [f for f in findings if f.blocking]
        assert codes(errors_) == ['NGMIG-003']
        assert nickname in errors_[0].message

    def test_missing_certificate(self, env):
        certs = dict(env.ops.listing.certs)
        del certs['caSigningCert cert-pki-ca']
        env.ops.listing = migrate.TokenListing(certs, env.ops.listing.keys,
                                               None)
        findings = migrate.preflight(env.api, migrate.detect())
        assert codes(findings, 'error') == ['NGMIG-003']

    def test_unreadable_token(self, env):
        env.ops.listing = migrate.TokenListing({}, frozenset(),
                                               'certutil failed')
        findings = migrate.preflight(env.api, migrate.detect())
        assert codes(findings, 'error') == ['NGMIG-011']

    @pytest.mark.parametrize('overrides,proxy_generator', [
        ({'ca.crl.MasterCRL.enableCRLUpdates': 'false'}, True),
        ({'ca.listenToCloneModifications': 'false'}, True),
        ({'ca.certStatusUpdateInterval': '0'}, True),
        ({'ca.crl.MasterCRL.enableCRLCache': None}, True),
        ({}, False),
    ])
    def test_inconsistent_crl_configuration(self, env, overrides,
                                            proxy_generator):
        _write(env.layout.ca_cs_cfg, cs_cfg_text(overrides))
        _write(env.layout.pki_proxy_conf, proxy_text(proxy_generator))
        findings = migrate.preflight(env.api, migrate.detect())
        assert codes(findings, 'error') == ['NGMIG-005']

    def test_missing_proxy_file_is_inconsistent(self, env):
        os.unlink(env.layout.pki_proxy_conf)
        findings = migrate.preflight(env.api, migrate.detect())
        assert codes(findings, 'error') == ['NGMIG-005']

    def test_crl_clone(self, env_factory):
        env = env_factory(crl_generator=False)
        findings = migrate.preflight(env.api, migrate.detect())
        assert codes(findings, 'error') == []
        role = [f for f in findings if f.code == 'NGMIG-202'][0]
        assert 'does not generate' in role.message

    @pytest.mark.parametrize('value', ['false', None])
    def test_kra_ephemeral_requests(self, env_factory, value):
        env = env_factory(kra_overrides={'kra.ephemeralRequests': value})
        findings = migrate.preflight(env.api, migrate.detect())
        assert codes(findings, 'error') == ['NGMIG-006']

    def test_timezone_mismatch(self, env):
        env.ldap.timezone = 'Europe/Zurich'
        findings = migrate.preflight(env.api, migrate.detect())
        errors_ = [f for f in findings if f.blocking]
        assert codes(errors_) == ['NGMIG-007']
        assert '--dogtag-timezone=Europe/Zurich' in errors_[0].message

    def test_timezone_mismatch_explicit_zone(self, env):
        env.ldap.timezone = 'Europe/Zurich'
        findings = migrate.preflight(env.api, migrate.detect(),
                                     timezone='Europe/Zurich')
        assert codes(findings, 'error') == []
        detected = [f for f in findings if f.code == 'NGMIG-203'][0]
        assert 'Europe/Zurich (explicit)' in detected.message

    def test_explicit_zone_contradicting_data(self, env):
        env.ldap.timezone = 'UTC'
        findings = migrate.preflight(env.api, migrate.detect(),
                                     timezone='America/New_York')
        assert codes(findings, 'error') == []
        assert 'NGMIG-107' in codes(findings, 'warning')

    def test_invalid_explicit_zone(self, env):
        findings = migrate.preflight(env.api, migrate.detect(),
                                     timezone='Mars/Olympus')
        assert codes(findings, 'error') == ['NGMIG-007']

    def test_ambiguous_dates(self, env):
        env.ldap.timezone = errors.ConfigError('offsets [0, 3600] s')
        findings = migrate.preflight(env.api, migrate.detect())
        assert codes(findings, 'error') == ['NGMIG-007']

    def test_no_records_uses_host_zone(self, env):
        env.ldap.timezone = None
        env.host_zone = 'Europe/Zurich'
        conversion_plan = migrate.plan(env.api, migrate.detect())
        assert not conversion_plan.blocked
        values = conversion_plan.config_values
        assert values['global']['dogtag_timezone'] == 'Europe/Zurich'

    def test_unnamed_host_zone_without_records(self, env):
        env.ldap.timezone = None
        env.host_zone = None
        findings = migrate.preflight(env.api, migrate.detect())
        assert codes(findings, 'error') == ['NGMIG-007']

    def test_directory_server_unreachable(self, env):
        env.ldap.unreachable = ipa_errors.NetworkError(
            uri='ldapi://', error='connection refused')
        findings = migrate.preflight(env.api, migrate.detect())
        assert codes(findings, 'error') == ['NGMIG-001']

    def test_missing_ipaca_account(self, env):
        env.ops.ids = (None, None)
        findings = migrate.preflight(env.api, migrate.detect())
        assert codes(findings, 'error') == ['NGMIG-010']

    def test_missing_role_entry(self, env):
        del env.ldap.ca_flags[FQDN]
        findings = migrate.preflight(env.api, migrate.detect())
        assert codes(findings, 'error') == ['NGMIG-012']

    def test_missing_kra_role_entry(self, env):
        env.ldap.kra_flags.clear()
        conversion_plan = migrate.plan(env.api, migrate.detect())
        assert 'NGMIG-110' in codes(conversion_plan.findings, 'warning')
        assert not conversion_plan.blocked

    def test_tracking_table_failure(self, env):
        env.ops.tracking_error = AttributeError('no ca_tracking_requests')
        findings = migrate.preflight(env.api, migrate.detect())
        assert codes(findings, 'error') == ['NGMIG-013']

    def test_ra_plugin(self, env):
        env.api.env.ra_plugin = 'none'
        findings = migrate.preflight(env.api, migrate.detect())
        assert 'NGMIG-111' in codes(findings, 'warning')

    def test_hsm_without_pin(self, env):
        _write(env.layout.ca_cs_cfg, cs_cfg_text(
            {'ca.signing.tokenname': 'softhsm_token'}))
        findings = migrate.preflight(env.api, migrate.detect())
        assert codes(findings, 'error') == ['NGMIG-008']

    def test_hsm_without_configuration(self, env):
        _write(env.layout.ca_cs_cfg, cs_cfg_text(
            {'ca.signing.tokenname': 'softhsm_token'}))
        _write(env.layout.dogtag_password_conf,
               'internal=%s\nhardware-softhsm_token=Test.HSM.PIN\n' % PIN)
        findings = migrate.preflight(env.api, migrate.detect())
        assert codes(findings, 'error') == ['NGMIG-004']
        assert 'NGMIG-112' in codes(findings, 'warning')

    def test_hsm_listing_uses_the_token(self, env):
        _write(env.layout.ca_cs_cfg, cs_cfg_text(
            {'ca.signing.tokenname': 'softhsm_token'}))
        _write(env.layout.dogtag_password_conf,
               'internal=%s\nhardware-softhsm_token=Test.HSM.PIN\n' % PIN)
        env.ldap.hsm_config = 'softhsm_token;/usr/lib64/pkcs11/libsofthsm2.so'
        conversion_plan = migrate.plan(env.api, migrate.detect())
        assert not conversion_plan.blocked
        assert ('nssdb_listing', env.layout.dogtag_alias_dir,
                'softhsm_token') in env.ops.calls
        assert conversion_plan.config_values['token'] == {
            'type': 'pkcs11', 'module': '/usr/lib64/pkcs11/libsofthsm2.so',
            'token_name': 'softhsm_token'}

    def test_leftover_files(self, env):
        _write(env.layout.ca_conf, '[global]\n')
        findings = migrate.preflight(env.api, migrate.detect())
        assert 'NGMIG-113' in codes(findings, 'warning')


class TestPlan:
    def test_plan_lists_every_step(self, env):
        conversion_plan = migrate.plan(env.api, migrate.detect())
        assert [s[0] for s in conversion_plan.steps] == list(range(1, 11))
        assert not conversion_plan.blocked
        assert len(conversion_plan.untrack) == 8
        assert len(conversion_plan.track) == 8
        text = conversion_plan.render()
        for _number, title in migrate.STEPS:
            assert title in text
        assert 'crlGenerationMaster' in text
        assert 'nothing is written into o=ipaca' in text
        assert '[global] dogtag_timezone = UTC' in text
        assert PIN not in text
        assert REPLICATION_SECRET not in text

    def test_blocked_plan(self, env):
        env.ops.ids = (None, None)
        conversion_plan = migrate.plan(env.api, migrate.detect())
        assert conversion_plan.blocked
        assert conversion_plan.config_values is None
        assert 'blocked' in conversion_plan.render()


# ---------------------------------------------------------------------------
# convert()
# ---------------------------------------------------------------------------

class TestConvert:
    def test_without_dogtag(self, tmp_path, monkeypatch):
        layout = make_layout(str(tmp_path))
        monkeypatch.setattr(migrate, 'current_layout', lambda: layout)
        api = make_api()
        assert migrate.convert(api, None, None) is None

    def test_dry_run_changes_nothing(self, env):
        before = env.snapshot()
        result = env.convert(dry_run=True)
        assert result.backup_dir is None
        assert 'conversion plan' in result.report
        assert [s[0] for s in result.steps] == list(range(1, 11))
        assert env.snapshot() == before
        assert env.ops.mutating_calls == []
        assert env.ldap.writes == []
        assert not os.path.exists(env.layout.migration_dir)

    def test_blocked_conversion_changes_nothing(self, env):
        env.ldap.timezone = 'Asia/Tokyo'
        before = env.snapshot()
        with pytest.raises(migrate.ConversionError) as excinfo:
            env.convert()
        assert codes(excinfo.value.findings) == ['NGMIG-007']
        assert 'blocked' in excinfo.value.report
        assert env.snapshot() == before
        assert env.ops.mutating_calls == []

    @staticmethod
    def _removed_program(env, monkeypatch):
        """Let the drop-in of *env* run a removed 4.x program (T4-F5: the
        RPM upgrade deleted ipa-pki-wait-running before the conversion)."""
        program = os.path.join(env.root, 'libexec', 'ipa-pki-wait-running')
        monkeypatch.setattr(migrate, 'REMOVED_4X_PROGRAMS', (program,))
        with open(env.layout.pki_dropin, 'w') as f:
            f.write('[Service]\nEnvironment=LC_ALL=C.UTF-8\n'
                    'ExecStartPost=%s\nTimeoutStartSec=90\n' % program)
        return program

    def test_blocked_conversion_repairs_dropin(self, env, monkeypatch):
        """T4-F5: a conversion blocked by the preflight leaves a Dogtag CA
        that still starts; the drop-in is the only change and the plan
        says so."""
        program = self._removed_program(env, monkeypatch)
        env.ldap.timezone = 'Asia/Tokyo'
        before = env.snapshot()
        with pytest.raises(migrate.ConversionError) as excinfo:
            env.convert()
        assert codes(excinfo.value.findings) == ['NGMIG-007']
        report = excinfo.value.report
        assert migrate.NGMIG_DROPIN_REPAIRED in report
        assert 'nothing was changed except the pki-tomcatd drop-in' in report
        with open(env.layout.pki_dropin) as f:
            text = f.read()
        assert program not in text
        assert text == ('[Service]\nEnvironment=LC_ALL=C.UTF-8\n'
                        'TimeoutStartSec=90\n')
        assert env.ops.mutating_calls == [('daemon_reload',)]
        after = env.snapshot()
        relative = os.path.relpath(env.layout.pki_dropin, env.root)
        changed = {k for k in set(before['files']) | set(after['files'])
                   if before['files'].get(k) != after['files'].get(k)}
        assert changed == {relative}
        before['files'].pop(relative)
        after['files'].pop(relative)
        assert after == before
        # idempotent: the next attempt changes nothing
        with pytest.raises(migrate.ConversionError) as excinfo:
            env.convert()
        assert migrate.NGMIG_DROPIN_REPAIRED not in excinfo.value.report
        assert env.ops.mutating_calls == [('daemon_reload',)]

    def test_dry_run_repairs_dropin(self, env, monkeypatch):
        program = self._removed_program(env, monkeypatch)
        result = env.convert(dry_run=True)
        assert 'NGMIG-210' in result.report
        with open(env.layout.pki_dropin) as f:
            assert program not in f.read()
        assert env.ops.mutating_calls == [('daemon_reload',)]
        assert not os.path.exists(env.layout.migration_dir)

    def test_repair_keeps_existing_program(self, env, monkeypatch):
        program = self._removed_program(env, monkeypatch)
        os.makedirs(os.path.dirname(program))
        with open(program, 'w') as f:
            f.write('#!/bin/sh\n')
        assert migrate.repair_dogtag_dropin(env.ops) is False
        with open(env.layout.pki_dropin) as f:
            assert program in f.read()
        assert env.ops.mutating_calls == []

    def test_repair_skips_converted_server(self, env, monkeypatch):
        program = self._removed_program(env, monkeypatch)
        store = sysrestore.StateFile(env.layout.sysupgrade_dir,
                                     'sysupgrade.state')
        store.backup_state('ng_ca', 'dogtag_converted', True)
        assert migrate.repair_dogtag_dropin(env.ops) is False
        with open(env.layout.pki_dropin) as f:
            assert program in f.read()
        os.unlink(env.layout.pki_dropin)
        store.delete_state('ng_ca', 'dogtag_converted')
        assert migrate.repair_dogtag_dropin(env.ops) is False

    def test_plan_is_not_logged_to_the_console(self, env, caplog):
        """T4-F6: the callers print the plan on stdout; at info level the
        console handler of ipa-server-upgrade printed it a second time on
        stderr. The log file (debug) keeps it."""
        caplog.set_level('DEBUG', logger=migrate.logger.name)
        result = env.convert(dry_run=True)
        plan_lines = set(result.report.splitlines()) - {''}
        records = [r for r in caplog.records
                   if r.name == migrate.logger.name
                   and r.getMessage() in plan_lines]
        assert records
        assert {r.levelname for r in records} == {'DEBUG'}

    def test_conversion(self, env):
        dogtag_files = {
            p: open(p, 'rb').read() for p in (
                env.layout.ca_cs_cfg, env.layout.kra_cs_cfg,
                env.layout.dogtag_password_conf,
                os.path.join(env.layout.dogtag_alias_dir, 'cert9.db'))}
        result = env.convert()
        layout = env.layout
        # step order
        names = env.ops.call_names() + [c[0] for c in env.ldap.calls]
        assert 'stop_dogtag' in names
        sequence = [c[0] for c in env.ops.calls
                    if c[0] in ('begin_step', 'end_step')]
        assert sequence == [x for n in range(2, 10)
                            for x in ('begin_step', 'end_step')]
        steps = [c[1] for c in env.ops.calls if c[0] == 'begin_step']
        assert steps == list(range(2, 10))
        self._assert_ordered(env)
        # Dogtag files untouched
        for path, data in dogtag_files.items():
            with open(path, 'rb') as f:
                assert f.read() == data
        # backup
        backup = result.backup_dir
        assert os.path.dirname(backup) == layout.migration_dir
        assert stat.S_IMODE(os.stat(backup).st_mode) == 0o700
        manifest = json.load(open(os.path.join(backup, 'conversion.json')))
        assert manifest['committed'] is True
        assert manifest['steps_done'] == list(range(2, 10))
        for path in (layout.ca_cs_cfg, layout.kra_cs_cfg,
                     layout.dogtag_password_conf, layout.pki_proxy_conf,
                     layout.sysrestore_state, layout.acme_engine,
                     layout.pki_dropin, layout.dogtag_server_xml):
            assert os.path.isfile(os.path.join(
                backup, manifest['backup'][path]))
        assert sorted(manifest['dirs'][layout.dogtag_alias_dir]['files']) \
            == sorted(migrate.NSS_DB_FILES)
        assert len(manifest['dirs'][layout.certmonger_requests_dir]
                   ['files']) == 12
        for name in ('plan.txt', 'report.txt'):
            with open(os.path.join(backup, name)) as f:
                text = f.read()
            assert PIN not in text and REPLICATION_SECRET not in text
        with open(os.path.join(backup, 'conversion.json')) as f:
            assert PIN not in f.read()
        # token
        for name in migrate.NSS_DB_FILES:
            path = os.path.join(layout.ca_token_dir, name)
            assert open(path).read() == 'dogtag %s\n' % name
            assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        with open(layout.ca_password_conf) as f:
            assert f.read() == 'internal=%s\n' % PIN
        assert ('nssdb_delete', layout.ca_token_dir,
                constants.SERVER_CERT_NICKNAME) in env.ops.calls
        trusted = sorted(c[2] for c in env.ops.calls if c[0] == 'set_trust')
        assert trusted == sorted(CA_NICKNAMES + KRA_NICKNAMES)
        assert os.path.exists(layout.ca_token_generation)
        # configuration
        config = config_mod.load_config(layout.ca_conf, default_conf=None)
        assert config.general.host == FQDN
        assert config.timezone is datetime.timezone.utc
        assert config.paths.token_dir == layout.ca_token_dir
        assert stat.S_IMODE(os.stat(layout.ca_conf).st_mode) == 0o640
        # LDAP: identity and markers, no o=ipaca write
        assert env.ldap.principal_entry and env.ldap.autobind
        assert 'ngca' in env.ldap.ca_flags[FQDN]
        assert 'ngca' in env.ldap.kra_flags[FQDN]
        assert env.ldap.crl_master is True
        assert ('run_ipa_ca', ('crl-generate', '--takeover')) in \
            env.ops.calls
        assert os.path.exists(layout.ca_keytab)
        assert os.path.exists(layout.ca_custodia_keys)
        # httpd
        assert os.path.exists(layout.httpd_ipa_ca_conf)
        assert not os.path.exists(layout.pki_proxy_conf)
        assert ('configure_httpd', FQDN, True) in env.ops.calls
        # services
        assert env.ops.services['dogtag'] == {'running': False,
                                              'masked': True}
        # ipactl starts ipa-ca from cn=masters, as after a fresh install
        assert env.ops.services['ipa_ca'] == {'running': True,
                                              'enabled': False}
        assert not os.path.lexists(layout.pki_wants_link)
        assert not os.path.exists(layout.pki_dropin)
        # sysrestore (C-P1-9)
        modules = env.sysrestore_modules()
        assert 'pki-tomcatd' not in modules
        assert 'pki_hsm' not in modules
        assert modules['ipa-ca']['installed'] is True
        assert modules['ipa-ca']['enabled'] is True
        assert modules['ipa-ca']['kra_installed'] is True
        assert modules['ipa-ca']['converted_from_dogtag'].endswith('Z')
        assert modules['installation']['complete'] is True
        # sysupgrade
        assert env.sysupgrade('dogtag_converted') is True
        assert env.sysupgrade('conversion_backup') == backup
        assert env.sysupgrade('lwca_tracking_removed') is True
        # certmonger: Dogtag requests gone, the native table tracked with
        # rows computed after the token was written (they carry its PIN)
        tables = [c for c in env.ops.calls if c[0] == 'tracking_requests']
        assert len(tables) == 2
        names = env.ops.call_names()
        assert names.index('nssdb_delete') < \
            len(names) - names[::-1].index('tracking_requests') - 1
        requests = os.listdir(layout.certmonger_requests_dir)
        assert len(requests) == 12 - 8 + 7
        # report
        assert 'dnf remove' in result.report
        assert backup in result.report
        assert 'NGMIG-104' in [f.code for f in result.warnings]
        # a second run has nothing to do
        assert migrate.detect() is None
        assert env.convert() is None

    @staticmethod
    def _assert_ordered(env):
        positions = {}
        for index, call in enumerate(env.ops.calls):
            positions.setdefault(call[0], index)
        order = ['stop_dogtag', 'stop_tracking', 'nssdb_delete',
                 'set_trust', 'create_keytab', 'generate_kem_keys',
                 'configure_httpd', 'setup_publish_dir', 'disable_dogtag',
                 'mask_dogtag', 'daemon_reload', 'disable_ipa_ca',
                 'configure_renewal_helpers', 'ensure_tracking',
                 'renew_expired_system_certs',
                 'restart_httpd', 'start_ipa_ca', 'ca_status',
                 'check_ra_certificate']
        indexes = [positions[name] for name in order]
        assert indexes == sorted(indexes)
        ldap = [c[0] for c in env.ldap.calls if c[0] in (
            'move_principal', 'ensure_custodia_container',
            'configure_autobind', 'install_acis', 'add_ca_server_member',
            'create_indexes', 'mark_ng', 'set_crl_generation_master')]
        assert ldap == ['move_principal', 'ensure_custodia_container',
                        'configure_autobind', 'install_acis',
                        'add_ca_server_member', 'create_indexes', 'mark_ng',
                        'set_crl_generation_master']

    def test_crl_clone_conversion(self, env_factory):
        env = env_factory(crl_generator=False, kra=False, acme=False)
        result = env.convert()
        assert ('configure_httpd', FQDN, False) in env.ops.calls
        assert env.ldap.crl_master is False
        assert not any(c[0] == 'run_ipa_ca' and c[1][0] == 'crl-generate'
                       for c in env.ops.calls)
        assert 'kra_installed' not in env.sysrestore_modules()['ipa-ca']
        assert env.ldap.calls.count(('mark_ng', ('CA',))) == 1
        config = config_mod.load_config(env.layout.ca_conf,
                                        default_conf=None)
        # the clone marker certStatusUpdateInterval=0 is not carried over
        assert config.ca.cert_status_update_interval == 600
        assert result.backup_dir

    def test_existing_identity_is_reused(self, env):
        env.ldap.principal_entry = True
        env.ldap.autobind = True
        env.convert()
        assert not any(c[0] == 'add_principal' for c in env.ops.calls)
        assert not any(c[0] == 'move_principal' for c in env.ldap.calls)

    def test_certmonger_started_when_stopped(self, env):
        env.ops.services['certmonger']['running'] = False
        env.convert()
        names = env.ops.call_names()
        assert names.index('start_certmonger') < names.index('stop_tracking')

    def test_dogtag_not_running(self, env):
        env.ops.services['dogtag']['running'] = False
        env.convert()
        assert 'stop_dogtag' not in env.ops.call_names()

    def test_crl_takeover_failure_keeps_the_conversion(self, env):
        env.ops.ipa_ca_results['crl-generate'] = (
            1, '', 'foreign CRL writer')
        result = env.convert()
        assert env.sysupgrade('dogtag_converted') is True
        assert 'foreign CRL writer' in result.report
        assert 'ipa-crlgen-manage enable' in result.report
        assert env.ops.services['ipa_ca']['running']

    def test_dogtag_peers_in_report(self, env):
        env.ldap.ca_flags['dogtag2.ipa.test'] = {'enabledservice'}
        result = env.convert()
        assert 'Dogtag CA servers remain: dogtag2.ipa.test' in result.report
        assert 'ipa-kra-install' in result.report

    def test_leftovers_moved_into_backup(self, env):
        _write(env.layout.ca_conf, '[global]\nhost = old\n')
        _write(env.layout.ca_keytab, 'old keytab\n', 0o600)
        result = env.convert()
        leftover = os.path.join(result.backup_dir, 'leftover')
        assert os.path.isfile(os.path.join(
            leftover, env.layout.ca_conf.lstrip('/')))
        assert os.path.isfile(os.path.join(
            leftover, env.layout.ca_keytab.lstrip('/')))
        assert config_mod.load_config(env.layout.ca_conf,
                                      default_conf=None).general.host == FQDN


class TestRollback:
    @pytest.mark.parametrize('phase', ['begin', 'end'])
    @pytest.mark.parametrize('step', list(range(2, 10)))
    def test_failure_restores_the_dogtag_server(self, env, step, phase):
        before = env.snapshot()
        env.ops.fail_at = (phase, step)
        with pytest.raises(migrate.ConversionError) as excinfo:
            env.convert()
        error = excinfo.value
        assert codes(error.findings) == ['NGMIG-020']
        assert 'step %d' % step in str(error)
        assert error.backup_dir
        assert 'manual repair' not in str(error)
        after = env.snapshot()
        assert after == before
        assert env.sysupgrade('dogtag_converted') is None
        manifest = json.load(open(os.path.join(error.backup_dir,
                                               'conversion.json')))
        assert manifest['rolled_back'] is True
        assert manifest['rollback_problems'] == []
        # a later attempt converts
        env.ops.fail_at = None
        assert env.convert().backup_dir

    def test_failed_configuration_is_kept(self, env):
        env.ops.fail_at = ('end', migrate.STEP_CONFIG)
        with pytest.raises(migrate.ConversionError):
            env.convert()
        failed = [n for n in os.listdir(env.layout.ca_conf_dir)
                  if n.startswith('ipa-ca.conf.failed-')]
        assert len(failed) == 1
        assert not os.path.exists(env.layout.ca_conf)

    def test_verification_failure(self, env):
        env.ops.ipa_ca_results['timezone-check'] = (
            1, json.dumps({'ok': False}), '')
        before = env.snapshot()
        with pytest.raises(migrate.ConversionError) as excinfo:
            env.convert()
        assert 'R-T1' in str(excinfo.value)
        assert env.snapshot() == before

    def test_unhealthy_status(self, env):
        env.ops.ipa_ca_results['status'] = (
            1, json.dumps({'healthy': False}), '')
        env.ops.ca_status_value = 'starting'
        with pytest.raises(migrate.ConversionError) as excinfo:
            env.convert()
        assert 'getStatus' in str(excinfo.value)
        assert 'unhealthy' in str(excinfo.value)

    def test_rollback_strips_removed_programs(self, tmp_path):
        """IR-P5-5: the 4.13 drop-in of pki-tomcatd runs
        ipa-pki-wait-running, which freeipa-ng does not ship."""
        dropin = tmp_path / 'ipa.conf'
        dropin.write_text(fixture_text('systemd/ipa.conf'))
        program = '/usr/libexec/ipa/ipa-pki-wait-running'
        assert program in migrate.REMOVED_4X_PROGRAMS
        if os.path.exists(program):
            pytest.skip('%s exists here' % program)
        assert migrate._strip_removed_programs(str(dropin)) is True
        assert dropin.read_text() == (
            '[Service]\nEnvironment=LC_ALL=C.UTF-8\nTimeoutStartSec=90\n')
        assert migrate._strip_removed_programs(str(dropin)) is False
        assert migrate._strip_removed_programs(
            str(tmp_path / 'missing.conf')) is False

    def test_rollback_problem_is_reported(self, env):
        env.ops.fail_at = ('end', migrate.STEP_SERVICES)

        def broken():
            raise StepFailure('systemctl unmask failed')
        env.ops.unmask_dogtag = broken
        with pytest.raises(migrate.ConversionError) as excinfo:
            env.convert()
        assert 'manual repair' in str(excinfo.value)
        assert 'systemctl unmask failed' in str(excinfo.value)

    def test_committed_conversion_is_not_rolled_back(self, env):
        result = env.convert()
        with pytest.raises(errors.CAValueError):
            migrate.rollback(env.api, env.fstore, env.sstore,
                             result.backup_dir)

    def test_interrupted_conversion_is_rolled_back_first(self, env):
        before = env.snapshot()
        env.ops.fail_at = ('end', migrate.STEP_HTTPD)
        env.ops.failure = Killed
        with pytest.raises(Killed):
            env.convert()
        assert env.snapshot() != before
        env.ops.fail_at = None
        env.ops.failure = StepFailure
        with pytest.raises(migrate.ConversionError) as excinfo:
            # the dry run reports the partial state without repairing it
            env.convert(dry_run=True)
        assert 'NGMIG-114' in excinfo.value.report
        result = env.convert()
        backups = sorted(os.listdir(env.layout.migration_dir))
        assert len(backups) == 2
        first = json.load(open(os.path.join(
            env.layout.migration_dir, backups[0], 'conversion.json')))
        assert first['rolled_back'] is True
        assert result.backup_dir.endswith(backups[1])
        assert env.ops.services['ipa_ca']['running']

    def test_interrupted_after_the_sysrestore_switch(self, env):
        before = env.snapshot()
        env.ops.fail_at = ('end', migrate.STEP_SERVICES)
        env.ops.failure = Killed
        with pytest.raises(Killed):
            env.convert()
        # sysrestore says ipa-ca now, the Dogtag module is gone
        assert 'pki-tomcatd' not in env.sysrestore_modules()
        assert migrate.dogtag_ca_pending() is True
        env.ops.failure = StepFailure
        env.ops.fail_at = ('begin', migrate.STEP_BACKUP)
        with pytest.raises(migrate.ConversionError):
            # the rollback of the interrupted run succeeds, the new
            # attempt fails before changing anything
            env.convert()
        assert env.snapshot() == before

    def test_committed_manifest_counts_as_converted(self, env):
        result = env.convert()
        os.unlink(os.path.join(env.layout.sysupgrade_dir,
                               'sysupgrade.state'))
        assert migrate.detect() is None
        assert result.backup_dir


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

class TestLayout:
    def test_from_platform(self, monkeypatch):
        from ipaplatform.paths import paths
        for constant, value in PLATFORM_PATHS.items():
            monkeypatch.setattr(paths, constant, value, raising=False)
        layout = migrate.Layout.from_platform()
        assert layout.as_dict() == {
            field: PLATFORM_PATHS[constant]
            for field, constant in migrate.LAYOUT_FIELDS}
        # the platform values are the ipa-ca.conf defaults
        assert layout.config_paths() == {}
        assert layout.sysrestore_state == \
            '/var/lib/ipa/sysrestore/sysrestore.state'

    def test_validation(self):
        values = {name: '/x' for name, _c in migrate.LAYOUT_FIELDS}
        layout = migrate.Layout(**values)
        with pytest.raises(AttributeError):
            layout.ca_conf = '/y'
        with pytest.raises(errors.CAValueError):
            migrate.Layout(**dict(values, ca_conf='relative'))
        values.pop('ca_conf')
        with pytest.raises(errors.CAValueError):
            migrate.Layout(**values)


class TestTimezone:
    def test_tz_environment(self, monkeypatch, tmp_path):
        monkeypatch.setenv('TZ', ':Europe/Zurich')
        assert migrate.host_timezone(str(tmp_path / 'nope')) == \
            'Europe/Zurich'

    def test_localtime_link(self, monkeypatch, tmp_path):
        monkeypatch.delenv('TZ', raising=False)
        link = tmp_path / 'localtime'
        os.symlink('/usr/share/zoneinfo/America/New_York', link)
        assert migrate.host_timezone(str(link)) == 'America/New_York'

    def test_missing_localtime_is_utc(self, monkeypatch, tmp_path):
        monkeypatch.delenv('TZ', raising=False)
        assert migrate.host_timezone(str(tmp_path / 'missing')) == 'UTC'

    def test_copied_zone_file_cannot_be_named(self, monkeypatch, tmp_path):
        monkeypatch.delenv('TZ', raising=False)
        path = tmp_path / 'localtime'
        path.write_bytes(b'TZif')
        assert migrate.host_timezone(str(path)) is None

    @pytest.mark.parametrize('name', ['UTC', 'Europe/Zurich'])
    def test_validate(self, name):
        assert migrate.validate_timezone(name) == name

    @pytest.mark.parametrize('name', ['', 'local', 'Nowhere/City', None])
    def test_validate_rejects(self, name):
        with pytest.raises(errors.CAValueError):
            migrate.validate_timezone(name)

    def test_resolve_without_ldap(self):
        zone, findings = migrate.resolve_timezone(None, None, 'UTC')
        assert zone is None and findings == []


class TestRealNSSDatabase:
    """The production NSS helpers on a Dogtag-like NSS database."""

    @staticmethod
    def _make_db(directory, pin):
        os.makedirs(directory)
        pwfile = os.path.join(directory, '..', 'pin.txt')
        with open(pwfile, 'w') as f:
            f.write(pin + '\n')
        subprocess.run(['certutil', '-N', '-d', 'sql:' + directory,
                        '-f', pwfile], check=True)
        noise = os.path.join(directory, '..', 'noise')
        with open(noise, 'wb') as f:
            f.write(os.urandom(256))
        for index, nickname in enumerate(
                CA_NICKNAMES + (constants.SERVER_CERT_NICKNAME,
                                LWCA_NICKNAME)):
            subprocess.run(
                ['certutil', '-S', '-d', 'sql:' + directory, '-f', pwfile,
                 '-z', noise, '-n', nickname, '-s',
                 'CN=Test %d,O=IPA.TEST' % index, '-x', '-t', 'u,u,u',
                 '-k', 'rsa', '-g', '2048', '-m', str(index + 1)],
                check=True, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL)

    @pytest.fixture
    def dogtag_db(self, tmp_path):
        if shutil.which('certutil') is None:
            pytest.skip('certutil is not installed')
        directory = str(tmp_path / 'dogtag' / 'alias')
        self._make_db(directory, PIN)
        return directory

    def test_listing_copy_delete_and_trust(self, dogtag_db, tmp_path):
        ops = migrate.SystemOperations()
        passwords = {'internal': PIN}
        listing = ops.nssdb_listing(dogtag_db, passwords)
        assert listing.error is None
        for nickname in CA_NICKNAMES + (constants.SERVER_CERT_NICKNAME,
                                        LWCA_NICKNAME):
            assert nickname in listing.certs
            assert nickname in listing.keys
        copy = str(tmp_path / 'ng' / 'alias')
        os.makedirs(copy)
        for name in migrate.NSS_DB_FILES:
            shutil.copy2(os.path.join(dogtag_db, name), copy)
        password_file = str(tmp_path / 'ng' / 'password.conf')
        with open(password_file, 'w') as f:
            f.write('internal=%s\n' % PIN)
        os.chmod(password_file, 0o600)
        ops.nssdb_delete(copy, passwords, constants.SERVER_CERT_NICKNAME)
        for nickname in CA_NICKNAMES:
            ops.set_trust(copy, password_file, nickname)
        copied = ops.nssdb_listing(copy, passwords)
        original = ops.nssdb_listing(dogtag_db, passwords)
        assert constants.SERVER_CERT_NICKNAME not in copied.certs
        assert constants.SERVER_CERT_NICKNAME not in copied.keys
        assert constants.SERVER_CERT_NICKNAME in original.certs
        assert copied.certs['caSigningCert cert-pki-ca'] == 'CTu,Cu,Cu'
        assert copied.certs['auditSigningCert cert-pki-ca'] == 'u,u,Pu'
        assert copied.certs['ocspSigningCert cert-pki-ca'] == 'u,u,u'
        assert original.certs['caSigningCert cert-pki-ca'] == 'u,u,u'
        assert LWCA_NICKNAME in copied.keys

    def test_wrong_pin(self, dogtag_db):
        listing = migrate.SystemOperations().nssdb_listing(
            dogtag_db, {'internal': 'wrong'})
        assert listing.certs == {} or listing.keys == frozenset()


def test_import_has_no_side_effects(tmp_path):
    """``ipaserver.ca.migrate`` imports without pki, without the
    installer modules and without touching files."""
    code = '\n'.join([
        'import os, sys',
        "sys.modules['pki'] = None",
        'before = set(os.listdir("."))',
        'import ipaserver.ca.migrate',
        "assert 'ipaserver.install' not in sys.modules, 'installer'",
        "assert sys.modules['pki'] is None",
        "assert not [m for m in sys.modules if m.startswith('pki.')]",
        'assert set(os.listdir(".")) == before',
        "print('ok')",
    ])
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path))
    result = subprocess.run([sys.executable, '-c', code], cwd=str(tmp_path),
                            env=env, capture_output=True, text=True,
                            check=False)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == 'ok'
