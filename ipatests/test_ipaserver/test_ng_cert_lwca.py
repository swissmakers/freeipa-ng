#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Unit tests of the lightweight CA renewal path of ``cert_request``
(critic P0-2, ADR 4.9, integration plan D-INT-6).

4.13 certmonger renews lightweight CA certificates through
``cert_request`` with the ``caCACert`` profile and no ``cacn``. The
system-profile branch compared the CSR subject with the host CA subject
only, so every renewal failed with "CSR subject mismatch". The branch now
accepts the subject of an existing lightweight CA issued by the requested
CA (``cacn``, default ``ipa``).

The tests drive ``cert_request.execute()`` through the system-profile
branch with API, LDAP and installer doubles and stop it right after the
branch; no server is needed.
"""

import ast
import os
import sys
import types

import pytest
from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from ipalib import errors
from ipalib.constants import CA_TRACKING_REQS
from ipalib.request import context
from ipapython import dogtag as ipa_dogtag
from ipapython import kerberos
from ipapython.dn import DN
from ipapython.ipaldap import LDAPClient

import ipaserver
from ipaserver.plugins import cert as cert_plugin

pytestmark = pytest.mark.tier0

TREE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(
    ipaserver.__file__)))

REALM = 'IPA.TEST'
BASEDN = DN(('dc', 'ipa'), ('dc', 'test'))
HOST_CA = DN('CN=Certificate Authority,O=IPA.TEST')
LWCA1 = DN('CN=wave4-lwca1,O=IPA.TEST')
LWCA2 = DN('CN=wave4-lwca2,O=Example')
SERVER = 'ipa1.ipa.test'


class Reached(Exception):
    """Raised by the double right after the system-profile branch."""


def _csr(subject):
    key = ec.generate_private_key(ec.SECP256R1())
    name = crypto_x509.Name.from_rfc4514_string(str(subject))
    return crypto_x509.CertificateSigningRequestBuilder().subject_name(
        name).sign(key, hashes.SHA256())


class FakeCALDAP:
    """``cn=cas,cn=ca`` with the given lightweight CA entries."""

    SCOPE_ONELEVEL = 1
    MATCH_ALL = LDAPClient.MATCH_ALL
    MATCH_ANY = LDAPClient.MATCH_ANY
    MATCH_NONE = LDAPClient.MATCH_NONE
    encode = LDAPClient.encode
    make_filter = classmethod(LDAPClient.make_filter.__func__)
    combine_filters = classmethod(LDAPClient.combine_filters.__func__)
    make_filter_from_attr = classmethod(
        LDAPClient.make_filter_from_attr.__func__)

    def __init__(self, cas):
        self.cas = cas
        self.searches = []

    def get_entries(self, base, scope, filter, attrs_list):
        self.searches.append((base, scope, filter, tuple(attrs_list)))
        found = [types.SimpleNamespace(
            dn=DN(('cn', values['cn']), base), single_value=dict(values))
            for values in self.cas]
        if not found:
            raise errors.EmptyResult(reason='no matching entry found')
        return found


def _cas():
    return [
        dict(cn='ipa', ipacaid='host-ca-id', ipacasubjectdn=HOST_CA,
             ipacaissuerdn=HOST_CA),
        dict(cn='wave4-lwca1', ipacaid='0a1b2c3d-lwca1',
             ipacasubjectdn=LWCA1, ipacaissuerdn=HOST_CA),
        dict(cn='wave4-lwca2', ipacaid='4e5f-lwca2',
             ipacasubjectdn=LWCA2, ipacaissuerdn=LWCA1),
    ]


def _ca_show(name):
    by_name = {ca['cn']: ca for ca in _cas()}
    ca = by_name[name]
    return {'result': {'cn': [ca['cn']], 'ipacaid': [ca['ipacaid']],
                       'ipacasubjectdn': [ca['ipacasubjectdn']]}}


def _fake_api(conn):
    ra = types.SimpleNamespace(
        DEFAULT_PROFILE=ipa_dogtag.DEFAULT_PROFILE,
        KDC_PROFILE=ipa_dogtag.KDC_PROFILE,
        OCSP_PROFILE=ipa_dogtag.OCSP_PROFILE,
        SUBSYSTEM_PROFILE=ipa_dogtag.SUBSYSTEM_PROFILE,
        AUDIT_PROFILE=ipa_dogtag.AUDIT_PROFILE,
        CACERT_PROFILE=ipa_dogtag.CACERT_PROFILE,
        CASERVER_PROFILE=ipa_dogtag.CASERVER_PROFILE,
        KRA_AUDIT_PROFILE=ipa_dogtag.KRA_AUDIT_PROFILE,
        KRA_STORAGE_PROFILE=ipa_dogtag.KRA_STORAGE_PROFILE,
        KRA_TRANSPORT_PROFILE=ipa_dogtag.KRA_TRANSPORT_PROFILE,
    )
    commands = types.SimpleNamespace(
        ca_is_enabled=lambda: {'result': True},
        kra_is_enabled=lambda: {'result': False},
        ca_show=lambda name, **kw: _ca_show(name),
        server_show=lambda fqdn: {'result': {'cn': [fqdn]}},
    )
    env = types.SimpleNamespace(
        realm=REALM, basedn=BASEDN,
        container_ca=DN(('cn', 'cas'), ('cn', 'ca')))
    return types.SimpleNamespace(
        env=env, Command=commands,
        Backend=types.SimpleNamespace(ldap2=conn, ra=ra))


@pytest.fixture
def request_env(monkeypatch):
    """A cert_request command, called by host/ipa1 of an IPA server."""
    conn = FakeCALDAP(_cas())
    fake = _fake_api(conn)
    monkeypatch.setattr(cert_plugin, 'api', fake)

    nicknames = {HOST_CA: 'caSigningCert cert-pki-ca'}
    for nick in CA_TRACKING_REQS:
        if nick != 'caSigningCert cert-pki-ca':
            nicknames[DN('CN=%s,O=IPA.TEST' % nick.split()[0])] = nick
    nicknames[DN('CN=IPA RA,O=IPA.TEST')] = 'ipaCert'
    installutils = types.ModuleType('ipaserver.install.installutils')
    installutils.find_subject_base = lambda: DN('O=IPA.TEST')
    installutils.lookup_ca_subject = lambda api, base: HOST_CA
    installutils.get_nickname_by_subject_dn = (
        lambda base, ca_subject: dict(nicknames))
    import ipaserver.install
    monkeypatch.setitem(sys.modules, 'ipaserver.install.installutils',
                        installutils)
    monkeypatch.setattr(ipaserver.install, 'installutils', installutils,
                        raising=False)

    cmd = cert_plugin.cert_request(fake)

    def reached(principal, add):
        raise Reached(principal)

    cmd.lookup_or_add_principal = reached
    context.principal = 'host/%s@%s' % (SERVER, REALM)
    yield types.SimpleNamespace(cmd=cmd, conn=conn, api=fake)
    del context.principal


def _request(env, subject, profile='caCACert', cacn='ipa'):
    return env.cmd.execute(
        _csr(subject), cacn=cacn, profile_id=profile,
        principal=kerberos.Principal('host/%s@%s' % (SERVER, REALM)),
        add=False, request_type='pkcs10')


class TestCACertProfile:
    def test_lightweight_ca_subject_accepted(self, request_env):
        with pytest.raises(Reached):
            _request(request_env, LWCA1)
        base, scope, flt, attrs = request_env.conn.searches[-1]
        assert base == DN(('cn', 'cas'), ('cn', 'ca'), BASEDN)
        assert scope == FakeCALDAP.SCOPE_ONELEVEL
        assert 'objectclass=ipaca' in flt
        assert 'ipacasubjectdn=' in flt
        assert 'ipacaissuerdn' in attrs

    def test_host_ca_subject_accepted(self, request_env):
        with pytest.raises(Reached):
            _request(request_env, HOST_CA)
        # the host CA path needs no lightweight CA lookup
        assert request_env.conn.searches == []

    def test_unknown_subject_refused(self, request_env):
        with pytest.raises(errors.NotFound) as e:
            _request(request_env, DN('CN=Rogue CA,O=IPA.TEST'))
        assert 'CSR subject mismatch' in str(e.value)

    def test_issuer_must_be_cacn(self, request_env):
        # wave4-lwca1 was issued by the host CA, not by itself
        with pytest.raises(errors.NotFound) as e:
            _request(request_env, LWCA1, cacn='wave4-lwca1')
        assert 'CSR subject mismatch' in str(e.value)

    def test_nested_issuer_matches(self, request_env):
        # wave4-lwca2 names wave4-lwca1 as issuer
        with pytest.raises(Reached):
            _request(request_env, LWCA2, cacn='wave4-lwca1')

    def test_other_system_profiles_unchanged(self, request_env):
        with pytest.raises(errors.NotFound) as e:
            _request(request_env, LWCA1, profile='caOCSPCert')
        assert 'CSR subject mismatch' in str(e.value)

    def test_only_ipa_servers(self, request_env):
        context.principal = 'admin@%s' % REALM
        with pytest.raises(errors.NotFound) as e:
            _request(request_env, LWCA1)
        assert 'not requested from a host' in str(e.value)


class TestLWCASigningNickname:
    def _api(self, cas):
        return _fake_api(FakeCALDAP(cas))

    def test_nickname(self):
        nick = cert_plugin.lwca_signing_nickname(
            self._api(_cas()), LWCA1, _ca_show('ipa')['result'])
        assert nick == 'caSigningCert cert-pki-ca 0a1b2c3d-lwca1'

    def test_host_ca_is_not_a_lightweight_ca(self):
        nick = cert_plugin.lwca_signing_nickname(
            self._api(_cas()), HOST_CA, _ca_show('ipa')['result'])
        assert nick is None

    def test_no_lightweight_ca(self):
        nick = cert_plugin.lwca_signing_nickname(
            self._api([]), LWCA1, _ca_show('ipa')['result'])
        assert nick is None

    def test_entry_without_id(self):
        cas = _cas()
        del cas[1]['ipacaid']
        nick = cert_plugin.lwca_signing_nickname(
            self._api(cas), LWCA1, _ca_show('ipa')['result'])
        assert nick is None

    def test_subject_compared_as_dn(self):
        cas = _cas()
        cas[1]['ipacasubjectdn'] = 'cn=WAVE4-LWCA1, o=IPA.TEST'
        nick = cert_plugin.lwca_signing_nickname(
            self._api(cas), LWCA1, _ca_show('ipa')['result'])
        assert nick == 'caSigningCert cert-pki-ca 0a1b2c3d-lwca1'


#: names whose use would add or change certmonger tracking
CERTMONGER_NAMES = {'start_tracking', 'stop_tracking', 'modify',
                    'resubmit_request', 'add_lightweight_ca_tracking_requests'}


def _certmonger_uses(tree):
    """Imports of the certmonger API and calls of its tracking helpers."""
    found = []
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if 'certmonger' in alias.name:
                    found.append((node.lineno, alias.name))
                    imported.add((alias.asname or alias.name).split('.')[-1])
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ''
            for alias in node.names:
                if 'certmonger' in module or 'certmonger' in alias.name:
                    found.append((node.lineno, '%s.%s' % (module,
                                                          alias.name)))
                    imported.add(alias.asname or alias.name)
    for node in ast.walk(tree):
        if (isinstance(node, ast.Attribute) and
                isinstance(node.value, ast.Name) and
                node.value.id in imported and node.attr in CERTMONGER_NAMES):
            found.append((node.lineno, '%s.%s' % (node.value.id, node.attr)))
        elif (isinstance(node, ast.Name) and
                node.id == 'add_lightweight_ca_tracking_requests'):
            found.append((node.lineno, node.id))
    return found


@pytest.mark.parametrize('relpath', ['ipaserver/plugins',
                                     'ipaclient/plugins'])
def test_no_framework_lwca_tracking(relpath):
    """No framework path adds certmonger tracking (D-INT-6, D-CA-17)."""
    offenders = []
    top = os.path.join(TREE_ROOT, relpath)
    for name in sorted(os.listdir(top)):
        if not name.endswith('.py'):
            continue
        with open(os.path.join(top, name), encoding='utf-8') as f:
            tree = ast.parse(f.read(), name)
        offenders.extend('%s/%s:%d %s' % (relpath, name, lineno, what)
                         for lineno, what in _certmonger_uses(tree))
    assert offenders == []


def test_certmonger_scan_detects_tracking():
    tree = ast.parse(
        'from ipalib.install import certmonger\n'
        'def f():\n'
        '    certmonger.start_tracking(nickname="x")\n')
    assert [what for _lineno, what in _certmonger_uses(tree)] == [
        'ipalib.install.certmonger', 'certmonger.start_tracking']
