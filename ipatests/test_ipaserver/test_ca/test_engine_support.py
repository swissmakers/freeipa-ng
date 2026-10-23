#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Shared helpers of the engine, LWCA and Custodia tests (W2-engine).

Builds a :class:`~ipaserver.ca.runtime.Runtime` on the throwaway 389-ds
(``ldapserver.py``), a SoftToken or NSS token and a recording audit log;
loads golden Dogtag profiles and authority entries; creates agent tokens
like ``web.auth.AgentAuthenticator`` does. The module holds no tests.
"""

import datetime
import threading

import ldap
import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization

from ipapython.dn import DN

from ipaserver.ca import audit as audit_mod
from ipaserver.ca import clock as clock_mod
from ipaserver.ca import constants, errors
from ipaserver.ca.profile.context import AuthToken
from ipaserver.ca.runtime import Runtime

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 10, 23, 12, 0, 0, tzinfo=UTC)
RA_DN = 'uid=ipara,ou=People,o=ipaca'
#: groups of ``uid=ipara`` on the oracle (``GOLD/rest/account/01``)
RA_GROUPS = (constants.GROUP_CERT_MANAGER_AGENTS, constants.GROUP_ACME_ADMINS,
             constants.GROUP_REGISTRATION_MANAGER_AGENTS,
             constants.GROUP_SECURITY_DOMAIN_ADMINS)
#: golden profiles the tests store in LDAP
PROFILE_IDS = ('caIPAserviceCert', 'caServerCert', 'caCACert',
               'acmeIPAServerCert', 'IPAuserCert', 'tzProbe7d',
               'caSubsystemCert', 'caManualRenewal', 'caOCSPCert')
#: golden authorities (``GOLD/MANIFEST.md`` section 3)
HOST_AID = '8f3d9fa3-6364-40ba-bc42-d0e7e5aef3a5'
SUB1_AID = '6aff87d0-0743-4dce-8e34-a0985fe8b468'
SUB3_AID = '59c87fd5-a119-4cf7-bbba-6bda611c9f59'


class FakeAudit:
    """Recording audit log that enforces the event allow-lists."""

    def __init__(self, fail=False):
        self.records = []
        self.fail = fail
        self._lock = threading.Lock()

    def log(self, event, subject, outcome, severity=None, **attrs):
        if event not in audit_mod.EVENTS:
            raise errors.CAValueError("unknown audit event %s" % event)
        allowed = audit_mod.EVENT_ATTRIBUTES[event]
        for name, value in attrs.items():
            if name not in allowed:
                raise errors.CAValueError("attribute %s not allowed for %s"
                                          % (name, event))
            if not isinstance(value, (str, int, bool, float)) and \
                    value is not None:
                raise errors.CAValueError("attribute %s is not a scalar"
                                          % name)
        if outcome not in ('Success', 'Failure'):
            raise errors.CAValueError("bad outcome")
        if self.fail:
            raise errors.CAError("audit log not writable")
        with self._lock:
            self.records.append((event, subject, outcome, severity,
                                 dict(attrs)))

    def events(self, name):
        return [r for r in self.records if r[0] == name]

    def flush(self):
        pass

    def close(self):
        pass


def make_runtime(config, pool, token, clock=None, audit=None):
    """Runtime with injected LDAP pool, token, clock and audit log."""
    if clock is None:
        clock = clock_mod.FixedClock(NOW)
    if audit is None:
        audit = FakeAudit()
    runtime = Runtime(config, clock=clock,
                      token_factory=lambda _config, _clock: token,
                      pool_factory=lambda _config: pool,
                      builders={'audit': lambda _runtime: audit})
    runtime.test_audit = audit
    return runtime


def make_config(ipaca_config_factory, timezone='UTC', check='off',
                **sections):
    """CAConfig on the 389-ds fixture (R-T1 check off by default)."""
    merged = {'global': {'timezone_check': check}}
    for name, values in sections.items():
        merged.setdefault(name, {}).update(values)
    return ipaca_config_factory(timezone=timezone, sections=merged)


def load_profiles(ldap_server, profile_ids=PROFILE_IDS):
    """Store golden Dogtag profile entries in the fixture."""
    wanted = {('cn=%s,ou=certificateProfiles,ou=ca,o=ipaca' % p).lower()
              for p in profile_ids}
    return ldap_server.load_golden(
        'ldif/o=ipaca.ldif', keep=lambda dn, _attrs: dn.lower() in wanted)


def load_golden_authorities(ldap_server, aids=(HOST_AID, SUB1_AID)):
    """Store golden authority entries (``ou=authorities``)."""
    wanted = {('cn=%s,ou=authorities,ou=ca,o=ipaca' % a).lower()
              for a in aids}
    return ldap_server.load_golden(
        'ldif/o=ipaca.ldif', keep=lambda dn, _attrs: dn.lower() in wanted)


def set_profile_enabled(ldap_server, profile_id, enabled):
    """Rewrite ``enable=`` of a stored profile (as Directory Manager)."""
    dn = 'cn=%s,ou=certificateProfiles,ou=ca,o=ipaca' % profile_id
    entry = ldap_server.entry(dn, ['certProfileConfig'])
    text = entry['certProfileConfig'][0].decode('utf-8')
    lines = [line for line in text.split('\n')
             if not line.startswith('enable=')]
    lines.append('enable=%s' % ('true' if enabled else 'false'))
    with ldap_server.admin() as conn:
        conn.modify_s(dn, [(ldap.MOD_REPLACE, 'certProfileConfig',
                            ['\n'.join(lines).encode('utf-8')])])


def add_master(ldap_server, fqdn, flags=(), service='CA',
               basedn='dc=ipa,dc=test'):
    """Add ``cn=<service>,cn=<fqdn>,cn=masters`` with ipaConfigString."""
    masters = 'cn=masters,cn=ipa,cn=etc,%s' % basedn
    host_dn = 'cn=%s,%s' % (fqdn, masters)
    with ldap_server.admin() as conn:
        try:
            conn.add_s(host_dn, [('objectClass', [b'top', b'nsContainer']),
                                 ('cn', [fqdn.encode()])])
        except ldap.ALREADY_EXISTS:
            pass
        attrs = [('objectClass', [b'top', b'nsContainer',
                                  b'ipaConfigObject']),
                 ('cn', [service.encode()])]
        if flags:
            attrs.append(('ipaConfigString', [f.encode() for f in flags]))
        conn.add_s('cn=%s,%s' % (service, host_dn), attrs)


def der(cert):
    """DER of a cryptography certificate."""
    return cert.public_bytes(serialization.Encoding.DER)


def agent_token(cert_der, uid='ipara', user_dn=RA_DN, groups=RA_GROUPS,
                auth_time=1792717260180):
    """Session token the web authenticator builds for an agent."""
    return AuthToken(constants.AUTHMGR_CERT_USERDB, uid, user_dn=user_dn,
                     groups=groups, cert_der=cert_der, auth_time=auth_time)


def acme_token(fqdn='dogtag1.ipa.test', auth_time=1792717550044,
               groups=(constants.GROUP_ACME_ADMINS,)):
    """Internal token of the ACME service (design 17.4)."""
    uid = constants.acme_user_uid(fqdn)
    return AuthToken(constants.AUTHMGR_PASSWD_USERDB, uid,
                     user_dn='uid=%s,ou=people,o=ipaca' % uid,
                     groups=groups,
                     attributes={'authmanagerid':
                                 constants.AUTHMGR_PASSWD_USERDB},
                     auth_time=auth_time)


def csr_pem(csr_der):
    """PEM of a DER CSR (what IPA sends)."""
    csr = crypto_x509.load_der_x509_csr(csr_der)
    return csr.public_bytes(serialization.Encoding.PEM).decode('ascii')


def request_entry(ldap_server, request_id):
    """Raw attributes of a stored request."""
    return ldap_server.entry(DN(('cn', str(request_id)),
                                constants.CA_REQUESTS_DN))


def cert_entry(ldap_server, serial):
    """Raw attributes of a stored certificate record."""
    return ldap_server.entry(DN(('cn', str(serial)),
                                constants.CERT_REPOSITORY_DN))


def extdata_names(attrs):
    """Lowercased ``extdata-*`` attribute names of a raw entry."""
    return {name.lower() for name in attrs
            if name.lower().startswith('extdata-')}


def golden_extdata_names(golden, name):
    """``extdata-*`` attribute names of ``requests/<name>.ldif``."""
    records = golden.ldif('requests/%s.ldif' % name)
    return extdata_names(records[0][1])


def skip_without(module_name):
    """Skip when an optional test dependency is missing."""
    return pytest.importorskip(module_name)
