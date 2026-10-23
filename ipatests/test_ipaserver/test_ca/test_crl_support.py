#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Helpers shared by the CRL and OCSP tests (no tests in this module).

* :class:`FakeAuthority` / :class:`FakeAuthorities`: the subset of
  ``lwca.Authority`` / ``lwca.AuthorityManager`` (design 18.2) that
  :mod:`ipaserver.ca.crl` and :mod:`ipaserver.ca.ocsp` use;
* :class:`RecordingAudit`: in-memory audit log;
* :func:`make_runtime`: a :class:`~ipaserver.ca.runtime.Runtime` on the
  389-ds fixture with injected token, authorities and audit;
* role entries in ``cn=masters`` and ``ipa-ca/<fqdn>`` service identities
  (simple bind) for tests that need ng ``modifiersName`` values.
"""

import datetime
import secrets

import ldap

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ipapython.dn import DN

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca.runtime import Runtime
from ipaserver.ca.storage.connection import BIND_SIMPLE, LDAPConnectionPool
from ipaserver.ca.x509 import algorithms

from ipatests.test_ipaserver.test_ca.ldapserver import BASEDN

UTC = datetime.timezone.utc
REALM = 'IPA.TEST'
MASTERS = 'cn=masters,cn=ipa,cn=etc,%s' % BASEDN
SERVICES = 'cn=services,cn=accounts,%s' % BASEDN
IDENTITY_PASSWORD = 'Throwaway.Service.Secret.1'
_IDENTITY_FILTER = ('ldap:///krbprincipalname=ipa-ca/*@%s,%s'
                    % (REALM, SERVICES))
IPACA_ACI = (
    '(targetattr="*")(version 3.0; acl "ng test ipa-ca"; allow (all) '
    'userdn = "%s";)' % _IDENTITY_FILTER)
MASTERS_ACI = (
    '(targetattr="cn || objectClass || ipaConfigString")(version 3.0; '
    'acl "ng test ipa-ca masters"; allow (read, search, compare) '
    'userdn = "%s";)' % _IDENTITY_FILTER)


class FakeAuthority:
    """Authority view with the attributes of ``lwca.Authority``."""

    def __init__(self, certificate, token, nickname, chain=None,
                 is_host=False, enabled=True, ready=True,
                 authority_id=None):
        self.certificate = certificate
        self.token = token
        self.key_nickname = nickname
        self.chain = list(chain if chain is not None else [certificate])
        self.is_host = is_host
        self.enabled = enabled
        self.ready = ready
        self.authority_id = authority_id or (
            'host-authority' if is_host else
            '00000000-0000-4000-8000-%012x' % secrets.randbits(48))
        self.subject = codec.cert_name_ders(certificate)[1]
        self.signer_calls = []

    def signer(self, algorithm=None):
        """Token signer of this authority's key."""
        if algorithm is None:
            cert = x509.load_der_x509_certificate(self.certificate)
            algorithm = algorithms.default_signing_algorithm(
                cert.public_key()).name
        self.signer_calls.append(algorithm)
        return self.token.signer(self.key_nickname, algorithm)


class FakeAuthorities:
    """``AuthorityManager`` subset: host authority and subject lookup."""

    def __init__(self, host, others=()):
        self.host = host
        self.others = list(others)

    def host_authority(self):
        """The host CA."""
        return self.host

    def find_by_subject(self, subject_der):
        """Authority whose subject DER equals *subject_der*, or None."""
        for authority in [self.host] + self.others:
            if authority.subject == bytes(subject_der):
                return authority
        return None

    def list(self):
        """Every authority."""
        return [self.host] + self.others


class RecordingAudit:
    """In-memory audit log (``audit.AuditLog.log`` signature)."""

    def __init__(self):
        self.events = []

    def log(self, event, subject, outcome, severity=None, **attrs):
        """Record one event."""
        self.events.append((event, subject, outcome, attrs))

    def named(self, event):
        """Events called *event*."""
        return [e for e in self.events if e[0] == event]

    def close(self):
        """Nothing to close."""


def make_runtime(config, pool, token, authorities, clock, audit=None):
    """Runtime on *pool* with injected token, authorities and audit."""
    audit = audit if audit is not None else RecordingAudit()
    return Runtime(
        config, clock=clock,
        token_factory=lambda _config, _clock: token,
        pool_factory=lambda _config: pool,
        builders={'authorities': lambda _runtime: authorities,
                  'audit': lambda _runtime: audit})


def add_master(server, fqdn, ca_flags=(constants.CONFIG_ENABLED_SERVICE,)):
    """Add ``cn=<fqdn>,cn=masters`` with a CA role entry (like IPA)."""
    with server.admin() as conn:
        conn.add_s('cn=%s,%s' % (fqdn, MASTERS), [
            ('objectClass', [b'top', b'nsContainer',
                             b'ipaReplTopoManagedServer',
                             b'ipaSupportedDomainLevelConfig',
                             b'ipaConfigObject']),
            ('cn', [fqdn.encode()]),
            ('ipaReplTopoManagedSuffix', [BASEDN.encode()]),
            ('ipaMinDomainLevel', [b'1']), ('ipaMaxDomainLevel', [b'1'])])
        attrs = [('objectClass', [b'top', b'nsContainer',
                                  b'ipaConfigObject']),
                 ('cn', [b'CA'])]
        if ca_flags:
            attrs.append(('ipaConfigString', [f.encode() for f in ca_flags]))
        conn.add_s('cn=CA,cn=%s,%s' % (fqdn, MASTERS), attrs)


def set_crl_master(server, fqdn, present):
    """Add or remove ``crlGenerationMaster`` on ``cn=CA,cn=<fqdn>``."""
    dn = 'cn=CA,cn=%s,%s' % (fqdn, MASTERS)
    flag = constants.CONFIG_CRL_GENERATION_MASTER.encode()
    with server.admin() as conn:
        try:
            conn.modify_s(dn, [(ldap.MOD_ADD if present else ldap.MOD_DELETE,
                                'ipaConfigString', [flag])])
        except (ldap.TYPE_OR_VALUE_EXISTS, ldap.NO_SUCH_ATTRIBUTE):
            pass


def identity_dn(fqdn):
    """DN of ``ipa-ca/<fqdn>@IPA.TEST``."""
    return 'krbprincipalname=ipa-ca/%s@%s,%s' % (fqdn, REALM, SERVICES)


def add_identity_acis(server):
    """Grant ``ipa-ca/*`` the rights of design 8.14 (test variant): all
    on ``o=ipaca`` (this also exposes ``modifiersName`` for the guard
    R-C3) and read of the role flags."""
    with server.admin() as conn:
        for dn, aci in ((constants.IPACA_SUFFIX, IPACA_ACI),
                        (MASTERS, MASTERS_ACI)):
            try:
                conn.modify_s(str(dn), [(ldap.MOD_ADD, 'aci',
                                         [aci.encode()])])
            except ldap.TYPE_OR_VALUE_EXISTS:
                pass


def remove_identity_acis(server):
    """Undo :func:`add_identity_acis`."""
    with server.admin() as conn:
        for dn, aci in ((constants.IPACA_SUFFIX, IPACA_ACI),
                        (MASTERS, MASTERS_ACI)):
            try:
                conn.modify_s(str(dn), [(ldap.MOD_DELETE, 'aci',
                                         [aci.encode()])])
            except (ldap.NO_SUCH_ATTRIBUTE, ldap.NO_SUCH_OBJECT):
                pass


def add_identity(server, fqdn):
    """Create the ``ipa-ca/<fqdn>`` service entry with a password."""
    principal = 'ipa-ca/%s@%s' % (fqdn, REALM)
    with server.admin() as conn:
        conn.add_s(identity_dn(fqdn), [
            ('objectClass', [b'top', b'person', b'extensibleObject']),
            ('cn', [principal.encode()]), ('sn', [b'ipa-ca']),
            ('krbPrincipalName', [principal.encode()]),
            ('userPassword', [IDENTITY_PASSWORD.encode()])])
    return identity_dn(fqdn)


def identity_pool(server, fqdn, size=2):
    """Pool bound (simple bind) as ``ipa-ca/<fqdn>``."""
    return LDAPConnectionPool(server.uri, size=size, timeout=10,
                              bind_method=BIND_SIMPLE,
                              bind_dn=identity_dn(fqdn),
                              bind_password=IDENTITY_PASSWORD)


def make_signer_certificate(ca, subject='CN=OCSP Subsystem,O=IPA.TEST',
                            key=None, serial=99, not_before=None):
    """OCSP signing certificate (``caOCSPCert`` shape) issued by *ca*.

    :returns: ``(private_key, cert_der)``
    """
    key = key or rsa.generate_private_key(public_exponent=65537,
                                          key_size=2048)
    if not_before is None:
        not_before = datetime.datetime(2026, 10, 22, tzinfo=UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name.from_rfc4514_string(subject))
        .issuer_name(ca.certificate.subject)
        .public_key(key.public_key()).serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_before + datetime.timedelta(days=730))
        .add_extension(x509.ExtendedKeyUsage(
            [x509.ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
        .add_extension(x509.OCSPNoCheck(), critical=False)
        .sign(ca.private_key, hashes.SHA256()))
    return key, cert.public_bytes(serialization.Encoding.DER)


def store_certificate(runtime, cert_der, profile_id='caIPAserviceCert'):
    """Add the record of *cert_der* (VALID); returns the CertRecord."""
    request_id = secrets.randbits(127) | (1 << 126)
    return runtime.repositories.certs.add(cert_der, 'ipara', request_id,
                                          profile_id)


def revoke(runtime, serial, reason=0, when=None, invalidity=None):
    """Mark a record revoked like ``engine.revoke_certificate``."""
    when = when or runtime.clock.now().replace(microsecond=0)
    info = codec.RevocationInfo(when, reason, invalidity)
    return runtime.repositories.certs.mark_revoked(serial, info, 'ipara',
                                                   when)


def master_crl_entry(server):
    """Raw ``cn=MasterCRL`` attributes (as Directory Manager) or None."""
    return server.entry(str(DN(constants.MASTER_CRL_DN)),
                        ['*', 'modifiersName'])
