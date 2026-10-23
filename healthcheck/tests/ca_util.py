#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Test helpers of the ipahealthcheck.ca checks: fake ipa-ca runs, a fake
ipa-ca.conf and throwaway certificates."""

from datetime import datetime, timedelta, timezone
import json

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ipalib.x509 import IPACertificate

from ipahealthcheck.ca.plugin import ToolResult, TOOL_DATETIME_FORMAT

REALM = 'IPA.EXAMPLE'


def utcnow():
    return datetime.now(tz=timezone.utc)


def tool_time(value):
    """A datetime as printed by ipa-ca --json"""
    return value.strftime(TOOL_DATETIME_FORMAT)


class FakeTool:
    """Replacement of ipahealthcheck.ca.plugin.run_ipa_ca

       :param results: dict of argument tuple -> data (dict, printed as
                       JSON, exit code 0), ToolResult or None (tool
                       missing)
    """
    def __init__(self, results):
        self.results = results
        self.calls = []

    def __call__(self, args):
        args = tuple(args)
        self.calls.append(args)
        value = self.results.get(args, KeyError)
        if value is KeyError:
            return ToolResult(2, None, '', 'ipa-ca: error: unexpected %s'
                              % ' '.join(args))
        if value is None:
            return ToolResult(None, None, '', 'No such file or directory')
        if isinstance(value, ToolResult):
            return value
        return ToolResult(0, value, json.dumps(value), '')


class Section:
    def __init__(self, **values):
        self.__dict__.update(values)


class FakeConfig:
    """The parts of ipaserver.ca.config.CAConfig the checks read"""
    def __init__(self, run_dir='/run/ipa-ca',
                 audit_log='/var/log/ipa-ca/audit.log',
                 audit_enabled=True, audit_signed=True,
                 token_type='nss', module='', token_name='internal',
                 timezone_name='Europe/Zurich'):
        self.paths = Section(run_dir=run_dir, audit_log=audit_log)
        self.audit = Section(enabled=audit_enabled, signed=audit_signed)
        self.token = Section(type=token_type, module=module,
                             token_name=token_name)
        self.timezone = Section(key=timezone_name)


def name(cn, org=REALM):
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def make_cert(subject, key, issuer=None, issuer_key=None, days=365,
              not_before=None, ca=False, eku=None, serial=None):
    """Return a cryptography certificate

       Without issuer the certificate is self-signed.
    """
    if issuer is None:
        issuer_name, signer = subject, key
    else:
        issuer_name, signer = issuer.subject, issuer_key
    if not_before is None:
        not_before = utcnow() - timedelta(days=1)
    builder = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer_name
    ).public_key(
        key.public_key()
    ).serial_number(
        serial or x509.random_serial_number()
    ).not_valid_before(
        not_before
    ).not_valid_after(
        not_before + timedelta(days=days)
    ).add_extension(
        x509.BasicConstraints(ca=ca, path_length=None), critical=True
    )
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku),
                                        critical=False)
    return builder.sign(signer, hashes.SHA256())


class PKI:
    """A host CA with system certificates and the IPA RA certificate"""
    def __init__(self):
        self.ca_key = new_key()
        self.ca_cert = make_cert(name('Certificate Authority'), self.ca_key,
                                 days=7300, ca=True)
        self.certs = {'caSigningCert cert-pki-ca': self.ca_cert}
        self.keys = {'caSigningCert cert-pki-ca': self.ca_key}
        for nickname, cn, eku in (
            ('ocspSigningCert cert-pki-ca', 'OCSP Subsystem',
             [ExtendedKeyUsageOID.OCSP_SIGNING]),
            ('subsystemCert cert-pki-ca', 'CA Subsystem', None),
            ('auditSigningCert cert-pki-ca', 'CA Audit', None),
            ('transportCert cert-pki-kra', 'KRA Transport Certificate',
             None),
            ('storageCert cert-pki-kra', 'KRA Storage Certificate', None),
            ('auditSigningCert cert-pki-kra', 'KRA Audit', None),
        ):
            self.issue(nickname, cn, eku=eku)
        self.ra_key = new_key()
        self.ra_cert = make_cert(name('IPA RA'), self.ra_key,
                                 issuer=self.ca_cert,
                                 issuer_key=self.ca_key, days=730)

    def issue(self, nickname, cn, eku=None, **kw):
        key = new_key()
        self.keys[nickname] = key
        self.certs[nickname] = make_cert(name(cn), key, issuer=self.ca_cert,
                                         issuer_key=self.ca_key, eku=eku,
                                         **kw)
        return self.certs[nickname]

    def ipa_certificate(self, nickname):
        return IPACertificate(self.certs[nickname])

    def ca_crt(self, path, extra=()):
        """Write /etc/ipa/ca.crt"""
        with open(path, 'wb') as f:
            for cert in (self.ca_cert,) + tuple(extra):
                f.write(cert.public_bytes(serialization.Encoding.PEM))
        return path

    def token_list(self, nicknames, key=True):
        """The data of ipa-ca token list --json"""
        rows = []
        for nickname in nicknames:
            cert = self.certs[nickname]
            rows.append({
                'nickname': nickname,
                'key': key,
                'serial': '0x%x' % cert.serial_number,
                'subject': cert.subject.rfc4514_string(),
                'issuer': cert.issuer.rfc4514_string(),
                'not_before': tool_time(cert.not_valid_before_utc),
                'not_after': tool_time(cert.not_valid_after_utc),
            })
        return {'certificates': rows, 'keys_without_cert': []}
