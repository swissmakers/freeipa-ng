#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Live checks of :mod:`ipaserver.ca.client` against the Dogtag 11.9 oracle.

Every client method runs against ``dogtag1`` (FreeIPA 4.13.4 + Dogtag 11.9)
with the real RA agent certificate, including enrollment with and without
agent approval, revocation/hold/unhold, raw profile CRUD with the 409
semantics, lightweight CA create/disable/enable/delete, KRA archival and
retrieval round trips (AES and 3DES payloads, PKCS#1 v1.5 and OAEP session
keys) and the legacy servlets. Objects created here use unique ``ngclient``
names and are removed (profiles, authorities) or deactivated/revoked
(KRA records, certificates) at the end.

Two ways to run it:

* inside the oracle container, where the RA key lives (the usual way)::

    podman exec dogtag1 mkdir -p /tmp/ngclient/ipaserver/ca
    for f in __init__ constants errors client; do
        podman cp ipaserver/ca/$f.py dogtag1:/tmp/ngclient/ipaserver/ca/
    done
    podman cp ipatests/test_ipaserver/test_ca/test_client_oracle.py \\
        dogtag1:/tmp/ngclient/
    podman exec dogtag1 python3 -I /tmp/ngclient/test_client_oracle.py \\
        --ng-root /tmp/ngclient

* from pytest (``@pytest.mark.oracle``) when ``IPA_NG_ORACLE=1`` and the RA
  credentials are available as ``IPA_NG_ORACLE_RA_CERT``,
  ``IPA_NG_ORACLE_RA_KEY`` and ``IPA_NG_ORACLE_CA_BUNDLE``; otherwise the
  test is skipped (the builder container has no RA key).
"""

import base64
import os
import sys
import traceback
import uuid

try:
    import pytest
except ImportError:  # inside the oracle container
    pytest = None

ORACLE_HOST = 'dogtag1.ipa.test'
HOST_SUBJECT = 'CN=Certificate Authority,O=IPA.TEST'
SUB1_AID = '6aff87d0-0743-4dce-8e34-a0985fe8b468'
SUB3_AID = '59c87fd5-a119-4cf7-bbba-6bda611c9f59'


class CheckFailed(AssertionError):
    """One oracle expectation did not hold."""


def expect(condition, message):
    """Raise :class:`CheckFailed` with *message* unless *condition*."""
    if not condition:
        raise CheckFailed(message)


def expect_raises(cls, function, *args, **kwargs):
    """Call *function* and return the *cls* exception it must raise."""
    try:
        function(*args, **kwargs)
    except cls as e:
        return e
    except Exception as e:
        raise CheckFailed('%s raised %r, expected %s'
                          % (function.__name__, e, cls.__name__)) from e
    raise CheckFailed('%s did not raise %s' % (function.__name__,
                                               cls.__name__))


class Context:
    """Shared state of one oracle run."""

    def __init__(self, client_mod, host, ca_bundle, ra_cert, ra_key):
        self.client_mod = client_mod
        self.errors = client_mod.errors
        self.host = host
        self.ca_bundle = ca_bundle
        self.ra_cert = ra_cert
        self.ra_key = ra_key
        self.tag = uuid.uuid4().hex[:10]
        self.cleanup = []
        self.serials = []

    def client(self, **kwargs):
        """New client of the oracle (RA certificate)."""
        kwargs.setdefault('ca_bundle', self.ca_bundle)
        kwargs.setdefault('client_cert', self.ra_cert)
        kwargs.setdefault('client_key', self.ra_key)
        return self.client_mod.DogtagClient(self.host, **kwargs)

    def csr(self, cn, key_type='rsa'):
        """PEM PKCS#10 request for ``CN=<cn>,O=IPA.TEST``."""
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        from cryptography.x509.oid import NameOID
        if key_type == 'rsa':
            key = rsa.generate_private_key(public_exponent=65537,
                                           key_size=2048)
        else:
            key = ec.generate_private_key(ec.SECP256R1())
        builder = x509.CertificateSigningRequestBuilder().subject_name(
            x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME,
                                          'IPA.TEST'),
                       x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        csr = builder.sign(key, hashes.SHA256())
        return csr.public_bytes(serialization.Encoding.PEM).decode('ascii')


# ---------------------------------------------------------------------------
# checks (run in this order)
# ---------------------------------------------------------------------------

def check_discovery(ctx):
    c = ctx.client()
    expect(c.get_info()['Version'] == '11.9.0', 'info version')
    expect(c.detect_api() == 'v2', 'v2 detected')
    account = c.login('ca')
    expect(account['id'] == 'ipara', 'login as ipara: %r' % account)
    expect('Certificate Manager Agents' in account['Roles'], 'CMA role')
    c.logout('ca')
    expect(c.login('kra')['id'] == 'ipakra', 'kra login as ipakra')
    c.logout('kra')
    anonymous = ctx.client(client_cert=False)
    e = expect_raises(ctx.client_mod.HTTPStatusError, anonymous.login)
    expect(e.code == 401 and not e.json_error, 'anonymous login is 401')
    mapped = ctx.client_mod.ipa_error(e, 'login')
    expect(str(mapped) == 'PKI API login failed: invalid authentication',
           'login error mapping: %s' % mapped)
    v1 = ctx.client(api_version='rest')
    expect(v1.login('ca')['id'] == 'ipara', 'v1 login')
    v1.logout('ca')


def check_certificates(ctx):
    c = ctx.client()
    host = c.get_authority('host-authority')
    serial = host['serial']
    cert = c.get_cert(serial)
    expect(cert['SubjectDN'] == HOST_SUBJECT, 'host CA cert subject')
    expect(int(cert['id'], 16) == serial, 'cert id')
    expect(cert['Encoded'].startswith('-----BEGIN CERTIFICATE-----\n'),
           'PEM framing')
    expect(c.get_cert(hex(serial))['id'] == cert['id'], 'hex path id')
    review = c.review_cert(serial)
    expect('Nonce' not in review, 'IPA disables revocation nonces')
    e = expect_raises(ctx.errors.CertNotFoundException, c.get_cert, 31)
    expect(e.message == 'Certificate ID 0x1f not found', e.message)
    criteria = ctx.client_mod.build_cert_search_request()
    entries = c.search_certs(criteria, size=5)
    expect(len(entries) == 5, 'search size=5')
    by_issuer = c.search_certs(ctx.client_mod.build_cert_search_request(
        issuer_dn='CN=Sub One,O=IPA.TEST'), size=50)
    expect(by_issuer and all(x['IssuerDN'] == 'CN=Sub One,O=IPA.TEST'
                             for x in by_issuer), 'issuer DN search')
    page = c.search_certs(criteria, start=2, size=2)
    expect(len(page) == 2 and page[0]['id'] == entries[2]['id'],
           'search paging')
    v1 = ctx.client(api_version='rest')
    expect(v1.get_cert(serial)['id'] == cert['id'], 'v1 get_cert')


def check_enrollment(ctx):
    c = ctx.client()
    host_aid = c.get_authority('host-authority')['id']
    cn = 'ngclient-%s.ipa.test' % ctx.tag
    inputs = {'cert_request_type': 'pkcs10', 'cert_request': ctx.csr(cn)}
    [result] = c.enroll('caIPAserviceCert', inputs, issuer_id=host_aid)
    expect(result.request['requestStatus'] == 'complete',
           'raCertAuth enrollment completes: %r' % result.request)
    expect(result.request_id.startswith('0x'), 'v2 request id')
    expect(result.certificate['SubjectDN'] == 'CN=%s,O=IPA.TEST' % cn,
           'issued subject')
    ctx.serials.append(int(result.certificate['id'], 16))
    info = c.get_request(result.request_id)
    expect(info['certId'] == result.certificate['id'], 'request certId')
    # system profiles leave the request pending: review + approve
    [pending] = c.enroll('caServerCert', {
        'cert_request_type': 'pkcs10',
        'cert_request': ctx.csr('ngclient-srv-%s.ipa.test' % ctx.tag)})
    expect(pending.request['requestStatus'] == 'complete',
           'pending request approved: %r' % pending.request)
    ctx.serials.append(int(pending.certificate['id'], 16))
    [manual] = c.enroll('caServerCert', {
        'cert_request_type': 'pkcs10',
        'cert_request': ctx.csr('ngclient-man-%s.ipa.test' % ctx.tag)},
        auto_approve=False)
    expect(manual.request['requestStatus'] == 'pending', 'still pending')
    review = c.review_request(manual.request_id)
    expect('ProfilePolicySet' in review, 'review shape')
    c.approve_request(manual.request_id, review)
    approved = c.get_request(manual.request_id)
    expect(approved['requestStatus'] == 'complete', 'approved')
    ctx.serials.append(int(approved['certId'], 16))
    e = expect_raises(ctx.errors.BadRequestException, c.approve_request,
                      manual.request_id)
    expect('Request Not In Pending State' in e.message, e.message)
    # rejected by the profile constraint: no error, no certificate
    [rejected] = c.enroll('caIPAserviceCert', {
        'cert_request_type': 'pkcs10',
        'cert_request': ctx.csr('ngclient-ec-%s.ipa.test' % ctx.tag, 'ec')},
        issuer_id=host_aid)
    expect(rejected.certificate is None and
           rejected.request['requestStatus'] == 'rejected', 'EC rejected')
    e = expect_raises(ctx.errors.ConflictingOperationException, c.enroll,
                      'caIPAserviceCert', inputs, issuer_id=SUB3_AID)
    expect(e.message == 'CA not enabled: %s' % SUB3_AID, e.message)
    e = expect_raises(ctx.errors.RequestNotFoundException, c.get_request,
                      31)
    expect(e.message == 'Request ID 0x1f not found', e.message)
    e = expect_raises(ctx.errors.BadRequestException,
                      c.get_enrollment_template, 'noSuchProfile')
    mapped = ctx.client_mod.ipa_error(e, 'request_certificate')
    expect('Profile not found' in str(mapped), str(mapped))
    v1 = ctx.client(api_version='rest')
    [old] = v1.enroll('caIPAserviceCert', {
        'cert_request_type': 'pkcs10',
        'cert_request': ctx.csr('ngclient-v1-%s.ipa.test' % ctx.tag)},
        issuer_id=host_aid)
    expect(old.request_id.isdigit(), 'v1 request id is decimal')
    ctx.serials.append(int(old.certificate['id'], 16))


def check_revocation(ctx):
    c = ctx.client()
    serial = ctx.serials[0]
    info = c.revoke_cert(serial, 'Certificate_Hold')
    expect(info['operationResult'] == 'success', 'hold: %r' % info)
    expect(c.get_cert(serial).get('RevocationReason') == 6, 'reason 6')
    e = expect_raises(ctx.errors.BadRequestException, c.revoke_cert,
                      serial, 1)
    mapped = ctx.client_mod.ipa_error(e, 'revoke_certificate')
    expect(str(mapped).endswith(
        '(certificate 0x%x has already been revoked)' % serial),
        str(mapped))
    info = c.unrevoke_cert(serial)
    expect(info['operationResult'] == 'success', 'unhold')
    expect(c.get_cert(serial)['Status'] == 'VALID', 'valid again')
    info = c.unrevoke_cert(serial)
    expect(info['operationResult'] == 'error' and info['errorMessage'] ==
           'One or more certificates could not be unrevoked',
           'unrevoke of a valid cert: %r' % info)
    review = c.review_cert(serial)
    info = c.revoke_cert(serial, 4, nonce=review.get('Nonce'),
                         comments='ngclient oracle test')
    expect(info['requestType'] == 'revocation', 'revoke superseded')
    expect(c.get_cert(serial).get('RevocationReason') == 4, 'reason 4')
    e = expect_raises(ctx.errors.CertNotFoundException, c.unrevoke_cert, 31)
    expect(e.code == 404, 'unrevoke unknown')


def check_profiles(ctx):
    c = ctx.client()
    profiles = c.list_profiles()
    first = c.list_profiles(start=0, size=20)
    expect(len(first) == 20, 'one page has 20')
    expect(len(profiles) > 20, 'all pages: %d profiles' % len(profiles))
    ids = [p['profileId'] for p in profiles]
    expect(len(set(ids)) == len(ids), 'no duplicates while paging')
    expect('caIPAserviceCert' in ids, 'caIPAserviceCert listed')
    raw = c.get_profile_raw('caIPAserviceCert').decode('utf-8')
    profile_id = 'ngClient%s' % ctx.tag
    lines = [line for line in raw.splitlines()
             if not line.startswith(('profileId=', 'enable=', 'enableBy=',
                                     'desc='))]
    text = 'profileId=%s\ndesc=ngclient oracle test %s\n%s\n' % (
        profile_id, ctx.tag, '\n'.join(lines))
    ctx.cleanup.append(('profile', profile_id))
    c.create_profile_raw(text)
    stored = c.get_profile_raw(profile_id).decode('utf-8')
    expect('enable=false' in stored, 'created disabled')
    e = expect_raises(ctx.errors.ConflictingOperationException,
                      c.create_profile_raw, text)
    expect(str(ctx.client_mod.ipa_error(e, 'create_profile')) ==
           'Unable to create profile: Profile already exists', e.message)
    c.enable_profile(profile_id)
    e = expect_raises(ctx.errors.ConflictingOperationException,
                      c.enable_profile, profile_id)
    expect(e.message == 'Profile already enabled', e.message)
    e = expect_raises(ctx.errors.ConflictingOperationException,
                      c.update_profile_raw, profile_id, text)
    expect('Profile must be disabled' in e.message, e.message)
    e = expect_raises(ctx.errors.ConflictingOperationException,
                      c.delete_profile, profile_id)
    c.disable_profile(profile_id)
    e = expect_raises(ctx.errors.ConflictingOperationException,
                      c.disable_profile, profile_id)
    expect(e.message == 'Profile already disabled', e.message)
    c.update_profile_raw(profile_id, text.replace(
        'ngclient oracle test', 'ngclient oracle test (modified)'))
    expect('(modified)' in c.get_profile_raw(profile_id).decode('utf-8'),
           'update stored')
    c.delete_profile(profile_id)
    ctx.cleanup.remove(('profile', profile_id))
    e = expect_raises(ctx.errors.ProfileNotFoundException,
                      c.get_profile_raw, profile_id)
    expect(str(ctx.client_mod.ipa_error(e, 'read_profile')) ==
           'Profile ID %s not found' % profile_id, e.message)
    e = expect_raises(ctx.errors.BadRequestException, c.create_profile_raw,
                      'profileId=ngXml%s\n<?xml version="1.0"?><x/>'
                      % ctx.tag)
    expect(e.message == 'Unable to create profile: Missing class ID',
           e.message)


def check_authorities(ctx):
    from ipalib import x509
    c = ctx.client()
    authorities = c.list_authorities()
    host = [a for a in authorities if a['isHostAuthority']]
    expect(len(host) == 1, 'one host authority')
    host = host[0]
    expect(c.get_authority('host-authority')['id'] == host['id'],
           'host-authority alias')
    from ipapython.dn import DN
    cert = x509.load_der_x509_certificate(c.get_authority_cert(SUB1_AID))
    expect(DN(cert.subject) == DN('CN=Sub One,O=IPA.TEST'),
           str(cert.subject))
    chain = x509.pkcs7_to_certs(c.get_authority_chain(SUB1_AID), x509.DER)
    expect(len(chain) == 2, 'LWCA chain has two certificates')
    dn = 'CN=NG Client %s,O=IPA.TEST' % ctx.tag
    created = c.create_authority(dn, host['id'], description=dn)
    aid = created['id']
    ctx.cleanup.append(('authority', aid))
    expect(created['enabled'] is True and created['dn'] == dn, 'created')
    e = expect_raises(ctx.errors.ConflictingOperationException,
                      c.create_authority, dn, host['id'], description=dn)
    expect(e.message == "DN '%s' is used by an existing authority" % dn,
           e.message)
    e = expect_raises(ctx.errors.ConflictingOperationException,
                      c.delete_authority, aid)
    expect(e.message == 'Must disable CA before deletion', e.message)
    expect(c.disable_authority(aid)['enabled'] is False, 'disabled')
    expect(c.enable_authority(aid)['enabled'] is True, 'enabled')
    c.disable_authority(aid)
    c.delete_authority(aid)
    ctx.cleanup.remove(('authority', aid))
    e = expect_raises(ctx.errors.ResourceNotFoundException,
                      c.get_authority, aid)
    expect(str(ctx.client_mod.ipa_error(e, 'read_ca')) == e.message,
           'NotFound mapping')
    e = expect_raises(ctx.errors.BadRequestException, c.get_authority,
                      'not-a-uuid')
    e = expect_raises(ctx.errors.ForbiddenException, c.delete_authority,
                      host['id'])
    expect(e.message == 'Cannot delete the host CA', e.message)


def check_security_domain(ctx):
    c = ctx.client()
    info = ctx.client(client_cert=False).get_security_domain_info()
    hosts = c.security_domain_hosts(info, 'CA')
    expect([h['Hostname'] for h in hosts] == [ctx.host], 'domain CA hosts')
    expect(c.security_domain_hosts(info, 'KRA'), 'domain KRA hosts')
    e = expect_raises(ctx.errors.ForbiddenException,
                      c.remove_security_domain_host, 'kra',
                      'ngclient-%s.ipa.test' % ctx.tag, 443)
    mapped = ctx.client_mod.ipa_error(e, 'delete_domain')
    expect(str(mapped).startswith('403 Client Error'), str(mapped))


def check_kra(ctx):
    from ipalib import x509
    client_mod = ctx.client_mod
    c = ctx.client()
    transport = x509.load_der_x509_certificate(c.get_transport_cert())
    expect('KRA Transport' in str(transport.subject), 'transport cert')
    expect(ctx.client(api_version='rest').get_transport_cert() ==
           transport.public_bytes(x509.Encoding.DER), 'v1 transport')
    expect(c.kra_keyset() == 1, 'AES keyset')
    c.login('kra')
    try:
        vstd = c.list_keys('ipa:/users/admin/vstd', 'active')
        expect(len(vstd) == 1, 'one active vstd record')
        key_id = 'ipa:/shared/ngclient-%s' % ctx.tag
        ctx.cleanup.append(('key', key_id))
        payload = os.urandom(300)
        c.archive_data(key_id, payload)
        [info] = c.list_keys(key_id, 'active')
        kid = client_mod.key_id_from_info(info)
        expect(c.retrieve_data(kid) == payload, 'AES/PKCS#1 round trip')
        e = expect_raises(ctx.errors.BadRequestException, c.archive_data,
                          key_id, b'again')
        expect(e.message == 'Can not archive already active existing key!',
               e.message)
        # Dogtag 11.9 has keyWrap.useOAEP unset: OAEP keys are refused
        c.modify_key_status(kid, 'inactive')
        e = expect_raises(ctx.errors.PKIException, c.archive_data, key_id,
                          payload, use_oaep=True)
        mapped = client_mod.ipa_error(e, 'archive_key')
        expect(str(mapped).startswith('Unable to archive key: '),
               str(mapped))
        # the vault plugin path: client side wrapping, 3DES payload OID
        session = client_mod.generate_session_key(client_mod.DES_EDE3_CBC_OID)
        iv = client_mod.generate_nonce_iv(client_mod.DES_EDE3_CBC_OID)
        blob = b'{"data": "%s"}' % base64.b64encode(b'3des payload')
        c.archive_encrypted_data(
            key_id, 'passPhrase',
            client_mod.encrypt_payload(blob, session, iv,
                                       client_mod.DES_EDE3_CBC_OID),
            client_mod.wrap_session_key(transport, session),
            client_mod.DES_EDE3_CBC_OID, iv)
        [info] = c.list_keys(key_id, 'active')
        kid = client_mod.key_id_from_info(info)
        session = client_mod.generate_session_key(client_mod.DES_EDE3_CBC_OID)
        key_data = c.retrieve_key(
            kid, client_mod.wrap_session_key(transport, session),
            client_mod.WRAP_AES_CBC_PAD, client_mod.DES_EDE3_CBC_OID)
        plain = client_mod.decrypt_payload(
            base64.b64decode(key_data['wrappedPrivateData']), session,
            base64.b64decode(key_data['nonceData']),
            client_mod.DES_EDE3_CBC_OID)
        expect(plain == blob, '3DES round trip')
        e = expect_raises(ctx.errors.KeyNotFoundException, c.retrieve_key,
                          '0x7fffffff', b'\x00' * 256,
                          client_mod.WRAP_AES_CBC_PAD,
                          client_mod.AES_128_CBC_OID)
        expect(e.message == 'key not found to recover', e.message)
        e = expect_raises(ctx.errors.KeyNotFoundException,
                          c.modify_key_status, '0x7fffffff', 'inactive')
        expect(e.message == 'key not found to modify', e.message)
        v1 = ctx.client(api_version='rest')
        v1.login('kra')
        [v1info] = v1.list_keys(key_id, 'active')
        expect(v1info['keyURL'].startswith('https://%s/kra/v1/' % ctx.host),
               'v1 key URLs')
        v1.logout('kra')
        for info in c.list_keys(key_id, 'active'):
            c.modify_key_status(client_mod.key_id_from_info(info),
                                'inactive')
        expect(c.list_keys(key_id, 'active') == [], 'deactivated')
        ctx.cleanup.remove(('key', key_id))
    finally:
        c.logout('kra')


def check_legacy(ctx):
    from ipalib import x509
    from ipapython.dn import DN
    c = ctx.client()
    expect(c.acme_status() is True, 'ACME enabled on the oracle')
    # enabling an enabled service is a no-op (GOLD/rest/acme-admin/08)
    ctx.client(port=8443).acme_enable()
    expect(c.acme_status() is True, 'ACME still enabled')
    expect(c.get_status() == 'running', 'getStatus')
    expect(c.get_status('kra') == 'running', 'KRA getStatus')
    chain = c.get_cert_chain()
    expect(len(chain) == 1 and DN(x509.load_der_x509_certificate(
        chain[0]).subject) == DN(HOST_SUBJECT), 'getCertChain')
    result = ctx.client(port=8443).update_crl(wait=True)
    expect(result.get('crlIssuingPoint') == 'MasterCRL' and
           'Success' in (result.get('crlUpdate'),
                         result.get('crlPublished')),
           'updateCRL: %r' % result)
    e = expect_raises(ctx.client_mod.HTTPStatusError, c.update_crl)
    expect(e.code == 404, 'updateCRL is not proxied on 443')
    anonymous = ctx.client(port=8443, client_cert=False)
    e = expect_raises(ctx.client_mod.CMSError, anonymous.update_crl)
    expect(e.request_status == ctx.client_mod.CMS_STATUS_EXCEPTION,
           'anonymous updateCRL')


def finish(ctx):
    """Remove what a failed run left behind and revoke issued certs."""
    c = ctx.client()
    for kind, name in reversed(ctx.cleanup):
        try:
            if kind == 'profile':
                try:
                    c.disable_profile(name)
                except ctx.errors.CAError:
                    pass
                c.delete_profile(name)
            elif kind == 'authority':
                try:
                    c.disable_authority(name)
                except ctx.errors.CAError:
                    pass
                c.delete_authority(name)
            elif kind == 'key':
                for info in c.list_keys(name, 'active'):
                    c.modify_key_status(
                        ctx.client_mod.key_id_from_info(info), 'inactive')
        except ctx.errors.CAError as e:
            sys.stderr.write('cleanup of %s %s failed: %s\n'
                             % (kind, name, e))
    for serial in ctx.serials:
        try:
            if c.get_cert(serial)['Status'] == 'VALID':
                c.revoke_cert(serial, 'Superseded')
        except ctx.errors.CAError as e:
            sys.stderr.write('revocation of %x failed: %s\n' % (serial, e))


CHECKS = (check_discovery, check_certificates, check_enrollment,
          check_revocation, check_profiles, check_authorities,
          check_security_domain, check_kra, check_legacy)


def run_oracle_checks(client_mod, host, ca_bundle, ra_cert, ra_key,
                      out=sys.stdout):
    """Run :data:`CHECKS`; returns the list of ``(name, error)`` failures."""
    ctx = Context(client_mod, host, ca_bundle, ra_cert, ra_key)
    failures = []
    try:
        for check in CHECKS:
            try:
                check(ctx)
            except Exception as e:
                failures.append((check.__name__, e))
                out.write('FAIL %s: %s\n%s\n' % (check.__name__, e,
                                                 traceback.format_exc()))
            else:
                out.write('ok   %s\n' % check.__name__)
    finally:
        finish(ctx)
    out.write('%d checks, %d failed\n' % (len(CHECKS), len(failures)))
    return failures


def main(argv=None):
    """Script entry point inside the oracle container."""
    import argparse
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--ng-root', required=True,
                        help='directory holding ipaserver/ca/*.py')
    parser.add_argument('--host', default=ORACLE_HOST)
    parser.add_argument('--ca-bundle', default='/etc/ipa/ca.crt')
    parser.add_argument('--ra-cert', default='/var/lib/ipa/ra-agent.pem')
    parser.add_argument('--ra-key', default='/var/lib/ipa/ra-agent.key')
    args = parser.parse_args(argv)
    sys.modules['pki'] = None
    import ipaserver
    # the oracle runs FreeIPA 4.13.4, which has no ipaserver.ca package
    ipaserver.__path__.append(os.path.join(args.ng_root, 'ipaserver'))
    from ipaserver.ca import client as client_mod
    failures = run_oracle_checks(client_mod, args.host, args.ca_bundle,
                                 args.ra_cert, args.ra_key)
    return 1 if failures else 0


if pytest is not None:

    @pytest.mark.oracle
    def test_oracle_roundtrip():
        """All checks against the oracle (needs the RA credentials)."""
        names = ('IPA_NG_ORACLE_RA_CERT', 'IPA_NG_ORACLE_RA_KEY',
                 'IPA_NG_ORACLE_CA_BUNDLE')
        paths = [os.environ.get(n) for n in names]
        if not all(paths) or not all(os.path.exists(p) for p in paths):
            pytest.skip('RA credentials of the oracle not available '
                        '(%s); run this module inside dogtag1'
                        % ', '.join(names))
        from ipaserver.ca import client as client_mod
        host = os.environ.get('IPA_NG_ORACLE_HOST', ORACLE_HOST)
        failures = run_oracle_checks(client_mod, host, paths[2], paths[0],
                                     paths[1], out=sys.stderr)
        assert failures == []


if __name__ == '__main__':
    sys.exit(main())
