#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Helpers of the ACME service tests (no tests in this module).

* :class:`ACMEClient`: a scripted RFC 8555 client (jwcrypto) that signs
  flattened JWS requests and dispatches them to
  :class:`ipaserver.ca.acme.service.ACMEService` like the web layer;
* in-memory fakes of the ACME repository (same semantics as
  :class:`ipaserver.ca.storage.acme.ACMERepository`: only the fields the
  real repository persists are updated), of the CA engine (issues real
  certificates from the CSR with the test CA key), of the audit log
  (checks the per-event attribute allow-list) and of the nonce store;
* challenge "servers": :class:`HTTPChallengeStub` and
  :class:`DNSChallengeStub` answer like a provisioned web server or DNS
  zone and check the key authorization the service computed;
* :func:`make_env` composes a :class:`~ipaserver.ca.runtime.Runtime` with
  either the fakes or the real repository on the 389-ds fixture.
"""

import base64
import copy
import datetime
import functools
import json
import secrets
import threading
import urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwcrypto import jwk as jwcrypto_jwk
from jwcrypto import jws as jwcrypto_jws

from ipaserver.ca import audit as audit_mod
from ipaserver.ca import clock as clock_mod
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.acme import protocol
from ipaserver.ca.acme import validators as validators_mod
from ipaserver.ca.acme.service import ACMERequest, ACMEService
from ipaserver.ca.engine import EnrollmentResult
from ipaserver.ca.runtime import Runtime
from ipaserver.ca.storage import acme as storage_acme
from ipaserver.ca.storage.certs import CertRecord
from ipaserver.ca.storage.requests import ExtData, RequestRecord
from ipaserver.ca.x509 import csr as csr_mod

UTC = datetime.timezone.utc
CLIENT_ADDR = '10.89.150.20'


def b64url(data):
    """Unpadded base64url."""
    return protocol.b64url_encode(data)


@functools.lru_cache(maxsize=8)
def cached_rsa_key(index=0, size=2048):
    """RSA keys for CSRs (cached; key generation is slow)."""
    return rsa.generate_private_key(public_exponent=65537, key_size=size)


def make_csr(names=(), subject=None, key=None, san=None, extra=()):
    """DER of a CSR.

    :param names: SAN dNSNames (and the CN unless *subject* is given)
    :param subject: ``x509.Name``, RFC 4514 text, or None for
        ``CN=<first name>``; ``''`` for an empty subject (certbot)
    :param san: explicit list of GeneralNames (overrides *names*)
    """
    if key is None:
        key = cached_rsa_key()
    if subject is None:
        subject = x509.Name([x509.NameAttribute(
            x509.oid.NameOID.COMMON_NAME, names[0])]) if names \
            else x509.Name([])
    elif isinstance(subject, str):
        subject = x509.Name.from_rfc4514_string(subject) if subject \
            else x509.Name([])
    builder = x509.CertificateSigningRequestBuilder().subject_name(subject)
    general_names = san if san is not None else \
        [x509.DNSName(n) for n in names]
    if general_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(general_names), critical=False)
    for ext, critical in extra:
        builder = builder.add_extension(ext, critical=critical)
    return builder.sign(key, hashes.SHA256()).public_bytes(
        serialization.Encoding.DER)


def jwk_key(kind='p256'):
    """Fresh private jwcrypto key."""
    if kind == 'p256':
        return jwcrypto_jwk.JWK.generate(kty='EC', crv='P-256')
    if kind == 'p384':
        return jwcrypto_jwk.JWK.generate(kty='EC', crv='P-384')
    if kind == 'rsa':
        return jwcrypto_jwk.JWK.generate(kty='RSA', size=2048)
    if kind == 'ed25519':
        return jwcrypto_jwk.JWK.generate(kty='OKP', crv='Ed25519')
    raise ValueError(kind)


def jwk_from_private_key(private_key):
    """jwcrypto key of a cryptography private key."""
    pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    return jwcrypto_jwk.JWK.from_pem(pem)


def default_alg(key):
    """JWS algorithm for a jwcrypto key."""
    params = json.loads(key.export_public())
    if params['kty'] == 'RSA':
        return 'RS256'
    if params['kty'] == 'OKP':
        return 'EdDSA'
    return {'P-256': 'ES256', 'P-384': 'ES384',
            'P-521': 'ES512'}[params['crv']]


# ---------------------------------------------------------------------------
# Scripted ACME client
# ---------------------------------------------------------------------------

class ACMEClient:
    """Minimal RFC 8555 client driving an :class:`ACMEService` directly.

    Every request is a flattened JWS signed with jwcrypto; responses are
    :class:`~ipaserver.ca.acme.service.ACMEResponse`. The ``Replay-Nonce``
    of each response is used for the next request (RFC 8555 6.5).
    """

    def __init__(self, service, key=None, alg=None,
                 request_host='ca1.ipa.test'):
        self.service = service
        self.key = key if key is not None else jwk_key()
        self.alg = alg or default_alg(self.key)
        self.base = service.base_url
        self.request_host = request_host
        self.kid = None
        self.nonce = None
        self.last = None

    # -- low level ---------------------------------------------------------

    @property
    def public_jwk(self):
        """Public JWK dict."""
        return json.loads(self.key.export_public())

    @property
    def thumbprint(self):
        """RFC 7638 thumbprint (account id)."""
        return protocol.jwk_thumbprint(self.public_jwk)

    def key_authorization(self, token):
        """``token.thumbprint``."""
        return token + '.' + self.thumbprint

    def get_nonce(self):
        """HEAD new-nonce."""
        response = self.service.new_nonce('HEAD')
        assert response.status == 200, response.body
        return response.header('Replay-Nonce')

    def request_url(self, url):
        """The URL the web layer would pass for *url* (request host)."""
        parts = urllib.parse.urlsplit(url)
        return urllib.parse.urlunsplit(
            (parts.scheme, self.request_host, parts.path, parts.query, ''))

    def sign(self, url, payload=None, use_jwk=False, key=None, alg=None,
             nonce=None, kid=None, header_extra=None):
        """Return an :class:`ACMERequest` for *url*.

        :param payload: dict (JSON), bytes, or None (POST-as-GET)
        """
        key = key if key is not None else self.key
        alg = alg or (self.alg if key is self.key else default_alg(key))
        if nonce is None:
            nonce = self.nonce or self.get_nonce()
        self.nonce = None
        header = {'alg': alg, 'nonce': nonce, 'url': url}
        if use_jwk:
            header['jwk'] = json.loads(key.export_public())
        else:
            header['kid'] = kid or self.kid
        if header_extra:
            header.update(header_extra)
        if payload is None:
            data = b''
        elif isinstance(payload, bytes):
            data = payload
        else:
            data = json.dumps(payload).encode('utf-8')
        signed = jwcrypto_jws.JWSCore(alg, key, json.dumps(header),
                                      data).sign()
        body = json.dumps({'protected': signed['protected'],
                           'payload': signed['payload'].decode('ascii'),
                           'signature': signed['signature']})
        return ACMERequest(body.encode('ascii'), self.request_url(url),
                           remote_addr=CLIENT_ADDR)

    def dispatch(self, url, request):
        """Route *request* to the service method for *url* (like the
        ``/acme/*`` routes of the web layer)."""
        path = urllib.parse.urlsplit(url).path
        base_path = urllib.parse.urlsplit(self.base).path
        if not path.startswith(base_path + '/'):
            raise ValueError("not an ACME URL: %s" % url)
        parts = path[len(base_path) + 1:].split('/')
        service = self.service
        if parts == ['new-account']:
            return service.new_account(request)
        if parts == ['new-order']:
            return service.new_order(request)
        if parts == ['revoke-cert']:
            return service.revoke_certificate(request)
        if len(parts) == 2:
            kind, obj = parts
            handler = {'acct': service.update_account,
                       'order': service.get_order,
                       'authz': service.get_authorization,
                       'chall': service.respond_challenge,
                       'cert': service.get_certificate}.get(kind)
            if handler is not None:
                return handler(request, obj)
        if len(parts) == 3 and parts[0] == 'acct' and parts[2] == 'orders':
            return service.account_orders(request, parts[1])
        if len(parts) == 3 and parts[0] == 'order' and \
                parts[2] == 'finalize':
            return service.finalize_order(request, parts[1])
        raise ValueError("unknown ACME resource %s" % url)

    def post(self, url, payload=None, **kwargs):
        """Sign, dispatch, remember the Replay-Nonce; returns the
        response."""
        request = self.sign(url, payload, **kwargs)
        response = self.dispatch(url, request)
        self.nonce = response.header('Replay-Nonce')
        self.last = response
        return response

    # -- protocol steps ------------------------------------------------------

    def register(self, contact=None, agree=True, only_existing=None):
        """new-account; sets :attr:`kid` from ``Location``."""
        payload = {}
        if agree is not None:
            payload['termsOfServiceAgreed'] = agree
        if contact is not None:
            payload['contact'] = contact
        if only_existing is not None:
            payload['onlyReturnExisting'] = only_existing
        response = self.post(self.base + '/new-account', payload,
                             use_jwk=True)
        if response.status in (200, 201):
            self.kid = response.header('Location')
        return response

    def new_order(self, names, extra=None):
        """new-order for DNS *names*."""
        payload = {'identifiers': [{'type': 'dns', 'value': n}
                                   for n in names]}
        if extra:
            payload.update(extra)
        return self.post(self.base + '/new-order', payload)

    def get(self, url):
        """POST-as-GET."""
        return self.post(url, None)

    def challenge(self, authz, challenge_type):
        """The challenge object of *authz* (JSON) of a type."""
        for item in authz['challenges']:
            if item['type'] == challenge_type:
                return item
        raise KeyError(challenge_type)

    def finalize(self, order, csr_der):
        """finalize with a DER CSR."""
        return self.post(order['finalize'], {'csr': b64url(csr_der)})

    def revoke(self, cert_der, reason=None, key=None):
        """revoke-cert with the account key or (*key*) a certificate
        key."""
        payload = {'certificate': b64url(cert_der)}
        if reason is not None:
            payload['reason'] = reason
        if key is not None:
            return self.post(self.base + '/revoke-cert', payload,
                             use_jwk=True, key=key)
        return self.post(self.base + '/revoke-cert', payload)


# ---------------------------------------------------------------------------
# Challenge stubs
# ---------------------------------------------------------------------------

class HTTPChallengeStub:
    """http-01 validator answering like a provisioned web server."""

    def __init__(self):
        self.files = {}
        self.calls = []
        self.lock = threading.Lock()

    def provision(self, name, token, key_authorization):
        """Serve *key_authorization* at
        ``http://<name>/.well-known/acme-challenge/<token>``."""
        with self.lock:
            self.files[(name, token)] = key_authorization

    def validate(self, identifier, token, key_authorization):
        """Validator interface (design 17.3)."""
        with self.lock:
            self.calls.append((identifier, token, key_authorization))
            served = self.files.get((identifier, token))
        if served is not None and served == key_authorization:
            return validators_mod.ValidationResult(True)
        return validators_mod.ValidationResult(False, errors.IncorrectResponse(
            "Unable to validate HTTP-01 challenge at http://%s/.well-known/"
            "acme-challenge/%s\nIncorrect response" % (identifier, token)))


class DNSChallengeStub:
    """dns-01 validator answering like a provisioned DNS zone."""

    def __init__(self):
        self.records = {}
        self.calls = []
        self.lock = threading.Lock()

    def provision(self, name, key_authorization):
        """Add the TXT record ``_acme-challenge.<name>``."""
        with self.lock:
            self.records.setdefault(name, set()).add(
                protocol.dns01_digest(key_authorization))

    def validate(self, identifier, key_authorization):
        """Validator interface (design 17.3)."""
        with self.lock:
            self.calls.append((identifier, key_authorization))
            values = set(self.records.get(identifier, ()))
        if protocol.dns01_digest(key_authorization) in values:
            return validators_mod.ValidationResult(True)
        return validators_mod.ValidationResult(False, errors.DNSProblem(
            "Unable to validate DNS-01 challenge at _acme-challenge.%s\n"
            "Error: no TXT record found" % identifier))


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------

class FakeNonceStore:
    """In-memory HostNonceStore (atomic consume)."""

    def __init__(self):
        self.rows = {}
        self.lock = threading.Lock()

    def add(self, nonce, expires):
        """Store a nonce."""
        with self.lock:
            self.rows[nonce] = clock_mod.ensure_aware_utc(expires)

    def consume(self, nonce, now):
        """Consume once."""
        with self.lock:
            expires = self.rows.pop(nonce, None)
        return expires is not None and expires > now

    def purge(self, now):
        """Drop expired nonces."""
        with self.lock:
            dead = [n for n, e in self.rows.items() if e <= now]
            for n in dead:
                del self.rows[n]
        return len(dead)


def _check_id(value):
    if not isinstance(value, str) or \
            not storage_acme._ID_RE.fullmatch(value):
        raise errors.CAValueError("invalid ACME id %r" % (value,))
    return value


def _identifier_text(identifier):
    if isinstance(identifier, str):
        return identifier
    return '%s:%s' % tuple(identifier)


class FakeACMERepository:
    """In-memory ACMERepository with the same persistence rules."""

    def __init__(self):
        self.enabled = None
        self.accounts = {}
        self.orders = {}
        self.authorizations = {}
        self.challenges = {}
        self.lock = threading.Lock()
        self.writes = 0
        self.fail = None

    def _maybe_fail(self):
        if self.fail is not None:
            raise self.fail

    @staticmethod
    def _copy(record):
        return copy.deepcopy(record)

    def _add(self, table, record):
        self._maybe_fail()
        _check_id(record.id)
        with self.lock:
            if record.id in table:
                raise errors.EntryExists(record.id)
            table[record.id] = self._copy(record)
            self.writes += 1

    def _get(self, table, record_id):
        self._maybe_fail()
        _check_id(record_id)
        with self.lock:
            record = table.get(record_id)
        if record is None:
            raise errors.EntryNotFound(record_id)
        return self._copy(record)

    def get_enabled(self):
        """acmeEnabled."""
        self._maybe_fail()
        return self.enabled

    def set_enabled(self, enabled):
        """Write acmeEnabled."""
        self._maybe_fail()
        self.enabled = enabled

    def add_account(self, record):
        """Store an account."""
        assert isinstance(record, storage_acme.ACMEAccountRecord)
        self._add(self.accounts, record)

    def get_account(self, account_id):
        """Return an account."""
        return self._get(self.accounts, account_id)

    def update_account(self, account_id, status=None, contacts=None):
        """status/contacts like the real repository."""
        self._maybe_fail()
        with self.lock:
            record = self.accounts[_check_id(account_id)]
            if status is not None:
                record.status = status
            if contacts is not None:
                record.contacts = list(contacts)
            self.writes += 1

    def add_order(self, record):
        """Store an order."""
        assert isinstance(record, storage_acme.ACMEOrderRecord)
        assert record.identifiers and record.authorization_ids
        self._add(self.orders, record)

    def get_order(self, order_id):
        """Return an order."""
        return self._get(self.orders, order_id)

    @staticmethod
    def _cas(stored, expected_status):
        """``acmeStatus`` compare-and-swap of the real repository."""
        if expected_status is not None and \
                stored.status.lower() != expected_status.lower():
            raise errors.ConcurrentModification(
                "status is %s, not %s" % (stored.status, expected_status))

    def update_order(self, record, expected_status=None):
        """Persist status, error, expires, certificate id."""
        self._maybe_fail()
        with self.lock:
            stored = self.orders[_check_id(record.id)]
            self._cas(stored, expected_status)
            stored.status = record.status
            stored.error = record.error
            stored.expires = record.expires
            stored.certificate_id = record.certificate_id
            self.writes += 1

    def find_orders(self, account_id=None, authorization_id=None,
                    status=None, limit=100):
        """Search orders."""
        self._maybe_fail()
        with self.lock:
            result = [self._copy(o) for o in self.orders.values()
                      if (account_id is None or o.account_id == account_id)
                      and (authorization_id is None or
                           authorization_id in o.authorization_ids)
                      and (status is None or o.status == status)]
        return result[:limit]

    def find_order_by_certificate(self, certificate_id):
        """The order of a certificate id."""
        self._maybe_fail()
        _check_id(certificate_id)
        with self.lock:
            for order in self.orders.values():
                if order.certificate_id == certificate_id:
                    return self._copy(order)
        return None

    def add_authorization(self, record):
        """Store an authorization."""
        assert isinstance(record, storage_acme.ACMEAuthorizationRecord)
        self._add(self.authorizations, record)

    def get_authorization(self, authz_id):
        """Return an authorization."""
        return self._get(self.authorizations, authz_id)

    def update_authorization(self, record):
        """Persist status and expires."""
        self._maybe_fail()
        with self.lock:
            stored = self.authorizations[_check_id(record.id)]
            stored.status = record.status
            stored.expires = record.expires
            self.writes += 1

    def find_authorizations(self, account_id, identifier=None, status=None,
                            limit=100):
        """Search authorizations of an account."""
        self._maybe_fail()
        _check_id(account_id)
        wanted = None if identifier is None else \
            _identifier_text(identifier)
        with self.lock:
            result = [self._copy(a) for a in self.authorizations.values()
                      if a.account_id == account_id and
                      (wanted is None or
                       _identifier_text(a.identifier) == wanted) and
                      (status is None or a.status == status)]
        return result[:limit]

    def add_challenge(self, record):
        """Store a challenge."""
        assert isinstance(record, storage_acme.ACMEChallengeRecord)
        protocol.check_token(record.token)
        self._add(self.challenges, record)

    def get_challenge(self, challenge_id):
        """Return a challenge."""
        return self._get(self.challenges, challenge_id)

    def update_challenge(self, record, expected_status=None):
        """Persist status, validated_at, error."""
        self._maybe_fail()
        with self.lock:
            stored = self.challenges[_check_id(record.id)]
            self._cas(stored, expected_status)
            stored.status = record.status
            stored.validated_at = record.validated_at
            stored.error = record.error
            self.writes += 1

    def find_challenges(self, authorization_id):
        """Challenges of an authorization."""
        self._maybe_fail()
        with self.lock:
            return [self._copy(c) for c in self.challenges.values()
                    if c.authorization_id == authorization_id]

    def remove_expired(self, kind, now, limit=1000):
        """Same semantics as ACMERepository.remove_expired."""
        self._maybe_fail()
        removed = 0
        with self.lock:
            if kind == 'challenges':
                for cid in [c.id for c in self.challenges.values()
                            if c.authorization_id not in
                            self.authorizations][:limit]:
                    del self.challenges[cid]
                    removed += 1
                return removed
            table = self.orders if kind == 'orders' else self.authorizations
            dead = [r.id for r in table.values()
                    if r.expires is not None and r.expires <= now][:limit]
            for rid in dead:
                if kind == 'authorizations':
                    for cid in [c.id for c in self.challenges.values()
                                if c.authorization_id == rid]:
                        del self.challenges[cid]
                        removed += 1
                del table[rid]
                removed += 1
        return removed


class FakeRoles:
    """ServerRoles subset (``dogtag_ca_servers``)."""

    def __init__(self, dogtag=()):
        self.dogtag = list(dogtag)
        self.calls = 0
        self.fail = None

    def dogtag_ca_servers(self):
        """CA servers without the ngCA marker."""
        self.calls += 1
        if self.fail is not None:
            raise self.fail
        return list(self.dogtag)


class FakeRepositories:
    """Repositories container with the ACME fakes."""

    def __init__(self, acme=None, roles=None):
        self.acme = acme if acme is not None else FakeACMERepository()
        self.roles = roles if roles is not None else FakeRoles()


class FakeAudit:
    """AuditLog that checks the attribute allow-list (design 12)."""

    def __init__(self):
        self.records = []
        self.fail = None

    def log(self, event, subject, outcome, severity=None, **attrs):
        """Record one event."""
        if self.fail is not None:
            raise self.fail
        allowed = audit_mod.EVENT_ATTRIBUTES[event]
        unknown = set(attrs) - set(allowed)
        assert not unknown, (event, unknown)
        for value in attrs.values():
            assert value is None or isinstance(value, (str, int, bool,
                                                       float)), value
        assert outcome in (audit_mod.OUTCOME_SUCCESS,
                           audit_mod.OUTCOME_FAILURE)
        self.records.append((event, subject, outcome, attrs))

    def events(self, event):
        """Records of one event type."""
        return [r for r in self.records if r[0] == event]


class FakeCA:
    """CertificateAuthority subset used by the ACME service.

    ``enroll`` parses the CSR canonically and issues a real certificate
    (subject from the CSR, or CN from the first SAN like
    ``sanToCNDefaultImpl``; SAN copied) signed with the test CA key.
    """

    def __init__(self, clock, ca_keypair):
        self.clock = clock
        self.ca = ca_keypair
        self.records = {}
        self.calls = []
        self.revocations = []
        self.reject = None
        self.pending = False
        self.approvals = []
        self.enroll_error = None
        self.revoke_error = None
        self.chain_extra = []
        self.lock = threading.Lock()

    def add_record(self, der, status=constants.CERT_STATUS_VALID):
        """Register an existing certificate."""
        cert = x509.load_der_x509_certificate(der)
        record = CertRecord(serial=cert.serial_number, certificate=der,
                            status=status)
        with self.lock:
            self.records[cert.serial_number] = record
        return record

    def _issue(self, info):
        csr = x509.load_der_x509_csr(info.der)
        subject = csr.subject
        try:
            san = csr.extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value
        except x509.ExtensionNotFound:
            san = None
        if not list(subject) and san is not None:
            dns = san.get_values_for_type(x509.DNSName)
            subject = x509.Name([x509.NameAttribute(
                x509.oid.NameOID.COMMON_NAME, dns[0])])
        now = self.clock.now()
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.ca.certificate.subject)
            .public_key(csr.public_key())
            .serial_number(secrets.randbits(127) | (1 << 127))
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=90))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None),
                           critical=True)
        )
        if san is not None:
            builder = builder.add_extension(san, critical=False)
        cert = builder.sign(self.ca.private_key, hashes.SHA256())
        return self.add_record(cert.public_bytes(serialization.Encoding.DER))

    def enroll(self, profile_id, inputs, auth_token, authority_id=None,
               renewal=False, serial_number=None, remote_host='',
               remote_addr='', flags=()):
        """Engine enroll()."""
        self.calls.append({'profile_id': profile_id, 'inputs': dict(inputs),
                           'auth_token': auth_token,
                           'remote_addr': remote_addr})
        if self.enroll_error is not None:
            raise self.enroll_error
        info = csr_mod.parse_csr(inputs['cert_request'])
        request_id = secrets.randbits(127) | (1 << 127)
        if self.reject is not None:
            request = RequestRecord(request_id, 'enrollment', 'rejected',
                                    ExtData({'error': self.reject}))
            return [EnrollmentResult(request, None)]
        if self.pending:
            request = RequestRecord(request_id, 'enrollment', 'pending',
                                    ExtData())
            self._pending_info = info
            return [EnrollmentResult(request, None)]
        record = self._issue(info)
        request = RequestRecord(request_id, 'enrollment', 'complete',
                                ExtData())
        return [EnrollmentResult(request, record)]

    def approve_request(self, request_id, agent):
        """Engine approve_request()."""
        self.approvals.append((request_id, agent))
        record = self._issue(self._pending_info)
        request = RequestRecord(request_id, 'enrollment', 'complete',
                                ExtData())
        return EnrollmentResult(request, record)

    def get_certificate(self, serial):
        """Engine get_certificate()."""
        with self.lock:
            record = self.records.get(serial)
        if record is None:
            raise errors.CertNotFoundException(
                "Certificate ID 0x%x not found" % serial)
        return record

    def certificate_chain(self, record):
        """cert + issuer chain."""
        return [record.certificate, self.ca.der] + list(self.chain_extra)

    def revoke_certificate(self, serial, reason, agent,
                           invalidity_date=None, comments=None,
                           allow_ca=False, require_ca=False):
        """Engine revoke_certificate()."""
        if self.revoke_error is not None:
            raise self.revoke_error
        record = self.get_certificate(serial)
        if record.status == constants.CERT_STATUS_REVOKED:
            raise errors.BadRequestException(
                "certificate #%x has already been revoked" % serial)
        if record.is_ca and not allow_ca:
            raise errors.UnauthorizedException(
                "Certificate 0x%x is a CA signing certificate" % serial)
        self.revocations.append((serial, reason, agent))
        with self.lock:
            self.records[serial] = CertRecord(
                serial=serial, certificate=record.certificate,
                status=constants.CERT_STATUS_REVOKED)
        return RequestRecord(secrets.randbits(127) | (1 << 127),
                             'revocation', 'complete', ExtData())


# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------

class ACMEEnv:
    """A runtime with the ACME service and its collaborators."""

    def __init__(self, config, clock, ca, audit, repositories=None,
                 pool=None, http=None, dns=None, validators=None,
                 token=None):
        self.config = config
        self.clock = clock
        self.ca = ca
        self.audit = audit
        self.http = http if http is not None else HTTPChallengeStub()
        self.dns = dns if dns is not None else DNSChallengeStub()
        self.nonce_store = FakeNonceStore()
        if validators is None:
            validators = {constants.ACME_CHALLENGE_HTTP01: self.http,
                          constants.ACME_CHALLENGE_DNS01: self.dns}
        builders = {
            'audit': lambda rt: audit,
            'acme': lambda rt: ACMEService(rt, nonce_store=self.nonce_store,
                                           validators=validators),
        }
        if ca is not None:
            # None: the real CertificateAuthority (engine.py)
            builders['ca'] = lambda rt: ca
        if repositories is not None:
            builders['repositories'] = lambda rt: repositories
        kwargs = {}
        if pool is not None:
            kwargs['pool_factory'] = lambda cfg: pool
        if token is not None:
            kwargs['token_factory'] = lambda cfg, clk: token
        self.runtime = Runtime(config, clock=clock, builders=builders,
                               **kwargs)
        self.service = self.runtime.acme
        self.repo = self.runtime.repositories.acme
        if ca is None:
            self.ca = self.runtime.ca

    def client(self, key=None, **kwargs):
        """A new scripted client."""
        return ACMEClient(self.service, key=key, **kwargs)

    def enable(self):
        """acmeEnabled: TRUE."""
        self.service.set_enabled(True, None)


ACME_TEST_SECTION = {
    'dogtag_compatible_keys': 'false',
}


def make_env(config, clock, ca_keypair, ldap_pool=None, roles=None,
             **kwargs):
    """Build an :class:`ACMEEnv` (fakes, or the real repository when
    *ldap_pool* is given) with ACME enabled."""
    ca = FakeCA(clock, ca_keypair)
    audit = FakeAudit()
    if ldap_pool is None:
        repositories = FakeRepositories(roles=roles)
        env = ACMEEnv(config, clock, ca, audit, repositories=repositories,
                      **kwargs)
    else:
        env = ACMEEnv(config, clock, ca, audit, pool=ldap_pool, **kwargs)
    env.enable()
    return env


def complete_challenge(env, client, authz_url, challenge_type='dns-01'):
    """Provision and answer one challenge; returns the challenge
    response."""
    authz = client.get(authz_url).json()
    challenge = client.challenge(authz, challenge_type)
    name = authz['identifier']['value']
    ka = client.key_authorization(challenge['token'])
    if challenge_type == 'dns-01':
        env.dns.provision(name, ka)
    else:
        env.http.provision(name, challenge['token'], ka)
    return client.post(challenge['url'], {})


def issue(env, client, names, challenge_type='dns-01', csr=None):
    """Full flow; returns ``(order JSON after finalize, response)``."""
    order_response = client.new_order(names)
    assert order_response.status == 201, order_response.body
    order = order_response.json()
    for authz_url in order['authorizations']:
        response = complete_challenge(env, client, authz_url,
                                      challenge_type)
        assert response.json()['status'] == 'valid', response.body
    order = client.get(order_response.header('Location')).json()
    assert order['status'] == 'ready', order
    if csr is None:
        csr = make_csr([n for n in names])
    response = client.finalize(order, csr)
    return response.json(), response


def pem_to_ders(text):
    """DER list of a PEM certificate chain."""
    if isinstance(text, bytes):
        text = text.decode('ascii')
    result = []
    for block in text.split('-----BEGIN CERTIFICATE-----')[1:]:
        body = block.split('-----END CERTIFICATE-----')[0]
        result.append(base64.b64decode(''.join(body.split())))
    return result
