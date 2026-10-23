#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ACME accounts, orders, authorizations, challenges, finalize, revoke.

Lifecycle of Dogtag 11.9 ``ACMEEngine``, ``ACMEChallengeProcessor`` and
the ``ACME*Servlet`` classes
(``base/acme/src/main/java/org/dogtagpki/acme/server``;
``AN/dogtag-data-and-semantics.md`` 5; ``doc/ng/ca-design.md`` 9.7, 10.6,
17.4) on top of :mod:`ipaserver.ca.acme.protocol`,
:mod:`ipaserver.ca.acme.validators`, the Dogtag ACME records of
:mod:`ipaserver.ca.storage.acme` (``ou=acme,o=ipaca``) and the CA engine
(profile ``[acme] profile``, ``acmeIPAServerCert``).

Binding request processing order of every POST: size bound,
``parse_jws``, ``check_request_url``, nonce consumption,
``check_key_reference``, key lookup (account must be ``valid``),
``verify_jws``, then the **ownership check**: an order, authorization,
challenge or certificate is used only when its ``account_id`` equals the
JWS-authenticated account (else ``unauthorized``).

Behaviour compared with Dogtag (all RFC 8555 conformant):

* challenge validation is synchronous; the response already carries
  ``valid`` or ``invalid`` (D-CA-21); a process-local guard keeps one
  validation per challenge at a time, and at most ``[acme]
  max_concurrent_validations`` run at once per process (each holds a
  request thread for up to the validator timeout); a challenge POST
  beyond that is ``rateLimited`` with ``Retry-After`` and the challenge
  stays ``pending`` (Dogtag validates in an unbounded background thread
  per challenge);
* every authorization has its own token; wildcard authorizations offer
  only ``dns-01`` (RFC 8555 8.3);
* identifiers are lower-cased and de-duplicated; ``notBefore``/
  ``notAfter`` in a new order are refused (RFC 8555 7.4);
* finalize checks the CSR before the order becomes ``processing``: exactly
  the order's DNS names (CN + SAN dNSNames, wildcards re-prefixed), only
  ``dNSName`` SAN entries, only CN attributes in the subject, a key other
  than the account key; any failure makes the order ``invalid`` with
  ``acmeError``;
* deactivating an account invalidates its pending and ready orders and
  deactivates its pending and valid authorizations (RFC 8555 7.3.6);
* revocation is authorized by the account that owns the order of the
  certificate, by an account holding valid authorizations for every
  identifier of the certificate (Dogtag ``validateRevocation``; strict
  wildcard matching, certificates with non-DNS SAN entries never match),
  or by a JWS signed with the certificate key; CA certificates are never
  revoked through ACME;
* errors are RFC 8555 problem documents carrying a fresh
  ``Replay-Nonce`` (Dogtag answers most of them with an HTML 500 page).

Nothing here touches the network or LDAP at import time. Owner: W2-acme.
"""

import base64
import binascii
import datetime
import hmac
import json
import logging
import os
import re
import threading
import time

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization

from ipalib import x509 as ipa_x509
from ipapython.dn import DN

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.acme import protocol
from ipaserver.ca.profile.context import AuthToken
from ipaserver.ca.storage.acme import (
    ACMEAccountRecord, ACMEAuthorizationRecord, ACMEChallengeRecord,
    ACMEOrderRecord)
from ipaserver.ca.x509 import algorithms
from ipaserver.ca.x509 import csr as csr_mod
from ipaserver.ca.x509 import names

logger = logging.getLogger(__name__)

__all__ = ['ACMERequest', 'ACMEResponse', 'ACMEService',
           'CONTENT_TYPE_PEM_CHAIN', 'DISABLED_MESSAGE']

#: body of every protocol response while ``acmeEnabled`` is not TRUE
#: (``ACMEEnableFilter``, oracle ``GOLD/rest/acme-admin/05-06``)
DISABLED_MESSAGE = b'ACME service is disabled'
CONTENT_TYPE_PEM_CHAIN = 'application/pem-certificate-chain'
CONTENT_TYPE_TEXT = 'text/plain'

#: order of the challenges offered per authorization (Dogtag lists the
#: validators in this order, oracle exchanges 10 and 20)
CHALLENGE_TYPES = (constants.ACME_CHALLENGE_DNS01,
                   constants.ACME_CHALLENGE_HTTP01)
#: RFC 5280 reason codes accepted by ``revoke-cert``; 7 is unused and 8
#: (removeFromCRL) would release a hold (design 17.4)
REVOCATION_REASONS = frozenset((0, 1, 2, 3, 4, 5, 6, 9, 10))

#: resource bounds (design 4.6)
MAX_ORDER_IDENTIFIERS = 100
MAX_PENDING_ORDERS = 300
MAX_ACCOUNT_ORDERS = 1000
MAX_CONTACTS = 10
MAX_CONTACT_LENGTH = 320
MAX_CASCADE = 1000
MAX_REVOCATION_AUTHORIZATIONS = 100
MAX_URL_LENGTH = 8192
MAX_REMOTE_ADDR_LENGTH = 128
MAINTENANCE_BATCH = 1000
MAINTENANCE_ROUNDS = 10
#: seconds the "Dogtag ACME peer present" answer is cached
ROLES_CACHE_TTL = 60
#: attempts to find a free random id for a new object
ID_ATTEMPTS = 5
#: Retry-After seconds for objects in the processing state
PROCESSING_RETRY_AFTER = 1

_STATUS_PENDING = constants.ACME_STATUS_PENDING
_STATUS_READY = constants.ACME_STATUS_READY
_STATUS_PROCESSING = constants.ACME_STATUS_PROCESSING
_STATUS_VALID = constants.ACME_STATUS_VALID
_STATUS_INVALID = constants.ACME_STATUS_INVALID
_STATUS_DEACTIVATED = constants.ACME_STATUS_DEACTIVATED
_STATUS_EXPIRED = constants.ACME_STATUS_EXPIRED

_OBJECT_ID_RE = re.compile(r'\A[A-Za-z0-9_-]{1,128}\Z')
_B64_FIELD_RE = re.compile(r'\A[A-Za-z0-9_+/-]*\Z')
_EMAIL_LOCAL_RE = re.compile(r"\A[A-Za-z0-9!#$%&'*+/=^_`{|}~.-]{1,64}\Z")
_DNS_LABEL_RE = re.compile(
    r'\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z')

_ACCOUNT_DOES_NOT_EXIST = (
    "Account does not exist on the server: %s\n"
    "Remove the account from the client, for example:\n"
    "$ rm -rf /etc/letsencrypt/accounts/<ACME server>")


def _clip(text, limit=64):
    """Printable, length-limited rendering of a client value."""
    text = str(text)
    text = ''.join(c if c.isprintable() else '?' for c in text)
    if len(text) > limit:
        return text[:limit - 3] + '...'
    return text


def _expired(expires, now):
    return expires is not None and expires <= now


def _order_status(order, now):
    """Effective order status: unfinished orders past ``expires`` are
    ``invalid`` (RFC 8555 7.1.6)."""
    if order.status in (_STATUS_PENDING, _STATUS_READY,
                        _STATUS_PROCESSING) and \
            _expired(order.expires, now):
        return _STATUS_INVALID
    return order.status


def _authorization_status(authz, now):
    """Effective authorization status: pending and valid authorizations
    past ``expires`` are ``expired`` (RFC 8555 7.1.6)."""
    if authz.status in (_STATUS_PENDING, _STATUS_VALID) and \
            _expired(authz.expires, now):
        return _STATUS_EXPIRED
    return authz.status


def _problem_json(problem):
    """``acmeError`` value of an ACME problem (compact JSON object)."""
    return json.dumps(problem.to_dict(), sort_keys=True,
                      separators=(',', ':'), ensure_ascii=True)


def _problem_from_json(text):
    """Decode a stored ``acmeError``; None for unusable values."""
    if not text:
        return None
    try:
        value = json.loads(text)
    except ValueError:
        return None
    if not isinstance(value, dict):
        return None
    try:
        return errors.ACMEProblem.from_dict(value).to_dict()
    except errors.CAError:
        return None


def _spki_der(public_key):
    return public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)


def _decode_der_field(value, what, problem, max_size):
    """Decode the base64url DER value of a payload member.

    base64url without padding is required by RFC 8555; padding and the
    standard alphabet are tolerated like Dogtag (``Utils.base64decode``),
    the value is integrity protected by the JWS signature.
    """
    if not isinstance(value, str) or not value:
        raise problem("%s is missing or not a string" % what)
    text = value.strip().rstrip('=')
    if len(text) > max_size or not _B64_FIELD_RE.match(text) or \
            len(text) % 4 == 1:
        raise problem("%s is not valid base64url" % what)
    text = text.replace('+', '-').replace('/', '_')
    try:
        data = base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise problem("%s is not valid base64url" % what)
    if not data:
        raise problem("%s is empty" % what)
    return data


def _check_contacts(value):
    """Validate ``contact`` (RFC 8555 7.3: ``mailto:`` URLs only)."""
    if not isinstance(value, list):
        raise errors.Malformed("contact must be a list of URLs")
    if len(value) > MAX_CONTACTS:
        raise errors.InvalidContact("At most %d contact URLs are allowed"
                                    % MAX_CONTACTS)
    result = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise errors.InvalidContact("Contact URL must be a non-empty "
                                        "string")
        if len(item) > MAX_CONTACT_LENGTH or not item.isascii() or \
                not item.isprintable() or ' ' in item:
            raise errors.InvalidContact("Invalid contact URL %s"
                                        % _clip(item))
        scheme, sep, address = item.partition(':')
        if not sep or scheme.lower() != 'mailto':
            raise errors.UnsupportedContact(
                "Contact URL %s is not supported; only mailto: URLs are "
                "accepted" % _clip(item))
        local, at, domain = address.rpartition('@')
        if not at or not _EMAIL_LOCAL_RE.match(local) or \
                local.startswith('.') or local.endswith('.') or \
                '..' in local or not domain or len(domain) > 253 or \
                not all(_DNS_LABEL_RE.match(label)
                        for label in domain.split('.')):
            # also rejects hfields ('?') and address lists (',')
            raise errors.InvalidContact("Invalid contact address %s"
                                        % _clip(item))
        if item not in result:
            result.append(item)
    return result


def _expect_no_payload(message):
    """POST-as-GET: empty payload (an empty JSON object is tolerated)."""
    payload = message.json_payload()
    if payload:
        raise errors.Malformed("This resource only accepts POST-as-GET "
                               "requests")


def _pem_chain(chain):
    """RFC 7468 strict PEM of a certificate chain (RFC 8555 9.1)."""
    parts = []
    for der in chain:
        cert = ipa_x509.load_der_x509_certificate(der)
        parts.append(cert.public_bytes(
            serialization.Encoding.PEM).decode('ascii'))
    return ''.join(parts).encode('ascii')


def _certificate_names(cert):
    """ACME identifiers of an issued certificate (revocation case 2).

    :returns: set of ``(name, wildcard)``, or None when the certificate
        names something that is not a DNS identifier
    """
    try:
        values = [attr.value for attr in cert.subject.get_attributes_for_oid(
            crypto_x509.oid.NameOID.COMMON_NAME)]
        try:
            san = cert.extensions.get_extension_for_class(
                crypto_x509.SubjectAlternativeName).value
        except crypto_x509.ExtensionNotFound:
            san = ()
    except ValueError:
        return None
    for general_name in san:
        if not isinstance(general_name, crypto_x509.DNSName):
            return None
        values.append(general_name.value)
    result = set()
    for value in values:
        if not isinstance(value, str):
            return None
        value = value.lower()
        wildcard = value.startswith('*.')
        try:
            name, _wildcard = protocol.parse_dns_identifier(
                value, allow_wildcard=True)
        except errors.ACMEProblem:
            return None
        result.add((name, wildcard))
    return result or None


class ACMERequest:
    """One JWS-protected ACME POST as received by the web layer.

    :param body: raw request body (bytes)
    :param url: URL of the request: scheme, host (and port when not the
        default) plus the raw ``REQUEST_URI`` path and query
        (``check_request_url``, design 17.2)
    :param remote_addr: client address (audit and the request record)
    """

    __slots__ = ('body', 'url', 'remote_addr')

    def __init__(self, body, url, remote_addr=None):
        if isinstance(body, (bytearray, memoryview)):
            body = bytes(body)
        if not isinstance(body, bytes):
            raise errors.CAValueError("ACME request body must be bytes")
        if not isinstance(url, str) or not url or \
                len(url) > MAX_URL_LENGTH or not url.isascii() or \
                not url.isprintable():
            raise errors.CAValueError("invalid ACME request URL")
        if remote_addr is not None and (
                not isinstance(remote_addr, str) or
                len(remote_addr) > MAX_REMOTE_ADDR_LENGTH or
                not remote_addr.isprintable()):
            raise errors.CAValueError("invalid remote address")
        self.body = body
        self.url = url
        self.remote_addr = remote_addr or None

    def __repr__(self):
        return '<ACMERequest %s (%d bytes)>' % (self.url, len(self.body))


class ACMEResponse:
    """HTTP-level result of an ACME operation.

    :ivar status: HTTP status code
    :ivar body: dict (JSON), bytes or None
    :ivar headers: list of ``(name, value)``
    :ivar content_type: media type of the body or None
    """

    __slots__ = ('status', 'body', 'headers', 'content_type')

    def __init__(self, status, body=None, headers=(), content_type=None):
        self.status = status
        self.body = body
        self.headers = list(headers)
        self.content_type = content_type

    def header(self, name):
        """Return the first value of header *name* or None."""
        name = name.lower()
        for key, value in self.headers:
            if key.lower() == name:
                return value
        return None

    def header_values(self, name):
        """Return every value of header *name*."""
        name = name.lower()
        return [value for key, value in self.headers if key.lower() == name]

    def body_bytes(self):
        """Return the body as bytes (dicts as compact ASCII JSON, member
        order kept like Dogtag's Jackson output)."""
        if self.body is None:
            return b''
        if isinstance(self.body, bytes):
            return self.body
        return json.dumps(self.body, separators=(',', ':'),
                          ensure_ascii=True).encode('ascii')

    def json(self):
        """Return the body as a JSON value (tests, web layer)."""
        if isinstance(self.body, dict):
            return self.body
        return json.loads(self.body_bytes())

    def __repr__(self):
        return '<ACMEResponse %d %s>' % (self.status, self.content_type)


class ACMEService:
    """Thread-safe ACME service.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`
    :param nonce_store: host-local nonce store (default
        :class:`ipaserver.ca.acme.nonces.HostNonceStore` below
        ``[paths] run_dir``); anything with ``add``/``consume``/``purge``
    :param validators: optional ``{challenge type: validator}`` (tests);
        default validators are built from the configuration on first use
    """

    def __init__(self, runtime, nonce_store=None, validators=None):
        self.runtime = runtime
        self.config = runtime.config
        self.clock = runtime.clock
        acme = self.config.acme
        self.base_url = self.config.acme_base_url.rstrip('/')
        # validates the URL once (pure computation)
        protocol.directory_url(self.base_url)
        self.allowed_hosts = protocol.allowed_hosts_from_config(self.config)
        self.max_jws_size = int(acme.max_jws_size)
        self.profile_id = acme.profile
        self.allow_wildcard = bool(acme.wildcard)
        self.nonce_retention = int(acme.nonce_retention)
        self.authorization_retention = datetime.timedelta(
            seconds=int(acme.authorization_retention))
        self.valid_authorization_retention = datetime.timedelta(
            seconds=int(acme.valid_authorization_retention))
        self.order_retention = datetime.timedelta(
            seconds=int(acme.order_retention))
        # validation runs in the request thread (D-CA-21): bound how many
        # threads of this process it may hold (design 10.6)
        self.max_concurrent_validations = int(
            acme.max_concurrent_validations)
        self._validation_slots = threading.BoundedSemaphore(
            self.max_concurrent_validations)
        # a slot is held for about the longer validator timeout at most
        self.validation_retry_after = max(int(acme.http01_timeout),
                                          int(acme.dns01_timeout))
        self._nonce_store = nonce_store
        self._nonces = None
        self._validators = dict(validators or {})
        for name in self._validators:
            if name not in CHALLENGE_TYPES:
                raise errors.CAValueError("unknown challenge type %r"
                                          % (name,))
        self._lock = threading.Lock()
        self._busy = {'challenge': set(), 'order': set()}
        self._dogtag_peers = None

    # -- infrastructure -----------------------------------------------------

    @property
    def repository(self):
        """:class:`ipaserver.ca.storage.acme.ACMERepository`."""
        return self.runtime.repositories.acme

    @property
    def nonces(self):
        """:class:`ipaserver.ca.acme.protocol.NonceManager` (lazy)."""
        manager = self._nonces
        if manager is not None:
            return manager
        with self._lock:
            if self._nonces is None:
                store = self._nonce_store
                if store is None:
                    from ipaserver.ca.acme import nonces as nonces_mod
                    store = nonces_mod.HostNonceStore(
                        os.path.join(self.config.paths.run_dir,
                                     nonces_mod.NONCE_DB_NAME),
                        max_entries=int(self.config.acme.max_nonces),
                        clock=self.clock)
                    self._nonce_store = store
                self._nonces = protocol.NonceManager(
                    store, self.clock, self.nonce_retention)
            return self._nonces

    def _validator(self, challenge_type):
        with self._lock:
            validator = self._validators.get(challenge_type)
            if validator is None:
                from ipaserver.ca.acme import validators as validators_mod
                validator = validators_mod.get_validator(challenge_type,
                                                         self.config)
                self._validators[challenge_type] = validator
            return validator

    def _now(self):
        # ACME LDAP times have second precision
        return self.clock.now().replace(microsecond=0)

    def _issuer_token(self):
        """Internal AuthToken of the ACME issuer ``acme-<fqdn>``
        (design 17.4; Dogtag ``PKIIssuer`` logs in as this user with
        ``passwdUserDBAuthMgr``, whose ``auth_token.authmanagerid`` and
        ``authmgrinstname`` the request record carries,
        ``GOLD/requests/enrollment-acme.ldif``)."""
        uid = constants.acme_user_uid(self.config.general.host)
        return AuthToken(constants.AUTHMGR_PASSWD_USERDB, uid,
                         user_dn=str(DN(('uid', uid), constants.PEOPLE_DN)),
                         groups=(constants.GROUP_ACME_ADMINS,),
                         attributes={'authmanagerid':
                                     constants.AUTHMGR_PASSWD_USERDB},
                         auth_time=self.clock.now_ms())

    def _claim(self, kind, key):
        with self._lock:
            busy = self._busy[kind]
            if key in busy:
                return False
            busy.add(key)
            return True

    def _release(self, kind, key):
        with self._lock:
            self._busy[kind].discard(key)

    def _audit(self, event, subject, outcome, request=None, **attrs):
        """Write an audit record; failures are logged (the engine audits
        issuance and revocation itself and fails closed there)."""
        if request is not None and request.remote_addr:
            attrs['ClientAddress'] = request.remote_addr
        try:
            self.runtime.audit.log(event, subject, outcome, **attrs)
        except Exception as e:
            logger.error("cannot write ACME audit event %s: %s", event, e)

    def _dogtag_compatible(self):
        """True when new accounts must use keys Dogtag 11.9 verifies
        (``[acme] dogtag_compatible_keys``, design 10.6)."""
        mode = self.config.acme.dogtag_compatible_keys
        if mode == 'true':
            return True
        if mode == 'false':
            return False
        now = time.monotonic()
        with self._lock:
            cached = self._dogtag_peers
            if cached is not None and cached[0] > now:
                return cached[1]
        try:
            peers = bool(self.runtime.repositories.roles.dogtag_ca_servers())
            ttl = ROLES_CACHE_TTL
        except errors.StorageError as e:
            # fail closed: restrict keys while the topology is unknown
            logger.warning("cannot read the CA servers, assuming Dogtag "
                           "ACME peers: %s", e)
            peers, ttl = True, 5
        with self._lock:
            self._dogtag_peers = (now + ttl, peers)
        return peers

    # -- responses ----------------------------------------------------------

    def _fresh_nonce(self):
        try:
            return self.nonces.new_nonce()
        except Exception as e:
            logger.error("cannot create an ACME nonce: %s", e)
            return None

    def _headers(self, links=()):
        """``Replay-Nonce`` (when one can be created), *links* and the
        index link (every response to a POST, design 9.7)."""
        headers = []
        value = self._fresh_nonce()
        if value is not None:
            headers.append(protocol.replay_nonce_header(value))
        headers.extend(links)
        headers.append(protocol.index_link(self.base_url))
        return headers

    def _json(self, status, body, headers=(), links=()):
        return ACMEResponse(status, body,
                            self._headers(links=links) + list(headers),
                            constants.CONTENT_TYPE_JSON)

    def _problem(self, problem):
        """Problem document response with a fresh ``Replay-Nonce``."""
        return ACMEResponse(problem.status, protocol.problem_document(problem),
                            self._headers(),
                            constants.CONTENT_TYPE_PROBLEM_JSON)

    @staticmethod
    def _disabled(method='POST'):
        body = b'' if method == 'HEAD' else DISABLED_MESSAGE
        return ACMEResponse(503, body, [], CONTENT_TYPE_TEXT)

    def _run(self, name, operation, *args, method='POST'):
        """Run a protocol operation behind the enable switch; every ACME
        problem and infrastructure failure becomes a problem document."""
        try:
            if not self.is_enabled():
                return self._disabled(method)
            return operation(*args)
        except errors.ACMEProblem as problem:
            logger.info("ACME %s: %s %s", name, problem.problem_type,
                        problem.detail.replace('\n', ' '))
            return self._problem(problem)
        except (errors.StorageUnavailable, errors.TokenNotReady,
                errors.ServiceUnavailableException) as e:
            logger.error("ACME %s: service unavailable: %s", name, e)
            return self._problem(errors.ServerInternal(
                "Service temporarily unavailable", status=503))
        except Exception:
            logger.exception("ACME %s failed", name)
            return self._problem(errors.ServerInternal(
                "Internal server error"))

    # -- request authentication ------------------------------------------

    def _parse(self, request, endpoint):
        """Size bound, JWS syntax, URL, nonce and key reference."""
        if not isinstance(request, ACMERequest):
            raise errors.CAValueError("expected an ACMERequest")
        message = protocol.parse_jws(request.body, self.max_jws_size)
        protocol.check_request_url(message, request.url, self.allowed_hosts)
        self.nonces.consume(message.nonce)
        protocol.check_key_reference(message, endpoint)
        return message

    def _load_account(self, account_id):
        """Return a ``valid`` account or raise the Dogtag problems."""
        try:
            account = self.repository.get_account(account_id)
        except errors.EntryNotFound:
            raise errors.AccountDoesNotExist(
                _ACCOUNT_DOES_NOT_EXIST % account_id)
        if account.status != _STATUS_VALID:
            raise errors.Unauthorized("Invalid account: %s" % account_id,
                                      status=401)
        return account

    def _authenticate(self, request, endpoint, path_account_id=None):
        """Authenticate a ``kid`` request.

        :returns: ``(message, account record, account jwk)``
        """
        message = self._parse(request, endpoint)
        account_id = protocol.account_id_from_kid(message.kid)
        if path_account_id is not None and account_id != path_account_id:
            raise errors.Unauthorized("Invalid KID: %s"
                                      % _clip(message.kid, 200))
        account = self._load_account(account_id)
        jwk = protocol.jwk_from_json(account.jwk_json)
        protocol.verify_jws(message, jwk)
        return message, account, jwk

    @staticmethod
    def _check_object_id(value, what):
        if not isinstance(value, str) or not _OBJECT_ID_RE.match(value):
            raise errors.Malformed("%s not found: %s"
                                   % (what, _clip(value)), status=404)
        return value

    # -- object access (ownership checks, design 10.6) ----------------------

    def _get_order(self, order_id, account):
        try:
            order = self.repository.get_order(order_id)
        except errors.EntryNotFound:
            raise errors.Malformed("Order not found: %s" % order_id,
                                   status=404)
        if order.account_id != account.id:
            raise errors.Unauthorized("Unable to access order %s"
                                      % order_id)
        return order

    def _get_authorization(self, authz_id, account):
        try:
            authz = self.repository.get_authorization(authz_id)
        except errors.EntryNotFound:
            raise errors.Malformed("Authorization not found: %s" % authz_id,
                                   status=404)
        if authz.account_id != account.id:
            raise errors.Unauthorized("Unable to access authorization %s"
                                      % authz_id)
        return authz

    def _get_challenge(self, challenge_id, account):
        try:
            challenge = self.repository.get_challenge(challenge_id)
        except errors.EntryNotFound:
            raise errors.Malformed("Challenge not found: %s" % challenge_id,
                                   status=404)
        if challenge.account_id is not None and \
                challenge.account_id != account.id:
            raise errors.Unauthorized("Unable to access challenge %s"
                                      % challenge_id)
        try:
            authz = self.repository.get_authorization(
                challenge.authorization_id)
        except errors.EntryNotFound:
            raise errors.Malformed("Challenge not found: %s" % challenge_id,
                                   status=404)
        if authz.account_id != account.id:
            raise errors.Unauthorized("Unable to access challenge %s"
                                      % challenge_id)
        return challenge, authz

    # -- JSON objects -------------------------------------------------------

    def _account_json(self, account):
        body = {'status': account.status}
        if account.contacts:
            body['contact'] = list(account.contacts)
        # Dogtag creates an account only after the ToS were agreed
        body['termsOfServiceAgreed'] = True
        body['orders'] = protocol.account_orders_url(self.base_url,
                                                     account.id)
        return body

    def _order_json(self, order, now):
        body = {'status': _order_status(order, now)}
        if order.expires is not None:
            body['expires'] = protocol.format_timestamp(order.expires)
        body['identifiers'] = [{'type': kind, 'value': value}
                               for kind, value in order.identifiers]
        body['authorizations'] = [
            protocol.authz_url(self.base_url, authz_id)
            for authz_id in order.authorization_ids]
        body['finalize'] = protocol.finalize_url(self.base_url, order.id)
        if order.certificate_id:
            body['certificate'] = protocol.cert_url(self.base_url,
                                                    order.certificate_id)
        error = _problem_from_json(order.error)
        if error is not None:
            body['error'] = error
        return body

    def _challenge_json(self, challenge, status=None):
        body = {
            'type': challenge.challenge_type,
            'url': protocol.challenge_url(self.base_url, challenge.id),
            'token': challenge.token,
            'status': status or challenge.status,
        }
        if challenge.validated_at is not None and \
                challenge.status == _STATUS_VALID:
            body['validated'] = protocol.format_timestamp(
                challenge.validated_at)
        error = _problem_from_json(challenge.error)
        if error is not None:
            body['error'] = error
        return body

    @staticmethod
    def _sorted_challenges(challenges):
        def key(challenge):
            try:
                rank = CHALLENGE_TYPES.index(challenge.challenge_type)
            except ValueError:
                rank = len(CHALLENGE_TYPES)
            return rank, challenge.id
        return sorted(challenges, key=key)

    def _authorization_json(self, authz, now):
        status = _authorization_status(authz, now)
        challenges = self._sorted_challenges(
            self.repository.find_challenges(authz.id))
        if status != _STATUS_PENDING:
            # RFC 8555 7.1.4: a finalized authorization lists the
            # challenge that was used (Dogtag removes the others)
            used = [c for c in challenges if c.status != _STATUS_PENDING]
            if used:
                challenges = used
        kind, value = authz.identifier
        body = {'status': status}
        if authz.expires is not None:
            body['expires'] = protocol.format_timestamp(authz.expires)
        body['identifier'] = {'type': kind, 'value': value}
        body['challenges'] = [self._challenge_json(c) for c in challenges]
        if authz.wildcard:
            body['wildcard'] = True
        return body

    # -- configuration ------------------------------------------------------

    def is_enabled(self):
        """True when ``acmeEnabled`` is TRUE (absent means disabled, like
        IPA's ``engine.conf enabled=false``).

        Read on every call: the switch is topology wide and must take
        effect in every process at once (``ipa-acme-manage status``).
        """
        return self.repository.get_enabled() is True

    def set_enabled(self, enabled, agent):
        """Write ``acmeEnabled``; audited (``ACME_CONFIG``).

        :param enabled: bool
        :param agent: :class:`~ipaserver.ca.profile.context.AuthToken` of
            the authenticated ACME administrator (or None for the system)
        """
        if not isinstance(enabled, bool):
            raise errors.CAValueError("enabled must be a bool")
        subject = getattr(agent, 'uid', None) or constants.SYSTEM_UID
        try:
            self.repository.set_enabled(enabled)
        except Exception:
            self._audit('ACME_CONFIG', subject, 'Failure', Enabled=enabled)
            raise
        logger.info("ACME service %s by %s",
                    'enabled' if enabled else 'disabled', subject)
        self._audit('ACME_CONFIG', subject, 'Success', Enabled=enabled)

    # -- unauthenticated resources ------------------------------------------

    def directory(self):
        """Directory resource (``GET /acme/directory``)."""
        return self._run('directory', self._directory, method='GET')

    def _directory(self):
        return ACMEResponse(200, protocol.directory(self.base_url), [],
                            constants.CONTENT_TYPE_JSON)

    def new_nonce(self, method='HEAD'):
        """``new-nonce`` resource: 200 to HEAD, 204 to GET (RFC 8555
        7.2, oracle)."""
        if method not in ('HEAD', 'GET'):
            raise errors.CAValueError("new-nonce serves HEAD and GET only")
        return self._run('new-nonce', self._new_nonce, method,
                         method=method)

    def _new_nonce(self, method):
        nonce = self.nonces.new_nonce()
        headers = [protocol.replay_nonce_header(nonce),
                   ('Cache-Control', 'no-store'),
                   protocol.index_link(self.base_url)]
        return ACMEResponse(200 if method == 'HEAD' else 204, None, headers)

    # -- accounts -----------------------------------------------------------

    def new_account(self, jws):
        """``new-account`` (incl. ``onlyReturnExisting``)."""
        return self._run('new-account', self._new_account, jws)

    def _new_account(self, request):
        message = self._parse(request, 'new-account')
        jwk = protocol.jwk_from_json(message.jwk)
        protocol.verify_jws(message, jwk)
        payload = message.json_payload()
        if payload is None:
            raise errors.Malformed("new-account requires a JSON payload")
        only_existing = payload.get('onlyReturnExisting', False)
        agreed = payload.get('termsOfServiceAgreed', False)
        if not isinstance(only_existing, bool):
            raise errors.Malformed("onlyReturnExisting must be a boolean")
        if not isinstance(agreed, bool):
            raise errors.Malformed("termsOfServiceAgreed must be a boolean")
        account_id = protocol.jwk_thumbprint(jwk)
        location = protocol.account_url(self.base_url, account_id)
        try:
            account = self.repository.get_account(account_id)
        except errors.EntryNotFound:
            account = None
        if account is not None:
            return self._existing_account(account, location)
        if only_existing:
            raise errors.AccountDoesNotExist(
                _ACCOUNT_DOES_NOT_EXIST % account_id)
        if not agreed:
            raise errors.Malformed("Missing terms of service agreement")
        contacts = []
        if payload.get('contact') is not None:
            contacts = _check_contacts(payload['contact'])
        if self._dogtag_compatible():
            # only keys every Dogtag 11.9 peer can verify (design 10.6)
            jwk = protocol.jwk_from_json(message.jwk,
                                         dogtag_compatible=True)
            protocol.verify_jws(message, jwk, dogtag_compatible=True)
        account = ACMEAccountRecord(
            id=account_id, created=self._now(), status=_STATUS_VALID,
            jwk_json=protocol.jwk_to_json(jwk), contacts=contacts)
        try:
            self.repository.add_account(account)
        except errors.EntryExists:
            # a concurrent registration of the same key won
            return self._existing_account(
                self.repository.get_account(account_id), location)
        logger.info("ACME account %s created", account_id)
        self._audit('ACME_ACCOUNT', account_id, 'Success', request,
                    AccountID=account_id, Op='create', Status=_STATUS_VALID)
        return self._json(201, self._account_json(account),
                          [('Location', location)])

    def _existing_account(self, account, location):
        if account.status != _STATUS_VALID:
            raise errors.Unauthorized("Invalid account: %s" % account.id,
                                      status=401)
        return self._json(200, self._account_json(account),
                          [('Location', location)])

    def update_account(self, jws, account_id):
        """``acct/<id>`` (contact update, deactivation, POST-as-GET)."""
        return self._run('account', self._update_account, jws, account_id)

    def _update_account(self, request, account_id):
        message, account, _jwk = self._authenticate(request, 'acct',
                                                    account_id)
        payload = message.json_payload()
        if not payload:
            return self._json(200, self._account_json(account))
        status = payload.get('status')
        contacts = payload.get('contact')
        new_status = None
        if status is not None:
            if not isinstance(status, str):
                raise errors.Malformed("status must be a string")
            if status == _STATUS_DEACTIVATED:
                new_status = status
            elif status != account.status:
                raise errors.Malformed(
                    "Account status can only be changed to %s"
                    % _STATUS_DEACTIVATED)
        if contacts is not None:
            contacts = _check_contacts(contacts)
        if new_status is None and contacts is None:
            return self._json(200, self._account_json(account))
        self.repository.update_account(account.id, status=new_status,
                                       contacts=contacts)
        if contacts is not None:
            account.contacts = contacts
            self._audit('ACME_ACCOUNT', account.id, 'Success', request,
                        AccountID=account.id, Op='update',
                        Status=account.status)
        if new_status is not None:
            account.status = new_status
            logger.info("ACME account %s deactivated", account.id)
            self._audit('ACME_ACCOUNT', account.id, 'Success', request,
                        AccountID=account.id, Op='deactivate',
                        Status=new_status)
            self._cancel_account(account.id)
        return self._json(200, self._account_json(account))

    def _cancel_account(self, account_id):
        """Invalidate the pending operations of a deactivated account
        (RFC 8555 7.3.6; Dogtag leaves them)."""
        now = self._now()
        repo = self.repository
        try:
            for status in (_STATUS_PENDING, _STATUS_READY):
                for order in repo.find_orders(account_id=account_id,
                                              status=status,
                                              limit=MAX_CASCADE):
                    order.status = _STATUS_INVALID
                    order.expires = now + self.order_retention
                    repo.update_order(order)
            for status in (_STATUS_PENDING, _STATUS_VALID):
                for authz in repo.find_authorizations(account_id,
                                                      status=status,
                                                      limit=MAX_CASCADE):
                    authz.status = _STATUS_DEACTIVATED
                    authz.expires = now + self.authorization_retention
                    repo.update_authorization(authz)
        except errors.StorageError as e:
            # the account itself is deactivated; its objects expire
            logger.error("cannot cancel the operations of ACME account "
                         "%s: %s", account_id, e)

    def account_orders(self, jws, account_id):
        """``acct/<id>/orders`` (RFC 8555 7.1.2.1; owner only).

        Invalid orders are left out (RFC 8555 SHOULD NOT, Dogtag).
        """
        return self._run('orders', self._account_orders, jws, account_id)

    def _account_orders(self, request, account_id):
        message, account, _jwk = self._authenticate(request, 'orders',
                                                    account_id)
        _expect_no_payload(message)
        now = self._now()
        orders = [o for o in self.repository.find_orders(
            account_id=account.id, limit=MAX_ACCOUNT_ORDERS)
            if o.account_id == account.id and
            _order_status(o, now) != _STATUS_INVALID]
        orders.sort(key=lambda o: (o.created, o.id))
        return self._json(200, {'orders': [
            protocol.order_url(self.base_url, o.id) for o in orders]})

    # -- orders -------------------------------------------------------------

    def new_order(self, jws):
        """``new-order``."""
        return self._run('new-order', self._new_order, jws)

    def _parse_identifiers(self, payload):
        identifiers = payload.get('identifiers')
        if not isinstance(identifiers, list) or not identifiers:
            raise errors.Malformed("identifiers must be a non-empty list")
        if len(identifiers) > MAX_ORDER_IDENTIFIERS:
            raise errors.RejectedIdentifier(
                "An order may contain at most %d identifiers"
                % MAX_ORDER_IDENTIFIERS)
        result = []
        for obj in identifiers:
            name, wildcard = protocol.parse_identifier(
                obj, allow_wildcard=self.allow_wildcard)
            item = (name.lower(), wildcard)
            if item not in result:
                result.append(item)
        return result

    def _new_order(self, request):
        message, account, _jwk = self._authenticate(request, 'new-order')
        payload = message.json_payload()
        if payload is None:
            raise errors.Malformed("new-order requires a JSON payload")
        identifiers = self._parse_identifiers(payload)
        for name in ('notBefore', 'notAfter'):
            if payload.get(name) is not None:
                raise errors.Malformed("%s is not supported; the profile "
                                       "defines the validity" % name)
        pending = self.repository.find_orders(
            account_id=account.id, status=_STATUS_PENDING,
            limit=MAX_PENDING_ORDERS + 1)
        if len(pending) >= MAX_PENDING_ORDERS:
            raise errors.RateLimited("Too many pending orders (%d) for "
                                     "this account" % len(pending))
        now = self._now()
        authz_ids = []
        for name, wildcard in identifiers:
            authz_ids.append(self._create_authorization(
                account, name, wildcard, now))
        order = ACMEOrderRecord(
            id=None, account_id=account.id, created=now,
            expires=now + self.order_retention, status=_STATUS_PENDING,
            identifiers=[(constants.ACME_IDENTIFIER_DNS,
                          '*.' + name if wildcard else name)
                         for name, wildcard in identifiers],
            authorization_ids=authz_ids, error=None, certificate_id=None)
        self._add_with_id(order, self.repository.add_order)
        logger.info("ACME order %s created for account %s (%s)", order.id,
                    account.id, ', '.join(v for _k, v in order.identifiers))
        return self._json(201, self._order_json(order, now), [
            ('Location', protocol.order_url(self.base_url, order.id))])

    @staticmethod
    def _add_with_id(record, add):
        for _attempt in range(ID_ATTEMPTS):
            record.id = protocol.random_id()
            try:
                add(record)
                return record.id
            except errors.EntryExists:
                logger.debug("ACME id collision, retrying")
        raise errors.ServerInternal("Unable to allocate an ACME object id")

    def _create_authorization(self, account, name, wildcard, now):
        authz = ACMEAuthorizationRecord(
            id=None, account_id=account.id, created=now,
            expires=now + self.authorization_retention,
            identifier=(constants.ACME_IDENTIFIER_DNS, name),
            wildcard=wildcard, status=_STATUS_PENDING)
        self._add_with_id(authz, self.repository.add_authorization)
        token = protocol.new_token()
        types = (constants.ACME_CHALLENGE_DNS01,) if wildcard \
            else CHALLENGE_TYPES
        for challenge_type in types:
            challenge = ACMEChallengeRecord(
                id=None, account_id=account.id, authorization_id=authz.id,
                challenge_type=challenge_type, status=_STATUS_PENDING,
                token=token, validated_at=None, error=None)
            self._add_with_id(challenge, self.repository.add_challenge)
        return authz.id

    def get_order(self, jws, order_id):
        """``order/<id>`` (POST-as-GET); owner only."""
        return self._run('order', self._get_order_resource, jws, order_id)

    def _get_order_resource(self, request, order_id):
        self._check_object_id(order_id, 'Order')
        message, account, _jwk = self._authenticate(request, 'order')
        _expect_no_payload(message)
        order = self._get_order(order_id, account)
        now = self._now()
        headers = []
        if _order_status(order, now) == _STATUS_PROCESSING:
            headers.append(protocol.retry_after_header(
                PROCESSING_RETRY_AFTER))
        return self._json(200, self._order_json(order, now), headers)

    def finalize_order(self, jws, order_id):
        """``order/<id>/finalize``: owner only; validate CSR names, issue."""
        return self._run('finalize', self._finalize_order, jws, order_id)

    def _finalize_order(self, request, order_id):
        self._check_object_id(order_id, 'Order')
        message, account, jwk = self._authenticate(request, 'finalize')
        payload = message.json_payload()
        if payload is None:
            raise errors.Malformed("finalize requires a JSON payload")
        if not self._claim('order', order_id):
            raise errors.OrderNotReady("Order %s is being processed"
                                       % order_id)
        try:
            return self._finalize_claimed(request, message, account, jwk,
                                          order_id, payload)
        finally:
            self._release('order', order_id)

    def _finalize_claimed(self, request, message, account, jwk, order_id,
                          payload):
        order = self._get_order(order_id, account)
        now = self._now()
        if _order_status(order, now) != _STATUS_READY:
            # RFC 8555 7.4 (Dogtag message, oracle exchange 46)
            raise errors.OrderNotReady("Order not ready: %s" % order_id)
        names_required = self._authorized_names(order, account, now)
        try:
            csr_der = _decode_der_field(payload.get('csr'), 'csr',
                                        errors.BadCSR,
                                        self.max_jws_size * 2)
            csr_info = self._check_csr(csr_der, names_required, jwk)
        except errors.ACMEProblem as problem:
            self._fail_order(order, problem, now)
            raise
        order.status = _STATUS_PROCESSING
        order.expires = now + self.order_retention
        try:
            # compare-and-swap: of several processes or servers finalizing
            # the same order only one issues
            self.repository.update_order(order, expected_status=_STATUS_READY)
        except errors.ConcurrentModification:
            raise errors.OrderNotReady("Order %s is being processed"
                                       % order_id)
        try:
            record = self._issue(csr_info, request)
        except Exception as e:
            problem = e if isinstance(e, errors.ACMEProblem) else \
                errors.ServerInternal("Unable to generate certificate")
            if not isinstance(e, errors.ACMEProblem):
                logger.error("ACME issuance for order %s failed: %s",
                             order.id, e)
            self._fail_order(order, problem, self._now())
            self._audit('ACME_ORDER_FINALIZE', account.id, 'Failure',
                        request, AccountID=account.id, OrderID=order.id,
                        Identifiers=','.join(sorted(names_required)),
                        Info=problem.detail[:256])
            if isinstance(e, (errors.ACMEProblem, errors.StorageUnavailable,
                              errors.TokenNotReady,
                              errors.ServiceUnavailableException)):
                raise
            raise problem
        now = self._now()
        order.status = _STATUS_VALID
        order.expires = now + self.order_retention
        order.certificate_id = protocol.certificate_id(record.serial)
        order.error = None
        self.repository.update_order(order)
        logger.info("ACME order %s finalized: certificate 0x%x", order.id,
                    record.serial)
        self._audit('ACME_ORDER_FINALIZE', account.id, 'Success', request,
                    AccountID=account.id, OrderID=order.id,
                    CertSerialNum='0x%x' % record.serial,
                    Identifiers=','.join(sorted(names_required)))
        # Location is not required by RFC 8555; mod_md needs it (Dogtag)
        return self._json(200, self._order_json(order, now), [
            ('Location', protocol.order_url(self.base_url, order.id))])

    def _fail_order(self, order, problem, now):
        """Order -> invalid with ``acmeError`` (failures never leave an
        order in ``processing``)."""
        order.status = _STATUS_INVALID
        order.expires = now + self.order_retention
        order.error = _problem_json(problem)
        try:
            self.repository.update_order(order)
        except errors.StorageError as e:
            logger.error("cannot mark ACME order %s invalid: %s", order.id,
                         e)

    def _authorized_names(self, order, account, now):
        """The DNS names the order's valid authorizations cover
        (wildcards re-prefixed, lower case; ``ACMEEngine.validateCSR``)."""
        result = set()
        for authz_id in order.authorization_ids:
            try:
                authz = self._get_authorization(authz_id, account)
            except errors.Malformed:
                authz = None
            status = _authorization_status(authz, now) if authz is not None \
                else _STATUS_EXPIRED
            if status != _STATUS_VALID:
                problem = errors.OrderNotReady(
                    "Order not ready: %s (authorization %s is %s)"
                    % (order.id, authz_id, status))
                self._fail_order(order, problem, now)
                raise problem
            kind, value = authz.identifier
            if kind != constants.ACME_IDENTIFIER_DNS:
                raise errors.UnsupportedIdentifier(
                    "Unsupported identifier type: %s" % _clip(kind))
            value = value.lower()
            result.add('*.' + value if authz.wildcard else value)
        if not result:
            raise errors.OrderNotReady("Order not ready: %s" % order.id)
        return result

    def _check_csr(self, csr_der, names_required, jwk):
        """Canonical CSR parse and the ACME CSR rules (RFC 8555 7.4)."""
        try:
            info = csr_mod.parse_csr(csr_der)
        except errors.BadRequestException as e:
            raise errors.BadCSR(e.message)
        try:
            rdns = names.parse_name(info.subject)
        except errors.CAValueError as e:
            raise errors.BadCSR("Invalid CSR subject: %s" % e)
        for rdn in rdns:
            for ava in rdn:
                if ava.oid != names.OID_CN:
                    raise errors.BadCSR(
                        "CSR subject may only contain common names")
        requested = set()
        for cn in info.common_names:
            requested.add(cn.lower())
        if info.get_extension(constants.OID_SUBJECT_ALT_NAME) is not None:
            try:
                csr = crypto_x509.load_der_x509_csr(info.der)
                san = csr.extensions.get_extension_for_class(
                    crypto_x509.SubjectAlternativeName).value
            except (ValueError, crypto_x509.ExtensionNotFound) as e:
                raise errors.BadCSR("Invalid SubjectAltName in CSR: %s"
                                    % _clip(e, 128))
            for general_name in san:
                if not isinstance(general_name, crypto_x509.DNSName):
                    raise errors.BadCSR(
                        "Unsupported identifier in CSR: %s"
                        % _clip(general_name))
                requested.add(general_name.value.lower())
        unauthorized = requested - names_required
        if unauthorized:
            raise errors.BadCSR("Unauthorized DNS names: %s"
                                % ', '.join(sorted(_clip(n)
                                                   for n in unauthorized)))
        missing = names_required - requested
        if missing:
            raise errors.BadCSR("Missing DNS names from order: %s"
                                % ', '.join(sorted(missing)))
        # compared as keys: the CSR may encode the account key otherwise
        # (RSA without NULL parameters, a compressed EC point)
        account_spki = _spki_der(protocol.jwk_public_key(jwk))
        if algorithms.same_public_key(account_spki, info.spki):
            raise errors.BadCSR("The certificate key must differ from the "
                                "account key")
        return info

    def _issue(self, csr_info, request):
        """Enroll through the CA engine with the internal ACME token.

        :returns: :class:`ipaserver.ca.storage.certs.CertRecord`
        :raises ACMEProblem: ``badCSR`` (rejected), ``serverInternal``
        """
        inputs = {
            'cert_request_type': 'pkcs10',
            # Dogtag PKIIssuer: Utils.base64encodeSingleLine(DER)
            'cert_request': base64.b64encode(csr_info.der).decode('ascii'),
        }
        token = self._issuer_token()
        remote = request.remote_addr or ''
        try:
            results = self.runtime.ca.enroll(
                self.profile_id, inputs, auth_token=token,
                remote_host=remote, remote_addr=remote)
            if not results:
                raise errors.ServerInternal("The CA returned no result")
            result = results[0]
            if result.certificate is None and \
                    result.request is not None and \
                    result.request.request_state == \
                    constants.REQUEST_STATE_PENDING:
                # profile without an authenticator: approve as the ACME
                # issuer like Dogtag PKIIssuer (reviewRequest/approve)
                result = self.runtime.ca.approve_request(
                    result.request.request_id, token)
        except (errors.StorageUnavailable, errors.TokenNotReady,
                errors.ServiceUnavailableException):
            raise
        except errors.PKIException as e:
            if 400 <= e.code < 500:
                raise errors.BadCSR("Unable to generate certificate: %s"
                                    % e.message)
            logger.error("ACME enrollment failed: %s", e)
            raise errors.ServerInternal("Unable to generate certificate")
        if result.certificate is None:
            message = None
            if result.request is not None:
                message = result.request.ext.get('error')
            raise errors.BadCSR("Unable to generate certificate: %s"
                                % (message or 'request was not approved'))
        return result.certificate

    # -- authorizations and challenges -------------------------------------

    def get_authorization(self, jws, authz_id):
        """``authz/<id>``; owner only (POST-as-GET or deactivation)."""
        return self._run('authz', self._authorization_resource, jws,
                         authz_id)

    def _authorization_resource(self, request, authz_id):
        self._check_object_id(authz_id, 'Authorization')
        message, account, _jwk = self._authenticate(request, 'authz')
        payload = message.json_payload()
        authz = self._get_authorization(authz_id, account)
        now = self._now()
        if payload:
            status = payload.get('status')
            if status != _STATUS_DEACTIVATED or len(payload) != 1:
                raise errors.Malformed("An authorization update may only "
                                       "set status to %s"
                                       % _STATUS_DEACTIVATED)
            current = _authorization_status(authz, now)
            if current not in (_STATUS_PENDING, _STATUS_VALID):
                raise errors.Malformed("Authorization %s is %s"
                                       % (authz_id, current))
            # RFC 8555 7.5.2; orders using it become invalid (7.1.6)
            authz.status = _STATUS_DEACTIVATED
            authz.expires = now + self.authorization_retention
            self.repository.update_authorization(authz)
            self._finalize_orders(account, authz, now, success=False,
                                  statuses=(_STATUS_PENDING, _STATUS_READY))
            logger.info("ACME authorization %s deactivated", authz.id)
        return self._json(200, self._authorization_json(authz, now))

    def respond_challenge(self, jws, challenge_id):
        """``chall/<id>``: owner only; run the validator, update state.

        An empty payload (POST-as-GET) only reads the challenge; a JSON
        object (``{}``) asks for validation (RFC 8555 7.5.1), which is
        ``rateLimited`` while ``[acme] max_concurrent_validations``
        validations run in this process.
        """
        return self._run('chall', self._challenge_resource, jws,
                         challenge_id)

    def _challenge_resource(self, request, challenge_id):
        self._check_object_id(challenge_id, 'Challenge')
        message, account, jwk = self._authenticate(request, 'chall')
        payload = message.json_payload()
        challenge, authz = self._get_challenge(challenge_id, account)
        links = [protocol.up_link(protocol.authz_url(self.base_url,
                                                     authz.id))]
        if payload is None or challenge.status != _STATUS_PENDING:
            # read, or a final/processing challenge (idempotent)
            headers = []
            if challenge.status == _STATUS_PROCESSING:
                headers.append(protocol.retry_after_header(
                    PROCESSING_RETRY_AFTER))
            return self._json(200, self._challenge_json(challenge), headers,
                              links=links)
        now = self._now()
        status = _authorization_status(authz, now)
        if status != _STATUS_PENDING:
            raise errors.Malformed("Authorization %s is %s"
                                   % (authz.id, status))
        if authz.wildcard and \
                challenge.challenge_type != constants.ACME_CHALLENGE_DNS01:
            raise errors.Malformed("A wildcard identifier can only be "
                                   "validated with dns-01")
        # a validation slot first: when none is free nothing has touched
        # the challenge yet, it stays pending and the client retries
        if not self._validation_slots.acquire(blocking=False):
            return self._validation_rate_limited(challenge)
        try:
            if not self._claim('challenge', challenge.id):
                return self._json(
                    200, self._challenge_json(challenge, _STATUS_PROCESSING),
                    [protocol.retry_after_header(PROCESSING_RETRY_AFTER)],
                    links=links)
            try:
                self._process_challenge(account, authz, challenge, jwk)
            finally:
                self._release('challenge', challenge.id)
        finally:
            self._validation_slots.release()
        headers = []
        if challenge.status == _STATUS_PROCESSING:
            headers.append(protocol.retry_after_header(
                PROCESSING_RETRY_AFTER))
        return self._json(200, self._challenge_json(challenge), headers,
                          links=links)

    def _validation_rate_limited(self, challenge):
        """``rateLimited`` (429, RFC 8555 6.6) with ``Retry-After``: every
        validation slot of this process is taken. The challenge is left
        ``pending`` and unchanged."""
        logger.warning("ACME chall: %d validations in progress, challenge "
                       "%s rate limited", self.max_concurrent_validations,
                       challenge.id)
        response = self._problem(errors.RateLimited(
            "Too many challenge validations in progress, retry later"))
        response.headers.append(protocol.retry_after_header(
            self.validation_retry_after))
        return response

    def _run_validator(self, authz, challenge, jwk):
        from ipaserver.ca.acme import validators as validators_mod
        try:
            key_authorization = protocol.key_authorization(challenge.token,
                                                           jwk)
        except errors.CAValueError:
            return validators_mod.ValidationResult(
                False, errors.ServerInternal("Invalid challenge token"))
        name = authz.identifier[1]
        try:
            validator = self._validator(challenge.challenge_type)
            if challenge.challenge_type == constants.ACME_CHALLENGE_HTTP01:
                result = validator.validate(name, challenge.token,
                                            key_authorization)
            else:
                result = validator.validate(name, key_authorization)
        except Exception:
            logger.exception("ACME %s validator failed",
                             challenge.challenge_type)
            return validators_mod.ValidationResult(
                False, errors.ServerInternal("Internal error during "
                                             "validation"))
        if not getattr(result, 'valid', False) and \
                not isinstance(getattr(result, 'error', None),
                               errors.ACMEProblem):
            return validators_mod.ValidationResult(
                False, errors.IncorrectResponse("Validation failed"))
        return result

    def _process_challenge(self, account, authz, challenge, jwk):
        """Validate synchronously and move challenge, authorization and
        orders (Dogtag ``ACMEChallengeProcessor``).

        The challenge is first moved ``pending`` -> ``processing`` with a
        compare-and-swap, as Dogtag's ``ACMEChallengeService`` stores it,
        so that only one process or server validates it. When another
        writer won, *challenge* is refreshed from LDAP and nothing else
        happens.
        """
        challenge.status = _STATUS_PROCESSING
        try:
            self.repository.update_challenge(
                challenge, expected_status=_STATUS_PENDING)
        except errors.ConcurrentModification:
            current = self.repository.get_challenge(challenge.id)
            challenge.status = current.status
            challenge.validated_at = current.validated_at
            challenge.error = current.error
            return
        try:
            self._complete_challenge(account, authz, challenge, jwk)
        except Exception:
            # never leave a challenge in processing that nobody validates
            # any more; the client may retry. The compare-and-swap fails
            # harmlessly when the final status was already written.
            reset = ACMEChallengeRecord(
                id=challenge.id, account_id=challenge.account_id,
                authorization_id=challenge.authorization_id,
                challenge_type=challenge.challenge_type,
                status=_STATUS_PENDING, token=challenge.token,
                validated_at=None, error=None)
            try:
                self.repository.update_challenge(
                    reset, expected_status=_STATUS_PROCESSING)
            except errors.ConcurrentModification:
                pass
            except errors.StorageError as e:
                logger.error("cannot reset ACME challenge %s: %s",
                             challenge.id, e)
            raise

    def _complete_challenge(self, account, authz, challenge, jwk):
        result = self._run_validator(authz, challenge, jwk)
        now = self._now()
        if result.valid:
            challenge.status = _STATUS_VALID
            challenge.validated_at = now
            challenge.error = None
            self.repository.update_challenge(
                challenge, expected_status=_STATUS_PROCESSING)
            authz.status = _STATUS_VALID
            authz.expires = now + self.valid_authorization_retention
            # orders first, then the authorization (Dogtag: a client that
            # finalizes when all authorizations are valid must find the
            # order ready)
            self._finalize_orders(account, authz, now, success=True)
            self.repository.update_authorization(authz)
            logger.info("ACME challenge %s (%s) of authorization %s is "
                        "valid", challenge.id, challenge.challenge_type,
                        authz.id)
        else:
            challenge.status = _STATUS_INVALID
            challenge.error = _problem_json(result.error)
            self.repository.update_challenge(
                challenge, expected_status=_STATUS_PROCESSING)
            authz.status = _STATUS_INVALID
            authz.expires = now + self.authorization_retention
            self.repository.update_authorization(authz)
            self._finalize_orders(account, authz, now, success=False)
            logger.info("ACME challenge %s (%s) of authorization %s is "
                        "invalid: %s", challenge.id,
                        challenge.challenge_type, authz.id,
                        result.error.detail.replace('\n', ' '))

    def _finalize_orders(self, account, authz, now, success,
                         statuses=(_STATUS_PENDING,)):
        """Orders of the account that use *authz* (pending ones by
        default): ``ready`` when every authorization is valid, ``invalid``
        when *authz* failed or was deactivated."""
        orders = []
        for status in statuses:
            orders.extend(self.repository.find_orders(
                account_id=account.id, authorization_id=authz.id,
                status=status, limit=MAX_CASCADE))
        for order in orders:
            if order.account_id != account.id or \
                    _order_status(order, now) not in statuses:
                continue
            if success:
                if not all(self._authorization_valid(other, account, now)
                           for other in order.authorization_ids
                           if other != authz.id):
                    continue
                order.status = _STATUS_READY
            else:
                order.status = _STATUS_INVALID
            order.expires = now + self.order_retention
            self.repository.update_order(order)

    def _authorization_valid(self, authz_id, account, now):
        try:
            other = self.repository.get_authorization(authz_id)
        except errors.EntryNotFound:
            return False
        return other.account_id == account.id and \
            _authorization_status(other, now) == _STATUS_VALID

    # -- certificates -------------------------------------------------------

    def get_certificate(self, jws, certificate_id):
        """``cert/<id>``: owner only; PEM certificate chain."""
        return self._run('cert', self._certificate_resource, jws,
                         certificate_id)

    def _certificate_resource(self, request, certificate_id):
        not_found = errors.Malformed("Certificate not found: %s"
                                     % _clip(certificate_id), status=404)
        self._check_object_id(certificate_id, 'Certificate')
        try:
            serial = protocol.serial_from_certificate_id(certificate_id)
        except errors.Malformed:
            raise not_found
        if serial.bit_length() > constants.MAX_SERIAL_BITS:
            raise not_found
        message, account, _jwk = self._authenticate(request, 'cert')
        _expect_no_payload(message)
        order = self.repository.find_order_by_certificate(certificate_id)
        if order is None:
            raise not_found
        if order.account_id != account.id:
            raise errors.Unauthorized("Unable to access certificate %s"
                                      % certificate_id)
        try:
            record = self.runtime.ca.get_certificate(serial)
        except errors.CertNotFoundException:
            raise not_found
        chain = [record.certificate]
        for der in self.runtime.ca.certificate_chain(record):
            if der not in chain:
                chain.append(der)
        return ACMEResponse(200, _pem_chain(chain), self._headers(),
                            CONTENT_TYPE_PEM_CHAIN)

    def revoke_certificate(self, jws):
        """``revoke-cert`` (account or certificate key authorization)."""
        return self._run('revoke-cert', self._revoke_certificate, jws)

    def _revoke_certificate(self, request):
        message = self._parse(request, 'revoke-cert')
        account = None
        if message.kid is not None:
            account = self._load_account(
                protocol.account_id_from_kid(message.kid))
            jwk = protocol.jwk_from_json(account.jwk_json)
        else:
            jwk = protocol.jwk_from_json(message.jwk)
        protocol.verify_jws(message, jwk)
        payload = message.json_payload()
        if payload is None:
            raise errors.Malformed("revoke-cert requires a JSON payload")
        cert_der = _decode_der_field(payload.get('certificate'),
                                     'certificate', errors.Malformed,
                                     self.max_jws_size * 2)
        reason = payload.get('reason', 0)
        if isinstance(reason, bool) or not isinstance(reason, int) or \
                reason not in REVOCATION_REASONS:
            raise errors.BadRevocationReason(
                "Unsupported revocation reason: %s" % _clip(reason))
        try:
            cert = crypto_x509.load_der_x509_certificate(cert_der)
            serial = cert.serial_number
        except ValueError:
            raise errors.Malformed("certificate is not a valid X.509 "
                                   "certificate")
        not_found = errors.Malformed("Unable to revoke certificate: "
                                     "certificate was not issued by this "
                                     "CA", status=404)
        if serial <= 0 or serial.bit_length() > constants.MAX_SERIAL_BITS:
            raise not_found
        try:
            record = self.runtime.ca.get_certificate(serial)
        except errors.CertNotFoundException:
            raise not_found
        # Dogtag PKIIssuer: the submitted certificate must be the stored
        # one (prevents revocation with a forged certificate)
        if not hmac.compare_digest(bytes(record.certificate), cert_der):
            raise not_found
        if account is not None:
            how = self._revocation_authorization(account, cert)
            subject = account.id
        else:
            if not hmac.compare_digest(
                    _spki_der(protocol.jwk_public_key(jwk)),
                    _spki_der(cert.public_key())):
                raise errors.Unauthorized("The JWS key does not match the "
                                          "certificate key")
            how = 'certificate-key'
            subject = 'certificate-key'
        if record.is_ca:
            raise errors.Unauthorized("CA certificates cannot be revoked "
                                      "through ACME")
        if record.is_revoked:
            raise errors.AlreadyRevoked("Certificate 0x%x has already been "
                                        "revoked" % serial)
        audit = dict(CertSerialNum='0x%x' % serial, RevokeReasonNum=reason,
                     Authorization=how)
        if account is not None:
            audit['AccountID'] = account.id
        try:
            self.runtime.ca.revoke_certificate(serial, reason,
                                               self._issuer_token())
        except (errors.StorageUnavailable, errors.TokenNotReady,
                errors.ServiceUnavailableException):
            raise
        except errors.PKIException as e:
            self._audit('ACME_REVOKE', subject, 'Failure', request,
                        Info=e.message[:256], **audit)
            raise self._revocation_problem(e, serial)
        logger.info("ACME revoked certificate 0x%x (reason %d, %s)", serial,
                    reason, how)
        self._audit('ACME_REVOKE', subject, 'Success', request, **audit)
        return ACMEResponse(200, None, self._headers())

    def _revocation_problem(self, exc, serial):
        try:
            record = self.runtime.ca.get_certificate(serial)
            revoked = record.is_revoked
        except Exception:
            revoked = False
        if revoked:
            return errors.AlreadyRevoked("Certificate 0x%x has already been "
                                         "revoked" % serial)
        if isinstance(exc, errors.UnauthorizedException):
            return errors.Unauthorized("Unable to revoke certificate: %s"
                                       % exc.message)
        if 400 <= exc.code < 500:
            return errors.Malformed("Unable to revoke certificate: %s"
                                    % exc.message)
        logger.error("ACME revocation of 0x%x failed: %s", serial, exc)
        return errors.ServerInternal("Unable to revoke certificate")

    def _revocation_authorization(self, account, cert):
        """RFC 8555 7.6 / Dogtag ``validateRevocation``.

        :returns: ``'order'`` or ``'authorizations'``
        :raises Unauthorized:
        """
        cert_id = protocol.certificate_id(cert.serial_number)
        order = self.repository.find_order_by_certificate(cert_id)
        if order is not None and order.account_id == account.id:
            return 'order'
        identifiers = _certificate_names(cert)
        if not identifiers:
            # no vacuous authorization (Dogtag: "Certificate has no ACME
            # identifiers")
            raise errors.Unauthorized("The account is not authorized to "
                                      "revoke this certificate")
        now = self._now()
        for name, wildcard in sorted(identifiers):
            authorizations = self.repository.find_authorizations(
                account.id, identifier=(constants.ACME_IDENTIFIER_DNS, name),
                status=_STATUS_VALID, limit=MAX_REVOCATION_AUTHORIZATIONS)
            if not any(a.account_id == account.id and
                       bool(a.wildcard) == wildcard and
                       not _expired(a.expires, now)
                       for a in authorizations):
                raise errors.Unauthorized(
                    "Account has no authorizations for %s"
                    % ('*.' + name if wildcard else name))
        return 'authorizations'

    # -- maintenance --------------------------------------------------------

    def maintenance(self, now=None):
        """Purge the host nonce store; remove expired orders,
        authorizations and challenges (worker, ``ACMEMaintenanceTask``).

        Runs whether or not the service is enabled. Each step is bounded
        (``MAINTENANCE_ROUNDS`` x ``MAINTENANCE_BATCH`` entries); a failing
        step is logged and reported in ``errors``.

        :returns: ``{'nonces', 'orders', 'authorizations', 'challenges':
            int, 'errors': [step names]}``
        """
        if now is None:
            now = self.clock.now()
        else:
            try:
                now = clock_mod.ensure_aware_utc(now)
            except (TypeError, ValueError) as e:
                raise errors.CAValueError(str(e))
        result = {'nonces': 0, 'orders': 0, 'authorizations': 0,
                  'challenges': 0, 'errors': []}
        try:
            store = self.nonces.store
            purge = getattr(store, 'purge', None)
            if purge is not None:
                result['nonces'] = int(purge(now))
        except Exception as e:
            logger.error("ACME maintenance: nonce purge failed: %s", e)
            result['errors'].append('nonces')
        for kind in ('orders', 'authorizations', 'challenges'):
            try:
                for _round in range(MAINTENANCE_ROUNDS):
                    removed = self.repository.remove_expired(
                        kind, now, limit=MAINTENANCE_BATCH)
                    result[kind] += removed
                    if removed < MAINTENANCE_BATCH:
                        break
            except Exception as e:
                logger.error("ACME maintenance: removing expired %s "
                             "failed: %s", kind, e)
                result['errors'].append(kind)
        logger.debug("ACME maintenance: %s", result)
        return result
