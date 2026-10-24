#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Lightweight CAs (Dogtag authorities): lifecycle, keys and renewal.

Reproduces ``CAEngine.java:1255-1740`` (``createAuthorityRecord``,
``modifyAuthority``, ``renewAuthority``, ``deleteAuthority``,
``addHostAuthorityEntry``), the REST semantics and messages of
``AuthorityRepository.java:436-760``,
``CertificateAuthority.checkForNewerCert:706`` and ``KeyRetrieverRunner``
(key import from another key host plus ``authorityKeyHost`` update).
LWCA renewal runs in the worker on the LWCA renewer (critic P0-2,
D-CA-17, D-CA-32); keys of deleted authorities are removed after a grace
period (D-CA-35). ``doc/ng/ca-design.md`` 18.2. Owner: W2-engine.

This module must not import :mod:`ipaserver.ca.engine` at module level;
the engine is reached through ``runtime.ca`` at call time. Storage and
token modules are imported lazily as well, so that importing this module
loads no LDAP or PKCS#11 code (``test_imports.py``).
"""

import hashlib
import hmac
import logging
import threading
import time
import uuid

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization

from ipaserver.ca import codec, constants, errors
from ipaserver.ca.asn1 import pkcs7
from ipaserver.ca.profile.context import (
    AuthToken, AuthorityInfo, SYSTEM_AUTH_TOKEN)
from ipaserver.ca.x509 import algorithms, names
from ipaserver.ca.x509 import csr as csr_mod
from ipaserver.ca.x509 import verify as x509_verify

logger = logging.getLogger(__name__)

__all__ = ['HOST_AUTHORITY_ALIAS', 'Authority', 'AuthorityManager']

HOST_AUTHORITY_ALIAS = 'host-authority'
HOST_AUTHORITY_DESCRIPTION = 'Host authority'
#: ``authorityKeyHost`` port written by ng (and by Dogtag 11.9 in IPA)
KEY_HOST_PORT = constants.HTTPS_PORT
#: Dogtag 11.9 ``generateKeyPair``: RSA size of a non-RSA parent
DEFAULT_RSA_BITS = 3072
#: 11.10 ``generateKeyPair``: EC curve when the parent's is unknown
DEFAULT_EC_CURVE = constants.OID_CURVE_P384
MAX_DESCRIPTION = 4096
MAX_SUBJECT_DN = 4096
MAX_AUTHORITY_DEPTH = 16
#: cache key of the authority snapshot
_STATE_KEY = 'authorities'
#: a lookup miss reloads the snapshot at most this often (seconds)
MISS_RELOAD_INTERVAL = 1.0

MSG_BAD_ID = 'Bad AuthorityID: %s'
MSG_BAD_PARENT_ID = 'Bad Authority ID: %s'
MSG_NOT_FOUND = 'CA "%s" not found'
MSG_PARENT_NOT_FOUND = 'Parent CA "%s" does not exist'
MSG_DISABLED = 'Authority is disabled'
MSG_NO_KEY = ('Authority does not yet have signing key and cert in local '
              'NSSDB')
MSG_DUPLICATE_DN = "DN '%s' is used by an existing authority"
MSG_HOST_DISABLE = 'Cannot disable the host CA'
MSG_HOST_DELETE = 'Cannot delete the host CA'
MSG_DELETE_ENABLED = 'Must disable CA before deletion'
MSG_NOT_LEAF = 'CA with sub-CAs cannot be deleted (delete sub-CAs first)'


def _cert_serial(cert_der):
    return crypto_x509.load_der_x509_certificate(cert_der).serial_number


def _spki(cert_der):
    return crypto_x509.load_der_x509_certificate(cert_der).public_key() \
        .public_bytes(serialization.Encoding.DER,
                      serialization.PublicFormat.SubjectPublicKeyInfo)


def _public_key_der(public_key):
    return public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)


def _csr_pem(csr_der):
    """PKCS#10 PEM in Dogtag ``CertUtil.toPEM`` framing (76 columns, CRLF;
    ``GOLD/requests/enrollment-lwca-caCACert``)."""
    return ('-----BEGIN CERTIFICATE REQUEST-----\n' +
            pkcs7.base64_lines(csr_der) +
            '-----END CERTIFICATE REQUEST-----')


def _record_state(record):
    """Mutable attributes of an authority entry, for staleness checks."""
    return (bool(record.enabled), record.description or None,
            record.serial, tuple(sorted(h.lower() for h in record.key_hosts)),
            record.dn, record.parent_id, record.key_nickname)


def _check_text(value, what, limit):
    if not isinstance(value, str):
        raise errors.BadRequestException('Invalid %s' % what)
    if len(value) > limit or '\x00' in value:
        raise errors.BadRequestException('Invalid %s' % what)
    return value


class Authority:
    """Runtime view of one authority (record + certificate + key state).

    :param record: :class:`~ipaserver.ca.storage.authorities.
        AuthorityRecord` (``authority_id`` None for a host CA without
        entry, during installation)
    :param certificate: DER of the current signing certificate or None
    :param chain: ``[certificate, issuer, ...]`` up to the root
    :param ready: True when the signing key is on the local token
    :param token: the key token (for :meth:`signer`)
    :param configured_algorithm: ``[ca] signing_algorithm``
    """

    def __init__(self, record, certificate=None, chain=(), ready=False,
                 token=None, configured_algorithm=None):
        self.record = record
        self.certificate = certificate
        self.chain = list(chain)
        self.ready = bool(ready)
        self._token = token
        self._configured_algorithm = configured_algorithm
        self._info = None
        self._lock = threading.Lock()

    def __repr__(self):
        return '<Authority %s %s ready=%s>' % (self.authority_id, self.dn,
                                              self.ready)

    @property
    def authority_id(self):
        """Authority UUID (None for an unregistered host CA)."""
        return self.record.authority_id

    @property
    def is_host(self):
        """True for the host CA."""
        return self.record.is_host

    @property
    def parent_id(self):
        """Parent authority UUID or None."""
        return self.record.parent_id

    @property
    def enabled(self):
        """``authorityEnabled``."""
        return bool(self.record.enabled)

    @property
    def description(self):
        """``description`` or None."""
        return self.record.description

    @property
    def key_nickname(self):
        """Token nickname of the signing key."""
        return self.record.key_nickname

    @property
    def key_hosts(self):
        """``authorityKeyHost`` values."""
        return tuple(self.record.key_hosts)

    @property
    def subject(self):
        """DER Name of the authority (certificate subject when known)."""
        if self.certificate is not None:
            return codec.cert_name_ders(self.certificate)[1]
        try:
            return names.name_from_dogtag_string(self.record.dn)
        except errors.CAValueError:
            return None

    @property
    def dn(self):
        """Subject DN string (``authorityDN``)."""
        if self.record.dn:
            return self.record.dn
        subject = self.subject
        return codec.dn_string(subject) if subject else None

    @property
    def issuer_dn(self):
        """Issuer DN string of the certificate (parent DN without it)."""
        if self.certificate is not None:
            return codec.dn_string(codec.cert_name_ders(
                self.certificate)[0])
        return self.record.parent_dn

    @property
    def serial(self):
        """Serial of the signing certificate (``authoritySerial``)."""
        if self.certificate is not None:
            return _cert_serial(self.certificate)
        return self.record.serial

    @property
    def not_after(self):
        """``notAfter`` of the signing certificate or None."""
        if self.certificate is None:
            return None
        return self.info().not_after

    def info(self):
        """Return a :class:`ipaserver.ca.profile.context.AuthorityInfo`.

        :raises ServiceUnavailableException: without a certificate
        """
        if self.certificate is None:
            raise errors.ServiceUnavailableException(
                'CA %s certificate not available'
                % (self.authority_id or 'host'))
        with self._lock:
            if self._info is None:
                self._info = AuthorityInfo.from_certificate(
                    self.certificate, authority_id=self.authority_id,
                    is_host=self.is_host)
            return self._info

    def signer(self, algorithm=None):
        """Return a token Signer for this authority's key.

        :param algorithm: JSS name or None/``-`` for the configured or
            key-default algorithm
        :raises TokenNotReady: when the key is not present locally
        """
        if not self.ready or self._token is None:
            raise errors.TokenNotReady(
                'CA %s signing key not available'
                % (self.authority_id or 'host'))
        public_key = x509_verify.load_public_key(self.info().public_key)
        alg = algorithms.select_signing_algorithm(
            public_key, algorithm, self._configured_algorithm)
        return self._token.signer(self.key_nickname, alg)


class _State:
    """Immutable snapshot of every authority."""

    __slots__ = ('host', 'by_id', 'ordered', 'records')

    def __init__(self, host, by_id, ordered, records=()):
        self.host = host
        self.by_id = by_id
        self.ordered = ordered
        #: the authority entries the snapshot was built from
        self.records = tuple(records)


class AuthorityManager:
    """Thread-safe authority service.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`

    :ivar key_client: object with ``fetch_wrapped_key(server, nickname)``
        used by :meth:`sync_keys` (default: a
        :class:`ipaserver.ca.custodia.CustodiaKeyClient`, created on
        first use)
    """

    def __init__(self, runtime):
        from ipaserver.ca.storage.cache import TTLCache
        self.runtime = runtime
        ttl = 10
        try:
            ttl = runtime.config.ca.authority_cache_ttl
        except (AttributeError, KeyError):
            pass
        self._cache = TTLCache(maxsize=1, ttl=ttl)
        self._lock = threading.RLock()
        self._orphans = {}
        self._retry = {}
        self._loaded_at = 0.0
        self.key_client = None

    # -- helpers ------------------------------------------------------------

    @property
    def _repos(self):
        return self.runtime.repositories

    @property
    def _config(self):
        return self.runtime.config

    def _audit(self, event, subject, outcome, required=False,
               severity=None, **attrs):
        try:
            self.runtime.audit.log(event, subject, outcome,
                                   severity=severity, **attrs)
        except errors.CAValueError:
            raise
        except Exception as e:
            logger.error("Unable to write audit event %s: %s", event, e)
            if required:
                raise errors.CAError("Unable to write the audit record")

    def invalidate(self):
        """Drop the cached authority snapshot."""
        self._cache.invalidate()

    def _host_nickname(self):
        """Nickname of the host CA key (``token:`` prefix on an HSM)."""
        token = self._config.token
        if token.type == 'pkcs11':
            return '%s:%s' % (token.token_name,
                              constants.CA_SIGNING_NICKNAME)
        return constants.CA_SIGNING_NICKNAME

    @staticmethod
    def _parse_id(value, message=MSG_BAD_ID):
        if not isinstance(value, str):
            raise errors.BadRequestException(message % (value,))
        try:
            return constants.normalize_authority_id(value)
        except ValueError:
            raise errors.BadRequestException(message % value[:64])

    @staticmethod
    def _token_certificate(token, nickname):
        try:
            return token.get_certificate(nickname)
        except (errors.KeyNotFound, errors.CAValueError):
            return None

    @staticmethod
    def _has_key(token, nickname):
        try:
            return token.has_private_key(nickname)
        except (errors.KeyNotFound, errors.CAValueError) as e:
            logger.warning("authority key %r unusable: %s", nickname, e)
            return False

    def _repository_certificate(self, serial):
        try:
            return self._repos.certs.get(serial).certificate
        except errors.EntryNotFound:
            return None
        except errors.CodecError as e:
            logger.warning("authority certificate 0x%x unreadable: %s",
                           serial, e)
            return None

    def _current_certificate(self, token, record):
        """Signing certificate of *record* (``checkForNewerCert``).

        The token copy is used unless ``authoritySerial`` names a newer
        certificate of the same key in the repository (renewed on another
        server, not yet imported here).
        """
        local = self._token_certificate(token, record.key_nickname)
        if record.serial is None:
            return local
        if local is not None and _cert_serial(local) == record.serial:
            return local
        stored = self._repository_certificate(record.serial)
        if stored is None:
            return local
        if local is not None and _spki(local) != _spki(stored):
            logger.warning("authority %s: authoritySerial 0x%x does not "
                           "match the local key", record.authority_id,
                           record.serial)
            return local
        return stored

    def _external_chain(self, token, cert_der):
        """Issuer chain of a host CA signed by an external CA."""
        candidates = [der for _nick, der in token.list_certificates()]
        bundle = self._config.paths.ca_bundle
        try:
            with open(bundle, 'rb') as f:
                data = f.read(4 * 1024 * 1024)
            for cert in crypto_x509.load_pem_x509_certificates(data):
                candidates.append(cert.public_bytes(
                    serialization.Encoding.DER))
        except (OSError, ValueError):
            pass
        return x509_verify.build_chain(cert_der, candidates)

    def _load_state(self):
        from ipaserver.ca.storage.authorities import AuthorityRecord
        self._loaded_at = time.monotonic()
        token = self.runtime.token
        records = self._repos.authorities.list()
        host_nickname = self._host_nickname()
        host_cert = self._token_certificate(token, host_nickname)
        host_subject = codec.cert_name_ders(host_cert)[1] \
            if host_cert is not None else None
        hosts = [r for r in records if r.is_host]
        host_record = None
        if len(hosts) == 1 or (hosts and host_subject is None):
            host_record = hosts[0]
        elif hosts:
            for record in hosts:
                try:
                    subject = names.name_from_dogtag_string(record.dn)
                except errors.CAValueError:
                    continue
                if names.names_equal(subject, host_subject):
                    host_record = record
                    break
            if host_record is None:
                host_record = hosts[0]
        if host_record is None:
            if host_cert is None:
                raise errors.ServiceUnavailableException(
                    'Host CA certificate not available')
            host_record = AuthorityRecord(
                None, codec.dn_string(host_subject), host_nickname,
                enabled=True, description=HOST_AUTHORITY_DESCRIPTION)
        algorithm = self._config.ca.signing_algorithm
        built = {}
        order = []
        for record in [host_record] + [r for r in records
                                       if r is not host_record]:
            if record.is_host and record is not host_record:
                logger.warning("ignoring second host authority entry %s",
                               record.authority_id)
                continue
            if record.is_host:
                cert = host_cert if host_cert is not None else \
                    self._token_certificate(token, record.key_nickname)
            else:
                cert = self._current_certificate(token, record)
            ready = cert is not None and \
                self._has_key(token, record.key_nickname)
            authority = Authority(record, certificate=cert, ready=ready,
                                  token=token,
                                  configured_algorithm=algorithm)
            built[record.authority_id] = authority
            order.append(authority)
        host = built[host_record.authority_id]
        if host.certificate is not None:
            host.chain = self._external_chain(token, host.certificate)
        for authority in order:
            if authority is not host:
                authority.chain = self._chain(authority, built)
        by_id = {a.authority_id: a for a in order if a.authority_id}
        return _State(host, by_id, order, records)

    @staticmethod
    def _chain(authority, built):
        chain = []
        current = authority
        seen = set()
        while current is not None and len(chain) < MAX_AUTHORITY_DEPTH:
            if current.certificate is None or \
                    current.authority_id in seen:
                break
            seen.add(current.authority_id)
            if current.is_host:
                chain.extend(current.chain or [current.certificate])
                break
            chain.append(current.certificate)
            current = built.get(current.parent_id)
        return chain

    def _state(self, fresh=False):
        if fresh:
            self.invalidate()
        return self._cache.get_or_load(_STATE_KEY, self._load_state)

    def _current_state(self):
        """The snapshot, reloaded when an authority entry changed.

        One one-level search of ``ou=authorities``: the REST list (what
        ``ca-find`` shows) must not report an ``authorityEnabled`` that
        another process or server has changed (see :meth:`lookup`).
        """
        state = self._state()
        stored = {r.authority_id: _record_state(r)
                  for r in self._repos.authorities.list()}
        cached = {r.authority_id: _record_state(r) for r in state.records}
        if stored != cached:
            state = self._state(fresh=True)
        return state

    # -- lookups --------------------------------------------------------

    def host_authority(self):
        """Return the host CA authority.

        :raises ServiceUnavailableException: the host CA certificate is
            not available (CA not installed on this server)
        """
        return self._state().host

    def lookup(self, authority_id):
        """Return the authority with a normalized UUID, or None.

        A miss in the cached snapshot is re-checked against LDAP, so an
        authority created on another server (or by another process of
        this one) is found at once: the snapshot is reloaded when it is
        older than :data:`MISS_RELOAD_INTERVAL` or when the entry exists
        (an authority created right after this process loaded its
        snapshot, as ``ca-add`` does: create in one process, read back
        in the next).

        A hit is checked against the authority entry (one base-scope
        read): ``authorityEnabled``, ``description`` and
        ``authoritySerial`` change in other processes (mod_wsgi runs
        several, :meth:`invalidate` is per process) and on other servers,
        and every decision taken on them (``ca-disable`` no-op, deletion
        of a disabled CA, issuance refused by a disabled CA, what
        ``ca-show`` reports) must see the stored state at once, not after
        ``[ca] authority_cache_ttl``. A changed entry reloads the
        snapshot; a vanished one is a miss.
        """
        state = self._state()
        authority = state.by_id.get(authority_id)
        if authority is None:
            if time.monotonic() - self._loaded_at > MISS_RELOAD_INTERVAL \
                    or self._stored(authority_id):
                authority = self._state(fresh=True).by_id.get(authority_id)
            return authority
        return self._validated(authority)

    def _validated(self, authority):
        """Return *authority* as stored in LDAP now (None if deleted)."""
        if authority.authority_id is None:
            return authority
        try:
            record = self._repos.authorities.get(authority.authority_id)
        except errors.EntryNotFound:
            self.invalidate()
            return None
        if _record_state(record) == _record_state(authority.record):
            return authority
        logger.debug("authority %s changed in LDAP; reloading the snapshot",
                     authority.authority_id)
        return self._state(fresh=True).by_id.get(authority.authority_id)

    def _stored(self, authority_id):
        """True when the authority entry exists in LDAP."""
        try:
            self._repos.authorities.get(authority_id)
        except errors.EntryNotFound:
            return False
        return True

    def get(self, authority_id, allow_alias=True):
        """Return an authority (``host-authority`` alias accepted).

        :param allow_alias: False for operations Dogtag does not offer on
            the alias (modify, renew, delete)
        :raises BadRequestException: malformed id
        :raises ResourceNotFoundException: unknown id
        """
        if allow_alias and authority_id == HOST_AUTHORITY_ALIAS:
            return self.host_authority()
        aid = self._parse_id(authority_id)
        authority = self.lookup(aid)
        if authority is None:
            raise errors.ResourceNotFoundException(MSG_NOT_FOUND
                                                   % authority_id)
        return authority

    def list(self, authority_id=None, parent_id=None, dn=None,
             issuer_dn=None):
        """Return authorities matching the filters (host CA first).

        :raises BadRequestException: malformed ids or DNs
        """
        aid = self._parse_id(authority_id) if authority_id else None
        pid = self._parse_id(parent_id) if parent_id else None
        subject = self._name(dn) if dn else None
        issuer = self._name(issuer_dn) if issuer_dn else None
        result = []
        for authority in self._current_state().ordered:
            if aid is not None and authority.authority_id != aid:
                continue
            if pid is not None and authority.parent_id != pid:
                continue
            if subject is not None and (
                    authority.subject is None or
                    not names.names_equal(authority.subject, subject)):
                continue
            if issuer is not None:
                own = authority.issuer_dn
                try:
                    own = names.name_from_dogtag_string(own) if own \
                        else None
                except errors.CAValueError:
                    own = None
                if own is None or not names.names_equal(own, issuer):
                    continue
            result.append(authority)
        return result

    @staticmethod
    def _name(text):
        _check_text(text, 'DN', MAX_SUBJECT_DN)
        try:
            return names.name_from_dogtag_string(text)
        except errors.CAValueError:
            raise errors.BadRequestException('Invalid DN: %s' % text[:64])

    def _current(self, select):
        """``select(state)`` checked against the stored authority entries.

        Every authority *select* returns (an authority, a list of them or
        None) is checked like a :meth:`lookup` hit (one base read each);
        when one changed or vanished the snapshot is reloaded and
        *select* runs again on it.
        """
        found = select(self._state())
        if found is None:
            return None
        for authority in found if isinstance(found, list) else [found]:
            if self._validated(authority) is not authority:
                return select(self._state())
        return found

    @staticmethod
    def _subject_candidates(state, subject_der):
        candidates = []
        for authority in state.ordered:
            subject = authority.subject
            if subject is None:
                continue
            if subject == subject_der or \
                    names.names_equal(subject, subject_der):
                candidates.append(authority)
        return candidates or None

    def find_by_subject(self, subject_der):
        """Return the authority with this subject or None.

        The candidates are checked against their entries (see
        :meth:`_current`): OCSP refuses to answer for a disabled
        authority and agent authentication requires the issuer to be an
        authority of this CA, so ``ca-disable``, ``ca-enable`` and
        ``ca-del`` in another process or on another server apply at once.
        """
        if not isinstance(subject_der, (bytes, bytearray)):
            raise errors.CAValueError("subject must be DER bytes")
        subject_der = bytes(subject_der)
        candidates = self._current(
            lambda state: self._subject_candidates(state, subject_der))
        if not candidates:
            return None
        for authority in candidates:
            if authority.enabled and authority.ready:
                return authority
        return candidates[0]

    def find_by_name_hash(self, hash_algorithm, name_hash):
        """Return the authority whose subject hashes to *name_hash*.

        Checked against its entry like :meth:`find_by_subject`.

        :param hash_algorithm: hash name (``sha1``) or dotted OID
        """
        name = constants.HASH_NAMES_BY_OID.get(hash_algorithm,
                                               hash_algorithm)
        if name not in constants.HASH_OIDS:
            raise errors.CAValueError("unsupported hash algorithm %r"
                                      % (hash_algorithm,))
        if not isinstance(name_hash, (bytes, bytearray)):
            raise errors.CAValueError("name hash must be bytes")
        name_hash = bytes(name_hash)

        def select(state):
            for authority in state.ordered:
                subject = authority.subject
                if subject is None:
                    continue
                digest = hashlib.new(name, subject).digest()
                if hmac.compare_digest(digest, name_hash):
                    return authority
            return None

        return self._current(select)

    # -- lifecycle ------------------------------------------------------

    @staticmethod
    def _agent_token(agent):
        """Token of the LWCA enrollment (``certUserDBAuthMgr`` session,
        ``GOLD/requests/enrollment-lwca-caCACert``)."""
        if isinstance(agent, AuthToken):
            if agent.is_system:
                return agent
            return AuthToken(
                constants.AUTHMGR_CERT_USERDB, agent.uid,
                user_dn=agent.user_dn, groups=agent.groups,
                cert_der=agent.cert_der,
                attributes={'authmanagerid': constants.AUTHMGR_CERT_USERDB},
                auth_time=agent.auth_time)
        if isinstance(agent, str) and agent:
            return AuthToken(
                constants.AUTHMGR_CERT_USERDB, agent,
                attributes={'authmanagerid': constants.AUTHMGR_CERT_USERDB})
        raise errors.CAValueError("agent must be an AuthToken or uid")

    @staticmethod
    def _agent_uid(agent):
        if isinstance(agent, AuthToken):
            return agent.uid
        if isinstance(agent, str) and agent:
            return agent
        raise errors.CAValueError("agent must be an AuthToken or uid")

    def _key_host(self):
        return '%s:%d' % (self._config.general.host.lower(), KEY_HOST_PORT)

    @staticmethod
    def _key_parameters(parent):
        """Key of a new LWCA follows its parent (design 18.2)."""
        info = parent.info()
        if info.key_type == algorithms.KEY_RSA:
            return algorithms.KEY_RSA, info.key_size, None
        if info.key_type == algorithms.KEY_EC:
            return algorithms.KEY_EC, None, \
                info.curve_oid or DEFAULT_EC_CURVE
        return algorithms.KEY_RSA, DEFAULT_RSA_BITS, None

    def _ensure_issuer_ready(self, authority):
        """``CertificateAuthority.ensureReady`` of an issuing CA."""
        if not authority.enabled:
            raise errors.ConflictingOperationException(MSG_DISABLED)
        if not authority.ready:
            raise errors.ServiceUnavailableException(MSG_NO_KEY)

    def create(self, subject_dn, parent_id, description, agent):
        """Create an LWCA (key in token, cert via caCACert).

        :param subject_dn: subject DN string of the new CA
        :param parent_id: issuing authority UUID or ``host-authority``
            (None: host CA)
        :param agent: :class:`AuthToken` (or uid) of the requesting agent
        :raises BadRequestException, ResourceNotFoundException,
            ConflictingOperationException, ServiceUnavailableException:
        """
        from ipaserver.ca.storage.authorities import AuthorityRecord
        from ipaserver.ca.token import default_extractable
        token_auth = self._agent_token(agent)
        uid = self._agent_uid(agent)
        if parent_id is None or parent_id == HOST_AUTHORITY_ALIAS:
            parent = self.host_authority()
        else:
            pid = self._parse_id(parent_id, MSG_BAD_PARENT_ID)
            parent = self.lookup(pid)
            if parent is None:
                raise errors.ResourceNotFoundException(
                    MSG_PARENT_NOT_FOUND % pid)
        if parent.authority_id is None:
            raise errors.ServiceUnavailableException(
                'Host authority entry not available')
        self._ensure_issuer_ready(parent)
        _check_text(subject_dn, 'subject DN', MAX_SUBJECT_DN)
        try:
            subject = names.name_from_dogtag_string(subject_dn)
        except errors.CAValueError as e:
            raise errors.BadRequestException(
                'Bad request data: invalid subject DN: %s' % e)
        if subject == b'\x30\x00':
            raise errors.BadRequestException(
                'Bad request data: empty subject DN')
        dn = codec.dn_string(subject)
        if description is not None:
            _check_text(description, 'description', MAX_DESCRIPTION)
        with self._lock:
            for existing in self._state(fresh=True).ordered:
                if existing.subject is not None and \
                        names.names_equal(existing.subject, subject):
                    raise errors.ConflictingOperationException(
                        MSG_DUPLICATE_DN % dn)
            authority_id = str(uuid.uuid4())
            base = self._host_nickname()
            nickname = '%s %s' % (base, authority_id)
            record = AuthorityRecord(
                authority_id, dn, nickname, enabled=True,
                parent_id=parent.authority_id, parent_dn=parent.dn,
                description=description or None,
                key_hosts=(self._key_host(),))
            self._repos.authorities.add(record)
            try:
                cert_der = self._issue_lwca(parent, subject, nickname,
                                            token_auth, default_extractable)
                self._repos.authorities.update_serial(
                    authority_id, _cert_serial(cert_der), None)
            except Exception as e:
                self._rollback(authority_id, nickname)
                if isinstance(e, errors.PolicyRejected):
                    raise errors.BadRequestException(
                        'Unable to generate signing certificate: '
                        'rejected: %s' % e)
                if isinstance(e, errors.PKIException):
                    raise
                if isinstance(e, (errors.StorageUnavailable,
                                  errors.TokenNotReady)):
                    raise
                logger.error("Error creating CA %s: %s", dn, e)
                raise errors.PKIException('Error creating CA: %s' % e)
            finally:
                self.invalidate()
        logger.info("authority %s (%s) created by %s", authority_id, dn,
                    uid)
        self._audit('AUTHORITY_CONFIG', uid, 'Success',
                    AuthorityID=authority_id, Op='add', SubjectDN=dn,
                    ParentID=parent.authority_id or '',
                    CertSerialNum='0x%x' % _cert_serial(cert_der))
        return self.get(authority_id)

    def _issue_lwca(self, parent, subject, nickname, token_auth,
                    default_extractable):
        token = self.runtime.token
        key_type, key_size, curve = self._key_parameters(parent)
        key = token.generate_key_pair(nickname, key_type, key_size=key_size,
                                      curve=curve,
                                      extractable=default_extractable(token))
        self._audit('KEY_GEN_ASYMMETRIC', token_auth.uid, 'Success',
                    Nickname=nickname, KeyType=key_type,
                    KeySize=key.key_size, Curve=curve or '')
        signer = token.signer(nickname, algorithms.default_signing_algorithm(
            key.public_key))
        csr_der = csr_mod.build_csr(subject, key.public_key, signer)
        record = self.runtime.ca.issue_direct(
            constants.PROFILE_CA_CERT, _csr_pem(csr_der),
            authority_id=parent.authority_id, auth_token=token_auth)
        token.import_certificate(nickname, record.certificate)
        return record.certificate

    def _rollback(self, authority_id, nickname):
        """Remove entry, key and certificate of a failed creation."""
        token = self.runtime.token
        for what, action in (
                ('entry', lambda: self._repos.authorities.delete(
                    authority_id)),
                ('certificate', lambda: token.delete_certificate(nickname)),
                ('key', lambda: token.delete_private_key(nickname))):
            try:
                action()
            except errors.EntryNotFound:
                pass
            except errors.CAError as e:
                logger.error("authority %s: rollback of the %s failed: %s",
                             authority_id, what, e)

    def modify(self, authority_id, agent, enabled=None, description=None):
        """Enable/disable or change the description.

        Repeating the current state is a no-op (Dogtag answers 200).

        :raises ForbiddenException: disabling the host CA
        """
        uid = self._agent_uid(agent)
        authority = self.get(authority_id, allow_alias=False)
        if enabled is not None and not isinstance(enabled, bool):
            raise errors.BadRequestException('Invalid enabled value')
        if description is not None:
            _check_text(description, 'description', MAX_DESCRIPTION)
        if authority.is_host and enabled is False:
            self._audit('AUTHORITY_CONFIG', uid, 'Failure',
                        AuthorityID=authority.authority_id, Op='modify',
                        Enabled=False, Info=MSG_HOST_DISABLE)
            raise errors.ForbiddenException(MSG_HOST_DISABLE)
        new_enabled = None
        if enabled is not None and enabled != authority.enabled:
            new_enabled = enabled
        new_description = None
        current = authority.description
        if description is not None:
            if description and description != (current or ''):
                new_description = description
            elif not description and current is not None:
                new_description = ''
        if new_enabled is not None or new_description is not None:
            self._repos.authorities.modify(authority.authority_id,
                                           enabled=new_enabled,
                                           description=new_description)
            self.invalidate()
            self._audit('AUTHORITY_CONFIG', uid, 'Success',
                        AuthorityID=authority.authority_id, Op='modify',
                        Enabled=authority.enabled if new_enabled is None
                        else new_enabled)
        return self.get(authority.authority_id)

    def delete(self, authority_id, agent):
        """Delete a disabled leaf LWCA (revokes its certificate).

        :raises ForbiddenException: the host CA
        :raises ConflictingOperationException: enabled, or has sub-CAs
        """
        uid = self._agent_uid(agent)
        authority = self.get(authority_id, allow_alias=False)
        aid = authority.authority_id
        if authority.is_host:
            raise errors.ForbiddenException(MSG_HOST_DELETE)
        if authority.enabled:
            raise errors.ConflictingOperationException(MSG_DELETE_ENABLED)
        children = [a for a in self._state(fresh=True).ordered
                    if a.parent_id == aid]
        if children:
            raise errors.ConflictingOperationException(MSG_NOT_LEAF)
        with self._lock:
            self._revoke_lwca(authority, agent)
            self._repos.authorities.delete(aid)
            self.invalidate()
            token = self.runtime.token
            for action in (token.delete_certificate,
                           token.delete_private_key):
                try:
                    action(authority.key_nickname)
                except errors.CAError as e:
                    logger.error("authority %s: cannot remove %s from the "
                                 "token: %s", aid, authority.key_nickname,
                                 e)
        logger.info("authority %s deleted by %s", aid, uid)
        self._audit('AUTHORITY_CONFIG', uid, 'Success', AuthorityID=aid,
                    Op='delete', SubjectDN=authority.dn or '')

    def _revoke_lwca(self, authority, agent):
        """``CAEngine.revokeAuthority``: reason Unspecified, once."""
        serial = authority.serial
        if serial is None:
            logger.warning("authority %s has no certificate to revoke",
                           authority.authority_id)
            return
        try:
            record = self._repos.certs.get(serial)
        except errors.EntryNotFound:
            logger.warning("authority %s: certificate 0x%x has no record",
                           authority.authority_id, serial)
            return
        if record.status in (constants.CERT_STATUS_REVOKED,
                             constants.CERT_STATUS_REVOKED_EXPIRED):
            return
        self.runtime.ca.revoke_certificate(
            serial, constants.REASON_UNSPECIFIED, agent)

    # -- renewal (D-CA-17) --------------------------------------------------

    def _renewal_possible(self, authority):
        """True if ``caManualRenewal`` and the original request exist."""
        try:
            definition = self.runtime.profiles.load(
                constants.PROFILE_MANUAL_RENEWAL)
        except errors.CAError:
            return False
        if not definition.enabled or authority.serial is None:
            return False
        try:
            record = self._repos.certs.get(authority.serial)
            if record.request_id is None:
                return False
            request = self._repos.requests.get(record.request_id)
        except (errors.EntryNotFound, errors.CAValueError):
            return False
        return isinstance(request.ext.get('profileid'), str)

    def renew(self, authority_id, agent):
        """Renew an LWCA certificate (same key, new serial).

        ``CAEngine.renewAuthority``: ``caManualRenewal`` renewal of the
        current certificate (the original ``caCACert`` request supplies
        CSR and issuer), validity clamped to the parent; without that
        profile or request a ``caCACert`` request signed with the LWCA key
        is used. ``authoritySerial`` is changed with a compare-and-swap,
        so a concurrent renewal by another server is harmless.

        :raises BadRequestException: the host CA (renewed through
            certmonger and ``cn=ca_renewal``)
        """
        uid = self._agent_uid(agent)
        authority = self.get(authority_id, allow_alias=False)
        if authority.is_host:
            raise errors.BadRequestException(
                'Renewal of the host CA is not supported here; use '
                'ipa-cacert-manage renew')
        parent = self.lookup(authority.parent_id) \
            if authority.parent_id else self.host_authority()
        if parent is None:
            raise errors.ResourceNotFoundException(
                MSG_PARENT_NOT_FOUND % authority.parent_id)
        self._ensure_issuer_ready(parent)
        if isinstance(agent, AuthToken):
            token_auth = agent
        else:
            token_auth = SYSTEM_AUTH_TOKEN
        old_serial = authority.serial
        if self._renewal_possible(authority):
            results = self.runtime.ca.enroll(
                constants.PROFILE_MANUAL_RENEWAL, {}, token_auth,
                renewal=True, serial_number=old_serial)
            result = results[0]
            if result.certificate is None:
                raise errors.PKIException(
                    'Certificate renewal did not complete; status: %s'
                    % result.request.request_state)
            cert_der = result.certificate.certificate
        else:
            cert_der = self._renew_with_csr(authority, parent, token_auth)
        new_serial = _cert_serial(cert_der)
        try:
            self._repos.authorities.update_serial(
                authority.authority_id, new_serial, authority.record.serial)
        except errors.ConcurrentModification:
            logger.warning("authority %s was renewed concurrently; keeping "
                           "the stored authoritySerial",
                           authority.authority_id)
        self._import_new_certificate(authority, cert_der)
        self.invalidate()
        logger.info("authority %s renewed by %s: 0x%x -> 0x%x",
                    authority.authority_id, uid, old_serial or 0,
                    new_serial)
        self._audit('AUTHORITY_CONFIG', uid, 'Success',
                    AuthorityID=authority.authority_id, Op='renew',
                    CertSerialNum='0x%x' % new_serial)
        return self.get(authority.authority_id)

    def _renew_with_csr(self, authority, parent, token_auth):
        """Fallback renewal: ``caCACert`` with a CSR of the same key."""
        if not authority.ready:
            raise errors.ServiceUnavailableException(MSG_NO_KEY)
        token = self.runtime.token
        key = token.get_private_key(authority.key_nickname)
        signer = token.signer(authority.key_nickname,
                              algorithms.default_signing_algorithm(
                                  key.public_key))
        csr_der = csr_mod.build_csr(authority.subject, key.public_key,
                                    signer)
        record = self.runtime.ca.issue_direct(
            constants.PROFILE_CA_CERT, _csr_pem(csr_der),
            authority_id=parent.authority_id, auth_token=token_auth)
        if authority.serial is not None:
            try:
                self._repos.certs.link_renewal(authority.serial,
                                               record.serial)
            except errors.StorageError as e:
                logger.error("cannot link renewal of authority %s: %s",
                             authority.authority_id, e)
        return record.certificate

    def _import_new_certificate(self, authority, cert_der):
        """Replace the token certificate of an LWCA whose key is local."""
        if not authority.ready:
            return
        token = self.runtime.token
        key = token.get_private_key(authority.key_nickname)
        if _public_key_der(key.public_key) != _spki(cert_der):
            logger.error("authority %s: renewed certificate does not match "
                         "the local key", authority.authority_id)
            return
        token.delete_certificate(authority.key_nickname)
        token.import_certificate(authority.key_nickname, cert_der)

    def renewals_due(self, now=None):
        """Return the ids of LWCAs whose certificate expires soon.

        Due means ``notAfter - now`` below ``[worker]
        lwca_renewal_threshold`` and a parent whose own ``notAfter`` lies
        beyond the LWCA's (renewal is clamped to the parent, so nothing
        else could be gained).
        """
        if now is None:
            now = self.runtime.clock.now()
        threshold = self._config.worker.lwca_renewal_threshold
        state = self._state(fresh=True)
        due = []
        for authority in state.ordered:
            if authority.is_host or authority.certificate is None:
                continue
            not_after = authority.not_after
            if (not_after - now).total_seconds() >= threshold:
                continue
            parent = state.by_id.get(authority.parent_id) \
                if authority.parent_id else state.host
            if parent is None or parent.certificate is None:
                continue
            if parent.not_after <= not_after:
                logger.info("authority %s expires with its parent; not "
                            "renewable", authority.authority_id)
                continue
            due.append(authority.authority_id)
        return sorted(due)

    def is_lwca_renewer(self):
        """True if this host renews LWCA certificates (design 18.2).

        The CA renewal master if it is an ng server, otherwise the smallest
        ng CA fqdn (``ServerRoles.lwca_renewer``, D-CA-32).
        """
        renewer = self._repos.roles.lwca_renewer()
        return renewer is not None and \
            renewer.lower() == self._config.general.host.lower()

    def ensure_host_authority_entry(self):
        """Create the host authority entry when missing.

        ``AuthorityMonitor.addHostAuthorityEntry``: no ``authorityKeyHost``,
        no ``authoritySerial`` (design 8.6).

        :returns: the host :class:`AuthorityRecord`
        """
        from ipaserver.ca.storage.authorities import AuthorityRecord
        state = self._state(fresh=True)
        if state.host.authority_id is not None:
            return state.host.record
        if state.host.certificate is None:
            raise errors.ServiceUnavailableException(
                'Host CA certificate not available')
        record = AuthorityRecord(
            str(uuid.uuid4()), state.host.dn, self._host_nickname(),
            enabled=True, description=HOST_AUTHORITY_DESCRIPTION)
        with self._lock:
            try:
                self._repos.authorities.add(record)
            except errors.EntryExists:
                pass
            self.invalidate()
        logger.info("host authority entry %s created", record.authority_id)
        return self._state().host.record

    # -- key synchronisation (KeyRetrieverRunner, D-CA-35) -----------------

    def _client(self):
        if self.key_client is None:
            from ipaserver.ca.custodia import CustodiaKeyClient
            self.key_client = CustodiaKeyClient(self._config)
        return self.key_client

    def _backoff(self, authority_id, now):
        entry = self._retry.get(authority_id)
        return entry is not None and entry[1] > now

    def _failed(self, authority_id):
        worker = self._config.worker
        failures = self._retry.get(authority_id, (0, 0))[0] + 1
        delay = min(worker.lwca_key_sync_interval * (2 ** min(failures, 20)),
                    worker.lwca_key_sync_max_backoff)
        self._retry[authority_id] = (failures, time.monotonic() + delay)

    def _retrieve_key(self, authority):
        """Fetch and import a missing LWCA key from another key host."""
        from ipaserver.ca import custodia
        own = self._config.general.host.lower()
        hosts = []
        for value in authority.key_hosts:
            host = value.rsplit(':', 1)[0].lower()
            if host and host != own and host not in hosts:
                hosts.append(host)
        if not hosts:
            raise errors.CustodiaError('no other key host for authority %s'
                                       % authority.authority_id)
        token = self.runtime.token
        last = None
        for host in hosts:
            try:
                payload = self._client().fetch_wrapped_key(
                    host, authority.key_nickname)
                custodia.import_wrapped_key(token, authority.key_nickname,
                                            payload)
            except (errors.CAError, OSError) as e:
                logger.warning("authority %s: key retrieval from %s "
                               "failed: %s", authority.authority_id, host, e)
                last = e
                continue
            self._audit('SECURITY_DATA_IMPORT_KEY', constants.SYSTEM_UID,
                        'Success', Nickname=authority.key_nickname,
                        Format='ca_wrapped', Source=host,
                        AuthorityID=authority.authority_id)
            return host
        raise errors.CustodiaError('key of authority %s not retrievable: %s'
                                   % (authority.authority_id, last))

    def _update_certificate(self, authority):
        """Import the newer certificate named by ``authoritySerial``."""
        record = authority.record
        if record.serial is None:
            return False
        token = self.runtime.token
        local = self._token_certificate(token, record.key_nickname)
        if local is not None and _cert_serial(local) == record.serial:
            return False
        stored = self._repository_certificate(record.serial)
        if stored is None:
            return False
        key = token.get_private_key(record.key_nickname)
        if _public_key_der(key.public_key) != _spki(stored):
            logger.error("authority %s: authoritySerial 0x%x does not match "
                         "the local key", record.authority_id,
                         record.serial)
            return False
        if local is not None:
            token.delete_certificate(record.key_nickname)
        token.import_certificate(record.key_nickname, stored)
        logger.info("authority %s: imported certificate 0x%x",
                    record.authority_id, record.serial)
        return True

    def _remove_orphans(self, records, now, result):
        token = self.runtime.token
        known = {r.authority_id for r in records if r.authority_id}
        prefix = constants.CA_SIGNING_NICKNAME + ' '
        grace = self._config.worker.orphan_key_grace
        present = set()
        for label in token.list_private_keys():
            if not label.startswith(prefix):
                continue
            try:
                aid = constants.normalize_authority_id(label[len(prefix):])
            except ValueError:
                continue
            if aid in known:
                continue
            present.add(label)
            first = self._orphans.setdefault(label, now)
            if (now - first).total_seconds() < grace:
                continue
            removed = 0
            for action in (token.delete_certificate,
                           token.delete_private_key):
                try:
                    removed += action(label)
                except errors.CAError as e:
                    logger.error("cannot remove orphaned key %s: %s",
                                 label, e)
            self._orphans.pop(label, None)
            present.discard(label)
            result['removed'].append(aid)
            logger.info("removed the key of deleted authority %s (%d token "
                        "objects)", aid, removed)
            self._audit('KEY_STATUS_CHANGE', constants.SYSTEM_UID,
                        'Success', Nickname=label, OldStatus='orphaned',
                        NewStatus='deleted')
        for label in list(self._orphans):
            if label not in present:
                self._orphans.pop(label, None)

    def sync_keys(self, now=None):
        """Import missing LWCA keys and renewed certificates.

        For every LWCA: a key that is missing here is fetched from another
        ``authorityKeyHost`` through Custodia ``ca_wrapped`` (exponential
        back-off per authority); a held key gets this host added to
        ``authorityKeyHost`` and the certificate named by
        ``authoritySerial`` imported. Also removes the local key, public
        key and certificate of an LWCA whose authority entry has been gone
        for ``[worker] orphan_key_grace`` (design 18.2, D-CA-35).

        :returns: ``{'imported', 'failed', 'certs_updated', 'removed'}``
            (lists of authority ids)
        """
        if now is None:
            now = self.runtime.clock.now()
        with self._lock:
            return self._sync_keys(now)

    def _sync_keys(self, now):
        result = {'imported': [], 'failed': [], 'certs_updated': [],
                  'removed': []}
        records = self._repos.authorities.list()
        state = self._state(fresh=True)
        token = self.runtime.token
        own = self._key_host()
        changed = False
        for record in records:
            if record.is_host:
                continue
            aid = record.authority_id
            authority = state.by_id.get(aid)
            if authority is None:
                continue
            if self._has_key(token, record.key_nickname):
                if own not in [h.lower() for h in record.key_hosts]:
                    self._repos.authorities.add_key_host(aid, own)
                    changed = True
                try:
                    if self._update_certificate(authority):
                        result['certs_updated'].append(aid)
                        changed = True
                except errors.CAError as e:
                    logger.error("authority %s: certificate update failed: "
                                 "%s", aid, e)
                self._retry.pop(aid, None)
                continue
            if self._backoff(aid, time.monotonic()):
                continue
            try:
                self._retrieve_key(authority)
            except errors.CAError as e:
                logger.warning("authority %s: %s", aid, e)
                self._failed(aid)
                result['failed'].append(aid)
                continue
            self._retry.pop(aid, None)
            try:
                self._update_certificate(authority)
            except errors.CAError as e:
                logger.error("authority %s: certificate update failed: %s",
                             aid, e)
            self._repos.authorities.add_key_host(aid, own)
            result['imported'].append(aid)
            changed = True
        self._remove_orphans(records, now, result)
        if changed or result['removed']:
            self.invalidate()
        return result

