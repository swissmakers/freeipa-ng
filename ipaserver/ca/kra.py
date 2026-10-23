#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Key recovery authority for IPA vaults (Dogtag record compatible).

Reproduces what Dogtag 11.9 does for IPA vaults (``doc/ng/ca-design.md``
8.11, 9.4.9, 10.5, 18.6):

* archival (``KeyRequestDAO.submitRequest``,
  ``SecurityDataProcessor.archive:80-360``,
  ``TransportKeyUnit.decryptExternalPrivate:318``): the client session key
  is unwrapped with ``transportCert cert-pki-kra`` inside the token, the
  payload is decrypted with it (CBC, PKCS#7 padding, client IV), then
  encrypted under a fresh AES-128 session key that is wrapped to
  ``storageCert cert-pki-kra`` (``StorageKeyUnit.encryptInternalPrivate``)
  and stored as a ``keyRecord`` with the metaInfo Dogtag 11.9 writes;
* recovery (``SecurityDataProcessor.recover:400-720``): the stored record
  is decrypted (AES records and legacy DES3 records without
  ``sessionKeyType``, ``EncryptionUnit.getOldWrappingParams``) and
  re-encrypted under the client session key with a fresh random IV, the
  ``nonceData`` of the reply;
* key listing, key info and status changes (``KeyProcessor``).

KRA requests are ephemeral (``kra.ephemeralRequests=true`` in IPA): no
request records are written, request ids are synthetic.

Uniform failures (design 10.5): unwrapped session keys exist only as
sensitive, non-extractable token session objects whose type and length
come from the request's algorithm OID (the new storage session key is
sensitive and leaves the token only wrapped to the storage key); the
padding attempts of ``[kra] transport_padding`` run in their configured
order for every request and every failure of unwrap, CBC decryption or
unpadding ends in the one exception of the operation (archival:
``BadRequestException('Unable to unwrap session key')``, recovery:
``PKIException('Unable to recover key')``) after the same code path.
Vault plaintext lives in Python memory only between decryption and
re-encryption and is never logged.

At most one record per client key id is active: archivals of one host
are serialised with a lock file in ``[paths] run_dir``, concurrent
archivals on different servers are resolved after the write
(``_resolve_concurrent``).

Signed audit fails closed (design 12; Dogtag disables the subsystem when
the signed audit log cannot be written, ``LogFile.shutdownCMS``): the
success records of recovery, archival and status changes are required.
A recovery whose record cannot be written discards the re-encrypted reply
and fails with the uniform ``Unable to recover key``; a status change is
undone (compare-and-swap, a concurrent change is kept) and an archival is
withdrawn (the new record is deleted, the records it replaced are active
again) before ``PKIException('Unable to write the audit record')`` is
raised. Failure records and the records of these rollbacks are best
effort.
"""

import collections
import contextlib
import datetime
import fcntl
import hmac
import logging
import os
import secrets
import threading
import time

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import constants, errors
from ipaserver.ca.asn1 import kra as kra_asn1
from ipaserver.ca.storage.base import random_id
from ipaserver.ca.storage.kra import KeyRecord
from ipaserver.ca.token import pkcs11 as p11
from ipaserver.ca.token import token as token_mod

logger = logging.getLogger(__name__)

__all__ = ['KeyArchivalResult', 'KeyData', 'KeyRecoveryAuthority']

UTC = datetime.timezone.utc

# Dogtag wire messages (design 9.3, GOLD/rest/kra/*)
MSG_DUPLICATE_ACTIVE = 'Can not archive already active existing key!'
MSG_UNWRAP_FAILED = 'Unable to unwrap session key'
MSG_RECOVERY_FAILED = 'Unable to recover key'
MSG_KEY_NOT_FOUND = 'key not found'
MSG_KEY_NOT_FOUND_RECOVER = 'key not found to recover'
MSG_KEY_NOT_FOUND_MODIFY = 'key not found to modify'
MSG_ACTIVE_KEY_NOT_FOUND = 'Key not found'
MSG_INVALID_ARCHIVAL = 'Invalid key archival request.'
MSG_NO_DATA = 'Invalid key archival request.  No data to archive'
# Dogtag's typo ("algoriithmOIS") is part of the wire message
MSG_MISSING_PARAMETERS = (
    'Invalid key archival request.  Missing wrapped session key, '
    'algoriithmOIS or symmetric key parameters')
MSG_NO_WRAPPING = 'No wrapping method found.'
MSG_NOT_ACTIVE = 'Unable to recover key: key is not active'
MSG_LOCK_BUSY = 'KRA is busy, try again later'
#: a required audit record cannot be written (same text as the engine)
MSG_AUDIT_FAILED = 'Unable to write the audit record'

#: ``KRAServlet.DEFAULT_MAXRESULTS``: records collected by a key listing
DEFAULT_MAX_RESULTS = 100
#: largest RSA ciphertext accepted as a wrapped session key (RSA-16384)
MAX_WRAPPED_SESSION_KEY = 2048
MAX_CLIENT_KEY_ID = 1024
MAX_KEY_ID = (1 << 160) - 1
#: length of the IV of new storage records (``payloadEncryptionIVLen``)
STORAGE_IV_LENGTH = 16
STORAGE_KEY_LENGTH = 16
_MAX_ECHO = 64
#: lock file of archivals in ``[paths] run_dir`` (design 6: lock files)
ARCHIVAL_LOCK_NAME = 'kra-archival.lock'
#: seconds an archival waits for the lock
ARCHIVAL_LOCK_TIMEOUT = 30.0
_LOCK_POLL_INTERVAL = 0.01
#: fallback when the lock file cannot be used
_PROCESS_LOCK = threading.Lock()

#: symmetric cipher of a client request
_Cipher = collections.namedtuple(
    '_Cipher', ['oid', 'key_type', 'key_length', 'mechanism', 'block_size',
                'jss_name'])

#: payload ciphers a client may use (``algorithmOID`` of an archival,
#: ``payloadEncryptionOID`` of a recovery). ``jss_name`` is JSS
#: ``EncryptionAlgorithm.toString()``, Dogtag's ``encryptAlgorithmOID``
#: (GOLD/rest/kra/17, GOLD/ipa-wire/71).
_CLIENT_CIPHERS = {
    constants.OID_AES128_CBC: _Cipher(
        constants.OID_AES128_CBC, token_mod.SECRET_AES, 16,
        token_mod.MECH_AES_CBC_PAD, 16, 'AES/CBC/PKCS5Padding/128'),
    constants.OID_DES_EDE3_CBC: _Cipher(
        constants.OID_DES_EDE3_CBC, token_mod.SECRET_DES3, 24,
        token_mod.MECH_DES3_CBC_PAD, 8, 'DESede/CBC/PKCS5Padding/168'),
}
#: payload cipher of stored records -> token mechanism
_STORAGE_MECHANISMS = {
    token_mod.SECRET_AES: token_mod.MECH_AES_CBC_PAD,
    token_mod.SECRET_DES3: token_mod.MECH_DES3_CBC_PAD,
}
#: token mechanism name -> PKCS#11 mechanism (availability check)
_CKM = {
    token_mod.MECH_AES_CBC_PAD: p11.CKM_AES_CBC_PAD,
    token_mod.MECH_DES3_CBC_PAD: p11.CKM_DES3_CBC_PAD,
}
#: JSS ``KeyWrapAlgorithm`` names accepted as ``payloadWrappingName``. The
#: name only matters for key-wrap (non passphrase) recoveries; Dogtag
#: refuses names JSS does not know.
_WRAPPING_NAMES = frozenset((
    constants.KRA_WRAP_AES_CBC_PAD, constants.KRA_WRAP_DES3_CBC_PAD,
    constants.KRA_WRAP_AES_KWP, 'AES KeyWrap/NoPadding', 'AES KeyWrap',
    'AES/CBC', 'DES3/CBC', 'AES/ECB',
))

_EVENT_ARCHIVAL = 'SECURITY_DATA_ARCHIVAL_REQUEST'
_EVENT_RECOVERY = 'SECURITY_DATA_RECOVERY_REQUEST'
_EVENT_STATUS = 'KEY_STATUS_CHANGE'
_SUCCESS = 'Success'
_FAILURE = 'Failure'


class KeyArchivalResult:
    """Result of an archival.

    :ivar key_id: id of the new key record (int)
    :ivar request_id: synthetic id of the ephemeral archival request (int)
    :ivar created: aware UTC datetime of the request (``creationTime`` and
        ``modificationTime`` of ``KeyRequestInfo``)
    """

    __slots__ = ('key_id', 'request_id', 'created')

    def __init__(self, key_id, request_id, created=None):
        self.key_id = key_id
        self.request_id = request_id
        self.created = created

    def __repr__(self):
        return '<KeyArchivalResult key 0x%x request 0x%x>' % (
            self.key_id, self.request_id)


class KeyData:
    """Result of a recovery (Dogtag ``KeyData``).

    :ivar wrapped_private_data: stored data encrypted with the client
        session key (bytes; ``wrappedPrivateData`` is its base64)
    :ivar nonce_data: IV of that encryption (bytes; ``nonceData``)
    :ivar encrypt_algorithm_oid: JSS algorithm name Dogtag sends as
        ``encryptAlgorithmOID`` (``AES/CBC/PKCS5Padding/128``,
        ``DESede/CBC/PKCS5Padding/168``)
    :ivar request_id: synthetic id of the ephemeral recovery request (for
        audit and logs; Dogtag 11.9 sends no ``requestID`` in synchronous
        recoveries, GOLD/rest/kra/17)
    :ivar data_type: ``type`` member (``passPhrase``)
    """

    __slots__ = ('wrapped_private_data', 'nonce_data',
                 'encrypt_algorithm_oid', 'request_id', 'data_type')

    def __init__(self, wrapped_private_data, nonce_data,
                 encrypt_algorithm_oid, request_id,
                 data_type=constants.KEY_DATA_TYPE_PASSPHRASE):
        self.wrapped_private_data = wrapped_private_data
        self.nonce_data = nonce_data
        self.encrypt_algorithm_oid = encrypt_algorithm_oid
        self.request_id = request_id
        self.data_type = data_type

    def __repr__(self):
        # never shows the (encrypted) payload or the IV
        return '<KeyData %s request %s>' % (
            self.encrypt_algorithm_oid,
            None if self.request_id is None else '0x%x' % self.request_id)


def _clip(value):
    """Short printable form of a client supplied value for messages."""
    text = str(value)
    if len(text) > _MAX_ECHO:
        text = text[:_MAX_ECHO]
    return ''.join(c if c.isprintable() else '?' for c in text)


def _hex(value):
    return None if value is None else '0x%x' % value


def _agent_uid(agent):
    """User id of the requesting agent (AuthToken or uid string)."""
    uid = agent if isinstance(agent, str) else getattr(agent, 'uid', None)
    if not isinstance(uid, str) or not uid or len(uid) > 255 or \
            any(not c.isprintable() for c in uid):
        raise errors.CAValueError(
            "agent must be an AuthToken or a non-empty user id")
    return uid


def _check_key_id(key_id):
    if isinstance(key_id, bool) or not isinstance(key_id, int) or \
            not 0 < key_id <= MAX_KEY_ID:
        raise errors.CAValueError("key id must be a positive int < 2^160")
    return key_id


def _check_count(value, what, minimum=0):
    if isinstance(value, bool) or not isinstance(value, int) or \
            value < minimum:
        raise errors.CAValueError("%s must be an int >= %d"
                                  % (what, minimum))
    return value


def _optional_bytes(value, what):
    """Bytes of a binary request member; None/empty -> None."""
    if value is None:
        return None
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise errors.CAValueError("%s must be bytes" % what)
    value = bytes(value)
    return value or None


def _optional_text(value, what):
    """Text of a request member; None/empty -> None."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise errors.CAValueError("%s must be a string" % what)
    value = value.strip()
    return value or None


def _parse_oid(text, what):
    """Dotted OID of a brace (``{2 16 840 ...}``) or dotted OID text."""
    try:
        return constants.brace_to_oid(text)
    except ValueError:
        raise errors.BadRequestException(
            "Invalid %s: %s" % (what, _clip(text))) from None


class KeyRecoveryAuthority:
    """Thread-safe KRA service (no per-request state is kept).

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`; the
        configuration (``[kra]``), token, repositories, audit log and
        clock are read from it on use.
    """

    def __init__(self, runtime):
        if runtime is None:
            raise errors.CAValueError("runtime is required")
        self.runtime = runtime

    # -- configuration and infrastructure ---------------------------------

    @property
    def _config(self):
        return self.runtime.config.kra

    @property
    def _keys(self):
        return self.runtime.repositories.kra_keys

    def _now(self):
        clock = getattr(self.runtime, 'clock', None) or \
            clock_mod.DEFAULT_CLOCK
        return clock_mod.ensure_aware_utc(clock.now())

    def _max_data_size(self):
        size = self._config.max_data_size
        if isinstance(size, bool) or not isinstance(size, int) or \
                size <= 0:
            raise errors.ConfigError("[kra] max_data_size must be positive",
                                     section='kra', key='max_data_size')
        return size

    def _max_ciphertext(self):
        """Largest CBC ciphertext of a payload of ``max_data_size``."""
        return self._max_data_size() + 16

    def _check_ephemeral(self):
        if not self._config.ephemeral_requests:
            raise errors.NotSupported(
                "[kra] ephemeral_requests = false is not supported: the "
                "native KRA stores no KRA request records")

    def _search_cap(self):
        try:
            return int(self.runtime.config.ca.search_size_limit)
        except (AttributeError, TypeError, ValueError):
            return 100000

    def _transport_attempts(self):
        """``(padding, oaep_hash)`` pairs of ``[kra] transport_padding``."""
        config = self._config
        attempts = []
        for padding in config.transport_padding:
            if padding == token_mod.PADDING_OAEP:
                attempts.extend((token_mod.PADDING_OAEP, oaep_hash)
                                for oaep_hash in config.oaep_hashes)
            elif padding == token_mod.PADDING_PKCS1V15:
                attempts.append((token_mod.PADDING_PKCS1V15, 'sha256'))
            else:
                raise errors.ConfigError(
                    "unsupported [kra] transport_padding %r" % (padding,),
                    section='kra', key='transport_padding')
        if not attempts:
            raise errors.ConfigError(
                "[kra] transport_padding/oaep_hashes allow no RSA padding",
                section='kra', key='transport_padding')
        return attempts

    def _storage_attempts(self, oaep):
        """Unwrap attempts of a stored session key."""
        if not oaep:
            return [(token_mod.PADDING_PKCS1V15, 'sha256')]
        # JSS OAEP hash of RSAES-OAEP records (open item 20.6-3): the
        # configured hashes in order
        return [(token_mod.PADDING_OAEP, oaep_hash)
                for oaep_hash in self._config.oaep_hashes]

    def _storage_wrap(self):
        """``(padding, oaep_hash)`` used to wrap new storage session keys."""
        if self._config.storage_session_key_wrap == 'rsa-oaep':
            hashes = tuple(self._config.oaep_hashes) or ('sha256',)
            return token_mod.PADDING_OAEP, hashes[0]
        return token_mod.PADDING_PKCS1V15, 'sha256'

    def _private_key(self, nickname, what):
        """RSA KeyHandle of a KRA system key."""
        try:
            key = self.runtime.token.get_private_key(nickname)
        except errors.KeyNotFound:
            logger.error("KRA %s key %r is not on the token", what, nickname)
            raise errors.PKIException("KRA %s key not found" % what) from None
        if key.key_type != token_mod.KEY_RSA:
            raise errors.NotSupported(
                "KRA %s key %r is a %s key; only RSA is supported"
                % (what, nickname, key.key_type))
        return key

    def _audit(self, event, uid, outcome, required=False, **attrs):
        """Write an audit record (design 12).

        A write failure is logged at ERROR. *required* records fail
        closed: the caller must not complete the operation.

        :raises PKIException: ``Unable to write the audit record`` when
            *required* and the record cannot be written
        :raises CAValueError: an attribute the event does not allow (a
            programming error, never swallowed)
        """
        attrs = {k: v for k, v in attrs.items() if v is not None}
        try:
            self.runtime.audit.log(event, uid, outcome, **attrs)
        except errors.CAValueError:
            raise
        except Exception as e:
            logger.error("cannot write audit event %s: %s", event, e)
            if required:
                raise errors.PKIException(MSG_AUDIT_FAILED) from None

    # -- crypto building blocks -------------------------------------------

    def _unwrap_secret(self, key, wrapped, attempts, key_type, length):
        """Unwrap *wrapped* trying *attempts* in order.

        :returns: :class:`~ipaserver.ca.token.token.SecretHandle`
        :raises DecryptionError: when every attempt failed
        """
        token = self.runtime.token
        for padding, oaep_hash in attempts:
            try:
                return token.rsa_unwrap_secret(
                    key, wrapped, padding, oaep_hash=oaep_hash,
                    key_type=key_type, length=length)
            except errors.DecryptionError:
                continue
        raise errors.DecryptionError()

    def _require_mechanism(self, mechanism):
        """Explicit error when the token lacks a cipher altogether.

        Availability does not depend on any key, so it is reported as
        such; inside the attempt loops a ``MechanismNotSupported`` can only
        come from a session key of an unusable length (a token that cannot
        fix ``CKA_VALUE_LEN`` in unwrap templates, SoftHSM) and counts as a
        failed attempt.
        """
        mechanisms = getattr(self.runtime.token, 'mechanisms', None)
        ckm = _CKM.get(mechanism)
        if mechanisms and ckm is not None and ckm not in mechanisms:
            raise errors.MechanismNotSupported(
                "token %s does not support %s"
                % (self.runtime.token.label, mechanism))

    def _unwrap_and_decrypt(self, key, wrapped, attempts, key_type, length,
                            mechanism, iv, data):
        """Unwrap a session key and decrypt *data* with it.

        Every attempt runs unwrap and decryption; the first attempt whose
        decryption succeeds wins. Unwrap, CBC and padding failures are not
        distinguished.

        :raises DecryptionError: when no attempt succeeded
        """
        token = self.runtime.token
        self._require_mechanism(mechanism)
        for padding, oaep_hash in attempts:
            try:
                with token.rsa_unwrap_secret(
                        key, wrapped, padding, oaep_hash=oaep_hash,
                        key_type=key_type, length=length) as secret:
                    return token.decrypt(secret, mechanism, iv, data)
            except (errors.DecryptionError, errors.MechanismNotSupported):
                continue
        raise errors.DecryptionError()

    def _decrypt_storage(self, private_key_data, params):
        """Plaintext of a ``StorageData`` value with wrapping *params*."""
        key_type = params.session_key_token_type
        length = params.session_key_size
        cipher = params.payload_cipher
        if token_mod.SECRET_DES3 in (key_type, cipher) and \
                not self._config.allow_des3:
            raise errors.NotSupported(
                "DES3 KRA records are disabled ([kra] allow_des3 = false)")
        attempts = self._storage_attempts(params.session_key_oaep)
        session, payload = kra_asn1.decode_storage_data(
            private_key_data, max_size=self._max_ciphertext())
        storage = self._private_key(constants.KRA_STORAGE_NICKNAME,
                                    'storage')
        return self._unwrap_and_decrypt(
            storage, session, attempts, key_type, length,
            _STORAGE_MECHANISMS[cipher], params.payload_encryption_iv,
            payload)

    def _encrypt_for_storage(self, plaintext):
        """Encrypt *plaintext* like ``StorageKeyUnit.encryptInternalPrivate``.

        Fresh AES-128 session key (token session object, wrapped to the
        storage key), random 16-octet IV, AES-128-CBC with PKCS#7 padding.
        The result is decrypted again before it is returned (the record
        must be recoverable).

        :returns: ``(privateKeyData DER, WrappingParams)``
        """
        token = self.runtime.token
        storage = self._private_key(constants.KRA_STORAGE_NICKNAME,
                                    'storage')
        padding, oaep_hash = self._storage_wrap()
        iv = secrets.token_bytes(STORAGE_IV_LENGTH)
        # extractable only through C_WrapKey: the secret is sensitive
        with token.generate_secret(token_mod.SECRET_AES, STORAGE_KEY_LENGTH,
                                   extractable=True) as secret:
            encrypted = token.encrypt(secret, token_mod.MECH_AES_CBC_PAD, iv,
                                      plaintext)
            wrapped = token.rsa_wrap_secret(storage.public_key, secret,
                                            padding, oaep_hash=oaep_hash)
        params = kra_asn1.WrappingParams.default_aes(
            iv, oaep=padding == token_mod.PADDING_OAEP)
        der = kra_asn1.encode_storage_data(wrapped, encrypted,
                                           max_size=self._max_ciphertext())
        try:
            check = self._decrypt_storage(der, params)
        except errors.DecryptionError:
            check = b''
        if not hmac.compare_digest(check, plaintext):
            raise errors.CryptoError(
                "KRA storage self-check failed: the new record does not "
                "decrypt with the storage key")
        return der, params

    def _client_cipher(self, oid, what):
        cipher = _CLIENT_CIPHERS.get(oid)
        if cipher is None or (
                cipher.key_type == token_mod.SECRET_DES3 and
                not self._config.allow_des3):
            raise errors.BadRequestException(
                "Unsupported %s: %s" % (what, _clip(oid)))
        return cipher

    # -- records -----------------------------------------------------------

    def _visible_record(self, key_id, message):
        """Key record *key_id*; realm records are invisible to IPA.

        :raises KeyNotFoundException: with *message*
        """
        try:
            record = self._keys.get(key_id)
        except errors.EntryNotFound:
            record = None
        if record is None or record.realm is not None:
            raise errors.KeyNotFoundException(
                message, attributes=[('KeyId', str(key_id))])
        return record

    @staticmethod
    def _public(record):
        """*record* without the wrapped secret (listings never carry it)."""
        record.private_key_data = None
        return record

    def _active_records(self, client_key_id, limit):
        return self._keys.find(client_key_id=client_key_id,
                               status=constants.KEY_STATUS_ACTIVE,
                               start=0, size=limit)

    def _resolve_concurrent(self, record, replaced, replace_active, uid,
                            deactivated):
        """Keep at most one active record per client key id.

        *replaced* holds the ids of the active records found before the
        new record was added (``replace_active`` only); they are
        deactivated. Concurrent archivals of the same client key id can
        both pass the duplicate check: every writer orders the other
        active records by ``(dateOfCreate, key id)`` and acts on the same
        view. An archival that finds an older concurrent record withdraws
        its own record (Dogtag message) unless *replace_active*, in which
        case the older ones are deactivated so that the newest stays
        active. The records deactivated here are appended to
        *deactivated* (for :meth:`_withdraw`).

        :raises PKIException: a ``KEY_STATUS_CHANGE`` record cannot be
            written (that record keeps its status)
        """
        actives = self._active_records(record.client_key_id,
                                       self._search_cap())
        epoch = datetime.datetime(1970, 1, 1, tzinfo=UTC)
        mine = (record.created or epoch, record.key_id)
        older = []
        for other in actives:
            if other.key_id == record.key_id:
                continue
            if other.key_id in replaced:
                if self._deactivate(other, uid, required=True):
                    deactivated.append(other)
            elif (other.created or epoch, other.key_id) < mine:
                older.append(other)
        if not older:
            return
        if replace_active:
            for other in older:
                if self._deactivate(other, uid, required=True):
                    deactivated.append(other)
            return
        logger.warning("KRA: concurrent archival for %s, withdrawing key "
                       "0x%x", record.client_key_id, record.key_id)
        # a withdrawal is never undone: its audit record is best effort
        self._deactivate(record, uid)
        raise errors.BadRequestException(MSG_DUPLICATE_ACTIVE)

    def _change_status(self, key_id, old_status, new_status, uid,
                       required=False):
        """Set *new_status* and write ``KEY_STATUS_CHANGE``.

        With *required* the change fails closed (design 12): when the
        audit record cannot be written *old_status* is restored.

        :raises EntryNotFound: when the record does not exist
        :raises PKIException: *required* and the audit record cannot be
            written
        """
        self._keys.set_status(key_id, new_status)
        try:
            self._audit(_EVENT_STATUS, uid, _SUCCESS, required=required,
                        KeyID=_hex(key_id), OldStatus=old_status,
                        NewStatus=new_status)
        except errors.PKIException:
            self._restore_status(key_id, old_status, new_status, uid)
            raise

    def _restore_status(self, key_id, old_status, new_status, uid):
        """Undo a status change whose audit record failed (best effort).

        A compare-and-swap on *new_status*: a status another agent set in
        the meantime is kept.
        """
        try:
            self._keys.set_status(key_id, old_status, expected=new_status)
        except errors.ConcurrentModification:
            logger.error("KRA: key 0x%x changed concurrently after a status "
                         "change to %s without an audit record; not "
                         "restored to %s", key_id, new_status, old_status)
            return
        except Exception as e:
            logger.error("KRA: key 0x%x stays %s without an audit record: "
                         "restoring status %s failed: %s", key_id,
                         new_status, old_status, e)
            return
        logger.error("KRA: status change of key 0x%x to %s undone: the "
                     "audit record cannot be written", key_id, new_status)
        self._audit(_EVENT_STATUS, uid, _FAILURE, KeyID=_hex(key_id),
                    OldStatus=old_status, NewStatus=new_status,
                    Info=MSG_AUDIT_FAILED)

    def _deactivate(self, record, uid, required=False):
        """Set *record* inactive; False when it no longer exists.

        :raises PKIException: *required* and the audit record cannot be
            written (the record keeps its status)
        """
        try:
            self._change_status(record.key_id, record.status,
                                constants.KEY_STATUS_INACTIVE, uid,
                                required=required)
        except errors.EntryNotFound:
            return False
        return True

    def _withdraw(self, record, deactivated, uid):
        """Undo a failed archival (best effort, logged).

        The new *record* is deleted, so that a refused archival leaves no
        stored secret (deactivated when the delete fails). Then the
        records the archival deactivated (*deactivated*) get their old
        status back. No two records are active at any time: when the new
        record can be neither deleted nor deactivated, the others stay
        inactive.
        """
        logger.error("KRA: archival of key 0x%x for %s failed, withdrawing "
                     "the record", record.key_id, record.client_key_id)
        if not self._discard(record, uid):
            if deactivated:
                logger.error("KRA: the records replaced by key 0x%x stay "
                             "inactive: %s", record.key_id,
                             ', '.join(_hex(o.key_id) for o in deactivated))
            return
        for other in reversed(deactivated):
            try:
                self._change_status(other.key_id,
                                    constants.KEY_STATUS_INACTIVE,
                                    other.status, uid)
            except Exception as e:
                logger.error("KRA: cannot set key 0x%x %s while withdrawing "
                             "a failed archival: %s", other.key_id,
                             other.status, e)

    def _discard(self, record, uid):
        """Delete (else deactivate) the record of a failed archival.

        :returns: False when the record may still be active
        """
        try:
            self._keys.delete(record.key_id)
            return True
        except errors.EntryNotFound:
            return True
        except Exception as e:
            logger.error("KRA: cannot delete key 0x%x while withdrawing a "
                         "failed archival, deactivating it: %s",
                         record.key_id, e)
        try:
            self._change_status(record.key_id, constants.KEY_STATUS_ACTIVE,
                                constants.KEY_STATUS_INACTIVE, uid)
            return True
        except errors.EntryNotFound:
            return True
        except Exception as e:
            logger.error("KRA: cannot set key 0x%x inactive while "
                         "withdrawing a failed archival: %s", record.key_id,
                         e)
            return False

    def _store(self, client_key_id, data_type, private_key_data, wrapping,
               replace_active, uid, audit_attrs):
        """Duplicate check, record creation, conflict resolution and the
        archival audit record.

        Runs under :meth:`_archival_lock`, so archivals on this host never
        race; :meth:`_resolve_concurrent` handles other servers. Every
        failure after the record was added withdraws it
        (:meth:`_withdraw`), so a stored record always has its success
        record (design 12).

        :param audit_attrs: attributes of the success record (without
            ``KeyID``)
        :raises PKIException: ``Unable to write the audit record``
        """
        if replace_active:
            replaced = frozenset(
                r.key_id for r in self._active_records(client_key_id,
                                                       self._search_cap()))
        elif self._active_records(client_key_id, 1):
            raise errors.BadRequestException(MSG_DUPLICATE_ACTIVE)
        else:
            replaced = frozenset()
        record = self._keys.add(
            client_key_id, data_type, private_key_data,
            wrapping.to_metainfo(), owner_name=uid, archived_by=uid,
            status=constants.KEY_STATUS_ACTIVE)
        deactivated = []
        try:
            self._resolve_concurrent(record, replaced, replace_active, uid,
                                     deactivated)
            self._audit(_EVENT_ARCHIVAL, uid, _SUCCESS, required=True,
                        KeyID=_hex(record.key_id), **audit_attrs)
        except errors.BadRequestException:
            # an older concurrent archival won: _resolve_concurrent has
            # withdrawn the record and deactivated no other one
            raise
        except Exception:
            self._withdraw(record, deactivated, uid)
            raise
        return record

    def _lock_path(self):
        try:
            run_dir = self.runtime.config.paths.run_dir
        except AttributeError:
            return None
        if not run_dir:
            return None
        return os.path.join(run_dir, ARCHIVAL_LOCK_NAME)

    @contextlib.contextmanager
    def _archival_lock(self):
        """Serialise archivals of this host (threads and processes).

        ``flock`` on ``[paths] run_dir/kra-archival.lock``; every use opens
        its own file description, so threads of one process exclude each
        other as well. Without a usable lock file the archivals of this
        process are serialised and a warning is logged.

        :raises ServiceUnavailableException: when the lock stays busy for
            :data:`ARCHIVAL_LOCK_TIMEOUT` seconds
        """
        deadline = time.monotonic() + ARCHIVAL_LOCK_TIMEOUT
        path = self._lock_path()
        fd = None
        if path is not None:
            try:
                fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW |
                             os.O_CLOEXEC, 0o600)
            except OSError as e:
                logger.warning("KRA: cannot open the archival lock %s (%s); "
                               "archivals are serialised per process only",
                               path, e.strerror)
        if fd is None:
            if not _PROCESS_LOCK.acquire(timeout=ARCHIVAL_LOCK_TIMEOUT):
                raise errors.ServiceUnavailableException(MSG_LOCK_BUSY)
            try:
                yield
            finally:
                _PROCESS_LOCK.release()
            return
        try:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        logger.error("KRA: archival lock %s is busy", path)
                        raise errors.ServiceUnavailableException(
                            MSG_LOCK_BUSY) from None
                    time.sleep(_LOCK_POLL_INTERVAL)
            yield
        finally:
            # closing the last descriptor releases the lock
            os.close(fd)

    # -- public API --------------------------------------------------------

    def transport_certificate(self):
        """Return the DER of ``transportCert cert-pki-kra``.

        :raises PKIException: when the certificate is not on the token
        """
        try:
            return self.runtime.token.get_certificate(
                constants.KRA_TRANSPORT_NICKNAME)
        except errors.KeyNotFound:
            logger.error("KRA transport certificate %r is not on the token",
                         constants.KRA_TRANSPORT_NICKNAME)
            raise errors.PKIException(
                "KRA transport certificate not found") from None

    def list_keys(self, client_key_id=None, status=None, start=0, size=20,
                  max_time=None, max_results=None, owner=None):
        """Search key records (``KeyProcessor.listKeys``).

        Up to *max_results* matching records (Dogtag default 100, capped
        by ``[ca] search_size_limit``) are collected in creation order;
        ``total`` is their number and the page ``[start, start + size)``
        is returned. Records with a realm are never listed; any stored
        status value is reported. Records carry no ``privateKeyData``.

        :param max_time: search time limit in seconds (None or 0: none)
        :returns: ``(records, total)``
        """
        _check_count(start, 'start')
        _check_count(size, 'size')
        if max_results is None:
            max_results = DEFAULT_MAX_RESULTS
        _check_count(max_results, 'max_results', 1)
        max_results = min(max_results, self._search_cap())
        if max_time is not None:
            _check_count(max_time, 'max_time')
        records = self._keys.find(
            client_key_id=client_key_id, status=status, owner=owner,
            start=0, size=max_results, time_limit=max_time or None)
        return records[start:start + size], len(records)

    def get_key_info(self, key_id):
        """Return a key record (without ``privateKeyData``).

        :raises KeyNotFoundException: ``key not found``
        """
        _check_key_id(key_id)
        return self._public(self._visible_record(key_id, MSG_KEY_NOT_FOUND))

    def get_active_key_info(self, client_key_id):
        """Return the active record of a client key id.

        Like ``KeyProcessor.getActiveKeyInfo``: the first active record.

        :raises ResourceNotFoundException: ``Key not found``
        """
        client_key_id = _optional_text(client_key_id, 'client key id')
        if client_key_id is None:
            raise errors.BadRequestException("Missing client key ID")
        records, _total = self.list_keys(client_key_id=client_key_id,
                                         status=constants.KEY_STATUS_ACTIVE)
        if not records:
            raise errors.ResourceNotFoundException(MSG_ACTIVE_KEY_NOT_FOUND)
        return records[0]

    def set_key_status(self, key_id, status, agent):
        """Change ``status`` (``active``/``inactive``); audited.

        Answers like Dogtag also when the status does not change. Fails
        closed (design 12): when the ``KEY_STATUS_CHANGE`` record cannot
        be written the old status is restored.

        :raises BadRequestException: for other values (D-CA-26)
        :raises KeyNotFoundException: ``key not found to modify``
        :raises PKIException: ``Unable to write the audit record``
        """
        uid = _agent_uid(agent)
        _check_key_id(key_id)
        if status not in constants.KEY_STATUSES:
            message = "Invalid key status: %s" % _clip(status)
            self._audit(_EVENT_STATUS, uid, _FAILURE, KeyID=_hex(key_id),
                        Info=message)
            raise errors.BadRequestException(message)
        try:
            record = self._visible_record(key_id, MSG_KEY_NOT_FOUND_MODIFY)
            try:
                self._change_status(key_id, record.status, status, uid,
                                    required=True)
            except errors.EntryNotFound:
                raise errors.KeyNotFoundException(
                    MSG_KEY_NOT_FOUND_MODIFY,
                    attributes=[('KeyId', str(key_id))]) from None
        except errors.KeyNotFoundException:
            self._audit(_EVENT_STATUS, uid, _FAILURE, KeyID=_hex(key_id),
                        NewStatus=status, Info=MSG_KEY_NOT_FOUND_MODIFY)
            raise
        logger.info("KRA: key 0x%x status %s -> %s", key_id, record.status,
                    status)

    def archive(self, client_key_id, data_type, trans_wrapped_session_key,
                wrapped_data, algorithm_oid, iv, agent,
                replace_active=False):
        """Archive client-encrypted data (``KeyArchivalRequest``).

        :param client_key_id: ``clientKeyID`` (IPA vault key id)
        :param data_type: ``dataType``; only ``passPhrase`` is supported
        :param trans_wrapped_session_key: session key wrapped to the
            transport certificate (RSA OAEP or PKCS#1 v1.5), bytes
        :param wrapped_data: payload, CBC with PKCS#7 padding, bytes
        :param algorithm_oid: payload cipher, brace or dotted OID
            (AES-128-CBC, DES-EDE3-CBC if ``[kra] allow_des3``)
        :param iv: ``symmetricAlgorithmParams`` (the CBC IV), bytes
        :param agent: AuthToken (or uid) of the archiving agent; becomes
            ``ownerName`` and ``archivedBy``
        :param replace_active: deactivate the active records of
            *client_key_id* once the new record is stored, instead of
            refusing the archival like Dogtag (ng callers only; the 4.x
            framework deactivates them itself before archiving)
        :returns: :class:`KeyArchivalResult`
        :raises BadRequestException: invalid request, an active record
            exists (``Can not archive already active existing key!``), or
            the session key/payload cannot be decrypted (``Unable to
            unwrap session key``, uniform)
        :raises PKIException: ``Unable to write the audit record``; the
            archival is withdrawn (design 12)
        """
        uid = _agent_uid(agent)
        self._check_ephemeral()
        created = self._now()
        request_id = random_id()
        client_key_id = _optional_text(client_key_id, 'client key id')
        data_type = _optional_text(data_type, 'data type')
        session_key = _optional_bytes(trans_wrapped_session_key,
                                      'transport wrapped session key')
        data = _optional_bytes(wrapped_data, 'wrapped data')
        params = _optional_bytes(iv, 'symmetric algorithm parameters')
        oid_text = _optional_text(algorithm_oid, 'algorithm OID')
        if not isinstance(replace_active, bool):
            raise errors.CAValueError("replace_active must be bool")

        def failed(reason, oid=None):
            self._audit(_EVENT_ARCHIVAL, uid, _FAILURE,
                        ClientKeyID=client_key_id, RequestID=_hex(request_id),
                        DataType=data_type, AlgorithmOID=oid, Info=reason)

        try:
            if client_key_id is None or data_type is None:
                raise errors.BadRequestException(MSG_INVALID_ARCHIVAL)
            if len(client_key_id) > MAX_CLIENT_KEY_ID or \
                    any(not c.isprintable() for c in client_key_id):
                raise errors.BadRequestException("Invalid client key ID")
            if data is None:
                raise errors.BadRequestException(MSG_NO_DATA)
            if session_key is None or oid_text is None or params is None:
                raise errors.BadRequestException(MSG_MISSING_PARAMETERS)
            if data_type != constants.KEY_DATA_TYPE_PASSPHRASE:
                raise errors.BadRequestException(
                    "Data type %s not supported" % _clip(data_type))
            cipher = self._client_cipher(_parse_oid(oid_text, 'algorithm OID'),
                                         'algorithm OID')
            if len(params) != cipher.block_size:
                raise errors.BadRequestException(
                    "Invalid key archival request.  Invalid symmetric key "
                    "parameters")
            if len(data) > self._max_ciphertext():
                raise errors.BadRequestException(
                    "Security data too large: %d bytes (maximum %d)"
                    % (len(data), self._max_data_size()))
            # early duplicate check (Dogtag order: before any crypto); the
            # authoritative one runs under the archival lock below
            if not replace_active and \
                    self._active_records(client_key_id, 1):
                raise errors.BadRequestException(MSG_DUPLICATE_ACTIVE)
        except errors.BadRequestException as e:
            failed(e.message)
            raise

        transport = self._private_key(constants.KRA_TRANSPORT_NICKNAME,
                                      'transport')
        # Uniform failure (design 10.5): an oversized key, every unwrap
        # failure and every CBC/padding failure end here.
        try:
            if len(session_key) > MAX_WRAPPED_SESSION_KEY:
                raise errors.DecryptionError()
            plaintext = self._unwrap_and_decrypt(
                transport, session_key, self._transport_attempts(),
                cipher.key_type, cipher.key_length, cipher.mechanism, params,
                data)
        except errors.DecryptionError:
            failed('session key unwrap or payload decryption failed',
                   cipher.oid)
            raise errors.BadRequestException(MSG_UNWRAP_FAILED) from None

        try:
            if len(plaintext) > self._max_data_size():
                raise errors.BadRequestException(
                    "Security data too large: %d bytes (maximum %d)"
                    % (len(plaintext), self._max_data_size()))
            private_key_data, wrapping = self._encrypt_for_storage(plaintext)
        except errors.BadRequestException as e:
            failed(e.message, cipher.oid)
            raise
        finally:
            del plaintext

        success = dict(ClientKeyID=client_key_id, RequestID=_hex(request_id),
                       DataType=data_type, AlgorithmOID=cipher.oid)
        try:
            with self._archival_lock():
                record = self._store(client_key_id, data_type,
                                     private_key_data, wrapping,
                                     replace_active, uid, success)
        except errors.PKIException as e:
            failed(e.message, cipher.oid)
            raise
        logger.info("KRA: archived key 0x%x for %s (request 0x%x)",
                    record.key_id, client_key_id, request_id)
        return KeyArchivalResult(record.key_id, request_id, created)

    def recover(self, key_id, trans_wrapped_session_key,
                payload_encryption_oid, payload_wrapping_name, agent):
        """Re-encrypt stored data for the client (``KeyRecoveryRequest``).

        The client session key type follows *payload_encryption_oid*
        (AES-128-CBC -> AES-128, DES-EDE3-CBC or None -> DES3, like JSS
        ``WrappingParams``); the reply is encrypted with it (CBC, PKCS#7
        padding) under a fresh random IV of the cipher's block size, which
        is returned as ``nonce_data``. *payload_wrapping_name* only
        matters for key-wrap recoveries and is validated.

        :param key_id: id of an active, realm-less ``passPhrase`` record
        :returns: :class:`KeyData`
        :raises KeyNotFoundException: ``key not found to recover``
        :raises BadRequestException: invalid request
        :raises PKIException: ``Unable to recover key`` (uniform, also for
            an undecryptable record and when the audit record cannot be
            written: no reply leaves without it, design 12)
        """
        uid = _agent_uid(agent)
        self._check_ephemeral()
        _check_key_id(key_id)
        request_id = random_id()
        session_key = _optional_bytes(trans_wrapped_session_key,
                                      'transport wrapped session key')
        oid_text = _optional_text(payload_encryption_oid,
                                  'payload encryption OID')
        wrap_name = _optional_text(payload_wrapping_name,
                                   'payload wrapping name')
        client_key_id = None

        def failed(reason):
            self._audit(_EVENT_RECOVERY, uid, _FAILURE,
                        ClientKeyID=client_key_id, KeyID=_hex(key_id),
                        RequestID=_hex(request_id), WrappingName=wrap_name,
                        Info=reason)

        try:
            if session_key is None:
                raise errors.BadRequestException(MSG_NO_WRAPPING)
            if oid_text is None:
                # old client: EncryptionUnit.getOldWrappingParams (DES3)
                oid = constants.OID_DES_EDE3_CBC
            else:
                oid = _parse_oid(oid_text, 'payload encryption OID')
            cipher = self._client_cipher(oid, 'payload encryption OID')
            if wrap_name is not None and wrap_name not in _WRAPPING_NAMES:
                raise errors.BadRequestException(
                    "Unsupported payload wrapping name: %s"
                    % _clip(wrap_name))
            record = self._visible_record(key_id, MSG_KEY_NOT_FOUND_RECOVER)
            client_key_id = record.client_key_id
            if record.data_type != constants.KEY_DATA_TYPE_PASSPHRASE:
                raise errors.BadRequestException(
                    "Data type %s not supported" % _clip(record.data_type))
            if not record.is_active:
                raise errors.BadRequestException(MSG_NOT_ACTIVE)
        except errors.PKIException as e:
            failed(e.message)
            raise

        token = self.runtime.token
        self._require_mechanism(cipher.mechanism)
        try:
            if len(session_key) > MAX_WRAPPED_SESSION_KEY:
                raise errors.DecryptionError()
            transport = self._private_key(constants.KRA_TRANSPORT_NICKNAME,
                                          'transport')
            with self._unwrap_secret(transport, session_key,
                                     self._transport_attempts(),
                                     cipher.key_type,
                                     cipher.key_length) as secret:
                plaintext = self.decrypt_record(record)
                try:
                    nonce = secrets.token_bytes(cipher.block_size)
                    encrypted = token.encrypt(secret, cipher.mechanism, nonce,
                                              plaintext)
                finally:
                    del plaintext
        except (errors.TokenNotReady, errors.StorageUnavailable):
            raise
        except errors.CAError as e:
            # details only in the log: never distinguish client key and
            # record failures on the wire
            logger.error("KRA: recovery of key 0x%x failed: %s: %s", key_id,
                         type(e).__name__, e)
            failed('recovery failed')
            raise errors.PKIException(MSG_RECOVERY_FAILED) from None
        try:
            self._audit(_EVENT_RECOVERY, uid, _SUCCESS, required=True,
                        ClientKeyID=client_key_id, KeyID=_hex(key_id),
                        RequestID=_hex(request_id),
                        WrappingName=wrap_name or cipher.jss_name)
        except errors.PKIException:
            # fail closed: the reply is discarded
            encrypted = nonce = None
            logger.error("KRA: recovery of key 0x%x refused: the audit "
                         "record cannot be written", key_id)
            failed(MSG_AUDIT_FAILED)
            raise errors.PKIException(MSG_RECOVERY_FAILED) from None
        logger.info("KRA: recovered key 0x%x for %s (request 0x%x)", key_id,
                    client_key_id, request_id)
        return KeyData(encrypted, nonce, cipher.jss_name, request_id,
                       record.data_type)

    def decrypt_record(self, record):
        """Return the stored plaintext of a record (AES or legacy DES3).

        For recovery and migration tooling. ``metaInfo`` selects the
        parameters (``KeyRecord.getWrappingParams``): records without
        ``sessionKeyType`` are legacy DES3 records (PKCS#1 v1.5 wrapped
        168-bit key, ``DES3/CBC/Pad``, IV ``01`` x 8).

        :param record: :class:`~ipaserver.ca.storage.kra.KeyRecord` with
            ``private_key_data`` (from ``get``, not from a listing)
        :raises DecryptionError: the record does not decrypt (uniform)
        :raises NotSupported: wrap-mode records, unsupported algorithms,
            DES3 with ``[kra] allow_des3 = false``
        :raises CodecError: malformed ``metaInfo``
        :raises ASN1Error: malformed ``privateKeyData``
        """
        if not isinstance(record, KeyRecord):
            raise errors.CAValueError("record must be a KeyRecord")
        if not isinstance(record.private_key_data, (bytes, bytearray)) or \
                not record.private_key_data:
            raise errors.CAValueError(
                "key record carries no privateKeyData (listing record?)")
        params = kra_asn1.WrappingParams.from_metainfo(record.meta_info)
        if params.payload_encrypted is False:
            raise errors.NotSupported(
                "wrap-mode KRA records (payloadEncrypted=false) are not "
                "supported")
        return self._decrypt_storage(bytes(record.private_key_data), params)
