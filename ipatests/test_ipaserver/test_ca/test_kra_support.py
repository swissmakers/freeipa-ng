#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Helpers of the KRA tests (``test_kra*.py``); this module has no tests.

* :class:`FakeKeyRepository`: in-memory ``keyRecord`` store with the
  semantics of :class:`ipaserver.ca.storage.kra.KeyRepository` (records are
  kept as raw LDAP attributes and decoded with ``KeyRecord.from_entry``,
  so the Dogtag encodings are the real ones). ``test_kra_ldap.py`` runs
  the same flows against the 389-ds repository.
* :class:`FakeAudit`: enforces the audit allow-list of ``audit.py``.
* golden TEST-ONLY KRA keys (``data/golden/private-TEST-ONLY``) and the
  client side of the vault crypto with python-cryptography.

Usable from the vault client subprocess of ``test_kra_vault_client.py``
(no pytest fixtures are required to use the helpers).
"""

import base64
import datetime
import functools
import json
import os
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
from cryptography.hazmat.primitives.serialization import pkcs12

from ipapython.dn import DN

from ipaserver.ca import audit as audit_mod
from ipaserver.ca import codec, constants, errors
from ipaserver.ca.asn1 import kra as kra_asn1
from ipaserver.ca.clock import FixedClock
from ipaserver.ca.runtime import Runtime
from ipaserver.ca.storage.base import RawEntry, random_id
from ipaserver.ca.storage.kra import KeyRecord
from ipaserver.ca.token.softtoken import SoftToken

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:  # cryptography < 43
    TripleDES = algorithms.TripleDES

UTC = datetime.timezone.utc
HERE = os.path.dirname(os.path.abspath(__file__))
GOLDEN = os.path.join(HERE, 'data', 'golden')
P12_PASSWORD = b'Secret123'
NOW = datetime.datetime(2026, 10, 23, 12, 0, 0, tzinfo=UTC)
TRANSPORT = constants.KRA_TRANSPORT_NICKNAME
STORAGE = constants.KRA_STORAGE_NICKNAME
AGENT = 'ipakra'
AES_OID = constants.OID_AES128_CBC
DES3_OID = constants.OID_DES_EDE3_CBC
AES_BRACE = '{2 16 840 1 101 3 4 1 2}'
DES3_BRACE = '{1 2 840 113549 3 7}'
#: metaInfo Dogtag 11.9 writes for vault archivals (design 8.11), without
#: the random payloadEncryptionIV
DOGTAG_META = {
    'sessionKeyWrapAlgorithm': 'RSA', 'payloadEncrypted': 'true',
    'sessionKeyKeyGenAlgorithm': 'AES', 'sessionKeyType': 'AES',
    'sessionKeyLength': '128',
    'payloadEncryptionOID': '2.16.840.1.101.3.4.1.2',
    'payloadWrapAlgorithm': 'AES KeyWrap/Padding',
}

_LISTING_ATTRS = ('privatekeydata',)


def golden_file(*parts):
    """Absolute path of a golden file (None when it was not captured)."""
    path = os.path.join(GOLDEN, *parts)
    return path if os.path.exists(path) else None


def read_golden_json(*parts):
    """Decoded golden JSON file."""
    with open(os.path.join(GOLDEN, *parts), encoding='utf-8') as f:
        return json.load(f)


def load_golden_p12(name):
    """``(private_key, certificate DER)`` of a TEST-ONLY PKCS#12 file."""
    with open(os.path.join(GOLDEN, 'private-TEST-ONLY', name), 'rb') as f:
        key, cert, _extra = pkcs12.load_key_and_certificates(
            f.read(), P12_PASSWORD)
    return key, cert.public_bytes(serialization.Encoding.DER)


def golden_kra_keys():
    """``{nickname: (private_key, cert_der)}`` of the oracle's KRA keys."""
    return {TRANSPORT: load_golden_p12('kra-transport.p12'),
            STORAGE: load_golden_p12('kra-storage.p12')}


@functools.lru_cache(maxsize=8)
def rsa_key(index, bits=2048):
    """Cached RSA key number *index* (test keys only)."""
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def self_signed(key, common_name):
    """Self-signed certificate DER for *key*."""
    name = x509.Name.from_rfc4514_string('CN=%s,O=IPA.TEST' % common_name)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number((1 << 127) | 0x4b5241)
            .not_valid_before(NOW - datetime.timedelta(days=1))
            .not_valid_after(NOW + datetime.timedelta(days=700))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


def fresh_kra_keys():
    """``{nickname: (private_key, cert_der)}`` with generated keys."""
    transport, storage = rsa_key(1), rsa_key(2)
    return {
        TRANSPORT: (transport, self_signed(transport, 'KRA Transport')),
        STORAGE: (storage, self_signed(storage, 'KRA Storage')),
    }


def soft_token(keys):
    """SoftToken holding *keys* (``{nickname: (key, cert_der)}``)."""
    return SoftToken.from_keys(keys)


class FakeKeyRepository:
    """In-memory ``ou=keyRepository`` with ``KeyRepository`` semantics.

    :ivar entries: ``{key_id: {attr: [bytes]}}`` (raw LDAP values)
    :ivar find_hook: optional ``callable(kwargs)`` run before each find
    """

    def __init__(self, clock=None, tz=UTC):
        self.clock = clock or FixedClock(NOW)
        self.tz = tz
        self.entries = {}
        self.find_hook = None
        self.finds = []
        self._lock = threading.RLock()

    def _dn(self, key_id):
        return DN(('cn', str(key_id)), constants.KEY_REPOSITORY_DN)

    def _decode(self, key_id, attrs, listing=False):
        if listing:
            attrs = {k: v for k, v in attrs.items()
                     if k.lower() not in _LISTING_ATTRS}
        return KeyRecord.from_entry(RawEntry(self._dn(key_id), attrs),
                                    self.tz)

    def _stamp(self):
        return codec.date_to_db(self.clock.now(), self.tz).encode()

    def load_entry(self, attrs, tz=None):
        """Insert a raw golden entry ``{attr: [bytes]}``; returns the id."""
        record = KeyRecord.from_entry(RawEntry(DN(), attrs), tz or self.tz)
        with self._lock:
            self.entries[record.key_id] = {
                k: list(v) for k, v in attrs.items()}
        return record.key_id

    def add(self, client_key_id, data_type, private_key_data, meta_info,
            owner_name, archived_by, status='active', algorithm=None,
            key_size=None, public_key_data=None):
        """Mirror of ``KeyRepository.add``."""
        for value in (client_key_id, data_type, owner_name, archived_by,
                      status):
            if not isinstance(value, str) or not value:
                raise errors.CAValueError("invalid text value")
        if not isinstance(private_key_data, bytes) or not private_key_data:
            raise errors.CAValueError("private_key_data must be bytes")
        stamp = self._stamp()
        attrs = {
            'objectClass': [b'top', b'keyRecord'],
            'serialno': None,
            'clientId': [client_key_id.encode()],
            'status': [status.encode()],
            'dataType': [data_type.encode()],
            'keyState': [constants.KEY_STATE_VALID.encode()],
            'ownerName': [owner_name.encode()],
            'archivedBy': [archived_by.encode()],
            'privateKeyData': [private_key_data],
            'dateOfCreate': [stamp],
            'dateOfModify': [stamp],
        }
        meta = codec.metainfo_to_db(meta_info or {})
        if meta:
            attrs['metaInfo'] = [v.encode() for v in meta]
        if algorithm is not None:
            attrs['algorithm'] = [algorithm.encode()]
        if key_size is not None:
            attrs['keySize'] = [str(key_size).encode()]
        if public_key_data is not None:
            attrs['publicKeyData'] = [public_key_data]
        with self._lock:
            key_id = random_id()
            attrs['serialno'] = [codec.bigint_to_db(key_id).encode()]
            attrs['cn'] = [str(key_id).encode()]
            self.entries[key_id] = attrs
            return self._decode(key_id, attrs)

    def get(self, key_id):
        """Full record (with ``privateKeyData``)."""
        with self._lock:
            attrs = self.entries.get(key_id)
            if attrs is None:
                raise errors.EntryNotFound("no key record %s" % key_id)
            return self._decode(key_id, attrs)

    def find(self, client_key_id=None, status=None, owner=None, start=0,
             size=20, time_limit=None):
        """Mirror of ``KeyRepository.find`` (no realm records)."""
        kwargs = {'client_key_id': client_key_id, 'status': status,
                  'owner': owner, 'start': start, 'size': size,
                  'time_limit': time_limit}
        self.finds.append(kwargs)
        if self.find_hook is not None:
            self.find_hook(kwargs)
        for what, value in (('start', start), ('size', size)):
            if isinstance(value, bool) or not isinstance(value, int) or \
                    value < 0:
                raise errors.CAValueError("%s must be a non-negative int"
                                          % what)
        for value in (client_key_id, status, owner):
            if value is not None and (not isinstance(value, str) or
                                      not value):
                raise errors.CAValueError("invalid search criterion")
        with self._lock:
            records = [self._decode(key_id, attrs, listing=True)
                       for key_id, attrs in self.entries.items()]
        epoch = datetime.datetime(1970, 1, 1, tzinfo=UTC)
        records = [
            r for r in records if r.realm is None and
            (client_key_id is None or r.client_key_id == client_key_id) and
            (status is None or r.status == status) and
            (owner is None or r.owner_name == owner)]
        records.sort(key=lambda r: (r.created or epoch, r.key_id))
        return records[start:start + size]

    def set_status(self, key_id, status, expected=None):
        """Replace ``status`` and ``dateOfModify`` (compare-and-swap with
        *expected*)."""
        for value in (status, expected):
            if value is not None and (not isinstance(value, str) or
                                      not value):
                raise errors.CAValueError("invalid status")
        if status is None:
            raise errors.CAValueError("invalid status")
        with self._lock:
            attrs = self.entries.get(key_id)
            if attrs is None:
                raise errors.EntryNotFound("no key record %s" % key_id)
            if expected is not None and \
                    attrs.get('status') != [expected.encode()]:
                raise errors.ConcurrentModification(
                    "status of key %s changed" % key_id)
            attrs['status'] = [status.encode()]
            attrs['dateOfModify'] = [self._stamp()]

    def delete(self, key_id):
        """Delete a key record."""
        with self._lock:
            if self.entries.pop(key_id, None) is None:
                raise errors.EntryNotFound("no key record %s" % key_id)

    def set_attr(self, key_id, name, values):
        """Replace a raw attribute (test manipulation)."""
        with self._lock:
            if values is None:
                self.entries[key_id].pop(name, None)
            else:
                self.entries[key_id][name] = list(values)

    def statuses(self, client_key_id):
        """``[(key_id, status)]`` of a client key id in creation order."""
        return [(r.key_id, r.status) for r in
                self.find(client_key_id=client_key_id, size=1000)]


class FakeRepositories:
    """``runtime.repositories`` stand-in exposing ``kra_keys``."""

    def __init__(self, kra_keys):
        self.kra_keys = kra_keys


class FakeAudit:
    """Audit log stand-in enforcing ``audit.EVENT_ATTRIBUTES``."""

    def __init__(self):
        self.records = []

    def log(self, event, subject, outcome, severity=None, **attrs):
        """Record one event after the checks the real log applies."""
        if event not in audit_mod.EVENTS:
            raise errors.CAValueError("unknown audit event %r" % event)
        extra = set(attrs) - audit_mod.EVENT_ATTRIBUTES[event]
        if extra:
            raise errors.CAValueError("attributes %s not allowed for %s"
                                      % (sorted(extra), event))
        for value in attrs.values():
            if not isinstance(value, (str, int, float, bool)):
                raise errors.CAValueError("non-scalar audit value")
        if outcome not in (audit_mod.OUTCOME_SUCCESS,
                           audit_mod.OUTCOME_FAILURE):
            raise errors.CAValueError("invalid outcome")
        self.records.append((event, subject, outcome, dict(attrs)))

    def events(self, event=None):
        """Recorded ``(event, subject, outcome, attrs)`` tuples."""
        return [r for r in self.records if event is None or r[0] == event]


def make_runtime(config, token, repository=None, audit=None, clock=None,
                 pool_factory=None):
    """Runtime whose token, repositories and audit log are test objects.

    With *pool_factory* the real repositories are built on that pool
    (389-ds tests); otherwise *repository* (default: a new
    :class:`FakeKeyRepository`) serves ``kra_keys``.
    """
    clock = clock or FixedClock(NOW)
    builders = {'audit': lambda rt: audit if audit is not None
                else FakeAudit()}
    if pool_factory is None:
        if repository is None:
            repository = FakeKeyRepository(clock)
        builders['repositories'] = \
            lambda rt: FakeRepositories(repository)
    return Runtime(config, clock=clock, token_factory=lambda c, cl: token,
                   pool_factory=pool_factory, builders=builders)


# -- client side of the vault crypto (python-cryptography) -------------------

def client_algorithm(oid, key=None):
    """cryptography cipher of a payload OID with a random/given key."""
    if oid == AES_OID:
        return algorithms.AES(key if key is not None else os.urandom(16))
    if oid == DES3_OID:
        return TripleDES(key if key is not None else os.urandom(24))
    raise ValueError(oid)


def rsa_padding(name, oaep_hash='sha256'):
    """cryptography RSA padding object."""
    if name == 'pkcs1v15':
        return padding.PKCS1v15()
    algo = {'sha1': hashes.SHA1, 'sha256': hashes.SHA256}[oaep_hash]()
    return padding.OAEP(mgf=padding.MGF1(algorithm=algo), algorithm=algo,
                        label=None)


def wrap_session_key(public_key, key, name='pkcs1v15', oaep_hash='sha256'):
    """Session key wrapped to *public_key* like the IPA vault client."""
    return public_key.encrypt(key, rsa_padding(name, oaep_hash))


def cbc_encrypt(algo, iv, data):
    """CBC with PKCS#7 padding (``vault_archive._wrap_data``)."""
    padder = PKCS7(algo.block_size).padder()
    padded = padder.update(data) + padder.finalize()
    enc = Cipher(algo, modes.CBC(iv)).encryptor()
    return enc.update(padded) + enc.finalize()


def cbc_decrypt(algo, iv, data):
    """Inverse of :func:`cbc_encrypt` (``vault_retrieve._unwrap_response``).

    :raises ValueError: on bad padding
    """
    dec = Cipher(algo, modes.CBC(iv)).decryptor()
    padded = dec.update(data) + dec.finalize()
    unpadder = PKCS7(algo.block_size).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def vault_json(data, encrypted_key=None):
    """IPA vault data JSON (``ipaclient/plugins/vault.py:1006-1014``)."""
    value = {'data': base64.b64encode(data).decode('ascii')}
    if encrypted_key is not None:
        value['encrypted_key'] = base64.b64encode(
            encrypted_key).decode('ascii')
    return json.dumps(value).encode('utf-8')


def client_archive_parts(transport_public_key, plaintext, oid=AES_OID,
                         wrap='pkcs1v15', oaep_hash='sha256'):
    """``(wrapped session key, wrapped data, iv, cryptography algo)``."""
    algo = client_algorithm(oid)
    iv = os.urandom(algo.block_size // 8)
    return (wrap_session_key(transport_public_key, algo.key, wrap,
                             oaep_hash),
            cbc_encrypt(algo, iv, plaintext), iv, algo)


def decrypt_storage_data(private_key_data, meta_info, storage_key):
    """Independent (python-cryptography) decryption of a stored record."""
    params = kra_asn1.WrappingParams.from_metainfo(meta_info)
    session, payload = kra_asn1.decode_storage_data(private_key_data)
    name = 'oaep' if params.session_key_oaep else 'pkcs1v15'
    key = storage_key.decrypt(session, rsa_padding(name))
    if params.session_key_token_type == 'AES':
        algo = algorithms.AES(key)
    else:
        algo = TripleDES(key)
    return cbc_decrypt(algo, params.payload_encryption_iv, payload)


def legacy_record_data(plaintext, storage_public_key, key=None):
    """``privateKeyData`` of a pre-10.4 (metaInfo-less) DES3 record.

    ``EncryptionUnit.getOldWrappingParams``: 168-bit DES3 session key
    wrapped with RSA PKCS#1 v1.5, ``DES3/CBC/Pad`` with IV ``01`` x 8.
    """
    key = key if key is not None else os.urandom(24)
    session = storage_public_key.encrypt(key, padding.PKCS1v15())
    payload = cbc_encrypt(TripleDES(key), constants.KRA_LEGACY_IV,
                          plaintext)
    return kra_asn1.encode_storage_data(session, payload)


def b64(value):
    """Base64 text of bytes."""
    return base64.b64encode(value).decode('ascii')


def unb64(text):
    """Bytes of base64 text."""
    return base64.b64decode(text)


def golden_key_records():
    """Raw keyRecord entries of ``ldif/o=ipaca.ldif`` (dn, attrs).

    Imported lazily: ``ldapserver`` pulls in lib389 helpers.
    """
    from ipatests.test_ipaserver.test_ca.ldapserver import golden_records
    return golden_records('ldif/o=ipaca.ldif', 'keyRecord')


def golden_attr_text(attrs, name):
    """First value of a golden attribute as text (case-insensitive)."""
    for key, values in attrs.items():
        if key.lower() == name.lower() and values:
            return values[0].decode('utf-8')
    return None
