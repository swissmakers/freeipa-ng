#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""KRA key records (``ou=keyRepository,ou=kra,o=kra,o=ipaca``).

Reproduces ``KeyRecord.java``/``KeyRepository.java`` and the search of
``KeyProcessor.createSearchFilter`` (``doc/ng/ca-design.md`` 8.11, 13.11).
Owner: W1-storage.
"""

import datetime
import logging

import ldap

from ipapython.dn import DN

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage import filters
from ipaserver.ca.storage.base import (
    RawEntry, Repository, raw_first, raw_text, raw_texts)

logger = logging.getLogger(__name__)

__all__ = ['KeyRecord', 'KeyRepository']

MAX_KEY_ID = (1 << 160) - 1
#: StorageData of a 1 MiB vault payload plus wrapping overhead
MAX_KEY_DATA = 4 * 1024 * 1024
MAX_TEXT = 1024
#: bound of matching records collected by one find
MAX_FIND = 100000
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
#: attributes of key listings (everything but the wrapped secret)
_LIST_ATTRS = ['serialno', 'clientId', 'status', 'dataType', 'ownerName',
               'archivedBy', 'algorithm', 'keySize', 'keyState',
               'publicKeyData', 'metaInfo', 'realm', 'dateOfCreate',
               'dateOfModify']


def _check_key_id(key_id):
    if isinstance(key_id, bool) or not isinstance(key_id, int) or \
            not 0 < key_id <= MAX_KEY_ID:
        raise errors.CAValueError("invalid key id")
    return key_id


def _check_text(value, what, required=True):
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value or len(value) > MAX_TEXT or \
            '\x00' in value:
        raise errors.CAValueError("invalid %s" % what)
    return value


class KeyRecord:
    """Decoded ``keyRecord`` entry."""

    __slots__ = ('key_id', 'client_key_id', 'status', 'data_type',
                 'owner_name', 'archived_by', 'algorithm', 'key_size',
                 'key_state', 'private_key_data', 'public_key_data',
                 'meta_info', 'realm', 'created', 'modified', 'dn')

    def __init__(self, key_id, client_key_id, status, data_type,
                 private_key_data, meta_info=None, owner_name=None,
                 archived_by=None, algorithm=None, key_size=None,
                 key_state=None, public_key_data=None, realm=None,
                 created=None, modified=None, dn=None):
        self.key_id = key_id
        self.client_key_id = client_key_id
        self.status = status
        self.data_type = data_type
        self.private_key_data = private_key_data
        self.meta_info = dict(meta_info or {})
        self.owner_name = owner_name
        self.archived_by = archived_by
        self.algorithm = algorithm
        self.key_size = key_size
        self.key_state = key_state
        self.public_key_data = public_key_data
        self.realm = realm
        self.created = created
        self.modified = modified
        self.dn = dn

    def __repr__(self):
        return '<KeyRecord 0x%x %s %s>' % (self.key_id, self.client_key_id,
                                           self.status)

    @property
    def is_active(self):
        """Only ``active`` counts as active (design 8.11)."""
        return self.status == constants.KEY_STATUS_ACTIVE

    @classmethod
    def from_entry(cls, entry, tz):
        """Decode an LDAP entry."""
        text = raw_text(entry, 'serialno')
        if text is None:
            raise errors.CodecError("key record %s has no serialno"
                                    % entry.dn)
        key_size = raw_text(entry, 'keySize')
        try:
            key_size = int(key_size) if key_size is not None else None
        except ValueError:
            raise errors.CodecError("key record %s has a malformed keySize"
                                    % entry.dn)
        return cls(
            key_id=codec.bigint_from_db(text),
            client_key_id=raw_text(entry, 'clientId'),
            status=raw_text(entry, 'status'),
            data_type=raw_text(entry, 'dataType'),
            private_key_data=raw_first(entry, 'privateKeyData'),
            meta_info=codec.metainfo_from_db(raw_texts(entry, 'metaInfo')),
            owner_name=raw_text(entry, 'ownerName'),
            archived_by=raw_text(entry, 'archivedBy'),
            algorithm=raw_text(entry, 'algorithm'),
            key_size=key_size,
            key_state=raw_text(entry, 'keyState'),
            public_key_data=raw_first(entry, 'publicKeyData'),
            realm=raw_text(entry, 'realm'),
            created=codec.date_from_db(raw_text(entry, 'dateOfCreate'), tz),
            modified=codec.date_from_db(raw_text(entry, 'dateOfModify'),
                                        tz),
            dn=entry.dn,
        )


class KeyRepository(Repository):
    """Read and write KRA key records. Thread-safe."""

    base_dn = constants.KEY_REPOSITORY_DN

    def _dn(self, key_id):
        return DN(('cn', str(_check_key_id(key_id))), self.base_dn)

    def _record(self, entry):
        return KeyRecord.from_entry(entry, self.tz)

    def add(self, client_key_id, data_type, private_key_data, meta_info,
            owner_name, archived_by, status='active', algorithm=None,
            key_size=None, public_key_data=None):
        """Add a key record with a fresh random key id.

        :raises EntryExists: when no free random id was found
        """
        _check_text(client_key_id, 'client key id')
        _check_text(data_type, 'data type')
        _check_text(owner_name, 'owner name')
        _check_text(archived_by, 'archived by')
        _check_text(status, 'status')
        _check_text(algorithm, 'algorithm', required=False)
        for what, value in (('private_key_data', private_key_data),
                            ('public_key_data', public_key_data)):
            if value is None and what == 'public_key_data':
                continue
            if not isinstance(value, (bytes, bytearray)) or not value or \
                    len(value) > MAX_KEY_DATA:
                raise errors.CAValueError("%s must be non-empty bytes"
                                          % what)
        if key_size is not None and (isinstance(key_size, bool) or
                                     not isinstance(key_size, int) or
                                     not 0 < key_size < 1 << 31):
            raise errors.CAValueError("invalid key size")
        meta = codec.metainfo_to_db(meta_info or {})
        stamp = codec.date_to_db(self._now(), self.tz)
        built = {}

        def make(key_id):
            attrs = {
                'objectClass': list(constants.OC_KEY_RECORD),
                'cn': [str(key_id)],
                'serialno': [codec.bigint_to_db(key_id)],
                'clientId': [client_key_id],
                'status': [status],
                'dataType': [data_type],
                'keyState': [constants.KEY_STATE_VALID],
                'ownerName': [owner_name],
                'archivedBy': [archived_by],
                'privateKeyData': [bytes(private_key_data)],
                'dateOfCreate': [stamp],
                'dateOfModify': [stamp],
            }
            if meta:
                attrs['metaInfo'] = meta
            if algorithm is not None:
                attrs['algorithm'] = [algorithm]
            if key_size is not None:
                attrs['keySize'] = [str(key_size)]
            if public_key_data is not None:
                attrs['publicKeyData'] = [bytes(public_key_data)]
            built['attrs'] = attrs
            return self._dn(key_id), attrs

        key_id = self._add_with_random_id(make, self._id_retries())
        return self._record(RawEntry(self._dn(key_id), built['attrs']))

    def get(self, key_id):
        """Return a key record.

        :raises EntryNotFound:
        """
        return self._record(self._get_entry(self._dn(key_id)))

    def find(self, client_key_id=None, status=None, owner=None, start=0,
             size=20, time_limit=None):
        """Search key records; records with a realm are never returned.

        Results are ordered by creation time, then key id (the order a
        single Dogtag server returns them in). ``privateKeyData`` is not
        loaded (bounded memory for listings): ``private_key_data`` is None
        in the returned records, :meth:`get` returns the full record.
        """
        for what, value in (('start', start), ('size', size)):
            if isinstance(value, bool) or not isinstance(value, int) or \
                    value < 0:
                raise errors.CAValueError("%s must be a non-negative int"
                                          % what)
        ldap_filter = filters.key_search_filter(
            client_key_id=client_key_id, status=status, owner=owner)
        records = []
        for entry in self._search(self.base_dn, ldap_filter,
                                  attrs=_LIST_ATTRS, size_limit=MAX_FIND,
                                  time_limit=time_limit):
            try:
                record = self._record(entry)
            except errors.CodecError as e:
                logger.error("skipping undecodable key record %s: %s",
                             entry.dn, e)
                continue
            if record.realm is not None:
                continue
            records.append(record)
        records.sort(key=lambda r: (r.created or _EPOCH, r.key_id))
        return records[start:start + size]

    def set_status(self, key_id, status, expected=None):
        """Replace ``status`` and ``dateOfModify``.

        :param expected: when given, the change is applied only if the
            stored status still equals it: a compare-and-swap, followed by
            ``MOD_REPLACE status`` (``status`` is not SINGLE-VALUE, design
            13.4)
        :raises EntryNotFound:
        :raises ConcurrentModification: if *expected* no longer matches
        """
        _check_text(status, 'status')
        dn = self._dn(key_id)
        stamp = (ldap.MOD_REPLACE, 'dateOfModify',
                 [codec.date_to_db(self._now(), self.tz)])
        if expected is None:
            self._modify(dn, [(ldap.MOD_REPLACE, 'status', [status]), stamp])
            return
        _check_text(expected, 'expected status')
        self._modify_cas(dn, [(ldap.MOD_DELETE, 'status', [expected]),
                              (ldap.MOD_ADD, 'status', [status]), stamp],
                         'status', status)

    def delete(self, key_id):
        """Delete a key record (withdrawal of a failed archival).

        :raises EntryNotFound:
        """
        self._delete(self._dn(key_id))
