#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Request repository (``ou=ca,ou=requests,o=ipaca``) and ExtData.

Reproduces ``RequestRecord.java``, ``RequestRepository.java`` and
``ExtAttrDynMapper.java`` (``doc/ng/ca-design.md`` 8.4, 13.6).
Owner: W1-storage.
"""

import logging

import ldap

from ipapython.dn import DN

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage import filters
from ipaserver.ca.storage.base import (
    RawEntry, Repository, preferred_text, raw_text, raw_values)

logger = logging.getLogger(__name__)

__all__ = ['ExtData', 'RequestRecord', 'RequestRepository',
           'EXTDATA_PREFIX', 'ORDER_ID', 'ORDER_SERVER', 'ORDERS',
           'STATE_PREFERENCE']

EXTDATA_PREFIX = 'extdata-'
MAX_REQUEST_ID = (1 << 160) - 1
#: bounds of one ExtData set (Dogtag has none; ng bounds memory)
MAX_KEY_LENGTH = 256
MAX_KEYS = 1024
MAX_VALUE_LENGTH = 4 * 1024 * 1024
#: result orders of :meth:`RequestRepository.find`: ascending request id
#: (Dogtag v1 VLV sorted by ``requestId``) and the directory's own order
#: (Dogtag v2 ``pagedSearch`` without sort key)
ORDER_ID = 'id'
ORDER_SERVER = 'server'
ORDERS = (ORDER_ID, ORDER_SERVER)
#: matches scanned by id-order listings and counts, as a multiple of
#: ``[ca] search_size_limit``
ID_SCAN_FACTOR = 10
#: the ``requestState`` used when replication left several values: a
#: final state wins (``complete``: a certificate was issued), then the
#: later state of the life cycle
STATE_PREFERENCE = (constants.REQUEST_STATE_COMPLETE,
                    constants.REQUEST_STATE_REJECTED,
                    constants.REQUEST_STATE_CANCELED,
                    constants.REQUEST_STATE_APPROVED,
                    constants.REQUEST_STATE_SVC_PENDING,
                    constants.REQUEST_STATE_PENDING,
                    constants.REQUEST_STATE_BEGIN)
#: attributes RequestRecord maps besides ExtData
_FIXED_ATTRS = ('requestId', 'requestState', 'requestType',
                'requestOwner', 'requestSourceId', 'realm', 'dateOfCreate',
                'dateOfModify')


def _check_key(key):
    if not isinstance(key, str) or not key:
        raise errors.CAValueError("ExtData key must be a non-empty string")
    if len(key) > MAX_KEY_LENGTH or '\x00' in key:
        raise errors.CAValueError("invalid ExtData key %r" % key[:64])
    return key.lower()


def _check_value(value):
    if not isinstance(value, str):
        raise errors.CAValueError("ExtData values must be strings, got %s"
                                  % type(value).__name__)
    if len(value) > MAX_VALUE_LENGTH:
        raise errors.CAValueError("ExtData value too long")
    return value.strip()


class ExtData:
    """Case-insensitive request ExtData (values str or dict of str).

    String values are stored stripped (``ExtAttrDynMapper`` trims them);
    empty values are not stored. Dict values map lowercased subkeys to
    strings and are stored as ``extdata-<key>;<subkey>`` attributes.
    """

    __slots__ = ('_data',)

    def __init__(self, items=None):
        self._data = {}
        if items is None:
            return
        if isinstance(items, ExtData):
            items = items.items()
        elif isinstance(items, dict):
            items = items.items()
        for key, value in items:
            self.set(key, value)

    def __repr__(self):
        return 'ExtData(%r)' % sorted(self._data)

    def __eq__(self, other):
        if not isinstance(other, ExtData):
            return NotImplemented
        return self._data == other._data

    def __contains__(self, key):
        return isinstance(key, str) and key.lower() in self._data

    def __len__(self):
        return len(self._data)

    def __iter__(self):
        return iter(sorted(self._data))

    def keys(self):
        """Sorted lowercased keys."""
        return sorted(self._data)

    def get(self, key, default=None):
        """Return the value of *key* (keys are lowercased)."""
        value = self._data.get(_check_key(key), default)
        if isinstance(value, dict):
            return dict(value)
        return value

    def set(self, key, value):
        """Set a string or dict value; empty strings remove the key."""
        key = _check_key(key)
        if isinstance(value, dict):
            stored = {}
            for subkey, subvalue in value.items():
                subkey = _check_key(subkey)
                subvalue = _check_value(subvalue)
                if subvalue:
                    stored[subkey] = subvalue
            value = stored
        else:
            value = _check_value(value)
        if not value:
            self._data.pop(key, None)
            return
        if key not in self._data and len(self._data) >= MAX_KEYS:
            raise errors.CAValueError("too many ExtData keys")
        self._data[key] = value

    def delete(self, key):
        """Remove *key* if present."""
        self._data.pop(_check_key(key), None)

    def set_bytes(self, key, data):
        """Store bytes with the Java MIME base64 encoding."""
        self.set(key, codec.extdata_bytes_encode(data))

    def get_bytes(self, key):
        """Return bytes stored with :meth:`set_bytes` or None.

        :raises CodecError: for non-base64 or dict values
        """
        value = self._data.get(_check_key(key))
        if value is None:
            return None
        if not isinstance(value, str):
            raise errors.CodecError("ExtData %s is not a byte value" % key)
        return codec.extdata_bytes_decode(value)

    def set_int(self, key, value):
        """Store an int as plain decimal."""
        if isinstance(value, bool) or not isinstance(value, int):
            raise errors.CAValueError("value must be an int")
        self.set(key, str(value))

    def get_int(self, key):
        """Return an int or None.

        :raises CodecError: for non-decimal values
        """
        value = self._data.get(_check_key(key))
        if value is None:
            return None
        if not isinstance(value, str) or \
                not value.lstrip('-').isdigit() or not value.isascii():
            raise errors.CodecError("ExtData %s is not an integer" % key)
        return int(value)

    def set_list(self, key, values):
        """Store an array as a dict with subkeys ``0``, ``1``, ..."""
        if isinstance(values, (str, bytes)):
            raise errors.CAValueError("values must be a list")
        self.set(key, {str(i): v for i, v in enumerate(values)})

    def get_list(self, key):
        """Return an array stored with :meth:`set_list`.

        A plain string value is returned as a one-element list.

        :raises CodecError: for non-numeric subkeys
        """
        value = self._data.get(_check_key(key))
        if value is None:
            return []
        if isinstance(value, str):
            return [value]
        try:
            ordered = sorted(value.items(), key=lambda kv: int(kv[0]))
        except ValueError:
            raise errors.CodecError("ExtData %s is not an array" % key)
        return [v for _k, v in ordered]

    def items(self):
        """Iterate over ``(key, value)`` pairs (sorted by key)."""
        for key in sorted(self._data):
            value = self._data[key]
            yield key, dict(value) if isinstance(value, dict) else value

    def copy(self):
        """Return a deep copy."""
        return ExtData(self.items())

    def to_ldap(self):
        """Return ``{'extdata-<key>[;<sub>]': [bytes]}``."""
        result = {}
        for key, value in sorted(self._data.items()):
            name = EXTDATA_PREFIX + codec.extdata_key_encode(key)
            if isinstance(value, dict):
                for subkey, subvalue in sorted(value.items()):
                    attr = '%s;%s' % (name, codec.extdata_key_encode(subkey))
                    result[attr] = [subvalue.encode('utf-8')]
            else:
                result[name] = [value.encode('utf-8')]
        return result

    @classmethod
    def from_ldap(cls, entry):
        """Build ExtData from the ``extdata-*`` attributes of an entry.

        :raises CodecError: for values Dogtag cannot read either (several
            values or options per attribute, string and dict values for
            one key)
        """
        ext = cls()
        data = ext._data
        for name in entry.raw:
            lower = name.lower()
            if not lower.startswith(EXTDATA_PREFIX):
                continue
            parts = name[len(EXTDATA_PREFIX):].split(';')
            values = raw_values(entry, name)
            if not values:
                continue
            if len(values) != 1:
                raise errors.CodecError("%s: more than one value for %s"
                                        % (entry.dn, name))
            try:
                value = values[0].decode('utf-8')
            except UnicodeDecodeError:
                raise errors.CodecError("%s: %s is not UTF-8"
                                        % (entry.dn, name))
            key = codec.extdata_key_decode(parts[0]).lower()
            if len(parts) == 1:
                if isinstance(data.get(key), dict):
                    raise errors.CodecError(
                        "%s: combined string and subtype data for %s"
                        % (entry.dn, key))
                data[key] = value
            elif len(parts) == 2:
                current = data.setdefault(key, {})
                if not isinstance(current, dict):
                    raise errors.CodecError(
                        "%s: combined string and subtype data for %s"
                        % (entry.dn, key))
                current[codec.extdata_key_decode(parts[1]).lower()] = value
            else:
                raise errors.CodecError("%s: more than one subtype for %s"
                                        % (entry.dn, name))
        return ext


def _check_request_id(request_id):
    if isinstance(request_id, bool) or not isinstance(request_id, int) or \
            not 0 < request_id <= MAX_REQUEST_ID:
        raise errors.CAValueError("invalid request id")
    return request_id


def _check_text(value, what, required=False):
    if value is None:
        if required:
            raise errors.CAValueError("%s is required" % what)
        return None
    if not isinstance(value, str) or not value or len(value) > 1024:
        raise errors.CAValueError("invalid %s" % what)
    return value


class RequestRecord:
    """Decoded request record."""

    __slots__ = ('request_id', 'request_type', 'request_state', 'owner',
                 'source_id', 'realm', 'created', 'modified', 'ext', 'dn',
                 '_stored')

    def __init__(self, request_id, request_type, request_state, ext,
                 owner=None, source_id=None, realm=None, created=None,
                 modified=None, dn=None):
        self.request_id = request_id
        self.request_type = request_type
        self.request_state = request_state
        self.ext = ext
        self.owner = owner
        self.source_id = source_id
        self.realm = realm
        self.created = created
        self.modified = modified
        self.dn = dn
        #: ``{attr: [bytes]}`` of the extdata attributes as stored
        self._stored = None

    def __repr__(self):
        return '<RequestRecord 0x%x %s %s>' % (
            self.request_id, self.request_type, self.request_state)

    @classmethod
    def from_entry(cls, entry, tz):
        """Decode an LDAP entry."""
        text = raw_text(entry, 'requestId')
        if text is not None:
            request_id = codec.bigint_from_db(text)
        else:
            try:
                request_id = int(entry.dn[0].value)
            except (ValueError, IndexError):
                raise errors.CodecError("request %s has no requestId"
                                        % entry.dn)
        record = cls(
            request_id=request_id,
            request_type=raw_text(entry, 'requestType'),
            request_state=preferred_text(entry, 'requestState',
                                         STATE_PREFERENCE),
            ext=ExtData.from_ldap(entry),
            owner=raw_text(entry, 'requestOwner'),
            source_id=raw_text(entry, 'requestSourceId'),
            realm=raw_text(entry, 'realm'),
            created=codec.date_from_db(raw_text(entry, 'dateOfCreate'), tz),
            modified=codec.date_from_db(raw_text(entry, 'dateOfModify'),
                                        tz),
            dn=entry.dn,
        )
        record._stored = {
            name.lower(): raw_values(entry, name) for name in entry.raw
            if name.lower().startswith(EXTDATA_PREFIX)}
        return record


class RequestRepository(Repository):
    """Read and write Dogtag request records. Thread-safe.

    :param base_dn: request container (CA by default)
    """

    def __init__(self, pool, config, base_dn=constants.CA_REQUESTS_DN,
                 clock=None):
        super().__init__(pool, config, clock=clock)
        self.base_dn = DN(base_dn)

    def _dn(self, request_id):
        return DN(('cn', str(_check_request_id(request_id))), self.base_dn)

    def _record(self, entry):
        return RequestRecord.from_entry(entry, self.tz)

    def _attrs(self, request_id, request_type, request_state, ext, owner,
               now):
        ext = ext.copy()
        # RequestRepository.createRequest exposes the id to the profile
        ext.set('requestId', str(request_id))
        stamp = codec.date_to_db(now, self.tz)
        attrs = {
            'objectClass': [v.encode('ascii')
                            for v in constants.OC_REQUEST_RECORD],
            'cn': [str(request_id).encode('ascii')],
            'requestId': [codec.bigint_to_db(request_id).encode('ascii')],
            'requestState': [request_state.encode('utf-8')],
            'requestType': [request_type.encode('utf-8')],
            'dateOfCreate': [stamp.encode('ascii')],
            'dateOfModify': [stamp.encode('ascii')],
        }
        if owner is not None:
            attrs['requestOwner'] = [owner.encode('utf-8')]
        attrs.update(ext.to_ldap())
        return attrs

    def create(self, request_type, request_state, ext, owner=None,
               request_id=None):
        """Create a request with a fresh random id (or *request_id*).

        The ExtData key ``requestId`` is set to the decimal id
        (``RequestRepository.createRequest``).

        :raises EntryExists: when *request_id* is taken or no free random
            id was found
        """
        _check_text(request_type, 'request type', required=True)
        if request_state not in constants.REQUEST_STATES:
            raise errors.CAValueError("invalid request state %r"
                                      % (request_state,))
        if not isinstance(ext, ExtData):
            raise errors.CAValueError("ext must be ExtData")
        _check_text(owner, 'owner')
        now = self._now()
        if request_id is not None:
            dn = self._dn(request_id)
            attrs = self._attrs(request_id, request_type, request_state,
                                ext, owner, now)
            self._add_entry(dn, attrs)
        else:
            built = {}

            def make(new_id):
                built['attrs'] = self._attrs(new_id, request_type,
                                             request_state, ext, owner, now)
                return self._dn(new_id), built['attrs']

            request_id = self._add_with_random_id(make, self._id_retries())
            attrs = built['attrs']
        return self._record(RawEntry(self._dn(request_id), attrs))

    def get(self, request_id):
        """Return a request.

        Several ``requestState`` values (a replication conflict) are read
        as the value of :data:`STATE_PREFERENCE` and replaced by it.

        :raises EntryNotFound:
        """
        entry = self._get_entry(self._dn(request_id))
        record = self._record(entry)
        stored = raw_values(entry, 'requestState')
        if len(stored) > 1:
            self._collapse(entry.dn, 'requestState', stored,
                           record.request_state)
        return record

    def update(self, record, expected_state=None):
        """Persist state, timestamps and the whole ExtData set.

        ``RequestRecord.mod``: REPLACE ``requestState``, ``dateOfModify``
        (+ ``requestOwner``/``requestSourceId``/``realm`` when set);
        extdata attributes are added, replaced or deleted to match
        ``record.ext``.

        :param expected_state: when given, ``requestState`` is changed
            with a compare-and-swap (concurrent approvals of one pending
            request on this server: only one wins), followed by a
            ``MOD_REPLACE`` so that replication keeps one value
        :raises ConcurrentModification: if *expected_state* no longer
            matches
        :returns: the updated record
        """
        if not isinstance(record, RequestRecord):
            raise errors.CAValueError("record must be a RequestRecord")
        if record.request_state not in constants.REQUEST_STATES:
            raise errors.CAValueError("invalid request state %r"
                                      % (record.request_state,))
        if not isinstance(record.ext, ExtData):
            raise errors.CAValueError("record.ext must be ExtData")
        _check_text(record.owner, 'owner')
        _check_text(record.source_id, 'source id')
        _check_text(record.realm, 'realm')
        dn = self._dn(record.request_id)
        stored = record._stored
        if stored is None:
            stored = self._record(self._get_entry(dn))._stored
        now = self._now()
        state = record.request_state.encode('utf-8')
        if expected_state is not None:
            if expected_state not in constants.REQUEST_STATES:
                raise errors.CAValueError("invalid expected state %r"
                                          % (expected_state,))
            modlist = [(ldap.MOD_DELETE, 'requestState',
                        [expected_state.encode('utf-8')]),
                       (ldap.MOD_ADD, 'requestState', [state])]
        else:
            modlist = [(ldap.MOD_REPLACE, 'requestState', [state])]
        modlist.append((ldap.MOD_REPLACE, 'dateOfModify',
                        [codec.date_to_db(now, self.tz).encode('ascii')]))
        if record.owner is not None:
            modlist.append((ldap.MOD_REPLACE, 'requestOwner',
                            [record.owner.encode('utf-8')]))
        if record.source_id is not None:
            modlist.append((ldap.MOD_REPLACE, 'requestSourceId',
                            [record.source_id.encode('utf-8')]))
        if record.realm is not None:
            # RequestRecord.mod: Dogtag writes the realm the profile's
            # authenticator resolved (ca-design 18.1.1 step 5)
            modlist.append((ldap.MOD_REPLACE, 'realm',
                            [record.realm.encode('utf-8')]))
        ext = record.ext.copy()
        ext.set('requestId', str(record.request_id))
        new = {k.lower(): v for k, v in ext.to_ldap().items()}
        for name in sorted(new):
            if stored.get(name) != new[name]:
                modlist.append((ldap.MOD_REPLACE, name, new[name]))
        for name in sorted(stored):
            if name not in new:
                modlist.append((ldap.MOD_REPLACE, name, None))
        if expected_state is not None:
            self._modify_cas(dn, modlist, 'requestState', state)
        else:
            self._modify(dn, modlist)
        return self.get(record.request_id)

    def find(self, state=None, request_type=None, start=0, size=20,
             order=ORDER_ID, min_id=None, time_limit=None):
        """List the requests matching *state* and *request_type*.

        :param start: offset into the ordered matches
        :param size: page size, capped at ``[ca] search_size_limit``
        :param order: :data:`ORDER_ID` (ascending id) or
            :data:`ORDER_SERVER` (directory order, Dogtag v2
            ``pagedSearch``; at most ``start + size`` entries are read)
        :param min_id: with :data:`ORDER_ID` only: the page starts at the
            first id >= *min_id* (Dogtag v1 VLV target). When no match
            has such an id, only the highest-id match is returned, where
            389-ds VLV positions a target past the end.
        :param time_limit: server time limit per page (None: ``[ca]
            search_time_limit``)
        """
        for what, value in (('start', start), ('size', size)):
            if isinstance(value, bool) or not isinstance(value, int) or \
                    value < 0:
                raise errors.CAValueError("%s must be a non-negative int"
                                          % what)
        if order not in ORDERS:
            raise errors.CAValueError("unknown result order %r" % (order,))
        if min_id is not None:
            if order != ORDER_ID:
                raise errors.CAValueError("min_id needs ORDER_ID")
            if isinstance(min_id, bool) or not isinstance(min_id, int):
                raise errors.CAValueError("min_id must be an int")
        ldap_filter = filters.request_search_filter(state, request_type)
        cap = self._search_cap()
        size = min(size, cap)
        if time_limit is None:
            time_limit = self._search_time_limit()
        if size == 0:
            return []
        if order == ORDER_SERVER:
            return self._find_server_order(ldap_filter, start,
                                           min(start + size, cap),
                                           time_limit)
        ids = sorted(self._matching_ids(ldap_filter, time_limit))
        if min_id is not None:
            first = next((i for i, request_id in enumerate(ids)
                          if request_id >= min_id), None)
            if first is None:
                # VLV positions a target past the end at the last entry
                ids = ids[-1:]
            else:
                ids = ids[first:]
        result = []
        for request_id in ids[start:start + size]:
            try:
                result.append(self.get(request_id))
            except errors.EntryNotFound:
                continue
        return result

    def count(self, state=None, request_type=None, time_limit=None):
        """Number of requests matching *state* and *request_type*.

        ``RequestRepository.getTotalRequestsByFilter``; only ids are read,
        and the count stops at ``ID_SCAN_FACTOR * [ca]
        search_size_limit``.
        """
        ldap_filter = filters.request_search_filter(state, request_type)
        if time_limit is None:
            time_limit = self._search_time_limit()
        return len(self._matching_ids(ldap_filter, time_limit))

    def _matching_ids(self, ldap_filter, time_limit):
        ids = []
        for entry in self._search(self.base_dn, ldap_filter,
                                  attrs=['requestId'],
                                  size_limit=self._search_cap() *
                                  ID_SCAN_FACTOR,
                                  time_limit=time_limit):
            try:
                ids.append(codec.bigint_from_db(raw_text(entry,
                                                         'requestId')))
            except errors.CodecError as e:
                logger.error("request %s: %s", entry.dn, e)
        return ids

    def _find_server_order(self, ldap_filter, start, window, time_limit):
        if start >= window:
            return []
        result = []
        for index, entry in enumerate(self._search(
                self.base_dn, ldap_filter, size_limit=window,
                time_limit=time_limit)):
            if index < start:
                continue
            try:
                result.append(self._record(entry))
            except errors.CodecError as e:
                logger.error("skipping undecodable request %s: %s",
                             entry.dn, e)
        return result

    def _search_time_limit(self):
        try:
            return self.config.ca.search_time_limit
        except AttributeError:
            return None

    def iter_stale(self, cutoff, size_limit, time_limit):
        """Yield incomplete requests modified before *cutoff* (pruning).

        ``PruningJob``: ``(&(!(requestState=complete))(dateOfModify<=X)
        (!(dateOfModify=X)))``.
        """
        moment = codec.date_to_db(cutoff, self.tz)
        ldap_filter = filters.f_and(
            filters.f_not(filters.f_eq('requestState',
                                       constants.REQUEST_STATE_COMPLETE)),
            filters.f_le('dateOfModify', moment),
            filters.f_not(filters.f_eq('dateOfModify', moment)))
        if isinstance(size_limit, bool) or not isinstance(size_limit, int) \
                or size_limit < 1:
            raise errors.CAValueError("size_limit must be positive")
        for entry in self._search(self.base_dn, ldap_filter,
                                  size_limit=size_limit,
                                  time_limit=time_limit or None):
            try:
                yield self._record(entry)
            except errors.CodecError as e:
                logger.error("skipping undecodable request %s: %s",
                             entry.dn, e)

    def delete(self, request_id):
        """Delete a request (pruning)."""
        self._delete(self._dn(request_id))
