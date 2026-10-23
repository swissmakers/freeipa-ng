#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Repository base class and helpers (paged search, random ids).

Repositories work on raw bytes (``LDAPEntry.raw``) and decode values with
:mod:`ipaserver.ca.codec`; they never depend on server schema decoding.
See ``doc/ng/ca-design.md`` section 13.4. Owner: W1-storage.
"""

import logging
import secrets

import ldap
from ldap.controls import SimplePagedResultsControl

from ipalib import errors as ipa_errors
from ipapython import ipaldap
from ipapython.dn import DN
from ipapython.ipautil import CIDict

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import errors
from ipaserver.ca.storage import connection

logger = logging.getLogger(__name__)

__all__ = ['Repository', 'RawEntry', 'random_id', 'raw_first', 'raw_text',
           'raw_texts', 'raw_values', 'to_bytes']

#: design 4.6
DEFAULT_PAGE_SIZE = 500
MAX_PAGE_SIZE = 10000
MAX_RANDOM_ID_BITS = 4096
#: operational attributes some repositories request explicitly
OPERATIONAL_ATTRS = ('entryUSN', 'nsUniqueId', 'creatorsName',
                     'modifiersName', 'createTimestamp', 'modifyTimestamp')


def random_id(bits=128):
    """Return a random positive id of exactly *bits* bits (top bit set).

    ``secrets.randbits(bits) | 1 << (bits - 1)``; never :mod:`random`.
    Used for RSNv3 serials, request ids and KRA key ids (ADR-0001 4.4).
    """
    if isinstance(bits, bool) or not isinstance(bits, int) or \
            not 2 <= bits <= MAX_RANDOM_ID_BITS:
        raise errors.CAValueError("bits must be an int in 2..%d"
                                  % MAX_RANDOM_ID_BITS)
    return secrets.randbits(bits) | (1 << (bits - 1))


class RawEntry:
    """Minimal entry (``dn`` + case-insensitive ``raw``) built from the
    attributes a repository just wrote, so records can be returned without
    a second LDAP read."""

    __slots__ = ('dn', 'raw')

    def __init__(self, dn, attrs):
        self.dn = DN(dn)
        self.raw = CIDict()
        for name, values in attrs.items():
            self.raw[name] = [to_bytes(v) for v in values]

    def __repr__(self):
        return 'RawEntry(%r)' % (self.dn,)


def raw_values(entry, name):
    """Return the raw values of *name* (case-insensitive) or ``[]``."""
    try:
        return list(entry.raw[name])
    except KeyError:
        return []


def raw_first(entry, *names):
    """Return the first raw value of the first present attribute or None.

    ``raw_first(entry, 'userCertificate;binary', 'userCertificate')``.
    """
    for name in names:
        values = raw_values(entry, name)
        if values:
            return values[0]
    return None


def _decode(value, name):
    try:
        return value.decode('utf-8')
    except UnicodeDecodeError:
        raise errors.CodecError("attribute %s is not valid UTF-8" % name)


def raw_text(entry, name):
    """Return the first value of *name* decoded as UTF-8, or None."""
    value = raw_first(entry, name)
    if value is None:
        return None
    return _decode(value, name)


def raw_texts(entry, name):
    """Return every value of *name* decoded as UTF-8 (list)."""
    return [_decode(v, name) for v in raw_values(entry, name)]


def to_bytes(value):
    """Encode one attribute value for python-ldap (str -> UTF-8)."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, str):
        return value.encode('utf-8')
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value).encode('ascii')
    if isinstance(value, DN):
        return str(value).encode('utf-8')
    raise errors.CAValueError("unsupported LDAP value type %s"
                              % type(value).__name__)


def _value_list(values, attr):
    if values is None:
        return None
    if isinstance(values, (bytes, str, bytearray)):
        values = [values]
    try:
        return [to_bytes(v) for v in values]
    except TypeError:
        raise errors.CAValueError("values of %s must be a list" % attr)


def _translate(exc):
    err = connection.translate_ldap_error(exc)
    if err is None:
        err = errors.StorageError("empty modification")
    return err


class Repository:
    """Base class of every repository.

    :param pool: :class:`~ipaserver.ca.storage.connection.LDAPConnectionPool`
    :param config: :class:`ipaserver.ca.config.CAConfig`
    :param clock: :class:`ipaserver.ca.clock.Clock` used for
        ``dateOfCreate``/``dateOfModify`` (default: system clock)
    """

    def __init__(self, pool, config, clock=None):
        if pool is None:
            raise errors.CAValueError("pool is required")
        self.pool = pool
        self.config = config
        self.clock = clock if clock is not None else clock_mod.DEFAULT_CLOCK

    @property
    def tz(self):
        """tzinfo of Dogtag DateMapper values (``config.timezone``)."""
        return self.config.timezone

    @property
    def basedn(self):
        """IPA suffix (``[global] basedn``) as a DN."""
        return DN(self.config.general.basedn)

    def _now(self):
        return clock_mod.ensure_aware_utc(self.clock.now())

    def _search_cap(self):
        """Default bound of searches without an explicit size limit."""
        try:
            return int(self.config.ca.search_size_limit)
        except AttributeError:
            return 100000

    # -- low level ---------------------------------------------------------

    def _run(self, operation, read):
        """Run ``operation(client)`` on a pooled connection.

        LDAP errors are translated; a read is retried once on a fresh
        connection when the connection broke (design 13.2).
        """
        attempts = 2 if read else 1
        for attempt in range(attempts):
            try:
                with self.pool.connection() as client:
                    try:
                        return operation(client)
                    except (ldap.LDAPError, ipa_errors.PublicError) as e:
                        raise _translate(e) from None
            except connection.ConnectionLost as e:
                if attempt + 1 < attempts:
                    logger.debug("LDAP connection lost, retrying read: %s",
                                 e)
                    continue
                raise
        raise errors.StorageUnavailable("LDAP operation failed")

    @staticmethod
    def _make_entry(client, dn, attrs):
        entry = ipaldap.LDAPEntry(client, DN(dn))
        for name, values in attrs.items():
            entry.raw[name] = list(values)
        return entry

    @staticmethod
    def _attrlist(attrs):
        if attrs is None:
            return None
        if isinstance(attrs, str):
            raise errors.CAValueError("attrs must be a list of names")
        return [str(a) for a in attrs]

    def _get_entry(self, dn, attrs=None):
        """Read one entry.

        :raises EntryNotFound: if it does not exist
        """
        dn = DN(dn)
        attrlist = self._attrlist(attrs)

        def read(client):
            result = client.conn.search_ext_s(
                str(dn), ldap.SCOPE_BASE, '(objectClass=*)', attrlist,
                timeout=self.pool.timeout)
            for rdn, rattrs in result:
                if rdn is not None:
                    return self._make_entry(client, rdn, rattrs)
            raise errors.EntryNotFound("no such entry: %s" % dn)

        return self._run(read, read=True)

    def _entry_exists(self, dn):
        try:
            self._get_entry(dn, attrs=['1.1'])
        except errors.EntryNotFound:
            return False
        return True

    def _search(self, base_dn, ldap_filter, scope=None, attrs=None,
                size_limit=0, time_limit=None, page_size=DEFAULT_PAGE_SIZE,
                strict=False):
        """Yield entries using the simple paged results control.

        The iterator holds one pool connection until it is exhausted or
        closed; callers that write while iterating need a pool with at
        least two connections.

        :param scope: ``ldap.SCOPE_*`` (default one level)
        :param size_limit: stop after this many entries (0: config caps)
        :param time_limit: server time limit in seconds per page (None:
            the pool timeout)
        :param strict: raise ``StorageLimitExceeded`` instead of stopping
        """
        base_dn = DN(base_dn)
        if not isinstance(ldap_filter, str) or not ldap_filter:
            raise errors.CAValueError("filter must be a non-empty string")
        if scope is None:
            scope = ldap.SCOPE_ONELEVEL
        if scope not in (ldap.SCOPE_BASE, ldap.SCOPE_ONELEVEL,
                         ldap.SCOPE_SUBTREE):
            raise errors.CAValueError("invalid search scope")
        for what, value in (('size_limit', size_limit),
                            ('page_size', page_size)):
            if isinstance(value, bool) or not isinstance(value, int) or \
                    value < 0:
                raise errors.CAValueError("%s must be a non-negative int"
                                          % what)
        if not 1 <= page_size <= MAX_PAGE_SIZE:
            raise errors.CAValueError("page_size out of range")
        limit = size_limit if size_limit else self._search_cap()
        if time_limit is None or time_limit == 0:
            time_limit = self.pool.timeout
        if isinstance(time_limit, bool) or \
                not isinstance(time_limit, (int, float)) or time_limit < 0:
            raise errors.CAValueError("invalid time_limit")
        return self._paged(base_dn, ldap_filter, scope,
                           self._attrlist(attrs), limit, float(time_limit),
                           page_size, strict)

    def _paged(self, base_dn, ldap_filter, scope, attrlist, limit,
               time_limit, page_size, strict):
        yielded = 0
        for attempt in range(2):
            try:
                with self.pool.connection() as client:
                    inner = self._paged_on(client, base_dn, ldap_filter,
                                           scope, attrlist, limit,
                                           time_limit, page_size, strict)
                    try:
                        for entry in inner:
                            yielded += 1
                            yield entry
                    finally:
                        # abandon the search on this connection before it
                        # goes back to the pool
                        inner.close()
                return
            except connection.ConnectionLost as e:
                if yielded or attempt:
                    raise
                logger.debug("LDAP connection lost, retrying search: %s", e)

    def _paged_on(self, client, base_dn, ldap_filter, scope, attrlist,
                  limit, time_limit, page_size, strict):
        conn = client.conn
        cookie = b''
        count = 0
        msgid = None
        try:
            while True:
                ctrl = SimplePagedResultsControl(True, size=page_size,
                                                 cookie=cookie)
                try:
                    msgid = conn.search_ext(
                        str(base_dn), scope, ldap_filter, attrlist,
                        serverctrls=[ctrl], timeout=time_limit)
                except ldap.NO_SUCH_OBJECT:
                    return
                except ldap.LDAPError as e:
                    raise _translate(e) from None
                cookie = b''
                while True:
                    try:
                        rtype, rdata, _rid, rctrls = conn.result3(
                            msgid, all=0, timeout=time_limit +
                            self.pool.timeout)
                    except ldap.NO_SUCH_OBJECT:
                        msgid = None
                        return
                    except (ldap.SIZELIMIT_EXCEEDED,
                            ldap.ADMINLIMIT_EXCEEDED,
                            ldap.TIMELIMIT_EXCEEDED) as e:
                        msgid = None
                        if strict:
                            raise _translate(e) from None
                        logger.warning("LDAP search below %s truncated by "
                                       "the server: %s", base_dn,
                                       type(e).__name__)
                        return
                    except ldap.LDAPError as e:
                        msgid = None
                        raise _translate(e) from None
                    if rtype == ldap.RES_SEARCH_RESULT:
                        msgid = None
                        for control in rctrls or ():
                            if control.controlType == \
                                    SimplePagedResultsControl.controlType:
                                cookie = control.cookie
                        break
                    for dn, attrs in rdata:
                        if dn is None:
                            continue
                        if count >= limit:
                            if strict:
                                raise errors.StorageLimitExceeded(
                                    "more than %d entries match" % limit)
                            return
                        count += 1
                        yield self._make_entry(client, dn, attrs)
                if not cookie:
                    return
        finally:
            self._cleanup_search(conn, msgid, cookie, base_dn, scope,
                                 ldap_filter)

    def _cleanup_search(self, conn, msgid, cookie, base_dn, scope,
                        ldap_filter):
        """Abandon an unfinished search and release the paging cookie."""
        if msgid is not None:
            try:
                conn.abandon_ext(msgid)
            except ldap.LDAPError as e:
                logger.debug("abandon failed: %s", e)
        if cookie:
            ctrl = SimplePagedResultsControl(True, size=0, cookie=cookie)
            try:
                conn.search_ext_s(str(base_dn), scope, ldap_filter, ['1.1'],
                                  serverctrls=[ctrl],
                                  timeout=self.pool.timeout)
            except ldap.LDAPError as e:
                logger.debug("cancelling paged search failed: %s", e)

    def _add_entry(self, dn, raw_attrs):
        """Add an entry from ``{attr: [bytes]}``.

        :raises EntryExists: on a DN collision
        """
        dn = DN(dn)
        if not isinstance(raw_attrs, dict) or not raw_attrs:
            raise errors.CAValueError("raw_attrs must be a non-empty dict")
        modlist = []
        for attr, values in raw_attrs.items():
            values = _value_list(values, attr)
            if values:
                modlist.append((str(attr), values))

        def add(client):
            client.conn.add_ext_s(str(dn), modlist)

        self._run(add, read=False)

    def _modify(self, dn, modlist):
        """Apply ``[(ldap.MOD_*, attr, [bytes] or None)]`` atomically.

        :raises ConcurrentModification: when a MOD_DELETE of a value fails
        """
        dn = DN(dn)
        mods = []
        for item in modlist:
            try:
                op, attr, values = item
            except (TypeError, ValueError):
                raise errors.CAValueError("invalid modlist item")
            if op not in (ldap.MOD_ADD, ldap.MOD_DELETE, ldap.MOD_REPLACE):
                raise errors.CAValueError("invalid modification type")
            values = _value_list(values, attr)
            if op == ldap.MOD_ADD and not values:
                raise errors.CAValueError("MOD_ADD without values")
            mods.append((op, str(attr), values))
        if not mods:
            return

        def modify(client):
            client.conn.modify_ext_s(str(dn), mods)

        self._run(modify, read=False)

    def _modify_ignore(self, dn, modlist, ignore):
        """:meth:`_modify` ignoring the given python-ldap exceptions.

        Used for idempotent multi-valued updates (value already present
        or already absent).

        :returns: False when an ignored error occurred
        """
        dn = DN(dn)
        mods = [(op, str(attr), _value_list(values, attr))
                for op, attr, values in modlist]

        def modify(client):
            try:
                client.conn.modify_ext_s(str(dn), mods)
            except ignore:
                return False
            return True

        return self._run(modify, read=False)

    def _delete(self, dn):
        """Delete an entry.

        :raises EntryNotFound: if it does not exist
        """
        dn = DN(dn)

        def delete(client):
            client.conn.delete_ext_s(str(dn))

        self._run(delete, read=False)

    def _add_with_random_id(self, make_dn_and_attrs, retries):
        """Add an entry whose RDN is a fresh random id.

        :param make_dn_and_attrs: ``callable(id) -> (dn, raw_attrs)``
        :param retries: attempts before giving up
        :returns: the id used
        :raises EntryExists: when every attempt collided
        """
        if isinstance(retries, bool) or not isinstance(retries, int) or \
                not 1 <= retries <= 1000:
            raise errors.CAValueError("retries must be an int in 1..1000")
        for attempt in range(retries):
            new_id = random_id()
            dn, raw_attrs = make_dn_and_attrs(new_id)
            try:
                self._add_entry(dn, raw_attrs)
            except errors.EntryExists:
                logger.warning("random id collision on %s (attempt %d)",
                               dn, attempt + 1)
                continue
            return new_id
        raise errors.EntryExists("no free random id after %d attempts"
                                 % retries)

    def _id_retries(self):
        try:
            return int(self.config.ca.id_collision_retries)
        except AttributeError:
            return 10
