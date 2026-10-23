#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Lightweight CA authority records (``ou=authorities,ou=ca,o=ipaca``).

Reproduces Dogtag 11.9 ``AuthorityRepository.java:123-440``
(``base/ca/src/main/java/org/dogtagpki/server/ca/rest/base``)
(``doc/ng/ca-design.md`` 8.6, 13.8). Owner: W1-storage.
"""

import logging
import re

import ldap

from ipapython.dn import DN

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage import filters
from ipaserver.ca.storage.base import (
    Repository, raw_text, raw_texts)

logger = logging.getLogger(__name__)

__all__ = ['AuthorityRecord', 'AuthorityRepository']

_HOST_PORT_RE = re.compile(r'[A-Za-z0-9.-]{1,253}:[0-9]{1,5}', re.ASCII)
_RECORD_ATTRS = ['*', 'entryUSN', 'nsUniqueId']
MAX_SERIAL = (1 << 160) - 1


def _authority_id(value):
    try:
        return constants.normalize_authority_id(value)
    except ValueError as e:
        raise errors.CAValueError(str(e))


def _check_host_port(value):
    if not isinstance(value, str) or not _HOST_PORT_RE.fullmatch(value):
        raise errors.CAValueError("invalid authority key host %r"
                                  % (value,))
    port = int(value.rsplit(':', 1)[1])
    if not 0 < port < 65536:
        raise errors.CAValueError("invalid port in %r" % (value,))
    return value


def _check_serial(value):
    if isinstance(value, bool) or not isinstance(value, int) or \
            not 0 <= value <= MAX_SERIAL:
        raise errors.CAValueError("invalid authority serial")
    return value


class AuthorityRecord:
    """Decoded authority entry."""

    __slots__ = ('authority_id', 'dn', 'parent_id', 'parent_dn',
                 'description', 'enabled', 'key_nickname', 'key_hosts',
                 'serial', 'entry_usn', 'unique_id', 'ldap_dn')

    def __init__(self, authority_id, dn, key_nickname, enabled=True,
                 parent_id=None, parent_dn=None, description=None,
                 key_hosts=(), serial=None, entry_usn=None, unique_id=None,
                 ldap_dn=None):
        self.authority_id = authority_id
        self.dn = dn
        self.key_nickname = key_nickname
        self.enabled = enabled
        self.parent_id = parent_id
        self.parent_dn = parent_dn
        self.description = description
        self.key_hosts = tuple(key_hosts)
        self.serial = serial
        self.entry_usn = entry_usn
        self.unique_id = unique_id
        self.ldap_dn = ldap_dn

    def __repr__(self):
        return '<AuthorityRecord %s %s>' % (self.authority_id, self.dn)

    @property
    def is_host(self):
        """True for the host authority (no parent)."""
        return self.parent_id is None

    @classmethod
    def from_entry(cls, entry):
        """Decode an LDAP entry.

        :raises CodecError: for entries without the mandatory attributes
        """
        authority_id = raw_text(entry, 'authorityID')
        dn = raw_text(entry, 'authorityDN')
        nickname = raw_text(entry, 'authorityKeyNickname')
        if not authority_id or not dn or not nickname:
            raise errors.CodecError("authority %s lacks mandatory "
                                    "attributes" % entry.dn)
        try:
            authority_id = constants.normalize_authority_id(authority_id)
        except ValueError:
            raise errors.CodecError("authority %s has an invalid id"
                                    % entry.dn)
        parent_id = raw_text(entry, 'authorityParentID')
        enabled = raw_text(entry, 'authorityEnabled')
        serial = raw_text(entry, 'authoritySerial')
        usn = raw_text(entry, 'entryUSN')
        try:
            serial = int(serial) if serial is not None else None
            usn = int(usn) if usn is not None else None
        except ValueError:
            raise errors.CodecError("authority %s has a malformed number"
                                    % entry.dn)
        return cls(
            authority_id=authority_id,
            dn=dn,
            key_nickname=nickname,
            # Dogtag: enabled unless authorityEnabled says otherwise
            enabled=(True if enabled is None
                     else enabled.strip().lower() == 'true'),
            parent_id=(parent_id.strip().lower() if parent_id else None),
            parent_dn=raw_text(entry, 'authorityParentDN'),
            description=raw_text(entry, 'description'),
            key_hosts=raw_texts(entry, 'authorityKeyHost'),
            serial=serial,
            entry_usn=usn,
            unique_id=raw_text(entry, 'nsUniqueId'),
            ldap_dn=entry.dn,
        )


class AuthorityRepository(Repository):
    """Read and write authority entries. Thread-safe."""

    base_dn = constants.AUTHORITIES_DN

    def _dn(self, authority_id):
        return DN(('cn', _authority_id(authority_id)), self.base_dn)

    def _records(self, ldap_filter):
        result = []
        for entry in self._search(self.base_dn, ldap_filter,
                                  attrs=_RECORD_ATTRS):
            try:
                result.append(AuthorityRecord.from_entry(entry))
            except errors.CodecError as e:
                logger.error("skipping authority entry %s: %s",
                             entry.dn, e)
        return result

    def list(self):
        """Return every authority record (host authority first, then by
        DN string)."""
        records = self._records(filters.f_eq('objectClass', 'authority'))
        return sorted(records, key=lambda r: (not r.is_host,
                                              r.dn.lower(),
                                              r.authority_id))

    def get(self, authority_id):
        """Return one record.

        :raises EntryNotFound:
        """
        entry = self._get_entry(self._dn(authority_id), attrs=_RECORD_ATTRS)
        return AuthorityRecord.from_entry(entry)

    def find_by_dn(self, dn):
        """Return the record whose ``authorityDN`` equals *dn*, or None.

        Comparison uses :class:`ipapython.dn.DN` equality.
        """
        try:
            wanted = DN(dn)
        except (ValueError, TypeError) as e:
            raise errors.CAValueError("invalid DN: %s" % e)
        for record in self.list():
            try:
                if DN(record.dn) == wanted:
                    return record
            except ValueError:
                continue
        return None

    def add(self, record):
        """Add a new authority entry.

        :raises EntryExists:
        """
        if not isinstance(record, AuthorityRecord):
            raise errors.CAValueError("record must be an AuthorityRecord")
        authority_id = _authority_id(record.authority_id)
        for what, value in (('dn', record.dn),
                            ('key_nickname', record.key_nickname)):
            if not isinstance(value, str) or not value:
                raise errors.CAValueError("authority %s is required" % what)
        attrs = {
            'objectClass': list(constants.OC_AUTHORITY),
            'cn': [authority_id],
            'authorityID': [authority_id],
            'authorityDN': [record.dn],
            'authorityEnabled': [codec.bool_to_db(bool(record.enabled))],
            'authorityKeyNickname': [record.key_nickname],
        }
        if record.parent_id is not None:
            attrs['authorityParentID'] = [_authority_id(record.parent_id)]
        if record.parent_dn is not None:
            attrs['authorityParentDN'] = [record.parent_dn]
        if record.description:
            attrs['description'] = [record.description]
        if record.key_hosts:
            attrs['authorityKeyHost'] = [_check_host_port(h)
                                         for h in record.key_hosts]
        if record.serial is not None:
            attrs['authoritySerial'] = [str(_check_serial(record.serial))]
        self._add_entry(self._dn(authority_id), attrs)

    def modify(self, authority_id, enabled=None, description=None):
        """Replace ``authorityEnabled`` and/or ``description``.

        An empty *description* removes the attribute.
        """
        modlist = []
        if enabled is not None:
            if not isinstance(enabled, bool):
                raise errors.CAValueError("enabled must be a bool")
            modlist.append((ldap.MOD_REPLACE, 'authorityEnabled',
                            [codec.bool_to_db(enabled)]))
        if description is not None:
            if not isinstance(description, str):
                raise errors.CAValueError("description must be a string")
            modlist.append((ldap.MOD_REPLACE, 'description',
                            [description] if description else None))
        if modlist:
            self._modify(self._dn(authority_id), modlist)

    def update_serial(self, authority_id, new_serial, expected_serial):
        """Compare-and-swap ``authoritySerial``.

        :param expected_serial: serial currently stored, or None when the
            attribute must be absent
        :raises ConcurrentModification:
        """
        _check_serial(new_serial)
        dn = self._dn(authority_id)
        if expected_serial is None:
            modlist = [(ldap.MOD_ADD, 'authoritySerial', [str(new_serial)])]
            ignored = (ldap.TYPE_OR_VALUE_EXISTS,
                       ldap.CONSTRAINT_VIOLATION,
                       ldap.OBJECT_CLASS_VIOLATION)
            if not self._modify_ignore(dn, modlist, ignored):
                raise errors.ConcurrentModification(
                    "authoritySerial of %s is already set" % authority_id)
            return
        _check_serial(expected_serial)
        self._modify(dn, [
            (ldap.MOD_DELETE, 'authoritySerial', [str(expected_serial)]),
            (ldap.MOD_ADD, 'authoritySerial', [str(new_serial)]),
        ])

    def add_key_host(self, authority_id, host_port):
        """Add ``<fqdn>:<port>`` to ``authorityKeyHost`` (idempotent)."""
        self._modify_ignore(
            self._dn(authority_id),
            [(ldap.MOD_ADD, 'authorityKeyHost',
              [_check_host_port(host_port)])],
            (ldap.TYPE_OR_VALUE_EXISTS,))

    def remove_key_host(self, authority_id, host_port):
        """Remove a key host value (idempotent)."""
        self._modify_ignore(
            self._dn(authority_id),
            [(ldap.MOD_DELETE, 'authorityKeyHost',
              [_check_host_port(host_port)])],
            (ldap.NO_SUCH_ATTRIBUTE,))

    def delete(self, authority_id):
        """Delete the authority entry."""
        self._delete(self._dn(authority_id))

    def changes_since(self, usn):
        """Return ``(records with entryUSN > usn, highest usn)``.

        Deletions are not visible here (callers compare the full list).
        """
        if isinstance(usn, bool) or not isinstance(usn, int) or usn < 0:
            raise errors.CAValueError("usn must be a non-negative int")
        records = self._records(filters.f_and(
            filters.f_eq('objectClass', 'authority'),
            filters.f_ge('entryUSN', str(usn + 1))))
        highest = usn
        for record in records:
            if record.entry_usn is not None and record.entry_usn > highest:
                highest = record.entry_usn
        records.sort(key=lambda r: (r.entry_usn or 0, r.authority_id))
        return records, highest
