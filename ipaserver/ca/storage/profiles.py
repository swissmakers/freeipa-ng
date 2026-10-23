#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Certificate profile entries (``ou=certificateProfiles,ou=ca,o=ipaca``).

Stores the raw ``certProfileConfig`` bytes; parsing lives in
:mod:`ipaserver.ca.profile.parser` (``doc/ng/ca-design.md`` 8.7, 13.9).
Owner: W1-storage.
"""

import logging
import re

import ldap

from ipapython.dn import DN

from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage import filters
from ipaserver.ca.storage.base import (
    Repository, raw_first, raw_text)

logger = logging.getLogger(__name__)

__all__ = ['ProfileRecord', 'ProfileRepository', 'property_value']

#: stored profile ids are not always IPA-valid (``estFullcmcDeviceCert``
#: etc.), so reads accept any RDN-safe word; writes use PROFILE_ID_PATTERN
_READ_ID_RE = re.compile(r'[A-Za-z0-9_.-]{1,128}', re.ASCII)
#: generous bound (profile.parser enforces 256 KiB for imports)
MAX_CONFIG_SIZE = 1024 * 1024
_RECORD_ATTRS = ['*', 'entryUSN']
_KEY_TERMINATORS = '=: \t\f'


def _check_id(profile_id, write=False):
    if not isinstance(profile_id, str):
        raise errors.CAValueError("profile id must be a string")
    pattern = constants.PROFILE_ID_PATTERN if write else _READ_ID_RE
    if not pattern.fullmatch(profile_id) or len(profile_id) > 128:
        raise errors.CAValueError("invalid profile id %r" % profile_id[:64])
    return profile_id


def _check_config(config):
    if isinstance(config, str):
        config = config.encode('utf-8')
    if not isinstance(config, (bytes, bytearray)) or not config:
        raise errors.CAValueError("profile config must be non-empty bytes")
    if len(config) > MAX_CONFIG_SIZE:
        raise errors.CAValueError("profile config too large")
    return bytes(config)


def _logical_lines(text):
    """Yield logical lines of a properties text (continuations joined)."""
    pending = None
    for line in text.splitlines():
        stripped = line.lstrip(' \t\f')
        if pending is None:
            if not stripped or stripped[0] in '#!':
                continue
            current = stripped
        else:
            current = pending + stripped
        trailing = len(current) - len(current.rstrip('\\'))
        if trailing % 2 == 1:
            pending = current[:-1]
            continue
        pending = None
        yield current
    if pending is not None:
        yield pending


def property_value(config, key):
    """Return the value of *key* in a properties text, or None.

    Minimal ``java.util.Properties`` key lookup (last occurrence wins,
    leading whitespace and the separator are dropped); full parsing is
    :mod:`ipaserver.ca.profile.parser`.
    """
    if isinstance(config, (bytes, bytearray)):
        config = bytes(config).decode('utf-8', 'replace')
    value = None
    for line in _logical_lines(config):
        index = 0
        while index < len(line) and line[index] not in _KEY_TERMINATORS:
            index += 2 if line[index] == '\\' else 1
        name = line[:index]
        if name != key:
            continue
        rest = line[index:].lstrip(' \t\f')
        if rest[:1] in ('=', ':'):
            rest = rest[1:].lstrip(' \t\f')
        value = rest
    return value


class ProfileRecord:
    """Decoded profile entry."""

    __slots__ = ('profile_id', 'class_id', 'config', 'entry_usn', 'dn')

    def __init__(self, profile_id, class_id, config, entry_usn=None,
                 dn=None):
        self.profile_id = profile_id
        self.class_id = class_id
        self.config = config
        self.entry_usn = entry_usn
        self.dn = dn

    def __repr__(self):
        return '<ProfileRecord %s>' % self.profile_id

    @property
    def enabled(self):
        """True when the stored text has ``enable=true``."""
        value = property_value(self.config or b'', 'enable')
        return value is not None and value.strip().lower() == 'true'

    @property
    def enabled_by(self):
        """Value of ``enableBy`` or None."""
        value = property_value(self.config or b'', 'enableBy')
        if value is None:
            return None
        return value.strip() or None

    @classmethod
    def from_entry(cls, entry):
        """Decode an LDAP entry."""
        profile_id = raw_text(entry, 'cn') or entry.dn[0].value
        usn = raw_text(entry, 'entryUSN')
        try:
            usn = int(usn) if usn is not None else None
        except ValueError:
            raise errors.CodecError("profile %s has a malformed entryUSN"
                                    % entry.dn)
        return cls(
            profile_id=profile_id,
            class_id=raw_text(entry, 'classId'),
            config=raw_first(entry, 'certProfileConfig;binary',
                             'certProfileConfig') or b'',
            entry_usn=usn,
            dn=entry.dn,
        )


class ProfileRepository(Repository):
    """Read and write profile entries. Thread-safe."""

    base_dn = constants.PROFILES_DN

    def _dn(self, profile_id, write=False):
        return DN(('cn', _check_id(profile_id, write)), self.base_dn)

    def list(self):
        """Return every profile record in directory order.

        ``LDAPProfileSubsystem`` loads the profiles into a LinkedHashMap
        in the order of its LDAP search, and ``ProfileService`` pages
        that order (``AbstractProfileSubsystem.getProfileIds``). 389-ds
        returns the entries in entry id order, the order in which they
        were added to (or imported into) this server, and this list keeps
        it. Unmodified IPA lists only the first page of 20
        (``certprofile-find``), so a different order shows different
        profiles (``GOLD/rest/profiles/01``).
        """
        result = []
        for entry in self._search(self.base_dn,
                                  filters.f_eq('objectClass', 'certProfile'),
                                  attrs=_RECORD_ATTRS):
            try:
                result.append(ProfileRecord.from_entry(entry))
            except errors.CodecError as e:
                logger.error("skipping profile %s: %s", entry.dn, e)
        return result

    def get(self, profile_id):
        """Return one profile.

        :raises EntryNotFound:
        """
        entry = self._get_entry(self._dn(profile_id), attrs=_RECORD_ATTRS)
        return ProfileRecord.from_entry(entry)

    def exists(self, profile_id):
        """True if the profile entry exists."""
        return self._entry_exists(self._dn(profile_id))

    def add(self, profile_id, class_id, config):
        """Add a profile entry (``config`` = UTF-8 bytes).

        :raises EntryExists:
        """
        if class_id not in constants.PROFILE_CLASS_IDS:
            raise errors.CAValueError("unknown profile class id %r"
                                      % (class_id,))
        attrs = {
            'objectClass': list(constants.OC_CERT_PROFILE),
            'cn': [profile_id],
            'classId': [class_id],
            'certProfileConfig': [_check_config(config)],
        }
        self._add_entry(self._dn(profile_id, write=True), attrs)

    def update(self, profile_id, config, class_id=None):
        """Replace ``certProfileConfig`` (and ``classId``).

        :raises EntryNotFound:
        """
        modlist = [(ldap.MOD_REPLACE, 'certProfileConfig',
                    [_check_config(config)])]
        if class_id is not None:
            if class_id not in constants.PROFILE_CLASS_IDS:
                raise errors.CAValueError("unknown profile class id %r"
                                          % (class_id,))
            modlist.append((ldap.MOD_REPLACE, 'classId', [class_id]))
        self._modify(self._dn(profile_id), modlist)

    def delete(self, profile_id):
        """Delete a profile entry."""
        self._delete(self._dn(profile_id))
