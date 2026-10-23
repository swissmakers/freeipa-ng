#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""CRL issuing point repository (``cn=MasterCRL,ou=crlIssuingPoints``).

Reproduces ``CRLRepository.java:186-520`` and ``CRLIssuingPointRecord.java``
with the ng update rule of ``doc/ng/ca-design.md`` 8.5 (monotonic number,
``firstUnsaved=-2``, Java cache attributes deleted). Owner: W1-storage.
"""

import logging
import re

import ldap

from ipapython.dn import DN

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage.base import (
    RawEntry, Repository, raw_first, raw_text, raw_texts)

logger = logging.getLogger(__name__)

__all__ = ['CRLIssuingPointRecord', 'CRLRepository']

_ISSUING_POINT_RE = re.compile(r'[A-Za-z][A-Za-z0-9_-]{0,63}', re.ASCII)
#: bound of a stored CRL (MasterCRL of a large realm stays far below)
MAX_CRL_SIZE = 256 * 1024 * 1024
_RECORD_ATTRS = ['*', 'modifiersName', 'modifyTimestamp', 'entryUSN']


def _check_issuing_point(issuing_point):
    if not isinstance(issuing_point, str) or \
            not _ISSUING_POINT_RE.fullmatch(issuing_point):
        raise errors.CAValueError("invalid CRL issuing point %r"
                                  % (issuing_point,))
    return issuing_point


def _crl_number(entry):
    """``crlNumber``; the highest of several values (replication conflict).

    ``crlNumber`` is not SINGLE-VALUE: two writers within the replication
    delay can leave two values. The highest keeps the number monotonic.
    It is not repaired on read, because a repair would make this server
    the record's last writer, and the foreign-writer guard R-C3 reads
    that (design 8.5). The next :meth:`CRLRepository.store` collapses the
    values.
    """
    texts = raw_texts(entry, 'crlNumber')
    if not texts:
        return None
    numbers = [codec.bigint_from_db(text) for text in texts]
    if len(numbers) > 1:
        logger.warning("crlNumber of %s holds %d values %s (concurrent "
                       "writers on two servers); using the highest",
                       entry.dn, len(numbers), sorted(numbers))
    return max(numbers)


def _check_number(value, what):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise errors.CAValueError("%s must be a non-negative int" % what)
    return value


class CRLIssuingPointRecord:
    """Decoded CRL issuing point record."""

    __slots__ = ('issuing_point', 'crl_number', 'crl_size', 'this_update',
                 'next_update', 'delta_number', 'delta_size', 'crl_der',
                 'delta_crl_der', 'first_unsaved', 'dn', 'modifiers_name',
                 'modify_timestamp')

    def __init__(self, issuing_point, crl_number, crl_size=None,
                 this_update=None, next_update=None, delta_number=None,
                 delta_size=None, crl_der=None, delta_crl_der=None,
                 first_unsaved=None, dn=None, modifiers_name=None,
                 modify_timestamp=None):
        self.issuing_point = issuing_point
        self.crl_number = crl_number
        self.crl_size = crl_size
        self.this_update = this_update
        self.next_update = next_update
        self.delta_number = delta_number
        self.delta_size = delta_size
        self.crl_der = crl_der
        self.delta_crl_der = delta_crl_der
        self.first_unsaved = first_unsaved
        self.dn = dn
        #: operational attributes for the foreign-writer guard (R-C3)
        self.modifiers_name = modifiers_name
        self.modify_timestamp = modify_timestamp

    def __repr__(self):
        return '<CRLIssuingPointRecord %s #%s>' % (self.issuing_point,
                                                   self.crl_number)

    @classmethod
    def from_entry(cls, entry, tz):
        """Decode an LDAP entry."""

        def number(name, decoder):
            text = raw_text(entry, name)
            return None if text is None else decoder(text)

        modifiers = raw_text(entry, 'modifiersName')
        stamp = raw_text(entry, 'modifyTimestamp')
        issuing_point = raw_text(entry, 'cn') or entry.dn[0].value
        crl_number = _crl_number(entry)
        if crl_number is None:
            raise errors.CodecError("CRL record %s has no crlNumber"
                                    % entry.dn)
        return cls(
            issuing_point=issuing_point,
            crl_number=crl_number,
            crl_size=number('crlSize', codec.long_from_db),
            this_update=codec.date_from_db(raw_text(entry, 'thisUpdate'),
                                           tz),
            next_update=codec.date_from_db(raw_text(entry, 'nextUpdate'),
                                           tz),
            delta_number=number('deltaNumber', codec.bigint_from_db),
            delta_size=number('deltaSize', codec.long_from_db),
            crl_der=raw_first(entry, 'certificateRevocationList;binary',
                              'certificateRevocationList'),
            delta_crl_der=raw_first(entry, 'deltaRevocationList;binary',
                                    'deltaRevocationList'),
            first_unsaved=raw_text(entry, 'firstUnsaved'),
            dn=entry.dn,
            modifiers_name=DN(modifiers) if modifiers else None,
            modify_timestamp=(codec.generalized_time_from_db(stamp)
                              if stamp else None),
        )


class CRLRepository(Repository):
    """Read and write the CRL issuing point record. Thread-safe."""

    base_dn = constants.CRL_ISSUING_POINTS_DN

    def _dn(self, issuing_point):
        return DN(('cn', _check_issuing_point(issuing_point)), self.base_dn)

    def get(self, issuing_point=constants.MASTER_CRL_ID):
        """Return the record including ``modifiersName``/``modifyTimestamp``.

        :raises EntryNotFound:
        """
        entry = self._get_entry(self._dn(issuing_point), attrs=_RECORD_ATTRS)
        return CRLIssuingPointRecord.from_entry(entry, self.tz)

    def create(self, issuing_point=constants.MASTER_CRL_ID,
               starting_number=constants.CRL_STARTING_NUMBER):
        """Create the record (Dogtag initial values).

        ``CRLIssuingPoint.java:1076-1090``: ``crlNumber`` = starting
        number, ``crlSize`` -1, ``deltaNumber`` 0, ``deltaSize`` -1,
        ``firstUnsaved`` NEW_CACHE; no Java cache attributes.

        :raises EntryExists:
        """
        _check_number(starting_number, 'starting_number')
        dn = self._dn(issuing_point)
        attrs = {
            'objectClass': list(constants.OC_CRL_RECORD),
            'cn': [issuing_point],
            'crlNumber': [codec.bigint_to_db(starting_number)],
            'crlSize': [codec.long_to_db(-1)],
            'deltaNumber': [codec.bigint_to_db(0)],
            'deltaSize': [codec.long_to_db(-1)],
            'firstUnsaved': [constants.CRL_FIRST_UNSAVED_NEW_CACHE],
        }
        self._add_entry(dn, attrs)
        return CRLIssuingPointRecord.from_entry(RawEntry(dn, attrs),
                                                self.tz)

    def store(self, issuing_point, crl_der, crl_number, crl_size,
              this_update, next_update, expected_number):
        """Store a new CRL with a compare-and-swap on ``crlNumber``.

        One modify: MOD_DELETE ``crlNumber: <expected>`` + MOD_ADD
        ``crlNumber: <new>``, REPLACE of the CRL attributes,
        ``firstUnsaved: -2`` and removal of the Java cache attributes
        (design 8.5). ``deltaNumber``/``deltaSize`` stay unchanged. A
        second modify, MOD_REPLACE ``crlNumber: <new>``, lets replication
        converge to one value (``Repository._modify_cas``).

        :param expected_number: number currently in LDAP
        :param next_update: aware datetime or None (no nextUpdate)
        :raises ConcurrentModification: if another writer changed it
        """
        _check_number(crl_number, 'crl_number')
        _check_number(expected_number, 'expected_number')
        _check_number(crl_size, 'crl_size')
        if crl_number <= expected_number:
            raise errors.CAValueError("CRL number must increase (%d <= %d)"
                                      % (crl_number, expected_number))
        if not isinstance(crl_der, (bytes, bytearray)) or not crl_der or \
                len(crl_der) > MAX_CRL_SIZE:
            raise errors.CAValueError("crl_der must be non-empty DER bytes")
        modlist = [
            (ldap.MOD_DELETE, 'crlNumber',
             [codec.bigint_to_db(expected_number)]),
            (ldap.MOD_ADD, 'crlNumber', [codec.bigint_to_db(crl_number)]),
            (ldap.MOD_REPLACE, 'crlSize', [codec.long_to_db(crl_size)]),
            (ldap.MOD_REPLACE, 'thisUpdate',
             [codec.date_to_db(this_update, self.tz)]),
            (ldap.MOD_REPLACE, 'nextUpdate',
             None if next_update is None
             else [codec.date_to_db(next_update, self.tz)]),
            (ldap.MOD_REPLACE, 'certificateRevocationList', [bytes(crl_der)]),
            (ldap.MOD_REPLACE, 'firstUnsaved',
             [constants.CRL_FIRST_UNSAVED_NEW_CACHE]),
        ]
        for attr in constants.CRL_JAVA_CACHE_ATTRIBUTES:
            modlist.append((ldap.MOD_REPLACE, attr, None))
        self._modify_cas(self._dn(issuing_point), modlist, 'crlNumber',
                         codec.bigint_to_db(crl_number))
        return self.get(issuing_point)

    def mark_new_cache(self, issuing_point, expected_number):
        """Write only ``firstUnsaved: -2`` (design 8.5, R-C1 step 3).

        The ``crlNumber`` compare-and-set guarantees that no newer CRL was
        written on this server since the final ng CRL. It changes no
        value, so no MOD_REPLACE follows (a replace would let replication
        prefer this number over a higher one written concurrently).

        :raises ConcurrentModification: if ``crlNumber`` changed
        """
        _check_number(expected_number, 'expected_number')
        value = codec.bigint_to_db(expected_number)
        self._modify(self._dn(issuing_point), [
            (ldap.MOD_DELETE, 'crlNumber', [value]),
            (ldap.MOD_ADD, 'crlNumber', [value]),
            (ldap.MOD_REPLACE, 'firstUnsaved',
             [constants.CRL_FIRST_UNSAVED_NEW_CACHE]),
        ])
