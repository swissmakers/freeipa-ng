#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Certificate repository (``ou=certificateRepository,ou=ca,o=ipaca``).

Reproduces Dogtag 11.9 ``CertificateRepository.java:774-1075``
(``base/ca/src/main/java/com/netscape/cmscore/dbs``) and ``CertRecord.java``
(``base/server/src/main/java/com/netscape/cmscore/dbs``);
encodings ``doc/ng/ca-design.md`` 8.3, API 13.5. Owner: W1-storage.
"""

import heapq
import logging

import ldap
from cryptography import x509 as crypto_x509

from ipapython.dn import DN

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage import filters
from ipaserver.ca.storage.base import (
    RawEntry, Repository, preferred_text, raw_first, raw_text, raw_texts,
    raw_values)

logger = logging.getLogger(__name__)

__all__ = ['CertRecord', 'CertificateRepository', 'ORDER_SERIAL',
           'ORDER_SERVER', 'STATUS_PREFERENCE']

#: result orders of :meth:`CertificateRepository.search`
ORDER_SERIAL = 'serial'
ORDER_SERVER = 'server'
ORDERS = (ORDER_SERIAL, ORDER_SERVER)

MAX_SERIAL = (1 << 160) - 1
#: bound of the matching entries scanned by one sorted search
SCAN_LIMIT = 10000000
#: serial numbers fetched per OR filter in the second search phase
FETCH_CHUNK = 100
#: bound of the id-only phase of :meth:`sample_stored_dates`
SAMPLE_SCAN_LIMIT = 1000000

_CERT_ATTRS = ('userCertificate;binary', 'userCertificate')
#: the ``certStatus`` used when replication left several values: a
#: revocation always wins, then the later state of the life cycle
STATUS_PREFERENCE = (constants.CERT_STATUS_REVOKED,
                     constants.CERT_STATUS_REVOKED_EXPIRED,
                     constants.CERT_STATUS_EXPIRED,
                     constants.CERT_STATUS_VALID,
                     constants.CERT_STATUS_INVALID)


def _check_serial(serial):
    if isinstance(serial, bool) or not isinstance(serial, int) or \
            not 0 <= serial <= MAX_SERIAL:
        raise errors.CAValueError("invalid certificate serial number")
    return serial


def _cert_dn(serial):
    return DN(('cn', str(_check_serial(serial))),
              constants.CERT_REPOSITORY_DN)


def _status(entry):
    return preferred_text(entry, 'certStatus', STATUS_PREFERENCE)


def _generalized_time(value):
    value = value.astimezone(codec.UTC)
    return '%04d%02d%02d%02d%02d%02dZ' % (
        value.year, value.month, value.day, value.hour, value.minute,
        value.second)


class CertRecord:
    """Decoded certificate record (read-only value object).

    Validity, subject and issuer are taken from the DER certificate.
    """

    __slots__ = ('serial', 'certificate', 'status', 'auto_renew',
                 'issued_by', 'revoked_by', 'revoked_on', 'revocation',
                 'meta_info', 'subject_name', 'issuer_name', 'created',
                 'modified', 'dn', '_x509')

    def __init__(self, serial, certificate, status, auto_renew=None,
                 issued_by=None, revoked_by=None, revoked_on=None,
                 revocation=None, meta_info=None, subject_name=None,
                 issuer_name=None, created=None, modified=None, dn=None):
        self.serial = serial
        self.certificate = certificate
        self.status = status
        self.auto_renew = auto_renew
        self.issued_by = issued_by
        self.revoked_by = revoked_by
        self.revoked_on = revoked_on
        self.revocation = revocation
        self.meta_info = dict(meta_info or {})
        self.subject_name = subject_name
        self.issuer_name = issuer_name
        self.created = created
        self.modified = modified
        self.dn = dn
        self._x509 = None

    def __repr__(self):
        return '<CertRecord 0x%x %s>' % (self.serial, self.status)

    @classmethod
    def from_entry(cls, entry, tz):
        """Decode an LDAP entry.

        :raises CodecError: for undecodable mandatory values
        """
        der = raw_first(entry, *_CERT_ATTRS)
        if not der:
            raise errors.CodecError("certificate record %s has no "
                                    "certificate" % entry.dn)
        try:
            cert = crypto_x509.load_der_x509_certificate(der)
        except ValueError as e:
            raise errors.CodecError("certificate record %s: cannot parse "
                                    "certificate: %s" % (entry.dn, e))
        serial = cert.serial_number
        if serial < 0:
            raise errors.CodecError("certificate record %s has a negative "
                                    "serial" % entry.dn)
        issuer_der, subject_der = codec.cert_name_ders(der)
        revinfo = raw_text(entry, 'revInfo')
        record = cls(
            serial=serial,
            certificate=bytes(der),
            status=_status(entry),
            auto_renew=raw_text(entry, 'autoRenew'),
            issued_by=raw_text(entry, 'issuedBy'),
            revoked_by=raw_text(entry, 'revokedBy'),
            revoked_on=codec.date_from_db(raw_text(entry, 'revokedOn'), tz),
            revocation=(codec.revinfo_from_db(revinfo, tz)
                        if revinfo else None),
            meta_info=codec.metainfo_from_db(raw_texts(entry, 'metaInfo')),
            subject_name=codec.dn_string(subject_der),
            issuer_name=codec.dn_string(issuer_der),
            created=codec.date_from_db(raw_text(entry, 'dateOfCreate'), tz),
            modified=codec.date_from_db(raw_text(entry, 'dateOfModify'),
                                        tz),
            dn=entry.dn,
        )
        record._x509 = cert
        return record

    @property
    def x509(self):
        """cryptography ``x509.Certificate`` (parsed lazily)."""
        if self._x509 is None:
            self._x509 = crypto_x509.load_der_x509_certificate(
                self.certificate)
        return self._x509

    @property
    def not_before(self):
        """notBefore of the certificate (aware UTC)."""
        return codec.cert_validity(self.x509)[0]

    @property
    def not_after(self):
        """notAfter of the certificate (aware UTC)."""
        return codec.cert_validity(self.x509)[1]

    @property
    def request_id(self):
        """``metaInfo requestId`` as int, or None."""
        value = self.meta_info.get(constants.META_REQUEST_ID)
        if value is None or not value.isdigit():
            return None
        return int(value)

    @property
    def profile_id(self):
        """``metaInfo profileId`` or None."""
        return self.meta_info.get(constants.META_PROFILE_ID)

    @property
    def revocation_reason(self):
        """RFC 5280 reason code from ``revInfo`` or None."""
        if self.revocation is None:
            return None
        return self.revocation.reason

    @property
    def is_revoked(self):
        """True for ``REVOKED`` and ``REVOKED_EXPIRED``."""
        return self.status in (constants.CERT_STATUS_REVOKED,
                               constants.CERT_STATUS_REVOKED_EXPIRED)

    @property
    def is_ca(self):
        """True when BasicConstraints cA is set."""
        prefix = constants.OID_BASIC_CONSTRAINTS + ';isCA=true'
        try:
            values = codec.cert_record_extension_values(self.certificate)
        except errors.CodecError:
            return False
        return any(v.startswith(prefix) for v in values)


class CertificateRepository(Repository):
    """Read and write Dogtag certificate records. Thread-safe."""

    base_dn = constants.CERT_REPOSITORY_DN

    def _record(self, entry):
        return CertRecord.from_entry(entry, self.tz)

    def _records(self, entries, strict=False):
        for entry in entries:
            try:
                yield self._record(entry)
            except errors.CodecError as e:
                if strict:
                    raise
                logger.error("skipping undecodable certificate record "
                             "%s: %s", entry.dn, e)

    def add(self, cert_der, issued_by, request_id, profile_id,
            extra_meta=None):
        """Add the record of a newly issued certificate.

        :raises EntryExists: serial collision (caller re-signs)
        """
        attrs = codec.cert_record_attributes(
            cert_der, self.tz, self._now(), issued_by, request_id,
            profile_id, extra_meta)
        serial = int(attrs['cn'][0])
        dn = _cert_dn(serial)
        self._add_entry(dn, attrs)
        return self._record(RawEntry(dn, attrs))

    def get(self, serial):
        """Return the record of *serial*.

        Several ``certStatus`` values (a replication conflict) are read as
        the value of :data:`STATUS_PREFERENCE` and replaced by it.

        :raises EntryNotFound:
        """
        entry = self._get_entry(_cert_dn(serial))
        record = self._record(entry)
        stored = raw_values(entry, 'certStatus')
        if len(stored) > 1:
            self._collapse(entry.dn, 'certStatus', stored, record.status)
        return record

    def exists(self, serial):
        """True if a record for *serial* exists."""
        return self._entry_exists(_cert_dn(serial))

    def search(self, criteria, start=0, size=20, time_limit=None,
               known_issuer_dns=(), order=ORDER_SERIAL):
        """Run a Dogtag certificate search.

        :param criteria: :class:`~.filters.CertSearchCriteria`
        :param start: offset into the ordered result
        :param size: page size, capped at ``[ca] search_size_limit``
        :param order: :data:`ORDER_SERIAL` (ascending serial, Dogtag v1
            ``findCertRecordsInList(..., "serialno")``) or
            :data:`ORDER_SERVER` (the directory's own order, Dogtag v2
            ``pagedSearch`` without sort key; oracle capture
            ``rest/certs/13`` returns creation order)
        """
        ldap_filter = filters.cert_search_filter(criteria, self.tz,
                                                 known_issuer_dns)
        return self.find(ldap_filter, start=start, size=size,
                         time_limit=time_limit, order=order)

    def find(self, ldap_filter, start=0, size=20, time_limit=None,
             order=ORDER_SERIAL):
        """Search with a raw LDAP filter (see :meth:`search` for *order*).

        Serial order uses two phases to keep memory bounded: the serials
        of every match are scanned (keeping only the smallest ``start +
        size``), then the requested window is fetched. Results beyond
        ``[ca] search_size_limit`` are not reachable (D-CA-15).
        """
        for what, value in (('start', start), ('size', size)):
            if isinstance(value, bool) or not isinstance(value, int) or \
                    value < 0:
                raise errors.CAValueError("%s must be a non-negative int"
                                          % what)
        if order not in ORDERS:
            raise errors.CAValueError("unknown result order %r" % (order,))
        cap = self._search_cap()
        size = min(size, cap)
        window = min(start + size, cap)
        if size == 0 or start >= window:
            return []
        if time_limit is None:
            time_limit = self._search_time_limit()
        if order == ORDER_SERVER:
            return self._find_server_order(ldap_filter, start, window,
                                           time_limit)
        heap = []
        for entry in self._search(self.base_dn, ldap_filter,
                                  attrs=['serialno'],
                                  size_limit=SCAN_LIMIT,
                                  time_limit=time_limit):
            try:
                serial = codec.bigint_from_db(raw_text(entry, 'serialno'))
            except errors.CodecError as e:
                logger.error("certificate record %s: %s", entry.dn, e)
                continue
            if len(heap) < window:
                heapq.heappush(heap, -serial)
            elif -heap[0] > serial:
                heapq.heapreplace(heap, -serial)
        serials = sorted(-s for s in heap)[start:start + size]
        return self._fetch(serials, time_limit)

    def _find_server_order(self, ldap_filter, start, window, time_limit):
        result = []
        for index, entry in enumerate(self._search(
                self.base_dn, ldap_filter, size_limit=window,
                time_limit=time_limit)):
            if index < start:
                continue
            try:
                result.append(self._record(entry))
            except errors.CodecError as e:
                logger.error("skipping undecodable certificate record "
                             "%s: %s", entry.dn, e)
        return result

    def _fetch(self, serials, time_limit):
        found = {}
        for offset in range(0, len(serials), FETCH_CHUNK):
            chunk = serials[offset:offset + FETCH_CHUNK]
            ldap_filter = filters.f_or(*(
                filters.f_eq('serialno', codec.bigint_to_db(s))
                for s in chunk))
            for record in self._records(self._search(
                    self.base_dn, ldap_filter, size_limit=len(chunk) * 2,
                    time_limit=time_limit)):
                found[record.serial] = record
        return [found[s] for s in serials if s in found]

    def _search_time_limit(self):
        try:
            return self.config.ca.search_time_limit
        except AttributeError:
            return None

    def _current(self, serial):
        entry = self._get_entry(_cert_dn(serial),
                                attrs=['certStatus', 'revInfo', 'metaInfo'])
        return entry

    def _status_cas(self, entry, new_status):
        """Modlist part replacing ``certStatus`` only if unchanged.

        Every stored value is deleted by value, also several values left
        by replication; apply it with :meth:`_modify_cas`.
        """
        old = raw_values(entry, 'certStatus')
        if not old:
            return [(ldap.MOD_REPLACE, 'certStatus', [new_status])]
        return [(ldap.MOD_DELETE, 'certStatus', old),
                (ldap.MOD_ADD, 'certStatus', [new_status])]

    def _modified(self):
        return (ldap.MOD_REPLACE, 'dateOfModify',
                [codec.date_to_db(self._now(), self.tz)])

    def mark_revoked(self, serial, revocation, revoked_by, revoked_on,
                     replace=False):
        """Write ``revInfo``/``revokedBy``/``revokedOn``/``certStatus``.

        The status is changed with a compare-and-swap on the value just
        read, so a concurrent revocation or status update on this server
        is detected (another server's change within the replication delay
        is not: replication keeps the later write).

        :param revocation: :class:`ipaserver.ca.codec.RevocationInfo`
        :param revoked_on: aware datetime (None: now)
        :param replace: allow re-revocation of an on-hold record
        :raises EntryNotFound:
        :raises ConcurrentModification: when the record is (or became)
            revoked and *replace* is false, or changed concurrently
        """
        if not isinstance(revocation, codec.RevocationInfo):
            raise errors.CAValueError("revocation must be RevocationInfo")
        if revocation.reason is None:
            raise errors.CAValueError("revocation reason is required")
        if not isinstance(revoked_by, str) or not revoked_by:
            raise errors.CAValueError("revoked_by must be a string")
        if revoked_on is None:
            revoked_on = self._now()
        dn = _cert_dn(serial)
        current = self._current(serial)
        status = _status(current)
        already = status in (constants.CERT_STATUS_REVOKED,
                             constants.CERT_STATUS_REVOKED_EXPIRED)
        if already and not replace:
            raise errors.ConcurrentModification(
                "certificate 0x%x is already revoked" % serial)
        modlist = self._status_cas(current, constants.CERT_STATUS_REVOKED)
        modlist.extend([
            (ldap.MOD_REPLACE, 'revInfo',
             [codec.revinfo_to_db(revocation, self.tz)]),
            (ldap.MOD_REPLACE, 'revokedBy', [revoked_by]),
            (ldap.MOD_REPLACE, 'revokedOn',
             [codec.date_to_db(revoked_on, self.tz)]),
            self._modified(),
        ])
        self._modify_cas(dn, modlist, 'certStatus',
                         constants.CERT_STATUS_REVOKED)
        return self.get(serial)

    def mark_unrevoked(self, serial):
        """Remove the revocation attributes and set ``VALID``.

        Only a certificate on hold (reason 6) can be released; the stored
        ``revInfo`` value is deleted by value (compare-and-swap).

        :raises EntryNotFound:
        :raises ConcurrentModification: if the record is not on hold
        """
        dn = _cert_dn(serial)
        current = self._current(serial)
        status = _status(current)
        revinfo = raw_values(current, 'revInfo')
        reason = None
        if revinfo:
            reason = codec.revinfo_from_db(revinfo[0], self.tz).reason
        if status not in (constants.CERT_STATUS_REVOKED,
                          constants.CERT_STATUS_REVOKED_EXPIRED) or \
                reason != constants.REASON_CERTIFICATE_HOLD:
            raise errors.ConcurrentModification(
                "certificate 0x%x is not on hold" % serial)
        modlist = self._status_cas(current, constants.CERT_STATUS_VALID)
        modlist.extend([
            (ldap.MOD_DELETE, 'revInfo', revinfo),
            (ldap.MOD_REPLACE, 'revokedBy', None),
            (ldap.MOD_REPLACE, 'revokedOn', None),
            self._modified(),
        ])
        self._modify_cas(dn, modlist, 'certStatus',
                         constants.CERT_STATUS_VALID)
        return self.get(serial)

    def set_status(self, serial, status, expected=None):
        """Replace ``certStatus`` (status update task).

        :param expected: when given, the change is applied only if the
            stored status (as :class:`CertRecord` reads it) still equals
            it: a compare-and-swap on the stored values
        :raises EntryNotFound:
        :raises ConcurrentModification: if *expected* no longer matches
        """
        if status not in constants.CERT_STATUSES:
            raise errors.CAValueError("invalid certificate status %r"
                                      % (status,))
        dn = _cert_dn(serial)
        if expected is None:
            self._modify(dn, [(ldap.MOD_REPLACE, 'certStatus', [status]),
                              self._modified()])
            return
        if expected not in constants.CERT_STATUSES:
            raise errors.CAValueError("invalid expected status %r"
                                      % (expected,))
        current = self._get_entry(dn, attrs=['certStatus'])
        if _status(current) != expected:
            raise errors.ConcurrentModification(
                "status of certificate 0x%x is no longer %s"
                % (serial, expected))
        modlist = self._status_cas(current, status)
        modlist.append(self._modified())
        self._modify_cas(dn, modlist, 'certStatus', status)

    def link_renewal(self, old_serial, new_serial):
        """Mark the old record: ``renewedCertSerialNo``, ``autoRenew=DONE``."""
        _check_serial(new_serial)
        dn = _cert_dn(old_serial)
        current = self._current(old_serial)
        prefix = constants.META_RENEWED_CERT_SERIAL + ':'
        stale = [v for v in raw_values(current, 'metaInfo')
                 if v.decode('utf-8', 'replace').startswith(prefix)]
        new_value = codec.metainfo_to_db(
            [(constants.META_RENEWED_CERT_SERIAL, str(new_serial))])
        modlist = []
        if stale:
            modlist.append((ldap.MOD_DELETE, 'metaInfo', stale))
        modlist.extend([
            (ldap.MOD_ADD, 'metaInfo', new_value),
            (ldap.MOD_REPLACE, 'autoRenew', [constants.AUTO_RENEW_DONE]),
            self._modified(),
        ])
        self._modify(dn, modlist)

    def iter_revoked(self, issuer_name, include_expired=False,
                     page_size=100):
        """Yield revoked records of one issuer (CRL generation filter).

        ``CRLIssuingPoint.getFilter`` of the host authority: records
        without ``issuerName`` count as issued by it. Undecodable records
        raise ``CodecError`` (a CRL must never silently drop an entry).
        """
        if not isinstance(issuer_name, str) or not issuer_name:
            raise errors.CAValueError("issuer_name must be a string")
        status = filters.f_eq('certStatus', constants.CERT_STATUS_REVOKED)
        if include_expired:
            status = filters.f_or(status, filters.f_eq(
                'certStatus', constants.CERT_STATUS_REVOKED_EXPIRED))
        ldap_filter = filters.f_and(
            status,
            filters.f_or(filters.f_not(filters.f_present('issuerName')),
                         filters.f_eq('issuerName', issuer_name)))
        entries = self._search(self.base_dn, ldap_filter,
                               size_limit=SCAN_LIMIT, page_size=page_size)
        return self._records(entries, strict=True)

    def iter_status_transitions(self, now, max_records, page_size):
        """Yield ``(record, new_status)`` due at *now*.

        ``CertStatusUpdateTask``: INVALID -> VALID once notBefore passed,
        VALID -> EXPIRED and REVOKED -> REVOKED_EXPIRED once notAfter
        passed; at most *max_records* per transition. Callers should apply
        them with ``set_status(serial, new, expected=record.status)``.
        """
        if isinstance(max_records, bool) or \
                not isinstance(max_records, int) or max_records < 1:
            raise errors.CAValueError("max_records must be positive")
        moment = codec.date_to_db(now, self.tz)
        plan = (
            (constants.CERT_STATUS_INVALID, 'notBefore',
             constants.CERT_STATUS_VALID),
            (constants.CERT_STATUS_VALID, 'notAfter',
             constants.CERT_STATUS_EXPIRED),
            (constants.CERT_STATUS_REVOKED, 'notAfter',
             constants.CERT_STATUS_REVOKED_EXPIRED),
        )
        for old, attr, new in plan:
            ldap_filter = filters.f_and(filters.f_eq('certStatus', old),
                                        filters.f_le(attr, moment))
            for record in self._records(self._search(
                    self.base_dn, ldap_filter, size_limit=max_records,
                    page_size=page_size)):
                # the filter also matches records with several status
                # values; a revoked one must not become EXPIRED
                if record.status == old:
                    yield record, new

    def find_by_public_key(self, spki_der, limit=100):
        """Records with the given ``publicKeyData`` (uniqueKeyConstraint)."""
        if not isinstance(spki_der, (bytes, bytearray)) or not spki_der:
            raise errors.CAValueError("spki_der must be DER bytes")
        ldap_filter = '(publicKeyData=%s)' % filters.escape(bytes(spki_der))
        return list(self._records(self._search(
            self.base_dn, ldap_filter, size_limit=self._limit(limit))))

    def find_by_subject(self, subject_name, limit=100):
        """Records with the given ``subjectName`` string."""
        if not isinstance(subject_name, str) or not subject_name:
            raise errors.CAValueError("subject_name must be a string")
        return list(self._records(self._search(
            self.base_dn, filters.f_eq('subjectName', subject_name),
            size_limit=self._limit(limit))))

    @staticmethod
    def _limit(limit):
        if isinstance(limit, bool) or not isinstance(limit, int) or \
                not 1 <= limit <= SCAN_LIMIT:
            raise errors.CAValueError("limit out of range")
        return limit

    def iter_expired_before(self, cutoff, size_limit, time_limit):
        """Yield records with ``notAfter`` before *cutoff* (pruning).

        ``PruningJob``: ``(&(notAfter<=X)(!(notAfter=X)))``.
        """
        moment = codec.date_to_db(cutoff, self.tz)
        ldap_filter = filters.f_and(
            filters.f_le('notAfter', moment),
            filters.f_not(filters.f_eq('notAfter', moment)))
        return self._records(self._search(
            self.base_dn, ldap_filter, size_limit=self._limit(size_limit),
            time_limit=time_limit or None))

    def sample_stored_dates(self, limit=10, created_after=None,
                            exclude_creator=None, creator=None):
        """Return the input of the time-zone check R-T1 (design 4.4).

        ``[(raw notBefore text, DER notBefore aware UTC, creatorsName DN,
        createTimestamp aware UTC)]``, newest first. *created_after* (aware
        datetime) filters on the 389-ds ``createTimestamp``, which is real
        UTC; *exclude_creator* / *creator* (DN) filter on ``creatorsName``.
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or \
                not 1 <= limit <= 1000:
            raise errors.CAValueError("limit must be in 1..1000")
        parts = [filters.f_eq('objectClass', 'certificateRecord')]
        if created_after is not None:
            created_after = clock_mod.ensure_aware_utc(created_after)
            parts.append(filters.f_ge('createTimestamp',
                                      _generalized_time(created_after)))
        if exclude_creator is not None:
            parts.append(filters.f_not(filters.f_eq(
                'creatorsName', str(DN(exclude_creator)))))
        if creator is not None:
            parts.append(filters.f_eq('creatorsName', str(DN(creator))))
        ldap_filter = filters.f_and(*parts)
        heap = []
        for entry in self._search(self.base_dn, ldap_filter,
                                  attrs=['createTimestamp'],
                                  size_limit=SAMPLE_SCAN_LIMIT):
            text = raw_text(entry, 'createTimestamp')
            try:
                created = codec.generalized_time_from_db(text)
            except errors.CodecError:
                continue
            item = (created, str(entry.dn))
            if len(heap) < limit:
                heapq.heappush(heap, item)
            elif heap[0] < item:
                heapq.heapreplace(heap, item)
        result = []
        for created, dn in sorted(heap, reverse=True):
            try:
                entry = self._get_entry(DN(dn), attrs=[
                    'notBefore', 'creatorsName', 'createTimestamp',
                    'userCertificate;binary', 'userCertificate'])
            except errors.EntryNotFound:
                continue
            der = raw_first(entry, *_CERT_ATTRS)
            stored = raw_text(entry, 'notBefore')
            creators = raw_text(entry, 'creatorsName')
            if not der or stored is None:
                continue
            try:
                cert = crypto_x509.load_der_x509_certificate(der)
            except ValueError:
                logger.warning("unparsable certificate in %s", dn)
                continue
            result.append((stored, codec.cert_validity(cert)[0],
                           DN(creators) if creators else None, created))
        return result

    def delete(self, serial):
        """Delete a record (pruning only)."""
        self._delete(_cert_dn(serial))
