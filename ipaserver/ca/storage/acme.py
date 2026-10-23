#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ACME objects in ``ou=acme,o=ipaca``.

Reproduces Dogtag 11.9 ``LDAPDatabase.java``
(``base/acme/src/main/java/org/dogtagpki/acme/database``)
(attribute names, real-UTC times; ``doc/ng/ca-design.md`` 8.12, 13.12).
Nonces are not stored in LDAP (host-local store
:mod:`ipaserver.ca.acme.nonces`). Owner: W1-storage.

Field types of the records:

* ``id``, ``account_id``, ``authorization_id``, ``status``, ``token``,
  ``certificate_id``: str (``certificate_id`` may be None)
* ``created``, ``expires``, ``validated_at``: aware UTC datetimes
  (``expires``/``validated_at`` may be None)
* ``jwk_json``, ``error``: JSON text (``error`` may be None)
* ``contacts``, ``authorization_ids``: lists of str
* ``identifiers``: list of ``(type, value)``; ``identifier``: one pair
* ``wildcard``: bool; ``challenge_type``: ``http-01`` or ``dns-01``
"""

import datetime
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

__all__ = ['ACMEAccountRecord', 'ACMEOrderRecord', 'ACMEAuthorizationRecord',
           'ACMEChallengeRecord', 'ACMERepository']

_ID_RE = re.compile(r'[A-Za-z0-9_-]{1,128}', re.ASCII)
MAX_TEXT = 64 * 1024
MAX_VALUES = 1000
MAX_LIMIT = 100000
KINDS = ('orders', 'authorizations', 'challenges')

_CHALLENGE_CLASSES = {
    constants.ACME_CHALLENGE_HTTP01: constants.OC_ACME_CHALLENGE_HTTP01,
    constants.ACME_CHALLENGE_DNS01: constants.OC_ACME_CHALLENGE_DNS01,
}


class _Record:
    """Plain attribute holder for ACME records."""

    __slots__ = ()
    _fields = ()

    def __init__(self, **kwargs):
        unknown = set(kwargs) - set(self._fields)
        if unknown:
            raise TypeError("unknown fields: %s" % ', '.join(sorted(unknown)))
        for field in self._fields:
            setattr(self, field, kwargs.get(field))

    def __repr__(self):
        return '%s(%s)' % (type(self).__name__, ', '.join(
            '%s=%r' % (f, getattr(self, f)) for f in self._fields))

    def __eq__(self, other):
        if type(other) is not type(self):
            return NotImplemented
        return all(getattr(self, f) == getattr(other, f)
                   for f in self._fields)

    __hash__ = None


class ACMEAccountRecord(_Record):
    """``acmeAccount`` entry (id = JWK thumbprint)."""
    _fields = ('id', 'created', 'status', 'jwk_json', 'contacts')
    __slots__ = _fields


class ACMEOrderRecord(_Record):
    """``acmeOrder`` entry."""
    _fields = ('id', 'account_id', 'created', 'expires', 'status',
               'identifiers', 'authorization_ids', 'error',
               'certificate_id')
    __slots__ = _fields


class ACMEAuthorizationRecord(_Record):
    """``acmeAuthorization`` entry."""
    _fields = ('id', 'account_id', 'created', 'expires', 'identifier',
               'wildcard', 'status')
    __slots__ = _fields


class ACMEChallengeRecord(_Record):
    """``acmeChallenge`` entry."""
    _fields = ('id', 'account_id', 'authorization_id', 'challenge_type',
               'status', 'token', 'validated_at', 'error')
    __slots__ = _fields


def _check_id(value, what='id'):
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise errors.CAValueError("invalid ACME %s %r" % (what, value))
    return value


def _check_text(value, what, required=True):
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value or len(value) > MAX_TEXT or \
            '\x00' in value:
        raise errors.CAValueError("invalid ACME %s" % what)
    return value


def _check_time(value, what, required=True):
    if value is None and not required:
        return None
    if not isinstance(value, datetime.datetime) or value.tzinfo is None:
        raise errors.CAValueError("ACME %s must be an aware datetime"
                                  % what)
    return codec.acme_time_to_db(value)


def _identifier_text(identifier):
    if isinstance(identifier, str):
        kind, sep, value = identifier.partition(':')
    else:
        try:
            kind, value = identifier
        except (TypeError, ValueError):
            raise errors.CAValueError("identifier must be (type, value)")
        sep = ':'
    if not sep or not isinstance(kind, str) or not isinstance(value, str) \
            or not re.fullmatch(r'[a-z0-9-]{1,32}', kind, re.ASCII) or \
            not value or len(value) > 1024:
        raise errors.CAValueError("invalid ACME identifier %r"
                                  % (identifier,))
    return '%s:%s' % (kind, value)


def _identifier_from_db(text, dn):
    kind, sep, value = text.partition(':')
    if not sep or not kind or not value:
        raise errors.CodecError("%s: invalid identifier %r" % (dn, text))
    return kind, value


def _time(entry, name, required=False):
    text = raw_text(entry, name)
    if text is None:
        if required:
            raise errors.CodecError("%s has no %s" % (entry.dn, name))
        return None
    return codec.acme_time_from_db(text)


def _required(entry, name):
    value = raw_text(entry, name)
    if value is None:
        raise errors.CodecError("%s has no %s" % (entry.dn, name))
    return value


def _account_from_entry(entry):
    return ACMEAccountRecord(
        id=_required(entry, 'acmeAccountId'),
        created=_time(entry, 'acmeCreated', required=True),
        status=_required(entry, 'acmeStatus'),
        jwk_json=_required(entry, 'acmeAccountKey'),
        contacts=raw_texts(entry, 'acmeAccountContact'),
    )


def _order_from_entry(entry):
    return ACMEOrderRecord(
        id=_required(entry, 'acmeOrderId'),
        account_id=_required(entry, 'acmeAccountId'),
        created=_time(entry, 'acmeCreated', required=True),
        expires=_time(entry, 'acmeExpires'),
        status=_required(entry, 'acmeStatus'),
        identifiers=[_identifier_from_db(t, entry.dn)
                     for t in raw_texts(entry, 'acmeIdentifier')],
        authorization_ids=raw_texts(entry, 'acmeAuthorizationId'),
        error=raw_text(entry, 'acmeError'),
        certificate_id=raw_text(entry, 'acmeCertificateId'),
    )


def _authorization_from_entry(entry):
    wildcard = raw_text(entry, 'acmeAuthorizationWildcard')
    return ACMEAuthorizationRecord(
        id=_required(entry, 'acmeAuthorizationId'),
        account_id=_required(entry, 'acmeAccountId'),
        created=_time(entry, 'acmeCreated', required=True),
        expires=_time(entry, 'acmeExpires'),
        identifier=_identifier_from_db(_required(entry, 'acmeIdentifier'),
                                       entry.dn),
        wildcard=(wildcard is not None and
                  wildcard.strip().upper() == 'TRUE'),
        status=_required(entry, 'acmeStatus'),
    )


def _challenge_from_entry(entry):
    classes = {c.lower() for c in raw_texts(entry, 'objectClass')}
    if constants.OC_ACME_CHALLENGE_DNS01[1].lower() in classes:
        kind = constants.ACME_CHALLENGE_DNS01
    elif constants.OC_ACME_CHALLENGE_HTTP01[1].lower() in classes:
        kind = constants.ACME_CHALLENGE_HTTP01
    else:
        raise errors.CodecError("%s: unknown challenge type" % entry.dn)
    return ACMEChallengeRecord(
        id=_required(entry, 'acmeChallengeId'),
        account_id=raw_text(entry, 'acmeAccountId'),
        authorization_id=_required(entry, 'acmeAuthorizationId'),
        challenge_type=kind,
        status=_required(entry, 'acmeStatus'),
        token=_required(entry, 'acmeToken'),
        validated_at=_time(entry, 'acmeValidatedAt'),
        error=raw_text(entry, 'acmeError'),
    )


class ACMERepository(Repository):
    """Read and write ACME objects. Thread-safe."""

    config_dn = constants.ACME_CONFIG_DN

    # -- helpers ------------------------------------------------------------

    @staticmethod
    def _account_dn(account_id):
        return DN(('acmeAccountId', _check_id(account_id, 'account id')),
                  constants.ACME_ACCOUNTS_DN)

    @staticmethod
    def _order_dn(order_id):
        return DN(('acmeOrderId', _check_id(order_id, 'order id')),
                  constants.ACME_ORDERS_DN)

    @staticmethod
    def _authorization_dn(authz_id):
        return DN(('acmeAuthorizationId',
                   _check_id(authz_id, 'authorization id')),
                  constants.ACME_AUTHORIZATIONS_DN)

    @staticmethod
    def _challenge_dn(challenge_id):
        return DN(('acmeChallengeId', _check_id(challenge_id,
                                                'challenge id')),
                  constants.ACME_CHALLENGES_DN)

    @staticmethod
    def _limit(limit):
        if isinstance(limit, bool) or not isinstance(limit, int) or \
                not 1 <= limit <= MAX_LIMIT:
            raise errors.CAValueError("limit out of range")
        return limit

    def _find(self, base_dn, ldap_filter, decoder, limit):
        result = []
        for entry in self._search(base_dn, ldap_filter,
                                  size_limit=self._limit(limit)):
            try:
                result.append(decoder(entry))
            except errors.CodecError as e:
                logger.error("skipping ACME entry %s: %s", entry.dn, e)
        return result

    @staticmethod
    def _optional(name, value):
        return (ldap.MOD_REPLACE, name, [value] if value is not None
                else None)

    # -- configuration --------------------------------------------------------

    def get_enabled(self):
        """Return ``acmeEnabled`` (True/False) or None when absent."""
        try:
            entry = self._get_entry(self.config_dn, attrs=['acmeEnabled'])
        except errors.EntryNotFound:
            return None
        value = raw_text(entry, 'acmeEnabled')
        if value is None:
            return None
        # Java Boolean.parseBoolean: anything but "true" is false
        return value.strip().lower() == 'true'

    def set_enabled(self, enabled):
        """Replace ``acmeEnabled`` on ``ou=config,ou=acme,o=ipaca``.

        ``None`` removes the attribute (Dogtag ``setEnabled(null)``).
        """
        if enabled is not None and not isinstance(enabled, bool):
            raise errors.CAValueError("enabled must be a bool or None")
        self._modify(self.config_dn, [self._optional(
            'acmeEnabled',
            None if enabled is None else codec.bool_to_db(enabled))])

    # -- accounts -----------------------------------------------------------

    def add_account(self, record):
        """Store an account.

        :raises EntryExists:
        """
        if not isinstance(record, ACMEAccountRecord):
            raise errors.CAValueError("record must be ACMEAccountRecord")
        attrs = {
            'objectClass': list(constants.OC_ACME_ACCOUNT),
            'acmeAccountId': [_check_id(record.id, 'account id')],
            'acmeCreated': [_check_time(record.created, 'created')],
            'acmeAccountKey': [_check_text(record.jwk_json, 'JWK')],
            'acmeStatus': [_check_text(record.status, 'status')],
        }
        contacts = self._contacts(record.contacts)
        if contacts:
            attrs['acmeAccountContact'] = contacts
        self._add_entry(self._account_dn(record.id), attrs)

    @staticmethod
    def _contacts(contacts):
        if contacts is None:
            return []
        if isinstance(contacts, str) or len(contacts) > MAX_VALUES:
            raise errors.CAValueError("contacts must be a list")
        return [_check_text(c, 'contact') for c in contacts]

    def get_account(self, account_id):
        """Return an account or raise EntryNotFound."""
        return _account_from_entry(self._get_entry(
            self._account_dn(account_id)))

    def update_account(self, account_id, status=None, contacts=None):
        """Replace status and/or contacts (an empty list removes them)."""
        modlist = []
        if status is not None:
            modlist.append((ldap.MOD_REPLACE, 'acmeStatus',
                            [_check_text(status, 'status')]))
        if contacts is not None:
            modlist.append((ldap.MOD_REPLACE, 'acmeAccountContact',
                            self._contacts(contacts) or None))
        if modlist:
            self._modify(self._account_dn(account_id), modlist)

    # -- orders ---------------------------------------------------------------

    def add_order(self, record):
        """Store an order.

        :raises EntryExists:
        """
        if not isinstance(record, ACMEOrderRecord):
            raise errors.CAValueError("record must be ACMEOrderRecord")
        authz_ids = [_check_id(a, 'authorization id')
                     for a in record.authorization_ids or ()]
        identifiers = [_identifier_text(i) for i in record.identifiers or ()]
        if not authz_ids or not identifiers or \
                len(authz_ids) > MAX_VALUES or len(identifiers) > MAX_VALUES:
            raise errors.CAValueError("an order needs identifiers and "
                                      "authorizations")
        attrs = {
            'objectClass': list(constants.OC_ACME_ORDER),
            'acmeOrderId': [_check_id(record.id, 'order id')],
            'acmeAccountId': [_check_id(record.account_id, 'account id')],
            'acmeCreated': [_check_time(record.created, 'created')],
            'acmeStatus': [_check_text(record.status, 'status')],
            'acmeAuthorizationId': authz_ids,
            'acmeIdentifier': identifiers,
        }
        expires = _check_time(record.expires, 'expires', required=False)
        if expires is not None:
            attrs['acmeExpires'] = [expires]
        if record.error is not None:
            attrs['acmeError'] = [_check_text(record.error, 'error')]
        if record.certificate_id is not None:
            attrs['acmeCertificateId'] = [_check_id(record.certificate_id,
                                                    'certificate id')]
        self._add_entry(self._order_dn(record.id), attrs)

    def get_order(self, order_id):
        """Return an order or raise EntryNotFound."""
        return _order_from_entry(self._get_entry(self._order_dn(order_id)))

    @staticmethod
    def _status_mods(status, expected_status):
        """``acmeStatus`` modification, a compare-and-swap with
        *expected_status* (``MOD_DELETE`` old + ``MOD_ADD`` new in one
        modify: only one of several concurrent writers succeeds)."""
        status = _check_text(status, 'status')
        if expected_status is None:
            return [(ldap.MOD_REPLACE, 'acmeStatus', [status])]
        expected_status = _check_text(expected_status, 'expected status')
        if expected_status == status:
            raise errors.CAValueError("expected status equals the new "
                                      "status")
        return [(ldap.MOD_DELETE, 'acmeStatus', [expected_status]),
                (ldap.MOD_ADD, 'acmeStatus', [status])]

    def update_order(self, record, expected_status=None):
        """Persist status, error, expiry and certificate id of an order.

        :param expected_status: when given, ``acmeStatus`` changes from
            this value with a compare-and-swap (one of two concurrent
            finalizations wins)
        :raises ConcurrentModification: if *expected_status* no longer
            matches the stored status
        """
        if not isinstance(record, ACMEOrderRecord):
            raise errors.CAValueError("record must be ACMEOrderRecord")
        certificate_id = None
        if record.certificate_id is not None:
            certificate_id = _check_id(record.certificate_id,
                                       'certificate id')
        self._modify(self._order_dn(record.id), self._status_mods(
            record.status, expected_status) + [
            self._optional('acmeCertificateId', certificate_id),
            self._optional('acmeError', _check_text(record.error, 'error',
                                                    required=False)),
            self._optional('acmeExpires', _check_time(
                record.expires, 'expires', required=False)),
        ])

    def find_orders(self, account_id=None, authorization_id=None,
                    status=None, limit=100):
        """Search orders."""
        parts = [filters.f_eq('objectClass', constants.OC_ACME_ORDER[0])]
        if account_id is not None:
            parts.append(filters.f_eq('acmeAccountId',
                                      _check_id(account_id, 'account id')))
        if authorization_id is not None:
            parts.append(filters.f_eq('acmeAuthorizationId', _check_id(
                authorization_id, 'authorization id')))
        if status is not None:
            parts.append(filters.f_eq('acmeStatus',
                                      _check_text(status, 'status')))
        return self._find(constants.ACME_ORDERS_DN, filters.f_and(*parts),
                          _order_from_entry, limit)

    def find_order_by_certificate(self, certificate_id):
        """Return the order that issued *certificate_id*, or None
        (``LDAPDatabase.getOrderByCertificate``)."""
        orders = self._find(constants.ACME_ORDERS_DN, filters.f_and(
            filters.f_eq('objectClass', constants.OC_ACME_ORDER[0]),
            filters.f_eq('acmeCertificateId',
                         _check_id(certificate_id, 'certificate id'))),
            _order_from_entry, 2)
        return orders[0] if orders else None

    # -- authorizations -------------------------------------------------------

    def add_authorization(self, record):
        """Store an authorization (challenges are added separately).

        :raises EntryExists:
        """
        if not isinstance(record, ACMEAuthorizationRecord):
            raise errors.CAValueError("record must be "
                                      "ACMEAuthorizationRecord")
        attrs = {
            'objectClass': list(constants.OC_ACME_AUTHORIZATION),
            'acmeAuthorizationId': [_check_id(record.id,
                                              'authorization id')],
            'acmeAccountId': [_check_id(record.account_id, 'account id')],
            'acmeCreated': [_check_time(record.created, 'created')],
            'acmeStatus': [_check_text(record.status, 'status')],
            'acmeIdentifier': [_identifier_text(record.identifier)],
            'acmeAuthorizationWildcard': [
                codec.bool_to_db(bool(record.wildcard))],
        }
        expires = _check_time(record.expires, 'expires', required=False)
        if expires is not None:
            attrs['acmeExpires'] = [expires]
        self._add_entry(self._authorization_dn(record.id), attrs)

    def get_authorization(self, authz_id):
        """Return an authorization or raise EntryNotFound."""
        return _authorization_from_entry(self._get_entry(
            self._authorization_dn(authz_id)))

    def update_authorization(self, record):
        """Persist status and expiry of an authorization."""
        if not isinstance(record, ACMEAuthorizationRecord):
            raise errors.CAValueError("record must be "
                                      "ACMEAuthorizationRecord")
        self._modify(self._authorization_dn(record.id), [
            (ldap.MOD_REPLACE, 'acmeStatus',
             [_check_text(record.status, 'status')]),
            self._optional('acmeExpires', _check_time(
                record.expires, 'expires', required=False)),
        ])

    def find_authorizations(self, account_id, identifier=None, status=None,
                            limit=100):
        """Search authorizations of an account.

        :param identifier: ``(type, value)`` or ``'type:value'``
        """
        parts = [filters.f_eq('objectClass',
                              constants.OC_ACME_AUTHORIZATION[0]),
                 filters.f_eq('acmeAccountId',
                              _check_id(account_id, 'account id'))]
        if identifier is not None:
            parts.append(filters.f_eq('acmeIdentifier',
                                      _identifier_text(identifier)))
        if status is not None:
            parts.append(filters.f_eq('acmeStatus',
                                      _check_text(status, 'status')))
        return self._find(constants.ACME_AUTHORIZATIONS_DN,
                          filters.f_and(*parts), _authorization_from_entry,
                          limit)

    # -- challenges -----------------------------------------------------------

    def add_challenge(self, record):
        """Store a challenge.

        :raises EntryExists:
        """
        if not isinstance(record, ACMEChallengeRecord):
            raise errors.CAValueError("record must be ACMEChallengeRecord")
        classes = _CHALLENGE_CLASSES.get(record.challenge_type)
        if classes is None:
            raise errors.CAValueError("unsupported challenge type %r"
                                      % (record.challenge_type,))
        attrs = {
            'objectClass': list(classes),
            'acmeChallengeId': [_check_id(record.id, 'challenge id')],
            'acmeAuthorizationId': [_check_id(record.authorization_id,
                                              'authorization id')],
            'acmeAccountId': [_check_id(record.account_id, 'account id')],
            'acmeStatus': [_check_text(record.status, 'status')],
            'acmeToken': [_check_id(record.token, 'token')],
        }
        validated = _check_time(record.validated_at, 'validated_at',
                                required=False)
        if validated is not None:
            attrs['acmeValidatedAt'] = [validated]
        if record.error is not None:
            attrs['acmeError'] = [_check_text(record.error, 'error')]
        self._add_entry(self._challenge_dn(record.id), attrs)

    def get_challenge(self, challenge_id):
        """Return a challenge or raise EntryNotFound."""
        return _challenge_from_entry(self._get_entry(
            self._challenge_dn(challenge_id)))

    def update_challenge(self, record, expected_status=None):
        """Persist status, validation time and error of a challenge.

        :param expected_status: when given, ``acmeStatus`` changes from
            this value with a compare-and-swap (one of two concurrent
            validations wins)
        :raises ConcurrentModification: if *expected_status* no longer
            matches the stored status
        """
        if not isinstance(record, ACMEChallengeRecord):
            raise errors.CAValueError("record must be ACMEChallengeRecord")
        self._modify(self._challenge_dn(record.id), self._status_mods(
            record.status, expected_status) + [
            self._optional('acmeValidatedAt', _check_time(
                record.validated_at, 'validated_at', required=False)),
            self._optional('acmeError', _check_text(record.error, 'error',
                                                    required=False)),
        ])

    def find_challenges(self, authorization_id):
        """Return the challenges of an authorization."""
        return self._find(constants.ACME_CHALLENGES_DN, filters.f_and(
            filters.f_eq('objectClass', 'acmeChallenge'),
            filters.f_eq('acmeAuthorizationId', _check_id(
                authorization_id, 'authorization id'))),
            _challenge_from_entry, MAX_VALUES)

    # -- maintenance ----------------------------------------------------------

    def _delete_quietly(self, dn):
        try:
            self._delete(dn)
        except errors.EntryNotFound:
            return False
        return True

    def remove_expired(self, kind, now, limit=1000):
        """Delete expired ``orders``, ``authorizations`` or ``challenges``.

        Orders and authorizations expire by ``acmeExpires``; the
        challenges of a removed authorization are removed with it.
        ``challenges`` removes challenges whose authorization no longer
        exists (Dogtag leaves them behind).

        :returns: number of deleted entries
        """
        if kind not in KINDS:
            raise errors.CAValueError("unknown ACME object kind %r"
                                      % (kind,))
        limit = self._limit(limit)
        moment = _check_time(now, 'now')
        if kind == 'challenges':
            return self._remove_orphan_challenges(limit)
        base = constants.ACME_ORDERS_DN if kind == 'orders' \
            else constants.ACME_AUTHORIZATIONS_DN
        dns = [entry.dn for entry in self._search(
            base, filters.f_le('acmeExpires', moment), attrs=['1.1'],
            size_limit=limit)]
        removed = 0
        for dn in dns:
            if kind == 'authorizations':
                authz_id = dn[0].value
                for challenge in self.find_challenges(authz_id):
                    removed += self._delete_quietly(
                        self._challenge_dn(challenge.id))
            removed += self._delete_quietly(dn)
        return removed

    def _remove_orphan_challenges(self, limit):
        known = {}
        candidates = []
        for entry in self._search(constants.ACME_CHALLENGES_DN,
                                  filters.f_eq('objectClass',
                                               'acmeChallenge'),
                                  attrs=['acmeAuthorizationId'],
                                  size_limit=MAX_LIMIT):
            authz_id = raw_text(entry, 'acmeAuthorizationId')
            if authz_id is None or not _ID_RE.fullmatch(authz_id):
                candidates.append(entry.dn)
            else:
                candidates.append((entry.dn, authz_id))
        removed = 0
        for item in candidates:
            if removed >= limit:
                break
            if isinstance(item, DN):
                removed += self._delete_quietly(item)
                continue
            dn, authz_id = item
            if authz_id not in known:
                known[authz_id] = self._entry_exists(
                    self._authorization_dn(authz_id))
            if not known[authz_id]:
                removed += self._delete_quietly(dn)
        return removed
