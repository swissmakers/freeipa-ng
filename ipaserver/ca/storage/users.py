#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Users, groups and ACL resources of ``o=ipaca`` / ``o=kra,o=ipaca``.

Agent lookup reproduces ``UGSubsystem.findUsersByCert`` (description
search, ``UGSubsystem.java:233``) followed by an exact DER comparison of
``userCertificate`` (ADR-0001 4.6, ``doc/ng/ca-design.md`` 10.2, 13.10).
Owner: W1-storage.
"""

import hmac
import logging
import re

import ldap
from cryptography import x509 as crypto_x509

from ipapython.dn import DN

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage import filters
from ipaserver.ca.storage.base import (
    Repository, raw_text, raw_texts, raw_values)

logger = logging.getLogger(__name__)

__all__ = ['UserRecord', 'UserRepository']

_UID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._@-]{0,254}', re.ASCII)
_USER_TYPES = (constants.USER_TYPE_AGENT, constants.USER_TYPE_ADMIN,
               constants.USER_TYPE_SUBSYSTEM, constants.USER_TYPE_UNDEFINED)
_CERT_ATTRS = ('userCertificate;binary', 'userCertificate')
#: users are written without ";binary": Dogtag reads them with
#: ``LDAPEntry.getAttribute("userCertificate")`` (UGSubsystem.java:461),
#: which does not match the subtype, and IPA/pkispawn write it plainly
USER_CERT_ATTR = 'userCertificate'
_USER_ATTRS = ['uid', 'cn', 'sn', 'usertype', 'userstate', 'description',
               'seeAlso', 'mail', 'userCertificate;binary',
               # 389-ds returns values stored without ";binary" only
               # when the plain type is requested
               'userCertificate']
MAX_CERT_SIZE = 64 * 1024
#: bound of candidates examined for one certificate mapping
MAX_CANDIDATES = 16
MAX_ACL_VALUES = 1024


def _check_uid(uid):
    if not isinstance(uid, str) or not _UID_RE.fullmatch(uid):
        raise errors.CAValueError("invalid user id %r" % (uid,))
    return uid


def _check_group(name):
    if not isinstance(name, str) or not name or len(name) > 256 or \
            any(c in name for c in '\x00\r\n'):
        raise errors.CAValueError("invalid group name %r" % (name,))
    return name


def _check_cert(cert_der):
    if not isinstance(cert_der, (bytes, bytearray)) or not cert_der or \
            len(cert_der) > MAX_CERT_SIZE:
        raise errors.CAValueError("certificate must be DER bytes")
    cert_der = bytes(cert_der)
    try:
        cert = crypto_x509.load_der_x509_certificate(cert_der)
    except ValueError as e:
        raise errors.CAValueError("cannot parse certificate: %s" % e)
    return cert_der, cert


def _certificates(entry):
    values = []
    for name in _CERT_ATTRS:
        for value in raw_values(entry, name):
            if value not in values:
                values.append(bytes(value))
    return values


def certificate_description(cert_der):
    """``cms_user_description`` of a DER certificate (design 10.2 step 2)."""
    cert_der, cert = _check_cert(cert_der)
    issuer_der, subject_der = codec.cert_name_ders(cert_der)
    return codec.cms_user_description(cert.serial_number,
                                      codec.dn_string(issuer_der),
                                      codec.dn_string(subject_der))


class UserRecord:
    """Decoded ``cmsuser`` entry with its group memberships."""

    __slots__ = ('uid', 'dn', 'full_name', 'user_type', 'user_state',
                 'certificates', 'descriptions', 'see_also', 'email',
                 'groups')

    def __init__(self, uid, dn, full_name=None, user_type=None,
                 user_state=None, certificates=(), descriptions=(),
                 see_also=None, email=None, groups=()):
        self.uid = uid
        self.dn = dn
        self.full_name = full_name
        self.user_type = user_type
        self.user_state = user_state
        self.certificates = tuple(certificates)
        self.descriptions = tuple(descriptions)
        self.see_also = see_also
        self.email = email
        self.groups = frozenset(groups)

    def __repr__(self):
        return '<UserRecord %s>' % self.uid

    @property
    def is_enabled(self):
        """True when ``userstate`` is absent or ``1`` (design 10.2-4)."""
        return self.user_state in (None, constants.USER_STATE_ENABLED)

    @classmethod
    def from_entry(cls, entry, groups=()):
        """Decode an LDAP entry."""
        uid = raw_text(entry, 'uid') or entry.dn[0].value
        state = raw_text(entry, 'userstate')
        return cls(
            uid=uid,
            dn=entry.dn,
            full_name=raw_text(entry, 'cn'),
            user_type=raw_text(entry, 'usertype'),
            user_state=state.strip() if state is not None else None,
            certificates=_certificates(entry),
            descriptions=raw_texts(entry, 'description'),
            see_also=raw_text(entry, 'seeAlso'),
            email=raw_text(entry, 'mail'),
            groups=groups,
        )


class UserRepository(Repository):
    """Users and groups below *suffix*. Thread-safe.

    :param suffix: ``constants.IPACA_SUFFIX`` or ``constants.KRA_SUFFIX``
    """

    def __init__(self, pool, config, suffix=constants.IPACA_SUFFIX,
                 clock=None):
        super().__init__(pool, config, clock=clock)
        self.suffix = DN(suffix)

    @property
    def people_dn(self):
        """``ou=people,<suffix>``."""
        return DN(('ou', 'people'), self.suffix)

    @property
    def groups_dn(self):
        """``ou=groups,<suffix>``."""
        return DN(('ou', 'groups'), self.suffix)

    def _user_dn(self, uid):
        return DN(('uid', _check_uid(uid)), self.people_dn)

    def _group_dn(self, name):
        return DN(('cn', _check_group(name)), self.groups_dn)

    def get(self, uid, with_groups=True):
        """Return a user.

        :raises EntryNotFound:
        """
        entry = self._get_entry(self._user_dn(uid), attrs=_USER_ATTRS)
        groups = self.groups_of(entry.dn) if with_groups else ()
        return UserRecord.from_entry(entry, groups)

    def find_by_certificate(self, cert_der):
        """Return the user owning exactly *cert_der*, or None.

        Description lookup plus constant-time DER comparison; users with
        ``userstate`` other than absent or ``1`` are ignored. When more
        than one user of the suffix holds the certificate the mapping is
        ambiguous and None is returned (design 10.2 step 3).
        """
        description = certificate_description(cert_der)
        cert_der = bytes(cert_der)
        matches = []
        for entry in self._search(self.people_dn,
                                  filters.f_eq('description', description),
                                  attrs=_USER_ATTRS,
                                  size_limit=MAX_CANDIDATES, strict=True):
            holds = False
            for value in _certificates(entry):
                if len(value) == len(cert_der) and \
                        hmac.compare_digest(value, cert_der):
                    holds = True
            if holds:
                matches.append(entry)
        if len(matches) > 1:
            logger.warning("certificate maps to %d users below %s "
                           "(ambiguous): %s", len(matches), self.suffix,
                           ', '.join(str(m.dn) for m in matches))
            return None
        if not matches:
            return None
        user = UserRecord.from_entry(matches[0])
        if not user.is_enabled:
            logger.info("user %s is disabled (userstate %r)", user.uid,
                        user.user_state)
            return None
        return UserRecord.from_entry(matches[0],
                                     self.groups_of(matches[0].dn))

    def groups_of(self, user_dn):
        """Return the frozenset of group cns containing *user_dn*."""
        user_dn = DN(user_dn)
        names = set()
        for entry in self._search(self.groups_dn,
                                  filters.f_eq('uniqueMember', str(user_dn)),
                                  attrs=['cn']):
            name = raw_text(entry, 'cn') or entry.dn[0].value
            names.add(name)
        return frozenset(names)

    def add_user(self, uid, user_type, cert_der=None, full_name=None,
                 see_also=None):
        """Create a ``cmsuser`` (install/upgrade only).

        :raises EntryExists:
        """
        dn = self._user_dn(uid)
        if user_type not in _USER_TYPES:
            raise errors.CAValueError("invalid user type %r" % (user_type,))
        name = full_name or uid
        if not isinstance(name, str) or len(name) > 256:
            raise errors.CAValueError("invalid full name")
        attrs = {
            'objectClass': list(constants.OC_CMS_USER),
            'uid': [uid],
            'cn': [name],
            'sn': [name],
            'usertype': [user_type],
            'userstate': [constants.USER_STATE_ENABLED],
        }
        if cert_der is not None:
            attrs[USER_CERT_ATTR] = [_check_cert(cert_der)[0]]
            attrs['description'] = [certificate_description(cert_der)]
        if see_also is not None:
            attrs['seeAlso'] = [str(DN(see_also))]
        self._add_entry(dn, attrs)
        return self.get(uid)

    def add_certificate(self, uid, cert_der):
        """Append a certificate and rewrite ``description``.

        Idempotent for a certificate the user already holds.
        """
        cert_der, _cert = _check_cert(cert_der)
        dn = self._user_dn(uid)
        description = certificate_description(cert_der)
        self._modify_ignore(dn, [(ldap.MOD_ADD, USER_CERT_ATTR,
                                  [cert_der])],
                            (ldap.TYPE_OR_VALUE_EXISTS,))
        self._modify(dn, [(ldap.MOD_REPLACE, 'description', [description])])

    def ensure_group(self, name, description):
        """Create ``cn=<name>`` below ``ou=groups`` if missing."""
        if not isinstance(description, str) or not description:
            raise errors.CAValueError("group description is required")
        try:
            self._add_entry(self._group_dn(name), {
                'objectClass': list(constants.OC_GROUP),
                'cn': [name],
                'description': [description],
            })
        except errors.EntryExists:
            pass

    def add_member(self, group_name, user_dn):
        """Add ``uniqueMember`` (idempotent)."""
        self._modify_ignore(self._group_dn(group_name),
                            [(ldap.MOD_ADD, 'uniqueMember',
                              [str(DN(user_dn))])],
                            (ldap.TYPE_OR_VALUE_EXISTS,))

    def remove_member(self, group_name, user_dn):
        """Remove ``uniqueMember`` (idempotent)."""
        self._modify_ignore(self._group_dn(group_name),
                            [(ldap.MOD_DELETE, 'uniqueMember',
                              [str(DN(user_dn))])],
                            (ldap.NO_SUCH_ATTRIBUTE,))

    def add_resource_acls(self, acls):
        """Add ``resourceACLS`` values to ``cn=aclResources`` (install).

        Values already present are kept; the entry is created when
        missing.
        """
        values = []
        for acl in acls:
            if not isinstance(acl, str) or not acl or '\x00' in acl or \
                    len(acl) > 8192:
                raise errors.CAValueError("invalid resource ACL")
            if acl not in values:
                values.append(acl)
        if len(values) > MAX_ACL_VALUES:
            raise errors.CAValueError("too many resource ACLs")
        if not values:
            return
        dn = DN(('cn', 'aclResources'), self.suffix)
        try:
            entry = self._get_entry(dn, attrs=['resourceACLS'])
        except errors.EntryNotFound:
            self._add_entry(dn, {
                'objectClass': list(constants.OC_ACL_RESOURCES),
                'cn': ['aclResources'],
                'resourceACLS': values,
            })
            return
        present = set(raw_texts(entry, 'resourceACLS'))
        missing = [v for v in values if v not in present]
        if missing:
            self._modify(dn, [(ldap.MOD_ADD, 'resourceACLS', missing)])
