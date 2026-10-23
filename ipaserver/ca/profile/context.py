#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Authentication token and enrollment context passed to policies.

``doc/ng/ca-design.md`` 10.3, 15.6. Owner: W1-profile.
"""

import datetime
import logging
import re

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization

from ipaserver.ca import codec, constants, errors
from ipaserver.ca.x509 import algorithms

logger = logging.getLogger(__name__)

AUTH_TOKEN_PREFIX = 'auth_token.'
_ATTRIBUTE_NAME_RE = re.compile(r'^[A-Za-z][A-Za-z0-9_.\-]{0,63}$')
_MAX_ATTRIBUTE_VALUE = 4096


def _check_text(value, what, allow_none=False):
    if value is None and allow_none:
        return None
    if not isinstance(value, str):
        raise errors.CAValueError("%s must be a string" % what)
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in value):
        raise errors.CAValueError("%s contains control characters" % what)
    return value


class AuthToken:
    """Authenticated requester (Dogtag ``AuthToken`` subset).

    Only the web authenticator, the ACME service and the install/CLI
    paths create tokens (design 10.3 "AuthToken provenance").

    :param authenticator: authenticator instance id (``raCertAuth``,
        ``AgentCertAuth``, ``SessionAuthentication``, ``system``) or the
        Dogtag authentication manager name written into request records
        (``certUserDBAuthMgr``, ``passwdUserDBAuthMgr``)
    :param uid: user id (``ipara``, ``acme-<fqdn>``, ``system``)
    :param user_dn: DN string of the user entry or None
    :param groups: iterable of group cns
    :param cert_der: client certificate DER or None (certificate based
        authentication)
    :param attributes: extra ``auth_token.<name>`` values (e.g.
        ``{'authmanagerid': 'passwdUserDBAuthMgr'}``)
    :param auth_time: epoch ms of the authentication
    """

    __slots__ = ('authenticator', 'uid', 'user_dn', 'groups', 'cert_der',
                 'attributes', 'auth_time')

    def __init__(self, authenticator, uid, user_dn=None, groups=(),
                 cert_der=None, attributes=None, auth_time=None):
        _check_text(authenticator, 'authenticator')
        if not authenticator:
            raise errors.CAValueError("authenticator required")
        _check_text(uid, 'uid')
        if not uid:
            raise errors.CAValueError("uid required")
        _check_text(user_dn, 'user DN', allow_none=True)
        if isinstance(groups, str):
            raise errors.CAValueError("groups must be an iterable of names")
        group_set = frozenset(groups)
        for group in group_set:
            _check_text(group, 'group name')
        if cert_der is not None and not isinstance(cert_der, bytes):
            raise errors.CAValueError("cert_der must be bytes")
        attrs = {}
        for name, value in dict(attributes or {}).items():
            if not isinstance(name, str) or \
                    not _ATTRIBUTE_NAME_RE.match(name):
                raise errors.CAValueError("invalid auth token attribute %r"
                                          % (name,))
            _check_text(value, 'auth token attribute %s' % name)
            if len(value) > _MAX_ATTRIBUTE_VALUE:
                raise errors.CAValueError("auth token attribute %s too long"
                                          % name)
            attrs[name] = value
        if auth_time is not None and (isinstance(auth_time, bool) or
                                      not isinstance(auth_time, int) or
                                      auth_time < 0):
            raise errors.CAValueError("auth_time must be epoch ms")
        self.authenticator = authenticator
        self.uid = uid
        self.user_dn = user_dn
        self.groups = group_set
        self.cert_der = cert_der
        self.attributes = attrs
        self.auth_time = auth_time

    @property
    def is_system(self):
        """True for the internal install/CLI token."""
        return self.authenticator == constants.AUTH_SYSTEM

    def is_member(self, group):
        """True if the user is a member of *group*."""
        return group in self.groups

    def get(self, name):
        """Return the Dogtag token value *name* (``uid``, ``userdn``...).

        Used by ``authz.acl`` evaluation (``user_origreq``).
        """
        values = self.to_extdata()
        return values.get(AUTH_TOKEN_PREFIX + name)

    def to_extdata(self):
        """Return the ``auth_token.*`` request keys (design 8.4).

        * every token: ``authmgrinstname``, ``uid``, ``userid``,
          ``userdn`` (when known), ``authtime`` (when known);
        * certificate authentication (``cert_der`` set): ``user`` = DN;
        * ``raCertAuth``/``AgentCertAuth``: ``group`` = the agent group
          the authenticator requires;
        * plus :attr:`attributes` (e.g. ``authmanagerid``).

        The internal ``system`` token writes no keys (Dogtag install-time
        requests carry none, ``GOLD/requests/enrollment-install-*``).
        """
        if self.is_system:
            return {}
        values = {
            'authmgrinstname': self.authenticator,
            'uid': self.uid,
            'userid': self.uid,
        }
        if self.user_dn:
            values['userdn'] = self.user_dn
            if self.cert_der is not None:
                values['user'] = self.user_dn
        group = constants.AUTHENTICATOR_GROUPS.get(self.authenticator)
        if group:
            values['group'] = group
        if self.auth_time is not None:
            values['authtime'] = str(self.auth_time)
        for name, value in self.attributes.items():
            values.setdefault(name, value)
        return {AUTH_TOKEN_PREFIX + k: v for k, v in values.items()}

    def __repr__(self):
        return 'AuthToken(%r, %r)' % (self.authenticator, self.uid)


SYSTEM_AUTH_TOKEN = AuthToken(constants.AUTH_SYSTEM, constants.AUTH_SYSTEM)


class AuthorityInfo:
    """What policies may read about the issuing CA.

    :param authority_id: authority UUID string
    :param is_host: True for the host CA
    :param subject: DER Name of the CA certificate subject
    :param certificate: DER of the CA signing certificate
    :param public_key: DER SubjectPublicKeyInfo of the CA key
    :param ski: SubjectKeyIdentifier of the CA certificate (bytes) or None
    :param not_before: aware UTC datetime
    :param not_after: aware UTC datetime
    :param key_type: ``RSA``, ``EC`` or ``ML-DSA``
    :param key_size: bits or None
    :param curve_oid: EC curve OID or None
    """

    __slots__ = ('authority_id', 'is_host', 'subject', 'certificate',
                 'public_key', 'ski', 'not_before', 'not_after', 'key_type',
                 'key_size', 'curve_oid')

    def __init__(self, authority_id, is_host, subject, certificate,
                 public_key, ski, not_before, not_after, key_type, key_size,
                 curve_oid=None):
        for what, value in (('subject', subject),
                            ('certificate', certificate)):
            if not isinstance(value, bytes) or not value:
                raise errors.CAValueError("authority %s must be DER bytes"
                                          % what)
        if ski is not None and not isinstance(ski, bytes):
            raise errors.CAValueError("authority SKI must be bytes")
        for what, value in (('not_before', not_before),
                            ('not_after', not_after)):
            if value is None or value.tzinfo is None:
                raise errors.CAValueError("authority %s must be an aware "
                                          "datetime" % what)
        self.authority_id = authority_id
        self.is_host = bool(is_host)
        self.subject = subject
        self.certificate = certificate
        self.public_key = public_key
        self.ski = ski
        self.not_before = not_before
        self.not_after = not_after
        self.key_type = key_type
        self.key_size = key_size
        self.curve_oid = curve_oid

    @classmethod
    def from_certificate(cls, certificate_der, authority_id=None,
                         is_host=True):
        """Build the info from a CA certificate (tests, install path)."""
        cert = crypto_x509.load_der_x509_certificate(certificate_der)
        spki = cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        try:
            ski = cert.extensions.get_extension_for_class(
                crypto_x509.SubjectKeyIdentifier).value.digest
        except crypto_x509.ExtensionNotFound:
            ski = None
        info = algorithms.public_key_info(spki)
        # exact subject DER (a re-encoded Name could change string types)
        _issuer, subject = codec.cert_name_ders(certificate_der)
        return cls(authority_id, is_host, subject,
                   certificate_der, spki, ski, cert.not_valid_before_utc,
                   cert.not_valid_after_utc, info.key_type, info.key_size,
                   info.curve_oid)

    def __repr__(self):
        return 'AuthorityInfo(%r, host=%r)' % (self.authority_id,
                                               self.is_host)


class RenewalInfo:
    """Original certificate of a renewal request.

    :param serial: serial number of the original certificate
    :param not_after: original ``notAfter`` (aware UTC)
    :param subject: DER Name of the original subject
    :param request_id: id of the original request or None
    """

    __slots__ = ('serial', 'not_after', 'subject', 'request_id')

    def __init__(self, serial, not_after, subject=None, request_id=None):
        if not_after is None or not_after.tzinfo is None:
            raise errors.CAValueError("renewal not_after must be aware")
        self.serial = serial
        self.not_after = not_after
        self.subject = subject
        self.request_id = request_id


#: request flags the engine may set (never derived from request data)
FLAG_BYPASS_CA_NOTAFTER = 'bypassCAnotafter'
FLAG_INSTALL_ADJUST_VALIDITY = 'installAdjustValidity'
KNOWN_FLAGS = frozenset((FLAG_BYPASS_CA_NOTAFTER,
                         FLAG_INSTALL_ADJUST_VALIDITY))


class EnrollmentContext:
    """State shared by inputs, defaults and constraints of one request.

    :param profile: :class:`~ipaserver.ca.profile.model.ProfileDefinition`
    :param authority: :class:`AuthorityInfo` of the issuing CA
    :param request_ext: :class:`ipaserver.ca.storage.requests.ExtData` of
        the request (written by inputs and defaults)
    :param certinfo: :class:`ipaserver.ca.x509.cert.CertInfo` template
    :param auth_token: :class:`AuthToken` or None (unauthenticated
        profile, request goes pending)
    :param config: :class:`ipaserver.ca.config.CAConfig`
    :param clock: :class:`ipaserver.ca.clock.Clock`
    :param repositories: :class:`ipaserver.ca.storage.Repositories` or
        None (uniqueness constraints need it)
    :param renewal: :class:`RenewalInfo` or None
    :param flags: request flags (:data:`KNOWN_FLAGS`)

    Attributes written during processing:

    * ``csr``: :class:`ipaserver.ca.x509.csr.CSRInfo` of the canonical
      parse (``certReqInputImpl``);
    * ``policy_set``: the selected :class:`~.model.PolicySet`;
    * ``request_owner``: ``autoAssignDefaultImpl`` result or None;
    * ``realm``: ``authzRealmDefaultImpl`` result or None.
    """

    def __init__(self, profile, authority, request_ext, certinfo,
                 auth_token, config, clock, repositories=None,
                 renewal=None, flags=()):
        if flags is None:
            flags = ()
        if isinstance(flags, str):
            raise errors.CAValueError("flags must be an iterable")
        flags = frozenset(flags)
        unknown = flags - KNOWN_FLAGS
        if unknown:
            raise errors.CAValueError("unknown request flags: %s"
                                      % ', '.join(sorted(unknown)))
        if auth_token is not None and not isinstance(auth_token, AuthToken):
            raise errors.CAValueError("auth_token must be an AuthToken")
        self.profile = profile
        self.authority = authority
        self.request_ext = request_ext
        self.certinfo = certinfo
        self.auth_token = auth_token
        self.config = config
        self.clock = clock
        self.repositories = repositories
        self.renewal = renewal
        self.flags = flags
        self.csr = None
        self.policy_set = None
        self.request_owner = None
        self.realm = None

    @property
    def timezone(self):
        """tzinfo of the Dogtag ``DateMapper``/JVM zone."""
        tz = getattr(self.config, 'timezone', None)
        if tz is None:
            return datetime.timezone.utc
        return tz

    def now(self):
        """Current time from the injected clock (aware UTC)."""
        return self.clock.now()

    def pattern_values(self):
        """Return the flattened request values for ``$request.x$``.

        Mirrors ``Request.asIAttrSet().get()``: lowercased ExtData keys
        with string values (dict-valued keys are not substituted).
        """
        values = {}
        for key, value in self.request_ext.items():
            if isinstance(value, str):
                values[key.lower()] = value
        return values

    def __repr__(self):
        return 'EnrollmentContext(%r)' % (
            getattr(self.profile, 'profile_id', None),)
