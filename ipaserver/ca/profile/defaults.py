#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Profile default plugins (``policyset.*.default.class_id``).

Every class listed in ``doc/ng/ca-design.md`` 15.7 is implemented with
the semantics of ``P/ca/src/main/java/com/netscape/cms/profile/def/*.java``
(Dogtag 11.9) and the JSS 5.9 encodings (``_ext``); deliberate differences
are context-escaped substitution (D-CA-7) and the CA validity clamp of
host-CA self-renewal (critic P0-3).

Exceptions raised by :meth:`PolicyDefault.populate`:

* :class:`PopulateError` (a :class:`~ipaserver.ca.errors.PolicyRejected`):
  the request data cannot be turned into a certificate (Dogtag fails the
  enrollment in ``populate`` with ``Unable to create enrollment request:
  <message>``; D-CA-7 rejections use it too);
* :class:`~ipaserver.ca.errors.ProfileError`: the profile configuration
  cannot be applied (Dogtag: ``EProfileException`` or a runtime error).

Owner: W1-profile.
"""

import abc
import datetime
import hashlib
import logging
import secrets
import uuid

from ipaserver.ca import codec, constants, errors
from ipaserver.ca.profile import (_base, _ext, _java, _messages,
                                  generalnames, pattern)
from ipaserver.ca.profile._base import (
    SYNTAX_BOOLEAN, SYNTAX_CHOICE, SYNTAX_IMAGE_URL, SYNTAX_INTEGER,
    SYNTAX_STRING, SYNTAX_STRING_LIST, CONSTRAINT_READONLY, descriptor)
from ipaserver.ca.x509 import algorithms, der, names

logger = logging.getLogger(__name__)

_UTC = datetime.timezone.utc
_GN_TYPES_CHOICE = ('RFC822Name,DNSName,DirectoryName,EDIPartyName,URIName,'
                    'IPAddress,OIDName')
#: request ExtData keys
REQ_KEY = 'req_key'
REQ_SUBJECT_NAME = 'req_subject_name'
REQ_EXTENSIONS = 'req_extensions'
REQ_VALIDITY = 'req_validity'
REQ_SIGNING_ALG = 'req_signing_alg'
AUTHENTICATED_NAME = 'authenticatedName'
#: ``MessageDigest`` names of ``subjectKeyIdentifierExtDefaultImpl``
_DIGESTS = {'SHA-1': 'sha1', 'SHA1': 'sha1', 'SHA-256': 'sha256',
            'SHA256': 'sha256', 'SHA-384': 'sha384', 'SHA384': 'sha384',
            'SHA-512': 'sha512', 'SHA512': 'sha512'}


class PopulateError(errors.PolicyRejected):
    """A default cannot apply the request data.

    Dogtag 11.9 fails such enrollments during ``populate`` (HTTP 500,
    ``Unable to create enrollment request: <message>``) instead of storing
    a rejected request; the engine decides the wire behaviour.
    """


def _oid_or_error(policy, text, what):
    """Validate a configured OID (``new ObjectIdentifier(text)``)."""
    if not generalnames.is_valid_oid(text):
        raise errors.ProfileError("%s: invalid %s OID %r"
                                  % (policy.policy_id, what, text[:64]))
    return text


class PolicyDefault(_base.PolicyComponent, metaclass=abc.ABCMeta):
    """Base class of profile defaults.

    :param params: ``{name: value}`` from the profile
    :param policy_id: ``<set>.<n>`` for messages
    :param name: configured ``default.name``
    :raises ProfileSyntaxError: for invalid parameters
    """

    #: Dogtag resource key of ``getText`` without arguments
    TEXT_KEY = None
    #: ``(name, Descriptor)`` of the review values (``addValueName``)
    VALUES = ()
    #: ``(value name, extension OID)``: review value of the criticality
    CRITICAL_VALUE = None

    @abc.abstractmethod
    def populate(self, ctx):
        """Apply the default to ``ctx.certinfo`` / ``ctx.request_ext``.

        :raises PolicyRejected: (:class:`PopulateError`) for request data
        :raises ProfileError: for profile configuration errors
        """

    def text(self):
        """Dogtag ``getText`` (English)."""
        if self.TEXT_KEY:
            return _messages.text(self.TEXT_KEY)
        return ''

    def value(self, name, ctx):
        """Return the review value *name* (Dogtag ``getValue``) or None.

        The base class answers the criticality of :attr:`CRITICAL_VALUE`.
        """
        if self.CRITICAL_VALUE is not None and \
                name == self.CRITICAL_VALUE[0]:
            ext = _base.get_extension(ctx, self.CRITICAL_VALUE[1])
            if ext is not None:
                return 'true' if ext.critical else 'false'
        return None

    def context_text(self, ctx):
        """``getText`` where it depends on the CA (``ctx`` may be any
        object with ``config`` and ``authority``, or None)."""
        return self.text()

    def value_descriptors(self, ctx):
        """``(name, Descriptor)`` of the values (``getValueDescriptor``)."""
        return list(self.VALUES)

    def value_attributes(self, ctx):
        """Review ``attributes``: ``[{"name", "Value", "Descriptor"}]``."""
        result = []
        for name, desc in self.VALUES:
            try:
                value = self.value(name, ctx)
            except (errors.CAError, ValueError) as e:
                logger.debug("%s: no review value %s: %s", self.policy_id,
                             name, e)
                value = None
            if value is None:
                continue
            result.append({'name': name, 'Value': value,
                           'Descriptor': desc.to_dict()})
        return result


# ---------------------------------------------------------------------------
# no-op defaults
# ---------------------------------------------------------------------------

class NoDefault(PolicyDefault):
    """``noDefaultImpl``: does nothing."""

    class_id = 'noDefaultImpl'
    java_class = 'NoDefault'
    TEXT_KEY = 'CMS_PROFILE_DEF_NO_DEFAULT'

    def populate(self, ctx):
        """No-op."""


class ImageDefault(PolicyDefault):
    """``imageDefaultImpl``: UI only, no effect on the certificate."""

    class_id = 'imageDefaultImpl'
    java_class = 'ImageDefault'
    VALUES = (
        ('pd_image_url', descriptor(
            SYNTAX_IMAGE_URL, None, 'CMS_PROFILE_IMAGE')),
    )
    TEXT_KEY = 'CMS_PROFILE_DEF_IMAGE'

    def populate(self, ctx):
        """No-op (``ImageDefault.populate`` is empty)."""


# ---------------------------------------------------------------------------
# key, subject, algorithm, version
# ---------------------------------------------------------------------------

#: the JSS encoding of a request key (moved to ``x509.algorithms``, which
#: ACME shares; kept here for the profile modules)
canonical_key = algorithms.canonical_key


def _key_type_and_length(spki):
    """``UserKeyDefault.getValue`` TYPE and LEN values."""
    info = algorithms.public_key_info(spki)
    oid = info.oid
    if info.key_type == algorithms.KEY_RSA:
        return 'RSA - %s' % oid, str(info.key_size)
    if info.key_type == algorithms.KEY_EC:
        names_ = [n for n in _EC_CURVE_NAMES.get(info.curve_oid, ())]
        return 'EC - %s' % oid, '[%s]' % ', '.join(names_)
    if info.key_type == algorithms.KEY_ML_DSA:
        name = algorithms.ML_DSA_PARAMETERS[oid][0]
        return '%s - %s' % (name, oid), name[len('ML-DSA-'):]
    return '%s - %s' % (info.key_type, oid), str(info.key_size)


#: ``CryptoUtil.ecOIDs`` (Dogtag 11.9) for the curves python can load
_EC_CURVE_NAMES = {
    constants.OID_CURVE_P256: ('nistp256', 'secp256r1'),
    constants.OID_CURVE_P384: ('nistp384', 'secp384r1'),
    constants.OID_CURVE_P521: ('nistp521', 'secp521r1'),
}


class UserKeyDefault(PolicyDefault):
    """``userKeyDefaultImpl``: certificate key = ``req_key``."""

    class_id = 'userKeyDefaultImpl'
    java_class = 'UserKeyDefault'
    TEXT_KEY = 'CMS_PROFILE_DEF_USER_KEY'
    VALUES = (
        ('TYPE', descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_KEY_TYPE',
                            CONSTRAINT_READONLY)),
        ('LEN', descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_KEY_LEN',
                           CONSTRAINT_READONLY)),
        ('KEY', descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_KEY',
                           CONSTRAINT_READONLY)),
    )

    def populate(self, ctx):
        """Set the template key from ``req_key`` (without a usable
        ``req_key`` the template key is kept).

        Like Dogtag (``new CertificateX509Key(req_key)``) the key is
        re-encoded (:func:`canonical_key`) whatever wrote ``req_key``.
        """
        data = ctx.request_ext.get_bytes(REQ_KEY)
        if data is None:
            # X509CertInfo.set(KEY, null) fails and is only logged
            logger.warning("%s: request has no req_key", self.policy_id)
            return
        try:
            algorithms.spki_key_bits(data)
            data = canonical_key(data)
        except errors.ASN1Error:
            # Dogtag logs and keeps the template key (install-time text)
            logger.warning("%s: req_key is not a SubjectPublicKeyInfo",
                           self.policy_id)
            return
        ctx.certinfo.public_key_info = data

    def value(self, name, ctx):
        spki = ctx.certinfo.public_key_info
        if not spki:
            return None
        if name == 'KEY':
            _oid, _params, bits = algorithms.spki_key_bits(spki)
            return _base.hex_string(bits)
        key_type, length = _key_type_and_length(spki)
        return key_type if name == 'TYPE' else length


def _subject_string(subject_der):
    return names.name_to_dogtag_string(subject_der)


_SUBJECT_VALUE = (('name', descriptor(SYNTAX_STRING, None,
                                      'CMS_PROFILE_SUBJECT_NAME')),)


class _SubjectValueMixin:
    VALUES = _SUBJECT_VALUE

    def value(self, name, ctx):
        if name == 'name' and ctx.certinfo.subject:
            return _subject_string(ctx.certinfo.subject)
        return None


class SubjectNameDefault(_SubjectValueMixin, PolicyDefault):
    """``subjectNameDefaultImpl``: subject from the ``name`` pattern.

    ``$request.x$`` values are RFC 4514 escaped (D-CA-7); an empty result
    leaves the subject unchanged.
    """

    class_id = 'subjectNameDefaultImpl'
    java_class = 'SubjectNameDefault'
    PARAMS = (('name', descriptor(SYNTAX_STRING, 'CN=TEST',
                                  'CMS_PROFILE_SUBJECT_NAME')),)

    def _setup(self):
        self.check_pattern('name')

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_SUBJECT_NAME',
                              self.config('name'))

    def populate(self, ctx):
        subject = _base.map_pattern(ctx, self.config('name'),
                                    pattern.CONTEXT_DN)
        if not subject:
            return
        try:
            ctx.certinfo.subject = names.name_from_dogtag_string(subject)
        except errors.CAValueError:
            raise PopulateError(_messages.text(
                'CMS_PROFILE_INVALID_SUBJECT_NAME', subject))


class UserSubjectNameDefault(_SubjectValueMixin, PolicyDefault):
    """``userSubjectNameDefaultImpl``: subject = ``req_subject_name``.

    The submitted encoding is kept unless ``useSysEncoding=true`` or the
    JSS string form does not round-trip (``getX500Name``).
    """

    class_id = 'userSubjectNameDefaultImpl'
    java_class = 'UserSubjectNameDefault'
    TEXT_KEY = 'CMS_PROFILE_DEF_USER_SUBJECT_NAME'
    PARAMS = (('useSysEncoding', descriptor(
        SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CONFIG_USE_SYS_ENCODING')),)

    def populate(self, ctx):
        subject = ctx.request_ext.get_bytes(REQ_SUBJECT_NAME)
        if subject is None:
            raise PopulateError(_messages.text(
                'CMS_PROFILE_SUBJECT_NAME_NOT_FOUND'))
        try:
            text = _subject_string(subject)
        except errors.CAValueError as e:
            raise PopulateError("Invalid subject name: %s" % e)
        try:
            reencoded = names.name_from_dogtag_string(text)
        except errors.CAValueError:
            reencoded = None
        if reencoded is None:
            ctx.certinfo.subject = subject
            return
        if self.config_bool('useSysEncoding'):
            ctx.certinfo.subject = reencoded
            return
        if _subject_string(reencoded) == text:
            ctx.certinfo.subject = subject
        else:
            ctx.certinfo.subject = reencoded


class AuthTokenSubjectNameDefault(_SubjectValueMixin, PolicyDefault):
    """``authTokenSubjectNameDefaultImpl``: subject from the request's
    ``authenticatedName`` (set by the engine for renewals)."""

    class_id = 'authTokenSubjectNameDefaultImpl'
    java_class = 'AuthTokenSubjectNameDefault'
    TEXT_KEY = 'CMS_PROFILE_DEF_AUTHTOKEN_SUBJECT_NAME'

    def populate(self, ctx):
        name = ctx.request_ext.get(AUTHENTICATED_NAME)
        if not isinstance(name, str):
            raise PopulateError(_messages.text(
                'CMS_PROFILE_SUBJECT_NAME_NOT_FOUND'))
        try:
            ctx.certinfo.subject = names.name_from_dogtag_string(name)
        except errors.CAValueError:
            raise PopulateError(_messages.text(
                'CMS_PROFILE_SUBJECT_NAME_NOT_FOUND'))


def _ca_signing_algorithms(ctx):
    """``CertificateAuthority.getCASigningAlgorithms`` for the CA key
    (RSA when the CA is not known)."""
    key_type = getattr(getattr(ctx, 'authority', None), 'key_type',
                       None) or algorithms.KEY_RSA
    return [n for n in algorithms.JSS_SIGNING_ALGORITHMS
            if algorithms.SIGNATURE_ALGORITHMS[n].key_type == key_type]


def default_signing_algorithm(ctx):
    """CA default algorithm (``CertificateAuthority.getDefaultAlgorithm``).

    ``[ca] signing_algorithm`` when it fits the issuing CA key, else the
    Dogtag default for that key (design 18.1.1 step 7).
    """
    configured = None
    try:
        configured = ctx.config.ca.signing_algorithm
    except (AttributeError, KeyError):
        configured = None
    authority_key = getattr(getattr(ctx, 'authority', None), 'public_key',
                            None)
    if authority_key is None:
        return configured or 'SHA256withRSA'
    if configured:
        try:
            if algorithms.compatible(configured, authority_key):
                return algorithms.get_signature_algorithm(configured).name
        except errors.CAValueError:
            pass
    return algorithms.default_signing_algorithm(authority_key).name


class SigningAlgDefault(PolicyDefault):
    """``signingAlgDefaultImpl``: ``signingAlg`` or the CA default."""

    class_id = 'signingAlgDefaultImpl'
    java_class = 'SigningAlgDefault'
    PARAMS = (('signingAlg', descriptor(
        SYNTAX_CHOICE, 'SHA256withRSA', 'CMS_PROFILE_SIGNING_ALGORITHM',
        '-,SHA1withRSA,SHA256withRSA,SHA384withRSA,SHA512withRSA')),)

    def _algorithm(self, ctx):
        name = self.config('signingAlg')
        if not name or name == '-':
            return default_signing_algorithm(ctx)
        return name

    def text(self):
        return self.context_text(None)

    def context_text(self, ctx):
        """``getText``: the configured or the CA default algorithm."""
        return _messages.text('CMS_PROFILE_DEF_SIGNING_ALGORITHM',
                              self._algorithm(ctx))

    def value_descriptors(self, ctx):
        """``signingAlg``: choice of the CA key's algorithms."""
        return [('signingAlg', self._value_descriptor(ctx))]

    @staticmethod
    def _value_descriptor(ctx):
        return _base.Descriptor(
            SYNTAX_CHOICE, ','.join(_ca_signing_algorithms(ctx)), None,
            _messages.text('CMS_PROFILE_SIGNING_ALGORITHM'))

    def populate(self, ctx):
        name = self._algorithm(ctx)
        try:
            alg = algorithms.get_signature_algorithm(name)
        except errors.CAValueError:
            # AlgorithmId.get fails: Dogtag logs and keeps the template
            logger.warning("%s: unknown signing algorithm %s",
                           self.policy_id, name[:64])
            return
        ctx.certinfo.signature_algorithm = alg.name

    def value_attributes(self, ctx):
        alg = ctx.certinfo.signature_algorithm
        if not alg:
            return []
        if not isinstance(alg, str):
            alg = alg.name
        return [{'name': 'signingAlg', 'Value': alg,
                 'Descriptor': self._value_descriptor(ctx).to_dict()}]


class UserSigningAlgDefault(PolicyDefault):
    """``userSigningAlgDefaultImpl``: algorithm from ``req_signing_alg``
    (DER AlgorithmIdentifier; CRMF only, absent for PKCS#10)."""

    class_id = 'userSigningAlgDefaultImpl'
    java_class = 'UserSigningAlgDefault'
    VALUES = (
        ('userSigningAlgID', descriptor(
            SYNTAX_STRING, None, 'CMS_PROFILE_SIGNING_ALGORITHM',
            CONSTRAINT_READONLY)),
    )
    TEXT_KEY = 'CMS_PROFILE_DEF_USER_SIGNING_ALGORITHM'

    def populate(self, ctx):
        data = ctx.request_ext.get_bytes(REQ_SIGNING_ALG)
        if data is None:
            # X509CertInfo.set(ALGORITHM_ID, null) fails and is only logged
            return
        try:
            ctx.certinfo.signature_algorithm = \
                algorithms.from_algorithm_identifier(data).name
        except errors.CAValueError as e:
            logger.warning("%s: invalid req_signing_alg: %s",
                           self.policy_id, e)


class CertificateVersionDefault(PolicyDefault):
    """``certificateVersionDefaultImpl``: ``certVersionNum`` (1-3)."""

    class_id = 'certificateVersionDefaultImpl'
    java_class = 'CertificateVersionDefault'
    VALUES = (
        ('certVersionNum', descriptor(
            SYNTAX_INTEGER, '3', 'CMS_PROFILE_VERSION')),
    )
    PARAMS = (('certVersionNum', descriptor(SYNTAX_INTEGER, '3',
                                            'CMS_PROFILE_VERSION')),)

    def _setup(self):
        self.check_int('certVersionNum', allow_empty=False)

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_CERT_VERSION',
                              self.config('certVersionNum'))

    def populate(self, ctx):
        version = self.config_int('certVersionNum')
        if version not in (1, 2, 3):
            raise errors.ProfileError(_messages.text(
                'CMS_INVALID_PROPERTY', 'certVersionNum'))
        ctx.certinfo.version = version


# ---------------------------------------------------------------------------
# validity
# ---------------------------------------------------------------------------

_VALIDITY_VALUES = (
    ('notBefore', descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_NOT_BEFORE')),
    ('notAfter', descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_NOT_AFTER')),
)


class _ValidityBase(PolicyDefault):
    VALUES = _VALIDITY_VALUES
    DEFAULT_RANGE = '7305'

    def _setup(self):
        self.check_int('range', allow_pattern=True)
        self.check_int('startTime', allow_pattern=True)
        unit = self.params.get('rangeUnit')
        if unit is not None and _java.range_unit(unit) is None:
            raise self.syntax_error("invalid rangeUnit %r" % unit[:32])

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_VALIDITY',
                              self.config('range'))

    def value(self, name, ctx):
        value = ctx.certinfo.not_before if name == 'notBefore' else \
            ctx.certinfo.not_after
        if value is None:
            return None
        return _java.simple_date_string(value, ctx.timezone)

    def _start(self, ctx):
        """``now + startTime`` seconds (default 60)."""
        text = _base.map_pattern(ctx, self.config('startTime'),
                                 pattern.CONTEXT_TEXT)
        if not text:
            text = '60'
        try:
            start = _java.parse_int(text, bits=64)
        except ValueError:
            raise errors.ProfileError(
                "%s: invalid startTime %r" % (self.policy_id, text[:32]))
        now = _java.truncate_ms(ctx.now())
        try:
            return now + datetime.timedelta(seconds=start)
        except OverflowError:
            raise errors.ProfileError("%s: startTime out of range"
                                      % self.policy_id)

    def _range(self, ctx):
        text = _base.map_pattern(ctx, self.config('range',
                                                  self.DEFAULT_RANGE),
                                 pattern.CONTEXT_TEXT)
        try:
            return _java.parse_int(text)
        except ValueError:
            raise errors.ProfileError(_messages.text(
                'CMS_INVALID_PROPERTY', 'range'))

    def _not_after(self, ctx, not_before):
        unit = _java.range_unit(self.config('rangeUnit', 'day'))
        if unit is None:
            raise errors.ProfileError(_messages.text(
                'CMS_INVALID_PROPERTY', 'rangeUnit'))
        try:
            return _java.calendar_add(not_before, unit, self._range(ctx),
                                      ctx.timezone)
        except OverflowError:
            raise errors.ProfileError("%s: validity out of range"
                                      % self.policy_id)

    @staticmethod
    def _set(ctx, not_before, not_after):
        # DER Time has second precision; Dogtag re-reads the template
        ctx.certinfo.not_before = _java.truncate_seconds(not_before)
        ctx.certinfo.not_after = _java.truncate_seconds(not_after)


class ValidityDefault(_ValidityBase):
    """``validityDefaultImpl``: ``now + startTime``, ``range`` units of
    local calendar arithmetic (``rangeUnit`` default ``day``)."""

    class_id = 'validityDefaultImpl'
    java_class = 'ValidityDefault'
    PARAMS = (
        ('range', descriptor(SYNTAX_STRING, '7305',
                             'CMS_PROFILE_VALIDITY_RANGE')),
        ('rangeUnit', descriptor(SYNTAX_STRING, 'day',
                                 'CMS_PROFILE_VALIDITY_RANGE_UNIT')),
        ('startTime', descriptor(SYNTAX_STRING, '60',
                                 'CMS_PROFILE_VALIDITY_START_TIME')),
    )

    def populate(self, ctx):
        not_before = self._start(ctx)
        not_after = self._not_after(ctx, not_before)
        if _flag(ctx, 'installAdjustValidity'):
            ca_not_after = ctx.authority.not_after
            if not_after > ca_not_after:
                not_after = ca_not_after
        self._set(ctx, not_before, not_after)


def _flag(ctx, name):
    """True if request flag *name* is set (engine-controlled)."""
    return name in ctx.flags


def is_host_ca_self_renewal(ctx):
    """True if the template renews the host CA certificate itself.

    Subject and key equal the host CA's (critic P0-3, design 18.1.1).
    """
    authority = ctx.authority
    if authority is None or not authority.is_host:
        return False
    if ctx.certinfo.subject != authority.subject:
        return False
    return bool(ctx.certinfo.public_key_info) and \
        ctx.certinfo.public_key_info == authority.public_key


class CAValidityDefault(_ValidityBase):
    """``caValidityDefaultImpl``: like ``validityDefaultImpl``, then
    ``notAfter`` is clamped to the CA's ``notAfter`` unless
    ``bypassCAnotafter`` (parameter or engine flag) or the request renews
    the host CA itself."""

    class_id = 'caValidityDefaultImpl'
    java_class = 'CAValidityDefault'
    PARAMS = (
        ('range', descriptor(SYNTAX_STRING, '7305',
                             'CMS_PROFILE_VALIDITY_RANGE')),
        ('rangeUnit', descriptor(SYNTAX_STRING, 'day',
                                 'CMS_PROFILE_VALIDITY_RANGE_UNIT')),
        ('startTime', descriptor(SYNTAX_STRING, '60',
                                 'CMS_PROFILE_VALIDITY_START_TIME')),
        ('bypassCAnotafter', descriptor(SYNTAX_BOOLEAN, 'false',
                                        'CMS_PROFILE_BYPASS_CA_NOTAFTER')),
    )
    VALUES = _VALIDITY_VALUES + (
        ('bypassCAnotafter', descriptor(SYNTAX_BOOLEAN, 'false',
                                        'CMS_PROFILE_BYPASS_CA_NOTAFTER')),)

    def value(self, name, ctx):
        if name == 'bypassCAnotafter':
            return None
        return super().value(name, ctx)

    def populate(self, ctx):
        not_before = self._start(ctx)
        not_after = self._not_after(ctx, not_before)
        bypass = self.config_bool('bypassCAnotafter') or \
            _flag(ctx, 'bypassCAnotafter') or \
            is_host_ca_self_renewal(ctx)
        ca_not_after = ctx.authority.not_after if ctx.authority else None
        if ca_not_after is not None and not_after > ca_not_after and \
                not bypass:
            not_after = ca_not_after
        self._set(ctx, not_before, not_after)


class RandomizedValidityDefault(_ValidityBase):
    """``randomizedValidityDefaultImpl``: validity with random jitter of
    ``notBeforeRandomBits``/``startTimeRandomBits`` seconds; ``range`` is
    a number of 24 h days."""

    class_id = 'randomizedValidityDefaultImpl'
    java_class = 'RandomizedValidityDefault'
    DEFAULT_RANGE = ''
    PARAMS = (
        ('range', descriptor(SYNTAX_STRING, '365',
                             'CMS_PROFILE_VALIDITY_RANGE')),
        ('startTime', descriptor(SYNTAX_STRING, '0',
                                 'CMS_PROFILE_VALIDITY_START_TIME')),
        ('notBeforeRandomBits', descriptor(
            SYNTAX_STRING, '10', 'CMS_PROFILE_NOT_BEFORE_RANDOM_BITS')),
        ('startTimeRandomBits', descriptor(
            SYNTAX_STRING, '10', 'CMS_PROFILE_NOT_AFTER_RANDOM_BITS')),
    )

    def _setup(self):
        super()._setup()
        self.check_int('notBeforeRandomBits')
        self.check_int('startTimeRandomBits')

    def _bits(self, name):
        text = self.config(name)
        if not text:
            return 0
        try:
            return _java.parse_int(text)
        except ValueError:
            raise errors.ProfileError(_messages.text(
                'CMS_INVALID_PROPERTY', name))

    @staticmethod
    def _random_seconds(bits):
        """``RandomizedValidityDefault.randomSecs``."""
        bits = min(bits, 32)
        if bits <= 0:
            return 0
        max_secs = (1 << bits) - 1
        data = secrets.token_bytes((bits + 7) // 8)
        value = int.from_bytes(data, 'big') & 0xffffffff
        return value & max_secs

    def populate(self, ctx):
        # notBefore = now + startTime - random, notAfter = now + startTime
        # + range * 24 h + random (no calendar arithmetic)
        start = self._start(ctx)
        before_bits = self._bits('notBeforeRandomBits')
        after_bits = self._bits('startTimeRandomBits')
        not_before = start - datetime.timedelta(
            seconds=self._random_seconds(before_bits))
        days = self._range(ctx)
        try:
            not_after = start + datetime.timedelta(days=days) + \
                datetime.timedelta(seconds=self._random_seconds(after_bits))
        except OverflowError:
            raise errors.ProfileError(_messages.text(
                'CMS_INVALID_PROPERTY', 'range'))
        self._set(ctx, not_before, not_after)


class UserValidityDefault(PolicyDefault):
    """``userValidityDefaultImpl``: validity from ``req_validity`` (CRMF
    only; without it the template validity is kept)."""

    class_id = 'userValidityDefaultImpl'
    java_class = 'UserValidityDefault'
    VALUES = (
        ('userValdityNotBefore', descriptor(
            SYNTAX_STRING, None, 'CMS_PROFILE_NOT_BEFORE',
            CONSTRAINT_READONLY)),
        ('userValdityNotAfter', descriptor(
            SYNTAX_STRING, None, 'CMS_PROFILE_NOT_AFTER',
            CONSTRAINT_READONLY)),
    )
    TEXT_KEY = 'CMS_PROFILE_DEF_USER_VALIDITY'

    def populate(self, ctx):
        data = ctx.request_ext.get_bytes(REQ_VALIDITY)
        if data is None:
            # X509CertInfo.set(VALIDITY, null) fails and is only logged
            return
        try:
            items = der.split_sequence(data)
            if len(items) != 2:
                raise errors.ASN1Error("invalid Validity")
            not_before = der.decode_time(items[0])
            not_after = der.decode_time(items[1])
        except errors.ASN1Error as e:
            logger.warning("%s: invalid req_validity: %s", self.policy_id,
                           e)
            return
        ctx.certinfo.not_before = not_before
        ctx.certinfo.not_after = not_after


class PrivateKeyUsagePeriodExtDefault(PolicyDefault):
    """``privateKeyPeriodExtDefaultImpl``: PrivateKeyUsagePeriod
    (``now + puStartTime`` s, ``puDurationInDays`` 24 h days)."""

    class_id = 'privateKeyPeriodExtDefaultImpl'
    java_class = 'PrivateKeyUsagePeriodExtDefault'
    VALUES = (
        ('puCritical', descriptor(
            SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')),
        ('puNotBefore', descriptor(
            SYNTAX_STRING, '0', 'CMS_PROFILE_NOT_BEFORE')),
        ('puNotAfter', descriptor(
            SYNTAX_STRING, '30', 'CMS_PROFILE_NOT_AFTER')),
    )
    CRITICAL_VALUE = ('puCritical', constants.OID_PRIVATE_KEY_USAGE_PERIOD)
    PARAMS = (
        ('puCritical', descriptor(SYNTAX_BOOLEAN, 'false',
                                  'CMS_PROFILE_CRITICAL')),
        ('puStartTime', descriptor(SYNTAX_STRING, '0',
                                   'CMS_PROFILE_VALIDITY_START_TIME')),
        ('puDurationInDays', descriptor(SYNTAX_STRING, '365',
                                        'CMS_PROFILE_VALIDITY_RANGE')),
    )

    def _setup(self):
        self.check_int('puStartTime')
        self.check_int('puDurationInDays')

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_PRIVATE_KEY_EXT',
                              self.config('puCritical'),
                              self.config('puStartTime'),
                              self.config('puDurationInDays'))

    def populate(self, ctx):
        start_text = self.config('puStartTime') or '60'
        try:
            start = _java.parse_int(start_text, bits=64)
            duration = _java.parse_int(self.config('puDurationInDays'),
                                       bits=64)
            not_before = _java.truncate_ms(ctx.now()) + \
                datetime.timedelta(seconds=start)
            not_after = not_before + datetime.timedelta(days=duration)
        except (ValueError, OverflowError):
            # createExtension fails -> NullPointerException in populate
            raise errors.ProfileError(
                "%s: invalid private key usage period" % self.policy_id)
        add_value = _ext.private_key_usage_period(
            _java.truncate_seconds(not_before),
            _java.truncate_seconds(not_after))
        _base.add_extension(ctx, constants.OID_PRIVATE_KEY_USAGE_PERIOD,
                            self.config_bool('puCritical'), add_value)


# ---------------------------------------------------------------------------
# key identifiers
# ---------------------------------------------------------------------------

def _ski_of(spki, digest='sha1'):
    """RFC 5280 method 1 key identifier (``CryptoUtil.
    generateKeyIdentifier``): digest of the subjectPublicKey bits."""
    _oid, _params, bits = algorithms.spki_key_bits(spki)
    return hashlib.new(digest, bits).digest()


def _octet_string_value(value):
    """Return the OCTET STRING contents of a SubjectKeyIdentifier."""
    tlv = der.read_single(value, der.TAG_OCTET_STRING)
    return tlv.content(value)


class AuthorityKeyIdentifierExtDefault(PolicyDefault):
    """``authorityKeyIdentifierExtDefaultImpl``: AKI keyIdentifier = the
    issuing CA certificate's SKI (``localKey=true``: the template's own
    SKI or SHA-1 of its key)."""

    class_id = 'authorityKeyIdentifierExtDefaultImpl'
    java_class = 'AuthorityKeyIdentifierExtDefault'
    TEXT_KEY = 'CMS_PROFILE_DEF_AKI_EXT'
    VALUES = (
        ('critical', descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_CRITICAL',
                                CONSTRAINT_READONLY)),
        ('keyid', descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_KEY_ID',
                             CONSTRAINT_READONLY)),
    )

    def _key_id(self, ctx):
        if self.config('localKey') == 'true':
            ski = _base.get_extension(
                ctx, constants.OID_SUBJECT_KEY_IDENTIFIER)
            if ski is not None:
                try:
                    return _octet_string_value(ski.value)
                except errors.ASN1Error:
                    return None
            if not ctx.certinfo.public_key_info:
                return None
            return _ski_of(ctx.certinfo.public_key_info)
        if ctx.authority is None:
            return None
        return ctx.authority.ski

    def populate(self, ctx):
        key_id = self._key_id(ctx)
        if key_id is None:
            raise errors.ProfileError(
                "Could not instantiate AuthorityKeyIdentifier extension.")
        value = der.encode_sequence([der.encode_implicit(0, key_id)])
        _base.add_extension(ctx, constants.OID_AUTHORITY_KEY_IDENTIFIER,
                            False, value)

    def value(self, name, ctx):
        ext = _base.get_extension(ctx, constants.OID_AUTHORITY_KEY_IDENTIFIER)
        if ext is None:
            return None
        if name == 'critical':
            return 'true' if ext.critical else 'false'
        for item in der.children(ext.value):
            if item.tag == 0x80:
                return _base.hex_string(item.content(ext.value))
        return None


class SubjectKeyIdentifierExtDefault(PolicyDefault):
    """``subjectKeyIdentifierExtDefaultImpl``: SKI over the
    subjectPublicKey bits with ``messageDigest`` (default SHA-1), or the
    CSR's SKI with ``useSKIFromCertRequest=true``."""

    class_id = 'subjectKeyIdentifierExtDefaultImpl'
    java_class = 'SubjectKeyIdentifierExtDefault'
    TEXT_KEY = 'CMS_PROFILE_DEF_SUBJECT_KEY_ID_EXT'
    PARAMS = (
        ('messageDigest', _base.Descriptor(
            SYNTAX_CHOICE, 'SHA-1,SHA-256,SHA-384,SHA-512', 'SHA-1',
            'Message digest')),
        ('useSKIFromCertRequest', _base.Descriptor(
            SYNTAX_BOOLEAN, None, 'false', 'Use SKI From Cert Request')),
    )
    VALUES = (
        ('critical', descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_CRITICAL',
                                CONSTRAINT_READONLY)),
        ('keyid', descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_KEY_ID',
                             CONSTRAINT_READONLY)),
        ('messageDigest', _base.Descriptor(SYNTAX_STRING, CONSTRAINT_READONLY,
                                           None, 'Message digest')),
        ('useSKIFromCertRequest', descriptor(
            SYNTAX_STRING, None, 'CMS_PROFILE_USE_SKI_IN_CSR',
            CONSTRAINT_READONLY)),
    )

    def _setup(self):
        digest = self.params.get('messageDigest')
        if digest and digest not in _DIGESTS:
            raise self.syntax_error("unsupported messageDigest %r"
                                    % digest[:32])

    def _from_request(self, ctx):
        for ext in _request_extensions(ctx):
            oid, _critical, value = _ext.parse_extension_der(ext)
            if oid == constants.OID_SUBJECT_KEY_IDENTIFIER:
                try:
                    return _octet_string_value(value)
                except errors.ASN1Error:
                    return None
        return None

    def populate(self, ctx):
        key_id = None
        if _java.parse_boolean(self.config('useSKIFromCertRequest',
                                           'false')):
            key_id = self._from_request(ctx)
        if key_id is None:
            spki = ctx.certinfo.public_key_info
            digest = _DIGESTS.get(self.config('messageDigest') or 'SHA-1')
            if not spki or digest is None:
                raise errors.ProfileError(
                    "addExtension: extension '%s' is null"
                    % constants.OID_SUBJECT_KEY_IDENTIFIER)
            try:
                key_id = _ski_of(spki, digest)
            except errors.ASN1Error:
                raise errors.ProfileError(
                    "addExtension: extension '%s' is null"
                    % constants.OID_SUBJECT_KEY_IDENTIFIER)
        _base.add_extension(ctx, constants.OID_SUBJECT_KEY_IDENTIFIER,
                            _java.parse_boolean(self.config('critical')),
                            der.encode_octet_string(key_id))

    def value(self, name, ctx):
        if name not in ('critical', 'keyid'):
            return None
        ext = _base.get_extension(ctx, constants.OID_SUBJECT_KEY_IDENTIFIER)
        if ext is None:
            return None
        if name == 'critical':
            return 'true' if ext.critical else 'false'
        return _base.hex_string(_octet_string_value(ext.value))


def _request_extensions(ctx):
    """DER Extensions of the CSR (``req_extensions``), CSR order."""
    data = ctx.request_ext.get_bytes(REQ_EXTENSIONS)
    if not data:
        return []
    try:
        return codec.request_extensions_from_db(data)
    except errors.CodecError as e:
        raise PopulateError("Invalid request extensions: %s" % e)


# ---------------------------------------------------------------------------
# key usage, extended key usage, basic constraints, netscape cert type
# ---------------------------------------------------------------------------

KEY_USAGE_PARAMS = (
    ('keyUsageCritical', 'CMS_PROFILE_CRITICAL'),
    ('keyUsageDigitalSignature', 'CMS_PROFILE_DIGITAL_SIGNATURE'),
    ('keyUsageNonRepudiation', 'CMS_PROFILE_NON_REPUDIATION'),
    ('keyUsageKeyEncipherment', 'CMS_PROFILE_KEY_ENCIPHERMENT'),
    ('keyUsageDataEncipherment', 'CMS_PROFILE_DATA_ENCIPHERMENT'),
    ('keyUsageKeyAgreement', 'CMS_PROFILE_KEY_AGREEMENT'),
    ('keyUsageKeyCertSign', 'CMS_PROFILE_KEY_CERTSIGN'),
    ('keyUsageCrlSign', 'CMS_PROFILE_CRL_SIGN'),
    ('keyUsageEncipherOnly', 'CMS_PROFILE_ENCIPHER_ONLY'),
    ('keyUsageDecipherOnly', 'CMS_PROFILE_DECIPHER_ONLY'),
)


class KeyUsageExtDefault(PolicyDefault):
    """``keyUsageExtDefaultImpl``: KeyUsage bits 0..8 (DER minimal)."""

    class_id = 'keyUsageExtDefaultImpl'
    java_class = 'KeyUsageExtDefault'
    PARAMS = tuple((name, descriptor(SYNTAX_BOOLEAN, 'false', key))
                   for name, key in KEY_USAGE_PARAMS)
    VALUES = PARAMS

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_KEY_USAGE_EXT', *[
            self.config(name) for name, _key in KEY_USAGE_PARAMS])

    def populate(self, ctx):
        bits = [self.config_bool(name) for name, _key in
                KEY_USAGE_PARAMS[1:]]
        _base.add_extension(ctx, constants.OID_KEY_USAGE,
                            self.config_bool('keyUsageCritical'),
                            _ext.key_usage(bits))

    def value(self, name, ctx):
        ext = _base.get_extension(ctx, constants.OID_KEY_USAGE)
        if ext is None:
            return None
        if name == 'keyUsageCritical':
            return 'true' if ext.critical else 'false'
        index = [n for n, _k in KEY_USAGE_PARAMS].index(name) - 1
        bits = _ext.decode_key_usage(ext.value)
        return 'true' if index < len(bits) and bits[index] else 'false'


def _split_oids(policy, text):
    """``StringTokenizer(text, ",")`` OIDs (blanks are not stripped)."""
    oids = []
    for token in text.split(','):
        if not token:
            continue
        oids.append(_oid_or_error(policy, token, 'extended key usage'))
    return oids


class ExtendedKeyUsageExtDefault(PolicyDefault):
    """``extendedKeyUsageExtDefaultImpl``: EKU OIDs in the given order."""

    class_id = 'extendedKeyUsageExtDefaultImpl'
    java_class = 'ExtendedKeyUsageExtDefault'
    PARAMS = (
        ('exKeyUsageCritical', descriptor(SYNTAX_BOOLEAN, 'false',
                                          'CMS_PROFILE_CRITICAL')),
        ('exKeyUsageOIDs', descriptor(SYNTAX_STRING, None,
                                      'CMS_PROFILE_OIDS')),
    )
    VALUES = (
        ('exKeyUsageCritical', descriptor(SYNTAX_BOOLEAN, 'false',
                                          'CMS_PROFILE_CRITICAL')),
        ('exKeyUsageOIDs', descriptor(SYNTAX_STRING_LIST, None,
                                      'CMS_PROFILE_OIDS')),
    )

    def _setup(self):
        for token in self.params.get('exKeyUsageOIDs', '').split(','):
            if token and not generalnames.is_valid_oid(token):
                raise self.syntax_error("invalid OID %r in exKeyUsageOIDs"
                                        % token[:64])

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_EXTENDED_KEY_EXT',
                              self.config('exKeyUsageCritical'),
                              self.config('exKeyUsageOIDs'))

    def populate(self, ctx):
        oids = _split_oids(self, self.config('exKeyUsageOIDs'))
        _base.add_extension(ctx, constants.OID_EXTENDED_KEY_USAGE,
                            self.config_bool('exKeyUsageCritical'),
                            _ext.extended_key_usage(oids))

    def value(self, name, ctx):
        ext = _base.get_extension(ctx, constants.OID_EXTENDED_KEY_USAGE)
        if ext is None:
            return None
        if name == 'exKeyUsageCritical':
            return 'true' if ext.critical else 'false'
        return ','.join(_ext.decode_oid_sequence(ext.value))


class BasicConstraintsExtDefault(PolicyDefault):
    """``basicConstraintsExtDefaultImpl``: cA and pathLenConstraint
    (empty ``basicConstraintsPathLen`` = -2, negative values omit it)."""

    class_id = 'basicConstraintsExtDefaultImpl'
    java_class = 'BasicConstraintsExtDefault'
    PARAMS = (
        ('basicConstraintsCritical', descriptor(SYNTAX_BOOLEAN, 'false',
                                                'CMS_PROFILE_CRITICAL')),
        ('basicConstraintsIsCA', descriptor(SYNTAX_BOOLEAN, 'true',
                                            'CMS_PROFILE_IS_CA')),
        ('basicConstraintsPathLen', descriptor(SYNTAX_INTEGER, '-1',
                                               'CMS_PROFILE_PATH_LEN')),
    )
    VALUES = PARAMS

    def _setup(self):
        self.check_int('basicConstraintsPathLen')

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_BASIC_CONSTRAINTS_EXT',
                              self.config('basicConstraintsCritical'),
                              self.config('basicConstraintsIsCA'),
                              self.config('basicConstraintsPathLen'))

    def populate(self, ctx):
        path_len = -2
        text = self.config('basicConstraintsPathLen')
        if text != '':
            path_len = self.config_int('basicConstraintsPathLen')
        _base.add_extension(
            ctx, constants.OID_BASIC_CONSTRAINTS,
            self.config_bool('basicConstraintsCritical'),
            _ext.basic_constraints(self.config_bool('basicConstraintsIsCA'),
                                   path_len))

    def value(self, name, ctx):
        ext = _base.get_extension(ctx, constants.OID_BASIC_CONSTRAINTS)
        if ext is None:
            return None
        if name == 'basicConstraintsCritical':
            return 'true' if ext.critical else 'false'
        is_ca, path_len = _ext.decode_basic_constraints(ext.value)
        if name == 'basicConstraintsIsCA':
            return 'true' if is_ca else 'false'
        return str(path_len)


NS_CERT_TYPE_PARAMS = (
    ('nsCertCritical', 'CMS_PROFILE_CRITICAL'),
    ('nsCertSSLClient', 'CMS_PROFILE_SSL_CLIENT'),
    ('nsCertSSLServer', 'CMS_PROFILE_SSL_SERVER'),
    ('nsCertEmail', 'CMS_PROFILE_EMAIL'),
    ('nsCertObjectSigning', 'CMS_PROFILE_OBJECT_SIGNING'),
    ('nsCertSSLCA', 'CMS_PROFILE_SSL_CA'),
    ('nsCertEmailCA', 'CMS_PROFILE_EMAIL_CA'),
    ('nsCertObjectSigningCA', 'CMS_PROFILE_OBJECT_SIGNING_CA'),
)


def ns_cert_type_bits(component):
    """The 8 bits of ``nsCertTypeExtDefaultImpl`` (bit 4 reserved)."""
    flags = [component.config_bool(n) for n, _k in NS_CERT_TYPE_PARAMS[1:]]
    return flags[:4] + [False] + flags[4:]


class NSCertTypeExtDefault(PolicyDefault):
    """``nsCertTypeExtDefaultImpl``: Netscape certificate type."""

    class_id = 'nsCertTypeExtDefaultImpl'
    java_class = 'NSCertTypeExtDefault'
    PARAMS = tuple((name, descriptor(SYNTAX_BOOLEAN, 'false', key))
                   for name, key in NS_CERT_TYPE_PARAMS)
    VALUES = PARAMS
    CRITICAL_VALUE = ('nsCertCritical', constants.OID_NS_CERT_TYPE)

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_NS_CERT_TYPE_EXT', *[
            self.config(name) for name, _key in NS_CERT_TYPE_PARAMS])

    def populate(self, ctx):
        _base.add_extension(ctx, constants.OID_NS_CERT_TYPE,
                            self.config_bool('nsCertCritical'),
                            _ext.ns_cert_type(ns_cert_type_bits(self)))


# ---------------------------------------------------------------------------
# subject / issuer alternative names
# ---------------------------------------------------------------------------

def _san_values(ctx):
    return ctx.pattern_values()


class SubjectAltNameExtDefault(PolicyDefault):
    """``subjectAltNameExtDefaultImpl``: SAN from ``subjAltNameNumGNs``
    patterns (``subjAltExtType_N``/``subjAltExtPattern_N``).

    Names that stay ``$request.req_san_pattern_...`` or are empty are
    skipped; values are substituted in the context of the name type
    (D-CA-7). As in Dogtag 11.9, a ``subjAltExtSource_N=UUID4`` entry
    never yields a name (the type is not mapped for server sources). A
    name that cannot be parsed skips the whole extension (Dogtag catches
    the ``IOException``); a SAN that is not valid for a single name
    (an IP subnet) fails.
    """

    class_id = 'subjectAltNameExtDefaultImpl'
    java_class = 'SubjectAltNameExtDefault'
    MAX = 100
    SAN_REQ_PREFIX = '$request.req_san_pattern_'
    VALUES = (
        ('subjAltNameExtCritical', descriptor(SYNTAX_BOOLEAN, 'false',
                                              'CMS_PROFILE_CRITICAL')),
        ('subjAltNames', descriptor(SYNTAX_STRING_LIST, None,
                                    'CMS_PROFILE_GENERAL_NAMES')),
    )

    def _setup(self):
        for i in range(self._num()):
            self.check_pattern('subjAltExtPattern_%d' % i)
            self.check_pattern('subjAltExtType_%d' % i)

    def _num(self):
        try:
            num = _java.parse_int(self.config('subjAltNameNumGNs'))
        except ValueError:
            num = 1
        if num >= self.MAX:
            num = 1
        return num

    def config_names(self):
        result = ['subjAltNameExtCritical', 'subjAltNameNumGNs']
        for i in range(max(self._num(), 0)):
            result.extend(['subjAltExtType_%d' % i,
                           'subjAltExtPattern_%d' % i,
                           'subjAltExtGNEnable_%d' % i])
        return result

    def config_descriptor(self, name):
        if name == 'subjAltNameExtCritical':
            return descriptor(SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')
        if name.startswith('subjAltExtType_'):
            return descriptor(SYNTAX_CHOICE, 'RFC822Name',
                              'CMS_PROFILE_SUBJECT_ALT_NAME_TYPE',
                              'RFC822Name,DNSName,DirectoryName,'
                              'EDIPartyName,URIName,IPAddress,OIDName,'
                              'OtherName')
        if name.startswith('subjAltExtPattern_'):
            return descriptor(SYNTAX_STRING, None,
                              'CMS_PROFILE_SUBJECT_ALT_NAME_PATTERN')
        if name.startswith('subjAltExtGNEnable_'):
            return descriptor(SYNTAX_BOOLEAN, 'false',
                              'CMS_PROFILE_GN_ENABLE')
        if name.startswith('subjAltNameNumGNs'):
            return descriptor(SYNTAX_INTEGER, '1', 'CMS_PROFILE_NUM_GNS')
        return None

    def text(self):
        records = []
        for i in range(self._num()):
            records.append('Record #%d{Pattern:%s,Pattern Type:%s,'
                           'Enable:%s}' % (
                               i, self.config('subjAltExtPattern_%d' % i),
                               self.config('subjAltExtType_%d' % i),
                               self.config('subjAltExtGNEnable_%d' % i)))
        return _messages.text('CMS_PROFILE_DEF_SUBJECT_ALT_NAME_EXT',
                              self.config('subjAltNameExtCritical'),
                              ''.join(records))

    def _names(self, ctx):
        values = _san_values(ctx)
        result = []
        for i in range(self._num()):
            if self.config('subjAltExtGNEnable_%d' % i) != 'true':
                continue
            pattern_text = self.config('subjAltExtPattern_%d' % i) or ' '
            type_text = self.config('subjAltExtType_%d' % i)
            source = self.config('subjAltExtSource_%d' % i)
            if source:
                if type_text.lower() != 'othername':
                    logger.warning("%s: source is only supported for "
                                   "OtherName", self.policy_id)
                    continue
                if source != 'UUID4':
                    logger.warning("%s: unsupported server-generated "
                                   "type %s", self.policy_id, source[:32])
                    continue
                generated = str(uuid.uuid4())
                ctx.request_ext.set('source', generated)
                # Dogtag 11.9 maps only the value for server sources; the
                # type stays empty and no name is produced
                logger.warning("%s: subjAltExtSource_%d=UUID4 yields no "
                               "name (Dogtag 11.9 behaviour)",
                               self.policy_id, i)
                continue
            name_type = pattern.substitute(type_text, values,
                                           pattern.CONTEXT_TEXT)
            value = generalnames.substitute_value(
                generalnames.java_trim(name_type), pattern_text, values)
            if value == '' or value.startswith(self.SAN_REQ_PREFIX):
                continue
            gn_der = generalnames.parse_general_name(
                '%s:%s' % (name_type, value), strict=False)
            if gn_der is None:
                continue
            if not generalnames.valid_single(gn_der):
                raise PopulateError(
                    "Not valid for Subject Alternative Name: %s:%s"
                    % (name_type, value))
            result.append(gn_der)
        return result

    def populate(self, ctx):
        try:
            names_ = self._names(ctx)
        except generalnames.GeneralNameError as e:
            logger.warning("%s: no SAN extension: %s", self.policy_id, e)
            return
        if not names_:
            return
        _base.add_extension(ctx, constants.OID_SUBJECT_ALT_NAME,
                            self.config_bool('subjAltNameExtCritical'),
                            generalnames.encode_general_names(names_))

    def value(self, name, ctx):
        if name != 'subjAltNameExtCritical':
            return None
        ext = _base.get_extension(ctx, constants.OID_SUBJECT_ALT_NAME)
        if ext is None:
            return None
        return 'true' if ext.critical else 'false'


class IssuerAltNameExtDefault(PolicyDefault):
    """``issuerAltNameExtDefaultImpl``: one name ``issuerAltExtType`` /
    ``issuerAltExtPattern`` (an empty pattern gives an empty extension)."""

    class_id = 'issuerAltNameExtDefaultImpl'
    java_class = 'IssuerAltNameExtDefault'
    VALUES = (
        ('issuerAltNameExtCritical', descriptor(
            SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')),
        ('issuerAltNames', descriptor(
            SYNTAX_STRING_LIST, None, 'CMS_PROFILE_GENERAL_NAMES')),
    )
    CRITICAL_VALUE = ('issuerAltNameExtCritical',
                      constants.OID_ISSUER_ALT_NAME)
    PARAMS = (
        ('issuerAltNameExtCritical', descriptor(SYNTAX_BOOLEAN, 'false',
                                                'CMS_PROFILE_CRITICAL')),
        ('issuerAltExtType', descriptor(
            SYNTAX_CHOICE, 'RFC822Name', 'CMS_PROFILE_ISSUER_ALT_NAME_TYPE',
            _GN_TYPES_CHOICE)),
        ('issuerAltExtPattern', descriptor(
            SYNTAX_STRING, None, 'CMS_PROFILE_ISSUER_ALT_NAME_PATTERN')),
    )

    def _setup(self):
        self.check_pattern('issuerAltExtPattern')

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_ISSUER_ALT_NAME_EXT',
                              self.config('issuerAltNameExtCritical'),
                              self.config('issuerAltExtPattern'),
                              self.config('issuerAltExtType'))

    def populate(self, ctx):
        names_ = []
        pattern_text = self.config('issuerAltExtPattern')
        if pattern_text != '':
            name_type = self.config('issuerAltExtType')
            value = generalnames.substitute_value(
                generalnames.java_trim(name_type), pattern_text,
                ctx.pattern_values())
            try:
                gn_der = generalnames.parse_general_name(
                    '%s:%s' % (name_type, value), strict=False)
            except generalnames.GeneralNameError as e:
                # populate catches the IOException and adds a null ext
                raise errors.ProfileError(
                    "addExtension: extension '%s' is null (%s)"
                    % (constants.OID_ISSUER_ALT_NAME, e))
            if gn_der is not None:
                if not generalnames.valid_single(gn_der):
                    raise PopulateError(
                        "Not valid for Issuer Alternative Name: %s:%s"
                        % (name_type, value))
                names_.append(gn_der)
        _base.add_extension(ctx, constants.OID_ISSUER_ALT_NAME,
                            self.config_bool('issuerAltNameExtCritical'),
                            generalnames.encode_general_names(names_))


class UserExtensionDefault(PolicyDefault):
    """``userExtensionDefaultImpl``: copy the CSR extension ``userExtOID``
    verbatim (criticality included), replacing any earlier one."""

    class_id = 'userExtensionDefaultImpl'
    java_class = 'UserExtensionDefault'
    VALUES = (
        ('userExtOID', descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_OID',
                               CONSTRAINT_READONLY)),
    )
    PARAMS = (('userExtOID', descriptor(SYNTAX_STRING, 'Comment Here...',
                                        'CMS_PROFILE_OID')),)

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_USER_EXT',
                              self.config('userExtOID'))

    def populate(self, ctx):
        oid = self.config('userExtOID')
        for ext in _request_extensions(ctx):
            ext_oid, critical, value = _ext.parse_extension_der(ext)
            if ext_oid == oid:
                _base.delete_extension(ctx, oid)
                _base.add_extension(ctx, oid, critical, value)
                return
        logger.debug("%s: no user supplied extension %s", self.policy_id,
                     oid)


class CommonNameToSANDefault(PolicyDefault):
    """``commonNameToSANDefaultImpl``: append the last subject CN as
    dNSName when it looks like a DNS name and is not already present."""

    class_id = 'commonNameToSANDefaultImpl'
    java_class = 'CommonNameToSANDefault'

    def text(self):
        return ('This default add the Subject DN Common Name to the Subject '
                'Alternative Name extension, if it looks like a DNS name.')

    def populate(self, ctx):
        if not ctx.certinfo.subject:
            return
        try:
            cns = names.common_names(ctx.certinfo.subject)
        except errors.CAValueError as e:
            logger.error("%s: failed to decode CN: %s", self.policy_id, e)
            return
        if not cns:
            return
        cn = cns[-1]
        if not generalnames.is_valid_dns_name(cn):
            return
        new_name = der.encode_tlv(generalnames.TAG_DNS_NAME,
                                  cn.encode('ascii'))
        san = _base.get_extension(ctx, constants.OID_SUBJECT_ALT_NAME)
        if san is None:
            _base.add_extension(ctx, constants.OID_SUBJECT_ALT_NAME, False,
                                generalnames.encode_general_names(
                                    [new_name]))
            return
        try:
            existing = generalnames.split_general_names(san.value)
        except errors.ASN1Error as e:
            raise PopulateError("Invalid SubjectAltName extension: %s" % e)
        for gn_der in existing:
            dns = generalnames.dns_name_value(gn_der)
            if dns is not None and dns.lower() == cn.lower():
                return
        _base.update_extension_in_place(
            ctx, constants.OID_SUBJECT_ALT_NAME,
            generalnames.encode_general_names(existing + [new_name]))


class SANToCNDefault(PolicyDefault):
    """``sanToCNDefaultImpl``: without a subject CN, the subject becomes
    ``CN=<first dNSName of the SAN>`` (value escaped, D-CA-7)."""

    class_id = 'sanToCNDefaultImpl'
    java_class = 'SANToCNDefault'

    def text(self):
        return ('This default constructs a Subject DN from the first DNS '
                'name in Subject Alternative Name extension.')

    def populate(self, ctx):
        subject = ctx.certinfo.subject
        if subject:
            try:
                if names.common_names(subject):
                    return
            except errors.CAValueError as e:
                raise PopulateError(
                    "SANtoCNDefault: Unable to get CN from subject DN: %s"
                    % e)
        san = _base.get_extension(ctx, constants.OID_SUBJECT_ALT_NAME)
        if san is None:
            raise PopulateError("SANtoCNDefault: Unable to find SAN "
                                "extension")
        dns = None
        try:
            for gn_der in generalnames.split_general_names(san.value):
                dns = generalnames.dns_name_value(gn_der)
                if dns is not None:
                    break
        except errors.ASN1Error as e:
            raise PopulateError("SANtoCNDefault: Unable to find DNS name in "
                                "SAN extension: %s" % e)
        if dns is None:
            raise PopulateError("SANtoCNDefault: Unable to find DNS name in "
                                "SAN extension")
        text = 'CN=' + pattern.escape_value(dns, pattern.CONTEXT_DN)
        try:
            ctx.certinfo.subject = names.name_from_dogtag_string(text)
        except errors.CAValueError as e:
            raise PopulateError("SANtoCNDefault: Unable to set Subject DN: "
                                "%s" % e)


# ---------------------------------------------------------------------------
# information access, CRL distribution points
# ---------------------------------------------------------------------------

class _AccessDefault(PolicyDefault):
    """Shared code of the AIA and SIA defaults."""

    OID = None
    PREFIX = None
    TEXT_MESSAGE = None
    MAX_COMPARE = None    # 'gt' (AIA) or 'ge' (SIA)

    def _num(self):
        try:
            num = _java.parse_int(self.config('%sNumADs' % self.PREFIX))
        except ValueError:
            num = 1
        limit_hit = num > 100 if self.MAX_COMPARE == 'gt' else num >= 100
        if limit_hit:
            num = 1
        return num

    def config_names(self):
        prefix = self.PREFIX
        result = ['%sCritical' % prefix, '%sNumADs' % prefix]
        for i in range(max(self._num(), 0)):
            result.extend(['%sADMethod_%d' % (prefix, i),
                           '%sADLocationType_%d' % (prefix, i),
                           '%sADLocation_%d' % (prefix, i),
                           '%sADEnable_%d' % (prefix, i)])
        return result

    def config_descriptor(self, name):
        prefix = self.PREFIX
        if name == '%sCritical' % prefix:
            return descriptor(SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')
        if name.startswith('%sADMethod_' % prefix):
            return descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_AD_METHOD')
        if name.startswith('%sADLocationType_' % prefix):
            return descriptor(SYNTAX_CHOICE, 'URIName',
                              'CMS_PROFILE_AD_LOCATIONTYPE',
                              _GN_TYPES_CHOICE)
        if name.startswith('%sADLocation_' % prefix):
            return descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_AD_LOCATION')
        if name.startswith('%sADEnable_' % prefix):
            return descriptor(SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_AD_ENABLE')
        if name.startswith('%sNumADs' % prefix):
            return descriptor(SYNTAX_INTEGER, '1', 'CMS_PROFILE_NUM_ADS')
        return None

    def text(self):
        prefix = self.PREFIX
        records = []
        for i in range(self._num()):
            records.append('Record #%d{Method:%s,Location Type:%s,'
                           'Location:%s,Enable:%s}' % (
                               i, self.config('%sADMethod_%d' % (prefix, i)),
                               self.config('%sADLocationType_%d'
                                           % (prefix, i)),
                               self.config('%sADLocation_%d' % (prefix, i)),
                               self.config('%sADEnable_%d' % (prefix, i))))
        return _messages.text(self.TEXT_MESSAGE,
                              self.config('%sCritical' % prefix),
                              ''.join(records))

    def _default_location(self, ctx):
        raise errors.CAValueError("abstract")

    def _descriptions(self, ctx):
        """``createExtension``: an error stops at the failing record."""
        prefix = self.PREFIX
        result = []
        for i in range(self._num()):
            if self.config('%sADEnable_%d' % (prefix, i)) != 'true':
                continue
            method = self.config('%sADMethod_%d' % (prefix, i))
            location_type = self.config('%sADLocationType_%d'
                                        % (prefix, i)) or 'URIName'
            location = self.config('%sADLocation_%d' % (prefix, i))
            if location == '' and method == constants.OID_AD_OCSP:
                location = self._default_location(ctx)
            try:
                gn_der = generalnames.parse_general_name(
                    '%s:%s' % (location_type, location), strict=False)
            except generalnames.GeneralNameError as e:
                logger.warning("%s: createExtension %s", self.policy_id, e)
                break
            if gn_der is None:
                continue
            if not generalnames.is_valid_oid(method):
                logger.warning("%s: createExtension invalid method %r",
                               self.policy_id, method[:64])
                break
            result.append(_ext.access_description(method, gn_der))
        return result

    def populate(self, ctx):
        _base.add_extension(ctx, self.OID,
                            self.config_bool('%sCritical' % self.PREFIX),
                            _ext.info_access(self._descriptions(ctx)))


class AuthInfoAccessExtDefault(_AccessDefault):
    """``authInfoAccessExtDefaultImpl``: AIA; an empty OCSP location uses
    ``[ca] default_ocsp_uri`` (``ca.defaultOcspUri``)."""

    class_id = 'authInfoAccessExtDefaultImpl'
    java_class = 'AuthInfoAccessExtDefault'
    OID = constants.OID_AUTHORITY_INFO_ACCESS
    PREFIX = 'authInfoAccess'
    TEXT_MESSAGE = 'CMS_PROFILE_DEF_AIA_TEXT'
    MAX_COMPARE = 'gt'
    VALUES = (
        ('authInfoAccessCritical', descriptor(SYNTAX_BOOLEAN, 'false',
                                              'CMS_PROFILE_CRITICAL')),
        ('authInfoAccessGeneralNames', descriptor(
            SYNTAX_STRING_LIST, None, 'CMS_PROFILE_GENERAL_NAMES')),
    )

    def _default_location(self, ctx):
        return ctx.config.ocsp_url

    def value(self, name, ctx):
        ext = _base.get_extension(ctx, self.OID)
        if ext is None:
            return None
        if name == 'authInfoAccessCritical':
            return 'true' if ext.critical else 'false'
        records = []
        descriptions = der.split_sequence(ext.value)
        for i in range(self._num()):
            if i < len(descriptions):
                method, gn_der = der.split_sequence(descriptions[i])
                tag = generalnames.name_tag(gn_der)
                gn_type = generalnames.TYPE_BY_TAG.get(tag, 'OtherName')
                if tag in (generalnames.TAG_URI_NAME,
                           generalnames.TAG_DNS_NAME,
                           generalnames.TAG_RFC822_NAME):
                    location = der.read_single(gn_der).content(
                        gn_der).decode('ascii', 'replace')
                else:
                    location = gn_der.hex()
                records.append((('Method', der.read_oid(method)),
                                ('Location Type', gn_type),
                                ('Location', location),
                                ('Enable', 'true')))
            else:
                records.append((('Method', ''), ('Location Type', ''),
                                ('Location', ''), ('Enable', 'false')))
        return _base.build_records(records)


class SubjectInfoAccessExtDefault(_AccessDefault):
    """``subjectInfoAccessExtDefaultImpl``: SIA; an empty OCSP location
    becomes ``http://<host>:8080/ocsp`` as on Dogtag 11.9."""

    class_id = 'subjectInfoAccessExtDefaultImpl'
    java_class = 'SubjectInfoAccessExtDefault'
    VALUES = (
        ('subjInfoAccessCritical', descriptor(
            SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')),
        ('subjInfoAccessGeneralNames', descriptor(
            SYNTAX_STRING_LIST, None, 'CMS_PROFILE_GENERAL_NAMES')),
    )
    OID = constants.OID_SUBJECT_INFO_ACCESS
    PREFIX = 'subjInfoAccess'
    TEXT_MESSAGE = 'CMS_PROFILE_DEF_SIA_TEXT'
    MAX_COMPARE = 'ge'

    def _default_location(self, ctx):
        return 'http://%s:8080/ocsp' % ctx.config.general.host


def _crl_reasons(policy, text):
    """``addReasons``: names separated by ``, \\t``; one byte mask."""
    mask = 0
    for token in text.replace('\t', ' ').replace(',', ' ').split(' '):
        if not token:
            continue
        bit = _ext.CRL_REASON_MASKS.get(token)
        if bit is None:
            raise errors.ProfileError(_messages.text(
                'CMS_INVALID_PROPERTY', token))
        mask |= bit
    return mask


class _CRLPointsBase(PolicyDefault):
    """Shared code of the CRL DP and freshest CRL defaults."""

    OID = None
    PREFIX = None
    NUM_KEY = None
    HAS_REASONS = True
    TEXT_MESSAGE = None

    def _num(self):
        try:
            num = _java.parse_int(self.config(self.NUM_KEY))
        except ValueError:
            num = 1
        if num >= 100:
            num = 1
        return num

    def _key(self, what, i):
        return '%s%s_%d' % (self.PREFIX, what, i)

    def config_names(self):
        result = [self._critical_key(), self.NUM_KEY]
        for i in range(max(self._num(), 0)):
            whats = ['PointType', 'PointName']
            if self.HAS_REASONS:
                whats.append('Reasons')
            whats.extend(['IssuerType', 'IssuerName', 'Enable'])
            result.extend(self._key(w, i) for w in whats)
        return result

    def _critical_key(self):
        raise errors.CAValueError("abstract")

    def config_descriptor(self, name):
        if name == self._critical_key():
            return descriptor(SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')
        if name == self.NUM_KEY:
            return descriptor(SYNTAX_INTEGER, '1',
                              'CMS_PROFILE_NUM_DIST_POINTS')
        for what, key, default in (
                ('PointType_', 'CMS_PROFILE_POINT_TYPE', None),
                ('PointName_', 'CMS_PROFILE_POINT_NAME', None),
                ('Reasons_', 'CMS_PROFILE_REASONS', None),
                ('IssuerType_', 'CMS_PROFILE_ISSUER_TYPE', None),
                ('IssuerName_', 'CMS_PROFILE_ISSUER_NAME', None)):
            if name.startswith(self.PREFIX + what):
                return descriptor(SYNTAX_STRING, default, key)
        if name.startswith(self.PREFIX + 'Enable_'):
            return descriptor(SYNTAX_BOOLEAN, None, 'CMS_PROFILE_ENABLE')
        return None

    def text(self):
        records = []
        for i in range(self._num()):
            parts = ['Point Type:%s' % self.config(self._key('PointType',
                                                             i)),
                     'Point Name:%s' % self.config(self._key('PointName',
                                                             i))]
            if self.HAS_REASONS:
                parts.append('Reasons:%s' % self.config(self._key('Reasons',
                                                                  i)))
            parts.extend([
                'Issuer Type:%s' % self.config(self._key('IssuerType', i)),
                'Issuer Name:%s' % self.config(self._key('IssuerName', i)),
                'Enable:%s' % self.config(self._key('Enable', i))])
            records.append('Record #%d{%s}' % (i, ','.join(parts)))
        return _messages.text(self.TEXT_MESSAGE,
                              self.config(self._critical_key()),
                              ''.join(records))

    def _point(self, i):
        """One DistributionPoint; :class:`ProfileError` on bad input."""
        full_name = None
        relative = None
        crl_issuer = None
        reasons = None
        point_type = self.config(self._key('PointType', i))
        point_name = self.config(self._key('PointName', i))
        if point_name:
            if self.HAS_REASONS and point_type == 'RelativeToIssuer':
                relative = _relative_name(point_name)
            elif generalnames.is_general_name_type(point_type):
                try:
                    gn_der = generalnames.parse_general_name_typed(
                        point_type, point_name, strict=False)
                except generalnames.GeneralNameError as e:
                    raise errors.ProfileError(_messages.text(
                        'CMS_INVALID_PROPERTY', point_type)) from e
                if gn_der is None:
                    raise errors.ProfileError(_messages.text(
                        'CMS_INVALID_PROPERTY', point_type))
                full_name = [gn_der]
            else:
                raise errors.ProfileError(_messages.text(
                    'CMS_INVALID_PROPERTY', point_type))
        issuer_type = self.config(self._key('IssuerType', i))
        issuer_name = self.config(self._key('IssuerName', i))
        if issuer_name:
            if not generalnames.is_general_name_type(issuer_type):
                raise errors.ProfileError(_messages.text(
                    'CMS_INVALID_PROPERTY', issuer_type))
            try:
                gn_der = generalnames.parse_general_name_typed(
                    issuer_type, issuer_name, strict=False)
            except generalnames.GeneralNameError as e:
                # addIssuer only logs the IOException
                logger.warning("%s: addIssuer %s", self.policy_id, e)
            else:
                if gn_der is None:
                    # a null name fails when the point is encoded
                    raise errors.ProfileError(_messages.text(
                        'CMS_INVALID_PROPERTY', issuer_type))
                crl_issuer = [gn_der]
        if self.HAS_REASONS:
            text = self.config(self._key('Reasons', i))
            if text:
                mask = _crl_reasons(self, text)
                if mask:
                    reasons = mask
        return _ext.distribution_point(full_name, relative, reasons,
                                       crl_issuer)


def _relative_name(text):
    """``new RDN(text)``: one RDN in the Dogtag DN string syntax."""
    try:
        name = names.name_from_dogtag_string(text)
        rdns = der.split_sequence(name)
    except (errors.CAValueError, errors.ASN1Error) as e:
        raise errors.ProfileError("Invalid RDN %s: %s" % (text[:64], e))
    if len(rdns) != 1:
        raise errors.ProfileError("Invalid RDN %s" % text[:64])
    return rdns[0]


class CRLDistributionPointsExtDefault(_CRLPointsBase):
    """``crlDistributionPointsExtDefaultImpl``.

    As in Dogtag 11.9 the extension exists only if point 0 is enabled; an
    error drops the points from the failing one on.
    """

    class_id = 'crlDistributionPointsExtDefaultImpl'
    java_class = 'CRLDistributionPointsExtDefault'
    VALUES = (
        ('crlDistPointsCritical', descriptor(
            SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')),
        ('crlDistPointsValue', descriptor(
            SYNTAX_STRING_LIST, None, 'CMS_PROFILE_CRL_DISTRIBUTION_POINTS')),
    )
    CRITICAL_VALUE = ('crlDistPointsCritical',
                      constants.OID_CRL_DISTRIBUTION_POINTS)
    OID = constants.OID_CRL_DISTRIBUTION_POINTS
    PREFIX = 'crlDistPoints'
    NUM_KEY = 'crlDistPointsNum'
    TEXT_MESSAGE = 'CMS_PROFILE_DEF_CRL_DIST_POINTS_EXT'

    def _critical_key(self):
        return 'crlDistPointsCritical'

    def populate(self, ctx):
        points = None
        for i in range(self._num()):
            if self.config(self._key('Enable', i)) != 'true':
                continue
            try:
                point = self._point(i)
            except errors.ProfileError as e:
                logger.warning("%s: createExtension %s", self.policy_id, e)
                break
            if i == 0:
                points = [point]
            elif points is None:
                # ext.addPoint on a null extension: NullPointerException
                # caught by createExtension, no extension
                logger.warning("%s: CRL distribution point 0 is disabled",
                               self.policy_id)
                break
            else:
                points.append(point)
        if points is None:
            return
        _base.add_extension(ctx, self.OID,
                            self.config_bool(self._critical_key()),
                            _ext.crl_distribution_points(points))


class FreshestCRLExtDefault(_CRLPointsBase):
    """``freshestCRLExtDefaultImpl``: FreshestCRL (always added)."""

    class_id = 'freshestCRLExtDefaultImpl'
    java_class = 'FreshestCRLExtDefault'
    VALUES = (
        ('freshestCRLCritical', descriptor(
            SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')),
        ('freshestCRLPointsValue', descriptor(
            SYNTAX_STRING_LIST, None, 'CMS_PROFILE_CRL_DISTRIBUTION_POINTS')),
    )
    CRITICAL_VALUE = ('freshestCRLCritical', constants.OID_FRESHEST_CRL)
    OID = constants.OID_FRESHEST_CRL
    PREFIX = 'freshestCRLPoint'
    NUM_KEY = 'freshestCRLPointNum'
    HAS_REASONS = False
    TEXT_MESSAGE = 'CMS_PROFILE_DEF_FRESHEST_CRL_EXT'

    def _critical_key(self):
        return 'freshestCRLCritical'

    def populate(self, ctx):
        points = []
        for i in range(self._num()):
            if self.config(self._key('Enable', i)) != 'true':
                continue
            try:
                points.append(self._point(i))
            except errors.ProfileError as e:
                logger.warning("%s: createExtension %s", self.policy_id, e)
                break
        _base.add_extension(ctx, self.OID,
                            self.config_bool(self._critical_key()),
                            _ext.crl_distribution_points(points))


# ---------------------------------------------------------------------------
# certificate policies, policy constraints/mappings, name constraints
# ---------------------------------------------------------------------------

class CertificatePoliciesExtDefault(PolicyDefault):
    """``certificatePoliciesExtDefaultImpl``.

    ``PoliciesExt.num`` (default 5) policies; qualifiers are read only up
    to ``PoliciesExt.certPolicy<i>.PolicyQualifiers.num`` (default 0, so
    a configured CPS URI without it is not encoded, as observed on the
    oracle). Missing ``enable``/``policyId`` keys fail like Dogtag.
    """

    class_id = 'certificatePoliciesExtDefaultImpl'
    java_class = 'CertificatePoliciesExtDefault'
    VALUES = (
        ('Critical', descriptor(
            SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')),
        ('policyQualifiers', descriptor(
            SYNTAX_STRING_LIST, None, 'CMS_PROFILE_POLICY_QUALIFIERS')),
    )
    CRITICAL_VALUE = ('Critical', constants.OID_CERTIFICATE_POLICIES)

    def _num(self, key, default):
        try:
            return _java.parse_int(self.config(key, None) or '')
        except ValueError:
            return default

    def config_names(self):
        result = ['Critical', 'PoliciesExt.num']
        qualifiers = self._num('PolicyQualifiers.num', 1)
        for i in range(max(self._num('PoliciesExt.num', 5), 0)):
            prefix = 'PoliciesExt.certPolicy%d.' % i
            result.extend([prefix + 'policyId', prefix + 'enable'])
            for j in range(max(qualifiers, 0)):
                qprefix = '%sPolicyQualifiers%d.' % (prefix, j)
                result.extend([
                    qprefix + 'CPSURI.enable', qprefix + 'usernotice.enable',
                    qprefix + 'CPSURI.value',
                    qprefix + 'usernotice.noticeReference.organization',
                    qprefix + 'usernotice.noticeReference.noticeNumbers',
                    qprefix + 'usernotice.explicitText.value'])
        return result

    def config_descriptor(self, name):
        if name == 'Critical':
            return descriptor(SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')
        if name == 'PoliciesExt.num':
            return descriptor(SYNTAX_INTEGER, '5', 'CMS_PROFILE_NUM_POLICIES')
        if name.endswith('.policyId'):
            return descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_POLICY_ID')
        if name.endswith('.enable'):
            return descriptor(SYNTAX_BOOLEAN, 'false',
                              'CMS_PROFILE_CERTIFICATE_POLICY_ENABLE')
        if name.endswith('.CPSURI.value'):
            return descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_POLICY_CPSURI')
        if name.endswith('.organization'):
            return descriptor(SYNTAX_STRING, None,
                              'CMS_PROFILE_POLICY_USERNOTICE_REF_ORG')
        if name.endswith('.noticeNumbers'):
            return descriptor(SYNTAX_STRING, None,
                              'CMS_PROFILE_POLICY_USERNOTICE_REF_NUMBERS')
        if name.endswith('.explicitText.value'):
            return descriptor(SYNTAX_STRING, None,
                              'CMS_PROFILE_POLICY_USERNOTICE_EXPLICIT_TEXT')
        return None

    def text(self):
        num = self._num('PoliciesExt.num', 5)
        qualifiers = self._num('PolicyQualifiers.num', 1)
        out = ['{PoliciesExt.num:%d,' % num]
        for i in range(num):
            prefix = 'PoliciesExt.certPolicy%d.' % i
            out.append('{Enable:%s,Policy Id:%s,PolicyQualifiers.num:%s,' % (
                self.config(prefix + 'enable'),
                self.config(prefix + 'policyId'),
                self.config(prefix + 'PolicyQualifiers.num')))
            for j in range(qualifiers):
                q = '%sPolicyQualifiers%d.' % (prefix, j)
                out.append(
                    '{CPSuri Enable:%s,UserNotice Enable:%s,'
                    'UserNoticeReference Organization:%s,'
                    'UserNoticeReference Numbers:%s,'
                    'UserNoticeReference Explicit Text:%s,CPS uri:%s}' % (
                        self.config(q + 'CPSURI.enable'),
                        self.config(q + 'usernotice.enable'),
                        self.config(q + 'usernotice.noticeReference.'
                                        'organization'),
                        self.config(q + 'usernotice.noticeReference.'
                                        'noticeNumbers'),
                        self.config(q + 'usernotice.explicitText.value'),
                        self.config(q + 'CPSURI.value')))
            out.append('}')
        out.append('}')
        return _messages.text('CMS_PROFILE_DEF_CERTIFICATE_POLICIES_EXT',
                              self.config('Critical'), ''.join(out))

    def _required(self, key):
        value = self.params.get(key)
        if value is None:
            raise errors.ProfileError(
                "Unable to create CertificatePoliciesExtension: "
                "Property %s not found" % key)
        return value

    def _user_notice(self, prefix):
        organization = self._required(
            prefix + 'usernotice.noticeReference.organization')
        numbers_text = self._required(
            prefix + 'usernotice.noticeReference.noticeNumbers')
        explicit = self._required(prefix + 'usernotice.explicitText.value')
        if not organization and not numbers_text and not explicit:
            return None
        numbers = None
        if numbers_text:
            numbers = []
            for token in numbers_text.split(';'):
                token = generalnames.java_trim(token)
                if not token:
                    continue
                try:
                    numbers.append(_java.parse_int(token))
                except ValueError:
                    raise errors.ProfileError(
                        "Unable to create CertificatePoliciesExtension: "
                        "Wrong notice numbers")
        organization = organization or None
        explicit = explicit or None
        if organization is None and explicit is None:
            return None
        return _ext.user_notice_qualifier(organization, numbers, explicit)

    def populate(self, ctx):
        infos = []
        for i in range(self._num('PoliciesExt.num', 5)):
            prefix = 'PoliciesExt.certPolicy%d.' % i
            if self._required(prefix + 'enable') != 'true':
                continue
            policy_id = self._required(prefix + 'policyId')
            if not policy_id:
                raise errors.ProfileError(_messages.text(
                    'CMS_PROFILE_CERTIFICATE_POLICIES_EMPTY_POLICYID'))
            policy_id = generalnames.java_trim(policy_id)
            if not generalnames.is_valid_oid(policy_id):
                raise errors.ProfileError(_messages.text(
                    'CMS_PROFILE_CERTIFICATE_POLICIES_POLICYID_ERROR',
                    policy_id))
            try:
                count = _java.parse_int(self.config(
                    prefix + 'PolicyQualifiers.num', '0'))
            except ValueError:
                raise errors.ProfileError(
                    "Unable to create CertificatePoliciesExtension: invalid "
                    "%sPolicyQualifiers.num" % prefix)
            qualifiers = []
            for j in range(count):
                q = '%sPolicyQualifiers%d.' % (prefix, j)
                if self.config(q + 'CPSURI.enable', 'false') == 'true':
                    uri = self.config(q + 'CPSURI.value', '')
                    if not uri:
                        raise errors.ProfileError(_messages.text(
                            'CMS_PROFILE_CERTIFICATE_POLICIES_EMPTY_CPSURI'))
                    qualifiers.append(_ext.cps_qualifier(uri))
                    continue
                if self.config(q + 'usernotice.enable', 'false') == 'true':
                    notice = self._user_notice(q)
                    if notice is not None:
                        qualifiers.append(notice)
            infos.append(_ext.policy_information(policy_id, qualifiers))
        _base.add_extension(ctx, constants.OID_CERTIFICATE_POLICIES,
                            self.config_bool('Critical'),
                            _ext.certificate_policies(infos))


class PolicyConstraintsExtDefault(PolicyDefault):
    """``policyConstraintsExtDefaultImpl`` (empty values omit a field)."""

    class_id = 'policyConstraintsExtDefaultImpl'
    java_class = 'PolicyConstraintsExtDefault'
    VALUES = (
        ('policyConstraintsCritical', descriptor(
            SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')),
        ('policyConstraintsReqExplicitPolicy', descriptor(
            SYNTAX_INTEGER, None, 'CMS_PROFILE_REQUIRED_EXPLICIT_POLICY')),
        ('policyConstraintsInhibitPolicyMapping', descriptor(
            SYNTAX_INTEGER, None, 'CMS_PROFILE_INHIBIT_POLICY_MAPPING')),
    )
    CRITICAL_VALUE = ('policyConstraintsCritical',
                      constants.OID_POLICY_CONSTRAINTS)
    PARAMS = (
        ('policyConstraintsCritical', descriptor(SYNTAX_BOOLEAN, 'false',
                                                 'CMS_PROFILE_CRITICAL')),
        ('policyConstraintsReqExplicitPolicy', descriptor(
            SYNTAX_INTEGER, None, 'CMS_PROFILE_REQUIRED_EXPLICIT_POLICY')),
        ('policyConstraintsInhibitPolicyMapping', descriptor(
            SYNTAX_INTEGER, None, 'CMS_PROFILE_INHIBIT_POLICY_MAPPING')),
    )

    def _setup(self):
        self.check_int('policyConstraintsReqExplicitPolicy')
        self.check_int('policyConstraintsInhibitPolicyMapping')

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_POLICY_CONSTRAINTS_EXT',
                              self.config('policyConstraintsCritical'),
                              self.config(
                                  'policyConstraintsReqExplicitPolicy'),
                              self.config(
                                  'policyConstraintsInhibitPolicyMapping'))

    def populate(self, ctx):
        values = []
        for key in ('policyConstraintsReqExplicitPolicy',
                    'policyConstraintsInhibitPolicyMapping'):
            text = self.config(key)
            if text:
                try:
                    values.append(_java.parse_int(text))
                except ValueError:
                    logger.warning("%s: invalid %s", self.policy_id, key)
                    return
            else:
                values.append(-1)
        _base.add_extension(ctx, constants.OID_POLICY_CONSTRAINTS,
                            self.config_bool('policyConstraintsCritical'),
                            _ext.policy_constraints(*values))


class PolicyMappingsExtDefault(PolicyDefault):
    """``policyMappingsExtDefaultImpl``; an enabled mapping with an empty
    policy id drops the extension (Dogtag returns null)."""

    class_id = 'policyMappingsExtDefaultImpl'
    java_class = 'PolicyMappingsExtDefault'
    VALUES = (
        ('policyMappingsCritical', descriptor(
            SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')),
        ('policyMappingsDomains', descriptor(
            SYNTAX_STRING_LIST, None, 'CMS_PROFILE_DOMAINS')),
    )
    CRITICAL_VALUE = ('policyMappingsCritical', constants.OID_POLICY_MAPPINGS)

    def _num(self):
        try:
            return _java.parse_int(self.config('policyMappingsNum'))
        except ValueError:
            return 1

    def config_names(self):
        result = ['policyMappingsCritical', 'policyMappingsNum']
        for i in range(max(self._num(), 0)):
            result.extend(['policyMappingsIssuerDomainPolicy_%d' % i,
                           'policyMappingsSubjectDomainPolicy_%d' % i,
                           'policyMappingsEnable_%d' % i])
        return result

    def config_descriptor(self, name):
        if name == 'policyMappingsCritical':
            return descriptor(SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')
        if name.startswith('policyMappingsIssuerDomainPolicy_'):
            return descriptor(SYNTAX_STRING, None,
                              'CMS_PROFILE_ISSUER_DOMAIN_POLICY')
        if name.startswith('policyMappingsSubjectDomainPolicy_'):
            return descriptor(SYNTAX_STRING, None,
                              'CMS_PROFILE_SUBJECT_DOMAIN_POLICY')
        if name.startswith('policyMappingsEnable_'):
            return descriptor(SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_ENABLE')
        if name.startswith('policyMappingsNum'):
            return descriptor(SYNTAX_INTEGER, '1',
                              'CMS_PROFILE_NUM_POLICY_MAPPINGS')
        return None

    def text(self):
        records = []
        for i in range(self._num()):
            records.append('Record #%d{Issuer Policy Id:%s,Subject Policy '
                           'Id:%s,Enable:%s}' % (
                               i,
                               self.config('policyMappingsIssuerDomainPolicy_'
                                           '%d' % i),
                               self.config('policyMappingsSubjectDomain'
                                           'Policy_%d' % i),
                               self.config('policyMappingsEnable_%d' % i)))
        return _messages.text('CMS_PROFILE_DEF_POLICY_MAPPINGS_EXT',
                              self.config('policyMappingsCritical'),
                              ''.join(records))

    def populate(self, ctx):
        pairs = []
        for i in range(self._num()):
            if self.config('policyMappingsEnable_%d' % i) != 'true':
                continue
            issuer = self.config('policyMappingsIssuerDomainPolicy_%d' % i)
            subject = self.config('policyMappingsSubjectDomainPolicy_%d' % i)
            if not issuer or not subject:
                return
            if not generalnames.is_valid_oid(issuer) or \
                    not generalnames.is_valid_oid(subject):
                logger.warning("%s: invalid policy mapping OID",
                               self.policy_id)
                return
            pairs.append((issuer, subject))
        _base.add_extension(ctx, constants.OID_POLICY_MAPPINGS,
                            self.config_bool('policyMappingsCritical'),
                            _ext.policy_mappings(pairs))


class NameConstraintsExtDefault(PolicyDefault):
    """``nameConstraintsExtDefaultImpl``: permitted/excluded subtrees."""

    class_id = 'nameConstraintsExtDefaultImpl'
    java_class = 'NameConstraintsExtDefault'
    VALUES = (
        ('nameConstraintsCritical', descriptor(
            SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')),
        ('nameConstraintsPermittedSubtreesValue', descriptor(
            SYNTAX_STRING_LIST, None, 'CMS_PROFILE_PERMITTED_SUBTREES')),
        ('nameConstraintsExcludedSubtreesValue', descriptor(
            SYNTAX_STRING_LIST, None, 'CMS_PROFILE_EXCLUDED_SUBTREES')),
    )
    CRITICAL_VALUE = ('nameConstraintsCritical',
                      constants.OID_NAME_CONSTRAINTS)

    def _num(self, key):
        try:
            num = _java.parse_int(self.config(key))
        except ValueError:
            num = 1
        if num >= 100:
            num = 1
        return num

    def config_names(self):
        result = ['nameConstraintsCritical',
                  'nameConstraintsNumPermittedSubtrees']
        for kind in ('Permitted', 'Excluded'):
            if kind == 'Excluded':
                result.append('nameConstraintsNumExcludedSubtrees')
            for i in range(max(self._num(
                    'nameConstraintsNum%sSubtrees' % kind), 0)):
                result.extend('nameConstraints%sSubtree%s_%d' % (kind, w, i)
                              for w in ('MinValue', 'MaxValue', 'NameChoice',
                                        'NameValue', 'Enable'))
        return result

    def config_descriptor(self, name):
        if name == 'nameConstraintsCritical':
            return descriptor(SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')
        for kind, upper in (('Permitted', 'PERMITTED'),
                            ('Excluded', 'EXCLUDED')):
            base = 'nameConstraints%sSubtree' % kind
            for what, key in (('MinValue_', '%s_MIN_VAL'),
                              ('MaxValue_', '%s_MAX_VAL'),
                              ('NameChoice_', '%s_NAME_CHOICE'),
                              ('NameValue_', '%s_NAME_VAL')):
                if name.startswith(base + what):
                    return descriptor(SYNTAX_STRING, None,
                                      'CMS_PROFILE_' + key % upper)
            if name.startswith(base + 'Enable_'):
                return descriptor(SYNTAX_BOOLEAN, 'false',
                                  'CMS_PROFILE_ENABLE')
            if name.startswith('nameConstraintsNum%sSubtrees' % kind):
                return descriptor(SYNTAX_INTEGER, '1',
                                  'CMS_PROFILE_NUM_%s_SUBTREES' % upper)
        return None

    def text(self):
        out = []
        for kind, label in (('Permitted', 'Permitted'),
                            ('Excluded', 'Exluded')):
            base = 'nameConstraints%sSubtree' % kind
            for i in range(self._num('nameConstraintsNum%sSubtrees' % kind)):
                out.append('%s #%d{GeneralNameChoice:%s,GeneralNameValue:%s,'
                           'Min Value:%s,Max Value:%s}' % (
                               label, i,
                               self.config('%sNameChoice_%d' % (base, i)),
                               self.config('%sNameValue_%d' % (base, i)),
                               self.config('%sMinValue_%d' % (base, i)),
                               self.config('%sMaxValue_%d' % (base, i))))
        return _messages.text('CMS_PROFILE_DEF_NAME_CONSTRAINTS_EXT',
                              self.config('nameConstraintsCritical'),
                              ''.join(out))

    def _subtrees(self, kind):
        base = 'nameConstraints%sSubtree' % kind
        subtrees = []
        for i in range(self._num('nameConstraintsNum%sSubtrees' % kind)):
            if self.config('%sEnable_%d' % (base, i)) != 'true':
                continue
            choice = self.config('%sNameChoice_%d' % (base, i))
            value = self.config('%sNameValue_%d' % (base, i))
            try:
                gn_der = generalnames.parse_general_name(
                    '%s:%s' % (choice, value), strict=False)
            except generalnames.GeneralNameError as e:
                logger.warning("%s: %s", self.policy_id, e)
                gn_der = None
            if gn_der is None:
                # createSubtree returns null: the extension cannot be
                # encoded and populate fails
                raise errors.ProfileError(
                    "addExtension: extension '%s' is null"
                    % constants.OID_NAME_CONSTRAINTS)
            if not generalnames.valid_subtree(gn_der):
                raise errors.ProfileError("Not valid for Name Constraints: "
                                          "%s" % value)
            try:
                minimum = _java.parse_int(
                    self.config('%sMinValue_%d' % (base, i)) or '0')
                maximum = _java.parse_int(
                    self.config('%sMaxValue_%d' % (base, i)) or '-1')
            except ValueError:
                raise errors.ProfileError(
                    "addExtension: extension '%s' is null"
                    % constants.OID_NAME_CONSTRAINTS)
            subtrees.append(_ext.general_subtree(gn_der, minimum, maximum))
        return subtrees

    def populate(self, ctx):
        permitted = self._subtrees('Permitted')
        excluded = self._subtrees('Excluded')
        _base.add_extension(ctx, constants.OID_NAME_CONSTRAINTS,
                            self.config_bool('nameConstraintsCritical'),
                            _ext.name_constraints(permitted, excluded))


class InhibitAnyPolicyExtDefault(PolicyDefault):
    """``inhibitAnyPolicyExtDefaultImpl``: ``skipCerts`` INTEGER (an empty
    value makes JSS fail, as on Dogtag 11.9)."""

    class_id = 'inhibitAnyPolicyExtDefaultImpl'
    java_class = 'InhibitAnyPolicyExtDefault'
    VALUES = (
        ('critical', descriptor(
            SYNTAX_BOOLEAN, 'true', 'CMS_PROFILE_CRITICAL')),
        ('skipCerts', descriptor(
            SYNTAX_INTEGER, '0', 'CMS_PROFILE_SKIP_CERTS')),
    )
    CRITICAL_VALUE = ('critical', constants.OID_INHIBIT_ANY_POLICY)
    PARAMS = (
        ('critical', descriptor(SYNTAX_BOOLEAN, 'true',
                                'CMS_PROFILE_CRITICAL')),
        ('skipCerts', descriptor(SYNTAX_INTEGER, '0',
                                 'CMS_PROFILE_SKIP_CERTS')),
    )

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_INHIBIT_ANY_POLICY_EXT',
                              self.config('critical'),
                              'Skip Certs:%s' % self.config('skipCerts'))

    def populate(self, ctx):
        text = self.config('skipCerts')
        if not text:
            raise errors.ProfileError(
                "InhibitAnyPolicyExtension requires skipCerts")
        value = None
        if text.isascii() and text.lstrip('+-').isdigit() and \
                len(text) - len(text.lstrip('+-')) <= 1:
            value = int(text, 10)
        if value is None:
            raise errors.ProfileError(_messages.text(
                'CMS_PROFILE_INHIBIT_ANY_POLICY_WRONG_SKIP_CERTS'))
        _base.add_extension(ctx, constants.OID_INHIBIT_ANY_POLICY,
                            self.config_bool('critical'),
                            _ext.inhibit_any_policy(value))


# ---------------------------------------------------------------------------
# remaining extensions
# ---------------------------------------------------------------------------

class SubjectDirAttributesExtDefault(PolicyDefault):
    """``subjectDirAttributesExtDefaultImpl``.

    A pattern that starts and ends with ``$`` is substituted (escaped,
    D-CA-7); values are split at ``,`` and encoded with the X.500 value
    converter of the attribute (JSS ``X500NameAttrMap``).
    """

    class_id = 'subjectDirAttributesExtDefaultImpl'
    java_class = 'SubjectDirAttributesExtDefault'
    VALUES = (
        ('subjDirAttrCritical', descriptor(
            SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')),
        ('subjDirAttrValue', descriptor(
            SYNTAX_STRING_LIST, None, 'CMS_PROFILE_SUBJDIR_ATTRS')),
    )
    CRITICAL_VALUE = ('subjDirAttrCritical',
                      constants.OID_SUBJECT_DIRECTORY_ATTRIBUTES)

    def _num(self):
        try:
            num = _java.parse_int(self.config('subjDirAttrsNum'))
        except ValueError:
            num = 1
        if num >= 100:
            num = 1
        return num

    def config_names(self):
        result = ['subjDirAttrsCritical', 'subjDirAttrsNum']
        for i in range(max(self._num(), 0)):
            result.extend(['subjDirAttrName_%d' % i,
                           'subjDirAttrPattern_%d' % i,
                           'subjDirAttrEnable_%d' % i])
        return result

    def config_descriptor(self, name):
        if name == 'subjDirAttrsCritical':
            return descriptor(SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')
        if name.startswith('subjDirAttrName_'):
            return descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_NUM_ATTRS')
        if name.startswith('subjDirAttrPattern_'):
            return descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_ATTR_VALUE')
        if name.startswith('subjDirAttrEnable_'):
            return descriptor(SYNTAX_BOOLEAN, None, 'CMS_PROFILE_ENABLE')
        if name.startswith('subjDirAttrsNum'):
            return descriptor(SYNTAX_INTEGER, '1', 'CMS_PROFILE_NUM_ATTRS')
        return None

    def text(self):
        records = []
        for i in range(self._num()):
            records.append('Record #%d{Attribute Name:%s,Attribute Value:%s,'
                           'Enable:%s}' % (
                               i, self.config('subjDirAttrName_%d' % i),
                               self.config('subjDirAttrPattern_%d' % i),
                               self.config('subjDirAttrEnable_%d' % i)))
        return _messages.text('CMS_PROFILE_DEF_SUBJECT_DIR_ATTR_EXT',
                              self.config('subjDirAttrsCritical'),
                              ''.join(records))

    @staticmethod
    def _attribute(name, value):
        """``AttributeConfig``: OID (or X.500 keyword) and values."""
        if not name:
            raise errors.ProfileError(_messages.text(
                'CMS_PROFILE_SUBJDIR_EMPTY_ATTRNAME', name))
        if not value:
            raise errors.ProfileError(_messages.text(
                'CMS_PROFILE_SUBJDIR_EMPTY_ATTRVAL', value))
        value_ders = []
        oid = None
        for token in value.split(','):
            if not token:
                continue
            text = '%s=%s' % (name, names.escape_rdn_value(token))
            try:
                rdn = der.split_sequence(names.name_from_dogtag_string(text))
                ava = der.split_sequence(der.children(rdn[0])[0].raw(rdn[0]))
            except (errors.CAValueError, errors.ASN1Error, IndexError) as e:
                raise errors.ProfileError(
                    "Invalid attribute value for %s: %s" % (name[:64], e))
            oid = der.read_oid(ava[0])
            value_ders.append(ava[1])
        if oid is None:
            raise errors.ProfileError(_messages.text(
                'CMS_PROFILE_SUBJDIR_EMPTY_ATTRVAL', value))
        return _ext.attribute(oid, value_ders)

    def populate(self, ctx):
        attributes = []
        for i in range(self._num()):
            if self.config('subjDirAttrEnable_%d' % i) != 'true':
                continue
            name = self.config('subjDirAttrName_%d' % i)
            value = self.config('subjDirAttrPattern_%d' % i) or ' '
            if value.startswith('$') and value.endswith('$') and \
                    len(value) > 1:
                # the value list is comma separated: a request value must
                # not add values (D-CA-7)
                values = ctx.pattern_values()
                for scope, key in pattern.tokens(value):
                    item = values.get(key.lower())
                    if scope == pattern.SCOPE_REQUEST and \
                            isinstance(item, str) and ',' in item:
                        raise errors.PolicyRejected(
                            "Invalid request value for subject directory "
                            "attribute %s" % name[:64])
                value = _base.map_pattern(ctx, value, pattern.CONTEXT_TEXT)
            attributes.append(self._attribute(name, value))
        if not attributes:
            return
        _base.add_extension(ctx, constants.OID_SUBJECT_DIRECTORY_ATTRIBUTES,
                            self.config_bool('subjDirAttrsCritical'),
                            _ext.subject_directory_attributes(attributes))


class OCSPNoCheckExtDefault(PolicyDefault):
    """``ocspNoCheckExtDefaultImpl``: id-pkix-ocsp-nocheck, NULL value."""

    class_id = 'ocspNoCheckExtDefaultImpl'
    java_class = 'OCSPNoCheckExtDefault'
    VALUES = (
        ('ocspNoCheckCritical', descriptor(
            SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')),
    )
    CRITICAL_VALUE = ('ocspNoCheckCritical', constants.OID_OCSP_NOCHECK)
    PARAMS = (('ocspNoCheckCritical', descriptor(SYNTAX_BOOLEAN, 'false',
                                                 'CMS_PROFILE_CRITICAL')),)

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_OCSP_NO_CHECK_EXT',
                              self.config('ocspNoCheckCritical'))

    def populate(self, ctx):
        _base.add_extension(ctx, constants.OID_OCSP_NOCHECK,
                            self.config_bool('ocspNoCheckCritical'),
                            _ext.ocsp_no_check())


class NSCCommentExtDefault(PolicyDefault):
    """``nscCommentExtDefaultImpl``: Netscape comment (IA5String)."""

    class_id = 'nscCommentExtDefaultImpl'
    java_class = 'NSCCommentExtDefault'
    VALUES = (
        ('nscCommentCritical', descriptor(
            SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')),
        ('nscCommentContent', descriptor(
            SYNTAX_STRING_LIST, None, 'CMS_PROFILE_COMMENT')),
    )
    CRITICAL_VALUE = ('nscCommentCritical', constants.OID_NS_COMMENT)
    PARAMS = (
        ('nscCommentCritical', descriptor(SYNTAX_BOOLEAN, 'false',
                                          'CMS_PROFILE_CRITICAL')),
        ('nscCommentContent', descriptor(SYNTAX_STRING, 'Comment Here...',
                                         'CMS_PROFILE_COMMENT')),
    )

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_NS_COMMENT_EXT',
                              self.config('nscCommentCritical'),
                              self.config('nscCommentContent'))

    def populate(self, ctx):
        comment = self.config('nscCommentContent')
        try:
            value = _ext.ia5_string(comment, 'nscCommentContent')
        except errors.ProfileError:
            # NSCCommentExtension fails: null extension -> NPE in populate
            raise errors.ProfileError("%s: comment is not an IA5String"
                                      % self.policy_id)
        _base.add_extension(ctx, constants.OID_NS_COMMENT,
                            self.config_bool('nscCommentCritical'), value)


class GenericExtDefault(PolicyDefault):
    """``genericExtDefaultImpl``: extension ``genericExtOID`` with the
    hex DER value ``genericExtData`` (``$request.x$`` values must be hex,
    D-CA-7)."""

    class_id = 'genericExtDefaultImpl'
    java_class = 'GenericExtDefault'
    VALUES = (
        ('genericExtCritical', descriptor(
            SYNTAX_BOOLEAN, 'false', 'CMS_PROFILE_CRITICAL')),
        ('genericExtData', descriptor(
            SYNTAX_STRING_LIST, None, 'CMS_PROFILE_EXT_VALUE')),
    )
    PARAMS = (
        ('genericExtCritical', descriptor(SYNTAX_BOOLEAN, 'false',
                                          'CMS_PROFILE_CRITICAL')),
        ('genericExtOID', descriptor(SYNTAX_STRING, 'Comment Here...',
                                     'CMS_PROFILE_OID')),
        ('genericExtData', descriptor(SYNTAX_STRING, 'Comment Here...',
                                      'CMS_PROFILE_EXT_VALUE')),
    )

    def _setup(self):
        self.check_pattern('genericExtData')
        oid = self.params.get('genericExtOID')
        if oid is not None and not generalnames.is_valid_oid(oid):
            raise self.syntax_error("invalid genericExtOID %r" % oid[:64])

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_GENERIC_EXT',
                              self.config('genericExtCritical'),
                              self.config('genericExtOID'),
                              self.config('genericExtData'))

    def populate(self, ctx):
        oid = self.config('genericExtOID')
        data_text = _base.map_pattern(ctx, self.config('genericExtData'),
                                      pattern.CONTEXT_HEX)
        data = None
        if generalnames.is_valid_oid(oid):
            data = generalnames._hex_bytes(data_text)
        if data is None:
            # createExtension fails -> ext.getExtensionId() NPE
            raise errors.ProfileError(
                "%s: invalid generic extension OID or data" % self.policy_id)
        _base.add_extension(ctx, oid, self.config_bool('genericExtCritical'),
                            data)


class AutoAssignDefault(PolicyDefault):
    """``autoAssignDefaultImpl``: request owner = ``assignTo`` pattern."""

    class_id = 'autoAssignDefaultImpl'
    java_class = 'AutoAssignDefault'
    PARAMS = (('assignTo', descriptor(SYNTAX_STRING, 'admin',
                                      'CMS_PROFILE_AUTO_ASSIGN')),)

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_AUTO_ASSIGN',
                              self.config('assignTo'))

    def populate(self, ctx):
        try:
            ctx.request_owner = _base.map_pattern(
                ctx, self.config('assignTo'), pattern.CONTEXT_TEXT)
        except errors.ProfileError as e:
            logger.warning("%s: populate %s", self.policy_id, e)


class AuthzRealmDefault(PolicyDefault):
    """``authzRealmDefaultImpl``: request realm = ``realm`` pattern."""

    class_id = 'authzRealmDefaultImpl'
    java_class = 'AuthzRealmDefault'
    PARAMS = (('realm', descriptor(SYNTAX_STRING, None,
                                   'CMS_PROFILE_AUTHZ_REALM')),)
    VALUES = (('realm', descriptor(SYNTAX_STRING, None,
                                   'CMS_PROFILE_AUTHZ_REALM')),)

    def _setup(self):
        self.check_pattern('realm')

    def text(self):
        return _messages.text('CMS_PROFILE_DEF_AUTHZ_REALM',
                              self.config('realm'))

    def populate(self, ctx):
        ctx.realm = _base.map_pattern(ctx, self.config('realm'),
                                      pattern.CONTEXT_TEXT)

    def value(self, name, ctx):
        return ctx.realm


#: class_id -> PolicyDefault subclass
DEFAULTS = {cls.class_id: cls for cls in (
    NoDefault, ImageDefault, UserKeyDefault, SubjectNameDefault,
    UserSubjectNameDefault, AuthTokenSubjectNameDefault, SigningAlgDefault,
    UserSigningAlgDefault, CertificateVersionDefault, ValidityDefault,
    CAValidityDefault, RandomizedValidityDefault, UserValidityDefault,
    PrivateKeyUsagePeriodExtDefault, AuthorityKeyIdentifierExtDefault,
    SubjectKeyIdentifierExtDefault, KeyUsageExtDefault,
    ExtendedKeyUsageExtDefault, BasicConstraintsExtDefault,
    NSCertTypeExtDefault, SubjectAltNameExtDefault, IssuerAltNameExtDefault,
    UserExtensionDefault, CommonNameToSANDefault, SANToCNDefault,
    AuthInfoAccessExtDefault, SubjectInfoAccessExtDefault,
    CRLDistributionPointsExtDefault, FreshestCRLExtDefault,
    CertificatePoliciesExtDefault, PolicyConstraintsExtDefault,
    PolicyMappingsExtDefault, NameConstraintsExtDefault,
    InhibitAnyPolicyExtDefault, SubjectDirAttributesExtDefault,
    OCSPNoCheckExtDefault, NSCCommentExtDefault, GenericExtDefault,
    AutoAssignDefault, AuthzRealmDefault,
)}
