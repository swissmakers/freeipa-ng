#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Profile constraint plugins (``policyset.*.constraint.class_id``).

Semantics of ``P/ca/src/main/java/com/netscape/cms/profile/constraint/
*.java`` (Dogtag 11.9; ``AN/dogtag-data-and-semantics.md`` 2.6). A
constraint sees the template after every default ran; extensions are
decoded from DER as Dogtag does after re-reading ``req_x509info``.

``validate`` raises :class:`~ipaserver.ca.errors.PolicyRejected` with the
Dogtag message (``ERejectException``: the request is stored rejected) and
:class:`~ipaserver.ca.errors.ProfileError` where Dogtag fails with a
runtime error (bad numeric parameters). ``doc/ng/ca-design.md`` 15.7.
Owner: W1-profile.
"""

import abc
import datetime
import logging
import re

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import constants, errors
from ipaserver.ca.profile import _base, _ext, _java, _messages, defaults
from ipaserver.ca.profile._base import (
    SYNTAX_BOOLEAN, SYNTAX_CHOICE, SYNTAX_INTEGER, SYNTAX_STRING,
    descriptor)
from ipaserver.ca.x509 import algorithms, der, names

logger = logging.getLogger(__name__)

_TRI_STATE = 'true,false,-'

#: ``CryptoUtil.ecOIDs`` (Dogtag 11.9): curve OID -> profile names
EC_CURVE_NAMES = {
    '1.2.840.10045.3.1.7': ('nistp256', 'secp256r1'),
    '1.3.132.0.34': ('nistp384', 'secp384r1'),
    '1.3.132.0.35': ('nistp521', 'secp521r1'),
    '1.3.132.0.1': ('sect163k1', 'nistk163'),
    '1.3.132.0.2': ('sect163r1',),
    '1.3.132.0.15': ('sect163r2', 'nistb163'),
    '1.3.132.0.24': ('sect193r1',),
    '1.3.132.0.25': ('sect193r2',),
    '1.3.132.0.26': ('sect233k1', 'nistk233'),
    '1.3.132.0.27': ('sect233r1', 'nistb233'),
    '1.3.132.0.3': ('sect239k1',),
    '1.3.132.0.16': ('sect283k1', 'nistk283'),
    '1.3.132.0.17': ('sect283r1', 'nistb283'),
    '1.3.132.0.36': ('sect409k1', 'nistk409'),
    '1.3.132.0.37': ('sect409r1', 'nistb409'),
    '1.3.132.0.38': ('sect571k1', 'nistk571'),
    '1.3.132.0.39': ('sect571r1', 'nistb571'),
    '1.3.132.0.9': ('secp160k1',),
    '1.3.132.0.8': ('secp160r1',),
    '1.3.132.0.30': ('secp160r2',),
    '1.3.132.0.31': ('secp192k1',),
    '1.2.840.10045.3.1.1': ('secp192r1', 'nistp192', 'prime192v1'),
    '1.3.132.0.32': ('secp224k1',),
    '1.3.132.0.33': ('secp224r1', 'nistp224'),
    '1.3.132.0.10': ('secp256k1',),
    '1.2.840.10045.3.1.2': ('prime192v2',),
    '1.2.840.10045.3.1.3': ('prime192v3',),
    '1.2.840.10045.3.1.4': ('prime239v1',),
    '1.2.840.10045.3.1.5': ('prime239v2',),
    '1.2.840.10045.3.1.6': ('prime239v3',),
}

_ATTR_CN = '2.5.4.3'
_ATTR_C = '2.5.4.6'
_ATTR_L = '2.5.4.7'
_ATTR_ST = '2.5.4.8'
_ATTR_O = '2.5.4.10'
_ATTR_OU = '2.5.4.11'
_ATTR_EMAIL = constants.OID_EMAIL_ADDRESS
_ATTR_UID = '0.9.2342.19200300.100.1.1'


def _optional(value):
    """``EnrollConstraint.isOptional``: ``""`` or ``"-"``."""
    return value in ('', '-')


class PolicyConstraint(_base.PolicyComponent, metaclass=abc.ABCMeta):
    """Base class of profile constraints."""

    TEXT_KEY = None

    @abc.abstractmethod
    def validate(self, ctx):
        """Check ``ctx.certinfo``.

        :raises PolicyRejected: with the constraint message
        """

    def text(self):
        """Dogtag ``getText`` (English)."""
        if self.TEXT_KEY:
            return _messages.text(self.TEXT_KEY)
        return 'Enroll Constraint'

    def reject(self, key, *args):
        """Raise :class:`PolicyRejected` with a Dogtag message."""
        raise errors.PolicyRejected(_messages.text(key, *args),
                                    policy_id=self.policy_id)


def _extension(ctx, oid):
    return _base.get_extension(ctx, oid)


# ---------------------------------------------------------------------------
# simple constraints
# ---------------------------------------------------------------------------

class NoConstraint(PolicyConstraint):
    """``noConstraintImpl``: always passes."""

    class_id = 'noConstraintImpl'
    java_class = 'NoConstraint'
    TEXT_KEY = 'CMS_PROFILE_CONSTRAINT_NO_CONSTRAINT_TEXT'

    def validate(self, ctx):
        """Accept everything."""


class UserSubjectNameConstraint(PolicyConstraint):
    """``userSubjectNameConstraintImpl``: forces the subject to
    ``req_subject_name`` (a "constraint" that changes the template)."""

    class_id = 'userSubjectNameConstraintImpl'
    java_class = 'UserSubjectNameConstraint'
    TEXT_KEY = 'CMS_PROFILE_CONSTRAINT_USER_SUBJECT_NAME_TEXT'

    def validate(self, ctx):
        subject = ctx.request_ext.get_bytes(defaults.REQ_SUBJECT_NAME)
        if subject is None:
            self.reject('CMS_PROFILE_SUBJECT_NAME_NOT_FOUND')
        ctx.certinfo.subject = subject


# ---------------------------------------------------------------------------
# subject name constraints
# ---------------------------------------------------------------------------

#: ``[(oid, text or None)]`` of a DER Name in DER order
name_attributes = _base.name_attributes


def _first(attributes, oid):
    """``X500Name.findAttribute``: first value in DER order."""
    for attr_oid, text in attributes:
        if attr_oid == oid:
            return text
    return None


class SubjectNameConstraint(PolicyConstraint):
    """``subjectNameConstraintImpl``: the JSS DN string must fully match
    ``pattern`` (Java regex); attribute lengths are bounded
    (``SubjectNameConstraint.java:50-57``)."""

    class_id = 'subjectNameConstraintImpl'
    java_class = 'SubjectNameConstraint'
    PARAMS = (('pattern', descriptor(SYNTAX_STRING, None,
                                     'CMS_PROFILE_SUBJECT_NAME_PATTERN')),)
    LIMITS = (
        (_ATTR_CN, 64, ' Common Name '),
        (_ATTR_C, 3, ' , Country '),
        (_ATTR_OU, 64, ' , Org Unit '),
        (_ATTR_O, 64, ' , Org '),
        (_ATTR_L, 128, ' , Locality '),
        (_ATTR_ST, 128, ' , State '),
        (_ATTR_EMAIL, 255, ' , Email '),
        (_ATTR_UID, 64, ' , UID'),
    )

    def _setup(self):
        try:
            self._regex = _java.compile_java_regex(self.config('pattern'))
        except ValueError as e:
            raise self.syntax_error("unsupported subject name pattern %r: "
                                    "%s" % (self.config('pattern')[:128], e))

    def text(self):
        return _messages.text('CMS_PROFILE_CONSTRAINT_SUBJECT_NAME_TEXT',
                              self.config('pattern'))

    def validate(self, ctx):
        subject = ctx.certinfo.subject
        if subject is None:
            self.reject('CMS_PROFILE_SUBJECT_NAME_NOT_FOUND')
        try:
            text = names.name_to_dogtag_string(subject)
            attributes = name_attributes(subject)
        except (errors.CAValueError, errors.ASN1Error):
            self.reject('CMS_PROFILE_SUBJECT_NAME_NOT_FOUND')
        if not self._regex.fullmatch(text):
            self.reject('CMS_PROFILE_SUBJECT_NAME_NOT_MATCHED', text)
        invalid = ' [ Invalid fields: '
        error = False
        for oid, limit, label in self.LIMITS:
            value = _first(attributes, oid)
            if value is not None and _java.utf16_len(value) > limit:
                error = True
                invalid += label
        if error:
            self.reject('CMS_PROFILE_INVALID_SUBJECT_NAME',
                        text + invalid + ' ] ')


def _tbs_items(cert_der):
    """Raw elements of the TBSCertificate of *cert_der*."""
    tbs = der.split_sequence(cert_der)[0]
    return der.split_sequence(tbs)


def certificate_extensions(cert_der):
    """``[(oid, critical, value)]`` of a DER certificate (TBS order)."""
    for item in _tbs_items(cert_der):
        if der.read_single(item).tag == 0xa3:
            inner = der.read_single(item).content(item)
            return [_ext.parse_extension_der(e)
                    for e in der.split_sequence(inner)]
    return []


def _key_usage_bits(cert_der):
    """``X509CertImpl.getKeyUsage`` of a stored certificate or None."""
    try:
        for oid, _critical, value in certificate_extensions(cert_der):
            if oid == constants.OID_KEY_USAGE:
                return _ext.decode_key_usage(value)
    except (errors.CAError, ValueError):
        return None
    return None


class UniqueSubjectNameConstraint(PolicyConstraint):
    """``uniqueSubjectNameConstraintImpl``: no other usable certificate
    with the same subject string (expired and revoked ones, except on
    hold, are ignored; with ``enableKeyUsageExtensionChecking`` only
    certificates with the same KeyUsage bits count)."""

    class_id = 'uniqueSubjectNameConstraintImpl'
    java_class = 'UniqueSubjectNameConstraint'
    TEXT_KEY = 'CMS_PROFILE_CONSTRAINT_UNIQUE_SUBJECT_NAME_TEXT'
    PARAMS = (('enableKeyUsageExtensionChecking', descriptor(
        SYNTAX_BOOLEAN, 'true',
        'CMS_PROFILE_CONFIG_KEY_USAGE_EXTENSION_CHECKING')),)
    MAX_MATCHES = 10000

    def validate(self, ctx):
        subject = ctx.certinfo.subject
        if subject is None:
            self.reject('CMS_PROFILE_SUBJECT_NAME_NOT_FOUND')
        if ctx.repositories is None:
            raise errors.ProfileError("%s needs the certificate repository"
                                      % self.class_id)
        text = names.name_to_dogtag_string(subject)
        check_ku = self.config_bool('enableKeyUsageExtensionChecking')
        own_ku = None
        ku = _extension(ctx, constants.OID_KEY_USAGE)
        if ku is not None:
            own_ku = _ext.decode_key_usage(ku.value)
        for record in ctx.repositories.certs.find_by_subject(
                text, limit=self.MAX_MATCHES):
            status = record.status
            if status in (constants.CERT_STATUS_EXPIRED,
                          constants.CERT_STATUS_REVOKED_EXPIRED):
                continue
            reason = record.revocation_reason
            if status == constants.CERT_STATUS_REVOKED and \
                    reason is not None and reason != 6:
                continue
            if check_ku and _key_usage_bits(record.certificate) != own_ku:
                continue
            self.reject('CMS_PROFILE_SUBJECT_NAME_NOT_UNIQUE', text)


# ---------------------------------------------------------------------------
# validity
# ---------------------------------------------------------------------------

class ValidityConstraint(PolicyConstraint):
    """``validityConstraintImpl``: ``notAfter`` at most ``range``
    ``rangeUnit`` after ``notBefore``; optional checks against now."""

    class_id = 'validityConstraintImpl'
    java_class = 'ValidityConstraint'
    PARAMS = (
        ('range', descriptor(SYNTAX_INTEGER, '365',
                             'CMS_PROFILE_VALIDITY_RANGE')),
        ('rangeUnit', descriptor(SYNTAX_STRING, 'day',
                                 'CMS_PROFILE_VALIDITY_RANGE_UNIT')),
        ('notBeforeGracePeriod', descriptor(
            SYNTAX_INTEGER, '0',
            'CMS_PROFILE_VALIDITY_NOT_BEFORE_GRACE_PERIOD')),
        ('notBeforeCheck', descriptor(
            SYNTAX_BOOLEAN, 'false',
            'CMS_PROFILE_VALIDITY_CHECK_NOT_BEFORE')),
        ('notAfterCheck', descriptor(SYNTAX_BOOLEAN, 'false',
                                     'CMS_PROFILE_VALIDITY_CHECK_NOT_AFTER')),
    )

    def _setup(self):
        self.check_int('range')
        self.check_int('notBeforeGracePeriod')

    def text(self):
        return _messages.text('CMS_PROFILE_CONSTRAINT_VALIDITY_TEXT',
                              self.config('range'))

    def validate(self, ctx):
        not_before = ctx.certinfo.not_before
        not_after = ctx.certinfo.not_after
        if not_before is None or not_after is None:
            self.reject('CMS_PROFILE_VALIDITY_NOT_FOUND')
        if not_after < not_before:
            self.reject('CMS_PROFILE_NOT_AFTER_BEFORE_NOT_BEFORE')
        length = self.config_int('range', '365')
        unit_text = self.config('rangeUnit', 'day')
        unit = _java.range_unit(unit_text)
        if unit is None:
            self.reject('CMS_PROFILE_VALIDITY_INVALID_RANGE_UNIT', unit_text)
        try:
            limit = _java.calendar_add(not_before, unit, length,
                                       ctx.timezone)
        except OverflowError:
            raise errors.ProfileError("%s: validity range out of bounds"
                                      % self.policy_id)
        if not_after > limit:
            self.reject('CMS_PROFILE_VALIDITY_OUT_OF_RANGE',
                        _java.java_date_string(not_after, ctx.timezone),
                        _java.java_date_string(limit, ctx.timezone))
        grace_text = self.config('notBeforeGracePeriod') or '0'
        try:
            grace = _java.parse_int(grace_text, bits=64)
        except ValueError:
            raise errors.ProfileError("%s: invalid notBeforeGracePeriod"
                                      % self.policy_id)
        now = ctx.now()
        if _java.parse_boolean(self.config('notBeforeCheck') or 'false'):
            if not_before > now + datetime.timedelta(seconds=grace):
                self.reject('CMS_PROFILE_NOT_BEFORE_AFTER_CURRENT')
        if _java.parse_boolean(self.config('notAfterCheck') or 'false'):
            if not_after < now:
                self.reject('CMS_PROFILE_NOT_AFTER_BEFORE_CURRENT')


class CAValidityConstraint(PolicyConstraint):
    """``caValidityConstraintImpl``: validity within the CA's validity."""

    class_id = 'caValidityConstraintImpl'
    java_class = 'CAValidityConstraint'

    def text(self):
        return 'This constraint rejects the validity that is not between ' \
            'the CA certificate notBefore and notAfter'

    def validate(self, ctx):
        not_before = ctx.certinfo.not_before
        not_after = ctx.certinfo.not_after
        if not_before is None or not_after is None:
            self.reject('CMS_PROFILE_VALIDITY_NOT_FOUND')
        authority = ctx.authority
        if authority.not_before is not None and \
                not_before < authority.not_before:
            self.reject('CMS_PROFILE_INVALID_NOT_BEFORE')
        if not_after > authority.not_after:
            self.reject('CMS_PROFILE_INVALID_NOT_AFTER')
        if not_after < not_before:
            self.reject('CMS_PROFILE_NOT_AFTER_BEFORE_NOT_BEFORE')


class RenewGracePeriodConstraint(PolicyConstraint):
    """``renewGracePeriodConstraintImpl``: renewals only inside
    ``renewal.graceBefore``/``renewal.graceAfter`` days around the
    original ``notAfter`` (request key ``origNotAfter``)."""

    class_id = 'renewGracePeriodConstraintImpl'
    java_class = 'RenewGracePeriodConstraint'
    PARAMS = (
        ('renewal.graceBefore', descriptor(SYNTAX_INTEGER, '30',
                                           'CMS_PROFILE_RENEW_GRACE_BEFORE')),
        ('renewal.graceAfter', descriptor(SYNTAX_INTEGER, '30',
                                          'CMS_PROFILE_RENEW_GRACE_AFTER')),
    )

    def _setup(self):
        self.check_int('renewal.graceBefore')
        self.check_int('renewal.graceAfter')

    def text(self):
        return _messages.text(
            'CMS_PROFILE_CONSTRAINT_VALIDITY_TEXT',
            '%s days before and %s days after original cert expiration date'
            % (self.config('renewal.graceBefore'),
               self.config('renewal.graceAfter')))

    def validate(self, ctx):
        orig = ctx.request_ext.get('origNotAfter')
        if not isinstance(orig, str):
            return
        try:
            orig_ms = int(orig, 10)
            before = _java.parse_int(self.config('renewal.graceBefore'))
            after = _java.parse_int(self.config('renewal.graceAfter'))
        except ValueError:
            # new BigInteger("") throws in Dogtag as well
            raise errors.ProfileError(
                "%s: invalid renewal grace period" % self.policy_id)
        diff = orig_ms - ctx.clock.now_ms()
        message = ('%d days before and %d days after original cert '
                   'expiration date' % (before, after))
        if diff >= 0:
            if before > 0 and diff > before * 86400000:
                self.reject('CMS_PROFILE_RENEW_OUTSIDE_GRACE_PERIOD',
                            message)
        elif after > 0 and -diff > after * 86400000:
            self.reject('CMS_PROFILE_RENEW_OUTSIDE_GRACE_PERIOD', message)


# ---------------------------------------------------------------------------
# key and signing algorithm
# ---------------------------------------------------------------------------

def _jss_key_algorithm(spki):
    """``X509Key.getAlgorithmId().getName().toUpperCase()``."""
    oid, _params, _bits = algorithms.spki_key_bits(spki)
    if oid == constants.OID_RSA_ENCRYPTION:
        return 'RSA', oid
    if oid == constants.OID_EC_PUBLIC_KEY:
        return 'EC', oid
    if oid == algorithms.OID_DSA:
        return 'DSA', oid
    if oid in algorithms.ML_DSA_PARAMETERS:
        return algorithms.ML_DSA_PARAMETERS[oid][0].upper(), oid
    return oid.upper(), oid


def _ec_curve_oid(spki):
    _oid, params, _bits = algorithms.spki_key_bits(spki)
    if params is None:
        return None
    try:
        return der.read_oid(params)
    except errors.ASN1Error:
        return None


class KeyConstraint(PolicyConstraint):
    """``keyConstraintImpl``.

    Dogtag 11.9 form ``keyType`` (``-``, ``RSA``, ``EC``, ``MLDSA``) +
    ``keyParameters`` (exact comma separated tokens: RSA modulus sizes,
    EC curve names, ML-DSA parameter sets; with ``keyType=-`` any EC
    curve is accepted). The Dogtag 11.10 form ``allowedKeys.<TYPE>.<p>``
    is accepted on read; mixing both is a ``ProfileSyntaxError``.
    """

    class_id = 'keyConstraintImpl'
    java_class = 'KeyConstraint'
    PARAMS = (
        ('keyType', descriptor(SYNTAX_CHOICE, 'RSA', 'CMS_PROFILE_KEY_TYPE',
                               '-,RSA,EC,MLDSA')),
        ('keyParameters', descriptor(SYNTAX_STRING, '',
                                     'CMS_PROFILE_KEY_PARAMETERS')),
    )
    ALLOWED_PREFIX = 'allowedKeys.'
    ALLOWED_TYPES = ('RSA', 'EC', 'MLDSA', 'MLKEM', 'DSA')

    def _setup(self):
        allowed = {}
        for key, value in self.params.items():
            if not key.startswith(self.ALLOWED_PREFIX):
                continue
            leaf = key[len(self.ALLOWED_PREFIX):]
            parts = leaf.split('.', 1)
            if len(parts) != 2 or not parts[0] or not parts[1]:
                raise self.syntax_error("invalid parameter %s" % key)
            alg = parts[0].upper()
            if alg not in self.ALLOWED_TYPES:
                raise self.syntax_error("invalid key type %s in %s"
                                        % (parts[0], key))
            allowed.setdefault(alg, {})[parts[1]] = value
        if allowed and (self.config('keyType') or
                        self.config('keyParameters')):
            raise self.syntax_error(
                "allowedKeys cannot be mixed with keyType/keyParameters")
        self._allowed = allowed

    @property
    def uses_allowed_keys(self):
        """True for the Dogtag 11.10 ``allowedKeys`` form."""
        return bool(self._allowed)

    def text(self):
        return _messages.text('CMS_PROFILE_CONSTRAINT_KEY_TEXT',
                              self.config('keyType'),
                              self.config('keyParameters'))

    def _allowed_strength(self, tokens, alg, strength):
        """``isAllowedKeyStrengthForAlgorithm`` (Dogtag 11.10)."""
        for token in tokens:
            token = token.strip()
            if token and token.lower() == strength.lower():
                return True
        overrides = self._allowed.get(alg.upper())
        if not overrides:
            return False
        specific = overrides.get(strength)
        if specific is not None and specific.strip().lower() == 'false':
            return False
        if specific is not None and specific.strip().lower() == 'true':
            return True
        everything = overrides.get('ALL')
        return everything is not None and \
            everything.strip().lower() == 'true'

    def validate(self, ctx):
        spki = ctx.certinfo.public_key_info
        if not spki:
            self.reject('CMS_PROFILE_KEY_NOT_FOUND')
        try:
            alg, _oid = _jss_key_algorithm(spki)
        except errors.ASN1Error:
            self.reject('CMS_PROFILE_KEY_NOT_FOUND')
        key_type = self.config('keyType')
        parameters = self.config('keyParameters')
        if not _optional(key_type):
            alg_key = 'MLDSA' if alg.startswith('ML-DSA-') else alg
            if self._allowed and alg.startswith('ML-KEM-'):
                alg_key = 'MLKEM'
            if alg_key != key_type:
                self.reject('CMS_PROFILE_KEY_TYPE_NOT_MATCHED', key_type)
        if alg == 'RSA' or alg == 'DSA':
            try:
                size = algorithms.public_key_info(spki).key_size
            except errors.CAValueError:
                self.reject('CMS_PROFILE_KEY_NOT_FOUND')
        elif alg.startswith('ML-DSA-'):
            size = int(alg[len('ML-DSA-'):])
        elif alg == 'EC':
            size = None
        else:
            self.reject('CMS_PROFILE_INVALID_KEY_TYPE', alg)
        tokens = parameters.split(',')
        while tokens and tokens[-1] == '':
            tokens.pop()
        if alg == 'EC':
            if not _optional(key_type) and key_type != 'EC':
                self.reject('CMS_PROFILE_KEY_PARAMS_NOT_MATCHED', parameters)
            curves = EC_CURVE_NAMES.get(_ec_curve_oid(spki))
            found = False
            if curves is not None:
                if self._allowed:
                    found = any(self._allowed_strength(tokens, 'EC', c)
                                for c in curves)
                elif _optional(key_type):
                    found = True
                else:
                    found = any(c in tokens for c in curves)
            if not found:
                self.reject('CMS_PROFILE_KEY_PARAMS_NOT_MATCHED', parameters)
            return
        strength = str(size)
        if self._allowed and alg != 'DSA':
            name = 'MLDSA' if alg.startswith('ML-DSA-') else alg
            if not self._allowed_strength(tokens, name, strength):
                self.reject('CMS_PROFILE_KEY_PARAMS_NOT_MATCHED',
                            parameters or '%s:%s' % (name, strength))
            return
        if strength not in tokens:
            self.reject('CMS_PROFILE_KEY_PARAMS_NOT_MATCHED', parameters)


class SigningAlgConstraint(PolicyConstraint):
    """``signingAlgConstraintImpl``: the template algorithm must be one
    of ``signingAlgsAllowed`` (JSS names, exact tokens)."""

    class_id = 'signingAlgConstraintImpl'
    java_class = 'SigningAlgConstraint'
    PARAMS = (('signingAlgsAllowed', descriptor(
        SYNTAX_STRING, ','.join(algorithms.JSS_SIGNING_ALGORITHMS),
        'CMS_PROFILE_SIGNING_ALGORITHMS_ALLOWED')),)

    def config(self, name, default=''):
        if name == 'signingAlgsAllowed' and name not in self.params:
            return ','.join(algorithms.JSS_SIGNING_ALGORITHMS) \
                if default == '' else default
        return super().config(name, default)

    def text(self):
        return _messages.text('CMS_PROFILE_CONSTRAINT_SIGNING_ALG_TEXT',
                              self.params.get('signingAlgsAllowed', ''))

    def validate(self, ctx):
        name = ctx.certinfo.signature_algorithm
        if not name:
            self.reject('CMS_PROFILE_SIGNING_ALGORITHM_NOT_FOUND')
        allowed = [t for t in self.params.get('signingAlgsAllowed',
                                              '').split(',') if t]
        if not algorithms.allowed(name, allowed):
            self.reject('CMS_PROFILE_SIGNING_ALGORITHM_NOT_MATCHED', name)


class UniqueKeyConstraint(PolicyConstraint):
    """``uniqueKeyConstraintImpl``: no existing certificate with the same
    public key; with ``allowSameKeyRenewal`` a same-subject renewal of a
    valid or expired certificate is allowed (and ``origNotAfter`` is set
    for ``renewGracePeriodConstraintImpl``)."""

    class_id = 'uniqueKeyConstraintImpl'
    java_class = 'UniqueKeyConstraint'
    TEXT_KEY = 'CMS_PROFILE_CONSTRAINT_ALLOW_SAME_KEY_RENEWAL_TEXT'
    PARAMS = (('allowSameKeyRenewal', descriptor(
        SYNTAX_BOOLEAN, 'false',
        'CMS_PROFILE_CONFIG_ALLOW_SAME_KEY_RENEWAL')),)
    MAX_MATCHES = 10000

    def validate(self, ctx):
        allow = self.config_bool('allowSameKeyRenewal')
        message = ': allowSameKeyRenewal=%s;' % ('true' if allow else
                                                  'false')
        spki = ctx.certinfo.public_key_info
        if not spki or ctx.repositories is None:
            raise errors.PolicyRejected(_messages.text(
                'CMS_PROFILE_INTERNAL_ERROR',
                'UniqueKeyConstraint: validate:key or repository missing'),
                policy_id=self.policy_id)
        records = list(ctx.repositories.certs.find_by_public_key(
            spki, limit=self.MAX_MATCHES))
        if not records:
            return
        if not allow:
            raise errors.PolicyRejected(
                message + 'found existing cert with same key;',
                policy_id=self.policy_id)
        subject = ctx.certinfo.subject
        if subject is None:
            raise errors.PolicyRejected(
                message + 'subject name not found in cert request info;',
                policy_id=self.policy_id)
        rejected = False
        latest = None
        for record in records:
            message += 'existing cert with same key found: %d;' % \
                record.serial
            if record.status in (constants.CERT_STATUS_REVOKED,
                                 constants.CERT_STATUS_REVOKED_EXPIRED):
                message += 'revoked cert cannot be renewed;'
                rejected = True
                break
            if record.status not in (constants.CERT_STATUS_VALID,
                                     constants.CERT_STATUS_EXPIRED):
                continue
            if _cert_subject(record.certificate) != subject:
                message += 'subject name not match in same key renewal;'
                rejected = True
                break
            if latest is None or latest < record.not_after:
                latest = record.not_after
            rejected = False
        if latest is not None and \
                ctx.request_ext.get('origNotAfter') is None:
            ctx.request_ext.set('origNotAfter',
                                str(clock_mod.to_epoch_ms(latest)))
        if rejected:
            raise errors.PolicyRejected(message, policy_id=self.policy_id)


def _cert_subject(cert_der):
    """Raw subject DER of a certificate."""
    items = _tbs_items(cert_der)
    index = 1 if der.read_single(items[0]).tag == 0xa0 else 0
    return items[index + 4]


# ---------------------------------------------------------------------------
# extension constraints
# ---------------------------------------------------------------------------

class KeyUsageExtConstraint(PolicyConstraint):
    """``keyUsageExtConstraintImpl``: KeyUsage must exist; every non
    optional parameter must equal the bit (and criticality)."""

    class_id = 'keyUsageExtConstraintImpl'
    java_class = 'KeyUsageExtConstraint'
    PARAMS = tuple((name, descriptor(SYNTAX_CHOICE, '-', key, _TRI_STATE))
                   for name, key in defaults.KEY_USAGE_PARAMS)
    _MESSAGES = (
        'CMS_PROFILE_DIGITAL_SIGNATURE_NOT_MATCHED',
        'CMS_PROFILE_NON_REPUDIATION_NOT_MATCHED',
        'CMS_PROFILE_KEY_ENCIPHERMENT_NOT_MATCHED',
        'CMS_PROFILE_DATA_ENCIPHERMENT_NOT_MATCHED',
        'CMS_PROFILE_KEY_AGREEMENT_NOT_MATCHED',
        'CMS_PROFILE_KEY_CERTSIGN_NOT_MATCHED',
        'CMS_PROFILE_CRL_SIGN_NOT_MATCHED',
        'CMS_PROFILE_ENCIPHER_ONLY_NOT_MATCHED',
        'CMS_PROFILE_DECIPHER_ONLY_NOT_MATCHED',
    )

    def text(self):
        return _messages.text('CMS_PROFILE_CONSTRAINT_KEY_USAGE_EXT_TEXT', *[
            self.config(name) for name, _key in defaults.KEY_USAGE_PARAMS])

    def validate(self, ctx):
        ext = _extension(ctx, constants.OID_KEY_USAGE)
        if ext is None:
            self.reject('CMS_PROFILE_EXTENSION_NOT_FOUND',
                        constants.OID_KEY_USAGE)
        try:
            bits = _ext.decode_key_usage(ext.value)
        except errors.ASN1Error:
            self.reject('CMS_PROFILE_EXTENSION_NOT_FOUND',
                        constants.OID_KEY_USAGE)
        value = self.config('keyUsageCritical')
        if not _optional(value) and \
                _java.parse_boolean(value) != ext.critical:
            self.reject('CMS_PROFILE_CRITICAL_NOT_MATCHED')
        for index, (name, _key) in enumerate(defaults.KEY_USAGE_PARAMS[1:]):
            value = self.config(name)
            if _optional(value):
                continue
            is_set = index < len(bits) and bits[index]
            if _java.parse_boolean(value) != is_set:
                self.reject(self._MESSAGES[index], value)


class NSCertTypeExtConstraint(PolicyConstraint):
    """``nsCertTypeExtConstraintImpl``: Netscape cert type bits."""

    class_id = 'nsCertTypeExtConstraintImpl'
    java_class = 'NSCertTypeExtConstraint'
    PARAMS = tuple((name, descriptor(SYNTAX_CHOICE, '-', key, _TRI_STATE))
                   for name, key in defaults.NS_CERT_TYPE_PARAMS)
    _CHECKS = (
        ('nsCertSSLClient', 0, 'CMS_PROFILE_SSL_CLIENT_NOT_MATCHED'),
        ('nsCertSSLServer', 1, 'CMS_PROFILE_SSL_SERVER_NOT_MATCHED'),
        ('nsCertEmail', 2, 'CMS_PROFILE_EMAIL_NOT_MATCHED'),
        ('nsCertObjectSigning', 3, 'CMS_PROFILE_OBJECT_SIGNING_NOT_MATCHED'),
        ('nsCertSSLCA', 5, 'CMS_PROFILE_SSL_CA_NOT_MATCHED'),
        ('nsCertEmailCA', 6, 'CMS_PROFILE_EMAIL_CA_NOT_MATCHED'),
        ('nsCertObjectSigningCA', 7,
         'CMS_PROFILE_OBJECT_SIGNING_CA_NOT_MATCHED'),
    )

    def text(self):
        return _messages.text('CMS_PROFILE_CONSTRAINT_NS_CERT_EXT_TEXT', *[
            self.config(name) for name, _key in defaults.NS_CERT_TYPE_PARAMS])

    def validate(self, ctx):
        ext = _extension(ctx, constants.OID_NS_CERT_TYPE)
        if ext is None:
            self.reject('CMS_PROFILE_EXTENSION_NOT_FOUND',
                        constants.OID_NS_CERT_TYPE)
        try:
            bits = _ext.decode_bit_string_bits(ext.value)
        except errors.ASN1Error:
            self.reject('CMS_PROFILE_EXTENSION_NOT_FOUND',
                        constants.OID_NS_CERT_TYPE)
        value = self.config('nsCertCritical')
        if not _optional(value) and \
                _java.parse_boolean(value) != ext.critical:
            self.reject('CMS_PROFILE_CRITICAL_NOT_MATCHED')
        for name, index, key in self._CHECKS:
            value = self.config(name)
            if _optional(value):
                continue
            is_set = index < len(bits) and bits[index]
            if _java.parse_boolean(value) != is_set:
                self.reject(key, value)


class ExtendedKeyUsageExtConstraint(PolicyConstraint):
    """``extendedKeyUsageExtConstraintImpl``: EKU must exist; every OID
    of the certificate must be listed in ``exKeyUsageOIDs``."""

    class_id = 'extendedKeyUsageExtConstraintImpl'
    java_class = 'ExtendedKeyUsageExtConstraint'
    PARAMS = (
        ('exKeyUsageCritical', descriptor(SYNTAX_CHOICE, '-',
                                          'CMS_PROFILE_CRITICAL', _TRI_STATE)),
        ('exKeyUsageOIDs', descriptor(SYNTAX_STRING, None,
                                      'CMS_PROFILE_OIDS')),
    )

    def text(self):
        return _messages.text('CMS_PROFILE_CONSTRAINT_EXTENDED_KEY_EXT_TEXT',
                              self.config('exKeyUsageCritical'),
                              self.config('exKeyUsageOIDs'))

    def validate(self, ctx):
        ext = _extension(ctx, constants.OID_EXTENDED_KEY_USAGE)
        if ext is None:
            self.reject('CMS_PROFILE_EXTENSION_NOT_FOUND',
                        constants.OID_EXTENDED_KEY_USAGE)
        value = self.config('exKeyUsageCritical')
        if not _optional(value) and \
                _java.parse_boolean(value) != ext.critical:
            self.reject('CMS_PROFILE_CRITICAL_NOT_MATCHED')
        allowed = [t for t in self.config('exKeyUsageOIDs').split(',') if t]
        try:
            oids = _ext.decode_oid_sequence(ext.value)
        except errors.ASN1Error:
            self.reject('CMS_PROFILE_EXTENSION_NOT_FOUND',
                        constants.OID_EXTENDED_KEY_USAGE)
        for oid in oids:
            if oid not in allowed:
                self.reject('CMS_PROFILE_OID_NOT_MATCHED', oid)


class BasicConstraintsExtConstraint(PolicyConstraint):
    """``basicConstraintsExtConstraintImpl``: BasicConstraints must exist
    and match; ``pathLen`` (absent = -1) within the min/max bounds."""

    class_id = 'basicConstraintsExtConstraintImpl'
    java_class = 'BasicConstraintsExtConstraint'
    PARAMS = (
        ('basicConstraintsCritical', descriptor(SYNTAX_CHOICE, '-',
                                                'CMS_PROFILE_CRITICAL',
                                                _TRI_STATE)),
        ('basicConstraintsIsCA', descriptor(SYNTAX_CHOICE, '-',
                                            'CMS_PROFILE_IS_CA', _TRI_STATE)),
        ('basicConstraintsMinPathLen', descriptor(SYNTAX_INTEGER, '-1',
                                                  'CMS_PROFILE_MIN_PATH_LEN')),
        ('basicConstraintsMaxPathLen', descriptor(SYNTAX_INTEGER, '100',
                                                  'CMS_PROFILE_MAX_PATH_LEN')),
    )

    def _setup(self):
        for name in ('basicConstraintsMinPathLen',
                     'basicConstraintsMaxPathLen'):
            value = self.params.get(name)
            if value is not None and not _optional(value):
                self.check_int(name)

    def text(self):
        return _messages.text(
            'CMS_PROFILE_CONSTRAINT_BASIC_CONSTRAINTS_EXT_TEXT',
            self.config('basicConstraintsCritical'),
            self.config('basicConstraintsIsCA'),
            self.config('basicConstraintsMinPathLen'),
            self.config('basicConstraintsMaxPathLen'))

    def validate(self, ctx):
        ext = _extension(ctx, constants.OID_BASIC_CONSTRAINTS)
        if ext is None:
            self.reject('CMS_PROFILE_EXTENSION_NOT_FOUND',
                        constants.OID_BASIC_CONSTRAINTS)
        try:
            is_ca, path_len = _ext.decode_basic_constraints(ext.value)
        except errors.ASN1Error:
            self.reject('CMS_PROFILE_EXTENSION_NOT_FOUND',
                        constants.OID_BASIC_CONSTRAINTS)
        value = self.config('basicConstraintsCritical')
        if not _optional(value) and \
                _java.parse_boolean(value) != ext.critical:
            self.reject('CMS_PROFILE_CRITICAL_NOT_MATCHED')
        value = self.config('basicConstraintsIsCA')
        if not _optional(value) and _java.parse_boolean(value) != is_ca:
            self.reject('CMS_PROFILE_CONSTRAINT_BASIC_CONSTRAINTS_EXT_IS_CA')
        value = self.config('basicConstraintsMinPathLen')
        if not _optional(value) and \
                self.config_int('basicConstraintsMinPathLen') > path_len:
            self.reject(
                'CMS_PROFILE_CONSTRAINT_BASIC_CONSTRAINTS_EXT_MIN_PATH')
        value = self.config('basicConstraintsMaxPathLen')
        if not _optional(value) and \
                self.config_int('basicConstraintsMaxPathLen') < path_len:
            self.reject(
                'CMS_PROFILE_CONSTRAINT_BASIC_CONSTRAINTS_EXT_MAX_PATH')


class ExtensionConstraint(PolicyConstraint):
    """``extensionConstraintImpl``: extension ``extOID`` must exist (with
    the criticality ``extCritical`` unless optional)."""

    class_id = 'extensionConstraintImpl'
    java_class = 'ExtensionConstraint'
    PARAMS = (
        ('extCritical', descriptor(SYNTAX_CHOICE, '-', 'CMS_PROFILE_CRITICAL',
                                   _TRI_STATE)),
        ('extOID', descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_OID')),
    )

    def text(self):
        return _messages.text('CMS_PROFILE_CONSTRAINT_EXTENSION_TEXT',
                              self.config('extCritical'),
                              self.config('extOID'))

    def validate(self, ctx):
        oid = self.config('extOID')
        ext = _extension(ctx, oid)
        if ext is None:
            self.reject('CMS_PROFILE_EXTENSION_NOT_FOUND', oid)
        value = self.config('extCritical')
        if not _optional(value) and \
                _java.parse_boolean(value) != ext.critical:
            self.reject('CMS_PROFILE_CRITICAL_NOT_MATCHED')


class AuthzRealmConstraint(PolicyConstraint):
    """``authzRealmConstraintImpl``: the request realm must be listed."""

    class_id = 'authzRealmConstraintImpl'
    java_class = 'AuthzRealmConstraint'
    TEXT_KEY = 'CMS_PROFILE_CONSTRAINT_REALM_TEXT'
    PARAMS = (('realmsAllowed', descriptor(
        SYNTAX_STRING, None, 'CMS_PROFILE_AUTHZ_REALMS_ALLOWED')),)

    def validate(self, ctx):
        allowed = re.split(r'\s*,\s*', self.config('realmsAllowed'))
        while allowed and allowed[-1] == '':
            allowed.pop()
        if ctx.realm not in allowed:
            self.reject('CMS_PROFILE_AUTHZ_REALM_NOT_MATCHED',
                        'null' if ctx.realm is None else ctx.realm)


#: class_id -> PolicyConstraint subclass
CONSTRAINTS = {cls.class_id: cls for cls in (
    NoConstraint, UserSubjectNameConstraint, SubjectNameConstraint,
    UniqueSubjectNameConstraint, ValidityConstraint, CAValidityConstraint,
    RenewGracePeriodConstraint, KeyConstraint, SigningAlgConstraint,
    UniqueKeyConstraint, KeyUsageExtConstraint, NSCertTypeExtConstraint,
    ExtendedKeyUsageExtConstraint, BasicConstraintsExtConstraint,
    ExtensionConstraint, AuthzRealmConstraint,
)}
