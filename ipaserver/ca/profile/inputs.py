#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Profile input plugins (``input.<id>.class_id``).

``P/ca/src/main/java/com/netscape/cms/profile/input/*.java``;
``doc/ng/ca-design.md`` 9.4.5, 10.4, 15.7. The engine first stores every
submitted value of an input's value names in the request (Dogtag
``setInputsIntoRequest``; ``sn_*`` values RFC 4514 escaped), then calls
:meth:`ProfileInput.populate` with the same values.

``certReqInputImpl`` is the single place where the CSR is parsed (the
canonical parse of design 10.4, :func:`ipaserver.ca.x509.csr.parse_csr`);
defaults read the result from the request and ``ctx.csr`` only.
Owner: W1-profile.
"""

import logging

from ipaserver.ca import codec, errors
from ipaserver.ca.profile import _base, _ext, _java, _messages, pattern
from ipaserver.ca.profile._base import (
    SYNTAX_CERT_REQUEST, SYNTAX_CERT_REQUEST_TYPE, SYNTAX_STRING,
    descriptor)
from ipaserver.ca.profile.defaults import (
    PopulateError, REQ_EXTENSIONS, REQ_KEY, REQ_SUBJECT_NAME, canonical_key)
from ipaserver.ca.x509 import csr as csr_mod
from ipaserver.ca.x509 import names

logger = logging.getLogger(__name__)

REQUEST_TYPE_PKCS10 = 'pkcs10'
#: request types Dogtag knows but the native CA does not implement
UNSUPPORTED_REQUEST_TYPES = ('crmf', 'cmc', 'keygen')
#: request keys inputs must never overwrite (framework data, design 8.4)
RESERVED_KEY_PREFIXES = ('auth_token', 'req_', 'profile', 'cert_request',
                         'old_', 'cert_info')
RESERVED_KEYS = frozenset((
    'isencryptioncert', 'dbstatus', 'updatedby', 'error', 'errorcode',
    'orignotafter', 'authenticatedname', 'source', 'result',
    'revocationreason', 'requestortype', 'serviceerrors', 'requestid',
    'requestowner', 'requeststatus', 'requesttype', 'requestversion',
    'requestnotes', 'requestsourceid', 'realm',
))
#: longest value accepted for one input attribute
MAX_VALUE_LENGTH = 131072


def is_reserved_key(name):
    """True if *name* is a framework request key (case-insensitive)."""
    lowered = name.lower()
    return lowered in RESERVED_KEYS or \
        lowered.startswith(RESERVED_KEY_PREFIXES)


class ProfileInput:
    """Base class of profile inputs.

    :param input_id: ``input.<id>`` id
    :param params: ``input.<id>.params.*`` values
    """

    class_id = None
    java_class = None
    NAME_KEY = None
    TEXT_KEY = None
    #: ``(name, Descriptor)`` of the value names (template attributes)
    VALUES = ()

    def __init__(self, input_id, params):
        if not isinstance(params, dict):
            raise errors.CAValueError("input parameters must be a dict")
        for key, value in params.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise errors.ProfileSyntaxError(
                    "input %s: parameters must be text" % input_id)
        self.input_id = input_id
        self.params = dict(params)
        self._setup()

    def _setup(self):
        """Validate parameters (override)."""

    @property
    def name(self):
        """``getName`` (English)."""
        return _messages.text(self.NAME_KEY) if self.NAME_KEY else ''

    def text(self):
        """``getText`` (English)."""
        return _messages.text(self.TEXT_KEY) if self.TEXT_KEY else ''

    def config(self, name):
        """``EnrollInput.getConfig``: the value or ``""``."""
        return self.params.get(name, '')

    def value_names(self):
        """``getValueNames`` in Dogtag order."""
        return [name for name, _desc in self.VALUES]

    def value_descriptor(self, name):
        """Descriptor of value *name* or None."""
        for value_name, desc in self.VALUES:
            if value_name == name:
                return desc
        return None

    def descriptor(self):
        """Return the template JSON entry of this input (design 9.4.5)."""
        attributes = []
        for name in self.value_names():
            desc = self.value_descriptor(name)
            entry = {'name': name, 'Value': ''}
            if desc is not None:
                entry['Descriptor'] = desc.to_dict()
            attributes.append(entry)
        return {'id': self.input_id, 'ClassID': self.class_id,
                'Name': self.name, 'ConfigAttribute': [],
                'Attribute': attributes}

    def review_entry(self, request_ext):
        """CertReviewResponse ``Input`` entry (stored values only)."""
        attributes = []
        for name in self.value_names():
            value = request_ext.get(name)
            if isinstance(value, str):
                attributes.append({'name': name, 'Value': value})
        return {'ClassID': self.java_class, 'Name': self.name,
                'ConfigAttribute': [], 'Attribute': attributes}

    def store_values(self, request_ext, values):
        """Store submitted values of the value names in the request.

        Returns the ``{name: value}`` passed to :meth:`populate` (Dogtag
        ``setInputsIntoContext``); ``sn_*`` values are RFC 4514 escaped.

        :raises PolicyRejected: for values with control characters
        """
        stored = {}
        for name in self.value_names():
            if name not in values:
                continue
            value = values[name]
            if value is None:
                continue
            if not isinstance(value, str):
                raise errors.BadRequestException(
                    "Invalid value for input %s" % name)
            if len(value) > MAX_VALUE_LENGTH:
                raise errors.BadRequestException(
                    "Input value %s is too long" % name)
            if name.startswith('sn_'):
                value = pattern.escape_value(value, pattern.CONTEXT_DN)
            if is_reserved_key(name):
                raise errors.ProfileError(
                    "input %s uses the reserved request key %s"
                    % (self.input_id, name))
            stored[name] = value
            request_ext.set(name, value)
        return stored

    def populate(self, ctx, values):
        """Parse submitted *values* into ``ctx.request_ext``."""


class CertReqInput(ProfileInput):
    """``certReqInputImpl``: ``cert_request_type`` + ``cert_request``.

    Only ``pkcs10`` is supported (PEM, bare base64 or DER); ``crmf``,
    ``cmc`` and ``keygen`` are rejected with a clear error.
    """

    class_id = 'certReqInputImpl'
    java_class = 'CertReqInput'
    NAME_KEY = 'CMS_PROFILE_INPUT_CERT_REQ_NAME'
    TEXT_KEY = 'CMS_PROFILE_INPUT_CERT_REQ_TEXT'
    VALUES = (
        ('cert_request_type', descriptor(SYNTAX_CERT_REQUEST_TYPE, None,
                                         'CMS_PROFILE_INPUT_CERT_REQ_TYPE')),
        ('cert_request', descriptor(SYNTAX_CERT_REQUEST, None,
                                    'CMS_PROFILE_INPUT_CERT_REQ')),
    )

    def store_values(self, request_ext, values):
        stored = {}
        for name in self.value_names():
            value = values.get(name)
            if value is None:
                continue
            if not isinstance(value, str):
                raise errors.BadRequestException(
                    "Invalid value for input %s" % name)
            if len(value) > MAX_VALUE_LENGTH:
                raise errors.BadRequestException(
                    "Input value %s is too long" % name)
            stored[name] = value
            request_ext.set(name, value)
        return stored

    def populate(self, ctx, values):
        request_type = values.get('cert_request_type')
        request = values.get('cert_request')
        if request_type is None:
            raise errors.ProfileError(_messages.text(
                'CMS_PROFILE_UNKNOWN_CERT_REQ_TYPE', ''))
        if request is None:
            raise errors.ProfileError(_messages.text(
                'CMS_PROFILE_NO_CERT_REQ'))
        if request_type != REQUEST_TYPE_PKCS10:
            for unsupported in UNSUPPORTED_REQUEST_TYPES:
                if request_type.startswith(unsupported):
                    raise errors.BadRequestException(
                        "Certificate request type %s is not supported"
                        % request_type[:32])
            raise errors.ProfileError(_messages.text(
                'CMS_PROFILE_UNKNOWN_CERT_REQ_TYPE', request_type[:32]))
        verify = True
        try:
            verify = bool(ctx.config.ca.request_verify)
        except (AttributeError, KeyError):
            verify = True
        try:
            info = csr_mod.parse_csr(request, verify_signature=verify)
        except (errors.BadRequestException, errors.CAValueError,
                errors.ASN1Error) as e:
            # CAEngine.parsePKCS10: every failure is "Invalid Request"
            logger.info("Unable to parse PKCS #10 request: %s", e)
            raise errors.ProfileError(_messages.text(
                'CMS_PROFILE_INVALID_REQUEST'))
        fill_pkcs10(ctx, info)


def fill_pkcs10(ctx, info):
    """``EnrollProfile.fillPKCS10`` from the canonical :class:`CSRInfo`.

    Writes ``req_key``, ``req_subject_name``, ``req_subject_name.cn`` (the
    **last** CN, the name the IPA framework authorised, design 10.4),
    ``req_subject_name.uid``, ``req_extensions`` and the template key.

    Like Dogtag (``new CertificateX509Key(key).encode()``) ``req_key`` and
    the template key are the JSS encoding of the request key
    (:func:`~ipaserver.ca.profile.defaults.canonical_key`: an RSA key
    without NULL parameters gains them); ``ctx.csr`` keeps the request as
    submitted, its signature was verified over those bytes.
    """
    ctx.csr = info
    ext = ctx.request_ext
    # parse_csr validated the SubjectPublicKeyInfo
    spki = canonical_key(info.spki)
    ext.set_bytes(REQ_KEY, spki)
    ext.set_bytes(REQ_SUBJECT_NAME, info.subject)
    cns = list(info.common_names)
    if cns and cns[-1]:
        ext.set(REQ_SUBJECT_NAME + '.cn', cns[-1])
    else:
        ext.delete(REQ_SUBJECT_NAME + '.cn')
    uid = _first_uid(info.subject)
    if uid:
        ext.set(REQ_SUBJECT_NAME + '.uid', uid)
    else:
        ext.delete(REQ_SUBJECT_NAME + '.uid')
    ext_ders = [_ext.extension_der(e.oid, e.critical, e.value)
                for e in info.extensions]
    ext.set_bytes(REQ_EXTENSIONS, codec.request_extensions_to_db(ext_ders))
    ctx.certinfo.public_key_info = spki


def _first_uid(subject):
    """``X500Name.getUserID``: first UID in DER order or None."""
    try:
        for oid, text in _base.name_attributes(subject):
            if oid == '0.9.2342.19200300.100.1.1':
                return text
    except (errors.ASN1Error, errors.CAValueError):
        return None
    return None


class SubmitterInfoInput(ProfileInput):
    """``submitterInfoInputImpl``: requestor name, e-mail and phone."""

    class_id = 'submitterInfoInputImpl'
    java_class = 'SubmitterInfoInput'
    NAME_KEY = 'CMS_PROFILE_INPUT_SUBMITTER_NAME'
    TEXT_KEY = 'CMS_PROFILE_INPUT_SUBMITTER_TEXT'
    VALUES = (
        ('requestor_name', descriptor(SYNTAX_STRING, None,
                                      'CMS_PROFILE_REQUESTOR_NAME')),
        ('requestor_email', descriptor(SYNTAX_STRING, None,
                                       'CMS_PROFILE_REQUESTOR_EMAIL')),
        ('requestor_phone', descriptor(SYNTAX_STRING, None,
                                       'CMS_PROFILE_REQUESTOR_PHONE')),
    )


_SN_FIELDS = (
    ('sn_uid', 'UID', 'CMS_PROFILE_SN_UID', ''),
    ('sn_e', 'E', 'CMS_PROFILE_SN_EMAIL', ''),
    ('sn_cn', 'CN', 'CMS_PROFILE_SN_CN', ''),
    ('sn_ou3', 'OU', 'CMS_PROFILE_SN_OU', ' 3'),
    ('sn_ou2', 'OU', 'CMS_PROFILE_SN_OU', ' 2'),
    ('sn_ou1', 'OU', 'CMS_PROFILE_SN_OU', ' 1'),
    ('sn_ou', 'OU', 'CMS_PROFILE_SN_OU', ''),
    ('sn_o', 'O', 'CMS_PROFILE_SN_O', ''),
    ('sn_c', 'C', 'CMS_PROFILE_SN_C', ''),
)


class SubjectNameInput(ProfileInput):
    """``subjectNameInputImpl``: ``req_subject_name`` from ``sn_*``
    fields (``UID, E, CN, OU3..OU, O, C`` order, values escaped)."""

    class_id = 'subjectNameInputImpl'
    java_class = 'SubjectNameInput'
    NAME_KEY = 'CMS_PROFILE_INPUT_SUBJECT_NAME_NAME'
    TEXT_KEY = 'CMS_PROFILE_INPUT_SUBJECT_NAME_TEXT'

    def value_names(self):
        result = []
        for name, _attr, _key, _suffix in _SN_FIELDS:
            enabled = self.config(name)
            if enabled == '' or enabled == 'true':
                result.append(name)
        return result

    def value_descriptor(self, name):
        for field, _attr, key, suffix in _SN_FIELDS:
            if field == name:
                return _base.Descriptor(SYNTAX_STRING, None, None,
                                        _messages.text(key) + suffix)
        return None

    def populate(self, ctx, values):
        parts = []
        for name, attr, _key, _suffix in _SN_FIELDS:
            value = values.get(name)
            if value:
                parts.append('%s=%s' % (attr, value))
        subject = ','.join(parts)
        if not subject:
            raise PopulateError(_messages.text(
                'CMS_PROFILE_SUBJECT_NAME_NOT_FOUND'))
        try:
            ctx.request_ext.set_bytes(REQ_SUBJECT_NAME,
                                      names.name_from_dogtag_string(subject))
        except errors.CAValueError:
            raise PopulateError(_messages.text(
                'CMS_PROFILE_INVALID_SUBJECT_NAME', subject))


class SubjectDNInput(ProfileInput):
    """``subjectDNInputImpl``: ``req_subject_name`` from ``subject``."""

    class_id = 'subjectDNInputImpl'
    java_class = 'SubjectDNInput'
    NAME_KEY = 'CMS_PROFILE_INPUT_SUBJECT_NAME_NAME'
    TEXT_KEY = 'CMS_PROFILE_INPUT_SUBJECT_NAME_TEXT'
    VALUES = (('subject', descriptor(SYNTAX_STRING, None,
                                     'CMS_PROFILE_SUBJECT_NAME')),)

    def populate(self, ctx, values):
        subject = values.get('subject')
        if not subject:
            raise PopulateError(_messages.text(
                'CMS_PROFILE_SUBJECT_NAME_NOT_FOUND'))
        try:
            pattern.escape_value(subject, pattern.CONTEXT_TEXT)
            ctx.request_ext.set_bytes(REQ_SUBJECT_NAME,
                                      names.name_from_dogtag_string(subject))
        except errors.CAValueError:
            raise PopulateError(_messages.text(
                'CMS_PROFILE_INVALID_SUBJECT_NAME', subject))


class SubjectAltNameExtInput(ProfileInput):
    """``subjectAltNameExtInputImpl``: ``req_san_type_N`` and
    ``req_san_pattern_N`` for ``ca.SAN.entryNum`` (4) entries; values are
    substituted by ``subjectAltNameExtDefaultImpl``."""

    class_id = 'subjectAltNameExtInputImpl'
    java_class = 'SubjectAltNameExtInput'
    NAME_KEY = 'CMS_PROFILE_INPUT_SUBJECT_ALT_NAME_EXT_NAME'
    TEXT_KEY = 'CMS_PROFILE_INPUT_SUBJECT_ALT_NAME_EXT_TEXT'
    ENTRIES = 4

    def value_names(self):
        result = []
        for i in range(self.ENTRIES):
            result.extend(['req_san_type_%d' % i, 'req_san_pattern_%d' % i])
        return result

    def value_descriptor(self, name):
        if name.startswith('req_san_type_'):
            return descriptor(SYNTAX_STRING, None, 'CMS_PROFILE_REQ_SAN_TYPE')
        if name.startswith('req_san_pattern_'):
            return descriptor(SYNTAX_STRING, None,
                              'CMS_PROFILE_REQ_SAN_PATTERN')
        return None

    def store_values(self, request_ext, values):
        stored = {}
        for name in self.value_names():
            value = values.get(name)
            if value is None:
                continue
            if not isinstance(value, str) or \
                    len(value) > MAX_VALUE_LENGTH:
                raise errors.BadRequestException(
                    "Invalid value for input %s" % name)
            stored[name] = value
            request_ext.set(name, value)
        return stored


class SerialNumRenewInput(ProfileInput):
    """``serialNumRenewInputImpl``: ``serial_num`` of a renewal."""

    class_id = 'serialNumRenewInputImpl'
    java_class = 'SerialNumRenewInput'
    NAME_KEY = 'CMS_PROFILE_INPUT_SERIAL_NUM_NAME'
    TEXT_KEY = 'CMS_PROFILE_INPUT_SERIAL_NUM_TEXT'
    VALUES = (('serial_num', descriptor(SYNTAX_STRING, None,
                                        'CMS_PROFILE_INPUT_SERIAL_NUM_NAME')),)


class GenericInput(ProfileInput):
    """``genericInputImpl``: ``gi_num`` (5) parameters
    ``gi_param_name_N`` enabled by ``gi_param_enable_N``; parameter names
    may not be framework request keys."""

    class_id = 'genericInputImpl'
    java_class = 'GenericInput'
    NAME_KEY = 'CMS_PROFILE_INPUT_GENERIC_NAME_NAME'
    TEXT_KEY = 'CMS_PROFILE_INPUT_GENERIC_NAME_TEXT'

    def _num(self):
        try:
            return max(_java.parse_int(self.config('gi_num')), 0)
        except ValueError:
            return 5

    def _setup(self):
        if self._num() > 64:
            raise errors.ProfileSyntaxError(
                "input %s: gi_num too large" % self.input_id)
        for name in self.value_names():
            if not name or is_reserved_key(name):
                raise errors.ProfileSyntaxError(
                    "input %s: invalid generic parameter name %r"
                    % (self.input_id, name[:64]))

    def value_names(self):
        result = []
        for i in range(self._num()):
            if self.config('gi_param_enable%d' % i) == 'true':
                result.append(self.config('gi_param_name%d' % i))
        return result

    def value_descriptor(self, name):
        for i in range(self._num()):
            if self.config('gi_param_name%d' % i) == name:
                return _base.Descriptor(
                    SYNTAX_STRING, None, None,
                    self.config('gi_display_name%d' % i))
        return None


#: class_id -> ProfileInput subclass
INPUTS = {cls.class_id: cls for cls in (
    CertReqInput, SubmitterInfoInput, SubjectNameInput, SubjectDNInput,
    SubjectAltNameExtInput, SerialNumRenewInput, GenericInput,
)}
