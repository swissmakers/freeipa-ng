#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Shared base of profile defaults and constraints.

Private helper module of :mod:`ipaserver.ca.profile` (W1-profile):
parameter access with Dogtag ``getConfig`` semantics, descriptors of the
review/describe JSON (Dogtag ``Descriptor``), the extension helpers that
mirror ``EnrollDefault.addExtension``/``deleteExtension`` and the pretty
printers Dogtag uses for review values.
"""

import collections
import logging

from ipaserver.ca import errors
from ipaserver.ca.profile import _java, _messages, pattern
from ipaserver.ca.x509 import names
from ipaserver.ca.x509.cert import Extension

logger = logging.getLogger(__name__)

SYNTAX_STRING = 'string'
SYNTAX_BOOLEAN = 'boolean'
SYNTAX_INTEGER = 'integer'
SYNTAX_CHOICE = 'choice'
SYNTAX_STRING_LIST = 'string_list'
SYNTAX_CERT_REQUEST_TYPE = 'cert_request_type'
SYNTAX_CERT_REQUEST = 'cert_request'
SYNTAX_IMAGE_URL = 'image_url'
CONSTRAINT_READONLY = 'readonly'

#: longest parameter value accepted (profiles are bounded to 256 KiB)
MAX_PARAM_LENGTH = 65536


class Descriptor(collections.namedtuple(
        'Descriptor', ('syntax', 'constraint', 'default', 'description'))):
    """Dogtag ``Descriptor`` of a parameter or value."""

    __slots__ = ()

    def to_dict(self):
        """Return the Dogtag JSON form (absent members omitted)."""
        result = {'Syntax': self.syntax}
        if self.constraint is not None:
            result['Constraint'] = self.constraint
        result['Description'] = self.description
        if self.default is not None:
            result['DefaultValue'] = self.default
        return result


def descriptor(syntax, default, message_key, constraint=None, *args):
    """Build a :class:`Descriptor` with a Dogtag message as description."""
    return Descriptor(syntax, constraint, default,
                      _messages.text(message_key, *args))


def hex_string(data):
    """``EnrollDefault.toHexString``: ``AA:BB:...`` 16 per line + ``\\n``."""
    if not data:
        return ''
    lines = []
    line = []
    for index, octet in enumerate(data):
        item = '%02X' % octet
        if index != len(data) - 1:
            item += ':'
        line.append(item)
        if (index + 1) % 16 == 0:
            lines.append(''.join(line))
            line = []
    if line:
        lines.append(''.join(line))
    return ''.join(text + '\\n' for text in lines)


def build_records(records):
    """``EnrollDefault.buildRecords`` (review value of list parameters)."""
    out = []
    for index, pairs in enumerate(records):
        out.append('Record #%d\r\n' % index)
        for key, value in pairs:
            out.append('%s:%s\r\n' % (key, value))
        out.append('\r\n')
    return ''.join(out)


class PolicyComponent:
    """Common parameter handling of defaults and constraints.

    :param params: ``{name: value}`` from the profile
    :param policy_id: ``<set>.<n>`` for messages
    :param name: configured display name (``default.name`` /
        ``constraint.name``)
    :raises ProfileSyntaxError: for invalid parameters
    """

    class_id = None
    #: Java class short name (review ``classId``)
    java_class = None
    #: ``(name, Descriptor)`` of the static configuration parameters, in
    #: Dogtag ``addConfigName`` order
    PARAMS = ()

    def __init__(self, params, policy_id, name=None):
        if not isinstance(params, dict):
            raise errors.CAValueError("policy parameters must be a dict")
        for key, value in params.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise errors.ProfileSyntaxError(
                    "policy %s: parameters must be text" % (policy_id,))
            if len(value) > MAX_PARAM_LENGTH:
                raise errors.ProfileSyntaxError(
                    "policy %s: parameter %s is too long"
                    % (policy_id, key))
        self.params = dict(params)
        self.policy_id = policy_id
        self.name = name or ''
        self._setup()

    def _setup(self):
        """Validate parameters at load/import time (override)."""

    def syntax_error(self, message):
        """Return a :class:`ProfileSyntaxError` naming this policy."""
        return errors.ProfileSyntaxError(
            "%s %s: %s" % (self.class_id, self.policy_id, message))

    # -- Dogtag getConfig semantics ------------------------------------

    def config(self, name, default=''):
        """``getConfig(name, defval)``: the stored value (also empty)."""
        return self.params.get(name, default)

    def config_bool(self, name):
        """``getConfigBoolean``: ``Boolean.parseBoolean(getConfig(name))``."""
        return _java.parse_boolean(self.config(name))

    def config_int(self, name, default=None):
        """``Integer.parseInt(getConfig(name))``.

        :raises ProfileError: like Dogtag's ``NumberFormatException``
        """
        value = self.config(name, default if default is not None else '')
        try:
            return _java.parse_int(value)
        except ValueError:
            raise errors.ProfileError(
                "%s: invalid integer %s=%r" % (self.policy_id, name,
                                                value[:32]))

    def check_int(self, name, allow_empty=True, allow_pattern=False):
        """Import-time check that *name* is empty or an integer."""
        value = self.params.get(name)
        if value is None or (allow_empty and value == ''):
            return
        if allow_pattern and '$' in value:
            pattern.check_pattern(value)
            return
        try:
            _java.parse_int(value)
        except ValueError:
            raise self.syntax_error("%s must be an integer, not %r"
                                    % (name, value[:32]))

    def check_pattern(self, name):
        """Import-time check of a ``$request.x$`` pattern parameter."""
        value = self.params.get(name)
        if value:
            try:
                pattern.check_pattern(value)
            except errors.ProfileSyntaxError as e:
                raise self.syntax_error(str(e))

    # -- descriptions --------------------------------------------------

    def config_names(self):
        """Configuration parameter names (Dogtag ``getConfigNames``)."""
        return [name for name, _desc in self.PARAMS]

    def config_descriptor(self, name):
        """Descriptor of configuration parameter *name* or None."""
        for param, desc in self.PARAMS:
            if param == name:
                return desc
        return None

    def config_entries(self):
        """``[{"name", "descriptor", "value"}]`` (review constraints)."""
        entries = []
        for name in self.config_names():
            desc = self.config_descriptor(name)
            if desc is None:
                continue
            entries.append({'name': name, 'descriptor': desc.to_dict(),
                            'value': self.config(name)})
        return entries

    def text(self):
        """Dogtag ``getText`` (English)."""
        return ''

    def __repr__(self):
        return '%s(%r)' % (type(self).__name__, self.policy_id)


# ---------------------------------------------------------------------------
# certificate template helpers (EnrollDefault)
# ---------------------------------------------------------------------------

def get_extension(ctx, oid):
    """``EnrollDefault.getExtension``: first extension with *oid*."""
    for ext in ctx.certinfo.extensions:
        if ext.oid == oid:
            return ext
    return None


def make_extension(oid, critical, value):
    """Build an :class:`Extension`; invalid values are profile errors.

    :raises ProfileError: value is not a single DER element (Dogtag
        accepts any octets from ``genericExtDefaultImpl``; ng requires
        DER extension values)
    """
    try:
        return Extension(oid, critical, value)
    except errors.CAValueError as e:
        raise errors.ProfileError(str(e))


def add_extension(ctx, oid, critical, value):
    """``EnrollDefault.addExtension``: append; a duplicate OID fails.

    :raises ProfileError: ``CMS_PROFILE_DUPLICATE_EXTENSION``
    """
    if get_extension(ctx, oid) is not None:
        raise errors.ProfileError(_messages.text(
            'CMS_PROFILE_DUPLICATE_EXTENSION', oid))
    ctx.certinfo.extensions.append(make_extension(oid, critical, value))


def delete_extension(ctx, oid):
    """``EnrollDefault.deleteExtension``: remove every extension *oid*."""
    ctx.certinfo.extensions[:] = [e for e in ctx.certinfo.extensions
                                  if e.oid != oid]


def replace_extension(ctx, oid, critical, value):
    """``EnrollDefault.replaceExtension``: delete, then append."""
    delete_extension(ctx, oid)
    add_extension(ctx, oid, critical, value)


def update_extension_in_place(ctx, oid, value):
    """Change the value of an existing extension keeping its position.

    Mirrors JSS defaults that modify an extension object of the
    template (``CommonNameToSANDefault``).
    """
    for index, ext in enumerate(ctx.certinfo.extensions):
        if ext.oid == oid:
            ctx.certinfo.extensions[index] = make_extension(
                oid, ext.critical, value)
            return
    raise errors.CAValueError("extension %s not present" % oid)


def name_attributes(name_der):
    """Return ``[(oid, text or None)]`` of a DER Name in DER order.

    Non-string values give None (JSS ``getValue`` fails on them).

    :raises CAValueError: malformed name
    """
    return [(ava.oid, ava.value)
            for rdn in names.parse_name(name_der) for ava in rdn]


def map_pattern(ctx, text, context):
    """``EnrollDefault.mapPattern`` with a mandatory escaping context."""
    return pattern.substitute(text, ctx.pattern_values(), context)
