#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Profile engine: load, list, raw CRUD, templates and processing.

Reproduces ``Profile.populate``/``validate``,
``EnrollProfile.setDefaultCertInfo``/``validate``,
``CertProcessor.populateRequests`` and the REST semantics of
``ProfileBase.java`` (``doc/ng/ca-design.md`` 9.3, 15.8).

Exceptions of :meth:`ProfileEngine.process` and how Dogtag 11.9 reacts:

* :class:`~ipaserver.ca.errors.PolicyRejected` from a constraint (and
  ``Key is missing``): request stored ``rejected`` (``errorCode`` 3), HTTP
  200 with ``operationResult: error``;
* :class:`~ipaserver.ca.profile.defaults.PopulateError` (a
  ``PolicyRejected``) from inputs and defaults for request data Dogtag
  cannot use: Dogtag fails the request in ``populate`` (HTTP 500
  ``Unable to create enrollment request: <message>``); ng rejects it;
* a plain ``PolicyRejected`` from a substitution whose value does not fit
  its context (D-CA-7, design 10.4): the request is rejected;
* :class:`~ipaserver.ca.errors.ProfileError`: the profile cannot be applied
  (``Unable to create enrollment request: <message>``, e.g. ``Invalid
  Request`` for an unparsable CSR, ``Policy Set Not Found``);
* :class:`~ipaserver.ca.errors.UnsupportedProfileClass` (a
  ``ProfileError``): fail closed;
* :class:`~ipaserver.ca.errors.BadRequestException`: invalid input values
  and unsupported certificate request types.

Owner: W1-profile.
"""

import collections
import hashlib
import logging
import threading
import types

from ipaserver.ca import constants, errors
from ipaserver.ca.profile import _java, model, parser, registry
from ipaserver.ca.profile.context import AuthToken
from ipaserver.ca.x509 import names

logger = logging.getLogger(__name__)

#: bound of the parsed profile cache
MAX_CACHED_PROFILES = 1024

MSG_PROFILE_EXISTS = 'Unable to create profile: Profile already exists'
MSG_UPDATE_ENABLED = 'Cannot change profile data. Profile must be disabled'
MSG_ALREADY_ENABLED = 'Profile already enabled'
MSG_ALREADY_DISABLED = 'Profile already disabled'
MSG_INVALID_OPERATION = 'Invalid operation'
#: ``CMS_PROFILE_EMPTY_KEY`` (``EnrollProfile.validate``)
MSG_EMPTY_KEY = 'Key is missing in the request. Check your profile policy.'
PREFIX_CREATE = 'Unable to create profile: '
PREFIX_MODIFY = 'Unable to modify profile: '
#: Dogtag ``modifyProfileRaw`` answers exactly this for a configuration
#: that does not initialise; clients (the web UI) match on it, ng appends
#: the reason (T5-F2)
MSG_INVALID_DATA = 'Invalid profile data'

#: request keys of ``CertProcessor.populateRequests``
REQ_SEQ_NUM = 'req_seq_num'
ARG_PROFILE = 'profile'
ARG_PROFILE_ID = 'profileId'
ARG_PROFILE_APPROVED_BY = 'profileApprovedBy'
ARG_PROFILE_SET_ID = 'profileSetId'
ARG_REQUEST_OWNER = 'requestOwner'
#: ``CertProcessor``: requests of this agent group are auto-assigned
RA_GROUP = 'Registration Manager Agents'
#: profile key of ``ProfileData.xmloutput``
KEY_XML_OUTPUT = 'xmlOutput'


def _not_found(profile_id):
    """``ProfileNotFoundException`` with the Dogtag message/attribute."""
    return errors.ProfileNotFoundException(
        'Profile ID %s not found' % profile_id,
        attributes=[('profileId', profile_id)])


def _check_profile_id(profile_id):
    """True if *profile_id* can name a stored profile entry."""
    return isinstance(profile_id, str) and 0 < len(profile_id) <= 128 and \
        profile_id.isascii() and \
        all(c.isalnum() or c in '_.-' for c in profile_id)


def _check_agent(agent):
    if not isinstance(agent, str) or not agent or len(agent) > 255 or \
            any(ord(c) < 0x20 or ord(c) == 0x7f for c in agent):
        raise errors.CAValueError("agent must be a user id")
    return agent


class CompiledPolicy:
    """Instantiated default and constraint of one policy.

    ``default``/``constraint`` are None in a non-strict compilation when
    the class is unsupported or its parameters are invalid.
    """

    __slots__ = ('definition', 'default', 'constraint')

    def __init__(self, definition, default, constraint):
        self.definition = definition
        self.default = default
        self.constraint = constraint


class CompiledProfile:
    """Profile definition with instantiated plugins (immutable).

    Plugin instances keep only their parameters, so one compiled profile
    serves concurrent requests.

    :param strict: raise for unsupported classes and invalid parameters;
        when False such plugins are None (used to describe a profile)
    :raises UnsupportedProfileClass:
    :raises ProfileSyntaxError:
    """

    def __init__(self, definition, strict=True):
        if strict:
            unsupported = registry.unsupported_classes(definition)
            if unsupported:
                class_id, reason = unsupported[0]
                raise errors.UnsupportedProfileClass(
                    definition.profile_id, class_id, reason)
        self.definition = definition
        self.strict = strict
        pid = definition.profile_id
        self.inputs = [
            self._make(registry.input_class, item.class_id, pid,
                       item.input_id, item.params)
            for item in definition.inputs]
        self.outputs = [
            self._make(registry.output_class, item.class_id, pid,
                       item.output_id, item.params)
            for item in definition.outputs]
        self.policy_sets = {}
        for set_id in definition.policy_set_ids():
            compiled = []
            for policy in definition.policy_sets[set_id].policies:
                default = self._make(
                    registry.default_class, policy.default_class, pid,
                    policy.default_params, policy.qualified_id,
                    policy.default_name)
                constraint = self._make(
                    registry.constraint_class, policy.constraint_class, pid,
                    policy.constraint_params, policy.qualified_id,
                    policy.constraint_name)
                compiled.append(CompiledPolicy(policy, default, constraint))
            self.policy_sets[set_id] = compiled

    def _make(self, lookup, class_id, profile_id, *args):
        try:
            return lookup(class_id, profile_id)(*args)
        except (errors.UnsupportedProfileClass,
                errors.ProfileSyntaxError) as e:
            if self.strict:
                raise
            logger.debug("Profile %s: %s", profile_id, e)
            return None


class _LazyCompiled:
    """Definition whose plugins are instantiated on first use.

    Loading succeeds for profiles with unsupported classes (they list and
    describe, design 15.7), enrollment fails closed when it resolves them.
    """

    __slots__ = ('definition', '_compiled', '_lock')

    def __init__(self, definition):
        self.definition = definition
        self._compiled = None
        self._lock = threading.Lock()

    def resolve(self):
        """Return the strict :class:`CompiledProfile`.

        :raises UnsupportedProfileClass:
        :raises ProfileSyntaxError:
        """
        if self._compiled is None:
            with self._lock:
                if self._compiled is None:
                    self._compiled = CompiledProfile(self.definition)
        return self._compiled


def _stored_digest(record):
    """SHA-256 of what a profile entry stores (``classId`` and text).

    Two reads of the entry with the same digest parse to the same
    definition, so the parsed definition (and its compiled plugins) is
    reused only for an unchanged entry.
    """
    digest = hashlib.sha256((record.class_id or '').encode('utf-8'))
    digest.update(b'\x00')
    digest.update(bytes(record.config or b''))
    return digest.digest()


class _ProfileCache:
    """Bounded LRU ``profile_id -> (stored digest, _LazyCompiled)``.

    The cache only saves parsing and plugin instantiation: every
    :meth:`ProfileEngine.load` reads the profile entry and uses a cached
    definition only when the stored ``classId`` and text are unchanged
    (:func:`_stored_digest`). It never answers on its own, so changes
    made by another process or server (``certprofile-mod``, ``-del``,
    ``-import``, enable and disable) apply to the next request
    (T1-R3-01, ``doc/ng/ca-design.md`` 11).
    """

    def __init__(self, maxsize=MAX_CACHED_PROFILES):
        self._maxsize = maxsize
        self._lock = threading.Lock()
        self._data = collections.OrderedDict()

    def get(self, profile_id):
        """Return ``(stored digest, lazy)`` or None."""
        with self._lock:
            entry = self._data.get(profile_id)
            if entry is not None:
                self._data.move_to_end(profile_id)
        return entry

    def put(self, profile_id, digest, lazy):
        with self._lock:
            self._data[profile_id] = (digest, lazy)
            self._data.move_to_end(profile_id)
            while len(self._data) > self._maxsize:
                self._data.popitem(last=False)

    def invalidate(self, profile_id=None):
        with self._lock:
            if profile_id is None:
                self._data.clear()
            else:
                self._data.pop(profile_id, None)


class ProfileEngine:
    """Thread-safe profile service.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime` (uses
        ``runtime.config``, ``runtime.repositories.profiles`` and, for
        import validation, ``runtime.repositories.roles``)
    """

    def __init__(self, runtime):
        self.runtime = runtime
        # [ca] profile_cache_ttl is accepted for existing configurations
        # but no longer used: profiles are read on every request
        self._cache = _ProfileCache()

    # -- storage helpers ------------------------------------------------

    @property
    def _repository(self):
        return self.runtime.repositories.profiles

    def _record(self, profile_id):
        """Return the stored record or raise ``ProfileNotFoundException``."""
        if not _check_profile_id(profile_id):
            raise _not_found(str(profile_id)[:64])
        try:
            return self._repository.get(profile_id)
        except errors.EntryNotFound:
            raise _not_found(profile_id)

    @staticmethod
    def _definition(record):
        try:
            return model.ProfileDefinition.from_text(
                record.profile_id, record.class_id or '', record.config)
        except errors.ProfileSyntaxError as e:
            raise errors.ProfileError("Profile %s cannot be loaded: %s"
                                      % (record.profile_id, e))

    def invalidate(self, profile_id=None):
        """Drop cached profiles (all when *profile_id* is None)."""
        self._cache.invalidate(profile_id)

    # -- loading ----------------------------------------------------------

    def _load_lazy(self, profile_id):
        try:
            record = self._record(profile_id)
        except errors.ProfileNotFoundException:
            if isinstance(profile_id, str):
                self._cache.invalidate(profile_id)
            raise
        digest = _stored_digest(record)
        cached = self._cache.get(record.profile_id)
        if cached is not None and cached[0] == digest:
            return cached[1]
        try:
            definition = self._definition(record)
        except errors.ProfileError:
            self._cache.invalidate(record.profile_id)
            raise
        lazy = _LazyCompiled(definition)
        self._cache.put(record.profile_id, digest, lazy)
        return lazy

    def load(self, profile_id):
        """Return the parsed :class:`~.model.ProfileDefinition`.

        The profile entry is read on every call (one base read): its
        constraints, defaults and ``enable`` flag change in other
        processes (mod_wsgi runs several, :meth:`invalidate` is per
        process) and on other servers, and enrollment must apply what is
        stored now. The parsed definition and its compiled plugins are
        reused while the stored ``classId`` and text are unchanged.

        :raises ProfileNotFoundException:
        :raises ProfileError: for stored text that cannot be parsed
        """
        return self._load_lazy(profile_id).definition

    def compile(self, definition):
        """Return the strict :class:`CompiledProfile` of *definition*.

        The compiled plugins of a definition returned by :meth:`load`
        are reused (by class and canonical text, so never for another
        version of the profile).

        :raises UnsupportedProfileClass:
        :raises ProfileSyntaxError: for invalid parameters
        """
        if not isinstance(definition, model.ProfileDefinition):
            raise errors.CAValueError("expected a ProfileDefinition")
        cached = self._cache.get(definition.profile_id)
        if cached is not None:
            loaded = cached[1].definition
            if loaded is definition or (
                    loaded.class_id == definition.class_id and
                    loaded.config_digest == definition.config_digest):
                return cached[1].resolve()
        return CompiledProfile(definition)

    # -- listing and description --------------------------------------

    def list(self, start=0, size=20, visible=None, enabled=None,
             enabled_by=None):
        """Return ``(records, total)`` in the repository's directory order.

        Dogtag pages its profiles in LDAP load order, and the order
        decides which profiles the first page shows. Filters reproduce
        ``ProfileBase.listProfiles``; profiles whose text cannot be
        parsed are skipped (Dogtag cannot load them).
        """
        for value, what in ((start, 'start'), (size, 'size')):
            if isinstance(value, bool) or not isinstance(value, int) or \
                    value < 0:
                raise errors.CAValueError("invalid %s %r" % (what, value))
        results = []
        for record in self._repository.list():
            try:
                definition = self._definition(record)
            except errors.ProfileError as e:
                logger.warning("Profile: %s", e)
                continue
            if visible is not None and definition.visible != bool(visible):
                continue
            if enabled is not None and definition.enabled != bool(enabled):
                continue
            if enabled_by is not None and \
                    (definition.enabled_by or '') != enabled_by:
                continue
            results.append(record)
        return results[start:start + size], len(results)

    def summary(self, record):
        """ProfileDataInfo values of *record* (without ``profileURL``).

        ``profileEnableBy`` is the stored ``enableBy`` also for disabled
        profiles (``GOLD/rest/profiles/02``).
        """
        definition = self._definition(record)
        return {
            'profileId': record.profile_id,
            'profileName': definition.name,
            'profileDescription': definition.description,
            'profileVisible': definition.visible,
            'profileEnable': definition.enabled,
            'profileEnableBy': definition.enabled_by or '',
        }

    def describe(self, profile_id):
        """Return the ProfileData JSON-ready dict (``GET /profiles/{id}``).

        Unsupported plugins are described by class id only.
        """
        definition = self.load(profile_id)
        compiled = CompiledProfile(definition, strict=False)
        env = self._description_env()
        policy_sets = {}
        for set_id in definition.policy_set_ids():
            policy_sets[set_id] = [_describe_policy(policy, env)
                                   for policy in compiled.policy_sets[set_id]]
        inputs = []
        for item, plugin in zip(definition.inputs, compiled.inputs):
            if plugin is None:
                inputs.append({'id': item.input_id, 'ClassID': item.class_id,
                               'Name': item.name or '',
                               'ConfigAttribute': [], 'Attribute': []})
                continue
            entry = plugin.descriptor()
            entry['Attribute'] = [
                {'name': a['name'], 'Descriptor': a['Descriptor']}
                for a in entry['Attribute'] if 'Descriptor' in a]
            inputs.append(entry)
        outputs = []
        for item, plugin in zip(definition.outputs, compiled.outputs):
            if plugin is None:
                outputs.append({'id': item.output_id, 'name': item.name or '',
                                'classId': item.class_id, 'attributes': []})
                continue
            entry = plugin.descriptor()
            entry['attributes'] = [
                {'name': a['name'], 'Descriptor': a['Descriptor']}
                for a in entry['attributes']]
            outputs.append(entry)
        return {
            'id': definition.profile_id,
            'classId': definition.class_id,
            'name': definition.name,
            'description': definition.description,
            'enabled': definition.enabled,
            'visible': definition.visible,
            'enabledBy': definition.enabled_by or '',
            'authenticatorId': definition.auth_instance_id,
            'authzAcl': definition.authz_acl,
            'renewal': definition.renewal,
            'xmloutput': _java.parse_boolean(
                definition.properties.get(KEY_XML_OUTPUT, 'false')),
            'inputs': inputs,
            'outputs': outputs,
            'policySets': policy_sets,
        }

    def _description_env(self):
        """``config``/``authority`` for CA dependent descriptions.

        Dogtag describes with the host CA (``engine.getCA()``); without an
        authority service (tests, early start) RSA defaults are used.
        """
        authority = None
        try:
            authority = self.runtime.authorities.host_authority().info()
        except Exception as e:  # service unavailable: describe anyway
            logger.debug("Profile description without host CA: %r", e)
        return types.SimpleNamespace(config=self.runtime.config,
                                     authority=authority)

    # -- raw text ---------------------------------------------------------

    def get_raw(self, profile_id):
        """Return the raw text with ``profileId``/``classId`` lines."""
        record = self._record(profile_id)
        try:
            properties = parser.parse_stored_profile(record.config)
        except errors.ProfileSyntaxError as e:
            raise errors.ProfileError("Profile %s cannot be loaded: %s"
                                      % (profile_id, e))
        return parser.render_raw_profile(record.profile_id,
                                         record.class_id or '', properties)

    def _dogtag_peers_present(self):
        """True while Dogtag CA servers exist (fail closed on errors)."""
        try:
            return bool(self.runtime.repositories.roles.dogtag_ca_servers())
        except Exception as e:  # storage errors: assume Dogtag peers
            logger.warning("Cannot determine Dogtag CA peers, assuming "
                           "they exist: %s", e)
            return True

    def validate_profile(self, profile_id, class_id, properties,
                         dogtag_compatible=None, prefix=PREFIX_CREATE):
        """Import validation: parse and instantiate every plugin.

        Rejects unknown profile classes, unsupported or unknown plugin
        classes (``externalProcessConstraintImpl`` included), invalid
        parameters, list items with blanks (Dogtag 11.9 would not strip
        them) and, while Dogtag CA servers exist, the 11.10
        ``allowedKeys`` syntax.

        :param dogtag_compatible: True/False, or None to ask the topology
        :param prefix: :data:`PREFIX_CREATE` (Dogtag ``createProfileRaw``:
            ``Unable to create profile: <reason>``) or an empty string
            (``modifyProfileRaw``)
        :raises BadRequestException: ``<prefix>Invalid profile data:
            <reason>``
        """
        prefix = '%s%s: ' % (prefix, MSG_INVALID_DATA)
        if class_id not in constants.PROFILE_CLASS_IDS:
            raise errors.BadRequestException(
                '%sUnsupported profile class %s'
                % (prefix, str(class_id)[:64]))
        try:
            definition = model.ProfileDefinition.from_properties(
                profile_id, class_id, dict(properties))
        except errors.ProfileSyntaxError as e:
            raise errors.BadRequestException(prefix + str(e))
        problems = definition.lint()
        if problems:
            raise errors.BadRequestException(prefix + problems[0])
        unsupported = registry.unsupported_classes(definition)
        if unsupported:
            cid, why = unsupported[0]
            raise errors.BadRequestException(
                '%sProfile %s uses unsupported class %s (%s)'
                % (prefix, profile_id, cid, why))
        try:
            compiled = CompiledProfile(definition)
        except errors.ProfileError as e:
            raise errors.BadRequestException(prefix + str(e))
        if dogtag_compatible is None:
            dogtag_compatible = self._dogtag_peers_present()
        if dogtag_compatible:
            for policies in compiled.policy_sets.values():
                for policy in policies:
                    if getattr(policy.constraint, 'uses_allowed_keys',
                               False):
                        raise errors.BadRequestException(
                            '%spolicy %s: allowedKeys requires Dogtag '
                            '11.10; use keyType/keyParameters while '
                            'Dogtag CA servers exist'
                            % (prefix, policy.definition.qualified_id))
        return definition

    def create_raw(self, data, agent, dogtag_compatible=None):
        """Create a profile from raw text; it is stored disabled.

        :returns: the stored text with ``profileId``/``classId`` lines
            (sorted, ``enable=false``; ``GOLD/rest/profiles/09``)
        :raises ConflictingOperationException: when it exists
        :raises BadRequestException: invalid text or classes
        """
        _check_agent(agent)
        raw = parser.parse_raw_profile(data)
        if self._repository.exists(raw.profile_id):
            raise errors.ConflictingOperationException(MSG_PROFILE_EXISTS)
        self.validate_profile(raw.profile_id, raw.class_id, raw.properties,
                              dogtag_compatible)
        properties = dict(raw.properties)
        properties[model.KEY_ENABLE] = 'false'
        try:
            text = parser.serialize_properties(properties)
        except (errors.CAValueError, errors.ProfileSyntaxError) as e:
            raise errors.BadRequestException(PREFIX_CREATE + str(e))
        try:
            self._repository.add(raw.profile_id, raw.class_id, text)
        except errors.EntryExists:
            raise errors.ConflictingOperationException(MSG_PROFILE_EXISTS)
        self._cache.invalidate(raw.profile_id)
        logger.info("Profile %s created by %s", raw.profile_id, agent)
        return parser.render_raw_profile(raw.profile_id, raw.class_id,
                                         properties)

    def update_raw(self, profile_id, data, agent, dogtag_compatible=None):
        """Replace a disabled profile's text.

        ``profileId``/``classId`` lines are ignored (the class never
        changes); the stored profile is disabled (``enable=false``) so
        that the text cannot enable it.

        :returns: the stored text (sorted)
        :raises ProfileNotFoundException:
        :raises ConflictingOperationException: when enabled
        :raises BadRequestException: invalid text or classes
        """
        _check_agent(agent)
        record = self._record(profile_id)
        if record.enabled:
            raise errors.ConflictingOperationException(MSG_UPDATE_ENABLED)
        raw = parser.parse_raw_profile(data, profile_id=profile_id)
        class_id = record.class_id or constants.PROFILE_DEFAULT_CLASS_ID
        self.validate_profile(profile_id, class_id, raw.properties,
                              dogtag_compatible, prefix='')
        properties = dict(raw.properties)
        properties[model.KEY_ENABLE] = 'false'
        try:
            text = parser.serialize_properties(properties)
        except (errors.CAValueError, errors.ProfileSyntaxError) as e:
            raise errors.BadRequestException(PREFIX_MODIFY + str(e))
        try:
            self._repository.update(profile_id, text)
        except errors.EntryNotFound:
            raise _not_found(profile_id)
        self._cache.invalidate(profile_id)
        logger.info("Profile %s updated by %s", profile_id, agent)
        return text

    def set_enabled(self, profile_id, enabled, agent):
        """Enable or disable; a no-op change is a 409.

        Enabling records ``enableBy``; disabling keeps it, like Dogtag.
        """
        _check_agent(agent)
        if not isinstance(enabled, bool):
            raise errors.BadRequestException(MSG_INVALID_OPERATION)
        record = self._record(profile_id)
        definition = self._definition(record)
        if enabled and definition.enabled:
            raise errors.ConflictingOperationException(MSG_ALREADY_ENABLED)
        if not enabled and not definition.enabled:
            raise errors.ConflictingOperationException(MSG_ALREADY_DISABLED)
        text = parser.serialize_properties(
            definition.with_enabled(enabled, agent))
        try:
            self._repository.update(profile_id, text)
        except errors.EntryNotFound:
            raise _not_found(profile_id)
        self._cache.invalidate(profile_id)
        logger.info("Profile %s %s by %s", profile_id,
                    'enabled' if enabled else 'disabled', agent)

    def delete(self, profile_id, agent):
        """Delete a disabled profile.

        :raises ProfileNotFoundException:
        :raises ConflictingOperationException: when enabled
        """
        _check_agent(agent)
        record = self._record(profile_id)
        if record.enabled:
            raise errors.ConflictingOperationException(
                'Cannot delete profile `%s`.  Profile must be disabled '
                'first.' % profile_id)
        try:
            self._repository.delete(profile_id)
        except errors.EntryNotFound:
            raise _not_found(profile_id)
        self._cache.invalidate(profile_id)
        logger.info("Profile %s deleted by %s", profile_id, agent)

    # -- enrollment -------------------------------------------------------

    def enrollment_template(self, profile_id):
        """Return the CertEnrollmentRequest template (design 9.4.5).

        :raises BadRequestException: for an unknown profile
        :raises UnsupportedProfileClass: for an unsupported input class
        """
        try:
            definition = self.load(profile_id)
        except errors.ProfileNotFoundException:
            raise errors.BadRequestException(
                'Unable to get enrollment template for %s: Profile not found'
                % str(profile_id)[:64])
        compiled = self.compile(definition)
        return {
            'ProfileID': definition.profile_id,
            'Renewal': definition.renewal,
            'RemoteHost': '',
            'RemoteAddress': '',
            'Input': [i.descriptor() for i in compiled.inputs],
            'Output': [],
            'Attributes': {'Attribute': []},
        }

    @staticmethod
    def default_certinfo(ctx):
        """Fill unset template fields (``setDefaultCertInfo``).

        Version 3, the issuer's subject DER, the profile's
        ``defaultSubjectName`` (else an empty Name) and an empty extension
        list. Serial number, validity and signing algorithm stay unset
        unless the caller or a default sets them (design 18.1.1 steps 4
        and 7).

        :raises ProfileError: for an invalid ``defaultSubjectName``
        """
        info = ctx.certinfo
        if info.version is None:
            info.version = 3
        if info.issuer is None and ctx.authority is not None:
            info.issuer = ctx.authority.subject
        if info.subject is None:
            default_subject = ctx.profile.default_subject_name
            try:
                info.subject = names.name_from_dogtag_string(
                    default_subject) if default_subject else b'\x30\x00'
            except errors.CAValueError:
                raise errors.ProfileError(
                    "Invalid defaultSubjectName in profile %s"
                    % ctx.profile.profile_id)
        if info.extensions is None:
            info.extensions = []

    def process(self, ctx, input_values):
        """Run inputs, defaults and constraints on *ctx*.

        Order (``CertProcessor.populateRequests`` and ``submit``):

        1. store the submitted values of every input's value names
           (``setInputsIntoRequest``);
        2. copy ``ctx.auth_token.to_extdata()``; requests of
           ``Registration Manager Agents`` get ``requestOwner`` = uid;
        3. ``profile``, ``profileId``, ``profileApprovedBy`` and the
           policy set of ``req_seq_num`` (``profileSetId``;
           ``Policy Set Not Found`` when it does not exist);
        4. every input's ``populate`` (the CSR is parsed here), every
           default's ``populate`` and every constraint's ``validate``, in
           list order; the first rejection stops processing;
        5. a template without public key is rejected
           (``CMS_PROFILE_EMPTY_KEY``).

        :param ctx: :class:`~ipaserver.ca.profile.context.EnrollmentContext`
        :param input_values: ``{attribute name: value}`` of the request
        :raises PolicyRejected: (see the module documentation)
        :raises ProfileError, UnsupportedProfileClass, BadRequestException:
        """
        if not isinstance(input_values, dict):
            raise errors.CAValueError("input values must be a dict")
        definition = ctx.profile
        compiled = self.compile(definition)
        self.default_certinfo(ctx)
        ext = ctx.request_ext
        stored = [item.store_values(ext, input_values)
                  for item in compiled.inputs]
        token = ctx.auth_token
        if token is not None:
            if not isinstance(token, AuthToken):
                raise errors.CAValueError("auth_token must be an AuthToken")
            values = token.to_extdata()
            for key, value in values.items():
                ext.set(key, value)
            if values.get('auth_token.group') == RA_GROUP:
                ext.set(ARG_REQUEST_OWNER, token.uid)
        ext.set(ARG_PROFILE, 'true')
        ext.set(ARG_PROFILE_ID, definition.profile_id)
        ext.set(ARG_PROFILE_APPROVED_BY, definition.enabled_by or '')
        try:
            sequence = ext.get_int(REQ_SEQ_NUM) or 0
        except errors.CodecError:
            raise errors.ProfileError("Invalid %s" % REQ_SEQ_NUM)
        try:
            policy_set = definition.policy_set_for(sequence)
        except errors.CAValueError:
            raise errors.ProfileError("Invalid %s" % REQ_SEQ_NUM)
        ctx.policy_set = policy_set
        ext.set(ARG_PROFILE_SET_ID, policy_set.set_id)
        for item, values in zip(compiled.inputs, stored):
            item.populate(ctx, values)
        policies = compiled.policy_sets[policy_set.set_id]
        for policy in policies:
            logger.debug("Profile %s: default %s (%s)",
                         definition.profile_id,
                         policy.definition.qualified_id,
                         policy.default.class_id)
            policy.default.populate(ctx)
        for policy in policies:
            policy.constraint.validate(ctx)
        if not ctx.certinfo.public_key_info:
            raise errors.PolicyRejected(MSG_EMPTY_KEY)

    def apply_approval(self, ctx):
        """Agent approval of a pending request (``RequestProcessor``).

        Dogtag's ``updateValues`` calls every default's ``setValue`` with
        the values of the submitted review, then validates every
        constraint again. ng does not accept values from the review
        (design 9.4.5: only the path id is used), so the values stay
        those of :meth:`process`; what remains observable is that the
        extension defaults which rebuild their extension in ``setValue``
        (``replaceExtension``) move it to the end, in policy order
        (``GOLD/requests/enrollment-agent-approved-caServerCert``: AKI,
        SAN, AIA, KU, EKU). Constraints are validated again with the
        current clock.

        :param ctx: context of the stored request after :meth:`process`
        :raises PolicyRejected: from a constraint
        """
        compiled = self.compile(ctx.profile)
        set_id = ctx.request_ext.get(ARG_PROFILE_SET_ID)
        if set_id not in compiled.policy_sets:
            raise errors.ProfileError("Policy Set Not Found")
        policies = compiled.policy_sets[set_id]
        extensions = ctx.certinfo.extensions
        for policy in policies:
            oid = _rebuilt_extension_oid(policy.default)
            if oid is None:
                continue
            for index, ext in enumerate(extensions):
                if ext.oid == oid:
                    extensions.append(extensions.pop(index))
                    break
        for policy in policies:
            policy.constraint.validate(ctx)
        if not ctx.certinfo.public_key_info:
            raise errors.PolicyRejected(MSG_EMPTY_KEY)

    def review_policy_sets(self, ctx):
        """CertReviewResponse ``ProfilePolicySet`` (design 9.4.5).

        :param ctx: context of the stored request (template and ExtData)
        """
        compiled = self.compile(ctx.profile)
        set_id = ctx.request_ext.get(ARG_PROFILE_SET_ID)
        if set_id not in compiled.policy_sets:
            try:
                sequence = ctx.request_ext.get_int(REQ_SEQ_NUM) or 0
            except errors.CodecError:
                sequence = 0
            set_id = ctx.profile.policy_set_for(sequence).set_id
        policies = []
        for policy in compiled.policy_sets[set_id]:
            policies.append({
                'id': policy.definition.policy_id,
                'def': {
                    'name': policy.definition.default_name,
                    'text': policy.default.context_text(ctx),
                    'attributes': policy.default.value_attributes(ctx),
                    'params': [],
                },
                'constraint': {
                    'name': policy.definition.constraint_name,
                    'text': policy.constraint.text(),
                    'classId': policy.constraint.java_class,
                    'constraints': policy.constraint.config_entries(),
                },
            })
        return [{'policies': policies}]

    def review_inputs(self, ctx):
        """CertReviewResponse ``Input`` entries (stored values only)."""
        compiled = self.compile(ctx.profile)
        return [item.review_entry(ctx.request_ext)
                for item in compiled.inputs]


#: defaults whose Dogtag ``setValue`` ends in ``replaceExtension`` of the
#: extension they own (``P/ca/.../profile/def/*.java``)
REBUILT_ON_SET_VALUE = {
    'authInfoAccessExtDefaultImpl': constants.OID_AUTHORITY_INFO_ACCESS,
    'basicConstraintsExtDefaultImpl': constants.OID_BASIC_CONSTRAINTS,
    'crlDistributionPointsExtDefaultImpl':
        constants.OID_CRL_DISTRIBUTION_POINTS,
    'certificatePoliciesExtDefaultImpl': constants.OID_CERTIFICATE_POLICIES,
    'extendedKeyUsageExtDefaultImpl': constants.OID_EXTENDED_KEY_USAGE,
    'freshestCRLExtDefaultImpl': constants.OID_FRESHEST_CRL,
    'inhibitAnyPolicyExtDefaultImpl': constants.OID_INHIBIT_ANY_POLICY,
    'issuerAltNameExtDefaultImpl': constants.OID_ISSUER_ALT_NAME,
    'keyUsageExtDefaultImpl': constants.OID_KEY_USAGE,
    'nscCommentExtDefaultImpl': constants.OID_NS_COMMENT,
    'nsCertTypeExtDefaultImpl': constants.OID_NS_CERT_TYPE,
    'nameConstraintsExtDefaultImpl': constants.OID_NAME_CONSTRAINTS,
    'policyConstraintsExtDefaultImpl': constants.OID_POLICY_CONSTRAINTS,
    'policyMappingsExtDefaultImpl': constants.OID_POLICY_MAPPINGS,
    'privateKeyPeriodExtDefaultImpl':
        constants.OID_PRIVATE_KEY_USAGE_PERIOD,
    'subjectAltNameExtDefaultImpl': constants.OID_SUBJECT_ALT_NAME,
    'subjectDirAttributesExtDefaultImpl':
        constants.OID_SUBJECT_DIRECTORY_ATTRIBUTES,
    'subjectInfoAccessExtDefaultImpl': constants.OID_SUBJECT_INFO_ACCESS,
}


def _rebuilt_extension_oid(default):
    """OID of the extension *default* rebuilds on approval, or None."""
    if default.class_id == 'genericExtDefaultImpl':
        return default.config('genericExtOID') or None
    return REBUILT_ON_SET_VALUE.get(default.class_id)


def _describe_policy(policy, env):
    """ProfileData policy entry (``GOLD/rest/profiles/04``)."""
    definition = policy.definition
    default = policy.default
    constraint = policy.constraint
    if default is None:
        default_entry = {
            'name': definition.default_name,
            'classId': definition.default_class,
            'text': '',
            'attributes': [],
            'params': [{'name': k, 'value': v} for k, v in
                       sorted(definition.default_params.items())],
        }
    else:
        default_entry = {
            'name': definition.default_name,
            'classId': default.class_id,
            'text': default.context_text(env),
            'attributes': [{'name': name, 'Descriptor': desc.to_dict()}
                           for name, desc in default.value_descriptors(env)],
            'params': [{'name': name, 'value': default.config(name)}
                       for name in default.config_names()],
        }
    if constraint is None:
        constraint_entry = {
            'name': definition.constraint_name,
            'text': '',
            'classId': definition.constraint_class,
            'constraints': [],
        }
    else:
        constraint_entry = {
            'name': definition.constraint_name,
            'text': constraint.text(),
            'classId': constraint.class_id,
            'constraints': constraint.config_entries(),
        }
    return {'id': definition.policy_id, 'def': default_entry,
            'constraint': constraint_entry}
