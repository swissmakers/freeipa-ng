#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Profile definition model (``doc/ng/ca-design.md`` 15.3).

Built from a properties dict with the structure rules of
``Profile.init`` (``P/ca/src/main/java/com/netscape/cms/profile/common/
Profile.java:250-380``):

* lists (``input.list``, ``output.list``, ``updater.list``,
  ``policyset.list``, ``policyset.<set>.list``) are comma separated;
  empty items are dropped (``StringTokenizer``) and surrounding blanks
  are stripped (Dogtag would fail to load such a profile; import
  validation reports them, :meth:`ProfileDefinition.lint`);
* every listed input, output, updater and policy must define its
  ``class_id`` (``ProfileSyntaxError`` otherwise);
* a policy set whose list is empty does not exist (Dogtag only creates
  the set when its first policy is created); duplicate ids are kept, as
  Dogtag runs them twice;
* the policy set used for the *n*-th request of an enrollment is the
  *n*-th key of Dogtag's policy set ``Hashtable``
  (``EnrollProfile.getPolicySetId:431``); see :mod:`._java`.

Owner: W1-profile.
"""

import hashlib
import logging

from ipaserver.ca import errors
from ipaserver.ca.profile import _java, parser

logger = logging.getLogger(__name__)

KEY_NAME = 'name'
KEY_DESC = 'desc'
KEY_VISIBLE = 'visible'
KEY_ENABLE = 'enable'
KEY_ENABLE_BY = 'enableBy'
KEY_RENEWAL = 'renewal'
KEY_AUTH_INSTANCE = 'auth.instance_id'
KEY_AUTHZ_ACL = 'authz.acl'
KEY_INPUT_LIST = 'input.list'
KEY_OUTPUT_LIST = 'output.list'
KEY_UPDATER_LIST = 'updater.list'
KEY_POLICYSET_LIST = 'policyset.list'
KEY_DEFAULT_SUBJECT = 'defaultSubjectName'

#: bound on list lengths (inputs, outputs, policies, sets)
MAX_LIST_ITEMS = 256


def _split_list(text):
    """``StringTokenizer(text, ",")`` with blanks stripped."""
    return [item.strip() for item in text.split(',') if item.strip()]


def _raw_list(text):
    """``StringTokenizer(text, ",")`` tokens exactly as Dogtag sees them."""
    return [item for item in text.split(',') if item]


def _params(properties, prefix):
    """Return ``{name: value}`` of every ``<prefix>params.<name>`` key."""
    start = prefix + 'params.'
    return {key[len(start):]: value for key, value in properties.items()
            if key.startswith(start) and len(key) > len(start)}


def _config_boolean(properties, key, default):
    """``ConfigStore.getBoolean(key, default)``; invalid values -> None."""
    value = properties.get(key)
    if value is None or value == '':
        return default
    if value.lower() == 'true':
        return True
    if value.lower() == 'false':
        return False
    return None


class PolicyDefinition:
    """One ``policyset.<set>.<n>`` entry (default + constraint)."""

    __slots__ = ('policy_id', 'set_id', 'default_class', 'default_name',
                 'default_params', 'constraint_class', 'constraint_name',
                 'constraint_params')

    def __init__(self, policy_id, default_class, default_name,
                 default_params, constraint_class, constraint_name,
                 constraint_params, set_id=None):
        self.policy_id = policy_id
        self.set_id = set_id
        self.default_class = default_class
        self.default_name = default_name
        self.default_params = dict(default_params)
        self.constraint_class = constraint_class
        self.constraint_name = constraint_name
        self.constraint_params = dict(constraint_params)

    @property
    def qualified_id(self):
        """``<set>.<n>`` used in messages and errors."""
        if self.set_id:
            return '%s.%s' % (self.set_id, self.policy_id)
        return self.policy_id

    def __repr__(self):
        return 'PolicyDefinition(%r, %r, %r)' % (
            self.qualified_id, self.default_class, self.constraint_class)


class PolicySet:
    """Ordered policies of one policy set."""

    __slots__ = ('set_id', 'policies')

    def __init__(self, set_id, policies):
        self.set_id = set_id
        self.policies = list(policies)

    def __repr__(self):
        return 'PolicySet(%r, %d policies)' % (self.set_id,
                                               len(self.policies))


class InputDefinition:
    """One ``input.<id>`` entry."""

    __slots__ = ('input_id', 'class_id', 'name', 'params')

    def __init__(self, input_id, class_id, name=None, params=None):
        self.input_id = input_id
        self.class_id = class_id
        self.name = name
        self.params = dict(params or {})

    def __repr__(self):
        return 'InputDefinition(%r, %r)' % (self.input_id, self.class_id)


class OutputDefinition:
    """One ``output.<id>`` entry."""

    __slots__ = ('output_id', 'class_id', 'name', 'params')

    def __init__(self, output_id, class_id, name=None, params=None):
        self.output_id = output_id
        self.class_id = class_id
        self.name = name
        self.params = dict(params or {})

    def __repr__(self):
        return 'OutputDefinition(%r, %r)' % (self.output_id, self.class_id)


class UpdaterDefinition:
    """One ``updater.<id>`` entry."""

    __slots__ = ('updater_id', 'class_id', 'params')

    def __init__(self, updater_id, class_id, params=None):
        self.updater_id = updater_id
        self.class_id = class_id
        self.params = dict(params or {})

    def __repr__(self):
        return 'UpdaterDefinition(%r, %r)' % (self.updater_id,
                                              self.class_id)


def _require_class(properties, key, what):
    value = properties.get(key)
    if value is None:
        raise errors.ProfileSyntaxError("%s has no class_id (%s)"
                                        % (what, key))
    if not value:
        raise errors.ProfileSyntaxError("%s has an empty class_id (%s)"
                                        % (what, key))
    return value


def _bounded(items, what):
    if len(items) > MAX_LIST_ITEMS:
        raise errors.ProfileSyntaxError("too many %s (%d > %d)"
                                        % (what, len(items),
                                           MAX_LIST_ITEMS))
    return items


class ProfileDefinition:
    """Parsed profile (immutable after construction).

    :ivar profile_id: profile id (entry RDN)
    :ivar class_id: profile class (``caEnrollImpl`` ...)
    :ivar properties: dict of the profile text (without
        ``profileId``/``classId``)
    :ivar config_digest: SHA-256 hex digest of the canonical text
    """

    def __init__(self, profile_id, class_id, properties):
        if not isinstance(profile_id, str) or not profile_id:
            raise errors.ProfileSyntaxError("profile id required")
        if not isinstance(class_id, str) or not class_id:
            raise errors.ProfileSyntaxError("Missing class ID")
        if not isinstance(properties, dict):
            raise errors.ProfileSyntaxError("profile properties must be "
                                            "a dict")
        for key, value in properties.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise errors.ProfileSyntaxError(
                    "profile properties must be text")
        props = parser.strip_virtual_keys(properties)
        self.profile_id = profile_id
        self.class_id = class_id
        self.properties = props
        self.name = props.get(KEY_NAME, '')
        self.description = props.get(KEY_DESC, '')
        visible = _config_boolean(props, KEY_VISIBLE, False)
        self.visible = bool(visible)
        # AbstractProfileSubsystem.isProfileEnable: Boolean.valueOf
        self.enabled = _java.parse_boolean(props.get(KEY_ENABLE))
        self.enabled_by = props.get(KEY_ENABLE_BY) or None
        self.renewal = _java.parse_boolean(props.get(KEY_RENEWAL, 'false'))
        auth = props.get(KEY_AUTH_INSTANCE)
        self.auth_instance_id = auth or None
        self.authz_acl = props.get(KEY_AUTHZ_ACL, '')
        self.default_subject_name = props.get(KEY_DEFAULT_SUBJECT, '')
        self.inputs = self._parse_inputs(props)
        self.outputs = self._parse_outputs(props)
        self.updaters = self._parse_updaters(props)
        self.policy_sets, self._set_order = self._parse_policy_sets(props)
        self.config_digest = hashlib.sha256(
            parser.serialize_properties(props)).hexdigest()

    # -- construction -----------------------------------------------------

    @classmethod
    def from_properties(cls, profile_id, class_id, properties):
        """Build a definition from a properties dict.

        :raises ProfileSyntaxError: for structural errors
        """
        return cls(profile_id, class_id, properties)

    @classmethod
    def from_text(cls, profile_id, class_id, data):
        """Build a definition from stored ``certProfileConfig`` text."""
        return cls(profile_id, class_id, parser.parse_stored_profile(data))

    @staticmethod
    def _parse_inputs(props):
        inputs = []
        ids = _bounded(_split_list(props.get(KEY_INPUT_LIST, '')),
                       'inputs')
        for input_id in ids:
            prefix = 'input.%s.' % input_id
            class_id = _require_class(props, prefix + 'class_id',
                                      'input %s' % input_id)
            inputs.append(InputDefinition(
                input_id, class_id, props.get(prefix + 'name'),
                _params(props, prefix)))
        return inputs

    @staticmethod
    def _parse_outputs(props):
        outputs = []
        ids = _bounded(_split_list(props.get(KEY_OUTPUT_LIST, '')),
                       'outputs')
        for output_id in ids:
            prefix = 'output.%s.' % output_id
            class_id = _require_class(props, prefix + 'class_id',
                                      'output %s' % output_id)
            outputs.append(OutputDefinition(
                output_id, class_id, props.get(prefix + 'name'),
                _params(props, prefix)))
        return outputs

    @staticmethod
    def _parse_updaters(props):
        updaters = []
        ids = _bounded(_split_list(props.get(KEY_UPDATER_LIST, '')),
                       'updaters')
        for updater_id in ids:
            prefix = 'updater.%s.' % updater_id
            class_id = _require_class(props, prefix + 'class_id',
                                      'updater %s' % updater_id)
            updaters.append(UpdaterDefinition(updater_id, class_id,
                                              _params(props, prefix)))
        return updaters

    @staticmethod
    def _parse_policy_sets(props):
        sets = {}
        order = _java.HashtableOrder()
        set_ids = _bounded(_split_list(props.get(KEY_POLICYSET_LIST, '')),
                           'policy sets')
        total = 0
        for set_id in set_ids:
            policy_ids = _split_list(props.get('policyset.%s.list'
                                               % set_id, ''))
            for policy_id in policy_ids:
                prefix = 'policyset.%s.%s.' % (set_id, policy_id)
                what = 'policy %s.%s' % (set_id, policy_id)
                default_class = _require_class(
                    props, prefix + 'default.class_id', what + ' default')
                constraint_class = _require_class(
                    props, prefix + 'constraint.class_id',
                    what + ' constraint')
                policy = PolicyDefinition(
                    policy_id, default_class,
                    props.get(prefix + 'default.name', ''),
                    _params(props, prefix + 'default.'),
                    constraint_class,
                    props.get(prefix + 'constraint.name', ''),
                    _params(props, prefix + 'constraint.'),
                    set_id=set_id)
                if set_id not in sets:
                    sets[set_id] = PolicySet(set_id, ())
                    order.put(set_id)
                sets[set_id].policies.append(policy)
                total += 1
                if total > MAX_LIST_ITEMS:
                    raise errors.ProfileSyntaxError(
                        "too many policies (> %d)" % MAX_LIST_ITEMS)
        return sets, order.keys()

    # -- queries ------------------------------------------------------------

    def policy_set_ids(self):
        """Return the set ids in Dogtag's ``Hashtable`` enumeration order."""
        return list(self._set_order)

    def policy_set_for(self, sequence_number=0):
        """Return the policy set used for request number *sequence_number*.

        :raises ProfileError: when the profile has no such set
            (``CMS_PROFILE_NO_POLICY_SET_FOUND``)
        """
        if isinstance(sequence_number, bool) or \
                not isinstance(sequence_number, int) or sequence_number < 0:
            raise errors.CAValueError("invalid request sequence number %r"
                                      % (sequence_number,))
        if sequence_number >= len(self._set_order):
            raise errors.ProfileError("Policy Set Not Found")
        return self.policy_sets[self._set_order[sequence_number]]

    def iter_policies(self):
        """Yield every policy of every set (definition order)."""
        for set_id in self._set_order:
            yield from self.policy_sets[set_id].policies

    def class_ids(self):
        """Return the set of every class id referenced."""
        ids = {self.class_id}
        ids.update(i.class_id for i in self.inputs)
        ids.update(o.class_id for o in self.outputs)
        ids.update(u.class_id for u in self.updaters)
        for policy in self.iter_policies():
            ids.add(policy.default_class)
            ids.add(policy.constraint_class)
        return ids

    def lint(self):
        """Return problems that would stop Dogtag 11.9 from loading it.

        Dogtag tokenizes lists without stripping blanks, so ``i1, i2``
        refers to input ``" i2"``; such text must not be stored while
        Dogtag peers exist (design 8.7).
        """
        problems = []
        keys = [KEY_INPUT_LIST, KEY_OUTPUT_LIST, KEY_UPDATER_LIST,
                KEY_POLICYSET_LIST]
        keys.extend('policyset.%s.list' % s for s in
                    _split_list(self.properties.get(KEY_POLICYSET_LIST,
                                                    '')))
        for key in keys:
            value = self.properties.get(key)
            if value is None:
                continue
            for item in _raw_list(value):
                if item != item.strip():
                    problems.append("%s contains blanks around %r"
                                    % (key, item.strip()))
        return problems

    def to_properties(self):
        """Return a copy of the properties dict."""
        return dict(self.properties)

    def with_enabled(self, enabled, enabled_by):
        """Return a properties copy with ``enable``/``enableBy`` set.

        Disabling keeps ``enableBy`` (``AbstractProfileSubsystem.
        disableProfile`` only writes ``enable=false``).
        """
        props = self.to_properties()
        if enabled:
            if not isinstance(enabled_by, str) or not enabled_by or \
                    '\n' in enabled_by or '\r' in enabled_by:
                raise errors.CAValueError("enableBy must be a user id")
            props[KEY_ENABLE] = 'true'
            props[KEY_ENABLE_BY] = enabled_by
        else:
            props[KEY_ENABLE] = 'false'
        return props

    def __repr__(self):
        return 'ProfileDefinition(%r, %r)' % (self.profile_id,
                                              self.class_id)
