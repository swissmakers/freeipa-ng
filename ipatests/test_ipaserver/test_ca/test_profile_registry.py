#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Profile class registry: supported classes and fail-closed lookups.

``doc/ng/ca-design.md`` 15.7 (W1-profile).
"""

import pytest

from ipaserver.ca import errors
from ipaserver.ca.profile import (constraints, defaults, inputs, model,
                                  outputs, registry)

#: design 15.7 "Implemented (MUST)"
DESIGN_DEFAULTS = {
    'noDefaultImpl', 'userKeyDefaultImpl', 'subjectNameDefaultImpl',
    'userSubjectNameDefaultImpl', 'authTokenSubjectNameDefaultImpl',
    'validityDefaultImpl', 'caValidityDefaultImpl',
    'randomizedValidityDefaultImpl', 'userValidityDefaultImpl',
    'signingAlgDefaultImpl', 'userSigningAlgDefaultImpl',
    'authorityKeyIdentifierExtDefaultImpl',
    'subjectKeyIdentifierExtDefaultImpl', 'keyUsageExtDefaultImpl',
    'extendedKeyUsageExtDefaultImpl', 'basicConstraintsExtDefaultImpl',
    'nsCertTypeExtDefaultImpl', 'subjectAltNameExtDefaultImpl',
    'userExtensionDefaultImpl', 'commonNameToSANDefaultImpl',
    'sanToCNDefaultImpl', 'authInfoAccessExtDefaultImpl',
    'subjectInfoAccessExtDefaultImpl',
    'crlDistributionPointsExtDefaultImpl', 'freshestCRLExtDefaultImpl',
    'certificatePoliciesExtDefaultImpl', 'policyConstraintsExtDefaultImpl',
    'policyMappingsExtDefaultImpl', 'nameConstraintsExtDefaultImpl',
    'inhibitAnyPolicyExtDefaultImpl', 'issuerAltNameExtDefaultImpl',
    'subjectDirAttributesExtDefaultImpl', 'privateKeyPeriodExtDefaultImpl',
    'ocspNoCheckExtDefaultImpl', 'nscCommentExtDefaultImpl',
    'genericExtDefaultImpl', 'certificateVersionDefaultImpl',
    'autoAssignDefaultImpl', 'authzRealmDefaultImpl', 'imageDefaultImpl',
}
DESIGN_CONSTRAINTS = {
    'noConstraintImpl', 'subjectNameConstraintImpl',
    'uniqueSubjectNameConstraintImpl', 'userSubjectNameConstraintImpl',
    'validityConstraintImpl', 'caValidityConstraintImpl',
    'keyConstraintImpl', 'keyUsageExtConstraintImpl',
    'extendedKeyUsageExtConstraintImpl', 'basicConstraintsExtConstraintImpl',
    'nsCertTypeExtConstraintImpl', 'extensionConstraintImpl',
    'signingAlgConstraintImpl', 'uniqueKeyConstraintImpl',
    'renewGracePeriodConstraintImpl', 'authzRealmConstraintImpl',
}
DESIGN_INPUTS = {
    'certReqInputImpl', 'submitterInfoInputImpl', 'subjectNameInputImpl',
    'subjectDNInputImpl', 'subjectAltNameExtInputImpl',
    'serialNumRenewInputImpl', 'genericInputImpl',
}
DESIGN_UNSUPPORTED = {
    'cmcUserSignedSubjectNameDefaultImpl',
    'nsTokenDeviceKeySubjectNameDefaultImpl',
    'nsTokenUserKeySubjectNameDefaultImpl',
    'SignedCertificateTimestampListExtDefaultImpl',
    'serverKeygenUserKeyDefaultImpl',
    'cmcSharedTokenSubjectNameConstraintImpl',
    'cmcUserSignedSubjectNameConstraintImpl',
    'raClientAuthSubjectNameConstraintImpl',
    'raHeaderClientCertSubjectNameConstraintImpl',
    'externalProcessConstraintImpl', 'p12ExportPasswordConstraintImpl',
    'cmcCertReqInputImpl', 'keyGenInputImpl', 'encKeyGenInputImpl',
    'signKeyGenInputImpl', 'dualKeyGenInputImpl', 'raClientAuthInfoInputImpl',
    'fileSigningInputImpl', 'imageInputImpl', 'nsNKeyCertReqInputImpl',
    'nsHKeyCertReqInputImpl', 'serverKeygenInputImpl', 'cmmfOutputImpl',
    'nsNKeyOutputImpl', 'pkcs12OutputImpl', 'subsystemGroupUpdaterImpl',
}


def test_implemented_classes_match_design():
    assert set(defaults.DEFAULTS) == DESIGN_DEFAULTS
    assert set(constraints.CONSTRAINTS) == DESIGN_CONSTRAINTS
    assert set(inputs.INPUTS) == DESIGN_INPUTS
    assert set(outputs.OUTPUTS) == {'certOutputImpl', 'pkcs7OutputImpl'}
    assert set(registry.UNSUPPORTED) == DESIGN_UNSUPPORTED
    assert registry.supported_class_ids(registry.KIND_DEFAULT) == \
        sorted(DESIGN_DEFAULTS)


@pytest.mark.parametrize('lookup,class_id,reason', [
    (registry.constraint_class, 'externalProcessConstraintImpl', None),
    (registry.input_class, 'keyGenInputImpl', None),
    (registry.default_class, 'noSuchDefaultImpl', registry.REASON_UNKNOWN),
    # a constraint id used as a default is unknown
    (registry.default_class, 'noConstraintImpl', registry.REASON_UNKNOWN),
])
def test_lookup_fails_closed(lookup, class_id, reason):
    with pytest.raises(errors.UnsupportedProfileClass) as e:
        lookup(class_id, 'p1')
    assert e.value.class_id == class_id
    assert e.value.profile_id == 'p1'
    if reason is not None:
        assert e.value.reason == reason
    else:
        assert e.value.reason == registry.UNSUPPORTED[class_id]


def test_external_process_constraint_reason():
    assert registry.UNSUPPORTED['externalProcessConstraintImpl'] == \
        'external process execution is not allowed (security)'


def test_unsupported_classes_of_definition():
    props = {
        'input.list': 'i1', 'input.i1.class_id': 'keyGenInputImpl',
        'output.list': 'o1', 'output.o1.class_id': 'certOutputImpl',
        'updater.list': 'u1',
        'updater.u1.class_id': 'subsystemGroupUpdaterImpl',
        'policyset.list': 's', 'policyset.s.list': '1,2',
        'policyset.s.1.default.class_id': 'noDefaultImpl',
        'policyset.s.1.constraint.class_id':
            'externalProcessConstraintImpl',
        'policyset.s.2.default.class_id': 'noDefaultImpl',
        'policyset.s.2.constraint.class_id':
            'externalProcessConstraintImpl',
    }
    definition = model.ProfileDefinition('p', 'caEnrollImpl', props)
    found = [c for c, _r in registry.unsupported_classes(definition)]
    assert found == ['keyGenInputImpl', 'subsystemGroupUpdaterImpl',
                     'externalProcessConstraintImpl']
    definition = model.ProfileDefinition('p', 'otherImpl', {})
    assert registry.unsupported_classes(definition) == \
        [('otherImpl', registry.REASON_UNKNOWN)]


def test_java_class_names():
    assert registry.java_class(registry.KIND_CONSTRAINT,
                               'keyConstraintImpl') == 'KeyConstraint'
    for cls in constraints.CONSTRAINTS.values():
        assert registry.java_class(registry.KIND_CONSTRAINT,
                                   cls.class_id) == cls.java_class
    for cls in defaults.DEFAULTS.values():
        assert registry.java_class(registry.KIND_DEFAULT,
                                   cls.class_id) == cls.java_class
    for cls in inputs.INPUTS.values():
        assert registry.java_class(registry.KIND_INPUT,
                                   cls.class_id) == cls.java_class
