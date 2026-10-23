#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Registry of supported and deliberately unsupported profile classes.

Catalog source: ``P/ca/shared/conf/registry.cfg`` (Dogtag 11.9). Classes
the native CA does not implement load and list, but enrollment and import
fail closed with :class:`~ipaserver.ca.errors.UnsupportedProfileClass`;
unknown class ids fail the same way with reason ``unknown``
(``doc/ng/ca-design.md`` 15.7). Owner: W1-profile.
"""

import logging

from ipaserver.ca import constants, errors
from ipaserver.ca.profile.constraints import CONSTRAINTS
from ipaserver.ca.profile.defaults import DEFAULTS
from ipaserver.ca.profile.inputs import INPUTS
from ipaserver.ca.profile.outputs import OUTPUTS

logger = logging.getLogger(__name__)

KIND_PROFILE = 'profile'
KIND_DEFAULT = 'defaultPolicy'
KIND_CONSTRAINT = 'constraintPolicy'
KIND_INPUT = 'profileInput'
KIND_OUTPUT = 'profileOutput'
KIND_UPDATER = 'profileUpdater'
KINDS = (KIND_PROFILE, KIND_DEFAULT, KIND_CONSTRAINT, KIND_INPUT,
         KIND_OUTPUT, KIND_UPDATER)

#: ``registry.cfg``: kind -> ((class_id, Java class, display name), ...)
CATALOG = {
    'profile': (
        ('caEnrollImpl', 'CAEnrollProfile',
         'Generic Certificate Enrollment Profile'),
        ('caCACertEnrollImpl', 'CACertCAEnrollProfile',
         'CA Certificate Enrollment Profile'),
        ('caServerCertEnrollImpl', 'ServerCertCAEnrollProfile',
         'Server Certificate Enrollment Profile'),
        ('caUserCertEnrollImpl', 'UserCertCAEnrollProfile',
         'User Certificate Enrollment Profile'),
    ),
    'defaultPolicy': (
        ('noDefaultImpl', 'NoDefault', 'No Default'),
        ('genericExtDefaultImpl', 'GenericExtDefault', 'Generic Extension'),
        ('autoAssignDefaultImpl', 'AutoAssignDefault',
         'Auto Request Assignment Default'),
        ('subjectNameDefaultImpl', 'SubjectNameDefault',
         'Subject Name Default'),
        ('validityDefaultImpl', 'ValidityDefault', 'Validity Default'),
        ('randomizedValidityDefaultImpl', 'RandomizedValidityDefault',
         'Randomized Validity Default'),
        ('caValidityDefaultImpl', 'CAValidityDefault',
         'CA Certificate Validity Default'),
        ('subjectKeyIdentifierExtDefaultImpl',
         'SubjectKeyIdentifierExtDefault',
         'Subject Key Identifier Default'),
        ('authorityKeyIdentifierExtDefaultImpl',
         'AuthorityKeyIdentifierExtDefault',
         'Authority Key Identifier Extension Default'),
        ('basicConstraintsExtDefaultImpl', 'BasicConstraintsExtDefault',
         'Basic Constraints Extension Default'),
        ('keyUsageExtDefaultImpl', 'KeyUsageExtDefault',
         'Key Usage Extension Default'),
        ('nsCertTypeExtDefaultImpl', 'NSCertTypeExtDefault',
         'Netscape Certificate Type Extension Default'),
        ('extendedKeyUsageExtDefaultImpl', 'ExtendedKeyUsageExtDefault',
         'Extended Key Usage Extension Default'),
        ('ocspNoCheckExtDefaultImpl', 'OCSPNoCheckExtDefault',
         'OCSP No Check Extension Default'),
        ('issuerAltNameExtDefaultImpl', 'IssuerAltNameExtDefault',
         'Issuer Alternative Name Extension Default'),
        ('subjectAltNameExtDefaultImpl', 'SubjectAltNameExtDefault',
         'Subject Alternative Name Extension Default'),
        ('userSubjectNameDefaultImpl', 'UserSubjectNameDefault',
         'User Supplied Subject Name Default'),
        ('cmcUserSignedSubjectNameDefaultImpl',
         'CMCUserSignedSubjectNameDefault',
         'CMC User Signed Subject Name Default'),
        ('signingAlgDefaultImpl', 'SigningAlgDefault',
         'Signing Algorithm Default'),
        ('userKeyDefaultImpl', 'UserKeyDefault', 'User Supplied Key Default'),
        ('userValidityDefaultImpl', 'UserValidityDefault',
         'User Supplied Validity Default'),
        ('userExtensionDefaultImpl', 'UserExtensionDefault',
         'User Supplied Extension Default'),
        ('userSigningAlgDefaultImpl', 'UserSigningAlgDefault',
         'User Supplied Signing Alg Default'),
        ('authTokenSubjectNameDefaultImpl', 'AuthTokenSubjectNameDefault',
         'Token Supplied Subject Name Default'),
        ('subjectInfoAccessExtDefaultImpl', 'SubjectInfoAccessExtDefault',
         'Subject Info Access Extension Default'),
        ('authInfoAccessExtDefaultImpl', 'AuthInfoAccessExtDefault',
         'Authority Info Access Extension Default'),
        ('nscCommentExtDefaultImpl', 'NSCCommentExtDefault',
         'Netscape Comment Extension Default'),
        ('freshestCRLExtDefaultImpl', 'FreshestCRLExtDefault',
         'Freshest CRL Extension Default'),
        ('crlDistributionPointsExtDefaultImpl',
         'CRLDistributionPointsExtDefault',
         'CRL Distribution Points Extension Default'),
        ('policyConstraintsExtDefaultImpl', 'PolicyConstraintsExtDefault',
         'Policy Constraints Extension Default'),
        ('policyMappingsExtDefaultImpl', 'PolicyMappingsExtDefault',
         'Policy Mappings Extension Default'),
        ('nameConstraintsExtDefaultImpl', 'NameConstraintsExtDefault',
         'Name Constraints Extension Default'),
        ('certificateVersionDefaultImpl', 'CertificateVersionDefault',
         'Certificate Version Default'),
        ('certificatePoliciesExtDefaultImpl', 'CertificatePoliciesExtDefault',
         'Certificate Policies Extension Default'),
        ('subjectDirAttributesExtDefaultImpl',
         'SubjectDirAttributesExtDefault',
         'Subject Directory Attributes Extension Default'),
        ('privateKeyPeriodExtDefaultImpl', 'PrivateKeyUsagePeriodExtDefault',
         'Private Key Period Ext Default'),
        ('inhibitAnyPolicyExtDefaultImpl', 'InhibitAnyPolicyExtDefault',
         'Inhibit Any-Policy Extension Default'),
        ('imageDefaultImpl', 'ImageDefault', 'Image Default'),
        ('nsTokenDeviceKeySubjectNameDefaultImpl',
         'nsTokenDeviceKeySubjectNameDefault',
         'nsTokenDeviceKeySubjectNameDefault'),
        ('nsTokenUserKeySubjectNameDefaultImpl',
         'nsTokenUserKeySubjectNameDefault',
         'nsTokenUserKeySubjectNameDefault'),
        ('authzRealmDefaultImpl', 'AuthzRealmDefault', 'Authz Realm Default'),
        ('commonNameToSANDefaultImpl', 'CommonNameToSANDefault',
         'Copy Common Name to Subject Alternative Name'),
        ('SignedCertificateTimestampListExtDefaultImpl',
         'SignedCertificateTimestampListExtDefault',
         'Certificate Transparency Timestamp List Extension Default'),
        ('sanToCNDefaultImpl', 'SANToCNDefault', 'SAN to CN Default'),
        ('serverKeygenUserKeyDefaultImpl', 'ServerKeygenUserKeyDefault',
         'Server-Side Keygen Default'),
    ),
    'constraintPolicy': (
        ('noConstraintImpl', 'NoConstraint', 'No Constraint'),
        ('subjectNameConstraintImpl', 'SubjectNameConstraint',
         'Subject Name Constraint'),
        ('uniqueSubjectNameConstraintImpl', 'UniqueSubjectNameConstraint',
         'Unique Subject Name Constraint'),
        ('userSubjectNameConstraintImpl', 'UserSubjectNameConstraint',
         'User Subject Name Constraint'),
        ('cmcSharedTokenSubjectNameConstraintImpl',
         'CMCSharedTokenSubjectNameConstraint',
         'CMC Shared Token request User Subject Name Constraint'),
        ('cmcUserSignedSubjectNameConstraintImpl',
         'CMCUserSignedSubjectNameConstraint',
         'CMC User-Signed request User Subject Name Constraint'),
        ('raClientAuthSubjectNameConstraintImpl',
         'RAClientAuthSubjectNameConstraint',
         'RA Client Subject Name Constraint'),
        ('raHeaderClientCertSubjectNameConstraintImpl',
         'RAHeaderClientCertSubjectNameConstraint',
         'RA Header Client Cert Subject Name Constraint'),
        ('caValidityConstraintImpl', 'CAValidityConstraint',
         'CA Validity Constraint'),
        ('validityConstraintImpl', 'ValidityConstraint',
         'Validity Constraint'),
        ('keyUsageExtConstraintImpl', 'KeyUsageExtConstraint',
         'Key Usage Extension Constraint'),
        ('nsCertTypeExtConstraintImpl', 'NSCertTypeExtConstraint',
         'Netscape Certificate Type Extension Constraint'),
        ('extendedKeyUsageExtConstraintImpl', 'ExtendedKeyUsageExtConstraint',
         'Extended Key Usage Extension Constraint'),
        ('keyConstraintImpl', 'KeyConstraint', 'Key Constraint'),
        ('basicConstraintsExtConstraintImpl', 'BasicConstraintsExtConstraint',
         'Basic Constraints Extension Constraint'),
        ('extensionConstraintImpl', 'ExtensionConstraint',
         'Extension Constraint'),
        ('signingAlgConstraintImpl', 'SigningAlgConstraint',
         'Signing Algorithm Constraint'),
        ('uniqueKeyConstraintImpl', 'UniqueKeyConstraint',
         'Unique Public Key Constraint'),
        ('renewGracePeriodConstraintImpl', 'RenewGracePeriodConstraint',
         'Renewal Grace Period Constraint'),
        ('authzRealmConstraintImpl', 'AuthzRealmConstraint',
         'Authz Realm Constraint'),
        ('externalProcessConstraintImpl', 'ExternalProcessConstraint',
         'External Process Constraint'),
        ('p12ExportPasswordConstraintImpl', 'P12ExportPasswordConstraint',
         'Generated PKCS12 Constraint'),
    ),
    'profileInput': (
        ('cmcCertReqInputImpl', 'CMCCertReqInput',
         'CMC Certificate Request Input'),
        ('certReqInputImpl', 'CertReqInput', 'Certificate Request Input'),
        ('keyGenInputImpl', 'KeyGenInput', 'Key Generation Input'),
        ('encKeyGenInputImpl', 'EncryptionKeyGenInput',
         'Encryption Key Generation Input'),
        ('signKeyGenInputImpl', 'SigningKeyGenInput',
         'Encryption Key Generation Input'),
        ('dualKeyGenInputImpl', 'DualKeyGenInput',
         'Dual Key Generation Input'),
        ('subjectNameInputImpl', 'SubjectNameInput', 'Subject Name Input'),
        ('submitterInfoInputImpl', 'SubmitterInfoInput',
         'Submitter Information Input'),
        ('raClientAuthInfoInputImpl', 'RAClientAuthInfoInput',
         'RA Client Authentication Information Input'),
        ('genericInputImpl', 'GenericInput', 'Generic Input'),
        ('fileSigningInputImpl', 'FileSigningInput', 'File Signing Input'),
        ('imageInputImpl', 'ImageInput', 'Image Input'),
        ('subjectDNInputImpl', 'SubjectDNInput', 'Subject DN Input'),
        ('nsNKeyCertReqInputImpl', 'nsNKeyCertReqInput',
         'nsNKeyCertReqInputImpl'),
        ('nsHKeyCertReqInputImpl', 'nsHKeyCertReqInput',
         'nsHKeyCertReqInputImpl'),
        ('serialNumRenewInputImpl', 'SerialNumRenewInput',
         'Certificate Renewal Request Serial Number Input'),
        ('subjectAltNameExtInputImpl', 'SubjectAltNameExtInput', 'SAN Input'),
        ('serverKeygenInputImpl', 'ServerKeygenInput',
         'Server-Side Keygen Input'),
    ),
    'profileOutput': (
        ('certOutputImpl', 'CertOutput', 'Certificate Output'),
        ('cmmfOutputImpl', 'CMMFOutput', 'CMMF Response Output'),
        ('pkcs7OutputImpl', 'PKCS7Output', 'PKCS7 Output'),
        ('nsNKeyOutputImpl', 'nsNKeyOutput', 'nsNKeyOutputImpl'),
        ('pkcs12OutputImpl', 'PKCS12Output', 'PKCS12 Output'),
    ),
    'profileUpdater': (
        ('subsystemGroupUpdaterImpl', 'SubsystemGroupUpdater',
         'Updater for Subsystem Group'),
    ),

}

#: kind -> {class_id: (java class, display name)}
_BY_KIND = {kind: {cid: (java, name) for cid, java, name in entries}
            for kind, entries in CATALOG.items()}

REASON_UNKNOWN = 'unknown'
_REASON_CMC = 'CMC is not supported'
_REASON_TPS = 'TPS token enrollment is not supported'
_REASON_KEYGEN = 'server-side or browser key generation is not supported'
_REASON_RA = 'RA client authentication is not supported'

#: class_id -> reason (design 15.7)
UNSUPPORTED = {
    'cmcUserSignedSubjectNameDefaultImpl': _REASON_CMC,
    'nsTokenDeviceKeySubjectNameDefaultImpl': _REASON_TPS,
    'nsTokenUserKeySubjectNameDefaultImpl': _REASON_TPS,
    'SignedCertificateTimestampListExtDefaultImpl':
        'Certificate Transparency is not supported',
    'serverKeygenUserKeyDefaultImpl': _REASON_KEYGEN,
    'cmcSharedTokenSubjectNameConstraintImpl': _REASON_CMC,
    'cmcUserSignedSubjectNameConstraintImpl': _REASON_CMC,
    'raClientAuthSubjectNameConstraintImpl': _REASON_RA,
    'raHeaderClientCertSubjectNameConstraintImpl': _REASON_RA,
    'externalProcessConstraintImpl':
        'external process execution is not allowed (security)',
    'p12ExportPasswordConstraintImpl': _REASON_KEYGEN,
    'cmcCertReqInputImpl': _REASON_CMC,
    'keyGenInputImpl': _REASON_KEYGEN,
    'encKeyGenInputImpl': _REASON_KEYGEN,
    'signKeyGenInputImpl': _REASON_KEYGEN,
    'dualKeyGenInputImpl': _REASON_KEYGEN,
    'raClientAuthInfoInputImpl': _REASON_RA,
    'fileSigningInputImpl': 'file signing is not supported',
    'imageInputImpl': 'image input is not supported',
    'nsNKeyCertReqInputImpl': _REASON_TPS,
    'nsHKeyCertReqInputImpl': _REASON_TPS,
    'serverKeygenInputImpl': _REASON_KEYGEN,
    'cmmfOutputImpl': _REASON_CMC,
    'nsNKeyOutputImpl': _REASON_TPS,
    'pkcs12OutputImpl': _REASON_KEYGEN,
    'subsystemGroupUpdaterImpl':
        'profile updaters are not supported',
}

_IMPLEMENTATIONS = {
    KIND_DEFAULT: DEFAULTS,
    KIND_CONSTRAINT: CONSTRAINTS,
    KIND_INPUT: INPUTS,
    KIND_OUTPUT: OUTPUTS,
    KIND_UPDATER: {},
}


def known(kind, class_id):
    """True if *class_id* is in the Dogtag catalog for *kind*."""
    return class_id in _BY_KIND.get(kind, {})


def java_class(kind, class_id):
    """Java class short name of *class_id* (review ``classId``) or None."""
    entry = _BY_KIND.get(kind, {}).get(class_id)
    return entry[0] if entry else None


def display_name(kind, class_id):
    """``registry.cfg`` display name of *class_id* or ``""``."""
    entry = _BY_KIND.get(kind, {}).get(class_id)
    return entry[1] if entry else ''


def reason(kind, class_id):
    """Why *class_id* cannot be used, or None when it is supported."""
    if class_id in _IMPLEMENTATIONS.get(kind, {}):
        return None
    if kind == KIND_PROFILE:
        return None if class_id in constants.PROFILE_CLASS_IDS else \
            REASON_UNKNOWN
    if class_id in UNSUPPORTED and known(kind, class_id):
        return UNSUPPORTED[class_id]
    return REASON_UNKNOWN


def _lookup(kind, class_id, profile_id):
    impl = _IMPLEMENTATIONS[kind].get(class_id)
    if impl is None:
        raise errors.UnsupportedProfileClass(
            profile_id, class_id, reason(kind, class_id) or REASON_UNKNOWN)
    return impl


def default_class(class_id, profile_id=None):
    """Return the default implementation for *class_id*.

    :raises UnsupportedProfileClass:
    """
    return _lookup(KIND_DEFAULT, class_id, profile_id)


def constraint_class(class_id, profile_id=None):
    """Return the constraint implementation for *class_id*.

    :raises UnsupportedProfileClass:
    """
    return _lookup(KIND_CONSTRAINT, class_id, profile_id)


def input_class(class_id, profile_id=None):
    """Return the input implementation for *class_id*.

    :raises UnsupportedProfileClass:
    """
    return _lookup(KIND_INPUT, class_id, profile_id)


def output_class(class_id, profile_id=None):
    """Return the output implementation for *class_id*.

    :raises UnsupportedProfileClass:
    """
    return _lookup(KIND_OUTPUT, class_id, profile_id)


def unsupported_classes(definition):
    """Return ``[(class_id, reason)]`` used by a ProfileDefinition.

    Every referenced class is checked against the kind it is used as
    (a constraint id used as a default is ``unknown``); duplicates are
    reported once, in definition order.
    """
    found = []
    seen = set()

    def check(kind, class_id):
        why = reason(kind, class_id)
        if why is not None and (kind, class_id) not in seen:
            seen.add((kind, class_id))
            found.append((class_id, why))

    check(KIND_PROFILE, definition.class_id)
    for item in definition.inputs:
        check(KIND_INPUT, item.class_id)
    for item in definition.outputs:
        check(KIND_OUTPUT, item.class_id)
    for item in definition.updaters:
        check(KIND_UPDATER, item.class_id)
    for policy in definition.iter_policies():
        check(KIND_DEFAULT, policy.default_class)
        check(KIND_CONSTRAINT, policy.constraint_class)
    return found


def supported_class_ids(kind):
    """Return the sorted class ids implemented for *kind*."""
    if kind == KIND_PROFILE:
        return sorted(constants.PROFILE_CLASS_IDS)
    return sorted(_IMPLEMENTATIONS[kind])
