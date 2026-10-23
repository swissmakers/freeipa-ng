#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""English Dogtag resource strings used by the profile engine.

Private helper module of :mod:`ipaserver.ca.profile` (W1-profile). The
texts are those of ``P/server/src/main/resources/UserMessages.properties``
(Dogtag 11.9): request rejection messages are compared verbatim by
clients and tests (``Key Type RSA Not Matched``), the others appear in
the profile review JSON.
"""

import logging

from ipaserver.ca.profile import _java

logger = logging.getLogger(__name__)

MESSAGES = {
    'CMS_INVALID_PROPERTY': 'Invalid Property {0}',
    'CMS_PROFILE_AD_ENABLE': 'Enable',
    'CMS_PROFILE_AD_LOCATION': 'Location',
    'CMS_PROFILE_AD_LOCATIONTYPE': 'Location Type',
    'CMS_PROFILE_AD_METHOD': 'Access Method',
    'CMS_PROFILE_ATTR_VALUE': 'Attribute Value',
    'CMS_PROFILE_AUTHZ_REALM': 'Authorization realm',
    'CMS_PROFILE_AUTHZ_REALMS_ALLOWED': 'Allowed Authorization realms',
    'CMS_PROFILE_AUTHZ_REALM_NOT_MATCHED':
        'Authorization realm not matched {0}',
    'CMS_PROFILE_AUTO_ASSIGN': 'Agent UID',
    'CMS_PROFILE_BYPASS_CA_NOTAFTER': 'Bypass CA notAfter constraint',
    'CMS_PROFILE_CERTIFICATE_POLICIES_EMPTY_CPSURI': 'Empty CPSuri',
    'CMS_PROFILE_CERTIFICATE_POLICIES_EMPTY_POLICYID':
        'Empty certificate policies ID',
    'CMS_PROFILE_CERTIFICATE_POLICIES_POLICYID_ERROR':
        'Wrong format policy ID: {0}',
    'CMS_PROFILE_CERTIFICATE_POLICY_ENABLE':
        'True if this certificate policy qualifier is enabled; false '
        'otherwise',
    'CMS_PROFILE_COMMENT': 'Comment',
    'CMS_PROFILE_CONFIG_ALLOW_SAME_KEY_RENEWAL':
        'Allow renewal of certification with same keys',
    'CMS_PROFILE_CONFIG_KEY_USAGE_EXTENSION_CHECKING':
        'Allow duplicate subject names with different key usage for agent '
        'approved requests',
    'CMS_PROFILE_CONFIG_USE_SYS_ENCODING':
        'Use subject DN encoding from system-defined order',
    'CMS_PROFILE_CONSTRAINT_ALLOW_SAME_KEY_RENEWAL_TEXT':
        'This constraint allows certificate requests with same keys when key '
        'uniqueness is enforced',
    'CMS_PROFILE_CONSTRAINT_BASIC_CONSTRAINTS_EXT_IS_CA': 'Is CA Not Matched',
    'CMS_PROFILE_CONSTRAINT_BASIC_CONSTRAINTS_EXT_MAX_PATH':
        'Max Path Length not matched',
    'CMS_PROFILE_CONSTRAINT_BASIC_CONSTRAINTS_EXT_MIN_PATH':
        'Min Path Length not matched',
    'CMS_PROFILE_CONSTRAINT_BASIC_CONSTRAINTS_EXT_TEXT':
        'This constraint accepts the Basic Constraint extension, if present, '
        'only when Criticality={0}, Is CA={1}, Min Path Length={2}, Max Path '
        'Length={3}',
    'CMS_PROFILE_CONSTRAINT_EXTENDED_KEY_EXT_TEXT':
        'This constraint accepts the Extended Key Usage extension, if '
        'present, only when Criticality={0}, OIDs={1}',
    'CMS_PROFILE_CONSTRAINT_EXTENSION_TEXT':
        'This constraint accepts the extension only when Criticality={0}, '
        'OID={1}',
    'CMS_PROFILE_CONSTRAINT_KEY_TEXT':
        'This constraint accepts the key only if Key Type={0}, Key '
        'Parameters ={1}',
    'CMS_PROFILE_CONSTRAINT_KEY_USAGE_EXT_TEXT':
        'This constraint accepts the Key Usage extension, if present, only '
        'when Criticality={0}, Digital Signature={1}, Non-Repudiation={2}, '
        'Key Encipherment={3}, Data Encipherment={4}, Key Agreement={5}, Key '
        'Certificate Sign={6}, Key CRL Sign={7}, Encipher Only={8}, Decipher '
        'Only={9}',
    'CMS_PROFILE_CONSTRAINT_NO_CONSTRAINT_TEXT': 'No Constraint',
    'CMS_PROFILE_CONSTRAINT_NS_CERT_EXT_TEXT':
        'This constraint accepts the NS Certificate Type extension, if '
        'present, only when Criticality={0}, SSL Client={1}, SSL Server={2}, '
        'Email={3}, Object Signing={4}, SSL CA={5}, Email CA={6}, Object '
        'Signing CA={7}',
    'CMS_PROFILE_CONSTRAINT_REALM_TEXT':
        'This constraint accepts only specified authorization realms.',
    'CMS_PROFILE_CONSTRAINT_SIGNING_ALG_TEXT':
        'This constraint accepts only the Signing Algorithms of {0}',
    'CMS_PROFILE_CONSTRAINT_SUBJECT_NAME_TEXT':
        'This constraint accepts the subject name that matches {0}',
    'CMS_PROFILE_CONSTRAINT_UNIQUE_SUBJECT_NAME_TEXT':
        'This constraint accepts unique subject name only',
    'CMS_PROFILE_CONSTRAINT_USER_SUBJECT_NAME_TEXT':
        'This constraint accepts user subject name only',
    'CMS_PROFILE_CONSTRAINT_VALIDITY_TEXT':
        'This constraint rejects the validity that is not between {0} days.',
    'CMS_PROFILE_CRITICAL': 'Criticality',
    'CMS_PROFILE_CRITICAL_NOT_MATCHED': 'Criticality Not Matched',
    'CMS_PROFILE_CRL_DISTRIBUTION_POINTS': 'CRL Distribution Points',
    'CMS_PROFILE_CRL_SIGN': 'CRL Sign',
    'CMS_PROFILE_CRL_SIGN_NOT_MATCHED': 'CRL Sign Not Matched {0}',
    'CMS_PROFILE_DATA_ENCIPHERMENT': 'Data Encipherment',
    'CMS_PROFILE_DATA_ENCIPHERMENT_NOT_MATCHED':
        'Data Encipherment Not Matched {0}',
    'CMS_PROFILE_DECIPHER_ONLY': 'Decipher Only',
    'CMS_PROFILE_DECIPHER_ONLY_NOT_MATCHED': 'Decipher Only Not Matched {0}',
    'CMS_PROFILE_DEF_AIA_TEXT':
        'This default populates a Authority Info Access Extension '
        '(1.3.6.1.5.5.7.1.1) to the request. The default values are '
        'Criticality={0}, {1}',
    'CMS_PROFILE_DEF_AKI_EXT':
        'This default populates an Authority Key Identifier Extension '
        '(2.5.29.35) to the request.',
    'CMS_PROFILE_DEF_AUTHTOKEN_SUBJECT_NAME':
        'This default populates the authenticated name in the authentication '
        'token to the Certificate Subject Name of the request.',
    'CMS_PROFILE_DEF_AUTHZ_REALM':
        'This default populates an authorization realm.',
    'CMS_PROFILE_DEF_AUTO_ASSIGN':
        'This default assigns this request to Agent={0} automatically',
    'CMS_PROFILE_DEF_BASIC_CONSTRAINTS_EXT':
        'This default populates a Basic Constraints Extension (2.5.29.19) to '
        'the request. The default values are Criticality={0}, Is CA={1}, '
        'Path Length={2}',
    'CMS_PROFILE_DEF_CERTIFICATE_POLICIES_EXT':
        'This default populates a Certificate Policies Extension to the '
        'request. The default values are Criticality={0}, {1}',
    'CMS_PROFILE_DEF_CERT_VERSION':
        'This default populates a Certificate Version to the request. The '
        'default value is Version={0}',
    'CMS_PROFILE_DEF_CRL_DIST_POINTS_EXT':
        'This default populates a CRL Distribution Points Extension '
        '(2.5.29.31) to the request. The default values are Criticality={0}, '
        '{1}',
    'CMS_PROFILE_DEF_EXTENDED_KEY_EXT':
        'This default populates an Extended Key Usage Extension () to the '
        'request. The default values are Criticality={0}, OIDs={1}',
    'CMS_PROFILE_DEF_FRESHEST_CRL_EXT':
        'This default populates a Freshest CRL Extension (2.5.29.46) to the '
        'request. The default values are Criticality={0}, {1}',
    'CMS_PROFILE_DEF_GENERIC_EXT':
        'This default populates a Generic Extension to the request. The '
        'default values are Criticality={0}, OID={1}, Value={2}',
    'CMS_PROFILE_DEF_IMAGE': 'This default populates the image from the user.',
    'CMS_PROFILE_DEF_INHIBIT_ANY_POLICY_EXT':
        'This default populates an Inhibit Any-Policy Extension (2.25.29.54) '
        'to the request. The default values are Critically={0}, {1}',
    'CMS_PROFILE_DEF_ISSUER_ALT_NAME_EXT':
        'This default populates a Issuer Alternative Name Extension '
        '(2.5.29.18) to the request. The default values are Criticality={0}, '
        'Pattern={1}, Pattern Type={2}',
    'CMS_PROFILE_DEF_KEY_USAGE_EXT':
        'This default populates a Key Usage Extension (2.5.29.15) to the '
        'request. The default values are Criticality={0}, Digital '
        'Signature={1}, Non-Repudiation={2}, Key Encipherment={3}, Data '
        'Encipherment={4}, Key Agreement={5}, Key Certificate Sign={6}, Key '
        'CRL Sign={7}, Encipher Only={8}, Decipher Only={9}',
    'CMS_PROFILE_DEF_NAME_CONSTRAINTS_EXT':
        'This default populates a Name Constraints Extension (2.5.29.30) to '
        'the request. The default values are Criticality={0}, {1}',
    'CMS_PROFILE_DEF_NO_DEFAULT': 'No Default',
    'CMS_PROFILE_DEF_NS_CERT_TYPE_EXT':
        'This default populates a Netscape Certificate Type Extension '
        '(2.16.840.1.113730.1.1) to the request. The default values are '
        'Criticality={0}, SSL Client={1}, SSL Server={2}, Email={3}, Object '
        'Signing={4}, SSL CA={5}, Email CA={6}, Object Signing CA={7}',
    'CMS_PROFILE_DEF_NS_COMMENT_EXT':
        'This default populates a Netscape Comment Extension '
        '(2.16.840.1.113730.1.13) to the request. The default values are '
        'Criticality={0}, Comment={1}',
    'CMS_PROFILE_DEF_OCSP_NO_CHECK_EXT':
        'This default populates an OCSP No Check Extension '
        '(1.3.6.1.5.5.7.48.1.5) to the request. The default values are '
        'Criticality={0}',
    'CMS_PROFILE_DEF_POLICY_CONSTRAINTS_EXT':
        'This default populates a Policy Constraints Extension () to the '
        'request. The default values are Criticality={0}, Required Explicit '
        'Policy={1}, Inhibit Policy Mapping={2}',
    'CMS_PROFILE_DEF_POLICY_MAPPINGS_EXT':
        'This default populates a Policy Mappings Extension () to the '
        'request. The default values are Criticality={0}, {1}',
    'CMS_PROFILE_DEF_PRIVATE_KEY_EXT':
        'This default populates a Private Key Usage Period Extension '
        '(2.5.29.16) to the request. The default values are Criticality={0}, '
        'Start Time={1}, Duration={2}',
    'CMS_PROFILE_DEF_SIA_TEXT':
        'This default populates a Subject Info Access Extension '
        '(1.3.6.1.5.5.7.1.11) to the request. The default values are '
        'Criticality={0}, {1}',
    'CMS_PROFILE_DEF_SIGNING_ALGORITHM':
        'This default populates the Certificate Signing Algorithm. The '
        'default values are Algorithm={0}',
    'CMS_PROFILE_DEF_SUBJECT_ALT_NAME_EXT':
        'This default populates a Subject Alternative Name Extension '
        '(2.5.29.17) to the request. The default values are Criticality={0}, '
        '{1}',
    'CMS_PROFILE_DEF_SUBJECT_DIR_ATTR_EXT':
        'This default populates a Subject Directory Attributes Extension () '
        'to the request. The default values are Criticality={0}, {1}',
    'CMS_PROFILE_DEF_SUBJECT_KEY_ID_EXT':
        'This default populates a Subject Key Identifier Extension '
        '(2.5.29.14) to the request.',
    'CMS_PROFILE_DEF_SUBJECT_NAME':
        'This default populates a Certificate Subject Name to the request. '
        'The default values are Subject Name={0}',
    'CMS_PROFILE_DEF_USER_EXT':
        'This default populates a User-Supplied Extension ({0}) to the '
        'request.',
    'CMS_PROFILE_DEF_USER_KEY':
        'This default populates a User-Supplied Certificate Key to the '
        'request.',
    'CMS_PROFILE_DEF_USER_SIGNING_ALGORITHM':
        'This default populates a User-Supplied Certificate Signing '
        'Algorithm to the request.',
    'CMS_PROFILE_DEF_USER_SUBJECT_NAME':
        'This default populates a User-Supplied Certificate Subject Name to '
        'the request.',
    'CMS_PROFILE_DEF_USER_VALIDITY':
        'This default populates a User-Supplied Certificate Validity to the '
        'request.',
    'CMS_PROFILE_DEF_VALIDITY':
        'This default populates a Certificate Validity to the request. The '
        'default values are Range={0} in days',
    'CMS_PROFILE_DIGITAL_SIGNATURE': 'Digital Signature',
    'CMS_PROFILE_DIGITAL_SIGNATURE_NOT_MATCHED':
        'Digital Signature Not Matched {0}',
    'CMS_PROFILE_DOMAINS': 'Domains',
    'CMS_PROFILE_DUPLICATE_EXTENSION':
        'Duplicate extension [ {0} ] found.  Please contact the '
        'administrator in case of a misconfigured Certificate Profile',
    'CMS_PROFILE_EMAIL': 'Email',
    'CMS_PROFILE_EMAIL_CA': 'Email CA',
    'CMS_PROFILE_EMAIL_CA_NOT_MATCHED': 'Email CA Not Matched {0}',
    'CMS_PROFILE_EMAIL_NOT_MATCHED': 'Email Not Matched {0}',
    'CMS_PROFILE_EMPTY_KEY':
        'Key is missing in the request. Check your profile policy.',
    'CMS_PROFILE_ENABLE': 'Enable',
    'CMS_PROFILE_ENCIPHER_ONLY': 'Encipher Only',
    'CMS_PROFILE_ENCIPHER_ONLY_NOT_MATCHED': 'Encipher Only Not Matched {0}',
    'CMS_PROFILE_EXCLUDED_MAX_VAL': 'Excluded Max Value',
    'CMS_PROFILE_EXCLUDED_MIN_VAL': 'Excluded Min Value',
    'CMS_PROFILE_EXCLUDED_NAME_CHOICE': 'Excluded Name Choice',
    'CMS_PROFILE_EXCLUDED_NAME_VAL': 'Excluded Name Value',
    'CMS_PROFILE_EXCLUDED_SUBTREES': 'Excluded Subtrees',
    'CMS_PROFILE_EXTENSION_NOT_FOUND': 'Extension {0} Not Found',
    'CMS_PROFILE_EXT_VALUE': 'Extension Value',
    'CMS_PROFILE_GENERAL_NAMES': 'General Names',
    'CMS_PROFILE_GN_ENABLE': 'Enable',
    'CMS_PROFILE_IMAGE': 'Image',
    'CMS_PROFILE_INHIBIT_ANY_POLICY_WRONG_SKIP_CERTS':
        'The value for skipped certificates must be an integer.',
    'CMS_PROFILE_INHIBIT_POLICY_MAPPING': 'Inhibit Policy Mapping',
    'CMS_PROFILE_INPUT_CERT_REQ': 'Certificate Request',
    'CMS_PROFILE_INPUT_CERT_REQ_NAME': 'Certificate Request Input',
    'CMS_PROFILE_INPUT_CERT_REQ_TEXT': 'Certificate Request Input',
    'CMS_PROFILE_INPUT_CERT_REQ_TYPE': 'Certificate Request Type',
    'CMS_PROFILE_INPUT_GENERIC_NAME_NAME': 'Generic Input',
    'CMS_PROFILE_INPUT_GENERIC_NAME_TEXT': 'Generic Input',
    'CMS_PROFILE_INPUT_SERIAL_NUM_NAME':
        'Serial Number of Certificate to Renew',
    'CMS_PROFILE_INPUT_SERIAL_NUM_TEXT':
        'Serial Number of Certificate to Renew',
    'CMS_PROFILE_INPUT_SUBJECT_ALT_NAME_EXT_NAME':
        'Subject Alternative Name Extension Information',
    'CMS_PROFILE_INPUT_SUBJECT_ALT_NAME_EXT_TEXT':
        'Subject Alternative Name Extension Information',
    'CMS_PROFILE_INPUT_SUBJECT_NAME_NAME': 'Subject Name',
    'CMS_PROFILE_INPUT_SUBJECT_NAME_TEXT': 'Subject Name',
    'CMS_PROFILE_INPUT_SUBMITTER_NAME': 'Requestor Information',
    'CMS_PROFILE_INPUT_SUBMITTER_TEXT': 'Requestor Information',
    'CMS_PROFILE_INTERNAL_ERROR': 'Profile internal error: {0}',
    'CMS_PROFILE_INVALID_KEY_TYPE': 'Invalid Key Type {0}',
    'CMS_PROFILE_INVALID_NOT_AFTER': 'Not After Invalid',
    'CMS_PROFILE_INVALID_NOT_BEFORE': 'Not Before Invalid',
    'CMS_PROFILE_INVALID_REQUEST': 'Invalid Request',
    'CMS_PROFILE_INVALID_SUBJECT_NAME': 'Invalid Subject Name {0}',
    'CMS_PROFILE_ISSUER_ALT_NAME_PATTERN': 'Name Pattern',
    'CMS_PROFILE_ISSUER_ALT_NAME_TYPE': 'Name Type',
    'CMS_PROFILE_ISSUER_DOMAIN_POLICY': 'Issuer Domain Policy',
    'CMS_PROFILE_ISSUER_NAME': 'Issuer Name',
    'CMS_PROFILE_ISSUER_TYPE': 'Issuer Type',
    'CMS_PROFILE_IS_CA': 'Is CA',
    'CMS_PROFILE_KEY': 'Key',
    'CMS_PROFILE_KEY_AGREEMENT': 'Key Agreement',
    'CMS_PROFILE_KEY_AGREEMENT_NOT_MATCHED': 'Key Agreement Not Matched {0}',
    'CMS_PROFILE_KEY_CERTSIGN': 'Key CertSign',
    'CMS_PROFILE_KEY_CERTSIGN_NOT_MATCHED': 'Key CertSign Not Matched {0}',
    'CMS_PROFILE_KEY_ENCIPHERMENT': 'Key Encipherment',
    'CMS_PROFILE_KEY_ENCIPHERMENT_NOT_MATCHED':
        'Key Encipherment Not Matched {0}',
    'CMS_PROFILE_KEY_ID': 'Key ID',
    'CMS_PROFILE_KEY_LEN': 'Key Length',
    'CMS_PROFILE_KEY_NOT_FOUND': 'Key Not Found',
    'CMS_PROFILE_KEY_PARAMETERS':
        'Key Lengths or Curves. For EC use comma separated list of curves, '
        'otherwise use list of key sizes. Ex: 1024,2048,4096,8192 for RSA, '
        '44,65,87 for MLDSA or: '
        'nistp256,nistp384,nistp521,sect163k1,nistk163 for EC.',
    'CMS_PROFILE_KEY_PARAMS_NOT_MATCHED': 'Key Parameters {0} Not Matched',
    'CMS_PROFILE_KEY_TYPE': 'Key Type',
    'CMS_PROFILE_KEY_TYPE_NOT_MATCHED': 'Key Type {0} Not Matched',
    'CMS_PROFILE_MAX_PATH_LEN': 'Max Path Length',
    'CMS_PROFILE_MIN_PATH_LEN': 'Min Path Length',
    'CMS_PROFILE_NON_REPUDIATION': 'Non-Repudiation',
    'CMS_PROFILE_NON_REPUDIATION_NOT_MATCHED':
        'Non-Repudiation Not Matched {0}',
    'CMS_PROFILE_NOT_AFTER': 'Not After',
    'CMS_PROFILE_NOT_AFTER_BEFORE_CURRENT':
        'Not After is earlier than current time',
    'CMS_PROFILE_NOT_AFTER_BEFORE_NOT_BEFORE':
        'Not After is earlier than Not Before',
    'CMS_PROFILE_NOT_AFTER_RANDOM_BITS': 'Not After Random Bits',
    'CMS_PROFILE_NOT_BEFORE': 'Not Before',
    'CMS_PROFILE_NOT_BEFORE_AFTER_CURRENT':
        'Not Before is later than current time',
    'CMS_PROFILE_NOT_BEFORE_RANDOM_BITS': 'Not Before Random Bits',
    'CMS_PROFILE_NO_CERT_REQ': 'Certificate Request Not Found',
    'CMS_PROFILE_NUM_ADS': 'Number of Access Descriptors',
    'CMS_PROFILE_NUM_ATTRS': 'Number of Attributes',
    'CMS_PROFILE_NUM_DIST_POINTS': 'Number of CRL Distribution Points',
    'CMS_PROFILE_NUM_EXCLUDED_SUBTREES': 'Number of Excluded Subtrees',
    'CMS_PROFILE_NUM_GNS': 'Number of Subject Alt Name entities',
    'CMS_PROFILE_NUM_PERMITTED_SUBTREES': 'Number of Permitted Subtrees',
    'CMS_PROFILE_NUM_POLICIES': 'Number of Policies',
    'CMS_PROFILE_NUM_POLICY_MAPPINGS': 'Number of Policy Mappings',
    'CMS_PROFILE_OBJECT_SIGNING': 'Object Signing',
    'CMS_PROFILE_OBJECT_SIGNING_CA': 'Object Signing CA',
    'CMS_PROFILE_OBJECT_SIGNING_CA_NOT_MATCHED':
        'Object Signing CA Not Matched {0}',
    'CMS_PROFILE_OBJECT_SIGNING_NOT_MATCHED': 'Object Signing Not Matched {0}',
    'CMS_PROFILE_OID': 'Object Identifier',
    'CMS_PROFILE_OIDS': 'Comma-Separated list of Object Identifiers',
    'CMS_PROFILE_OID_NOT_MATCHED': 'OID {0} Not Matched',
    'CMS_PROFILE_OUTPUT_CERT_B64': 'Certificate Base-64 Encoded',
    'CMS_PROFILE_OUTPUT_CERT_NAME': 'Certificate Output',
    'CMS_PROFILE_OUTPUT_CERT_PP': 'Certificate Pretty Print',
    'CMS_PROFILE_OUTPUT_CERT_TEXT': 'Certificate Output',
    'CMS_PROFILE_OUTPUT_PKCS7_B64': 'PKCS #7 Base-64 Encoded',
    'CMS_PROFILE_PATH_LEN': 'Path Length',
    'CMS_PROFILE_PERMITTED_MAX_VAL': 'Permitted Max Value',
    'CMS_PROFILE_PERMITTED_MIN_VAL': 'Permitted Min Value',
    'CMS_PROFILE_PERMITTED_NAME_CHOICE': 'Permitted Name Choice',
    'CMS_PROFILE_PERMITTED_NAME_VAL': 'Permitted Name Value',
    'CMS_PROFILE_PERMITTED_SUBTREES': 'Permitted Subtrees',
    'CMS_PROFILE_POINT_NAME': 'Point Name',
    'CMS_PROFILE_POINT_TYPE': 'Point Type',
    'CMS_PROFILE_POLICY_CPSURI': 'CPSUri',
    'CMS_PROFILE_POLICY_ID': 'Policy ID',
    'CMS_PROFILE_POLICY_QUALIFIERS': 'Certificate Policy Qualifier',
    'CMS_PROFILE_POLICY_USERNOTICE_EXPLICIT_TEXT':
        'Explicit Text for user notice',
    'CMS_PROFILE_POLICY_USERNOTICE_REF_NUMBERS':
        'Notice numbers for notice reference',
    'CMS_PROFILE_POLICY_USERNOTICE_REF_ORG':
        'Organization for notice reference',
    'CMS_PROFILE_REASONS': 'Reasons',
    'CMS_PROFILE_RENEW_GRACE_AFTER': 'Renewal Grace Period After',
    'CMS_PROFILE_RENEW_GRACE_BEFORE': 'Renewal Grace Period Before',
    'CMS_PROFILE_RENEW_OUTSIDE_GRACE_PERIOD':
        'Outside of Renewal Grace Period: {0}',
    'CMS_PROFILE_REQUESTOR_EMAIL': 'Requestor Email',
    'CMS_PROFILE_REQUESTOR_NAME': 'Requestor Name',
    'CMS_PROFILE_REQUESTOR_PHONE': 'Requestor Phone',
    'CMS_PROFILE_REQUIRED_EXPLICIT_POLICY': 'Required Explicit Policy',
    'CMS_PROFILE_REQ_SAN_PATTERN':
        'Request Subject Alternative Name Extension Pattern',
    'CMS_PROFILE_REQ_SAN_TYPE':
        'Request Subject Alternative Name Extension Type',
    'CMS_PROFILE_SIGNING_ALGORITHM': 'Signing Algorithm',
    'CMS_PROFILE_SIGNING_ALGORITHMS_ALLOWED': 'Allowed Signing Algorithms',
    'CMS_PROFILE_SIGNING_ALGORITHM_NOT_FOUND': 'Signing Algorithm Not Found',
    'CMS_PROFILE_SIGNING_ALGORITHM_NOT_MATCHED':
        'Signing Algorithm Not Matched {0}',
    'CMS_PROFILE_SKIP_CERTS': 'Skip Certificates',
    'CMS_PROFILE_SN_C': 'Country',
    'CMS_PROFILE_SN_CN': 'Common Name',
    'CMS_PROFILE_SN_EMAIL': 'Email',
    'CMS_PROFILE_SN_O': 'Organization',
    'CMS_PROFILE_SN_OU': 'Organizational Unit',
    'CMS_PROFILE_SN_UID': 'UID',
    'CMS_PROFILE_SSL_CA': 'SSL CA',
    'CMS_PROFILE_SSL_CA_NOT_MATCHED': 'SSL CA Not Matched {0}',
    'CMS_PROFILE_SSL_CLIENT': 'SSL Client',
    'CMS_PROFILE_SSL_CLIENT_NOT_MATCHED': 'SSL Client Not Matched {0}',
    'CMS_PROFILE_SSL_SERVER': 'SSL Server',
    'CMS_PROFILE_SSL_SERVER_NOT_MATCHED': 'SSL Server Not Matched {0}',
    'CMS_PROFILE_SUBJDIR_ATTRS': 'Subject Directory Attributes',
    'CMS_PROFILE_SUBJDIR_EMPTY_ATTRNAME': 'Attribute name should not be empty',
    'CMS_PROFILE_SUBJDIR_EMPTY_ATTRVAL': 'Attribute value should not be empty',
    'CMS_PROFILE_SUBJECT_ALT_NAME_PATTERN': 'Name Pattern',
    'CMS_PROFILE_SUBJECT_ALT_NAME_TYPE': 'Name Type',
    'CMS_PROFILE_SUBJECT_DOMAIN_POLICY': 'Subject Domain Policy',
    'CMS_PROFILE_SUBJECT_NAME': 'Subject Name',
    'CMS_PROFILE_SUBJECT_NAME_NOT_FOUND': 'Subject Name Not Found',
    'CMS_PROFILE_SUBJECT_NAME_NOT_MATCHED': 'Subject Name Not Matched {0}',
    'CMS_PROFILE_SUBJECT_NAME_NOT_UNIQUE': 'Subject Name Not Unique {0}',
    'CMS_PROFILE_SUBJECT_NAME_PATTERN': 'Subject Name Pattern',
    'CMS_PROFILE_UNKNOWN_CERT_REQ_TYPE':
        'Unknown Certificate Request Type {0}',
    'CMS_PROFILE_USE_SKI_IN_CSR': 'Use SKI value in CSR',
    'CMS_PROFILE_VALIDITY_CHECK_NOT_AFTER':
        'Check Not After against Not Before',
    'CMS_PROFILE_VALIDITY_CHECK_NOT_BEFORE':
        'Check Not Before against current time',
    'CMS_PROFILE_VALIDITY_INVALID_RANGE_UNIT': 'Invalid Range Unit: {0}',
    'CMS_PROFILE_VALIDITY_NOT_BEFORE_GRACE_PERIOD':
        'Grace period for Not Before being set in the future (in seconds).',
    'CMS_PROFILE_VALIDITY_NOT_FOUND': 'Validity Not Found',
    'CMS_PROFILE_VALIDITY_OUT_OF_RANGE':
        'Validity Out of Range: {0} is after {1}',
    'CMS_PROFILE_VALIDITY_RANGE': 'Validity Range',
    'CMS_PROFILE_VALIDITY_RANGE_UNIT':
        'Validity Range Unit: year, month, day (default), hour, minute',
    'CMS_PROFILE_VALIDITY_START_TIME': 'Relative Start Time (in seconds)',
    'CMS_PROFILE_VERSION': 'Version',
}


def text(key, *args):
    """Return the English message *key* formatted with *args*.

    Unknown keys return the key itself (Dogtag's ``getUserMessage``
    fallback) so a missing string never hides the event.
    """
    template = MESSAGES.get(key)
    if template is None:
        logger.debug("no message text for %s", key)
        return key
    # CMS.getUserMessage always applies MessageFormat (varargs)
    return _java.message(template, *args)
