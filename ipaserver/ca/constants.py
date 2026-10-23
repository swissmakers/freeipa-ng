#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Constants shared by every module of the native CA.

Values reproduce Dogtag 11.9 names and encodings (nicknames, DIT, group
names, status strings, object classes, Dogtag JSON class names). See
``doc/ng/ca-design.md`` sections 7 and 8.
"""

import logging
import re
import uuid

from ipalib import constants as ipa_constants
from ipapython.dn import DN

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Versions
# ---------------------------------------------------------------------------

#: Version reported by /pki/v2/info and getStatus. Must stay numeric
#: (pki.info.Version accepts 1-3 dot separated integers only).
DOGTAG_COMPAT_VERSION = '11.9.0'
NG_PRODUCT_VERSION = 'freeipa-ng 5.0.0'

API_V2 = 'v2'
API_V1 = 'rest'
API_PATHS = (API_V2, API_V1)

#: PKIServlet.DEFAULT_SIZE
DEFAULT_PAGE_SIZE = 20
JAVA_INT_MAX = 0x7fffffff

# ---------------------------------------------------------------------------
# Token nicknames (Dogtag names are kept, ADR-0001 section 4.3)
# ---------------------------------------------------------------------------

#: 'caSigningCert cert-pki-ca'
CA_SIGNING_NICKNAME = ipa_constants.IPA_CA_NICKNAME
OCSP_SIGNING_NICKNAME = 'ocspSigningCert cert-pki-ca'
CA_AUDIT_SIGNING_NICKNAME = 'auditSigningCert cert-pki-ca'
SUBSYSTEM_NICKNAME = 'subsystemCert cert-pki-ca'
#: Tomcat TLS certificate of Dogtag; never created by ng (D-CA-10).
SERVER_CERT_NICKNAME = 'Server-Cert cert-pki-ca'
KRA_TRANSPORT_NICKNAME = 'transportCert cert-pki-kra'
KRA_STORAGE_NICKNAME = 'storageCert cert-pki-kra'
KRA_AUDIT_SIGNING_NICKNAME = 'auditSigningCert cert-pki-kra'
#: Name of the RA agent certificate in the renewal machinery.
RA_AGENT_NICKNAME = 'ipaCert'

CA_SYSTEM_NICKNAMES = (
    CA_SIGNING_NICKNAME,
    OCSP_SIGNING_NICKNAME,
    CA_AUDIT_SIGNING_NICKNAME,
    SUBSYSTEM_NICKNAME,
)
KRA_SYSTEM_NICKNAMES = (
    KRA_TRANSPORT_NICKNAME,
    KRA_STORAGE_NICKNAME,
    KRA_AUDIT_SIGNING_NICKNAME,
)

#: nickname -> renewal profile (ipalib.constants, unchanged)
CA_TRACKING_REQS = dict(ipa_constants.CA_TRACKING_REQS)
KRA_TRACKING_REQS = dict(ipa_constants.KRA_TRACKING_REQS)

_UUID_RE = re.compile(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')


def normalize_authority_id(authority_id):
    """Return the canonical lowercase form of an authority UUID.

    :raises ValueError: if *authority_id* is not a UUID string
    """
    if not isinstance(authority_id, str):
        raise ValueError("authority id must be a string")
    try:
        value = str(uuid.UUID(authority_id.strip()))
    except (ValueError, AttributeError):
        raise ValueError("invalid authority id: %r" % (authority_id,))
    if not _UUID_RE.match(value):
        raise ValueError("invalid authority id: %r" % (authority_id,))
    return value


def lwca_nickname(authority_id):
    """Return the token nickname of a lightweight CA signing key.

    Dogtag uses the host CA nickname, a space and the authority UUID.
    """
    return '%s %s' % (CA_SIGNING_NICKNAME,
                      normalize_authority_id(authority_id))


def split_token_nickname(nickname):
    """Split an optional ``token:`` prefix off a Dogtag nickname.

    :returns: ``(token_name or None, label)``
    :raises ValueError: for empty names
    """
    if not isinstance(nickname, str) or not nickname.strip():
        raise ValueError("empty nickname")
    if ':' in nickname:
        token, label = nickname.split(':', 1)
        if not token or not label:
            raise ValueError("invalid nickname: %r" % (nickname,))
        return token, label
    return None, nickname


# ---------------------------------------------------------------------------
# Subjects of system certificates (relative to the subject base)
# ---------------------------------------------------------------------------

DEFAULT_CA_CN = 'Certificate Authority'
CA_SUBSYSTEM_CN = 'CA Subsystem'
OCSP_SUBSYSTEM_CN = 'OCSP Subsystem'
CA_AUDIT_CN = 'CA Audit'
KRA_TRANSPORT_CN = 'KRA Transport Certificate'
KRA_STORAGE_CN = 'KRA Storage Certificate'
KRA_AUDIT_CN = 'KRA Audit'
RA_AGENT_CN = 'IPA RA'

#: nickname -> CN of the default subject
SYSTEM_CERT_CNS = {
    OCSP_SIGNING_NICKNAME: OCSP_SUBSYSTEM_CN,
    CA_AUDIT_SIGNING_NICKNAME: CA_AUDIT_CN,
    SUBSYSTEM_NICKNAME: CA_SUBSYSTEM_CN,
    KRA_TRANSPORT_NICKNAME: KRA_TRANSPORT_CN,
    KRA_STORAGE_NICKNAME: KRA_STORAGE_CN,
    KRA_AUDIT_SIGNING_NICKNAME: KRA_AUDIT_CN,
    RA_AGENT_NICKNAME: RA_AGENT_CN,
}

#: cRLIssuer of the CRL distribution point in every IPA profile
CRL_ISSUER_DN_STRING = 'CN=Certificate Authority,o=ipaca'

# ---------------------------------------------------------------------------
# o=ipaca DIT
# ---------------------------------------------------------------------------

IPACA_SUFFIX = DN(('o', 'ipaca'))
KRA_SUFFIX = DN(('o', 'kra'), IPACA_SUFFIX)

PEOPLE_DN = DN(('ou', 'people'), IPACA_SUFFIX)
GROUPS_DN = DN(('ou', 'groups'), IPACA_SUFFIX)
REQUESTS_DN = DN(('ou', 'requests'), IPACA_SUFFIX)
CA_REQUESTS_DN = DN(('ou', 'ca'), REQUESTS_DN)
CROSS_CERTS_DN = DN(('cn', 'crossCerts'), IPACA_SUFFIX)
CA_DN = DN(('ou', 'ca'), IPACA_SUFFIX)
CERT_REPOSITORY_DN = DN(('ou', 'certificateRepository'), CA_DN)
CRL_ISSUING_POINTS_DN = DN(('ou', 'crlIssuingPoints'), CA_DN)
PROFILES_DN = DN(('ou', 'certificateProfiles'), CA_DN)
AUTHORITIES_DN = DN(('ou', 'authorities'), CA_DN)
REPLICA_DN = DN(('ou', 'replica'), IPACA_SUFFIX)
RANGES_DN = DN(('ou', 'ranges'), IPACA_SUFFIX)
ACL_RESOURCES_DN = DN(('cn', 'aclResources'), IPACA_SUFFIX)
SECURITY_DOMAIN_DN = DN(('ou', 'Security Domain'), IPACA_SUFFIX)
SECURITY_DOMAIN_SESSIONS_DN = DN(('ou', 'sessions'), SECURITY_DOMAIN_DN)

ACME_DN = DN(('ou', 'acme'), IPACA_SUFFIX)
ACME_CONFIG_DN = DN(('ou', 'config'), ACME_DN)
ACME_NONCES_DN = DN(('ou', 'nonces'), ACME_DN)
ACME_ACCOUNTS_DN = DN(('ou', 'accounts'), ACME_DN)
ACME_ORDERS_DN = DN(('ou', 'orders'), ACME_DN)
ACME_AUTHORIZATIONS_DN = DN(('ou', 'authorizations'), ACME_DN)
ACME_CHALLENGES_DN = DN(('ou', 'challenges'), ACME_DN)
ACME_CERTIFICATES_DN = DN(('ou', 'certificates'), ACME_DN)
ACME_CONTAINER_DNS = (
    ACME_CONFIG_DN, ACME_NONCES_DN, ACME_ACCOUNTS_DN, ACME_ORDERS_DN,
    ACME_AUTHORIZATIONS_DN, ACME_CHALLENGES_DN, ACME_CERTIFICATES_DN,
)

KRA_PEOPLE_DN = DN(('ou', 'people'), KRA_SUFFIX)
KRA_GROUPS_DN = DN(('ou', 'groups'), KRA_SUFFIX)
KRA_REQUESTS_DN = DN(('ou', 'kra'), ('ou', 'requests'), KRA_SUFFIX)
KRA_DN = DN(('ou', 'kra'), KRA_SUFFIX)
KEY_REPOSITORY_DN = DN(('ou', 'keyRepository'), KRA_DN)

MASTER_CRL_ID = 'MasterCRL'
MASTER_CRL_DN = DN(('cn', MASTER_CRL_ID), CRL_ISSUING_POINTS_DN)

RA_AGENT_UID = 'ipara'
RA_AGENT_DN = DN(('uid', RA_AGENT_UID), PEOPLE_DN)
KRA_AGENT_UID = 'ipakra'
KRA_AGENT_DN = DN(('uid', KRA_AGENT_UID), KRA_PEOPLE_DN)
PKIDBUSER_UID = 'pkidbuser'
ACME_USER_PREFIX = 'acme-'
SYSTEM_UID = 'system'

SECURITY_DOMAIN_NAME = 'IPA'
SECURITY_DOMAIN_TYPES = ('CA', 'OCSP', 'KRA', 'RA', 'TKS', 'TPS', 'EST')


def acme_user_uid(fqdn):
    """Return the uid Dogtag uses for the ACME issuer of *fqdn*."""
    if not isinstance(fqdn, str) or not fqdn:
        raise ValueError("fqdn required")
    return ACME_USER_PREFIX + fqdn.lower()


def security_domain_list_dn(subsystem_type):
    """Return ``cn=<TYPE>List,ou=Security Domain,o=ipaca``."""
    subsystem_type = subsystem_type.upper()
    if subsystem_type not in SECURITY_DOMAIN_TYPES:
        raise ValueError("unknown subsystem type: %r" % (subsystem_type,))
    return DN(('cn', '%sList' % subsystem_type), SECURITY_DOMAIN_DN)


# ---------------------------------------------------------------------------
# IPA main suffix containers (relative; append api.env.basedn)
# ---------------------------------------------------------------------------

CA_CONTAINER = DN(('cn', 'ca'))
CAS_CONTAINER = DN(('cn', 'cas'), ('cn', 'ca'))
CERTPROFILES_CONTAINER = DN(('cn', 'certprofiles'), ('cn', 'ca'))
CA_RENEWAL_CONTAINER = DN(('cn', 'ca_renewal'), ('cn', 'ipa'), ('cn', 'etc'))
MASTERS_CONTAINER = DN(('cn', 'masters'), ('cn', 'ipa'), ('cn', 'etc'))
CUSTODIA_CONTAINER = DN(('cn', 'custodia'), ('cn', 'ipa'), ('cn', 'etc'))
IPA_CONFIG_DN = DN(('cn', 'ipaConfig'), ('cn', 'etc'))
SERVICES_CONTAINER = DN(('cn', 'services'), ('cn', 'accounts'))

IPA_CA_CN = ipa_constants.IPA_CA_CN
IPA_CA_RECORD = ipa_constants.IPA_CA_RECORD
SERVICE_CA = 'CA'
SERVICE_KRA = 'KRA'
CONFIG_ENABLED_SERVICE = 'enabledService'
CONFIG_HIDDEN_SERVICE = 'hiddenService'
CONFIG_CONFIGURED_SERVICE = 'configuredService'
CONFIG_CA_RENEWAL_MASTER = 'caRenewalMaster'
#: ng-only flag (ADR-0001 section 4.10)
CONFIG_CRL_GENERATION_MASTER = 'crlGenerationMaster'
#: ng-only marker of ng CA/KRA servers (design 8.13, D-CA-30); a CA server
#: without it is a Dogtag peer
CONFIG_NG_CA = 'ngCA'

#: Kerberos service of the ng CA (``ipa-ca/<fqdn>@REALM``)
IPA_CA_SERVICE_NAME = 'ipa-ca'
IPA_CA_UNIX_USER = 'ipaca'
IPA_CA_UNIX_GROUP = 'ipaca'


def master_service_dn(fqdn, service, basedn):
    """Return ``cn=<service>,cn=<fqdn>,cn=masters,cn=ipa,cn=etc,<basedn>``."""
    return DN(('cn', service), ('cn', fqdn), MASTERS_CONTAINER, basedn)


def service_principal_dn(fqdn, realm, basedn,
                         service=IPA_CA_SERVICE_NAME):
    """Return the DN of ``<service>/<fqdn>@<realm>`` in cn=services."""
    principal = '%s/%s@%s' % (service, fqdn, realm)
    return DN(('krbprincipalname', principal), SERVICES_CONTAINER, basedn)


# ---------------------------------------------------------------------------
# Groups
# ---------------------------------------------------------------------------

GROUP_CERT_MANAGER_AGENTS = 'Certificate Manager Agents'
GROUP_REGISTRATION_MANAGER_AGENTS = 'Registration Manager Agents'
GROUP_SUBSYSTEM = 'Subsystem Group'
GROUP_TRUSTED_MANAGERS = 'Trusted Managers'
GROUP_ADMINISTRATORS = 'Administrators'
GROUP_AUDITORS = 'Auditors'
GROUP_CLONED_SUBSYSTEMS = 'ClonedSubsystems'
GROUP_SECURITY_DOMAIN_ADMINS = 'Security Domain Administrators'
GROUP_ENTERPRISE_CA_ADMINS = 'Enterprise CA Administrators'
GROUP_ENTERPRISE_KRA_ADMINS = 'Enterprise KRA Administrators'
GROUP_ENTERPRISE_OCSP_ADMINS = 'Enterprise OCSP Administrators'
GROUP_ENTERPRISE_TKS_ADMINS = 'Enterprise TKS Administrators'
GROUP_ENTERPRISE_RA_ADMINS = 'Enterprise RA Administrators'
GROUP_ENTERPRISE_TPS_ADMINS = 'Enterprise TPS Administrators'
GROUP_ENTERPRISE_EST_ADMINS = 'Enterprise EST Administrators'
GROUP_ACME_ADMINS = 'Enterprise ACME Administrators'
GROUP_DRM_AGENTS = 'Data Recovery Manager Agents'

#: (cn, description) of the groups created in o=ipaca
CA_DEFAULT_GROUPS = (
    (GROUP_ADMINISTRATORS, 'People who manage the Certificate System'),
    (GROUP_AUDITORS, 'People who can read the signed audits'),
    (GROUP_CERT_MANAGER_AGENTS, 'Agents for Certificate Manager'),
    (GROUP_REGISTRATION_MANAGER_AGENTS, 'Agents for Registration Manager'),
    (GROUP_SUBSYSTEM, 'Subsystem Group'),
    (GROUP_TRUSTED_MANAGERS,
     'Managers trusted by this PKI instance'),
    (GROUP_CLONED_SUBSYSTEMS, 'People who can clone the master subsystem'),
    (GROUP_SECURITY_DOMAIN_ADMINS,
     'People who are the Security Domain administrators'),
    (GROUP_ENTERPRISE_CA_ADMINS,
     'People who are the administrators for the security domain for CA'),
    (GROUP_ENTERPRISE_KRA_ADMINS,
     'People who are the administrators for the security domain for KRA'),
    (GROUP_ENTERPRISE_OCSP_ADMINS,
     'People who are the administrators for the security domain for OCSP'),
    (GROUP_ENTERPRISE_TKS_ADMINS,
     'People who are the administrators for the security domain for TKS'),
    (GROUP_ENTERPRISE_RA_ADMINS,
     'People who are the administrators for the security domain for RA'),
    (GROUP_ENTERPRISE_TPS_ADMINS,
     'People who are the administrators for the security domain for TPS'),
    (GROUP_ENTERPRISE_EST_ADMINS,
     'People who are the administrators for the security domain for EST'),
    # not in Dogtag's create.ldif: IPA creates the group with this
    # description (cainstance.setup_acme, oracle)
    (GROUP_ACME_ADMINS, 'ACME RA accounts'),
)

#: (cn, description) of the groups created in o=kra,o=ipaca
KRA_DEFAULT_GROUPS = (
    (GROUP_ADMINISTRATORS, 'People who manage the Certificate System'),
    (GROUP_AUDITORS, 'People who can read the signed audits'),
    (GROUP_DRM_AGENTS, 'Agents for Data Recovery Manager'),
    (GROUP_SUBSYSTEM, 'Subsystem Group'),
    (GROUP_TRUSTED_MANAGERS, 'Managers trusted by this PKI instance'),
    (GROUP_CLONED_SUBSYSTEMS, 'People who can clone the master subsystem'),
    (GROUP_SECURITY_DOMAIN_ADMINS,
     'People who are the Security Domain administrators'),
    (GROUP_ENTERPRISE_KRA_ADMINS,
     'People who are the administrators for the security domain for KRA'),
)

#: Groups whose members may use the ACME admin endpoints
ACME_ADMIN_GROUPS = frozenset((GROUP_ACME_ADMINS, GROUP_ADMINISTRATORS))
#: Groups whose members may delete security domain hosts
SECURITY_DOMAIN_ADMIN_GROUPS = frozenset(
    (GROUP_SECURITY_DOMAIN_ADMINS, GROUP_CERT_MANAGER_AGENTS))
#: Any of these makes a user an agent for read-only CA endpoints
CA_AGENT_GROUPS = frozenset((
    GROUP_CERT_MANAGER_AGENTS, GROUP_REGISTRATION_MANAGER_AGENTS,
    GROUP_ADMINISTRATORS, GROUP_ACME_ADMINS, GROUP_SECURITY_DOMAIN_ADMINS,
))

# ---------------------------------------------------------------------------
# Exact objectClass sets (LDAPRegistry matches the sorted set)
# ---------------------------------------------------------------------------

OC_CERT_RECORD = ('top', 'certificateRecord')
OC_REQUEST_RECORD = ('top', 'request', 'extensibleObject')
OC_KEY_RECORD = ('top', 'keyRecord')
OC_CRL_RECORD = ('top', 'crlIssuingPointRecord')
OC_REPOSITORY = ('top', 'repository')
OC_AUTHORITY = ('top', 'authority')
OC_CERT_PROFILE = ('top', 'certProfile')
OC_CMS_USER = ('top', 'person', 'organizationalPerson', 'inetOrgPerson',
               'cmsuser')
OC_GROUP = ('top', 'groupOfUniqueNames')
OC_ORGANIZATIONAL_UNIT = ('top', 'organizationalUnit')
OC_ACL_RESOURCES = ('top', 'CertACLS')
OC_SECURITY_DOMAIN = ('top', 'pkiSecurityDomain')
OC_SECURITY_GROUP = ('top', 'pkiSecurityGroup')
OC_SUBSYSTEM = ('top', 'pkiSubsystem')
#: Dogtag's ACME LDAPDatabase writes these without 'top' (oracle verified)
OC_ACME_NONCE = ('acmeNonce',)
OC_ACME_ACCOUNT = ('acmeAccount',)
OC_ACME_ORDER = ('acmeOrder',)
OC_ACME_AUTHORIZATION = ('acmeAuthorization',)
OC_ACME_CHALLENGE_HTTP01 = ('acmeChallenge', 'acmeChallengeHttp01')
OC_ACME_CHALLENGE_DNS01 = ('acmeChallenge', 'acmeChallengeDns01')

# ---------------------------------------------------------------------------
# Status values
# ---------------------------------------------------------------------------

CERT_STATUS_VALID = 'VALID'
CERT_STATUS_INVALID = 'INVALID'
CERT_STATUS_REVOKED = 'REVOKED'
CERT_STATUS_EXPIRED = 'EXPIRED'
CERT_STATUS_REVOKED_EXPIRED = 'REVOKED_EXPIRED'
CERT_STATUSES = (CERT_STATUS_VALID, CERT_STATUS_INVALID,
                 CERT_STATUS_REVOKED, CERT_STATUS_EXPIRED,
                 CERT_STATUS_REVOKED_EXPIRED)

AUTO_RENEW_ENABLED = 'ENABLED'
AUTO_RENEW_DISABLED = 'DISABLED'
AUTO_RENEW_DONE = 'DONE'
AUTO_RENEW_NOTIFIED = 'NOTIFIED'

REQUEST_STATE_BEGIN = 'begin'
REQUEST_STATE_PENDING = 'pending'
REQUEST_STATE_APPROVED = 'approved'
REQUEST_STATE_SVC_PENDING = 'svc_pending'
REQUEST_STATE_CANCELED = 'canceled'
REQUEST_STATE_REJECTED = 'rejected'
REQUEST_STATE_COMPLETE = 'complete'
REQUEST_STATES = (REQUEST_STATE_BEGIN, REQUEST_STATE_PENDING,
                  REQUEST_STATE_APPROVED, REQUEST_STATE_SVC_PENDING,
                  REQUEST_STATE_CANCELED, REQUEST_STATE_REJECTED,
                  REQUEST_STATE_COMPLETE)

REQUEST_TYPE_ENROLLMENT = 'enrollment'
REQUEST_TYPE_RENEWAL = 'renewal'
REQUEST_TYPE_REVOCATION = 'revocation'
REQUEST_TYPE_UNREVOCATION = 'unrevocation'
REQUEST_TYPES = (REQUEST_TYPE_ENROLLMENT, REQUEST_TYPE_RENEWAL,
                 REQUEST_TYPE_REVOCATION, REQUEST_TYPE_UNREVOCATION)
#: KRA REST request type of an archival (KeyRequestInfo.requestType)
KRA_REQUEST_TYPE_ARCHIVAL = 'securityDataEnrollment'
KRA_REQUEST_TYPE_RECOVERY = 'securityDataRecovery'

OPERATION_RESULT_SUCCESS = 'success'
OPERATION_RESULT_ERROR = 'error'

KEY_STATUS_ACTIVE = 'active'
KEY_STATUS_INACTIVE = 'inactive'
KEY_STATUSES = (KEY_STATUS_ACTIVE, KEY_STATUS_INACTIVE)
KEY_STATE_VALID = 'VALID'
KEY_STATE_INVALID = 'INVALID'
KEY_DATA_TYPE_PASSPHRASE = 'passPhrase'
KEY_DATA_TYPE_SYMMETRIC = 'symmetricKey'
KEY_DATA_TYPE_ASYMMETRIC = 'asymmetricKey'

ACME_STATUS_PENDING = 'pending'
ACME_STATUS_READY = 'ready'
ACME_STATUS_PROCESSING = 'processing'
ACME_STATUS_VALID = 'valid'
ACME_STATUS_INVALID = 'invalid'
ACME_STATUS_DEACTIVATED = 'deactivated'
ACME_STATUS_REVOKED = 'revoked'
ACME_STATUS_EXPIRED = 'expired'
ACME_CHALLENGE_HTTP01 = 'http-01'
ACME_CHALLENGE_DNS01 = 'dns-01'
ACME_IDENTIFIER_DNS = 'dns'

#: Values of the user attributes usertype/userstate
USER_TYPE_AGENT = 'agentType'
USER_TYPE_ADMIN = 'adminType'
USER_TYPE_SUBSYSTEM = 'subsystemType'
USER_TYPE_UNDEFINED = 'undefined'
USER_STATE_ENABLED = '1'

# ---------------------------------------------------------------------------
# CRL / request repository special values
# ---------------------------------------------------------------------------

CRL_FIRST_UNSAVED_CLEAN = '-1'
CRL_FIRST_UNSAVED_NEW_CACHE = '-2'
#: Attributes holding Java serialised caches; ng deletes, never writes them
CRL_JAVA_CACHE_ATTRIBUTES = ('revokedCerts', 'unrevokedCerts',
                             'expiredCerts', 'crlCache')
CRL_STARTING_NUMBER = 0
CRL_PUBLISH_LINK_NAME = 'MasterCRL'
CRL_PUBLISH_FILE_PREFIX = 'MasterCRL-'
CRL_PUBLISH_TIMESTAMP_FORMAT = '%Y%m%d-%H%M%S'

# ---------------------------------------------------------------------------
# metaInfo keys of certificate records (CertRecord.java)
# ---------------------------------------------------------------------------

META_REQUEST_ID = 'requestId'
META_PROFILE_ID = 'profileId'
META_OLD_CERT_SERIAL = 'oldCertSerialNo'
META_RENEWED_CERT_SERIAL = 'renewedCertSerialNo'

# KRA metaInfo keys (KeyRecordParser.OUT_*)
KRA_META_SESSION_KEY_TYPE = 'sessionKeyType'
KRA_META_SESSION_KEY_LENGTH = 'sessionKeyLength'
KRA_META_SESSION_KEY_KEYGEN_ALG = 'sessionKeyKeyGenAlgorithm'
KRA_META_SESSION_KEY_WRAP_ALG = 'sessionKeyWrapAlgorithm'
KRA_META_PAYLOAD_ENCRYPTION_OID = 'payloadEncryptionOID'
KRA_META_PAYLOAD_ENCRYPTION_IV = 'payloadEncryptionIV'
KRA_META_PAYLOAD_WRAP_ALG = 'payloadWrapAlgorithm'
KRA_META_PAYLOAD_WRAP_IV = 'payloadWrapIV'
KRA_META_PAYLOAD_ENCRYPTED = 'payloadEncrypted'
KRA_META_STORAGE_KEY_ALG = 'storageKeyAlgorithm'

KRA_WRAP_AES_CBC_PAD = 'AES/CBC/PKCS5Padding'
KRA_WRAP_DES3_CBC_PAD = 'DES3/CBC/Pad'
KRA_WRAP_AES_KWP = 'AES KeyWrap/Padding'
KRA_SESSION_WRAP_RSA = 'RSA'
KRA_SESSION_WRAP_RSA_OAEP = 'RSAES-OAEP'
#: fixed IV of legacy (pre metaInfo) KRA records, EncryptionUnit.java
KRA_LEGACY_IV = b'\x01' * 8

# ---------------------------------------------------------------------------
# Revocation reasons (RFC 5280 code <-> JSS RevocationReason label)
# ---------------------------------------------------------------------------

REASON_UNSPECIFIED = 0
REASON_KEY_COMPROMISE = 1
REASON_CA_COMPROMISE = 2
REASON_AFFILIATION_CHANGED = 3
REASON_SUPERSEDED = 4
REASON_CESSATION_OF_OPERATION = 5
REASON_CERTIFICATE_HOLD = 6
REASON_REMOVE_FROM_CRL = 8
REASON_PRIVILEGE_WITHDRAWN = 9
REASON_AA_COMPROMISE = 10

REVOCATION_REASONS = {
    REASON_UNSPECIFIED: 'Unspecified',
    REASON_KEY_COMPROMISE: 'Key_Compromise',
    REASON_CA_COMPROMISE: 'CA_Compromise',
    REASON_AFFILIATION_CHANGED: 'Affiliation_Changed',
    REASON_SUPERSEDED: 'Superseded',
    REASON_CESSATION_OF_OPERATION: 'Cessation_of_Operation',
    REASON_CERTIFICATE_HOLD: 'Certificate_Hold',
    REASON_REMOVE_FROM_CRL: 'Remove_from_CRL',
    REASON_PRIVILEGE_WITHDRAWN: 'Privilege_Withdrawn',
    REASON_AA_COMPROMISE: 'AA_Compromise',
}
_REASONS_BY_LABEL = {v.lower(): k for k, v in REVOCATION_REASONS.items()}

#: RFC 5280 / RFC 8555 reason names (used by ACME and CRL helpers)
REVOCATION_REASON_RFC_NAMES = {
    REASON_UNSPECIFIED: 'unspecified',
    REASON_KEY_COMPROMISE: 'keyCompromise',
    REASON_CA_COMPROMISE: 'cACompromise',
    REASON_AFFILIATION_CHANGED: 'affiliationChanged',
    REASON_SUPERSEDED: 'superseded',
    REASON_CESSATION_OF_OPERATION: 'cessationOfOperation',
    REASON_CERTIFICATE_HOLD: 'certificateHold',
    REASON_REMOVE_FROM_CRL: 'removeFromCRL',
    REASON_PRIVILEGE_WITHDRAWN: 'privilegeWithdrawn',
    REASON_AA_COMPROMISE: 'aACompromise',
}


def revocation_reason_code(value):
    """Return the RFC 5280 code for a Dogtag label, int or decimal string.

    Labels are matched case-insensitively. Code 7 is unused in RFC 5280 and
    rejected, as are unknown values.

    :raises ValueError: for unknown or invalid reasons
    """
    if isinstance(value, bool):
        raise ValueError("invalid revocation reason: %r" % (value,))
    if isinstance(value, int):
        code = value
    elif isinstance(value, str):
        text = value.strip()
        if text.isdigit() and len(text) <= 2:
            code = int(text)
        elif text.lower() in _REASONS_BY_LABEL:
            return _REASONS_BY_LABEL[text.lower()]
        else:
            raise ValueError("invalid revocation reason: %r" % (value,))
    else:
        raise ValueError("invalid revocation reason: %r" % (value,))
    if code not in REVOCATION_REASONS:
        raise ValueError("invalid revocation reason: %r" % (value,))
    return code


def revocation_reason_code_lenient(value):
    """Like :func:`revocation_reason_code`, but unknown values map to 0.

    Reproduces JSS ``RevocationReason.valueOf``: Dogtag 11.9 revokes with
    ``Unspecified`` when the REST ``Reason`` label is unknown (oracle
    capture ``rest/revocation/09``).
    """
    try:
        return revocation_reason_code(value)
    except ValueError:
        return REASON_UNSPECIFIED


def revocation_reason_label(code):
    """Return the Dogtag label of an RFC 5280 reason code."""
    return REVOCATION_REASONS[revocation_reason_code(code)]


# ---------------------------------------------------------------------------
# OIDs (dotted strings)
# ---------------------------------------------------------------------------

# extensions
OID_SUBJECT_DIRECTORY_ATTRIBUTES = '2.5.29.9'
OID_SUBJECT_KEY_IDENTIFIER = '2.5.29.14'
OID_KEY_USAGE = '2.5.29.15'
OID_PRIVATE_KEY_USAGE_PERIOD = '2.5.29.16'
OID_SUBJECT_ALT_NAME = '2.5.29.17'
OID_ISSUER_ALT_NAME = '2.5.29.18'
OID_BASIC_CONSTRAINTS = '2.5.29.19'
OID_CRL_NUMBER = '2.5.29.20'
OID_CRL_REASON = '2.5.29.21'
OID_INVALIDITY_DATE = '2.5.29.24'
OID_DELTA_CRL_INDICATOR = '2.5.29.27'
OID_ISSUING_DISTRIBUTION_POINT = '2.5.29.28'
OID_CERTIFICATE_ISSUER = '2.5.29.29'
OID_NAME_CONSTRAINTS = '2.5.29.30'
OID_CRL_DISTRIBUTION_POINTS = '2.5.29.31'
OID_CERTIFICATE_POLICIES = '2.5.29.32'
OID_POLICY_MAPPINGS = '2.5.29.33'
OID_AUTHORITY_KEY_IDENTIFIER = '2.5.29.35'
OID_POLICY_CONSTRAINTS = '2.5.29.36'
OID_EXTENDED_KEY_USAGE = '2.5.29.37'
OID_FRESHEST_CRL = '2.5.29.46'
OID_INHIBIT_ANY_POLICY = '2.5.29.54'
OID_AUTHORITY_INFO_ACCESS = '1.3.6.1.5.5.7.1.1'
OID_SUBJECT_INFO_ACCESS = '1.3.6.1.5.5.7.1.11'
OID_NS_CERT_TYPE = '2.16.840.1.113730.1.1'
OID_NS_COMMENT = '2.16.840.1.113730.1.13'
OID_OCSP_NOCHECK = '1.3.6.1.5.5.7.48.1.5'
OID_OCSP_NONCE = '1.3.6.1.5.5.7.48.1.2'
OID_OCSP_BASIC = '1.3.6.1.5.5.7.48.1.1'
OID_AD_OCSP = '1.3.6.1.5.5.7.48.1'
OID_AD_CA_ISSUERS = '1.3.6.1.5.5.7.48.2'
OID_CT_PRECERT_SCTS = '1.3.6.1.4.1.11129.2.4.2'
OID_CT_POISON = '1.3.6.1.4.1.11129.2.4.3'
OID_MS_CERT_TEMPLATE_V1 = '1.3.6.1.4.1.311.20.2'
OID_MS_CERT_TEMPLATE_V2 = '1.3.6.1.4.1.311.21.7'
OID_MS_NTDS_CA_SECURITY_EXT = '1.3.6.1.4.1.311.25.2'
OID_IEC_USER_ROLES = '1.2.840.10070.8.1'
OID_EXTENSION_REQUEST = '1.2.840.113549.1.9.14'
#: Microsoft extension request attribute (design 10.4)
OID_MS_EXTENSION_REQUEST = '1.3.6.1.4.1.311.2.1.14'
EXTENSION_REQUEST_OIDS = (OID_EXTENSION_REQUEST, OID_MS_EXTENSION_REQUEST)
OID_CHALLENGE_PASSWORD = '1.2.840.113549.1.9.7'
OID_EMAIL_ADDRESS = '1.2.840.113549.1.9.1'

# extended key usages
OID_EKU_SERVER_AUTH = '1.3.6.1.5.5.7.3.1'
OID_EKU_CLIENT_AUTH = '1.3.6.1.5.5.7.3.2'
OID_EKU_CODE_SIGNING = '1.3.6.1.5.5.7.3.3'
OID_EKU_EMAIL_PROTECTION = '1.3.6.1.5.5.7.3.4'
OID_EKU_TIME_STAMPING = '1.3.6.1.5.5.7.3.8'
OID_EKU_OCSP_SIGNING = '1.3.6.1.5.5.7.3.9'
OID_EKU_PKINIT_KPCLIENTAUTH = '1.3.6.1.5.2.3.4'
OID_EKU_PKINIT_KPKDC = '1.3.6.1.5.2.3.5'
OID_EKU_MS_SMARTCARD_LOGON = '1.3.6.1.4.1.311.20.2.2'

# other names
OID_KRB5_PRINCIPAL_NAME = '1.3.6.1.5.2.2'
OID_MS_UPN = '1.3.6.1.4.1.311.20.2.3'

# public key and signature algorithms
OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1'
OID_MD5_WITH_RSA = '1.2.840.113549.1.1.4'
OID_SHA1_WITH_RSA = '1.2.840.113549.1.1.5'
OID_RSAES_OAEP = '1.2.840.113549.1.1.7'
OID_MGF1 = '1.2.840.113549.1.1.8'
OID_RSASSA_PSS = '1.2.840.113549.1.1.10'
OID_SHA256_WITH_RSA = '1.2.840.113549.1.1.11'
OID_SHA384_WITH_RSA = '1.2.840.113549.1.1.12'
OID_SHA512_WITH_RSA = '1.2.840.113549.1.1.13'
OID_SHA224_WITH_RSA = '1.2.840.113549.1.1.14'
OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1'
OID_ECDSA_WITH_SHA1 = '1.2.840.10045.4.1'
OID_ECDSA_WITH_SHA224 = '1.2.840.10045.4.3.1'
OID_ECDSA_WITH_SHA256 = '1.2.840.10045.4.3.2'
OID_ECDSA_WITH_SHA384 = '1.2.840.10045.4.3.3'
OID_ECDSA_WITH_SHA512 = '1.2.840.10045.4.3.4'
OID_ED25519 = '1.3.101.112'
OID_ML_DSA_44 = '2.16.840.1.101.3.4.3.17'
OID_ML_DSA_65 = '2.16.840.1.101.3.4.3.18'
OID_ML_DSA_87 = '2.16.840.1.101.3.4.3.19'
OID_ML_KEM_512 = '2.16.840.1.101.3.4.4.1'
OID_ML_KEM_768 = '2.16.840.1.101.3.4.4.2'
OID_ML_KEM_1024 = '2.16.840.1.101.3.4.4.3'

# hashes
OID_SHA1 = '1.3.14.3.2.26'
OID_SHA224 = '2.16.840.1.101.3.4.2.4'
OID_SHA256 = '2.16.840.1.101.3.4.2.1'
OID_SHA384 = '2.16.840.1.101.3.4.2.2'
OID_SHA512 = '2.16.840.1.101.3.4.2.3'
HASH_OIDS = {
    'sha1': OID_SHA1, 'sha224': OID_SHA224, 'sha256': OID_SHA256,
    'sha384': OID_SHA384, 'sha512': OID_SHA512,
}
HASH_NAMES_BY_OID = {v: k for k, v in HASH_OIDS.items()}

# curves
OID_CURVE_P256 = '1.2.840.10045.3.1.7'
OID_CURVE_P384 = '1.3.132.0.34'
OID_CURVE_P521 = '1.3.132.0.35'
#: curve OID -> accepted Dogtag/OpenSSL/NIST aliases (lowercase)
CURVE_ALIASES = {
    OID_CURVE_P256: ('nistp256', 'secp256r1', 'prime256v1', 'p-256',
                     'p256'),
    OID_CURVE_P384: ('nistp384', 'secp384r1', 'p-384', 'p384'),
    OID_CURVE_P521: ('nistp521', 'secp521r1', 'p-521', 'p521'),
}

# symmetric ciphers and key wrap
OID_AES128_CBC = '2.16.840.1.101.3.4.1.2'
OID_AES192_CBC = '2.16.840.1.101.3.4.1.22'
OID_AES256_CBC = '2.16.840.1.101.3.4.1.42'
OID_AES128_WRAP = '2.16.840.1.101.3.4.1.5'
OID_AES128_WRAP_PAD = '2.16.840.1.101.3.4.1.8'
OID_DES_EDE3_CBC = '1.2.840.113549.3.7'

# CMS / PKCS#7
OID_PKCS7_DATA = '1.2.840.113549.1.7.1'
OID_PKCS7_SIGNED_DATA = '1.2.840.113549.1.7.2'

_BRACE_RE = re.compile(r'^\{\s*(\d+(?:\s+\d+)+)\s*\}$')
_DOTTED_RE = re.compile(r'^\d+(?:\.\d+)+$')


def oid_to_brace(oid):
    """Convert ``2.16.840.1.101.3.4.1.2`` to ``{2 16 840 1 101 3 4 1 2}``.

    Dogtag (pki.crypto) writes OIDs in this notation in KRA requests.
    """
    if not isinstance(oid, str) or not _DOTTED_RE.match(oid):
        raise ValueError("invalid OID: %r" % (oid,))
    return '{%s}' % ' '.join(oid.split('.'))


def brace_to_oid(text):
    """Convert the Dogtag brace notation (or a dotted OID) to dotted form."""
    if not isinstance(text, str):
        raise ValueError("invalid OID: %r" % (text,))
    text = text.strip()
    if _DOTTED_RE.match(text):
        return text
    match = _BRACE_RE.match(text)
    if not match:
        raise ValueError("invalid OID: %r" % (text,))
    return '.'.join(match.group(1).split())


# ---------------------------------------------------------------------------
# Profiles and authenticators
# ---------------------------------------------------------------------------

PROFILE_CA_CERT = 'caCACert'
PROFILE_OCSP_CERT = 'caOCSPCert'
PROFILE_SUBSYSTEM_CERT = 'caSubsystemCert'
PROFILE_AUDIT_SIGNING_CERT = 'caSignedLogCert'
PROFILE_SERVER_CERT = 'caServerCert'
PROFILE_KRA_AUDIT_SIGNING_CERT = 'caAuditSigningCert'
PROFILE_KRA_TRANSPORT_CERT = 'caTransportCert'
PROFILE_KRA_STORAGE_CERT = 'caStorageCert'
PROFILE_MANUAL_RENEWAL = 'caManualRenewal'
PROFILE_IPA_SERVICE_CERT = 'caIPAserviceCert'
PROFILE_IEC_USER_ROLES = 'IECUserRoles'
PROFILE_KDC_PKINIT = 'KDCs_PKINIT_Certs'
PROFILE_ACME_SERVER_CERT = 'acmeIPAServerCert'

SYSTEM_PROFILES = (
    PROFILE_CA_CERT, PROFILE_OCSP_CERT, PROFILE_SUBSYSTEM_CERT,
    PROFILE_AUDIT_SIGNING_CERT, PROFILE_SERVER_CERT,
    PROFILE_KRA_AUDIT_SIGNING_CERT, PROFILE_KRA_TRANSPORT_CERT,
    PROFILE_KRA_STORAGE_CERT, PROFILE_MANUAL_RENEWAL,
)
IPA_PROFILES = (
    PROFILE_IPA_SERVICE_CERT, PROFILE_IEC_USER_ROLES, PROFILE_KDC_PKINIT,
    PROFILE_ACME_SERVER_CERT,
)

PROFILE_ID_PATTERN = re.compile(r'^[a-zA-Z]\w*$')
PROFILE_CLASS_IDS = ('caEnrollImpl', 'caCACertEnrollImpl',
                     'caServerCertEnrollImpl', 'caUserCertEnrollImpl')
PROFILE_DEFAULT_CLASS_ID = 'caEnrollImpl'

AUTH_RA_CERT = 'raCertAuth'
AUTH_AGENT_CERT = 'AgentCertAuth'
AUTH_SESSION = 'SessionAuthentication'
AUTH_SYSTEM = 'system'
#: Dogtag authentication manager names found in request records (8.4)
AUTHMGR_CERT_USERDB = 'certUserDBAuthMgr'
AUTHMGR_PASSWD_USERDB = 'passwdUserDBAuthMgr'
#: authenticator instance -> group the agent must belong to (None: any)
AUTHENTICATOR_GROUPS = {
    AUTH_RA_CERT: GROUP_REGISTRATION_MANAGER_AGENTS,
    AUTH_AGENT_CERT: GROUP_CERT_MANAGER_AGENTS,
    AUTH_SESSION: None,
}

#: Template variables substituted into the IPA profile templates
PROFILE_TEMPLATE_VARIABLES = ('DOMAIN', 'IPA_CA_RECORD', 'CRL_ISSUER',
                              'SUBJECT_DN_O', 'ACME_AGENT_GROUP')

# ---------------------------------------------------------------------------
# Dogtag JSON resource message class names
# ---------------------------------------------------------------------------

CLASS_KEY_ARCHIVAL_REQUEST = 'com.netscape.certsrv.key.KeyArchivalRequest'
CLASS_KEY_RECOVERY_REQUEST = 'com.netscape.certsrv.key.KeyRecoveryRequest'
CLASS_SYMKEY_GENERATION_REQUEST = \
    'com.netscape.certsrv.key.SymKeyGenerationRequest'
CLASS_ASYMKEY_GENERATION_REQUEST = \
    'com.netscape.certsrv.key.AsymKeyGenerationRequest'

# ---------------------------------------------------------------------------
# Identifiers, URLs and HTTP
# ---------------------------------------------------------------------------

#: RSNv3: 128 bit random serials with the top bit set (ADR-0001 4.4)
RSN_BITS = 128
#: RFC 5280 allows serials of at most 20 octets
MAX_SERIAL_BITS = 159
CERT_ID_PREFIX = '0x'

OCSP_URL_TEMPLATE = 'http://{record}.{domain}/ca/ocsp'
CRL_URL_TEMPLATE = 'http://{record}.{domain}/ipa/crl/MasterCRL.bin'
ACME_URL_TEMPLATE = 'https://{host}/acme'

HTTPS_PORT = 443
HTTP_PORT = 80

#: ``meta`` of the ACME directory (Dogtag stock metadata.conf, oracle)
ACME_DIRECTORY_META = {
    'termsOfService': 'https://www.example.com/acme/tos.pdf',
    'website': 'https://www.example.com',
    'caaIdentities': ['example.com'],
    'externalAccountRequired': False,
}

CONTENT_TYPE_JSON = 'application/json'
CONTENT_TYPE_XML = 'application/xml'
CONTENT_TYPE_OCTET = 'application/octet-stream'
CONTENT_TYPE_PEM = 'application/x-pem-file'
CONTENT_TYPE_PKIX_CERT = 'application/pkix-cert'
CONTENT_TYPE_PKCS7 = 'application/pkcs7-mime'
CONTENT_TYPE_OCSP_REQUEST = 'application/ocsp-request'
CONTENT_TYPE_OCSP_RESPONSE = 'application/ocsp-response'
CONTENT_TYPE_PROBLEM_JSON = 'application/problem+json'
CONTENT_TYPE_JOSE_JSON = 'application/jose+json'
CONTENT_TYPE_PEM_CHAIN = 'application/pem-certificate-chain'
CONTENT_TYPE_FORM = 'application/x-www-form-urlencoded'

#: Dogtag CertData.NotBefore/NotAfter format ("yyyy-MM-dd HH:mm:ss Z")
CERTDATA_DATE_FORMAT = '%Y-%m-%d %H:%M:%S %z'
