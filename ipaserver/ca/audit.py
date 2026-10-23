#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Signed audit log (JSON lines, per-process and per-host signature chains).

Format and events: ``doc/ng/ca-design.md`` section 12, API 19.5. Every
line carries a per-host ``gseq`` kept with the global chain anchor in
``[paths] state_dir/audit.state`` (updated under the log file lock), and
attributes are allow-listed per event (:data:`EVENT_ATTRIBUTES`).
Thread- and multi-process-safe. Owner: W3-ops.
"""

import logging

logger = logging.getLogger(__name__)

EVENTS = frozenset((
    'AUTH', 'AUTHZ', 'CERT_REQUEST_PROCESSED',
    'CERT_STATUS_CHANGE_REQUEST_PROCESSED', 'PROFILE_CERT_REQUEST',
    'CERT_PROFILE_APPROVAL', 'CONFIG_CERT_PROFILE', 'AUTHORITY_CONFIG',
    'SECURITY_DOMAIN_UPDATE', 'SECURITY_DATA_ARCHIVAL_REQUEST',
    'SECURITY_DATA_RECOVERY_REQUEST', 'KEY_STATUS_CHANGE',
    'FULL_CRL_GENERATION', 'FULL_CRL_PUBLISHING', 'CERT_SIGNING_INFO',
    'OCSP_SIGNING_INFO', 'KEY_GEN_ASYMMETRIC', 'SECURITY_DATA_EXPORT_KEY',
    'SECURITY_DATA_IMPORT_KEY', 'ACME_ACCOUNT', 'ACME_ORDER_FINALIZE',
    'ACME_REVOKE', 'ACME_CONFIG', 'PRUNING', 'AUDIT_LOG_STARTUP',
    'AUDIT_LOG_SHUTDOWN', 'AUDIT_LOG_SIGNING',
))

OUTCOME_SUCCESS = 'Success'
OUTCOME_FAILURE = 'Failure'
SEVERITY_HIGH = 'high'

_COMMON = ('Info', 'ClientAddress')

#: event -> attribute names a caller may pass (allow-list, design 12).
#: Values must be JSON scalars; certificates, CSRs, keys, PINs, passwords,
#: nonces and vault data are never logged. New names are added here by the
#: owner of this module.
EVENT_ATTRIBUTES = {
    'AUTH': frozenset(_COMMON + (
        'AuthMgr', 'AttemptedCred', 'CertSerialNum', 'Reason', 'Route')),
    'AUTHZ': frozenset(_COMMON + ('Route', 'Op', 'RequiredGroups')),
    'CERT_REQUEST_PROCESSED': frozenset(_COMMON + (
        'ReqID', 'CertSerialNum', 'ProfileID', 'AuthorityID', 'SubjectDN',
        'InfoName', 'InfoValue', 'Offline')),
    'CERT_STATUS_CHANGE_REQUEST_PROCESSED': frozenset(_COMMON + (
        'ReqID', 'CertSerialNum', 'RequestType', 'RevokeReasonNum',
        'Endpoint')),
    'PROFILE_CERT_REQUEST': frozenset(_COMMON + (
        'ReqID', 'ProfileID', 'AuthorityID', 'SubjectDN', 'Status')),
    'CERT_PROFILE_APPROVAL': frozenset(_COMMON + ('ProfileID', 'Op')),
    'CONFIG_CERT_PROFILE': frozenset(_COMMON + (
        'ProfileID', 'Op', 'ClassID')),
    'AUTHORITY_CONFIG': frozenset(_COMMON + (
        'AuthorityID', 'Op', 'SubjectDN', 'ParentID', 'Enabled',
        'CertSerialNum')),
    'SECURITY_DOMAIN_UPDATE': frozenset(_COMMON + ('Op', 'HostID')),
    'SECURITY_DATA_ARCHIVAL_REQUEST': frozenset(_COMMON + (
        'ClientKeyID', 'KeyID', 'RequestID', 'DataType', 'AlgorithmOID')),
    'SECURITY_DATA_RECOVERY_REQUEST': frozenset(_COMMON + (
        'ClientKeyID', 'KeyID', 'RequestID', 'WrappingName')),
    'KEY_STATUS_CHANGE': frozenset(_COMMON + (
        'KeyID', 'Nickname', 'OldStatus', 'NewStatus')),
    'FULL_CRL_GENERATION': frozenset(_COMMON + (
        'CRLnum', 'IssuingPoint', 'Entries', 'Reason')),
    'FULL_CRL_PUBLISHING': frozenset(_COMMON + (
        'CRLnum', 'IssuingPoint', 'Path')),
    'CERT_SIGNING_INFO': frozenset(_COMMON + (
        'Nickname', 'SKI', 'CertSerialNum', 'AuthorityID')),
    'OCSP_SIGNING_INFO': frozenset(_COMMON + (
        'Nickname', 'SKI', 'CertSerialNum', 'AuthorityID')),
    'KEY_GEN_ASYMMETRIC': frozenset(_COMMON + (
        'Nickname', 'KeyType', 'KeySize', 'Curve', 'AuthorityID')),
    'SECURITY_DATA_EXPORT_KEY': frozenset(_COMMON + (
        'Nickname', 'Format', 'Peer', 'AuthorityID')),
    'SECURITY_DATA_IMPORT_KEY': frozenset(_COMMON + (
        'Nickname', 'Format', 'Source', 'AuthorityID')),
    'ACME_ACCOUNT': frozenset(_COMMON + ('AccountID', 'Op', 'Status')),
    'ACME_ORDER_FINALIZE': frozenset(_COMMON + (
        'AccountID', 'OrderID', 'CertSerialNum', 'Identifiers')),
    'ACME_REVOKE': frozenset(_COMMON + (
        'AccountID', 'CertSerialNum', 'RevokeReasonNum', 'Authorization')),
    'ACME_CONFIG': frozenset(_COMMON + ('Enabled',)),
    'PRUNING': frozenset(_COMMON + ('Certificates', 'Requests', 'Cutoff')),
    'AUDIT_LOG_STARTUP': frozenset(_COMMON + ('Version', 'Process')),
    'AUDIT_LOG_SHUTDOWN': frozenset(_COMMON + ('Process',)),
    'AUDIT_LOG_SIGNING': frozenset(),
}


class AuditLog:
    """Append-only signed audit log.

    :param config: :class:`ipaserver.ca.config.CAConfig`
    :param token: token holding the audit signing key (or None)
    :param clock: :class:`ipaserver.ca.clock.Clock`
    """

    def __init__(self, config, token=None, clock=None):
        self.config = config
        self.token = token
        self.clock = clock

    def log(self, event, subject, outcome, severity=None, **attrs):
        """Append one record.

        :param severity: None or :data:`SEVERITY_HIGH`
        :raises CAValueError: unknown event, or an attribute that is not in
            :data:`EVENT_ATTRIBUTES` for it, or a non-scalar value
        :raises CAError: when the record cannot be written
        """
        raise NotImplementedError

    def flush(self):
        """Write a signing record for pending lines."""
        raise NotImplementedError

    def close(self):
        """Flush and close (idempotent)."""
        raise NotImplementedError


def verify_log(path, certificate_der, state_path=None):
    """Verify a log file; returns a report dict.

    Checks every per-process chain, the per-host chain of signing records
    and ``gseq`` contiguity: ``{'chains', 'records', 'gseq_gaps',
    'errors'}``.
    """
    raise NotImplementedError
