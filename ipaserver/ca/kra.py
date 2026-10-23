#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Key recovery authority for IPA vaults (Dogtag record compatible).

``SecurityDataProcessor.archive:80-250``/``recover:465-720``,
``TransportKeyUnit.decryptExternalPrivate:318``, ``StorageKeyUnit``;
reads AES and legacy DES3 records, writes AES records
(``doc/ng/ca-design.md`` 8.11, 10.5, 18.6). Owner: W2-kra.
"""

import logging

logger = logging.getLogger(__name__)


class KeyArchivalResult:
    """Result of an archival."""

    __slots__ = ('key_id', 'request_id')

    def __init__(self, key_id, request_id):
        self.key_id = key_id
        self.request_id = request_id


class KeyData:
    """Result of a recovery (Dogtag ``KeyData``)."""

    __slots__ = ('wrapped_private_data', 'nonce_data',
                 'encrypt_algorithm_oid', 'request_id')

    def __init__(self, wrapped_private_data, nonce_data,
                 encrypt_algorithm_oid, request_id):
        self.wrapped_private_data = wrapped_private_data
        self.nonce_data = nonce_data
        self.encrypt_algorithm_oid = encrypt_algorithm_oid
        self.request_id = request_id


class KeyRecoveryAuthority:
    """Thread-safe KRA service.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`
    """

    def __init__(self, runtime):
        self.runtime = runtime

    def transport_certificate(self):
        """Return the transport certificate DER."""
        raise NotImplementedError

    def list_keys(self, client_key_id=None, status=None, start=0, size=20,
                  max_time=None):
        """Return ``(records, total)``."""
        raise NotImplementedError

    def get_key_info(self, key_id):
        """Return a key record.

        :raises KeyNotFoundException:
        """
        raise NotImplementedError

    def get_active_key_info(self, client_key_id):
        """Return the active record of a client key id."""
        raise NotImplementedError

    def set_key_status(self, key_id, status, agent):
        """Change ``status`` (active/inactive); audited.

        :raises BadRequestException: for other values (D-CA-26)
        """
        raise NotImplementedError

    def archive(self, client_key_id, data_type, trans_wrapped_session_key,
                wrapped_data, algorithm_oid, iv, agent):
        """Archive client-encrypted data; returns KeyArchivalResult."""
        raise NotImplementedError

    def recover(self, key_id, trans_wrapped_session_key,
                payload_encryption_oid, payload_wrapping_name, agent):
        """Re-encrypt stored data for the client; returns KeyData."""
        raise NotImplementedError

    def decrypt_record(self, record):
        """Return the stored plaintext of a record (AES or legacy DES3)."""
        raise NotImplementedError
