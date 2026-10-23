#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Lightweight CAs (Dogtag authorities): lifecycle, keys and renewal.

Reproduces ``CAEngine.java:1255-1740``, ``AuthorityRepository.java``,
``CertificateAuthority.checkForNewerCert:706``, ``KeyRetrieverRunner``;
LWCA renewal runs in the worker on the renewal master (critic P0-2,
D-CA-17). ``doc/ng/ca-design.md`` 18.2. Owner: W2-engine.

This module must not import :mod:`ipaserver.ca.engine` at module level.
"""

import logging

logger = logging.getLogger(__name__)

HOST_AUTHORITY_ALIAS = 'host-authority'


class Authority:
    """Runtime view of one authority (record + certificate + key state)."""

    def __init__(self, record, certificate=None, chain=(), ready=False):
        self.record = record
        self.certificate = certificate
        self.chain = list(chain)
        self.ready = ready

    @property
    def authority_id(self):
        """Authority UUID."""
        return self.record.authority_id

    @property
    def is_host(self):
        """True for the host CA."""
        return self.record.is_host

    def info(self):
        """Return a :class:`ipaserver.ca.profile.context.AuthorityInfo`."""
        raise NotImplementedError

    def signer(self, algorithm=None):
        """Return a token Signer for this authority's key.

        :raises TokenNotReady: when the key is not present locally
        """
        raise NotImplementedError


class AuthorityManager:
    """Thread-safe authority service.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`
    """

    def __init__(self, runtime):
        self.runtime = runtime

    def host_authority(self):
        """Return the host CA authority."""
        raise NotImplementedError

    def get(self, authority_id):
        """Return an authority (``host-authority`` alias accepted).

        :raises BadRequestException: malformed id
        :raises ResourceNotFoundException: unknown id
        """
        raise NotImplementedError

    def list(self, authority_id=None, parent_id=None, dn=None,
             issuer_dn=None):
        """Return authorities matching the filters."""
        raise NotImplementedError

    def find_by_subject(self, subject_der):
        """Return the authority with this subject or None."""
        raise NotImplementedError

    def find_by_name_hash(self, hash_algorithm, name_hash):
        """Return the authority whose subject hashes to *name_hash*."""
        raise NotImplementedError

    def create(self, subject_dn, parent_id, description, agent):
        """Create an LWCA (key in token, cert via caCACert)."""
        raise NotImplementedError

    def modify(self, authority_id, agent, enabled=None, description=None):
        """Enable/disable or change the description."""
        raise NotImplementedError

    def delete(self, authority_id, agent):
        """Delete a disabled leaf LWCA (revokes its certificate)."""
        raise NotImplementedError

    def renew(self, authority_id, agent):
        """Renew an LWCA certificate (same key, new serial)."""
        raise NotImplementedError

    def renewals_due(self, now=None):
        """Return the ids of LWCAs whose certificate expires soon."""
        raise NotImplementedError

    def is_lwca_renewer(self):
        """True if this host renews LWCA certificates (design 18.2).

        The CA renewal master if it is an ng server, otherwise the smallest
        ng CA fqdn (``ServerRoles.lwca_renewer``, D-CA-32).
        """
        raise NotImplementedError

    def ensure_host_authority_entry(self):
        """Create the host authority entry when missing."""
        raise NotImplementedError

    def sync_keys(self, now=None):
        """Import missing LWCA keys and renewed certificates.

        Also removes the local key, public key and certificate of an LWCA
        whose authority entry has been gone for ``[worker]
        orphan_key_grace`` (design 18.2, D-CA-35).

        :returns: ``{'imported', 'failed', 'certs_updated', 'removed'}``
        """
        raise NotImplementedError
