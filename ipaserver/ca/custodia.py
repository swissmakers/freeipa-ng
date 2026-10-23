#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Custodia key export/import in Dogtag-compatible formats.

* ``keys/ca_wrapped/<nick>[/<oid>]``: CRMF PKIArchiveOptions wrapped with
  the host CA key (Dogtag ``ca-authority-key-export``, ipacta gap G4).
* ``keys/ca/<nick>``: PKCS#12 export through ``pk12util`` (NSS only).

Payload formats ``doc/ng/ca-design.md`` 9.8; API 18.3. Owner: W2-engine.
"""

import logging

from ipaserver.ca import constants

logger = logging.getLogger(__name__)

WRAP_ALGORITHM_OIDS = (constants.OID_AES128_CBC, constants.OID_DES_EDE3_CBC)


def export_wrapped_key(token, nickname,
                       algorithm_oid=constants.OID_DES_EDE3_CBC,
                       wrapping_nickname=constants.CA_SIGNING_NICKNAME,
                       oaep=False):
    """Return ``{'certificate': PEM, 'wrapped_key': DER bytes}``."""
    raise NotImplementedError


def import_wrapped_key(token, nickname, payload,
                       unwrapping_nickname=constants.CA_SIGNING_NICKNAME):
    """Import a ``ca_wrapped`` payload; returns the new KeyHandle."""
    raise NotImplementedError


def export_pkcs12(config, nickname):
    """Return ``{'export password', 'pkcs12 data'}`` (NSS softoken only).

    ``pk12util`` runs in a private 0700 directory with a random password
    in a 0600 file; both files are removed in ``finally`` (design 10.7).

    :raises NotSupported: with an HSM token
    """
    raise NotImplementedError


def import_pkcs12(config, nickname, payload):
    """Import a ``keys/ca/<nick>`` payload into the NSS softoken."""
    raise NotImplementedError


class CustodiaKeyClient:
    """Custodia client authenticating as ``ipa-ca/<fqdn>``.

    :param config: :class:`ipaserver.ca.config.CAConfig`
    """

    def __init__(self, config):
        self.config = config

    def fetch_wrapped_key(self, server, nickname):
        """Fetch ``ca_wrapped/<nick>/<AES OID>`` (legacy path on 404)."""
        raise NotImplementedError


def handler_main(argv=None):
    """Entry point of the ng Custodia handler scripts; returns exit code.

    Exports only the shared system nicknames (``ca``) and
    ``caSigningCert cert-pki-ca <aid>`` of existing non-host authorities
    plus the host CA nickname (``ca_wrapped``), re-reading the authority
    entry per request; other names fail (design 9.8).
    """
    raise NotImplementedError
