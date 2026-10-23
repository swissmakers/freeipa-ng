#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Installation primitives of the native CA (idempotent, explicit args).

Used by the ng installer orchestration (later workflow); the functions
never read ``api.env`` themselves (``doc/ng/ca-design.md`` 19.4).
Owner: W3-ops.
"""

import logging

from ipaserver.ca import config as config_mod
from ipaserver.ca import constants

logger = logging.getLogger(__name__)


def create_token(config, pin):
    """Create the NSS DB and ``password.conf`` (0600, ipaca)."""
    raise NotImplementedError


def generate_ca_key(token, key_type='rsa', key_size=3072, curve=None,
                    nickname=constants.CA_SIGNING_NICKNAME,
                    extractable=None):
    """Generate the host CA key pair on the token.

    :param extractable: None selects the binding rule of design 14.3:
        ``CKA_EXTRACTABLE=TRUE`` on the NSS softoken (Custodia replica
        installs export the key as PKCS#12), FALSE on an HSM
    """
    raise NotImplementedError


def create_self_signed_ca(token, key, subject_dn, signing_algorithm,
                          validity_days=7305, serial=None, now=None):
    """Create the self-signed host CA certificate (caCACert semantics)."""
    raise NotImplementedError


def create_ca_csr(token, key, subject_dn, signing_algorithm,
                  ms_template=None):
    """Create the external CA CSR (step 1), optional MS template ext."""
    raise NotImplementedError


def import_ca_certificate(token, cert_der, chain_der=()):
    """Import the externally signed CA certificate (step 2), validated."""
    raise NotImplementedError


def create_dit(conn, config, with_kra=False):
    """Create the ``o=ipaca`` (and KRA) containers and repositories."""
    raise NotImplementedError


def install_schema(conn):
    """Load the shipped Dogtag schema LDIFs (byte-identical)."""
    raise NotImplementedError


def create_indexes(conn):
    """Create the Dogtag indexes and run a reindex task."""
    raise NotImplementedError


def create_default_groups(conn, with_kra=False):
    """Create the default Dogtag groups."""
    raise NotImplementedError


def create_agent(conn, uid, cert_der, groups,
                 user_type=constants.USER_TYPE_AGENT,
                 suffix=constants.IPACA_SUFFIX):
    """Create an agent user mapped to *cert_der* and add it to *groups*."""
    raise NotImplementedError


def add_acl_resources(conn):
    """Write ``cn=aclResources`` with stock and IPA ACLs."""
    raise NotImplementedError


def import_profiles(runtime, profile_dir, substitutions, profile_ids=None,
                    overwrite=False):
    """Import profile templates into LDAP; returns the imported ids."""
    raise NotImplementedError


def issue_system_certificates(runtime, subject_base, key_type='rsa',
                              key_size=2048, kra=False):
    """Issue OCSP, audit, subsystem (and KRA) certificates.

    Keys follow the extractability rule of :func:`generate_ca_key`.
    """
    raise NotImplementedError


def create_host_authority(runtime):
    """Create the host authority entry."""
    raise NotImplementedError


def register_security_domain(runtime, fqdn, subsystem='CA',
                             domain_manager=False):
    """Register this server in the Dogtag security domain."""
    raise NotImplementedError


def configure_ldapi_autobind(conn, uid, gid, principal_dn):
    """Map the ipaca uid/gid to ``ipa-ca/<fqdn>`` (LDAPI DN rewriter)."""
    raise NotImplementedError


def install_service_acis(conn, basedn, realm):
    """Install exactly the ACI table of design 8.14.

    ``ipa-ca/*`` principals get ``all`` in ``o=ipaca`` (the right of
    ``uid=pkidbuser``) and attribute-limited read/search/compare on the
    listed main-suffix entries; nothing writable outside ``o=ipaca``.
    """
    raise NotImplementedError


def detect_dogtag_timezone(conn, sample=50):
    """Return the IANA zone that matches the stored DateMapper values.

    Compares stored ``notBefore`` wall times with the DER validity of up to
    *sample* certificate records (design 4.4, R-T1); the host zone is
    preferred when it matches.

    :returns: zone name, or None when the repository holds no records
    :raises ConfigError: when the stored dates use several offsets that no
        single zone explains
    """
    raise NotImplementedError


def mark_ng_server(conn, basedn, fqdn, services=(constants.SERVICE_CA,)):
    """Add ``ipaConfigString: ngCA`` to ``cn=<service>,cn=<fqdn>,cn=masters``.

    Privileged connection only (installer, in-place conversion).
    """
    raise NotImplementedError


def write_config(config_values, path=config_mod.DEFAULT_CONFIG_PATH):
    """Write ``ipa-ca.conf`` (validated, 0640 root:ipaca)."""
    raise NotImplementedError


def setup_crl_publish_dir(path):
    """Create the CRL publish directory (0775 root:ipaca, restorecon)."""
    raise NotImplementedError
