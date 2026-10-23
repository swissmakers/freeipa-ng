#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""X.509 structures for the native CA: TBS assembly with external signing.

Certificates and CRLs are built with python-cryptography and an ephemeral
key, then the TBS bytes are spliced with the exact issuer, subject, key and
AlgorithmIdentifier, signed on the token and re-assembled (ADR-0001 4.3).
OCSP requests are parsed with pyasn1, responses encoded with
:mod:`.der`. ``doc/ng/ca-design.md`` 14.6-14.13. Owner: W1-token.
"""

import logging

from ipaserver.ca.x509.algorithms import (
    SIGNATURE_ALGORITHMS, PublicKeyInfo, SignatureAlgorithm,
    default_signing_algorithm, from_algorithm_identifier,
    get_signature_algorithm, public_key_info)
from ipaserver.ca.x509.cert import (
    CertificateAssembler, CertInfo, Extension, validate_serial)
from ipaserver.ca.x509.crl import CRLAssembler, RevokedEntry
from ipaserver.ca.x509.csr import CSRInfo, build_csr, parse_csr
from ipaserver.ca.x509.names import (
    name_from_dogtag_string, name_to_dogtag_string)
from ipaserver.ca.x509.verify import (
    build_chain, compute_ski, verify_certificate, verify_crl,
    verify_signature)

logger = logging.getLogger(__name__)

__all__ = [
    'SIGNATURE_ALGORITHMS', 'PublicKeyInfo', 'SignatureAlgorithm',
    'default_signing_algorithm', 'from_algorithm_identifier',
    'get_signature_algorithm', 'public_key_info',
    'CertificateAssembler', 'CertInfo', 'Extension', 'validate_serial',
    'CRLAssembler', 'RevokedEntry',
    'CSRInfo', 'build_csr', 'parse_csr',
    'name_from_dogtag_string', 'name_to_dogtag_string',
    'build_chain', 'compute_ski', 'verify_certificate', 'verify_crl',
    'verify_signature',
]
