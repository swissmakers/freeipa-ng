#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Certs-only PKCS#7 and Dogtag base64/PEM framing helpers.

``doc/ng/ca-design.md`` 9.4.3, 16.4. Owner: W1-asn1.

Dogtag encodes certificate chains with JSS
``netscape.security.pkcs.PKCS7.encodeSignedData(out, sort)``::

    ContentInfo { contentType signedData,
                  content [0] EXPLICIT SignedData {
                      version 1, digestAlgorithms SET {},
                      contentInfo { contentType data },    -- no content
                      certificates [0] IMPLICIT SET OF Certificate,
                      signerInfos SET {} } }

``sort`` selects the certificate order: ``CertificateChain.encode`` (the
``/authorities/{id}/chain`` body, ``AuthorityRepository.getBinaryChain``)
passes ``true`` and gets the DER ``SET OF`` order (``putOrderedSetOf``,
octet-wise ascending), the ``CertData.PKCS7CertChain`` of
``CertServlet``/``AgentCertServlet`` passes ``false`` and keeps the given
order (leaf first; ``GOLD/rest/certs/05``). Both forms are produced by
:func:`build_certs_only` and read by :func:`parse_certs_only`, which
therefore does not insist on DER ``SET OF`` order. The structures are
built and read with the TLV helpers of :mod:`ipaserver.ca.asn1` (pyasn1
would re-sort the ``SET OF``); every certificate is returned as the exact
octets found in the input.
"""

import base64
import binascii
import logging
import re

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization
from pyasn1.type import univ

from ipaserver.ca import constants, errors
from ipaserver.ca.asn1 import (
    MAX_DER_SIZE, TAG_INTEGER, TAG_OID, TAG_SEQUENCE, TAG_SET,
    check_size, der_encode, encode_tlv, ensure_bytes, iter_elements,
    read_tlv)

logger = logging.getLogger(__name__)

__all__ = [
    'MAX_CERTIFICATES', 'PEM_LABEL_CERTIFICATE', 'PEM_LABEL_PKCS7',
    'build_certs_only', 'parse_certs_only', 'pem_armor', 'pem_pkcs7',
    'pem_unarmor', 'base64_lines',
]

#: upper bound of certificates in one certs-only structure
MAX_CERTIFICATES = 100
#: PEM labels used by Dogtag
PEM_LABEL_CERTIFICATE = 'CERTIFICATE'
PEM_LABEL_PKCS7 = 'PKCS7'
_APIS = ('v2', 'rest')

_TAG_CONTEXT_0 = 0xa0
_TAG_CONTEXT_1 = 0xa1
_OID_SIGNED_DATA_DER = der_encode(
    univ.ObjectIdentifier(constants.OID_PKCS7_SIGNED_DATA))
_OID_DATA_DER = der_encode(univ.ObjectIdentifier(constants.OID_PKCS7_DATA))
_LABEL_RE = re.compile(r'^[A-Z0-9]+(?: [A-Z0-9]+)*$')
_BASE64_BODY_RE = re.compile(r'^[A-Za-z0-9+/=\s]*$')


def _certificate_der(certificate, index):
    """Return validated DER of one certificate argument."""
    if hasattr(certificate, 'public_bytes'):
        try:
            der = certificate.public_bytes(serialization.Encoding.DER)
        except (TypeError, ValueError):
            raise errors.CAValueError(
                "certificate %d cannot be encoded" % index) from None
    else:
        der = ensure_bytes(certificate, 'certificate %d' % index)
    try:
        tlv = read_tlv(der, 0)
    except errors.ASN1Error as e:
        raise errors.CAValueError(
            "certificate %d is not DER: %s" % (index, e)) from None
    if tlv.tag != TAG_SEQUENCE or tlv.end != len(der):
        raise errors.CAValueError("certificate %d is not DER" % index)
    try:
        crypto_x509.load_der_x509_certificate(der)
    except ValueError:
        raise errors.CAValueError(
            "certificate %d is not a valid X.509 certificate" % index
        ) from None
    return der


def build_certs_only(certificates, sort=False):
    """Return a degenerate SignedData ContentInfo (certificate order kept).

    :param certificates: iterable of DER bytes or cryptography
        certificates (anything with ``public_bytes``)
    :param sort: put the certificates in DER ``SET OF`` order like JSS
        ``CertificateChain.encode`` (Dogtag ``/authorities/{id}/chain``);
        False keeps the given order (Dogtag ``CertData.PKCS7CertChain``)
    :returns: DER bytes
    :raises CAValueError: for an empty list, too many or invalid
        certificates
    """
    if isinstance(certificates, (bytes, bytearray, memoryview, str)):
        raise errors.CAValueError("certificates must be a list")
    ders = []
    for index, certificate in enumerate(certificates):
        if index >= MAX_CERTIFICATES:
            raise errors.CAValueError("too many certificates")
        ders.append(_certificate_der(certificate, index))
    if not ders:
        raise errors.CAValueError("at least one certificate is required")
    if sort:
        # JSS ByteArrayLexOrder: unsigned octets, a prefix sorts first
        ders.sort()
    signed_data = encode_tlv(TAG_SEQUENCE, b''.join((
        encode_tlv(TAG_INTEGER, b'\x01'),
        encode_tlv(TAG_SET, b''),
        encode_tlv(TAG_SEQUENCE, _OID_DATA_DER),
        encode_tlv(_TAG_CONTEXT_0, b''.join(ders)),
        encode_tlv(TAG_SET, b''),
    )))
    return encode_tlv(TAG_SEQUENCE, _OID_SIGNED_DATA_DER +
                      encode_tlv(_TAG_CONTEXT_0, signed_data))


def _expect(tlv, tag, what):
    if tlv.tag != tag:
        raise errors.ASN1Error("PKCS#7: %s expected" % what)
    return tlv


def parse_certs_only(der, max_size=MAX_DER_SIZE,
                     max_certificates=MAX_CERTIFICATES):
    """Return the DER certificates of a certs-only PKCS#7 in order.

    Accepts the PKCS#7 v1.5 / CMS ``SignedData`` forms with or without
    inner content, DER-sorted or unsorted certificate sets. Digest
    algorithms, CRLs and signer infos are ignored. Non-X.509 certificate
    choices are rejected.

    :param der: DER ContentInfo
    :returns: list of DER certificates (exact input octets)
    :raises ASN1Error: on malformed input, a content type other than
        signedData, an unsupported certificate choice or invalid
        certificates
    """
    der = ensure_bytes(der, 'der')
    check_size(der, max_size, 'PKCS#7')
    if isinstance(max_certificates, bool) or \
            not isinstance(max_certificates, int) or max_certificates < 0:
        raise errors.CAValueError(
            "max_certificates must be a non-negative integer")

    outer = _expect(read_tlv(der, 0), TAG_SEQUENCE, 'ContentInfo')
    if outer.end != len(der):
        raise errors.ASN1Error("trailing data after PKCS#7")
    elements = list(iter_elements(der, outer.content_offset, outer.end))
    if len(elements) != 2:
        raise errors.ASN1Error("PKCS#7: malformed ContentInfo")
    content_type, content = elements
    _expect(content_type, TAG_OID, 'contentType')
    if content_type.raw(der) != _OID_SIGNED_DATA_DER:
        raise errors.ASN1Error("PKCS#7: not a signedData ContentInfo")
    _expect(content, _TAG_CONTEXT_0, 'explicit content')
    inner = list(iter_elements(der, content.content_offset, content.end))
    if len(inner) != 1:
        raise errors.ASN1Error("PKCS#7: malformed signedData content")
    signed_data = _expect(inner[0], TAG_SEQUENCE, 'SignedData')

    fields = list(iter_elements(der, signed_data.content_offset,
                                signed_data.end))
    if len(fields) < 4:
        raise errors.ASN1Error("PKCS#7: SignedData is truncated")
    version = _expect(fields[0], TAG_INTEGER, 'version')
    if version.length != 1 or not 0 < der[version.content_offset] <= 5:
        raise errors.ASN1Error("PKCS#7: unsupported SignedData version")
    _expect(fields[1], TAG_SET, 'digestAlgorithms')
    encap = _expect(fields[2], TAG_SEQUENCE, 'contentInfo')
    encap_tags = [tlv.tag for tlv in
                  iter_elements(der, encap.content_offset, encap.end)]
    if encap_tags not in ([TAG_OID], [TAG_OID, _TAG_CONTEXT_0]):
        raise errors.ASN1Error("PKCS#7: malformed encapsulated contentInfo")
    rest = fields[3:]
    certificates = []
    if rest and rest[0].tag == _TAG_CONTEXT_0:
        certificates_tlv = rest.pop(0)
        for tlv in iter_elements(der, certificates_tlv.content_offset,
                                 certificates_tlv.end):
            if tlv.tag != TAG_SEQUENCE:
                raise errors.ASN1Error(
                    "PKCS#7: only X.509 certificates are supported")
            if len(certificates) >= max_certificates:
                raise errors.ASN1Error("PKCS#7: too many certificates")
            certificates.append(tlv.raw(der))
    if rest and rest[0].tag == _TAG_CONTEXT_1:
        rest.pop(0)  # crls, ignored
    if len(rest) != 1 or rest[0].tag != TAG_SET:
        raise errors.ASN1Error("PKCS#7: malformed signerInfos")

    for index, certificate in enumerate(certificates):
        try:
            crypto_x509.load_der_x509_certificate(certificate)
        except ValueError:
            raise errors.ASN1Error(
                "PKCS#7: certificate %d is invalid" % index) from None
    return certificates


def base64_lines(der, width=76, newline='\r\n', trailing=True):
    """Return base64 split in *width* columns (Dogtag CertData framing).

    Java ``Utils.base64encode(data, true)`` (commons-codec MIME chunking):
    76-character lines separated by ``\\r\\n`` and, with *trailing*, a
    final ``\\r\\n`` (``CertData.PKCS7CertChain`` of certificates).
    ``width=None, trailing=False`` is ``Utils.base64encodeSingleLine``
    (``PKCS7CertChain`` of the KRA transport certificate,
    ``CertData.fromCertChain``). Empty input gives an empty string.

    :raises CAValueError: on invalid arguments
    """
    der = ensure_bytes(der, 'der')
    if width is not None and (
            isinstance(width, bool) or not isinstance(width, int) or
            width <= 0 or width % 4):
        raise errors.CAValueError(
            "width must be None or a positive multiple of 4")
    if not isinstance(newline, str):
        raise errors.CAValueError("newline must be a string")
    if not der:
        return ''
    text = base64.b64encode(der).decode('ascii')
    if width is None:
        lines = [text]
    else:
        lines = [text[i:i + width] for i in range(0, len(text), width)]
    result = newline.join(lines)
    if trailing:
        result += newline
    return result


def _check_label(label):
    if not isinstance(label, str) or not _LABEL_RE.match(label):
        raise errors.CAValueError("invalid PEM label")
    return label


def pem_armor(der, label, api='v2'):
    r"""Return Dogtag's PEM framing of ``/authorities/{id}/cert|chain``.

    ``-----BEGIN <label>-----\n`` + 76-column base64 lines joined with
    ``\r\n`` + ``\r\n-----END <label>-----\n``, plus one extra ``\n``
    for ``api='v2'`` (oracle ``rest/authorities/09``, ``11``, ``41``).
    With ``api='rest'`` this is also the ``CertData.Encoded`` framing.

    :param der: DER to armour (non-empty)
    :param label: PEM label, e.g. ``CERTIFICATE`` or ``PKCS7``
    :param api: ``'v2'`` or ``'rest'``
    :raises CAValueError: on invalid arguments
    """
    der = ensure_bytes(der, 'der')
    if not der:
        raise errors.CAValueError("nothing to armour")
    _check_label(label)
    if api not in _APIS:
        raise errors.CAValueError("api must be 'v2' or 'rest'")
    text = '-----BEGIN %s-----\n%s-----END %s-----\n' % (
        label, base64_lines(der), label)
    if api == 'v2':
        # PrintWriter.println() of the servlet adds line.separator
        text += '\n'
    return text


def pem_pkcs7(der, api='v2'):
    """Return ``pem_armor(der, 'PKCS7', api)``."""
    return pem_armor(der, PEM_LABEL_PKCS7, api)


def pem_unarmor(text, label):
    """Return the DER inside one PEM block with *label*.

    Accepts every framing above (``\\n``/``\\r\\n`` line ends, trailing
    blank lines) and nothing but whitespace around the block.

    :raises ASN1Error: if *text* is not exactly one such PEM block
    :raises CAValueError: on invalid argument types
    """
    _check_label(label)
    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode('ascii')
        except UnicodeDecodeError:
            raise errors.ASN1Error("PEM text is not ASCII") from None
    if not isinstance(text, str):
        raise errors.CAValueError("text must be str or bytes")
    if len(text) > 2 * MAX_DER_SIZE:
        raise errors.ASN1Error("PEM text too large")
    begin = '-----BEGIN %s-----' % label
    end = '-----END %s-----' % label
    stripped = text.strip()
    if not stripped.startswith(begin) or not stripped.endswith(end):
        raise errors.ASN1Error("not a PEM %s block" % label)
    body = stripped[len(begin):len(stripped) - len(end)]
    if '-----' in body or not _BASE64_BODY_RE.match(body):
        raise errors.ASN1Error("malformed PEM %s body" % label)
    body = re.sub(r'\s+', '', body)
    try:
        der = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        raise errors.ASN1Error(
            "malformed PEM %s base64" % label) from None
    if not der:
        raise errors.ASN1Error("empty PEM %s block" % label)
    return der
