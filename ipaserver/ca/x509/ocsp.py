#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""OCSP request parsing and response assembly (RFC 6960).

Multiple CertIDs per request are supported (ipacta G6 fixed);
``doc/ng/ca-design.md`` 14.11. Requests are decoded with pyasn1
(``pyasn1_modules.rfc6960``, BER tolerant like Dogtag) after an
iterative walk of the BER framing has bounded the nesting depth
(:data:`ipaserver.ca.asn1.MAX_DEPTH`), the length fields (at most 4
octets, inside the enclosing element) and the identifiers, so that no
hostile request reaches pyasn1's recursive decoder unchecked (the
endpoint is unauthenticated, design 10.9); responses are
encoded with :mod:`~ipaserver.ca.x509.der` so that every octet is under
control. The layout reproduces Dogtag 11.9 (``GOLD/ocsp/``): version
omitted, responder id byKey or byName, ``producedAt`` and ``thisUpdate``
as GeneralizedTime with seconds precision, ``revoked`` without reason
unless one is given, the request nonce extension copied verbatim into
``responseExtensions``, ``certs`` = the signing certificate chain. The
signature covers the DER of ``tbsResponseData`` and is verified with the
signer's public key before the response is returned. Owner: W1-token.
"""

import datetime
import hashlib
import logging

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization
from pyasn1.codec.ber import decoder as ber_decoder
from pyasn1.codec.der import encoder as der_encoder
from pyasn1_modules import rfc6960

from ipaserver.ca import asn1, constants, errors
from ipaserver.ca.x509 import algorithms, der, verify

logger = logging.getLogger(__name__)

STATUS_GOOD = 'good'
STATUS_REVOKED = 'revoked'
STATUS_UNKNOWN = 'unknown'

RESPONSE_SUCCESSFUL = 'successful'
RESPONSE_MALFORMED_REQUEST = 'malformedRequest'
RESPONSE_INTERNAL_ERROR = 'internalError'
RESPONSE_TRY_LATER = 'tryLater'
RESPONSE_SIG_REQUIRED = 'sigRequired'
RESPONSE_UNAUTHORIZED = 'unauthorized'

#: OCSPResponseStatus values
RESPONSE_CODES = {
    RESPONSE_SUCCESSFUL: 0,
    RESPONSE_MALFORMED_REQUEST: 1,
    RESPONSE_INTERNAL_ERROR: 2,
    RESPONSE_TRY_LATER: 3,
    RESPONSE_SIG_REQUIRED: 5,
    RESPONSE_UNAUTHORIZED: 6,
}

#: upper bound of a request handed to :func:`parse_request`
MAX_REQUEST_SIZE = 65536
#: RFC 8954 nonce length bounds
MIN_NONCE_LENGTH = 1
MAX_NONCE_LENGTH = 32
MAX_RESPONSE_CERTS = 16
#: longest BER length field accepted in a request (``0x84`` + 4 octets)
MAX_LENGTH_OCTETS = 4
#: longest high-tag-number identifier accepted (first octet + 4 octets)
MAX_IDENTIFIER_OCTETS = 5
_UTC = datetime.timezone.utc
_HIGH_TAG = 0x1f
_CONSTRUCTED = 0x20
_INDEFINITE = 0x80


class OCSPCertID:
    """Decoded CertID.

    :ivar hash_algorithm: dotted OID of the CertID hash algorithm
    :ivar issuer_name_hash: bytes
    :ivar issuer_key_hash: bytes
    :ivar serial_number: int
    :ivar der: DER of the CertID (echoed in the response)
    """

    __slots__ = ('hash_algorithm', 'issuer_name_hash', 'issuer_key_hash',
                 'serial_number', 'der')

    def __init__(self, hash_algorithm, issuer_name_hash, issuer_key_hash,
                 serial_number, der):
        self.hash_algorithm = hash_algorithm
        self.issuer_name_hash = issuer_name_hash
        self.issuer_key_hash = issuer_key_hash
        self.serial_number = serial_number
        self.der = der

    @property
    def hash_name(self):
        """``sha1``, ``sha256``, ... or None for unknown hash OIDs."""
        return algorithms.HASH_NAMES_BY_OID.get(self.hash_algorithm)

    def __repr__(self):
        return 'OCSPCertID(%s, 0x%x)' % (self.hash_name or
                                         self.hash_algorithm,
                                         self.serial_number)


class OCSPRequestInfo:
    """Decoded OCSPRequest.

    :ivar cert_ids: list of :class:`OCSPCertID` in request order
    :ivar nonce_extension: DER of the nonce Extension or None
    :ivar extensions: DER of every request extension (nonce included)
    :ivar signed: True when ``optionalSignature`` is present (not
        verified, like Dogtag)
    :ivar der: the request DER
    """

    __slots__ = ('cert_ids', 'nonce_extension', 'extensions', 'signed',
                 'der')

    def __init__(self, cert_ids, nonce_extension, extensions, signed, der):
        self.cert_ids = list(cert_ids)
        self.nonce_extension = nonce_extension
        self.extensions = list(extensions)
        self.signed = signed
        self.der = der


class SingleResponseInfo:
    """Status of one CertID.

    :param cert_id: :class:`OCSPCertID` or CertID DER
    :param status: ``good``, ``revoked`` or ``unknown``
    :param revocation_time: aware datetime (``revoked`` only)
    :param revocation_reason: RFC 5280 reason code or None (Dogtag sends
        none)
    :param this_update: aware datetime (default: ``produced_at``)
    :param next_update: aware datetime or None
    """

    __slots__ = ('cert_id', 'status', 'revocation_time',
                 'revocation_reason', 'this_update', 'next_update')

    def __init__(self, cert_id, status, revocation_time=None,
                 revocation_reason=None, this_update=None, next_update=None):
        self.cert_id = cert_id
        self.status = status
        self.revocation_time = revocation_time
        self.revocation_reason = revocation_reason
        self.this_update = this_update
        self.next_update = next_update


def nonce_value(extension_der):
    """Return the nonce octets of a DER nonce Extension.

    RFC 8954 wraps the nonce in an OCTET STRING inside ``extnValue``;
    clients that put the raw octets there are accepted as well.
    """
    try:
        parts = der.split_sequence(extension_der)
        value_der = parts[-1]
        value = der.read_single(value_der, der.TAG_OCTET_STRING).content(
            value_der)
    except (errors.ASN1Error, IndexError):
        raise errors.ASN1Error("invalid nonce extension")
    try:
        inner = der.read_single(value, der.TAG_OCTET_STRING)
        return inner.content(value)
    except errors.ASN1Error:
        return value


def _ber_header(data, pos, limit):
    """Read the identifier and length octets of the BER element at *pos*.

    :returns: ``(identifier octet, content offset, length)``; *length* is
        None for the indefinite form
    :raises ASN1Error: on truncation, identifiers longer than
        :data:`MAX_IDENTIFIER_OCTETS`, length fields longer than
        :data:`MAX_LENGTH_OCTETS` or content running past *limit*
    """
    if pos >= limit:
        raise errors.ASN1Error("truncated BER: missing identifier octet")
    identifier = data[pos]
    pos += 1
    if identifier & _HIGH_TAG == _HIGH_TAG:
        # high-tag-number form: base-128 octets, bit 8 set on all but
        # the last one
        for _index in range(MAX_IDENTIFIER_OCTETS - 1):
            if pos >= limit:
                raise errors.ASN1Error("truncated BER identifier")
            octet = data[pos]
            pos += 1
            if not octet & 0x80:
                break
        else:
            raise errors.ASN1Error("BER identifier too long")
    if pos >= limit:
        raise errors.ASN1Error("truncated BER: missing length octet")
    first = data[pos]
    pos += 1
    if first == _INDEFINITE:
        return identifier, pos, None
    if first < 0x80:
        length = first
    else:
        count = first & 0x7f
        if count > MAX_LENGTH_OCTETS:
            raise errors.ASN1Error("BER length field too long")
        if count > limit - pos:
            raise errors.ASN1Error("truncated BER: incomplete length")
        length = int.from_bytes(data[pos:pos + count], 'big')
        pos += count
    if length > limit - pos:
        raise errors.ASN1Error("truncated BER: content exceeds the buffer")
    return identifier, pos, length


def _check_ber_structure(data, max_depth=asn1.MAX_DEPTH):
    """Validate the BER framing of one request (iterative walk).

    The BER counterpart of ``asn1._check_structure``: definite and
    indefinite lengths and non-minimal length octets are accepted (BER
    tolerant like Dogtag); rejected are nesting deeper than *max_depth*,
    definite lengths running past the enclosing element, length fields
    longer than :data:`MAX_LENGTH_OCTETS`, indefinite primitive
    encodings, missing or misplaced end-of-contents octets and trailing
    data. No recursion, so a hostile request costs one linear scan.

    :raises ASN1Error:
    """
    size = len(data)
    # open constructed elements: (end, indefinite); the end of an
    # indefinite element is the end of its enclosing element
    stack = []
    pos = 0
    limit = size
    while True:
        identifier, content, length = _ber_header(data, pos, limit)
        if identifier == 0x00:
            # end-of-contents: closes the innermost indefinite element
            if length != 0 or not stack or not stack[-1][1]:
                raise errors.ASN1Error("unexpected BER end-of-contents")
            stack.pop()
            pos = content
        elif length is None:
            if not identifier & _CONSTRUCTED:
                raise errors.ASN1Error("indefinite length of a primitive "
                                       "BER encoding")
            stack.append((limit, True))
            pos = content
        elif identifier & _CONSTRUCTED and length:
            stack.append((content + length, False))
            pos = content
        else:
            pos = content + length
        if len(stack) > max_depth:
            raise errors.ASN1Error("BER nesting deeper than %d" % max_depth)
        # close the definite elements that end here
        while stack and not stack[-1][1] and pos == stack[-1][0]:
            stack.pop()
        if not stack:
            break
        limit = stack[-1][0]
        if pos >= limit:
            raise errors.ASN1Error("truncated BER: missing end-of-contents")
    if pos != size:
        raise errors.ASN1Error("trailing data after OCSP request")


def _decode(data, spec):
    _check_ber_structure(data)
    try:
        value, rest = ber_decoder.decode(data, asn1Spec=spec)
    except asn1._DECODE_ERRORS as e:
        # hostile input is common here (unauthenticated endpoint): no
        # traceback, no echo of attacker controlled text above debug
        logger.debug("OCSP request decoding failed: %s: %s",
                     type(e).__name__, e)
        raise errors.ASN1Error("malformed OCSP request (%s)"
                               % type(e).__name__) from None
    if rest:
        raise errors.ASN1Error("trailing data after OCSP request")
    return value


def _encode(value):
    try:
        return der_encoder.encode(value)
    except asn1._DECODE_ERRORS as e:
        logger.debug("OCSP structure encoding failed: %s: %s",
                     type(e).__name__, e)
        raise errors.ASN1Error("cannot encode OCSP structure (%s)"
                               % type(e).__name__) from None


def parse_request(der_data, max_cert_ids=64,
                  max_nonce_length=MAX_NONCE_LENGTH):
    """Parse an OCSPRequest.

    :param max_nonce_length: longest nonce accepted (RFC 8954: 32)
    :raises ASN1Error: for malformed requests, no or too many CertIDs,
        duplicate extensions or a nonce outside 1..*max_nonce_length*
        octets
    """
    if not isinstance(der_data, (bytes, bytearray, memoryview)):
        raise errors.ASN1Error("OCSP request must be bytes")
    der_data = bytes(der_data)
    if not der_data or len(der_data) > MAX_REQUEST_SIZE:
        raise errors.ASN1Error("OCSP request size out of bounds")
    if isinstance(max_cert_ids, bool) or not isinstance(max_cert_ids, int) \
            or max_cert_ids < 1:
        raise errors.CAValueError("invalid max_cert_ids")
    request = _decode(der_data, rfc6960.OCSPRequest())
    tbs = request['tbsRequest']
    request_list = tbs['requestList']
    count = len(request_list)
    if count == 0:
        raise errors.ASN1Error("OCSP request without CertID")
    if count > max_cert_ids:
        raise errors.ASN1Error("OCSP request with %d CertIDs (limit %d)"
                               % (count, max_cert_ids))
    cert_ids = []
    for single in request_list:
        cid = single['reqCert']
        cert_ids.append(OCSPCertID(
            str(cid['hashAlgorithm']['algorithm']),
            bytes(cid['issuerNameHash']),
            bytes(cid['issuerKeyHash']),
            int(cid['serialNumber']),
            _encode(cid)))
    extensions = []
    nonce = None
    if tbs['requestExtensions'].isValue:
        seen = set()
        for ext in tbs['requestExtensions']:
            oid = str(ext['extnID'])
            if oid in seen:
                raise errors.ASN1Error("duplicate OCSP request extension %s"
                                       % oid)
            seen.add(oid)
            encoded = _encode(ext)
            extensions.append(encoded)
            if oid == constants.OID_OCSP_NONCE:
                nonce = encoded
    if nonce is not None:
        length = len(nonce_value(nonce))
        if not MIN_NONCE_LENGTH <= length <= max_nonce_length:
            raise errors.ASN1Error("OCSP nonce length %d out of bounds"
                                   % length)
    signed = request['optionalSignature'].isValue
    return OCSPRequestInfo(cert_ids, nonce, extensions, signed, der_data)


def _time(value, what):
    if not isinstance(value, datetime.datetime):
        raise errors.CAValueError("%s must be a datetime" % what)
    if value.tzinfo is None or value.utcoffset() is None:
        raise errors.CAValueError("%s must be timezone aware" % what)
    return der.encode_generalized_time(value)


def _cert_id_der(cert_id):
    if isinstance(cert_id, OCSPCertID):
        data = cert_id.der
    elif isinstance(cert_id, (bytes, bytearray)):
        data = bytes(cert_id)
    else:
        raise errors.CAValueError("cert_id must be an OCSPCertID or DER")
    der.read_single(data, der.TAG_SEQUENCE)
    return data


def _single_response(single, produced_at):
    if not isinstance(single, SingleResponseInfo):
        raise errors.CAValueError("responses must be SingleResponseInfo")
    parts = [_cert_id_der(single.cert_id)]
    if single.status == STATUS_GOOD:
        parts.append(der.encode_implicit(0, b''))
    elif single.status == STATUS_REVOKED:
        info = [_time(single.revocation_time, 'revocationTime')]
        reason = single.revocation_reason
        if reason is not None:
            if isinstance(reason, bool) or not isinstance(reason, int) or \
                    reason not in (0, 1, 2, 3, 4, 5, 6, 8, 9, 10):
                raise errors.CAValueError("invalid revocation reason %r"
                                          % (reason,))
            info.append(der.encode_explicit(0, der.encode_enumerated(
                reason)))
        parts.append(der.encode_implicit(1, b''.join(info),
                                         constructed=True))
    elif single.status == STATUS_UNKNOWN:
        parts.append(der.encode_implicit(2, b''))
    else:
        raise errors.CAValueError("invalid OCSP status %r"
                                  % (single.status,))
    this_update = single.this_update if single.this_update is not None \
        else produced_at
    parts.append(_time(this_update, 'thisUpdate'))
    if single.next_update is not None:
        parts.append(der.encode_explicit(
            0, _time(single.next_update, 'nextUpdate')))
    return der.encode_sequence(parts)


def _responder_id(responder_id):
    try:
        kind, value = responder_id
    except (TypeError, ValueError):
        raise errors.CAValueError("responder_id must be ('key', hash) or "
                                  "('name', name DER)")
    if not isinstance(value, (bytes, bytearray)):
        raise errors.CAValueError("responder id value must be bytes")
    value = bytes(value)
    if kind == 'key':
        if len(value) != 20:
            raise errors.CAValueError("byKey responder id must be a SHA-1 "
                                      "hash")
        return der.encode_explicit(2, der.encode_octet_string(value))
    if kind == 'name':
        der.read_single(value, der.TAG_SEQUENCE)
        return der.encode_explicit(1, value)
    raise errors.CAValueError("invalid responder id type %r" % (kind,))


def _extension_der(ext):
    if isinstance(ext, (bytes, bytearray)):
        data = bytes(ext)
        der.read_single(data, der.TAG_SEQUENCE)
        return data
    encode = getattr(ext, 'der', None)
    if callable(encode):
        return encode()
    raise errors.CAValueError("extensions must be DER bytes or Extension "
                              "objects")


def tbs_response_data(responder_id, produced_at, responses,
                      response_extensions=()):
    """Return the DER ``ResponseData`` (see :func:`build_response`)."""
    produced = _time(produced_at, 'producedAt')
    responses = list(responses)
    if not responses:
        raise errors.CAValueError("an OCSP response needs at least one "
                                  "SingleResponse")
    parts = [_responder_id(responder_id), produced,
             der.encode_sequence([_single_response(r, produced_at)
                                  for r in responses])]
    exts = [_extension_der(e) for e in response_extensions]
    if exts:
        parts.append(der.encode_explicit(1, der.encode_sequence(exts)))
    return der.encode_sequence(parts)


def build_response(responder_id, produced_at, responses, signer,
                   certificates=(), response_extensions=()):
    """Return a signed ``successful`` OCSPResponse DER.

    :param responder_id: ``('key', sha1)`` or ``('name', name_der)``
    :param produced_at: aware datetime
    :param responses: iterable of :class:`SingleResponseInfo`
    :param signer: token signer of the responder key
    :param certificates: DER certificates for ``certs`` (signing
        certificate first, then its chain)
    :param response_extensions: DER Extensions (e.g. the request nonce
        extension verbatim) or :class:`~ipaserver.ca.x509.cert.Extension`
    :raises SignatureVerificationError:
    """
    algorithm = signer.algorithm
    tbs = tbs_response_data(responder_id, produced_at, responses,
                            response_extensions)
    signature = signer.sign(tbs)
    verify.verify_signature(signer.public_key, signature, tbs, algorithm)
    parts = [tbs, algorithm.algorithm_identifier,
             der.encode_bit_string(signature)]
    certs = []
    for cert in certificates:
        if isinstance(cert, crypto_x509.Certificate):
            cert = cert.public_bytes(serialization.Encoding.DER)
        if not isinstance(cert, (bytes, bytearray)):
            raise errors.CAValueError("certificates must be DER bytes")
        der.read_single(bytes(cert), der.TAG_SEQUENCE)
        certs.append(bytes(cert))
    if len(certs) > MAX_RESPONSE_CERTS:
        raise errors.CAValueError("too many certificates in OCSP response")
    if certs:
        parts.append(der.encode_explicit(0, der.encode_sequence(certs)))
    basic = der.encode_sequence(parts)
    return der.encode_sequence([
        der.encode_enumerated(RESPONSE_CODES[RESPONSE_SUCCESSFUL]),
        der.encode_explicit(0, der.encode_sequence([
            der.encode_oid(constants.OID_OCSP_BASIC),
            der.encode_octet_string(basic)]))])


def build_error_response(status):
    """Return an unsigned OCSPResponse with an error status."""
    if status == RESPONSE_SUCCESSFUL or status not in RESPONSE_CODES:
        raise errors.CAValueError("invalid OCSP error status %r"
                                  % (status,))
    return der.encode_sequence([der.encode_enumerated(
        RESPONSE_CODES[status])])


def _cert_der(cert):
    if isinstance(cert, crypto_x509.Certificate):
        return cert.public_bytes(serialization.Encoding.DER)
    if isinstance(cert, (bytes, bytearray, memoryview)):
        return bytes(cert)
    raise errors.CAValueError("expected a certificate")


def _subject_and_key_bits(cert):
    data = _cert_der(cert)
    try:
        tbs = der.split_sequence(verify.split_signed(data)[0])
        if tbs[0][:1] == b'\xa0':
            tbs = tbs[1:]
        subject = tbs[4]
        _oid, _params, bits = algorithms.spki_key_bits(tbs[5])
    except (errors.ASN1Error, IndexError) as e:
        raise errors.CAValueError("invalid certificate: %s" % e)
    return subject, bits


def responder_key_hash(cert_der):
    """SHA-1 of the subjectPublicKey BIT STRING contents."""
    return hashlib.sha1(_subject_and_key_bits(cert_der)[1]).digest()


def _hash_name(hash_algorithm):
    if hash_algorithm in algorithms.HASH_NAMES_BY_OID:
        name = algorithms.HASH_NAMES_BY_OID[hash_algorithm]
    else:
        name = hash_algorithm
    if name not in algorithms.HASH_SIZES or name == 'md5':
        raise errors.CAValueError("unsupported CertID hash algorithm %r"
                                  % (hash_algorithm,))
    return name


def issuer_hashes(issuer_cert_der, hash_algorithm):
    """Return ``(issuerNameHash, issuerKeyHash)`` for a hash OID.

    :param hash_algorithm: dotted OID or hash name (``sha1``)
    :raises CAValueError: for unsupported hash algorithms
    """
    name = _hash_name(hash_algorithm)
    subject, bits = _subject_and_key_bits(issuer_cert_der)
    return (hashlib.new(name, subject).digest(),
            hashlib.new(name, bits).digest())


def build_request(cert_ids, nonce=None):
    """Build an unsigned OCSPRequest (tests and the framework client).

    :param cert_ids: iterable of CertID DER or :class:`OCSPCertID`
    :param nonce: nonce octets or None
    """
    requests = [der.encode_sequence([_cert_id_der(c)]) for c in cert_ids]
    parts = [der.encode_sequence(requests)]
    if nonce is not None:
        ext = der.encode_sequence([
            der.encode_oid(constants.OID_OCSP_NONCE),
            der.encode_octet_string(der.encode_octet_string(nonce))])
        parts.append(der.encode_explicit(2, der.encode_sequence([ext])))
    return der.encode_sequence([der.encode_sequence(parts)])


def make_cert_id(issuer_cert_der, serial_number, hash_algorithm='sha1'):
    """Return the DER CertID of *serial_number* under an issuer."""
    name = _hash_name(hash_algorithm)
    name_hash, key_hash = issuer_hashes(issuer_cert_der, name)
    return der.encode_sequence([
        der.encode_sequence([der.encode_oid(algorithms.HASH_OIDS[name]),
                             der.encode_null()]),
        der.encode_octet_string(name_hash),
        der.encode_octet_string(key_hash),
        der.encode_integer(serial_number)])
