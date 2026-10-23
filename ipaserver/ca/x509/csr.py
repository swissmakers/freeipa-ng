#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""PKCS#10 parsing/verification and CSR assembly (external signing).

Accepts the formats of Dogtag ``CertReqInput`` (PEM with either header,
bare base64, DER); ``doc/ng/ca-design.md`` 14.12.

:func:`parse_csr` is the single canonical parse the profile engine uses
(design 10.4, D-CA-33): a CSR with more than one extension-request
attribute (PKCS#9 ``1.2.840.113549.1.9.14`` and MS
``1.3.6.1.4.1.311.2.1.14`` together), an attribute value set with other
than one ``Extensions`` value, a duplicate extension OID or more than one
SubjectAltName is rejected, and the extensions must equal what
python-cryptography (the IPA framework's parser) sees in the same DER.
The structure is walked with the strict DER reader of
:mod:`~ipaserver.ca.x509.der` (RFC 2986 layout). Owner: W1-token.
"""

import base64
import binascii
import logging
import re

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization

from ipaserver.ca import constants, errors
from ipaserver.ca.x509 import algorithms, der, names, verify
from ipaserver.ca.x509.cert import Extension, decode_extensions

logger = logging.getLogger(__name__)

MAX_CSR_SIZE = 65536
MAX_ATTRIBUTES = 64
MAX_CSR_EXTENSIONS = 128
_EXTENSION_REQUEST_OIDS = (constants.OID_EXTENSION_REQUEST,
                           constants.OID_MS_EXTENSION_REQUEST)
_PEM_RE = re.compile(
    r'-----BEGIN (NEW CERTIFICATE REQUEST|CERTIFICATE REQUEST)-----'
    r'(?P<body>[A-Za-z0-9+/=\s]*?)'
    r'-----END (NEW CERTIFICATE REQUEST|CERTIFICATE REQUEST)-----',
    re.DOTALL)
_B64_RE = re.compile(r'^[A-Za-z0-9+/=\s]+$')


class CSRInfo:
    """Decoded certificate request.

    :ivar der: DER of the request
    :ivar subject: DER Name
    :ivar common_names: CN values in DER order
    :ivar spki: DER SubjectPublicKeyInfo
    :ivar public_key: cryptography public key
    :ivar extensions: list of :class:`~ipaserver.ca.x509.cert.Extension`
        in CSR order
    :ivar attributes: ``{oid: [value DER, ...]}`` of every attribute
    :ivar signature_algorithm_oid: dotted OID of the request signature
    """

    __slots__ = ('der', 'subject', 'common_names', 'spki', 'public_key',
                 'extensions', 'attributes', 'signature_algorithm_oid')

    def __init__(self, der, subject, common_names, spki, public_key,
                 extensions, attributes, signature_algorithm_oid):
        self.der = der
        self.subject = subject
        self.common_names = list(common_names)
        self.spki = spki
        self.public_key = public_key
        self.extensions = list(extensions)
        self.attributes = dict(attributes)
        self.signature_algorithm_oid = signature_algorithm_oid

    def get_extension(self, oid):
        """Return the requested extension with *oid* or None."""
        for ext in self.extensions:
            if ext.oid == oid:
                return ext
        return None

    @property
    def public_key_info(self):
        """:class:`~ipaserver.ca.x509.algorithms.PublicKeyInfo` of the
        key."""
        return algorithms.public_key_info(self.spki)


def _reject(reason):
    raise errors.BadRequestException("Invalid certificate request: %s"
                                     % reason)


def _to_der(data, max_size):
    """Decode PEM, bare base64 or DER input."""
    if isinstance(data, str):
        try:
            data = data.encode('ascii')
        except UnicodeEncodeError:
            _reject("not PEM, base64 or DER")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        _reject("unsupported input type")
    data = bytes(data)
    if not data:
        _reject("empty request")
    # base64 inflates by 4/3 plus line breaks and armour
    if len(data) > max_size * 2 + 1024:
        _reject("request too large")
    if data[:1] == b'\x30':
        raw = data
    else:
        text = data.decode('ascii', 'replace')
        match = _PEM_RE.search(text)
        if match is not None:
            body = match.group('body')
        elif '-----' in text:
            _reject("unsupported PEM header")
        elif _B64_RE.match(text):
            body = text
        else:
            _reject("not PEM, base64 or DER")
        try:
            raw = base64.b64decode(''.join(body.split()), validate=True)
        except (binascii.Error, ValueError):
            _reject("invalid base64")
    if len(raw) > max_size:
        _reject("request too large")
    return raw


def _parse_attributes(attrs_der):
    """Return ``[(oid, [value DER])]`` of the ``[0]`` attributes field."""
    tlv = der.read_single(attrs_der)
    if tlv.tag != 0xa0:
        raise errors.ASN1Error("missing attributes field")
    result = []
    for attr in der.iter_children(attrs_der, tlv):
        if attr.tag != der.TAG_SEQUENCE:
            raise errors.ASN1Error("attribute is not a SEQUENCE")
        parts = list(der.iter_children(attrs_der, attr))
        if len(parts) != 2 or parts[0].tag != der.TAG_OID or \
                parts[1].tag != der.TAG_SET:
            raise errors.ASN1Error("invalid attribute")
        oid = der.decode_oid(parts[0].content(attrs_der))
        values = [v.raw(attrs_der)
                  for v in der.iter_children(attrs_der, parts[1])]
        result.append((oid, values))
        if len(result) > MAX_ATTRIBUTES:
            raise errors.ASN1Error("too many attributes")
    return result


def _parse_extensions(value_der):
    tlv = der.read_single(value_der)
    if tlv.tag != der.TAG_SEQUENCE:
        _reject("extension request value is not an Extensions SEQUENCE")
    extensions = []
    for child in der.iter_children(value_der, tlv):
        try:
            extensions.append(Extension.from_der(child.raw(value_der)))
        except errors.CAValueError as e:
            _reject("invalid extension: %s" % e)
        if len(extensions) > MAX_CSR_EXTENSIONS:
            _reject("too many extensions")
    return extensions


def _cross_check(raw, subject_cns, extensions):
    """Compare our parse with python-cryptography's view of *raw*."""
    try:
        csr = crypto_x509.load_der_x509_csr(raw)
        theirs = list(csr.extensions)
        cns = [a.value for a in csr.subject.get_attributes_for_oid(
            crypto_x509.NameOID.COMMON_NAME)]
    except (ValueError, TypeError, KeyError,
            crypto_x509.DuplicateExtension) as e:
        _reject("unparsable by the framework parser (%r)" % (e,))
    if cns != subject_cns:
        _reject("subject common names differ between parsers")
    if len(theirs) != len(extensions):
        _reject("extension set differs between parsers")
    try:
        ours_decoded = decode_extensions(extensions)
    except errors.CAValueError as e:
        _reject("invalid extension: %s" % e)
    for mine, decoded, other in zip(extensions, ours_decoded, theirs):
        if other.oid.dotted_string != mine.oid or \
                other.critical != mine.critical or other.value != decoded:
            _reject("extension %s differs between parsers" % mine.oid)


def parse_csr(data, verify_signature=True, max_size=MAX_CSR_SIZE):
    """Parse and (by default) verify a PKCS#10 request.

    ``common_names`` keeps DER order (the last one is the most specific,
    as in ``ipaserver/plugins/cert.py``); ``extensions`` keeps CSR order.

    :raises BadRequestException: for malformed, ambiguous (duplicate
        extension requests, extensions or SANs) or unverifiable requests
    """
    if isinstance(max_size, bool) or not isinstance(max_size, int) or \
            not 0 < max_size <= MAX_CSR_SIZE * 16:
        raise errors.CAValueError("invalid max_size")
    raw = _to_der(data, max_size)
    try:
        tbs, algid, _signature, extra = verify.split_signed(raw)
        if extra:
            raise errors.ASN1Error("unexpected fields after signature")
        fields = der.split_sequence(tbs)
        if len(fields) != 4:
            raise errors.ASN1Error("CertificationRequestInfo needs four "
                                   "fields")
        version_tlv = der.read_single(fields[0], der.TAG_INTEGER)
        if der.decode_integer(version_tlv.content(fields[0])) != 0:
            raise errors.ASN1Error("unsupported request version")
        subject = fields[1]
        der.read_single(subject, der.TAG_SEQUENCE)
        spki = fields[2]
        attributes = _parse_attributes(fields[3])
        sig_oid = der.read_oid(der.split_sequence(algid)[0])
    except errors.ASN1Error as e:
        _reject(str(e))
    ext_attrs = [(oid, values) for oid, values in attributes
                 if oid in _EXTENSION_REQUEST_OIDS]
    if len(ext_attrs) > 1:
        _reject("more than one extension request attribute")
    extensions = []
    if ext_attrs:
        values = ext_attrs[0][1]
        if len(values) != 1:
            _reject("extension request attribute must have exactly one "
                    "value")
        try:
            extensions = _parse_extensions(values[0])
        except errors.ASN1Error as e:
            _reject("invalid extension request: %s" % e)
        seen = set()
        for ext in extensions:
            if ext.oid in seen:
                _reject("duplicate extension %s" % ext.oid)
            seen.add(ext.oid)
    sans = [e for e in extensions
            if e.oid == constants.OID_SUBJECT_ALT_NAME]
    if len(sans) > 1:
        _reject("more than one SubjectAltName extension")
    try:
        cns = names.common_names(subject)
    except errors.CAValueError as e:
        _reject(str(e))
    try:
        algorithms.public_key_info(spki)
        public_key = serialization.load_der_public_key(spki)
    except errors.CAValueError as e:
        _reject(str(e))
    except Exception as e:  # cryptography UnsupportedAlgorithm
        _reject("unsupported public key (%s)" % e)
    _cross_check(raw, cns, extensions)
    if verify_signature:
        try:
            alg = algorithms.from_algorithm_identifier(algid)
        except errors.CAValueError as e:
            _reject(str(e))
        if alg.hash_name == 'md5':
            _reject("MD5 signatures are not accepted")
        try:
            verify.verify_csr(raw)
        except errors.SignatureVerificationError:
            _reject("signature verification failed")
    attr_map = {}
    for oid, values in attributes:
        attr_map.setdefault(oid, []).extend(values)
    return CSRInfo(raw, subject, cns, spki, public_key, extensions,
                   attr_map, sig_oid)


def _spki_der(public_key_info):
    if isinstance(public_key_info, algorithms.PublicKeyInfo):
        return public_key_info.spki_der
    if isinstance(public_key_info, (bytes, bytearray, memoryview)):
        data = bytes(public_key_info)
        algorithms.public_key_info(data)
        return data
    try:
        return public_key_info.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
    except (AttributeError, TypeError, ValueError):
        raise errors.CAValueError("unsupported public key info")


def _attribute_der(attribute):
    try:
        oid, values = attribute
    except (TypeError, ValueError):
        raise errors.CAValueError("attributes must be (oid, values) pairs")
    if isinstance(values, (bytes, bytearray)):
        values = [values]
    encoded = []
    for value in values:
        if not isinstance(value, (bytes, bytearray)):
            raise errors.CAValueError("attribute values must be DER bytes")
        der.read_single(bytes(value))
        encoded.append(bytes(value))
    if not encoded:
        raise errors.CAValueError("attribute %s without value" % oid)
    return der.encode_sequence([der.encode_oid(oid),
                                der.encode_set(encoded)])


def build_csr(subject, public_key_info, signer, extensions=(),
              attributes=()):
    """Assemble and sign a PKCS#10 request with a token signer.

    :param subject: DER Name or cryptography ``x509.Name``
    :param public_key_info: DER SPKI, cryptography public key or
        :class:`~ipaserver.ca.x509.algorithms.PublicKeyInfo`; must be the
        signer's key
    :param signer: token signer of the subject key
    :param extensions: :class:`~ipaserver.ca.x509.cert.Extension` objects
        for the PKCS#9 extensionRequest attribute
    :param attributes: further ``(oid, [value DER])`` attributes
    :raises SignatureVerificationError:
    """
    subject = names.name_der(subject)
    spki = _spki_der(public_key_info)
    signer_spki = verify.load_public_key(signer.public_key).public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    if signer_spki != spki:
        raise errors.CAValueError("the signer key does not match the "
                                  "request public key")
    extensions = list(extensions)
    seen = set()
    for ext in extensions:
        if not isinstance(ext, Extension):
            raise errors.CAValueError("extensions must be Extension "
                                      "objects")
        if ext.oid in seen:
            raise errors.CAValueError("duplicate extension %s" % ext.oid)
        seen.add(ext.oid)
    attrs = []
    for attribute in attributes:
        if attribute[0] in _EXTENSION_REQUEST_OIDS:
            raise errors.CAValueError("pass extensions via 'extensions'")
        attrs.append(_attribute_der(attribute))
    if extensions:
        attrs.append(der.encode_sequence([
            der.encode_oid(constants.OID_EXTENSION_REQUEST),
            der.encode_set([der.encode_sequence(
                [e.der() for e in extensions])])]))
    attrs.sort()
    algorithm = signer.algorithm
    info = der.encode_sequence([
        der.encode_integer(0), subject, spki,
        der.encode_implicit(0, b''.join(attrs), constructed=True)])
    signature = signer.sign(info)
    csr_der = der.encode_sequence([info, algorithm.algorithm_identifier,
                                   der.encode_bit_string(signature)])
    verify.verify_csr(csr_der)
    try:
        crypto_x509.load_der_x509_csr(csr_der)
    except ValueError as e:
        raise errors.CAError("assembled request does not parse: %s" % e)
    return csr_der


def csr_to_pem(csr_der):
    """PEM ``CERTIFICATE REQUEST`` text of a DER request."""
    text = base64.b64encode(bytes(csr_der)).decode('ascii')
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    return ('-----BEGIN CERTIFICATE REQUEST-----\n%s\n'
            '-----END CERTIFICATE REQUEST-----\n' % '\n'.join(lines))
