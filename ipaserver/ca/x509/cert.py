#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Certificate TBS model and assembler (external signing).

``doc/ng/ca-design.md`` 14.9; issuer bytes copied from the CA certificate
(``EnrollProfile.setDefaultCertInfo:340-400``).

TBS technique (ADR-0001 4.3): python-cryptography builds the
TBSCertificate with placeholder names and an ephemeral key of the
signer's key family; every extension is added as ``UnrecognizedExtension``
in :attr:`CertInfo.extensions` order. The ``signature``
AlgorithmIdentifier of the real signer, the exact issuer and subject DER
and the exact SubjectPublicKeyInfo DER are then spliced in with
:mod:`~ipaserver.ca.x509.der`, the TBS is signed on the token and the
certificate is verified with the issuer public key before it is returned.
Owner: W1-token.
"""

import copy
import datetime
import logging
import threading

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ObjectIdentifier

from ipaserver.ca import errors
from ipaserver.ca.x509 import algorithms, der, names, verify

logger = logging.getLogger(__name__)

MAX_SERIAL = 1 << 159
MAX_EXTENSIONS = 256
#: Dogtag ``CMS_PROFILE_DUPLICATE_EXTENSION`` user message
DUPLICATE_EXTENSION_MESSAGE = (
    "Duplicate extension [ %s ] found.  Please contact the administrator "
    "in case of a misconfigured Certificate Profile")

_EPHEMERAL_LOCK = threading.Lock()
_EPHEMERAL_KEYS = {}
PLACEHOLDER_NAME = crypto_x509.Name([
    crypto_x509.NameAttribute(crypto_x509.NameOID.COMMON_NAME,
                              'ipa-ca placeholder')])
_UTC = datetime.timezone.utc


def ephemeral_key(key_type):
    """Return the cached per-process ephemeral key for *key_type*.

    RSA signers use an RSA-2048 key, all others a P-256 key. The key only
    signs structures whose signature is discarded (TBS technique).
    """
    family = 'RSA' if key_type == algorithms.KEY_RSA else 'EC'
    with _EPHEMERAL_LOCK:
        key = _EPHEMERAL_KEYS.get(family)
        if key is None:
            if family == 'RSA':
                key = rsa.generate_private_key(public_exponent=65537,
                                               key_size=2048)
            else:
                key = ec.generate_private_key(ec.SECP256R1())
            _EPHEMERAL_KEYS[family] = key
        return key


def _is_bytes(value):
    return isinstance(value, (bytes, bytearray, memoryview))


class Extension:
    """Immutable certificate extension (value = DER extnValue contents)."""

    __slots__ = ('oid', 'critical', 'value')

    def __init__(self, oid, critical, value):
        if isinstance(oid, ObjectIdentifier):
            oid = oid.dotted_string
        if not isinstance(oid, str):
            raise errors.CAValueError("extension OID must be a string")
        try:
            der.encode_oid(oid)
        except errors.ASN1Error:
            raise errors.CAValueError("invalid extension OID %r" % (oid,))
        if not isinstance(critical, bool):
            raise errors.CAValueError("extension criticality must be bool")
        if not _is_bytes(value):
            raise errors.CAValueError("extension value must be DER bytes")
        value = bytes(value)
        try:
            der.read_single(value)
        except errors.ASN1Error as e:
            raise errors.CAValueError("extension %s value is not DER: %s"
                                      % (oid, e))
        object.__setattr__(self, 'oid', oid)
        object.__setattr__(self, 'critical', critical)
        object.__setattr__(self, 'value', value)

    def __setattr__(self, name, value):
        raise AttributeError("Extension is immutable")

    def __delattr__(self, name):
        raise AttributeError("Extension is immutable")

    @classmethod
    def from_cryptography(cls, extension):
        """Build from a cryptography ``x509.Extension``."""
        return cls.from_extension_type(extension.value, extension.critical)

    @classmethod
    def from_extension_type(cls, value, critical=False):
        """Build from a cryptography ``ExtensionType`` instance."""
        if isinstance(value, crypto_x509.UnrecognizedExtension):
            return cls(value.oid.dotted_string, critical, value.value)
        try:
            encoded = value.public_bytes()
        except (AttributeError, NotImplementedError, ValueError) as e:
            raise errors.CAValueError("cannot encode extension %r: %s"
                                      % (value, e))
        return cls(value.oid.dotted_string, critical, encoded)

    @classmethod
    def from_der(cls, extension_der):
        """Parse a DER ``Extension`` SEQUENCE."""
        try:
            parts = der.split_sequence(extension_der)
            if len(parts) == 2:
                oid_der, value_der = parts
                critical = False
            elif len(parts) == 3:
                oid_der, crit_der, value_der = parts
                if crit_der == b'\x01\x01\xff':
                    critical = True
                elif crit_der == b'\x01\x01\x00':
                    # DEFAULT FALSE must be absent in DER; accepted on read
                    critical = False
                else:
                    raise errors.ASN1Error("invalid critical flag")
            else:
                raise errors.ASN1Error("invalid Extension")
            oid = der.read_oid(oid_der)
            tlv = der.read_single(value_der, der.TAG_OCTET_STRING)
            return cls(oid, critical, tlv.content(value_der))
        except errors.ASN1Error as e:
            raise errors.CAValueError("invalid Extension: %s" % e)

    def der(self):
        """Return the DER ``Extension`` SEQUENCE (critical omitted if
        FALSE)."""
        parts = [der.encode_oid(self.oid)]
        if self.critical:
            parts.append(der.encode_boolean(True))
        parts.append(der.encode_octet_string(self.value))
        return der.encode_sequence(parts)

    def decoded(self):
        """Return the cryptography ExtensionType or None if unknown.

        :raises CAValueError: when cryptography cannot parse a known
            extension
        """
        result = decode_extensions([self])[0]
        if isinstance(result, crypto_x509.UnrecognizedExtension):
            return None
        return result

    def __eq__(self, other):
        if not isinstance(other, Extension):
            return NotImplemented
        return (self.oid, self.critical, self.value) == \
            (other.oid, other.critical, other.value)

    def __hash__(self):
        return hash((self.oid, self.critical, self.value))

    def __repr__(self):
        return 'Extension(%r, critical=%r)' % (self.oid, self.critical)


def encode_extensions(extensions):
    """DER ``Extensions`` SEQUENCE of :class:`Extension` objects."""
    return der.encode_sequence([e.der() for e in extensions])


def decode_extensions(extensions):
    """Return cryptography ExtensionType values for *extensions*.

    Unknown OIDs yield ``UnrecognizedExtension``. The extensions are
    parsed through a throwaway certificate (never signed, never leaves
    this function) because python-cryptography has no single-extension
    parser.

    :raises CAValueError: for duplicate OIDs or unparsable values
    """
    extensions = list(extensions)
    if not extensions:
        return []
    key = ephemeral_key(algorithms.KEY_EC)
    spki = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    name = PLACEHOLDER_NAME.public_bytes()
    algid = algorithms.SIGNATURE_ALGORITHMS['SHA256withEC'] \
        .algorithm_identifier
    time = der.encode_tlv(der.TAG_UTC_TIME, b'260101000000Z')
    tbs = der.encode_sequence([
        der.encode_explicit(0, der.encode_integer(2)),
        der.encode_integer(1), algid, name,
        der.encode_sequence([time, time]), name, spki,
        der.encode_explicit(3, encode_extensions(extensions))])
    cert_der = der.encode_sequence([tbs, algid,
                                    der.encode_bit_string(b'\x00')])
    try:
        cert = crypto_x509.load_der_x509_certificate(cert_der)
        parsed = cert.extensions
    except (ValueError, crypto_x509.DuplicateExtension) as e:
        raise errors.CAValueError("invalid extension: %s" % e)
    return [ext.value for ext in parsed]


def _check_aware(value, what):
    if not isinstance(value, datetime.datetime):
        raise errors.CAValueError("%s must be a datetime" % what)
    if value.tzinfo is None or value.utcoffset() is None:
        raise errors.CAValueError("%s must be timezone aware" % what)
    return value.astimezone(_UTC).replace(microsecond=0)


def validate_serial(serial):
    """Return *serial* if ``0 < serial < 2**159``.

    :raises CAValueError:
    """
    if isinstance(serial, bool) or not isinstance(serial, int):
        raise errors.CAValueError("serial number must be an integer")
    if not 0 < serial < MAX_SERIAL:
        raise errors.CAValueError("serial number out of range")
    return serial


class CertInfo:
    """Mutable TBSCertificate under construction (Dogtag X509CertInfo).

    :ivar issuer: DER Name (byte copy of the CA certificate subject)
    :ivar subject: DER Name
    :ivar public_key_info: DER SubjectPublicKeyInfo
    :ivar not_before: aware datetime
    :ivar not_after: aware datetime
    :ivar serial_number: int
    :ivar signature_algorithm: :class:`SignatureAlgorithm`, JSS name, or
        None/``'-'`` (the signer's algorithm is used)
    :ivar extensions: list of :class:`Extension` in encoding order
    :ivar version: 1 or 3
    """

    def __init__(self, issuer=None, subject=None, public_key_info=None,
                 not_before=None, not_after=None, serial_number=None,
                 signature_algorithm=None, extensions=(), version=3):
        self.issuer = issuer
        self.subject = subject
        self.public_key_info = public_key_info
        self.not_before = not_before
        self.not_after = not_after
        self.serial_number = serial_number
        self.signature_algorithm = signature_algorithm
        self.extensions = list(extensions)
        self.version = version

    def get_extension(self, oid):
        """Return the extension with *oid* or None."""
        oid = _oid_text(oid)
        for ext in self.extensions:
            if ext.oid == oid:
                return ext
        return None

    def add_extension(self, extension):
        """Append an extension.

        :raises PolicyRejected: duplicate OID (CMS_PROFILE_DUPLICATE_EXTENSION)
        """
        if not isinstance(extension, Extension):
            raise errors.CAValueError("expected an Extension")
        if self.get_extension(extension.oid) is not None:
            raise errors.PolicyRejected(
                DUPLICATE_EXTENSION_MESSAGE % extension.oid)
        if len(self.extensions) >= MAX_EXTENSIONS:
            raise errors.CAValueError("too many extensions")
        self.extensions.append(extension)

    def replace_extension(self, extension):
        """Delete any extension with the same OID, then append."""
        if not isinstance(extension, Extension):
            raise errors.CAValueError("expected an Extension")
        self.delete_extension(extension.oid)
        self.add_extension(extension)

    def delete_extension(self, oid):
        """Remove the extension with *oid* if present."""
        oid = _oid_text(oid)
        self.extensions = [e for e in self.extensions if e.oid != oid]

    def copy(self):
        """Return an independent copy."""
        dup = copy.copy(self)
        dup.extensions = list(self.extensions)
        return dup

    @property
    def public_key(self):
        """cryptography public key of :attr:`public_key_info`."""
        if not _is_bytes(self.public_key_info):
            raise errors.CAValueError("public key info is not set")
        return verify.load_public_key(bytes(self.public_key_info))

    @property
    def subject_name(self):
        """cryptography ``x509.Name`` of :attr:`subject`."""
        return names.to_cryptography_name(self.subject)

    def __repr__(self):
        return 'CertInfo(serial=%r, extensions=%r)' % (
            self.serial_number, [e.oid for e in self.extensions])


def _oid_text(oid):
    if isinstance(oid, ObjectIdentifier):
        return oid.dotted_string
    if not isinstance(oid, str):
        raise errors.CAValueError("OID must be a string")
    return oid


def _resolve_algorithm(value):
    if value is None or (isinstance(value, str) and value.strip() in
                         ('', '-')):
        return None
    return algorithms.get_signature_algorithm(value)


class CertificateAssembler:
    """Builds TBSCertificate DER and signed certificates. Thread-safe."""

    def _validated(self, certinfo, algorithm):
        if not isinstance(certinfo, CertInfo):
            raise errors.CAValueError("expected a CertInfo")
        # v2 (unique identifiers) is obsolete and python-cryptography (the
        # framework's parser) rejects it
        if certinfo.version not in (1, 3):
            raise errors.CAValueError("unsupported certificate version %r"
                                      % (certinfo.version,))
        if certinfo.extensions and certinfo.version != 3:
            raise errors.CAValueError("extensions require a v3 "
                                      "certificate")
        seen = set()
        for ext in certinfo.extensions:
            if not isinstance(ext, Extension):
                raise errors.CAValueError("extensions must be Extension "
                                          "objects")
            if ext.oid in seen:
                raise errors.PolicyRejected(
                    DUPLICATE_EXTENSION_MESSAGE % ext.oid)
            seen.add(ext.oid)
        if len(certinfo.extensions) > MAX_EXTENSIONS:
            raise errors.CAValueError("too many extensions")
        serial = validate_serial(certinfo.serial_number)
        issuer = names.name_der(certinfo.issuer)
        subject = names.name_der(certinfo.subject)
        if not _is_bytes(certinfo.public_key_info):
            raise errors.CAValueError("public key info must be DER bytes")
        spki = bytes(certinfo.public_key_info)
        algorithms.public_key_info(spki)
        not_before = _check_aware(certinfo.not_before, 'notBefore')
        not_after = _check_aware(certinfo.not_after, 'notAfter')
        if not_after < not_before:
            raise errors.CAValueError("notAfter is before notBefore")
        if algorithm is None:
            algorithm = _resolve_algorithm(certinfo.signature_algorithm)
        if algorithm is None:
            raise errors.CAValueError("no signing algorithm set")
        return (serial, issuer, subject, spki, not_before, not_after,
                algorithm)

    def tbs_der(self, certinfo, algorithm=None):
        """Return the exact TBSCertificate DER for *certinfo*.

        :param algorithm: signing algorithm overriding
            ``certinfo.signature_algorithm``
        """
        (serial, issuer, subject, spki, not_before, not_after,
         algorithm) = self._validated(
            certinfo, _resolve_algorithm(algorithm))
        key = ephemeral_key(algorithm.key_type)
        builder = (
            crypto_x509.CertificateBuilder()
            .subject_name(PLACEHOLDER_NAME)
            .issuer_name(PLACEHOLDER_NAME)
            .public_key(key.public_key())
            .serial_number(serial)
            .not_valid_before(not_before)
            .not_valid_after(not_after)
        )
        for ext in certinfo.extensions:
            builder = builder.add_extension(
                crypto_x509.UnrecognizedExtension(ObjectIdentifier(ext.oid),
                                                  ext.value),
                critical=ext.critical)
        try:
            ephemeral = builder.sign(key, hashes.SHA256())
        except (ValueError, TypeError) as e:
            raise errors.CAValueError("cannot build certificate: %s" % e)
        fields = der.split_sequence(ephemeral.tbs_certificate_bytes)
        if fields[0][:1] != b'\xa0' or len(fields) < 7:
            raise errors.CAError("unexpected TBSCertificate layout")
        # [0] version, serial, signature, issuer, validity, subject, spki,
        # [3] extensions
        fields[2] = algorithm.algorithm_identifier
        fields[3] = issuer
        fields[5] = subject
        fields[6] = spki
        if certinfo.version == 1:
            fields = fields[1:]
        return der.encode_sequence(fields)

    def assemble(self, certinfo, signer):
        """Sign and assemble; the result is verified before returning.

        :param signer: :class:`ipaserver.ca.token.token.Signer` (or any
            object with ``algorithm``, ``public_key`` and ``sign(data)``)
        :raises SignatureVerificationError:
        """
        algorithm = signer.algorithm
        requested = _resolve_algorithm(certinfo.signature_algorithm) \
            if isinstance(certinfo, CertInfo) else None
        if requested is not None and requested != algorithm:
            raise errors.CAValueError(
                "certificate requests %s but the signer uses %s"
                % (requested.name, algorithm.name))
        tbs = self.tbs_der(certinfo, algorithm)
        signature = signer.sign(tbs)
        cert_der = der.encode_sequence([tbs, algorithm.algorithm_identifier,
                                        der.encode_bit_string(signature)])
        verify.verify_certificate(cert_der, signer.public_key)
        try:
            crypto_x509.load_der_x509_certificate(cert_der)
        except ValueError as e:
            raise errors.CAError("assembled certificate does not parse: %s"
                                 % e)
        return cert_der


def certinfo_from_certificate(cert_der):
    """Return a :class:`CertInfo` with the exact fields of a certificate.

    Used for renewal, offline re-signing and tests (round trip with
    :meth:`CertificateAssembler.tbs_der`).
    """
    if not _is_bytes(cert_der):
        raise errors.CAValueError("certificate must be DER bytes")
    try:
        tbs, _algid, _sig, _extra = verify.split_signed(bytes(cert_der))
        fields = der.split_sequence(tbs)
        version = 1
        if fields[0][:1] == b'\xa0':
            inner = der.read_single(fields[0])
            version_der = inner.content(fields[0])
            version = der.decode_integer(
                der.read_single(version_der, der.TAG_INTEGER)
                .content(version_der)) + 1
            fields = fields[1:]
        serial_tlv = der.read_single(fields[0], der.TAG_INTEGER)
        serial = der.decode_integer(serial_tlv.content(fields[0]))
        validity = der.split_sequence(fields[3])
        extensions = []
        for item in fields[6:]:
            if item[:1] == b'\xa3':
                inner = der.read_single(item).content(item)
                extensions = [Extension.from_der(e)
                              for e in der.split_sequence(inner)]
            else:
                raise errors.ASN1Error("unique identifiers are not "
                                       "supported")
        return CertInfo(
            issuer=fields[2], subject=fields[4],
            public_key_info=fields[5],
            not_before=der.decode_time(validity[0]),
            not_after=der.decode_time(validity[1]),
            serial_number=serial,
            signature_algorithm=algorithms.from_algorithm_identifier(
                fields[1]),
            extensions=extensions, version=version)
    except (errors.ASN1Error, IndexError) as e:
        raise errors.CAValueError("invalid certificate: %s" % e)
