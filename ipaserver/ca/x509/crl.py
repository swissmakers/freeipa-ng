#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""CRL assembly with external signing (Dogtag MasterCRL format).

``doc/ng/ca-design.md`` 14.10; ``CRLIssuingPoint.generateFullCRL`` and
``getRequiredEntryExtensions:2210``. The layout reproduces the oracle's
``MasterCRL`` (``GOLD/crl/``): version v2, CRL extensions
AuthorityKeyIdentifier (keyIdentifier, or Dogtag's issuer name and serial
form for a CA certificate without SKI) then CRLNumber, entry
extensions CRLReason (only for reason codes > 0) then InvalidityDate
(GeneralizedTime), all non-critical. ng sorts the entries by serial
(Dogtag emits them in cache order). The TBS is produced with
python-cryptography and an ephemeral key; the ``signature``
AlgorithmIdentifier and the issuer DER are spliced in, the TBS is signed
on the token and the result is verified. Owner: W1-token.
"""

import datetime
import logging

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ObjectIdentifier

from ipaserver.ca import constants, errors
from ipaserver.ca.x509 import cert as cert_mod
from ipaserver.ca.x509 import der, names, verify

logger = logging.getLogger(__name__)

MAX_CRL_NUMBER = 1 << 159
#: RFC 5280 CRLReason codes valid in a full CRL entry (7 is unused)
VALID_REASONS = frozenset((0, 1, 2, 3, 4, 5, 6, 8, 9, 10))
_UTC = datetime.timezone.utc


class RevokedEntry:
    """One CRL entry.

    :param serial: certificate serial number (int > 0)
    :param revocation_date: aware datetime
    :param reason: RFC 5280 reason code or None
    :param invalidity_date: aware datetime or None
    """

    __slots__ = ('serial', 'revocation_date', 'reason', 'invalidity_date')

    def __init__(self, serial, revocation_date, reason=None,
                 invalidity_date=None):
        self.serial = serial
        self.revocation_date = revocation_date
        self.reason = reason
        self.invalidity_date = invalidity_date

    def __repr__(self):
        return 'RevokedEntry(0x%x, reason=%r)' % (self.serial, self.reason)


def _aware(value, what):
    if not isinstance(value, datetime.datetime):
        raise errors.CAValueError("%s must be a datetime" % what)
    if value.tzinfo is None or value.utcoffset() is None:
        raise errors.CAValueError("%s must be timezone aware" % what)
    return value.astimezone(_UTC).replace(microsecond=0)


def _reason_extension(code):
    return crypto_x509.UnrecognizedExtension(
        ObjectIdentifier(constants.OID_CRL_REASON),
        der.encode_enumerated(code))


def _invalidity_extension(when):
    return crypto_x509.UnrecognizedExtension(
        ObjectIdentifier(constants.OID_INVALIDITY_DATE),
        der.encode_generalized_time(when))


def authority_key_identifier_der(authority_key_identifier):
    """Return the DER value of a CRL AuthorityKeyIdentifier.

    :param authority_key_identifier: keyIdentifier bytes (the SKI of the
        CA certificate), or ``(name, serial)`` for Dogtag's form when the
        CA certificate has no SubjectKeyIdentifier
        (``CMSAuthorityKeyIdentifierExtension.getCRLExtension``:
        authorityCertIssuer = the CA's own name as directoryName,
        authorityCertSerialNumber = the CA certificate's serial)
    """
    aki = authority_key_identifier
    if isinstance(aki, (bytes, bytearray)):
        if not aki:
            raise errors.CAValueError("authority key identifier must be "
                                      "non-empty bytes")
        return der.encode_sequence([der.encode_implicit(0, bytes(aki))])
    if isinstance(aki, tuple) and len(aki) == 2:
        name, serial = aki
        name = names.name_der(name)
        if isinstance(serial, bool) or not isinstance(serial, int) or \
                not 0 < serial < (1 << 160):
            raise errors.CAValueError("invalid authority certificate "
                                      "serial number")
        integer = der.encode_integer(serial)
        content = der.read_single(integer, der.TAG_INTEGER).content(
            integer)
        return der.encode_sequence([
            # [1] IMPLICIT GeneralNames { [4] directoryName Name }
            der.encode_implicit(1, der.encode_explicit(4, name),
                                constructed=True),
            # [2] IMPLICIT CertificateSerialNumber
            der.encode_implicit(2, content),
        ])
    raise errors.CAValueError("authority key identifier must be bytes or "
                              "(name, serial)")


class CRLAssembler:
    """Builds and signs v2 CRLs. Thread-safe."""

    def _entry(self, entry, include_reason, include_invalidity_date):
        if not isinstance(entry, RevokedEntry):
            raise errors.CAValueError("CRL entries must be RevokedEntry")
        if isinstance(entry.serial, bool) or \
                not isinstance(entry.serial, int) or \
                not 0 < entry.serial < (1 << 160):
            raise errors.CAValueError("invalid CRL entry serial")
        builder = crypto_x509.RevokedCertificateBuilder() \
            .serial_number(entry.serial) \
            .revocation_date(_aware(entry.revocation_date,
                                    'revocationDate'))
        reason = entry.reason
        if reason is not None:
            if isinstance(reason, bool) or not isinstance(reason, int) or \
                    reason not in VALID_REASONS:
                raise errors.CAValueError("invalid revocation reason %r"
                                          % (reason,))
            if include_reason and reason > 0:
                builder = builder.add_extension(_reason_extension(reason),
                                                critical=False)
        if entry.invalidity_date is not None and include_invalidity_date:
            builder = builder.add_extension(
                _invalidity_extension(_aware(entry.invalidity_date,
                                             'invalidityDate')),
                critical=False)
        return builder.build()

    def tbs_der(self, issuer, this_update, next_update, entries, crl_number,
                authority_key_identifier, algorithm, include_reason=True,
                include_invalidity_date=True, include_aki=True,
                include_crl_number=True, issuing_distribution_point=None):
        """Return the TBSCertList DER (see :meth:`assemble`)."""
        issuer = names.name_der(issuer)
        this_update = _aware(this_update, 'thisUpdate')
        if next_update is not None:
            next_update = _aware(next_update, 'nextUpdate')
            if next_update < this_update:
                raise errors.CAValueError("nextUpdate is before thisUpdate")
        entries = list(entries)
        serials = set()
        for entry in entries:
            if not isinstance(entry, RevokedEntry):
                raise errors.CAValueError("CRL entries must be RevokedEntry")
            if isinstance(entry.serial, bool) or \
                    not isinstance(entry.serial, int):
                raise errors.CAValueError("invalid CRL entry serial")
            if entry.serial in serials:
                raise errors.CAValueError("duplicate CRL entry 0x%x"
                                          % entry.serial)
            serials.add(entry.serial)
        entries.sort(key=lambda e: e.serial)
        key = cert_mod.ephemeral_key(algorithm.key_type)
        builder = (
            crypto_x509.CertificateRevocationListBuilder()
            .issuer_name(cert_mod.PLACEHOLDER_NAME)
            .last_update(this_update)
            # cryptography always writes nextUpdate; a CRL without one
            # (Dogtag with neither daily nor interval updates) drops the
            # placeholder below
            .next_update(next_update if next_update is not None
                         else this_update)
        )
        if include_aki:
            aki = authority_key_identifier_der(authority_key_identifier)
            builder = builder.add_extension(
                crypto_x509.UnrecognizedExtension(
                    ObjectIdentifier(constants.OID_AUTHORITY_KEY_IDENTIFIER),
                    aki), critical=False)
        if include_crl_number:
            if isinstance(crl_number, bool) or \
                    not isinstance(crl_number, int) or \
                    not 0 <= crl_number < MAX_CRL_NUMBER:
                raise errors.CAValueError("invalid CRL number %r"
                                          % (crl_number,))
            builder = builder.add_extension(
                crypto_x509.UnrecognizedExtension(
                    ObjectIdentifier(constants.OID_CRL_NUMBER),
                    der.encode_integer(crl_number)), critical=False)
        if issuing_distribution_point is not None:
            if isinstance(issuing_distribution_point, cert_mod.Extension):
                idp = issuing_distribution_point
            else:
                idp = cert_mod.Extension(
                    constants.OID_ISSUING_DISTRIBUTION_POINT, True,
                    issuing_distribution_point)
            if idp.oid != constants.OID_ISSUING_DISTRIBUTION_POINT:
                raise errors.CAValueError("not an IssuingDistributionPoint")
            builder = builder.add_extension(
                crypto_x509.UnrecognizedExtension(ObjectIdentifier(idp.oid),
                                                  idp.value),
                critical=idp.critical)
        for entry in entries:
            builder = builder.add_revoked_certificate(
                self._entry(entry, include_reason, include_invalidity_date))
        try:
            ephemeral = builder.sign(key, hashes.SHA256())
        except (ValueError, TypeError) as e:
            raise errors.CAValueError("cannot build CRL: %s" % e)
        fields = der.split_sequence(ephemeral.tbs_certlist_bytes)
        # version, signature, issuer, thisUpdate, nextUpdate, entries?, [0]
        if fields[0] != der.encode_integer(1) or len(fields) < 5 or \
                fields[4][0] not in (der.TAG_UTC_TIME,
                                     der.TAG_GENERALIZED_TIME):
            raise errors.CAError("unexpected TBSCertList layout")
        fields[1] = algorithm.algorithm_identifier
        fields[2] = issuer
        if next_update is None:
            del fields[4]
        return der.encode_sequence(fields)

    def assemble(self, issuer, this_update, next_update, entries,
                 crl_number, authority_key_identifier, signer,
                 include_reason=True, include_invalidity_date=True,
                 include_aki=True, include_crl_number=True,
                 issuing_distribution_point=None):
        """Return the DER CRL (verified).

        :param issuer: DER Name copied from the CA certificate
        :param next_update: aware datetime, or None for a CRL without
            nextUpdate (Dogtag when no update is scheduled)
        :param entries: iterable of :class:`RevokedEntry`
        :param authority_key_identifier: keyIdentifier bytes (SKI of the
            CA certificate) or ``(name, serial)``, see
            :func:`authority_key_identifier_der`
        :param signer: token signer of the CA key
        :param issuing_distribution_point: DER value of the
            IssuingDistributionPoint (critical) or an Extension
        :raises SignatureVerificationError:
        """
        algorithm = signer.algorithm
        tbs = self.tbs_der(
            issuer, this_update, next_update, entries, crl_number,
            authority_key_identifier, algorithm,
            include_reason=include_reason,
            include_invalidity_date=include_invalidity_date,
            include_aki=include_aki, include_crl_number=include_crl_number,
            issuing_distribution_point=issuing_distribution_point)
        signature = signer.sign(tbs)
        crl_der = der.encode_sequence([tbs, algorithm.algorithm_identifier,
                                       der.encode_bit_string(signature)])
        verify.verify_crl(crl_der, signer.public_key)
        try:
            crypto_x509.load_der_x509_crl(crl_der)
        except ValueError as e:
            raise errors.CAError("assembled CRL does not parse: %s" % e)
        return crl_der


def entries_from_crl(crl_der):
    """Return ``[RevokedEntry]`` of a DER CRL (Dogtag or ng written)."""
    try:
        crl = crypto_x509.load_der_x509_crl(bytes(crl_der))
    except (TypeError, ValueError) as e:
        raise errors.CAValueError("invalid CRL: %s" % e)
    result = []
    for revoked in crl:
        reason = None
        invalidity = None
        for ext in revoked.extensions:
            if ext.oid.dotted_string == constants.OID_CRL_REASON:
                reason = ext.value.reason
                reason = _REASON_CODES[reason]
            elif ext.oid.dotted_string == constants.OID_INVALIDITY_DATE:
                invalidity = ext.value.invalidity_date_utc \
                    if hasattr(ext.value, 'invalidity_date_utc') else \
                    ext.value.invalidity_date.replace(tzinfo=_UTC)
        result.append(RevokedEntry(revoked.serial_number,
                                   revoked.revocation_date_utc, reason,
                                   invalidity))
    return result


_REASON_CODES = {
    crypto_x509.ReasonFlags.unspecified: 0,
    crypto_x509.ReasonFlags.key_compromise: 1,
    crypto_x509.ReasonFlags.ca_compromise: 2,
    crypto_x509.ReasonFlags.affiliation_changed: 3,
    crypto_x509.ReasonFlags.superseded: 4,
    crypto_x509.ReasonFlags.cessation_of_operation: 5,
    crypto_x509.ReasonFlags.certificate_hold: 6,
    crypto_x509.ReasonFlags.remove_from_crl: 8,
    crypto_x509.ReasonFlags.privilege_withdrawn: 9,
    crypto_x509.ReasonFlags.aa_compromise: 10,
}
