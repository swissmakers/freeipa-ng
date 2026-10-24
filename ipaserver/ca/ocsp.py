#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""RFC 6960 OCSP responder with Dogtag 11.9 semantics.

Reproduces ``OCSPServlet.process`` (request decoding),
``CAEngine.validate:2162-2275`` (dispatch on the first CertID),
``CertificateAuthority.validate:1101``, ``processRequest:1370-1400``,
``getCertStatusFromDB:1265-1319`` and ``sign:1219`` (``doc/ng/ca-design.md``
9.6.5, 10.9, 18.5; D-CA-11, D-CA-25). Owner: W2-crl.

* The host CA answers with ``ocspSigningCert cert-pki-ca`` (``certs`` =
  OCSP certificate + host CA chain), an LWCA with its own CA key
  (``certs`` = LWCA chain); responder id byKey unless ``[ocsp]
  responder_id = by_name``.
* Every CertID of a request is answered (ipacta G6 fixed): issuer name
  and key hashes recomputed for the chosen CA with the CertID's hash
  algorithm, mismatch or unsupported hash -> ``unknown``; record
  ``VALID`` -> ``good``; ``REVOKED``/``REVOKED_EXPIRED`` -> ``revoked``
  with ``revocationTime = revokedOn`` and no reason; anything else, a
  missing record, a serial outside 1..2**160-1 (not looked up) or an
  LDAP error -> ``unknown``.
* No ``nextUpdate`` unless configured, the request nonce extension is
  copied verbatim, ``producedAt = thisUpdate = now``.
* Malformed requests get a ``malformedRequest`` OCSPResponse (Dogtag:
  HTTP 200 with an empty body, D-CA-25); exceptions ``internalError``;
  more than ``[ocsp] max_concurrent`` concurrent answers per process
  wait up to ``[ocsp] queue_timeout`` for a slot, then ``tryLater``;
  ``[ocsp] enabled = false`` ``unauthorized``.
"""

import base64
import binascii
import datetime
import email.utils
import hashlib
import logging
import threading
import urllib.parse

from cryptography import x509 as crypto_x509
from cryptography.x509 import ocsp as crypto_ocsp

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage.cache import TTLCache
from ipaserver.ca.storage.certs import MAX_SERIAL
from ipaserver.ca.x509 import algorithms
from ipaserver.ca.x509 import ocsp as x509_ocsp

logger = logging.getLogger(__name__)

__all__ = ['OCSPResponder', 'get_request_limit']

#: Dogtag ``CertID.getDigestName()`` names (``CertID.java:165-175``) by
#: OID; ``[ocsp] reject_algorithms`` is compared case-insensitively with
#: these (``CAConfig.isOCSPAlgorithmRejected``), ``-``/``_`` ignored
DIGEST_NAMES = {
    '1.2.840.113549.2.2': 'MD2',
    '1.2.840.113549.2.5': 'MD5',
    '1.3.14.3.2.26': 'SHA-1',
    '2.16.840.1.101.3.4.2.4': 'SHA-224',
    '2.16.840.1.101.3.4.2.1': 'SHA-256',
    '2.16.840.1.101.3.4.2.2': 'SHA-384',
    '2.16.840.1.101.3.4.2.3': 'SHA-512',
}
#: hashes the responder computes issuer hashes with (MD2/MD5 CertIDs are
#: answered ``unknown``)
_SUPPORTED_HASHES = frozenset(('sha1', 'sha224', 'sha256', 'sha384',
                               'sha512'))
_GOOD_STATUSES = frozenset((constants.CERT_STATUS_VALID,))
_REVOKED_STATUSES = frozenset((constants.CERT_STATUS_REVOKED,
                               constants.CERT_STATUS_REVOKED_EXPIRED))
_URL_SAFE = str.maketrans('-_', '+/')


def _normalize_digest(name):
    return name.strip().lower().replace('-', '').replace('_', '')


def get_request_limit(max_request_size):
    """Longest accepted GET payload: ``ceil(max_request_size * 4 / 3) + 4``
    base64 characters (design 4.6)."""
    return (max_request_size * 4 + 2) // 3 + 4


class _Unknown(Exception):
    """Internal: the CertID is answered ``unknown``."""


class OCSPResponder:
    """Thread-safe OCSP responder.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`
    """

    def __init__(self, runtime):
        self.runtime = runtime
        conf = runtime.config.ocsp
        self._slots = threading.BoundedSemaphore(conf.max_concurrent)
        self._rejected = frozenset(_normalize_digest(name) for name in
                                   conf.reject_algorithms)
        if conf.cache_ttl > 0:
            self._cache = TTLCache(maxsize=conf.cache_size,
                                   ttl=conf.cache_ttl)
        else:
            self._cache = None

    # -- entry points -------------------------------------------------------

    def respond(self, request_der):
        """Return a DER OCSPResponse (errors as OCSP error statuses).

        Never raises: unparsable requests, requests above ``[ocsp]
        max_request_size``, nonces longer than 32 octets and rejected
        CertID hash algorithms give ``malformedRequest`` (D-CA-25); more
        than ``[ocsp] max_concurrent`` concurrent answers wait up to
        ``[ocsp] queue_timeout`` and then give ``tryLater``; unexpected
        errors ``internalError``.
        """
        try:
            return self._respond(request_der)
        except errors.CAError as e:
            # expected infrastructure states (LDAP down, key missing,
            # disabled authority): no traceback per request
            logger.warning("OCSP: cannot answer: %s", e)
        except Exception as e:
            logger.error("OCSP: internal error: %s", e, exc_info=True)
        return x509_ocsp.build_error_response(
            x509_ocsp.RESPONSE_INTERNAL_ERROR)

    def respond_get(self, raw_tail):
        """Handle the GET form (``GET /ca/ocsp/<base64 DER>``).

        :param raw_tail: the raw ``REQUEST_URI`` part after ``/ca/ocsp/``
            (not ``PATH_INFO``: httpd merges ``//``); a query string is
            dropped, the text is percent-decoded once (``+`` stays ``+``),
            length-checked before decoding (``ceil(max_request_size * 4 /
            3) + 4`` characters) and base64-decoded (standard alphabet;
            the URL-safe alphabet and missing padding are accepted)
        """
        try:
            conf = self.runtime.config.ocsp
            if not conf.enabled:
                return self._error(x509_ocsp.RESPONSE_UNAUTHORIZED)
            data = self._decode_get(raw_tail, conf.max_request_size)
            if data is None:
                return self._error(x509_ocsp.RESPONSE_MALFORMED_REQUEST)
        except Exception as e:
            logger.error("OCSP: internal error: %s", e, exc_info=True)
            return self._error(x509_ocsp.RESPONSE_INTERNAL_ERROR)
        return self.respond(data)

    def cache_headers(self, response_der):
        """HTTP caching headers for a response (RFC 5019 6.2).

        Only with ``[ocsp] http_cache_headers`` (Dogtag sends none):
        ``Last-Modified`` (producedAt) and ``ETag`` for successful
        responses, plus ``Expires`` and ``Cache-Control: max-age=...,
        public, no-transform, must-revalidate`` when every SingleResponse
        carries a nextUpdate (``[ocsp] include_next_update``).

        :returns: list of ``(name, value)``
        """
        if not self.runtime.config.ocsp.http_cache_headers:
            return []
        try:
            response = crypto_ocsp.load_der_ocsp_response(
                bytes(response_der))
            if response.response_status != \
                    crypto_ocsp.OCSPResponseStatus.SUCCESSFUL:
                return []
            produced = response.produced_at_utc
            next_updates = [single.next_update_utc
                            for single in response.responses]
        except (ValueError, TypeError) as e:
            logger.debug("OCSP: no cache headers: %s", e)
            return []
        headers = [
            ('Last-Modified', email.utils.format_datetime(produced,
                                                          usegmt=True)),
            ('ETag', '"%s"' % hashlib.sha256(
                bytes(response_der)).hexdigest()),
        ]
        if next_updates and None not in next_updates:
            expires = min(next_updates)
            max_age = int((expires - self._now()).total_seconds())
            headers.append(('Expires', email.utils.format_datetime(
                expires, usegmt=True)))
            headers.append(('Cache-Control',
                            'max-age=%d, public, no-transform, '
                            'must-revalidate' % max(max_age, 0)))
        return headers

    # -- request handling ---------------------------------------------------

    @staticmethod
    def _error(status):
        return x509_ocsp.build_error_response(status)

    @staticmethod
    def _decode_get(raw_tail, max_request_size):
        if isinstance(raw_tail, (bytes, bytearray)):
            try:
                raw_tail = bytes(raw_tail).decode('ascii')
            except UnicodeDecodeError:
                return None
        if not isinstance(raw_tail, str):
            return None
        limit = get_request_limit(max_request_size)
        tail = raw_tail.split('?', 1)[0]
        # percent-encoding triples the length; bound before decoding
        if len(tail) > 3 * limit:
            logger.debug("OCSP: GET payload too long")
            return None
        try:
            text = urllib.parse.unquote(tail, errors='strict')
        except UnicodeDecodeError:
            return None
        text = text.lstrip('/')
        if not text or len(text) > limit:
            logger.debug("OCSP: GET payload empty or too long")
            return None
        if '-' in text or '_' in text:
            text = text.translate(_URL_SAFE)
        text += '=' * (-len(text) % 4)
        try:
            return base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError):
            logger.debug("OCSP: GET payload is not base64")
            return None

    def _respond(self, request_der):
        conf = self.runtime.config.ocsp
        if not conf.enabled:
            return self._error(x509_ocsp.RESPONSE_UNAUTHORIZED)
        if not isinstance(request_der, (bytes, bytearray, memoryview)):
            return self._error(x509_ocsp.RESPONSE_MALFORMED_REQUEST)
        data = bytes(request_der)
        if not data or len(data) > conf.max_request_size:
            logger.debug("OCSP: request size %d out of bounds", len(data))
            return self._error(x509_ocsp.RESPONSE_MALFORMED_REQUEST)
        try:
            request = x509_ocsp.parse_request(
                data, max_cert_ids=conf.max_cert_ids,
                max_nonce_length=x509_ocsp.MAX_NONCE_LENGTH)
        except errors.ASN1Error as e:
            logger.debug("OCSP: malformed request: %s", e)
            return self._error(x509_ocsp.RESPONSE_MALFORMED_REQUEST)
        if self._rejected:
            for cert_id in request.cert_ids:
                name = DIGEST_NAMES.get(cert_id.hash_algorithm)
                if name is not None and \
                        _normalize_digest(name) in self._rejected:
                    logger.info("OCSP: request uses the rejected digest "
                                "algorithm %s", name)
                    return self._error(
                        x509_ocsp.RESPONSE_MALFORMED_REQUEST)
        cache_key = None
        if self._cache is not None and request.nonce_extension is None:
            cache_key = hashlib.sha256(b''.join(
                cert_id.der for cert_id in request.cert_ids)).digest()
            cached = self._cache.get(cache_key)
            if cached is not None:
                return cached
        if not self._acquire_slot(conf.queue_timeout):
            logger.warning("OCSP: %d answers in progress for %d s, "
                           "tryLater", conf.max_concurrent,
                           conf.queue_timeout)
            return self._error(x509_ocsp.RESPONSE_TRY_LATER)
        try:
            response = self._answer(request)
        finally:
            self._slots.release()
        if cache_key is not None:
            self._cache.set(cache_key, response)
        return response

    def _acquire_slot(self, timeout):
        """Wait up to *timeout* seconds for one of ``[ocsp]
        max_concurrent`` answer slots (0: do not wait)."""
        if timeout > 0:
            return self._slots.acquire(timeout=timeout)
        return self._slots.acquire(blocking=False)

    # -- dispatch and status --------------------------------------------------

    def _now(self):
        return clock_mod.ensure_aware_utc(
            self.runtime.clock.now()).replace(microsecond=0)

    def _lookup(self, serial):
        """Record of *serial* or None; storage errors propagate.

        A serial no certificate can carry (outside 1..2**160-1: zero,
        negative or oversized CertID INTEGERs) has no record and is not
        looked up; the CertID is answered ``unknown`` like Dogtag does
        (oracle: serials -1, 0, 2**160 and a 200-octet INTEGER).
        """
        if not 0 < serial <= MAX_SERIAL:
            logger.debug("OCSP: CertID serial out of range, no record")
            return None
        try:
            return self.runtime.repositories.certs.get(serial)
        except errors.EntryNotFound:
            return None

    @staticmethod
    def _hash_name(hash_algorithm):
        name = algorithms.HASH_NAMES_BY_OID.get(hash_algorithm)
        if name not in _SUPPORTED_HASHES:
            return None
        return name

    def _dispatch(self, request, host, first_record):
        """Authority answering the request (``CAEngine.validate``).

        The certificate record of the first CertID's serial selects the
        authority whose subject equals the certificate's issuer when that
        authority's subject name hash (CertID hash algorithm) equals the
        CertID's ``issuerNameHash``; otherwise the host CA answers.
        """
        if first_record is None:
            return host
        first = request.cert_ids[0]
        hash_name = self._hash_name(first.hash_algorithm)
        if hash_name is None:
            return host
        issuer_der = codec.cert_name_ders(first_record.certificate)[0]
        candidate = self.runtime.authorities.find_by_subject(issuer_der)
        if candidate is None or candidate.is_host:
            return host
        subject = candidate.subject
        if not subject and candidate.certificate:
            subject = codec.cert_name_ders(candidate.certificate)[1]
        if not subject:
            return host
        if hashlib.new(hash_name, bytes(subject)).digest() == \
                first.issuer_name_hash:
            return candidate
        return host

    def _status(self, cert_id, record, ca_cert, ca_hashes, ca_issuer_name,
                now, next_update):
        """SingleResponseInfo of one CertID (``processRequest``)."""
        unknown = x509_ocsp.SingleResponseInfo(
            cert_id, x509_ocsp.STATUS_UNKNOWN, this_update=now,
            next_update=next_update)
        hash_name = self._hash_name(cert_id.hash_algorithm)
        if hash_name is None:
            return unknown
        hashes = ca_hashes.get(hash_name)
        if hashes is None:
            hashes = x509_ocsp.issuer_hashes(ca_cert, hash_name)
            ca_hashes[hash_name] = hashes
        if (cert_id.issuer_name_hash, cert_id.issuer_key_hash) != hashes:
            return unknown
        if record is None:
            try:
                record = self._lookup(cert_id.serial_number)
            except errors.StorageError as e:
                logger.error("OCSP: cannot read certificate 0x%x: %s",
                             cert_id.serial_number, e)
                return unknown
            except errors.CodecError as e:
                logger.error("OCSP: undecodable certificate record 0x%x: "
                             "%s", cert_id.serial_number, e)
                return unknown
        if record is None:
            return unknown
        if record.issuer_name != ca_issuer_name:
            # the serial belongs to a certificate of another issuer
            return unknown
        if record.status in _GOOD_STATUSES:
            return x509_ocsp.SingleResponseInfo(
                cert_id, x509_ocsp.STATUS_GOOD, this_update=now,
                next_update=next_update)
        if record.status in _REVOKED_STATUSES:
            when = record.revoked_on
            if when is None and record.revocation is not None:
                when = record.revocation.revocation_date
            if when is None:
                logger.error("OCSP: revoked certificate 0x%x has no "
                             "revocation date", record.serial)
                return unknown
            return x509_ocsp.SingleResponseInfo(
                cert_id, x509_ocsp.STATUS_REVOKED,
                revocation_time=clock_mod.ensure_aware_utc(when),
                this_update=now, next_update=next_update)
        return unknown

    def _signer(self, authority, host):
        """``(signer, signing certificate DER, certs for the response)``."""
        conf = self.runtime.config
        if authority is host:
            token = self.runtime.token
            cert = token.get_certificate(constants.OCSP_SIGNING_NICKNAME)
            requested = conf.ocsp.signing_algorithm or None
            nickname = constants.OCSP_SIGNING_NICKNAME
        else:
            cert = authority.certificate
            requested = None
            nickname = None
        if not cert:
            raise errors.TokenNotReady("OCSP signing certificate not "
                                       "available")
        cert = bytes(cert)
        public_key = crypto_x509.load_der_x509_certificate(cert).public_key()
        algorithm = algorithms.select_signing_algorithm(
            public_key, requested=requested,
            configured=conf.ca.signing_algorithm)
        if nickname is not None:
            signer = self.runtime.token.signer(nickname, algorithm.name)
        else:
            signer = authority.signer(algorithm.name)
        certs = [cert]
        for item in [authority.certificate] + list(authority.chain or ()):
            if item and bytes(item) not in certs:
                certs.append(bytes(item))
        if len(certs) > x509_ocsp.MAX_RESPONSE_CERTS:
            logger.warning("OCSP: chain of %d certificates truncated",
                           len(certs))
            certs = certs[:x509_ocsp.MAX_RESPONSE_CERTS]
        return signer, cert, certs

    def _answer(self, request):
        conf = self.runtime.config.ocsp
        now = self._now()
        next_update = None
        if conf.include_next_update and conf.next_update > 0:
            next_update = now + datetime.timedelta(seconds=conf.next_update)
        host = self.runtime.authorities.host_authority()
        first_record = self._lookup(request.cert_ids[0].serial_number)
        authority = self._dispatch(request, host, first_record)
        if not authority.enabled:
            raise errors.CAError("authority %s is disabled"
                                 % authority.authority_id)
        if not authority.ready or not authority.certificate:
            raise errors.TokenNotReady(
                "authority %s has no signing key and certificate"
                % authority.authority_id)
        ca_cert = bytes(authority.certificate)
        ca_issuer_name = codec.dn_string(codec.cert_name_ders(ca_cert)[1])
        ca_hashes = {}
        singles = []
        for index, cert_id in enumerate(request.cert_ids):
            record = first_record if index == 0 else None
            singles.append(self._status(cert_id, record, ca_cert, ca_hashes,
                                        ca_issuer_name, now, next_update))
        signer, signing_cert, certs = self._signer(authority, host)
        if conf.responder_id == 'by_name':
            responder_id = ('name', codec.cert_name_ders(signing_cert)[1])
        else:
            responder_id = ('key',
                            x509_ocsp.responder_key_hash(signing_cert))
        extensions = []
        if request.nonce_extension is not None:
            extensions.append(request.nonce_extension)
        return x509_ocsp.build_response(
            responder_id, now, singles, signer, certificates=certs,
            response_extensions=extensions)
