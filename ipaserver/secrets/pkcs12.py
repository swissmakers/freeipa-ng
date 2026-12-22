#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""PKCS#12 files that hold several keys under one password.

NSS ``pk12util`` exports one key (with its certificate chain) per file.
FreeIPA 4.x wrote multi-key files with Dogtag's Java ``PKCS12Export``:
``/root/cacert.p12``, ``/root/kracert.p12`` and the files of
``CustodiaInstance.get_ca_keys()``/``get_kra_keys()``. freeipa-ng builds
them by merging single-key ``pk12util`` exports that use the same
password:

* the bags are copied as ``pk12util`` wrote them, so private keys stay
  encrypted (PBES2) and are never decrypted in Python;
* certificate bags of unencrypted safes are de-duplicated, extra CA
  certificates can be added as unencrypted certificate bags;
* the password-integrity MAC (RFC 7292 appendix B, HMAC-SHA-256) is
  verified on every input and computed anew for the result.

The result loads with ``pk12util -i``, ``openssl pkcs12`` and
python-cryptography. NSS writes BER with indefinite lengths; the reader
converts it to definite lengths first (:func:`ber_to_der`).
"""

import hashlib
import hmac
import os
import tempfile

__all__ = ['PKCS12Error', 'ber_to_der', 'pkcs12_kdf', 'merge_pkcs12',
           'write_pkcs12_file', 'MAC_ITERATIONS']

OID_DATA = '1.2.840.113549.1.7.1'
OID_ENCRYPTED_DATA = '1.2.840.113549.1.7.6'
OID_CERT_BAG = '1.2.840.113549.1.12.10.1.3'
OID_X509_CERTIFICATE = '1.2.840.113549.1.9.22.1'
OID_FRIENDLY_NAME = '1.2.840.113549.1.9.20'
OID_SHA256 = '2.16.840.1.101.3.4.2.1'

#: digest OIDs accepted in the MAC of an input file
MAC_DIGESTS = {
    '1.3.14.3.2.26': 'sha1',
    '2.16.840.1.101.3.4.2.4': 'sha224',
    OID_SHA256: 'sha256',
    '2.16.840.1.101.3.4.2.2': 'sha384',
    '2.16.840.1.101.3.4.2.3': 'sha512',
}

#: MAC iterations of the result (the NSS ``pk12util`` default)
MAC_ITERATIONS = 600000
MAC_SALT_LENGTH = 16
#: bounds for untrusted input
MAX_PKCS12_SIZE = 8 * 1024 * 1024
MAX_MAC_ITERATIONS = 10000000
MAX_DEPTH = 32
MAX_PASSWORD_LENGTH = 1024

TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_BMP_STRING = 0x1e
TAG_SEQUENCE = 0x30
TAG_SET = 0x31
TAG_CONSTRUCTED_OCTET_STRING = 0x24
TAG_CONTEXT_0 = 0xa0


class PKCS12Error(ValueError):
    """Malformed PKCS#12 data, wrong password or unsupported algorithm."""


# ---------------------------------------------------------------------------
# DER/BER primitives
# ---------------------------------------------------------------------------

def _header(buf, pos, end):
    """``(identifier octets, length or None (indefinite), content start)``"""
    if pos >= end:
        raise PKCS12Error("truncated ASN.1 data")
    start = pos
    pos += 1
    if buf[start] & 0x1f == 0x1f:
        while True:
            if pos >= end:
                raise PKCS12Error("truncated ASN.1 tag")
            octet = buf[pos]
            pos += 1
            if not octet & 0x80:
                break
            if pos - start > 6:
                raise PKCS12Error("ASN.1 tag too long")
    identifier = bytes(buf[start:pos])
    if pos >= end:
        raise PKCS12Error("truncated ASN.1 length")
    first = buf[pos]
    pos += 1
    if first == 0x80:
        if not identifier[0] & 0x20:
            raise PKCS12Error("indefinite length of a primitive value")
        return identifier, None, pos
    if first & 0x80:
        count = first & 0x7f
        if count == 0 or count > 4 or pos + count > end:
            raise PKCS12Error("invalid ASN.1 length")
        length = int.from_bytes(buf[pos:pos + count], 'big')
        pos += count
    else:
        length = first
    if pos + length > end:
        raise PKCS12Error("ASN.1 value exceeds its container")
    return identifier, length, pos


def _length(length):
    if length < 0x80:
        return bytes([length])
    data = length.to_bytes((length.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(data)]) + data


def _encode(identifier, content):
    if isinstance(identifier, int):
        identifier = bytes([identifier])
    return identifier + _length(len(content)) + content


def _normalize(buf, pos, end, depth):
    if depth > MAX_DEPTH:
        raise PKCS12Error("ASN.1 nesting too deep")
    identifier, length, pos = _header(buf, pos, end)
    if not identifier[0] & 0x20:
        return _encode(identifier, bytes(buf[pos:pos + length])), \
            pos + length
    children = []
    if length is None:
        while True:
            if pos + 2 > end:
                raise PKCS12Error("missing end-of-contents octets")
            if buf[pos] == 0 and buf[pos + 1] == 0:
                pos += 2
                break
            child, pos = _normalize(buf, pos, end, depth + 1)
            children.append(child)
    else:
        stop = pos + length
        while pos < stop:
            child, pos = _normalize(buf, pos, stop, depth + 1)
            children.append(child)
    if identifier == bytes([TAG_CONSTRUCTED_OCTET_STRING]):
        # BER segmented OCTET STRING -> one primitive OCTET STRING
        content = b''
        for child in children:
            tag, value = _parse(child)
            if tag != TAG_OCTET_STRING:
                raise PKCS12Error("invalid segment of an OCTET STRING")
            content += value
        return _encode(TAG_OCTET_STRING, content), pos
    return _encode(identifier, b''.join(children)), pos


def ber_to_der(data):
    """Return *data* with definite lengths and primitive OCTET STRINGs.

    Primitive contents (including OCTET STRING contents) are copied
    unchanged; SET OF elements keep their order.

    :raises PKCS12Error: malformed or trailing data
    """
    data = bytes(data)
    result, pos = _normalize(data, 0, len(data), 0)
    if pos != len(data):
        raise PKCS12Error("trailing data after the ASN.1 value")
    return result


def _parse(der):
    """``(tag, content)`` of a single definite-length TLV."""
    identifier, length, pos = _header(der, 0, len(der))
    if length is None or pos + length != len(der):
        raise PKCS12Error("invalid ASN.1 value")
    if len(identifier) != 1:
        raise PKCS12Error("unexpected multi-octet ASN.1 tag")
    return identifier[0], der[pos:pos + length]


def _items(content):
    """``[(tag, content, raw TLV)]`` of the elements of a constructed
    definite-length value."""
    result = []
    pos = 0
    while pos < len(content):
        identifier, length, start = _header(content, pos, len(content))
        if length is None:
            raise PKCS12Error("indefinite length after normalization")
        raw = content[pos:start + length]
        result.append((identifier[0], content[start:start + length], raw))
        pos = start + length
    return result


def _expect(item, tag, what):
    if item[0] != tag:
        raise PKCS12Error("%s: unexpected ASN.1 tag 0x%02x" % (what, item[0]))
    return item[1]


def _oid_decode(content):
    if not content or content[-1] & 0x80:
        raise PKCS12Error("invalid OBJECT IDENTIFIER")
    arcs = []
    value = 0
    for octet in content:
        value = (value << 7) | (octet & 0x7f)
        if not octet & 0x80:
            arcs.append(value)
            value = 0
    first = min(arcs[0] // 40, 2)
    return '.'.join(str(a) for a in [first, arcs[0] - 40 * first] + arcs[1:])


def _oid_encode(dotted):
    arcs = [int(a) for a in dotted.split('.')]
    values = [40 * arcs[0] + arcs[1]] + arcs[2:]
    out = bytearray()
    for value in values:
        chunk = [value & 0x7f]
        value >>= 7
        while value:
            chunk.append(0x80 | (value & 0x7f))
            value >>= 7
        out.extend(reversed(chunk))
    return _encode(TAG_OID, bytes(out))


def _integer(value):
    return _encode(TAG_INTEGER,
                   value.to_bytes(value.bit_length() // 8 + 1, 'big'))


def _sequence(*parts):
    return _encode(TAG_SEQUENCE, b''.join(parts))


def _explicit0(inner):
    return _encode(TAG_CONTEXT_0, inner)


# ---------------------------------------------------------------------------
# Password integrity (RFC 7292 appendix B)
# ---------------------------------------------------------------------------

def _bmp_password(password):
    if not isinstance(password, str) or len(password) > MAX_PASSWORD_LENGTH:
        raise PKCS12Error("invalid PKCS#12 password")
    return password.encode('utf-16-be') + b'\x00\x00'


def pkcs12_kdf(password, salt, key_id, iterations, length,
               hash_name='sha256'):
    """RFC 7292 appendix B.2 key derivation (``key_id`` 3: MAC key)."""
    if not 1 <= iterations <= MAX_MAC_ITERATIONS:
        raise PKCS12Error("invalid PKCS#12 iteration count")
    if hash_name not in MAC_DIGESTS.values():
        raise PKCS12Error("unsupported PKCS#12 digest %s" % hash_name)
    new_hash = getattr(hashlib, hash_name)
    v = new_hash().block_size
    pw = _bmp_password(password)

    def fill(data):
        if not data:
            return b''
        size = v * ((len(data) + v - 1) // v)
        return (data * (size // len(data) + 1))[:size]

    d = bytes([key_id]) * v
    i = bytearray(fill(bytes(salt)) + fill(pw))
    out = b''
    while len(out) < length:
        a = new_hash(d + bytes(i)).digest()
        for _round in range(iterations - 1):
            a = new_hash(a).digest()
        out += a
        b = int.from_bytes(fill(a)[:v], 'big')
        modulus = 1 << (8 * v)
        for j in range(0, len(i), v):
            block = (int.from_bytes(i[j:j + v], 'big') + b + 1) % modulus
            i[j:j + v] = block.to_bytes(v, 'big')
    return out[:length]


def _mac(password, salt, iterations, hash_name, data):
    size = getattr(hashlib, hash_name)().digest_size
    key = pkcs12_kdf(password, salt, 3, iterations, size, hash_name)
    return hmac.new(key, data, hash_name).digest()


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------

def _content_info(raw, what):
    """``(content type OID, explicit [0] content TLV)``"""
    items = _items(_expect(_parse(raw), TAG_SEQUENCE, what))
    if len(items) != 2:
        raise PKCS12Error("%s: invalid ContentInfo" % what)
    oid = _oid_decode(_expect(items[0], TAG_OID, what))
    inner = _items(_expect(items[1], TAG_CONTEXT_0, what))
    if len(inner) != 1:
        raise PKCS12Error("%s: invalid ContentInfo content" % what)
    return oid, inner[0]


def _authenticated_safe(data, password):
    """MAC-verified ContentInfo TLVs of one PFX."""
    if not isinstance(data, (bytes, bytearray)) or not data or \
            len(data) > MAX_PKCS12_SIZE:
        raise PKCS12Error("invalid PKCS#12 size")
    pfx = _items(_expect(_parse(ber_to_der(data)), TAG_SEQUENCE, 'PFX'))
    if len(pfx) != 3:
        raise PKCS12Error("PFX without password integrity (MAC)")
    version = _expect(pfx[0], TAG_INTEGER, 'PFX version')
    if version != b'\x03':
        raise PKCS12Error("unsupported PFX version")
    oid, content = _content_info(pfx[1][2], 'authSafe')
    if oid != OID_DATA:
        raise PKCS12Error("authSafe must be data (password integrity)")
    asafe = _expect(content, TAG_OCTET_STRING, 'authSafe')
    mac_data = _items(_expect(pfx[2], TAG_SEQUENCE, 'MacData'))
    if len(mac_data) not in (2, 3):
        raise PKCS12Error("invalid MacData")
    digest_info = _items(_expect(mac_data[0], TAG_SEQUENCE, 'DigestInfo'))
    if len(digest_info) != 2:
        raise PKCS12Error("invalid DigestInfo")
    algorithm = _items(_expect(digest_info[0], TAG_SEQUENCE, 'MAC alg'))
    if not algorithm:
        raise PKCS12Error("invalid MAC algorithm")
    digest_oid = _oid_decode(_expect(algorithm[0], TAG_OID, 'MAC alg'))
    hash_name = MAC_DIGESTS.get(digest_oid)
    if hash_name is None:
        raise PKCS12Error("unsupported MAC digest %s" % digest_oid)
    digest = _expect(digest_info[1], TAG_OCTET_STRING, 'MAC')
    salt = _expect(mac_data[1], TAG_OCTET_STRING, 'MAC salt')
    iterations = 1
    if len(mac_data) == 3:
        iterations = int.from_bytes(
            _expect(mac_data[2], TAG_INTEGER, 'MAC iterations'), 'big')
    if not hmac.compare_digest(
            _mac(password, salt, iterations, hash_name, asafe), digest):
        raise PKCS12Error("PKCS#12 MAC verification failed (wrong "
                          "password or corrupted file)")
    safes = _items(_expect(_parse(ber_to_der(asafe)), TAG_SEQUENCE,
                           'AuthenticatedSafe'))
    return [raw for _tag, _content, raw in safes]


def _certificate_of_bag(bag_value):
    items = _items(_expect(_parse(bag_value), TAG_SEQUENCE, 'CertBag'))
    if len(items) != 2:
        raise PKCS12Error("invalid CertBag")
    if _oid_decode(_expect(items[0], TAG_OID, 'CertBag')) != \
            OID_X509_CERTIFICATE:
        return None
    inner = _items(_expect(items[1], TAG_CONTEXT_0, 'CertBag'))
    if len(inner) != 1:
        raise PKCS12Error("invalid CertBag value")
    return _expect(inner[0], TAG_OCTET_STRING, 'CertBag value')


def _safe_bags(raw):
    """SafeBag TLVs of a ``data`` ContentInfo, or None for an encrypted
    one (kept as it is)."""
    oid, content = _content_info(raw, 'SafeContents')
    if oid == OID_ENCRYPTED_DATA:
        return None
    if oid != OID_DATA:
        raise PKCS12Error("unsupported SafeContents type %s" % oid)
    sc_ber = _expect(content, TAG_OCTET_STRING, 'SafeContents')
    bags = _items(_expect(_parse(ber_to_der(sc_ber)), TAG_SEQUENCE,
                          'SafeContents'))
    result = []
    for tag, bag, raw_bag in bags:
        if tag != TAG_SEQUENCE:
            raise PKCS12Error("invalid SafeBag")
        items = _items(bag)
        if len(items) not in (2, 3):
            raise PKCS12Error("invalid SafeBag")
        bag_id = _oid_decode(_expect(items[0], TAG_OID, 'SafeBag'))
        value = _items(_expect(items[1], TAG_CONTEXT_0, 'SafeBag'))
        if len(value) != 1:
            raise PKCS12Error("invalid SafeBag value")
        cert = None
        if bag_id == OID_CERT_BAG:
            cert = _certificate_of_bag(value[0][2])
        result.append((raw_bag, cert))
    return result


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------

def _cert_bag(cert_der, friendly_name=None):
    cert_bag = _sequence(_oid_encode(OID_X509_CERTIFICATE),
                         _explicit0(_encode(TAG_OCTET_STRING,
                                            bytes(cert_der))))
    parts = [_oid_encode(OID_CERT_BAG), _explicit0(cert_bag)]
    if friendly_name:
        name = _encode(TAG_BMP_STRING, friendly_name.encode('utf-16-be'))
        attribute = _sequence(_oid_encode(OID_FRIENDLY_NAME),
                              _encode(TAG_SET, name))
        parts.append(_encode(TAG_SET, attribute))
    return _sequence(*parts)


def _data_content_info(content):
    return _sequence(_oid_encode(OID_DATA),
                     _explicit0(_encode(TAG_OCTET_STRING, content)))


def merge_pkcs12(blobs, password, extra_certs=(), salt=None,
                 iterations=None):
    """Merge PKCS#12 files protected by *password* into one.

    :param blobs: PKCS#12 data (bytes) of each input, in output order
    :param password: password of every input and of the result
    :param extra_certs: ``(friendly name or None, DER)`` certificates to
        add (skipped when an unencrypted bag already holds them)
    :param iterations: MAC iterations (default :data:`MAC_ITERATIONS`)
    :returns: DER PKCS#12 data
    :raises PKCS12Error: malformed input, wrong password
    """
    if not blobs:
        raise PKCS12Error("nothing to merge")
    plain_bags = []
    certificates = set()
    encrypted = []
    for blob in blobs:
        for raw in _authenticated_safe(blob, password):
            bags = _safe_bags(raw)
            if bags is None:
                encrypted.append(raw)
                continue
            for raw_bag, cert in bags:
                if cert is not None:
                    if cert in certificates:
                        continue
                    certificates.add(cert)
                plain_bags.append(raw_bag)
    extra_bags = []
    for friendly_name, cert_der in extra_certs:
        cert_der = bytes(cert_der)
        if cert_der in certificates:
            continue
        certificates.add(cert_der)
        extra_bags.append(_cert_bag(cert_der, friendly_name))
    # inputs first: an importer keeps the first nickname of a certificate
    safes = []
    if plain_bags:
        safes.append(_data_content_info(_sequence(*plain_bags)))
    safes.extend(encrypted)
    if extra_bags:
        safes.append(_data_content_info(_sequence(*extra_bags)))
    asafe = _sequence(*safes)
    if salt is None:
        salt = os.urandom(MAC_SALT_LENGTH)
    if iterations is None:
        iterations = MAC_ITERATIONS
    mac = _mac(password, salt, iterations, 'sha256', asafe)
    mac_data = _sequence(
        _sequence(_sequence(_oid_encode(OID_SHA256), _encode(TAG_NULL, b'')),
                  _encode(TAG_OCTET_STRING, mac)),
        _encode(TAG_OCTET_STRING, bytes(salt)),
        _integer(iterations))
    return _sequence(_integer(3), _data_content_info(asafe), mac_data)


def write_pkcs12_file(path, data, mode=0o600):
    """Write *data* atomically to *path* with *mode* (root-only by
    default); an existing file is replaced."""
    # Keep the image's backup links intact, including on a read-only root.
    path = os.fspath(path)
    if path in ('/root/cacert.p12', '/root/kracert.p12'):
        if os.path.islink(path) and os.readlink(path) == '/data' + path:
            path = '/data' + path
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix='.p12-', dir=directory)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb') as f:
            fd = None
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        tmp = None
    finally:
        if fd is not None:
            os.close(fd)
        if tmp is not None:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
