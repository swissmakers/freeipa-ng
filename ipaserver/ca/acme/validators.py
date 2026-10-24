#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ACME challenge validators with SSRF protection.

http-01 and dns-01 (Dogtag ``HTTP01Validator``/``DNS01Validator``,
``base/acme/src/main/java/org/dogtagpki/acme/validator``) with the
hardening of ``doc/ng/ca-design.md`` 10.6 and 17.3:

* http-01 resolves the identifier once per hop, vets **every** address
  against ``[acme] validation_deny_networks``/``validation_allow_networks``
  (IPv4-mapped IPv6 normalised) and against this server's own addresses,
  and connects to the vetted address itself; no library ever sees a host
  name, so DNS rebinding cannot redirect the connection;
* port 80, at most ``http01_max_redirects`` redirects, each hop re-parsed,
  re-resolved and re-vetted; only ``http``/``https`` on
  ``http01_redirect_ports``; no proxies; no TLS verification on https
  redirects (RFC 8555 8.3);
* one deadline (``http01_timeout``) for the whole exchange, at most
  ``http01_max_body`` body octets, bounded header block; the response body
  is never echoed into the problem document;
* dns-01 queries ``_acme-challenge.<name>`` TXT through dnspython against
  ``[acme] dns01_nameservers`` (or the system resolver) and accepts any of
  at most ``dns01_max_records`` records (RFC 8555 8.4; Dogtag compares only
  the first one).

Validators never raise: failures are returned as
:class:`ValidationResult` carrying an ACME problem. Owner: W1-acme.
"""

import base64
import collections
import errno
import hashlib
import hmac
import ipaddress
import logging
import re
import socket
import ssl
import threading
import time
import urllib.parse

import dns.exception
import dns.name
import dns.resolver

from ipaserver.ca import config as config_mod
from ipaserver.ca import constants
from ipaserver.ca import errors

logger = logging.getLogger(__name__)

HTTP01_PATH_PREFIX = '/.well-known/acme-challenge/'
DNS01_RECORD_PREFIX = '_acme-challenge.'
REDIRECT_STATUSES = frozenset((301, 302, 303, 307, 308))
USER_AGENT = 'ipa-ca-acme-validator/1.0'
#: bounds of the response header block
MAX_HEADER_BYTES = 16384
MAX_HEADER_FIELDS = 100
#: addresses vetted per hop / connection attempts per hop
MAX_ADDRESSES = 64
MAX_CONNECT_ATTEMPTS = 4
#: cache lifetime of this server's own addresses (seconds)
SERVER_ADDRESS_TTL = 300
SERVER_ADDRESS_RETRY = 30
SERVER_LOOKUP_TIMEOUT = 2.0

_RECV_SIZE = 4096
_MAX_CHUNK_LINE = 1024
_MAX_INFORMATIONAL = 5
_MAX_LOCATION = 2048
_MAX_KEY_AUTHORIZATION = 512
_MAX_DNS_NAME = 253

_TOKEN_RE = re.compile(r'\A[A-Za-z0-9_-]{22,128}\Z')
_LDH_LABEL_RE = re.compile(
    r'\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z')
_STATUS_LINE_RE = re.compile(r'\AHTTP/1\.[01] ([1-5][0-9][0-9])(?: .*)?\Z')
_FIELD_NAME_RE = re.compile(r"\A[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_CONTENT_LENGTH_RE = re.compile(r'\A[0-9]{1,18}\Z')
_CHUNK_SIZE_RE = re.compile(rb'\A[0-9A-Fa-f]{1,8}\Z')
#: never assigned (RFC 5737 / RFC 3849); used to detect non-local binds
_BIND_PROBES = {4: '192.0.2.1', 6: '2001:db8::1'}


class ValidationResult:
    """Outcome of a validation (``error`` is an ACMEProblem or None)."""

    __slots__ = ('valid', 'error')

    def __init__(self, valid, error=None):
        if error is not None and not isinstance(error, errors.ACMEProblem):
            raise errors.CAValueError("error must be an ACMEProblem")
        self.valid = bool(valid)
        self.error = error

    def __repr__(self):
        if self.valid:
            return 'ValidationResult(valid)'
        return 'ValidationResult(invalid, %s)' % (
            self.error.problem_type if self.error is not None else None)


class HTTPProtocolError(Exception):
    """The validation target sent an unusable HTTP response."""


class ResponseTooLarge(HTTPProtocolError):
    """The response body exceeds ``[acme] http01_max_body``."""


class _Failure(Exception):
    """Internal: carries the ACME problem of a failed validation."""

    def __init__(self, problem):
        super().__init__(problem.detail)
        self.problem = problem


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _acme_section(config):
    if isinstance(config, config_mod.CAConfig):
        return config.acme
    if isinstance(config, config_mod.Section) and config.name == 'acme':
        return config
    raise errors.CAValueError("expected a CAConfig, got %s"
                              % type(config).__name__)


def _clip(text, limit=128):
    text = str(text)
    text = ''.join(c if c.isprintable() else '?' for c in text)
    if len(text) > limit:
        return text[:limit - 3] + '...'
    return text


def _normalize_address(address):
    """Return an ``ipaddress`` object; IPv4-mapped IPv6 becomes IPv4.

    :raises ValueError: not an address, or an IPv6 address with a zone
    """
    if not isinstance(address, (ipaddress.IPv4Address,
                                ipaddress.IPv6Address)):
        address = ipaddress.ip_address(str(address).strip())
    if address.version == 6:
        if address.scope_id:
            raise ValueError("scoped IPv6 addresses are not allowed")
        if address.ipv4_mapped is not None:
            return address.ipv4_mapped
    return address


def _network(value):
    if isinstance(value, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return value
    return ipaddress.ip_network(str(value), strict=False)


def _check_dns_name(name):
    """Return the lower-case DNS name or raise ValueError."""
    if not isinstance(name, str) or not name or not name.isascii():
        raise ValueError("invalid DNS name")
    name = name.lower()
    if len(name) > _MAX_DNS_NAME:
        raise ValueError("DNS name too long")
    for label in name.split('.'):
        if not _LDH_LABEL_RE.match(label):
            raise ValueError("invalid DNS label")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    raise ValueError("IP address literal is not a DNS name")


def _check_identifier(identifier):
    """Validate the authorization identifier handed to a validator."""
    if isinstance(identifier, str) and identifier.startswith('*.'):
        raise _Failure(errors.RejectedIdentifier(
            "Wildcard identifiers cannot be validated directly"))
    try:
        return _check_dns_name(identifier)
    except ValueError:
        raise _Failure(errors.RejectedIdentifier(
            "Invalid dns identifier: %s" % _clip(identifier, 64)))


def _check_key_authorization(value):
    if not isinstance(value, str) or not value or not value.isascii() or \
            len(value) > _MAX_KEY_AUTHORIZATION or not value.isprintable():
        raise _Failure(errors.ServerInternal("Invalid key authorization"))
    return value.encode('ascii')


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=')


def _java_trim(data):
    """``String.trim()``: drop octets <= 0x20 at both ends (Dogtag
    ``HTTP01Validator.getResponse``)."""
    start, end = 0, len(data)
    while start < end and data[start] <= 0x20:
        start += 1
    while end > start and data[end - 1] <= 0x20:
        end -= 1
    return bytes(data[start:end])


def _can_bind(address):
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM)
    except OSError:
        return False
    try:
        if family == socket.AF_INET6:
            sock.bind((str(address), 0, 0, 0))
        else:
            sock.bind((str(address), 0))
    except OSError as e:
        if e.errno == errno.EADDRNOTAVAIL:
            return False
        logger.debug("bind test of %s failed (%s), treating it as local",
                     address, e)
        return True
    finally:
        sock.close()
    return True


def is_local_address(address):
    """True if *address* is assigned to this host (network namespace).

    Uses a bind test; when non-local binds are enabled
    (``net.ipv4.ip_nonlocal_bind``) the test is unreliable and the
    function answers False (the configured server names still apply).
    """
    address = _normalize_address(address)
    probe = ipaddress.ip_address(_BIND_PROBES[address.version])
    if _can_bind(probe):
        return False
    return _can_bind(address)


# ---------------------------------------------------------------------------
# Address policy
# ---------------------------------------------------------------------------

class AddressPolicy:
    """Allow/deny decision for resolved validation targets.

    An address in *allow_networks* is always allowed; otherwise it is
    refused when it is in *deny_networks* or, with *deny_local*, when it
    belongs to this server (assigned locally, listed in
    *local_addresses*, or passed per call). IPv4-mapped IPv6 addresses
    are checked as IPv4; scoped IPv6 addresses are refused.
    """

    def __init__(self, deny_networks, allow_networks, deny_local=False,
                 local_addresses=()):
        self.deny_networks = tuple(_network(n) for n in deny_networks)
        self.allow_networks = tuple(_network(n) for n in allow_networks)
        self.deny_local = bool(deny_local)
        self.local_addresses = frozenset(
            _normalize_address(a) for a in local_addresses)

    @classmethod
    def from_config(cls, config):
        """Build from ``[acme] validation_*_networks``.

        With ``validation_deny_self`` (default false, Dogtag parity) this
        server's own addresses are refused as well unless allow-listed.
        """
        section = _acme_section(config)
        deny_self = section.get('validation_deny_self', False)
        return cls(section.validation_deny_networks,
                   section.validation_allow_networks,
                   deny_local=config_mod.parse_bool(deny_self))

    def is_explicitly_allowed(self, address):
        """True if *address* is in the allow list."""
        try:
            address = _normalize_address(address)
        except ValueError:
            return False
        return any(address in n for n in self.allow_networks)

    def is_allowed(self, address, local_addresses=()):
        """True if *address* (str or ip_address) may be contacted.

        :param local_addresses: further addresses of this server (e.g.
            resolved from its host names)
        """
        try:
            address = _normalize_address(address)
        except ValueError:
            return False
        if any(address in n for n in self.allow_networks):
            return True
        if any(address in n for n in self.deny_networks):
            return False
        if self.deny_local:
            if address in self.local_addresses or \
                    address in local_addresses or \
                    is_local_address(address):
                return False
        return True


# ---------------------------------------------------------------------------
# Default connector (no name resolution, bounded, deadline driven)
# ---------------------------------------------------------------------------

def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise socket.timeout('timed out')
    return remaining


class _Reader:
    """Buffered reader on a socket with an absolute deadline."""

    def __init__(self, sock, deadline):
        self.sock = sock
        self.deadline = deadline
        self.buffer = bytearray()
        self.eof = False

    def _fill(self):
        if self.eof:
            return False
        self.sock.settimeout(_remaining(self.deadline))
        try:
            data = self.sock.recv(_RECV_SIZE)
        except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
            data = b''
        if not data:
            self.eof = True
            return False
        self.buffer += data
        return True

    def _take(self, size, skip=0):
        data = bytes(self.buffer[:size])
        del self.buffer[:size + skip]
        return data

    def read_head(self, limit):
        """Return the header block (without the empty line)."""
        while True:
            crlf = self.buffer.find(b'\r\n\r\n')
            lf = self.buffer.find(b'\n\n')
            if crlf >= 0 and (lf < 0 or crlf < lf):
                return self._take(crlf, 4)
            if lf >= 0:
                return self._take(lf, 2)
            if len(self.buffer) > limit:
                raise HTTPProtocolError("response header too large")
            if not self._fill():
                raise HTTPProtocolError("connection closed before the "
                                        "response header")

    def read_line(self, limit, eof_ok=False):
        """Return one line without its line end (None at EOF if
        *eof_ok* and nothing is buffered)."""
        while True:
            index = self.buffer.find(b'\n')
            if index >= 0:
                line = self._take(index, 1)
                return line[:-1] if line.endswith(b'\r') else line
            if len(self.buffer) > limit:
                raise HTTPProtocolError("response line too long")
            if not self._fill():
                if eof_ok and not self.buffer:
                    return None
                raise HTTPProtocolError("connection closed in the "
                                        "response body")

    def read_exact(self, size):
        """Return exactly *size* octets."""
        while len(self.buffer) < size:
            if not self._fill():
                raise HTTPProtocolError("response body truncated")
        return self._take(size)

    def read_to_eof(self, limit):
        """Return everything up to EOF (at most *limit* octets)."""
        while self._fill():
            if len(self.buffer) > limit:
                raise ResponseTooLarge("response body too large")
        if len(self.buffer) > limit:
            raise ResponseTooLarge("response body too large")
        return self._take(len(self.buffer))


def _parse_head(head):
    lines = head.decode('latin-1').replace('\r\n', '\n').split('\n')
    match = _STATUS_LINE_RE.match(lines[0])
    if not match:
        raise HTTPProtocolError("invalid HTTP status line")
    headers = []
    for line in lines[1:]:
        if not line:
            continue
        if line[0] in ' \t':
            raise HTTPProtocolError("obsolete header line folding")
        name, sep, value = line.partition(':')
        if not sep or not _FIELD_NAME_RE.match(name):
            raise HTTPProtocolError("invalid header field")
        headers.append((name.lower(), value.strip(' \t')))
        if len(headers) > MAX_HEADER_FIELDS:
            raise HTTPProtocolError("too many header fields")
    return int(match.group(1)), headers


def _read_chunked(reader, max_body):
    body = bytearray()
    while True:
        line = reader.read_line(_MAX_CHUNK_LINE)
        size_text = line.split(b';', 1)[0].strip()
        if not _CHUNK_SIZE_RE.match(size_text):
            raise HTTPProtocolError("invalid chunk size")
        size = int(size_text, 16)
        if size == 0:
            break
        if len(body) + size > max_body:
            raise ResponseTooLarge("response body too large")
        body += reader.read_exact(size)
        if reader.read_line(2) != b'':
            raise HTTPProtocolError("invalid chunk terminator")
    for _i in range(MAX_HEADER_FIELDS + 1):
        line = reader.read_line(MAX_HEADER_BYTES, eof_ok=True)
        if not line:
            return bytes(body)
    raise HTTPProtocolError("too many trailer fields")


def _read_body(reader, headers, max_body):
    codings = [c.strip().lower()
               for name, value in headers if name == 'transfer-encoding'
               for c in value.split(',') if c.strip()]
    if codings:
        if codings != ['chunked']:
            raise HTTPProtocolError("unsupported transfer coding")
        return _read_chunked(reader, max_body)
    lengths = {v.strip()
               for name, value in headers if name == 'content-length'
               for v in value.split(',')}
    if lengths:
        if len(lengths) != 1:
            raise HTTPProtocolError("conflicting Content-Length")
        text = lengths.pop()
        if not _CONTENT_LENGTH_RE.match(text):
            raise HTTPProtocolError("invalid Content-Length")
        length = int(text)
        if length > max_body:
            raise ResponseTooLarge("response body too large")
        return reader.read_exact(length)
    return reader.read_to_eof(max_body)


def _read_response(reader, max_body):
    for _i in range(_MAX_INFORMATIONAL + 1):
        status, headers = _parse_head(reader.read_head(MAX_HEADER_BYTES))
        if status >= 200:
            break
        if status == 101:
            raise HTTPProtocolError("unexpected protocol switch")
    else:
        raise HTTPProtocolError("too many informational responses")
    if status != 200:
        # redirects and failures: the body is not needed
        return status, headers, b''
    return status, headers, _read_body(reader, headers, max_body)


def _is_ip_literal(host):
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _check_request_text(value, what):
    if not isinstance(value, str) or not value or not value.isascii() or \
            any(c <= ' ' or c == '\x7f' for c in value):
        raise errors.CAValueError("invalid %s for the validation request"
                                  % what)
    return value


def _build_request(host, port, path, tls):
    host_header = '[%s]' % host if ':' in host else host
    if port != (constants.HTTPS_PORT if tls else constants.HTTP_PORT):
        host_header += ':%d' % port
    lines = ('GET %s HTTP/1.1' % path,
             'Host: %s' % host_header,
             'User-Agent: %s' % USER_AGENT,
             'Accept: */*',
             'Accept-Encoding: identity',
             'Connection: close',
             '', '')
    return '\r\n'.join(lines).encode('ascii')


def _insecure_tls_context():
    """TLS for redirects to https: no verification (RFC 8555 8.3)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.set_alpn_protocols(['http/1.1'])
    except NotImplementedError:
        pass
    return context


def fetch(address, port, host, path, tls, timeout, max_body):
    """Default http-01 connector: GET *path* from *address*:*port*.

    The socket is opened to the vetted IP *address* itself (no name
    resolution, no proxy); *host* only fills the ``Host`` header and the
    TLS SNI. Every step runs against one deadline of *timeout* seconds.

    :param address: ``ipaddress.IPv4Address``/``IPv6Address``
    :returns: ``(status, [(lower-case name, value)], body)``; the body is
        read only for status 200
    :raises OSError: connection, TLS or timeout failures
    :raises HTTPProtocolError: unusable response
    :raises ResponseTooLarge: body larger than *max_body*
    """
    if not isinstance(address, (ipaddress.IPv4Address,
                                ipaddress.IPv6Address)):
        raise errors.CAValueError("fetch() requires an IP address object")
    if isinstance(port, bool) or not isinstance(port, int) or \
            not 1 <= port <= 65535:
        raise errors.CAValueError("invalid port %r" % (port,))
    host = _check_request_text(host, 'host')
    path = _check_request_text(path, 'path')
    if not path.startswith('/'):
        raise errors.CAValueError("invalid path for the validation request")
    if not isinstance(max_body, int) or max_body < 0:
        raise errors.CAValueError("invalid max_body %r" % (max_body,))
    deadline = time.monotonic() + float(timeout)
    if address.version == 6:
        family, sockaddr = socket.AF_INET6, (str(address), port, 0, 0)
    else:
        family, sockaddr = socket.AF_INET, (str(address), port)
    raw = socket.socket(family, socket.SOCK_STREAM)
    conn = raw
    try:
        raw.settimeout(_remaining(deadline))
        raw.connect(sockaddr)
        if tls:
            conn = _insecure_tls_context().wrap_socket(
                raw, server_hostname=None if _is_ip_literal(host) else host,
                do_handshake_on_connect=False)
            conn.settimeout(_remaining(deadline))
            conn.do_handshake()
        conn.settimeout(_remaining(deadline))
        conn.sendall(_build_request(host, port, path, tls))
        return _read_response(_Reader(conn, deadline), max_body)
    finally:
        conn.close()
        if conn is not raw:
            raw.close()


# ---------------------------------------------------------------------------
# Name resolution
# ---------------------------------------------------------------------------

class _ResolveError(Exception):
    """A DNS lookup failed (message is safe for the problem detail)."""


def _system_resolver():
    try:
        return dns.resolver.Resolver(configure=True)
    except dns.exception.DNSException:
        raise _ResolveError("no DNS resolver is configured")
    except OSError:
        raise _ResolveError("no DNS resolver is configured")


def _lookup_dnspython(resolver, name, deadline):
    qname = dns.name.from_text(name)
    found = []
    failures = []
    nxdomain = 0
    for rdtype in ('A', 'AAAA'):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _ResolveError("DNS lookup of %s timed out" % name)
        try:
            answer = resolver.resolve(qname, rdtype, search=False,
                                      raise_on_no_answer=False,
                                      lifetime=remaining)
        except dns.resolver.NXDOMAIN:
            nxdomain += 1
            continue
        except dns.exception.Timeout:
            failures.append('timeout')
            continue
        except dns.exception.DNSException as e:
            failures.append(type(e).__name__)
            continue
        rrset = getattr(answer, 'rrset', None)
        if rrset is None:
            continue
        for rdata in rrset:
            found.append(rdata.address)
            if len(found) > MAX_ADDRESSES:
                break
    if found:
        return found
    if nxdomain == 2:
        raise _ResolveError("DNS name %s does not exist" % name)
    if failures:
        raise _ResolveError("DNS lookup of %s failed (%s)"
                            % (name, ', '.join(failures)))
    raise _ResolveError("No A or AAAA records found for %s" % name)


_Target = collections.namedtuple('_Target',
                                 'scheme host port path address')


def _target_url(target):
    host = '[%s]' % target.host if ':' in target.host else target.host
    default = constants.HTTPS_PORT if target.scheme == 'https' \
        else constants.HTTP_PORT
    port = '' if target.port == default else ':%d' % target.port
    return '%s://%s%s%s' % (target.scheme, host, port, target.path)


def _server_names(config):
    """Names of this server for ``validation_deny_self``: ``[global]
    host`` only. ``<ca_record>.<domain>`` and the ``[acme] base_url``
    host name every CA server (or a load balancer); denying them refused
    http-01 for the other IPA servers' names (T3-F2)."""
    if not isinstance(config, config_mod.CAConfig):
        return ()
    names = [config.general.host]
    result = []
    for name in names:
        try:
            name = _check_dns_name(str(name).rstrip('.'))
        except ValueError:
            continue
        if name not in result:
            result.append(name)
    return tuple(result)


# ---------------------------------------------------------------------------
# http-01
# ---------------------------------------------------------------------------

class HTTP01Validator:
    """http-01 validator (port 80, bounded redirects, pinned addresses).

    Connections go to the vetted IP address, never to a host name; every
    redirect hop is resolved and vetted again (design 10.6).

    :param config: :class:`ipaserver.ca.config.CAConfig`
    :param resolver: optional ``callable(name) -> [addresses]`` or a
        dnspython ``Resolver``-like object (tests); default: dnspython
        with the system configuration and the remaining deadline
    :param connector: optional ``callable(address, port, host, path,
        tls, timeout, max_body) -> (status, headers, body)`` (tests);
        *address* is an ``ipaddress`` object, *host* is only used for the
        ``Host`` header and SNI; default :func:`fetch`
    :param policy: optional :class:`AddressPolicy` (default from config)
    """

    def __init__(self, config, resolver=None, connector=None, policy=None):
        section = _acme_section(config)
        self.config = config
        self.resolver = resolver
        self.connector = connector if connector is not None else fetch
        self.policy = policy if policy is not None \
            else AddressPolicy.from_config(config)
        self.timeout = float(section.http01_timeout)
        self.max_redirects = int(section.http01_max_redirects)
        self.max_body = int(section.http01_max_body)
        self.redirect_ports = frozenset(section.http01_redirect_ports)
        self.server_names = _server_names(config)
        self._lock = threading.Lock()
        self._server_cache = None

    def validate(self, identifier, token, key_authorization):
        """Validate one identifier; returns :class:`ValidationResult`."""
        try:
            return self._validate(identifier, token, key_authorization)
        except _Failure as failure:
            logger.info("http-01 validation of %s failed: %s",
                        _clip(identifier, 64),
                        failure.problem.detail.replace('\n', ' '))
            return ValidationResult(False, failure.problem)
        except Exception:
            logger.exception("http-01 validation of %s failed "
                             "unexpectedly", _clip(identifier, 64))
            return ValidationResult(False, errors.ServerInternal(
                "Internal error during HTTP-01 validation"))

    def _validate(self, identifier, token, key_authorization):
        name = _check_identifier(identifier)
        if not isinstance(token, str) or not _TOKEN_RE.match(token):
            raise _Failure(errors.ServerInternal("Invalid challenge token"))
        expected = _check_key_authorization(key_authorization)
        path = HTTP01_PATH_PREFIX + token
        prefix = "Unable to validate HTTP-01 challenge at http://%s%s\n" \
            % (name, path)
        deadline = time.monotonic() + self.timeout
        target = _Target('http', name, constants.HTTP_PORT, path, None)
        redirects = 0
        while True:
            addresses = self._vet(target, deadline, prefix)
            status, headers, body = self._fetch(addresses, target,
                                                deadline, prefix)
            if status not in REDIRECT_STATUSES:
                break
            if redirects >= self.max_redirects:
                raise _Failure(errors.ConnectionProblem(
                    prefix + "Error: too many redirects"))
            location = _header_value(headers, 'location')
            if not location:
                raise _Failure(errors.ConnectionProblem(
                    prefix + "Error: redirect without a Location header"))
            target = self._redirect_target(target, location, prefix)
            redirects += 1
        if status != 200:
            raise _Failure(errors.IncorrectResponse(
                prefix + "Incorrect response: HTTP status %d" % status))
        if len(body) > self.max_body:
            raise _Failure(errors.IncorrectResponse(
                prefix + "Incorrect response: body exceeds %d bytes"
                % self.max_body))
        if not hmac.compare_digest(_java_trim(body), expected):
            raise _Failure(errors.IncorrectResponse(
                prefix + "Incorrect response"))
        return ValidationResult(True)

    # -- resolution and vetting ---------------------------------------

    def _lookup(self, name, deadline):
        """Resolve *name*; returns normalised addresses.

        :raises _ResolveError:
        """
        resolver = self.resolver
        if resolver is None:
            raw = _lookup_dnspython(_system_resolver(), name, deadline)
        elif hasattr(resolver, 'resolve'):
            raw = _lookup_dnspython(resolver, name, deadline)
        else:
            try:
                raw = list(resolver(name))
            except Exception as e:
                logger.debug("resolver failed for %s: %s", name, e)
                raise _ResolveError("DNS lookup of %s failed" % name)
        result = []
        for value in raw[:MAX_ADDRESSES]:
            try:
                address = _normalize_address(value)
            except ValueError:
                raise _ResolveError("DNS lookup of %s returned an invalid "
                                    "address" % name)
            if address not in result:
                result.append(address)
        if not result:
            raise _ResolveError("No A or AAAA records found for %s" % name)
        return result

    def _server_addresses(self, deadline):
        """Addresses of this server's names (cached)."""
        if not self.policy.deny_local or not self.server_names:
            return frozenset()
        now = time.monotonic()
        with self._lock:
            cached = self._server_cache
        if cached is not None and cached[0] > now:
            return cached[1]
        addresses = set()
        complete = True
        for name in self.server_names:
            sub_deadline = min(deadline, time.monotonic() +
                               SERVER_LOOKUP_TIMEOUT)
            try:
                addresses.update(self._lookup(name, sub_deadline))
            except Exception as e:
                complete = False
                logger.debug("cannot resolve server name %s: %s", name, e)
        ttl = SERVER_ADDRESS_TTL if complete else SERVER_ADDRESS_RETRY
        result = frozenset(addresses)
        with self._lock:
            self._server_cache = (time.monotonic() + ttl, result)
        return result

    def _vet(self, target, deadline, prefix):
        if target.address is not None:
            addresses = [target.address]
        else:
            try:
                addresses = self._lookup(target.host, deadline)
            except _ResolveError as e:
                raise _Failure(errors.DNSProblem(prefix + "Error: %s" % e))
        own = self._server_addresses(deadline)
        for address in addresses:
            if not self.policy.is_allowed(address, local_addresses=own):
                logger.warning("http-01: refusing %s (%s) for validation",
                               target.host, address)
                raise _Failure(errors.Unauthorized(
                    prefix + "Error: %s resolves to an address that is "
                    "not allowed for validation" % target.host))
        return addresses

    # -- HTTP ----------------------------------------------------------

    def _fetch(self, addresses, target, deadline, prefix):
        candidates = sorted(addresses, key=lambda a: a.version)
        last_error = None
        for address in candidates[:MAX_CONNECT_ATTEMPTS]:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                result = self.connector(address, target.port, target.host,
                                        target.path,
                                        target.scheme == 'https',
                                        remaining, self.max_body)
            except ResponseTooLarge:
                raise _Failure(errors.IncorrectResponse(
                    prefix + "Incorrect response: body exceeds %d bytes"
                    % self.max_body))
            except HTTPProtocolError as e:
                raise _Failure(errors.ConnectionProblem(
                    prefix + "Error: invalid HTTP response from %s: %s"
                    % (target.host, e)))
            except OSError as e:
                logger.debug("http-01: %s:%d (%s) failed: %s",
                             address, target.port, target.host, e)
                last_error = e
                continue
            return _check_connector_result(result, prefix)
        if last_error is None or isinstance(last_error, TimeoutError):
            reason = "timeout while fetching from %s" % target.host
        else:
            reason = "connection to %s port %d failed: %s" % (
                target.host, target.port,
                last_error.strerror or type(last_error).__name__)
        raise _Failure(errors.ConnectionProblem(prefix + "Error: " +
                                                reason))

    def _redirect_target(self, current, location, prefix):
        """Parse and check a ``Location``; returns the next hop."""
        def refused(reason):
            return _Failure(errors.ConnectionProblem(
                prefix + "Error: redirect to %s refused: %s"
                % (_clip(location), reason)))

        if not isinstance(location, str):
            raise refused("invalid Location")
        location = location.strip()
        if not location or len(location) > _MAX_LOCATION or \
                any(not '\x21' <= c <= '\x7e' for c in location):
            raise refused("invalid Location")
        try:
            parts = urllib.parse.urlsplit(
                urllib.parse.urljoin(_target_url(current), location))
            port = parts.port
        except ValueError:
            raise refused("invalid URL")
        scheme = parts.scheme.lower()
        if scheme not in ('http', 'https'):
            raise refused("scheme is not http or https")
        if parts.username is not None or parts.password is not None or \
                '@' in parts.netloc:
            raise refused("user information is not allowed")
        host = parts.hostname
        if not host:
            raise refused("no host")
        if port is None:
            port = constants.HTTPS_PORT if scheme == 'https' \
                else constants.HTTP_PORT
        if port not in self.redirect_ports:
            raise refused("port %d is not allowed" % port)
        address = None
        try:
            address = _normalize_address(ipaddress.ip_address(host))
            host = str(address)
        except ValueError:
            if '%' in host:
                raise refused("invalid host")
            try:
                host = _check_dns_name(host[:-1] if host.endswith('.')
                                       else host)
            except ValueError:
                raise refused("invalid host")
        path = parts.path or '/'
        if parts.query:
            path += '?' + parts.query
        return _Target(scheme, host, port, path, address)


def _header_value(headers, name):
    for key, value in headers:
        if key == name:
            return value
    return None


def _check_connector_result(result, prefix):
    try:
        status, headers, body = result
    except (TypeError, ValueError):
        raise _Failure(errors.ServerInternal(
            prefix + "Error: internal connector failure"))
    if isinstance(status, bool) or not isinstance(status, int) or \
            not 100 <= status <= 599:
        raise _Failure(errors.ConnectionProblem(
            prefix + "Error: invalid HTTP status"))
    if hasattr(headers, 'items'):
        headers = list(headers.items())
    headers = [(str(k).lower(), str(v)) for k, v in headers]
    if isinstance(body, (bytearray, memoryview)):
        body = bytes(body)
    if body is None:
        body = b''
    if not isinstance(body, bytes):
        raise _Failure(errors.ServerInternal(
            prefix + "Error: internal connector failure"))
    return status, headers, body


# ---------------------------------------------------------------------------
# dns-01
# ---------------------------------------------------------------------------

class DNS01Validator:
    """dns-01 validator (TXT ``_acme-challenge.<name>``, any record).

    Uses ``[acme] dns01_nameservers`` when set, else the system resolver.
    Trust assumption (design 10.6): answers are trusted without DNSSEC,
    as IPA clients trust them.

    :param config: :class:`ipaserver.ca.config.CAConfig`
    :param resolver: optional dnspython-like resolver (tests): an object
        with ``resolve(qname, rdtype, search=, raise_on_no_answer=,
        lifetime=)`` returning an answer with ``rrset`` of TXT rdata
    """

    def __init__(self, config, resolver=None):
        section = _acme_section(config)
        self.config = config
        self.resolver = resolver
        self.timeout = float(section.dns01_timeout)
        self.max_records = int(section.dns01_max_records)
        self.nameservers = tuple(str(a) for a in section.dns01_nameservers)

    def make_resolver(self):
        """Return the dnspython resolver used when none was injected."""
        if self.nameservers:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = list(self.nameservers)
        else:
            resolver = dns.resolver.Resolver(configure=True)
        resolver.lifetime = self.timeout
        resolver.cache = None
        return resolver

    def validate(self, identifier, key_authorization):
        """Validate one identifier; returns :class:`ValidationResult`."""
        try:
            return self._validate(identifier, key_authorization)
        except _Failure as failure:
            logger.info("dns-01 validation of %s failed: %s",
                        _clip(identifier, 64),
                        failure.problem.detail.replace('\n', ' '))
            return ValidationResult(False, failure.problem)
        except Exception:
            logger.exception("dns-01 validation of %s failed "
                             "unexpectedly", _clip(identifier, 64))
            return ValidationResult(False, errors.ServerInternal(
                "Internal error during DNS-01 validation"))

    def _validate(self, identifier, key_authorization):
        name = _check_identifier(identifier)
        expected = _b64url(hashlib.sha256(
            _check_key_authorization(key_authorization)).digest())
        record = DNS01_RECORD_PREFIX + name
        prefix = "Unable to validate DNS-01 challenge at %s\n" % record
        try:
            qname = dns.name.from_text(record)
        except dns.exception.DNSException:
            raise _Failure(errors.RejectedIdentifier(
                prefix + "Error: invalid record name"))
        try:
            resolver = self.resolver if self.resolver is not None \
                else self.make_resolver()
        except (dns.exception.DNSException, OSError):
            raise _Failure(errors.DNSProblem(
                prefix + "Error: no DNS resolver is configured"))
        try:
            answer = resolver.resolve(qname, 'TXT', search=False,
                                      raise_on_no_answer=False,
                                      lifetime=self.timeout)
        except dns.resolver.NXDOMAIN:
            raise _Failure(errors.DNSProblem(
                prefix + "Error: no TXT record found"))
        except dns.exception.Timeout:
            raise _Failure(errors.DNSProblem(
                prefix + "Error: DNS query timed out"))
        except dns.resolver.NoNameservers:
            raise _Failure(errors.DNSProblem(
                prefix + "Error: no DNS server answered the query"))
        except dns.exception.DNSException as e:
            raise _Failure(errors.DNSProblem(
                prefix + "Error: DNS query failed (%s)"
                % type(e).__name__))
        values = self._txt_values(answer)
        if not values:
            raise _Failure(errors.DNSProblem(
                prefix + "Error: no TXT record found"))
        if len(values) > self.max_records:
            logger.info("dns-01: %s has more than %d TXT records; only "
                        "the first %d are compared", record,
                        self.max_records, self.max_records)
        for value in values[:self.max_records]:
            if hmac.compare_digest(value, expected):
                return ValidationResult(True)
        raise _Failure(errors.IncorrectResponse(prefix +
                                                "Incorrect response"))

    def _txt_values(self, answer):
        rrset = getattr(answer, 'rrset', answer)
        if rrset is None:
            return []
        values = []
        for rdata in rrset:
            strings = getattr(rdata, 'strings', None)
            if strings is None:
                continue
            values.append(b''.join(
                s if isinstance(s, bytes) else str(s).encode('utf-8')
                for s in strings))
            if len(values) > self.max_records:
                break
        return values


def get_validator(challenge_type, config, **kwargs):
    """Return a validator instance for ``http-01`` or ``dns-01``.

    :param kwargs: passed to the validator (``resolver``, ``connector``)
    :raises CAValueError: unsupported challenge type
    """
    if challenge_type == constants.ACME_CHALLENGE_HTTP01:
        return HTTP01Validator(config, **kwargs)
    if challenge_type == constants.ACME_CHALLENGE_DNS01:
        return DNS01Validator(config, **kwargs)
    raise errors.CAValueError("unsupported challenge type %r"
                              % (challenge_type,))
