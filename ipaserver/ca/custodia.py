#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Custodia key export/import in Dogtag-compatible formats.

* ``keys/ca_wrapped/<nick>[/<oid>]``: the private key as CRMF
  ``PKIArchiveOptions`` (``EncryptedValue``: session key wrapped with the
  host CA certificate's RSA key, PKCS#8 encrypted with AES-128-CBC or
  DES-EDE3-CBC and PKCS#7 padding) plus the certificate PEM, exactly what
  Dogtag ``pki ca-authority-key-export`` and the 4.x handler
  ``ipa-custodia-pki-tomcat-wrapped`` produce and Dogtag
  ``KeyRetrieverRunner``/``CryptoUtil.importPKIArchiveOptions`` consume
  (ipacta gap G4). LWCA keys therefore travel both ways between ng servers
  and Dogtag peers.
* ``keys/ca/<nick>``: PKCS#12 through ``pk12util`` (NSS softoken only),
  ``{"export password", "pkcs12 data"}`` like ``handlers/nsscert.py``.

Wrapping and unwrapping happen inside the token: no private key or
session key is ever held in Python memory. Payload formats
``doc/ng/ca-design.md`` 9.8; API 18.3. Owner: W2-engine.
"""

import argparse
import base64
import binascii
import json
import logging
import os
import re
import sys

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ipaserver.ca import constants, errors
from ipaserver.ca.asn1 import crmf

logger = logging.getLogger(__name__)

__all__ = ['WRAP_ALGORITHM_OIDS', 'export_wrapped_key', 'import_wrapped_key',
           'export_pkcs12', 'import_pkcs12', 'CustodiaKeyClient',
           'handler_main', 'exportable_nicknames']

WRAP_ALGORITHM_OIDS = (constants.OID_AES128_CBC, constants.OID_DES_EDE3_CBC)
#: ``NSSWrappedCertDB`` default for clients that name no algorithm
LEGACY_WRAP_ALGORITHM = constants.OID_DES_EDE3_CBC
#: token padding names (``ipaserver.ca.token.token.PADDING_*``)
PADDING_PKCS1V15 = 'pkcs1v15'
PADDING_OAEP = 'oaep'
#: unwrap attempts: Dogtag's exporter never uses OAEP (design 9.8)
UNWRAP_PADDINGS = ((PADDING_PKCS1V15, None), (PADDING_OAEP, 'sha256'),
                   (PADDING_OAEP, 'sha1'))
#: token mechanism names (``ipaserver.ca.token.token.MECH_*``)
_MECHANISMS = {'AES': 'AES-CBC-PAD', 'DES3': 'DES3-CBC-PAD'}

#: bounds of payloads and replies
MAX_PAYLOAD = 16 * 1024 * 1024
MAX_PKCS12 = 8 * 1024 * 1024
MAX_WRAPPED_KEY = 64 * 1024
MAX_CERTIFICATE_PEM = 64 * 1024
DEFAULT_TIMEOUT = 30
_FQDN_RE = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*'
                      r'[A-Za-z0-9])?$', re.ASCII)
_NICKNAME_RE = re.compile(r'^[^\x00-\x1f\x7f/]{1,255}$')

KEY_CERTIFICATE = 'certificate'
KEY_WRAPPED_KEY = 'wrapped_key'
KEY_EXPORT_PASSWORD = 'export password'
KEY_PKCS12_DATA = 'pkcs12 data'

MODE_CA = 'ca'
MODE_CA_WRAPPED = 'ca_wrapped'


def _check_nickname(nickname):
    if not isinstance(nickname, str) or not _NICKNAME_RE.match(nickname):
        raise errors.CustodiaError("invalid key nickname")
    return nickname


def _certificate_pem(cert_der):
    cert = crypto_x509.load_der_x509_certificate(cert_der)
    return cert.public_bytes(serialization.Encoding.PEM).decode('ascii')


def _public_key_der(public_key):
    return public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)


def _decode_bytes(value, what, limit):
    """Bytes of a payload member (raw bytes or base64 text from JSON)."""
    if isinstance(value, (bytes, bytearray)):
        data = bytes(value)
    elif isinstance(value, str):
        if len(value) > limit * 2:
            raise errors.CustodiaError("%s is too large" % what)
        try:
            data = base64.b64decode(''.join(value.split()).encode('ascii'),
                                    validate=True)
        except (binascii.Error, UnicodeEncodeError, ValueError):
            raise errors.CustodiaError("%s is not base64" % what)
    else:
        raise errors.CustodiaError("%s is missing" % what)
    if not data or len(data) > limit:
        raise errors.CustodiaError("%s has an invalid size" % what)
    return data


def _payload_certificate(payload):
    text = payload.get(KEY_CERTIFICATE) if isinstance(payload, dict) \
        else None
    if isinstance(text, bytes):
        text = text.decode('ascii', 'replace')
    if not isinstance(text, str) or not text or \
            len(text) > MAX_CERTIFICATE_PEM:
        raise errors.CustodiaError("payload has no certificate")
    try:
        certs = crypto_x509.load_pem_x509_certificates(text.encode('ascii'))
    except (ValueError, UnicodeEncodeError):
        raise errors.CustodiaError("payload certificate is not PEM")
    if len(certs) != 1:
        raise errors.CustodiaError("payload must hold exactly one "
                                   "certificate")
    return certs[0]


def export_wrapped_key(token, nickname, algorithm_oid=LEGACY_WRAP_ALGORITHM,
                       wrapping_nickname=constants.CA_SIGNING_NICKNAME,
                       oaep=False):
    """Export a key as ``ca_wrapped`` payload (``AuthorityKeyExportCLI``).

    A session key of the requested cipher is generated in the token, the
    private key is wrapped with it (``C_WrapKey``, CBC-PAD, PKCS#8 inside,
    random IV) and the session key is wrapped to the RSA public key of
    *wrapping_nickname* (PKCS#1 v1.5 unless *oaep*).

    :param algorithm_oid: AES-128-CBC or DES-EDE3-CBC OID
    :returns: ``{'certificate': PEM, 'wrapped_key': DER bytes}``
    :raises CustodiaError: unsupported algorithm or wrapping key
    :raises KeyNotFound: unknown nickname
    """
    _check_nickname(nickname)
    _check_nickname(wrapping_nickname)
    if algorithm_oid not in WRAP_ALGORITHM_OIDS:
        raise errors.CustodiaError("unsupported wrapping algorithm %s"
                                   % str(algorithm_oid)[:64])
    cipher = crmf.SYMMETRIC_CIPHERS[algorithm_oid]
    key = token.get_private_key(nickname)
    cert_der = token.get_certificate(nickname)
    cert = crypto_x509.load_der_x509_certificate(cert_der)
    if _public_key_der(cert.public_key()) != \
            _public_key_der(key.public_key):
        raise errors.CustodiaError("certificate %s does not match its key"
                                   % nickname)
    wrapping = crypto_x509.load_der_x509_certificate(
        token.get_certificate(wrapping_nickname)).public_key()
    if not isinstance(wrapping, rsa.RSAPublicKey):
        raise errors.CustodiaError("the wrapping certificate %s has no RSA "
                                   "key" % wrapping_nickname)
    iv = token.random(cipher.block_size)
    with token.generate_secret(cipher.name, cipher.key_length,
                               extractable=True) as secret:
        enc_value = token.wrap_private_key(secret, _MECHANISMS[cipher.name],
                                           iv, key)
        enc_symm_key = token.rsa_wrap_secret(
            wrapping, secret, PADDING_OAEP if oaep else PADDING_PKCS1V15)
    parts = crmf.EncryptedValueParts(algorithm_oid, iv, enc_symm_key,
                                     enc_value)
    return {KEY_CERTIFICATE: _certificate_pem(cert_der),
            KEY_WRAPPED_KEY: crmf.encode_pki_archive_options(parts)}


def import_wrapped_key(token, nickname, payload,
                       unwrapping_nickname=constants.CA_SIGNING_NICKNAME):
    """Import a ``ca_wrapped`` payload; returns the new KeyHandle.

    ``KeyRetrieverRunner.attemptRetrieval`` and ``CryptoUtil.
    importPKIArchiveOptions``: the session key is unwrapped with the host
    CA key (PKCS#1 v1.5, then OAEP), the private key is unwrapped into the
    token labelled *nickname* (a sign/verify probe proves it matches the
    certificate) and the certificate is imported.

    :param payload: ``{'certificate': PEM, 'wrapped_key': DER bytes or
        base64 text}``
    :raises CAValueError: the key is already on the token
    :raises CustodiaError: malformed payload
    :raises DecryptionError: the payload cannot be unwrapped
    """
    _check_nickname(nickname)
    _check_nickname(unwrapping_nickname)
    if not isinstance(payload, dict):
        raise errors.CustodiaError("payload must be a dict")
    cert = _payload_certificate(payload)
    wrapped = _decode_bytes(payload.get(KEY_WRAPPED_KEY), KEY_WRAPPED_KEY,
                            MAX_WRAPPED_KEY)
    try:
        parts = crmf.decode_pki_archive_options(wrapped)
    except (errors.ASN1Error, errors.CAValueError) as e:
        raise errors.CustodiaError("invalid wrapped key: %s" % e)
    if token.has_private_key(nickname):
        raise errors.CAValueError("a private key named %r already exists"
                                  % nickname)
    from ipaserver.ca.token import default_extractable
    unwrapping_key = token.get_private_key(unwrapping_nickname)
    mechanism = _MECHANISMS[parts.key_type]
    public_key = cert.public_key()
    extractable = default_extractable(token)
    key = None
    for padding, oaep_hash in UNWRAP_PADDINGS:
        try:
            kwargs = {'key_type': parts.key_type,
                      'length': parts.session_key_length}
            if oaep_hash is not None:
                kwargs['oaep_hash'] = oaep_hash
            with token.rsa_unwrap_secret(unwrapping_key, parts.enc_symm_key,
                                         padding, **kwargs) as secret:
                key = token.unwrap_private_key(
                    secret, mechanism, parts.iv, parts.enc_value, nickname,
                    public_key, extractable=extractable)
            break
        except (errors.DecryptionError, errors.MechanismNotSupported):
            continue
    if key is None:
        raise errors.DecryptionError()
    token.import_certificate(
        nickname, cert.public_bytes(serialization.Encoding.DER))
    logger.info("imported key and certificate %s", nickname)
    return key


def _require_nss(config):
    if config.token.type != 'nss':
        raise errors.NotSupported("PKCS#12 key transfer is only supported "
                                  "with the NSS softoken")


def _write_private(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)


def _touch_generation(config):
    """Tell running processes that the NSS database changed."""
    path = config.paths.token_generation_file
    try:
        if os.path.exists(path):
            os.utime(path, None)
        else:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW,
                         0o664)
            os.close(fd)
    except OSError as e:
        logger.warning("cannot touch %s: %s", path, e.strerror)


def export_pkcs12(config, nickname):
    """Return ``{'export password', 'pkcs12 data'}`` (NSS softoken only).

    ``pk12util`` runs in a private 0700 directory with a random password
    in a 0600 file; both files are removed in ``finally`` (design 10.7).

    :raises NotSupported: with an HSM token
    :raises TokenError: when ``pk12util`` fails
    """
    from ipaplatform.paths import paths
    from ipapython import ipautil
    from ipaserver.ca.token import nss
    _require_nss(config)
    _check_nickname(nickname)
    dbdir = config.paths.token_dir
    nss.nss_init_parameters(dbdir)
    password = ipautil.ipa_generate_password()
    passwords = nss.read_password_conf(config.paths.password_file)
    with nss.tool_password_file(passwords) as pwfile:
        tmpdir = os.path.dirname(pwfile)
        p12 = os.path.join(tmpdir, 'export.p12')
        p12pw = os.path.join(tmpdir, 'export.pwd')
        try:
            _write_private(p12pw, password.encode('utf-8'))
            result = ipautil.run(
                [paths.PK12UTIL, '-o', p12, '-n', nickname,
                 '-d', 'sql:' + dbdir, '-k', pwfile, '-w', p12pw],
                raiseonerr=False, capture_output=True, capture_error=True)
            if result.returncode != 0:
                raise errors.TokenError(
                    "pk12util -o failed for %s: %s"
                    % (nickname, (result.error_output or '').strip()[:256]))
            with open(p12, 'rb') as f:
                data = f.read(MAX_PKCS12 + 1)
            if not data or len(data) > MAX_PKCS12:
                raise errors.TokenError("PKCS#12 export of %s has an "
                                        "invalid size" % nickname)
        finally:
            for path in (p12, p12pw):
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass
    return {KEY_EXPORT_PASSWORD: password, KEY_PKCS12_DATA: data}


def import_pkcs12(config, nickname, payload):
    """Import a ``keys/ca/<nick>`` payload into the NSS softoken.

    :raises NotSupported: with an HSM token
    :raises CustodiaError: malformed payload
    """
    from ipaserver.ca.token import nss
    _require_nss(config)
    _check_nickname(nickname)
    if not isinstance(payload, dict):
        raise errors.CustodiaError("payload must be a dict")
    password = payload.get(KEY_EXPORT_PASSWORD)
    if not isinstance(password, str) or not password or \
            len(password) > 1024:
        raise errors.CustodiaError("payload has no export password")
    data = _decode_bytes(payload.get(KEY_PKCS12_DATA), KEY_PKCS12_DATA,
                         MAX_PKCS12)
    nss.import_pkcs12(config.paths.token_dir, data, password,
                      config.paths.password_file, nickname=nickname)
    _touch_generation(config)
    logger.info("imported PKCS#12 key and certificate %s", nickname)


def _bounded_client_class():
    """CustodiaClient with timeouts and a bounded reply (lazy import)."""
    import requests
    from ipaserver.secrets.client import CustodiaClient

    class _BoundedCustodiaClient(CustodiaClient):
        """Upstream client; ``fetch_payload`` adds a timeout and a size
        bound and reports 404 distinctly."""

        def fetch_payload(self, keyname, timeout, verify, max_size):
            url = 'https://%s/ipa/keys/%s' % (self.server, keyname)
            request = self.kemcli.make_request(
                keyname, encalg=('RSA-OAEP', 'A256CBC-HS512'))
            headers = self._auth_header()
            response = requests.get(url, headers=headers, verify=verify,
                                    params={'type': 'kem',
                                            'value': request},
                                    timeout=timeout, stream=True)
            try:
                if response.status_code == 404:
                    return None
                response.raise_for_status()
                body = response.raw.read(max_size + 1,
                                         decode_content=True)
            finally:
                response.close()
            if len(body) > max_size:
                raise errors.CustodiaError("Custodia reply is too large")
            reply = json.loads(body)
            if not isinstance(reply, dict) or reply.get('type') != 'kem':
                raise errors.CustodiaError("invalid Custodia reply")
            return self.kemcli.parse_reply(keyname, reply['value'])

    return _BoundedCustodiaClient


class CustodiaKeyClient:
    """Custodia client authenticating as ``ipa-ca/<fqdn>``.

    Uses the keytab and KEM keys of ``[paths] keytab``/``custodia_keys``;
    the server's KEM public keys are read from ``cn=custodia`` over
    ``[global] ldap_uri``.

    :param config: :class:`ipaserver.ca.config.CAConfig`
    :param timeout: seconds per HTTP request
    """

    def __init__(self, config, timeout=DEFAULT_TIMEOUT):
        self.config = config
        self.timeout = timeout

    def _client(self, server):
        from ipapython import ipaldap
        general = self.config.general
        ldap_uri = general.ldap_uri or \
            ipaldap.realm_to_ldapi_uri(general.realm)
        cls = _bounded_client_class()
        return cls(
            client_service='%s@%s' % (constants.IPA_CA_SERVICE_NAME,
                                      general.host),
            keyfile=self.config.paths.custodia_keys,
            keytab=self.config.paths.keytab, server=server,
            realm=general.realm, ldap_uri=ldap_uri)

    def fetch_wrapped_key(self, server, nickname):
        """Fetch ``ca_wrapped/<nick>/<AES OID>`` (legacy path on 404).

        :returns: ``{'certificate': PEM, 'wrapped_key': DER bytes}``
        :raises CustodiaError: key not found or invalid reply
        """
        if not isinstance(server, str) or not _FQDN_RE.match(server):
            raise errors.CustodiaError("invalid server name")
        _check_nickname(nickname)
        client = self._client(server)
        keyname = 'ca_wrapped/%s' % nickname
        verify = self.config.paths.ca_bundle
        try:
            value = client.fetch_payload(
                '%s/%s' % (keyname, constants.OID_AES128_CBC), self.timeout,
                verify, MAX_PAYLOAD)
            if value is None:
                value = client.fetch_payload(keyname, self.timeout, verify,
                                             MAX_PAYLOAD)
        except errors.CAError:
            raise
        except Exception as e:  # requests, gssapi, jwcrypto failures
            raise errors.CustodiaError("Custodia request to %s failed: %s"
                                       % (server, type(e).__name__))
        if value is None:
            raise errors.CustodiaError("key %s not found on %s"
                                       % (nickname, server))
        return parse_wrapped_payload(value)


def parse_wrapped_payload(value):
    """Decode a ``ca_wrapped`` reply (JSON text or dict).

    :returns: ``{'certificate': PEM str, 'wrapped_key': DER bytes}``
    """
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode('utf-8', 'replace')
    if isinstance(value, str):
        if len(value) > MAX_PAYLOAD:
            raise errors.CustodiaError("payload is too large")
        try:
            value = json.loads(value)
        except ValueError:
            raise errors.CustodiaError("payload is not JSON")
    if not isinstance(value, dict):
        raise errors.CustodiaError("payload must be a JSON object")
    cert = _payload_certificate(value)
    wrapped = _decode_bytes(value.get(KEY_WRAPPED_KEY), KEY_WRAPPED_KEY,
                            MAX_WRAPPED_KEY)
    return {KEY_CERTIFICATE: cert.public_bytes(
        serialization.Encoding.PEM).decode('ascii'),
        KEY_WRAPPED_KEY: wrapped}


# ---------------------------------------------------------------------------
# Custodia handler scripts (ipa-custodia-ipa-ca, ipa-custodia-ipa-ca-wrapped)
# ---------------------------------------------------------------------------

def exportable_nicknames():
    """Shared system nicknames served under ``keys/ca`` (design 9.8)."""
    return frozenset(constants.CA_SYSTEM_NICKNAMES +
                     constants.KRA_SYSTEM_NICKNAMES)


def _wrapped_nickname_allowed(runtime, nickname):
    """``ca_wrapped``: the host CA or an existing, non-host authority.

    The authority entry is re-read from LDAP for every request.
    """
    if nickname == constants.CA_SIGNING_NICKNAME:
        return True
    prefix = constants.CA_SIGNING_NICKNAME + ' '
    if not nickname.startswith(prefix):
        return False
    try:
        aid = constants.normalize_authority_id(nickname[len(prefix):])
    except ValueError:
        return False
    if nickname != constants.lwca_nickname(aid):
        return False
    try:
        record = runtime.repositories.authorities.get(aid)
    except errors.EntryNotFound:
        return False
    return not record.is_host


def _json_default(value):
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode('ascii')
    raise TypeError("cannot serialize %s" % type(value).__name__)


def _dump(data):
    return json.dumps(data, default=_json_default, separators=(',', ':'),
                      sort_keys=True)


def _parser(prog):
    parser = argparse.ArgumentParser(
        prog=prog, description='ipa-ca Custodia key handler')
    parser.add_argument('--mode', choices=(MODE_CA, MODE_CA_WRAPPED),
                        help='key store (default: from the program name)')
    parser.add_argument('--nickname', required=True,
                        help='nickname of the key')
    parser.add_argument('--algorithm', default=None,
                        help='OID of the symmetric wrap algorithm '
                        '(ca_wrapped)')
    parser.add_argument('--config', default=None,
                        help='ipa-ca.conf path')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--export', dest='exportfile',
                       help='JSON export file ("-" for stdout)')
    group.add_argument('--import', dest='importfile',
                       help='JSON import file ("-" for stdin)')
    return parser


def _read_import(name):
    if name == '-':
        stream = sys.stdin.buffer
        data = stream.read(MAX_PAYLOAD + 1)
    else:
        with open(name, 'rb') as f:
            data = f.read(MAX_PAYLOAD + 1)
    if len(data) > MAX_PAYLOAD:
        raise errors.CustodiaError("import data is too large")
    try:
        value = json.loads(data.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        raise errors.CustodiaError("import data is not JSON")
    if not isinstance(value, dict):
        raise errors.CustodiaError("import data must be a JSON object")
    return value


def _write_export(name, text):
    if name == '-':
        sys.stdout.write(text)
        sys.stdout.flush()
        return
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC |
                 os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(text)


def _audit(runtime, event, nickname, fmt, **attrs):
    """Key transfer audit; fails closed (design 12)."""
    try:
        runtime.audit.log(event, constants.IPA_CA_SERVICE_NAME, 'Success',
                          severity='high' if event ==
                          'SECURITY_DATA_EXPORT_KEY' else None,
                          Nickname=nickname, Format=fmt, **attrs)
    except errors.CAValueError:
        raise
    except Exception as e:
        logger.error("Unable to write audit event %s: %s", event, e)
        raise errors.CustodiaError("Unable to write the audit record")


def _run_handler(args, runtime):
    mode = args.mode
    nickname = _check_nickname(args.nickname)
    config = runtime.config
    if mode == MODE_CA:
        if nickname not in exportable_nicknames():
            raise errors.CustodiaError("unknown key name %s" % nickname)
        if args.importfile is not None:
            payload = _read_import(args.importfile)
            import_pkcs12(config, nickname, payload)
            _audit(runtime, 'SECURITY_DATA_IMPORT_KEY', nickname, 'pkcs12',
                   Source='custodia')
            return
        data = export_pkcs12(config, nickname)
        _audit(runtime, 'SECURITY_DATA_EXPORT_KEY', nickname, 'pkcs12',
               Peer='custodia')
        _write_export(args.exportfile, _dump(data))
        return
    if args.importfile is not None:
        raise errors.NotSupported("ca_wrapped keys cannot be imported "
                                  "through Custodia")
    algorithm = args.algorithm or LEGACY_WRAP_ALGORITHM
    if algorithm not in WRAP_ALGORITHM_OIDS:
        raise errors.CustodiaError("unsupported wrapping algorithm")
    if not _wrapped_nickname_allowed(runtime, nickname):
        raise errors.CustodiaError("unknown key name %s" % nickname)
    data = export_wrapped_key(runtime.token, nickname, algorithm)
    aid = None
    if nickname != constants.CA_SIGNING_NICKNAME:
        aid = nickname.rsplit(' ', 1)[1]
    attrs = {'Peer': 'custodia'}
    if aid is not None:
        attrs['AuthorityID'] = aid
    _audit(runtime, 'SECURITY_DATA_EXPORT_KEY', nickname, 'ca_wrapped',
           **attrs)
    _write_export(args.exportfile, _dump(data))


def handler_main(argv=None, runtime=None):
    """Entry point of the ng Custodia handler scripts; returns exit code.

    Called by ``ipa-custodia-ipa-ca`` (``keys/ca``, PKCS#12 export and
    import) and ``ipa-custodia-ipa-ca-wrapped`` (``keys/ca_wrapped``,
    export only) with the arguments ``IPASecStore`` passes (``--nickname
    <nick> [--algorithm <oid>] --export -|--import -``). The store is
    taken from ``--mode`` or the program name (``...-wrapped``).

    Exports only the shared system nicknames (``ca``) and
    ``caSigningCert cert-pki-ca <aid>`` of existing non-host authorities
    plus the host CA nickname (``ca_wrapped``), re-reading the authority
    entry per request; other names fail (design 9.8). Every transfer is
    audited (export: severity high); an unwritable audit record fails the
    transfer.

    :param runtime: injected runtime (tests); built from ``--config``
        otherwise and closed afterwards
    :returns: 0 on success, 1 on errors, 2 on usage errors
    """
    if argv is None:
        argv = sys.argv[1:]
    prog = os.path.basename(sys.argv[0]) if sys.argv and sys.argv[0] \
        else 'ipa-custodia-ipa-ca'
    parser = _parser(prog)
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    if args.mode is None:
        args.mode = MODE_CA_WRAPPED if prog.endswith('-wrapped') \
            else MODE_CA
    owned = runtime is None
    try:
        if owned:
            from ipaserver.ca import config as config_mod
            from ipaserver.ca.runtime import Runtime
            path = args.config or config_mod.DEFAULT_CONFIG_PATH
            runtime = Runtime(config_mod.load_config(path))
        _run_handler(args, runtime)
        return 0
    except errors.NotSupported as e:
        sys.stderr.write('%s: %s\n' % (prog, e))
        return 2
    except (errors.CAError, OSError) as e:
        logger.debug("custodia handler failed", exc_info=True)
        sys.stderr.write('%s: %s\n' % (prog, e))
        return 1
    finally:
        if owned and runtime is not None:
            runtime.close()
