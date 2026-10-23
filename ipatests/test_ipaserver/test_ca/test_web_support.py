#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Helpers of the web tests (``test_web_*.py``); this module has no tests.

* :func:`call_app`: one request through the WSGI application, in process,
  wrapped in :func:`wsgiref.validate.validator` (PEP 3333 conformance is
  checked on every call). Environs are built like httpd + mod_ssl +
  mod_wsgi deliver them (``conftest.make_wsgi_environ``): the client
  certificate is ``SSL_CLIENT_CERT`` + ``SSL_CLIENT_VERIFY``.
* :class:`WSGIAdapter`: a ``requests`` transport adapter that feeds the
  requests of :class:`ipaserver.ca.client.DogtagClient` (or any
  ``requests`` code) into the application, presenting a configured agent
  certificate whenever the session has a client certificate.
* :func:`make_web_env`: a complete runtime on the throwaway 389-ds (real
  repositories, engine, LWCA manager, profile engine, CRL generator,
  OCSP responder, KRA and ACME service) with a SoftToken holding a test
  CA, OCSP and KRA keys, the RA/KRA agent ``ipara``/``ipakra`` mapped to
  a test agent certificate, and the CRL generation role on this host.
* :func:`make_golden_env`: the oracle's ``o=ipaca`` (``GOLD/ldif``) with
  the oracle's CA and KRA keys (``GOLD/private-TEST-ONLY``) and the sub1
  LWCA key imported from the golden Custodia export, for byte-level
  comparisons with the captured Dogtag responses.
"""

import base64
import datetime
import functools
import io
import json
import os
import urllib.parse
import wsgiref.validate

import requests
import requests.adapters
from requests.structures import CaseInsensitiveDict

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import config as config_mod
from ipaserver.ca import constants
from ipaserver.ca import custodia
from ipaserver.ca.acme.service import ACMEService
from ipaserver.ca.runtime import Runtime
from ipaserver.ca.storage.securitydomain import SecurityDomainHost
from ipaserver.ca.token.softtoken import SoftToken
from ipaserver.ca.web.app import CAApplication

from ipatests.test_ipaserver.test_ca import conftest
from ipatests.test_ipaserver.test_ca import (
    test_acme_service_support as acme_sup)
from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca.ldapserver import make_leaf_certificate

UTC = datetime.timezone.utc
NOW = sup.NOW
HOST = conftest.TEST_HOST
GOLDEN_HOST = 'dogtag1.ipa.test'
GOLDEN_DIR = conftest.GOLDEN_DIR
P12_PASSWORD = b'Secret123'
AGENT_SUBJECT = 'CN=IPA RA,O=IPA.TEST'
#: groups of ``uid=ipara`` on the oracle (``GOLD/rest/account/01``)
RA_GROUPS = sup.RA_GROUPS
CLIENT_ADDR = '10.89.150.10'
DEFAULT = object()

GOLDEN_LDIFS = ('ldif/o=ipaca.ldif', 'ldif/cn=masters-ca-kra.ldif',
                'ldif/cn=ca.ldif', 'ldif/cn=ipaConfig.ldif',
                'ldif/cn=ca_renewal.ldif')


# ---------------------------------------------------------------------------
# keys and certificates
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=16)
def rsa_key(index, bits=2048):
    """Cached RSA test key number *index*."""
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def der(cert):
    """DER of a cryptography certificate."""
    return cert.public_bytes(serialization.Encoding.DER)


def pem(cert_der):
    """PEM text of a DER certificate."""
    return der_to_pem(cert_der)


def der_to_pem(cert_der):
    """PEM of a DER certificate (what mod_ssl exports)."""
    cert = crypto_x509.load_der_x509_certificate(cert_der)
    return cert.public_bytes(serialization.Encoding.PEM).decode('ascii')


def load_golden_p12(name):
    """``(private_key, certificate)`` of a TEST-ONLY PKCS#12 file."""
    from cryptography.hazmat.primitives.serialization import pkcs12
    with open(os.path.join(GOLDEN_DIR, 'private-TEST-ONLY', name),
              'rb') as f:
        key, cert, _extra = pkcs12.load_key_and_certificates(
            f.read(), P12_PASSWORD)
    return key, cert


def golden_exchange(name):
    """A golden REST capture ``rest/<name>`` (``{"request", "response"}``)."""
    with open(os.path.join(GOLDEN_DIR, 'rest', name), encoding='utf-8') as f:
        return json.load(f)


def golden_body(exchange, part='response'):
    """Body of a golden request/response as bytes."""
    message = exchange[part]
    encoding = message.get('body_encoding')
    body = message.get('body')
    if encoding in (None, 'empty') or body is None:
        return b''
    if encoding == 'json':
        return json.dumps(body).encode('utf-8')
    if encoding == 'text':
        return body.encode('utf-8')
    if encoding == 'base64':
        return base64.b64decode(body)
    raise ValueError(encoding)


def golden_content_type(exchange):
    """Response ``Content-Type`` of a golden capture (without charset)."""
    for name, value in exchange['response']['headers']:
        if name.lower() == 'content-type':
            return value.split(';', 1)[0].strip()
    return None


# ---------------------------------------------------------------------------
# in-process WSGI calls
# ---------------------------------------------------------------------------

class WebResponse:
    """Status, headers and body of one WSGI response."""

    def __init__(self, status_line, headers, body):
        self.status_line = status_line
        self.status = int(status_line.split(' ', 1)[0])
        self.headers = list(headers)
        self.body = body

    def __repr__(self):
        return '<WebResponse %s %s %r>' % (self.status_line,
                                           self.content_type,
                                           self.body[:200])

    def header(self, name):
        """First value of header *name* or None."""
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return None

    def header_values(self, name):
        """Every value of header *name*."""
        return [v for k, v in self.headers if k.lower() == name.lower()]

    @property
    def content_type(self):
        """Media type without parameters."""
        value = self.header('Content-Type')
        return value.split(';', 1)[0].strip() if value else None

    def json(self):
        """Decoded JSON body."""
        return json.loads(self.body.decode('utf-8'))

    @property
    def text(self):
        """Body as text."""
        return self.body.decode('utf-8')


def call_app(app, method='GET', path='/', query='', body=b'',
             json_body=None, cert=None, verify='SUCCESS', scheme='https',
             port=None, headers=None, request_uri=None, content_type=None,
             remote_addr=CLIENT_ADDR, validate=True, environ_extra=None):
    """One request through *app*; returns a :class:`WebResponse`.

    :param cert: DER of the client certificate exported by mod_ssl (or
        None: ``SSL_CLIENT_VERIFY=NONE``)
    :param verify: ``SSL_CLIENT_VERIFY`` value for *cert*
    :param validate: wrap the app in :func:`wsgiref.validate.validator`
    """
    if json_body is not None:
        body = json.dumps(json_body).encode('utf-8')
        if content_type is None:
            content_type = 'application/json'
    if isinstance(body, str):
        body = body.encode('utf-8')
    path_info = path
    if any(ord(c) > 0x7f for c in path_info):
        path_info = path_info.encode('utf-8').decode('latin-1')
    environ = conftest.make_wsgi_environ(
        method=method, path=path_info, query=query, body=body,
        content_type=content_type, client_cert_der=cert, verify=verify,
        scheme=scheme, port=port, remote_addr=remote_addr, headers=headers,
        request_uri=request_uri)
    if environ_extra:
        environ.update(environ_extra)
    captured = {}

    def start_response(status, response_headers, exc_info=None):
        captured['status'] = status
        captured['headers'] = response_headers
        return lambda data: None

    target = wsgiref.validate.validator(app) if validate else app
    result = target(environ, start_response)
    try:
        data = b''.join(result)
    finally:
        close = getattr(result, 'close', None)
        if close is not None:
            close()
    return WebResponse(captured['status'], captured['headers'], data)


class WSGIAdapter(requests.adapters.BaseAdapter):
    """``requests`` adapter that calls a WSGI application in process.

    The configured agent certificate is presented (as mod_ssl would
    export it) whenever the requests session carries a client
    certificate; the ``Host`` header follows the URL.

    :ivar calls: ``(method, path with query)`` of every request
    """

    def __init__(self, app, client_cert_der=None, remote_addr=CLIENT_ADDR):
        super().__init__()
        self.app = app
        self.client_cert_der = client_cert_der
        self.remote_addr = remote_addr
        self.calls = []

    def send(self, request, stream=False, timeout=None, verify=True,
             cert=None, proxies=None):
        split = urllib.parse.urlsplit(request.url)
        body = request.body or b''
        if isinstance(body, str):
            body = body.encode('utf-8')
        headers = CaseInsensitiveDict(request.headers)
        content_type = headers.pop('Content-Type', None)
        headers.pop('Content-Length', None)
        port = split.port or (443 if split.scheme == 'https' else 80)
        host = split.hostname
        extra = {'Host': host if port in (80, 443) else
                 '%s:%d' % (host, port)}
        for name, value in headers.items():
            if name.lower() != 'host':
                extra[name] = value
        path_info = urllib.parse.unquote_to_bytes(split.path).decode(
            'latin-1')
        raw_uri = split.path + ('?' + split.query if split.query else '')
        self.calls.append((request.method, raw_uri))
        response = call_app(
            self.app, method=request.method, path=path_info,
            query=split.query, body=body, content_type=content_type,
            cert=self.client_cert_der if cert else None,
            scheme=split.scheme, port=port, headers=extra,
            request_uri=raw_uri, remote_addr=self.remote_addr)
        result = requests.Response()
        result.status_code = response.status
        result.reason = response.status_line.split(' ', 1)[1]
        result.headers = CaseInsensitiveDict(response.headers)
        result.raw = io.BytesIO(response.body)
        result.url = request.url
        result.request = request
        result.encoding = None
        return result

    def close(self):
        pass


def make_client(app, agent_der, api_version=None, client_cert=True,
                adapter=None):
    """A :class:`ipaserver.ca.client.DogtagClient` of ``ca1.ipa.test``
    whose transport is the WSGI application."""
    from ipaserver.ca import client as client_mod
    adapter = adapter or WSGIAdapter(app, agent_der)

    class _Client(client_mod.DogtagClient):
        def _make_adapter(self):
            return adapter

    kwargs = {}
    if client_cert:
        kwargs = {'client_cert': '/nonexistent/ra.pem',
                  'client_key': '/nonexistent/ra.key'}
    else:
        kwargs = {'client_cert': False}
    dc = _Client(HOST, ca_bundle='/nonexistent/ca.crt',
                 api_version=api_version, **kwargs)
    dc.adapter = adapter
    return dc


# ---------------------------------------------------------------------------
# environments
# ---------------------------------------------------------------------------

class WebEnv:
    """A runtime, its WSGI application and the agent certificate."""

    def __init__(self, runtime, server, keypair, agent_der, agent_key,
                 audit, nonce_store=None, http=None, dns=None):
        self.runtime = runtime
        self.server = server
        self.keypair = keypair
        self.agent_der = agent_der
        self.agent_key = agent_key
        self.audit = audit
        self.nonce_store = nonce_store
        self.http = http
        self.dns = dns
        self.app = CAApplication(runtime_factory=lambda: runtime)

    @property
    def clock(self):
        """The runtime clock (FixedClock)."""
        return self.runtime.clock

    def call(self, method='GET', path='/', cert=DEFAULT, **kwargs):
        """:func:`call_app` with the agent certificate by default."""
        if cert is DEFAULT:
            cert = self.agent_der
        return call_app(self.app, method=method, path=path, cert=cert,
                        **kwargs)

    def client(self, api_version=None, client_cert=True):
        """ng client of this environment (WSGI transport)."""
        return make_client(self.app, self.agent_der,
                           api_version=api_version, client_cert=client_cert)

    def add_agent_certificate(self, subject=AGENT_SUBJECT, key=None,
                              issuer=None, record=True, serial=None,
                              days=731, not_before=None):
        """Issue a certificate signed by the test CA (optionally with a
        certificate record); returns its DER."""
        cert_der = make_leaf_certificate(
            issuer or self.keypair, subject=subject, serial=serial,
            key=key or rsa_key(3), days=days, not_before=not_before)
        if record:
            self.runtime.repositories.certs.add(cert_der, 'system', None,
                                                'caSubsystemCert')
        return cert_der


def _ca_extensions():
    return [(crypto_x509.ExtendedKeyUsage(
        [crypto_x509.oid.ExtendedKeyUsageOID.OCSP_SIGNING]), False)]


def system_keys(keypair):
    """``{nickname: (key, DER)}`` of the CA key and test OCSP/KRA keys
    issued by *keypair*."""
    ocsp_key, transport_key, storage_key = rsa_key(10), rsa_key(11), \
        rsa_key(12)
    return {
        constants.CA_SIGNING_NICKNAME: (keypair.private_key, keypair.der),
        constants.OCSP_SIGNING_NICKNAME: (ocsp_key, make_leaf_certificate(
            keypair, subject='CN=OCSP Subsystem,O=IPA.TEST', key=ocsp_key,
            extensions=_ca_extensions())),
        constants.KRA_TRANSPORT_NICKNAME: (
            transport_key, make_leaf_certificate(
                keypair, subject='CN=KRA Transport Certificate,O=IPA.TEST',
                key=transport_key)),
        constants.KRA_STORAGE_NICKNAME: (
            storage_key, make_leaf_certificate(
                keypair, subject='CN=KRA Storage Certificate,O=IPA.TEST',
                key=storage_key)),
    }


def make_runtime(config, pool, token, clock=None, audit=None,
                 validators=None, nonce_store=None):
    """Runtime with the real services, a recording audit log and a
    fake ACME nonce store/validators."""
    clock = clock or clock_mod.FixedClock(NOW)
    audit = audit if audit is not None else sup.FakeAudit()
    nonce_store = nonce_store or acme_sup.FakeNonceStore()
    builders = {
        'audit': lambda rt: audit,
        'acme': lambda rt: ACMEService(rt, nonce_store=nonce_store,
                                       validators=validators),
    }
    runtime = Runtime(config, clock=clock,
                      token_factory=lambda _config, _clock: token,
                      pool_factory=lambda _config: pool, builders=builders)
    return runtime, audit, nonce_store


def add_agent(runtime, agent_der, ra_groups=RA_GROUPS, kra=True,
              ra_full_name='ipara', kra_full_name='IPA KRA User'):
    """Create ``uid=ipara`` (o=ipaca) and ``uid=ipakra`` (o=kra) holding
    *agent_der* with the oracle's group memberships."""
    repos = runtime.repositories
    user = repos.users.add_user(constants.RA_AGENT_UID,
                                constants.USER_TYPE_AGENT,
                                cert_der=agent_der, full_name=ra_full_name)
    for group in ra_groups:
        repos.users.add_member(group, user.dn)
    if kra:
        kra_user = repos.kra_users.add_user(
            constants.KRA_AGENT_UID, constants.USER_TYPE_AGENT,
            cert_der=agent_der, full_name=kra_full_name)
        repos.kra_users.add_member(constants.GROUP_DRM_AGENTS, kra_user.dn)


def make_web_env(ldap_server, pool, config, keypair, clock=None,
                 crl_master=True, agent=True):
    """Complete runtime on the 389-ds fixture (see module docstring)."""
    sup.load_profiles(ldap_server)
    token = SoftToken.from_keys(system_keys(keypair))
    http = acme_sup.HTTPChallengeStub()
    dns = acme_sup.DNSChallengeStub()
    validators = {constants.ACME_CHALLENGE_HTTP01: http,
                  constants.ACME_CHALLENGE_DNS01: dns}
    runtime, audit, nonce_store = make_runtime(config, pool, token, clock,
                                               validators=validators)
    runtime.authorities.ensure_host_authority_entry()
    flags = [constants.CONFIG_ENABLED_SERVICE, constants.CONFIG_NG_CA]
    if crl_master:
        flags.append(constants.CONFIG_CRL_GENERATION_MASTER)
    sup.add_master(ldap_server, HOST, flags=flags)
    runtime.repositories.security_domain.add_host(SecurityDomainHost(
        'CA', HOST, domain_manager=True, clone=False))
    agent_key = rsa_key(3)
    agent_der = make_leaf_certificate(keypair, subject=AGENT_SUBJECT,
                                      key=agent_key)
    runtime.repositories.certs.add(agent_der, 'system', None,
                                   'caSubsystemCert')
    if agent:
        add_agent(runtime, agent_der)
    env = WebEnv(runtime, ldap_server, keypair, agent_der, agent_key, audit,
                 nonce_store=nonce_store, http=http, dns=dns)
    return env


def module_config(base, ldap_server, timezone='UTC', **sections):
    """CAConfig below *base* on the 389-ds fixture (module fixtures)."""
    overrides = {'global': {'ldap_uri': ldap_server.uri,
                            'dogtag_timezone': timezone,
                            'timezone_check': 'off'}}
    for name, values in sections.items():
        overrides.setdefault(name, {}).update(
            {k: str(v) for k, v in values.items()})
    path = conftest.write_ca_config(base, overrides=overrides)
    return config_mod.load_config(path, default_conf=None)


class GoldenKeyPair(conftest.TestKeyPair):
    """The oracle's CA key pair (``ca-signing.p12``)."""

    __test__ = False


def make_golden_env(ldap_server, config, clock=None):
    """Runtime on the oracle's data and keys (see module docstring).

    The caller restores the base DIT (``ldap_server.reset()``) afterwards.
    """
    ldap_server.reset(ipaca_base=False)
    for name in GOLDEN_LDIFS:
        ldap_server.load_golden(name)
    pool = ldap_server.make_pool()
    ca_key, ca_cert = load_golden_p12('ca-signing.p12')
    keypair = GoldenKeyPair(ca_key, ca_cert, constants.CA_SIGNING_NICKNAME)
    keys = {constants.CA_SIGNING_NICKNAME: (ca_key, der(ca_cert))}
    for nickname, name in ((constants.KRA_TRANSPORT_NICKNAME,
                            'kra-transport.p12'),
                           (constants.KRA_STORAGE_NICKNAME,
                            'kra-storage.p12')):
        key, cert = load_golden_p12(name)
        keys[nickname] = (key, der(cert))
    token = SoftToken.from_keys(keys)
    with open(os.path.join(GOLDEN_DIR, 'custodia',
                           'ca_wrapped-sub1-aes128cbc.json'),
              encoding='utf-8') as f:
        payload = json.load(f)
    custodia.import_wrapped_key(token,
                                constants.lwca_nickname(sup.SUB1_AID),
                                payload)
    runtime, audit, nonce_store = make_runtime(
        config, pool, token,
        clock or clock_mod.FixedClock(datetime.datetime(
            2026, 10, 23, 12, 0, 0, tzinfo=UTC)))
    agent_key = rsa_key(4)
    agent_der = make_leaf_certificate(keypair, subject='CN=IPA RA ng,'
                                      'O=IPA.TEST', key=agent_key)
    repos = runtime.repositories
    repos.certs.add(agent_der, 'system', None, 'caSubsystemCert')
    repos.users.add_certificate(constants.RA_AGENT_UID, agent_der)
    repos.kra_users.add_certificate(constants.KRA_AGENT_UID, agent_der)
    env = WebEnv(runtime, ldap_server, keypair, agent_der, agent_key, audit,
                 nonce_store=nonce_store)
    env.pool = pool
    return env


# ---------------------------------------------------------------------------
# comparisons
# ---------------------------------------------------------------------------

def shape(value):
    """Structure of a JSON value: member names and value types."""
    if isinstance(value, dict):
        return {k: shape(v) for k, v in value.items()}
    if isinstance(value, list):
        return [shape(v) for v in value[:1]]
    if isinstance(value, bool):
        return 'bool'
    if isinstance(value, int):
        return 'int'
    if value is None:
        return 'null'
    return type(value).__name__


def assert_error(response, status, class_name, message=None,
                 attributes=None):
    """Assert a Dogtag JSON error body (design 9.2)."""
    assert response.status == status, response
    assert response.content_type == 'application/json', response
    body = response.json()
    assert set(body) == {'Attributes', 'ClassName', 'Code', 'Message'}
    assert body['ClassName'] == class_name, body
    assert body['Code'] == status
    if message is not None:
        assert body['Message'] == message, body
    if attributes is not None:
        assert body['Attributes'] == {'Attribute': [
            {'name': k, 'value': v} for k, v in attributes]}, body
    return body


def assert_golden_error(response, exchange):
    """Same status, ``ClassName``, ``Code``, ``Message`` and attributes as
    the golden Dogtag error."""
    golden = exchange['response']
    body = golden['body']
    return assert_error(response, golden['status'], body['ClassName'],
                        body['Message'],
                        [(a['name'], a['value'])
                         for a in body['Attributes']['Attribute']])
