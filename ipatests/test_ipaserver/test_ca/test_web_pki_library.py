#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""The real ``python3-idm-pki`` client against the WSGI application.

``test_web_compat_pki_client.py`` reproduces the 11.9 call sequences with
plain ``requests``; this module drives the **real** client library
(``pki.client``, ``pki.cert``, ``pki.profile``, ``pki.authority``,
``pki.system``, ``pki.kra``, ``pki.key``, ``pki.account``, ``pki.acme``)
in process against :class:`ipaserver.ca.web.app.CAApplication`, with
every call FreeIPA 4.13.4 makes through it (design 20.3 layer 4):

* ``ipaserver/plugins/dogtag.py``: ``support_v2``, ``APIClient``
  login/logout, ``ra`` (``check_request_status``, ``get_certificate``,
  ``request_certificate``, ``get_pki_version``, ``revoke_certificate``,
  ``take_certificate_off_hold``, ``find``), ``kra.get_client``,
  ``ra_certprofile``, ``ra_lightweight_ca``, ``ra_securitydomain``;
* ``ipaserver/plugins/vault.py``: ``vaultconfig_show``,
  ``vault_archive_internal``, ``vault_retrieve_internal``, ``vault_del``;
* ``ipaserver/install``: ``dogtaginstance.get_security_domain``,
  ``cainstance`` (``ra_lightweight_ca.read_ca('host-authority')``),
  ``certs.CertDB.pki_issue_certificate`` (API auto-detection, no
  ``support_v2``) and ``ipa_acme_manage.acme_state``.

The backend code is re-stated here without the ``api`` object (the
``find_providing_server`` host lookup and the IPA error mapping are left
out); every library call, argument and attribute access is the 4.13.4
one. ``updateCRL`` and ``getStatus``/``getCertChain`` do not go through
the library (``ipapython.dogtag.https_request``) and are covered by
``test_web_legacy.py`` and ``test_web_compat_pki_client.py``.

The library (GPL/LGPL) is not vendored. The tests run when ``pki`` is
importable: ``python3-idm-pki`` (EL10 AppStream) installed, or
``IPA_NG_PKI_CLIENT`` naming a directory with a copy of the ``pki``
package, e.g. the one of the oracle::

    podman exec dogtag1 tar -C /usr/lib/python3.12/site-packages \\
        -cf - --exclude=__pycache__ pki | tar -C "$dir" -xf -
    RUN_TESTS_PODMAN_ARGS="-v $dir:/pki-client:ro \\
        -e IPA_NG_PKI_CLIENT=/pki-client" contrib/ng/run-tests.sh \\
        ipatests/test_ipaserver/test_ca/test_web_pki_library.py

Otherwise the module is skipped.
"""

import base64
import json
import os
import re
import sys
import time

import pytest
import requests

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization

from ipaserver.ca import constants
from ipaserver.ca.asn1 import pkcs7

from ipatests.test_ipaserver.test_ca import conftest
from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca import test_kra_support as kra_sup
from ipatests.test_ipaserver.test_ca import test_web_support as web
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory)

PKI_CLIENT_ENV = 'IPA_NG_PKI_CLIENT'

_pki_path = os.environ.get(PKI_CLIENT_ENV)
if _pki_path and os.path.isdir(os.path.join(_pki_path, 'pki')) and \
        _pki_path not in sys.path:
    # appended: an installed python3-idm-pki wins over the copy
    sys.path.append(_pki_path)

pki = pytest.importorskip(
    'pki', reason='python3-idm-pki is not installed and %s is not set'
    % PKI_CLIENT_ENV)
import pki.account  # noqa: E402
import pki.acme  # noqa: E402
import pki.authority  # noqa: E402
import pki.ca  # noqa: E402
import pki.cert  # noqa: E402
import pki.client  # noqa: E402
import pki.crypto  # noqa: E402
import pki.encoder  # noqa: E402
import pki.info  # noqa: E402
import pki.key  # noqa: E402
import pki.kra  # noqa: E402
import pki.profile  # noqa: E402
import pki.subsystem  # noqa: E402
import pki.system  # noqa: E402

pytestmark = pytest.mark.ldapserver

HOST = web.HOST
RA_AGENT_PEM = '/var/lib/ipa/ra-agent.pem'
RA_AGENT_KEY = '/var/lib/ipa/ra-agent.key'
#: ``ipapython/dogtag.py`` constants used by the 4.13.4 callers
RA_AGENT_PROFILE = 'caSubsystemCert'
KDC_PROFILE = 'KDCs_PKINIT_Certs'
UNKNOWN_AID = '00000000-0000-0000-0000-000000000000'
#: ``ipalib/x509.py`` ``PEM_CERT_REGEX`` (what ``ra`` strips the PEM with)
PEM_CERT_REGEX = re.compile(
    b'(-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----)',
    re.DOTALL)
#: ``ra.revoke_certificate`` reason labels (dogtag.py, index = code)
REASONS = ['Unspecified', 'Key_Compromise', 'CA_Compromise',
           'Affiliation_Changed', 'Superseded', 'Cessation_of_Operation',
           'Certificate_Hold', 'NOTUSED', 'Remove_from_CRL',
           'Privilege_Withdrawn', 'AA_Compromise']
#: ``ipaserver/plugins/vault.py`` ``_translate_algorithm``
VAULT_OIDS = {'aes-128-cbc': pki.crypto.AES_128_CBC_OID,
              'des-ede3-cbc': pki.crypto.DES_EDE3_CBC_OID}


@pytest.fixture
def env(ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair,
        tmp_path):
    config = sup.make_config(ipaca_config_factory)
    environment = web.make_web_env(ldap_server, ipaca_conn, config,
                                   ca_keypair)
    sup.load_profiles(ldap_server, (KDC_PROFILE,))
    ca_file = tmp_path / 'ca.crt'
    ca_file.write_bytes(ca_keypair.certificate.public_bytes(
        serialization.Encoding.PEM))
    environment.ca_bundle = str(ca_file)
    return environment


@pytest.fixture
def keyset(monkeypatch):
    """``KEY_WRAP_PARAMETER_SET=1`` of ``/usr/share/pki/etc/pki.conf``
    (``KeyClient.get_client_keyset`` would source the files)."""
    monkeypatch.setenv('KEY_WRAP_PARAMETER_SET', '1')


def _csr(make_csr, cn='web1.ipa.test'):
    csr_der, _key = make_csr('CN=%s,O=IPA.TEST' % cn, dns_names=(cn,))
    return sup.csr_pem(csr_der)


def _second_agent(env, uid='agent2'):
    """An agent in ``Registration Manager Agents`` only."""
    cert_der = env.add_agent_certificate(subject='CN=%s,O=IPA.TEST' % uid,
                                         key=web.rsa_key(6))
    users = env.runtime.repositories.users
    user = users.add_user(uid, constants.USER_TYPE_AGENT, cert_der=cert_der)
    users.add_member(constants.GROUP_REGISTRATION_MANAGER_AGENTS, user.dn)
    return cert_der


# ---------------------------------------------------------------------------
# transport: the library's sessions talk to the WSGI application
# ---------------------------------------------------------------------------

class Server:
    """Creates ``pki.client.PKIClient`` objects bound to the application.

    The library's ``SSLContextAdapter`` is replaced by the in-process
    adapter after construction; everything above the transport (paths,
    headers, query parameters, bodies, response parsing, exception
    mapping) is the library's own code.
    """

    def __init__(self, env, cert_der=None):
        self.env = env
        self.adapter = web.WSGIAdapter(env.app,
                                       cert_der or env.agent_der)

    @property
    def calls(self):
        return self.adapter.calls

    def mount(self, connection):
        connection.session.mount('https://', self.adapter)
        return connection

    def pki_client(self, port=443, host=HOST, verify=True):
        url = 'https://%s:%d' % (host, port)
        if verify:
            client = pki.client.PKIClient(url=url,
                                          ca_bundle=self.env.ca_bundle)
        else:
            client = pki.client.PKIClient(url=url, verify=False)
        self.mount(client.connection)
        return client

    def paths(self):
        return [path.split('?', 1)[0] for _method, path in self.calls]


# ---------------------------------------------------------------------------
# ipaserver/plugins/dogtag.py (4.13.4) without the api object
# ---------------------------------------------------------------------------

def support_v2(pki_client):
    """``dogtag.py:458-477``."""
    pki_client.api_path = 'v2'
    pki_client.api_version = 'v2'
    try:
        pki_client.info_client.get_info()
    except Exception:  # pylint: disable=broad-except
        pki_client.api_path = 'rest'
        pki_client.api_version = 'v1'
    return pki_client


def force_v1(pki_client):
    """What ``support_v2`` leaves behind when ``/pki/v2/info`` fails
    (a Dogtag before 11.6 in the topology)."""
    pki_client.api_path = 'rest'
    pki_client.api_version = 'v1'
    return pki_client


class APIClient:
    """``dogtag.APIClient`` (``__enter__``/``__exit__``)."""

    def __init__(self, server, port=None, api=None):
        self.server = server
        self.override_port = port
        self.api = api
        self.pki_client = None
        self.client = None

    def __enter__(self):
        port = self.override_port or 443
        pki_client = support_v2(self.server.pki_client(port))
        if self.api == 'rest':
            force_v1(pki_client)
        pki_client.set_client_auth(client_cert=RA_AGENT_PEM,
                                   client_key=RA_AGENT_KEY)
        self.pki_client = pki_client
        api_path = pki_client.get_api_path()
        response = pki_client.connection.get('/ca/%s/account/login'
                                             % api_path)
        # the 4.13.4 code does not guard this: the body must be JSON
        self.account = response.json()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        api_path = self.pki_client.get_api_path()
        self.pki_client.connection.get('/ca/%s/account/logout' % api_path)


class RA:
    """``dogtag.ra`` (one ``PKIClient`` per call, like 4.13.4)."""

    def __init__(self, server, api=None, port=None):
        self.server = server
        self.api = api
        self.override_port = port
        self.client = None

    def get_client(self):
        pki_client = support_v2(self.server.pki_client(
            self.override_port or 443))
        if self.api == 'rest':
            force_v1(pki_client)
        pki_client.set_client_auth(client_cert=RA_AGENT_PEM,
                                   client_key=RA_AGENT_KEY)
        ca_client = pki.ca.CAClient(pki_client)
        self.client = pki.cert.CertClient(ca_client)

    def check_request_status(self, request_id):
        request_id = int(request_id, 0)
        self.get_client()
        request = self.client.get_request(request_id)
        assert request.operation_result == 'success', request.error_message
        result = {}
        if request.cert_id:
            result['serial_number'] = int(request.cert_id, 16)
        # 4.13.4 says int(request.request_id): a v2 CertRequestInfo has
        # no requestURL, so request_id is Dogtag's "0x..." requestID and
        # int() raises ValueError against Dogtag 11.9 as well (upstream
        # bug of cert-status); parse it with its radix here
        result['request_id'] = int(request.request_id, 0)
        result['raw_request_id'] = request.request_id
        result['cert_request_status'] = request.request_status
        result['request_type'] = request.request_type
        return result

    def get_certificate(self, serial_number):
        if isinstance(serial_number, str):
            serial_number = int(serial_number, 0)
        self.get_client()
        cert = self.client.get_cert(serial_number)
        result = {}
        text = cert.encoded
        match = PEM_CERT_REGEX.search(text.encode('utf-8'))
        assert match is not None
        result['certificate'] = match.group(2).decode('utf-8').strip()
        result['serial_number'] = int(cert.serial_number[2:], 16)
        result['serial_number_hex'] = cert.serial_number
        if hasattr(cert, 'RevocationReason'):
            result['revocation_reason'] = cert.RevocationReason
        return result

    def request_certificate(self, csr, profile_id, ca_id,
                            request_type='pkcs10'):
        inputs = {'cert_request_type': request_type, 'cert_request': csr}
        self.get_client()
        result = self.client.enroll_cert(profile_id, inputs, ca_id)
        assert len(result) == 1
        result = result[0]
        request_data = result.request
        assert request_data.request_status == \
            pki.cert.CertRequestStatus.COMPLETE, request_data.error_message
        text = result.cert.encoded
        match = PEM_CERT_REGEX.search(text.encode('utf-8'))
        assert match is not None
        return {
            'certificate': ''.join(
                match.group(2).decode('utf-8').splitlines()),
            'request_id': result.request.request_id,
            'cert_request_status': result.request.request_status,
        }

    def get_pki_version(self):
        pki_client = self.server.pki_client(self.override_port or 443)
        info_client = pki.info.InfoClient(pki_client)
        return str(info_client.get_version())

    def revoke_certificate(self, serial_number, revocation_reason=0):
        assert revocation_reason != 7
        self.get_client()
        result = self.client.revoke_cert(
            serial_number, revocation_reason=REASONS[revocation_reason])
        assert result.operation_result == 'success', result.error_message
        return {'revoked': True}

    def take_certificate_off_hold(self, serial_number):
        serial_number = int(serial_number, 0)
        self.get_client()
        result = self.client.unrevoke_cert(serial_number)
        return {'operation_result': result.operation_result,
                'error_string': result.error_message,
                'request_type': result.request_type}

    def find(self, options):
        def convert_time(value):
            ts = time.strptime(value, '%Y-%m-%d')
            return int(time.mktime(ts) * 1000)

        request = {}
        for attr, dattr in (('exactly', 'match_exactly'),
                            ('subject', 'common_name'),
                            ('issuer', 'issued_by'),
                            ('revocation_reason', 'revocation_reason'),
                            ('min_serial_number', 'serial_from'),
                            ('max_serial_number', 'serial_to'),
                            ('status', 'status')):
            if attr in options:
                request[dattr] = options[attr]
        for attr, dattr in (('validnotbefore_from', 'valid_not_before_from'),
                            ('validnotbefore_to', 'valid_not_before_to'),
                            ('validnotafter_from', 'valid_not_after_from'),
                            ('validnotafter_to', 'valid_not_after_to'),
                            ('issuedon_from', 'issued_on_from'),
                            ('issuedon_to', 'issued_on_to'),
                            ('revokedon_from', 'revoked_on_from'),
                            ('revokedon_to', 'revoked_on_to')):
            if attr in options:
                request[dattr] = str(convert_time(options[attr]))
        self.get_client()
        sizelimit = options.get('sizelimit', 0)
        if sizelimit == 0:
            sizelimit = 0x7fffffff
        result = self.client.list_certs(size=sizelimit, **request)
        results = []
        for cert in result.cert_data_info_list:
            results.append({
                'serial_number': int(cert.serial_number, 16),
                'serial_number_hex': cert.serial_number,
                'subject': cert.subject_dn,
                'issuer': cert.issuer_dn,
                'valid_not_before': cert.not_valid_before,
                'valid_not_after': cert.not_valid_after,
                'status': cert.status,
            })
        return results


class RACertProfile(APIClient):
    """``dogtag.ra_certprofile``."""

    def __enter__(self):
        super().__enter__()
        sub_client = pki.subsystem.SubsystemClient(self.pki_client, 'ca')
        self.client = pki.profile.ProfileClient(sub_client)
        return self

    def create_profile(self, profile_data):
        self.client.create_profile(profile_data, raw=True)

    def read_profile(self, profile_id):
        profile = self.client.get_profile(profile_id, raw=True)
        return profile.encode('utf-8')

    def update_profile(self, profile_id, profile_data):
        self.client.modify_profile(profile_data, profile_id=profile_id,
                                   raw=True)

    def enable_profile(self, profile_id):
        self.client.enable_profile(profile_id)

    def disable_profile(self, profile_id):
        self.client.disable_profile(profile_id)

    def delete_profile(self, profile_id):
        self.client.delete_profile(profile_id)

    def list_profiles(self):
        results = []
        for profile in self.client.list_profiles():
            results.append({'profile_id': profile.profile_id,
                            'profile_name': profile.profile_name,
                            'profile_enabled': str(profile.profileEnable)})
        return results


class RALightweightCA(APIClient):
    """``dogtag.ra_lightweight_ca``."""

    def __enter__(self):
        super().__enter__()
        sub_client = pki.subsystem.SubsystemClient(self.pki_client, 'ca')
        self.client = pki.authority.AuthorityClient(sub_client)
        return self

    def create_ca(self, dn):
        host_ca = None
        for ca in self.client.list_cas().ca_list:
            if ca.is_host_authority:
                host_ca = ca
                break
        assert host_ca is not None
        data = pki.authority.AuthorityData(
            dn=str(dn), description=str(dn), parent_aid=host_ca.aid)
        subca = self.client.create_ca(data)
        newca = self.client.get_ca(subca.aid)
        return {'id': subca.aid, 'issuerDN': host_ca.dn, 'dn': newca.dn}

    def read_ca(self, ca_id):
        subca = self.client.get_ca(ca_id)
        return {'id': subca.aid,
                'issuerDN': subca.issuerDN,  # pylint: disable=no-member
                'dn': subca.dn, 'enabled': subca.enabled}

    def read_ca_cert(self, ca_id):
        subca = self.client.get_ca(ca_id)
        cert = self.client.get_cert(subca.aid, 'PEM')
        c = crypto_x509.load_pem_x509_certificate(cert.encode('utf-8'))
        return c.public_bytes(serialization.Encoding.DER)

    def read_ca_chain(self, ca_id):
        subca = self.client.get_ca(ca_id)
        chain = self.client.get_chain(subca.aid, 'PEM')
        chain = chain.replace(r"----BEGIN PKCS7----", "")
        chain = chain.replace(r"----END PKCS7----", "")
        return base64.b64decode(chain)

    def disable_ca(self, ca_id):
        subca = self.client.get_ca(ca_id)
        self.client.disable_ca(subca.aid)

    def enable_ca(self, ca_id):
        subca = self.client.get_ca(ca_id)
        self.client.enable_ca(subca.aid)

    def delete_ca(self, ca_id):
        subca = self.client.get_ca(ca_id)
        self.client.delete_ca(subca.aid)


class RASecurityDomain(APIClient):
    """``dogtag.ra_securitydomain``."""

    def __enter__(self):
        super().__enter__()
        sub_client = pki.subsystem.SubsystemClient(self.pki_client, 'ca')
        self.client = pki.system.SecurityDomainClient(sub_client)
        return self

    def delete_domain(self, hostname, type):
        # pylint: disable=redefined-builtin
        self.client.remove_host(hostname, type.lower(), '443')


class ACMEState(APIClient):
    """``ipa_acme_manage.acme_state`` (port 8443 on a Dogtag server)."""

    def __init__(self, server):
        super().__init__(server, port=8443)

    def __enter__(self):
        super().__enter__()
        self.client = pki.acme.ACMEClient(self.pki_client)
        return self

    def enable(self):
        self.client.enable()

    def disable(self):
        self.client.disable()


def kra_get_client(server, env):
    """``dogtag.kra.get_client`` (deprecated ``PKIConnection`` path, so
    every KeyClient call goes to ``/kra/rest``)."""
    crypto = pki.crypto.CryptographyCryptoProvider(
        transport_cert_nick='ra_agent',
        transport_cert=crypto_x509.load_der_x509_certificate(
            env.agent_der))
    pki_client = support_v2(server.pki_client())
    pki_client.set_client_auth(client_cert=RA_AGENT_PEM,
                               client_key=RA_AGENT_KEY)
    return pki.kra.KRAClient(pki_client.connection, crypto)


def get_security_domain(server):
    """``dogtaginstance.get_security_domain`` (no client certificate)."""
    pki_client = server.pki_client(port=8443)
    sub_client = pki.subsystem.SubsystemClient(pki_client, 'ca')
    domain_client = pki.system.SecurityDomainClient(sub_client)
    return domain_client.get_domain_info()


def pki_issue_certificate(server, profile, csr, port=443):
    """``certs.CertDB.pki_issue_certificate`` (no ``support_v2``: the
    library detects the API from the server version)."""
    pki_client = server.pki_client(port=port, verify=False)
    pki_client.set_client_auth(client_cert=RA_AGENT_PEM,
                               client_key=RA_AGENT_KEY)
    ca_client = pki.ca.CAClient(pki_client)
    cert_client = pki.cert.CertClient(ca_client)
    inputs = {'cert_request_type': 'pkcs10', 'cert_request': csr}
    result = cert_client.enroll_cert(profile, inputs)[0]
    assert result.request.operation_result == 'success'
    cert_data = result.cert
    c = cert_client.get_cert(cert_data.serial_number)
    return pki_client, c.encoded


# ---------------------------------------------------------------------------
# ipaserver/plugins/vault.py (4.13.4)
# ---------------------------------------------------------------------------

def vault_config(server, env):
    """``vaultconfig_show``: the transport certificate DER."""
    kra_client = kra_get_client(server, env)
    return kra_client.system_certs.get_transport_cert().binary


def vault_archive(server, env, client_key_id, wrapped_vault_data,
                  wrapped_session_key, nonce, wrapping_algo):
    """``vault_archive_internal.execute``."""
    algorithm_oid = VAULT_OIDS[wrapping_algo]
    kra_client = kra_get_client(server, env)
    kra_account = pki.account.AccountClient(kra_client.connection,
                                            subsystem='kra')
    kra_account.login()
    response = kra_client.keys.list_keys(
        client_key_id, pki.key.KeyClient.KEY_STATUS_ACTIVE)
    for key_info in response.key_infos:
        kra_client.keys.modify_key_status(
            key_info.get_key_id(), pki.key.KeyClient.KEY_STATUS_INACTIVE)
    try:
        kra_client.keys.archive_encrypted_data(
            client_key_id, pki.key.KeyClient.PASS_PHRASE_TYPE,
            wrapped_vault_data, wrapped_session_key,
            algorithm_oid=algorithm_oid, nonce_iv=nonce)
    finally:
        kra_account.logout()


def vault_retrieve(server, env, client_key_id, wrapped_session_key,
                   wrapping_algo):
    """``vault_retrieve_internal.execute``: ``(vault_data, nonce)``."""
    algorithm_oid = VAULT_OIDS[wrapping_algo]
    kra_client = kra_get_client(server, env)
    kra_account = pki.account.AccountClient(kra_client.connection,
                                            subsystem='kra')
    kra_account.login()
    response = kra_client.keys.list_keys(
        client_key_id, pki.key.KeyClient.KEY_STATUS_ACTIVE)
    assert len(response.key_infos), 'No archived data.'
    key_info = response.key_infos[0]
    kra_client.keys.encrypt_alg_oid = algorithm_oid
    try:
        key = kra_client.keys.retrieve_key(key_info.get_key_id(),
                                           wrapped_session_key)
    finally:
        kra_account.logout()
    return key.encrypted_data, key.nonce_data


def vault_del(server, env, client_key_id):
    """``vault_del.post_callback``."""
    kra_client = kra_get_client(server, env)
    kra_account = pki.account.AccountClient(kra_client.connection,
                                            subsystem='kra')
    kra_account.login()
    response = kra_client.keys.list_keys(
        client_key_id, pki.key.KeyClient.KEY_STATUS_ACTIVE)
    for key_info in response.key_infos:
        kra_client.keys.modify_key_status(
            key_info.get_key_id(), pki.key.KeyClient.KEY_STATUS_INACTIVE)
    kra_account.logout()


# ---------------------------------------------------------------------------
# tests
# ---------------------------------------------------------------------------

def test_version_detection(env, keyset):
    server = Server(env)
    client = support_v2(server.pki_client())
    assert client.api_path == 'v2'
    assert RA(server).get_pki_version() == constants.DOGTAG_COMPAT_VERSION
    # no preset API (certs.py, dogtaginstance.py): the library picks v2
    # from the server version (>= 11.6)
    auto = server.pki_client(verify=False)
    assert auto.get_api_path() == 'v2'
    assert auto.get_api_version() == 'v2'
    # KeyClient.get_server_keyset: AES keyset for versions >= 10.4
    kra_client = kra_get_client(server, env)
    assert kra_client.keys.get_server_keyset() == 1
    assert kra_client.keys.encrypt_alg_oid == pki.crypto.AES_128_CBC_OID
    assert kra_client.keys.wrap_name == pki.crypto.WRAP_AES_CBC_PAD
    assert ('GET', '/pki/v2/info') in server.calls


def test_api_client_login_logout(env):
    server = Server(env)
    with APIClient(server) as api_client:
        assert api_client.account['id'] == constants.RA_AGENT_UID
        assert sorted(api_client.account['Roles']) == \
            sorted(sup.RA_GROUPS)
    assert server.paths()[-2:] == ['/ca/v2/account/login',
                                   '/ca/v2/account/logout']
    # 4.13.4 maps a 401 of the login to "PKI API login failed: invalid
    # authentication": it must arrive as requests.HTTPError
    anonymous = Server(env)
    anonymous.adapter.client_cert_der = None
    with pytest.raises(requests.exceptions.HTTPError) as e:
        with APIClient(anonymous):
            pass
    assert e.value.response.status_code == 401
    unmapped = Server(env, env.add_agent_certificate(
        subject='CN=nobody,O=IPA.TEST', key=web.rsa_key(7)))
    with pytest.raises(requests.exceptions.HTTPError) as e:
        with APIClient(unmapped):
            pass
    assert e.value.response.status_code == 401


@pytest.mark.parametrize('api', ['v2', 'rest'])
def test_ra_certificate_lifecycle(env, make_csr, api):
    server = Server(env)
    ra = RA(server, api=api)
    host_aid = env.runtime.authorities.host_authority().authority_id
    issued = ra.request_certificate(_csr(make_csr), 'caIPAserviceCert',
                                    host_aid)
    assert issued['cert_request_status'] == 'complete'
    der = base64.b64decode(issued['certificate'])
    cert = crypto_x509.load_der_x509_certificate(der)
    serial = cert.serial_number
    # v1: the library takes the id from requestURL (decimal), v2 from
    # requestID ("0x" hex), like against Dogtag 11.9
    request_id = issued['request_id']
    if api == 'rest':
        assert request_id.isdigit()
    else:
        assert request_id.startswith('0x')
    status = ra.check_request_status(str(int(request_id, 0)))
    assert status['serial_number'] == serial
    assert status['cert_request_status'] == 'complete'
    assert status['request_type'] == 'enrollment'
    shown = ra.get_certificate(str(serial))
    assert base64.b64decode(shown['certificate']) == der
    assert shown['serial_number'] == serial
    assert shown['serial_number_hex'] == '0x%x' % serial
    assert 'revocation_reason' not in shown
    # cert-find: the search body of the 4.13.4 options
    found = ra.find({'subject': 'web1.ipa.test', 'exactly': False,
                     'status': 'VALID', 'min_serial_number': serial,
                     'max_serial_number': serial,
                     'validnotafter_from': '2026-10-01',
                     'issuedon_from': '2026-10-01', 'sizelimit': 0})
    assert [r['serial_number'] for r in found] == [serial]
    assert found[0]['subject'] == 'CN=web1.ipa.test,O=IPA.TEST'
    assert found[0]['issuer'] == conftest.TEST_CA_SUBJECT
    assert isinstance(found[0]['valid_not_after'], int)
    # --issuer sends the DN as issuedBy (4.13.x regression, compat rule
    # of design 9.4.4)
    found = ra.find({'issuer': 'CN=Certificate Authority,O=IPA.TEST',
                     'subject': 'web1.ipa.test'})
    assert [r['serial_number'] for r in found] == [serial]
    # hold, show the reason, release, revoke for good
    assert ra.revoke_certificate(str(serial), 6) == {'revoked': True}
    assert ra.get_certificate(serial)['revocation_reason'] == 6
    found = ra.find({'revocation_reason': 6, 'status': 'REVOKED'})
    assert [r['serial_number'] for r in found] == [serial]
    released = ra.take_certificate_off_hold(str(serial))
    assert released['operation_result'] == 'success'
    assert released['request_type'] == 'unrevocation'
    assert 'revocation_reason' not in ra.get_certificate(serial)
    ra.revoke_certificate(str(serial), 1)
    with pytest.raises(pki.BadRequestException) as e:
        ra.revoke_certificate(str(serial), 4)
    # 4.13.4 rewrites '#' to '0x' in this message
    assert e.value.message.replace('#', '0x') == \
        'certificate 0x%x has already been revoked' % serial
    released = ra.take_certificate_off_hold(str(serial))
    assert released['operation_result'] == 'error'
    assert released['error_string'] == \
        'One or more certificates could not be unrevoked'
    with pytest.raises(pki.CertNotFoundException):
        ra.get_certificate(31)
    with pytest.raises(pki.CertNotFoundException):
        ra.take_certificate_off_hold('31')
    with pytest.raises(pki.RequestNotFoundException):
        ra.check_request_status('31')
    # enroll_cert fetches the template first (Dogtag's message)
    with pytest.raises(pki.BadRequestException) as e:
        ra.request_certificate(_csr(make_csr), 'noSuchProfile', None)
    assert e.value.message == ('Unable to get enrollment template for '
                               'noSuchProfile: Profile not found')


def test_ra_revoke_with_every_reason_label(env, make_csr):
    """Every label 4.13.4 can send (``cert-revoke --revocation-reason``)
    yields the matching code; 8 (``Remove_from_CRL``) releases a hold."""
    server = Server(env)
    ra = RA(server)
    for code, label in enumerate(REASONS):
        if label == 'NOTUSED':
            continue
        issued = ra.request_certificate(_csr(make_csr), 'caIPAserviceCert',
                                        None)
        serial = crypto_x509.load_der_x509_certificate(base64.b64decode(
            issued['certificate'])).serial_number
        if code == 8:
            ra.revoke_certificate(str(serial), 6)
            ra.revoke_certificate(str(serial), 8)
            assert 'revocation_reason' not in ra.get_certificate(serial)
            continue
        ra.revoke_certificate(str(serial), code)
        assert ra.get_certificate(serial)['revocation_reason'] == code


@pytest.mark.parametrize('api', ['v2', 'rest'])
def test_ra_pending_request_review_and_approval(env, make_csr, api):
    """``CertClient.enroll_cert`` approves pending requests: review
    (``CertReviewResponse.from_json``), re-encode, approve."""
    server = Server(env)
    submitter = Server(env, _second_agent(env))
    pki_client = support_v2(submitter.pki_client())
    if api == 'rest':
        force_v1(pki_client)
    pki_client.set_client_auth(client_cert=RA_AGENT_PEM,
                               client_key=RA_AGENT_KEY)
    cert_client = pki.cert.CertClient(pki.ca.CAClient(pki_client))
    request = cert_client.create_enrollment_request(
        'caServerCert', {'cert_request_type': 'pkcs10',
                         'cert_request': _csr(make_csr, 'web3.ipa.test')})
    infos = cert_client.submit_enrollment_request(request)
    info = infos.cert_request_info_list[0]
    assert info.request_status == pki.cert.CertRequestStatus.PENDING
    if api == 'rest':
        assert info.request_id.isdigit()
    ra = RA(server, api=api)
    ra.get_client()
    review = ra.client.review_request(info.request_id)
    assert review.profile_id == 'caServerCert'
    assert review.request_status == 'pending'
    assert review.policy_sets
    for policy_set in review.policy_sets:
        assert policy_set.policies
    # approve_request(request_id) without a review: the library reviews
    # again and posts the re-encoded CertReviewResponse
    response = ra.client.approve_request(info.request_id)
    assert response.status_code == 204
    done = ra.client.get_request(info.request_id)
    assert done.request_status == pki.cert.CertRequestStatus.COMPLETE
    assert ra.client.get_cert(done.cert_id).status == 'VALID'
    with pytest.raises(pki.BadRequestException) as e:
        ra.client.approve_request(info.request_id)
    assert e.value.message == \
        'Bad request data: Request Not In Pending State'
    # list_requests (pki ca-cert-request-find), reject/cancel of others
    listed = ra.client.list_requests(request_status='complete',
                                     request_type='enrollment')
    assert info.request_id in [r.request_id for r in listed]
    other = cert_client.submit_enrollment_request(
        cert_client.create_enrollment_request(
            'caServerCert', {'cert_request_type': 'pkcs10',
                             'cert_request': _csr(make_csr,
                                                  'web4.ipa.test')}))
    other_id = other.cert_request_info_list[0].request_id
    assert ra.client.reject_request(other_id).status_code == 204
    assert ra.client.get_request(other_id).request_status == 'rejected'


def test_ra_system_profile_completes_for_the_ra_agent(env, make_csr):
    """certmonger renewals (``cert_request`` with ``caServerCert``):
    the RA agent's request of a profile without authenticator completes
    at once, the library then fetches request and certificate."""
    server = Server(env)
    ra = RA(server)
    issued = ra.request_certificate(_csr(make_csr, 'ca1.ipa.test'),
                                    'caServerCert', None)
    assert issued['cert_request_status'] == 'complete'


@pytest.mark.parametrize('api', ['v2', 'rest'])
def test_ra_certprofile(env, api):
    server = Server(env)
    exchange = web.golden_exchange('profiles/09-create-raw.json')
    data = web.golden_body(exchange, 'request')
    with RACertProfile(server, api=api) as profile_api:
        listed = profile_api.list_profiles()
        ids = {p['profile_id'] for p in listed}
        assert {'caIPAserviceCert', 'caServerCert'} <= ids
        service = [p for p in listed
                   if p['profile_id'] == 'caIPAserviceCert'][0]
        assert service['profile_enabled'] == 'True'
        assert service['profile_name']
        raw = profile_api.read_profile('caIPAserviceCert')
        assert b'profileId=caIPAserviceCert\n' in raw
        assert b'classId=' in raw
        profile_api.create_profile(data)
        with pytest.raises(pki.ConflictingOperationException):
            profile_api.create_profile(data)
        assert profile_api.read_profile('goldenRest') == \
            web.golden_body(exchange)
        profile_api.update_profile('goldenRest', data.decode('utf-8'))
        profile_api.enable_profile('goldenRest')
        with pytest.raises(pki.ConflictingOperationException) as e:
            profile_api.enable_profile('goldenRest')
        assert e.value.message == 'Profile already enabled'
        with pytest.raises(pki.ConflictingOperationException):
            profile_api.update_profile('goldenRest', data)
        with pytest.raises(pki.ConflictingOperationException):
            profile_api.delete_profile('goldenRest')
        profile_api.disable_profile('goldenRest')
        profile_api.delete_profile('goldenRest')
        with pytest.raises(pki.ProfileNotFoundException):
            profile_api.delete_profile('goldenRest')
        with pytest.raises(pki.ProfileNotFoundException):
            profile_api.read_profile('goldenRest')
    # ProfileClient wraps every call in login/logout (no logout when
    # the call raised)
    paths = server.paths()
    segment = 'v2' if api == 'v2' else 'rest'
    # APIClient + 14 ProfileClient calls; 6 of them raised
    assert paths.count('/ca/%s/account/login' % segment) == 15
    assert paths.count('/ca/%s/account/logout' % segment) == 9


@pytest.mark.parametrize('api', ['v2', 'rest'])
def test_ra_lightweight_ca(env, make_csr, api):
    server = Server(env)
    host = env.runtime.authorities.host_authority()
    with RALightweightCA(server, api=api) as lwca:
        # cainstance.add_lightweight_ca_tracking / ensure_ipa_authority
        data = lwca.read_ca('host-authority')
        assert data['id'] == host.authority_id
        assert data['enabled'] is True
        assert lwca.read_ca_cert('host-authority') == env.keypair.der
        created = lwca.create_ca('CN=Sub Library,O=IPA.TEST')
        assert created['dn'] == 'CN=Sub Library,O=IPA.TEST'
        assert created['issuerDN'] == host.dn
        sub_id = created['id']
        info = lwca.read_ca(sub_id)
        assert info['issuerDN'] == host.dn
        sub_der = lwca.read_ca_cert(sub_id)
        sub_cert = crypto_x509.load_der_x509_certificate(sub_der)
        assert sub_cert.subject.rfc4514_string() == \
            'CN=Sub Library,O=IPA.TEST'
        chain = pkcs7.parse_certs_only(lwca.read_ca_chain(sub_id))
        assert sorted(chain) == sorted([sub_der, env.keypair.der])
    ra = RA(server, api=api)
    issued = ra.request_certificate(_csr(make_csr), 'caIPAserviceCert',
                                    sub_id)
    cert = crypto_x509.load_der_x509_certificate(
        base64.b64decode(issued['certificate']))
    assert cert.issuer.rfc4514_string() == 'CN=Sub Library,O=IPA.TEST'
    with RALightweightCA(server, api=api) as lwca:
        with pytest.raises(pki.ConflictingOperationException):
            lwca.delete_ca(sub_id)
        lwca.disable_ca(sub_id)
        assert lwca.read_ca(sub_id)['enabled'] is False
        lwca.enable_ca(sub_id)
        assert lwca.read_ca(sub_id)['enabled'] is True
        lwca.disable_ca(sub_id)
        lwca.delete_ca(sub_id)
        with pytest.raises(pki.ResourceNotFoundException):
            lwca.read_ca(sub_id)
        with pytest.raises(pki.BadRequestException):
            lwca.read_ca('not-a-uuid')
        with pytest.raises(pki.ForbiddenException) as e:
            lwca.client.delete_ca(host.authority_id)
        assert e.value.message == 'Cannot delete the host CA'
        # the library resolves host-authority to the id first
        with pytest.raises(pki.ForbiddenException) as e:
            lwca.disable_ca('host-authority')
        assert e.value.message == 'Cannot disable the host CA'
        with pytest.raises(pki.BadRequestException) as e:
            lwca.client.disable_ca('host-authority')
        assert e.value.message == 'Bad AuthorityID: host-authority'


def test_ra_securitydomain(env):
    server = Server(env)
    with RASecurityDomain(server) as domain:
        # server_del of a server without a KRA (idempotent, D-CA-20)
        domain.delete_domain('web9.ipa.test', 'KRA')
        domain.delete_domain(HOST, 'CA')
    assert '/ca/v2/securityDomain/hosts/ca%20ca1.ipa.test%20443' in \
        server.paths()
    info = get_security_domain(Server(env))
    assert 'CA' not in info.subsystems


def test_install_security_domain_info(env):
    """``dogtaginstance.is_installing_replica``: unauthenticated
    domainInfo with API auto-detection."""
    server = Server(env)
    server.adapter.client_cert_der = None
    info = get_security_domain(server)
    assert info.id == 'IPA'
    hosts = info.subsystems['CA'].hosts
    assert len(hosts) == 1
    host = list(hosts.values())[0]
    assert host.Hostname == HOST
    assert host.SecurePort == '443'
    assert host.DomainManager == 'TRUE'


def test_install_certificate_issuance(env, make_csr):
    """``CertDB.pki_issue_certificate`` against a remote CA (443)."""
    server = Server(env)
    csr_der, _key = make_csr('CN=%s,O=IPA.TEST' % HOST, dns_names=(HOST,))
    pki_client, encoded = pki_issue_certificate(
        server, KDC_PROFILE, sup.csr_pem(csr_der))
    assert pki_client.get_api_path() == 'v2'
    cert = crypto_x509.load_pem_x509_certificate(encoded.encode('ascii'))
    assert cert.subject.rfc4514_string() == 'CN=%s,O=IPA.TEST' % HOST
    assert encoded.startswith('-----BEGIN CERTIFICATE-----\n')
    assert encoded.endswith('\r\n-----END CERTIFICATE-----\n')
    # the RA agent certificate itself (caSubsystemCert profile)
    _client, encoded = pki_issue_certificate(
        server, RA_AGENT_PROFILE, _csr(make_csr, 'IPA RA renewed'),
        port=8443)
    assert crypto_x509.load_pem_x509_certificate(encoded.encode('ascii'))


def test_acme_manage(env):
    server = Server(env)
    with ACMEState(server) as acme:
        acme.disable()
        assert not env.runtime.acme.is_enabled()
        acme.enable()
        assert env.runtime.acme.is_enabled()
    assert ('POST', '/acme/disable') in server.calls
    assert ('POST', '/acme/enable') in server.calls


@pytest.mark.parametrize('wrapping_algo,padding_name', [
    ('aes-128-cbc', 'pkcs1v15'),
    ('aes-128-cbc', 'oaep'),
    ('des-ede3-cbc', 'pkcs1v15'),
])
def test_vault_round_trip(env, keyset, wrapping_algo, padding_name):
    server = Server(env)
    transport_der = vault_config(server, env)
    assert transport_der == env.runtime.kra.transport_certificate()
    transport = crypto_x509.load_der_x509_certificate(transport_der)
    oid = kra_sup.AES_OID if wrapping_algo == 'aes-128-cbc' \
        else kra_sup.DES3_OID
    client_key_id = 'ipa:/users/admin/vault-%s-%s' % (wrapping_algo,
                                                      padding_name)
    for generation in (b'first', b'second'):
        plaintext = kra_sup.vault_json(generation * 8)
        session, data, iv, _algo = kra_sup.client_archive_parts(
            transport.public_key(), plaintext, oid=oid, wrap=padding_name)
        vault_archive(server, env, client_key_id, data, session, iv,
                      wrapping_algo)
        algo = kra_sup.client_algorithm(oid)
        wrapped = kra_sup.wrap_session_key(transport.public_key(),
                                           algo.key, padding_name)
        vault_data, nonce = vault_retrieve(server, env, client_key_id,
                                           wrapped, wrapping_algo)
        assert kra_sup.cbc_decrypt(algo, nonce, vault_data) == plaintext
    # exactly one active record after the second archival
    kra_client = kra_get_client(server, env)
    active = kra_client.keys.list_keys(client_key_id, 'active').key_infos
    assert len(active) == 1
    inactive = kra_client.keys.list_keys(client_key_id,
                                         'inactive').key_infos
    assert len(inactive) == 1
    info = kra_client.keys.get_key_info(active[0].get_key_id())
    assert info.client_key_id == client_key_id
    assert info.status == 'active'
    by_client_id = kra_client.keys.get_active_key_info(client_key_id)
    assert by_client_id.get_key_id() == active[0].get_key_id()
    vault_del(server, env, client_key_id)
    assert kra_client.keys.list_keys(client_key_id,
                                     'active').key_infos == []
    # every vault call of a 4.13.4 server goes to /kra/rest
    kra_paths = [p for p in server.paths() if p.startswith('/kra/')]
    assert kra_paths
    assert all(p.startswith('/kra/rest/') for p in kra_paths), kra_paths


def test_vault_errors(env, keyset):
    server = Server(env)
    kra_client = kra_get_client(server, env)
    with pytest.raises(pki.KeyNotFoundException):
        kra_client.keys.get_key_info('0x7fffffff')
    with pytest.raises(pki.KeyNotFoundException):
        kra_client.keys.retrieve_key('0x7fffffff', b'\x00' * 256)
    with pytest.raises(pki.KeyNotFoundException):
        kra_client.keys.modify_key_status('0x7fffffff', 'inactive')
    with pytest.raises(pki.RequestNotFoundException):
        kra_client.keys.get_request_info('0x10')
    # a second active record cannot be archived directly
    transport = crypto_x509.load_der_x509_certificate(
        env.runtime.kra.transport_certificate())
    plaintext = kra_sup.vault_json(b'x')
    session, data, iv, _algo = kra_sup.client_archive_parts(
        transport.public_key(), plaintext)
    client_key_id = 'ipa:/shared/dup'
    archive = kra_client.keys.archive_encrypted_data
    archive(client_key_id, 'passPhrase', data, session,
            algorithm_oid=pki.crypto.AES_128_CBC_OID, nonce_iv=iv)
    with pytest.raises(pki.BadRequestException) as e:
        archive(client_key_id, 'passPhrase', data, session,
                algorithm_oid=pki.crypto.AES_128_CBC_OID, nonce_iv=iv)
    assert e.value.message == 'Can not archive already active existing key!'
    # a padding the KRA cannot unwrap maps to EncodingError in 4.13.4
    with pytest.raises(pki.PKIException):
        kra_client.keys.retrieve_key(
            kra_client.keys.list_keys(client_key_id,
                                      'active').key_infos[0].get_key_id(),
            os.urandom(256))
    anonymous = Server(env)
    anonymous.adapter.client_cert_der = None
    kra_client = kra_get_client(anonymous, env)
    with pytest.raises(requests.exceptions.HTTPError) as e:
        pki.account.AccountClient(kra_client.connection,
                                  subsystem='kra').login()
    assert e.value.response.status_code == 401


def test_every_library_error_is_mapped(env, make_csr):
    """D-CA-3: no error answer makes a decorated library method return
    None (an unmapped ``ClassName``)."""
    server = Server(env)
    ra = RA(server)
    ra.get_client()
    cert_client = ra.client
    calls = [
        lambda: cert_client.get_cert(31),
        lambda: cert_client.get_cert('zz'),
        lambda: cert_client.review_cert(31),
        lambda: cert_client.get_request(31),
        lambda: cert_client.review_request(31),
        lambda: cert_client.get_enrollment_template('noSuchProfile'),
        lambda: cert_client.revoke_cert(
            env.keypair.certificate.serial_number, 'Superseded'),
        lambda: cert_client.unrevoke_cert(31),
        lambda: cert_client.enroll_cert(
            'caIPAserviceCert', {'cert_request_type': 'pkcs10',
                                 'cert_request': 'garbage'}),
        lambda: cert_client.enroll_cert(
            'caIPAserviceCert', {'cert_request_type': 'pkcs10',
                                 'cert_request': _csr(make_csr)},
            UNKNOWN_AID),
        lambda: cert_client.enroll_cert(
            'caIPAserviceCert', {'cert_request_type': 'pkcs10',
                                 'cert_request': _csr(make_csr)},
            'not-a-uuid'),
    ]
    env.runtime.repositories.certs.add(env.keypair.der, 'system', None,
                                       'caCACert')
    with RALightweightCA(server) as lwca:
        calls.extend([
            lambda: lwca.client.get_ca(UNKNOWN_AID),
            lambda: lwca.client.get_cert('not-a-uuid', 'PEM'),
            lambda: lwca.client.create_ca(pki.authority.AuthorityData(
                dn='CN=X,O=IPA.TEST', description='x',
                parent_aid=UNKNOWN_AID)),
            lambda: lwca.client.create_ca(pki.authority.AuthorityData(
                dn=conftest.TEST_CA_SUBJECT, description='x',
                parent_aid=env.runtime.authorities.host_authority()
                .authority_id)),
        ])
        with RACertProfile(server) as profile_api:
            calls.extend([
                lambda: profile_api.client.get_profile('noSuch', raw=True),
                lambda: profile_api.client.get_profile('noSuch'),
                lambda: profile_api.client.enable_profile('noSuch'),
                lambda: profile_api.client.create_profile('x=y', raw=True),
                lambda: profile_api.client.modify_profile(
                    'profileId=noSuch\nclassId=caEnrollImpl\n',
                    profile_id='noSuch', raw=True),
            ])
            for call in calls:
                with pytest.raises(pki.PKIException) as e:
                    result = call()
                    # a None return is the silent failure of D-CA-3
                    pytest.fail('no exception, returned %r' % (result,))
                assert type(e.value) in \
                    set(pki.EXCEPTION_MAPPINGS.values()), e.value
                assert e.value.code >= 400


def test_json_bodies_of_the_library_are_accepted(env, make_csr):
    """The library's encoder output (``CustomTypeEncoder`` with
    ``sort_keys``, ``null`` members) reaches the parsers unchanged."""
    server = Server(env)
    ra = RA(server)
    ra.get_client()
    template = ra.client.get_enrollment_template('caIPAserviceCert')
    for profile_input in template.inputs:
        for attribute in profile_input.attributes:
            if attribute.name == 'cert_request':
                attribute.value = _csr(make_csr)
            elif attribute.name == 'cert_request_type':
                attribute.value = 'pkcs10'
    body = json.loads(json.dumps(template,
                                 cls=pki.encoder.CustomTypeEncoder,
                                 sort_keys=True))
    assert body['ProfileID'] == 'caIPAserviceCert'
    infos = ra.client.submit_enrollment_request(template)
    assert infos.cert_request_info_list[0].request_status == 'complete'
