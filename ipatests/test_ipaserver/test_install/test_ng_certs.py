#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Certificate issuance of the installers (``ipaserver.install.certs``).

``CertDB.pki_issue_certificate`` issues the first-server DS, HTTP and KDC
certificates and the ``ipa-pkinit-manage`` certificate: in-process through
the local native CA when ``ipa-ca.conf`` exists, else through the REST API
of a CA server on port 443 with the RA certificate and a verified TLS
connection (D-INT-11, critic P2-3). The Dogtag-only issuance helpers are
gone, no installer module imports ``pki`` (critic P0-4) and the memory
check accounts for the native CA instead of a JVM.
"""

import ast
import os

import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import ipaserver
from ipaplatform.paths import paths
from ipapython.admintool import ScriptError
from ipaserver.install import certs
from ipaserver.install import installutils

TREE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(
    ipaserver.__file__)))


class FakeEnv:
    realm = 'IPA.TEST'
    domain = 'ipa.test'
    host = 'ng1.ipa.test'
    ca_host = 'ng1.ipa.test'
    key_type_size = 'rsa:2048'


class FakeAPI:
    env = FakeEnv()

    class Backend:
        ldap2 = object()


def _certificate():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = crypto_x509.Name.from_rfc4514_string('CN=ng1.ipa.test,O=IPA.TEST')
    import datetime
    now = datetime.datetime.now(datetime.timezone.utc)
    return (crypto_x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(99)
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))


@pytest.fixture
def issue_env(tmp_path, monkeypatch):
    monkeypatch.setattr(certs, 'api', FakeAPI())
    monkeypatch.setattr(paths, 'USR_SHARE_IPA_DIR',
                        os.path.join(TREE_ROOT, 'install', 'share'))
    monkeypatch.setattr(paths, 'IPA_CA_CONF', str(tmp_path / 'ipa-ca.conf'),
                        raising=False)
    calls = []
    cert_pem = _certificate().public_bytes(
        serialization.Encoding.PEM).decode()

    def local(profile, csr):
        calls.append(('local', profile, csr))
        return cert_pem

    def remote(profile, csr):
        calls.append(('remote', profile, csr))
        return cert_pem

    monkeypatch.setattr(certs, 'issue_certificate_locally', local)
    monkeypatch.setattr(certs, 'issue_certificate_remotely', remote)
    db_dir = tmp_path / 'db'
    db_dir.mkdir()
    db = certs.CertDB('IPA.TEST', nssdir=str(db_dir))
    return tmp_path, db, calls, cert_pem


@pytest.mark.parametrize('local', [True, False])
def test_pki_issue_certificate_branches(issue_env, local):
    tmp_path, db, calls, cert_pem = issue_env
    if local:
        (tmp_path / 'ipa-ca.conf').write_text('[global]\n')
    keyfile = str(tmp_path / 'key.pem')
    certfile = str(tmp_path / 'cert.pem')
    db.pki_issue_certificate('HTTP', 'caIPAserviceCert', keyfile, certfile,
                             dns_2_san='DNS.2 = ipa-ca.ipa.test')
    ((branch, profile, csr_pem),) = calls
    assert branch == ('local' if local else 'remote')
    assert profile == 'caIPAserviceCert'
    csr = crypto_x509.load_pem_x509_csr(csr_pem.encode())
    assert csr.subject.rfc4514_string() == 'CN=ng1.ipa.test,O=IPA.TEST'
    san = csr.extensions.get_extension_for_class(
        crypto_x509.SubjectAlternativeName).value
    assert san.get_values_for_type(crypto_x509.DNSName) == [
        'ng1.ipa.test', 'ipa-ca.ipa.test']
    with open(certfile) as f:
        assert f.read() == cert_pem
    with open(keyfile, 'rb') as f:
        key = serialization.load_pem_private_key(f.read(), None)
    assert key.public_key().public_numbers() == \
        csr.public_key().public_numbers()


def test_pkinit_certificate_is_rsa(issue_env, monkeypatch):
    tmp_path, db, calls, _cert_pem = issue_env

    class MLDSAEnv(FakeEnv):
        key_type_size = 'mldsa:65'

    fake = FakeAPI()
    fake.env = MLDSAEnv()
    monkeypatch.setattr(certs, 'api', fake)
    db.pki_issue_certificate('krbtgt', 'KDCs_PKINIT_Certs',
                             str(tmp_path / 'kdc.key'),
                             str(tmp_path / 'kdc.crt'))
    csr = crypto_x509.load_pem_x509_csr(calls[0][2].encode())
    assert isinstance(csr.public_key(), rsa.RSAPublicKey)
    assert csr.public_key().key_size == 2048


class FakeEnrollment:
    def __init__(self, operation_result='success', encoded='PEM'):
        self.request = {'operationResult': operation_result}
        self.certificate = {'Encoded': encoded} if encoded else None


class FakeClient:
    instances = []
    results = [FakeEnrollment()]
    error = None

    def __init__(self, host, port=None, **kwargs):
        self.host = host
        self.port = port
        self.kwargs = kwargs
        self.calls = []
        FakeClient.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def detect_api(self):
        self.calls.append('detect_api')

    def enroll(self, profile, inputs):
        self.calls.append(('enroll', profile, inputs))
        if FakeClient.error is not None:
            raise FakeClient.error
        return FakeClient.results


@pytest.fixture
def fake_client(monkeypatch):
    from ipaserver.ca import client as ca_client
    FakeClient.instances = []
    FakeClient.results = [FakeEnrollment()]
    FakeClient.error = None
    monkeypatch.setattr(ca_client, 'DogtagClient', FakeClient)
    monkeypatch.setattr(certs, 'api', FakeAPI())
    seen = []

    def find(svcname, conn=None, preferred_hosts=(), api=None):
        seen.append((svcname, list(preferred_hosts)))
        return 'dogtag1.ipa.test'

    monkeypatch.setattr(certs, 'find_providing_server', find)
    return seen


def test_remote_issuance_verifies_tls_on_443(fake_client):
    pem = certs.issue_certificate_remotely('caIPAserviceCert', 'CSR')
    assert pem == 'PEM'
    (client,) = FakeClient.instances
    assert client.host == 'dogtag1.ipa.test'
    assert client.port == 443
    assert client.kwargs == {'ca_bundle': paths.IPA_CA_CRT,
                             'client_cert': paths.RA_AGENT_PEM,
                             'client_key': paths.RA_AGENT_KEY}
    assert client.calls == [
        'detect_api',
        ('enroll', 'caIPAserviceCert',
         {'cert_request_type': 'pkcs10', 'cert_request': 'CSR'})]
    assert fake_client == [('CA', ['ng1.ipa.test'])]


@pytest.mark.parametrize('results', [
    [],
    [FakeEnrollment(), FakeEnrollment()],
    [FakeEnrollment(operation_result='failure')],
    [FakeEnrollment(encoded=None)],
])
def test_remote_issuance_failures(fake_client, results):
    FakeClient.results = results
    with pytest.raises(RuntimeError):
        certs.issue_certificate_remotely('caIPAserviceCert', 'CSR')


def test_remote_issuance_maps_ca_errors(fake_client):
    from ipaserver.ca import errors as ca_errors
    FakeClient.error = ca_errors.CAConnectionError('refused')
    with pytest.raises(RuntimeError) as e:
        certs.issue_certificate_remotely('caIPAserviceCert', 'CSR')
    assert 'refused' in str(e.value)


def test_local_issuance(monkeypatch, tmp_path):
    from ipaserver.ca import config as ca_config
    from ipaserver.ca import errors as ca_errors
    from ipaserver.ca import runtime as ca_runtime
    cert = _certificate()
    der = cert.public_bytes(serialization.Encoding.DER)
    monkeypatch.setattr(paths, 'IPA_CA_CONF', str(tmp_path / 'ipa-ca.conf'),
                        raising=False)
    events = []

    class Record:
        certificate = der

    class Engine:
        def issue_direct(self, profile, csr):
            events.append(('issue', profile, csr))
            if profile == 'bad':
                raise ca_errors.PolicyRejected('rejected')
            return Record()

    class Runtime:
        def __init__(self, config):
            events.append(('runtime', config))
            self.ca = Engine()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            events.append('closed')

    def load_config(path):
        events.append(('config', path))
        return 'CONFIG'

    monkeypatch.setattr(ca_config, 'load_config', load_config)
    monkeypatch.setattr(ca_runtime, 'Runtime', Runtime)
    pem = certs.issue_certificate_locally('caIPAserviceCert', 'CSR')
    assert pem == cert.public_bytes(serialization.Encoding.PEM).decode()
    assert events == [('config', paths.IPA_CA_CONF), ('runtime', 'CONFIG'),
                      ('issue', 'caIPAserviceCert', 'CSR'), 'closed']
    with pytest.raises(RuntimeError) as e:
        certs.issue_certificate_locally('bad', 'CSR')
    assert 'rejected' in str(e.value)


def test_dogtag_issuance_helpers_are_gone():
    for name in ('pki_issue_ra_certificate', 'issue_server_cert',
                 'create_server_cert', 'request_service_cert',
                 'request_cert', 'setup_cert_request'):
        assert not hasattr(certs.CertDB, name), name
    for name in ('expand_replica_info', 'read_replica_info',
                 'read_replica_info_dogtag_port', 'kadmin_modprinc'):
        assert not hasattr(installutils, name), name


def _imports_pki(path):
    with open(path, encoding='utf-8') as f:
        tree = ast.parse(f.read(), path)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or '']
        else:
            continue
        if any(n == 'pki' or n.startswith('pki.') for n in names):
            return True
    return False


def test_no_installer_module_imports_pki():
    top = os.path.join(TREE_ROOT, 'ipaserver', 'install')
    offenders = []
    for root, _dirs, files in os.walk(top):
        for name in files:
            if name.endswith('.py'):
                path = os.path.join(root, name)
                if _imports_pki(path):
                    offenders.append(os.path.relpath(path, TREE_ROOT))
    assert offenders == []


# ---------------------------------------------------------------------------
# memory requirement
# ---------------------------------------------------------------------------

class FakeMemory:
    def __init__(self, available):
        self.available = available


@pytest.fixture
def available_memory(monkeypatch):
    import psutil
    state = {}
    monkeypatch.setattr(installutils, 'in_container', lambda: False)
    monkeypatch.setattr(psutil, 'virtual_memory',
                        lambda: FakeMemory(state['available']))

    def set_available(value):
        state['available'] = value
    return set_available


@pytest.mark.parametrize('ca, available, ok', [
    (False, 1050 * 1000 * 1000, True),
    (False, 1049 * 1000 * 1000, False),
    (True, 1270 * 1000 * 1000, True),
    (True, 1269 * 1000 * 1000, False),
    (True, 1200 * 1000 * 1000, False),
])
def test_memory_requirement(available_memory, ca, available, ok):
    assert installutils.CA_MEMORY_REQUIREMENT == 220 * 1000 * 1000
    available_memory(available)
    if ok:
        installutils.check_available_memory(ca=ca)
    else:
        with pytest.raises(ScriptError) as e:
            installutils.check_available_memory(ca=ca)
        assert ('%.2fGB' % (1.27 if ca else 1.05)) in str(e.value)
