#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Custodia key transfer of the ng installers.

* :meth:`CustodiaInstance.fetch_ca_key` against a fake Custodia peer that
  runs the real KEM message handling (``ipaserver.custodia.message.kem``)
  and answers ``keys/ca/<nickname>`` with the payload of a 4.13.4 Dogtag
  master (the golden ``kra-transport.p12`` exported by ``pk12util`` on
  ``dogtag1``, serialised like ``handlers/nsscert.py``) or of an ng master
  (``ipaserver.ca.custodia``); the payload imports into an NSS token;
* ``get_ca_keys``/``get_kra_keys`` write one PKCS#12 file protected by the
  Directory Manager password without Dogtag's Java ``PKCS12Export``;
* :mod:`ipaserver.secrets.pkcs12`: BER normalisation, MAC, merge;
* the ansible-freeipa facade (``CustodiaModes``, ``get_custodia_instance``,
  method signatures).

NSS tools (``certutil``, ``pk12util``) of the builder image create the
test keys; tests skip without them.
"""

import base64
import inspect
import json
import os
import shutil
import subprocess
import types
from unittest import mock
from urllib.parse import unquote

import pytest
import requests
from cryptography.hazmat.primitives.serialization import pkcs12 as \
    crypto_pkcs12
from jwcrypto.common import json_encode
from jwcrypto.jwk import JWK

from ipaserver.ca import custodia as ca_custodia
from ipaserver.custodia.message.formats import Validator
from ipaserver.custodia.message.kem import KEY_USAGE_ENC, KEY_USAGE_SIG
from ipaserver.install import custodiainstance
from ipaserver.secrets import client as secrets_client
from ipaserver.secrets import kem
from ipaserver.secrets import pkcs12

HERE = os.path.dirname(os.path.abspath(__file__))
GOLDEN = os.path.normpath(os.path.join(
    HERE, '..', 'test_ca', 'data', 'golden', 'private-TEST-ONLY'))
GOLDEN_PASSWORD = 'Secret123'
REALM = 'IPA.TEST'
REPLICA = 'replica.ipa.test'
PEER = 'dogtag1.ipa.test'
CA_NICK = 'caSigningCert cert-pki-ca'
TRANSPORT = 'transportCert cert-pki-kra'
DM_PASSWORD = 'DMSecret123!'

needs_nss = pytest.mark.skipif(
    shutil.which('certutil') is None or shutil.which('pk12util') is None,
    reason='NSS tools are not installed')


def _run(args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, **kwargs)


def _secret(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(text)
    return path


class NSSKeys:
    """Temporary NSS database with a CA and the shared system keys."""

    NICKNAMES = ('ocspSigningCert cert-pki-ca', 'subsystemCert cert-pki-ca',
                 'auditSigningCert cert-pki-ca', 'transportCert cert-pki-kra',
                 'storageCert cert-pki-kra', 'auditSigningCert cert-pki-kra')

    def __init__(self, directory):
        self.dir = directory
        self.db = os.path.join(directory, 'db')
        os.mkdir(self.db)
        self.pwfile = _secret(os.path.join(directory, 'pw'), 'tokenpin')
        noise = os.path.join(directory, 'noise')
        with open(noise, 'wb') as f:
            f.write(os.urandom(2048))
        _run(['certutil', '-N', '-d', 'sql:' + self.db, '-f', self.pwfile])
        _run(['certutil', '-S', '-d', 'sql:' + self.db, '-f', self.pwfile,
              '-z', noise, '-n', CA_NICK, '-s', 'CN=Certificate Authority,O=X',
              '-x', '-t', 'CT,C,C', '-m', '1', '-g', '2048', '-2'],
             input=b'y\n\ny\n')
        for serial, nickname in enumerate(self.NICKNAMES, start=2):
            _run(['certutil', '-S', '-d', 'sql:' + self.db, '-f',
                  self.pwfile, '-z', noise, '-n', nickname,
                  '-s', 'CN=%s,O=X' % nickname.split()[0], '-c', CA_NICK,
                  '-t', 'u,u,u', '-m', str(serial), '-g', '2048'])

    def export(self, nickname, password, cert_cipher=None):
        out = os.path.join(self.dir, 'export.p12')
        pw = _secret(os.path.join(self.dir, 'export.pw'), password)
        args = ['pk12util', '-o', out, '-n', nickname, '-d', 'sql:' + self.db,
                '-k', self.pwfile, '-w', pw]
        if cert_cipher:
            args += ['-C', cert_cipher]
        try:
            _run(args)
            with open(out, 'rb') as f:
                return f.read()
        finally:
            os.unlink(out)
            os.unlink(pw)


@pytest.fixture(scope='module')
def nss_keys(tmp_path_factory):
    if shutil.which('certutil') is None or shutil.which('pk12util') is None:
        pytest.skip('NSS tools are not installed')
    return NSSKeys(str(tmp_path_factory.mktemp('nsskeys')))


def _import_into_new_db(directory, data, password):
    """``pk12util -i`` into a fresh database; returns ``(certs, keys)``
    as printed by ``certutil -L`` / ``-K``."""
    db = os.path.join(directory, 'imported')
    os.mkdir(db)
    pwfile = _secret(os.path.join(directory, 'imported.pw'), 'newpin')
    p12 = os.path.join(directory, 'bundle.p12')
    with open(p12, 'wb') as f:
        f.write(data)
    p12pw = _secret(os.path.join(directory, 'bundle.pw'), password)
    _run(['certutil', '-N', '-d', 'sql:' + db, '-f', pwfile])
    _run(['pk12util', '-i', p12, '-d', 'sql:' + db, '-k', pwfile,
          '-w', p12pw])
    certs = _run(['certutil', '-L', '-d', 'sql:' + db]).stdout.decode()
    keys = _run(['certutil', '-K', '-d', 'sql:' + db, '-f', pwfile]
                ).stdout.decode()
    return certs, keys


def _golden(name):
    path = os.path.join(GOLDEN, name)
    if not os.path.isfile(path):
        pytest.skip('golden data not available')
    with open(path, 'rb') as f:
        return f.read()


def _dogtag_payload(data, password):
    """``keys/ca`` reply of a 4.x Dogtag master (``nsscert.export_key``
    -> ``common.json_dump``)."""
    return json.dumps({'export password': password,
                       'pkcs12 data': base64.b64encode(data).decode('ascii')},
                      separators=(',', ':'), sort_keys=True)


def _ng_payload(data, password):
    """``keys/ca`` reply of an ng master (``ipaserver.ca.custodia``)."""
    return ca_custodia._dump({ca_custodia.KEY_EXPORT_PASSWORD: password,
                              ca_custodia.KEY_PKCS12_DATA: data})


# ---------------------------------------------------------------------------
# ipaserver.secrets.pkcs12
# ---------------------------------------------------------------------------

def test_ber_to_der():
    # SEQUENCE (indefinite) { OCTET STRING constructed (indefinite)
    #   { "ab", "cd" }, INTEGER 5 }
    ber = bytes.fromhex(''.join(['3080', '2480', '04026162', '04026364',
                                 '0000', '020105', '0000']))
    assert pkcs12.ber_to_der(ber) == bytes.fromhex(
        ''.join(['3009', '0404', '61626364', '020105']))
    der = bytes.fromhex(''.join(['3006', '040161', '020101']))
    assert pkcs12.ber_to_der(der) == der
    # long definite length is shortened
    assert pkcs12.ber_to_der(bytes.fromhex('048103616263')) == \
        bytes.fromhex('0403616263')
    for bad in ('3080', '0480', '3005020105', '30030201050000', '04',
                '24800201010000'):
        with pytest.raises(pkcs12.PKCS12Error):
            pkcs12.ber_to_der(bytes.fromhex(bad))
    with pytest.raises(pkcs12.PKCS12Error):
        pkcs12.ber_to_der(bytes.fromhex('3080' * 40 + '0000' * 40))


def test_kdf_matches_openssl():
    salt = bytes.fromhex('0102030405060708')
    key = pkcs12.pkcs12_kdf('Secret123', salt, 3, 2048, 32)
    if shutil.which('openssl') is None:
        pytest.skip('openssl is not installed')
    # OpenSSL's PKCS12KDF takes the password already as BMPString
    bmp = ('Secret123'.encode('utf-16-be') + b'\x00\x00').hex()
    result = subprocess.run(
        ['openssl', 'kdf', '-keylen', '32', '-kdfopt', 'digest:SHA256',
         '-kdfopt', 'hexpass:' + bmp, '-kdfopt', 'hexsalt:' + salt.hex(),
         '-kdfopt', 'iter:2048', '-kdfopt', 'id:3', 'PKCS12KDF'],
        capture_output=True, text=True, check=False)
    if result.returncode != 0:
        pytest.skip('openssl has no PKCS12KDF')
    assert result.stdout.strip().replace(':', '').lower() == key.hex()


def test_kdf_bounds():
    with pytest.raises(pkcs12.PKCS12Error):
        pkcs12.pkcs12_kdf('x', b'salt', 3, 0, 32)
    with pytest.raises(pkcs12.PKCS12Error):
        pkcs12.pkcs12_kdf('x', b'salt', 3, 1, 32, hash_name='md5')
    with pytest.raises(pkcs12.PKCS12Error):
        pkcs12.pkcs12_kdf(b'bytes', b'salt', 3, 1, 32)


@needs_nss
@pytest.mark.parametrize('cert_cipher', [None, 'NONE'])
def test_merge_nss_exports(nss_keys, tmp_path, cert_cipher):
    nicknames = ('transportCert cert-pki-kra', 'storageCert cert-pki-kra',
                 'auditSigningCert cert-pki-kra')
    blobs = [nss_keys.export(n, DM_PASSWORD, cert_cipher) for n in nicknames]
    extra = (('Extra Root', _ca_der(nss_keys)),)
    bundle = pkcs12.merge_pkcs12(blobs, DM_PASSWORD, extra_certs=extra,
                                 iterations=2048)
    certs, keys = _import_into_new_db(str(tmp_path), bundle, DM_PASSWORD)
    for nickname in nicknames:
        assert nickname in keys
        assert nickname in certs
    assert CA_NICK in certs
    # python-cryptography and OpenSSL read the merged file
    loaded = crypto_pkcs12.load_pkcs12(bundle, DM_PASSWORD.encode())
    assert loaded.key is not None
    names = [c.friendly_name for c in [loaded.cert] + loaded.additional_certs]
    if cert_cipher == 'NONE':
        # the CA certificate of every export appears once; the extra copy
        # of it is skipped
        assert names.count(CA_NICK.encode()) == 1
        assert b'Extra Root' not in names
    else:
        # encrypted certificate safes are copied as they are
        assert b'Extra Root' in names
    if shutil.which('openssl'):
        p12 = tmp_path / 'merged.p12'
        p12.write_bytes(bundle)
        out = subprocess.run(
            ['openssl', 'pkcs12', '-in', str(p12), '-passin',
             'pass:' + DM_PASSWORD, '-nocerts', '-nodes'],
            capture_output=True, text=True, check=True).stdout
        assert out.count('BEGIN PRIVATE KEY') == 3


def _ca_der(nss_keys):
    out = _run(['certutil', '-L', '-d', 'sql:' + nss_keys.db, '-n', CA_NICK,
                '-r']).stdout
    return out


@needs_nss
def test_merge_rejects_bad_input(nss_keys):
    good = nss_keys.export(TRANSPORT, DM_PASSWORD)
    other = nss_keys.export('storageCert cert-pki-kra', 'another password')
    with pytest.raises(pkcs12.PKCS12Error, match='MAC'):
        pkcs12.merge_pkcs12([good], 'wrong password', iterations=2048)
    with pytest.raises(pkcs12.PKCS12Error, match='MAC'):
        pkcs12.merge_pkcs12([good, other], DM_PASSWORD, iterations=2048)
    corrupted = bytearray(good)
    corrupted[len(corrupted) // 2] ^= 0xff
    with pytest.raises(pkcs12.PKCS12Error):
        pkcs12.merge_pkcs12([bytes(corrupted)], DM_PASSWORD,
                            iterations=2048)
    with pytest.raises(pkcs12.PKCS12Error):
        pkcs12.merge_pkcs12([], DM_PASSWORD)
    with pytest.raises(pkcs12.PKCS12Error):
        pkcs12.merge_pkcs12([b'not a pkcs12 file'], DM_PASSWORD)


def test_merge_golden_dogtag_export(tmp_path):
    """The golden file was exported by Dogtag's NSS on the oracle."""
    data = _golden('kra-transport.p12')
    bundle = pkcs12.merge_pkcs12([data], GOLDEN_PASSWORD, iterations=2048)
    loaded = crypto_pkcs12.load_pkcs12(bundle, GOLDEN_PASSWORD.encode())
    original = crypto_pkcs12.load_pkcs12(data, GOLDEN_PASSWORD.encode())
    assert loaded.cert.certificate == original.cert.certificate
    assert loaded.key.private_numbers() == original.key.private_numbers()


def test_write_pkcs12_file(tmp_path):
    path = tmp_path / 'kracert.p12'
    path.write_bytes(b'old')
    os.chmod(path, 0o644)
    pkcs12.write_pkcs12_file(str(path), b'new')
    assert path.read_bytes() == b'new'
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert os.listdir(tmp_path) == ['kracert.p12']


# ---------------------------------------------------------------------------
# payload validation
# ---------------------------------------------------------------------------

def test_parse_key_payload_shapes():
    data = b'\x30\x03\x02\x01\x03'
    for value in (_dogtag_payload(data, 'pw'), _ng_payload(data, 'pw'),
                  _ng_payload(data, 'pw').encode(),
                  json.loads(_ng_payload(data, 'pw'))):
        payload = custodiainstance.parse_key_payload(TRANSPORT, value)
        assert payload['export password'] == 'pw'
        assert base64.b64decode(payload['pkcs12 data']) == data
    # the ng importer accepts what the client returns
    assert ca_custodia._decode_bytes(payload['pkcs12 data'], 'x',
                                     1024) == data


@pytest.mark.parametrize('value', [
    'not json', '[]', '{}', '{"export password": "", "pkcs12 data": "AA=="}',
    '{"export password": "pw"}', '{"export password": "pw", '
    '"pkcs12 data": "***"}', '{"export password": "pw", "pkcs12 data": ""}',
    '{"export password": 1, "pkcs12 data": "AA=="}',
])
def test_parse_key_payload_invalid(value):
    with pytest.raises(RuntimeError):
        custodiainstance.parse_key_payload(TRANSPORT, value)


# ---------------------------------------------------------------------------
# fetch_ca_key against a fake Custodia peer
# ---------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, status, body=None):
        self.status_code = status
        self._body = body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError('%d' % self.status_code, response=self)

    def json(self):
        return self._body


class FakeCustodiaPeer:
    """IPA Custodia server side: KEM request parsing and the encrypted
    reply with the real ``KEMHandler`` (``ipaserver/custodia``)."""

    alg = 'RS256'

    def __init__(self, host, client_keys):
        principal = 'host/%s@%s' % (host, REALM)
        self.host = host
        self.sig = JWK.generate(kty='RSA', size=2048, use='sig',
                                kid=principal)
        self.enc = JWK.generate(kty='RSA', size=2048, use='enc',
                                kid=principal)
        self.client_keys = client_keys
        self.payloads = {}
        self.requests = []

    # KEMKeysStore interface used by KEMHandler
    @property
    def server_keys(self):
        return [self.sig, self.enc]

    def find_key(self, kid, usage):
        key = self.client_keys[usage]
        assert kid == key.get('kid')
        return json_encode(key.export_public(as_dict=True))

    def public_key(self, principal, usage):
        assert principal == 'host/%s@%s' % (self.host, REALM)
        key = self.sig if usage == KEY_USAGE_SIG else self.enc
        return json_encode(key.export_public(as_dict=True))

    def get(self, url, headers=None, verify=None, params=None, **kwargs):
        prefix = 'https://%s/ipa/keys/' % self.host
        assert url.startswith(prefix)
        keyname = unquote(url[len(prefix):])
        self.requests.append((keyname, headers, verify))
        handler = Validator(['kem']).parse(
            {'KEMKeysStore': self},
            {'type': params['type'], 'value': params['value']}, keyname)
        if keyname not in self.payloads:
            return FakeResponse(404)
        return FakeResponse(200, handler.reply(self.payloads[keyname]))


@pytest.fixture
def custodia_peer(tmp_path, monkeypatch):
    principal = 'host/%s@%s' % (REPLICA, REALM)
    sig = JWK.generate(kty='RSA', size=2048, use='sig', kid=principal)
    enc = JWK.generate(kty='RSA', size=2048, use='enc', kid=principal)
    keyfile = tmp_path / 'server.keys'
    keyfile.write_text('[%s,%s]' % (sig.export(), enc.export()))
    peer = FakeCustodiaPeer(PEER, {KEY_USAGE_SIG: sig, KEY_USAGE_ENC: enc})

    monkeypatch.setattr(secrets_client.CustodiaClient, '_init_creds',
                        lambda self: types.SimpleNamespace(lifetime=3600))
    monkeypatch.setattr(secrets_client.CustodiaClient, '_auth_header',
                        lambda self: {'Authorization': 'Negotiate fake'})
    monkeypatch.setattr(kem.IPAKEMKeys, 'find_key',
                        lambda self, kid, usage: peer.public_key(kid, usage))
    monkeypatch.setattr(secrets_client.requests, 'get', peer.get)
    checks = []

    def check_host_keys(konn, host):
        checks.append((konn.uri, host))
        if len(checks) == 1:
            raise ValueError("No public keys were found for %s" % host)
        return True

    monkeypatch.setattr(kem.KEMLdap, 'check_host_keys', check_host_keys)
    monkeypatch.setattr(custodiainstance.time, 'sleep', lambda s: None)
    monkeypatch.setattr(custodiainstance, 'api', types.SimpleNamespace(
        env=types.SimpleNamespace(replication_wait_timeout=30)))
    peer.checks = checks
    instance = custodiainstance.CustodiaInstance(
        host_name=REPLICA, realm=REALM, custodia_peer=PEER)
    instance.server_keys = str(keyfile)
    return peer, instance


@pytest.mark.parametrize('shape', [_dogtag_payload, _ng_payload])
def test_fetch_ca_key(custodia_peer, shape, tmp_path, capsys):
    peer, instance = custodia_peer
    data = _golden('kra-transport.p12')
    peer.payloads['ca/' + TRANSPORT] = shape(data, GOLDEN_PASSWORD)

    payload = instance.fetch_ca_key(TRANSPORT)

    assert payload == {'export password': GOLDEN_PASSWORD,
                       'pkcs12 data': base64.b64encode(data).decode()}
    keyname, headers, verify = peer.requests[0]
    assert keyname == 'ca/' + TRANSPORT
    assert headers == {'Authorization': 'Negotiate fake'}
    assert verify == custodiainstance.paths.IPA_CA_CRT
    # waited until the KEM keys of this host were visible on the peer
    assert peer.checks == [('ldap://' + PEER, REPLICA)] * 2
    assert 'Waiting for keys to appear' in capsys.readouterr().out

    # the payload imports into an NSS token (install_replica_keys path)
    if shutil.which('certutil') is None:
        return
    from ipaserver.ca.token import nss
    dbdir = str(tmp_path / 'alias')
    password_file = str(tmp_path / 'password.conf')
    nss.write_password_conf(password_file, {'internal': 'tokenpin'})
    nss.create_nss_database(dbdir, password_file)
    nss.import_pkcs12(dbdir, base64.b64decode(payload['pkcs12 data']),
                      payload['export password'], password_file,
                      nickname=TRANSPORT)
    pwfile = _secret(str(tmp_path / 'pin'), 'tokenpin')
    keys = _run(['certutil', '-K', '-d', 'sql:' + dbdir, '-f', pwfile]
                ).stdout.decode()
    assert TRANSPORT in keys


def test_fetch_ca_key_reuses_client(custodia_peer):
    peer, instance = custodia_peer
    peer.payloads['ca/a'] = _ng_payload(b'\x01', 'pw')
    peer.payloads['ca/b'] = _ng_payload(b'\x02', 'pw')
    with mock.patch.object(custodiainstance, 'CustodiaClient',
                           wraps=secrets_client.CustodiaClient) as cls:
        instance.fetch_ca_key('a')
        instance.fetch_ca_key('b')
    assert cls.call_count == 1
    assert len(peer.checks) == 2   # one failed and one successful probe
    assert [r[0] for r in peer.requests] == ['ca/a', 'ca/b']


def test_fetch_ca_key_errors(custodia_peer):
    peer, instance = custodia_peer
    with pytest.raises(requests.HTTPError):
        instance.fetch_ca_key(TRANSPORT)
    peer.payloads['ca/' + TRANSPORT] = '{"unexpected": true}'
    with pytest.raises(RuntimeError, match='export password'):
        instance.fetch_ca_key(TRANSPORT)
    for bad in ('ca/../dm/DMHash', '', 'x' * 300, 'a\nb', None):
        with pytest.raises(ValueError):
            instance.fetch_ca_key(bad)
    first = custodiainstance.CustodiaInstance(host_name=REPLICA, realm=REALM)
    with pytest.raises(ValueError, match='without Custodia peer'):
        first.fetch_ca_key(TRANSPORT)


# ---------------------------------------------------------------------------
# get_ca_keys / get_kra_keys
# ---------------------------------------------------------------------------

@needs_nss
@pytest.mark.parametrize('method, nicknames', [
    ('get_kra_keys', custodiainstance.KRA_KEY_NICKNAMES),
    ('get_ca_keys', custodiainstance.CA_KEY_NICKNAMES),
])
def test_get_keys_bundle(nss_keys, tmp_path, monkeypatch, method,
                         nicknames):
    exported = {}
    for index, nickname in enumerate(nicknames):
        password = 'export-%d' % index
        exported[nickname] = _dogtag_payload(
            nss_keys.export(nickname, password), password)
    requested = []

    class FakeClient:
        def fetch_key(self, keyname, store=True):
            assert store is False
            requested.append(keyname)
            return exported[keyname.split('/', 1)[1]]

    extra_ca = _ca_der(nss_keys)

    def export_ca_certs_nssdb(self, db, ca_is_configured, conn=None):
        assert ca_is_configured is True
        from ipalib import x509
        from ipapython.certdb import EXTERNAL_CA_TRUST_FLAGS
        db.add_cert(x509.load_der_x509_certificate(extra_ca),
                    'IPA.TEST IPA CA', EXTERNAL_CA_TRUST_FLAGS)

    instance = custodiainstance.CustodiaInstance(
        host_name=REPLICA, realm=REALM, custodia_peer=PEER)
    monkeypatch.setattr(instance, '_get_custodia_client', FakeClient)
    monkeypatch.setattr(custodiainstance.CustodiaInstance,
                        'export_ca_certs_nssdb', export_ca_certs_nssdb)
    monkeypatch.setattr(pkcs12, 'MAC_ITERATIONS', 2048)
    out = tmp_path / 'cacert.p12'

    getattr(instance, method)(str(out), DM_PASSWORD)

    assert requested == ['ca/' + n for n in nicknames]
    assert os.stat(out).st_mode & 0o777 == 0o600
    certs, keys = _import_into_new_db(str(tmp_path), out.read_bytes(),
                                      DM_PASSWORD)
    for nickname in nicknames:
        assert nickname in keys
    assert CA_NICK in certs


def test_key_lists():
    # the key names 4.x replicas request (DL 3.5); KRA keys use prefix ca
    assert custodiainstance.CA_KEY_NICKNAMES == (
        'caSigningCert cert-pki-ca', 'ocspSigningCert cert-pki-ca',
        'auditSigningCert cert-pki-ca', 'subsystemCert cert-pki-ca')
    assert custodiainstance.KRA_KEY_NICKNAMES == (
        'auditSigningCert cert-pki-kra', 'storageCert cert-pki-kra',
        'subsystemCert cert-pki-ca', 'transportCert cert-pki-kra')
    shared = set(custodiainstance.CA_KEY_NICKNAMES)
    shared.update(custodiainstance.KRA_KEY_NICKNAMES)
    assert shared <= ca_custodia.exportable_nicknames()


# ---------------------------------------------------------------------------
# ansible-freeipa facade
# ---------------------------------------------------------------------------

def test_custodia_modes():
    assert {m.name for m in custodiainstance.CustodiaModes} == {
        'CA_PEER', 'KRA_PEER', 'MASTER_PEER', 'FIRST_MASTER'}


@pytest.mark.parametrize('mode, peer', [
    ('CA_PEER', 'ca.ipa.test'), ('KRA_PEER', 'kra.ipa.test'),
    ('MASTER_PEER', 'master.ipa.test'), ('FIRST_MASTER', None),
])
def test_get_custodia_instance(mode, peer):
    config = types.SimpleNamespace(
        host_name=REPLICA, realm_name=REALM, ca_host_name='ca.ipa.test',
        kra_host_name='kra.ipa.test', master_host_name='master.ipa.test')
    instance = custodiainstance.get_custodia_instance(
        config, custodiainstance.CustodiaModes[mode])
    assert instance.custodia_peer == peer
    assert (instance.fqdn, instance.realm) == (REPLICA, REALM)
    assert str(instance.suffix) == 'dc=ipa,dc=test'
    if peer is None:
        assert instance.ldap_uri.startswith('ldapi://')
    else:
        assert instance.ldap_uri == 'ldap://' + peer


@pytest.mark.parametrize('name, args', [
    ('get_custodia_instance', ['config', 'mode']),
    ('CustodiaInstance.__init__', ['self', 'host_name', 'realm',
                                   'custodia_peer']),
    ('CustodiaInstance.create_instance', ['self']),
    ('CustodiaInstance.set_output', ['self', 'fd']),
    ('CustodiaInstance.import_dm_password', ['self']),
    ('CustodiaInstance.import_ra_key', ['self']),
    ('CustodiaInstance.get_ca_keys', ['self', 'cacerts_file',
                                      'cacerts_pwd']),
    ('CustodiaInstance.get_kra_keys', ['self', 'cacerts_file',
                                       'cacerts_pwd']),
    ('CustodiaInstance.fetch_ca_key', ['self', 'nickname']),
])
def test_signatures(name, args):
    obj = custodiainstance
    for part in name.split('.'):
        obj = getattr(obj, part)
    spec = inspect.getfullargspec(obj)
    assert spec.args == args
    assert spec.kwonlyargs == []
    assert spec.annotations == {}
