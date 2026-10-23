#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.custodia` (design 9.8, 18.3).

* the oracle's ``ca_wrapped`` exports (AES-128-CBC and DES-EDE3-CBC) are
  imported with the oracle's host CA key, on a SoftToken and on the NSS
  softoken;
* ng exports are opened exactly the way Dogtag's
  ``CryptoUtil.importPKIArchiveOptions`` does (RSA PKCS#1 v1.5 session
  key, CBC + PKCS#7 padding, PKCS#8) and have the oracle's structure;
* PKCS#12 ``keys/ca`` export/import through ``pk12util``;
* the handler entry point and the Custodia client.
"""

import base64
import json
import os
import secrets
import sys
import tempfile

import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from cryptography.hazmat.primitives.ciphers import algorithms as ciphers
from cryptography.hazmat.primitives.serialization import pkcs12

from ipaserver.ca import constants, custodia, errors
from ipaserver.ca.asn1 import crmf
from ipaserver.ca.clock import FixedClock
from ipaserver.ca.token import nss
from ipaserver.ca.token.softtoken import SoftToken

from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca.conftest import make_ca_certificate
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory)
from ipatests.test_ipaserver.test_ca.test_token_helpers import (
    load_p12, make_nss_config, read_golden)

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:  # cryptography < 43
    TripleDES = ciphers.TripleDES

CA_NICK = constants.CA_SIGNING_NICKNAME
SUB1_NICK = constants.lwca_nickname(sup.SUB1_AID)
AES = constants.OID_AES128_CBC
DES3 = constants.OID_DES_EDE3_CBC
GOLDEN_EXPORTS = (('ca_wrapped-sub1-aes128cbc.json', AES),
                  ('ca_wrapped-sub1-des3cbc.json', DES3))
DATA = b'freeipa-ng custodia probe'


def _payload(name):
    return json.loads(read_golden('custodia', name))


@pytest.fixture(scope='module')
def host_key():
    key, cert = load_p12('ca-signing.p12')
    return key, sup.der(cert)


def _soft(host_key):
    key, cert_der = host_key
    return SoftToken.from_keys({CA_NICK: (key, cert_der)})


def _sub1_cert(name='ca_wrapped-sub1-aes128cbc.json'):
    return crypto_x509.load_pem_x509_certificate(
        _payload(name)['certificate'].encode())


def _check_key(token, nickname, cert):
    key = token.get_private_key(nickname)
    signature = token.signer(nickname, 'SHA256withRSA').sign(DATA)
    cert.public_key().verify(signature, DATA, padding.PKCS1v15(),
                             hashes.SHA256())
    assert token.get_certificate(nickname) == sup.der(cert)
    return key


@pytest.mark.parametrize('name,oid', GOLDEN_EXPORTS)
def test_import_golden_export_softtoken(host_key, name, oid):
    token = _soft(host_key)
    payload = _payload(name)
    assert crmf.decode_pki_archive_options(base64.b64decode(
        payload['wrapped_key'])).symm_alg_oid == oid
    custodia.import_wrapped_key(token, SUB1_NICK, payload)
    _check_key(token, SUB1_NICK, _sub1_cert(name))
    with pytest.raises(errors.CAValueError):
        custodia.import_wrapped_key(token, SUB1_NICK, payload)


@pytest.mark.parametrize('name,oid', GOLDEN_EXPORTS)
def test_import_golden_export_nss(ca_config_factory, name, oid):
    config = make_nss_config(ca_config_factory)
    nss.import_pkcs12(config.paths.token_dir,
                      read_golden('private-TEST-ONLY', 'ca-signing.p12'),
                      'Secret123', config.paths.password_file)
    token = nss.NSSSoftToken(config)
    try:
        custodia.import_wrapped_key(token, SUB1_NICK, _payload(name))
        _check_key(token, SUB1_NICK, _sub1_cert(name))
    finally:
        token.close()


def _lwca(token, host_key, nickname='caSigningCert cert-pki-ca '
          '0b4ad13b-0a1f-4c53-a1b8-1d1c6a7c3f00', key_type='RSA',
          key_size=3072, curve=None, subject='CN=Sub Test,O=IPA.TEST'):
    """Generate an LWCA key on *token* and a certificate for it.

    NSS refuses two certificates of one subject under different
    nicknames (and two with the same issuer and serial), so every
    nickname needs its own subject and a random serial.
    """
    key = token.generate_key_pair(nickname, key_type, key_size=key_size,
                                  curve=curve, extractable=True)
    host_private, host_cert = host_key
    cert = make_ca_certificate(
        _PublicOnly(key.public_key), subject,
        serial=secrets.randbits(127) | 1 << 126,
        issuer_key=host_private,
        issuer_cert=crypto_x509.load_der_x509_certificate(host_cert))
    token.import_certificate(nickname, sup.der(cert))
    return nickname, cert


class _PublicOnly:
    """Stand-in private key: ``make_ca_certificate`` only needs the
    public key when another key signs."""

    def __init__(self, public_key):
        self._public_key = public_key

    def public_key(self):
        return self._public_key


def _dogtag_import(payload, host_private):
    """``CryptoUtil.importPKIArchiveOptions`` with python-cryptography."""
    parts = crmf.decode_pki_archive_options(payload['wrapped_key'])
    session = host_private.decrypt(parts.enc_symm_key, padding.PKCS1v15())
    if parts.symm_alg_oid == AES:
        algorithm, block = ciphers.AES(session), 128
    else:
        algorithm, block = TripleDES(session), 64
    decryptor = Cipher(algorithm, modes.CBC(parts.iv)).decryptor()
    padded = decryptor.update(parts.enc_value) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(block).unpadder()
    pkcs8 = unpadder.update(padded) + unpadder.finalize()
    return parts, serialization.load_der_private_key(pkcs8, None)


@pytest.mark.parametrize('oid,key_length,iv_length', [(AES, 16, 16),
                                                      (DES3, 24, 8)])
def test_export_is_dogtag_compatible(host_key, oid, key_length,
                                     iv_length):
    token = _soft(host_key)
    nickname, cert = _lwca(token, host_key)
    payload = custodia.export_wrapped_key(token, nickname, oid)
    assert set(payload) == {'certificate', 'wrapped_key'}
    assert crypto_x509.load_pem_x509_certificate(
        payload['certificate'].encode()) == cert
    parts, private = _dogtag_import(payload, host_key[0])
    assert private.public_key().public_numbers() == \
        cert.public_key().public_numbers()
    assert parts.symm_alg_oid == oid and len(parts.iv) == iv_length
    assert parts.session_key_length == key_length
    assert len(parts.enc_symm_key) == 384  # RSA-3072 host CA key
    assert crmf.encode_pki_archive_options(parts) == payload['wrapped_key']
    # same layout as the oracle's export
    golden = dict(GOLDEN_EXPORTS)
    name = [n for n, o in golden.items() if o == oid][0]
    theirs = crmf.decode_pki_archive_options(base64.b64decode(
        _payload(name)['wrapped_key']))
    assert (theirs.symm_alg_oid, len(theirs.iv), len(theirs.enc_symm_key),
            theirs.intended_alg_oid) == \
        (parts.symm_alg_oid, len(parts.iv), len(parts.enc_symm_key), None)


def test_export_on_nss_round_trip(ca_config_factory, host_key):
    """NSS export -> SoftToken import and SoftToken -> NSS."""
    config = make_nss_config(ca_config_factory)
    nss.import_pkcs12(config.paths.token_dir,
                      read_golden('private-TEST-ONLY', 'ca-signing.p12'),
                      'Secret123', config.paths.password_file)
    token = nss.NSSSoftToken(config)
    try:
        nickname, cert = _lwca(token, host_key)
        for oid in (AES, DES3):
            payload = custodia.export_wrapped_key(token, nickname, oid)
            _parts, private = _dogtag_import(payload, host_key[0])
            assert private.public_key().public_numbers() == \
                cert.public_key().public_numbers()
            soft = _soft(host_key)
            custodia.import_wrapped_key(soft, nickname, payload)
            _check_key(soft, nickname, cert)
        soft = _soft(host_key)
        other, other_cert = _lwca(
            soft, host_key, nickname='caSigningCert cert-pki-ca '
            '9e1f1a22-11aa-4bb7-9a55-0e2b3c4d5e6f', key_type='EC',
            key_size=None, curve='P-256', subject='CN=Sub EC,O=IPA.TEST')
        payload = custodia.export_wrapped_key(soft, other, AES)
        custodia.import_wrapped_key(token, other, payload)
        key = token.get_private_key(other)
        signature = token.signer(other, 'SHA256withEC').sign(DATA)
        other_cert.public_key().verify(signature, DATA,
                                       ec.ECDSA(hashes.SHA256()))
        assert key.key_type == 'EC'
    finally:
        token.close()


def test_oaep_export_imports(host_key):
    token = _soft(host_key)
    nickname, cert = _lwca(token, host_key)
    payload = custodia.export_wrapped_key(token, nickname, AES, oaep=True)
    other = _soft(host_key)
    custodia.import_wrapped_key(other, nickname, payload)
    _check_key(other, nickname, cert)


def test_export_import_errors(host_key, ca_keypair_factory):
    token = _soft(host_key)
    nickname, _cert = _lwca(token, host_key)
    with pytest.raises(errors.CustodiaError):
        custodia.export_wrapped_key(token, nickname,
                                    constants.OID_AES256_CBC)
    with pytest.raises(errors.KeyNotFound):
        custodia.export_wrapped_key(token, 'caSigningCert cert-pki-ca x')
    with pytest.raises(errors.CustodiaError):
        custodia.export_wrapped_key(token, 'a\nb')
    ec_ca = ca_keypair_factory('ec', curve='secp256r1')
    ec_token = SoftToken.from_keys({CA_NICK: (ec_ca.private_key,
                                              ec_ca.der)})
    _lwca(ec_token, (ec_ca.private_key, ec_ca.der), nickname='lwca',
          key_type='EC', key_size=None, curve='P-256')
    with pytest.raises(errors.CustodiaError):
        custodia.export_wrapped_key(ec_token, 'lwca', AES)
    payload = custodia.export_wrapped_key(token, nickname, AES)
    target = _soft(host_key)
    bad = [
        'not a dict',
        {'wrapped_key': payload['wrapped_key']},
        {'certificate': 'garbage', 'wrapped_key': payload['wrapped_key']},
        {'certificate': payload['certificate'] * 2,
         'wrapped_key': payload['wrapped_key']},
        {'certificate': payload['certificate'], 'wrapped_key': '!!!'},
        {'certificate': payload['certificate'],
         'wrapped_key': b'\x30\x00'},
        {'certificate': payload['certificate'], 'wrapped_key': 42},
    ]
    for item in bad:
        with pytest.raises(errors.CustodiaError):
            custodia.import_wrapped_key(target, nickname, item)
    # another host CA key cannot open the payload
    other = ca_keypair_factory(key_size=3072)
    stranger = SoftToken.from_keys({CA_NICK: (other.private_key,
                                              other.der)})
    with pytest.raises(errors.DecryptionError):
        custodia.import_wrapped_key(stranger, nickname, payload)
    assert not stranger.has_private_key(nickname)


def test_parse_wrapped_payload():
    golden = _payload('ca_wrapped-sub1-aes128cbc.json')
    text = json.dumps(golden)
    parsed = custodia.parse_wrapped_payload(text)
    assert parsed['wrapped_key'] == base64.b64decode(golden['wrapped_key'])
    assert parsed['certificate'] == golden['certificate']
    assert custodia.parse_wrapped_payload(text.encode()) == parsed
    for bad in ('nope', '[]', json.dumps({'certificate': 'x'})):
        with pytest.raises(errors.CustodiaError):
            custodia.parse_wrapped_payload(bad)


# ---------------------------------------------------------------------------
# PKCS#12 (keys/ca)
# ---------------------------------------------------------------------------

def _second_nss(ca_config_factory, ca_tmpdir):
    base = os.path.join(ca_tmpdir, 'second')
    os.makedirs(base)
    return make_nss_config(ca_config_factory, overrides={'paths': {
        'token_dir': os.path.join(base, 'alias'),
        'password_file': os.path.join(base, 'password.conf'),
        'token_generation_file': os.path.join(base, 'token.generation')}})


def test_pkcs12_export_import(ca_config_factory, ca_tmpdir, host_key,
                              monkeypatch):
    config = make_nss_config(ca_config_factory)
    nickname = constants.OCSP_SIGNING_NICKNAME
    token = nss.NSSSoftToken(config)
    try:
        _nick, cert = _lwca(token, host_key, nickname=nickname,
                            key_size=2048)
    finally:
        token.close()
    scratch = os.path.join(ca_tmpdir, 'scratch')
    os.makedirs(scratch)
    monkeypatch.setattr(tempfile, 'tempdir', scratch)
    payload = custodia.export_pkcs12(config, nickname)
    assert os.listdir(scratch) == []
    assert set(payload) == {'export password', 'pkcs12 data'}
    key, p12_cert, _extra = pkcs12.load_key_and_certificates(
        payload['pkcs12 data'], payload['export password'].encode())
    assert p12_cert == cert
    assert key.public_key().public_numbers() == \
        cert.public_key().public_numbers()
    second = _second_nss(ca_config_factory, ca_tmpdir)
    encoded = {'export password': payload['export password'],
               'pkcs12 data': base64.b64encode(
                   payload['pkcs12 data']).decode()}
    custodia.import_pkcs12(second, nickname, encoded)
    assert os.listdir(scratch) == []
    assert os.path.exists(second.paths.token_generation_file)
    token = nss.NSSSoftToken(second)
    try:
        _check_key(token, nickname, cert)
    finally:
        token.close()
    with pytest.raises(errors.TokenError):
        custodia.export_pkcs12(config, 'no such nickname')
    assert os.listdir(scratch) == []
    with pytest.raises(errors.CustodiaError):
        custodia.import_pkcs12(second, nickname, {'pkcs12 data': 'AAAA'})


def test_pkcs12_not_supported_with_hsm(ca_config_factory):
    config = ca_config_factory({'token': {
        'type': 'pkcs11', 'module': '/usr/lib64/pkcs11/libsofthsm2.so',
        'token_name': 'hsm'}})
    with pytest.raises(errors.NotSupported):
        custodia.export_pkcs12(config, constants.OCSP_SIGNING_NICKNAME)
    with pytest.raises(errors.NotSupported):
        custodia.import_pkcs12(config, constants.OCSP_SIGNING_NICKNAME, {})


# ---------------------------------------------------------------------------
# handler entry point
# ---------------------------------------------------------------------------

@pytest.fixture
def wrapped_runtime(ldap_server, ipaca_conn, ipaca_config_factory, golden,
                    host_key):
    """ng server holding the oracle's host CA and sub1 keys."""
    sup.load_golden_authorities(ldap_server)
    token = _soft(host_key)
    custodia.import_wrapped_key(
        token, SUB1_NICK, golden.json('custodia/'
                                      'ca_wrapped-sub1-aes128cbc.json'))
    config = sup.make_config(ipaca_config_factory)
    return sup.make_runtime(config, ipaca_conn, token,
                            FixedClock(sup.NOW))


@pytest.mark.ldapserver
def test_handler_exports_wrapped_lwca_key(wrapped_runtime, ca_tmpdir,
                                          host_key, capsys):
    out = os.path.join(ca_tmpdir, 'export.json')
    assert custodia.handler_main(
        ['--mode', 'ca_wrapped', '--nickname', SUB1_NICK, '--algorithm',
         AES, '--export', out], runtime=wrapped_runtime) == 0
    with open(out, encoding='utf-8') as f:
        text = f.read()
    payload = json.loads(text)
    assert sorted(payload) == ['certificate', 'wrapped_key']
    # what Dogtag's ExternalProcessKeyRetriever reads: base64 DER
    parts, private = _dogtag_import(
        custodia.parse_wrapped_payload(text), host_key[0])
    assert parts.symm_alg_oid == AES
    assert private.public_key().public_numbers() == \
        _sub1_cert().public_key().public_numbers()
    target = _soft(host_key)
    custodia.import_wrapped_key(target, SUB1_NICK, payload)
    _check_key(target, SUB1_NICK, _sub1_cert())
    (event,) = wrapped_runtime.test_audit.events('SECURITY_DATA_EXPORT_KEY')
    assert event[3] == 'high' and event[4]['AuthorityID'] == sup.SUB1_AID
    # stdout and the legacy (DES3) default
    assert custodia.handler_main(
        ['--mode', 'ca_wrapped', '--nickname', SUB1_NICK, '--export', '-'],
        runtime=wrapped_runtime) == 0
    payload = json.loads(capsys.readouterr().out)
    parts, _private = _dogtag_import(
        custodia.parse_wrapped_payload(payload), host_key[0])
    assert parts.symm_alg_oid == DES3
    # the host CA key (4.x ipa-pki-retrieve-key path)
    assert custodia.handler_main(
        ['--mode', 'ca_wrapped', '--nickname', CA_NICK, '--algorithm', AES,
         '--export', '-'], runtime=wrapped_runtime) == 0
    capsys.readouterr()


@pytest.mark.ldapserver
def test_handler_refuses_unknown_names(wrapped_runtime, ca_tmpdir, capsys,
                                       monkeypatch):
    out = os.path.join(ca_tmpdir, 'export.json')
    unknown = constants.lwca_nickname('00000000-0000-0000-0000-00000000000a')
    host_entry = constants.lwca_nickname(sup.HOST_AID)
    for nickname in (unknown, host_entry, 'ocspSigningCert cert-pki-ca',
                     'caSigningCert cert-pki-ca xyz'):
        assert custodia.handler_main(
            ['--mode', 'ca_wrapped', '--nickname', nickname, '--export',
             out], runtime=wrapped_runtime) == 1
        assert not os.path.exists(out)
    assert 'unknown key name' in capsys.readouterr().err
    assert custodia.handler_main(
        ['--mode', 'ca_wrapped', '--nickname', SUB1_NICK, '--algorithm',
         constants.OID_AES256_CBC, '--export', out],
        runtime=wrapped_runtime) == 1
    assert custodia.handler_main(
        ['--mode', 'ca_wrapped', '--nickname', SUB1_NICK, '--import', out],
        runtime=wrapped_runtime) == 2
    assert custodia.handler_main(['--bogus'], runtime=wrapped_runtime) == 2
    # the program name selects the store
    monkeypatch.setattr(sys, 'argv', [
        '/usr/libexec/ipa/custodia/ipa-custodia-ipa-ca-wrapped'])
    assert custodia.handler_main(['--nickname', SUB1_NICK, '--export', out],
                                 runtime=wrapped_runtime) == 0
    # an unwritable audit record fails the export closed
    os.unlink(out)
    wrapped_runtime.test_audit.fail = True
    assert custodia.handler_main(['--nickname', SUB1_NICK, '--export', out],
                                 runtime=wrapped_runtime) == 1
    assert not os.path.exists(out)
    capsys.readouterr()


def test_handler_pkcs12(ca_config_factory, ca_tmpdir, host_key, capsys):
    config = make_nss_config(ca_config_factory)
    nickname = constants.SUBSYSTEM_NICKNAME
    token = nss.NSSSoftToken(config)
    try:
        _nick, cert = _lwca(token, host_key, nickname=nickname,
                            key_size=2048)
    finally:
        token.close()
    runtime = sup.make_runtime(config, None, None)
    out = os.path.join(ca_tmpdir, 'p12.json')
    assert custodia.handler_main(['--mode', 'ca', '--nickname', nickname,
                                  '--export', out], runtime=runtime) == 0
    with open(out, encoding='utf-8') as f:
        payload = json.load(f)
    assert sorted(payload) == ['export password', 'pkcs12 data']
    second = _second_nss(ca_config_factory, ca_tmpdir)
    second_runtime = sup.make_runtime(second, None, None)
    assert custodia.handler_main(['--mode', 'ca', '--nickname', nickname,
                                  '--import', out],
                                 runtime=second_runtime) == 0
    token = nss.NSSSoftToken(second)
    try:
        _check_key(token, nickname, cert)
    finally:
        token.close()
    assert [e[0] for e in runtime.test_audit.records] == \
        ['SECURITY_DATA_EXPORT_KEY']
    assert [e[0] for e in second_runtime.test_audit.records] == \
        ['SECURITY_DATA_IMPORT_KEY']
    assert custodia.handler_main(['--mode', 'ca', '--nickname',
                                  'Server-Cert cert-pki-ca', '--export',
                                  out], runtime=runtime) == 1
    capsys.readouterr()


# ---------------------------------------------------------------------------
# ipa-custodia key store map (ipaserver/secrets/store.py, design 18.3)
# ---------------------------------------------------------------------------

TREE_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))


def test_secrets_store_selects_ng_handlers(ca_tmpdir, monkeypatch):
    from ipaserver.secrets import store
    conf = os.path.join(ca_tmpdir, 'ipa-ca.conf')
    monkeypatch.setattr(store, 'IPA_CA_CONF', conf)
    # a server whose Dogtag instance is not converted keeps Dogtag's
    assert store.get_dbmap('ca')['command'] == 'ipa-custodia-pki-tomcat'
    assert store.get_dbmap('ca_wrapped')['command'] == \
        'ipa-custodia-pki-tomcat-wrapped'
    with open(conf, 'w', encoding='utf-8'):
        pass
    ca = store.get_dbmap('ca')
    assert ca['handler'] is store.NSSCertDB
    assert ca['command'] == 'ipa-custodia-ipa-ca'
    assert ca['runas'] == constants.IPA_CA_UNIX_USER == 'ipaca'
    wrapped = store.get_dbmap('ca_wrapped')
    assert wrapped['handler'] is store.NSSWrappedCertDB
    assert wrapped['command'] == 'ipa-custodia-ipa-ca-wrapped'
    assert wrapped['runas'] == 'ipaca'
    assert store.get_dbmap('ra') is store.NAME_DB_MAP['ra']
    with pytest.raises(store.UnknownKeyName):
        store.get_dbmap('nope')

    # IPASecStore passes exactly what handler_main parses
    calls = []

    def fake_run(self, extra_args=(), stdin=None):
        calls.append((self.command, self.runas, list(extra_args), stdin))
        return '{}'

    monkeypatch.setattr(store.DBMAPCommandHandler, 'run_handler', fake_run)
    secstore = store.IPASecStore()
    assert secstore.get('keys/ca_wrapped/%s/%s' % (SUB1_NICK, AES)) == '{}'
    assert secstore.get('keys/ca/%s' % CA_NICK) == '{}'
    secstore.set('keys/ca/%s' % CA_NICK, '{"x": 1}')
    command, runas, args, _stdin = calls[0]
    assert command.endswith('/ipa-custodia-ipa-ca-wrapped')
    assert runas == 'ipaca'
    parsed = custodia._parser('ipa-custodia-ipa-ca-wrapped').parse_args(
        args + ['--export', '-'])
    assert (parsed.nickname, parsed.algorithm) == (SUB1_NICK, AES)
    for command, _runas, args, stdin in calls[1:]:
        assert command.endswith('/ipa-custodia-ipa-ca')
        mode = ['--import', '-'] if stdin else ['--export', '-']
        parsed = custodia._parser('ipa-custodia-ipa-ca').parse_args(
            args + mode)
        assert parsed.nickname == CA_NICK
    assert calls[2][3] == '{"x": 1}'


@pytest.mark.parametrize('name', ['ipa-custodia-ipa-ca',
                                  'ipa-custodia-ipa-ca-wrapped'])
def test_handler_scripts(name):
    path = os.path.join(TREE_ROOT, 'install', 'custodia', name + '.in')
    with open(path, encoding='utf-8') as f:
        text = f.read()
    assert text.startswith('#!/usr/bin/python3\n')
    assert 'from ipaserver.ca.custodia import handler_main' in text
    assert text.rstrip().endswith('sys.exit(handler_main())')
    with open(os.path.join(TREE_ROOT, 'install', 'custodia',
                           'Makefile.am'), encoding='utf-8') as f:
        makefile = f.read()
    assert '\t%s\t' % name in makefile
    assert '\t%s.in\t' % name in makefile
    with open(os.path.join(TREE_ROOT, 'freeipa.spec.in'),
              encoding='utf-8') as f:
        assert '%%{_libexecdir}/ipa/custodia/%s\n' % name in f.read()


# ---------------------------------------------------------------------------
# Custodia client
# ---------------------------------------------------------------------------

class _FakeClient:
    instances = []
    replies = {}

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.calls = []
        _FakeClient.instances.append(self)

    def fetch_payload(self, keyname, timeout, verify, max_size):
        self.calls.append((keyname, timeout, verify, max_size))
        reply = _FakeClient.replies.get(keyname)
        if isinstance(reply, Exception):
            raise reply
        return reply


def test_custodia_key_client(ca_config, monkeypatch):
    golden = json.dumps(_payload('ca_wrapped-sub1-aes128cbc.json'))
    monkeypatch.setattr(custodia, '_bounded_client_class',
                        lambda: _FakeClient)
    _FakeClient.instances = []
    aes_path = 'ca_wrapped/%s/%s' % (SUB1_NICK, AES)
    legacy_path = 'ca_wrapped/%s' % SUB1_NICK
    client = custodia.CustodiaKeyClient(ca_config, timeout=7)
    _FakeClient.replies = {aes_path: golden}
    payload = client.fetch_wrapped_key('dogtag1.ipa.test', SUB1_NICK)
    assert payload['wrapped_key'] == base64.b64decode(
        json.loads(golden)['wrapped_key'])
    fake = _FakeClient.instances[-1]
    assert fake.kwargs['client_service'] == 'ipa-ca@ca1.ipa.test'
    assert fake.kwargs['keytab'] == ca_config.paths.keytab
    assert fake.kwargs['keyfile'] == ca_config.paths.custodia_keys
    assert fake.kwargs['server'] == 'dogtag1.ipa.test'
    assert fake.kwargs['realm'] == 'IPA.TEST'
    assert fake.calls[0][:3] == (aes_path, 7, ca_config.paths.ca_bundle)
    # an old server answers 404 for the algorithm path
    _FakeClient.replies = {aes_path: None, legacy_path: golden}
    client.fetch_wrapped_key('dogtag1.ipa.test', SUB1_NICK)
    assert [c[0] for c in _FakeClient.instances[-1].calls] == \
        [aes_path, legacy_path]
    _FakeClient.replies = {}
    with pytest.raises(errors.CustodiaError):
        client.fetch_wrapped_key('dogtag1.ipa.test', SUB1_NICK)
    _FakeClient.replies = {aes_path: ValueError('boom')}
    with pytest.raises(errors.CustodiaError) as e:
        client.fetch_wrapped_key('dogtag1.ipa.test', SUB1_NICK)
    assert 'ValueError' in str(e.value)
    for server in ('', 'bad host', 'x' * 300, None):
        with pytest.raises(errors.CustodiaError):
            client.fetch_wrapped_key(server, SUB1_NICK)
    with pytest.raises(errors.CustodiaError):
        client.fetch_wrapped_key('dogtag1.ipa.test', 'a/b')


def test_bounded_client_class_is_lazy():
    """The upstream Custodia client is only imported on use."""
    import subprocess
    code = ("import sys, ipaserver.ca.custodia;"
            "assert 'ipaserver.secrets.client' not in sys.modules;"
            "assert 'gssapi' not in sys.modules")
    subprocess.run([sys.executable, '-c', code], check=True)
    cls = custodia._bounded_client_class()
    assert hasattr(cls, 'fetch_payload')
