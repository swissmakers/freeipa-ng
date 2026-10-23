#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Shared helpers of the profile engine tests (W1-profile).

Builds profile records from the golden ``o=ipaca`` LDIF, an in-memory
profile repository, a minimal runtime and enrollment contexts that replay
the golden Dogtag request records. The module also tests these helpers.
"""

import base64
import datetime
import os
import string
import threading
import types

import pytest

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import errors
from ipaserver.ca.profile import context, model
from ipaserver.ca.storage.base import RawEntry
from ipaserver.ca.storage.profiles import ProfileRecord
from ipaserver.ca.storage.requests import ExtData
from ipaserver.ca.x509 import der as x509_der
from ipaserver.ca.x509.cert import CertInfo

PROFILE_LDIF = 'ldif/o=ipaca.ldif'
PROFILES_SUFFIX = ',ou=certificateProfiles,ou=ca,o=ipaca'
#: IPA template variables of the lab realm (``install/share/profiles``)
TEMPLATE_VALUES = {
    'DOMAIN': 'ipa.test',
    'IPA_CA_RECORD': 'ipa-ca',
    'CRL_ISSUER': 'CN=Certificate Authority,o=ipaca',
    'SUBJECT_DN_O': 'O=IPA.TEST',
    'ACME_AGENT_GROUP': 'Enterprise ACME Administrators',
}
HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.normpath(os.path.join(HERE, '..', '..', '..'))
IPA_PROFILE_DIR = os.path.join(TREE, 'install', 'share', 'profiles')
#: directory with the Dogtag 11.9 stock ``.cfg`` profiles
#: (``base/ca/shared/profiles/ca``); tests skip when absent
PKI_PROFILES_ENV = 'IPA_NG_PKI_PROFILES'
PKI_PROFILE_DIRS = ('/usr/share/pki/ca/profiles/ca',)


def pki_profile_dir():
    """Directory of the stock Dogtag profiles or None."""
    candidates = []
    if os.environ.get(PKI_PROFILES_ENV):
        candidates.append(os.environ[PKI_PROFILES_ENV])
    candidates.extend(PKI_PROFILE_DIRS)
    for path in candidates:
        if os.path.isdir(path):
            return path
    return None


def render_ipa_template(text):
    """Substitute ``$VAR`` and ``$$`` like ``ipautil.template_str``."""
    return string.Template(text).substitute(TEMPLATE_VALUES)


def ipa_profile_templates():
    """``[(name, rendered text)]`` of ``install/share/profiles/*.cfg``."""
    result = []
    for name in sorted(os.listdir(IPA_PROFILE_DIR)):
        if not name.endswith('.cfg'):
            continue
        with open(os.path.join(IPA_PROFILE_DIR, name),
                  encoding='utf-8') as f:
            result.append((name[:-len('.cfg')],
                           render_ipa_template(f.read())))
    return result


def golden_profile_records(golden):
    """``{profile_id: ProfileRecord}`` from the golden ``o=ipaca`` LDIF."""
    records = {}
    for dn, attrs in golden.ldif(PROFILE_LDIF):
        if not dn.lower().endswith(PROFILES_SUFFIX.lower()) or \
                not dn.lower().startswith('cn='):
            continue
        lower = {k.lower(): v for k, v in attrs.items()}
        profile_id = lower['cn'][0].decode('utf-8')
        records[profile_id] = ProfileRecord(
            profile_id, lower['classid'][0].decode('utf-8'),
            lower['certprofileconfig'][0])
    return records


class FakeProfileRepository:
    """In-memory stand-in for ``storage.profiles.ProfileRepository``.

    Like the directory, :meth:`list` returns the records in the order
    they were added.
    """

    def __init__(self, records=()):
        self._lock = threading.Lock()
        self._records = {}
        for record in records:
            self._records[record.profile_id] = record
        self.writes = []

    def list(self):
        with self._lock:
            return list(self._records.values())

    def get(self, profile_id):
        with self._lock:
            try:
                return self._records[profile_id]
            except KeyError:
                raise errors.EntryNotFound(profile_id)

    def exists(self, profile_id):
        with self._lock:
            return profile_id in self._records

    def add(self, profile_id, class_id, config):
        with self._lock:
            if profile_id in self._records:
                raise errors.EntryExists(profile_id)
            self._records[profile_id] = ProfileRecord(profile_id, class_id,
                                                      bytes(config))
            self.writes.append(('add', profile_id))

    def update(self, profile_id, config, class_id=None):
        with self._lock:
            record = self._records.get(profile_id)
            if record is None:
                raise errors.EntryNotFound(profile_id)
            self._records[profile_id] = ProfileRecord(
                profile_id, class_id or record.class_id, bytes(config))
            self.writes.append(('update', profile_id))

    def delete(self, profile_id):
        with self._lock:
            if self._records.pop(profile_id, None) is None:
                raise errors.EntryNotFound(profile_id)
            self.writes.append(('delete', profile_id))


class FakeRoles:
    """``ServerRoles`` stand-in."""

    def __init__(self, dogtag_servers=()):
        self.servers = list(dogtag_servers)

    def dogtag_ca_servers(self):
        return list(self.servers)


def make_runtime(config, repository, dogtag_servers=(), **extra):
    """Minimal runtime for :class:`ProfileEngine`."""
    repositories = types.SimpleNamespace(
        profiles=repository, roles=FakeRoles(dogtag_servers), **extra)
    return types.SimpleNamespace(config=config, repositories=repositories)


def load_cert(golden, name):
    """Return the DER of ``certs/<name>.pem``."""
    data = golden.read_bytes('certs/%s.pem' % name)
    return crypto_x509.load_pem_x509_certificate(data).public_bytes(
        serialization.Encoding.DER)


def authority(golden, name='ipa-ca', is_host=True):
    """:class:`AuthorityInfo` of a golden CA certificate."""
    return context.AuthorityInfo.from_certificate(
        load_cert(golden, name), authority_id=name, is_host=is_host)


def golden_request(golden, name):
    """Return the ExtData of ``requests/<name>.ldif``."""
    records = golden.ldif('requests/%s.ldif' % name)
    dn, attrs = records[0]
    return ExtData.from_ldap(RawEntry(dn, attrs)), attrs


def token_from_extdata(ext):
    """Rebuild the AuthToken a golden request was processed with."""
    values = {}
    for key, value in ext.items():
        if key.startswith('auth_token.') and isinstance(value, str):
            values[key[len('auth_token.'):]] = value
    if not values:
        return None
    attributes = {}
    if 'authmanagerid' in values:
        attributes['authmanagerid'] = values['authmanagerid']
    return context.AuthToken(
        values['authmgrinstname'], values['uid'],
        user_dn=values.get('userdn'),
        cert_der=b'\x30\x00' if 'user' in values else None,
        attributes=attributes,
        auth_time=int(values['authtime']) if 'authtime' in values
        else None)


def definition_from_record(record):
    """ProfileDefinition of a ProfileRecord."""
    return model.ProfileDefinition.from_text(record.profile_id,
                                             record.class_id,
                                             record.config)


def make_context(definition, config, now, authority_info=None,
                 auth_token=None, request_ext=None, repositories=None,
                 renewal=None, flags=()):
    """EnrollmentContext with a fresh CertInfo and a FixedClock."""
    certinfo = CertInfo(issuer=authority_info.subject
                        if authority_info is not None else None)
    return context.EnrollmentContext(
        definition, authority_info,
        request_ext if request_ext is not None else ExtData(),
        certinfo, auth_token, config, clock_mod.FixedClock(now),
        repositories=repositories, renewal=renewal, flags=flags)


def utc(*args):
    """Aware UTC datetime."""
    return datetime.datetime(*args, tzinfo=datetime.timezone.utc)


def pem_csr(der):
    """PEM text of a DER CSR."""
    body = base64.encodebytes(der).decode('ascii')
    return ('-----BEGIN CERTIFICATE REQUEST-----\n%s'
            '-----END CERTIFICATE REQUEST-----\n' % body)


def spki_of(key):
    """DER SubjectPublicKeyInfo of a cryptography (private) key."""
    if hasattr(key, 'public_key'):
        key = key.public_key()
    return key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def strip_algid_params(spki):
    """*spki* with the AlgorithmIdentifier parameters left out (an RSA
    key without the NULL of RFC 3279 2.3.1)."""
    algid, bits = x509_der.split_sequence(spki)
    oid = x509_der.split_sequence(algid)[0]
    return x509_der.encode_sequence([x509_der.encode_sequence([oid]), bits])


def resign_csr(csr_der, key, spki):
    """*csr_der* with the SubjectPublicKeyInfo *spki*, signed again with
    *key* (RSA PKCS #1 v1.5 or ECDSA, SHA-256; the signature algorithm
    of the request is kept)."""
    info, algid, _signature = x509_der.split_sequence(csr_der)
    fields = x509_der.split_sequence(info)
    fields[2] = spki
    info = x509_der.encode_sequence(fields)
    if isinstance(key, rsa.RSAPrivateKey):
        signature = key.sign(info, padding.PKCS1v15(), hashes.SHA256())
    else:
        signature = key.sign(info, ec.ECDSA(hashes.SHA256()))
    return x509_der.encode_sequence(
        [info, algid, x509_der.encode_bit_string(signature)])


# ---------------------------------------------------------------------------
# tests of the helpers
# ---------------------------------------------------------------------------

def test_golden_profile_records(golden):
    records = golden_profile_records(golden)
    assert len(records) == 103
    assert records['caIPAserviceCert'].class_id == 'caEnrollImpl'
    assert records['caIPAserviceCert'].enabled


def test_ipa_templates_rendered():
    templates = dict(ipa_profile_templates())
    assert 'caIPAserviceCert' in templates
    for text in templates.values():
        for var in TEMPLATE_VALUES:
            assert '$' + var not in text
        assert '$$' not in text


def test_fake_repository_semantics():
    repo = FakeProfileRepository()
    repo.add('p1', 'caEnrollImpl', b'a=b\n')
    with pytest.raises(errors.EntryExists):
        repo.add('p1', 'caEnrollImpl', b'a=b\n')
    repo.update('p1', b'a=c\n')
    assert repo.get('p1').config == b'a=c\n'
    repo.delete('p1')
    with pytest.raises(errors.EntryNotFound):
        repo.get('p1')
