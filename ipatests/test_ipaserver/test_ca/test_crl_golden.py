#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""The oracle's MasterCRLs rebuilt from its ``o=ipaca`` (design 18.4).

The certificate records of ``GOLD/ldif/o=ipaca.ldif`` are loaded into the
389-ds fixture and :class:`ipaserver.ca.crl.CRLGenerator` generates the
CRL at the golden thisUpdate with the golden CA key
(``GOLD/private-TEST-ONLY/ca-signing.p12``). Records revoked after a
CRL's thisUpdate are set back to ``VALID`` for that CRL (the capture holds
the final state only). The result must equal Dogtag's CRL: byte for byte
for the empty CRL #2, and the TBSCertList with Dogtag's cache-ordered
entries sorted by serial for the others; the ``cn=MasterCRL`` values and
the published file name must match as well, also for the CRL that the
JVM wrote in Europe/Zurich (``GOLD/tzprobe/``).
"""

import contextlib
import datetime
import os
import zoneinfo

import ldap
import pytest

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ipapython.dn import DN

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import crl as crl_mod
from ipaserver.ca.token.softtoken import SoftToken
from ipaserver.ca.x509 import der, verify

from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    golden_records, ipaca_config_factory, parse_ldif, record_zone)
from ipatests.test_ipaserver.test_ca.test_crl_support import (
    FakeAuthorities, FakeAuthority, RecordingAudit, make_runtime,
    master_crl_entry)
from ipatests.test_ipaserver.test_ca.test_token_helpers import (
    load_p12, read_golden)

pytestmark = pytest.mark.ldapserver

UTC = datetime.timezone.utc
ZURICH = zoneinfo.ZoneInfo('Europe/Zurich')
#: the revocation written by the Europe/Zurich JVM (MANIFEST 6.1)
TZPROBE_ZURICH = 0xF3A48E9461D0A517F9089F87B12B6F0D


def _sorted_tbs(crl_der):
    tbs = verify.split_signed(crl_der)[0]
    fields = der.split_sequence(tbs)
    if len(fields) == 7:
        def serial(entry):
            first = der.split_sequence(entry)[0]
            return der.decode_integer(der.read_single(first).content(first))
        fields[5] = der.encode_sequence(sorted(der.split_sequence(fields[5]),
                                               key=serial))
    return der.encode_sequence(fields)


@pytest.fixture(scope='module')
def golden_ca():
    key, cert = load_p12('ca-signing.p12')
    return key, cert.public_bytes(serialization.Encoding.DER)


def _revoked_records():
    result = {}
    for dn, attrs in golden_records('ldif/o=ipaca.ldif',
                                    'certificateRecord'):
        status = attrs.get('certStatus', [b''])[0]
        if status == b'REVOKED':
            result[int(attrs['cn'][0])] = (dn, attrs)
    return result


@contextlib.contextmanager
def _patched(server, changes):
    """Apply ``{dn: {attr: [values]}}`` replaces; restore afterwards."""
    saved = {}
    with server.admin() as conn:
        for dn, attrs in changes.items():
            current = {k.lower(): v for k, v in
                       (server.entry(dn, list(attrs)) or {}).items()}
            saved[dn] = {a: current.get(a.lower()) for a in attrs}
            conn.modify_s(dn, [(ldap.MOD_REPLACE, a, v)
                               for a, v in attrs.items()])
    try:
        yield
    finally:
        with server.admin() as conn:
            for dn, attrs in saved.items():
                conn.modify_s(dn, [(ldap.MOD_REPLACE, a, v)
                                   for a, v in attrs.items()])


def _unrevoke_after(moment):
    """Changes setting records revoked after *moment* back to VALID
    (each record decoded in the zone of the JVM that wrote it)."""
    changes = {}
    for _serial, (dn, attrs) in _revoked_records().items():
        info = codec.revinfo_from_db(attrs['revInfo'][0].decode(),
                                     record_zone(attrs))
        if info.revocation_date > moment:
            changes[dn] = {'certStatus': [b'VALID']}
    return changes


def _record_changes(number, this_update, tz):
    return {str(constants.MASTER_CRL_DN): {
        'crlNumber': [codec.bigint_to_db(number).encode()],
        'thisUpdate': [codec.date_to_db(this_update, tz).encode()],
        'nextUpdate': [codec.date_to_db(this_update, tz).encode()],
    }}


@pytest.fixture
def golden_pool(golden_ipaca):
    pool = golden_ipaca.make_pool()
    try:
        yield pool
    finally:
        pool.close()


@pytest.fixture
def make_golden_env(golden_ipaca, golden_pool, ipaca_config_factory,
                    golden_ca, ca_tmpdir):
    """``make(when, timezone='UTC')`` -> runtime on the golden data."""
    key, cert = golden_ca

    def make(when, timezone='UTC'):
        for name in ('state', 'run', 'publish'):
            os.makedirs(os.path.join(ca_tmpdir, name), exist_ok=True)
        config = ipaca_config_factory(timezone=timezone)
        token = SoftToken.from_keys({
            constants.CA_SIGNING_NICKNAME: (key, cert)})
        authority = FakeAuthority(cert, token, constants.CA_SIGNING_NICKNAME,
                                  is_host=True)
        return make_runtime(config, golden_pool, token,
                            FakeAuthorities(authority),
                            clock_mod.FixedClock(when),
                            audit=RecordingAudit())
    return make


@pytest.mark.parametrize('name', [
    'MasterCRL-20261023-010000.der',
    'MasterCRL-20261023-011651.der',
    'MasterCRL-20261023-012018.der',
    'MasterCRL-20261023-012649.der',
])
def test_golden_master_crl_rebuilt(name, make_golden_env, golden_ipaca):
    golden = read_golden('crl', name)
    crl = x509.load_der_x509_crl(golden)
    number = crl.extensions.get_extension_for_class(
        x509.CRLNumber).value.crl_number
    when = crl.last_update_utc
    changes = _unrevoke_after(when)
    # the Zurich JVM's revocation is stored as Zurich wall time; the UTC
    # repair of the capture converted only the CRL record (MANIFEST 6.1)
    zurich_dn = 'cn=%d,%s' % (TZPROBE_ZURICH, constants.CERT_REPOSITORY_DN)
    if zurich_dn not in changes:
        changes[zurich_dn] = {'revInfo': [
            b'20261023012045Z;CRLReasonExtension=1']}
    changes.update(_record_changes(number - 1, when - datetime.timedelta(
        minutes=1), UTC))
    runtime = make_golden_env(when)
    generator = runtime.crl
    with _patched(golden_ipaca, changes):
        generator.take_over()
        result = generator.generate(force=True)
        raw = master_crl_entry(golden_ipaca)
    assert result.crl_number == number
    assert result.entries == len(crl)
    if len(crl) == 0:
        # deterministic RSA signature: the empty CRL is byte-identical
        assert result.der == golden
    assert verify.split_signed(result.der)[0] == _sorted_tbs(golden)
    assert raw['crlNumber'] == [codec.bigint_to_db(number).encode()]
    assert raw['crlSize'] == [codec.long_to_db(len(crl)).encode()]
    assert raw['thisUpdate'] == [codec.date_to_db(when, UTC).encode()]
    assert raw['nextUpdate'] == [b'20261023050000Z']
    assert raw['firstUnsaved'] == [b'-2']
    assert os.path.basename(result.published_path) == name


def _zurich_changes():
    """Rewrite every UTC-written revocation as a Zurich JVM wrote it."""
    changes = {}
    for serial, (dn, attrs) in _revoked_records().items():
        if serial == TZPROBE_ZURICH:
            continue
        info = codec.revinfo_from_db(attrs['revInfo'][0].decode(), UTC)
        revoked_on = codec.date_from_db(attrs['revokedOn'][0].decode(), UTC)
        changes[dn] = {
            'revInfo': [codec.revinfo_to_db(info, ZURICH).encode()],
            'revokedOn': [codec.date_to_db(revoked_on, ZURICH).encode()]}
    return changes


def test_golden_zurich_crl(make_golden_env, golden_ipaca):
    """CRL #7 of the Europe/Zurich JVM (``tzprobe``): entries with the
    real UTC dates, record values and file name in Zurich wall time."""
    name = 'MasterCRL-20261023-032052.der'
    golden = read_golden('crl', name)
    crl = x509.load_der_x509_crl(golden)
    when = crl.last_update_utc
    assert when == datetime.datetime(2026, 10, 23, 1, 20, 52, tzinfo=UTC)
    changes = _zurich_changes()
    changes.update(_record_changes(6, datetime.datetime(
        2026, 10, 23, 1, 20, 18, tzinfo=UTC), ZURICH))
    runtime = make_golden_env(when, timezone='Europe/Zurich')
    with _patched(golden_ipaca, changes):
        runtime.crl.take_over()
        result = runtime.crl.generate(force=True)
        raw = master_crl_entry(golden_ipaca)
    assert result.crl_number == 7
    assert verify.split_signed(result.der)[0] == _sorted_tbs(golden)
    assert crl.next_update_utc == result.next_update
    expected = parse_ldif(read_golden(
        'tzprobe', 'cn=MasterCRL-after-zurich-crl.ldif'))[0][1]
    for attr in ('crlNumber', 'crlSize', 'thisUpdate', 'nextUpdate'):
        assert raw[attr] == expected[attr], attr
    assert os.path.basename(result.published_path) == name


def test_takeover_from_golden_dogtag_record(make_golden_env, golden_ipaca):
    """R-C2 on the captured Dogtag record (crlNumber 8, Java caches,
    ``firstUnsaved: -1``): the first ng CRL is #9, the caches are gone."""
    record = golden_records('ldif/o=ipaca.ldif', 'crlIssuingPointRecord')[0]
    assert record[1]['crlNumber'] == [b'018']
    when = datetime.datetime(2026, 10, 23, 2, 0, 0, tzinfo=UTC)
    runtime = make_golden_env(when)
    zurich_dn = 'cn=%d,%s' % (TZPROBE_ZURICH, constants.CERT_REPOSITORY_DN)
    restore = {str(constants.MASTER_CRL_DN): {
        a: record[1][a] for a in ('crlNumber', 'crlSize', 'thisUpdate',
                                  'nextUpdate', 'firstUnsaved',
                                  'certificateRevocationList',
                                  'revokedCerts', 'unrevokedCerts',
                                  'expiredCerts')}}
    with _patched(golden_ipaca, restore), _patched(golden_ipaca, {
            zurich_dn: {'revInfo': [
                b'20261023012045Z;CRLReasonExtension=1']}}):
        before = master_crl_entry(golden_ipaca)
        assert before['firstUnsaved'] == [b'-1']
        assert 'revokedCerts' in before
        refusal = runtime.crl.check_foreign_writer()
        assert refusal is not None and 'CRL #8' in refusal
        runtime.crl.take_over()
        result = runtime.crl.generate(force=True)
        raw = master_crl_entry(golden_ipaca)
        report = runtime.crl.verify_published()
    assert result.crl_number == 9 and result.entries == 19
    assert raw['crlNumber'] == [b'019']
    assert raw['firstUnsaved'] == [b'-2']
    for attr in constants.CRL_JAVA_CACHE_ATTRIBUTES:
        assert attr not in raw
    assert DN(raw['modifiersName'][0].decode()) == DN(
        'cn=Directory Manager')
    assert report['ok'], report
    assert report['checked'] == 19
    # the golden Dogtag CRL #8 lists exactly what ng lists
    golden = read_golden('crl', 'MasterCRL-20261023-012649.der')
    assert sorted(r.serial_number for r in x509.load_der_x509_crl(
        golden)) == sorted(r.serial_number for r in x509.load_der_x509_crl(
            result.der))


@pytest.mark.oracle
def test_oracle_crl_shape_and_schedule(oracle_url):
    """The live oracle's MasterCRL (``getCRL``) has the structure ng
    produces and a nextUpdate on the slot ng computes (the oracle JVM
    runs in UTC)."""
    import requests
    url = os.environ.get(
        'IPA_NG_ORACLE_CRL_URL', 'http://10.89.150.10/ca/ee/ca/getCRL'
        '?op=getCRL&crlIssuingPoint=MasterCRL')
    reply = requests.get(url, timeout=30, headers={
        'Host': 'ipa-ca.ipa.test'})
    assert reply.status_code == 200
    crl = x509.load_der_x509_crl(reply.content)
    ca = x509.load_der_x509_certificate(read_golden_der_ca())
    assert crl.issuer == ca.subject
    assert crl.is_signature_valid(ca.public_key())
    assert [e.oid.dotted_string for e in crl.extensions] == [
        constants.OID_AUTHORITY_KEY_IDENTIFIER, constants.OID_CRL_NUMBER]
    assert crl_mod.schedule_next_update(
        crl.last_update_utc, UTC, ((1, 0),), 240 * 60) == \
        crl.next_update_utc
    for entry in crl:
        for ext in entry.extensions:
            if isinstance(ext.value, x509.CRLReason):
                assert ext.value.reason != x509.ReasonFlags.unspecified
    del oracle_url


def read_golden_der_ca():
    """DER of the oracle's host CA certificate."""
    return x509.load_pem_x509_certificate(read_golden(
        'certs', 'nssdb-caSigningCert_cert-pki-ca.pem')).public_bytes(
        serialization.Encoding.DER)
