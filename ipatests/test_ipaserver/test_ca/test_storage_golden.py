#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""The oracle's complete ``o=ipaca`` read through every repository.

``data/golden/ldif/o=ipaca.ldif`` (397 entries written by Dogtag 11.9 and
FreeIPA 4.13.4) and the main-suffix captures are loaded into the
throwaway 389-ds once for this module; every record type must decode and
the search semantics must reproduce the oracle's REST answers (design
13.15, 20.3).
"""

import datetime
import email.utils
import glob
import json
import os

import pytest
from cryptography import x509

from ipapython.dn import DN

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca.storage import Repositories
from ipaserver.ca.storage.certs import ORDER_SERIAL, ORDER_SERVER
from ipaserver.ca.storage.filters import CertSearchCriteria
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    GOLDEN_DIR, golden_attr, golden_ipaca, golden_records,
    ipaca_config_factory)

pytestmark = pytest.mark.ldapserver

UTC = datetime.timezone.utc
HOST_CA = 'CN=Certificate Authority,O=IPA.TEST'
SUB1 = 'CN=Sub One,O=IPA.TEST'


@pytest.fixture
def repos(golden_ipaca, ipaca_config_factory):
    pool = golden_ipaca.make_pool()
    try:
        yield Repositories(pool, ipaca_config_factory(
            search_size_limit=10000))
    finally:
        pool.close()


def test_every_certificate_record_decodes(repos):
    records = repos.certs.find('(objectClass=certificateRecord)',
                               size=1000)
    golden = golden_records('ldif/o=ipaca.ldif', 'certificateRecord')
    assert len(records) == len(golden) == 57
    assert [r.serial for r in records] == sorted(r.serial for r in records)
    statuses = {r.status for r in records}
    assert statuses == {constants.CERT_STATUS_VALID,
                        constants.CERT_STATUS_REVOKED}
    for record in records:
        assert record.request_id is not None and record.profile_id
        assert record.issuer_name and record.subject_name
        assert record.created is not None
        if record.is_revoked:
            assert record.revocation.reason is not None
            assert record.revoked_by and record.revoked_on
    host_ca = [r for r in records if r.subject_name == HOST_CA]
    assert len(host_ca) == 1 and host_ca[0].is_ca
    assert host_ca[0].serial == 0x2e0ccd547e01aaef262fcbedb9e38d34


def test_revoked_set_matches_the_published_crl(repos):
    """``iter_revoked`` selects exactly the entries of the last MasterCRL
    Dogtag published (``crl/MasterCRL-20261023-012649.der``)."""
    with open(os.path.join(GOLDEN_DIR, 'crl',
                           'MasterCRL-20261023-012649.der'), 'rb') as f:
        crl = x509.load_der_x509_crl(f.read())
    published = {entry.serial_number for entry in crl}
    revoked = {r.serial for r in repos.certs.iter_revoked(HOST_CA)}
    assert revoked == published
    stored = repos.crl.get()
    assert stored.crl_number == 8 and stored.crl_size == len(published)
    assert x509.load_der_x509_crl(stored.crl_der).extensions \
        .get_extension_for_class(x509.CRLNumber).value.crl_number == 8
    sub1 = {r.serial for r in repos.certs.iter_revoked(SUB1)}
    assert sub1 and not sub1 & published


#: criteria that depend on state changed by later revocations
_MUTABLE_CRITERIA = ('status', 'revocationReason', 'revokedBy',
                     'revokedOnFrom', 'revokedOnTo')


def _search_exchanges():
    for path in sorted(glob.glob(os.path.join(GOLDEN_DIR, 'rest', 'certs',
                                              '*.json'))):
        with open(path, encoding='utf-8') as f:
            exchange = json.load(f)
        if '/certs/search' in exchange['request']['path'] and \
                exchange['response']['status'] == 200:
            yield os.path.basename(path), exchange


def _query(path):
    query = path.split('?', 1)[1] if '?' in path else ''
    params = dict(p.split('=', 1) for p in query.split('&') if p)
    return int(params.get('start', 0)), int(params.get('size', 20))


def test_search_semantics_match_the_oracle(repos):
    """Each captured ``POST /certs/search`` returns the same entries, in
    the same order, when run on the records that existed at capture
    time: v2 in directory order, v1 sorted by serial."""
    known = [a.dn for a in repos.authorities.list()]
    count = 0
    for name, exchange in _search_exchanges():
        path = exchange['request']['path']
        start, size = _query(path)
        order = ORDER_SERIAL if path.startswith('/ca/rest/') \
            else ORDER_SERVER
        headers = dict(exchange['response']['headers'])
        captured = email.utils.parsedate_to_datetime(headers['Date'])
        criteria = CertSearchCriteria.from_json(
            exchange['request'].get('body') or {})
        everything = repos.certs.search(criteria, size=1000,
                                        known_issuer_dns=known,
                                        order=order)
        existing = [r for r in everything if r.created <= captured]
        expected = [int(e['id'], 16)
                    for e in exchange['response']['body']['entries']]
        if name.startswith('17-'):
            # IPA 4.13 sends issuedBy=<CA DN>; Dogtag finds nothing, ng
            # applies the compatibility rule (design 9.4.4)
            assert expected == []
            assert existing and all(r.issuer_name == SUB1
                                    for r in existing)
            continue
        body = exchange['request'].get('body') or {}
        if any(key in body for key in _MUTABLE_CRITERIA):
            # the revocation state of some records changed after the
            # capture: compare the records left untouched since then
            stable = [r.serial for r in existing if r.modified <= captured]
            kept = [s for s in expected if s in stable]
            if len(expected) < size:
                assert stable == kept, name
            else:
                assert [s for s in stable if s in kept] == kept, name
        else:
            assert [r.serial for r in existing[start:start + size]] == \
                expected, name
        if order == ORDER_SERVER and not start:
            # the paged window gives the same answer as slicing
            window = repos.certs.search(criteria, start=0, size=size,
                                        known_issuer_dns=known,
                                        order=order)
            assert [r.serial for r in window] == \
                [r.serial for r in everything[:size]]
        count += 1
    assert count >= 10


def test_search_criteria_on_golden_data(repos):
    criteria = CertSearchCriteria.from_json(
        {'revocationReason': '1,4', 'revocationReasonInUse': True})
    found = repos.certs.search(criteria, size=100)
    assert found and all(r.revocation_reason in (1, 4) for r in found)
    criteria = CertSearchCriteria.from_json(
        {'commonName': 'web1.ipa.test', 'subjectInUse': True,
         'matchExactly': True})
    found = repos.certs.search(criteria, size=100)
    assert found and all(r.subject_name.startswith('CN=web1.ipa.test,')
                         for r in found)
    criteria = CertSearchCriteria.from_json(
        {'issuedBy': 'acme-dogtag1.ipa.test', 'issuedByInUse': True})
    assert len(repos.certs.search(criteria, size=100)) == 4


def test_every_request_record_decodes(repos):
    records = repos.requests.find(size=1000)
    assert len(records) == len(golden_records('ldif/o=ipaca.ldif',
                                              'request')) == 98
    kinds = {(r.request_type, r.request_state) for r in records}
    assert ('enrollment', 'complete') in kinds
    assert ('enrollment', 'rejected') in kinds
    assert ('revocation', 'complete') in kinds
    assert ('unrevocation', 'complete') in kinds
    for record in records:
        assert record.ext.get('requestid') == str(record.request_id)
        assert record.created is not None
        if record.request_type == 'enrollment' and \
                record.request_state == 'complete':
            cert = record.ext.get_bytes('req_issued_cert')
            assert cert is not None
            serial = x509.load_der_x509_certificate(cert).serial_number
            assert repos.certs.get(serial).request_id == record.request_id
        if record.request_type == 'revocation':
            assert record.ext.get_int('revocationreason') is not None


def test_authorities_profiles_users(repos):
    authorities = repos.authorities.list()
    assert [a.is_host for a in authorities] == [True, False, False]
    assert repos.authorities.find_by_dn(SUB1).serial == \
        268701171564532630988547461939851184077
    profiles = repos.profiles.list()
    assert len(profiles) == 103
    assert repos.profiles.get('caIPAserviceCert').enabled
    ra = repos.users.get('ipara')
    assert constants.GROUP_REGISTRATION_MANAGER_AGENTS in ra.groups
    assert repos.users.find_by_certificate(ra.certificates[0]).uid == \
        'ipara'
    assert repos.kra_users.find_by_certificate(
        ra.certificates[0]).uid == 'ipakra'
    pkidbuser = repos.users.get('pkidbuser')
    assert pkidbuser.see_also == 'CN=CA Subsystem,O=IPA.TEST'
    assert repos.users.find_by_certificate(pkidbuser.certificates[0]) is None


def test_kra_and_acme(repos):
    keys = repos.kra_keys.find(size=100)
    assert len(keys) == 26
    active = repos.kra_keys.find(client_key_id='ipa:/users/admin/vstd',
                                 status='active')
    assert len(active) == 1
    assert len(repos.kra_keys.find(client_key_id='ipa:/users/admin/vstd',
                                   size=100)) >= 2
    assert repos.acme.get_enabled() is True
    orders = repos.acme.find_orders(limit=100)
    assert len(orders) == 8
    for order in orders:
        account = repos.acme.get_account(order.account_id)
        assert account.status in ('valid', 'deactivated')
        for authz_id in order.authorization_ids:
            authz = repos.acme.get_authorization(authz_id)
            assert authz.account_id == order.account_id
            for challenge in repos.acme.find_challenges(authz_id):
                assert challenge.authorization_id == authz_id


def test_security_domain_and_roles(repos):
    domain = repos.security_domain.get_domain()
    assert domain['name'] == 'IPA'
    assert [h.host_id for h in domain['subsystems']['CA']] == \
        ['CA dogtag1.ipa.test 443']
    assert [h.host_id for h in domain['subsystems']['KRA']] == \
        ['KRA dogtag1.ipa.test 443']
    roles = repos.roles
    assert set(roles.ca_servers()) == {'dogtag1.ipa.test'}
    assert roles.renewal_master() == 'dogtag1.ipa.test'
    assert set(roles.kra_servers()) == {'dogtag1.ipa.test'}
    # a Dogtag server: no ngCA marker, no ng CRL flag
    assert roles.dogtag_ca_servers() == ['dogtag1.ipa.test']
    assert roles.ng_ca_servers() == []
    assert roles.crl_generation_masters() == []
    assert roles.lwca_renewer() is None
    ipa = repos.mirror.ipa_ca()
    assert ipa['ipacaid'] == '8f3d9fa3-6364-40ba-bc42-d0e7e5aef3a5'
    assert ipa['ipacasubjectdn'] == HOST_CA
    assert ipa['rsn_version'] == 3
    assert [ca['cn'] for ca in repos.mirror.list_cas()] == ['ipa', 'sub1',
                                                            'sub3']
    assert repos.mirror.renewal_certificate(
        'caSigningCert cert-pki-ca') is None


def test_subject_base_from_ldap(golden_ipaca, ca_config_factory):
    config = ca_config_factory(overrides={'global': {
        'ldap_uri': golden_ipaca.uri, 'subject_base': ''}})
    pool = golden_ipaca.make_pool()
    try:
        assert Repositories(pool, config).mirror.subject_base() == \
            DN('O=IPA.TEST')
    finally:
        pool.close()


def test_time_zone_evidence(repos):
    """R-T1 input: the Zurich probe records show a 2 h skew (design 4.4)."""
    sample = repos.certs.sample_stored_dates(limit=1000)
    assert len(sample) == 57
    created = [item[3] for item in sample]
    assert created == sorted(created, reverse=True)
    skews = {}
    for stored, der_not_before, creator, _created in sample:
        wall = codec.date_to_db(der_not_before, UTC)
        skews[stored == wall] = skews.get(stored == wall, 0) + 1
        assert creator == DN('uid=pkidbuser,ou=People,o=ipaca') or \
            creator == DN('cn=directory manager')
    assert skews == {True: 55, False: 2}
    window = datetime.datetime(2026, 10, 23, 1, 20, 30, tzinfo=UTC)
    recent = repos.certs.sample_stored_dates(created_after=window,
                                             limit=1000)
    assert {item[0] for item in recent} >= {'20261023032042Z',
                                            '20261023032043Z'}


def test_golden_creators():
    """Dogtag writes as pkidbuser (R-C3 foreign-writer evidence)."""
    for _dn, attrs in golden_records('ldif/o=ipaca.ldif',
                                     'crlIssuingPointRecord'):
        assert DN(golden_attr(attrs, 'modifiersName')[0].decode()) == \
            DN('uid=pkidbuser,ou=people,o=ipaca')
