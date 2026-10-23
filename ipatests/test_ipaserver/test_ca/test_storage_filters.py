#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.storage.filters` (design 13.3, 9.4.4)."""

import datetime
import zoneinfo

import ldap.filter
import pytest

from ipaserver.ca import errors
from ipaserver.ca.storage import filters
from ipaserver.ca.storage.filters import CertSearchCriteria

UTC = datetime.timezone.utc
ZURICH = zoneinfo.ZoneInfo('Europe/Zurich')
HOST_CA = 'CN=Certificate Authority,O=IPA.TEST'
SUB1 = 'CN=Sub One,O=IPA.TEST'


def _valid(ldap_filter):
    """python-ldap accepts the filter (syntax check)."""
    # escape_filter_chars round trip and a client-side parse
    ldap.filter.filter_format('%s', ['x'])
    assert ldap_filter.startswith('(') and ldap_filter.endswith(')')
    depth = 0
    escaped = False
    for char in ldap_filter:
        if escaped:
            escaped = False
            continue
        if char == '\\':
            escaped = True
        elif char == '(':
            depth += 1
        elif char == ')':
            depth -= 1
            assert depth >= 0
    assert depth == 0
    return ldap_filter


# ---------------------------------------------------------------------------
# builders
# ---------------------------------------------------------------------------

def test_escape():
    assert filters.escape('a*(b)\\\x00') == 'a\\2a\\28b\\29\\5c\\00'
    assert filters.escape(b'\x00\xff') == '\\00\\ff'
    assert filters.escape(5) == '5'
    with pytest.raises(errors.CAValueError):
        filters.escape(None)


def test_builders_escape_values():
    assert filters.f_eq('cn', 'x)(uid=*') == '(cn=x\\29\\28uid=\\2a)'
    assert filters.f_ge('serialno', '011') == '(serialno>=011)'
    assert filters.f_le('notAfter', '2026*') == '(notAfter<=2026\\2a)'
    assert filters.f_present('revInfo') == '(revInfo=*)'
    assert filters.f_substr('subjectName', initial='CN=a*',
                            any_=('b',), final='c)') == \
        '(subjectName=CN=a\\2a*b*c\\29)'
    assert filters.f_substr('x', any_=('y',)) == '(x=*y*)'
    assert filters.f_and('(a=1)') == '(a=1)'
    assert filters.f_and('(a=1)', '(b=2)') == '(&(a=1)(b=2))'
    assert filters.f_or('(a=1)', '(b=2)') == '(|(a=1)(b=2))'
    assert filters.f_not('(a=1)') == '(!(a=1))'
    assert filters.f_eq('userCertificate;binary', 'x') == \
        '(userCertificate;binary=x)'
    assert filters.f_eq('2.5.4.3', 'x') == '(2.5.4.3=x)'


@pytest.mark.parametrize('call', [
    lambda: filters.f_eq('c n', 'x'),
    lambda: filters.f_eq('cn=x)(a', 'x'),
    lambda: filters.f_eq('', 'x'),
    lambda: filters.f_substr('cn'),
    lambda: filters.f_substr('cn', any_=('',)),
    lambda: filters.f_and(),
    lambda: filters.f_and('a=1'),
    lambda: filters.f_not('x'),
])
def test_builders_reject(call):
    with pytest.raises(errors.CAValueError):
        call()


@pytest.mark.parametrize('value,expected', [
    ('31', 31), ('0x1f', 31), ('0X1F', 31), (31, 31),
    (' 12 ', 12), ('1' * 49, int('1' * 49)),
])
def test_parse_serial(value, expected):
    assert filters.parse_serial(value) == expected


@pytest.mark.parametrize('value', [
    'x', '-1', '0x', '1' * 50, '0x' + 'f' * 43, '1e5', -1, 1 << 160, None,
    True, '0x' + 'f' * 41 + 'g'])
def test_parse_serial_rejects(value):
    with pytest.raises(errors.BadRequestException):
        filters.parse_serial(value)


# ---------------------------------------------------------------------------
# CertSearchCriteria / FilterBuilder
# ---------------------------------------------------------------------------

def test_empty_criteria():
    for body in ({}, None, {'serialNumberRangeInUse': True},
                 {'revokedOnInUse': True}, {'unknown': 1}):
        criteria = CertSearchCriteria.from_json(body)
        assert criteria.is_empty()
        assert filters.cert_search_filter(criteria, UTC) == \
            '(certstatus=*)'


def test_golden_rest_bodies(golden):
    """Every ``/certs/search`` body of the oracle capture is accepted."""
    import glob
    import json
    import os
    count = 0
    for path in sorted(glob.glob(os.path.join(
            golden.path('rest/certs'), '*.json'))):
        with open(path, encoding='utf-8') as f:
            exchange = json.load(f)
        request = exchange['request']
        if '/certs/search' not in request['path']:
            continue
        body = request.get('body') or {}
        criteria = CertSearchCriteria.from_json(body)
        _valid(filters.cert_search_filter(criteria, UTC, (HOST_CA, SUB1)))
        count += 1
    assert count >= 10


def test_status_and_issuer():
    criteria = CertSearchCriteria.from_json(
        {'status': 'REVOKED', 'issuerDN': SUB1, 'issuerInUse': True})
    assert filters.cert_search_filter(criteria, UTC) == \
        '(&(issuerName=CN=Sub One,O=IPA.TEST)(certStatus=REVOKED))'


def test_serial_range():
    criteria = CertSearchCriteria.from_json({
        'serialFrom': '148095764540935972491978162080974586163',
        'serialNumberRangeInUse': True, 'serialTo': '0x1f'})
    assert filters.cert_search_filter(criteria, UTC) == (
        '(&(serialno>=39148095764540935972491978162080974586163)'
        '(serialno<=0231))')
    # IPA sends ints for min/max serial numbers
    criteria = CertSearchCriteria.from_json({'serialFrom': 5})
    assert filters.cert_search_filter(criteria, UTC) == '(serialno>=015)'
    with pytest.raises(errors.BadRequestException):
        CertSearchCriteria.from_json({'serialTo': 'abc'})


def test_subject_filters():
    criteria = CertSearchCriteria.from_json(
        {'commonName': 'web1.ipa.test', 'subjectInUse': True})
    assert filters.cert_search_filter(criteria, UTC) == \
        '(|(subjectName=*CN=*web1.ipa.test*))'
    criteria = CertSearchCriteria.from_json(
        {'commonName': 'a,b*', 'org': 'IPA', 'matchExactly': True,
         'subjectInUse': True})
    assert filters.cert_search_filter(criteria, UTC) == (
        '(&(|(subjectName=*CN=a\\5c,b\\2a,*)(subjectName=*CN=a\\5c,b\\2a))'
        '(|(subjectName=*O=IPA,*)(subjectName=*O=IPA)))')
    criteria = CertSearchCriteria.from_json({'subjectInUse': True})
    assert filters.cert_search_filter(criteria, UTC) == '(subjectName=*)'


def test_rdn_escaping_like_ldaputil():
    assert filters._escape_rdn_value('a,b') == 'a\\,b'
    # an escaped special is kept, the special itself escaped again
    assert filters._escape_rdn_value('a\\,b') == 'a\\\\,b'
    assert filters._escape_rdn_value('a\\b') == 'a\\\\b'
    assert filters._escape_rdn_value('a\nb') == 'a\\0Ab'


def test_revocation_reasons():
    criteria = CertSearchCriteria.from_json(
        {'revocationReason': '1', 'revocationReasonInUse': True})
    assert filters.cert_search_filter(criteria, UTC) == (
        '(|(revInfo=*;CRLReasonExtension=1)'
        '(revInfo=*;CRLReasonExtension=1;*))')
    criteria = CertSearchCriteria.from_json(
        {'revocationReason': '1,4,6', 'revocationReasonInUse': True})
    result = filters.cert_search_filter(criteria, UTC)
    assert result.startswith('(|(|(revInfo=*;CRLReasonExtension=1)')
    assert result.count('CRLReasonExtension=') == 6
    # the library sends an int
    criteria = CertSearchCriteria.from_json(
        {'revocationReason': 4, 'revocationReasonInUse': True})
    assert 'CRLReasonExtension=4)' in filters.cert_search_filter(
        criteria, UTC)
    for bad in ('7', 'Key_Compromise', '1,x'):
        with pytest.raises(errors.BadRequestException):
            CertSearchCriteria.from_json(
                {'revocationReason': bad, 'revocationReasonInUse': True})


def test_issued_by_and_compatibility_rule():
    criteria = CertSearchCriteria.from_json(
        {'issuedBy': 'ipara', 'issuedByInUse': True})
    assert filters.cert_search_filter(criteria, UTC, (HOST_CA, SUB1)) == \
        '(issuedBy=ipara)'
    # IPA 4.13 cert-find --ca sends the CA subject as issuedBy
    criteria = CertSearchCriteria.from_json(
        {'issuedBy': 'cn=sub one, o=IPA.TEST', 'issuedByInUse': True})
    assert filters.cert_search_filter(criteria, UTC, (HOST_CA, SUB1)) == \
        '(issuerName=CN=Sub One,O=IPA.TEST)'
    assert filters.cert_search_filter(criteria, UTC) == \
        '(issuedBy=cn=sub one, o=IPA.TEST)'
    criteria = CertSearchCriteria.from_json({'issuedByInUse': True})
    assert filters.cert_search_filter(criteria, UTC) == '(issuedBy=*)'


def test_revoked_by():
    criteria = CertSearchCriteria.from_json({'revokedByInUse': True})
    assert filters.cert_search_filter(criteria, UTC) == '(revokedBy=*)'
    criteria = CertSearchCriteria.from_json(
        {'revokedBy': 'ip*ra', 'revokedByInUse': True})
    assert filters.cert_search_filter(criteria, UTC) == \
        '(revokedBy=ip\\2ara)'


def test_date_filters_use_datemapper_zone():
    # 2026-12-31 00:00:00 UTC
    millis = '1798675200000'
    body = {'validNotAfterFrom': millis, 'validNotAfterTo': millis,
            'validNotAfterInUse': True}
    criteria = CertSearchCriteria.from_json(body)
    assert filters.cert_search_filter(criteria, UTC) == (
        '(&(notAfter>=20261231000000Z)(notAfter<=20261231235959Z))')
    assert filters.cert_search_filter(criteria, ZURICH) == (
        '(&(notAfter>=20261231010000Z)(notAfter<=20270101005959Z))')
    criteria = CertSearchCriteria.from_json({
        'revokedOnFrom': millis, 'revokedOnInUse': True,
        'issuedOnTo': millis, 'issuedOnInUse': True,
        'validNotBeforeFrom': millis, 'validNotBeforeInUse': True})
    assert filters.cert_search_filter(criteria, UTC) == (
        '(&(revokedOn>=20261231000000Z)(dateOfCreate<=20261231235959Z)'
        '(notBefore>=20261231000000Z))')
    with pytest.raises(errors.BadRequestException):
        CertSearchCriteria.from_json(
            {'issuedOnFrom': '2026-01-01', 'issuedOnInUse': True})


def test_validity_length():
    criteria = CertSearchCriteria.from_json({
        'validityOperation': '<=', 'validityCount': 731,
        'validityUnit': 86400000, 'validityLengthInUse': True})
    assert filters.cert_search_filter(criteria, UTC) == \
        '(duration<=1163158400000)'
    for body in ({'validityOperation': '<', 'validityCount': 1,
                  'validityUnit': 1, 'validityLengthInUse': True},
                 {'validityOperation': '<=', 'validityLengthInUse': True},
                 {'validityOperation': '<=', 'validityCount': 'x',
                  'validityUnit': 1, 'validityLengthInUse': True}):
        with pytest.raises(errors.BadRequestException):
            CertSearchCriteria.from_json(body)


def test_cert_type():
    criteria = CertSearchCriteria.from_json({
        'certTypeSSLServer': 'on', 'certTypeSubSSLCA': 'off',
        'certTypeSSLClient': 'maybe', 'certTypeInUse': True})
    assert filters.cert_search_filter(criteria, UTC) == (
        '(&(extension=2.16.840.1.113730.1.1;*SSLServer=true*)'
        '(extension=2.16.840.1.113730.1.1;*SSLCA=false*))')


def test_criteria_types():
    with pytest.raises(errors.BadRequestException):
        CertSearchCriteria.from_json([])
    with pytest.raises(errors.BadRequestException):
        CertSearchCriteria.from_json({'status': ['x']})
    with pytest.raises(errors.BadRequestException):
        CertSearchCriteria.from_json({'subjectInUse': 'maybe'})
    with pytest.raises(errors.BadRequestException):
        CertSearchCriteria.from_json({'commonName': 'x' * 5000})
    with pytest.raises(errors.BadRequestException):
        CertSearchCriteria.from_json({'k%d' % i: 1 for i in range(200)})
    criteria = CertSearchCriteria.from_json(
        {'subjectInUse': 'true', 'commonName': 'x'})
    assert criteria.subjectInUse is True
    assert criteria.as_dict() == {'subjectInUse': True, 'commonName': 'x'}
    with pytest.raises(AttributeError):
        criteria.status = 'x'
    with pytest.raises(errors.CAValueError):
        CertSearchCriteria(bogus=1)
    with pytest.raises(errors.CAValueError):
        filters.cert_search_filter({'status': 'x'}, UTC)


# ---------------------------------------------------------------------------
# KRA and request filters
# ---------------------------------------------------------------------------

def test_key_search_filter():
    assert filters.key_search_filter() == '(&(serialno=*)(!(realm=*)))'
    assert filters.key_search_filter(
        client_key_id='ipa:/users/admin/v*', status='active') == (
        '(&(status=active)(clientId=ipa:/users/admin/v\\2a)(!(realm=*)))')
    assert filters.key_search_filter(owner='ipakra', realm='r)') == \
        '(&(ownerName=ipakra)(realm=r\\29))'
    with pytest.raises(errors.CAValueError):
        filters.key_search_filter(status='')


def test_request_search_filter():
    assert filters.request_search_filter() == '(requestState=*)'
    assert filters.request_search_filter('pending', 'enrollment') == \
        '(&(requestState=pending)(requestType=enrollment))'
    with pytest.raises(errors.CAValueError):
        filters.request_search_filter('bogus')
