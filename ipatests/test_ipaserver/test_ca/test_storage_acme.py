#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of :mod:`ipaserver.ca.storage.acme` (design 8.12, 13.12)."""

import datetime
import json

import pytest

from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage import acme as acme_mod
from ipaserver.ca.storage.acme import (
    ACMEAccountRecord, ACMEAuthorizationRecord, ACMEChallengeRecord,
    ACMEOrderRecord, ACMERepository)
from ipaserver.ca.storage.base import RawEntry
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    golden_records, ipaca_config_factory, strip_operational)

UTC = datetime.timezone.utc
CREATED = datetime.datetime(2026, 10, 23, 1, 5, 19, tzinfo=UTC)
EXPIRES = CREATED + datetime.timedelta(minutes=30)
THUMBPRINT = 'NE7QWWspiBDwcv-FKaSRmf2V5gA3GiweXn06hrP90w8'
JWK = json.dumps({'crv': 'P-256', 'kty': 'EC', 'x': 'AAAA', 'y': 'BBBB'},
                 sort_keys=True, separators=(',', ':'))


def _golden(object_class):
    return golden_records('ldif/o=ipaca.ldif', object_class)


def test_golden_objects_parse():
    accounts = [acme_mod._account_from_entry(RawEntry(dn, a))
                for dn, a in _golden('acmeAccount')]
    assert len(accounts) == 4
    assert {a.status for a in accounts} == {'valid', 'deactivated'}
    assert all(json.loads(a.jwk_json)['kty'] == 'EC' for a in accounts)
    orders = [acme_mod._order_from_entry(RawEntry(dn, a))
              for dn, a in _golden('acmeOrder')]
    assert len(orders) == 8
    assert all(o.identifiers and o.identifiers[0][0] == 'dns'
               for o in orders)
    assert all(o.created.tzinfo is not None for o in orders)
    authzs = [acme_mod._authorization_from_entry(RawEntry(dn, a))
              for dn, a in _golden('acmeAuthorization')]
    assert len(authzs) == 8
    assert all(a.wildcard is False for a in authzs)
    challenges = [acme_mod._challenge_from_entry(RawEntry(dn, a))
                  for dn, a in _golden('acmeChallenge')]
    assert len(challenges) == 9
    assert {c.challenge_type for c in challenges} == {'http-01', 'dns-01'}
    assert all(len(c.token) == 22 for c in challenges)
    assert all(len(o.id) == 10 for o in orders)


@pytest.fixture
def acme(ipaca_conn, ipaca_config_factory):
    return ACMERepository(ipaca_conn, ipaca_config_factory())


def _account(**kwargs):
    values = dict(id=THUMBPRINT, created=CREATED, status='valid',
                  jwk_json=JWK, contacts=['mailto:acme2@ipa.test'])
    values.update(kwargs)
    return ACMEAccountRecord(**values)


def _order(**kwargs):
    values = dict(id='rmoGxdAnSL', account_id=THUMBPRINT, created=CREATED,
                  expires=EXPIRES, status='pending',
                  identifiers=[('dns', 'acme1.ipa.test')],
                  authorization_ids=['u2tknzgvV3'], error=None,
                  certificate_id=None)
    values.update(kwargs)
    return ACMEOrderRecord(**values)


def _authz(**kwargs):
    values = dict(id='u2tknzgvV3', account_id=THUMBPRINT, created=CREATED,
                  expires=EXPIRES, identifier=('dns', 'acme1.ipa.test'),
                  wildcard=False, status='pending')
    values.update(kwargs)
    return ACMEAuthorizationRecord(**values)


def _challenge(**kwargs):
    values = dict(id='gtHqeO5cX0', account_id=THUMBPRINT,
                  authorization_id='u2tknzgvV3', challenge_type='dns-01',
                  status='pending', token='abcdefghijklmnopqrstuv',
                  validated_at=None, error=None)
    values.update(kwargs)
    return ACMEChallengeRecord(**values)


@pytest.mark.ldapserver
def test_enabled_flag(acme, ldap_server):
    assert acme.get_enabled() is None
    acme.set_enabled(True)
    assert acme.get_enabled() is True
    assert ldap_server.entry(constants.ACME_CONFIG_DN)['acmeEnabled'] == \
        [b'TRUE']
    acme.set_enabled(False)
    assert acme.get_enabled() is False
    acme.set_enabled(None)
    assert acme.get_enabled() is None
    with pytest.raises(errors.CAValueError):
        acme.set_enabled('yes')


@pytest.mark.ldapserver
def test_account_crud(acme, ldap_server):
    acme.add_account(_account())
    assert acme.get_account(THUMBPRINT) == _account()
    raw = ldap_server.entry('acmeAccountId=%s,%s' % (
        THUMBPRINT, constants.ACME_ACCOUNTS_DN))
    assert raw['objectClass'] == [b'acmeAccount']
    assert raw['acmeCreated'] == [b'20261023010519+0000']
    with pytest.raises(errors.EntryExists):
        acme.add_account(_account())
    acme.update_account(THUMBPRINT, status='deactivated', contacts=[])
    account = acme.get_account(THUMBPRINT)
    assert account.status == 'deactivated' and account.contacts == []
    with pytest.raises(errors.EntryNotFound):
        acme.get_account('A' * 43)


@pytest.mark.ldapserver
def test_order_crud_and_find(acme):
    acme.add_order(_order())
    acme.add_order(_order(id='second0001', status='ready',
                          authorization_ids=['a1', 'a2'],
                          identifiers=['dns:a.ipa.test', 'dns:b.ipa.test']))
    assert acme.get_order('rmoGxdAnSL') == _order()
    order = _order(status='valid', certificate_id='AL1Y5Q', error=None)
    acme.update_order(order)
    assert acme.get_order('rmoGxdAnSL') == order
    order = _order(status='invalid', error='{"type":"x"}', expires=None)
    acme.update_order(order)
    assert acme.get_order('rmoGxdAnSL') == order
    assert {o.id for o in acme.find_orders(account_id=THUMBPRINT)} == \
        {'rmoGxdAnSL', 'second0001'}
    assert [o.id for o in acme.find_orders(authorization_id='a2')] == \
        ['second0001']
    assert [o.id for o in acme.find_orders(status='ready')] == \
        ['second0001']
    acme.update_order(_order(status='valid', certificate_id='AL1Y5Q'))
    assert acme.find_order_by_certificate('AL1Y5Q').id == 'rmoGxdAnSL'
    assert acme.find_order_by_certificate('nope') is None
    with pytest.raises(errors.CAValueError):
        acme.add_order(_order(id='x3', authorization_ids=[]))
    with pytest.raises(errors.CAValueError):
        acme.add_order(_order(id='x4', identifiers=['nocolon']))


@pytest.mark.ldapserver
def test_order_and_challenge_status_compare_and_swap(acme, ldap_server):
    acme.add_order(_order(status='ready'))
    first = _order(status='processing')
    acme.update_order(first, expected_status='ready')
    assert acme.get_order('rmoGxdAnSL').status == 'processing'
    # the second finalizer lost the race; nothing of its modify applies
    with pytest.raises(errors.ConcurrentModification):
        acme.update_order(_order(status='processing', error='{"x":1}'),
                          expected_status='ready')
    assert acme.get_order('rmoGxdAnSL') == first
    raw = ldap_server.entry('acmeOrderId=rmoGxdAnSL,%s'
                            % constants.ACME_ORDERS_DN)
    assert raw['acmeStatus'] == [b'processing']
    with pytest.raises(errors.CAValueError):
        acme.update_order(_order(status='valid'), expected_status='valid')
    with pytest.raises(errors.CAValueError):
        acme.update_order(_order(status='valid'), expected_status='')

    acme.add_authorization(_authz())
    acme.add_challenge(_challenge())
    acme.update_challenge(_challenge(status='processing'),
                          expected_status='pending')
    with pytest.raises(errors.ConcurrentModification):
        acme.update_challenge(_challenge(status='processing'),
                              expected_status='pending')
    done = _challenge(status='valid', validated_at=CREATED)
    acme.update_challenge(done, expected_status='processing')
    assert acme.get_challenge('gtHqeO5cX0') == done
    with pytest.raises(errors.ConcurrentModification):
        acme.update_challenge(_challenge(status='pending'),
                              expected_status='processing')
    assert acme.get_challenge('gtHqeO5cX0') == done


@pytest.mark.ldapserver
def test_authorization_and_challenges(acme, ldap_server):
    acme.add_authorization(_authz())
    acme.add_authorization(_authz(id='wild000001', wildcard=True,
                                  identifier='dns:ipa.test'))
    assert acme.get_authorization('u2tknzgvV3') == _authz()
    assert acme.get_authorization('wild000001').wildcard is True
    acme.update_authorization(_authz(status='valid'))
    assert acme.get_authorization('u2tknzgvV3').status == 'valid'
    found = acme.find_authorizations(THUMBPRINT,
                                     identifier=('dns', 'acme1.ipa.test'),
                                     status='valid')
    assert [a.id for a in found] == ['u2tknzgvV3']
    assert len(acme.find_authorizations(THUMBPRINT)) == 2

    acme.add_challenge(_challenge())
    acme.add_challenge(_challenge(id='011uFlX2cQ',
                                  challenge_type='http-01'))
    raw = ldap_server.entry('acmeChallengeId=011uFlX2cQ,%s'
                            % constants.ACME_CHALLENGES_DN)
    assert sorted(raw['objectClass']) == [b'acmeChallenge',
                                          b'acmeChallengeHttp01']
    assert acme.get_challenge('gtHqeO5cX0') == _challenge()
    validated = _challenge(status='valid', validated_at=CREATED)
    acme.update_challenge(validated)
    assert acme.get_challenge('gtHqeO5cX0') == validated
    failed = _challenge(status='invalid', error='{"type":"x"}')
    acme.update_challenge(failed)
    assert acme.get_challenge('gtHqeO5cX0') == failed
    assert {c.id for c in acme.find_challenges('u2tknzgvV3')} == \
        {'gtHqeO5cX0', '011uFlX2cQ'}
    with pytest.raises(errors.CAValueError):
        acme.add_challenge(_challenge(id='x', challenge_type='tls-alpn-01'))


@pytest.mark.ldapserver
def test_remove_expired(acme):
    acme.add_order(_order())
    acme.add_order(_order(id='fresh00001', expires=EXPIRES +
                          datetime.timedelta(days=1)))
    acme.add_authorization(_authz())
    acme.add_challenge(_challenge())
    acme.add_challenge(_challenge(id='orphan0001',
                                  authorization_id='gone000001'))
    now = EXPIRES + datetime.timedelta(seconds=1)
    assert acme.remove_expired('orders', now) == 1
    assert [o.id for o in acme.find_orders()] == ['fresh00001']
    # the authorization goes together with its challenge
    assert acme.remove_expired('authorizations', now) == 2
    with pytest.raises(errors.EntryNotFound):
        acme.get_challenge('gtHqeO5cX0')
    assert acme.remove_expired('challenges', now) == 1
    assert acme.remove_expired('challenges', now) == 0
    with pytest.raises(errors.CAValueError):
        acme.remove_expired('nonces', now)
    with pytest.raises(errors.CAValueError):
        acme.remove_expired('orders', now, limit=0)


@pytest.mark.ldapserver
def test_dogtag_entries_round_trip(acme, ldap_server):
    """ng writes the ACME entries exactly as Dogtag's LDAPDatabase."""
    for object_class, decoder, add in (
            ('acmeAccount', acme_mod._account_from_entry, acme.add_account),
            ('acmeOrder', acme_mod._order_from_entry, acme.add_order),
            ('acmeAuthorization', acme_mod._authorization_from_entry,
             acme.add_authorization),
            ('acmeChallenge', acme_mod._challenge_from_entry,
             acme.add_challenge)):
        for dn, attrs in _golden(object_class):
            add(decoder(RawEntry(dn, attrs)))
            stored = strip_operational(ldap_server.entry(dn))
            assert {k.lower(): sorted(v) for k, v in stored.items()} == \
                {k.lower(): sorted(v) for k, v in
                 strip_operational(attrs).items()}, dn


def test_record_fields():
    with pytest.raises(TypeError):
        ACMEAccountRecord(bogus=1)
    assert ACMEAccountRecord(id='a') != ACMEAccountRecord(id='b')
    assert 'id=' in repr(ACMEAccountRecord(id='a'))
