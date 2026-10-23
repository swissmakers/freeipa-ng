#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Status writes under multi-supplier replication (design 13.4, DATA-3).

Two throwaway 389-ds suppliers replicate ``o=ipaca``. Replication is
paused, both servers change the same record (as two CA servers do within
the replication delay), replication is resumed and both servers must hold
one and the same value. ``certStatus``, ``requestState`` and ``crlNumber``
are not SINGLE-VALUE in the Dogtag schema: a compare-and-swap (MOD_DELETE
old + MOD_ADD new) alone leaves both new values on every server, and each
server reads a different one.

The instances run inside the test container only (``ldapserver.py``);
the replication agreements use TCP ports on localhost.
"""

import datetime
import socket

import ldap
import pytest

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca.storage.acme import ACMEOrderRecord, ACMERepository
from ipaserver.ca.storage.base import RawEntry
from ipaserver.ca.storage.certs import CertRecord, CertificateRepository
from ipaserver.ca.storage.crl import CRLRepository
from ipaserver.ca.storage.requests import (
    ExtData, RequestRecord, RequestRepository)
from ipatests.test_ipaserver.test_ca.ldapserver import (
    LDAPServer, make_leaf_certificate, unavailable_reason)

pytestmark = pytest.mark.ldapserver

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 10, 23, 13, 0, 0, tzinfo=UTC)
SUFFIX = str(constants.IPACA_SUFFIX)


def _free_ports(count):
    sockets = []
    try:
        for _i in range(count):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(('127.0.0.1', 0))
            sockets.append(sock)
        return [sock.getsockname()[1] for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


class _Pair:
    """Two replicating suppliers and their repositories' pools."""

    def __init__(self, servers, dirsrvs, manager, agreements):
        self.servers = servers
        self.dirsrvs = dirsrvs
        self.manager = manager
        self._agreements = agreements
        self.pools = [server.make_pool() for server in servers]

    def close(self):
        for pool in self.pools:
            pool.close()
        for dirsrv in self.dirsrvs:
            dirsrv.close()

    def _all_agreements(self):
        return [agmt for dirsrv in self.dirsrvs
                for agmt in self._agreements(dirsrv).list()]

    def sync(self):
        """Wait until each server has every change of the other."""
        first, second = self.dirsrvs
        for _round in range(2):
            self.manager.wait_for_replication(first, second)
            self.manager.wait_for_replication(second, first)

    def pause(self):
        self.sync()
        for agmt in self._all_agreements():
            agmt.pause()

    def resume(self):
        for agmt in self._all_agreements():
            agmt.resume()
        self.sync()

    def values(self, dn, attr):
        """``[sorted values on server 0, ... on server 1]``."""
        result = []
        for server in self.servers:
            entry = server.entry(dn, [attr]) or {}
            result.append(sorted(entry.get(attr, [])))
        return result

    def entries(self, dn):
        return [server.entry(dn) for server in self.servers]


@pytest.fixture(scope='module')
def pair():
    reason = unavailable_reason()
    if reason:
        pytest.skip(reason)
    # python3-lib389 ships with 389-ds-base
    replica = pytest.importorskip('lib389.replica')
    agreement = pytest.importorskip('lib389.agreement')
    from lib389 import DirSrv
    servers = [LDAPServer(name='repl%s' % suffix, port=port)
               for suffix, port in zip('ab', _free_ports(2))]
    dirsrvs = []
    result = None
    try:
        for server in servers:
            server.start()
            dirsrv = DirSrv(verbose=False)
            dirsrv.local_simple_allocate(
                serverid=server.instance,
                ldapuri='ldap://localhost:%d' % server.port,
                password=server.root_password)
            dirsrv.open()
            dirsrvs.append(dirsrv)
        manager = replica.ReplicationManager(SUFFIX)
        manager.create_first_supplier(dirsrvs[0])
        manager.join_supplier(dirsrvs[0], dirsrvs[1])
        result = _Pair(servers, dirsrvs, manager, agreement.Agreements)
        yield result
    finally:
        if result is not None:
            result.close()
        else:
            for dirsrv in dirsrvs:
                dirsrv.close()
        for server in servers:
            server.destroy()


def _certs(pair, config):
    return [CertificateRepository(pool, config) for pool in pair.pools]


def _add_cert(pair, config, ca_keypair, serial):
    certs = _certs(pair, config)
    der = make_leaf_certificate(ca_keypair, serial=serial)
    record = certs[0].add(der, 'ipara', serial, 'caIPAserviceCert')
    return certs, record


def _assert_one_value(pair, dn, attr):
    values = pair.values(dn, attr)
    assert len(values[0]) == 1, values
    assert values[0] == values[1], values
    return values[0][0].decode('utf-8')


def test_certificate_status_converges(pair, ca_config, ca_keypair):
    """PROBE-R1: the status job on one server, a revocation on the
    other."""
    certs, record = _add_cert(pair, ca_config, ca_keypair, 0x7fff0001)
    pair.pause()
    certs[0].set_status(record.serial, constants.CERT_STATUS_EXPIRED,
                        expected=constants.CERT_STATUS_VALID)
    certs[1].mark_revoked(record.serial, codec.RevocationInfo(NOW, 1),
                          'ipara', NOW)
    pair.resume()
    status = _assert_one_value(pair, record.dn, 'certStatus')
    # one of the two writes wins on both servers, like Dogtag's REPLACE
    assert status in (constants.CERT_STATUS_EXPIRED,
                      constants.CERT_STATUS_REVOKED)
    assert [c.get(record.serial).status for c in certs] == [status] * 2


def test_request_state_converges(pair, ca_config):
    """PROBE-R3: approval on one server, rejection on the other."""
    requests = [RequestRepository(pool, ca_config) for pool in pair.pools]
    record = requests[0].create('enrollment', 'pending', ExtData(
        {'requestType': 'enrollment', 'profileId': 'caIPAserviceCert'}))
    pair.pause()
    for repo, state in zip(requests, ('complete', 'rejected')):
        stored = repo.get(record.request_id)
        stored.request_state = state
        repo.update(stored, expected_state='pending')
    pair.resume()
    state = _assert_one_value(pair, record.dn, 'requestState')
    assert state in ('complete', 'rejected')
    assert [r.get(record.request_id).request_state
            for r in requests] == [state] * 2


def test_crl_number_converges(pair, ca_config):
    crls = [CRLRepository(pool, ca_config) for pool in pair.pools]
    issuing_point = 'ReplTestCRL'
    crls[0].create(issuing_point)
    pair.pause()
    for repo, number in zip(crls, (1, 2)):
        repo.store(issuing_point, b'\x30\x03\x02\x01' + bytes([number]),
                   number, 0, NOW, None, expected_number=0)
    pair.resume()
    dn = crls[0]._dn(issuing_point)
    number = _assert_one_value(pair, dn, 'crlNumber')
    assert codec.bigint_from_db(number) in (1, 2)
    assert crls[0].get(issuing_point).crl_number == \
        crls[1].get(issuing_point).crl_number


def test_conflict_is_read_alike_and_repaired(pair, ca_config, ca_keypair):
    """Values left by a swap without the replace (ng before DATA-3, or
    any writer that swaps by value) are read alike on both servers and
    repaired by the first read through the repository."""
    certs, record = _add_cert(pair, ca_config, ca_keypair, 0x7fff0002)
    requests = [RequestRepository(pool, ca_config) for pool in pair.pools]
    request = requests[0].create('enrollment', 'pending', ExtData(
        {'requestType': 'enrollment'}))
    pair.pause()
    for server, status, state in zip(pair.servers, ('EXPIRED', 'REVOKED'),
                                     ('complete', 'rejected')):
        with server.admin() as conn:
            conn.modify_s(str(record.dn), [
                (ldap.MOD_DELETE, 'certStatus', [b'VALID']),
                (ldap.MOD_ADD, 'certStatus', [status.encode()])])
            conn.modify_s(str(request.dn), [
                (ldap.MOD_DELETE, 'requestState', [b'pending']),
                (ldap.MOD_ADD, 'requestState', [state.encode()])])
    pair.resume()
    # the conflict that a swap alone leaves behind
    assert pair.values(record.dn, 'certStatus') == \
        [[b'EXPIRED', b'REVOKED']] * 2
    assert pair.values(request.dn, 'requestState') == \
        [[b'complete', b'rejected']] * 2
    # the healthcheck primitive finds the conflict
    assert [dn for dn, _values in certs[0].find_multi_valued(
        'certStatus')] == [record.dn]
    assert [dn for dn, _values in requests[1].find_multi_valued(
        'requestState')] == [request.dn]
    for entry in pair.entries(record.dn):
        from_entry = CertRecord.from_entry(RawEntry(record.dn, entry), UTC)
        assert from_entry.status == constants.CERT_STATUS_REVOKED
    for entry in pair.entries(request.dn):
        from_entry = RequestRecord.from_entry(RawEntry(request.dn, entry), UTC)
        assert from_entry.request_state == 'complete'
    # the first read on one server repairs the record for both
    assert certs[1].get(record.serial).status == \
        constants.CERT_STATUS_REVOKED
    assert requests[1].get(request.request_id).request_state == 'complete'
    pair.sync()
    assert pair.values(record.dn, 'certStatus') == [[b'REVOKED']] * 2
    assert pair.values(request.dn, 'requestState') == [[b'complete']] * 2
    assert certs[0].find_multi_valued('certStatus') == []


def test_acme_status_is_single_valued(pair, ca_config):
    """``acmeStatus`` is SINGLE-VALUE: 389-ds keeps one value after
    concurrent swaps on two servers, so the ACME swap needs no replace
    (but both servers won their swap: no cross-server exclusion)."""
    acme = [ACMERepository(pool, ca_config) for pool in pair.pools]
    order = ACMEOrderRecord(
        id='replorder1', account_id='replaccount1', created=NOW,
        expires=NOW + datetime.timedelta(days=1), status='ready',
        identifiers=[('dns', 'www.ipa.test')],
        authorization_ids=['replauthz1'])
    acme[0].add_order(order)
    pair.pause()
    for repo, status in zip(acme, ('processing', 'invalid')):
        repo.update_order(ACMEOrderRecord(
            id=order.id, account_id=order.account_id, created=NOW,
            expires=order.expires, status=status,
            identifiers=order.identifiers,
            authorization_ids=order.authorization_ids),
            expected_status='ready')
    pair.resume()
    dn = acme[0]._order_dn(order.id)
    status = _assert_one_value(pair, dn, 'acmeStatus')
    assert status in ('processing', 'invalid')
