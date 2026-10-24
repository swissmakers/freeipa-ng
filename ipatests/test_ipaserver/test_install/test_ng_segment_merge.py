#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""A native CA replica waits for the domain topology segment merge before
the total init of ``o=ipaca`` (R2-T2-1).

The topology plugin of a new replica merges the two one-way domain
segments 20 s after the last directory server restart. Its delete of the
obsolete segment runs referint over every backend; while ``o=ipaca`` is
offline for its total init that delete fails and the obsolete segment can
never be removed afterwards. pkispawn kept Dogtag replicas busy past that
point; the native CA reaches the init within seconds, so it waits.
"""

import ldap
import pytest

from ipalib import errors
from ipapython.dn import DN
from ipaserver.install import cainstance
from ipaserver.install import replication

# step-order fixtures of the CA installer tests
from ipatests.test_ipaserver.test_install.test_ng_cainstance import (  # noqa: F401,E501 pylint: disable=unused-import
    FakeAPI, ng_paths, recorded_steps)

BASEDN = DN('dc=r,dc=test')
REPLICA = 'ngr1.r.test'
MASTER = 'ngr2.r.test'
TOPOLOGY = DN(('cn', 'domain'), ('cn', 'topology'), ('cn', 'ipa'),
              ('cn', 'etc'), BASEDN)
MAPPING_TREE = DN(('cn', 'mapping tree'), ('cn', 'config'))


class Entry:
    def __init__(self, **attrs):
        self.single_value = attrs


def segment(left, right, direction, status=None):
    attrs = {'cn': '{}-to-{}'.format(left, right),
             'ipaReplTopoSegmentLeftNode': left,
             'ipaReplTopoSegmentRightNode': right,
             'ipaReplTopoSegmentDirection': direction}
    if status:
        attrs['ipaReplTopoSegmentStatus'] = status
    return Entry(**attrs)


class FakeConn:
    """Answers the segment searches from a list of successive states."""

    def __init__(self, states, agreement=True):
        self.states = list(states)
        self.agreement = agreement
        self.searches = []

    def get_entries(self, base, scope, filterstr, attrs):
        self.searches.append((base, scope, filterstr, attrs))
        if base == MAPPING_TREE:
            assert scope == ldap.SCOPE_SUBTREE
            assert 'nsds5replicationagreement' in filterstr
            assert '(nsDS5ReplicaHost={})'.format(MASTER) in filterstr
            assert '(nsDS5ReplicaRoot={})'.format(BASEDN) in filterstr
            if not self.agreement:
                raise errors.NotFound(reason='no agreement')
            return [Entry(cn='meTo' + MASTER)]
        assert base == TOPOLOGY
        assert scope == ldap.SCOPE_ONELEVEL
        state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        if not state:
            raise errors.NotFound(reason='no segment')
        return state


@pytest.fixture
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(replication.time, 'time', lambda: now[0])

    def sleep(seconds):
        now[0] += seconds
    monkeypatch.setattr(replication.time, 'sleep', sleep)
    return now


def wait(conn, timeout=120):
    return replication.wait_for_segment_merge(
        conn, BASEDN, 'domain', REPLICA, MASTER, timeout=timeout)


def test_segment_filter_matches_both_orientations():
    f = replication._segment_filter(REPLICA, MASTER)
    assert f.startswith('(&(objectClass=iparepltoposegment)(|')
    for left, right in ((REPLICA, MASTER), (MASTER, REPLICA)):
        assert ('(&(ipaReplTopoSegmentLeftNode={})'
                '(ipaReplTopoSegmentRightNode={}))'.format(left, right)) in f


def test_waits_through_the_merge(clock):
    # the states of R2-T2-1: master segment only, replica segment added,
    # master segment marked obsolete, replica segment turned 'both', the
    # obsolete one deleted
    conn = FakeConn([
        [segment(MASTER, REPLICA, 'left-right')],
        [segment(MASTER, REPLICA, 'left-right'),
         segment(REPLICA, MASTER, 'left-right')],
        [segment(MASTER, REPLICA, 'left-right', 'obsolete'),
         segment(REPLICA, MASTER, 'left-right')],
        [segment(MASTER, REPLICA, 'left-right', 'obsolete'),
         segment(REPLICA, MASTER, 'both')],
        [segment(REPLICA, MASTER, 'both', 'autogen')],
    ])
    assert wait(conn) is True
    segment_searches = [s for s in conn.searches if s[0] == TOPOLOGY]
    assert len(segment_searches) == 5
    assert clock[0] == 1004.0


def test_already_merged_returns_at_once(clock):
    conn = FakeConn([[segment(MASTER, REPLICA, 'both')]])
    assert wait(conn) is True
    assert clock[0] == 1000.0


def test_no_agreement_means_nothing_to_merge(clock):
    # e.g. ipa-ca-install on a replica whose CA master is not a direct
    # domain replication partner
    conn = FakeConn([[]], agreement=False)
    assert wait(conn) is True
    assert all(s[0] == MAPPING_TREE for s in conn.searches)


def test_no_segment_yet_is_waited_for(clock):
    conn = FakeConn([[], [], [segment(REPLICA, MASTER, 'both')]])
    assert wait(conn) is True
    assert clock[0] == 1002.0


def test_a_lone_obsolete_segment_is_not_merged():
    assert not replication._segment_merged(
        [segment(MASTER, REPLICA, 'both', 'obsolete')])
    assert not replication._segment_merged(
        [segment(MASTER, REPLICA, 'left-right')])
    assert not replication._segment_merged([])
    assert replication._segment_merged(
        [segment(MASTER, REPLICA, 'BOTH', 'autogen')])


def test_timeout_warns_and_continues(clock, caplog):
    stuck = [segment(MASTER, REPLICA, 'left-right', 'obsolete'),
             segment(REPLICA, MASTER, 'both')]
    conn = FakeConn([stuck])
    assert wait(conn, timeout=30) is False
    assert 1030.0 < clock[0] <= 1032.0
    warnings = [r for r in caplog.records if r.levelname == 'WARNING']
    assert len(warnings) == 1
    message = warnings[0].getMessage()
    assert 'not merged within 30 seconds' in message
    assert '{}-to-{} (left-right, obsolete)'.format(MASTER, REPLICA) \
        in message


def test_replica_waits_before_the_ipaca_init(recorded_steps):  # noqa: F811
    _ca, steps = recorded_steps(replica=True, master_host=MASTER)
    wait_step = steps.index('_wait_for_domain_topology')
    assert steps.index('_create_backend') < wait_step
    assert wait_step < steps.index('_setup_replication')
    assert wait_step < steps.index('replica_ignore_initial_time_skew')


def test_first_master_does_not_wait(recorded_steps):  # noqa: F811
    _ca, steps = recorded_steps()
    assert '_wait_for_domain_topology' not in steps


def test_wait_step_uses_the_local_connection(ng_paths,  # noqa: F811
                                             monkeypatch):
    calls = []
    fake_api = FakeAPI()
    monkeypatch.setattr(cainstance, 'api', fake_api)
    monkeypatch.setattr(replication, 'wait_for_segment_merge',
                        lambda *args, **kw: calls.append(args))
    ca = cainstance.CAInstance(realm='R.TEST', host_name=REPLICA)
    ca.fqdn = REPLICA
    ca.master_host = MASTER
    ca._wait_for_domain_topology()
    assert calls == [(fake_api.Backend.ldap2, fake_api.env.basedn, 'domain',
                      REPLICA, MASTER)]
