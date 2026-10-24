#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Offline regression tests for the freeipa-ng Windows trackers.

The win* trackers were first written against in-tree results and failed
against a live server (e2e round 1, T1-F7 / T6-R1-08): the JSON-RPC client
turns the lists held by a dict into tuples, INTEGER attributes arrive as
strings and ``dn`` arrives as a string.  These tests feed the trackers
results shaped like the server's, sent through the same JSON encoding and
decoding as a live call, and check that the trackers accept them and still
reject wrong values.  No server is needed.
"""

from types import SimpleNamespace

import pytest

from ipalib.ipajson import json_decode_binary, json_encode_binary
from ipapython.dn import DN
from ipapython.version import API_VERSION
from ipatests.test_xmlrpc.tracker import (
    winconfig_plugin, winenrolltoken_plugin, winhost_plugin)
from ipatests.test_xmlrpc.tracker.winconfig_plugin import WinConfigTracker
from ipatests.test_xmlrpc.tracker.winenrolltoken_plugin import (
    WinEnrollTokenTracker)
from ipatests.test_xmlrpc.tracker.winhost_plugin import (
    WinHostTracker, windows_principals)
from ipatests.test_xmlrpc.tracker.winlocalgroupmap_plugin import (
    WinLocalGroupMapTracker)
from ipatests.test_xmlrpc.tracker.winpolicy_plugin import WinPolicyTracker

pytestmark = pytest.mark.tier0

# the trackers read api.env; offline it has no realm, so they get their own
api = SimpleNamespace(env=SimpleNamespace(
    realm='IPA.TEST', domain='ipa.test', host='master.ipa.test',
    basedn=DN('dc=ipa,dc=test'),
    container_host=DN(('cn', 'computers'), ('cn', 'accounts'))))


@pytest.fixture(autouse=True)
def offline_env(monkeypatch):
    for module in (winconfig_plugin, winenrolltoken_plugin, winhost_plugin):
        monkeypatch.setattr(module, 'api', api)


JTI = '57040c1c-4c77-4e82-9d28-0978999bdb75'
UID = '1e3564be-cf3f-11f1-96a0-26f9be263ea1'


def wire(result):
    """*result* as a live JSON-RPC client receives it."""
    return json_decode_binary(json_encode_binary(result, API_VERSION))


def fake_server(tracker, responses):
    """Answer the tracker's commands with *responses* sent over the wire."""
    def run_command(name, *args, **options):
        response = responses[name]
        if callable(response):
            response = response(*args, **options)
        return wire(response)
    tracker.run_command = run_command
    return tracker


def deleted(kind, name):
    return dict(value=[name], summary='Deleted %s "%s"' % (kind, name),
                result=dict(failed=[]))


def test_wire_format():
    """What the trackers have to cope with."""
    got = wire(dict(value=['x'], result=dict(
        dn=DN('cn=x'), cn=['x'], fngwinpolicypriority=['100'])))
    assert got['value'] == ('x',)
    assert got['result']['cn'] == ('x',)
    assert got['result']['dn'] == 'cn=x'
    assert got['result']['fngwinpolicypriority'] == ('100',)


class TestWinHostTrackerWire:
    def make(self, **overrides):
        tracker = WinHostTracker('ws-wire1')
        fqdn = tracker.fqdn
        entry = dict(
            dn=tracker.dn,
            fqdn=[fqdn],
            fngwinnetbiosname=['WS-WIRE1'],
            fngwinjoinmode=['realm'],
            krbcanonicalname=['host/%s@%s' % (fqdn, api.env.realm)],
            krbprincipalname=windows_principals(fqdn, 'WS-WIRE1'),
            fngwinmachinepwdmaxage=['7'],
            has_password=False,
            enrollment_state='pending',
        )
        entry.update(overrides)
        return fake_server(tracker, {
            'winhost_add': dict(value=fqdn, result=entry,
                                summary='Added Windows host "%s"' % fqdn),
            'winhost_show': dict(value=fqdn, result=entry, summary=None),
            'winhost_mod': dict(value=fqdn, result=entry,
                                summary='Modified Windows host "%s"' % fqdn),
            'winhost_find': dict(result=[entry], count=1, truncated=False,
                                 summary='1 Windows host matched'),
            'winhost_del': deleted('Windows host', fqdn),
        })

    def test_lifecycle(self):
        tracker = self.make()
        tracker.create()
        tracker.retrieve()
        tracker.find()
        tracker.update({'fngwinmachinepwdmaxage': 7},
                       {'fngwinmachinepwdmaxage': ['7']})
        tracker.delete()

    def test_wrong_values_are_rejected(self):
        tracker = self.make(fngwinnetbiosname=['OTHER'])
        with pytest.raises(AssertionError):
            tracker.create()
        tracker = self.make()
        tracker.create()
        with pytest.raises(AssertionError):
            # the server answers 7 as '7': an int is a different value
            tracker.update({'fngwinmachinepwdmaxage': 7})
        tracker.run_command = lambda *a, **kw: wire(
            deleted('Windows host', 'other.%s' % api.env.domain))
        with pytest.raises(AssertionError):
            tracker.delete()


class TestWinPolicyTrackerWire:
    def make(self, priority='100', revision='0'):
        tracker = WinPolicyTracker('tpol-wire', priority=100,
                                   description='d')
        entry = dict(
            dn=DN(('ipauniqueid', UID), ('cn', 'policies'),
                  ('cn', 'windows'), ('cn', 'etc'), api.env.basedn),
            cn=['tpol-wire'], ipaenabledflag=[True],
            fngwinpolicypriority=[priority], fngwinpolicyrevision=[revision],
            description=['d'], ipauniqueid=[UID], item_count=0)
        return fake_server(tracker, {
            'winpolicy_add': dict(value='tpol-wire', result=entry,
                                  summary='Added Windows policy "tpol-wire"'),
            'winpolicy_show': dict(value='tpol-wire', result=entry,
                                   summary=None),
            'winpolicy_find': dict(result=[entry], count=1, truncated=False,
                                   summary='1 Windows policy matched'),
            'winpolicy_disable': dict(
                result=True, value='tpol-wire',
                summary='Disabled Windows policy "tpol-wire"'),
            'winpolicy_enable': dict(
                result=True, value='tpol-wire',
                summary='Enabled Windows policy "tpol-wire"'),
            'winpolicy_del': deleted('Windows policy', 'tpol-wire'),
        })

    def test_lifecycle(self):
        tracker = self.make()
        tracker.create()
        tracker.retrieve()
        tracker.find()
        tracker.disable()
        tracker.enable()
        tracker.delete()

    @pytest.mark.parametrize('values', [dict(priority='10'),
                                        dict(revision='1')])
    def test_wrong_values_are_rejected(self, values):
        with pytest.raises(AssertionError):
            self.make(**values).create()


class TestWinLocalGroupMapTrackerWire:
    def make(self, cn='tmap-wire'):
        tracker = WinLocalGroupMapTracker('tmap-wire',
                                          fngwinlocalgroupsid='S-1-5-32-544')
        entry = dict(cn=[cn], ipaenabledflag=[True],
                     fngwinlocalgroupsid=['S-1-5-32-544'],
                     fngwinlocalgroupauthoritative=[True],
                     dn=DN(('ipauniqueid', UID), api.env.basedn))
        return fake_server(tracker, {
            'winlocalgroupmap_add': dict(
                value=cn, result=entry,
                summary='Added Windows local group map "%s"' % cn),
            'winlocalgroupmap_show': dict(value=cn, result=entry,
                                          summary=None),
            'winlocalgroupmap_mod': dict(value=cn, result=entry,
                                         summary=None),
            'winlocalgroupmap_find': dict(result=[entry], count=1,
                                          truncated=False, summary=None),
            'winlocalgroupmap_del': deleted('Windows local group map', cn),
        })

    def test_lifecycle(self):
        tracker = self.make()
        tracker.create()
        tracker.retrieve()
        tracker.find()
        tracker.update({'fngwinlocalgroupauthoritative': True},
                       {'fngwinlocalgroupauthoritative': [True]})
        tracker.delete()

    def test_find_and_delete_check_the_name(self):
        tracker = self.make(cn='tmap-other')
        tracker.exists = True
        tracker.attrs = dict(cn=['tmap-wire'])
        with pytest.raises(AssertionError):
            tracker.find()
        with pytest.raises(AssertionError):
            tracker.delete()


class TestWinEnrollTokenTrackerWire:
    def make(self, maxuses='1', jti=JTI):
        fqdn = 'ws-tok1.%s' % api.env.domain
        tracker = WinEnrollTokenTracker(fngwinenrolltokensubject=fqdn)
        entry = dict(
            dn=DN(('cn', jti), ('cn', 'enrolltokens'), ('cn', 'windows'),
                  ('cn', 'etc'), api.env.basedn),
            cn=[jti],
            fngwinenrolltokenmaxuses=[maxuses],
            fngwinenrolltokenusesleft=[maxuses],
            fngwinenrolltokenserver=[api.env.host],
            fngwinenrolltokensubject=[fqdn],
        )
        added = dict(entry, token='a.b.c',
                     enroll_url='https://%s/ipa/session/winjoin' %
                     api.env.host,
                     ca_sha256='0' * 64,
                     msiexec_command='msiexec /i fng-agent-x64.msi /qn '
                     'ENROLL_TOKEN_FILE=C:\\enroll.jws')
        return fake_server(tracker, {
            'winenrolltoken_add': dict(value=jti, result=added,
                                       summary=None),
            'winenrolltoken_show': dict(value=jti, result=entry,
                                        summary=None),
            'winenrolltoken_find': dict(result=[entry], count=1,
                                        truncated=False, summary=None),
            'winenrolltoken_del': deleted('Windows enrollment token', jti),
        })

    def test_lifecycle(self):
        tracker = self.make()
        tracker.create()
        # dn arrives as a string; the tracker keeps a DN
        assert isinstance(tracker.dn, DN)
        assert tracker.jti == JTI
        tracker.retrieve()
        tracker.find()
        tracker.delete()

    def test_wrong_values_are_rejected(self):
        with pytest.raises(AssertionError):
            self.make(maxuses='2').create()
        tracker = self.make()
        tracker.create()
        tracker.jti = 'b398923b-629d-4953-87aa-6475469d5885'
        with pytest.raises(AssertionError):
            tracker.find()
        with pytest.raises(AssertionError):
            tracker.delete()


class TestWinConfigTrackerWire:
    def test_update(self):
        tracker = WinConfigTracker()
        tracker.attrs = dict(fngwincheckininterval=['900'],
                             fngwinhbacenforce=[True])
        entry = dict(fngwincheckininterval=['600'],
                     fngwinhbacenforce=[False])
        fake_server(tracker, {'winconfig_mod': dict(value=None, result=entry,
                                                    summary=None)})
        tracker.update({'fngwincheckininterval': 600,
                        'fngwinhbacenforce': False},
                       {'fngwincheckininterval': ['600'],
                        'fngwinhbacenforce': [False]})
        with pytest.raises(AssertionError):
            tracker.update({'fngwincheckininterval': 600})
        with pytest.raises(AssertionError):
            tracker.update({'fngwinhbacenforce': True},
                           {'fngwinhbacenforce': [True]})
