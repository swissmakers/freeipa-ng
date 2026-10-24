#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

from ipalib import api
from ipapython.dn import DN
from ipatests.test_xmlrpc.tracker.base import Tracker
from ipatests.test_xmlrpc.tracker.winbase_plugin import (
    assert_subset, ci_values)
from ipatests.util import assert_deepequal

SPN_FQDN = ('host', 'RestrictedKrbHost', 'TERMSRV', 'cifs', 'HTTP', 'WSMAN')
SPN_SHORT = ('host', 'RestrictedKrbHost', 'TERMSRV', 'cifs', 'WSMAN')


def windows_principals(fqdn, netbios):
    realm = api.env.realm
    short = netbios.lower()
    return (['%s/%s@%s' % (s, fqdn, realm) for s in SPN_FQDN] +
            ['%s/%s@%s' % (s, short, realm) for s in SPN_SHORT])


class WinHostTracker(Tracker):
    """Tracks a Windows host (winhost-*)."""

    def __init__(self, name, netbios=None, default_version=None,
                 **add_options):
        super(WinHostTracker, self).__init__(default_version=default_version)
        self.fqdn = '%s.%s' % (name, api.env.domain)
        self.netbios = (netbios or name).upper()
        self.dn = DN(('fqdn', self.fqdn), api.env.container_host,
                     api.env.basedn)
        self.add_options = dict(add_options)
        self.add_options.setdefault('force', True)
        if netbios:
            self.add_options['fngwinnetbiosname'] = netbios
        self.description = None

    @property
    def name(self):
        return self.fqdn

    def make_create_command(self):
        return self.make_command('winhost_add', self.fqdn,
                                 **self.add_options)

    def make_delete_command(self, **options):
        return self.make_command('winhost_del', self.fqdn, **options)

    def make_retrieve_command(self, all=False, raw=False, **options):
        return self.make_command('winhost_show', self.fqdn, all=all,
                                 raw=raw, **options)

    def make_find_command(self, *args, **kwargs):
        return self.make_command('winhost_find', *args, **kwargs)

    def make_update_command(self, updates):
        return self.make_command('winhost_mod', self.fqdn, **updates)

    def track_create(self):
        self.attrs = dict(
            dn=self.dn,
            fqdn=[self.fqdn],
            fngwinnetbiosname=[self.netbios],
            fngwinjoinmode=['realm'],
            krbcanonicalname=['host/%s@%s' % (self.fqdn, api.env.realm)],
        )
        self.exists = True

    def check_create(self, result):
        assert result['value'] == self.fqdn
        assert result['summary'] == 'Added Windows host "%s"' % self.fqdn
        entry = result['result']
        assert_subset(self.attrs, entry)
        assert ci_values(entry['krbprincipalname']) == ci_values(
            windows_principals(self.fqdn, self.netbios))
        self.check_no_secrets(entry)
        if self.add_options.get('random'):
            assert entry['randompassword']
            assert entry['has_password'] is True
            assert entry['enrollment_state'] == 'pending'

    def check_delete(self, result):
        assert_deepequal(dict(
            value=[self.fqdn],
            summary='Deleted Windows host "%s"' % self.fqdn,
            result=dict(failed=[]),
        ), result)

    def check_retrieve(self, result, all=False, raw=False):
        assert result['value'] == self.fqdn
        assert_subset(self.attrs, result['result'])
        self.check_no_secrets(result['result'])

    def check_find(self, result, all=False, raw=False):
        found = [e for e in result['result']
                 if list(e['fqdn']) == [self.fqdn]]
        assert len(found) == 1
        assert_subset({k: v for k, v in self.attrs.items()
                       if k in ('fqdn', 'fngwinnetbiosname')}, found[0])
        self.check_no_secrets(found[0])

    def check_update(self, result, extra_keys=()):
        assert result['value'] == self.fqdn
        assert_subset({k: v for k, v in self.attrs.items()
                       if k in extra_keys and k != 'krbprincipalname'},
                      result['result'])

    @staticmethod
    def check_no_secrets(entry):
        for attr in ('fngwinlapsblob', 'fngwinbitlockerblob',
                     'fngwinkeyprivate', 'userpassword', 'krbprincipalkey'):
            assert attr not in entry
