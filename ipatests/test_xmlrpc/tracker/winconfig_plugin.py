#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

from ipalib import api
from ipapython.dn import DN
from ipatests.test_xmlrpc.tracker.base import ConfigurationTracker
from ipatests.test_xmlrpc.tracker.winbase_plugin import assert_subset

#: attributes restored after the tests (cn=windows,cn=etc defaults)
RESTORE = ('fngwinhbacenforce', 'fngwincheckininterval', 'fngwinenctypes',
           'fngwinlapsmaxage', 'fngwinlapspostrevealrotation',
           'fngwinescrowmode', 'fngwintokenmaxlifetime')


class WinConfigTracker(ConfigurationTracker):
    """Tracks the singleton cn=windows,cn=etc (winconfig-*)."""

    def __init__(self, default_version=None):
        super(WinConfigTracker, self).__init__(default_version=default_version)
        self.dn = DN(('cn', 'windows'), ('cn', 'etc'), api.env.basedn)
        self.original = None

    def make_retrieve_command(self, all=False, raw=False):
        return self.make_command('winconfig_show', all=all, raw=raw)

    def make_update_command(self, updates):
        return self.make_command('winconfig_mod', **updates)

    def check_retrieve(self, result, all=False, raw=False):
        assert_subset(self.attrs, result['result'])

    def check_update(self, result, extra_keys=()):
        assert_subset({k: v for k, v in self.attrs.items()
                       if k in extra_keys}, result['result'])

    def make_fixture(self, request):
        current = self.make_retrieve_command(all=True)()['result']
        self.original = {k: current[k] for k in RESTORE if k in current}
        self.attrs = dict(self.original)

        def restore():
            try:
                self.make_update_command(
                    {k: (v if len(v) > 1 else v[0])
                     for k, v in self.original.items()})()
            except Exception:  # pylint: disable=broad-except
                pass

        request.addfinalizer(restore)
        return self
