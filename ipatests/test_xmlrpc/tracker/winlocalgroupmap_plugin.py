#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

from ipapython.dn import DN
from ipatests.test_xmlrpc.tracker.base import Tracker, EnableTracker
from ipatests.test_xmlrpc.tracker.winbase_plugin import (
    assert_subset, attr_values)
from ipatests.util import assert_deepequal


class WinLocalGroupMapTracker(Tracker, EnableTracker):
    """Tracks a Windows local group map (winlocalgroupmap-*)."""

    def __init__(self, name, default_version=None, **add_options):
        super(WinLocalGroupMapTracker, self).__init__(
            default_version=default_version)
        self.cn = name
        self.add_options = add_options
        self.dn = DN(('cn', name))  # real DN is ipauniqueid based

    @property
    def name(self):
        return self.cn

    def make_create_command(self):
        return self.make_command('winlocalgroupmap_add', self.cn,
                                 **self.add_options)

    def make_delete_command(self):
        return self.make_command('winlocalgroupmap_del', self.cn)

    def make_retrieve_command(self, all=False, raw=False):
        return self.make_command('winlocalgroupmap_show', self.cn, all=all,
                                 raw=raw)

    def make_find_command(self, *args, **kwargs):
        return self.make_command('winlocalgroupmap_find', *args, **kwargs)

    def make_update_command(self, updates):
        return self.make_command('winlocalgroupmap_mod', self.cn, **updates)

    def make_enable_command(self):
        return self.make_command('winlocalgroupmap_enable', self.cn)

    def make_disable_command(self):
        return self.make_command('winlocalgroupmap_disable', self.cn)

    def track_create(self):
        self.attrs = dict(cn=[self.cn], ipaenabledflag=[True])
        for key, value in self.add_options.items():
            self.attrs[key] = [value]
        self.exists = True

    def check_create(self, result):
        assert result['summary'] == \
            'Added Windows local group map "%s"' % self.cn
        assert_subset(self.attrs, result['result'])

    def check_delete(self, result):
        assert_deepequal(dict(
            value=[self.cn],
            summary='Deleted Windows local group map "%s"' % self.cn,
            result=dict(failed=[]),
        ), result)

    def check_retrieve(self, result, all=False, raw=False):
        assert_subset(self.attrs, result['result'])

    def check_find(self, result, all=False, raw=False):
        assert attr_values(result['result'], 'cn').count([self.cn]) == 1

    def check_update(self, result, extra_keys=()):
        assert_subset({k: v for k, v in self.attrs.items()
                       if k in extra_keys}, result['result'])

    def check_enable(self, result):
        assert result['result'] is True

    def check_disable(self, result):
        assert result['result'] is True
