#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

from ipapython.dn import DN
from ipatests.test_xmlrpc.tracker.base import Tracker, EnableTracker
from ipatests.test_xmlrpc.tracker.winbase_plugin import (
    assert_subset, attr_values)
from ipatests.util import assert_deepequal


class WinPolicyTracker(Tracker, EnableTracker):
    """Tracks a Windows policy (winpolicy-*)."""

    def __init__(self, name, priority=None, default_version=None, **kw):
        super(WinPolicyTracker, self).__init__(default_version=default_version)
        self.cn = name
        self.priority = priority
        self.add_options = dict(kw)
        if priority is not None:
            self.add_options['fngwinpolicypriority'] = priority
        self.dn = DN(('cn', name))  # real DN is ipauniqueid based

    @property
    def name(self):
        return self.cn

    def make_create_command(self):
        return self.make_command('winpolicy_add', self.cn, **self.add_options)

    def make_delete_command(self):
        return self.make_command('winpolicy_del', self.cn)

    def make_retrieve_command(self, all=False, raw=False, **options):
        return self.make_command('winpolicy_show', self.cn, all=all,
                                 raw=raw, **options)

    def make_find_command(self, *args, **kwargs):
        return self.make_command('winpolicy_find', *args, **kwargs)

    def make_update_command(self, updates):
        return self.make_command('winpolicy_mod', self.cn, **updates)

    def make_enable_command(self):
        return self.make_command('winpolicy_enable', self.cn)

    def make_disable_command(self):
        return self.make_command('winpolicy_disable', self.cn)

    def track_create(self):
        self.attrs = dict(
            cn=[self.cn],
            ipaenabledflag=[True],
            # INTEGER syntax: returned as strings, like every IPA object
            fngwinpolicypriority=[str(self.priority
                                      if self.priority is not None
                                      else 1000)],
            fngwinpolicyrevision=['0'],
            item_count=0,
        )
        for key, value in self.add_options.items():
            if key != 'fngwinpolicypriority':
                self.attrs[key] = [value]
        self.exists = True

    def check_create(self, result):
        assert result['value'] == self.cn
        assert result['summary'] == 'Added Windows policy "%s"' % self.cn
        assert_subset(self.attrs, result['result'])
        assert 'fngwinpolicyunrestricted' not in result['result']

    def check_delete(self, result):
        assert_deepequal(dict(
            value=[self.cn],
            summary='Deleted Windows policy "%s"' % self.cn,
            result=dict(failed=[]),
        ), result)

    def check_retrieve(self, result, all=False, raw=False):
        assert_subset(self.attrs, result['result'])
        assert 'fngwinpolicybundle' not in result['result']

    def check_find(self, result, all=False, raw=False):
        assert attr_values(result['result'], 'cn').count([self.cn]) == 1

    def check_update(self, result, extra_keys=()):
        assert result['value'] == self.cn
        assert_subset({k: v for k, v in self.attrs.items()
                       if k in extra_keys}, result['result'])

    def check_enable(self, result):
        assert result == dict(result=True, value=self.cn,
                              summary='Enabled Windows policy "%s"' %
                              self.cn)

    def check_disable(self, result):
        assert result == dict(result=True, value=self.cn,
                              summary='Disabled Windows policy "%s"' %
                              self.cn)
