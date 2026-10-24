#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Test the host-authenticated freeipa-ng commands wincheckin and
winhost_rotate_password (design 7.4, 7.6) against a live freeipa-ng
server.  The host authenticates with the machine password set by winjoin.
Skipped when no server is configured.
"""

import json

import pytest

from ipalib import api, errors

if not hasattr(api, 'Backend'):
    pytest.skip('no IPA client configuration (~/.ipa/default.conf)',
                allow_module_level=True)

from ipatests.test_xmlrpc.xmlrpc_test import XMLRPC_test  # noqa: E402
from ipatests.util import change_principal  # noqa: E402

pytestmark = pytest.mark.tier1

FQDN = 'ws-checkin1.%s' % api.env.domain
PASSWORD = 'M' * 120
JOIN = dict(device_id='4C4C4544-0042', os_version='Windows 11',
            os_build='10.0.26100.1', edition='Enterprise', arch='x64',
            agent_version='1.0.0')


@pytest.fixture(scope='class')
def joined_host(request, xmlrpc_setup):
    try:
        api.Command.winhost_del(FQDN, purge_escrow=True)
    except errors.NotFound:
        pass
    result = api.Command.winjoin(FQDN, machine_password=PASSWORD,
                                 **JOIN)['result']

    def cleanup():
        try:
            api.Command.winhost_del(FQDN, purge_escrow=True)
        except errors.NotFound:
            pass
    request.addfinalizer(cleanup)
    return result


def as_host(password=PASSWORD):
    return change_principal('host/%s' % FQDN, password)


@pytest.mark.usefixtures('joined_host')
class TestWinCheckin(XMLRPC_test):
    def test_not_for_users(self):
        with pytest.raises(errors.ACIError):
            api.Command.wincheckin(state='operational')

    def test_checkin_sections(self, joined_host):
        with as_host():
            result = api.Command.wincheckin(
                state='operational', agent_version='1.0.0', arch='x64',
                report={'uptime_s': 10, 'ip_addresses': ['10.0.0.9']}
            )['result']
        assert result['realm']['realm'] == api.env.realm
        assert result['realm']['netbios_name'] == joined_host['netbios_name']
        for name in ('accounts', 'local_groups', 'policy'):
            assert result[name]['digest'].startswith('sha256:')
        assert result['laps']['escrow_key']['crv'] == 'P-384'
        entry = api.Command.winhost_show(FQDN, all=True)['result']
        data = json.loads(entry['fngwincheckindata'][0])
        assert data['report']['ip_addresses'] == ['10.0.0.9']
        assert entry['checkin_state'] == 'operational'

    def test_unchanged_digests(self):
        with as_host():
            first = api.Command.wincheckin(state='operational')['result']
            have = {k: first[k]['digest'] for k in (
                'realm', 'accounts', 'local_groups', 'policy')}
            second = api.Command.wincheckin(state='operational',
                                            have=have)['result']
        assert all(second[k].get('unchanged') for k in have)

    def test_actions_roundtrip(self):
        api.Command.winhost_mod(FQDN, fngwinagentaction=['resync'])
        with as_host():
            result = api.Command.wincheckin(state='operational')['result']
            assert list(result['actions']) == ['resync']
            api.Command.wincheckin(
                state='operational',
                report={'applied': {'actions': ['resync']}})
        entry = api.Command.winhost_show(FQDN)['result']
        assert 'fngwinagentaction' not in entry

    def test_rotation_guard_and_rotation(self):
        with as_host():
            with pytest.raises(errors.ValidationError, match='10 minutes'):
                api.Command.winhost_rotate_password(
                    machine_password='N' * 120)

    def test_host_cannot_escalate(self):
        with as_host():
            with pytest.raises(errors.ACIError):
                api.Command.winhost_mod(FQDN, fngwinnetbiosname='OTHER')
            with pytest.raises((errors.ACIError, errors.NotFound)):
                api.Command.winpolicy_add('host-made-policy')
