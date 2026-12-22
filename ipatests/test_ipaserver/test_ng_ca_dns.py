"""Shared CA records during DNS startup."""

from unittest.mock import Mock

import pytest

from ipalib import errors
from ipapython.dnsutil import DNSName
from ipaserver import dns_data_management as dns
from ipaserver.install import installutils


@pytest.fixture
def records(monkeypatch):
    api = Mock()
    api.env.domain = 'example.test'
    api.env.realm = 'EXAMPLE.TEST'
    api.Command.server_find.return_value = {'result': [
        {'cn': [name], 'enabled_role_servrole': ['CA server']}
        for name in ('one.example.test', 'two.example.test')
    ]}
    api.Command.dnszone_show.return_value = {
        'result': {'idnszoneactive': [True]}}
    monkeypatch.setattr(dns, 'CA_RECORDS_DNS_TIMEOUT', 0)
    monkeypatch.setattr(installutils, 'resolve_rrsets_nss', lambda name: (
        installutils.address_rrsets(name, ['10.0.0.1'])
        if str(name) == 'one.example.test.' else []))
    return dns.IPASystemRecords(api)


def ca_updates(cmd):
    return [call.kwargs for call in cmd.dnsrecord_mod.call_args_list
            if str(call.args[1]) == 'ipa-ca.example.test.']


def test_managed_ca_during_restart(records):
    cmd = records.api_instance.Command
    cmd.dnsrecord_show.return_value = {'result': {
        'arecord': ['10.0.0.2', '127.0.0.1'],
        'aaaarecord': ['fd00::2', 'fe80::1']}}
    _, failed = records.update_base_records()
    assert not failed
    cmd.dnsrecord_show.assert_called_once_with(
        DNSName('example.test.'), DNSName('two'))
    assert ca_updates(cmd) == [{
        'arecord': ['10.0.0.1', '10.0.0.2'], 'aaaarecord': ['fd00::2']}]


@pytest.mark.parametrize('missing', ['one', 'both', 'inactive'])
def test_keep_ca_records_on_failed_resolution(records, monkeypatch, missing):
    cmd = records.api_instance.Command
    if missing == 'both':
        monkeypatch.setattr(installutils, 'resolve_rrsets_nss', lambda name: [])
    if missing == 'inactive':
        cmd.dnszone_show.return_value['result']['idnszoneactive'] = [False]
    cmd.dnsrecord_show.side_effect = errors.NotFound(reason='missing')
    updated, failed = records.update_base_records()
    assert updated
    assert len(failed) == 1
    assert isinstance(failed[0][2], errors.DNSNotARecordError)
    cmd.dnsrecord_del.assert_not_called()
    assert not ca_updates(cmd)
    if missing == 'inactive':
        cmd.dnsrecord_show.assert_not_called()
    records.servers_data.clear()
    assert not records.update_base_records()[1]
    cmd.dnsrecord_del.assert_called_once()


def test_no_lookup_outside_local_zone(records):
    for host in ('ca.external.test.', 'ca.sub.example.test.'):
        assert not records._local_ca_addresses(DNSName(host))
    records.api_instance.Command.dnsrecord_show.assert_not_called()
