#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ipahealthcheck.ca.acme: the ACME directory of this server."""

import json

from base import BaseTest
from unittest.mock import Mock, patch
from util import capture_results, CAInstance, m_api
from ca_util import FakeConfig, FakeTool

from ipahealthcheck.core import config, constants
from ipahealthcheck.ca.plugin import ToolResult, registry
from ipahealthcheck.ca.acme import ACMEEndpointCheck

from ipalib import errors

DIRECTORY = {
    'newNonce': 'https://ipa-ca.ipa.example/acme/new-nonce',
    'newAccount': 'https://ipa-ca.ipa.example/acme/new-account',
    'newOrder': 'https://ipa-ca.ipa.example/acme/new-order',
    'revokeCert': 'https://ipa-ca.ipa.example/acme/revoke-cert',
    'keyChange': 'https://ipa-ca.ipa.example/acme/key-change',
    'meta': {'caaIdentities': ['ipa.example']},
}


def status(enabled):
    return {('status', '--json'): {'healthy': True,
                                   'acme': {'enabled': enabled}}}


class TestACMEEndpoint(BaseTest):
    patches = {
        'ipaserver.install.cainstance.CAInstance':
        Mock(return_value=CAInstance()),
    }

    def run_acme(self, tool_results, directory=None, http_status=200,
                 side_effect=None):
        registry.initialize(object(), config.Config())
        if side_effect is None:
            body = directory if isinstance(directory, bytes) \
                else json.dumps(directory).encode('utf-8')
            fetch = Mock(return_value=(http_status, body))
        else:
            fetch = Mock(side_effect=side_effect)
        with patch('ipahealthcheck.ca.plugin.run_ipa_ca',
                   FakeTool(tool_results)), \
                patch.object(registry, 'ca_config',
                             Mock(return_value=FakeConfig())), \
                patch('ipahealthcheck.ca.acme.get_acme_directory', fetch):
            self.results = capture_results(ACMEEndpointCheck(registry))
        self.fetch = fetch
        for result in self.results.results:
            if 'msg' in result.kw:
                result.kw['msg'].format(**result.kw)
        return self.results.results

    def test_disabled(self):
        results = self.run_acme(status(False))
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].kw.get('enabled') is False
        self.fetch.assert_not_called()

    def test_enabled_valid(self):
        results = self.run_acme(status(True), DIRECTORY)
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].source == 'ipahealthcheck.ca.acme'
        assert results[0].check == 'ACMEEndpointCheck'
        assert results[0].kw.get('url') == \
            'https://%s/acme/directory' % m_api.env.host
        self.fetch.assert_called_once_with(m_api.env.host)

    def test_enabled_unavailable(self):
        results = self.run_acme(status(True), {}, http_status=503)
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('status') == 503

    def test_enabled_incomplete(self):
        directory = dict(DIRECTORY)
        del directory['newOrder']
        results = self.run_acme(status(True), directory)
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('missing') == ['newOrder']

    def test_enabled_not_json(self):
        results = self.run_acme(status(True), b'<html>')
        assert len(results) == 1
        assert results[0].result == constants.ERROR

    def test_enabled_unreachable(self):
        results = self.run_acme(status(True), side_effect=errors.NetworkError(
            uri='https://server.ipa.example/acme/directory',
            error='connection refused'))
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert 'connection refused' in results[0].kw.get('error')

    def test_state_unknown(self):
        results = self.run_acme({('status', '--json'): ToolResult(
            1, None, '', 'ipa-ca: error: LDAP down')})
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('error') == 'ipa-ca: error: LDAP down'

    def test_state_probe_error(self):
        results = self.run_acme({('status', '--json'): {
            'healthy': False, 'acme': {'error': 'no such entry'}}})
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('error') == 'no such entry'
