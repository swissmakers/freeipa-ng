#
# Copyright (C) 2019 FreeIPA Contributors see COPYING for license
#

from util import capture_results, CAInstance
from base import BaseTest
from ipahealthcheck.core import constants, config
from ipahealthcheck.ipa.plugin import registry
from ipahealthcheck.ipa.certs import IPACertmongerCA
from ipaplatform.paths import paths
from unittest.mock import Mock, patch


HELPERS = {
    'dogtag-ipa-ca-renew-agent': paths.IPA_CA_RENEW_AGENT_SUBMIT,
    'dogtag-ipa-ca-renew-agent-reuse':
        paths.IPA_CA_RENEW_AGENT_SUBMIT + ' --reuse-existing',
    'dogtag-ipa-ca-renew-agent-selfsigned':
        paths.IPA_CA_RENEW_AGENT_SUBMIT + ' --force-self-signed',
}


class TestCertmonger(BaseTest):
    patches = {
        'ipaserver.install.cainstance.CAInstance':
        Mock(return_value=CAInstance()),
    }

    @patch('ipahealthcheck.ipa.certs.IPACertmongerCA.get_helper')
    @patch('ipahealthcheck.ipa.certs.IPACertmongerCA.find_ca')
    def test_certmogner_ok(self, mock_find_ca, mock_helper):
        mock_find_ca.side_effect = lambda name: name
        mock_helper.side_effect = lambda name: HELPERS[name]
        framework = object()
        registry.initialize(framework, config.Config)
        f = IPACertmongerCA(registry)

        self.results = capture_results(f)

        assert len(self.results) == 4

        for result in self.results.results:
            assert result.result == constants.SUCCESS
            assert result.source == 'ipahealthcheck.ipa.certs'
            assert result.check == 'IPACertmongerCA'
        assert [r.kw.get('key') for r in self.results.results] == [
            'IPA',
            'dogtag-ipa-ca-renew-agent',
            'dogtag-ipa-ca-renew-agent-reuse',
            'dogtag-ipa-ca-renew-agent-selfsigned',
        ]

    @patch('ipahealthcheck.ipa.certs.IPACertmongerCA.get_helper')
    @patch('ipahealthcheck.ipa.certs.IPACertmongerCA.find_ca')
    def test_certmogner_missing(self, mock_find_ca, mock_helper):
        def find_ca(name):
            if name == 'dogtag-ipa-ca-renew-agent-reuse':
                raise RuntimeError('not found')
            return name

        mock_find_ca.side_effect = find_ca
        mock_helper.side_effect = lambda name: HELPERS[name]

        framework = object()
        registry.initialize(framework, config.Config)
        f = IPACertmongerCA(registry)

        self.results = capture_results(f)

        assert len(self.results) == 4

        for r in (0, 1, 3):
            result = self.results.results[r]
            assert result.result == constants.SUCCESS
            assert result.source == 'ipahealthcheck.ipa.certs'
            assert result.check == 'IPACertmongerCA'

        assert self.results.results[2].result == constants.ERROR
        assert self.results.results[2].kw.get('key') == \
            'dogtag-ipa-ca-renew-agent-reuse'

    @patch('ipahealthcheck.ipa.certs.IPACertmongerCA.get_helper')
    @patch('ipahealthcheck.ipa.certs.IPACertmongerCA.find_ca')
    def test_certmonger_dogtag_helper(self, mock_find_ca, mock_helper):
        """A renewal CA that still runs the Dogtag helper is reported"""
        mock_find_ca.side_effect = lambda name: name

        def helper(name):
            if name == 'dogtag-ipa-ca-renew-agent':
                return paths.DOGTAG_IPA_CA_RENEW_AGENT_SUBMIT
            return HELPERS[name]

        mock_helper.side_effect = helper

        framework = object()
        registry.initialize(framework, config.Config)
        f = IPACertmongerCA(registry)

        self.results = capture_results(f)

        assert len(self.results) == 4
        result = self.results.results[1]
        assert result.result == constants.WARNING
        assert result.kw.get('key') == 'dogtag-ipa-ca-renew-agent'
        assert result.kw.get('got') == paths.DOGTAG_IPA_CA_RENEW_AGENT_SUBMIT
        assert result.kw.get('expected') == paths.IPA_CA_RENEW_AGENT_SUBMIT

    @patch('ipaserver.install.cainstance.CAInstance')
    @patch('ipahealthcheck.ipa.certs.IPACertmongerCA.find_ca')
    def test_certmonger_caless(self, mock_find_ca, mock_cainstance):
        """A CA-less server only needs the IPA certmonger CA"""
        mock_cainstance.return_value = CAInstance(False)
        mock_find_ca.side_effect = lambda name: name

        framework = object()
        registry.initialize(framework, config.Config)
        f = IPACertmongerCA(registry)

        self.results = capture_results(f)

        assert len(self.results) == 1
        assert self.results.results[0].kw.get('key') == 'IPA'
        assert self.results.results[0].result == constants.SUCCESS
