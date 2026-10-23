#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ipahealthcheck.ca.kra: KRA connectivity through vaultconfig_show."""

from base import BaseTest
from unittest.mock import Mock, patch
from util import capture_results, CAInstance, KRAInstance, m_api
from ca_util import PKI

from ipahealthcheck.core import config, constants
from ipahealthcheck.ca.plugin import registry
from ipahealthcheck.ca.kra import KRAConnectivityCheck

from cryptography.hazmat.primitives.serialization import Encoding


class TestKRAConnectivity(BaseTest):
    pki = PKI()
    patches = {
        'ipaserver.install.cainstance.CAInstance':
        Mock(return_value=CAInstance()),
        'ipaserver.install.krainstance.KRAInstance':
        Mock(return_value=KRAInstance(True)),
    }

    def transport_der(self, pki=None):
        return (pki or self.pki).certs[
            'transportCert cert-pki-kra'].public_bytes(Encoding.DER)

    def run_kra(self, served=None, side_effect=None):
        registry.initialize(object(), config.Config())
        if side_effect is not None:
            m_api.Command.vaultconfig_show.side_effect = side_effect
        else:
            m_api.Command.vaultconfig_show.side_effect = None
            m_api.Command.vaultconfig_show.return_value = {
                'result': {'transport_cert': served,
                           'kra_server_server': ['server.ipa.example']}}
        with patch('ipahealthcheck.ca.plugin.CAPlugin.token_certificate',
                   Mock(side_effect=self.pki.ipa_certificate)):
            self.results = capture_results(KRAConnectivityCheck(registry))
        for result in self.results.results:
            if 'msg' in result.kw:
                result.kw['msg'].format(**result.kw)
        return self.results.results

    def test_same_transport_certificate(self):
        results = self.run_kra(served=self.transport_der())
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].source == 'ipahealthcheck.ca.kra'
        assert results[0].check == 'KRAConnectivityCheck'

    def test_other_transport_certificate(self):
        results = self.run_kra(served=self.transport_der(PKI()))
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert 'another transport certificate' in results[0].kw.get('msg')

    def test_kra_unreachable(self):
        results = self.run_kra(side_effect=RuntimeError('KRA down'))
        assert len(results) == 1
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('error') == 'KRA down'

    def test_token_unreadable(self):
        registry.initialize(object(), config.Config())
        m_api.Command.vaultconfig_show.side_effect = None
        m_api.Command.vaultconfig_show.return_value = {
            'result': {'transport_cert': self.transport_der()}}
        with patch('ipahealthcheck.ca.plugin.CAPlugin.token_certificate',
                   Mock(side_effect=RuntimeError('Failed to get'))):
            self.results = capture_results(KRAConnectivityCheck(registry))
        assert len(self.results) == 1
        assert self.results.results[0].result == constants.ERROR
        assert self.results.results[0].kw.get('nickname') == \
            'transportCert cert-pki-kra'

    def test_no_kra(self):
        with patch('ipaserver.install.krainstance.KRAInstance',
                   Mock(return_value=KRAInstance(False))):
            assert self.run_kra(served=b'') == []
