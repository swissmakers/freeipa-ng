#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Kept check names with native semantics (D-INT-17): IPACRLManagerCheck
on the LDAP flag, meta.services:pki_tomcatd on the CA role unit."""

from base import BaseTest
from unittest.mock import Mock, patch
from util import capture_results, CAInstance, m_api

from ipahealthcheck.core import config, constants
from ipahealthcheck.core.output import Prometheus
from ipahealthcheck.ipa.plugin import registry
from ipahealthcheck.ipa.roles import IPACRLManagerCheck
from ipahealthcheck.meta.plugin import registry as meta_registry
from ipahealthcheck.meta import services as meta_services
from ipahealthcheck.meta.services import pki_tomcatd

from ipalib import errors
from ipaserver.install import cainstance
from ipaserver.masters import SERVICE_LIST


def test_crl_manager_requires_ldap():
    """The flag lives in LDAP (cn=masters)"""
    assert IPACRLManagerCheck.requires == ('dirsrv',)


def test_ca_role_maps_to_ipa_ca():
    """The CA and KRA roles are the native CA service (D-INT-1)"""
    assert SERVICE_LIST['CA'].systemd_name == 'ipa-ca'
    assert SERVICE_LIST['KRA'].systemd_name == 'ipa-ca'


class TestCRLManagerNative(BaseTest):

    def run_check(self, ca):
        framework = object()
        registry.initialize(framework, config.Config)
        with patch('ipaserver.install.cainstance.CAInstance',
                   Mock(return_value=ca)):
            self.results = capture_results(IPACRLManagerCheck(registry))
        return self.results.results

    @patch('ipaserver.masters.find_crl_generation_masters')
    def test_inconsistent_flagged(self, mock_flagged):
        """The httpd configuration disagrees with the flag of this host"""
        mock_flagged.return_value = [m_api.env.host]
        error = cainstance.InconsistentCRLGenConfigException(
            'Configuration is inconsistent')
        results = self.run_check(CAInstance(crlgen=error))
        assert len(results) == 1
        result = results[0]
        assert result.result == constants.ERROR
        assert result.kw.get('key') == 'crl_manager'
        # ipa-clustercheck still counts this host as CRL manager
        assert result.kw.get('crlgen_enabled') is True
        assert result.kw.get('error') == 'Configuration is inconsistent'
        result.kw.get('msg').format(**result.kw)

    @patch('ipaserver.masters.find_crl_generation_masters')
    def test_inconsistent_not_flagged(self, mock_flagged):
        mock_flagged.return_value = ['other.ipa.example']
        error = cainstance.InconsistentCRLGenConfigException('inconsistent')
        results = self.run_check(CAInstance(crlgen=error))
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('crlgen_enabled') is False

    @patch('ipaserver.masters.find_crl_generation_masters')
    def test_inconsistent_ldap_error(self, mock_flagged):
        mock_flagged.side_effect = errors.NetworkError(uri='ldapi://',
                                                       error='down')
        error = cainstance.InconsistentCRLGenConfigException('inconsistent')
        results = self.run_check(CAInstance(crlgen=error))
        assert results[0].result == constants.ERROR
        assert results[0].kw.get('crlgen_enabled') is None


class mock_conn:
    """cn=CA,cn=<host>,cn=masters exists with cn=CA"""
    def isconnected(self):
        return True

    def get_entry(self, dn, attrs_list=None):
        entry = Mock()
        entry.single_value = {'cn': dn[0].value}
        return entry


class TestCAServiceName(BaseTest):

    def test_pki_tomcatd_check_resolves_ipa_ca(self):
        """The check keeps its name (Prometheus label) and checks ipa-ca"""
        meta_registry.initialize(object(), config.Config)
        f = pki_tomcatd(meta_registry)
        service = Mock()
        service.is_running.return_value = True
        with patch.object(m_api.Backend, 'ldap2', mock_conn()), \
                patch.object(meta_services.services, 'knownservices',
                             {'ipa-ca': service}):
            self.results = capture_results(f)
        assert f.service_name == 'ipa-ca'
        assert len(self.results) == 1
        result = self.results.results[0]
        assert result.result == constants.SUCCESS
        assert result.source == 'ipahealthcheck.meta.services'
        assert result.check == 'pki_tomcatd'

        options = config.Config()
        options.merge({'all': True, 'failures_only': False,
                       'severity': None, 'output_file': None,
                       'metric_prefix': 'ipa'})
        prom = Prometheus(options).generate(list(self.results.output()))
        assert 'ipa_service_state{service="pki_tomcatd"} 1.0' in prom
