#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Contract between ipa-healthcheck and ipa-clustercheck: the JSON that
freeipa-ng servers produce (IPACRLManagerCheck kw crlgen_enabled from the
LDAP flag, the new ipahealthcheck.ca results) and the output of 4.x
Dogtag servers are aggregated by ClusterCRLManagerCheck."""

import json
import pathlib
import sys
import tempfile

from base import BaseTest
from unittest.mock import Mock, patch
from util import capture_results, CAInstance, m_api

from ipahealthcheck.core import config, constants
from ipahealthcheck.core.core import run_plugin
from ipahealthcheck.core.plugin import Result, Results
from ipahealthcheck.ca.plugin import registry as ca_registry
from ipahealthcheck.ca.crl import CRLGenerationMasterCheck
from ipahealthcheck.ipa.plugin import registry as ipa_registry
from ipahealthcheck.ipa.roles import IPACRLManagerCheck
from ipaclustercheck.ipa.plugin import ClusterRegistry
from ipaclustercheck.ipa.crlmanager import ClusterCRLManagerCheck

from ipaserver.install import cainstance

# what a FreeIPA 4.13.4 server with a Dogtag CA reports
DOGTAG_REPLICA = [
    {'source': 'ipahealthcheck.meta.core', 'check': 'MetaCheck',
     'result': 'SUCCESS', 'uuid': '0', 'when': '20261023100000Z',
     'duration': '0.1', 'kw': {'key': 'meta', 'fqdn': 'dogtag.ipa.example',
                               'fips': 'disabled', 'acme': 'disabled',
                               'ipa_version': '4.13.4',
                               'ipa_api_version': '2.258'}},
    {'source': 'ipahealthcheck.ipa.roles', 'check': 'IPACRLManagerCheck',
     'result': 'SUCCESS', 'uuid': '1', 'when': '20261023100000Z',
     'duration': '0.1', 'kw': {'key': 'crl_manager',
                               'crlgen_enabled': False}},
]


def meta(fqdn):
    return Result(None, constants.SUCCESS, source='ipahealthcheck.meta.core',
                  check='MetaCheck', key='meta', fqdn=fqdn, fips='disabled',
                  acme='enabled', ipa_version='5.0.0',
                  ipa_api_version='2.258')


def server_output(fqdn, ca, flagged):
    """JSON of an ng server, produced by the real checks"""
    results = Results()
    results.add(meta(fqdn))
    ipa_registry.initialize(object(), config.Config)
    ca_registry.initialize(object(), config.Config)
    with patch('ipaserver.install.cainstance.CAInstance',
               Mock(return_value=ca)), \
            patch('ipaserver.masters.find_crl_generation_masters',
                  Mock(return_value=flagged)), \
            patch('ipaserver.masters.find_dogtag_ca_servers',
                  Mock(return_value=['dogtag.ipa.example'])), \
            patch.object(m_api.env, 'host', fqdn):
        for plugin in (IPACRLManagerCheck(ipa_registry),
                       CRLGenerationMasterCheck(ca_registry)):
            for result in run_plugin(plugin):
                results.add(result)
    # what ipa-healthcheck --output-type json writes and clustercheck reads
    return json.loads(json.dumps(list(results.output())))


class CRLClusterRegistry(ClusterRegistry):
    def load_files(self, dir):
        self.json = dir


class Options:
    def __init__(self, data):
        self.dir = data


class TestClusterCRLManager(BaseTest):

    def cluster(self, data):
        registry = CRLClusterRegistry()
        registry.initialize(object(), config.Config, Options(data))
        self.results = capture_results(ClusterCRLManagerCheck(registry))
        assert len(self.results) == 1
        return self.results.results[0]

    def test_mixed_topology(self):
        """One ng CRL master, an ng replica, a Dogtag replica, a CA-less
           server"""
        flagged = ['ng1.ipa.example']
        data = {
            'ng1.ipa.example': server_output(
                'ng1.ipa.example', CAInstance(crlgen=True), flagged),
            'ng2.ipa.example': server_output(
                'ng2.ipa.example', CAInstance(crlgen=False), flagged),
            'caless.ipa.example': server_output(
                'caless.ipa.example', CAInstance(False), flagged),
            'dogtag.ipa.example': DOGTAG_REPLICA,
        }
        # the CA-less server reports the check without crlgen_enabled
        caless = [r for r in data['caless.ipa.example']
                  if r['check'] == 'IPACRLManagerCheck']
        assert caless and 'crlgen_enabled' not in caless[0]['kw']
        result = self.cluster(data)
        assert result.result == constants.SUCCESS
        assert result.kw.get('value') == 'ng1.ipa.example'

    def test_inconsistent_master_still_counted(self):
        """An httpd/flag mismatch is an ERROR on the server but the flag
           decides for the cluster"""
        flagged = ['ng1.ipa.example']
        error = cainstance.InconsistentCRLGenConfigException('mismatch')
        data = {
            'ng1.ipa.example': server_output(
                'ng1.ipa.example', CAInstance(crlgen=error), flagged),
            'dogtag.ipa.example': DOGTAG_REPLICA,
        }
        result = self.cluster(data)
        assert result.result == constants.SUCCESS
        assert result.kw.get('value') == 'ng1.ipa.example'

    def test_dogtag_generator(self):
        """A 4.x Dogtag server can still be the CRL generator"""
        dogtag_master = json.loads(json.dumps(DOGTAG_REPLICA))
        dogtag_master[1]['kw']['crlgen_enabled'] = True
        data = {
            'ng2.ipa.example': server_output(
                'ng2.ipa.example', CAInstance(crlgen=False), []),
            'dogtag.ipa.example': dogtag_master,
        }
        result = self.cluster(data)
        assert result.result == constants.SUCCESS
        assert result.kw.get('value') == 'dogtag.ipa.example'

    def test_two_generators(self):
        dogtag_master = json.loads(json.dumps(DOGTAG_REPLICA))
        dogtag_master[1]['kw']['crlgen_enabled'] = True
        data = {
            'ng1.ipa.example': server_output(
                'ng1.ipa.example', CAInstance(crlgen=True),
                ['ng1.ipa.example']),
            'dogtag.ipa.example': dogtag_master,
        }
        result = self.cluster(data)
        assert result.result == constants.ERROR
        assert result.kw.get('value') == \
            'ng1.ipa.example,dogtag.ipa.example'

    def test_no_generator(self):
        data = {
            'ng2.ipa.example': server_output(
                'ng2.ipa.example', CAInstance(crlgen=False), []),
            'dogtag.ipa.example': DOGTAG_REPLICA,
        }
        result = self.cluster(data)
        assert result.result == constants.ERROR
        assert result.kw.get('error') == 'No CRL Manager defined'

    def test_check_missing_from_output(self):
        """A server whose output lacks the check (excluded) is skipped"""
        data = {
            'ng1.ipa.example': server_output(
                'ng1.ipa.example', CAInstance(crlgen=True),
                ['ng1.ipa.example']),
            'other.ipa.example': [DOGTAG_REPLICA[0]],
        }
        result = self.cluster(data)
        assert result.result == constants.SUCCESS
        assert result.kw.get('value') == 'ng1.ipa.example'


class TestClusterCommand(BaseTest):
    results = Results()

    def test_clustercheck_command(self):
        """ipa-clustercheck --directory reads the JSON files of the servers
           (validate_options() used to fail before the options were set)"""
        with tempfile.TemporaryDirectory() as tmp:
            self.run_command(pathlib.Path(tmp))

    def run_command(self, tmp_path):
        from ipahealthcheck.core import core
        from ipaclustercheck.core.main import ClusterChecks
        from ipaclustercheck.core.output import output_registry
        from ipaclustercheck.ipa.plugin import registry as cluster_registry
        from test_ca_core import FakeEntryPoint, FakeEntryPoints

        logs = tmp_path / 'logs'
        logs.mkdir()
        flagged = ['ng1.ipa.example']
        for fqdn, crlgen in (('ng1.ipa.example', True),
                             ('ng2.ipa.example', False)):
            data = server_output(fqdn, CAInstance(crlgen=crlgen), flagged)
            (logs / ('%s.json' % fqdn)).write_text(json.dumps(data))
        (logs / 'broken.json').write_text('not json')

        groups = {
            'ipaclustercheck.registry': [FakeEntryPoint(
                'ipaclustercheck.ipa',
                'ipaclustercheck.ipa.plugin:registry', cluster_registry)],
            'ipaclustercheck.ipa': [FakeEntryPoint(
                'crl', 'ipaclustercheck.ipa.crlmanager')],
        }
        out = tmp_path / 'out.json'
        cluster_registry.json = None
        with patch.object(core.importlib_metadata, 'entry_points',
                          lambda: FakeEntryPoints(groups)), \
                patch.object(sys, 'argv', [
                    'ipa-clustercheck', '--directory', str(logs),
                    '--source', 'ipaclustercheck.ipa.crlmanager',
                    '--output-file', str(out)]):
            checks = ClusterChecks(['ipaclustercheck.registry'],
                                   str(tmp_path / 'missing.conf'),
                                   output_registry, 'ansible')
            assert checks.run_healthcheck() == 0
        assert {'crlmanager': 'ng1.ipa.example'} in \
            json.loads(out.read_text())
