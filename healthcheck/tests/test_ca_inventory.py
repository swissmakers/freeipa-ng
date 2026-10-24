#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Name inventory: monitoring, [excludes] and Prometheus labels depend on
source and check names (integration plan D-INT-17, HAT 1.5). Every check
of freeipa-healthcheck 0.19 except DogtagCertsConfigCheck is still
registered under its name, the new checks of the native CA and of the
Windows integration are registered, and the packaging lists them."""

import ast
import importlib
import os
import re

import pytest

TOP = os.path.join(os.path.dirname(__file__), os.pardir)

# freeipa-healthcheck 0.19 (upstream 4580854): source -> checks
INVENTORY_0_19 = {
    'ipahealthcheck.dogtag.ca': [
        'DogtagCertsConfigCheck', 'DogtagCertsConnectivityCheck'],
    'ipahealthcheck.ds.backends': ['BackendsCheck'],
    'ipahealthcheck.ds.config': ['ConfigCheck'],
    'ipahealthcheck.ds.disk_space': ['DiskSpaceCheck'],
    'ipahealthcheck.ds.dse': ['DSECheck'],
    'ipahealthcheck.ds.ds_plugins': ['RIPluginCheck'],
    'ipahealthcheck.ds.encryption': ['EncryptionCheck'],
    'ipahealthcheck.ds.fs_checks': ['FSCheck'],
    'ipahealthcheck.ds.nss_ssl': ['NssCheck'],
    'ipahealthcheck.ds.replication': [
        'ReplicationCheck', 'ReplicationChangelogCheck'],
    'ipahealthcheck.ds.ruv': ['RUVCheck', 'KnownRUVCheck'],
    'ipahealthcheck.ipa.certs': [
        'IPACertmongerExpirationCheck', 'IPACertfileExpirationCheck',
        'IPAUserProvidedExpirationCheck', 'IPACertTracking',
        'IPACertDNSSAN', 'IPACertNSSTrust', 'IPACertMatchCheck',
        'IPADogtagCertsMatchCheck', 'IPANSSChainValidation',
        'IPAOpenSSLChainValidation', 'IPARAAgent', 'IPAKRAAgent',
        'IPACertRevocation', 'IPACertmongerCA', 'IPACAChainExpirationCheck',
        'CertmongerStuckCheck', 'CertmongerFIPSTokensCheck'],
    'ipahealthcheck.ipa.config': [
        'IPAkrbLastSuccessfulAuth', 'SSSDAllowedUids389Check'],
    'ipahealthcheck.ipa.dna': ['IPADNARangeCheck'],
    'ipahealthcheck.ipa.files': [
        'IPAFileNSSDBCheck', 'IPAFileCheck', 'TomcatFileCheck'],
    'ipahealthcheck.ipa.host': [
        'IPAHostKeytab', 'DSKeytab', 'HTTPKeytab', 'DNSKeytab',
        'ODS_EXPORTERKeytab', 'DNS_keysyncKeytab'],
    'ipahealthcheck.ipa.idns': ['IPADNSSystemRecordsCheck'],
    'ipahealthcheck.ipa.kdc': ['KDCWorkersCheck'],
    'ipahealthcheck.ipa.meta': ['IPAMetaCheck'],
    'ipahealthcheck.ipa.nss': ['IPAGroupMemberCheck'],
    'ipahealthcheck.ipa.proxy': ['IPAProxySecretCheck'],
    'ipahealthcheck.ipa.roles': [
        'IPACRLManagerCheck', 'IPARenewalMasterCheck',
        'IPARenewalMasterHasKRACheck'],
    'ipahealthcheck.ipa.topology': ['IPATopologyDomainCheck'],
    'ipahealthcheck.ipa.trust': [
        'IPATrustAgentCheck', 'IPATrustDomainsCheck', 'IPADomainCheck',
        'IPATrustCatalogCheck', 'IPAsidgenpluginCheck',
        'IPATrustAgentMemberCheck', 'IPATrustControllerPrincipalCheck',
        'IPATrustControllerServiceCheck', 'IPATrustControllerConfCheck',
        'IPATrustControllerGroupSIDCheck',
        'IPATrustControllerAdminSIDCheck', 'IPATrustPackageCheck',
        'IPAauthzdatapacCheck'],
    'ipahealthcheck.meta.core': ['MetaCheck'],
    'ipahealthcheck.meta.services': [
        'certmonger', 'dirsrv', 'gssproxy', 'httpd', 'ipa_custodia',
        'ipa_otpd', 'kadmin', 'krb5kdc', 'named', 'ods_enforcerd',
        'ipa_dnskeysyncd', 'pki_tomcatd', 'sssd', 'chronyd', 'smb',
        'winbind'],
    'ipahealthcheck.system.filesystemspace': ['FileSystemSpaceCheck'],
    'ipaclustercheck.ipa.crlmanager': ['ClusterCRLManagerCheck'],
    'ipaclustercheck.ipa.ruv': ['ClusterRUVCheck'],
}

#: the only check removed by freeipa-ng (a no-op on PKI >= 11.5)
REMOVED = {('ipahealthcheck.dogtag.ca', 'DogtagCertsConfigCheck')}

#: new checks (integration plan 3.11)
NEW_CHECKS = {
    'ipahealthcheck.ca.native': [
        'CAServiceStatusCheck', 'CASystemCertCheck', 'CAConfigCheck',
        'NGCAMarkerCheck', 'TimezoneCheck', 'AuditLogSigningCheck',
        'HSMTokenCheck'],
    'ipahealthcheck.ca.crl': [
        'CRLGenerationMasterCheck', 'CRLForeignWriterCheck',
        'CRLFreshnessCheck', 'CRLConsistencyCheck'],
    'ipahealthcheck.ca.lwca': ['LWCAKeysPresentCheck'],
    'ipahealthcheck.ca.kra': ['KRAConnectivityCheck'],
    'ipahealthcheck.ca.acme': ['ACMEEndpointCheck'],
    'ipahealthcheck.ca.ocsp': ['OCSPResponderCheck'],
    'ipahealthcheck.ipa.windows': [
        'WindowsConfigCheck', 'WindowsHBACServicesCheck',
        'WindowsCapabilityMarkerCheck', 'WindowsAutobindCheck',
        'WindowsKeysCheck', 'WindowsDenyACICheck', 'WindowsCheckinCheck',
        'WindowsMachinePasswordCheck', 'WindowsKDCCapabilityCheck',
        'WindowsRealmEnctypeCheck'],
}

#: registry entry point -> module of the registry object
REGISTRIES = {
    'ipahealthcheck.ca': 'ipahealthcheck.ca.plugin:registry',
    'ipahealthcheck.dogtag': 'ipahealthcheck.dogtag.plugin:registry',
    'ipahealthcheck.ipa': 'ipahealthcheck.ipa.plugin:registry',
    'ipahealthcheck.meta': 'ipahealthcheck.meta.plugin:registry',
    'ipahealthcheck.ds': 'ipahealthcheck.ds.plugin:registry',
    'ipahealthcheck.system': 'ipahealthcheck.system.plugin:registry',
}


def registered(source):
    """The names of the checks a source module registers"""
    module = importlib.import_module(source)
    registry = module.registry
    return {cls.__name__ for cls in registry.plugins
            if cls.__module__ == source}


def setup_entry_points():
    """entry_points of healthcheck/setup.py (without running it)"""
    with open(os.path.join(TOP, 'setup.py')) as f:
        tree = ast.parse(f.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and \
                getattr(node.func, 'id', None) == 'setup':
            for keyword in node.keywords:
                if keyword.arg == 'entry_points':
                    return ast.literal_eval(keyword.value)
    raise AssertionError('no entry_points in setup.py')


def group_modules(entry_points, group):
    return {value.split('=', 1)[1].strip()
            for value in entry_points.get(group, [])}


@pytest.mark.parametrize('source', sorted(INVENTORY_0_19))
def test_0_19_checks_registered(source):
    expected = {name for name in INVENTORY_0_19[source]
                if (source, name) not in REMOVED}
    missing = expected - registered(source)
    assert not missing, 'checks of 0.19 missing from %s: %s' % (
        source, sorted(missing))


def test_removed_check():
    assert 'DogtagCertsConfigCheck' not in registered(
        'ipahealthcheck.dogtag.ca')


@pytest.mark.parametrize('source', sorted(NEW_CHECKS))
def test_new_checks_registered(source):
    assert registered(source) == set(NEW_CHECKS[source])


def test_ca_registry_protocol():
    """The ca registry takes part in the ca_configured protocol"""
    from ipahealthcheck.ca.plugin import registry
    assert hasattr(registry, 'ca_configured')


def test_entry_points():
    """setup.py registers every registry and every check module"""
    entry_points = setup_entry_points()
    registries = {value.split('=', 1)[0].strip(): value.split('=', 1)[1]
                  .strip()
                  for value in entry_points['ipahealthcheck.registry']}
    assert registries == REGISTRIES
    clusters = group_modules(entry_points, 'ipaclustercheck.ipa')
    for source in list(INVENTORY_0_19) + list(NEW_CHECKS):
        if source.startswith('ipaclustercheck.'):
            assert source in clusters, source
            continue
        group = source.rsplit('.', 1)[0]
        assert source in group_modules(entry_points, group), source


def test_packages():
    """setup.py ships the new ipahealthcheck.ca package"""
    with open(os.path.join(TOP, 'setup.py')) as f:
        text = f.read()
    assert "'ipahealthcheck.ca'," in text
    assert os.path.isfile(os.path.join(TOP, 'src', 'ipahealthcheck', 'ca',
                                       '__init__.py'))


def test_no_pki_import():
    """No module imports the Dogtag pki library (C-P0-4)"""
    pattern = re.compile(r'^\s*(import\s+pki\b|from\s+pki\b)', re.M)
    offenders = []
    for root, _dirs, files in os.walk(os.path.join(TOP, 'src')):
        for name in files:
            if name.endswith('.py'):
                path = os.path.join(root, name)
                with open(path) as f:
                    if pattern.search(f.read()):
                        offenders.append(path)
    assert offenders == []
