"""Behavioral regressions from the 2026-11 rework review (offline)."""
from collections import OrderedDict
from types import SimpleNamespace as NS
from unittest.mock import Mock, patch

import pytest
from ipalib import errors
from ipapython.dn import DN

pytestmark = pytest.mark.tier0


@pytest.mark.parametrize('template,previous', [
    ('ipa.conf.template', 43), ('ipa-rewrite.conf.template', 7),
])
def test_ui_cutover_updates_existing_apache_configuration(tmp_path,
                                                         template, previous):
    from pathlib import Path
    from importlib import import_module
    upgrade = import_module('ipaserver.install.server.upgrade')

    source = Path(__file__).resolve().parents[2] / 'install/share' / template
    installed = tmp_path / template
    installed.write_text('# VERSION {} - DO NOT REMOVE THIS LINE\n'.format(
        previous))
    # Exercise the real version gate. Rendering is already covered by the
    # live Apache check; this prevents a fresh-install-only cutover.
    with patch.object(upgrade, 'backup_file') as backup, patch.object(
            upgrade, 'update_conf') as update:
        upgrade.upgrade_file({}, str(installed), str(source))
    backup.assert_called_once()
    update.assert_called_once_with({}, str(installed), str(source))


@pytest.fixture(scope='module')
def plugins():
    from ipaserver.plugins import cert, certprofile
    return cert, certprofile


@pytest.mark.parametrize('separator', ['=', ':', ' '])
@pytest.mark.parametrize('value', ['externalProcessConstraintImpl',
                                  'externalProcess\\\n ConstraintImpl'])
def test_profile_mod_rejects_before_touching_backend(plugins, separator, value):
    _, module = plugins
    backend = Mock()
    fake = NS(api=NS(Backend=NS(ra_certprofile=backend)))
    profile = 'policyset.test.1.constraint.class_id' + separator + value
    with patch.object(module, 'ca_enabled_check'), patch.object(
            module, 'principal_has_privilege', return_value=True):
        with pytest.raises(errors.ValidationError):
            module.certprofile_mod.pre_callback(
                fake, None, DN('cn=test'), {}, [], 'test', file=profile)
    assert not backend.mock_calls


@pytest.mark.parametrize('option', ['user', 'host', 'service',
                                   'no_user', 'no_host', 'no_service'])
@pytest.mark.parametrize('ca_filter', [{'status': 'VALID'},
                                     {'issuer': 'CN=IPA'},
                                     {'min_serial_number': 1}])
def test_cert_find_intersects_owner_with_ca(plugins, option, ca_filter):
    module, _ = plugins
    ca_result = OrderedDict([(('issuer', 123), {'serial_number': 123})])
    ldap_search = Mock(return_value=(OrderedDict(), False, True))
    fake = NS(
        api=NS(Command=NS(ca_is_enabled=lambda: {'result': True})),
        obj=NS(_owners=lambda: [(NS(name=n), None)
                               for n in ('user', 'host', 'service')]),
        _ca_search_allowed=lambda: True,
        _cert_search=lambda **kw: (OrderedDict(), False, False),
        _ca_search=lambda **kw: (ca_result, False, True),
        _ldap_search=ldap_search)
    result = module.cert_find.execute(
        fake, pkey_only=True, timelimit=10, sizelimit=100,
        **{option: ('alice',), **ca_filter})
    assert result['count'] == 0
    ldap_search.assert_called_once()
    assert ldap_search.call_args.kwargs['sizelimit'] == 0


def test_source_package_discovery_ignores_build_products(tmp_path, monkeypatch):
    from ipatests.test_ipaserver import test_ng_packaging as packaging
    for folder in ('ipaserver', 'ipaserver/ca',
                   'ipaserver/build/lib/ipaserver/ca'):
        path = tmp_path / folder
        path.mkdir(parents=True, exist_ok=True)
        (path / '__init__.py').touch()
    monkeypatch.setattr(packaging, 'TREE', str(tmp_path))
    assert packaging.tree_packages('ipaserver') == {'ipaserver', 'ipaserver.ca'}


def test_upload_uploads_every_generation_in_expiry_order(monkeypatch):
    from ipaserver.install.plugins import upload_cacrt as module
    old = NS(subject='CN=CA', not_valid_after_utc=1)
    new = NS(subject='CN=CA', not_valid_after_utc=2)
    db = Mock()
    db.list_certs.return_value = [('CA', NS(has_key=False))]
    db.get_cert_from_db.return_value = [new, old]
    ldap = Mock()
    ldap.get_entry.return_value = {'cACertificate;binary': [new]}
    fake = NS(api=NS(
        env=NS(realm='REVIEW.TEST', basedn=DN('dc=review,dc=test'),
               container_ca=DN('cn=ca')),
        Command=NS(ca_is_enabled=lambda: {'result': True}),
        Backend=NS(ldap2=ldap)))
    upload = Mock()
    monkeypatch.setattr(module.certs, 'CertDB', lambda *a, **kw: db)
    monkeypatch.setattr(module.certstore, 'get_ca_subject', lambda *a: 'CN=CA')
    monkeypatch.setattr(module.certstore, 'put_ca_cert_nss', upload)
    module.update_upload_cacrt.execute(fake)
    db.get_cert_from_db.assert_called_once_with('CA', all=True)
    assert [call.args[2] for call in upload.call_args_list] == [old, new]
    assert all(call.kwargs['config_ipa'] for call in upload.call_args_list)
    assert all(call.kwargs['config_compat'] for call in upload.call_args_list)
    # No replacement of a fresh LDAP entry can erase an existing truststore.
    ldap.update_entry.assert_not_called()


def test_private_permission_upgrade_preserves_members_and_is_idempotent():
    from ipaserver.install.plugins.update_managed_permissions import (
        update_managed_permissions)
    from ipapython.ipaldap import LDAPClient
    from ipaserver.plugins.permission import permission
    suffix = DN('dc=review,dc=test')
    reader = DN('cn=Directory Readers,cn=privileges,cn=pbac', suffix)
    client = LDAPClient('ldap://localhost', no_schema=True)
    entry = client.make_entry(
        DN('cn=System: Read Users,cn=permissions,cn=pbac', suffix))
    entry['ipapermbindruletype'] = ['all']
    entry['member'] = [reader]
    template = dict(privacy_read=True, ipapermbindruletype='permission',
                    ipapermright={'read','search','compare'},
                    ipapermdefaultattr={'uid'},
                    ipapermtargetfilter={'(objectclass=posixaccount)'},
                    ipapermlocation=suffix,
                    default_privileges={'Directory Readers'})
    fake = NS(api=NS(Object={permission: NS(object_class=['top'])},
                     env=NS(container_privilege=DN('cn=privileges,cn=pbac'),
                            basedn=suffix)))
    for _ in range(2):
        update_managed_permissions.update_entry(
            fake, None, entry, template, None, is_new=False,
            directory_privacy=True)
    assert entry['member'] == [reader]
    assert entry.single_value['ipapermbindruletype'] == 'permission'


def test_trust_agents_keep_directory_reads():
    # ipasam binds as cifs/<server> (a member of cn=adtrust agents); without
    # these reads smbd cannot resolve its fallback group and ipactl aborts.
    from pathlib import Path
    from ipaserver.plugins.group import group
    from ipaserver.plugins.idviews import idoverridegroup, idoverrideuser
    from ipaserver.plugins.user import user
    root = Path(__file__).resolve().parents[2]
    update = (root / 'install' / 'updates' /
              '89-directory-privacy.update').read_text()
    stanza = update.split('dn: cn=Directory Readers,', 1)[1].split('\n\n')[0]
    assert ('add:member:cn=adtrust agents,cn=sysaccounts,cn=etc,$SUFFIX'
            in stanza.splitlines())
    private = {
        name: template
        for obj in (user, group, idoverrideuser, idoverridegroup)
        for name, template in obj.managed_permissions.items()
        if template.get('privacy_read')}
    assert private
    for name, template in private.items():
        assert 'Directory Readers' in template['default_privileges'], name


@pytest.mark.parametrize('enabled', [True, False])
def test_ca_search_reports_enabled_without_fetching_certificates(enabled):
    from ipaserver.plugins import ca
    from unittest.mock import MagicMock
    backend = MagicMock()
    backend.__enter__.return_value = backend
    backend.read_ca.return_value = {'enabled': enabled}
    entry = {'cn': ['test'], 'ipacaid': ['uuid']}
    with patch.object(ca, 'api', NS(Backend=NS(ra_lightweight_ca=backend))):
        ca.set_certificate_attrs(entry, {}, want_cert=False)
    assert entry['enabled'] is enabled
    backend.read_ca_cert.assert_not_called()
    backend.read_ca_chain.assert_not_called()


def test_kubernetes_identities_match_statefulset_ordinals():
    from pathlib import Path
    import yaml
    root = Path(__file__).resolve().parents[2]
    fqdn = {}
    for name in ('ipa1', 'ipa2'):
        docs = list(yaml.safe_load_all((root / 'container' / 'deploy' / 'k8s' /
                    ('freeipa-ng-%s.yaml' % name)).read_text()))
        statefulset = next(d for d in docs if d['kind'] == 'StatefulSet')
        spec = statefulset['spec']
        pod = spec['template']['spec']
        fqdn[name] = '%s-0.%s.%s.svc.cluster.local' % (
            statefulset['metadata']['name'], spec['serviceName'],
            statefulset['metadata']['namespace'])
        assert fqdn[name] in [host for alias in pod['hostAliases']
                              for host in alias['hostnames']]
        if name == 'ipa2':
            args = pod['containers'][0]['args']
            assert args[args.index('--server') + 1] == fqdn['ipa1']


def test_generated_version_matches_checkout():
    from ipatests.test_ipaserver.test_ng_packaging import version_m4
    from ipapython import version
    source = version_m4()
    assert version.API_VERSION == '.'.join(source[k] for k in (
        'IPA_API_VERSION_MAJOR', 'IPA_API_VERSION_MINOR'))
    assert version.NUM_VERSION == int('%d%02d%02d' % tuple(
        int(source[k]) for k in ('IPA_VERSION_MAJOR', 'IPA_VERSION_MINOR',
                                'IPA_VERSION_RELEASE')))
