#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Shipped data and packaging files of the native CA.

* ``install/share/ng/dogtag``: byte copies of the Dogtag 11.9 LDIF files
  (equal to the oracle's ``/usr/share/pki`` files, ``GOLD/schema``);
* ``install/share/ng/profiles``: the system profile templates, equal to
  what a Dogtag 11.9 installation stores (``GOLD/ldif/o=ipaca.ldif``);
* ``install/updates/74-ipa-ca-service.update``: exactly the ACIs of
  :func:`ipaserver.ca.install.service_acis`;
* the systemd unit, tmpfiles and sysusers entries, the ``ipa-ca`` tool
  and the automake/spec wiring.

The tests read the source tree and skip when it is not available (an
installed ``ipatests`` package).
"""

import configparser
import os
import re
import shlex

import pytest

from ipapython.dn import DN

from ipaserver.ca import config as config_mod
from ipaserver.ca import constants
from ipaserver.ca import install
from ipaserver.ca.profile import parser

from ipatests.test_ipaserver.test_ca import conftest
from ipatests.test_ipaserver.test_ca.ldapserver import (
    SCHEMA_DIR, golden_attr, golden_records)

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.normpath(os.path.join(HERE, '..', '..', '..'))
NG_SHARE_DIR = os.path.join(TREE, 'install', 'share', 'ng')
#: source of :data:`ipaserver.ca.install.DOGTAG_DATA_DIR`
NG_DOGTAG_DIR = os.path.join(NG_SHARE_DIR, 'dogtag')
#: source of :data:`ipaserver.ca.install.NG_PROFILE_DIR`
NG_PROFILE_DIR = os.path.join(NG_SHARE_DIR, 'profiles')
UPDATE_FILE = os.path.join(TREE, 'install', 'updates',
                           '74-ipa-ca-service.update')
DOGTAG_FILES = install.DOGTAG_SCHEMA_FILES + (install.CA_ACL_FILE,
                                              install.KRA_ACL_FILE)


def require_tree():
    """Skip unless the source tree with ``install/share/ng`` is present."""
    if not os.path.isfile(os.path.join(NG_SHARE_DIR, 'Makefile.am')):
        pytest.skip('source tree with install/share/ng not available')


@pytest.fixture(autouse=True)
def _tree():
    require_tree()


def read(*parts, mode='r'):
    path = os.path.join(TREE, *parts)
    if 'b' in mode:
        with open(path, 'rb') as f:
            return f.read()
    with open(path, encoding='utf-8') as f:
        return f.read()


def automake_list(text, variable):
    """Values of an automake ``VAR = a b \\`` list."""
    match = re.search(r'^%s\s*=\s*((?:.*\\\n)*.*)$' % re.escape(variable),
                      text, re.MULTILINE)
    assert match, variable
    return [v for v in match.group(1).replace('\\\n', ' ').split()
            if v != '$(NULL)']


# -- data files --------------------------------------------------------------

def test_install_paths():
    assert install.DOGTAG_DATA_DIR.endswith('/ipa/ng/dogtag')
    assert install.NG_PROFILE_DIR.endswith('/ipa/ng/profiles')


@pytest.mark.parametrize('name', DOGTAG_FILES)
def test_dogtag_files_are_byte_copies(name):
    with open(os.path.join(SCHEMA_DIR, name), 'rb') as f:
        golden = f.read()
    with open(os.path.join(NG_DOGTAG_DIR, name), 'rb') as f:
        shipped = f.read()
    assert shipped == golden


def test_only_the_used_dogtag_files_are_shipped():
    assert sorted(os.listdir(NG_DOGTAG_DIR)) == sorted(DOGTAG_FILES)


def _golden_profiles():
    result = {}
    for dn, attrs in golden_records('ldif/o=ipaca.ldif', 'certProfile'):
        name = DN(dn)[0].value
        class_id = golden_attr(attrs, 'classId')[0].decode()
        text = golden_attr(attrs, 'certProfileConfig')[0]
        result[name] = (class_id, parser.parse_stored_profile(text))
    return result


def test_shipped_profiles_are_the_system_profiles():
    names = sorted(n[:-len('.cfg')] for n in os.listdir(NG_PROFILE_DIR))
    assert names == sorted(constants.SYSTEM_PROFILES)
    issued = {p for _n, p, _c in install.CA_SYSTEM_CERTS +
              install.KRA_SYSTEM_CERTS}
    assert issued <= set(names)


@pytest.mark.parametrize('profile_id', constants.SYSTEM_PROFILES)
def test_shipped_profile_equals_the_oracle(profile_id):
    """The text a Dogtag 11.9 installation stores, property by property
    (the installer stores the sorted properties, ``enable=true``)."""
    with open(os.path.join(NG_PROFILE_DIR, profile_id + '.cfg'),
              'rb') as f:
        properties = parser.properties_dict(
            parser.parse_properties(f.read()))
    class_id = properties.get('classId', constants.PROFILE_DEFAULT_CLASS_ID)
    properties = parser.strip_virtual_keys(properties)
    golden_class, golden = _golden_profiles()[profile_id]
    assert class_id == golden_class
    assert properties == golden
    assert properties['enable'] == 'true'


def test_share_makefile_lists_the_files():
    text = read('install', 'share', 'ng', 'Makefile.am')
    assert automake_list(text, 'dist_ngdogtag_DATA') == [
        'dogtag/' + name for name in DOGTAG_FILES]
    assert sorted(automake_list(text, 'dist_ngprofiles_DATA')) == sorted(
        'profiles/%s.cfg' % p for p in constants.SYSTEM_PROFILES)
    assert 'ngdogtagdir = $(IPA_DATA_DIR)/ng/dogtag' in text
    assert 'ngprofilesdir = $(IPA_DATA_DIR)/ng/profiles' in text
    assert 'ng' in automake_list(read('install', 'share', 'Makefile.am'),
                                 'SUBDIRS')
    assert 'install/share/ng/Makefile' in read('configure.ac').split()


# -- service ACIs ------------------------------------------------------------

def _update_records(text):
    """``[(dn, op, attr, value)]`` of an ipa-ldap-updater file."""
    records = []
    dn = None
    for line in text.splitlines():
        if not line.strip() or line.startswith('#'):
            continue
        if line.startswith('dn: '):
            dn = line[4:]
            continue
        op, attr, value = line.split(':', 2)
        records.append((dn, op.strip(), attr.strip(), value.strip()))
    return records


def test_update_file_has_exactly_the_install_acis():
    """The group of the CA servers comes first, then for every target the
    removal of the ``ipa-ca/*`` wildcard ACI of earlier ng builds and the
    ACI of :func:`install.service_acis`."""
    basedn = DN(conftest.TEST_BASEDN)
    realm = conftest.TEST_REALM
    text = read('install', 'updates', '74-ipa-ca-service.update')

    def render(value):
        rendered = value.replace('$SUFFIX', str(basedn)).replace(
            '$REALM', realm)
        assert '$' not in rendered
        return rendered

    records = [(DN(render(dn)), op, attr, render(value))
               for dn, op, attr, value in _update_records(text)]
    group_dn = DN(install.CA_SERVERS_GROUP, basedn)
    classes = install.CA_SERVERS_GROUP_CLASSES
    group = [(group_dn, 'default', 'objectClass', c) for c in classes]
    group.append((group_dn, 'default', 'cn',
                  install.CA_SERVERS_GROUP[0].value))
    assert records[:len(group)] == group
    expected = install.service_acis(basedn, realm)
    acis = records[len(group):]
    assert len(acis) == 2 * len(expected)
    group_rule = 'groupdn = "ldap:///%s" and ' % group_dn
    for i, (want_dn, want_aci) in enumerate(expected):
        removed, added = acis[2 * i], acis[2 * i + 1]
        assert removed[0] == added[0] == DN(want_dn)
        assert removed[2] == added[2] == 'aci'
        # o=ipaca exists only on CA servers
        assert added[1] == ('addifexist'
                            if DN(want_dn) == constants.IPACA_SUFFIX
                            else 'add')
        assert added[3] == want_aci
        assert group_rule in want_aci
        assert removed[1] == 'remove'
        assert removed[3] == want_aci.replace(group_rule, '')
    assert '74-ipa-ca-service.update' in automake_list(
        read('install', 'updates', 'Makefile.am'), 'app_DATA')


def test_ipa_ca_principal_is_protected():
    text = read('ipaserver', 'plugins', 'service.py')
    match = re.search(r"service_types = \{([^}]*)\}", text)
    assert "'ipa-ca'" in match.group(1)


# -- services and tools ------------------------------------------------------

def test_systemd_unit():
    unit = configparser.RawConfigParser(strict=False)
    unit.optionxform = str
    unit.read_string(read('init', 'systemd', 'ipa-ca.service.in'))
    service = unit['Service']
    assert service['Type'] == 'notify'
    assert service['User'] == constants.IPA_CA_UNIX_USER
    assert service['Group'] == constants.IPA_CA_UNIX_GROUP
    assert service['ExecStart'] == \
        '/usr/bin/python3 -I -m ipaserver.ca.worker'
    assert service['ExecReload'] == '/bin/kill -HUP $MAINPID'
    assert service['Restart'] == 'on-failure'
    assert int(service['TimeoutStopSec']) >= 300
    writable = service['ReadWritePaths'].replace(
        '@localstatedir@', '/var').split()
    defaults = config_mod.SCHEMA['paths']
    for key in ('state_dir', 'publish_dir', 'log_dir', 'run_dir'):
        assert defaults[key].default in writable, key
    assert 'ipa-ca.service' in automake_list(
        read('init', 'systemd', 'Makefile.am'), 'systemdsystemunit_DATA')


def test_tmpfiles_and_sysusers():
    tmpfiles = read('init', 'tmpfilesd', 'ipa-ca.conf.in').splitlines()
    entries = [line.split() for line in tmpfiles
               if line and not line.startswith('#')]
    run_dir = config_mod.SCHEMA['paths']['run_dir'].default
    assert entries == [['d', run_dir, '0750', 'ipaca', 'ipaca']]
    assert 'ipa-ca.conf' in automake_list(
        read('init', 'tmpfilesd', 'Makefile.am'), 'systemdtmpfiles_DATA')
    users = [shlex.split(line) for line in
             read('init', 'sysusersd', 'ipa.conf.in').splitlines()
             if line.startswith('u')]
    state_dir = config_mod.SCHEMA['paths']['state_dir'].default
    assert ['u!', constants.IPA_CA_UNIX_USER, '-', 'IPA CA',
            state_dir] in users


def test_ipa_ca_tool():
    text = read('install', 'tools', 'ipa-ca.in')
    assert text.startswith('#!/usr/bin/python3\n')
    assert 'from ipaserver.ca.cli import main' in text
    makefile = read('install', 'tools', 'Makefile.am')
    assert 'ipa-ca' in automake_list(makefile, 'nodist_sbin_SCRIPTS')
    assert 'ipa-ca.in' in automake_list(makefile, 'dist_noinst_DATA')


def test_spec_lists_the_files():
    spec = read('freeipa.spec.in').splitlines()
    for line in ('%{_sbindir}/ipa-ca',
                 '%attr(644,root,root) %{_unitdir}/ipa-ca.service',
                 '%{_tmpfilesdir}/ipa-ca.conf',
                 '%tmpfiles_create ipa-ca.conf',
                 '%dir %{_usr}/share/ipa/ng',
                 '%{_usr}/share/ipa/ng/README',
                 '%{_usr}/share/ipa/ng/dogtag/*.ldif',
                 '%{_usr}/share/ipa/ng/profiles/*.cfg'):
        assert line in spec, line
