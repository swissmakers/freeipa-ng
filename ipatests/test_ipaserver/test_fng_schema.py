#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Tests for the freeipa-ng Windows integration schema, LDAP update files and
the update_fng_windows update plugin (doc/ng/windows-design.md, sections 3-5
and 16.1). No server is needed.
"""

import ast
import base64
import contextlib
import datetime
import glob
import hashlib
import importlib
import importlib.util
import json
import logging
import os
import re
import sys
import types
from unittest import mock

import ldap.schema
import ldap.schema.models
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ipalib import errors
from ipalib.aci import ACI
from ipalib.constants import DEFAULT_CONFIG
from ipapython.dn import DN

from ipaserver.install.plugins import update_fng_windows as plugin_mod

pytestmark = pytest.mark.tier0

TOP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
SHARE_DIR = os.path.join(TOP, 'install', 'share')
UPDATES_DIR = os.path.join(TOP, 'install', 'updates')
SCHEMA_FILE = '75fngwindows.ldif'
UPDATE_FILE = '76-fng-windows.update'
POST_UPDATE_FILE = '91-fng-windows-post.update'
SCHEMA_PATH = os.path.join(SHARE_DIR, SCHEMA_FILE)
UPDATE_PATH = os.path.join(UPDATES_DIR, UPDATE_FILE)
POST_UPDATE_PATH = os.path.join(UPDATES_DIR, POST_UPDATE_FILE)
DIRSRV_SCHEMA_DIR = '/usr/share/dirsrv/schema'

if not os.path.isfile(SCHEMA_PATH):
    pytest.skip('source tree with install/share not available',
                allow_module_level=True)

ARC = '2.25.216450661349850501280253600227221358143'
X_ORIGIN = 'freeipa-ng 5.0'

SUFFIX = DN('dc=example,dc=test')
REALM = 'EXAMPLE.TEST'
FQDN = 'ipa1.example.test'
SUB_DICT = {
    'SUFFIX': SUFFIX,
    'REALM': REALM,
    'DOMAIN': 'example.test',
    'FQDN': FQDN,
}

SYNTAX_DS = '1.3.6.1.4.1.1466.115.121.1.15'
SYNTAX_IA5 = '1.3.6.1.4.1.1466.115.121.1.26'
SYNTAX_INT = '1.3.6.1.4.1.1466.115.121.1.27'
SYNTAX_BOOL = '1.3.6.1.4.1.1466.115.121.1.7'
SYNTAX_GT = '1.3.6.1.4.1.1466.115.121.1.24'
SYNTAX_OS = '1.3.6.1.4.1.1466.115.121.1.40'
SYNTAX_DN = '1.3.6.1.4.1.1466.115.121.1.12'

# design section 4: syntax abbreviation -> (syntax, equality, ordering,
# substr). Only syntaxes and matching rules that 389-ds 1.4 already supports.
SYNTAX_RULES = {
    'DS': (SYNTAX_DS, 'caseIgnoreMatch', None, 'caseIgnoreSubstringsMatch'),
    'DS exact': (SYNTAX_DS, 'caseExactMatch', None, None),
    'IA5': (SYNTAX_IA5, 'caseIgnoreIA5Match', None, None),
    'IA5 exact': (SYNTAX_IA5, 'caseExactIA5Match', None, None),
    'INT': (SYNTAX_INT, 'integerMatch', 'integerOrderingMatch', None),
    'BOOL': (SYNTAX_BOOL, 'booleanMatch', None, None),
    'GT': (SYNTAX_GT, 'generalizedTimeMatch', 'generalizedTimeOrderingMatch',
           None),
    'OS': (SYNTAX_OS, 'octetStringMatch', None, None),
    'DN': (SYNTAX_DN, 'distinguishedNameMatch', None, None),
}

# The contract of design section 4.1: (N, name, syntax, single-valued)
ATTRIBUTES = [
    (1, 'fngWinDeviceId', 'DS', True),
    (2, 'fngWinNetbiosName', 'DS', True),
    (3, 'fngWinJoinMode', 'IA5', True),
    (4, 'fngWinOSBuild', 'IA5', True),
    (5, 'fngWinEdition', 'DS', True),
    (6, 'fngWinAgentVersion', 'IA5', True),
    (7, 'fngWinEnrolledVia', 'DS', True),
    (8, 'fngWinMachinePwdLastSet', 'GT', True),
    (9, 'fngWinMachinePwdMaxAge', 'INT', True),
    (10, 'fngWinLastCheckin', 'GT', True),
    (11, 'fngWinCheckinData', 'DS exact', True),
    (12, 'fngWinAgentAction', 'IA5', False),
    (13, 'fngWinLapsAccount', 'DS', True),
    (14, 'fngWinLapsLastRotation', 'GT', True),
    (15, 'fngWinLapsAppliedSeq', 'INT', True),
    (16, 'fngWinLapsRotateRequested', 'GT', True),
    (17, 'fngWinLapsBlob', 'IA5 exact', False),
    (18, 'fngWinBitLockerBlob', 'IA5 exact', False),
    (19, 'fngWinEscrowAudit', 'DS exact', False),
    (20, 'fngWinLocalGroupSid', 'IA5', True),
    (21, 'fngWinLocalGroupName', 'DS', True),
    (22, 'fngWinLocalGroupAuthoritative', 'BOOL', True),
    (23, 'fngWinPolicyPriority', 'INT', True),
    (24, 'fngWinPolicyItem', 'DS exact', False),
    (25, 'fngWinPolicyBundle', 'OS', True),
    (26, 'fngWinPolicyBundleDigest', 'IA5', True),
    (27, 'fngWinPolicyRevision', 'INT', True),
    (28, 'fngWinPolicyUnrestricted', 'BOOL', True),
    (29, 'fngWinEnrollTokenSubject', 'IA5', True),
    (30, 'fngWinEnrollTokenExpiry', 'GT', True),
    (31, 'fngWinEnrollTokenMaxUses', 'INT', True),
    (32, 'fngWinEnrollTokenUsesLeft', 'INT', True),
    (33, 'fngWinEnrollTokenServer', 'IA5', True),
    (34, 'fngWinEnrollTokenDigest', 'IA5', True),
    (35, 'fngWinEnrollTokenRedeemed', 'DS exact', False),
    (36, 'fngWinEnrollTokenCreator', 'DS', True),
    (37, 'fngWinEnrollTokenHostgroup', 'DN', False),
    (38, 'fngWinKeyPurpose', 'IA5', True),
    (39, 'fngWinKeyPublic', 'DS exact', True),
    (40, 'fngWinKeyPrivate', 'OS', True),
    (41, 'fngWinKeyCreated', 'GT', True),
    (42, 'fngWinKdcList', 'IA5', False),
    (43, 'fngWinKdcProxyUrl', 'IA5 exact', True),
    (44, 'fngWinNtpServers', 'IA5', False),
    (45, 'fngWinEnctypes', 'IA5', False),
    (46, 'fngWinCheckinInterval', 'INT', True),
    (47, 'fngWinHbacEnforce', 'BOOL', True),
    (48, 'fngWinDefaultLogonDomain', 'DS', True),
    (49, 'fngWinMaxLocalAccounts', 'INT', True),
    (50, 'fngWinAccountGraceDays', 'INT', True),
    (51, 'fngWinLapsEnabled', 'BOOL', True),
    (52, 'fngWinLapsAccountName', 'DS', True),
    (53, 'fngWinLapsMaxAge', 'INT', True),
    (54, 'fngWinLapsPostRevealRotation', 'INT', True),
    (55, 'fngWinBitLockerEscrow', 'BOOL', True),
    (56, 'fngWinEscrowMode', 'IA5', True),
    (57, 'fngWinEscrowKeyId', 'IA5 exact', True),
    (58, 'fngWinEnrollKeyId', 'IA5 exact', True),
    (59, 'fngWinTokenMaxLifetime', 'INT', True),
    (60, 'fngWinUpdateDns', 'BOOL', True),
    (61, 'fngWinAgentMinVersion', 'IA5', True),
    (62, 'fngWinAgentUpdateVersion', 'IA5', True),
    (63, 'fngWinAgentUpdateUrl', 'IA5 exact', True),
    (64, 'fngWinAgentUpdateSha256', 'IA5', False),
]

HOST_ATTRS = [
    'fngWinDeviceId', 'fngWinNetbiosName', 'fngWinJoinMode', 'fngWinOSBuild',
    'fngWinEdition', 'fngWinAgentVersion', 'fngWinEnrolledVia',
    'fngWinMachinePwdLastSet', 'fngWinMachinePwdMaxAge', 'fngWinLastCheckin',
    'fngWinCheckinData', 'fngWinAgentAction', 'fngWinLapsAccount',
    'fngWinLapsLastRotation', 'fngWinLapsAppliedSeq',
    'fngWinLapsRotateRequested', 'fngWinLapsBlob', 'fngWinBitLockerBlob',
    'fngWinEscrowAudit',
]
CONFIG_ATTRS = [
    'fngWinMachinePwdMaxAge', 'fngWinKdcList', 'fngWinKdcProxyUrl',
    'fngWinNtpServers', 'fngWinEnctypes', 'fngWinCheckinInterval',
    'fngWinHbacEnforce', 'fngWinDefaultLogonDomain', 'fngWinMaxLocalAccounts',
    'fngWinAccountGraceDays', 'fngWinLapsEnabled', 'fngWinLapsAccountName',
    'fngWinLapsMaxAge', 'fngWinLapsPostRevealRotation',
    'fngWinBitLockerEscrow', 'fngWinEscrowMode', 'fngWinEscrowKeyId',
    'fngWinEnrollKeyId', 'fngWinTokenMaxLifetime', 'fngWinUpdateDns',
    'fngWinAgentMinVersion', 'fngWinAgentUpdateVersion',
    'fngWinAgentUpdateUrl', 'fngWinAgentUpdateSha256',
]

# The contract of design section 4.2: N -> (name, kind, sup, must, may)
OBJECTCLASSES = {
    1: ('fngWindowsHost', 'AUXILIARY', 'top', [], HOST_ATTRS),
    2: ('fngWindowsConfig', 'AUXILIARY', 'top', [], CONFIG_ATTRS),
    3: ('fngWinLocalGroupMap', 'STRUCTURAL', 'ipaAssociation', [],
        ['fngWinLocalGroupSid', 'fngWinLocalGroupName',
         'fngWinLocalGroupAuthoritative']),
    4: ('fngWinPolicy', 'STRUCTURAL', 'ipaAssociation', [],
        ['fngWinPolicyPriority', 'fngWinPolicyItem', 'fngWinPolicyBundle',
         'fngWinPolicyBundleDigest', 'fngWinPolicyRevision',
         'fngWinPolicyUnrestricted']),
    5: ('fngWinEnrollToken', 'STRUCTURAL', 'top', ['cn'],
        ['description', 'associatedDomain', 'userClass',
         'fngWinEnrollTokenSubject', 'fngWinEnrollTokenExpiry',
         'fngWinEnrollTokenMaxUses', 'fngWinEnrollTokenUsesLeft',
         'fngWinEnrollTokenServer', 'fngWinEnrollTokenDigest',
         'fngWinEnrollTokenRedeemed', 'fngWinEnrollTokenCreator',
         'fngWinEnrollTokenHostgroup']),
    6: ('fngWinKey', 'STRUCTURAL', 'top', ['cn', 'fngWinKeyPurpose'],
        ['description', 'fngWinKeyPublic', 'fngWinKeyPrivate',
         'fngWinKeyCreated']),
}

# Existing attributes that the new object classes reuse (design 4.1);
# their definitions are not changed.
REUSED_ATTRS = {'cn', 'description', 'associatedDomain', 'userClass'}

CONTAINERS = {
    'container_windows': DN(('cn', 'windows'), ('cn', 'etc')),
    'container_winpolicy': DN(('cn', 'policies'), ('cn', 'windows'),
                              ('cn', 'etc')),
    'container_winlocalgroupmap': DN(('cn', 'localgroupmaps'),
                                     ('cn', 'windows'), ('cn', 'etc')),
    'container_winenrolltoken': DN(('cn', 'enrolltokens'), ('cn', 'windows'),
                                   ('cn', 'etc')),
    'container_winkeys': DN(('cn', 'keys'), ('cn', 'windows'), ('cn', 'etc')),
}

CONFIG_DEFAULTS = {
    'fngwinhbacenforce': ['TRUE'],
    'fngwinmachinepwdmaxage': ['30'],
    'fngwincheckininterval': ['900'],
    'fngwinenctypes': ['aes256-cts-hmac-sha1-96', 'aes128-cts-hmac-sha1-96'],
    'fngwindefaultlogondomain': [REALM],
    'fngwinmaxlocalaccounts': ['500'],
    'fngwinaccountgracedays': ['30'],
    'fngwinlapsenabled': ['TRUE'],
    'fngwinlapsmaxage': ['30'],
    'fngwinlapspostrevealrotation': ['8'],
    'fngwinbitlockerescrow': ['TRUE'],
    'fngwinescrowmode': ['server'],
    'fngwintokenmaxlifetime': ['720'],
    'fngwinupdatedns': ['FALSE'],
}

HBAC_SERVICES = {
    'windows-logon': 'Windows interactive logon',
    'windows-rdp': 'Windows Remote Desktop (CredSSP/NLA)',
    'windows-smb': 'Windows SMB server',
    'windows-http': 'HTTP services on Windows (IIS, WinRM over the HTTP SPN)',
    'windows-winrm': 'WinRM with the WSMAN SPN',
}

PRIVILEGES = {
    'Windows Host Administrators',
    'Windows Policy Administrators',
    'Windows Policy Administrators (Unrestricted)',
    'Windows Local Group Administrators',
    'Windows Enrollment Administrators',
    'Windows Configuration Administrators',
    'Windows LAPS Readers',
    'Windows BitLocker Recovery Readers',
    'Windows Enrollment Agent',
}

# role -> privileges (design 5.5)
ROLES = {
    'Windows Administrator': {
        'Windows Host Administrators', 'Windows Policy Administrators',
        'Windows Local Group Administrators',
        'Windows Enrollment Administrators',
        'Windows Configuration Administrators',
        'Host Administrators', 'Host Group Administrators',
    },
    'Windows Helpdesk': {
        'Windows LAPS Readers', 'Windows BitLocker Recovery Readers',
    },
    'Windows Enrollment Service': {'Windows Enrollment Agent'},
}

WINENROLL_DN = DN(('uid', 'fng-winenroll'), ('cn', 'sysaccounts'),
                  ('cn', 'etc'), SUFFIX)
ADMINS_DN = DN(('cn', 'admins'), ('cn', 'groups'), ('cn', 'accounts'), SUFFIX)

A4_ATTRS = {
    'fngwincheckindata', 'fngwinlapsblob', 'fngwinbitlockerblob',
    'fngwinescrowaudit', 'fngwinenrolltokendigest', 'fngwinkeyprivate',
    'fngwinpolicyitem', 'fngwinpolicybundle',
}


# --------------------------------------------------------------------------
# helpers


def privilege_dn(name):
    return DN(('cn', name), ('cn', 'privileges'), ('cn', 'pbac'), SUFFIX)


def role_dn(name):
    return DN(('cn', name), ('cn', 'roles'), ('cn', 'accounts'), SUFFIX)


def hbacsvc_dn(name):
    return DN(('cn', name), ('cn', 'hbacservices'), ('cn', 'hbac'), SUFFIX)


def schema_lines(path):
    """Return (kind, definition) for every schema line of an LDIF file

    Handles LDIF continuation lines and both attribute name spellings.
    """
    with open(path, encoding='utf-8') as f:
        text = f.read()
    text = re.sub(r'\r?\n ', '', text)  # unfold
    result = []
    for line in text.splitlines():
        m = re.match(r'^(attributetypes|objectclasses)\s*:\s*(.*)$', line,
                     re.IGNORECASE)
        if m:
            result.append((m.group(1).lower(), m.group(2).strip()))
    return result


def parsed_schema_file(path):
    """Parse the schema lines of an LDIF file with python-ldap's models"""
    attrs, ocs = [], []
    for kind, value in schema_lines(path):
        if kind == 'attributetypes':
            attrs.append((ldap.schema.models.AttributeType(value), value))
        else:
            ocs.append((ldap.schema.models.ObjectClass(value), value))
    return attrs, ocs


def other_schema_files():
    """Schema LDIF files besides ours: IPA's and (if installed) 389-ds'"""
    files = [p for p in sorted(glob.glob(os.path.join(SHARE_DIR, '*.ldif')))
             if os.path.basename(p) != SCHEMA_FILE]
    files += sorted(glob.glob(os.path.join(SHARE_DIR, 'schema.d', '**',
                                           '*.ldif'), recursive=True))
    files += sorted(glob.glob(os.path.join(DIRSRV_SCHEMA_DIR, '*.ldif')))
    return [p for p in files if schema_lines(p)]


@contextlib.contextmanager
def _isolated_server_import():
    """Import server install modules without polluting sys.modules

    ipaserver.install.ldapupdate imports Dogtag's ``pki`` bindings
    transitively (installutils -> certs). The parser does not use them, and
    the EL10 builder image used for unit tests does not ship them, so they
    are stubbed while importing. Every module imported here is removed from
    sys.modules afterwards so other tests are not affected.
    """
    before = set(sys.modules)
    stubbed = False
    if importlib.util.find_spec('pki') is None:
        stubbed = True
        for name in ('pki', 'pki.ca', 'pki.cert', 'pki.client', 'pki.util',
                     'pki.system', 'pki.crypto', 'pki.key', 'pki.account',
                     'pki.acme', 'pki.subsystem', 'pki.nssdb', 'pki.server'):
            sys.modules[name] = mock.MagicMock(name=name)
    try:
        yield
    finally:
        if stubbed:
            for name in set(sys.modules) - before:
                del sys.modules[name]


def _load_server_modules():
    with _isolated_server_import():
        try:
            ldapupdate = importlib.import_module(
                'ipaserver.install.ldapupdate')
            dsinstance = importlib.import_module(
                'ipaserver.install.dsinstance')
        except ImportError as e:
            pytest.skip('cannot import ipaserver.install: %s' % e)
        return types.SimpleNamespace(
            LDAPUpdate=ldapupdate.LDAPUpdate,
            BadSyntax=ldapupdate.BadSyntax,
            IPA_SCHEMA_FILES=dsinstance.IPA_SCHEMA_FILES,
            ALL_SCHEMA_FILES=dsinstance.ALL_SCHEMA_FILES,
        )


@pytest.fixture(scope='module')
def server():
    return _load_server_modules()


def parse_update(server, path, sub_dict=None):
    """Parse an update file with the ipa-ldap-updater parser

    LDAPUpdate.__init__ connects to the local directory server, so the
    instance is created without it; parse_update_file only needs the
    substitution dictionary.
    """
    updater = server.LDAPUpdate.__new__(server.LDAPUpdate)
    updater.sub_dict = dict(SUB_DICT if sub_dict is None else sub_dict)
    all_updates = []
    updater.parse_update_file(path, updater.read_file(path), all_updates)
    return all_updates


def _decode(value):
    if isinstance(value, bytes):
        return value.decode('utf-8')
    if isinstance(value, (list, tuple)):
        return [_decode(v) for v in value]
    return value


def by_dn(updates):
    result = {}
    for update in updates:
        if 'dn' in update:
            assert update['dn'] not in result, update['dn']
            result[update['dn']] = update
    return result


def defaults(update):
    """attr (lowercase) -> list of default values (str)"""
    result = {}
    for item in update.get('default', []):
        result.setdefault(item['attr'].lower(), []).append(
            _decode(item['value']))
    return result


def actions(update, action=None):
    """[(action, attr lowercase, value str)] of the update dispositions"""
    return [
        (u['action'], u['attr'].lower(), _decode(u['value']))
        for u in update.get('updates', [])
        if action is None or u['action'] == action
    ]


def members(update):
    values = defaults(update).get('member', [])
    values += [v for a, attr, v in actions(update)
               if attr == 'member' and a in ('add', 'addifexist')]
    return {DN(v) for v in values}


# --------------------------------------------------------------------------
# schema


class TestSchemaFile:
    @pytest.fixture(autouse=True, scope='class')
    def schema(self, request):
        attrs, ocs = parsed_schema_file(SCHEMA_PATH)
        request.cls.attrs = attrs
        request.cls.ocs = ocs
        request.cls.attrs_by_name = {
            a.names[0].lower(): (a, raw) for a, raw in attrs}
        request.cls.ocs_by_name = {o.names[0].lower(): (o, raw)
                                   for o, raw in ocs}

    def test_ldif_parses_with_schema_updater_parser(self):
        # the same entry point ipaserver.install.schemaupdate uses
        dn, subschema = ldap.schema.subentry.urlfetch(
            'file://' + SCHEMA_PATH)
        assert DN(dn) == DN('cn=schema')
        oids = set(subschema.listall(ldap.schema.models.AttributeType))
        assert len(oids) == len(ATTRIBUTES)
        oids = set(subschema.listall(ldap.schema.models.ObjectClass))
        assert len(oids) == len(OBJECTCLASSES)

    def test_only_schema_entry(self):
        with open(SCHEMA_PATH, encoding='utf-8') as f:
            dns = [line for line in f if line.lower().startswith('dn:')]
        assert [line.strip() for line in dns] == ['dn: cn=schema']

    def test_counts(self):
        assert len(self.attrs) == 64
        assert len(self.ocs) == 6

    def test_oids_unique_and_in_arc(self):
        all_oids = [a.oid for a, _raw in self.attrs] + [
            o.oid for o, _raw in self.ocs]
        assert len(all_oids) == len(set(all_oids))
        for a, _raw in self.attrs:
            assert a.oid.startswith(ARC + '.1.1.'), a.oid
        for o, _raw in self.ocs:
            assert o.oid.startswith(ARC + '.1.2.'), o.oid
        for oid in all_oids:
            # no control or extended operation is defined in 5.0 (P.1.3)
            assert not oid.startswith(ARC + '.1.3.')
            assert re.match(r'^\d+(\.\d+)*$', oid)

    def test_numbers_are_assigned_contiguously(self):
        attr_numbers = sorted(int(a.oid.rsplit('.', 1)[1])
                              for a, _raw in self.attrs)
        assert attr_numbers == list(range(1, 65))
        oc_numbers = sorted(int(o.oid.rsplit('.', 1)[1])
                            for o, _raw in self.ocs)
        assert oc_numbers == list(range(1, 7))

    def test_names_have_fng_prefix_and_are_unique(self):
        names = [n for a, _raw in self.attrs for n in a.names]
        names += [n for o, _raw in self.ocs for n in o.names]
        assert len({n.lower() for n in names}) == len(names)
        for name in names:
            assert name.startswith('fng'), name
            assert re.match(r'^fng[A-Za-z0-9]+$', name), name
        for a, _raw in self.attrs:
            assert a.names[0].startswith('fngWin'), a.names
            assert len(a.names) == 1
        for o, _raw in self.ocs:
            assert re.match(r'^fngWin(dows)?[A-Z]', o.names[0]), o.names
            assert len(o.names) == 1

    def test_x_origin(self):
        for _obj, raw in self.attrs + self.ocs:
            assert raw.endswith("X-ORIGIN '%s' )" % X_ORIGIN), raw

    def test_attribute_contract(self):
        """Every attribute matches design section 4.1 exactly"""
        for n, name, syntax, single in ATTRIBUTES:
            attr, raw = self.attrs_by_name[name.lower()]
            assert attr.names == (name,)
            assert attr.oid == '%s.1.1.%d' % (ARC, n), name
            exp_syntax, equality, ordering, substr = SYNTAX_RULES[syntax]
            assert attr.syntax == exp_syntax, name
            assert attr.equality == equality, name
            assert attr.ordering == ordering, name
            assert attr.substr == substr, name
            assert bool(attr.single_value) == single, name
            assert attr.sup == (), name  # no SUP chains
            assert not attr.collective and not attr.no_user_mod, name
            assert attr.usage == 0, name  # userApplications
            assert attr.desc, name
            assert "'" not in attr.desc and '$' not in attr.desc, name
            assert raw.startswith('( %s.1.1.%d ' % (ARC, n)), name

    def test_objectclass_contract(self):
        """Every object class matches design section 4.2 exactly"""
        kinds = {0: 'STRUCTURAL', 1: 'ABSTRACT', 2: 'AUXILIARY'}
        for n, (name, kind, sup, must, may) in OBJECTCLASSES.items():
            oc, _raw = self.ocs_by_name[name.lower()]
            assert oc.names == (name,)
            assert oc.oid == '%s.1.2.%d' % (ARC, n)
            assert kinds[oc.kind] == kind, name
            assert oc.sup == (sup,), name
            assert list(oc.must) == must, name
            assert list(oc.may) == may, name
            assert oc.desc, name

    def test_only_known_syntaxes_and_matching_rules(self):
        syntaxes = {v[0] for v in SYNTAX_RULES.values()}
        rules = {r for v in SYNTAX_RULES.values() for r in v[1:] if r}
        for a, _raw in self.attrs:
            assert a.syntax in syntaxes
            for rule in (a.equality, a.ordering, a.substr):
                assert rule is None or rule in rules

    def test_every_referenced_attribute_is_defined(self):
        ours = set(self.attrs_by_name)
        reused = {a.lower() for a in REUSED_ATTRS}
        for oc, _raw in self.ocs:
            for attr in oc.must + oc.may:
                assert attr.lower() in ours | reused, (oc.names, attr)
        # every attribute of ours is used by an object class
        used = {a.lower() for oc, _raw in self.ocs for a in oc.must + oc.may}
        assert ours <= used

    def test_reused_definitions_exist_elsewhere(self):
        """cn, description, associatedDomain, userClass, ipaAssociation"""
        names = set()
        for path in other_schema_files():
            for kind, value in schema_lines(path):
                cls = (ldap.schema.models.AttributeType
                       if kind == 'attributetypes'
                       else ldap.schema.models.ObjectClass)
                try:
                    obj = cls(value)
                except Exception:   # pylint: disable=broad-except
                    continue
                names.update((kind, n.lower()) for n in obj.names)
        assert ('objectclasses', 'ipaassociation') in names
        if os.path.isdir(DIRSRV_SCHEMA_DIR):
            for attr in REUSED_ATTRS:
                assert ('attributetypes', attr.lower()) in names, attr
            for oc in ('nsMemberOf', 'nsLDAPIFixedAuthMap', 'nsContainer',
                       'account', 'nsIndex'):
                assert ('objectclasses', oc.lower()) in names, oc

    def test_sup_ipaassociation_is_abstract_and_loaded_earlier(self):
        basev2 = os.path.join(SHARE_DIR, '60basev2.ldif')
        _attrs, ocs = parsed_schema_file(basev2)
        [assoc] = [o for o, _raw in ocs if 'ipaAssociation' in o.names]
        assert assoc.kind == 1  # ABSTRACT
        # 389-ds loads the schema directory in file name order
        assert os.path.basename(basev2) < SCHEMA_FILE < '99user.ldif'

    def test_no_collision_with_other_schema_files(self):
        """No redefinition of any existing name or OID"""
        our_oids = {a.oid for a, _raw in self.attrs} | {
            o.oid for o, _raw in self.ocs}
        our_names = set(self.attrs_by_name) | set(self.ocs_by_name)
        checked = 0
        for path in other_schema_files():
            for _kind, value in schema_lines(path):
                m = re.match(r'^\(\s*([0-9A-Za-z.\-]+)', value)
                assert m, (path, value)
                assert m.group(1) not in our_oids, (path, m.group(1))
                assert not m.group(1).startswith(ARC), (path, m.group(1))
                names = re.findall(r"NAME\s+(?:\(([^)]*)\)|'([^']*)')", value)
                for multi, single in names:
                    for name in re.findall(r"'([^']*)'", multi) or [single]:
                        assert name.lower() not in our_names, (path, name)
                checked += 1
        assert checked > 100

    def test_registered_in_schema_lists(self, server):
        assert SCHEMA_FILE in server.IPA_SCHEMA_FILES
        assert SCHEMA_FILE in server.ALL_SCHEMA_FILES
        assert len(set(server.IPA_SCHEMA_FILES)) == len(
            server.IPA_SCHEMA_FILES)
        for name in server.IPA_SCHEMA_FILES:
            assert os.path.isfile(os.path.join(SHARE_DIR, name)), name

    def test_in_makefile(self):
        with open(os.path.join(SHARE_DIR, 'Makefile.am')) as f:
            makefile = f.read()
        assert re.search(r'^\s+%s\s+\\$' % re.escape(SCHEMA_FILE), makefile,
                         re.MULTILINE)


# --------------------------------------------------------------------------
# constants


def test_container_constants():
    config = dict(DEFAULT_CONFIG)
    for name, dn in CONTAINERS.items():
        assert config[name] == dn, name
    # every container is below cn=windows,cn=etc
    for name, dn in CONTAINERS.items():
        if name != 'container_windows':
            assert dn.endswith(CONTAINERS['container_windows'])


# --------------------------------------------------------------------------
# update files


class TestUpdateFile:
    @pytest.fixture(autouse=True)
    def updates(self, server):
        self.server = server
        self.all_updates = parse_update(server, UPDATE_PATH)
        self.entries = by_dn(self.all_updates)
        self.schema_attrs, self.schema_ocs = parsed_schema_file(SCHEMA_PATH)

    def entry(self, dn):
        return self.entries[DN(dn)]

    def test_parses(self):
        assert len(self.entries) > 30
        for update in self.all_updates:
            assert set(update) <= {'dn', 'default', 'updates', 'plugin'}

    def test_unknown_substitution_is_rejected(self, server):
        sub = dict(SUB_DICT)
        del sub['FQDN']
        with pytest.raises(server.BadSyntax):
            parse_update(server, UPDATE_PATH, sub)

    def test_only_basic_substitutions(self):
        with open(UPDATE_PATH) as f:
            text = f.read()
        assert set(re.findall(r'\$(\w+)', text)) == {'SUFFIX', 'REALM',
                                                     'FQDN'}
        assert 'eval(' not in text

    def test_plugin_is_last_and_registered(self):
        last = self.all_updates[-1]
        assert last == {'plugin': 'update_fng_windows'}
        plugins = [u['plugin'] for u in self.all_updates if 'plugin' in u]
        assert plugins == ['update_fng_windows']
        from ipalib import Updater
        registered = [p['plugin'] for p in plugin_mod.register]
        assert registered == [plugin_mod.update_fng_windows]
        assert issubclass(plugin_mod.update_fng_windows, Updater)

    def test_all_dns_inside_suffix_or_config(self):
        for dn in self.entries:
            assert (dn.endswith(SUFFIX) or dn.endswith(DN('cn=config'))), dn

    def test_containers(self):
        config = dict(DEFAULT_CONFIG)
        for name in CONTAINERS:
            update = self.entries[DN(config[name], SUFFIX)]
            d = defaults(update)
            assert 'nscontainer' in [v.lower() for v in d['objectclass']]
            assert d['cn'] == [config[name][0].value]

    def test_config_defaults(self):
        update = self.entries[DN(CONTAINERS['container_windows'], SUFFIX)]
        d = defaults(update)
        assert sorted(v.lower() for v in d.pop('objectclass')) == [
            'fngwindowsconfig', 'nscontainer', 'top']
        assert d.pop('cn') == ['windows']
        assert d == CONFIG_DEFAULTS
        # admin values survive upgrades: nothing but default lines
        assert not update.get('updates')
        config_attrs = {a.lower() for a in CONFIG_ATTRS}
        assert set(CONFIG_DEFAULTS) <= config_attrs

    def test_default_values_fit_single_valued_attributes(self):
        single = {a.names[0].lower() for a, _raw in self.schema_attrs
                  if a.single_value}
        for dn, update in self.entries.items():
            for attr, values in defaults(update).items():
                if attr in single:
                    assert len(values) == 1, (dn, attr)

    def test_objectclasses_exist(self):
        known = {o.names[0].lower() for o, _raw in self.schema_ocs}
        for path in other_schema_files():
            for kind, value in schema_lines(path):
                if kind == 'objectclasses':
                    known.update(n.lower() for n in re.findall(
                        r"'([^']*)'", value.split(' DESC ')[0]))
        if not os.path.isdir(DIRSRV_SCHEMA_DIR):
            known.update({'top', 'nscontainer', 'account', 'nsmemberof',
                          'nsindex', 'groupofnames', 'nsldapifixedauthmap'})
        for dn, update in self.entries.items():
            for oc in defaults(update).get('objectclass', []):
                assert oc.lower() in known, (dn, oc)

    def test_sysaccount(self):
        update = self.entries[WINENROLL_DN]
        d = defaults(update)
        assert sorted(v.lower() for v in d['objectclass']) == [
            'account', 'nsmemberof', 'top']
        assert d['uid'] == ['fng-winenroll']
        # no password: no simple bind is possible
        assert 'userpassword' not in d
        assert not [a for a in actions(update) if a[1] == 'userpassword']
        assert plugin_mod.winenroll_dn(SUFFIX) == WINENROLL_DN

    def test_hbac_services(self):
        for name, description in HBAC_SERVICES.items():
            d = defaults(self.entries[hbacsvc_dn(name)])
            assert sorted(v.lower() for v in d['objectclass']) == [
                'ipahbacservice', 'ipaobject']
            assert d['cn'] == [name]
            assert d['description'] == [description]
            assert d['ipauniqueid'] == ['autogenerate']
        group = self.entries[DN(('cn', 'windows'), ('cn', 'hbacservicegroups'),
                                ('cn', 'hbac'), SUFFIX)]
        d = defaults(group)
        assert sorted(v.lower() for v in d['objectclass']) == [
            'groupofnames', 'ipahbacservicegroup', 'ipaobject', 'nestedgroup',
            'top']
        assert d['description'] == ['Windows integration services']
        assert members(group) == {hbacsvc_dn(n) for n in HBAC_SERVICES}
        # no HBAC rule is added
        for dn in self.entries:
            assert not dn.endswith(DN(('cn', 'hbac'), SUFFIX)) or (
                'hbacservice' in str(dn))

    def test_privileges(self):
        found = set()
        for dn, update in self.entries.items():
            if dn.endswith(DN(('cn', 'privileges'), ('cn', 'pbac'), SUFFIX)):
                d = defaults(update)
                if not d:
                    continue  # existing privilege, extended only
                name = d['cn'][0]
                found.add(name)
                assert dn == privilege_dn(name)
                assert sorted(v.lower() for v in d['objectclass']) == [
                    'groupofnames', 'nestedgroup', 'top']
                assert d['description']
        assert found == PRIVILEGES

    def test_roles_and_privilege_membership(self):
        found = set()
        for dn, update in self.entries.items():
            if dn.endswith(DN(('cn', 'roles'), ('cn', 'accounts'), SUFFIX)):
                d = defaults(update)
                found.add(d['cn'][0])
                assert dn == role_dn(d['cn'][0])
                assert sorted(v.lower() for v in d['objectclass']) == [
                    'groupofnames', 'nestedgroup', 'top']
        assert found == set(ROLES)

        granted = {}
        for dn, update in self.entries.items():
            if dn.endswith(DN(('cn', 'privileges'), ('cn', 'pbac'), SUFFIX)):
                for member in members(update):
                    granted.setdefault(member, set()).add(dn[0].value)
        for role, privileges in ROLES.items():
            assert granted.pop(role_dn(role)) == privileges, role
        # admins hold every Windows privilege except the internal one,
        # following 91-admins-privileges.update
        assert granted.pop(ADMINS_DN) == (
            PRIVILEGES - {'Windows Enrollment Agent'})
        assert not granted
        # "Windows Policy Administrators (Unrestricted)" is in no role
        unrestricted = members(self.entries[privilege_dn(
            'Windows Policy Administrators (Unrestricted)')])
        assert unrestricted == {ADMINS_DN}

    def test_role_members(self):
        for role in ROLES:
            update = self.entries[role_dn(role)]
            if role == 'Windows Enrollment Service':
                assert members(update) == {WINENROLL_DN}
            else:
                assert members(update) == set()
        agent = members(self.entries[privilege_dn('Windows Enrollment Agent')])
        assert agent == {role_dn('Windows Enrollment Service')}

    def test_members_created_before_groups(self):
        """memberOf is computed at write time: members must exist first"""
        order = {}
        for i, update in enumerate(self.all_updates):
            if 'dn' in update and update.get('default'):
                order.setdefault(update['dn'], i)
        for i, update in enumerate(self.all_updates):
            if 'dn' not in update:
                continue
            for member in members(update):
                if member in order:
                    assert order[member] < i, (update['dn'], member)

    def test_indexes(self):
        index_base = DN(('cn', 'index'), ('cn', 'userRoot'),
                        ('cn', 'ldbm database'), ('cn', 'plugins'),
                        ('cn', 'config'))
        expected = {
            'fngWinDeviceId': {'eq'},
            'fngWinNetbiosName': {'eq'},
            'fngWinEnrollTokenHostgroup': {'eq', 'pres'},
        }
        found = {}
        for dn, update in self.entries.items():
            if dn.endswith(index_base):
                name = dn[0].value
                d = defaults(update)
                assert sorted(v.lower() for v in d['objectclass']) == [
                    'nsindex', 'top']
                assert d['nssystemindex'] == ['false']
                assert ('only', 'cn', name) in actions(update)
                found[name] = {v for a, attr, v in actions(update, 'add')
                               if attr == 'nsindextype'}
        assert found == expected

    def test_referint(self):
        update = self.entries[DN(('cn', 'referential integrity postoperation'),
                                 ('cn', 'plugins'), ('cn', 'config'))]
        assert actions(update) == [
            ('add', 'referint-membership-attr', 'fngwinenrolltokenhostgroup')]
        # 25-referint.update: eq and pres indexes are required for every
        # referint attribute
        index = self.entries[DN(('cn', 'fngWinEnrollTokenHostgroup'),
                                ('cn', 'index'), ('cn', 'userRoot'),
                                ('cn', 'ldbm database'), ('cn', 'plugins'),
                                ('cn', 'config'))]
        assert {v for a, attr, v in actions(index, 'add')} == {'eq', 'pres'}

    def test_acis(self):
        update = self.entries[SUFFIX]
        acis = [v for a, attr, v in actions(update)]
        assert [a for a, attr, v in actions(update)] == ['add'] * 4
        assert {attr for a, attr, v in actions(update)} == {'aci'}
        parsed = [ACI(aci) for aci in acis]
        enroll = 'ldap:///%s' % WINENROLL_DN
        schema_names = {a.names[0].lower() for a, _raw in self.schema_attrs}
        for aci, raw in zip(parsed, acis):
            assert aci.action == 'deny', raw
            assert raw.count('(') == raw.count(')'), raw
            assert 'version 3.0;' in raw
            if 'targetattr' in aci.target:
                for attr in aci.target['targetattr']['expression']:
                    assert attr.lower() in schema_names, (raw, attr)
        a1, a2, a3, a4 = parsed
        assert a1.target['targetattr']['expression'] == ['fngWinKeyPrivate']
        assert set(a1.permissions) == {'read', 'search', 'compare', 'write'}
        assert a2.target['target']['expression'] == (
            'ldap:///%s' % DN(('cn', '*'), CONTAINERS['container_winkeys'],
                              SUFFIX))
        assert set(a2.permissions) == {'add', 'delete'}
        assert a3.target['targetattr']['expression'] == ['fngWinEscrowAudit']
        assert set(a3.permissions) == {'write'}
        for aci in (a1, a2, a3):
            assert aci.bindrule['keyword'] == 'userdn'
            assert aci.bindrule['operator'] == '!='
            assert aci.bindrule['expression'] == enroll
            assert not aci.absolute
        assert {a.lower() for a in a4.target['targetattr']['expression']} == (
            A4_ATTRS)
        assert set(a4.permissions) == {'read', 'search', 'compare'}
        assert a4.bindrule['operator'] == '!='
        assert a4.bindrule['expression'] == 'ldap:///all'
        assert a4.absolute

    def test_capability_markers(self):
        masters = DN(('cn', FQDN), ('cn', 'masters'), ('cn', 'ipa'),
                     ('cn', 'etc'), SUFFIX)
        kdc = self.entries[DN(('cn', 'KDC'), masters)]
        http = self.entries[DN(('cn', 'HTTP'), masters)]
        assert actions(kdc) == [
            ('addifexist', 'ipaconfigstring', 'fngWindowsHbac')]
        assert actions(http) == [
            ('addifexist', 'ipaconfigstring', 'fngWindowsApi')]
        # never create a service entry (it would lack startOrder)
        assert not kdc.get('default') and not http.get('default')

    def test_existing_entries_are_only_extended(self):
        """Entries of other components are never created or rewritten"""
        own_prefixes = (
            DN(CONTAINERS['container_windows'], SUFFIX),
            WINENROLL_DN,
        )
        for dn, update in self.entries.items():
            if update.get('default'):
                continue
            assert not any(dn.endswith(p) for p in own_prefixes), dn
            for action, attr, _value in actions(update):
                assert action in ('add', 'addifexist'), (dn, action)

    def test_no_ntlm_or_rc4(self):
        with open(UPDATE_PATH) as f:
            text = f.read().lower()
        for word in ('rc4', 'arcfour', 'ntlm', 'nthash', 'ipanthash',
                     'des-cbc', 'des3'):
            assert word not in text, word


class TestPostUpdateFile:
    def test_parses_and_grants_hostgroup_membership(self, server):
        updates = parse_update(server, POST_UPDATE_PATH)
        assert len(updates) == 1
        [update] = updates
        assert update['dn'] == DN(
            ('cn', 'System: Modify Hostgroup Membership'),
            ('cn', 'permissions'), ('cn', 'pbac'), SUFFIX)
        assert not update.get('default')
        assert actions(update) == [
            ('addifexist', 'member',
             str(privilege_dn('Windows Enrollment Agent')))]

    def test_permission_is_a_managed_hostgroup_permission(self):
        """The name must match ipaserver/plugins/hostgroup.py"""
        names = _dict_keys_in(os.path.join(TOP, 'ipaserver', 'plugins',
                                           'hostgroup.py'))
        assert 'System: Modify Hostgroup Membership' in names


def _dict_keys_in(path):
    with open(path) as f:
        tree = ast.parse(f.read(), path)
    keys = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for key in node.keys:
                if isinstance(key, ast.Constant) and isinstance(key.value,
                                                                str):
                    keys.add(key.value)
    return keys


def _default_privileges_in(path):
    """Literal default_privileges values of all managed permissions"""
    with open(path) as f:
        tree = ast.parse(f.read(), path)
    names = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        for key, value in zip(node.keys, node.values):
            if (isinstance(key, ast.Constant)
                    and key.value == 'default_privileges'
                    and isinstance(value, (ast.Set, ast.List, ast.Tuple))):
                for elt in value.elts:
                    if isinstance(elt, ast.Constant):
                        names.add(elt.value)
    return names


def test_win_plugin_default_privileges_exist(server):
    """Privileges named by the win* managed permissions are created here"""
    paths = sorted(glob.glob(os.path.join(TOP, 'ipaserver', 'plugins',
                                          'win*.py')))
    referenced = set()
    for path in paths:
        referenced |= _default_privileges_in(path)
    if not referenced:
        pytest.skip('no win* managed permissions in the tree yet')
    created = set()
    for update in parse_update(server, UPDATE_PATH):
        name = DN(update['dn'])[0].value if 'dn' in update else None
        if name and DN(update['dn']).endswith(
                DN(('cn', 'privileges'), ('cn', 'pbac'), SUFFIX)):
            created.add(name)
    missing = referenced - created
    assert not missing, sorted(missing)


class TestUpdateOrdering:
    """ipa-ldap-updater applies the update files sorted by file name"""

    @pytest.fixture(autouse=True)
    def files(self):
        self.files = sorted(os.path.basename(p) for p in glob.glob(
            os.path.join(UPDATES_DIR, '*.update')))

    def pos(self, name):
        return self.files.index(name)

    def test_main_file_order(self):
        pos = self.pos(UPDATE_FILE)
        for earlier in ('05-pre_upgrade_plugins.update', '20-indices.update',
                        '20-aci.update', '21-deny-anonymous-modify.update',
                        '25-referint.update', '45-roles.update',
                        '50-hbacservice.update', '55-pbacmemberof.update'):
            assert self.pos(earlier) < pos, earlier
        assert pos < self.pos('90-post_upgrade_plugins.update')

    def test_post_file_order(self):
        post = self.pos(POST_UPDATE_FILE)
        assert self.pos('90-post_upgrade_plugins.update') < post
        with open(os.path.join(UPDATES_DIR,
                               '90-post_upgrade_plugins.update')) as f:
            assert re.search(r'^plugin:\s*update_managed_permissions\s*$',
                             f.read(), re.MULTILINE)

    def test_referint_migration_precedes(self):
        with open(os.path.join(UPDATES_DIR,
                               '05-pre_upgrade_plugins.update')) as f:
            assert re.search(r'^plugin:\s*update_referint\s*$', f.read(),
                             re.MULTILINE)

    def test_in_makefile(self):
        with open(os.path.join(UPDATES_DIR, 'Makefile.am')) as f:
            makefile = f.read()
        for name in (UPDATE_FILE, POST_UPDATE_FILE):
            assert re.search(r'^\s+%s\s+\\$' % re.escape(name), makefile,
                             re.MULTILINE), name


# --------------------------------------------------------------------------
# update plugin


def b64url_decode(value):
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))


def rfc7638_thumbprint(public_jwk):
    """Independent RFC 7638 implementation for EC keys"""
    members = {k: public_jwk[k] for k in ('crv', 'kty', 'x', 'y')}
    data = json.dumps(members, sort_keys=True, separators=(',', ':'))
    digest = hashlib.sha256(data.encode('utf-8')).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')


class TestAutobindMap:
    def test_build(self):
        update = plugin_mod.build_autobind_update(SUFFIX, 389, 388)
        assert update['dn'] == DN('cn=fng-winenroll,cn=auto_bind,cn=config')
        assert defaults(update) == {
            'objectclass': ['top', 'nsLDAPIFixedAuthMap'],
            'cn': ['fng-winenroll'],
        }
        assert actions(update) == [
            ('only', 'uidnumber', '389'),
            ('only', 'gidnumber', '388'),
            ('only', 'nsslapd-authenticateasdn', str(WINENROLL_DN)),
        ]
        for item in update['default'] + update['updates']:
            assert isinstance(item['value'], bytes)

    def test_matches_update_file_syntax(self, server, tmp_path):
        """The returned update equals the parse of the equivalent text"""
        path = tmp_path / 'autobind.update'
        path.write_text(
            'dn: cn=fng-winenroll,cn=auto_bind,cn=config\n'
            'default: objectClass: top\n'
            'default: objectClass: nsLDAPIFixedAuthMap\n'
            'default: cn: fng-winenroll\n'
            'only: uidNumber: 389\n'
            'only: gidNumber: 388\n'
            'only: nsslapd-authenticateAsDN: '
            'uid=fng-winenroll,cn=sysaccounts,cn=etc,$SUFFIX\n')
        [parsed] = parse_update(server, str(path))
        assert plugin_mod.build_autobind_update(SUFFIX, 389, 388) == parsed

    def test_triggers_ldapi_reload(self, server):
        """LDAPUpdate reloads the LDAPI mappings for this update"""
        update = plugin_mod.build_autobind_update(SUFFIX, 389, 388)
        assert update['dn'].endswith(server.LDAPUpdate.ldapi_autobind_suffix)
        ocs = [item['value'] for item in update['default']
               if item['attr'] == 'objectClass']
        # _run_updates compares the decoded value exactly
        assert b'nsLDAPIFixedAuthMap' in ocs

    @pytest.mark.parametrize('uid, gid', [(0, 388), (389, 0), (-1, 1)])
    def test_never_maps_root(self, uid, gid):
        with pytest.raises(ValueError):
            plugin_mod.build_autobind_update(SUFFIX, uid, gid)

    def test_rejects_non_integer(self):
        with pytest.raises(TypeError):
            plugin_mod.build_autobind_update(SUFFIX, '389', 388)


class TestKeys:
    @pytest.mark.parametrize('purpose, curve, crv', [
        ('escrow', ec.SECP384R1, 'P-384'),
        ('enroll-signing', ec.SECP256R1, 'P-256'),
    ])
    def test_generate(self, purpose, curve, crv):
        key = plugin_mod.generate_key(purpose)
        public = key['public_jwk']
        assert set(public) == {'kty', 'crv', 'x', 'y', 'kid'}
        assert public['kty'] == 'EC' and public['crv'] == crv
        assert key['kid'] == public['kid'] == rfc7638_thumbprint(public)
        assert re.match(r'^[A-Za-z0-9_-]{43}$', key['kid'])

        private = serialization.load_der_private_key(key['private_der'],
                                                     password=None)
        assert isinstance(private.curve, curve)
        numbers = private.public_key().public_numbers()
        size = (curve.key_size + 7) // 8
        assert b64url_decode(public['x']) == numbers.x.to_bytes(size, 'big')
        assert b64url_decode(public['y']) == numbers.y.to_bytes(size, 'big')
        # unencrypted PKCS#8 (design 4.1, attribute 40)
        assert key['private_der'] == private.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())

    def test_keys_are_fresh(self):
        kids = {plugin_mod.generate_key('escrow')['kid'] for _i in range(3)}
        assert len(kids) == 3

    def test_unknown_purpose(self):
        with pytest.raises(ValueError):
            plugin_mod.generate_key('signing')

    def test_jwcrypto_thumbprint_agrees(self):
        jwk = pytest.importorskip('jwcrypto.jwk')
        public = plugin_mod.generate_key('escrow')['public_jwk']
        key = jwk.JWK(**{k: public[k] for k in ('kty', 'crv', 'x', 'y')})
        assert key.thumbprint() == public['kid']

    @pytest.mark.parametrize('purpose', ['escrow', 'enroll-signing'])
    def test_keys_load_with_api_helpers(self, purpose):
        """Contract (design 17.2): the API's key helpers accept the keys

        The update plugin creates the initial keys, the API rotates them;
        both must produce identical JWKs and kids.
        """
        try:
            wincrypto = importlib.import_module('ipaserver.plugins.wincrypto')
        except ImportError as e:
            pytest.skip('ipaserver.plugins.wincrypto not available: %s' % e)
        helpers = ('load_public_key', 'load_private_key', 'key_id',
                   'public_jwk_json', 'canonical_json')
        if not all(hasattr(wincrypto, name) for name in helpers):
            pytest.skip('wincrypto key helpers not available yet')
        key = plugin_mod.generate_key(purpose)
        text = plugin_mod.canonical_json(key['public_jwk']).decode('utf-8')
        public = wincrypto.load_public_key(text, purpose)
        private = wincrypto.load_private_key(key['private_der'], purpose)
        assert wincrypto.key_id(public) == key['kid']
        assert wincrypto.key_id(private) == key['kid']
        assert wincrypto.public_jwk_json(private) == text
        assert wincrypto.canonical_json(key['public_jwk']) == (
            plugin_mod.canonical_json(key['public_jwk']))

    def test_canonical_json(self):
        assert plugin_mod.canonical_json({'b': 1, 'a': 'ä'}) == (
            '{"a":"ä","b":1}'.encode('utf-8'))

    @pytest.mark.parametrize('mode, purposes', [
        (None, ('escrow', 'enroll-signing')),
        ('server', ('escrow', 'enroll-signing')),
        ('SERVER', ('escrow', 'enroll-signing')),
        ('offline', ('enroll-signing',)),
    ])
    def test_required_purposes(self, mode, purposes):
        assert plugin_mod.required_purposes(mode) == purposes

    def test_select_key_id(self):
        def entry(cn, created):
            return {'cn': [cn],
                    'fngwinkeycreated': [created] if created else []}
        assert plugin_mod.select_key_id([]) is None
        assert plugin_mod.select_key_id([
            entry('b', '20260101000000Z'), entry('a', '20261001000000Z'),
        ]) == 'a'
        # ties and missing times are ordered by cn
        assert plugin_mod.select_key_id([
            entry('a', '20261001000000Z'), entry('c', '20261001000000Z'),
        ]) == 'c'
        assert plugin_mod.select_key_id([entry('b', None),
                                         entry('a', None)]) == 'b'
        # ldap2 decodes GeneralizedTime to datetime
        assert plugin_mod.select_key_id([
            entry('a', datetime.datetime(2026, 10, 1)),
            entry('b', datetime.datetime(2026, 1, 1)),
        ]) == 'a'

    def test_generalized_time(self):
        assert plugin_mod.generalized_time(0) == '19700101000000Z'


# A minimal stand-in for ldap2, sufficient for update_fng_windows


class FakeEntry(dict):
    def __init__(self, dn, attrs=None):
        super().__init__()
        self.dn = DN(dn)
        for k, v in (attrs or {}).items():
            self[k] = v

    def __setitem__(self, key, value):
        super().__setitem__(key.lower(), list(value))

    def __getitem__(self, key):
        return super().__getitem__(key.lower())

    def get(self, key, default=None):
        return super().get(key.lower(), default)

    def __contains__(self, key):
        return super().__contains__(key.lower())


class FakeLDAP:
    SCOPE_ONELEVEL = 1

    def __init__(self):
        self.entries = {}
        self.adds = []
        self.updates = []

    def put(self, dn, **attrs):
        self.entries[DN(dn)] = FakeEntry(dn, attrs)

    def get_entry(self, dn, attrs_list=None):
        try:
            entry = self.entries[DN(dn)]
        except KeyError:
            raise errors.NotFound(reason=str(dn)) from None
        result = FakeEntry(entry.dn)
        for k, v in entry.items():
            if attrs_list is None or k in {a.lower() for a in attrs_list}:
                result[k] = v
        return result

    def get_entries(self, base_dn, scope, filter, attrs_list):
        assert scope == self.SCOPE_ONELEVEL
        assert filter == '(objectclass=fngwinkey)'
        result = [
            self.get_entry(dn, attrs_list) for dn, e in self.entries.items()
            if len(dn) == len(base_dn) + 1 and dn.endswith(base_dn)
            and 'fngwinkey' in [o.lower() for o in e.get('objectclass', [])]
        ]
        if not result:
            raise errors.NotFound(reason='no keys')
        return result

    def make_entry(self, dn, **attrs):
        return FakeEntry(dn, attrs)

    def add_entry(self, entry):
        if entry.dn in self.entries:
            raise errors.DuplicateEntry()
        if DN(entry.dn[1:]) not in self.entries:
            raise errors.NotFound(reason='parent of %s' % entry.dn)
        self.entries[entry.dn] = FakeEntry(entry.dn, dict(entry))
        self.adds.append(entry.dn)

    def update_entry(self, entry):
        stored = self.entries[entry.dn]
        changed = False
        for k, v in entry.items():
            if stored.get(k) != v:
                stored[k] = v
                changed = True
        if not changed:
            raise errors.EmptyModlist()
        self.updates.append(entry.dn)


CONFIG_DN = DN(CONTAINERS['container_windows'], SUFFIX)
KEYS_DN = DN(CONTAINERS['container_winkeys'], SUFFIX)


class TestUpdatePlugin:
    @pytest.fixture(autouse=True)
    def setup(self, monkeypatch):
        self.ldap = FakeLDAP()
        self.ldap.put(CONFIG_DN, objectclass=['top', 'nsContainer',
                                              'fngWindowsConfig'],
                      cn=['windows'], fngwinescrowmode=['server'])
        self.ldap.put(KEYS_DN, objectclass=['top', 'nsContainer'],
                      cn=['keys'])
        env = types.SimpleNamespace(
            basedn=SUFFIX, host=FQDN,
            container_windows=CONTAINERS['container_windows'],
            container_winkeys=CONTAINERS['container_winkeys'])
        self.api = types.SimpleNamespace(
            env=env, Backend=types.SimpleNamespace(ldap2=self.ldap))
        monkeypatch.setattr(plugin_mod, 'IPAAPI_USER',
                            types.SimpleNamespace(uid=389))
        monkeypatch.setattr(plugin_mod, 'IPAAPI_GROUP',
                            types.SimpleNamespace(gid=388))

    def run(self):
        return plugin_mod.update_fng_windows(self.api).execute()

    def keys(self):
        return {dn: e for dn, e in self.ldap.entries.items()
                if dn.endswith(KEYS_DN) and dn != KEYS_DN}

    def config(self):
        return self.ldap.entries[CONFIG_DN]

    def test_fresh_server(self):
        restart, updates = self.run()
        assert restart is False
        assert updates == [plugin_mod.build_autobind_update(SUFFIX, 389, 388)]

        keys = self.keys()
        assert len(keys) == 2
        by_purpose = {e['fngwinkeypurpose'][0]: e for e in keys.values()}
        assert set(by_purpose) == {'escrow', 'enroll-signing'}
        for purpose, entry in by_purpose.items():
            kid = entry['cn'][0]
            assert entry.dn == DN(('cn', kid), KEYS_DN)
            assert entry['objectclass'] == ['top', 'fngWinKey']
            public = json.loads(entry['fngwinkeypublic'][0])
            assert public['kid'] == kid == rfc7638_thumbprint(public)
            assert entry['fngwinkeypublic'][0].encode('utf-8') == (
                plugin_mod.canonical_json(public))
            private = serialization.load_der_private_key(
                entry['fngwinkeyprivate'][0], password=None)
            assert private.curve.name == {
                'escrow': 'secp384r1', 'enroll-signing': 'secp256r1'}[purpose]
            assert re.match(r'^\d{14}Z$', entry['fngwinkeycreated'][0])
        assert self.config()['fngwinescrowkeyid'] == [
            by_purpose['escrow']['cn'][0]]
        assert self.config()['fngwinenrollkeyid'] == [
            by_purpose['enroll-signing']['cn'][0]]

    def test_idempotent(self):
        self.run()
        keys = dict(self.keys())
        config = dict(self.config())
        adds, updates = len(self.ldap.adds), len(self.ldap.updates)
        self.run()
        assert self.keys() == keys
        assert dict(self.config()) == config
        assert (len(self.ldap.adds), len(self.ldap.updates)) == (adds,
                                                                 updates)

    def test_offline_mode_creates_no_escrow_key(self):
        self.config()['fngwinescrowmode'] = ['offline']
        self.run()
        purposes = [e['fngwinkeypurpose'][0] for e in self.keys().values()]
        assert purposes == ['enroll-signing']
        assert 'fngwinescrowkeyid' not in self.config()
        assert 'fngwinenrollkeyid' in self.config()

    def test_missing_escrow_mode_means_server(self):
        del self.config()['fngwinescrowmode']
        self.run()
        assert len(self.keys()) == 2

    def test_existing_keys_are_selected_not_replaced(self):
        for cn, purpose, created in (
                ('old', 'escrow', '20260101000000Z'),
                ('new', 'escrow', '20261001000000Z'),
                ('sig', 'enroll-signing', '20260101000000Z')):
            self.ldap.put(DN(('cn', cn), KEYS_DN),
                          objectclass=['top', 'fngWinKey'], cn=[cn],
                          fngwinkeypurpose=[purpose],
                          fngwinkeycreated=[created])
        self.run()
        assert len(self.keys()) == 3
        assert self.config()['fngwinescrowkeyid'] == ['new']
        assert self.config()['fngwinenrollkeyid'] == ['sig']

    def test_selected_kid_is_never_replaced(self, caplog):
        self.config()['fngwinescrowkeyid'] = ['Dangling']
        self.config()['fngwinenrollkeyid'] = ['AlsoDangling']
        with caplog.at_level(logging.WARNING):
            self.run()
        assert self.keys() == {}
        assert self.config()['fngwinescrowkeyid'] == ['Dangling']
        assert self.config()['fngwinenrollkeyid'] == ['AlsoDangling']
        assert 'does not name an existing key' in caplog.text

    def test_kid_comparison_is_case_sensitive(self, caplog):
        self.ldap.put(DN(('cn', 'AbC'), KEYS_DN),
                      objectclass=['top', 'fngWinKey'], cn=['AbC'],
                      fngwinkeypurpose=['escrow'])
        self.config()['fngwinescrowkeyid'] = ['abc']
        with caplog.at_level(logging.WARNING):
            self.run()
        assert 'key id abc does not name an existing key' in caplog.text

    def test_missing_config(self, caplog):
        del self.ldap.entries[CONFIG_DN]
        with caplog.at_level(logging.ERROR):
            _restart, updates = self.run()
        assert self.keys() == {}
        assert len(updates) == 1  # the autobind map is still created
        assert 'not found' in caplog.text

    def test_missing_keys_container(self, caplog):
        del self.ldap.entries[KEYS_DN]
        with caplog.at_level(logging.ERROR):
            self.run()
        assert 'Failed to create the Windows' in caplog.text
        assert 'fngwinescrowkeyid' not in self.config()

    def test_missing_ipaapi_user(self, monkeypatch, caplog):
        class Missing:
            @property
            def uid(self):
                raise ValueError("user 'ipaapi' not found")
        monkeypatch.setattr(plugin_mod, 'IPAAPI_USER', Missing())
        with caplog.at_level(logging.ERROR):
            _restart, updates = self.run()
        assert updates == []
        assert len(self.keys()) == 2
        assert 'autobind' in caplog.text

    def test_no_key_material_in_logs(self, caplog):
        with caplog.at_level(logging.DEBUG):
            self.run()
        for entry in self.keys().values():
            der = entry['fngwinkeyprivate'][0]
            private = serialization.load_der_private_key(der, password=None)
            d = private.private_numbers().private_value
            for secret in (base64.b64encode(der).decode(),
                           base64.urlsafe_b64encode(der).decode(),
                           str(d), '%x' % d):
                assert secret[:24] not in caplog.text
            assert entry['cn'][0] in caplog.text  # identifiers are logged
