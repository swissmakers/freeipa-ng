#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
freeipa-ng Windows integration: the policy item model and the GPO bundle
parsers and writers (design doc/ng/windows-design.md, sections 8.2, 8.3,
8.4 and 9).

This is a helper module without plugins (no ``register``).  It is pure
Python with no LDAP or API access.  The server is the only parser of
Registry.pol, GptTmpl.inf and audit.csv; every parser is strict and raises
``BundleError`` (a ``ValueError``) with the file and the byte offset or line
of the first violation.  Unknown but harmless content produces warnings.

Items are plain dicts in the normalized form of section 8.2.  Their
canonical JSON encoding is what ``fngWinPolicyItem`` stores.
"""

import base64
import binascii
import csv
import hashlib
import io
import ipaddress
import json
import re
import struct
import zipfile
import zlib

from cryptography import x509
from cryptography.hazmat.primitives import serialization

# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------

MAX_ITEM_SIZE = 64 * 1024
MAX_ITEMS_PER_POLICY = 2000
MAX_EXPANDED_ITEMS = 5000
MAX_BUNDLE_SIZE = 1024 * 1024
MAX_ZIP_ENTRIES = 64
MAX_ZIP_ENTRY_SIZE = 1024 * 1024
MAX_ZIP_TOTAL_SIZE = 4 * 1024 * 1024
MAX_ZIP_RATIO = 100
MAX_POL_SIZE = 1024 * 1024
MAX_POL_ENTRIES = 10000
MAX_POL_KEY = 512
MAX_VALUE_NAME = 255
MAX_POL_DATA = 64 * 1024
MAX_MULTI_SZ = 256
MAX_INF_SIZE = 256 * 1024
MAX_INF_LINE = 8 * 1024
MAX_INF_LINES = 5000
MAX_CSV_SIZE = 256 * 1024
MAX_CSV_ROWS = 1000

# ---------------------------------------------------------------------------
# Item model constants (section 8.3)
# ---------------------------------------------------------------------------

ITEM_TYPES = (
    'registry', 'secedit', 'audit', 'firewall', 'service',
    'certificate-trust', 'drive-map',
    'browser-sso', 'ntlm-restrict', 'inactivity-lock',
)
PRESET_TYPES = ('browser-sso', 'ntlm-restrict', 'inactivity-lock')
RESERVED_TYPES = ('script', 'package', 'printer', 'admx', 'csp')

REG_ACTIONS = ('set', 'set_if_absent', 'delete', 'delete_all_values',
               'delete_key', 'create_key')
KEY_ACTIONS = ('delete_all_values', 'delete_key', 'create_key')
REG_VTYPES = ('REG_SZ', 'REG_EXPAND_SZ', 'REG_MULTI_SZ', 'REG_DWORD',
              'REG_QWORD', 'REG_BINARY')
OP_RANK = {
    'delete_key': 0, 'create_key': 1, 'delete_all_values': 2, 'delete': 3,
    'set_if_absent': 4, 'set': 5,
}

SECEDIT_SECTIONS = ('System Access', 'Event Audit', 'Privilege Rights',
                    'Registry Values')

SYSTEM_ACCESS_NAMES = (
    'MinimumPasswordAge', 'MaximumPasswordAge', 'MinimumPasswordLength',
    'PasswordComplexity', 'PasswordHistorySize', 'LockoutBadCount',
    'ResetLockoutCount', 'LockoutDuration', 'AllowAdministratorLockout',
    'RequireLogonToChangePassword', 'ForceLogoffWhenHourExpire',
    'NewAdministratorName', 'NewGuestName', 'EnableAdminAccount',
    'EnableGuestAccount', 'LSAAnonymousNameLookup',
)
EVENT_AUDIT_NAMES = (
    'AuditSystemEvents', 'AuditLogonEvents', 'AuditObjectAccess',
    'AuditPrivilegeUse', 'AuditPolicyChange', 'AuditAccountManage',
    'AuditProcessTracking', 'AuditDSAccess', 'AuditAccountLogon',
)
PRIVILEGE_RIGHT_NAMES = (
    'SeAssignPrimaryTokenPrivilege', 'SeAuditPrivilege',
    'SeBackupPrivilege', 'SeChangeNotifyPrivilege',
    'SeCreateGlobalPrivilege', 'SeCreatePagefilePrivilege',
    'SeCreatePermanentPrivilege', 'SeCreateSymbolicLinkPrivilege',
    'SeCreateTokenPrivilege', 'SeDebugPrivilege',
    'SeDelegateSessionUserImpersonatePrivilege',
    'SeEnableDelegationPrivilege', 'SeImpersonatePrivilege',
    'SeIncreaseBasePriorityPrivilege', 'SeIncreaseQuotaPrivilege',
    'SeIncreaseWorkingSetPrivilege', 'SeLoadDriverPrivilege',
    'SeLockMemoryPrivilege', 'SeMachineAccountPrivilege',
    'SeManageVolumePrivilege', 'SeProfileSingleProcessPrivilege',
    'SeRelabelPrivilege', 'SeRemoteShutdownPrivilege',
    'SeRestorePrivilege', 'SeSecurityPrivilege', 'SeShutdownPrivilege',
    'SeSyncAgentPrivilege', 'SeSystemEnvironmentPrivilege',
    'SeSystemProfilePrivilege', 'SeSystemtimePrivilege',
    'SeTakeOwnershipPrivilege', 'SeTcbPrivilege', 'SeTimeZonePrivilege',
    'SeTrustedCredManAccessPrivilege', 'SeUndockPrivilege',
    'SeUnsolicitedInputPrivilege',
    'SeBatchLogonRight', 'SeDenyBatchLogonRight',
    'SeDenyInteractiveLogonRight', 'SeDenyNetworkLogonRight',
    'SeDenyRemoteInteractiveLogonRight', 'SeDenyServiceLogonRight',
    'SeInteractiveLogonRight', 'SeNetworkLogonRight',
    'SeRemoteInteractiveLogonRight', 'SeServiceLogonRight',
)
_CANONICAL_NAMES = {
    'System Access': {n.lower(): n for n in SYSTEM_ACCESS_NAMES},
    'Event Audit': {n.lower(): n for n in EVENT_AUDIT_NAMES},
    'Privilege Rights': {n.lower(): n for n in PRIVILEGE_RIGHT_NAMES},
}

AUDIT_SETTINGS = ('none', 'success', 'failure', 'success_and_failure')
AUDIT_INCLUSION = {
    'none': 'No Auditing', 'success': 'Success', 'failure': 'Failure',
    'success_and_failure': 'Success and Failure',
}
FIREWALL_KEYWORDS = {k.lower(): k for k in
                     ('LocalSubnet', 'DNS', 'DHCP', 'DefaultGateway')}
FIREWALL_PROFILES = ('domain', 'private', 'public')
SERVICE_STARTS = ('automatic', 'automatic_delayed', 'manual', 'disabled')
SERVICE_STATES = ('running', 'stopped')
SERVICE_BLOCKLIST = frozenset(s.lower() for s in (
    'fng-agent', 'EventLog', 'RpcSs', 'RpcEptMapper', 'DcomLaunch',
    'SamSs', 'LSM', 'Winmgmt'))
CERT_STORES = ('Root', 'CA', 'TrustedPublisher', 'TrustedPeople')
BROWSERS = ('chrome', 'edge', 'firefox')

RESTRICTED_REG_PREFIXES = (
    'software\\policies\\',
    'software\\microsoft\\windows\\currentversion\\policies\\',
)
_HIVE_NAMES = frozenset((
    'hklm', 'hkey_local_machine', 'hkcu', 'hkey_current_user', 'hku',
    'hkey_users', 'hkcr', 'hkey_classes_root', 'machine', 'user'))

_ID_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,63}$')
_ORIGIN_RE = re.compile(
    r'^(manual|baseline|bundle:[\x20-\x7e]{1,256}|preset:[a-z-]{1,32})$')
_AUDIT_GUID_RE = re.compile(
    r'^\{0CCE92([1-4][0-9A-F])-69AE-11D9-BED3-505054503030\}$')
_FW_NAME_RE = re.compile(r'^[A-Za-z0-9 ._-]{1,128}$')
_SERVICE_RE = re.compile(r'^[A-Za-z0-9_.-]{1,256}$')
_PORTS_RE = re.compile(r'^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$')
_DRIVE_RE = re.compile(r'^[D-Z]:$')
_UNC_RE = re.compile(
    r'^\\\\([A-Za-z0-9.-]{1,255})\\([^\\/:*?"<>|\x00-\x1f]{1,80})'
    r'(\\[^\\/:*?"<>|\x00-\x1f]{1,255})*$')
_DOMAIN_PATTERN_RE = re.compile(r'^(\*\.)?[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*$')
_HOST_PATTERN_RE = re.compile(r'^[A-Za-z0-9*.-]{1,255}$')
_SID_ENTRY_RE = re.compile(r'^\*S-1-\d+(-\d+)+$')
_LOCAL_NAME_ENTRY_RE = re.compile(r'^[^,*"\x00-\x1f]{1,256}$')
_SA_VALUE_RE = re.compile(r'^(-?\d{1,10}|"[^"\x00-\x1f]{0,256}")$')
_PROGRAM_RE = re.compile(
    r'^([A-Za-z]:\\|%[A-Za-z0-9_]+%\\)[^\x00-\x1f"*?<>|]+$')


class BundleError(ValueError):
    """A strict-parser or item validation failure."""


def _err(path, where, message):
    if path and where:
        return BundleError('%s: %s: %s' % (path, where, message))
    if path:
        return BundleError('%s: %s' % (path, message))
    return BundleError(message)


# ---------------------------------------------------------------------------
# Item model: validation, normalization, precedence keys, classes
# ---------------------------------------------------------------------------

def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False).encode('utf-8')


def normalize_reg_key(key, what='key'):
    """Validate and normalize a registry key path relative to its hive.

    Runs of backslashes are collapsed; the key must not start or end with a
    backslash, must not name a hive, is at most 512 characters long and has
    components of 1-255 characters without NUL.
    """
    if not isinstance(key, str) or not key:
        raise BundleError('%s must be a non-empty string' % what)
    if '\x00' in key:
        raise BundleError('%s must not contain NUL' % what)
    key = re.sub(r'\\{2,}', r'\\', key)
    if key.startswith('\\') or key.endswith('\\'):
        raise BundleError('%s must not start or end with a backslash' % what)
    if len(key) > MAX_POL_KEY:
        raise BundleError('%s is longer than %d characters' % (
            what, MAX_POL_KEY))
    parts = key.split('\\')
    for part in parts:
        if not 0 < len(part) <= 255:
            raise BundleError('%s components must be 1-255 characters' % what)
    if parts[0].lower() in _HIVE_NAMES:
        raise BundleError('%s must be relative to the hive (no %s prefix)' % (
            what, parts[0]))
    return key


def _norm_controlset(lower_key):
    return re.sub(r'^system\\(currentcontrolset|controlset\d{3})\\',
                  r'system\\currentcontrolset\\', lower_key)


def is_blocked_key(key):
    """True for keys on the hard blocklist (section 8.3).

    ``SYSTEM\\CurrentControlSet\\Control\\Lsa\\Kerberos`` (owned by ksetup),
    ``SOFTWARE\\FreeIPA-ng``, the fng-agent service key, and the SAM and
    SECURITY hives.  ``ControlSetNNN`` is treated like CurrentControlSet.
    """
    lower = _norm_controlset(key.lower() + '\\')
    first = lower.split('\\', 1)[0]
    if first in ('sam', 'security'):
        return True
    for prefix in ('system\\currentcontrolset\\control\\lsa\\kerberos\\',
                   'software\\freeipa-ng\\',
                   'system\\currentcontrolset\\services\\fng-agent\\'):
        if lower.startswith(prefix):
            return True
    return False


def _check_str(value, what, maxlen, allow_empty=False):
    if not isinstance(value, str):
        raise BundleError('%s must be a string' % what)
    if not allow_empty and not value:
        raise BundleError('%s must not be empty' % what)
    if len(value) > maxlen:
        raise BundleError('%s is longer than %d characters' % (what, maxlen))
    if '\x00' in value:
        raise BundleError('%s must not contain NUL' % what)
    return value


def _check_bool(value, what):
    if not isinstance(value, bool):
        raise BundleError('%s must be a boolean' % what)
    return value


def _check_int(value, what, lo, hi):
    if not isinstance(value, int) or isinstance(value, bool):
        raise BundleError('%s must be an integer' % what)
    if not lo <= value <= hi:
        raise BundleError('%s must be between %d and %d' % (what, lo, hi))
    return value


def _check_list(value, what, maxlen):
    if not isinstance(value, list):
        raise BundleError('%s must be a list' % what)
    if len(value) > maxlen:
        raise BundleError('%s has more than %d entries' % (what, maxlen))
    return value


def _reg_data(vtype, data):
    what = 'data'
    if vtype in ('REG_SZ', 'REG_EXPAND_SZ'):
        return _check_str(data, what, 32767, allow_empty=True)
    if vtype == 'REG_MULTI_SZ':
        _check_list(data, what, MAX_MULTI_SZ)
        return [_check_str(s, 'data entry', 32767) for s in data]
    if vtype == 'REG_DWORD':
        return _check_int(data, what, 0, 2 ** 32 - 1)
    if vtype == 'REG_QWORD':
        return _check_int(data, what, 0, 2 ** 64 - 1)
    # REG_BINARY: base64
    if not isinstance(data, str):
        raise BundleError('REG_BINARY data must be base64 text')
    try:
        raw = base64.b64decode(data.encode('ascii'), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        raise BundleError('REG_BINARY data must be base64 text')
    if len(raw) > MAX_POL_DATA:
        raise BundleError('REG_BINARY data is larger than 64 KiB')
    return base64.b64encode(raw).decode('ascii')


def _norm_registry(item):
    out = {}
    key = normalize_reg_key(item.get('key'))
    if is_blocked_key(key):
        raise BundleError('key %s is on the blocklist' % key)
    out['key'] = key
    action = item.get('action', 'set')
    if action not in REG_ACTIONS:
        raise BundleError('action must be one of %s' % ', '.join(REG_ACTIONS))
    out['action'] = action
    if action in KEY_ACTIONS:
        if item.get('name', None) not in (None, ''):
            raise BundleError('name is not allowed for action %s' % action)
        if 'vtype' in item or 'data' in item:
            raise BundleError('vtype and data are not allowed for action %s'
                              % action)
        if action == 'delete_key' and '\\' not in key:
            raise BundleError('delete_key needs at least two key components')
        return out
    name = _check_str(item.get('name'), 'name', MAX_VALUE_NAME,
                      allow_empty=True)
    if name.startswith('**') or name.lower() in ('*values', '*key'):
        raise BundleError('value name %r is reserved' % name)
    out['name'] = name
    if action == 'delete':
        if 'vtype' in item or 'data' in item:
            raise BundleError('vtype and data are not allowed for delete')
        return out
    vtype = item.get('vtype')
    if vtype not in REG_VTYPES:
        raise BundleError('vtype must be one of %s' % ', '.join(REG_VTYPES))
    out['vtype'] = vtype
    if 'data' not in item:
        raise BundleError('data is required for action %s' % action)
    out['data'] = _reg_data(vtype, item['data'])
    return out


def _norm_secedit_registry_value(name, value):
    if not name.lower().startswith('machine\\'):
        raise BundleError('Registry Values names must start with MACHINE\\')
    path = normalize_reg_key(name[len('MACHINE\\'):], 'Registry Values name')
    if '\\' not in path:
        raise BundleError('Registry Values name needs a key and a value')
    if is_blocked_key(path.rsplit('\\', 1)[0]):
        raise BundleError('Registry Values key %s is on the blocklist' % path)
    m = re.match(r'^([12347]),(.*)$', value, re.S)
    if not m:
        raise BundleError('Registry Values value must be <type>,<data> with '
                          'type 1, 2, 3, 4 or 7')
    if m.group(1) == '4' and not re.match(r'^\d{1,10}$', m.group(2)):
        raise BundleError('REG_DWORD Registry Values data must be decimal')
    return 'MACHINE\\' + path, value


def _norm_privilege_value(value):
    entries = [e.strip() for e in value.split(',')] if value.strip() else []
    for entry in entries:
        if entry.startswith('*'):
            if not _SID_ENTRY_RE.match(entry):
                raise BundleError('invalid SID entry %r' % entry)
        elif not _LOCAL_NAME_ENTRY_RE.match(entry):
            raise BundleError('invalid account entry %r' % entry)
    return ','.join(entries)


def _norm_secedit(item):
    section = item.get('section')
    if section not in SECEDIT_SECTIONS:
        raise BundleError('section must be one of %s' %
                          ', '.join(SECEDIT_SECTIONS))
    name = _check_str(item.get('name'), 'name', 1024)
    value = _check_str(item.get('value'), 'value', 4096, allow_empty=True)
    if section == 'Registry Values':
        name, value = _norm_secedit_registry_value(name, value)
    else:
        canonical = _CANONICAL_NAMES[section].get(name.lower())
        if canonical is None:
            raise BundleError('%s is not an allowed %s setting' % (
                name, section))
        name = canonical
        if section == 'System Access':
            if not _SA_VALUE_RE.match(value):
                raise BundleError('%s must be an integer or a quoted string'
                                  % name)
        elif section == 'Event Audit':
            if value not in ('0', '1', '2', '3'):
                raise BundleError('%s must be 0, 1, 2 or 3' % name)
        else:
            value = _norm_privilege_value(value)
    return {'section': section, 'name': name, 'value': value}


def normalize_audit_guid(guid):
    if not isinstance(guid, str):
        raise BundleError('subcategory must be a GUID string')
    upper = guid.strip().upper()
    if not upper.startswith('{'):
        upper = '{' + upper + '}'
    m = _AUDIT_GUID_RE.match(upper)
    if not m or not 0x10 <= int(m.group(1), 16) <= 0x4F:
        raise BundleError('subcategory %s is not an advanced audit '
                          'subcategory GUID' % guid)
    return upper


def _norm_audit(item):
    out = {'subcategory': normalize_audit_guid(item.get('subcategory'))}
    out['name'] = _check_str(item.get('name', ''), 'name', 256,
                             allow_empty=True)
    setting = item.get('setting')
    if setting not in AUDIT_SETTINGS:
        raise BundleError('setting must be one of %s' %
                          ', '.join(AUDIT_SETTINGS))
    out['setting'] = setting
    return out


def _norm_ports(value, what):
    value = _check_str(value, what, 512).replace(' ', '')
    if not _PORTS_RE.match(value):
        raise BundleError('%s must look like "80,443,5985-5986"' % what)
    for part in value.split(','):
        bounds = [int(p) for p in part.split('-')]
        if not all(1 <= b <= 65535 for b in bounds) or bounds != sorted(
                bounds):
            raise BundleError('%s has an invalid port or range %s' % (
                what, part))
    return value


def _norm_addresses(value, what):
    _check_list(value, what, 64)
    out = []
    for entry in value:
        _check_str(entry, what, 64)
        keyword = FIREWALL_KEYWORDS.get(entry.lower())
        if keyword:
            out.append(keyword)
            continue
        try:
            out.append(str(ipaddress.ip_network(entry, strict=False)))
        except ValueError:
            raise BundleError('%s entry %r is not a CIDR or keyword' % (
                what, entry))
    return out


def _norm_firewall(item):
    out = {'name': _check_str(item.get('name'), 'name', 128)}
    if not _FW_NAME_RE.match(out['name']):
        raise BundleError('firewall rule names allow A-Z a-z 0-9 space . _ -')
    for field, values in (('direction', ('in', 'out')),
                          ('action', ('allow', 'block')),
                          ('protocol', ('tcp', 'udp', 'icmpv4', 'icmpv6',
                                        'any'))):
        if item.get(field) not in values:
            raise BundleError('%s must be one of %s' % (
                field, ', '.join(values)))
        out[field] = item[field]
    for field in ('local_ports', 'remote_ports'):
        if field in item:
            if out['protocol'] not in ('tcp', 'udp'):
                raise BundleError('%s requires protocol tcp or udp' % field)
            out[field] = _norm_ports(item[field], field)
    for field in ('local_addresses', 'remote_addresses'):
        if field in item:
            out[field] = _norm_addresses(item[field], field)
    profiles = item.get('profiles', list(FIREWALL_PROFILES))
    _check_list(profiles, 'profiles', 3)
    if not profiles or set(profiles) - set(FIREWALL_PROFILES) or len(
            set(profiles)) != len(profiles):
        raise BundleError('profiles must be a non-empty subset of %s' %
                          ', '.join(FIREWALL_PROFILES))
    out['profiles'] = sorted(profiles)
    if 'program' in item:
        program = _check_str(item['program'], 'program', 260)
        if not _PROGRAM_RE.match(program):
            raise BundleError('program must be an absolute path')
        out['program'] = program
    if 'service' in item:
        service = _check_str(item['service'], 'service', 256)
        if not _SERVICE_RE.match(service):
            raise BundleError('service is not a valid service name')
        out['service'] = service
    out['enabled'] = _check_bool(item.get('enabled', True), 'enabled')
    if 'description' in item:
        out['description'] = _check_str(item['description'], 'description',
                                        1024, allow_empty=True)
    return out


def _norm_service(item):
    name = _check_str(item.get('name'), 'name', 256)
    if not _SERVICE_RE.match(name):
        raise BundleError('service name %r is invalid' % name)
    if name.lower() in SERVICE_BLOCKLIST:
        raise BundleError('service %s must not be managed by policy' % name)
    out = {'name': name}
    if item.get('start') not in SERVICE_STARTS:
        raise BundleError('start must be one of %s' %
                          ', '.join(SERVICE_STARTS))
    out['start'] = item['start']
    if 'state' in item:
        if item['state'] not in SERVICE_STATES:
            raise BundleError('state must be running or stopped')
        out['state'] = item['state']
    return out


def load_single_certificate(pem):
    _check_str(pem, 'pem', 16 * 1024)
    if pem.count('-----BEGIN CERTIFICATE-----') != 1:
        raise BundleError('pem must contain exactly one certificate')
    try:
        return x509.load_pem_x509_certificate(pem.encode('ascii'))
    except (ValueError, UnicodeEncodeError):
        raise BundleError('pem is not a valid certificate')


def certificate_sha256(pem):
    cert = load_single_certificate(pem)
    return hashlib.sha256(
        cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _norm_certificate(item):
    store = item.get('store')
    if store not in CERT_STORES:
        raise BundleError('store must be one of %s' % ', '.join(CERT_STORES))
    cert = load_single_certificate(item.get('pem'))
    if store in ('Root', 'CA'):
        try:
            bc = cert.extensions.get_extension_for_class(
                x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            bc = None
        if bc is None or not bc.ca:
            raise BundleError('certificates for the %s store must have '
                              'basicConstraints CA:TRUE' % store)
    pem = cert.public_bytes(serialization.Encoding.PEM).decode('ascii')
    return {'store': store, 'pem': pem}


def _norm_drive_map(item):
    letter = _check_str(item.get('letter'), 'letter', 2).upper()
    if not _DRIVE_RE.match(letter):
        raise BundleError('letter must be D: to Z:')
    unc = _check_str(item.get('unc'), 'unc', 512)
    if not _UNC_RE.match(unc):
        raise BundleError('unc must look like \\\\host\\share[\\path]')
    out = {'letter': letter, 'unc': unc}
    if 'label' in item:
        out['label'] = _check_str(item['label'], 'label', 64,
                                  allow_empty=True)
    out['persistent'] = _check_bool(item.get('persistent', False),
                                    'persistent')
    return out


def _norm_browser_sso(item):
    out = {}
    if 'domains' in item:
        domains = _check_list(item['domains'], 'domains', 64)
        for d in domains:
            _check_str(d, 'domain', 253)
            if not _DOMAIN_PATTERN_RE.match(d):
                raise BundleError('domain %r is invalid' % d)
        out['domains'] = [d.lower() for d in domains]
    out['delegate'] = _check_bool(item.get('delegate', False), 'delegate')
    browsers = item.get('browsers', list(BROWSERS))
    _check_list(browsers, 'browsers', 3)
    if not browsers or set(browsers) - set(BROWSERS) or len(
            set(browsers)) != len(browsers):
        raise BundleError('browsers must be a non-empty subset of %s' %
                          ', '.join(BROWSERS))
    out['browsers'] = sorted(browsers)
    return out


def _norm_ntlm_restrict(item):
    if item.get('mode') not in ('audit', 'deny'):
        raise BundleError('mode must be audit or deny')
    out = {'mode': item['mode']}
    exceptions = _check_list(item.get('exceptions', []), 'exceptions', 256)
    for e in exceptions:
        _check_str(e, 'exception', 255)
        if not _HOST_PATTERN_RE.match(e):
            raise BundleError('exception %r is not a host pattern' % e)
    out['exceptions'] = list(exceptions)
    return out


def _norm_inactivity_lock(item):
    return {'seconds': _check_int(item.get('seconds'), 'seconds', 60, 86400)}


_TYPE_FIELDS = {
    'registry': ({'key', 'name', 'action', 'vtype', 'data'}, _norm_registry,
                 ('machine', 'user')),
    'secedit': ({'section', 'name', 'value'}, _norm_secedit, ('machine',)),
    'audit': ({'subcategory', 'name', 'setting'}, _norm_audit, ('machine',)),
    'firewall': ({'name', 'direction', 'action', 'protocol', 'local_ports',
                  'remote_ports', 'local_addresses', 'remote_addresses',
                  'profiles', 'program', 'service', 'enabled',
                  'description'}, _norm_firewall, ('machine',)),
    'service': ({'name', 'start', 'state'}, _norm_service, ('machine',)),
    'certificate-trust': ({'store', 'pem'}, _norm_certificate, ('machine',)),
    'drive-map': ({'letter', 'unc', 'label', 'persistent'}, _norm_drive_map,
                  ('user',)),
    'browser-sso': ({'domains', 'delegate', 'browsers'}, _norm_browser_sso,
                    ('machine',)),
    'ntlm-restrict': ({'mode', 'exceptions'}, _norm_ntlm_restrict,
                      ('machine',)),
    'inactivity-lock': ({'seconds'}, _norm_inactivity_lock, ('machine',)),
}
_COMMON_FIELDS = {'id', 'type', 'scope', 'comment', 'origin'}


def normalize_item(item, origin=None):
    """Validate a policy item and return its normalized form.

    *origin* (``manual``, ``bundle:<path>``, ...) replaces any origin in the
    input.  Raises BundleError for any violation, including unknown fields,
    reserved types and blocklisted keys.
    """
    if not isinstance(item, dict):
        raise BundleError('an item must be a JSON object')
    typ = item.get('type')
    if typ in RESERVED_TYPES:
        raise BundleError('item type %s is not supported in freeipa-ng 5.0'
                          % typ)
    if typ not in _TYPE_FIELDS:
        raise BundleError('unknown item type %r' % (typ,))
    fields, normalizer, scopes = _TYPE_FIELDS[typ]
    unknown = set(item) - fields - _COMMON_FIELDS
    if unknown:
        raise BundleError('unknown field(s) for %s items: %s' % (
            typ, ', '.join(sorted(unknown))))
    out = {'type': typ}
    if 'id' in item:
        if not isinstance(item['id'], str) or not _ID_RE.match(item['id']):
            raise BundleError('id must match ^[a-z0-9][a-z0-9._-]{0,63}$')
        out['id'] = item['id']
    scope = item.get('scope', scopes[0])
    if scope not in scopes:
        raise BundleError('scope %r is not allowed for %s items' % (
            scope, typ))
    out['scope'] = scope
    if 'comment' in item:
        out['comment'] = _check_str(item['comment'], 'comment', 256,
                                    allow_empty=True)
    if origin is None:
        origin = item.get('origin')
    if origin is not None:
        if not isinstance(origin, str) or not _ORIGIN_RE.match(origin):
            raise BundleError('invalid origin %r' % (origin,))
        out['origin'] = origin
    out.update(normalizer(item))
    if len(canonical_json(out)) > MAX_ITEM_SIZE:
        raise BundleError('item is larger than 64 KiB')
    return out


def precedence_key(item):
    """Return the precedence key of a normalized item (section 8.3)."""
    typ = item['type']
    if typ == 'registry':
        action = item['action']
        if action == 'delete_all_values':
            name = '*values'
        elif action in ('delete_key', 'create_key'):
            name = '*key'
        else:
            name = item['name'].lower()
        return 'reg|%s|%s|%s' % (item['scope'], item['key'].lower(), name)
    if typ == 'secedit':
        return 'sec|%s|%s' % (item['section'], item['name'].lower())
    if typ == 'audit':
        return 'aud|%s' % item['subcategory'].lower()
    if typ == 'firewall':
        return 'fw|%s' % item['name'].lower()
    if typ == 'service':
        return 'svc|%s' % item['name'].lower()
    if typ == 'certificate-trust':
        return 'crt|%s|%s' % (item['store'], certificate_sha256(item['pem']))
    if typ == 'drive-map':
        return 'drv|%s' % item['letter'].upper()
    # presets have no precedence key of their own; they are expanded
    return 'preset|%s' % typ


def _host_in_domains(host, domains):
    host = host.lower().rstrip('.')
    for d in domains:
        d = d.lower().rstrip('.')
        if host == d or host.endswith('.' + d):
            return True
    return False


def item_class(item, realm_domains=()):
    """``restricted`` or ``unrestricted`` (section 8.3/8.4)."""
    typ = item['type']
    if typ == 'registry':
        # the Policies keys themselves are not below the prefixes
        key = item['key'].lower()
        if key.startswith(RESTRICTED_REG_PREFIXES):
            return 'restricted'
        return 'unrestricted'
    if typ == 'secedit':
        if item['section'] in ('System Access', 'Event Audit'):
            return 'restricted'
        if item['section'] == 'Registry Values':
            path = item['name'][len('MACHINE\\'):].lower()
            if path.startswith(RESTRICTED_REG_PREFIXES):
                return 'restricted'
        return 'unrestricted'
    if typ in ('service', 'certificate-trust'):
        return 'unrestricted'
    if typ == 'drive-map':
        host = _UNC_RE.match(item['unc']).group(1)
        if _host_in_domains(host, realm_domains):
            return 'restricted'
        return 'unrestricted'
    # audit, firewall and the curated presets
    return 'restricted'


def sort_key(item, pkey=None):
    """Apply order of the resultant (section 8.6)."""
    if pkey is None:
        pkey = precedence_key(item)
    if item['type'] == 'registry':
        return (0, item['scope'], item['key'].lower(),
                OP_RANK[item['action']], pkey)
    return (1, item['type'], '', 0, pkey)


def strip_for_digest(item):
    return {k: v for k, v in item.items()
            if k not in ('id', 'origin', 'comment')}


# ---------------------------------------------------------------------------
# Registry.pol (PReg), section 9.2
# ---------------------------------------------------------------------------

PREG_MAGIC = b'PReg'
PREG_VERSION = 1
_REG_NONE = 0
_TYPE_CODES = {
    'REG_SZ': 1, 'REG_EXPAND_SZ': 2, 'REG_BINARY': 3, 'REG_DWORD': 4,
    'REG_MULTI_SZ': 7, 'REG_QWORD': 11,
}
_CODE_TYPES = {v: k for k, v in _TYPE_CODES.items()}
_REG_DWORD_BIG_ENDIAN = 5
_LBRACKET = b'[\x00'
_SEMI = b';\x00'
_RBRACKET = b']\x00'


class _PolReader:
    def __init__(self, data, path):
        self.data = data
        self.pos = 0
        self.path = path

    def error(self, message, pos=None):
        return _err(self.path, 'offset %d' % (self.pos if pos is None
                                              else pos), message)

    def expect(self, token, what):
        if self.data[self.pos:self.pos + 2] != token:
            raise self.error('expected %s' % what)
        self.pos += 2

    def string(self, maxlen, what):
        start = self.pos
        end = start
        data = self.data
        while True:
            if end + 2 > len(data):
                raise self.error('unterminated %s' % what, start)
            if data[end] == 0 and data[end + 1] == 0:
                break
            end += 2
            if (end - start) // 2 > maxlen:
                raise self.error('%s is longer than %d characters' % (
                    what, maxlen), start)
        try:
            text = data[start:end].decode('utf-16-le')
        except UnicodeDecodeError:
            raise self.error('%s is not valid UTF-16' % what, start)
        self.pos = end + 2
        return text

    def uint32(self, what):
        if self.pos + 4 > len(self.data):
            raise self.error('truncated %s' % what)
        (value,) = struct.unpack_from('<I', self.data, self.pos)
        self.pos += 4
        return value


def _decode_utf16_data(raw, reader, pos, what):
    if len(raw) % 2:
        raise reader.error('%s data has an odd length' % what, pos)
    try:
        return raw.decode('utf-16-le')
    except UnicodeDecodeError:
        raise reader.error('%s data is not valid UTF-16' % what, pos)


def _pol_sz(raw, reader, pos):
    text = _decode_utf16_data(raw, reader, pos, 'REG_SZ')
    if text.endswith('\x00'):
        text = text[:-1]
    if '\x00' in text:
        raise reader.error('REG_SZ data contains an interior NUL', pos)
    return text


def _pol_multi_sz(raw, reader, pos):
    text = _decode_utf16_data(raw, reader, pos, 'REG_MULTI_SZ')
    if text in ('', '\x00', '\x00\x00'):
        return []
    if not text.endswith('\x00\x00'):
        raise reader.error('REG_MULTI_SZ data must be double-NUL terminated',
                           pos)
    values = text[:-2].split('\x00')
    if any(v == '' for v in values):
        raise reader.error('REG_MULTI_SZ data contains an empty string', pos)
    if len(values) > MAX_MULTI_SZ:
        raise reader.error('REG_MULTI_SZ data has more than %d strings' %
                           MAX_MULTI_SZ, pos)
    return values


def _pol_value(vtype_code, raw, reader, pos):
    """Return (vtype, data) for a value entry."""
    if vtype_code in (1, 2):
        return _CODE_TYPES[vtype_code], _pol_sz(raw, reader, pos)
    if vtype_code == 3:
        return 'REG_BINARY', base64.b64encode(raw).decode('ascii')
    if vtype_code == 4:
        if len(raw) != 4:
            raise reader.error('REG_DWORD data must be 4 bytes', pos)
        return 'REG_DWORD', struct.unpack('<I', raw)[0]
    if vtype_code == _REG_DWORD_BIG_ENDIAN:
        if len(raw) != 4:
            raise reader.error('REG_DWORD_BIG_ENDIAN data must be 4 bytes',
                               pos)
        return 'REG_DWORD', struct.unpack('>I', raw)[0]
    if vtype_code == 7:
        return 'REG_MULTI_SZ', _pol_multi_sz(raw, reader, pos)
    if vtype_code == 11:
        if len(raw) != 8:
            raise reader.error('REG_QWORD data must be 8 bytes', pos)
        return 'REG_QWORD', struct.unpack('<Q', raw)[0]
    if vtype_code == _REG_NONE:
        raise reader.error('REG_NONE is only allowed for special names and '
                           'key creation', pos)
    raise reader.error('unsupported registry value type %d' % vtype_code,
                       pos)


def _pol_split_list(text, reader, pos, what):
    parts = text.split(';')
    if parts and parts[-1] == '':
        parts = parts[:-1]
    if any(p == '' for p in parts):
        raise reader.error('%s list has an empty entry' % what, pos)
    return parts


def _pol_entry_items(reader, key, name, vtype_code, raw, pos, scope, origin,
                     warnings):
    """Translate one PReg entry into zero or more items."""
    def make(**kw):
        item = {'type': 'registry', 'scope': scope, 'key': key}
        item.update(kw)
        try:
            return normalize_item(item, origin=origin)
        except BundleError as e:
            raise reader.error(str(e), pos)

    lower = name.lower()
    if lower.startswith('**'):
        if lower.startswith('**del.'):
            return [make(action='delete', name=name[6:])]
        if lower == '**delvals.':
            return [make(action='delete_all_values')]
        if lower == '**deletevalues':
            if vtype_code != 1:
                raise reader.error('**DeleteValues data must be REG_SZ', pos)
            names = _pol_split_list(_pol_sz(raw, reader, pos), reader, pos,
                                    '**DeleteValues')
            return [make(action='delete', name=n) for n in names]
        if lower == '**deletekeys':
            if vtype_code != 1:
                raise reader.error('**DeleteKeys data must be REG_SZ', pos)
            subkeys = _pol_split_list(_pol_sz(raw, reader, pos), reader, pos,
                                      '**DeleteKeys')
            items = []
            for sub in subkeys:
                try:
                    full = normalize_reg_key(key + '\\' + sub)
                except BundleError as e:
                    raise reader.error(str(e), pos)
                item = {'type': 'registry', 'scope': scope, 'key': full,
                        'action': 'delete_key'}
                try:
                    items.append(normalize_item(item, origin=origin))
                except BundleError as e:
                    raise reader.error(str(e), pos)
            return items
        if lower.startswith('**soft.'):
            vtype, data = _pol_value(vtype_code, raw, reader, pos)
            return [make(action='set_if_absent', name=name[7:], vtype=vtype,
                         data=data)]
        if lower == '**securekey':
            warnings.append('%s: offset %d: **SecureKey for %s is ignored' % (
                reader.path, pos, key))
            return []
        raise reader.error('unsupported special value name %s' % name, pos)
    if name == '' and vtype_code == _REG_NONE:
        if raw:
            raise reader.error('key creation entries must have no data', pos)
        return [make(action='create_key')]
    if len(name) > MAX_VALUE_NAME:
        raise reader.error('value name is longer than %d characters' %
                           MAX_VALUE_NAME, pos)
    vtype, data = _pol_value(vtype_code, raw, reader, pos)
    return [make(action='set', name=name, vtype=vtype, data=data)]


def parse_registry_pol(data, scope, path='Registry.pol', warnings=None):
    """Parse a Registry.pol file into normalized registry items.

    *scope* is ``machine`` or ``user``.  Duplicate precedence keys: the
    last entry wins and a warning is added.
    """
    if warnings is None:
        warnings = []
    if scope not in ('machine', 'user'):
        raise _err(path, None, 'a Registry.pol scope (machine or user) is '
                   'required')
    origin = 'bundle:%s' % path
    if len(data) > MAX_POL_SIZE:
        raise _err(path, None, 'file is larger than 1 MiB')
    if len(data) < 8 or data[:4] != PREG_MAGIC:
        raise _err(path, 'offset 0', 'missing PReg header')
    (version,) = struct.unpack_from('<I', data, 4)
    if version != PREG_VERSION:
        raise _err(path, 'offset 4', 'unsupported PReg version %d' % version)
    reader = _PolReader(data, path)
    reader.pos = 8
    items = {}
    count = 0
    while reader.pos < len(data):
        start = reader.pos
        count += 1
        if count > MAX_POL_ENTRIES:
            raise reader.error('more than %d entries' % MAX_POL_ENTRIES)
        reader.expect(_LBRACKET, "'['")
        raw_key = reader.string(MAX_POL_KEY, 'key')
        reader.expect(_SEMI, "';' after the key")
        name = reader.string(MAX_VALUE_NAME + 16, 'value name')
        reader.expect(_SEMI, "';' after the value name")
        vtype_code = reader.uint32('type')
        reader.expect(_SEMI, "';' after the type")
        size = reader.uint32('size')
        reader.expect(_SEMI, "';' after the size")
        if size > MAX_POL_DATA or size > len(data) - reader.pos:
            raise reader.error('data size %d exceeds the limit or the '
                               'remaining bytes' % size)
        raw = data[reader.pos:reader.pos + size]
        reader.pos += size
        reader.expect(_RBRACKET, "']'")
        try:
            key = normalize_reg_key(raw_key)
        except BundleError as e:
            raise reader.error(str(e), start)
        for item in _pol_entry_items(reader, key, name, vtype_code, raw,
                                     start, scope, origin, warnings):
            pkey = precedence_key(item)
            if pkey in items:
                warnings.append('%s: offset %d: duplicate setting %s; the '
                                'last one wins' % (path, start, pkey))
                del items[pkey]
            items[pkey] = item
    return list(items.values())


def _utf16z(text):
    return text.encode('utf-16-le') + b'\x00\x00'


def _pol_entry(key, name, vtype_code, raw):
    return b''.join((
        _LBRACKET, _utf16z(key), _SEMI, _utf16z(name), _SEMI,
        struct.pack('<I', vtype_code), _SEMI, struct.pack('<I', len(raw)),
        _SEMI, raw, _RBRACKET))


def _pol_encode_value(vtype, data):
    if vtype in ('REG_SZ', 'REG_EXPAND_SZ'):
        return _utf16z(data)
    if vtype == 'REG_MULTI_SZ':
        if not data:
            return b'\x00\x00\x00\x00'
        return ('\x00'.join(data) + '\x00\x00').encode('utf-16-le')
    if vtype == 'REG_DWORD':
        return struct.pack('<I', data)
    if vtype == 'REG_QWORD':
        return struct.pack('<Q', data)
    return base64.b64decode(data)


def write_registry_pol(items):
    """Write registry items (one scope) as Registry.pol in apply order."""
    out = [PREG_MAGIC, struct.pack('<I', PREG_VERSION)]
    for item in sorted(items, key=sort_key):
        if item['type'] != 'registry':
            raise BundleError('only registry items can be written to '
                              'Registry.pol')
        key, action = item['key'], item['action']
        space = _utf16z(' ')
        if action == 'set':
            out.append(_pol_entry(key, item['name'],
                                  _TYPE_CODES[item['vtype']],
                                  _pol_encode_value(item['vtype'],
                                                    item['data'])))
        elif action == 'set_if_absent':
            out.append(_pol_entry(key, '**soft.' + item['name'],
                                  _TYPE_CODES[item['vtype']],
                                  _pol_encode_value(item['vtype'],
                                                    item['data'])))
        elif action == 'delete':
            out.append(_pol_entry(key, '**del.' + item['name'], 1, space))
        elif action == 'delete_all_values':
            out.append(_pol_entry(key, '**delvals.', 1, space))
        elif action == 'delete_key':
            parent, child = key.rsplit('\\', 1)
            out.append(_pol_entry(parent, '**DeleteKeys', 1,
                                  _utf16z(child + ';')))
        else:  # create_key
            out.append(_pol_entry(key, '', _REG_NONE, b''))
    return b''.join(out)


# ---------------------------------------------------------------------------
# Text decoding for INF and CSV
# ---------------------------------------------------------------------------

def _decode_text(data, path, utf16_requires_bom=True):
    if data.startswith(b'\xfe\xff'):
        raise _err(path, 'offset 0', 'UTF-16BE is not supported')
    if data.startswith(b'\xff\xfe'):
        try:
            text = data[2:].decode('utf-16-le')
        except UnicodeDecodeError as e:
            raise _err(path, 'offset %d' % (e.start + 2), 'invalid UTF-16LE')
    else:
        if data.startswith(b'\xef\xbb\xbf'):
            data = data[3:]
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError as e:
            raise _err(path, 'offset %d' % e.start, 'invalid UTF-8')
    if '\x00' in text:
        raise _err(path, None, 'text contains NUL characters (UTF-16 '
                   'without a byte order mark?)')
    return text


def _split_lines(text):
    lines = text.split('\n')
    if lines and lines[-1] == '':
        lines.pop()
    return [line[:-1] if line.endswith('\r') else line for line in lines]


# ---------------------------------------------------------------------------
# GptTmpl.inf, section 9.3
# ---------------------------------------------------------------------------

_INF_SECTIONS = {s.lower(): s for s in (
    'Unicode', 'Version', 'System Access', 'Event Audit', 'Privilege Rights',
    'Registry Values', 'Service General Setting', 'Kerberos Policy')}
_SERVICE_LINE_RE = re.compile(r'^"([^"]+)"\s*,\s*(\d+)\s*,\s*"(.*)"$')
_SERVICE_STARTS_INF = {'2': 'automatic', '3': 'manual', '4': 'disabled'}
_INF_STARTS = {v: k for k, v in _SERVICE_STARTS_INF.items()}


def _unsupported(path, where, message, ignore_unsupported, warnings):
    if not ignore_unsupported:
        raise _err(path, where, message + ' (use --ignore-unsupported to '
                   'skip it)')
    prefix = '%s: %s' % (path, where) if where else path
    warnings.append('%s: %s; ignored' % (prefix, message))


def parse_gpttmpl(data, path='GptTmpl.inf', warnings=None,
                  ignore_unsupported=False):
    """Parse a security template into secedit and service items."""
    if warnings is None:
        warnings = []
    origin = 'bundle:%s' % path
    if len(data) > MAX_INF_SIZE:
        raise _err(path, None, 'file is larger than 256 KiB')
    lines = _split_lines(_decode_text(data, path))
    if len(lines) > MAX_INF_LINES:
        raise _err(path, None, 'more than %d lines' % MAX_INF_LINES)
    section = None
    skip_section = False
    signature = False
    items = {}
    for lineno, line in enumerate(lines, 1):
        where = 'line %d' % lineno
        if len(line.encode('utf-8')) > MAX_INF_LINE:
            raise _err(path, where, 'line is longer than 8 KiB')
        stripped = line.strip()
        if not stripped or stripped.startswith(';'):
            continue
        if stripped.startswith('[') and stripped.endswith(']'):
            name = stripped[1:-1].strip()
            section = _INF_SECTIONS.get(name.lower())
            skip_section = False
            if section is None:
                _unsupported(path, where, 'unsupported section [%s]' % name,
                             ignore_unsupported, warnings)
                section = name
                skip_section = True
            elif section == 'Kerberos Policy':
                warnings.append('%s: %s: [Kerberos Policy] applies to domain '
                                'controllers only; ignored' % (path, where))
                skip_section = True
            continue
        if section is None:
            raise _err(path, where, 'content before the first section')
        if skip_section:
            continue
        if section == 'Service General Setting':
            m = _SERVICE_LINE_RE.match(stripped)
            if not m:
                raise _err(path, where, 'expected "service",<2|3|4>,"<SDDL>"')
            start = _SERVICE_STARTS_INF.get(m.group(2))
            if start is None:
                raise _err(path, where, 'service start type must be 2, 3 or '
                           '4')
            if m.group(3):
                warnings.append('%s: %s: the security descriptor of service '
                                '%s is ignored' % (path, where, m.group(1)))
            raw = {'type': 'service', 'name': m.group(1), 'start': start}
        else:
            if '=' not in stripped:
                raise _err(path, where, "expected 'name = value'")
            name, value = stripped.split('=', 1)
            name, value = name.strip(), value.strip()
            if section == 'Unicode':
                continue
            if section == 'Version':
                if name.lower() == 'signature':
                    if value.lower() != '"$chicago$"':
                        raise _err(path, where, 'signature must be '
                                   '"$CHICAGO$"')
                    signature = True
                continue
            if section == 'System Access' and name.lower() == \
                    'cleartextpassword':
                if value != '0':
                    raise _err(path, where, 'ClearTextPassword must be 0')
                continue
            if (section != 'Registry Values' and
                    name.lower() not in _CANONICAL_NAMES[section]):
                _unsupported(path, where, '%s is not an allowed %s setting' %
                             (name, section), ignore_unsupported, warnings)
                continue
            raw = {'type': 'secedit', 'section': section, 'name': name,
                   'value': value}
        try:
            item = normalize_item(raw, origin=origin)
        except BundleError as e:
            raise _err(path, where, str(e))
        if (item['type'] == 'secedit' and
                item['section'] == 'Privilege Rights'):
            for entry in item['value'].split(',') if item['value'] else []:
                if not entry.startswith('*'):
                    warnings.append('%s: %s: %s uses the account name %s; '
                                    'SIDs (*S-1-...) are recommended' % (
                                        path, where, item['name'], entry))
        pkey = precedence_key(item)
        if pkey in items:
            warnings.append('%s: %s: duplicate setting %s; the last one wins'
                            % (path, where, pkey))
            del items[pkey]
        items[pkey] = item
    if not signature:
        raise _err(path, None, '[Version] must contain signature="$CHICAGO$"')
    return list(items.values())


def gpttmpl_exportable(item):
    if item['type'] == 'secedit':
        return True
    return (item['type'] == 'service' and 'state' not in item and
            item['start'] in _INF_STARTS)


def write_gpttmpl(items):
    """Write secedit and service items as a UTF-16LE GptTmpl.inf."""
    sections = {s: [] for s in SECEDIT_SECTIONS}
    services = []
    for item in sorted(items, key=sort_key):
        if item['type'] == 'secedit':
            sections[item['section']].append(item)
        elif gpttmpl_exportable(item):
            services.append(item)
        else:
            raise BundleError('item %s cannot be written to GptTmpl.inf' %
                              precedence_key(item))
    lines = ['[Unicode]', 'Unicode=yes', '[Version]',
             'signature="$CHICAGO$"', 'Revision=1']
    for section in SECEDIT_SECTIONS:
        if sections[section]:
            lines.append('[%s]' % section)
            lines.extend('%s = %s' % (i['name'], i['value'])
                         for i in sections[section])
    if services:
        lines.append('[Service General Setting]')
        lines.extend('"%s",%s,""' % (i['name'], _INF_STARTS[i['start']])
                     for i in services)
    text = '\r\n'.join(lines) + '\r\n'
    return b'\xff\xfe' + text.encode('utf-16-le')


# ---------------------------------------------------------------------------
# audit.csv, section 9.4
# ---------------------------------------------------------------------------

AUDIT_CSV_HEADER = ('Machine Name', 'Policy Target', 'Subcategory',
                    'Subcategory GUID', 'Inclusion Setting',
                    'Exclusion Setting', 'Setting Value')
_SETTING_VALUES = {'0': 'none', '1': 'success', '2': 'failure',
                   '3': 'success_and_failure'}
_VALUE_SETTINGS = {v: k for k, v in _SETTING_VALUES.items()}


def parse_audit_csv(data, path='audit.csv', warnings=None,
                    ignore_unsupported=False):
    """Parse an advanced audit policy CSV into audit items."""
    if warnings is None:
        warnings = []
    origin = 'bundle:%s' % path
    if len(data) > MAX_CSV_SIZE:
        raise _err(path, None, 'file is larger than 256 KiB')
    text = _decode_text(data, path)
    reader = csv.reader(io.StringIO(text, newline=''), strict=True)
    items = {}
    try:
        header = next(reader, None)
        if header is None or tuple(h.strip().lower() for h in header) != tuple(
                h.lower() for h in AUDIT_CSV_HEADER):
            raise _err(path, 'line 1', 'header must be %s' %
                       ','.join(AUDIT_CSV_HEADER))
        rows = 0
        for row in reader:
            where = 'line %d' % reader.line_num
            if not row or all(not c.strip() for c in row):
                continue
            rows += 1
            if rows > MAX_CSV_ROWS:
                raise _err(path, where, 'more than %d rows' % MAX_CSV_ROWS)
            if len(row) != 7:
                raise _err(path, where, 'expected 7 columns, got %d' %
                           len(row))
            (_machine, target, subcategory, guid, _inclusion, exclusion,
             value) = (c.strip() for c in row)
            if subcategory.lower().startswith('option:'):
                _unsupported(path, where, 'audit option %s is not supported'
                             % subcategory, ignore_unsupported, warnings)
                continue
            if target.lower() in ('file', 'registry'):
                _unsupported(path, where, 'global object access auditing (%s)'
                             ' is not supported' % target, ignore_unsupported,
                             warnings)
                continue
            if target.lower() != 'system':
                raise _err(path, where, 'unknown policy target %r' % target)
            if exclusion:
                _unsupported(path, where, 'per-user audit exclusions are not '
                             'supported', ignore_unsupported, warnings)
                continue
            setting = _SETTING_VALUES.get(value)
            if setting is None:
                raise _err(path, where, 'setting value must be 0, 1, 2 or 3')
            try:
                item = normalize_item({
                    'type': 'audit', 'subcategory': guid,
                    'name': subcategory, 'setting': setting,
                }, origin=origin)
            except BundleError as e:
                raise _err(path, where, str(e))
            pkey = precedence_key(item)
            if pkey in items:
                warnings.append('%s: %s: duplicate setting %s; the last one '
                                'wins' % (path, where, pkey))
                del items[pkey]
            items[pkey] = item
    except csv.Error as e:
        raise _err(path, 'line %d' % reader.line_num, 'CSV error: %s' % e)
    return list(items.values())


def write_audit_csv(items):
    """Write audit items as a UTF-8 (with BOM) CRLF audit.csv."""
    buf = io.StringIO(newline='')
    writer = csv.writer(buf, lineterminator='\r\n')
    writer.writerow(AUDIT_CSV_HEADER)
    for item in sorted(items, key=sort_key):
        if item['type'] != 'audit':
            raise BundleError('only audit items can be written to audit.csv')
        writer.writerow(('', 'System', item['name'], item['subcategory'],
                         AUDIT_INCLUSION[item['setting']], '',
                         _VALUE_SETTINGS[item['setting']]))
    return b'\xef\xbb\xbf' + buf.getvalue().encode('utf-8')


# ---------------------------------------------------------------------------
# Bundles (ZIP container), section 9.1 and 9.5
# ---------------------------------------------------------------------------

PATH_MACHINE_POL = 'Machine/Registry.pol'
PATH_USER_POL = 'User/Registry.pol'
PATH_GPTTMPL = 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf'
PATH_AUDIT = 'Machine/Microsoft/Windows NT/Audit/audit.csv'
_RECOGNIZED = {p.lower(): p for p in (PATH_MACHINE_POL, PATH_USER_POL,
                                      PATH_GPTTMPL, PATH_AUDIT)}
_IGNORED = frozenset(p.lower() for p in (
    'GPT.INI', 'Backup.xml', 'bkupInfo.xml', 'gpreport.xml', 'manifest.xml',
    'comment.cmtx', 'Machine/comment.cmtx', 'User/comment.cmtx'))
_PREFIXES = (
    re.compile(r'^\{[0-9a-f-]{36}\}/domainsysvol/gpo/', re.I),
    re.compile(r'^domainsysvol/gpo/', re.I),
    re.compile(r'^\{[0-9a-f-]{36}\}/', re.I),
)
_ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)
# everything zipfile may raise on hostile input
_ZIP_ERRORS = (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError,
               ValueError, OSError, NotImplementedError, RuntimeError,
               struct.error, KeyError, IndexError, OverflowError)


def _zip_member_name(info):
    name = info.filename
    if '\x00' in name:
        raise _err(name, None, 'NUL in a ZIP member name')
    norm = name.replace('\\', '/')
    if norm.startswith('/') or re.match(r'^[A-Za-z]:', norm):
        raise _err(name, None, 'absolute paths are not allowed in bundles')
    parts = norm.split('/')
    if '..' in parts:
        raise _err(name, None, "'..' is not allowed in bundle paths")
    return norm


def _read_zip_member(zf, info, name, total):
    if info.flag_bits & 0x1:
        raise _err(name, None, 'encrypted ZIP members are not allowed')
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise _err(name, None, 'only stored and deflated ZIP members are '
                   'allowed')
    mode = (info.external_attr >> 16) & 0o170000
    if mode == 0o120000:
        raise _err(name, None, 'symbolic links are not allowed in bundles')
    chunks = []
    size = 0
    limit_ratio = MAX_ZIP_RATIO * max(info.compress_size, 1)
    with zf.open(info) as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_ZIP_ENTRY_SIZE:
                raise _err(name, None, 'uncompressed member is larger than '
                           '1 MiB')
            if total + size > MAX_ZIP_TOTAL_SIZE:
                raise _err(name, None, 'uncompressed bundle is larger than '
                           '4 MiB')
            if size > limit_ratio:
                raise _err(name, None, 'compression ratio is larger than '
                           '%d:1' % MAX_ZIP_RATIO)
            chunks.append(chunk)
    return b''.join(chunks)


def _parse_member(path, data, scope, warnings, ignore_unsupported):
    if path == PATH_MACHINE_POL:
        return parse_registry_pol(data, 'machine', path, warnings)
    if path == PATH_USER_POL:
        return parse_registry_pol(data, 'user', path, warnings)
    if path == PATH_GPTTMPL:
        return parse_gpttmpl(data, path, warnings, ignore_unsupported)
    return parse_audit_csv(data, path, warnings, ignore_unsupported)


def detect_bare_file(data):
    """Return the kind of a bare (non-ZIP) bundle file or None."""
    if data[:4] == PREG_MAGIC:
        return 'registry.pol'
    try:
        text = _decode_text(data[:4096] if len(data) > 4096 else data, '')
    except BundleError:
        try:
            text = _decode_text(data, '')
        except BundleError:
            return None
    for line in _split_lines(text):
        line = line.strip()
        if not line or line.startswith(';'):
            continue
        if line.lower() in ('[unicode]', '[version]'):
            return 'gpttmpl.inf'
        if line.lower().replace(' ', '').startswith(
                'machinename,policytarget'):
            return 'audit.csv'
        return None
    return None


def import_bundle(data, scope=None, ignore_unsupported=False):
    """Parse an uploaded bundle (ZIP or a bare file).

    Returns a dict with ``items``, ``warnings``, ``digest`` (of the upload),
    ``is_zip`` and ``files`` (the recognized paths).
    """
    if not isinstance(data, bytes):
        raise BundleError('bundle must be binary data')
    if len(data) > MAX_BUNDLE_SIZE:
        raise BundleError('bundle is larger than 1 MiB')
    digest = 'sha256:' + hashlib.sha256(data).hexdigest()
    warnings = []
    items = []
    files = []
    if data[:4] in (b'PK\x03\x04', b'PK\x05\x06'):
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except _ZIP_ERRORS as e:
            raise BundleError('invalid ZIP file: %s' % e)
        with zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                raise BundleError('bundle has more than %d entries' %
                                  MAX_ZIP_ENTRIES)
            seen = set()
            total = 0
            members = []
            for info in infos:
                norm = _zip_member_name(info)
                lower = norm.lower()
                if lower in seen:
                    raise _err(norm, None, 'duplicate path in the bundle')
                seen.add(lower)
                if info.is_dir() or norm.endswith('/'):
                    continue
                try:
                    content = _read_zip_member(zf, info, norm, total)
                except BundleError:
                    raise
                except _ZIP_ERRORS as e:
                    raise _err(norm, None, 'corrupt ZIP member: %s' % e)
                total += len(content)
                stripped = lower
                for prefix in _PREFIXES:
                    m = prefix.match(stripped)
                    if m:
                        stripped = stripped[m.end():]
                        break
                members.append((norm, stripped, content))
            for norm, stripped, content in members:
                if stripped in _IGNORED:
                    continue
                canonical = _RECOGNIZED.get(stripped)
                if canonical is None:
                    _unsupported(norm, None, 'unsupported bundle content',
                                 ignore_unsupported, warnings)
                    continue
                if canonical in files:
                    raise _err(norm, None, 'the bundle contains %s twice' %
                               canonical)
                files.append(canonical)
                items.extend(_parse_member(canonical, content, scope,
                                           warnings, ignore_unsupported))
        is_zip = True
    else:
        kind = detect_bare_file(data)
        if kind == 'registry.pol':
            if scope not in ('machine', 'user'):
                raise BundleError('a bare Registry.pol needs --scope=machine '
                                  'or --scope=user')
            path = PATH_MACHINE_POL if scope == 'machine' else PATH_USER_POL
            items = parse_registry_pol(data, scope, path, warnings)
        elif kind == 'gpttmpl.inf':
            path = PATH_GPTTMPL
            items = parse_gpttmpl(data, path, warnings, ignore_unsupported)
        elif kind == 'audit.csv':
            path = PATH_AUDIT
            items = parse_audit_csv(data, path, warnings, ignore_unsupported)
        else:
            raise BundleError('unrecognized bundle format: expected a ZIP, '
                              'Registry.pol, GptTmpl.inf or audit.csv')
        files.append(path)
        is_zip = False
    return {'items': items, 'warnings': warnings, 'digest': digest,
            'is_zip': is_zip, 'files': files}


def _zip_add(zf, name, data):
    info = zipfile.ZipInfo(name, date_time=_ZIP_EPOCH)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    zf.writestr(info, data)


def export_bundle(items, revision=0):
    """Generate a ZIP bundle from normalized items.

    Returns ``(zip_bytes, warnings)``.  Items that GPO files cannot express
    (firewall, certificates, drive maps, presets, services with a delayed
    start or a state) are skipped with a warning.
    """
    warnings = []
    machine_reg, user_reg, inf, audit = [], [], [], []
    for item in items:
        typ = item['type']
        if typ == 'registry':
            (machine_reg if item['scope'] == 'machine'
             else user_reg).append(item)
        elif typ == 'audit':
            audit.append(item)
        elif typ == 'secedit' or (typ == 'service' and
                                  gpttmpl_exportable(item)):
            inf.append(item)
        else:
            warnings.append('item %s (%s) cannot be expressed in a GPO '
                            'bundle; skipped' % (item.get('id', '?'), typ))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
        _zip_add(zf, 'GPT.INI', ('[General]\r\nVersion=%d\r\n' %
                                 int(revision)).encode('ascii'))
        if machine_reg:
            _zip_add(zf, PATH_MACHINE_POL, write_registry_pol(machine_reg))
        if user_reg:
            _zip_add(zf, PATH_USER_POL, write_registry_pol(user_reg))
        if inf:
            _zip_add(zf, PATH_GPTTMPL, write_gpttmpl(inf))
        if audit:
            _zip_add(zf, PATH_AUDIT, write_audit_csv(audit))
    return buf.getvalue(), warnings
