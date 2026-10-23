#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Unit tests for the freeipa-ng Windows policy item model and the strict
Registry.pol / GptTmpl.inf / audit.csv / ZIP bundle parsers and writers
(ipaserver/plugins/winbundle.py, doc/ng/windows-design.md sections 8, 9).
No server is needed.
"""

import base64
import io
import json
import os
import random
import struct
import zipfile

import pytest

from ipaserver.plugins import winbundle as wb
from ipaserver.plugins.winbundle import BundleError

pytestmark = pytest.mark.tier0

DATA = os.path.join(os.path.dirname(__file__), 'data', 'winbundle')


def data(name):
    with open(os.path.join(DATA, name), 'rb') as f:
        return f.read()


# ---------------------------------------------------------------------------
# independent PReg encoder (does not use winbundle)
# ---------------------------------------------------------------------------

def u16z(text):
    return text.encode('utf-16-le') + b'\0\0'


def pentry(key, value, typ, raw):
    return (b'[\0' + u16z(key) + b';\0' + u16z(value) + b';\0' +
            struct.pack('<I', typ) + b';\0' + struct.pack('<I', len(raw)) +
            b';\0' + raw + b']\0')


def pol(*entries, version=1):
    return b'PReg' + struct.pack('<I', version) + b''.join(entries)


KEY = 'Software\\Policies\\Test'


def parse_one(raw_entry, scope='machine', warnings=None):
    return wb.parse_registry_pol(pol(raw_entry), scope, 'Machine/Registry.pol',
                                 warnings)


def reg(**kw):
    item = {'type': 'registry', 'scope': 'machine', 'key': KEY,
            'action': 'set'}
    item.update(kw)
    return wb.normalize_item(item)


# ---------------------------------------------------------------------------
# Registry.pol
# ---------------------------------------------------------------------------

class TestRegistryPol:
    def test_empty_file(self):
        assert wb.parse_registry_pol(pol(), 'machine') == []

    @pytest.mark.parametrize('raw,expected', [
        (b'PRef\x01\0\0\0', 'missing PReg header'),
        (b'PReg\x02\0\0\0', 'unsupported PReg version 2'),
        (b'PReg', 'missing PReg header'),
        (b'', 'missing PReg header'),
    ])
    def test_bad_header(self, raw, expected):
        with pytest.raises(BundleError, match=expected):
            wb.parse_registry_pol(raw, 'machine')

    def test_scope_required(self):
        with pytest.raises(BundleError, match='scope'):
            wb.parse_registry_pol(pol(), None)

    def test_reg_sz(self):
        [item] = parse_one(pentry(KEY, 'Name', 1, u16z('value')))
        assert item == {'type': 'registry', 'scope': 'machine', 'key': KEY,
                        'action': 'set', 'name': 'Name', 'vtype': 'REG_SZ',
                        'data': 'value',
                        'origin': 'bundle:Machine/Registry.pol'}

    def test_reg_sz_without_trailing_nul(self):
        [item] = parse_one(pentry(KEY, 'N', 1, 'abc'.encode('utf-16-le')))
        assert item['data'] == 'abc'

    def test_reg_sz_interior_nul(self):
        with pytest.raises(BundleError, match='interior NUL'):
            parse_one(pentry(KEY, 'N', 1, u16z('a\0b')))

    def test_reg_sz_odd_length(self):
        with pytest.raises(BundleError, match='odd length'):
            parse_one(pentry(KEY, 'N', 1, b'abc'))

    def test_expand_sz(self):
        [item] = parse_one(pentry(KEY, 'N', 2, u16z('%WINDIR%\\x')))
        assert item['vtype'] == 'REG_EXPAND_SZ'
        assert item['data'] == '%WINDIR%\\x'

    def test_binary(self):
        [item] = parse_one(pentry(KEY, 'N', 3, b'\0\x01\xff'))
        assert item['vtype'] == 'REG_BINARY'
        assert base64.b64decode(item['data']) == b'\0\x01\xff'

    def test_dword(self):
        [item] = parse_one(pentry(KEY, 'N', 4, struct.pack('<I', 2 ** 32 - 1)))
        assert (item['vtype'], item['data']) == ('REG_DWORD', 2 ** 32 - 1)

    def test_dword_big_endian_is_converted(self):
        [item] = parse_one(pentry(KEY, 'N', 5, b'\x00\x00\x01\x00'))
        assert (item['vtype'], item['data']) == ('REG_DWORD', 256)

    @pytest.mark.parametrize('typ,size', [(4, 3), (4, 5), (5, 2), (11, 4)])
    def test_wrong_fixed_sizes(self, typ, size):
        with pytest.raises(BundleError, match='must be'):
            parse_one(pentry(KEY, 'N', typ, b'\0' * size))

    def test_qword(self):
        [item] = parse_one(pentry(KEY, 'N', 11, struct.pack('<Q', 2 ** 63)))
        assert (item['vtype'], item['data']) == ('REG_QWORD', 2 ** 63)

    def test_multi_sz(self):
        raw = 'a\0bb\0\0'.encode('utf-16-le')
        [item] = parse_one(pentry(KEY, 'N', 7, raw))
        assert item['data'] == ['a', 'bb']

    @pytest.mark.parametrize('text', ['', '\0', '\0\0'])
    def test_multi_sz_empty(self, text):
        [item] = parse_one(pentry(KEY, 'N', 7, text.encode('utf-16-le')))
        assert item['data'] == []

    def test_multi_sz_not_double_terminated(self):
        with pytest.raises(BundleError, match='double-NUL'):
            parse_one(pentry(KEY, 'N', 7, 'a\0b\0'.encode('utf-16-le')))

    def test_multi_sz_empty_string_inside(self):
        with pytest.raises(BundleError, match='empty string'):
            parse_one(pentry(KEY, 'N', 7, 'a\0\0b\0\0'.encode('utf-16-le')))

    def test_multi_sz_limit(self):
        raw = ('\0'.join(['x'] * 257) + '\0\0').encode('utf-16-le')
        with pytest.raises(BundleError, match='more than 256'):
            parse_one(pentry(KEY, 'N', 7, raw))

    @pytest.mark.parametrize('typ', [6, 8, 9, 10, 12, 0xffff])
    def test_unsupported_types(self, typ):
        with pytest.raises(BundleError, match='unsupported registry value '
                                              'type'):
            parse_one(pentry(KEY, 'N', typ, b''))

    def test_reg_none_for_named_value(self):
        with pytest.raises(BundleError, match='REG_NONE'):
            parse_one(pentry(KEY, 'N', 0, b''))

    def test_create_key(self):
        [item] = parse_one(pentry(KEY, '', 0, b''))
        assert item['action'] == 'create_key'
        assert 'name' not in item

    def test_create_key_with_data(self):
        with pytest.raises(BundleError, match='no data'):
            parse_one(pentry(KEY, '', 0, b'\0\0'))

    def test_default_value(self):
        [item] = parse_one(pentry(KEY, '', 1, u16z('x')))
        assert (item['action'], item['name']) == ('set', '')

    def test_special_del(self):
        [item] = parse_one(pentry(KEY, '**del.Value', 1, u16z(' ')))
        assert (item['action'], item['name']) == ('delete', 'Value')

    def test_special_del_case_insensitive(self):
        [item] = parse_one(pentry(KEY, '**DEL.Value', 1, u16z(' ')))
        assert item['action'] == 'delete'

    def test_special_delvals(self):
        [item] = parse_one(pentry(KEY, '**delvals.', 1, u16z(' ')))
        assert item['action'] == 'delete_all_values'

    def test_special_deletevalues(self):
        items = parse_one(pentry(KEY, '**DeleteValues', 1, u16z('a;b;')))
        assert [(i['action'], i['name']) for i in items] == [
            ('delete', 'a'), ('delete', 'b')]

    def test_special_deletevalues_requires_sz(self):
        with pytest.raises(BundleError, match='REG_SZ'):
            parse_one(pentry(KEY, '**DeleteValues', 4, b'\0\0\0\0'))

    def test_special_deletekeys(self):
        items = parse_one(pentry(KEY, '**DeleteKeys', 1, u16z('k1;k2;')))
        assert [(i['action'], i['key']) for i in items] == [
            ('delete_key', KEY + '\\k1'), ('delete_key', KEY + '\\k2')]

    def test_special_soft(self):
        [item] = parse_one(pentry(KEY, '**soft.V', 4, b'\x05\0\0\0'))
        assert (item['action'], item['name'], item['data']) == (
            'set_if_absent', 'V', 5)

    def test_special_securekey_warns(self):
        warnings = []
        assert parse_one(pentry(KEY, '**SecureKey', 4, b'\x01\0\0\0'),
                         warnings=warnings) == []
        assert 'SecureKey' in warnings[0]

    @pytest.mark.parametrize('name', ['**Comment:x', '**', '**deleteall'])
    def test_other_special_names(self, name):
        with pytest.raises(BundleError, match='special value name'):
            parse_one(pentry(KEY, name, 1, u16z(' ')))

    def test_duplicates_last_wins(self):
        warnings = []
        items = wb.parse_registry_pol(pol(
            pentry(KEY, 'N', 4, struct.pack('<I', 1)),
            pentry(KEY, 'n', 4, struct.pack('<I', 2))), 'machine',
            warnings=warnings)
        assert [i['data'] for i in items] == [2]
        assert 'last one wins' in warnings[0]

    def test_user_scope(self):
        [item] = parse_one(pentry(KEY, 'N', 1, u16z('x')), scope='user')
        assert item['scope'] == 'user'

    def test_truncated_entry(self):
        raw = pentry(KEY, 'N', 1, u16z('value'))[:-3]
        with pytest.raises(BundleError, match='offset'):
            parse_one(raw)

    def test_trailing_garbage(self):
        raw = pol(pentry(KEY, 'N', 1, u16z('x'))) + b'\0'
        with pytest.raises(BundleError, match="offset .*expected '\\['"):
            wb.parse_registry_pol(raw, 'machine')

    def test_missing_separator(self):
        raw = pentry(KEY, 'N', 1, u16z('x')).replace(b';\0', b',\0', 1)
        with pytest.raises(BundleError, match="';' after the key"):
            parse_one(raw)

    def test_error_reports_offset(self):
        good = pentry(KEY, 'N', 1, u16z('x'))
        bad = pentry(KEY, 'N', 99, b'')
        with pytest.raises(BundleError) as e:
            wb.parse_registry_pol(pol(good, bad), 'machine', 'X.pol')
        assert str(e.value).startswith('X.pol: offset %d:' % (8 + len(good)))

    def test_size_exceeds_remaining(self):
        raw = (b'[\0' + u16z(KEY) + b';\0' + u16z('N') + b';\0' +
               struct.pack('<I', 3) + b';\0' + struct.pack('<I', 100) +
               b';\0' + b'\0' * 10 + b']\0')
        with pytest.raises(BundleError, match='remaining bytes'):
            parse_one(raw)

    def test_size_limit(self):
        with pytest.raises(BundleError, match='exceeds'):
            parse_one(pentry(KEY, 'N', 3, b'\0' * (64 * 1024 + 1)))

    def test_file_size_limit(self):
        with pytest.raises(BundleError, match='larger than 1 MiB'):
            wb.parse_registry_pol(b'PReg\x01\0\0\0' + b'\0' * (1024 * 1024),
                                  'machine')

    def test_entry_limit(self):
        e = pentry('A\\B', 'N', 4, b'\0\0\0\0')
        with pytest.raises(BundleError, match='more than 10000 entries'):
            wb.parse_registry_pol(pol(*([e] * 10001)), 'machine')

    def test_key_length_limit(self):
        key = '\\'.join(['k' * 200] * 3)
        with pytest.raises(BundleError, match='longer than 512'):
            parse_one(pentry(key, 'N', 1, u16z('x')))

    def test_value_name_limit(self):
        with pytest.raises(BundleError, match='longer than 255'):
            parse_one(pentry(KEY, 'v' * 256, 1, u16z('x')))

    def test_unterminated_string(self):
        raw = b'[\0' + KEY.encode('utf-16-le')
        with pytest.raises(BundleError, match='unterminated key'):
            parse_one(raw)

    def test_invalid_surrogate(self):
        raw = (b'[\0' + KEY.encode('utf-16-le') + b'\x00\xd8\0\0;\0' +
               u16z('N') + b';\0' + struct.pack('<I', 1) + b';\0' +
               struct.pack('<I', 2) + b';\0\0\0]\0')
        with pytest.raises(BundleError, match='not valid UTF-16'):
            parse_one(raw)

    @pytest.mark.parametrize('key', [
        'SYSTEM\\CurrentControlSet\\Control\\Lsa\\Kerberos\\Parameters',
        'SYSTEM\\ControlSet001\\Control\\Lsa\\Kerberos',
        'Software\\FreeIPA-ng\\Agent',
        'SYSTEM\\CurrentControlSet\\Services\\fng-agent',
        'SAM\\SAM\\Domains', 'SECURITY\\Policy',
    ])
    def test_blocklist(self, key):
        with pytest.raises(BundleError, match='blocklist'):
            parse_one(pentry(key, 'N', 1, u16z('x')))

    @pytest.mark.parametrize('key', ['\\Software\\X', 'Software\\X\\',
                                     'HKLM\\Software\\X',
                                     'HKEY_CURRENT_USER\\Software'])
    def test_bad_keys(self, key):
        with pytest.raises(BundleError):
            parse_one(pentry(key, 'N', 1, u16z('x')))

    def test_backslashes_collapsed(self):
        [item] = parse_one(pentry('Software\\\\Policies\\\\X', 'N', 1,
                                  u16z('x')))
        assert item['key'] == 'Software\\Policies\\X'


# ---------------------------------------------------------------------------
# GptTmpl.inf
# ---------------------------------------------------------------------------

def inf(*lines, encoding='utf-16'):
    text = '\r\n'.join(('[Version]', 'signature="$CHICAGO$"') + lines)
    if encoding == 'utf-16':
        return b'\xff\xfe' + text.encode('utf-16-le')
    if encoding == 'utf-8-sig':
        return b'\xef\xbb\xbf' + text.encode('utf-8')
    return text.encode(encoding)


class TestGptTmpl:
    @pytest.mark.parametrize('encoding', ['utf-16', 'utf-8-sig', 'utf-8',
                                          'ascii'])
    def test_encodings(self, encoding):
        items = wb.parse_gpttmpl(inf('[System Access]',
                                     'MinimumPasswordLength = 12',
                                     encoding=encoding))
        assert items[0]['name'] == 'MinimumPasswordLength'
        assert items[0]['value'] == '12'

    def test_utf16be_rejected(self):
        raw = b'\xfe\xff' + '[Version]'.encode('utf-16-be')
        with pytest.raises(BundleError, match='UTF-16BE'):
            wb.parse_gpttmpl(raw)

    def test_utf16_without_bom_rejected(self):
        raw = '[Version]\r\n'.encode('utf-16-le')
        with pytest.raises(BundleError, match='NUL'):
            wb.parse_gpttmpl(raw)

    def test_lf_line_endings(self):
        raw = b'[Version]\nsignature="$CHICAGO$"\n[Event Audit]\n' \
              b'AuditLogonEvents = 3\n'
        assert wb.parse_gpttmpl(raw)[0]['value'] == '3'

    def test_signature_required(self):
        with pytest.raises(BundleError, match='CHICAGO'):
            wb.parse_gpttmpl(b'[Version]\r\nRevision=1\r\n')

    def test_bad_signature(self):
        with pytest.raises(BundleError, match='CHICAGO'):
            wb.parse_gpttmpl(b'[Version]\r\nsignature="$WINDOWS NT$"\r\n')

    def test_comments_and_blank_lines(self):
        items = wb.parse_gpttmpl(inf('; comment', '', '[System Access]',
                                     '  ; indented comment',
                                     'LockoutBadCount = 5'))
        assert len(items) == 1

    def test_canonical_names(self):
        [item] = wb.parse_gpttmpl(inf('[system access]',
                                      'minimumpasswordlength=8'))
        assert (item['section'], item['name']) == ('System Access',
                                                   'MinimumPasswordLength')

    def test_cleartext_password(self):
        assert wb.parse_gpttmpl(inf('[System Access]',
                                    'ClearTextPassword = 0')) == []
        with pytest.raises(BundleError, match='ClearTextPassword must be 0'):
            wb.parse_gpttmpl(inf('[System Access]', 'ClearTextPassword = 1'))

    def test_system_access_values(self):
        items = wb.parse_gpttmpl(inf('[System Access]',
                                     'MaximumPasswordAge = -1',
                                     'NewGuestName = "Visitor"'))
        assert [i['value'] for i in items] == ['-1', '"Visitor"']
        with pytest.raises(BundleError, match='integer or a quoted'):
            wb.parse_gpttmpl(inf('[System Access]', 'LockoutBadCount = ten'))

    def test_unknown_setting(self):
        with pytest.raises(BundleError, match='ignore-unsupported'):
            wb.parse_gpttmpl(inf('[System Access]', 'Bogus = 1'))
        warnings = []
        assert wb.parse_gpttmpl(inf('[System Access]', 'Bogus = 1'),
                                warnings=warnings,
                                ignore_unsupported=True) == []
        assert 'Bogus' in warnings[0]

    @pytest.mark.parametrize('value', ['4', '-1', 'x'])
    def test_event_audit_values(self, value):
        with pytest.raises(BundleError, match='0, 1, 2 or 3'):
            wb.parse_gpttmpl(inf('[Event Audit]',
                                 'AuditLogonEvents = %s' % value))

    def test_privilege_rights(self):
        warnings = []
        [item] = wb.parse_gpttmpl(inf(
            '[Privilege Rights]',
            'SeBatchLogonRight = *S-1-5-32-544, Backup'), warnings=warnings)
        assert item['value'] == '*S-1-5-32-544,Backup'
        assert 'SIDs' in warnings[0]

    def test_privilege_rights_empty(self):
        [item] = wb.parse_gpttmpl(inf('[Privilege Rights]',
                                      'SeDebugPrivilege ='))
        assert item['value'] == ''

    @pytest.mark.parametrize('value', ['*S-1-x', '*foo', 'a"b'])
    def test_privilege_rights_invalid(self, value):
        with pytest.raises(BundleError):
            wb.parse_gpttmpl(inf('[Privilege Rights]',
                                 'SeDebugPrivilege = %s' % value))

    def test_registry_values(self):
        [item] = wb.parse_gpttmpl(inf(
            '[Registry Values]',
            'MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash=4,1'))
        assert item['value'] == '4,1'
        assert wb.item_class(item) == 'unrestricted'

    @pytest.mark.parametrize('line', [
        'MACHINE\\Software\\X\\V=5,1',
        'MACHINE\\Software\\X\\V=4,abc',
        'USER\\Software\\X\\V=4,1',
        'MACHINE\\V=4,1',
        'MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\Kerberos\\X=4,1',
    ])
    def test_registry_values_invalid(self, line):
        with pytest.raises(BundleError):
            wb.parse_gpttmpl(inf('[Registry Values]', line))

    def test_service_general_setting(self):
        warnings = []
        items = wb.parse_gpttmpl(inf('[Service General Setting]',
                                     '"Spooler",4,""',
                                     '"W32Time",2,"D:(A;;GA;;;SY)"',
                                     '"Fax",3,""'), warnings=warnings)
        assert [(i['name'], i['start']) for i in items] == [
            ('Spooler', 'disabled'), ('W32Time', 'automatic'),
            ('Fax', 'manual')]
        assert 'security descriptor' in warnings[0]

    @pytest.mark.parametrize('line', ['"Spooler",5,""', 'Spooler,4,""',
                                      '"EventLog",4,""', '"fng-agent",4,""'])
    def test_service_general_setting_invalid(self, line):
        with pytest.raises(BundleError):
            wb.parse_gpttmpl(inf('[Service General Setting]', line))

    def test_kerberos_policy_ignored(self):
        warnings = []
        assert wb.parse_gpttmpl(inf('[Kerberos Policy]', 'MaxTicketAge = 1'),
                                warnings=warnings) == []
        assert 'domain controllers' in warnings[0]

    @pytest.mark.parametrize('section', ['Group Membership', 'Registry Keys',
                                         'File Security',
                                         'Profile Description', 'Other'])
    def test_unsupported_sections(self, section):
        with pytest.raises(BundleError, match='unsupported section'):
            wb.parse_gpttmpl(inf('[%s]' % section, 'x = y'))
        warnings = []
        assert wb.parse_gpttmpl(inf('[%s]' % section, 'x = y'),
                                warnings=warnings,
                                ignore_unsupported=True) == []

    def test_duplicates(self):
        warnings = []
        [item] = wb.parse_gpttmpl(inf('[System Access]', 'LockoutBadCount = 1',
                                      'LockoutBadCount = 2'),
                                  warnings=warnings)
        assert item['value'] == '2'
        assert 'last one wins' in warnings[0]

    def test_content_before_section(self):
        with pytest.raises(BundleError, match='before the first section'):
            wb.parse_gpttmpl(b'x = y\r\n[Version]\r\n')

    def test_line_without_equals(self):
        with pytest.raises(BundleError, match="line 4: expected 'name = "
                                              "value'"):
            wb.parse_gpttmpl(inf('[System Access]', 'LockoutBadCount'))

    def test_line_length_limit(self):
        with pytest.raises(BundleError, match='longer than 8 KiB'):
            wb.parse_gpttmpl(inf('[System Access]', ';' + 'x' * 8200))

    def test_line_count_limit(self):
        with pytest.raises(BundleError, match='more than 5000 lines'):
            wb.parse_gpttmpl(inf(*(['; c'] * 5000)))

    def test_size_limit(self):
        with pytest.raises(BundleError, match='256 KiB'):
            wb.parse_gpttmpl(b' ' * (256 * 1024 + 1))


# ---------------------------------------------------------------------------
# audit.csv
# ---------------------------------------------------------------------------

HEADER = ('Machine Name,Policy Target,Subcategory,Subcategory GUID,'
          'Inclusion Setting,Exclusion Setting,Setting Value')
GUID = '{0cce9215-69ae-11d9-bed3-505054503030}'


def csvdata(*rows, bom=b'\xef\xbb\xbf', header=HEADER):
    return bom + '\r\n'.join((header,) + rows).encode('utf-8')


class TestAuditCsv:
    def test_rows(self):
        [item] = wb.parse_audit_csv(csvdata(
            'WS,System,Audit Logon,%s,Success,,1' % GUID))
        assert item == {'type': 'audit', 'scope': 'machine',
                        'subcategory': GUID.upper(), 'name': 'Audit Logon',
                        'setting': 'success',
                        'origin': 'bundle:audit.csv'}

    def test_utf16le_with_bom(self):
        text = '\r\n'.join((HEADER, ',System,X,%s,,,3' % GUID))
        raw = b'\xff\xfe' + text.encode('utf-16-le')
        assert wb.parse_audit_csv(raw)[0]['setting'] == 'success_and_failure'

    def test_no_bom(self):
        assert wb.parse_audit_csv(csvdata(',System,X,%s,,,0' % GUID,
                                          bom=b''))[0]['setting'] == 'none'

    def test_quoting(self):
        [item] = wb.parse_audit_csv(csvdata(
            ',System,"Audit ""quoted"", name",%s,,,2' % GUID))
        assert item['name'] == 'Audit "quoted", name'

    def test_header_mismatch(self):
        with pytest.raises(BundleError, match='header'):
            wb.parse_audit_csv(csvdata(header='a,b,c'))

    def test_header_case_insensitive(self):
        assert wb.parse_audit_csv(csvdata(header=HEADER.upper())) == []

    def test_column_count(self):
        with pytest.raises(BundleError, match='line 2: expected 7 columns'):
            wb.parse_audit_csv(csvdata(',System,X,%s,,3' % GUID))

    @pytest.mark.parametrize('row', [
        ',System,Option:CrashOnAuditFail,,,,1',
        ',File,,,,,',
        ',Registry,,,,,',
        ',System,X,%s,Success,jdoe,1' % GUID,
    ])
    def test_unsupported_rows(self, row):
        with pytest.raises(BundleError, match='not supported'):
            wb.parse_audit_csv(csvdata(row))
        warnings = []
        assert wb.parse_audit_csv(csvdata(row), warnings=warnings,
                                  ignore_unsupported=True) == []
        assert warnings

    @pytest.mark.parametrize('guid', [
        '{0cce9200-69ae-11d9-bed3-505054503030}',
        '{0cce9250-69ae-11d9-bed3-505054503030}',
        '{1cce9215-69ae-11d9-bed3-505054503030}',
        'not-a-guid',
    ])
    def test_guid_range(self, guid):
        with pytest.raises(BundleError, match='subcategory'):
            wb.parse_audit_csv(csvdata(',System,X,%s,,,1' % guid))

    @pytest.mark.parametrize('value', ['4', '', 'x', '-1'])
    def test_setting_values(self, value):
        with pytest.raises(BundleError, match='0, 1, 2 or 3'):
            wb.parse_audit_csv(csvdata(',System,X,%s,,,%s' % (GUID, value)))

    def test_unknown_target(self):
        with pytest.raises(BundleError, match='policy target'):
            wb.parse_audit_csv(csvdata(',Other,X,%s,,,1' % GUID))

    def test_row_limit(self):
        rows = [',System,X,%s,,,1' % GUID] * 1001
        with pytest.raises(BundleError, match='more than 1000 rows'):
            wb.parse_audit_csv(csvdata(*rows))

    def test_bad_quoting(self):
        with pytest.raises(BundleError, match='CSV error'):
            wb.parse_audit_csv(csvdata(',System,"X,%s,,,1' % GUID +
                                       '\r\n,"a"b,,,,,'))

    def test_blank_rows_skipped(self):
        assert len(wb.parse_audit_csv(csvdata(
            '', ',System,X,%s,,,1' % GUID, ',,,,,,'))) == 1


# ---------------------------------------------------------------------------
# ZIP container
# ---------------------------------------------------------------------------

def make_zip(members, method=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', method) as zf:
        for name, content, *extra in members:
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = method
            if extra:
                info.external_attr = extra[0]
            zf.writestr(info, content)
    return buf.getvalue()


SMALL_POL = pol(pentry(KEY, 'N', 4, b'\x01\0\0\0'))


class TestZip:
    @pytest.mark.parametrize('prefix', [
        '', '{6AC1786C-016F-11D2-945F-00C04FB984F9}/',
        '{6ac1786c-016f-11d2-945f-00c04fb984f9}/DomainSysvol/GPO/',
        'DomainSysvol/GPO/',
    ])
    def test_prefixes(self, prefix):
        result = wb.import_bundle(make_zip([
            (prefix + 'machine/registry.POL', SMALL_POL)]))
        assert result['files'] == ['Machine/Registry.pol']
        assert result['is_zip']
        assert result['items'][0]['origin'] == 'bundle:Machine/Registry.pol'

    @pytest.mark.parametrize('name', ['../Machine/Registry.pol',
                                      'Machine/../../Registry.pol',
                                      '/Machine/Registry.pol',
                                      'C:/Machine/Registry.pol',
                                      'c:Machine/Registry.pol'])
    def test_path_traversal(self, name):
        with pytest.raises(BundleError):
            wb.import_bundle(make_zip([(name, SMALL_POL)]))

    def test_backslash_names_normalized(self):
        result = wb.import_bundle(make_zip([('Machine\\Registry.pol',
                                             SMALL_POL)]))
        assert result['files'] == ['Machine/Registry.pol']

    def test_backslash_traversal(self):
        with pytest.raises(BundleError, match="'..'"):
            wb.import_bundle(make_zip([('..\\Registry.pol', SMALL_POL)]))

    def test_symlink(self):
        with pytest.raises(BundleError, match='symbolic links'):
            wb.import_bundle(make_zip([('Machine/Registry.pol', b'x',
                                        0o120777 << 16)]))

    def test_duplicate_paths(self):
        with pytest.raises(BundleError, match='duplicate'):
            wb.import_bundle(make_zip([('Machine/Registry.pol', SMALL_POL),
                                       ('machine/registry.pol', SMALL_POL)]))

    def test_same_file_twice_via_prefix(self):
        with pytest.raises(BundleError, match='twice'):
            wb.import_bundle(make_zip([
                ('Machine/Registry.pol', SMALL_POL),
                ('DomainSysvol/GPO/Machine/Registry.pol', SMALL_POL)]))

    def test_encrypted_member(self):
        raw = bytearray(make_zip([('Machine/Registry.pol', SMALL_POL)],
                                 zipfile.ZIP_STORED))
        # set the "encrypted" flag in the local and central headers
        for sig in (b'PK\x03\x04', b'PK\x01\x02'):
            pos = raw.find(sig)
            off = pos + (6 if sig == b'PK\x03\x04' else 8)
            raw[off] |= 0x01
        with pytest.raises(BundleError, match='encrypted'):
            wb.import_bundle(bytes(raw))

    def test_unsupported_method(self):
        raw = make_zip([('Machine/Registry.pol', SMALL_POL)],
                       zipfile.ZIP_BZIP2)
        with pytest.raises(BundleError, match='stored and deflated'):
            wb.import_bundle(raw)

    def test_compression_ratio(self):
        bomb = pol(pentry(KEY, 'N', 3, b'\0' * 60000))
        with pytest.raises(BundleError, match='compression ratio'):
            wb.import_bundle(make_zip([('Machine/Registry.pol', bomb)]))

    def test_member_size(self):
        big = os.urandom(1024 * 1024 + 1)
        raw = make_zip([('Machine/Registry.pol', big)], zipfile.ZIP_STORED)
        with pytest.raises(BundleError, match='larger than 1 MiB'):
            wb.import_bundle(raw)

    def test_too_many_entries(self):
        members = [('d%02d/x.txt' % i, b'x') for i in range(65)]
        with pytest.raises(BundleError, match='more than 64 entries'):
            wb.import_bundle(make_zip(members))

    def test_total_size(self, monkeypatch):
        monkeypatch.setattr(wb, 'MAX_ZIP_TOTAL_SIZE', 100)
        raw = make_zip([('GPT.INI', b'x' * 60), ('Backup.xml', b'y' * 60)],
                       zipfile.ZIP_STORED)
        with pytest.raises(BundleError, match='larger than 4 MiB'):
            wb.import_bundle(raw)

    def test_bundle_size(self):
        with pytest.raises(BundleError, match='larger than 1 MiB'):
            wb.import_bundle(b'PK\x03\x04' + b'\0' * (1024 * 1024))

    def test_corrupt_zip(self):
        with pytest.raises(BundleError, match='invalid ZIP'):
            wb.import_bundle(b'PK\x03\x04garbage')

    def test_crc_mismatch(self):
        raw = bytearray(make_zip([('Machine/Registry.pol', SMALL_POL)],
                                 zipfile.ZIP_STORED))
        pos = raw.find(b'PReg')
        raw[pos + 10] ^= 0xff
        with pytest.raises(BundleError, match='corrupt'):
            wb.import_bundle(bytes(raw))

    def test_ignored_files(self):
        result = wb.import_bundle(make_zip([
            ('GPT.INI', b'[General]'), ('Backup.xml', b'<x/>'),
            ('bkupInfo.xml', b'<x/>'), ('gpreport.xml', b'<x/>'),
            ('manifest.xml', b'<x/>'), ('Machine/comment.cmtx', b'<x/>'),
            ('User/comment.cmtx', b'<x/>'), ('comment.cmtx', b'<x/>')]))
        assert result['items'] == [] and result['warnings'] == []

    def test_unsupported_content(self):
        raw = make_zip([('Machine/Scripts/Startup/a.cmd', b'x'),
                        ('Machine/Registry.pol', SMALL_POL)])
        with pytest.raises(BundleError, match='unsupported bundle content'):
            wb.import_bundle(raw)
        result = wb.import_bundle(raw, ignore_unsupported=True)
        assert len(result['items']) == 1
        assert 'Scripts' in result['warnings'][0]

    def test_directories_skipped(self):
        result = wb.import_bundle(make_zip([('Machine/', b''),
                                            ('Machine/Registry.pol',
                                             SMALL_POL)]))
        assert len(result['items']) == 1

    def test_digest(self):
        raw = make_zip([('Machine/Registry.pol', SMALL_POL)])
        import hashlib
        assert wb.import_bundle(raw)['digest'] == \
            'sha256:' + hashlib.sha256(raw).hexdigest()


class TestBareFiles:
    def test_registry_pol_needs_scope(self):
        with pytest.raises(BundleError, match='--scope'):
            wb.import_bundle(SMALL_POL)
        result = wb.import_bundle(SMALL_POL, scope='user')
        assert result['files'] == ['User/Registry.pol']
        assert not result['is_zip']
        assert result['items'][0]['scope'] == 'user'

    def test_gpttmpl(self):
        result = wb.import_bundle(inf('[System Access]',
                                      'LockoutBadCount = 3'))
        assert result['files'] == [wb.PATH_GPTTMPL]

    def test_gpttmpl_unicode_first(self):
        raw = b'\xff\xfe' + '[Unicode]\r\nUnicode=yes\r\n[Version]\r\n' \
            'signature="$CHICAGO$"\r\n'.encode('utf-16-le')
        assert wb.import_bundle(raw)['files'] == [wb.PATH_GPTTMPL]

    def test_audit_csv(self):
        result = wb.import_bundle(csvdata(',System,X,%s,,,1' % GUID))
        assert result['files'] == [wb.PATH_AUDIT]

    def test_unknown(self):
        with pytest.raises(BundleError, match='unrecognized'):
            wb.import_bundle(b'hello world')

    def test_not_bytes(self):
        with pytest.raises(BundleError):
            wb.import_bundle('text')


# ---------------------------------------------------------------------------
# Golden fixtures (data/winbundle, see README.md there)
# ---------------------------------------------------------------------------

def expected(name):
    with open(os.path.join(DATA, name)) as f:
        return json.load(f)


class TestGoldenFixtures:
    @pytest.mark.parametrize('fixture,golden,parser', [
        ('machine-registry.pol', 'machine-registry.expected.json',
         lambda raw, w: wb.parse_registry_pol(raw, 'machine',
                                              wb.PATH_MACHINE_POL, w)),
        ('user-registry.pol', 'user-registry.expected.json',
         lambda raw, w: wb.parse_registry_pol(raw, 'user', wb.PATH_USER_POL,
                                              w)),
        ('GptTmpl.inf', 'GptTmpl.expected.json',
         lambda raw, w: wb.parse_gpttmpl(raw, wb.PATH_GPTTMPL, w)),
        ('audit.csv', 'audit.expected.json',
         lambda raw, w: wb.parse_audit_csv(raw, wb.PATH_AUDIT, w)),
    ])
    def test_fixture(self, fixture, golden, parser):
        warnings = []
        items = parser(data(fixture), warnings)
        exp = expected(golden)
        assert items == exp['items']
        assert warnings == exp['warnings']

    def test_gpmc_backup(self):
        result = wb.import_bundle(data('gpmc-backup.zip'))
        assert result['files'] == [wb.PATH_MACHINE_POL, wb.PATH_USER_POL,
                                   wb.PATH_GPTTMPL, wb.PATH_AUDIT]
        total = sum(len(expected(n)['items']) for n in (
            'machine-registry.expected.json', 'user-registry.expected.json',
            'GptTmpl.expected.json', 'audit.expected.json'))
        assert len(result['items']) == total

    def test_lgpo_backup(self):
        result = wb.import_bundle(data('lgpo-backup.zip'))
        assert result['files'] == [wb.PATH_MACHINE_POL, wb.PATH_USER_POL]

    def test_unsupported_zip(self):
        with pytest.raises(BundleError):
            wb.import_bundle(data('unsupported.zip'))
        result = wb.import_bundle(data('unsupported.zip'),
                                  ignore_unsupported=True)
        assert len([w for w in result['warnings'] if 'unsupported' in w]) == 2

    def test_fixture_items_are_restricted_or_classified(self):
        items = wb.parse_registry_pol(data('machine-registry.pol'), 'machine')
        assert {wb.item_class(i) for i in items} == {'restricted'}
        inf_items = wb.parse_gpttmpl(data('GptTmpl.inf'))
        classes = {(i['section'] if i['type'] == 'secedit' else i['type']):
                   wb.item_class(i) for i in inf_items}
        assert classes['System Access'] == 'restricted'
        assert classes['Event Audit'] == 'restricted'
        assert classes['Privilege Rights'] == 'unrestricted'
        assert classes['service'] == 'unrestricted'


# ---------------------------------------------------------------------------
# Writers and round trips (section 9.5)
# ---------------------------------------------------------------------------

def strip_origin(items):
    return [{k: v for k, v in i.items() if k != 'origin'} for i in items]


ROUNDTRIP_REG = [
    reg(name='Sz', vtype='REG_SZ', data='hello'),
    reg(name='Empty', vtype='REG_SZ', data=''),
    reg(name='Exp', vtype='REG_EXPAND_SZ', data='%TEMP%\\x'),
    reg(name='Multi', vtype='REG_MULTI_SZ', data=['a', 'b c']),
    reg(name='MultiEmpty', vtype='REG_MULTI_SZ', data=[]),
    reg(name='Dword', vtype='REG_DWORD', data=4294967295),
    reg(name='Qword', vtype='REG_QWORD', data=2 ** 64 - 1),
    reg(name='Bin', vtype='REG_BINARY', data=base64.b64encode(
        b'\0\x01').decode()),
    reg(name='', vtype='REG_SZ', data='default'),
    reg(name='Soft', action='set_if_absent', vtype='REG_DWORD', data=7),
    reg(name='Gone', action='delete'),
    reg(name='', action='delete', key=KEY + '\\Defaults'),
    reg(action='delete_all_values', key=KEY + '\\Vals'),
    reg(action='delete_key', key=KEY + '\\Old'),
    reg(action='create_key', key=KEY + '\\New'),
]


class TestWriters:
    def test_registry_roundtrip(self):
        raw = wb.write_registry_pol(ROUNDTRIP_REG)
        assert raw.startswith(b'PReg\x01\0\0\0')
        parsed = wb.parse_registry_pol(raw, 'machine')
        assert sorted(strip_origin(parsed), key=wb.sort_key) == sorted(
            ROUNDTRIP_REG, key=wb.sort_key)

    def test_registry_writer_order(self):
        raw = wb.write_registry_pol(list(reversed(ROUNDTRIP_REG)))
        parsed = wb.parse_registry_pol(raw, 'machine')
        assert [wb.sort_key(i) for i in parsed] == sorted(
            wb.sort_key(i) for i in parsed)

    def test_delete_values_use_special_names(self):
        raw = wb.write_registry_pol([reg(name='X', action='delete')])
        assert u16z('**del.X') in raw

    def test_registry_writer_rejects_other_types(self):
        with pytest.raises(BundleError):
            wb.write_registry_pol([wb.normalize_item(
                {'type': 'audit', 'subcategory': GUID, 'setting': 'none'})])

    def test_gpttmpl_roundtrip(self):
        items = [wb.normalize_item(i) for i in (
            {'type': 'secedit', 'section': 'System Access',
             'name': 'MinimumPasswordLength', 'value': '14'},
            {'type': 'secedit', 'section': 'System Access',
             'name': 'NewAdministratorName', 'value': '"Adm"'},
            {'type': 'secedit', 'section': 'Event Audit',
             'name': 'AuditLogonEvents', 'value': '3'},
            {'type': 'secedit', 'section': 'Privilege Rights',
             'name': 'SeDebugPrivilege', 'value': '*S-1-5-32-544'},
            {'type': 'secedit', 'section': 'Privilege Rights',
             'name': 'SeBackupPrivilege', 'value': ''},
            {'type': 'secedit', 'section': 'Registry Values',
             'name': 'MACHINE\\Software\\X\\V', 'value': '1,"x"'},
            {'type': 'service', 'name': 'Spooler', 'start': 'disabled'},
            {'type': 'service', 'name': 'Fax', 'start': 'manual'},
            {'type': 'service', 'name': 'W32Time', 'start': 'automatic'},
        )]
        raw = wb.write_gpttmpl(items)
        assert raw.startswith(b'\xff\xfe[\0U\0n\0i\0c\0o\0d\0e\0]\0\r\0\n\0')
        assert '\r\n' in raw[2:].decode('utf-16-le')
        parsed = wb.parse_gpttmpl(raw)
        assert sorted(strip_origin(parsed), key=wb.sort_key) == sorted(
            items, key=wb.sort_key)

    def test_gpttmpl_writer_rejects_inexpressible(self):
        with pytest.raises(BundleError):
            wb.write_gpttmpl([wb.normalize_item({
                'type': 'service', 'name': 'X',
                'start': 'automatic_delayed'})])

    def test_audit_roundtrip(self):
        items = [wb.normalize_item({'type': 'audit', 'subcategory': g,
                                    'name': 'Sub, %d' % n, 'setting': s})
                 for n, (g, s) in enumerate((
                     ('{0CCE9215-69AE-11D9-BED3-505054503030}', 'success'),
                     ('{0CCE9216-69AE-11D9-BED3-505054503030}', 'failure'),
                     ('{0CCE9217-69AE-11D9-BED3-505054503030}', 'none'),
                     ('{0CCE923F-69AE-11D9-BED3-505054503030}',
                      'success_and_failure')))]
        raw = wb.write_audit_csv(items)
        assert raw.startswith(b'\xef\xbb\xbf') and b'\r\n' in raw
        assert sorted(strip_origin(wb.parse_audit_csv(raw)),
                      key=wb.sort_key) == sorted(items, key=wb.sort_key)

    def test_export_import_roundtrip(self):
        user = [wb.normalize_item({'type': 'registry', 'scope': 'user',
                                   'key': KEY, 'name': 'U',
                                   'vtype': 'REG_SZ', 'data': 'u'})]
        audit = [wb.normalize_item({'type': 'audit', 'subcategory': GUID,
                                    'name': 'Logon', 'setting': 'success'})]
        sec = [wb.normalize_item({'type': 'secedit',
                                  'section': 'Event Audit',
                                  'name': 'AuditLogonEvents', 'value': '1'})]
        items = ROUNDTRIP_REG + user + audit + sec
        raw, warnings = wb.export_bundle(items, revision=7)
        assert warnings == []
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = zf.namelist()
            assert zf.read('GPT.INI') == b'[General]\r\nVersion=7\r\n'
        assert set(names) == {'GPT.INI', wb.PATH_MACHINE_POL,
                              wb.PATH_USER_POL, wb.PATH_GPTTMPL,
                              wb.PATH_AUDIT}
        result = wb.import_bundle(raw)
        assert sorted(strip_origin(result['items']), key=wb.sort_key) == \
            sorted(items, key=wb.sort_key)

    def test_export_is_deterministic(self):
        assert wb.export_bundle(ROUNDTRIP_REG, 1) == wb.export_bundle(
            list(reversed(ROUNDTRIP_REG)), 1)

    def test_export_skips_inexpressible(self):
        items = [wb.normalize_item(i) for i in (
            {'id': 'fw1', 'type': 'firewall', 'name': 'web',
             'direction': 'in', 'action': 'allow', 'protocol': 'tcp',
             'local_ports': '80'},
            {'id': 'p1', 'type': 'inactivity-lock', 'seconds': 600},
            {'id': 'd1', 'type': 'drive-map', 'letter': 'h:',
             'unc': '\\\\fs.corp.example\\home'},
        )]
        raw, warnings = wb.export_bundle(items)
        assert len(warnings) == 3
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            assert zf.namelist() == ['GPT.INI']

    def test_fixture_roundtrip(self):
        result = wb.import_bundle(data('gpmc-backup.zip'))
        raw, warnings = wb.export_bundle(result['items'])
        assert warnings == []
        again = wb.import_bundle(raw)
        assert sorted(strip_origin(again['items']), key=wb.sort_key) == \
            sorted(strip_origin(result['items']), key=wb.sort_key)


# ---------------------------------------------------------------------------
# Item model (section 8.2/8.3)
# ---------------------------------------------------------------------------

class TestItemModel:
    @pytest.mark.parametrize('typ', ['script', 'package', 'printer', 'admx',
                                     'csp'])
    def test_reserved_types(self, typ):
        with pytest.raises(BundleError, match='not supported in freeipa-ng '
                                              '5.0'):
            wb.normalize_item({'type': typ})

    def test_unknown_type_and_fields(self):
        with pytest.raises(BundleError, match='unknown item type'):
            wb.normalize_item({'type': 'bogus'})
        with pytest.raises(BundleError, match='unknown field'):
            wb.normalize_item({'type': 'inactivity-lock', 'seconds': 60,
                               'extra': 1})

    @pytest.mark.parametrize('item_id', ['A1', '-x', 'x' * 65, 'a b', ''])
    def test_invalid_ids(self, item_id):
        with pytest.raises(BundleError, match='id must match'):
            wb.normalize_item({'type': 'inactivity-lock', 'seconds': 60,
                               'id': item_id})

    def test_scopes(self):
        assert wb.normalize_item({'type': 'drive-map', 'letter': 'Z:',
                                  'unc': '\\\\fs.x\\s'})['scope'] == 'user'
        with pytest.raises(BundleError, match='scope'):
            wb.normalize_item({'type': 'audit', 'scope': 'user',
                               'subcategory': GUID, 'setting': 'none'})
        with pytest.raises(BundleError, match='scope'):
            wb.normalize_item({'type': 'drive-map', 'scope': 'machine',
                               'letter': 'Z:', 'unc': '\\\\fs.x\\s'})

    def test_item_size_limit(self):
        with pytest.raises(BundleError, match='64 KiB'):
            wb.normalize_item({'type': 'registry', 'key': KEY, 'name': 'x',
                               'vtype': 'REG_MULTI_SZ',
                               'data': ['y' * 30000] * 3})

    @pytest.mark.parametrize('kw,match', [
        ({'vtype': 'REG_DWORD', 'data': -1}, 'between'),
        ({'vtype': 'REG_DWORD', 'data': 2 ** 32}, 'between'),
        ({'vtype': 'REG_DWORD', 'data': True}, 'integer'),
        ({'vtype': 'REG_QWORD', 'data': 2 ** 64}, 'between'),
        ({'vtype': 'REG_BINARY', 'data': '!!'}, 'base64'),
        ({'vtype': 'REG_SZ', 'data': 'a\0b'}, 'NUL'),
        ({'vtype': 'REG_MULTI_SZ', 'data': ['']}, 'empty'),
        ({'vtype': 'REG_NONE', 'data': ''}, 'vtype'),
        ({'vtype': 'REG_SZ'}, 'data is required'),
        ({'action': 'bogus'}, 'action'),
    ])
    def test_registry_validation(self, kw, match):
        item = {'type': 'registry', 'key': KEY, 'name': 'n'}
        item.update(kw)
        with pytest.raises(BundleError, match=match):
            wb.normalize_item(item)

    def test_registry_key_actions_reject_name(self):
        with pytest.raises(BundleError, match='name is not allowed'):
            wb.normalize_item({'type': 'registry', 'key': KEY,
                               'action': 'delete_key', 'name': 'x'})
        with pytest.raises(BundleError, match='two key components'):
            wb.normalize_item({'type': 'registry', 'key': 'Software',
                               'action': 'delete_key'})

    @pytest.mark.parametrize('name', ['**del.x', '*key', '*VALUES'])
    def test_reserved_value_names(self, name):
        with pytest.raises(BundleError, match='reserved'):
            reg(name=name, vtype='REG_SZ', data='x')

    def test_precedence_keys(self):
        assert wb.precedence_key(reg(name='AbC', vtype='REG_SZ', data='x')) \
            == 'reg|machine|software\\policies\\test|abc'
        assert wb.precedence_key(reg(action='delete_all_values')) == \
            'reg|machine|software\\policies\\test|*values'
        assert wb.precedence_key(reg(action='create_key')) == \
            'reg|machine|software\\policies\\test|*key'
        assert wb.precedence_key(reg(action='delete_key',
                                     key=KEY + '\\X')) == \
            'reg|machine|software\\policies\\test\\x|*key'
        assert wb.precedence_key(wb.normalize_item(
            {'type': 'secedit', 'section': 'Event Audit',
             'name': 'auditlogonevents', 'value': '1'})) == \
            'sec|Event Audit|auditlogonevents'
        assert wb.precedence_key(wb.normalize_item(
            {'type': 'audit', 'subcategory': GUID, 'setting': 'none'})) == \
            'aud|' + GUID.lower()
        assert wb.precedence_key(wb.normalize_item(
            {'type': 'firewall', 'name': 'Web In', 'direction': 'in',
             'action': 'allow', 'protocol': 'any'})) == 'fw|web in'
        assert wb.precedence_key(wb.normalize_item(
            {'type': 'service', 'name': 'Spooler', 'start': 'manual'})) == \
            'svc|spooler'
        assert wb.precedence_key(wb.normalize_item(
            {'type': 'drive-map', 'letter': 'h:',
             'unc': '\\\\fs\\h'})) == 'drv|H:'

    def test_restricted_classifier(self):
        assert wb.item_class(reg(name='x', vtype='REG_SZ', data='')) == \
            'restricted'
        assert wb.item_class(reg(
            key='Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\X',
            name='x', vtype='REG_SZ', data='')) == 'restricted'
        assert wb.item_class(reg(key='Software\\Contoso', name='x',
                                 vtype='REG_SZ', data='')) == 'unrestricted'
        assert wb.item_class(reg(key='SOFTWARE\\POLICIES', action='create_key')
                             ) == 'unrestricted'
        assert wb.item_class(wb.normalize_item(
            {'type': 'secedit', 'section': 'Registry Values',
             'name': 'MACHINE\\Software\\Policies\\X\\V',
             'value': '4,1'})) == 'restricted'
        drive = {'type': 'drive-map', 'letter': 'H:',
                 'unc': '\\\\fs.corp.example\\home'}
        assert wb.item_class(wb.normalize_item(drive), ['corp.example']) == \
            'restricted'
        assert wb.item_class(wb.normalize_item(drive), ['other.example']) == \
            'unrestricted'
        for preset in ({'type': 'inactivity-lock', 'seconds': 60},
                       {'type': 'ntlm-restrict', 'mode': 'audit'},
                       {'type': 'browser-sso'}):
            assert wb.item_class(wb.normalize_item(preset)) == 'restricted'

    def test_firewall(self):
        item = wb.normalize_item({
            'type': 'firewall', 'name': 'WinRM', 'direction': 'in',
            'action': 'allow', 'protocol': 'tcp',
            'local_ports': '5985-5986, 80', 'remote_addresses': [
                '10.1.2.3/8', 'localsubnet', '2001:db8::1'],
            'profiles': ['public', 'private']})
        assert item['local_ports'] == '5985-5986,80'
        assert item['remote_addresses'] == ['10.0.0.0/8', 'LocalSubnet',
                                            '2001:db8::1/128']
        assert item['profiles'] == ['private', 'public']
        assert item['enabled'] is True
        for bad in ({'local_ports': '0'}, {'local_ports': '90-80'},
                    {'protocol': 'icmpv4', 'local_ports': '1'},
                    {'remote_addresses': ['bogus']}, {'profiles': []},
                    {'program': 'relative.exe'}, {'name': 'bad/name'}):
            raw = {'type': 'firewall', 'name': 'x', 'direction': 'in',
                   'action': 'block', 'protocol': 'tcp'}
            raw.update(bad)
            with pytest.raises(BundleError):
                wb.normalize_item(raw)

    @pytest.mark.parametrize('name', ['fng-agent', 'EventLog', 'rpcss',
                                      'RpcEptMapper', 'DcomLaunch', 'SamSs',
                                      'LSM', 'Winmgmt'])
    def test_service_blocklist(self, name):
        with pytest.raises(BundleError, match='must not be managed'):
            wb.normalize_item({'type': 'service', 'name': name,
                               'start': 'disabled'})

    def test_drive_map(self):
        with pytest.raises(BundleError, match='D: to Z:'):
            wb.normalize_item({'type': 'drive-map', 'letter': 'C:',
                               'unc': '\\\\fs\\s'})
        with pytest.raises(BundleError, match='unc'):
            wb.normalize_item({'type': 'drive-map', 'letter': 'H:',
                               'unc': 'C:\\share'})

    def test_presets(self):
        assert wb.normalize_item({'type': 'browser-sso'}) == {
            'type': 'browser-sso', 'scope': 'machine', 'delegate': False,
            'browsers': ['chrome', 'edge', 'firefox']}
        with pytest.raises(BundleError):
            wb.normalize_item({'type': 'inactivity-lock', 'seconds': 59})
        with pytest.raises(BundleError):
            wb.normalize_item({'type': 'ntlm-restrict', 'mode': 'block'})
        with pytest.raises(BundleError):
            wb.normalize_item({'type': 'browser-sso', 'browsers': ['ie']})


CA_PEM = None


def _ca_pem(ca=True):
    import datetime
    from cryptography import x509 as cx509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, 'Test CA')])
    now = datetime.datetime(2026, 1, 1)
    cert = cx509.CertificateBuilder().subject_name(name).issuer_name(
        name).public_key(key.public_key()).serial_number(1).not_valid_before(
        now).not_valid_after(now + datetime.timedelta(days=1)).add_extension(
        cx509.BasicConstraints(ca=ca, path_length=None), critical=True).sign(
        key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.PEM).decode()


class TestCertificateItems:
    def test_root(self):
        pem = _ca_pem()
        item = wb.normalize_item({'type': 'certificate-trust',
                                  'store': 'Root', 'pem': pem})
        assert wb.precedence_key(item).startswith('crt|Root|')
        assert wb.item_class(item) == 'unrestricted'

    def test_root_requires_ca(self):
        with pytest.raises(BundleError, match='CA:TRUE'):
            wb.normalize_item({'type': 'certificate-trust', 'store': 'CA',
                               'pem': _ca_pem(ca=False)})
        wb.normalize_item({'type': 'certificate-trust',
                           'store': 'TrustedPeople', 'pem': _ca_pem(False)})

    def test_one_certificate(self):
        pem = _ca_pem()
        with pytest.raises(BundleError, match='exactly one'):
            wb.normalize_item({'type': 'certificate-trust', 'store': 'Root',
                               'pem': pem + pem})


# ---------------------------------------------------------------------------
# Seeded randomized fuzzing (no extra dependency)
# ---------------------------------------------------------------------------

def _mutations(raw, rng, count):
    for _i in range(count):
        buf = bytearray(raw)
        for _j in range(rng.randint(1, 8)):
            op = rng.randint(0, 3)
            pos = rng.randrange(len(buf)) if buf else 0
            if op == 0 and buf:
                buf[pos] = rng.randrange(256)
            elif op == 1:
                buf[pos:pos] = bytes(rng.randrange(256) for _k in range(
                    rng.randint(1, 4)))
            elif op == 2 and buf:
                del buf[pos:pos + rng.randint(1, 8)]
            else:
                buf = buf[:pos]
        yield bytes(buf)


@pytest.mark.parametrize('fixture,parse', [
    ('machine-registry.pol', lambda raw: wb.parse_registry_pol(raw,
                                                               'machine')),
    ('GptTmpl.inf', wb.parse_gpttmpl),
    ('audit.csv', wb.parse_audit_csv),
    ('gpmc-backup.zip', lambda raw: wb.import_bundle(raw, scope='machine')),
])
def test_fuzz_parsers(fixture, parse):
    """Mutated inputs either parse into valid items or raise BundleError."""
    rng = random.Random(20261023)
    raw = data(fixture)
    for sample in _mutations(raw, rng, 1500):
        try:
            result = parse(sample)
        except BundleError:
            continue
        items = result['items'] if isinstance(result, dict) else result
        for item in items:
            assert wb.normalize_item(item) == item


def test_fuzz_registry_roundtrip():
    """Random valid registry items survive write/parse unchanged."""
    rng = random.Random(4711)
    alphabet = 'abcXYZ019 _-.\u00e9\u4e2d'
    for _n in range(200):
        items = {}
        for _m in range(rng.randint(1, 12)):
            key = '\\'.join(''.join(rng.choice(alphabet[:-2]) for _c in
                                    range(rng.randint(1, 8))).strip(' .') or
                            'k' for _p in range(rng.randint(2, 4)))
            vtype = rng.choice(wb.REG_VTYPES)
            data_value = {
                'REG_SZ': ''.join(rng.choice(alphabet) for _c in range(
                    rng.randint(0, 20))),
                'REG_EXPAND_SZ': '%' + 'x' * rng.randint(0, 5) + '%',
                'REG_MULTI_SZ': ['v%d' % i for i in range(rng.randint(0, 5))],
                'REG_DWORD': rng.randrange(2 ** 32),
                'REG_QWORD': rng.randrange(2 ** 64),
                'REG_BINARY': base64.b64encode(bytes(rng.randrange(256) for
                                                     _c in range(rng.randint(
                                                         0, 40)))).decode(),
            }[vtype]
            action = rng.choice(wb.REG_ACTIONS)
            raw = {'type': 'registry', 'key': key, 'action': action}
            if action not in wb.KEY_ACTIONS:
                raw['name'] = 'n%d' % rng.randint(0, 5)
            if action in ('set', 'set_if_absent'):
                raw['vtype'] = vtype
                raw['data'] = data_value
            item = wb.normalize_item(raw)
            items[wb.precedence_key(item)] = item
        written = wb.write_registry_pol(list(items.values()))
        parsed = wb.parse_registry_pol(written, 'machine')
        assert sorted(strip_origin(parsed), key=wb.sort_key) == sorted(
            items.values(), key=wb.sort_key)
