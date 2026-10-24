#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Unit tests for the shared freeipa-ng Windows server helpers
(ipaserver/plugins/winbase.py): NetBIOS and local account names, the SPN
alias set, the getkeytab ASN.1 encoding (golden bytes from the asn1c
encoder), machine passwords, canonical JSON, the realm section and the
privileged-connection invariant P1.  No server is needed; an in-memory
LDAP double (FakeLDAP) stands in for the directory and is reused by the
other test_win*.py modules.
"""

import contextlib
import datetime
import os
import re
import string

import ldap
import pytest

from ipalib import api, errors
from ipapython.dn import DN
from ipapython.ipaldap import LDAPClient


def ensure_test_env():
    """The unit-test API is bootstrapped but not finalized when there is
    no ~/.ipa/default.conf; the win* plugins need a realm at run time."""
    if 'realm' not in api.env and not api.env.__islocked__():
        api.env.realm = api.env.domain.upper()


ensure_test_env()

from ipaserver.plugins import winbase  # noqa: E402

pytestmark = pytest.mark.tier0

BASEDN = api.env.basedn
REALM = api.env.realm

# ---------------------------------------------------------------------------
# In-memory LDAP double
# ---------------------------------------------------------------------------

_DT_ATTRS = {
    'fngwinmachinepwdlastset', 'fngwinlastcheckin', 'fngwinlapslastrotation',
    'fngwinlapsrotaterequested', 'fngwinenrolltokenexpiry',
    'fngwinkeycreated', 'krblastpwdchange',
}
_INT_ATTRS = {
    'fngwinmachinepwdmaxage', 'fngwinlapsappliedseq',
    'fngwinpolicypriority', 'fngwinpolicyrevision',
    'fngwinenrolltokenmaxuses', 'fngwinenrolltokenusesleft',
    'fngwincheckininterval', 'fngwinmaxlocalaccounts',
    'fngwinaccountgracedays', 'fngwinlapsmaxage',
    'fngwinlapspostrevealrotation', 'fngwintokenmaxlifetime',
}
_BOOL_ATTRS = {
    'ipaenabledflag', 'nsaccountlock', 'fngwinhbacenforce',
    'fngwinlapsenabled', 'fngwinbitlockerescrow', 'fngwinupdatedns',
    'fngwinpolicyunrestricted', 'fngwinlocalgroupauthoritative',
    'idnsallowdynupdate', 'idnszoneactive',
}
_DN_ATTRS = {'memberof', 'memberuser', 'memberhost', 'memberservice',
             'member', 'managedby', 'fngwinenrolltokenhostgroup'}
_BINARY_ATTRS = {'fngwinkeyprivate', 'fngwinpolicybundle'}


def _decode(attr, raw):
    attr = attr.lower()
    if attr in _BINARY_ATTRS:
        return raw
    text = raw.decode('utf-8') if isinstance(raw, bytes) else raw
    if attr in _DT_ATTRS:
        return datetime.datetime.strptime(text, '%Y%m%d%H%M%SZ')
    if attr in _INT_ATTRS:
        return int(text)
    if attr in _BOOL_ATTRS:
        return text.upper() == 'TRUE'
    if attr in _DN_ATTRS:
        return DN(text)
    return text


def _text(value):
    if isinstance(value, bool):
        return 'TRUE' if value else 'FALSE'
    if isinstance(value, datetime.datetime):
        return value.strftime('%Y%m%d%H%M%SZ')
    if isinstance(value, DN):
        return str(value).lower()
    if isinstance(value, bytes):
        return value.decode('latin-1')
    return str(value)


class FakeEntry(dict):
    """A minimal LDAPEntry look-alike with case-insensitive names."""

    def __init__(self, dn, attrs=None):
        super(FakeEntry, self).__init__()
        self.dn = DN(dn)
        for key, value in (attrs or {}).items():
            self[key] = value

    def __setitem__(self, key, value):
        if not isinstance(value, (list, tuple)):
            value = [value]
        super(FakeEntry, self).__setitem__(key.lower(), list(value))

    def __getitem__(self, key):
        return super(FakeEntry, self).__getitem__(key.lower())

    def __contains__(self, key):
        return super(FakeEntry, self).__contains__(key.lower())

    def get(self, key, default=None):
        return super(FakeEntry, self).get(key.lower(), default)

    def pop(self, key, *default):
        return super(FakeEntry, self).pop(key.lower(), *default)

    @property
    def single_value(self):
        return {k: v[0] for k, v in self.items() if v}


def _split(body):
    """Split '(a)(b)(c)' into ['(a)', '(b)', '(c)']."""
    parts, depth, start = [], 0, None
    for i, c in enumerate(body):
        if c == '(':
            if depth == 0:
                start = i
            depth += 1
        elif c == ')':
            depth -= 1
            if depth == 0:
                parts.append(body[start:i + 1])
    return parts


def _unescape(value):
    return re.sub(r'\\([0-9a-fA-F]{2})',
                  lambda m: chr(int(m.group(1), 16)), value)


def _match(flt, entry):
    assert flt.startswith('(') and flt.endswith(')'), flt
    body = flt[1:-1]
    if body[0] in '&|':
        results = [_match(f, entry) for f in _split(body[1:])]
        return all(results) if body[0] == '&' else any(results)
    if body[0] == '!':
        return not _match(_split(body[1:])[0], entry)
    m = re.match(r'^([A-Za-z0-9;.-]+)(<=|>=|=)(.*)$', body)
    attr, op, value = m.groups()
    values = entry.get(attr, [])
    if op == '=' and value == '*':
        return bool(values)
    value = _unescape(value).lower()
    if attr.lower() in _DN_ATTRS or attr.lower() == 'entrydn':
        value = str(DN(value)).lower()
    for v in values:
        t = _text(v).lower()
        if op == '=' and t == value:
            return True
        if op in ('<=', '>='):
            a, b = t, value
            if a.lstrip('-').isdigit() and b.lstrip('-').isdigit():
                a, b = int(a), int(b)
            if (op == '<=' and a <= b) or (op == '>=' and a >= b):
                return True
    return False


class FakeLDAP:
    SCOPE_BASE = ldap.SCOPE_BASE
    SCOPE_ONELEVEL = ldap.SCOPE_ONELEVEL
    SCOPE_SUBTREE = ldap.SCOPE_SUBTREE
    MATCH_ALL = LDAPClient.MATCH_ALL
    MATCH_ANY = LDAPClient.MATCH_ANY
    MATCH_NONE = LDAPClient.MATCH_NONE
    make_filter = classmethod(LDAPClient.make_filter.__func__)
    make_filter_from_attr = classmethod(
        LDAPClient.make_filter_from_attr.__func__)
    combine_filters = classmethod(LDAPClient.combine_filters.__func__)
    encode = LDAPClient.encode

    def __init__(self, readable=None):
        self.entries = {}
        self.modifications = []
        self.readable = readable   # None: everything readable
        self.extop_requests = []
        self.extop_reply = None

    @staticmethod
    def _key(dn):
        return str(DN(dn)).lower()

    def view(self, readable=None):
        """Another connection to the same data, e.g. as a less privileged
        identity that can read only *readable* attributes."""
        other = FakeLDAP(readable={a.lower() for a in readable}
                         if readable is not None else None)
        other.entries = self.entries
        other.modifications = self.modifications
        other.extop_reply = self.extop_reply
        other.extop_requests = self.extop_requests
        return other

    def unbind(self):
        pass

    def close(self):
        pass

    @property
    def conn(self):
        return self

    @staticmethod
    def _encode_datetime(value):
        return value.strftime('%Y%m%d%H%M%SZ')

    # -- data ---------------------------------------------------------------

    def add(self, dn, **attrs):
        entry = FakeEntry(dn, attrs)
        self.entries[self._key(dn)] = entry
        return entry

    def make_entry(self, dn, attrs=None, **kw):
        attrs = dict(attrs or {})
        attrs.update(kw)
        return FakeEntry(dn, attrs)

    def add_entry(self, entry):
        key = self._key(entry.dn)
        if key in self.entries:
            raise errors.DuplicateEntry()
        self.entries[key] = FakeEntry(entry.dn, dict(entry))
        self.modifications.append(('add', entry.dn, dict(entry)))

    def delete_entry(self, dn):
        if self.entries.pop(self._key(dn), None) is None:
            raise errors.NotFound(reason='no such entry')
        self.modifications.append(('delete', DN(dn), None))

    def _view(self, entry, attrs_list):
        out = FakeEntry(entry.dn)
        for key, values in entry.items():
            if self.readable is not None and key not in self.readable:
                continue
            if attrs_list and '*' not in attrs_list and key not in {
                    a.lower() for a in attrs_list}:
                continue
            out[key] = list(values)
        return out

    def get_entry(self, dn, attrs_list=None, **kw):
        entry = self.entries.get(self._key(dn))
        if entry is None:
            raise errors.NotFound(reason='%s not found' % dn)
        return self._view(entry, attrs_list)

    def find_entries(self, filter=None, attrs_list=None, base_dn=None,
                     scope=ldap.SCOPE_SUBTREE, **kw):
        base = DN(base_dn)
        found = []
        for entry in self.entries.values():
            dn = entry.dn
            if scope == ldap.SCOPE_BASE and dn != base:
                continue
            if scope == ldap.SCOPE_ONELEVEL and (
                    len(dn) != len(base) + 1 or not dn.endswith(base)):
                continue
            if scope == ldap.SCOPE_SUBTREE and not dn.endswith(base):
                continue
            if filter and not _match(filter, self._view(entry, None)):
                continue
            found.append(self._view(entry, attrs_list))
        if not found:
            raise errors.NotFound(reason='no matching entries')
        return found, False

    # -- modifications --------------------------------------------------------

    @contextlib.contextmanager
    def error_handler(self, arg_desc=None):
        try:
            yield
        except ldap.NO_SUCH_ATTRIBUTE:
            raise errors.MidairCollision()
        except ldap.TYPE_OR_VALUE_EXISTS:
            raise errors.DuplicateEntry()
        except ldap.NO_SUCH_OBJECT:
            raise errors.NotFound(reason='no such entry')

    def modify_s(self, dn, modlist):
        entry = self.entries.get(self._key(dn))
        if entry is None:
            raise ldap.NO_SUCH_OBJECT()
        staged = FakeEntry(entry.dn, dict(entry))
        for op, attr, values in modlist:
            decoded = [_decode(attr, v) for v in values or []]
            current = list(staged.get(attr, []))
            if op == ldap.MOD_REPLACE:
                current = decoded
            elif op == ldap.MOD_ADD:
                for v in decoded:
                    if v in current:
                        raise ldap.TYPE_OR_VALUE_EXISTS()
                    current.append(v)
            elif op == ldap.MOD_DELETE:
                if not decoded:
                    current = []
                for v in decoded:
                    if v not in current:
                        raise ldap.NO_SUCH_ATTRIBUTE()
                    current.remove(v)
            if current:
                staged[attr] = current
            else:
                staged.pop(attr, None)
        self.entries[self._key(dn)] = staged
        self.modifications.append(('modify', DN(dn), list(modlist)))

    def remove_cache_entry(self, dn):
        pass

    # -- getkeytab extended operation ---------------------------------------

    def extop(self, request):
        self.extop_requests.append(request)
        return 1

    def result4(self, msgid, all=1, add_ctrls=0, add_extop=0,
                resp_ctrl_classes=None):
        cls = resp_ctrl_classes[winbase.KEYTAB_GET_OID]
        ctrl = cls()
        ctrl.controlType = winbase.KEYTAB_GET_OID
        ctrl.decodeControlValue(self.extop_reply)
        return (ldap.RES_EXTENDED, [], msgid, [ctrl], None, None)


# ---------------------------------------------------------------------------
# NetBIOS, SPNs, local names, passwords
# ---------------------------------------------------------------------------

class TestNames:
    @pytest.mark.parametrize('name', ['WS042', 'a', 'ws-042', 'A' * 15,
                                      'X1-Y2'])
    def test_valid_netbios(self, name):
        assert winbase.validate_netbios_name(name) == name.upper()

    @pytest.mark.parametrize('name', ['', 'A' * 16, '-WS', 'WS-', 'W_S',
                                      'W.S', '12345', 'ws 1', 'ä'])
    def test_invalid_netbios(self, name):
        with pytest.raises(ValueError):
            winbase.validate_netbios_name(name)

    def test_default_netbios(self):
        assert winbase.default_netbios_name('ws042.corp.example') == 'WS042'
        assert winbase.default_netbios_name(
            'very-long-host-name.corp.example') is None
        assert winbase.default_netbios_name('123.corp.example') is None

    def test_spn_alias_set(self):
        canonical, principals = winbase.windows_principals(
            'ws042.corp.example', 'WS042', 'CORP.EXAMPLE')
        assert canonical == 'host/ws042.corp.example@CORP.EXAMPLE'
        assert principals == [
            'host/ws042.corp.example@CORP.EXAMPLE',
            'RestrictedKrbHost/ws042.corp.example@CORP.EXAMPLE',
            'TERMSRV/ws042.corp.example@CORP.EXAMPLE',
            'cifs/ws042.corp.example@CORP.EXAMPLE',
            'HTTP/ws042.corp.example@CORP.EXAMPLE',
            'WSMAN/ws042.corp.example@CORP.EXAMPLE',
            'host/ws042@CORP.EXAMPLE',
            'RestrictedKrbHost/ws042@CORP.EXAMPLE',
            'TERMSRV/ws042@CORP.EXAMPLE',
            'cifs/ws042@CORP.EXAMPLE',
            'WSMAN/ws042@CORP.EXAMPLE',
        ]
        assert winbase.short_alias_principals('WS042', 'R') == [
            p.replace('CORP.EXAMPLE', 'R') for p in principals[6:]]

    @pytest.mark.parametrize('name,valid', [
        ('jdoe', True), ('a' * 20, True), ('a' * 21, False), ('', False),
        ('j.doe', True), ('jdoe.', False), ('...', False), (' . ', False),
        ('j@doe', False), ('j/doe', False), ('j\x01', False),
        ('j[doe]', False), ('j doe', True),
    ])
    def test_local_name_validity(self, name, valid):
        assert winbase.is_valid_local_name(name) is valid

    def test_local_name_derivation(self):
        assert winbase.local_name_for('jdoe', 'u1') == 'jdoe'
        for uid in ('administrator', 'Guest', 'users', 'KRBTGT',
                    'remote desktop users'):
            derived = winbase.local_name_for(uid, 'uid-1')
            assert derived != uid and winbase.is_valid_local_name(derived)
            assert re.match(r'^.{1,13}-[a-z2-7]{6}$', derived)
        assert winbase.local_name_for('fngadmin', 'u', 'FngAdmin') != \
            'fngadmin'
        long = winbase.local_name_for('a.very.long.user.name', 'u2')
        assert long.startswith('a.very.long.u-') and len(long) == 20
        odd = winbase.local_name_for('j/d@x', 'u3')
        assert odd.startswith('j_d_x-')
        assert winbase.local_name_for('x' * 30, 'a') != \
            winbase.local_name_for('x' * 30, 'b')

    def test_machine_password(self):
        pw = winbase.generate_machine_password()
        assert len(pw) == 120
        assert set(pw) <= set(string.ascii_letters + string.digits)
        assert winbase.generate_machine_password() != pw
        assert winbase.validate_machine_password(pw) == pw
        for bad in ('a' * 63, 'a' * 257, 'a' * 63 + '!', None):
            with pytest.raises(ValueError):
                winbase.validate_machine_password(bad)

    def test_canonical_json_and_digest(self):
        assert winbase.canonical_json({'z': 1, 'a': {'b': [2]}}) == \
            b'{"a":{"b":[2]},"z":1}'
        assert winbase.digest([1]) == winbase.digest([1])
        assert winbase.digest({'a': 1, 'b': 2}) == winbase.digest(
            {'b': 2, 'a': 1})

    def test_supported_encryption_types(self):
        assert winbase.supported_encryption_types(
            ['aes256-cts-hmac-sha1-96', 'aes128-cts-hmac-sha1-96']) == 0x18
        assert winbase.supported_encryption_types(
            ['aes256-cts-hmac-sha1-96']) == 0x10
        assert winbase.supported_encryption_types(
            ['aes128-cts-hmac-sha1-96']) == 0x08

    def test_rotate_for_host(self):
        servers = ['c.x', 'a.x', 'b.x']
        r1 = winbase.rotate_for_host(servers, 'ws1.x')
        assert sorted(r1) == sorted(servers)
        assert r1 == winbase.rotate_for_host(list(reversed(servers)), 'WS1.x')
        rotations = {tuple(winbase.rotate_for_host(servers, 'ws%d.x' % i))
                     for i in range(50)}
        assert len(rotations) == 3
        assert winbase.rotate_for_host([], 'x') == []

    def test_single_lists_and_scalars(self):
        """Regression: in add/mod pre-callbacks entry_attrs holds the
        option values as scalars; single() indexed them, cutting strings
        to their first character and failing on int and bool."""
        dn_value = DN(('cn', 'x'), BASEDN)
        entry = {'s': 'T1NBA', 'l': ['T1NBA', 'X'], 't': ('a',),
                 'i': 2, 'zero': 0, 'b': True, 'f': False, 'dn': dn_value,
                 'empty': [], 'estr': '', 'none': None}
        assert winbase.single(entry, 's') == 'T1NBA'
        assert winbase.single(entry, 'l') == 'T1NBA'
        assert winbase.single(entry, 't') == 'a'
        assert winbase.single(entry, 'i') == 2
        assert winbase.single(entry, 'zero', 7) == 0
        assert winbase.single(entry, 'b') is True
        assert winbase.single(entry, 'f', True) is False
        assert winbase.single(entry, 'dn') == dn_value
        assert winbase.single(entry, 'empty', 'd') == 'd'
        assert winbase.single(entry, 'estr', 'd') == 'd'
        assert winbase.single(entry, 'none', 'd') == 'd'
        assert winbase.single(entry, 'missing', 'd') == 'd'
        assert winbase.single(None, 's', 'd') == 'd'

    def test_opaque_params(self):
        assert winbase.OpaqueStr('e').safe_value('secret-jwe') == \
            '<10 characters>'
        assert winbase.ReportDict('r').safe_value({'b': 1, 'a': 2}) == \
            '<dict: a,b>'


# ---------------------------------------------------------------------------
# getkeytab ASN.1 (golden bytes from asn1/ipa_asn1.c, asn1c der_encode)
# ---------------------------------------------------------------------------

GOLDEN_NEWKEYS_PW = bytes.fromhex(
    'a03e303ca0260424686f73742f77733034322e636f72702e6578616d706c65404'
    '34f52502e4558414d504c45a1083006020112020111a2080406416263313233')
GOLDEN_NEWKEYS_NOPW = bytes.fromhex(
    'a0343032a0260424686f73742f77733034322e636f72702e6578616d706c65404'
    '34f52502e4558414d504c45a1083006020112020111')
GOLDEN_NEWKEYS_ONE = bytes.fromhex(
    'a01c301aa00c040a686f73742f612e624052a1053003020112a203040178')
GOLDEN_REPLY = bytes.fromhex(
    'a23d303b0202012c30353022a00f300da003020112a106040401020304a10f300d'
    'a003020103a106040453414c54300fa00d300ba003020111a10404020506')


class TestGetKeytab:
    def test_newkeys_with_password(self):
        assert winbase.encode_getkeytab_newkeys(
            'host/ws042.corp.example@CORP.EXAMPLE', [18, 17],
            'Abc123') == GOLDEN_NEWKEYS_PW

    def test_newkeys_without_password(self):
        assert winbase.encode_getkeytab_newkeys(
            'host/ws042.corp.example@CORP.EXAMPLE',
            [18, 17]) == GOLDEN_NEWKEYS_NOPW

    def test_newkeys_single_enctype(self):
        assert winbase.encode_getkeytab_newkeys(
            'host/a.b@R', [18], 'x') == GOLDEN_NEWKEYS_ONE

    def test_reply(self):
        assert winbase.decode_getkeytab_reply(GOLDEN_REPLY) == (300, [18, 17])

    @pytest.mark.parametrize('raw', [b'', b'\x30\x00', GOLDEN_NEWKEYS_PW,
                                     GOLDEN_REPLY + b'\0'])
    def test_reply_malformed(self, raw):
        with pytest.raises(ValueError):
            winbase.decode_getkeytab_reply(raw)

    def test_set_keys_from_password(self):
        conn = FakeLDAP()
        conn.extop_reply = GOLDEN_REPLY
        kvno, enctypes = winbase.set_keys_from_password(
            conn, 'host/ws042.corp.example@CORP.EXAMPLE', 'Abc123',
            ['aes256-cts-hmac-sha1-96', 'aes128-cts-hmac-sha1-96'])
        assert (kvno, enctypes) == (300, ['aes256-cts-hmac-sha1-96',
                                          'aes128-cts-hmac-sha1-96'])
        [request] = conn.extop_requests
        assert request.requestName == '2.16.840.1.113730.3.8.10.5'
        assert request.encodedRequestValue() == GOLDEN_NEWKEYS_PW

    @pytest.mark.parametrize('enctypes', [
        ['arcfour-hmac'], ['des3-cbc-sha1'],
        ['aes256-cts-hmac-sha384-192'], []])
    def test_never_other_enctypes(self, enctypes):
        conn = FakeLDAP()
        with pytest.raises(errors.ValidationError):
            winbase.set_keys_from_password(conn, 'host/a.b@R', 'x', enctypes)
        assert conn.extop_requests == []


# ---------------------------------------------------------------------------
# Configuration and realm data
# ---------------------------------------------------------------------------

def masters(conn, servers):
    """servers: {fqdn: {'KDC': [...configstrings], 'HTTP': [...]}}"""
    base = DN(api.env.container_masters, BASEDN)
    for fqdn, roles in servers.items():
        conn.add(DN(('cn', fqdn), base), cn=fqdn, objectclass=['nsContainer'])
        for role, strings in roles.items():
            conn.add(DN(('cn', role), ('cn', fqdn), base), cn=role,
                     objectclass=['nsContainer', 'ipaConfigObject'],
                     ipaconfigstring=strings)


class TestConfigAndRealm:
    def test_defaults_without_entry(self):
        cfg = winbase.load_config(FakeLDAP())
        assert cfg['fngwinhbacenforce'] is True
        assert cfg['fngwinenctypes'] == ['aes256-cts-hmac-sha1-96',
                                         'aes128-cts-hmac-sha1-96']
        assert cfg['fngwindefaultlogondomain'] == REALM
        assert cfg['fngwinescrowmode'] == 'server'
        assert cfg['fngwinmaxlocalaccounts'] == 500

    def test_values_and_absent_logon_domain(self):
        conn = FakeLDAP()
        conn.add(winbase.config_dn(), objectclass=['fngWindowsConfig'],
                 fngWinHbacEnforce=False, fngWinCheckinInterval=600,
                 fngWinEnctypes=['aes128-cts-hmac-sha1-96'],
                 fngWinKdcList=['kdc2.x', 'kdc1.x'])
        cfg = winbase.load_config(conn)
        assert cfg['fngwinhbacenforce'] is False
        assert cfg['fngwincheckininterval'] == 600
        assert cfg['fngwinenctypes'] == ['aes128-cts-hmac-sha1-96']
        assert cfg['fngwindefaultlogondomain'] is None
        assert cfg['fngwinlapsmaxage'] == 30

    def test_capable_servers(self):
        conn = FakeLDAP()
        masters(conn, {
            'ipa1.x': {'KDC': ['enabledService', 'fngWindowsHbac'],
                       'HTTP': ['enabledService', 'fngWindowsApi']},
            'ipa2.x': {'KDC': ['enabledService'],
                       'HTTP': ['enabledService']},
            'ipa3.x': {'KDC': ['hiddenService', 'fngWindowsHbac'],
                       'HTTP': ['enabledService', 'fngWindowsApi']},
        })
        assert winbase.capable_servers(conn, 'KDC', 'fngWindowsHbac') == \
            ['ipa1.x']
        assert winbase.capable_servers(conn, 'HTTP', 'fngWindowsApi') == \
            ['ipa1.x', 'ipa3.x']
        assert winbase.all_role_servers(conn, 'KDC') == ['ipa1.x', 'ipa2.x']

    def test_realm_section(self):
        conn = FakeLDAP()
        masters(conn, {
            'ipa1.x': {'KDC': ['enabledService', 'fngWindowsHbac'],
                       'HTTP': ['enabledService', 'fngWindowsApi']},
            'ipa2.x': {'KDC': ['enabledService', 'fngWindowsHbac'],
                       'HTTP': ['enabledService', 'fngWindowsApi']},
        })
        conn.add(DN(api.env.container_realm_domains, BASEDN),
                 associateddomain=['corp.example', 'Other.Example'])
        cfg = winbase.load_config(conn)
        cfg['fngwinntpservers'] = ['ntp2.x', 'ntp1.x']
        section = winbase.realm_section(conn, 'ws1.corp.example', 'WS1', cfg,
                                        certs=[(b'\x30\x00', 'CA')])
        assert section['realm'] == REALM
        assert section['realm_domains'] == ['corp.example', 'other.example']
        assert sorted(section['kdcs']) == ['ipa1.x', 'ipa2.x']
        assert section['kpasswd'] == section['kdcs']
        assert section['ntp'] == ['ntp1.x', 'ntp2.x']
        assert section['realm_flags'] == ['tcpsupported']
        assert section['netbios_name'] == 'WS1'
        assert section['ca_chain_pem'].startswith(
            '-----BEGIN CERTIFICATE-----\nMAA=\n')
        digest = section.pop('digest')
        assert digest == winbase.digest(section)
        section['digest'] = digest
        again = winbase.realm_section(conn, 'ws1.corp.example', 'WS1', cfg,
                                      certs=[(b'\x30\x00', 'CA')])
        assert again == section

    def test_explicit_kdcs(self):
        conn = FakeLDAP()
        cfg = winbase.load_config(conn)
        cfg['fngwinkdclist'] = ['k1.x', 'k2.x', 'k3.x', 'k4.x']
        section = winbase.realm_section(conn, 'h.x', 'H', cfg, certs=[])
        assert sorted(section['kdcs']) == ['k1.x', 'k2.x', 'k3.x', 'k4.x']
        assert section['kpasswd'] == section['kdcs'][:3]

    def test_realm_enctype_status(self):
        conn = FakeLDAP()
        dn = DN(('cn', REALM), ('cn', 'kerberos'), BASEDN)
        assert winbase.realm_enctype_status(conn) == (None, None)
        conn.add(dn, krbsupportedencsalttypes=[
            'aes256-cts-hmac-sha1-96:normal', 'aes128-cts-hmac-sha1-96:normal',
            'aes256-cts-hmac-sha384-192:normal'],
            krbdefaultencsalttypes=['aes256-cts-hmac-sha384-192:normal'])
        # no aes-sha1 in the default key set: users get no aes-sha1 keys
        assert winbase.realm_enctype_status(conn) == (True, False)

    def test_realm_enctype_status_default_partial(self):
        """Only one aes-sha1 type in krbDefaultEncSaltTypes is not
        enough; a supported list with only special salts is not enough for
        winjoin machine keys."""
        conn = FakeLDAP()
        dn = DN(('cn', REALM), ('cn', 'kerberos'), BASEDN)
        conn.add(dn, krbsupportedencsalttypes=[
            'aes256-cts:special', 'aes128-cts:special'],
            krbdefaultencsalttypes=['aes256-sha2:special',
                                    'aes256-cts:special'])
        assert winbase.realm_enctype_status(conn) == (False, False)

    def test_realm_enctype_status_krb5_aliases(self):
        """Regression: ipa-server-install stores the MIT short aliases
        ("aes256-cts:normal"), and the long-name string comparison made
        every join, check-in rotation and escrow setup fail."""
        conn = FakeLDAP()
        dn = DN(('cn', REALM), ('cn', 'kerberos'), BASEDN)
        # the values of a 4.13.4 / freeipa-ng realm
        conn.add(dn, krbsupportedencsalttypes=[
            'aes256-sha2:normal', 'aes128-sha2:normal',
            'aes256-cts:normal', 'aes256-cts:special',
            'aes128-cts:normal', 'aes128-cts:special',
            'camellia256-cts-cmac:normal'],
            krbdefaultencsalttypes=[
            'aes256-sha2:special', 'aes128-sha2:special',
            'aes256-cts:special', 'aes128-cts:special'])
        # Regression (T1-R2-01): the default list holds aes*-cts:special.
        # The KDC serves that salt in ETYPE-INFO2 and Windows logon accepts
        # it, so users do get usable aes-sha1 keys; only the supported list
        # (winjoin machine keys) needs the normal salt.
        assert winbase.realm_enctype_status(conn) == (True, True)

    @pytest.mark.parametrize('value, expected', [
        ('aes256-cts:normal', (18, 'normal')),
        ('AES256-CTS-HMAC-SHA1-96:normal', (18, 'normal')),
        ('aes256-sha1:special', (18, 'special')),
        ('aes128-cts', (17, 'normal')),
        (b'aes128-cts-hmac-sha1-96:normal', (17, 'normal')),
        ('aes256-sha2:normal', (None, 'normal')),
        ('aes256-cts-hmac-sha384-192:normal', (None, 'normal')),
    ])
    def test_parse_enc_salt_type(self, value, expected):
        assert winbase.parse_enc_salt_type(value) == expected

    def test_normal_salt_enctypes(self):
        assert winbase.normal_salt_enctypes(
            ['aes256-cts:normal', 'aes128-cts:special']) == {18}
        assert winbase.normal_salt_enctypes([]) == set()

    def test_aes_sha1_enctypes(self):
        assert winbase.aes_sha1_enctypes(
            ['aes256-cts:special', 'aes128-cts:normal',
             'aes256-sha2:special', b'aes128-cts-hmac-sha1-96:v4']) == {17, 18}
        assert winbase.aes_sha1_enctypes(['aes256-sha2:normal']) == set()
        assert winbase.aes_sha1_enctypes(None) == set()

    def test_ca_chain_pem_and_pin(self):
        certs = [(b'\x01\x02', 'a'), (b'\x03', 'b')]
        pem = winbase.ca_chain_pem(certs)
        assert pem.count('BEGIN CERTIFICATE') == 2
        import hashlib
        assert winbase.ca_sha256(certs) == hashlib.sha256(
            b'\x01\x02').hexdigest()
        assert winbase.ca_sha256([]) is None


class TestModify:
    def test_replace_and_cas(self):
        conn = FakeLDAP()
        dn = DN(('cn', 't'), BASEDN)
        conn.add(dn, fngWinEnrollTokenUsesLeft=[2])
        winbase.modify(conn, dn, [
            (winbase.MOD_DELETE, 'fngWinEnrollTokenUsesLeft', [2]),
            (winbase.MOD_ADD, 'fngWinEnrollTokenUsesLeft', [1])])
        assert conn.get_entry(dn)['fngwinenrolltokenusesleft'] == [1]
        with pytest.raises(errors.MidairCollision):
            winbase.modify(conn, dn, [
                (winbase.MOD_DELETE, 'fngWinEnrollTokenUsesLeft', [2]),
                (winbase.MOD_ADD, 'fngWinEnrollTokenUsesLeft', [1])])
        winbase.replace(conn, dn, {'fngWinEnrollTokenUsesLeft': None,
                                   'description': ['x']})
        entry = conn.get_entry(dn)
        assert 'fngwinenrolltokenusesleft' not in entry
        assert entry['description'] == ['x']


# ---------------------------------------------------------------------------
# Invariant P1: only allow-listed modules open the privileged connection
# ---------------------------------------------------------------------------

TOP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
ALLOWED_PRIVILEGED = {'winbase.py', 'winjoin.py', 'winenrolltoken.py',
                      'winescrow.py', 'wincheckin.py', 'winconfig.py'}


def _python_files(top):
    for dirpath, _dirnames, filenames in os.walk(top):
        for name in filenames:
            if name.endswith('.py'):
                yield os.path.join(dirpath, name)


class TestInvariantP1:
    def test_privileged_call_sites(self):
        pattern = re.compile(r'\bprivileged_(ldap|context)\s*\(')
        offenders = []
        for path in _python_files(os.path.join(TOP, 'ipaserver')):
            with open(path, encoding='utf-8') as f:
                text = f.read()
            if pattern.search(text):
                if os.path.dirname(path) != os.path.join(
                        TOP, 'ipaserver', 'plugins') or \
                        os.path.basename(path) not in ALLOWED_PRIVILEGED:
                    offenders.append(os.path.relpath(path, TOP))
        assert offenders == []

    def test_external_bind_in_plugins(self):
        pattern = re.compile(r'external_bind|sasl\.external')
        offenders = []
        plugins = os.path.join(TOP, 'ipaserver', 'plugins')
        for path in _python_files(plugins):
            with open(path, encoding='utf-8') as f:
                if pattern.search(f.read()) and os.path.basename(path) not in (
                        'winbase.py', 'ldap2.py'):
                    offenders.append(os.path.basename(path))
        assert offenders == []

    def test_allow_list_matches_module_constant(self):
        assert {m.rsplit('.', 1)[1] + '.py'
                for m in winbase.PRIVILEGED_MODULES} == \
            ALLOWED_PRIVILEGED - {'winbase.py'}

    def test_runtime_check_refuses_other_modules(self):
        with pytest.raises(errors.InternalError):
            winbase.privileged_ldap()
        with pytest.raises(errors.InternalError):
            winbase.privileged_context()

    def test_refuses_non_ldapi(self, monkeypatch):
        class FakeEnv:
            ldap_uri = 'ldap://example'

        monkeypatch.setattr(winbase, 'api', type('A', (), {
            'env': FakeEnv()})())
        with pytest.raises(errors.InternalError):
            winbase._open_privileged()


# ---------------------------------------------------------------------------
# HBAC helpers
# ---------------------------------------------------------------------------

class TestHbacHelpers:
    def test_rule_from_entry(self):
        entry = FakeEntry('ipauniqueid=1,cn=hbac,%s' % BASEDN, {
            'cn': 'r', 'ipaenabledflag': True, 'usercategory': 'all',
            'memberhost': [DN('fqdn=h,cn=computers,cn=accounts', BASEDN)]})
        rule = winbase.hbac_rule_from_entry(entry)
        assert rule['enabled'] and rule['type'] == 'allow'
        assert rule['memberhost'] == [DN('fqdn=h,cn=computers,cn=accounts',
                                         BASEDN)]

    def test_split_user_members(self):
        u = DN(('uid', 'jdoe'), api.env.container_user, BASEDN)
        g = DN(('cn', 'staff'), api.env.container_group, BASEDN)
        users, groups = winbase.split_user_members([{'memberuser': [u, g]}])
        assert users == {u} and groups == {g}

    def test_normalize_dn(self):
        assert winbase.normalize_dn('UID=JDoe,CN=Users,DC=X') == \
            winbase.normalize_dn(DN('uid=jdoe,cn=users,dc=x'))


# ---------------------------------------------------------------------------
# Contract with the schema (install/share/75fngwindows.ldif)
# ---------------------------------------------------------------------------

def test_attribute_names_exist_in_schema():
    """Every fngWin* name the win* plugins use is defined in the schema."""
    ldif = os.path.join(TOP, 'install', 'share', '75fngwindows.ldif')
    if not os.path.exists(ldif):
        pytest.skip('schema file not present')
    with open(ldif) as f:
        text = f.read()
    defined = {n.lower() for n in re.findall(
        r"(?:attributeTypes|objectClasses):\s*\(\s*[\d.]+\s+NAME\s+'([^']+)'",
        text)}
    used = set()
    for name in os.listdir(os.path.join(TOP, 'ipaserver', 'plugins')):
        if name.startswith('win') and name.endswith('.py'):
            with open(os.path.join(TOP, 'ipaserver', 'plugins', name)) as f:
                used |= {u.lower() for u in re.findall(
                    r'\bfngwin[a-z0-9]+\b', f.read(), re.I)}
    used -= {'fngwindowshbac', 'fngwindowsapi'}  # cn=masters markers
    assert used - defined == set()
    for oid in re.findall(r'\(\s*([\d.]+)\s+NAME', text):
        assert oid.startswith(winbase.OID_ARC + '.1.')
