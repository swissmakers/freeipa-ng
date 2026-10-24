#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
freeipa-ng Windows integration: shared server helpers (design
doc/ng/windows-design.md).

This is a helper module without plugins (no ``register``).  It holds:

* names, DNs and limits shared by all ``win*`` plugins;
* the privileged LDAP connection as ``uid=fng-winenroll`` (section 6.1).
  **Invariant P1**: only this module opens it, through
  ``privileged_ldap()`` / ``privileged_context()``, and only the modules in
  ``PRIVILEGED_MODULES`` may call those (checked at run time and by a unit
  test that greps the tree);
* the getkeytab extended operation helper used to set Windows host keys
  (section 7.3.6), which only ever requests aes-sha1 keys;
* NetBIOS name, local account name, SPN alias and machine password rules;
* the realm section computed for ``winjoin`` and ``wincheckin``;
* a pure HBAC evaluator that mirrors the KDC evaluator (Appendix A).
"""

import base64
import hashlib
import json
import logging
import re
import secrets
import string
import sys

import ldap as _ldap
import ldap.controls
import ldap.extop
import ldap.sasl
from pyasn1.codec.der import decoder as der_decoder
from pyasn1.codec.der import encoder as der_encoder
from pyasn1.error import PyAsn1Error
from pyasn1.type import namedtype, tag, univ
from cryptography.hazmat.primitives import serialization

from ipalib import api, errors, _
from ipalib.constants import IPA_CA_RECORD
from ipalib.parameters import Dict, Str
from ipalib.request import context, Connection
from ipapython import kerberos
from ipapython.dn import DN
from ipapython.ipaldap import LDAPClient

from . import wincrypto

# canonical JSON, digests and time helpers (design 7.1), shared with the
# pure wincrypto module
canonical_json = wincrypto.canonical_json
digest = wincrypto.digest
sha256_tag = wincrypto.sha256_tag
utcnow = wincrypto.utcnow
rfc3339 = wincrypto.rfc3339
parse_rfc3339 = wincrypto.parse_rfc3339
to_naive_utc = wincrypto.to_naive_utc

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Names and DNs (design sections 3, 5)
# ---------------------------------------------------------------------------

OID_ARC = '2.25.216450661349850501280253600227221358143'
API_VERSION_FOR_AGENT = '2.258'

OC_WINDOWS_HOST = 'fngwindowshost'
OC_WINDOWS_CONFIG = 'fngwindowsconfig'
OC_LOCAL_GROUP_MAP = 'fngwinlocalgroupmap'
OC_POLICY = 'fngwinpolicy'
OC_ENROLL_TOKEN = 'fngwinenrolltoken'
OC_KEY = 'fngwinkey'

HBAC_SERVICES = ('windows-logon', 'windows-rdp', 'windows-smb',
                 'windows-http', 'windows-winrm')
HBAC_SERVICE_GROUP = 'windows'
PROVISIONING_SERVICES = ('windows-logon', 'windows-rdp')

MARKER_KDC = 'fngWindowsHbac'
MARKER_HTTP = 'fngWindowsApi'

AGENT_ACTIONS = ('resync', 'unjoin', 'rotate-password', 'rotate-laps')
CHECKIN_STATES = ('enrolling', 'operational', 'degraded', 'unjoined')
ARCHITECTURES = ('x64', 'arm64')

#: Windows host keys are always and only these (DW-9)
AES_SHA1_ENCTYPES = ('aes256-cts-hmac-sha1-96', 'aes128-cts-hmac-sha1-96')
ENCTYPE_NUMBERS = {'aes256-cts-hmac-sha1-96': 18,
                   'aes128-cts-hmac-sha1-96': 17}
ENCTYPE_NAMES = {v: k for k, v in ENCTYPE_NUMBERS.items()}
#: krb5 names and aliases of the aes-sha1 enctypes.  krbSupportedEncSaltTypes
#: and krbDefaultEncSaltTypes store MIT short aliases ("aes256-cts:normal"),
#: so names are compared by enctype number, never as strings.
ENCTYPE_ALIASES = {
    'aes256-cts-hmac-sha1-96': 18,
    'aes256-cts': 18,
    'aes256-sha1': 18,
    '18': 18,
    'aes128-cts-hmac-sha1-96': 17,
    'aes128-cts': 17,
    'aes128-sha1': 17,
    '17': 17,
}
SUPPORTED_ENCTYPES_VALUE = {
    ('aes128-cts-hmac-sha1-96', 'aes256-cts-hmac-sha1-96'): 0x18,
    ('aes256-cts-hmac-sha1-96',): 0x10,
    ('aes128-cts-hmac-sha1-96',): 0x08,
}

KEYTAB_GET_OID = '2.16.840.1.113730.3.8.10.5'

#: Modules that may open the privileged connection (invariant P1)
PRIVILEGED_MODULES = frozenset((
    'ipaserver.plugins.winjoin',
    'ipaserver.plugins.winenrolltoken',
    'ipaserver.plugins.winescrow',
    'ipaserver.plugins.wincheckin',
    'ipaserver.plugins.winconfig',
))


def _env_dn(name, default):
    """Container DN from api.env (ipalib/constants.py), falling back to the
    design value while the shared constants are not yet merged."""
    if name in api.env:
        return api.env[name]
    return default


CONTAINER_WINDOWS = _env_dn(
    'container_windows', DN(('cn', 'windows'), ('cn', 'etc')))
CONTAINER_WINPOLICY = _env_dn(
    'container_winpolicy', DN(('cn', 'policies'), CONTAINER_WINDOWS))
CONTAINER_WINLOCALGROUPMAP = _env_dn(
    'container_winlocalgroupmap',
    DN(('cn', 'localgroupmaps'), CONTAINER_WINDOWS))
CONTAINER_WINENROLLTOKEN = _env_dn(
    'container_winenrolltoken', DN(('cn', 'enrolltokens'), CONTAINER_WINDOWS))
CONTAINER_WINKEYS = _env_dn(
    'container_winkeys', DN(('cn', 'keys'), CONTAINER_WINDOWS))

ENROLL_SERVICE_DN = DN(('uid', 'fng-winenroll'),
                       api.env.container_sysaccounts, api.env.basedn)


def config_dn():
    return DN(CONTAINER_WINDOWS, api.env.basedn)


def host_dn(fqdn):
    return DN(('fqdn', fqdn), api.env.container_host, api.env.basedn)


def hbacsvc_dn(name):
    return DN(('cn', name), api.env.container_hbacservice, api.env.basedn)


def enroll_service_principal():
    return 'fng-winenroll@%s' % api.env.realm


# ---------------------------------------------------------------------------
# Parameters that are not logged verbatim
# ---------------------------------------------------------------------------

class OpaqueStr(Str):
    """A Str whose value is not logged (envelopes, bundles in text form)."""

    def safe_value(self, value):
        if value is None:
            return None
        return u'<%d characters>' % len(value)


class ReportDict(Dict):
    """A Dict that is logged only as its key list (check-in reports)."""

    def safe_value(self, value):
        if isinstance(value, dict):
            return u'<dict: %s>' % ','.join(sorted(str(k) for k in value))
        return value


# ---------------------------------------------------------------------------
# Value coercion for entries read with or without schema
# ---------------------------------------------------------------------------

def as_bool(value, default=None):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (bytes, str)):
        text = value.decode('ascii') if isinstance(value, bytes) else value
        if text.upper() == 'TRUE':
            return True
        if text.upper() == 'FALSE':
            return False
    return default


def as_int(value, default=None):
    if value is None:
        return default
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def single(entry, attr, default=None):
    """First value of *attr* in *entry*, or *default* if it has none.

    Entries read from LDAP hold lists, but the ``entry_attrs`` that add and
    mod pre-callbacks receive hold the option values as converted by the
    parameters: a scalar (str, int, bool, DN, datetime, ...) for a
    single-valued parameter and a tuple for a multi-valued one.  A scalar is
    returned as it is (never indexed: ``'T1NBA'[0]`` would be ``'T'``).
    """
    values = entry.get(attr) if entry is not None else None
    if values is None:
        return default
    if isinstance(values, (list, tuple)):
        return values[0] if values else default
    if isinstance(values, (str, bytes)) and not values:
        return default
    return values


# ---------------------------------------------------------------------------
# NetBIOS names, SPN alias set and machine passwords (section 7.2)
# ---------------------------------------------------------------------------

_NETBIOS_RE = re.compile(r'^[A-Z0-9]([A-Z0-9-]{0,13}[A-Z0-9])?$')

#: Windows SPN alias set; final set after [VERIFY T-02/T-03/T-08]
WINDOWS_SPN_CLASSES = {
    'fqdn': ('RestrictedKrbHost', 'TERMSRV', 'cifs', 'HTTP', 'WSMAN'),
    'short': ('host', 'RestrictedKrbHost', 'TERMSRV', 'cifs', 'WSMAN'),
}


def validate_netbios_name(name):
    """Return the uppercase NetBIOS name or raise ValueError."""
    if not isinstance(name, str):
        raise ValueError('NetBIOS name must be a string')
    upper = name.upper()
    if not _NETBIOS_RE.match(upper):
        raise ValueError('NetBIOS names have 1-15 characters A-Z, 0-9 and '
                         '"-", and start and end with a letter or digit')
    if upper.isdigit():
        raise ValueError('a NetBIOS name must not consist of digits only')
    return upper


#: winjoin/wincheckin options stored in IA5String attributes
IA5_INVENTORY_OPTIONS = ('os_build', 'agent_version')
_IA5_PRINTABLE_RE = re.compile(r'^[\x20-\x7e]*$')


def validate_ia5(value, what):
    """Raise ValueError unless *value* (or None) is printable ASCII, so that
    the directory never rejects it with an invalid-syntax error."""
    if value is None:
        return value
    if not isinstance(value, str) or not _IA5_PRINTABLE_RE.match(value):
        raise ValueError('%s must be printable ASCII' % what)
    return value


#: First labels that name IPA services rather than machines
RESERVED_HOST_LABELS = frozenset((IPA_CA_RECORD,))


def is_reserved_host_name(fqdn):
    """True for names such as ``ipa-ca.<domain>`` that a Windows host must
    never hold: the host would get ``host/`` and ``HTTP/`` principals and a
    certificate for the IPA CA service name."""
    if not isinstance(fqdn, str):
        return False
    return fqdn.split('.', 1)[0].lower() in RESERVED_HOST_LABELS


def default_netbios_name(fqdn):
    """upper(first label) if it is a valid NetBIOS name, else None."""
    label = fqdn.split('.', 1)[0]
    try:
        return validate_netbios_name(label)
    except ValueError:
        return None


def windows_principals(fqdn, netbios_name, realm):
    """Return ``(canonical, [all principals])`` for a Windows host.

    All principals are added in the same LDAP add; the canonical name is
    ``host/<fqdn>@REALM``.
    """
    short = netbios_name.lower()
    canonical = 'host/%s@%s' % (fqdn, realm)
    principals = [canonical]
    principals.extend('%s/%s@%s' % (svc, fqdn, realm)
                      for svc in WINDOWS_SPN_CLASSES['fqdn'])
    principals.extend('%s/%s@%s' % (svc, short, realm)
                      for svc in WINDOWS_SPN_CLASSES['short'])
    return canonical, principals


def short_alias_principals(netbios_name, realm):
    short = netbios_name.lower()
    return ['%s/%s@%s' % (svc, short, realm)
            for svc in WINDOWS_SPN_CLASSES['short']]


_PASSWORD_ALPHABET = string.ascii_letters + string.digits
_PASSWORD_RE = re.compile(r'^[A-Za-z0-9]{64,256}$')


def generate_machine_password(length=120):
    return ''.join(secrets.choice(_PASSWORD_ALPHABET) for _i in range(length))


def validate_machine_password(password):
    if not isinstance(password, str) or not _PASSWORD_RE.match(password):
        raise ValueError('machine passwords have 64-256 characters '
                         '[A-Za-z0-9]')
    return password


# ---------------------------------------------------------------------------
# Local account names (section 12.2)
# ---------------------------------------------------------------------------

_LOCAL_NAME_INVALID = frozenset('"/\\[]:;|=,+*?<>@')
BUILTIN_GROUP_NAMES = (
    'Access Control Assistance Operators', 'Administrators',
    'Backup Operators', 'Certificate Service DCOM Access',
    'Cryptographic Operators', 'Device Owners', 'Distributed COM Users',
    'Event Log Readers', 'Guests', 'Hyper-V Administrators', 'IIS_IUSRS',
    'Network Configuration Operators', 'OpenSSH Users',
    'Performance Log Users', 'Performance Monitor Users', 'Power Users',
    'Print Operators', 'RDS Endpoint Servers', 'RDS Management Servers',
    'RDS Remote Access Servers', 'Remote Desktop Users',
    'Remote Management Users', 'Replicator',
    'Storage Replica Administrators', 'System Managed Accounts Group',
    'Users',
)
RESERVED_LOCAL_NAMES = frozenset(
    ['administrator', 'guest', 'defaultaccount', 'wdagutilityaccount',
     'krbtgt', 'system'] + [n.lower() for n in BUILTIN_GROUP_NAMES])


def is_valid_local_name(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 20:
        return False
    if any(c in _LOCAL_NAME_INVALID or ord(c) < 32 or ord(c) == 127
           for c in name):
        return False
    if name.endswith('.'):
        return False
    if not name.strip('. '):
        return False
    return True


def local_name_for(uid, ipauniqueid, laps_account=None):
    """Local Windows account name for an IPA user (section 12.2)."""
    reserved = set(RESERVED_LOCAL_NAMES)
    if laps_account:
        reserved.add(laps_account.lower())
    if is_valid_local_name(uid) and uid.lower() not in reserved:
        return uid
    sanitized = ''.join(
        '_' if (c in _LOCAL_NAME_INVALID or ord(c) < 32 or ord(c) == 127)
        else c for c in uid)[:13]
    suffix = base64.b32encode(
        hashlib.sha256(ipauniqueid.encode('utf-8')).digest()
    ).decode('ascii').lower()[:6]
    return sanitized + '-' + suffix


# ---------------------------------------------------------------------------
# getkeytab extended operation (asn1/asn1c/ipa.asn1, EXPLICIT tags)
# ---------------------------------------------------------------------------

def _ctx(n, constructed=False):
    return tag.Tag(tag.tagClassContext,
                   tag.tagFormatConstructed if constructed
                   else tag.tagFormatSimple, n)


class _Int32List(univ.SequenceOf):
    componentType = univ.Integer()


class _GKNewKeys(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType(
            'serviceIdentity', univ.OctetString().subtype(
                explicitTag=_ctx(0))),
        namedtype.NamedType(
            'enctypes', _Int32List().subtype(explicitTag=_ctx(1, True))),
        namedtype.OptionalNamedType(
            'password', univ.OctetString().subtype(explicitTag=_ctx(2))),
    )


class _GKCurrentKeys(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType(
            'serviceIdentity', univ.OctetString().subtype(
                explicitTag=_ctx(0))),
    )


class _TypeValuePair(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('type', univ.Integer().subtype(
            explicitTag=_ctx(0))),
        namedtype.NamedType('value', univ.OctetString().subtype(
            explicitTag=_ctx(1))),
    )


class _KrbKey(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('key', _TypeValuePair().subtype(
            explicitTag=_ctx(0, True))),
        namedtype.OptionalNamedType('salt', _TypeValuePair().subtype(
            explicitTag=_ctx(1, True))),
        namedtype.OptionalNamedType('s2kparams', univ.OctetString().subtype(
            explicitTag=_ctx(2))),
    )


class _KrbKeyList(univ.SequenceOf):
    componentType = _KrbKey()


class _GKReply(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('newkvno', univ.Integer()),
        namedtype.NamedType('keys', _KrbKeyList()),
    )


class _GetKeytabControl(univ.Choice):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('newkeys', _GKNewKeys().subtype(
            explicitTag=_ctx(0, True))),
        namedtype.NamedType('curkeys', _GKCurrentKeys().subtype(
            explicitTag=_ctx(1, True))),
        namedtype.NamedType('reply', _GKReply().subtype(
            explicitTag=_ctx(2, True))),
    )


def encode_getkeytab_newkeys(principal, enctypes, password=None):
    """DER of ``GetKeytabControl.newkeys`` for the getkeytab extop.

    *enctypes* is a list of enctype numbers.
    """
    ctrl = _GetKeytabControl()
    newkeys = ctrl.getComponentByName('newkeys')
    newkeys.setComponentByName('serviceIdentity', principal.encode('utf-8'))
    etypes = newkeys.getComponentByName('enctypes')
    for i, etype in enumerate(enctypes):
        etypes.setComponentByPosition(i, int(etype))
    if password is not None:
        newkeys.setComponentByName('password', password.encode('utf-8'))
    return der_encoder.encode(ctrl)


def decode_getkeytab_reply(data):
    """Return ``(kvno, [enctype numbers])`` from a ``GKReply``.

    Key values are never returned; the decoded structure is discarded.
    """
    try:
        ctrl, rest = der_decoder.decode(data, asn1Spec=_GetKeytabControl())
    except PyAsn1Error:
        raise ValueError('malformed getkeytab reply')
    if rest or ctrl.getName() != 'reply':
        raise ValueError('unexpected getkeytab reply')
    reply = ctrl.getComponent()
    kvno = int(reply['newkvno'])
    enctypes = [int(key['key']['type']) for key in reply['keys']]
    return kvno, enctypes


class _KeytabReplyControl(ldap.controls.ResponseControl):
    controlType = KEYTAB_GET_OID

    def decodeControlValue(self, encodedControlValue):
        self.value = encodedControlValue


def set_keys_from_password(conn, principal, password, enctypes):
    """Set the keys of *principal* from *password* via the getkeytab extop.

    *conn* is an ipaldap client (``api.Backend.ldap2`` or an
    ``LDAPClient``); the extop is authorized for the identity bound to it.
    Only aes-sha1 enctypes are accepted (DW-9).  Returns ``(kvno,
    [enctype names])`` of the stored keys.  The returned key material is
    discarded immediately.
    """
    numbers = []
    for name in enctypes:
        if name not in ENCTYPE_NUMBERS:
            raise errors.ValidationError(
                name='enctypes',
                error=_('only aes256/aes128-cts-hmac-sha1-96 keys are '
                        'allowed for Windows hosts'))
        numbers.append(ENCTYPE_NUMBERS[name])
    if not numbers:
        raise errors.ValidationError(name='enctypes',
                                     error=_('no enctype configured'))
    request = ldap.extop.ExtendedRequest(
        requestName=KEYTAB_GET_OID,
        requestValue=encode_getkeytab_newkeys(principal, numbers, password))
    reply = None
    with conn.error_handler():
        msgid = conn.conn.extop(request)
        result = conn.conn.result4(
            msgid, all=1, add_ctrls=1, add_extop=1,
            resp_ctrl_classes={KEYTAB_GET_OID: _KeytabReplyControl})
    for ctrl in result[3] or ():
        if getattr(ctrl, 'controlType', None) == KEYTAB_GET_OID:
            reply = ctrl.value
    if reply is None:
        raise errors.DatabaseError(desc='getkeytab',
                                   info='no keytab reply control')
    kvno, numbers_set = decode_getkeytab_reply(reply)
    reply = None
    names = [ENCTYPE_NAMES.get(n, str(n)) for n in numbers_set]
    if hasattr(conn, 'remove_cache_entry'):
        try:
            conn.remove_cache_entry(host_dn_from_principal(principal))
        except Exception:  # pylint: disable=broad-except
            pass
    return kvno, names


def host_dn_from_principal(principal):
    p = kerberos.Principal(principal)
    return host_dn(p.hostname)


# ---------------------------------------------------------------------------
# Raw modifications (compare-and-swap, writes of unreadable attributes)
# ---------------------------------------------------------------------------

MOD_ADD = _ldap.MOD_ADD
MOD_DELETE = _ldap.MOD_DELETE
MOD_REPLACE = _ldap.MOD_REPLACE


def modify(conn, dn, modlist):
    """Apply ``[(op, attr, values|None)]`` to *dn* as the bound identity.

    Used where the caller cannot read the attribute (so an LDAPEntry diff
    is impossible) and for compare-and-swap.  NO_SUCH_ATTRIBUTE surfaces as
    ``errors.MidairCollision``.
    """
    encoded = []
    for op, attr, values in modlist:
        if values is None:
            encoded.append((op, attr, None))
        else:
            if not isinstance(values, (list, tuple)):
                values = [values]
            encoded.append((op, attr, [conn.encode(v) for v in values]))
    with conn.error_handler():
        conn.conn.modify_s(str(dn), encoded)
    if hasattr(conn, 'remove_cache_entry'):
        conn.remove_cache_entry(dn)


def replace(conn, dn, attrs):
    """MOD_REPLACE each attribute in *attrs* (``None``/``[]`` deletes)."""
    modlist = []
    for attr, values in attrs.items():
        if values is None or values == []:
            modlist.append((MOD_REPLACE, attr, None))
        else:
            modlist.append((MOD_REPLACE, attr, values))
    if modlist:
        modify(conn, dn, modlist)


# ---------------------------------------------------------------------------
# Privileged connection (invariant P1, DW-7)
# ---------------------------------------------------------------------------

def _check_privileged_caller(frame):
    module = frame.f_globals.get('__name__')
    if module not in PRIVILEGED_MODULES and module != __name__:
        logger.error('refusing the privileged Windows connection to %s',
                     module)
        raise errors.InternalError()


def _open_privileged():
    uri = api.env.ldap_uri
    if not uri or not uri.startswith('ldapi://'):
        logger.error('the Windows enrollment identity needs LDAPI autobind')
        raise errors.InternalError()
    client = LDAPClient(uri)
    try:
        with client.error_handler():
            client.conn.sasl_interactive_bind_s(
                '', ldap.sasl.external(None))
            whoami = client.conn.whoami_s()
    except errors.PublicError as e:
        logger.error('LDAPI autobind as %s failed: %s', ENROLL_SERVICE_DN,
                     e.__class__.__name__)
        raise errors.InternalError()
    bound = whoami[3:] if whoami and whoami.startswith('dn:') else ''
    try:
        ok = bound and DN(bound) == ENROLL_SERVICE_DN
    except ValueError:
        ok = False
    if not ok:
        logger.error('LDAPI autobind is mapped to %r, not %s; check the '
                     'nsLDAPIFixedAuthMap entry cn=fng-winenroll',
                     bound, ENROLL_SERVICE_DN)
        try:
            client.unbind()
        except errors.PublicError:
            pass
        raise errors.InternalError()
    return client


class _PrivilegedLDAP:
    def __init__(self):
        self.client = None

    def __enter__(self):
        self.client = _open_privileged()
        return self.client

    def __exit__(self, exc_type, exc, tb):
        if self.client is not None:
            try:
                self.client.unbind()
            except errors.PublicError:
                pass
            self.client.close()
            self.client = None
        return False


def privileged_ldap():
    """Context manager yielding an ``LDAPClient`` bound as fng-winenroll.

    Only modules in ``PRIVILEGED_MODULES`` may call this (invariant P1).
    """
    _check_privileged_caller(sys._getframe(1))
    return _PrivilegedLDAP()


class _InstalledConnection:
    """Install an ``LDAPClient`` as the thread-local ``api.Backend.ldap2``
    connection, so that commands run as that identity."""

    def __init__(self, client, principal, own=False):
        self.client = client
        self.principal = principal
        self.own = own
        self.saved = None

    def __enter__(self):
        ldap2 = api.Backend.ldap2
        key = ldap2.id
        self.saved = (context.__dict__.pop(key, None),
                      context.__dict__.pop('principal', None),
                      context.__dict__.pop('config_entry', None),
                      context.__dict__.pop('has_upg', None))
        ldap2.clear_cache()
        setattr(context, key, Connection(self.client.conn, lambda: None))
        context.principal = self.principal
        return self.client

    def __exit__(self, exc_type, exc, tb):
        ldap2 = api.Backend.ldap2
        key = ldap2.id
        ldap2.clear_cache()
        for name in (key, 'principal', 'config_entry', 'has_upg'):
            context.__dict__.pop(name, None)
        saved_conn, saved_principal, saved_config, saved_upg = self.saved
        if saved_conn is not None:
            setattr(context, key, saved_conn)
        if saved_principal is not None:
            context.principal = saved_principal
        if saved_config is not None:
            context.config_entry = saved_config
        if saved_upg is not None:
            context.has_upg = saved_upg
        if self.own:
            try:
                self.client.unbind()
            except errors.PublicError:
                pass
            self.client.close()
        return False


class _PrivilegedContext:
    def __init__(self):
        self.installed = None

    def __enter__(self):
        client = _open_privileged()
        self.installed = _InstalledConnection(
            client, enroll_service_principal(), own=True)
        return self.installed.__enter__()

    def __exit__(self, exc_type, exc, tb):
        return self.installed.__exit__(exc_type, exc, tb)


def privileged_context():
    """Run commands as fng-winenroll: installs the privileged connection as
    the thread-local ``api.Backend.ldap2`` connection and sets
    ``context.principal = 'fng-winenroll@REALM'``.  Restores both on exit.

    Only modules in ``PRIVILEGED_MODULES`` may call this (invariant P1).
    """
    _check_privileged_caller(sys._getframe(1))
    return _PrivilegedContext()


def bound_context(client, principal):
    """Run commands with an already bound connection (the OTP path binds
    as the host itself).  The connection is not closed on exit."""
    return _InstalledConnection(client, principal, own=False)


# ---------------------------------------------------------------------------
# Callers
# ---------------------------------------------------------------------------

def caller_principal():
    principal = getattr(context, 'principal', None)
    if not principal:
        return None
    try:
        return kerberos.Principal(principal)
    except Exception:  # pylint: disable=broad-except
        return None


def require_user_caller():
    """Raise ACIError unless the caller is a Kerberos user principal."""
    principal = caller_principal()
    if (principal is None or not principal.is_user or
            principal.realm != api.env.realm):
        raise errors.ACIError(info=_('this command requires a user '
                                     'principal of the IPA realm'))
    return principal


def caller_windows_host(conn, attrs_list=None):
    """Resolve the calling Windows host from ``context.principal``.

    The caller must be ``host/<fqdn>@REALM`` of an entry with
    ``objectClass: fngWindowsHost``; the FQDN never comes from parameters.
    Returns the host entry read with *conn*.
    """
    principal = caller_principal()
    if (principal is None or not principal.is_host or
            principal.realm != api.env.realm):
        raise errors.ACIError(info=_('this command is only available to '
                                     'Windows hosts'))
    fqdn = principal.hostname.lower()
    attrs = ['objectclass', 'fqdn', 'krbcanonicalname', 'krbprincipalname',
             'ipauniqueid']
    if attrs_list:
        attrs.extend(attrs_list)
    try:
        entry = conn.get_entry(host_dn(fqdn), attrs)
    except errors.NotFound:
        raise errors.ACIError(info=_('this command is only available to '
                                     'Windows hosts'))
    ocs = {oc.lower() for oc in entry.get('objectclass', [])}
    names = {str(p).lower() for p in entry.get('krbprincipalname', [])}
    if OC_WINDOWS_HOST not in ocs or str(principal).lower() not in names:
        raise errors.ACIError(info=_('this command is only available to '
                                     'Windows hosts'))
    return entry


# ---------------------------------------------------------------------------
# Windows configuration (cn=windows,cn=etc)
# ---------------------------------------------------------------------------

CONFIG_DEFAULTS = {
    'fngwinhbacenforce': True,
    'fngwinmachinepwdmaxage': 30,
    'fngwincheckininterval': 900,
    'fngwinenctypes': list(AES_SHA1_ENCTYPES),
    'fngwinmaxlocalaccounts': 500,
    'fngwinaccountgracedays': 30,
    'fngwinlapsenabled': True,
    'fngwinlapsmaxage': 30,
    'fngwinlapspostrevealrotation': 8,
    'fngwinbitlockerescrow': True,
    'fngwinescrowmode': 'server',
    'fngwintokenmaxlifetime': 720,
    'fngwinupdatedns': False,
}
CONFIG_ATTRS = (
    'fngwinmachinepwdmaxage', 'fngwinkdclist', 'fngwinkdcproxyurl',
    'fngwinntpservers', 'fngwinenctypes', 'fngwincheckininterval',
    'fngwinhbacenforce', 'fngwindefaultlogondomain',
    'fngwinmaxlocalaccounts', 'fngwinaccountgracedays', 'fngwinlapsenabled',
    'fngwinlapsaccountname', 'fngwinlapsmaxage',
    'fngwinlapspostrevealrotation', 'fngwinbitlockerescrow',
    'fngwinescrowmode', 'fngwinescrowkeyid', 'fngwinenrollkeyid',
    'fngwintokenmaxlifetime', 'fngwinupdatedns', 'fngwinagentminversion',
    'fngwinagentupdateversion', 'fngwinagentupdateurl',
    'fngwinagentupdatesha256',
)
_BOOL_ATTRS = ('fngwinhbacenforce', 'fngwinlapsenabled',
               'fngwinbitlockerescrow', 'fngwinupdatedns')
_INT_ATTRS = ('fngwinmachinepwdmaxage', 'fngwincheckininterval',
              'fngwinmaxlocalaccounts', 'fngwinaccountgracedays',
              'fngwinlapsmaxage', 'fngwinlapspostrevealrotation',
              'fngwintokenmaxlifetime')
_MULTI_ATTRS = ('fngwinkdclist', 'fngwinntpservers', 'fngwinenctypes',
                'fngwinagentupdatesha256')


def load_config(conn):
    """Effective Windows configuration as a dict of lowercase attribute
    names; absent attributes take the defaults of section 5.1."""
    try:
        entry = conn.get_entry(config_dn(), list(CONFIG_ATTRS))
    except errors.NotFound:
        entry = None
    cfg = {}
    for attr in CONFIG_ATTRS:
        values = list(entry.get(attr, [])) if entry is not None else []
        if attr in _MULTI_ATTRS:
            cfg[attr] = [str(v) for v in values] or list(
                CONFIG_DEFAULTS.get(attr, []))
        elif attr in _BOOL_ATTRS:
            cfg[attr] = as_bool(values[0] if values else None,
                                CONFIG_DEFAULTS[attr])
        elif attr in _INT_ATTRS:
            cfg[attr] = as_int(values[0] if values else None,
                               CONFIG_DEFAULTS[attr])
        else:
            cfg[attr] = (str(values[0]) if values
                         else CONFIG_DEFAULTS.get(attr))
    if entry is None:
        cfg['fngwindefaultlogondomain'] = api.env.realm
    cfg['fngwinenctypes'] = [e for e in AES_SHA1_ENCTYPES
                             if e in {x.lower() for x in
                                      cfg['fngwinenctypes']}] or list(
        AES_SHA1_ENCTYPES)
    return cfg


def supported_encryption_types(enctypes):
    """``SupportedEncryptionTypes`` DWORD for the configured enctypes."""
    return SUPPORTED_ENCTYPES_VALUE[tuple(sorted(enctypes))]


def parse_enc_salt_type(value):
    """``(enctype number or None, salt type)`` of a krb5 ``enctype:salt``
    string such as ``aes256-cts:normal``; the salt defaults to ``normal``
    like in krb5.conf.  Unknown enctypes give ``None``."""
    text = value.decode('utf-8', 'replace') if isinstance(value, bytes) \
        else str(value)
    name, _sep, salt = text.strip().lower().partition(':')
    return ENCTYPE_ALIASES.get(name), (salt or 'normal')


def normal_salt_enctypes(values):
    """Set of aes-sha1 enctype numbers in *values* (krb5 ``enctype:salt``
    strings) that are allowed with the normal salt."""
    out = set()
    for value in values or ():
        number, salt = parse_enc_salt_type(value)
        if number is not None and salt == 'normal':
            out.add(number)
    return out


def aes_sha1_enctypes(values):
    """Set of aes-sha1 enctype numbers in *values* (krb5 ``enctype:salt``
    strings), whatever their salt type."""
    out = set()
    for value in values or ():
        number, _salt = parse_enc_salt_type(value)
        if number is not None:
            out.add(number)
    return out


def realm_enctype_status(conn):
    """Return ``(supported, default)`` booleans (None if unreadable).

    *supported*: both aes-sha1 types are in the realm's
    krbSupportedEncSaltTypes with the normal salt.  winjoin and the
    check-in rotation set normal-salt machine keys, so the normal salt is
    required here.

    *default*: both aes-sha1 types are in krbDefaultEncSaltTypes, with any
    salt, so users get aes-sha1 keys when they set a password.  The default
    realm list holds ``aes*-cts:special``; the KDC sends that salt in
    ETYPE-INFO2 and Windows logon accepts it, so the salt is not checked."""
    dn = DN(('cn', api.env.realm), ('cn', 'kerberos'), api.env.basedn)
    try:
        entry = conn.get_entry(dn, ['krbsupportedencsalttypes',
                                    'krbdefaultencsalttypes'])
    except (errors.NotFound, errors.ACIError):
        return None, None
    wanted = {ENCTYPE_NUMBERS[e] for e in AES_SHA1_ENCTYPES}
    result = []
    for attr, present in (('krbsupportedencsalttypes', normal_salt_enctypes),
                          ('krbdefaultencsalttypes', aes_sha1_enctypes)):
        values = entry.get(attr, [])
        result.append(wanted <= present(values) if values else None)
    return tuple(result)


# ---------------------------------------------------------------------------
# Realm data (section 7.3.6 / 7.6.3)
# ---------------------------------------------------------------------------

def capable_servers(conn, role, marker):
    """Servers whose ``cn=<role>,cn=<fqdn>,cn=masters`` entry has
    ``enabledService`` and the freeipa-ng capability *marker*."""
    base = DN(api.env.container_masters, api.env.basedn)
    flt = conn.combine_filters([
        conn.make_filter({'objectclass': 'ipaConfigObject'}),
        conn.make_filter({'cn': role}),
        conn.make_filter({'ipaconfigstring': 'enabledService'}),
        conn.make_filter({'ipaconfigstring': marker}),
    ], conn.MATCH_ALL)
    try:
        entries, _truncated = conn.find_entries(flt, ['cn'], base)
    except errors.NotFound:
        return []
    servers = set()
    for entry in entries:
        if len(entry.dn) > len(base) + 1:
            servers.add(str(entry.dn[1].value).lower())
    return sorted(servers)


def all_role_servers(conn, role):
    base = DN(api.env.container_masters, api.env.basedn)
    flt = conn.combine_filters([
        conn.make_filter({'cn': role}),
        conn.make_filter({'ipaconfigstring': 'enabledService'}),
    ], conn.MATCH_ALL)
    try:
        entries, _truncated = conn.find_entries(flt, ['cn'], base)
    except errors.NotFound:
        return []
    return sorted({str(e.dn[1].value).lower() for e in entries
                   if len(e.dn) > len(base) + 1})


def rotate_for_host(servers, fqdn):
    """Rotate a sorted list deterministically by sha256(host fqdn)."""
    servers = sorted(servers)
    if not servers:
        return []
    n = int(hashlib.sha256(fqdn.lower().encode('utf-8')).hexdigest(), 16)
    shift = n % len(servers)
    return servers[shift:] + servers[:shift]


def realm_domains(conn):
    dn = DN(api.env.container_realm_domains, api.env.basedn)
    try:
        entry = conn.get_entry(dn, ['associateddomain'])
    except errors.NotFound:
        return [api.env.domain]
    return sorted({str(d).lower() for d in entry.get('associateddomain', [])}
                  or {api.env.domain})


def ca_certificates(conn):
    """Trusted CA certificates of the realm, the IPA CA first.

    Returns a list of ``(der_bytes, nickname)``.
    """
    from ipalib.install import certstore
    try:
        certs = certstore.get_ca_certs(conn, api.env.basedn, api.env.realm,
                                       False)
    except errors.NotFound:
        return []
    ipa_ca = '%s IPA CA' % api.env.realm
    out = []
    for cert, nickname, trusted, _eku, _serial in certs:
        if trusted is False:
            continue
        der = cert.public_bytes(serialization.Encoding.DER)
        out.append((der, nickname))
    out.sort(key=lambda c: (c[1] != ipa_ca, c[1]))
    return out


def ca_chain_pem(certs):
    pems = []
    for der, _nickname in certs:
        b64 = base64.b64encode(der).decode('ascii')
        lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
        pems.append('-----BEGIN CERTIFICATE-----\n%s\n'
                    '-----END CERTIFICATE-----\n' % '\n'.join(lines))
    return ''.join(pems)


def ca_sha256(certs):
    """Hex SHA-256 of the IPA CA certificate (the agent's trust pin)."""
    if not certs:
        return None
    return hashlib.sha256(certs[0][0]).hexdigest()


def realm_section(conn, fqdn, netbios_name, cfg, certs=None, huid=None):
    """The ``realm`` section of the check-in and join responses.

    *huid* is the host's ipaUniqueID, which the agent binds escrow
    envelopes to (``fng.huid``, design 10.2).
    """
    if cfg.get('fngwinkdclist'):
        kdcs = rotate_for_host([k.lower() for k in cfg['fngwinkdclist']],
                               fqdn)
    else:
        kdcs = rotate_for_host(capable_servers(conn, 'KDC', MARKER_KDC), fqdn)
    servers = rotate_for_host(capable_servers(conn, 'HTTP', MARKER_HTTP),
                              fqdn)
    if certs is None:
        certs = ca_certificates(conn)
    section = {
        'realm': api.env.realm,
        'domain': api.env.domain,
        'realm_domains': realm_domains(conn),
        'servers': servers,
        'kdcs': kdcs,
        'kpasswd': kdcs[:3],
        'kdc_proxy': cfg.get('fngwinkdcproxyurl') or None,
        'ntp': sorted(cfg.get('fngwinntpservers') or []),
        'enctypes': list(cfg['fngwinenctypes']),
        'default_logon_domain': cfg.get('fngwindefaultlogondomain') or None,
        'realm_flags': ['tcpsupported'],
        'ca_chain_pem': ca_chain_pem(certs),
        'checkin_interval': cfg['fngwincheckininterval'],
        'netbios_name': netbios_name,
    }
    if huid:
        section['host_ipauniqueid'] = huid
    section['digest'] = digest(section)
    return section


# ---------------------------------------------------------------------------
# HBAC evaluation mirroring the KDC (Appendix A)
# ---------------------------------------------------------------------------

def normalize_dn(dn):
    """Case-insensitive normalized DN string for set comparisons."""
    if not isinstance(dn, DN):
        dn = DN(dn)
    return str(dn).lower()


def _dn_set(values):
    out = set()
    for v in values or ():
        try:
            out.add(normalize_dn(v))
        except ValueError:
            continue
    return out


def _is_all(value):
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    return isinstance(value, str) and value.lower() == 'all'


def hbac_rule_from_entry(entry):
    """Plain dict for an HBAC rule entry (as read from LDAP)."""
    def first(attr):
        values = entry.get(attr) or []
        return values[0] if values else None
    return {
        'cn': str(first('cn') or ''),
        'enabled': as_bool(first('ipaenabledflag'), False),
        'type': str(first('accessruletype') or 'allow').lower(),
        'usercategory': first('usercategory'),
        'hostcategory': first('hostcategory'),
        'servicecategory': first('servicecategory'),
        'memberuser': [DN(v) for v in entry.get('memberuser', [])],
        'memberhost': [DN(v) for v in entry.get('memberhost', [])],
        'memberservice': [DN(v) for v in entry.get('memberservice', [])],
    }


def hbac_rule_matches(rule, foreign, user_dn, user_memberof, host_dn_,
                      host_memberof, svc_dn, svc_memberof):
    """True if an enabled allow rule matches (section 11.7)."""
    if not rule.get('enabled') or rule.get('type', 'allow') != 'allow':
        return False
    if not _is_all(rule.get('usercategory')):
        if foreign or user_dn is None:
            return False
        subjects = _dn_set([user_dn]) | _dn_set(user_memberof)
        if not subjects & _dn_set(rule.get('memberuser')):
            return False
    if not _is_all(rule.get('hostcategory')):
        targets = _dn_set([host_dn_]) | _dn_set(host_memberof)
        if not targets & _dn_set(rule.get('memberhost')):
            return False
    if not _is_all(rule.get('servicecategory')):
        if svc_dn is None:
            return False
        services = _dn_set([svc_dn]) | _dn_set(svc_memberof)
        if not services & _dn_set(rule.get('memberservice')):
            return False
    return True


def hbac_eval(rules, foreign, user_dn, user_memberof, host_dn_,
              host_memberof, svc_dn, svc_memberof):
    """Return ``(allowed, matched_rule_cn_or_None)``."""
    for rule in rules:
        if hbac_rule_matches(rule, foreign, user_dn, user_memberof,
                             host_dn_, host_memberof, svc_dn, svc_memberof):
            return True, rule.get('cn')
    return False, None


def provisioning_rules(rules, host_dn_, host_memberof, services):
    """Rules that provision local accounts on a host (section 12.1 step 1).

    *services* maps each provisioning service DN to its group DNs.  Rules
    with ``userCategory=all`` grant access but provision nothing.
    """
    out = []
    for rule in rules:
        if not rule.get('enabled') or rule.get('type', 'allow') != 'allow':
            continue
        if _is_all(rule.get('usercategory')):
            continue
        if not _is_all(rule.get('hostcategory')):
            targets = _dn_set([host_dn_]) | _dn_set(host_memberof)
            if not targets & _dn_set(rule.get('memberhost')):
                continue
        if not _is_all(rule.get('servicecategory')):
            members = _dn_set(rule.get('memberservice'))
            if not any((_dn_set([svc]) | _dn_set(groups)) & members
                       for svc, groups in services.items()):
                continue
        out.append(rule)
    return out


def split_user_members(rules):
    """Return ``(user_dns, group_dns)`` named by *rules* (memberUser)."""
    users_base = normalize_dn(DN(api.env.container_user, api.env.basedn))
    groups_base = normalize_dn(DN(api.env.container_group, api.env.basedn))
    users, groups = set(), set()
    for rule in rules:
        for member in rule.get('memberuser') or ():
            norm = normalize_dn(member)
            if norm.endswith(',' + users_base):
                users.add(DN(member))
            elif norm.endswith(',' + groups_base):
                groups.add(DN(member))
    return users, groups


def json_loads_or_none(text, maxlen=None):
    if text is None:
        return None
    if isinstance(text, bytes):
        text = text.decode('utf-8', 'replace')
    if maxlen is not None and len(text) > maxlen:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None
