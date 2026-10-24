#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Installation primitives of the native CA (idempotent, explicit args).

Used by the ng installer orchestration (later workflow); the functions
never read ``api.env`` themselves (``doc/ng/ca-design.md`` 19.4). Every
primitive can be re-run: existing entries, keys, certificates and files
are kept (R-D3), missing pieces are added.

First master: :func:`create_token`, :func:`generate_ca_key`,
:func:`create_self_signed_ca` (or :func:`create_ca_csr` and, after the
external CA signed it, :func:`import_ca_certificate`), :func:`install_schema`,
:func:`create_dit`, :func:`create_indexes`, :func:`create_default_groups`,
:func:`add_acl_resources`, :func:`create_host_authority`,
:func:`import_profiles`, :func:`issue_system_certificates`,
:func:`issue_ra_agent_certificate`, :func:`create_agent`,
:func:`setup_acme`, :func:`register_security_domain`,
:func:`install_service_acis`, :func:`add_ca_server_principal`,
:func:`configure_ldapi_autobind`, :func:`mark_ng_server`,
:func:`setup_crl_publish_dir`, :func:`write_config`.

Replicas receive the shared system keys through Custodia
(:func:`install_replica_keys`) instead of generating them, and must not
create ``o=ipaca`` entries before the replication of ``o=ipaca`` has been
initialised (replication conflicts); :func:`detect_dogtag_timezone`
derives ``[global] dogtag_timezone`` from the stored dates (R-T1). Every
CA server, replicas included, adds its own ``ipa-ca/<fqdn>`` principal
with :func:`add_ca_server_principal` once the principal entry exists (on a
replica before :func:`install_replica_keys`: its Custodia client reads
``cn=custodia`` as that principal); ``server-del`` removes it again
(:func:`remove_ca_server_principal`).

LDAP functions take either an
:class:`ipaserver.ca.storage.connection.LDAPConnectionPool` or an
:class:`ipapython.ipaldap.LDAPClient` (e.g. ``api.Backend.ldap2``) bound
with enough privileges (Directory Manager or LDAPI root autobind).

Shipped data (packaging): the Dogtag 11.9 LDIF files, byte copies of
``/usr/share/pki/<path>`` named ``pki-<path with / replaced by _>``, below
:data:`DOGTAG_DATA_DIR`, and the ng system profile templates (11.9
parseable ``<id>.cfg``) below :data:`NG_PROFILE_DIR`.

Owner: W3-ops.
"""

import contextlib
import datetime
import grp
import heapq
import hmac
import logging
import os
import pwd
import re
import secrets
import stat
import string
import tempfile
import time
import zoneinfo

import ldap
from ldap.controls.libldap import SimplePagedResultsControl

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ipalib import constants as ipa_constants
from ipaplatform.paths import paths
from ipapython import ipaldap
from ipapython.dn import DN

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import codec
from ipaserver.ca import config as config_mod
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.x509 import algorithms
from ipaserver.ca.x509 import csr as csr_mod
from ipaserver.ca.x509 import names
from ipaserver.ca.x509 import verify as x509_verify
from ipaserver.ca.x509.cert import CertInfo, CertificateAssembler, Extension

logger = logging.getLogger(__name__)

__all__ = [
    'DOGTAG_DATA_DIR', 'NG_PROFILE_DIR', 'IPA_PROFILE_DIR',
    'create_token', 'generate_ca_key', 'create_self_signed_ca',
    'create_ca_csr', 'import_ca_certificate', 'install_replica_keys',
    'create_dit', 'install_schema', 'create_indexes',
    'create_default_groups', 'create_agent', 'add_acl_resources',
    'import_profiles', 'issue_system_certificates',
    'issue_ra_agent_certificate', 'create_host_authority',
    'record_ca_certificate',
    'register_security_domain', 'setup_acme', 'configure_ldapi_autobind',
    'service_acis', 'install_service_acis', 'CA_SERVERS_GROUP',
    'CA_SERVERS_GROUP_CLASSES', 'add_ca_server_principal',
    'remove_ca_server_principal', 'detect_dogtag_timezone',
    'mark_ng_server', 'write_config', 'setup_crl_publish_dir',
    'system_trust_flags', 'set_system_trust', 'bump_token_generation',
    'shared_nicknames', 'update_people_certificates',
    'store_renewal_certificate',
    'ca_dit_entries', 'kra_dit_entries', 'DOGTAG_INDEXES',
    'IPA_RESOURCE_ACLS',
]

#: Dogtag 11.9 database LDIFs shipped byte-identical (design 8, R-D4)
DOGTAG_DATA_DIR = os.path.join(paths.USR_SHARE_IPA_DIR, 'ng', 'dogtag')
#: ng system profile templates (design 19.4)
NG_PROFILE_DIR = os.path.join(paths.USR_SHARE_IPA_DIR, 'ng', 'profiles')
#: IPA profile templates (``install/share/profiles``)
IPA_PROFILE_DIR = os.path.join(paths.USR_SHARE_IPA_DIR, 'profiles')

#: schema files in the order pkispawn applies them
DOGTAG_SCHEMA_FILES = (
    'pki-server_database_ds_schema.ldif',
    'pki-server_conf_schema-certProfile.ldif',
    'pki-server_conf_schema-authority.ldif',
    'pki-ca_auth_ds_schema.ldif',
    'pki-acme_database_ds_schema.ldif',
)
CA_ACL_FILE = 'pki-ca_database_ds_acl.ldif'
KRA_ACL_FILE = 'pki-kra_database_ds_acl.ldif'

#: Dogtag repository indexes (union of ``ca``, ``kra`` and ``acme``
#: ``database/ds/index.ldif``), ``(attribute, index types)``
DOGTAG_INDEXES = (
    ('revokedby', ('eq',)), ('issuedby', ('eq',)),
    ('publicKeyData', ('eq',)), ('clientId', ('eq',)),
    ('dataType', ('eq',)), ('status', ('eq',)),
    ('description', ('eq', 'pres')), ('serialno', ('eq', 'pres')),
    ('metaInfo', ('eq', 'pres')), ('certstatus', ('eq', 'pres')),
    ('requestid', ('eq', 'pres')), ('requesttype', ('eq', 'pres')),
    ('requeststate', ('eq', 'pres')), ('requestowner', ('eq', 'pres')),
    ('notbefore', ('eq', 'pres')), ('notafter', ('eq', 'pres')),
    ('duration', ('eq', 'pres')), ('dateOfCreate', ('eq', 'pres')),
    ('revokedOn', ('eq', 'pres')), ('archivedBy', ('eq', 'pres')),
    ('ownername', ('eq', 'pres', 'sub')),
    ('subjectname', ('eq', 'pres', 'sub')),
    ('issuername', ('eq', 'pres', 'sub')),
    ('requestsourceid', ('eq', 'pres', 'sub')),
    ('revInfo', ('eq', 'pres', 'sub')), ('extension', ('eq', 'pres', 'sub')),
    ('realm', ('eq', 'pres')),
    ('acmeExpires', ('eq',)), ('acmeAccountId', ('eq',)),
    ('acmeStatus', ('eq',)), ('acmeAuthorizationId', ('eq',)),
    ('acmeIdentifier', ('eq',)), ('acmeCertificateId', ('eq',)),
    ('acmeAuthorizationWildcard', ('eq', 'pres')),
)

#: ACLs IPA adds to ``cn=aclResources,o=ipaca`` (``cainstance``
#: ``configure_profiles_acl``, ``configure_lightweight_ca_acls``,
#: ``configure_acme_acls``); ng never evaluates them (design 8.8)
IPA_RESOURCE_ACLS = (
    'certServer.profile.configuration:read,modify'
    ':allow (read,modify) group="Certificate Manager Agents"'
    ':Certificate Manager agents may modify (create/update/delete) '
    'and read profiles',
    'certServer.ca.account:login,logout'
    ':allow (login,logout) user="anybody"'
    ':Anybody can login and logout',
    'certServer.ca.authorities:list,read'
    ':allow (list,read) user="anybody"'
    ':Anybody may list and read lightweight authorities',
    'certServer.ca.authorities:create,modify'
    ':allow (create,modify) group="Administrators"'
    ':Administrators may create and modify lightweight authorities',
    'certServer.ca.authorities:delete'
    ':allow (delete) group="Administrators"'
    ':Administrators may delete lightweight authorities',
    'certServer.ca.authorities:create,modify,delete'
    ':allow (create,modify,delete) group="Certificate Manager Agents"'
    ':Certificate Manager Agents may manage lightweight authorities',
    'certServer.ca.certs:execute'
    ':allow (execute) group="%s"'
    ':ACME Agents may execute cert operations'
    % constants.GROUP_ACME_ADMINS,
)

#: description IPA writes for the ACME agent group (``setup_acme``)
ACME_GROUP_DESCRIPTION = dict(constants.CA_DEFAULT_GROUPS)[
    constants.GROUP_ACME_ADMINS]
#: groups of ``uid=ipara`` (oracle, ``cainstance.__create_ca_agent`` and
#: ``setup_acme``)
RA_AGENT_GROUPS = (
    constants.GROUP_CERT_MANAGER_AGENTS,
    constants.GROUP_REGISTRATION_MANAGER_AGENTS,
    constants.GROUP_SECURITY_DOMAIN_ADMINS,
    constants.GROUP_ACME_ADMINS,
)
#: ``uid=ipakra`` (``krainstance.__create_kra_agent``, oracle)
KRA_AGENT_FULL_NAME = 'IPA KRA User'

#: group of the ``ipa-ca/<fqdn>`` principals of the CA servers, relative
#: to the suffix (design 8.14): the service ACIs grant their rights to its
#: members only. Its members are changed by the installer and
#: ``server-del`` (Directory Manager, LDAPI root or an admin); the delegated
#: system account permissions cover ``simpleSecurityObject`` entries only.
CA_SERVERS_GROUP = DN(('cn', 'ipa-ca servers'), ('cn', 'sysaccounts'),
                      ('cn', 'etc'))
#: objectClasses of :data:`CA_SERVERS_GROUP` (like ``cn=adtrust agents``)
CA_SERVERS_GROUP_CLASSES = ('top', 'groupOfNames', 'nestedGroup')

#: Dogtag anonymous read ACI on ``ou=people`` (``create.ldif``)
ANONYMOUS_READ_ACI = (
    '(targetattr!="userPassword")(version 3.0; acl "Enable anonymous '
    'access"; allow (read, search, compare)userdn="ldap:///anyone";)')

#: NSS trust flags of the system certificates (pkispawn, healthcheck)
CA_TRUST_FLAGS = 'CT,C,C'
AUDIT_TRUST_FLAGS = 'u,u,Pu'
SYSTEM_TRUST_FLAGS = 'u,u,u'

#: shared system certificates: nickname -> (profile, subject CN)
CA_SYSTEM_CERTS = (
    (constants.OCSP_SIGNING_NICKNAME, constants.PROFILE_OCSP_CERT,
     constants.OCSP_SUBSYSTEM_CN),
    (constants.SUBSYSTEM_NICKNAME, constants.PROFILE_SUBSYSTEM_CERT,
     constants.CA_SUBSYSTEM_CN),
    (constants.CA_AUDIT_SIGNING_NICKNAME,
     constants.PROFILE_AUDIT_SIGNING_CERT, constants.CA_AUDIT_CN),
)
KRA_SYSTEM_CERTS = (
    (constants.KRA_TRANSPORT_NICKNAME, constants.PROFILE_KRA_TRANSPORT_CERT,
     constants.KRA_TRANSPORT_CN),
    (constants.KRA_STORAGE_NICKNAME, constants.PROFILE_KRA_STORAGE_CERT,
     constants.KRA_STORAGE_CN),
    (constants.KRA_AUDIT_SIGNING_NICKNAME,
     constants.PROFILE_KRA_AUDIT_SIGNING_CERT, constants.KRA_AUDIT_CN),
)
#: system certificates whose key is RSA whatever key type
#: :func:`issue_system_certificates` is asked for: ``caSubsystemCert``,
#: ``caTransportCert`` and ``caStorageCert`` have ``keyType=RSA`` (as on
#: Dogtag, where IPA's pkispawn configuration makes every system key RSA)
#: and the KRA wraps with the transport and storage keys (RSA only)
RSA_SYSTEM_NICKNAMES = frozenset((
    constants.SUBSYSTEM_NICKNAME, constants.KRA_TRANSPORT_NICKNAME,
    constants.KRA_STORAGE_NICKNAME))

#: ``caCert.profile`` / ``caCACert``: 20 years
DEFAULT_CA_VALIDITY_DAYS = 7305
MAX_VALIDITY_DAYS = 36525
#: bounds
MAX_LDIF_SIZE = 4 * 1024 * 1024
MAX_PROFILE_FILE = 256 * 1024
MAX_PROFILES = 1024
MAX_PIN_LENGTH = 1024
TZ_SCAN_LIMIT = 100000
TASK_TIMEOUT = 600
_PROFILE_FILE_RE = re.compile(r'^([a-zA-Z]\w*)\.cfg$', re.ASCII)
_LOCALTIME = '/etc/localtime'
_REALM_RE = re.compile(r'^[A-Z0-9.-]{1,255}$', re.ASCII)
_FQDN_RE = re.compile(
    r'^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+'
    r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$', re.ASCII | re.IGNORECASE)
#: the name of an ACI (``acl "<name>"``)
_ACL_NAME_RE = re.compile(r'\bacl\s+"([^"]*)"')


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def _b(value):
    if isinstance(value, bytes):
        return value
    if isinstance(value, (DN, int)):
        return str(value).encode('utf-8')
    if isinstance(value, str):
        return value.encode('utf-8')
    raise errors.CAValueError("unsupported LDAP value %r" % (value,))


def _service_ids():
    """``(uid, gid)`` of the ipaca account, ``(None, None)`` if absent."""
    try:
        uid = pwd.getpwnam(constants.IPA_CA_UNIX_USER).pw_uid
    except KeyError:
        uid = None
    try:
        gid = grp.getgrnam(constants.IPA_CA_UNIX_GROUP).gr_gid
    except KeyError:
        gid = None
    return uid, gid


def _set_owner(path, user=True, mode=None, group=None):
    """chown *path* to ipaca (``user``) or root, group ipaca (or *group*).

    Only when running as root and the accounts exist; *mode* is always
    applied. Symbolic links are not followed.
    """
    euid = os.geteuid()
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode):
        raise errors.CAError("%s is a symbolic link" % path)
    if mode is not None and stat.S_IMODE(info.st_mode) != mode:
        if euid != 0 and info.st_uid != euid:
            raise errors.CAError("cannot set mode %04o on %s owned by uid "
                                 "%d" % (mode, path, info.st_uid))
        os.chmod(path, mode)
    if euid != 0:
        return
    uid, gid = _service_ids()
    if group is not None:
        try:
            gid = grp.getgrnam(group).gr_gid
        except KeyError:
            gid = None
    if gid is None:
        logger.debug("group for %s does not exist; ownership unchanged",
                     path)
        return
    owner = uid if user and uid is not None else 0
    os.chown(path, owner, gid, follow_symlinks=False)


def _makedirs(path, mode, user=True):
    os.makedirs(path, mode=mode, exist_ok=True)
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode):
        raise errors.CAError("%s is not a directory" % path)
    _set_owner(path, user=user, mode=mode)


def _write_file(path, data, mode, user=True, group=None):
    """Write *data* atomically with *mode* and ipaca ownership."""
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix='.%s.' % os.path.basename(path),
                               dir=directory)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb') as f:
            fd = None
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        _set_owner(tmp, user=user, mode=mode, group=group)
        os.replace(tmp, path)
        tmp = None
    finally:
        if fd is not None:
            os.close(fd)
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


def _read_data_file(path, limit=MAX_LDIF_SIZE):
    """Read a shipped data file (regular file, bounded)."""
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise errors.CAValueError("%s is not a regular file" % path)
        chunks = []
        size = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                raise errors.CAValueError("%s is too large" % path)
            chunks.append(chunk)
    finally:
        os.close(fd)
    try:
        return b''.join(chunks).decode('utf-8')
    except UnicodeDecodeError:
        raise errors.CAValueError("%s is not UTF-8" % path)


def _ldif_records(text):
    """Split LDIF template text into records of ``(name, value)``.

    Comments are dropped and continuation lines joined; ``-`` separators
    are kept as ``('-', None)``; ``name:: base64`` values are decoded.
    """
    import base64
    records = []
    lines = []
    for raw in text.splitlines():
        if raw.startswith('#'):
            continue
        if raw.startswith(' ') and lines:
            lines[-1] += raw[1:]
            continue
        if not raw.strip():
            if lines:
                records.append(lines)
                lines = []
            continue
        lines.append(raw)
    if lines:
        records.append(lines)
    result = []
    for record in records:
        items = []
        for line in record:
            if line == '-':
                items.append(('-', None))
                continue
            name, sep, value = line.partition(':')
            if not sep:
                raise errors.CAValueError("malformed LDIF line %r"
                                          % line[:80])
            if value.startswith(':'):
                try:
                    value = base64.b64decode(value[1:].strip(),
                                             validate=True).decode('utf-8')
                except (ValueError, UnicodeDecodeError):
                    raise errors.CAValueError("malformed base64 LDIF value "
                                              "of %s" % name)
            else:
                value = value.strip()
            items.append((name.strip(), value))
        result.append(items)
    return result


def _data_path(data_dir, name):
    directory = data_dir or DOGTAG_DATA_DIR
    path = os.path.join(directory, name)
    if not os.path.isfile(path):
        raise errors.CAError("shipped Dogtag file %s is missing" % path)
    return path


# ---------------------------------------------------------------------------
# LDAP access
# ---------------------------------------------------------------------------

class _Directory:
    """Raw LDAP operations on a pool, an ``LDAPClient`` or a python-ldap
    object; values are bytes, attribute names are returned lowercased."""

    def __init__(self, conn):
        if conn is None:
            raise errors.CAValueError("an LDAP connection is required")
        self._conn = conn

    @contextlib.contextmanager
    def raw(self):
        conn = self._conn
        if isinstance(conn, ipaldap.LDAPClient):
            yield conn.conn
        elif callable(getattr(conn, 'connection', None)):
            with conn.connection() as client:
                yield client.conn
        elif hasattr(conn, 'search_ext_s'):
            yield conn
        else:
            raise errors.CAValueError("unsupported LDAP connection %r"
                                      % (conn,))

    @staticmethod
    def _translate(exc):
        from ipaserver.ca.storage.connection import translate_ldap_error
        return translate_ldap_error(exc)

    def get(self, dn, attrs=None):
        """Return ``{attr: [bytes]}`` (lowercased names) or None."""
        try:
            with self.raw() as c:
                result = c.search_ext_s(str(dn), ldap.SCOPE_BASE,
                                        '(objectClass=*)', attrs)
        except ldap.NO_SUCH_OBJECT:
            return None
        except ldap.LDAPError as e:
            raise self._translate(e) from None
        for rdn, values in result:
            if rdn is not None:
                return {k.lower(): list(v) for k, v in values.items()}
        return None

    def exists(self, dn):
        """True if *dn* exists."""
        return self.get(dn, ['1.1']) is not None

    def add(self, dn, attrs, timeout=None):
        """Add an entry; returns False when it already exists.

        :param timeout: seconds to wait for the result instead of the
            connection's operation timeout (389-ds runs some tasks inside
            the add operation)
        """
        modlist = []
        for name, values in attrs.items():
            if isinstance(values, (str, bytes)):
                values = [values]
            encoded = [_b(v) for v in values]
            if encoded:
                modlist.append((str(name), encoded))
        try:
            with self.raw() as c:
                if timeout is None:
                    c.add_ext_s(str(dn), modlist)
                else:
                    msgid = c.add_ext(str(dn), modlist)
                    c.result3(msgid, all=1, timeout=timeout)
        except ldap.ALREADY_EXISTS:
            return False
        except ldap.LDAPError as e:
            raise self._translate(e) from None
        return True

    def modify(self, dn, mods, ignore=()):
        """Apply ``[(op, attr, values or None)]``; returns False when an
        ignored error occurred."""
        modlist = []
        for op, attr, values in mods:
            if values is not None:
                if isinstance(values, (str, bytes)):
                    values = [values]
                values = [_b(v) for v in values]
            modlist.append((op, str(attr), values))
        try:
            with self.raw() as c:
                c.modify_ext_s(str(dn), modlist)
        except tuple(ignore):
            return False
        except ldap.NO_SUCH_OBJECT:
            raise errors.EntryNotFound("no such entry: %s" % dn) from None
        except ldap.LDAPError as e:
            raise self._translate(e) from None
        return True

    def add_values(self, dn, attr, values):
        """Add missing values one by one; returns how many were added."""
        added = 0
        for value in values:
            if self.modify(dn, [(ldap.MOD_ADD, attr, [value])],
                           ignore=(ldap.TYPE_OR_VALUE_EXISTS,)):
                added += 1
        return added

    def delete(self, dn):
        """Delete an entry; returns False when it did not exist."""
        try:
            with self.raw() as c:
                c.delete_ext_s(str(dn))
        except ldap.NO_SUCH_OBJECT:
            return False
        except ldap.LDAPError as e:
            raise self._translate(e) from None
        return True

    def search(self, base, scope, filterstr, attrs, size_limit=0,
               page_size=500):
        """Yield ``(dn, {attr: [bytes]})`` using paged results.

        :param size_limit: stop after this many entries (0: unlimited)
        """
        count = 0
        cookie = b''
        with self.raw() as c:
            while True:
                ctrl = SimplePagedResultsControl(True, size=page_size,
                                                 cookie=cookie)
                try:
                    msgid = c.search_ext(str(base), scope, filterstr, attrs,
                                         serverctrls=[ctrl])
                    _rtype, rdata, _rmsgid, rctrls = c.result3(msgid)
                except ldap.NO_SUCH_OBJECT:
                    return
                except ldap.LDAPError as e:
                    raise self._translate(e) from None
                cookie = b''
                for control in rctrls or ():
                    if control.controlType == \
                            SimplePagedResultsControl.controlType:
                        cookie = control.cookie
                for dn, values in rdata:
                    if dn is None:
                        continue
                    yield dn, {k.lower(): list(v) for k, v in values.items()}
                    count += 1
                    if size_limit and count >= size_limit:
                        if cookie:
                            self._cancel(c, base, scope, filterstr, cookie)
                        return
                if not cookie:
                    return

    @staticmethod
    def _cancel(c, base, scope, filterstr, cookie):
        """Release the server side state of an unfinished paged search
        (page size 0 with the current cookie, RFC 2696)."""
        with contextlib.suppress(ldap.LDAPError):
            c.search_ext_s(str(base), scope, filterstr, ['1.1'],
                           serverctrls=[SimplePagedResultsControl(
                               True, size=0, cookie=cookie)])

    def run_task(self, container, prefix, attrs, timeout=TASK_TIMEOUT):
        """Create a 389-ds task below *container* and wait for it.

        :returns: the task exit code
        :raises StorageError: when the task does not finish in time
        """
        cn = '%s_%d_%s' % (prefix, int(time.time()), secrets.token_hex(4))
        dn = DN(('cn', cn), container)
        entry = {'objectClass': ['top', 'extensibleObject'], 'cn': [cn],
                 'ttl': ['3600']}
        entry.update(attrs)
        deadline = time.monotonic() + timeout
        # some tasks (reload ldapi mappings) complete inside the add
        self.add(dn, entry, timeout=timeout)
        delay = 0.05
        while time.monotonic() < deadline:
            current = self.get(dn, ['nsTaskExitCode', 'nsTaskStatus'])
            if current is None:
                logger.warning("task %s vanished before reporting", dn)
                return 0
            code = current.get('nstaskexitcode')
            if code:
                try:
                    return int(code[0])
                except ValueError:
                    raise errors.StorageError("task %s: invalid exit code"
                                              % dn)
            time.sleep(delay)
            delay = min(delay * 2, 1.0)
        raise errors.StorageError("task %s did not finish within %ds"
                                  % (dn, timeout))


def _text(values):
    return [v.decode('utf-8', 'replace') for v in values or ()]


def _ensure_entry(directory, dn, attrs):
    """Add *dn* when missing; existing entries are not changed."""
    if directory.add(dn, attrs):
        logger.debug("created %s", dn)
        return True
    return False


# ---------------------------------------------------------------------------
# Token
# ---------------------------------------------------------------------------

def _check_pin(pin, what):
    if not isinstance(pin, str) or not pin or len(pin) > MAX_PIN_LENGTH or \
            any(c in pin for c in '\r\n\x00'):
        raise errors.CAValueError("invalid %s" % what)
    return pin


def create_token(config, pin, hsm_pin=None):
    """Create the NSS DB and ``password.conf`` (0600, ipaca).

    Idempotent: an existing database is kept and its stored PIN must
    equal *pin*. With ``[token] type = pkcs11`` (HSM) *hsm_pin* is stored
    as ``hardware-<token_name>`` (the NSS database is still created for
    Dogtag parity).

    :raises CAValueError: invalid or mismatching PINs
    :raises TokenError: when ``certutil`` fails
    """
    from ipaserver.ca.token import nss
    _check_pin(pin, 'NSS PIN')
    token_conf = config.token
    entries = {nss.INTERNAL_TOKEN: pin}
    if token_conf.type == 'pkcs11':
        _check_pin(hsm_pin, 'HSM PIN')
        entries[nss.HARDWARE_PREFIX + token_conf.token_name] = hsm_pin
    elif hsm_pin is not None:
        raise errors.CAValueError("an HSM PIN needs [token] type = pkcs11")
    state_dir = config.paths.state_dir
    token_dir = config.paths.token_dir
    password_file = config.paths.password_file
    _makedirs(state_dir, 0o750)
    _makedirs(os.path.dirname(os.path.abspath(password_file)), 0o750)
    db_exists = os.path.exists(os.path.join(token_dir, 'cert9.db'))
    stored = {}
    if os.path.lexists(password_file):
        stored = nss.read_password_conf(password_file)
    for name, value in entries.items():
        if name in stored and not hmac.compare_digest(
                stored[name].encode('utf-8'), value.encode('utf-8')):
            if name == nss.INTERNAL_TOKEN and db_exists:
                raise errors.CAValueError(
                    "the NSS database %s already exists with another PIN"
                    % token_dir)
            logger.warning("replacing the stored PIN of %s", name)
    merged = dict(stored)
    merged.update(entries)
    if merged != stored:
        nss.write_password_conf(password_file, merged)
    _set_owner(password_file, mode=0o600)
    if not db_exists:
        nss.create_nss_database(token_dir, password_file)
        logger.info("created NSS database %s", token_dir)
    _makedirs(token_dir, 0o750)
    for name in os.listdir(token_dir):
        path = os.path.join(token_dir, name)
        if os.path.isfile(path) and not os.path.islink(path):
            _set_owner(path, mode=0o600)
    bump_token_generation(config)


def bump_token_generation(config):
    """Touch ``[paths] token_generation_file`` (0664 root:ipaca) so that
    running processes reload the token (design 14.3)."""
    path = config.paths.token_generation_file
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, mode=0o750, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW |
                 os.O_CLOEXEC, 0o664)
    try:
        os.utime(fd)
    finally:
        os.close(fd)
    _set_owner(path, user=False, mode=0o664)


def system_trust_flags(nickname):
    """NSS trust flags pkispawn gives a system certificate."""
    label = constants.split_token_nickname(nickname)[1]
    if label == constants.CA_SIGNING_NICKNAME:
        return CA_TRUST_FLAGS
    if label in (constants.CA_AUDIT_SIGNING_NICKNAME,
                 constants.KRA_AUDIT_SIGNING_NICKNAME):
        return AUDIT_TRUST_FLAGS
    return SYSTEM_TRUST_FLAGS


def set_system_trust(token, nickname, flags=None):
    """Set NSS trust flags on the NSS softoken (no-op on other tokens;
    PKCS#11 imports carry no NSS trust, design 14.4)."""
    setter = getattr(token, 'set_trust', None)
    if setter is None:
        return False
    setter(nickname, flags or system_trust_flags(nickname))
    return True


def _key_type_name(key_type):
    from ipaserver.ca.token.token import normalize_key_type
    return normalize_key_type(key_type)


def generate_ca_key(token, key_type='rsa', key_size=3072, curve=None,
                    nickname=constants.CA_SIGNING_NICKNAME,
                    extractable=None):
    """Generate the host CA key pair on the token.

    Idempotent: an existing key with *nickname* is returned when its type
    matches.

    :param extractable: None selects the binding rule of design 14.3:
        ``CKA_EXTRACTABLE=TRUE`` on the NSS softoken (Custodia replica
        installs export the key as PKCS#12), FALSE on an HSM
    :returns: :class:`~ipaserver.ca.token.token.KeyHandle`
    """
    from ipaserver.ca.token import default_extractable
    wanted = _key_type_name(key_type)
    if token.has_private_key(nickname):
        key = token.get_private_key(nickname)
        if key.key_type != wanted:
            raise errors.CAValueError(
                "token key %r exists with type %s, not %s"
                % (nickname, key.key_type, wanted))
        logger.info("reusing the existing key %r (%s-%d)", nickname,
                    key.key_type, key.key_size)
        return key
    if extractable is None:
        extractable = default_extractable(token)
    if wanted == 'RSA':
        return token.generate_key_pair(nickname, wanted, key_size=key_size,
                                       extractable=extractable)
    return token.generate_key_pair(nickname, wanted, curve=curve,
                                   extractable=extractable)


def _key_handle(token, key):
    if isinstance(key, str):
        return token.get_private_key(key)
    if getattr(key, 'token', None) is not token:
        raise errors.CAValueError("the key does not belong to the token")
    return key


def _subject_der(subject):
    """DER Name from a DN, a Dogtag/RFC 4514 string, a cryptography Name
    or DER bytes (most-specific RDN first in strings, like IPA)."""
    if isinstance(subject, DN):
        subject = str(subject)
    if isinstance(subject, str):
        if not subject.strip():
            raise errors.CAValueError("empty subject DN")
        return names.name_from_dogtag_string(subject)
    return names.name_der(subject)


def _spki(public_key):
    return public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)


def _signing_algorithm(public_key, name):
    if name in (None, '', '-'):
        return algorithms.default_signing_algorithm(public_key)
    algorithm = algorithms.get_signature_algorithm(name)
    if not algorithms.compatible(algorithm, public_key):
        raise errors.CAValueError("%s cannot sign with this key"
                                  % algorithm.name)
    return algorithm


def _now(now):
    if now is None:
        now = clock_mod.DEFAULT_CLOCK.now()
    return clock_mod.ensure_aware_utc(now).replace(microsecond=0)


def _ca_extensions(spki):
    ski = x509_verify.compute_ski(spki)
    return [
        Extension.from_extension_type(
            crypto_x509.SubjectKeyIdentifier(ski), critical=False),
        Extension.from_extension_type(
            crypto_x509.AuthorityKeyIdentifier(ski, None, None),
            critical=False),
        Extension.from_extension_type(
            crypto_x509.BasicConstraints(ca=True, path_length=None),
            critical=True),
        Extension.from_extension_type(
            crypto_x509.KeyUsage(
                digital_signature=True, content_commitment=True,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False),
            critical=True),
    ]


def _cert_public_spki(cert_der):
    cert = crypto_x509.load_der_x509_certificate(cert_der)
    return _spki(cert.public_key()), cert


def create_self_signed_ca(token, key, subject_dn, signing_algorithm,
                          validity_days=DEFAULT_CA_VALIDITY_DAYS,
                          serial=None, now=None):
    """Create the self-signed host CA certificate (caCACert semantics).

    Extensions follow Dogtag's ``caCert.profile`` (oracle): SKI, AKI
    (key id), critical BasicConstraints CA:TRUE without path length,
    critical KeyUsage digitalSignature, nonRepudiation, keyCertSign,
    cRLSign; validity *validity_days* (IPA default 20 years); serial
    RSNv3 unless given. Idempotent: a certificate of the same key and
    subject already on the token is returned instead.

    :param key: :class:`KeyHandle` or nickname
    :returns: DER certificate (not imported; see
        :func:`import_ca_certificate`)
    """
    from ipaserver.ca.engine import new_serial_number
    key = _key_handle(token, key)
    if isinstance(validity_days, bool) or \
            not isinstance(validity_days, int) or \
            not 1 <= validity_days <= MAX_VALIDITY_DAYS:
        raise errors.CAValueError("validity_days must be 1..%d"
                                  % MAX_VALIDITY_DAYS)
    subject = _subject_der(subject_dn)
    spki = _spki(key.public_key)
    algorithm = _signing_algorithm(key.public_key, signing_algorithm)
    try:
        existing = token.get_certificate(key.nickname)
    except (errors.KeyNotFound, errors.CAValueError):
        existing = None
    if existing is not None:
        existing_spki, _cert = _cert_public_spki(existing)
        if existing_spki == spki and \
                names.names_equal(codec.cert_name_ders(existing)[1],
                                  subject):
            logger.info("reusing the CA certificate already on the token")
            return existing
    not_before = _now(now)
    certinfo = CertInfo(
        issuer=subject, subject=subject, public_key_info=spki,
        not_before=not_before,
        not_after=not_before + datetime.timedelta(days=validity_days),
        serial_number=serial if serial is not None else new_serial_number(),
        extensions=_ca_extensions(spki))
    cert_der = CertificateAssembler().assemble(
        certinfo, token.signer(key.nickname, algorithm))
    logger.info("created the self-signed CA certificate 0x%x",
                certinfo.serial_number)
    return cert_der


def _ms_template_extension(ms_template):
    if ms_template is None:
        return None
    if isinstance(ms_template, (tuple, list)) and len(ms_template) == 2:
        oid, value = ms_template
    else:
        oid = getattr(ms_template, 'ext_oid', None)
        getter = getattr(ms_template, 'get_ext_data', None)
        if oid is None or getter is None:
            raise errors.CAValueError("ms_template must be an MSCSTemplate "
                                      "or (oid, DER value)")
        value = getter()
    return Extension(oid, False, bytes(value))


def create_ca_csr(token, key, subject_dn, signing_algorithm,
                  ms_template=None):
    """Create the external CA CSR (step 1), optional MS template ext.

    Extension request like Dogtag's ``generate_ca_signing_request``:
    critical BasicConstraints CA:TRUE, critical KeyUsage
    digitalSignature, nonRepudiation, keyCertSign, cRLSign, SKI, plus the
    non-critical MS certificate template extension when given
    (:class:`ipalib.x509.MSCSTemplate` or ``(oid, DER)``).

    :returns: DER of the PKCS#10 request (write it with
        :func:`ipaserver.ca.x509.csr.csr_to_pem`)
    """
    key = _key_handle(token, key)
    subject = _subject_der(subject_dn)
    spki = _spki(key.public_key)
    algorithm = _signing_algorithm(key.public_key, signing_algorithm)
    extensions = [e for e in _ca_extensions(spki)
                  if e.oid != constants.OID_AUTHORITY_KEY_IDENTIFIER]
    template = _ms_template_extension(ms_template)
    if template is not None:
        extensions.append(template)
    return csr_mod.build_csr(subject, spki,
                             token.signer(key.nickname, algorithm),
                             extensions=extensions)


def _chain_nickname(cert_der):
    return codec.dn_string(codec.cert_name_ders(cert_der)[1])


def import_ca_certificate(token, cert_der, chain_der=(),
                          nickname=constants.CA_SIGNING_NICKNAME,
                          now=None):
    """Import the CA certificate (self-signed or externally signed, step
    2) after validating it.

    Checks: a CA certificate (BasicConstraints CA:TRUE), currently valid,
    matching the token key *nickname*, and either self-signed or
    verifiable through *chain_der* up to a self-signed root. The chain
    certificates are imported under their subject DN string; the NSS
    softoken gets the Dogtag trust flags ``CT,C,C``.

    :returns: the list of imported chain nicknames
    :raises CAValueError: on any validation failure
    """
    if not isinstance(cert_der, (bytes, bytearray)):
        raise errors.CAValueError("cert_der must be DER bytes")
    cert_der = bytes(cert_der)
    chain_der = [bytes(c) for c in chain_der]
    try:
        spki, cert = _cert_public_spki(cert_der)
        chain_certs = [crypto_x509.load_der_x509_certificate(c)
                       for c in chain_der]
    except ValueError as e:
        raise errors.CAValueError("invalid certificate: %s" % e)
    del chain_certs
    try:
        basic = cert.extensions.get_extension_for_class(
            crypto_x509.BasicConstraints).value
    except crypto_x509.ExtensionNotFound:
        basic = None
    if basic is None or not basic.ca:
        raise errors.CAValueError("the certificate is not a CA certificate")
    not_before, not_after = codec.cert_validity(cert)
    moment = _now(now)
    if not not_before <= moment <= not_after:
        raise errors.CAValueError("the CA certificate is not valid now "
                                  "(%s - %s)" % (not_before, not_after))
    key = token.get_private_key(nickname)
    if _spki(key.public_key) != spki:
        raise errors.CAValueError("the certificate does not match the CA "
                                  "key %r" % nickname)
    imported = []
    if not x509_verify.is_self_signed(cert_der):
        path = x509_verify.build_chain(cert_der, chain_der)
        if len(path) < 2 or not x509_verify.is_self_signed(path[-1]):
            raise errors.CAValueError("the certificate chain does not end "
                                      "in a self-signed root")
        for child, parent in zip(path, path[1:]):
            parent_cert = crypto_x509.load_der_x509_certificate(parent)
            try:
                x509_verify.verify_certificate(child,
                                               parent_cert.public_key())
            except errors.CryptoError as e:
                raise errors.CAValueError("chain verification failed: %s"
                                          % e)
        for parent in path[1:]:
            label = _chain_nickname(parent)
            token.import_certificate(label, parent)
            set_system_trust(token, label, CA_TRUST_FLAGS)
            imported.append(label)
    token.import_certificate(nickname, cert_der)
    set_system_trust(token, nickname, CA_TRUST_FLAGS)
    logger.info("imported the CA certificate 0x%x as %r",
                cert.serial_number, nickname)
    return imported


def shared_nicknames(kra=False):
    """Nicknames of the system keys every CA (and KRA) server shares."""
    names_ = [constants.CA_SIGNING_NICKNAME] + \
        [n for n, _p, _c in CA_SYSTEM_CERTS]
    if kra:
        names_ += [n for n, _p, _c in KRA_SYSTEM_CERTS]
    return names_


def _token_has(token, nickname):
    try:
        token.get_certificate(nickname)
    except (errors.KeyNotFound, errors.CAValueError):
        return False
    return token.has_private_key(nickname)


def install_replica_keys(config, token, fetch, kra=False, nicknames=None):
    """Import the shared system keys of a replica (Custodia ``keys/ca``).

    :param fetch: ``callable(nickname) -> payload`` returning the
        Custodia ``{'export password', 'pkcs12 data'}`` dict
    :param nicknames: override of the shared nicknames (default: CA
        signing, OCSP, subsystem, CA audit and, with *kra*, the KRA keys)
    :returns: the nicknames imported now (present ones are skipped)
    :raises NotSupported: with an HSM token when a key is missing (IPA
        shares HSM keys through the HSM itself)
    """
    from ipaserver.ca import custodia
    wanted = list(nicknames) if nicknames is not None else \
        shared_nicknames(kra)
    imported = []
    for nickname in wanted:
        if _token_has(token, nickname):
            continue
        if config.token.type != 'nss':
            raise errors.NotSupported(
                "key %s is missing on the HSM token; HSM keys are not "
                "transferred through Custodia" % nickname)
        payload = fetch(nickname)
        custodia.import_pkcs12(config, nickname, payload)
        imported.append(nickname)
        logger.info("imported the shared key %r", nickname)
    for nickname in imported:
        with contextlib.suppress(errors.KeyNotFound):
            set_system_trust(token, nickname)
    if imported:
        bump_token_generation(config)
    return imported


# ---------------------------------------------------------------------------
# o=ipaca content
# ---------------------------------------------------------------------------

def _ou(name, parent, extra_classes=(), **attrs):
    entry = {'objectClass': list(constants.OC_ORGANIZATIONAL_UNIT) +
             list(extra_classes), 'ou': [name]}
    entry.update(attrs)
    return DN(('ou', name), parent), entry


def _repository(name, parent, serialno, **attrs):
    entry = {'objectClass': list(constants.OC_REPOSITORY), 'ou': [name],
             'serialno': [serialno]}
    entry.update(attrs)
    return DN(('ou', name), parent), entry


def _cross_certs(parent):
    return DN(('cn', 'crossCerts'), parent), {
        'objectClass': ['top', 'person', 'pkiCA'],
        'cn': ['crossCerts'], 'sn': ['crossCerts'],
        'cACertificate;binary': [b''],
        'authorityRevocationList;binary': [b''],
        'certificateRevocationList;binary': [b''],
        'crossCertificatePair;binary': [b''],
    }


def ca_dit_entries():
    """``[(dn, attrs)]`` of the CA DIT (``ca/database/ds/create.ldif``,
    the security domain and the IPA ACME containers), parents first.

    Repository counters carry Dogtag's initial values (design 8.10).
    """
    suffix = constants.IPACA_SUFFIX
    entries = [
        (suffix, {'objectClass': ['top', 'organization'], 'o': ['ipaca']}),
        _ou('people', suffix, aci=[ANONYMOUS_READ_ACI]),
        _ou('groups', suffix),
        _ou('requests', suffix),
        _cross_certs(suffix),
        _ou('ca', suffix),
        _repository('certificateRepository', constants.CA_DN, '011'),
        _repository('crlIssuingPoints', constants.CA_DN, '010'),
        _repository('ca', constants.REQUESTS_DN, '010',
                    publishingStatus=['-2']),
        _repository('replica', suffix, '010', nextRange=['1000']),
        _ou('ranges', suffix),
        _ou('replica', constants.RANGES_DN),
        _ou('certificateProfiles', constants.CA_DN),
        _ou('authorities', constants.CA_DN),
        (constants.SECURITY_DOMAIN_DN, {
            'objectClass': list(constants.OC_SECURITY_DOMAIN),
            'ou': ['Security Domain'],
            'name': [constants.SECURITY_DOMAIN_NAME]}),
    ]
    for kind in constants.SECURITY_DOMAIN_TYPES:
        entries.append((constants.security_domain_list_dn(kind), {
            'objectClass': list(constants.OC_SECURITY_GROUP),
            'cn': ['%sList' % kind]}))
    entries.append(_ou('sessions', constants.SECURITY_DOMAIN_DN))
    entries.append(_ou('acme', suffix))
    for dn in constants.ACME_CONTAINER_DNS:
        name = dn[0].value
        if dn == constants.ACME_CONFIG_DN:
            entries.append(_ou(name, constants.ACME_DN,
                               extra_classes=('extensibleObject',)))
        else:
            entries.append(_ou(name, constants.ACME_DN))
    return entries


def kra_dit_entries():
    """``[(dn, attrs)]`` of ``o=kra,o=ipaca``
    (``kra/database/ds/create.ldif``), parents first."""
    suffix = constants.KRA_SUFFIX
    requests = DN(('ou', 'requests'), suffix)
    ranges = DN(('ou', 'ranges'), suffix)
    return [
        (suffix, {'objectClass': ['top', 'organization'], 'o': ['kra']}),
        _ou('people', suffix, aci=[ANONYMOUS_READ_ACI]),
        _ou('groups', suffix),
        _ou('requests', suffix),
        _cross_certs(suffix),
        _ou('kra', suffix),
        _repository('keyRepository', constants.KRA_DN, '010'),
        _repository('kra', requests, '010'),
        _repository('replica', suffix, '010', nextRange=['1000']),
        _ou('ranges', suffix),
        _ou('replica', ranges),
    ]


def _add_dit(directory, entries):
    created = 0
    for dn, attrs in entries:
        try:
            added = _ensure_entry(directory, dn, attrs)
        except errors.StorageError as e:
            # an LDAP server refusing empty octet strings: keep the
            # structural part of cn=crossCerts (Dogtag never reads it)
            if dn[0].attr.lower() != 'cn' or dn[0].value != 'crossCerts':
                raise
            logger.debug("crossCerts with empty values refused (%s); "
                         "adding it without them", e)
            attrs = {k: v for k, v in attrs.items() if v != [b'']}
            added = _ensure_entry(directory, dn, attrs)
        created += int(added)
    return created


def create_dit(conn, config, with_kra=False):
    """Create the ``o=ipaca`` (and KRA) containers and repositories.

    First master only (or after the replication of ``o=ipaca`` was
    initialised): creating entries on a replica that has not received
    the replicated tree produces replication conflicts.

    :param config: :class:`~ipaserver.ca.config.CAConfig` (validates the
        caller passes the configuration of this server; no value is
        written from it)
    :returns: number of entries created
    """
    if config is None:
        raise errors.CAValueError("config is required")
    directory = _Directory(conn)
    created = _add_dit(directory, ca_dit_entries())
    if with_kra:
        created += _add_dit(directory, kra_dit_entries())
    logger.info("o=ipaca DIT: %d entries created", created)
    return created


def _schema_modlists(path):
    """Yield ``[(op, attr, [value])]`` of a Dogtag schema LDIF."""
    ops = {'add': ldap.MOD_ADD, 'replace': ldap.MOD_REPLACE}
    for items in _ldif_records(_read_data_file(path)):
        if not items or items[0][0].lower() != 'dn':
            raise errors.CAValueError("schema record without dn in %s"
                                      % path)
        if items[0][1].lower() != 'cn=schema':
            raise errors.CAValueError("unexpected schema dn %r in %s"
                                      % (items[0][1], path))
        body = items[1:]
        changetype = None
        if body and body[0][0].lower() == 'changetype':
            changetype = body[0][1].lower()
            body = body[1:]
        mods = []
        if changetype is None:
            for name, value in body:
                if name.lower() == 'objectclass':
                    continue
                mods.append((ldap.MOD_ADD, name, value))
        elif changetype == 'modify':
            op = attr = None
            for name, value in body + [('-', None)]:
                if name == '-':
                    op = attr = None
                elif op is None:
                    if name.lower() not in ops:
                        raise errors.CAValueError(
                            "unsupported schema operation %s in %s"
                            % (name, path))
                    op = ops[name.lower()]
                    attr = value
                elif name.lower() == attr.lower():
                    mods.append((op, attr, value))
                else:
                    raise errors.CAValueError("unexpected attribute %s in %s"
                                              % (name, path))
        else:
            raise errors.CAValueError("unsupported changetype %s in %s"
                                      % (changetype, path))
        if mods:
            yield mods


_SCHEMA_OID_RE = re.compile(r'^\(\s*([^\s()]+)')
_SCHEMA_NAME_RE = re.compile(
    r"\sNAME\s+(?:'([^']+)'|\(\s*((?:'[^']+'\s*)+)\))")


def _schema_element_ids(definition):
    """Lowercased ``(oid, {names})`` of an RFC 4512 schema definition."""
    text = definition.decode('utf-8', 'replace') \
        if isinstance(definition, bytes) else definition
    match = _SCHEMA_OID_RE.match(text.strip())
    oid = match.group(1).lower() if match else None
    names = set()
    match = _SCHEMA_NAME_RE.search(text)
    if match:
        if match.group(1):
            names.add(match.group(1).lower())
        else:
            names.update(n.lower() for n in
                         re.findall(r"'([^']+)'", match.group(2)))
    return oid, names


def _existing_schema(directory):
    """``{'attributetypes'|'objectclasses': (oids, names)}`` of
    ``cn=schema``."""
    entry = directory.get('cn=schema', ['attributeTypes', 'objectClasses'])
    if entry is None:
        raise errors.StorageError("cn=schema is not readable")
    known = {}
    for kind in ('attributetypes', 'objectclasses'):
        oids, names = set(), set()
        for value in entry.get(kind, ()):
            oid, element_names = _schema_element_ids(value)
            if oid:
                oids.add(oid)
            names.update(element_names)
        known[kind] = (oids, names)
    return known


def install_schema(conn, data_dir=None):
    """Load the shipped Dogtag schema LDIFs (byte-identical, R-D4).

    Every element is added on its own; elements the server already
    defines (same OID or NAME) are left alone, so a re-run (every
    ``ipa-server-upgrade``) adds nothing and leaves ``nsSchemaCSN`` and
    ``99user.ldif`` untouched: 389-ds accepts an ``add`` of an identical
    definition without TYPE_OR_VALUE_EXISTS and rewrites the schema each
    time (T4-F1). An element the server defines differently is not
    replaced (it may come from a newer Dogtag or IPA schema).

    :param data_dir: directory of the shipped files (default
        :data:`DOGTAG_DATA_DIR`)
    :returns: number of schema elements added
    """
    plans = [(name, list(_schema_modlists(_data_path(data_dir, name))))
             for name in DOGTAG_SCHEMA_FILES]
    directory = _Directory(conn)
    known = _existing_schema(directory)
    added = 0
    for name, modlists in plans:
        for mods in modlists:
            for op, attr, value in mods:
                kind = attr.lower()
                if op == ldap.MOD_ADD and kind in known:
                    oid, names = _schema_element_ids(value)
                    oids, existing_names = known[kind]
                    if oid in oids or names & existing_names:
                        logger.debug("Dogtag schema (%s): %s already "
                                     "defined", name, oid)
                        continue
                if directory.modify('cn=schema', [(op, attr, [value])],
                                    ignore=(ldap.TYPE_OR_VALUE_EXISTS,)):
                    added += 1
                    if kind in known:
                        oid, names = _schema_element_ids(value)
                        known[kind][0].add(oid)
                        known[kind][1].update(names)
    logger.info("Dogtag schema: %d elements added", added)
    return added


def create_indexes(conn, backend='ipaca', wait=True,
                   timeout=TASK_TIMEOUT):
    """Create the Dogtag indexes (:data:`DOGTAG_INDEXES`) on *backend* and
    run a reindex task for the new or changed ones.

    Existing index entries only get missing index types (never removed).

    :returns: the attributes that were created or changed
    """
    if not isinstance(backend, str) or not re.fullmatch(r'[\w-]{1,64}',
                                                        backend):
        raise errors.CAValueError("invalid backend name %r" % (backend,))
    directory = _Directory(conn)
    container = DN(('cn', 'index'), ('cn', backend),
                   ('cn', 'ldbm database'), ('cn', 'plugins'),
                   ('cn', 'config'))
    changed = []
    for attr, types in DOGTAG_INDEXES:
        dn = DN(('cn', attr), container)
        current = directory.get(dn, ['nsIndexType'])
        if current is None:
            directory.add(dn, {'objectClass': ['top', 'nsIndex'],
                               'cn': [attr], 'nsSystemIndex': ['false'],
                               'nsIndexType': list(types)})
            changed.append((attr, types))
            continue
        have = {v.decode('utf-8').lower()
                for v in current.get('nsindextype', ())}
        missing = [t for t in types if t not in have]
        if missing and directory.add_values(dn, 'nsIndexType', missing):
            changed.append((attr, types))
    if changed and wait:
        code = directory.run_task(
            DN(('cn', 'index'), ('cn', 'tasks'), ('cn', 'config')),
            'ipa_ca_index',
            {'nsInstance': [backend],
             'nsIndexAttribute': ['%s:%s' % (attr, ','.join(types))
                                  for attr, types in changed]},
            timeout=timeout)
        if code != 0:
            raise errors.StorageError("the reindex task failed (exit code "
                                      "%d)" % code)
    logger.info("Dogtag indexes: %d created or changed", len(changed))
    return [attr for attr, _types in changed]


def create_default_groups(conn, with_kra=False):
    """Create the default Dogtag groups (``create.ldif``) and IPA's ACME
    agent group (:data:`constants.CA_DEFAULT_GROUPS`)."""
    directory = _Directory(conn)
    created = 0
    plans = [(constants.GROUPS_DN, constants.CA_DEFAULT_GROUPS)]
    if with_kra:
        plans.append((constants.KRA_GROUPS_DN, constants.KRA_DEFAULT_GROUPS))
    for parent, groups in plans:
        for name, description in groups:
            created += int(_ensure_entry(
                directory, DN(('cn', name), parent),
                {'objectClass': list(constants.OC_GROUP), 'cn': [name],
                 'description': [description]}))
    return created


def create_agent(conn, uid, cert_der, groups,
                 user_type=constants.USER_TYPE_AGENT,
                 suffix=constants.IPACA_SUFFIX, full_name=None,
                 user_state=constants.USER_STATE_ENABLED):
    """Create an agent user mapped to *cert_der* and add it to *groups*.

    Idempotent: an existing user gets the certificate added (renewals
    are appended like Dogtag) and ``description`` pointing to it.
    ``userCertificate`` is written without ``;binary`` (design 8.8).

    :param cert_der: DER certificate or None (user without certificate)
    :param full_name: ``cn``/``sn`` (default *uid*)
    :param user_state: ``userstate`` value or None (``uid=ipakra`` has
        none)
    :returns: the user DN
    """
    from ipaserver.ca.storage.users import certificate_description
    if not isinstance(uid, str) or not re.fullmatch(r'[\w.@-]{1,128}', uid):
        raise errors.CAValueError("invalid uid %r" % (uid,))
    if user_type not in (constants.USER_TYPE_AGENT,
                         constants.USER_TYPE_ADMIN,
                         constants.USER_TYPE_SUBSYSTEM,
                         constants.USER_TYPE_UNDEFINED):
        raise errors.CAValueError("invalid user type %r" % (user_type,))
    if isinstance(groups, str):
        raise errors.CAValueError("groups must be a list of names")
    suffix = DN(suffix)
    if suffix not in (constants.IPACA_SUFFIX, constants.KRA_SUFFIX):
        raise errors.CAValueError("unsupported suffix %s" % suffix)
    name = full_name or uid
    directory = _Directory(conn)
    dn = DN(('uid', uid), ('ou', 'people'), suffix)
    attrs = {'objectClass': list(constants.OC_CMS_USER), 'uid': [uid],
             'cn': [name], 'sn': [name], 'usertype': [user_type]}
    if user_state is not None:
        attrs['userstate'] = [user_state]
    description = None
    if cert_der is not None:
        cert_der = bytes(cert_der)
        crypto_x509.load_der_x509_certificate(cert_der)
        description = certificate_description(cert_der)
        attrs['userCertificate'] = [cert_der]
        attrs['description'] = [description]
    if not directory.add(dn, attrs):
        current = directory.get(dn, ['userCertificate', 'description',
                                     'userCertificate;binary'])
        if current is None:
            raise errors.EntryNotFound("user %s vanished" % dn)
        if cert_der is not None:
            held = current.get('usercertificate', []) + \
                current.get('usercertificate;binary', [])
            if cert_der not in held:
                directory.modify(dn, [(ldap.MOD_ADD, 'userCertificate',
                                       [cert_der])],
                                 ignore=(ldap.TYPE_OR_VALUE_EXISTS,))
            if _text(current.get('description')) != [description]:
                directory.modify(dn, [(ldap.MOD_REPLACE, 'description',
                                       [description])])
    for group in groups:
        group_dn = DN(('cn', group), ('ou', 'groups'), suffix)
        try:
            directory.add_values(group_dn, 'uniqueMember', [str(dn)])
        except errors.EntryNotFound:
            raise errors.EntryNotFound("group %s does not exist" % group_dn)
    logger.info("agent %s ready (groups: %s)", dn, ', '.join(groups))
    return dn


def _acl_values(path):
    values = []
    for items in _ldif_records(_read_data_file(path)):
        for name, value in items:
            if name.lower() == 'resourceacls' and value not in values:
                values.append(value)
    return values


def add_acl_resources(conn, with_kra=False, data_dir=None):
    """Write ``cn=aclResources`` with the stock (shipped ``acl.ldif``) and
    IPA ACLs; ng never evaluates them (design 8.8).

    :returns: number of values added
    """
    directory = _Directory(conn)
    plans = [(constants.ACL_RESOURCES_DN,
              _acl_values(_data_path(data_dir, CA_ACL_FILE)) +
              [a for a in IPA_RESOURCE_ACLS])]
    if with_kra:
        plans.append((DN(('cn', 'aclResources'), constants.KRA_SUFFIX),
                      _acl_values(_data_path(data_dir, KRA_ACL_FILE))))
    added = 0
    for dn, values in plans:
        unique = []
        for value in values:
            if value not in unique:
                unique.append(value)
        if directory.add(dn, {'objectClass':
                              list(constants.OC_ACL_RESOURCES),
                              'cn': ['aclResources'],
                              'resourceACLS': unique}):
            added += len(unique)
            continue
        current = set(_text(directory.get(dn, ['resourceACLS']).get(
            'resourceacls', [])))
        missing = [v for v in unique if v not in current]
        added += directory.add_values(dn, 'resourceACLS', missing)
    return added


# ---------------------------------------------------------------------------
# Profiles, authorities, system certificates
# ---------------------------------------------------------------------------

def _render_template(text, substitutions):
    """``$NAME`` substitution without ``eval`` (values are single-line
    text, so they cannot inject profile properties)."""
    values = {}
    for name, value in substitutions.items():
        if not isinstance(name, str) or not re.fullmatch(r'[A-Z_]{1,64}',
                                                         name):
            raise errors.CAValueError("invalid template variable %r"
                                      % (name,))
        value = str(value)
        if any(c in value for c in '\r\n\x00'):
            raise errors.CAValueError("template value of %s contains a "
                                      "line break" % name)
        values[name] = value
    try:
        return string.Template(text).substitute(values)
    except (KeyError, ValueError) as e:
        raise errors.CAValueError("profile template substitution failed: "
                                  "%s" % e)


def import_profiles(runtime, profile_dir, substitutions, profile_ids=None,
                    overwrite=False):
    """Import ``<id>.cfg`` profile templates into LDAP.

    The text is stored in Dogtag format (sorted ``key=value`` lines
    without ``profileId``/``classId``; ``classId`` attribute from the
    file's ``classId=`` line or ``caEnrollImpl``) and enabled
    (``enable=true``, ``enableBy`` kept or ``admin``). Every profile is
    validated by the profile engine with the Dogtag 11.9 rules before it
    is written (fail closed).

    :param substitutions: ``{NAME: value}`` for IPA templates
        (``$DOMAIN``...; :data:`constants.PROFILE_TEMPLATE_VARIABLES`) or
        None for profiles without template variables
    :param profile_ids: ids to import (default: every ``*.cfg``)
    :param overwrite: replace existing profiles (default: keep them)
    :returns: the ids written
    """
    from ipaserver.ca.profile import parser
    if not os.path.isdir(profile_dir):
        raise errors.CAValueError("profile directory %s does not exist"
                                  % profile_dir)
    if profile_ids is None:
        profile_ids = sorted(
            m.group(1) for m in (_PROFILE_FILE_RE.match(n)
                                 for n in os.listdir(profile_dir)) if m)
    profile_ids = list(profile_ids)
    if len(profile_ids) > MAX_PROFILES:
        raise errors.CAValueError("too many profiles")
    repository = runtime.repositories.profiles
    engine = runtime.profiles
    written = []
    for profile_id in profile_ids:
        try:
            parser.validate_profile_id(profile_id)
        except errors.PKIException:
            raise errors.CAValueError("invalid profile id %r"
                                      % (profile_id,))
        path = os.path.join(profile_dir, profile_id + '.cfg')
        text = _read_data_file(path, MAX_PROFILE_FILE)
        if substitutions is not None:
            text = _render_template(text, substitutions)
        properties = parser.properties_dict(parser.parse_properties(text))
        file_id = properties.get('profileId')
        if file_id is not None and file_id != profile_id:
            raise errors.CAValueError("%s declares profileId %s"
                                      % (path, file_id))
        class_id = properties.get('classId') or \
            constants.PROFILE_DEFAULT_CLASS_ID
        properties = parser.strip_virtual_keys(properties)
        properties['enable'] = 'true'
        if not properties.get('enableBy'):
            properties['enableBy'] = 'admin'
        try:
            engine.validate_profile(profile_id, class_id, properties,
                                    dogtag_compatible=True)
        except errors.PKIException as e:
            raise errors.CAValueError("profile %s is invalid: %s"
                                      % (profile_id, e.message))
        data = parser.serialize_properties(properties)
        if repository.exists(profile_id):
            if not overwrite:
                logger.debug("profile %s exists, kept", profile_id)
                continue
            repository.update(profile_id, data, class_id=class_id)
        else:
            try:
                repository.add(profile_id, class_id, data)
            except errors.EntryExists:
                if not overwrite:
                    continue
                repository.update(profile_id, data, class_id=class_id)
        engine.invalidate(profile_id)
        written.append(profile_id)
    logger.info("profiles imported: %s", ', '.join(written) or 'none')
    return written


def create_host_authority(runtime):
    """Create the host authority entry (``AuthorityMonitor
    .addHostAuthorityEntry``); returns the AuthorityRecord."""
    return runtime.authorities.ensure_host_authority_entry()


def record_ca_certificate(runtime, cert_der, issued_by='system'):
    """Store the certificate record of the CA signing certificate.

    pkispawn imports the CA certificate (self-signed or externally signed)
    into ``ou=certificateRepository`` with the profile ``caCACert``; the
    native CA creates it before ``o=ipaca`` exists, so the first master
    records it here, after :func:`create_dit`. ``cert-show`` of the CA
    certificate, OCSP for it and healthcheck ``IPACertRevocation`` need
    the record. Idempotent (replicas receive it by replication).

    :returns: True when the record was added
    """
    serial = crypto_x509.load_der_x509_certificate(cert_der).serial_number
    certs = runtime.repositories.certs
    if certs.exists(serial):
        return False
    try:
        certs.add(cert_der, issued_by, None,
                  constants.PROFILE_CA_CERT)
    except errors.EntryExists:
        return False
    logger.info("recorded the CA certificate 0x%x", serial)
    return True


def _system_subject(cn, subject_base):
    return _subject_der(str(DN(('CN', cn), DN(subject_base))))


def _issue_for_key(runtime, token, nickname, profile_id, subject):
    key = token.get_private_key(nickname)
    algorithm = algorithms.default_signing_algorithm(key.public_key)
    csr_der = csr_mod.build_csr(subject, _spki(key.public_key),
                                token.signer(nickname, algorithm))
    record = runtime.ca.issue_direct(profile_id, csr_der)
    return record.certificate


def _system_key_parameters(key_type, key_size, curve):
    """Resolve the key parameters of :func:`issue_system_certificates`.

    :returns: ``(wanted type, {key type: (key_type, key_size,
        curve_oid)})``: always RSA with *key_size* and, for an EC
        *key_type*, EC with *curve* (default P-256)
    :raises CAValueError: for an unsupported type, size or curve
    """
    from ipaserver.ca.token import token as token_mod
    wanted = _key_type_name(key_type)
    if wanted not in (token_mod.KEY_RSA, token_mod.KEY_EC):
        raise errors.CAValueError("system keys are RSA or EC keys, not %s"
                                  % wanted)
    parameters = {token_mod.KEY_RSA: token_mod.resolve_key_parameters(
        token_mod.KEY_RSA, key_size)}
    if wanted == token_mod.KEY_EC:
        parameters[wanted] = token_mod.resolve_key_parameters(
            wanted, None, curve)
    return wanted, parameters


def _describe_key(parameters):
    key_type, key_size, curve_oid = parameters
    if curve_oid is None:
        return '%s-%d' % (key_type, key_size)
    return '%s %s' % (key_type, algorithms.CURVE_NAMES[curve_oid][-1])


def _probe_spki(parameters):
    """SubjectPublicKeyInfo with the type, size and curve of
    *parameters* for :func:`_check_profile_key`.

    No key is generated: the RSA modulus is a placeholder of the right
    size and the EC point is the generator of the curve.
    """
    key_type, key_size, curve_oid = parameters
    if key_type == algorithms.KEY_RSA:
        public_key = rsa.RSAPublicNumbers(
            65537, (1 << (key_size - 1)) | 1).public_key()
    else:
        public_key = ec.derive_private_key(
            1, algorithms.cryptography_curve(curve_oid)).public_key()
    return _spki(public_key)


def _check_profile_key(runtime, profile_id, nickname, spki, what):
    """Raise unless *profile_id* is enabled and every key constraint
    (``keyConstraintImpl``) of its first policy set, the one of
    :meth:`~ipaserver.ca.engine.CertificateAuthority.issue_direct`,
    accepts *spki*.

    :raises CAValueError: the profile does not accept the key
    :raises CAError: the profile is not enabled
    :raises ProfileNotFoundException: the profile is not installed
    """
    from ipaserver.ca.profile.constraints import KeyConstraint
    definition = runtime.profiles.load(profile_id)
    if not definition.enabled:
        raise errors.CAError("profile %s is not enabled" % profile_id)
    compiled = runtime.profiles.compile(definition)
    probe = _KeyProbe(spki)
    policy_set = definition.policy_set_for(0)
    for policy in compiled.policy_sets[policy_set.set_id]:
        if not isinstance(policy.constraint, KeyConstraint):
            continue
        try:
            policy.constraint.validate(probe)
        except errors.PolicyRejected as e:
            raise errors.CAValueError(
                "profile %s does not accept the %s key of %r: %s"
                % (profile_id, what, nickname, e)) from None


class _KeyProbe:
    """Enrollment context of :func:`_check_profile_key`: the key
    constraint reads ``ctx.certinfo.public_key_info`` only."""

    __slots__ = ('certinfo',)

    def __init__(self, spki):
        self.certinfo = CertInfo(public_key_info=spki)


def _plan_system_keys(runtime, token, specs, wanted, parameters):
    """Check every missing system certificate before a key is generated.

    :returns: ``(present, plan)``: ``{nickname: DER}`` of the present
        certificates and ``[(nickname, profile, cn, parameters)]`` of the
        missing ones (*parameters* None: the existing key is reused)
    :raises CAValueError: an existing key of another type, or a key its
        profile does not accept
    """
    present = {}
    plan = []
    for nickname, profile_id, cn in specs:
        if _token_has(token, nickname):
            present[nickname] = token.get_certificate(nickname)
            continue
        key_type = algorithms.KEY_RSA \
            if nickname in RSA_SYSTEM_NICKNAMES else wanted
        planned = parameters[key_type]
        if token.has_private_key(nickname):
            key = token.get_private_key(nickname)
            if key.key_type != key_type:
                raise errors.CAValueError(
                    "token key %r exists without certificate with type "
                    "%s, not %s; delete it and run the installation "
                    "again" % (nickname, key.key_type, key_type))
            _check_profile_key(runtime, profile_id, nickname,
                               _spki(key.public_key), 'existing %s-%s'
                               % (key.key_type, key.key_size))
            plan.append((nickname, profile_id, cn, None))
            continue
        _check_profile_key(runtime, profile_id, nickname,
                           _probe_spki(planned), _describe_key(planned))
        plan.append((nickname, profile_id, cn, planned))
    return present, plan


def _discard_system_key(token, nickname):
    """Delete the key generated for *nickname* (its certificate could not
    be issued or imported); a failure is logged, never raised."""
    try:
        token.delete_private_key(nickname)
    except Exception as e:
        logger.error("cannot delete the key %r after the failed "
                     "issuance: %s", nickname, e)
    else:
        logger.info("deleted the key %r after the failed issuance",
                    nickname)


def issue_system_certificates(runtime, subject_base, key_type='rsa',
                              key_size=2048, kra=False, curve=None):
    """Issue the OCSP signing, subsystem and CA audit (and with *kra* the
    KRA transport, storage and audit) certificates.

    Keys are generated on the token (extractability rule of
    :func:`generate_ca_key`), certificates are issued through the engine
    with the system token (``caOCSPCert``, ``caSubsystemCert``,
    ``caSignedLogCert``, ``caTransportCert``, ``caStorageCert``,
    ``caAuditSigningCert``), imported under the Dogtag nicknames and get
    pkispawn's NSS trust flags. No ``Server-Cert cert-pki-ca``
    (D-CA-10).

    The subsystem, KRA transport and KRA storage keys are always RSA
    with *key_size* (:data:`RSA_SYSTEM_NICKNAMES`); the OCSP and audit
    signing keys follow *key_type* (EC: *curve*, default P-256). Before
    the first key is generated every missing certificate is checked: its
    profile must be enabled and its key constraints must accept the
    planned key.

    Idempotent: present certificates are kept, a key without certificate
    (interrupted run) is reused when it has the planned type and its
    profile accepts it. A key generated here is deleted again when its
    certificate cannot be issued or imported.

    :returns: ``{nickname: DER}``
    :raises CAValueError: unsupported key parameters, an existing key of
        another type, or a key a profile does not accept (no key has been
        generated)
    """
    from ipaserver.ca.token import default_extractable
    token = runtime.token
    wanted, parameters = _system_key_parameters(key_type, key_size, curve)
    specs = list(CA_SYSTEM_CERTS)
    if kra:
        specs += list(KRA_SYSTEM_CERTS)
    result, plan = _plan_system_keys(runtime, token, specs, wanted,
                                     parameters)
    for nickname, profile_id, cn, planned in plan:
        if planned is not None:
            planned_type, planned_size, planned_curve = planned
            if planned_type == algorithms.KEY_RSA:
                token.generate_key_pair(
                    nickname, planned_type, key_size=planned_size,
                    extractable=default_extractable(token))
            else:
                token.generate_key_pair(
                    nickname, planned_type, curve=planned_curve,
                    extractable=default_extractable(token))
        try:
            cert_der = _issue_for_key(runtime, token, nickname, profile_id,
                                      _system_subject(cn, subject_base))
            token.import_certificate(nickname, cert_der)
        except BaseException:
            if planned is not None:
                _discard_system_key(token, nickname)
            raise
        set_system_trust(token, nickname)
        result[nickname] = cert_der
        logger.info("issued %r through %s", nickname, profile_id)
    bump_token_generation(runtime.config)
    return result


def _matching_files(cert_path, key_path):
    """DER of the certificate in *cert_path* when the key in *key_path*
    belongs to it, else None."""
    try:
        with open(cert_path, 'rb') as f:
            cert = crypto_x509.load_pem_x509_certificate(f.read())
        with open(key_path, 'rb') as f:
            key = serialization.load_pem_private_key(f.read(), None)
    except (OSError, ValueError, TypeError):
        return None
    if _spki(cert.public_key()) != _spki(key.public_key()):
        return None
    return cert.public_bytes(serialization.Encoding.DER)


def issue_ra_agent_certificate(runtime, subject_base, cert_path=None,
                               key_path=None, key_size=2048,
                               group=ipa_constants.IPAAPI_GROUP,
                               now=None):
    """Issue the IPA RA agent certificate (``caSubsystemCert``,
    ``CN=IPA RA,<subject base>``) with a new file key.

    The RA key is a client credential of the framework (``ipaapi``), not
    a CA key: like IPA it lives in ``[paths] ra_agent_key`` (PKCS#8 PEM)
    with the certificate in ``[paths] ra_agent_cert``, both ``0440
    root:ipaapi``. Idempotent: matching, currently valid files are
    reused.

    :returns: DER certificate
    """
    config = runtime.config
    cert_path = cert_path or config.paths.ra_agent_cert
    key_path = key_path or config.paths.ra_agent_key
    if isinstance(key_size, bool) or not isinstance(key_size, int) or \
            not 2048 <= key_size <= 8192:
        raise errors.CAValueError("key_size must be 2048..8192")
    existing = _matching_files(cert_path, key_path)
    if existing is not None:
        not_before, not_after = codec.cert_validity(
            crypto_x509.load_der_x509_certificate(existing))
        if not_before <= _now(now) < not_after:
            logger.info("reusing the RA agent certificate in %s", cert_path)
            return existing
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    subject = names.to_cryptography_name(
        _system_subject(constants.RA_AGENT_CN, subject_base))
    csr = crypto_x509.CertificateSigningRequestBuilder().subject_name(
        subject).sign(key, hashes.SHA256())
    record = runtime.ca.issue_direct(
        ipa_constants.RA_AGENT_PROFILE,
        csr.public_bytes(serialization.Encoding.DER))
    cert_der = record.certificate
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    del key
    cert_pem = crypto_x509.load_der_x509_certificate(cert_der).public_bytes(
        serialization.Encoding.PEM)
    group_name = getattr(group, 'name', group)
    _write_file(key_path, key_pem, 0o440, user=False, group=group_name)
    _write_file(cert_path, cert_pem, 0o440, user=False, group=group_name)
    logger.info("issued the RA agent certificate 0x%x",
                record.serial)
    return cert_der


def register_security_domain(runtime, fqdn, subsystem='CA',
                             domain_manager=False, clone=None):
    """Register this server in the Dogtag security domain.

    ``SubsystemName <TYPE> <fqdn> 443`` (D-CA-34), every port 443 (80
    unsecure). *clone* defaults to True when another host of the same
    subsystem type is already registered.
    """
    from ipaserver.ca.storage.securitydomain import SecurityDomainHost
    kind = str(subsystem).upper()
    if kind not in constants.SECURITY_DOMAIN_TYPES:
        raise errors.CAValueError("unknown subsystem type %r"
                                  % (subsystem,))
    repository = runtime.repositories.security_domain
    try:
        repository.get_domain()
    except errors.EntryNotFound:
        raise errors.CAError("the security domain does not exist "
                             "(create_dit first)")
    if clone is None:
        others = [h for h in repository.list_hosts(kind)
                  if h.host.lower() != fqdn.lower()]
        clone = bool(others)
    host = SecurityDomainHost(
        kind, fqdn, secure_port=constants.HTTPS_PORT,
        unsecure_port=constants.HTTP_PORT,
        agent_port=constants.HTTPS_PORT, admin_port=constants.HTTPS_PORT,
        ee_client_auth_port=constants.HTTPS_PORT,
        domain_manager=bool(domain_manager), clone=bool(clone),
        subsystem_name='%s %s %d' % (kind, fqdn, constants.HTTPS_PORT))
    repository.add_host(host)
    logger.info("registered %s in the security domain (%s)", fqdn, kind)
    return host


def setup_acme(conn, fqdn):
    """ACME DIT (``ou=acme``), the ACME agent group and the issuer user
    ``uid=acme-<fqdn>`` (no password; the ng ACME service authenticates
    internally, design 17.4). ``acmeEnabled`` is not written (absent
    means disabled; ``ipa-acme-manage enable`` sets it).

    :returns: the issuer user DN
    """
    directory = _Directory(conn)
    _add_dit(directory, [e for e in ca_dit_entries()
                         if e[0] == constants.ACME_DN or
                         e[0] in constants.ACME_CONTAINER_DNS])
    _ensure_entry(directory,
                  DN(('cn', constants.GROUP_ACME_ADMINS),
                     constants.GROUPS_DN),
                  {'objectClass': list(constants.OC_GROUP),
                   'cn': [constants.GROUP_ACME_ADMINS],
                   'description': [ACME_GROUP_DESCRIPTION]})
    uid = constants.acme_user_uid(fqdn)
    return create_agent(conn, uid, None, [constants.GROUP_ACME_ADMINS])


# ---------------------------------------------------------------------------
# Main suffix and cn=config
# ---------------------------------------------------------------------------

def configure_ldapi_autobind(conn, uid, gid, principal_dn,
                             service_name=constants.IPA_CA_SERVICE_NAME,
                             reload=True, timeout=TASK_TIMEOUT):
    """Map the ipaca uid/gid to ``ipa-ca/<fqdn>`` (LDAPI DN rewriter,
    ``doc/designs/ldapi-autobind-services.md``).

    Writes ``cn=<service>,cn=auto_bind,cn=config``
    (``nsLDAPIFixedAuthMap``), gives the principal entry the paged search
    limit of ``uid=pkidbuser`` (``nsPagedSizeLimit: -1``) when it exists,
    and reloads the LDAPI mappings.

    :returns: the mapping DN
    """
    for what, value in (('uid', uid), ('gid', gid)):
        if isinstance(value, bool) or not isinstance(value, int) or \
                not 0 < value < 2 ** 31:
            raise errors.CAValueError("invalid %s %r (root is refused)"
                                      % (what, value))
    principal_dn = DN(principal_dn)
    if not re.fullmatch(r'[\w-]{1,64}', service_name or ''):
        raise errors.CAValueError("invalid service name")
    directory = _Directory(conn)
    container = DN(('cn', 'auto_bind'), ('cn', 'config'))
    _ensure_entry(directory, container,
                  {'objectClass': ['top', 'nsContainer'],
                   'cn': ['auto_bind']})
    dn = DN(('cn', service_name), container)
    desired = {'uidNumber': str(uid), 'gidNumber': str(gid),
               'nsslapd-authenticateAsDN': str(principal_dn)}
    changed = False
    if directory.add(dn, dict({'objectClass': ['top',
                                               'nsLDAPIFixedAuthMap'],
                               'cn': [service_name]},
                              **{k: [v] for k, v in desired.items()})):
        changed = True
    else:
        current = directory.get(dn, list(desired))
        mods = []
        for name, value in desired.items():
            have = _text(current.get(name.lower()))
            if name == 'nsslapd-authenticateAsDN':
                same = len(have) == 1 and DN(have[0]) == principal_dn
            else:
                same = have == [value]
            if not same:
                mods.append((ldap.MOD_REPLACE, name, [value]))
        if mods:
            directory.modify(dn, mods)
            changed = True
    principal = directory.get(principal_dn, ['nsPagedSizeLimit'])
    if principal is None:
        logger.warning("principal entry %s does not exist yet; LDAPI "
                       "binds of uid %d fail until it is created",
                       principal_dn, uid)
    elif _text(principal.get('nspagedsizelimit')) != ['-1']:
        directory.modify(principal_dn, [(ldap.MOD_REPLACE,
                                         'nsPagedSizeLimit', ['-1'])])
    if changed and reload:
        code = directory.run_task(
            DN(('cn', 'reload ldapi mappings'), ('cn', 'tasks'),
               ('cn', 'config')), 'reload', {}, timeout=timeout)
        if code != 0:
            raise errors.StorageError("reloading the LDAPI mappings failed "
                                      "(exit code %d)" % code)
    return dn


def _check_realm(realm):
    if not isinstance(realm, str) or not _REALM_RE.fullmatch(realm):
        raise errors.CAValueError("invalid realm %r" % (realm,))


def _check_fqdn(fqdn):
    if not isinstance(fqdn, str) or not _FQDN_RE.fullmatch(fqdn):
        raise errors.CAValueError("invalid host name %r" % (fqdn,))


def _principal_userdn(basedn, realm):
    return 'ldap:///krbprincipalname=%s/*@%s,%s' % (
        constants.IPA_CA_SERVICE_NAME, realm,
        DN(constants.SERVICES_CONTAINER, basedn))


def _bind_rule(basedn, realm):
    """Bind rule of the service ACIs: an ``ipa-ca/*`` service principal
    that is a member of :data:`CA_SERVERS_GROUP`.

    The group limits the rights to the CA servers. The ``ipa-ca/*``
    wildcard alone would match a principal of that name on any host, and
    a Service Administrator can create one. The wildcard stays as a second
    condition, so another kind of entry added to the group gets nothing.
    """
    return 'groupdn = "ldap:///%s" and userdn = "%s"' % (
        DN(CA_SERVERS_GROUP, basedn), _principal_userdn(basedn, realm))


def service_acis(basedn, realm):
    """Return ``[(dn, aci)]``: exactly the ACI table of design 8.14.

    ``objectClass`` is readable on every read target because the
    repositories search with ``(objectClass=...)`` filters (389-ds needs
    the search right on filter attributes).
    """
    basedn = DN(basedn)
    _check_realm(realm)
    who = _bind_rule(basedn, realm)
    custodia_target = 'ldap:///cn=*,%s' % DN(constants.CUSTODIA_CONTAINER,
                                             basedn)
    return [
        (constants.IPACA_SUFFIX,
         '(targetattr = "*")(version 3.0; acl "ipa-ca service access"; '
         'allow (all) %s;)' % who),
        (DN(constants.MASTERS_CONTAINER, basedn),
         '(targetfilter = "(|(cn=CA)(cn=KRA))")'
         '(targetattr = "cn || objectClass || ipaConfigString")'
         '(version 3.0; acl "ipa-ca service can read CA and KRA roles"; '
         'allow (read, search, compare) %s;)' % who),
        (DN(constants.CAS_CONTAINER, basedn),
         '(targetattr = "cn || objectClass || ipaCaId || ipaCaSubjectDN || '
         'ipaCaIssuerDN || ipaCaRandomSerialNumberVersion || '
         'ipaCaHSMConfiguration || description")'
         '(version 3.0; acl "ipa-ca service can read IPA CAs"; '
         'allow (read, search, compare) %s;)' % who),
        (DN(constants.IPA_CONFIG_DN, basedn),
         '(targetattr = "objectClass || ipaCertificateSubjectBase")'
         '(version 3.0; acl "ipa-ca service can read the certificate '
         'subject base"; allow (read, search, compare) %s;)' % who),
        (DN(constants.CA_RENEWAL_CONTAINER, basedn),
         '(targetattr = "cn || objectClass || userCertificate || '
         'cACertificate")(version 3.0; acl "ipa-ca service can read '
         'renewed certificates"; allow (read, search, compare) %s;)'
         % who),
        (DN(constants.CUSTODIA_CONTAINER, basedn),
         '(target = "%s")(targetattr = "ipaPublicKey || ipaKeyUsage || '
         'memberPrincipal")(version 3.0; acl "ipa-ca service principals '
         'can search Custodia keys"; allow (read, search, compare) %s;)'
         % (custodia_target, who)),
    ]


def _acl_name(aci):
    match = _ACL_NAME_RE.search(aci)
    return match.group(1) if match else None


def _ca_servers_group(directory, basedn):
    """Create :data:`CA_SERVERS_GROUP` (empty) when missing; returns its
    DN.

    :raises StorageError: when the entry exists but is not such a group
        (for example a system account entry created in its place)
    """
    dn = DN(CA_SERVERS_GROUP, basedn)
    if _ensure_entry(directory, dn, {
            'objectClass': list(CA_SERVERS_GROUP_CLASSES),
            'cn': [CA_SERVERS_GROUP[0].value]}):
        return dn
    current = directory.get(dn, ['objectClass', 'userPassword'])
    if current is None:
        raise errors.EntryNotFound("%s vanished" % dn)
    classes = {c.lower() for c in _text(current.get('objectclass'))}
    if 'groupofnames' not in classes or \
            'simplesecurityobject' in classes or 'userpassword' in current:
        raise errors.StorageError(
            "%s is not the group of the CA servers (objectClass %s); "
            "remove it and run the installation again"
            % (dn, ', '.join(sorted(classes))))
    return dn


def install_service_acis(conn, basedn, realm):
    """Install exactly the ACI table of design 8.14.

    The ACIs give ``ipa-ca/*`` principals that are members of
    :data:`CA_SERVERS_GROUP` (:func:`add_ca_server_principal`) ``all``
    in ``o=ipaca``, the right of ``uid=pkidbuser``, and attribute-limited
    read/search/compare on the listed main-suffix entries. Nothing outside
    ``o=ipaca`` is writable. The group is created, empty, before the ACIs.
    An ACI with the same name and another value on the same target is
    removed first. Earlier ng builds installed such an ACI for every
    ``ipa-ca/*`` principal, without the group.

    :returns: number of ACIs added (present ones are kept)
    """
    basedn = DN(basedn)
    acis = service_acis(basedn, realm)
    directory = _Directory(conn)
    _ca_servers_group(directory, basedn)
    added = 0
    for dn, aci in acis:
        current = directory.get(dn, ['aci'])
        if current is None:
            raise errors.EntryNotFound("ACI target %s does not exist" % dn)
        name = _acl_name(aci)
        present = False
        for raw in current.get('aci', ()):
            value = raw.decode('utf-8', 'replace')
            if value == aci:
                present = True
            elif _acl_name(value) == name:
                directory.modify(dn, [(ldap.MOD_DELETE, 'aci', [raw])],
                                 ignore=(ldap.NO_SUCH_ATTRIBUTE,))
                logger.info("removed the earlier ACI %r of %s", name, dn)
        if not present:
            added += directory.add_values(dn, 'aci', [aci])
    return added


def _ca_server_principal_dn(basedn, realm, fqdn):
    _check_realm(realm)
    _check_fqdn(fqdn)
    return constants.service_principal_dn(fqdn.lower(), realm, DN(basedn))


def add_ca_server_principal(conn, basedn, realm, fqdn):
    """Make ``ipa-ca/<fqdn>@<realm>`` a member of :data:`CA_SERVERS_GROUP`,
    which gives it the rights of :func:`service_acis`.

    Only for an IPA server (``cn=<fqdn>,cn=masters`` must exist) whose
    principal entry exists. The group is created when missing. Run it on
    every server that hosts the CA, on a replica before
    :func:`install_replica_keys`. Privileged connection only.

    :returns: True when the membership was added, False when it existed
    :raises EntryNotFound: no master entry or no principal entry
    """
    basedn = DN(basedn)
    principal_dn = _ca_server_principal_dn(basedn, realm, fqdn)
    directory = _Directory(conn)
    master_dn = DN(('cn', fqdn.lower()), constants.MASTERS_CONTAINER, basedn)
    if not directory.exists(master_dn):
        raise errors.EntryNotFound("%s is not an IPA server (no %s)"
                                   % (fqdn, master_dn))
    if not directory.exists(principal_dn):
        raise errors.EntryNotFound("principal entry %s does not exist"
                                   % principal_dn)
    group_dn = _ca_servers_group(directory, basedn)
    added = directory.modify(
        group_dn, [(ldap.MOD_ADD, 'member', [principal_dn])],
        ignore=(ldap.TYPE_OR_VALUE_EXISTS,))
    if added:
        logger.info("added %s to %s", principal_dn, group_dn)
    return added


def remove_ca_server_principal(conn, basedn, realm, fqdn):
    """Remove ``ipa-ca/<fqdn>@<realm>`` from :data:`CA_SERVERS_GROUP`
    (``server-del``; the referential integrity plugin also drops the
    value when the principal entry is deleted).

    :returns: True when a membership was removed
    """
    basedn = DN(basedn)
    principal_dn = _ca_server_principal_dn(basedn, realm, fqdn)
    directory = _Directory(conn)
    group_dn = DN(CA_SERVERS_GROUP, basedn)
    try:
        removed = directory.modify(
            group_dn, [(ldap.MOD_DELETE, 'member', [principal_dn])],
            ignore=(ldap.NO_SUCH_ATTRIBUTE,))
    except errors.EntryNotFound:
        return False
    if removed:
        logger.info("removed %s from %s", principal_dn, group_dn)
    return removed


def mark_ng_server(conn, basedn, fqdn, services=(constants.SERVICE_CA,)):
    """Add ``ipaConfigString: ngCA`` to ``cn=<service>,cn=<fqdn>,cn=masters``.

    Privileged connection only (installer, in-place conversion).

    :raises EntryNotFound: when a role entry does not exist
    """
    directory = _Directory(conn)
    for service in services:
        if service not in (constants.SERVICE_CA, constants.SERVICE_KRA):
            raise errors.CAValueError("service must be CA or KRA")
        dn = constants.master_service_dn(fqdn, service, DN(basedn))
        current = directory.get(dn, ['ipaConfigString'])
        if current is None:
            raise errors.EntryNotFound("role entry %s does not exist" % dn)
        values = [v.lower() for v in _text(current.get('ipaconfigstring'))]
        if constants.CONFIG_NG_CA.lower() not in values:
            directory.add_values(dn, 'ipaConfigString',
                                 [constants.CONFIG_NG_CA])


def update_people_certificates(conn, old_der, new_der):
    """Give every ``cmsuser`` holding the certificate the renewed
    *new_der*.

    Searches ``ou=people`` of ``o=ipaca`` and ``o=kra,o=ipaca`` for a
    ``description`` that ends in ``;<issuer>;<subject>`` of the old or the
    new certificate, like the framework's ``cainstance.update_people_entry``
    (``exact=False``, no trailing wildcard): the serial in ``description``
    is not compared, so an entry whose certificate went out of sync (an RA
    certificate renewed without updating LDAP, which breaks the
    framework's agent login) is repaired as well (T8-F3). The new
    certificate is appended (renewals are kept, Dogtag reads every value)
    and ``description`` points to it.

    :returns: the updated user DNs
    """
    from ipaserver.ca import codec
    from ipaserver.ca.storage import filters
    from ipaserver.ca.storage.users import certificate_description
    new_description = certificate_description(new_der)
    suffixes = []
    for der in (new_der, old_der):
        issuer_der, subject_der = codec.cert_name_ders(der)
        suffix = ';%s;%s' % (codec.dn_string(issuer_der),
                             codec.dn_string(subject_der))
        if suffix not in suffixes:
            suffixes.append(suffix)
    ldap_filter = filters.f_or(*[filters.f_substr('description', final=x)
                                 for x in suffixes])
    directory = _Directory(conn)
    updated = []
    for people in (constants.PEOPLE_DN, constants.KRA_PEOPLE_DN):
        for dn, attrs in list(directory.search(
                people, ldap.SCOPE_ONELEVEL, ldap_filter, ['description'],
                size_limit=100)):
            # the version and serial fields must not swallow part of the
            # DNs (caseIgnoreMatch, like the filter)
            wanted = {x.lower() for x in suffixes}
            fields = [v.decode('utf-8', 'replace').split(';', 2)
                      for v in attrs.get('description', ())]
            if not any(len(f) == 3 and ';' + f[2].lower() in wanted
                       for f in fields):
                continue
            directory.modify(dn, [(ldap.MOD_ADD, 'userCertificate',
                                   [bytes(new_der)])],
                             ignore=(ldap.TYPE_OR_VALUE_EXISTS,))
            directory.modify(dn, [(ldap.MOD_REPLACE, 'description',
                                   [new_description])])
            updated.append(DN(dn))
    return updated


def people_containers(conn):
    """The existing ``ou=people`` containers of ``o=ipaca`` and
    ``o=kra,o=ipaca`` (the latter only with a KRA)."""
    directory = _Directory(conn)
    return [dn for dn in (constants.PEOPLE_DN, constants.KRA_PEOPLE_DN)
            if directory.exists(dn)]


def store_renewal_certificate(conn, basedn, nickname, cert_der):
    """Write ``cn=<nickname>,cn=ca_renewal,cn=ipa,cn=etc,<basedn>``
    exactly like the framework's ``cainstance.update_ca_renewal_entry``
    (objectClass ``top, pkiuser, nsContainer``, ``userCertificate``);
    privileged connection only."""
    if not isinstance(nickname, str) or not re.fullmatch(
            r'[^\x00-\x1f,+=<>#;"\\]{1,256}', nickname):
        raise errors.CAValueError("invalid nickname %r" % (nickname,))
    directory = _Directory(conn)
    dn = DN(('cn', nickname), constants.CA_RENEWAL_CONTAINER, DN(basedn))
    cert_der = bytes(cert_der)
    if not directory.add(dn, {'objectClass': ['top', 'pkiuser',
                                              'nsContainer'],
                              'cn': [nickname],
                              'userCertificate': [cert_der]}):
        current = directory.get(dn, ['userCertificate;binary'])
        mods = [(ldap.MOD_REPLACE, 'userCertificate', [cert_der])]
        if current and current.get('usercertificate;binary'):
            mods.append((ldap.MOD_DELETE, 'userCertificate;binary', None))
        directory.modify(dn, mods)
    return dn


# ---------------------------------------------------------------------------
# Time zone detection (R-T1)
# ---------------------------------------------------------------------------

def _host_zone_name():
    """IANA name of the host zone (``TZ``, ``/etc/localtime``) or None."""
    candidates = []
    tz = os.environ.get('TZ', '').lstrip(':')
    if tz:
        candidates.append(tz)
    try:
        target = os.readlink(_LOCALTIME)
    except OSError:
        target = None
    if target:
        marker = 'zoneinfo/'
        index = target.find(marker)
        if index >= 0:
            candidates.append(target[index + len(marker):])
    for name in candidates:
        try:
            zoneinfo.ZoneInfo(name)
        except (zoneinfo.ZoneInfoNotFoundError, ValueError):
            continue
        return name
    return None


def _stored_wall(value):
    text = value.decode('ascii', 'replace').strip()
    if not re.fullmatch(r'[0-9]{14}Z', text):
        return None
    try:
        return datetime.datetime.strptime(text[:14], '%Y%m%d%H%M%S')
    except ValueError:
        return None


def _zone_matches(zone, samples):
    for wall, instant in samples:
        if instant.astimezone(zone).replace(tzinfo=None) != wall:
            return False
    return True


def detect_dogtag_timezone(conn, sample=50, host_zone=None):
    """Return the IANA zone that matches the stored DateMapper values.

    Compares stored ``notBefore`` wall times with the DER validity of the
    newest *sample* certificate records (design 4.4, R-T1); the host zone
    is preferred when it matches, then ``UTC``, then the first matching
    zone in alphabetical order.

    :param host_zone: IANA name of this host's zone (default: ``TZ`` or
        ``/etc/localtime``)
    :returns: zone name, or None when the repository holds no records
    :raises ConfigError: when the stored dates use several offsets that no
        single zone explains
    """
    if isinstance(sample, bool) or not isinstance(sample, int) or \
            not 1 <= sample <= 10000:
        raise errors.CAValueError("sample must be 1..10000")
    directory = _Directory(conn)
    stamps = []
    for dn, attrs in directory.search(
            constants.CERT_REPOSITORY_DN, ldap.SCOPE_ONELEVEL,
            '(objectClass=certificateRecord)', ['createTimestamp'],
            size_limit=TZ_SCAN_LIMIT):
        created = (attrs.get('createtimestamp') or [b''])[0]
        stamps.append((created, dn))
    newest = heapq.nlargest(sample, stamps)
    samples = []
    for _created, dn in newest:
        attrs = directory.get(dn, ['notBefore', 'userCertificate;binary',
                                   'userCertificate'])
        if attrs is None:
            continue
        stored = (attrs.get('notbefore') or [b''])[0]
        wall = _stored_wall(stored)
        der = (attrs.get('usercertificate;binary') or
               attrs.get('usercertificate') or [None])[0]
        if wall is None or not der:
            continue
        try:
            cert = crypto_x509.load_der_x509_certificate(der)
        except ValueError:
            continue
        samples.append((wall, codec.cert_validity(cert)[0]))
    if not samples:
        return None
    preferred = []
    for name in (host_zone or _host_zone_name(), 'UTC'):
        if name and name not in preferred:
            preferred.append(name)
    others = sorted(z for z in zoneinfo.available_timezones()
                    if z not in preferred)
    matches = []
    for name in preferred + others:
        try:
            zone = zoneinfo.ZoneInfo(name)
        except (zoneinfo.ZoneInfoNotFoundError, ValueError):
            continue
        if _zone_matches(zone, samples):
            matches.append(name)
            if name in preferred:
                break
    if not matches:
        offsets = sorted({int((wall - instant.replace(tzinfo=None))
                              .total_seconds())
                          for wall, instant in samples})
        raise errors.ConfigError(
            "the stored Dogtag dates use offsets %s s that no single time "
            "zone explains; pass [global] dogtag_timezone explicitly"
            % offsets, section='global', key='dogtag_timezone')
    if len(matches) > 1 or matches[0] not in preferred:
        logger.info("stored Dogtag dates match %s (choosing %s)",
                    ', '.join(matches[:10]), matches[0])
    return matches[0]


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

def write_config(config_values, path=config_mod.DEFAULT_CONFIG_PATH):
    """Write ``ipa-ca.conf`` (validated, 0640 root:ipaca).

    :param config_values: ``{section: {key: value}}``
    :returns: the loaded :class:`~ipaserver.ca.config.CAConfig`
    """
    text = config_mod.render_config(config_values)
    directory = os.path.dirname(os.path.abspath(path))
    _makedirs(directory, 0o750, user=False)
    fd, tmp = tempfile.mkstemp(prefix='.ipa-ca.conf.', dir=directory)
    try:
        os.fchmod(fd, 0o640)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            fd = None
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        loaded = config_mod.load_config(tmp)
        _set_owner(tmp, user=False, mode=0o640)
        os.replace(tmp, path)
        tmp = None
    finally:
        if fd is not None:
            os.close(fd)
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
    logger.info("wrote %s", path)
    return loaded


def setup_crl_publish_dir(path):
    """Create the CRL publish directory (0775 root:ipaca, restorecon)."""
    from ipaplatform.tasks import tasks
    _makedirs(path, 0o775, user=False)
    tasks.restore_context(path)
    return path
