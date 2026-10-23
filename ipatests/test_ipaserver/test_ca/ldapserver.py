#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Throwaway 389-ds instance for the native CA tests (design 20.1.3).

The session fixture :func:`ldap_server` creates a private 389-ds instance
with ``dscreate`` **inside the test container** (never on a host: the
fixture refuses to run outside a container), loads the IPA schema of this
tree and the Dogtag 11.9 schema captured from the reference oracle
(``data/golden/schema/pki-*.ldif``, byte copies of ``/usr/share/pki``),
enables the USN plugin like IPA does and creates the ``o=ipaca`` DIT of the
oracle. The instance listens only on an LDAPI socket in a private
directory; root autobind maps to Directory Manager.

:func:`ipaca_conn` (function scope) resets the DIT and returns an
:class:`~ipaserver.ca.storage.connection.LDAPConnectionPool` bound to the
instance. :meth:`LDAPServer.load_golden` loads captured LDIF (operational
attributes stripped) for golden round-trip tests.

Run the tests with ``contrib/ng/run-tests.sh`` (EL10 builder image with
``389-ds-base``).
"""

import datetime
import functools
import io
import logging
import os
import pwd
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse
import zoneinfo

import ldap
import ldap.ldapobject
import ldap.modlist
import ldif
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ipapython.dn import DN

from ipaserver.ca import constants
from ipaserver.ca.storage.base import random_id
from ipaserver.ca.storage.connection import (
    BIND_EXTERNAL, BIND_SIMPLE, LDAPConnectionPool)

logger = logging.getLogger(__name__)

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.normpath(os.path.join(HERE, '..', '..', '..'))
GOLDEN_DIR = os.path.join(HERE, 'data', 'golden')
SCHEMA_DIR = os.path.join(GOLDEN_DIR, 'schema')
IPA_SHARE_DIR = os.path.join(TREE, 'install', 'share')

#: same value as conftest.TEST_BASEDN (main suffix of the test realm)
BASEDN = 'dc=ipa,dc=test'
ROOT_DN = 'cn=Directory Manager'
#: test-only credential of the throwaway instance
ROOT_PASSWORD = 'Throwaway.DM.Secret.1'
#: opt out explicitly (e.g. for quick unit-only runs)
DISABLE_ENV = 'IPA_NG_NO_LDAPSERVER'

#: ``ipaserver.install.dsinstance.IPA_SCHEMA_FILES`` (copied: importing the
#: installer module pulls in the whole framework)
IPA_SCHEMA_FILES = (
    '60kerberos.ldif', '60samba.ldif', '60ipaconfig.ldif', '60basev2.ldif',
    '60basev3.ldif', '60basev4.ldif', '60ipapk11.ldif', '60ipadns.ldif',
    '60certificate-profiles.ldif', '61kerberos-ipav3.ldif',
    '65ipacertstore.ldif', '65ipasudo.ldif', '70ipaotp.ldif',
    '70topology.ldif', '71idviews.ldif', '72domainlevels.ldif',
    '73certmap.ldif', '15rfc2307bis.ldif', '15rfc4876.ldif',
)
#: Dogtag schema files in the order pkispawn applies them
DOGTAG_SCHEMA_FILES = (
    'pki-server_database_ds_schema.ldif',
    'pki-server_conf_schema-certProfile.ldif',
    'pki-server_conf_schema-authority.ldif',
    'pki-ca_auth_ds_schema.ldif',
    'pki-acme_database_ds_schema.ldif',
)

#: attributes a client cannot write back (389-ds operational attributes)
OPERATIONAL_ATTRS = frozenset(a.lower() for a in (
    'creatorsName', 'modifiersName', 'createTimestamp', 'modifyTimestamp',
    'nsUniqueId', 'parentid', 'entryid', 'entryUUID', 'entryusn',
    'dsEntryDN', 'entrydn', 'numSubordinates', 'tombstoneNumSubordinates',
    'hasSubordinates', 'subschemaSubentry', 'nsAccountLock',
    'passwordGraceUserTime', 'pwdUpdateTime', 'memberOf',
))

#: objectClass sets of the container entries of the base DIT (taken from
#: the oracle's ``o=ipaca``); records below them are not part of it
_CONTAINER_CLASSES = frozenset((
    'top', 'organizationalunit', 'organization', 'repository',
    'pkisecuritydomain', 'pkisecuritygroup', 'groupofuniquenames',
    'extensibleobject',
))
#: attributes dropped from base DIT containers (state, not structure)
_CONTAINER_STATE_ATTRS = frozenset(('uniquemember', 'acmeenabled'))

#: minimal IPA main-suffix containers the CA reads below
_MAIN_CONTAINERS = (
    ('cn=etc', ('top', 'nsContainer')),
    ('cn=ipa,cn=etc', ('top', 'nsContainer')),
    ('cn=masters,cn=ipa,cn=etc', ('top', 'nsContainer')),
    ('cn=ca_renewal,cn=ipa,cn=etc', ('top', 'nsContainer')),
    ('cn=custodia,cn=ipa,cn=etc', ('top', 'nsContainer')),
    ('cn=sysaccounts,cn=etc', ('top', 'nsContainer')),
    ('cn=ca', ('top', 'nsContainer')),
    ('cn=cas,cn=ca', ('top', 'nsContainer')),
    ('cn=certprofiles,cn=ca', ('top', 'nsContainer')),
    ('cn=accounts', ('top', 'nsContainer')),
    ('cn=services,cn=accounts', ('top', 'nsContainer')),
)


def in_container():
    """True inside a podman/docker container (fixture safety gate)."""
    return (os.path.exists('/run/.containerenv') or
            os.path.exists('/.dockerenv') or
            os.environ.get('container') in ('podman', 'docker', 'oci'))


def unavailable_reason():
    """Return why the 389-ds fixture cannot run here, or None."""
    if os.environ.get(DISABLE_ENV) == '1':
        return '%s=1' % DISABLE_ENV
    if not in_container():
        return ('the 389-ds fixture only runs inside the test container '
                '(contrib/ng/run-tests.sh)')
    if os.geteuid() != 0:
        return 'the 389-ds fixture needs root inside the container'
    for tool in ('dscreate', 'dsctl'):
        if shutil.which(tool) is None:
            return '%s is not installed' % tool
    if not os.path.isdir(SCHEMA_DIR):
        return 'golden Dogtag schema not captured'
    return None


def ldapi_uri(path):
    """``ldapi://`` URI of a socket path."""
    return 'ldapi://' + urllib.parse.quote(path, safe='')


def parse_ldif(data):
    """Parse LDIF bytes into ``[(dn, {attr: [bytes]})]`` (content only)."""
    parser = ldif.LDIFRecordList(io.BytesIO(data))
    parser.parse()
    return parser.all_records


def _ldif_records(text):
    """Split LDIF text into records of unfolded ``(name, value)`` lines.

    Comments are dropped, continuation lines joined; ``-`` separators are
    kept as ``('-', None)``. Values are text (schema files only).
    """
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
                raise ValueError("malformed LDIF line %r" % line[:80])
            items.append((name.strip(), value.strip()))
        result.append(items)
    return result


def _schema_modifications(path):
    """Yield ``[(op, attr, [bytes])]`` for every record of a schema LDIF.

    Dogtag's schema files are ``changetype: modify`` records (attribute
    names in the value lines are not always spelled like the ``add:``
    line) or, for ``schema-certProfile.ldif``/``schema-authority.ldif``,
    content records of ``cn=schema`` that become MOD_ADD.
    """
    with open(path, encoding='utf-8') as f:
        records = _ldif_records(f.read())
    ops = {'add': ldap.MOD_ADD, 'delete': ldap.MOD_DELETE,
           'replace': ldap.MOD_REPLACE}
    for items in records:
        if not items or items[0][0].lower() != 'dn':
            raise ValueError("schema record without dn in %s" % path)
        body = items[1:]
        changetype = None
        if body and body[0][0].lower() == 'changetype':
            changetype = body[0][1].lower()
            body = body[1:]
        mods = []
        if changetype is None:
            values = {}
            for name, value in body:
                if name.lower() in ('objectclass',) and \
                        value.lower() in ('top', 'ldapsubentry',
                                          'subschema'):
                    continue
                values.setdefault(name.lower(), []).append(
                    value.encode('utf-8'))
            mods = [(ldap.MOD_ADD, name, vals)
                    for name, vals in values.items()]
        elif changetype == 'modify':
            op = attr = None
            vals = []
            for name, value in body + [('-', None)]:
                if name == '-':
                    if op is not None:
                        mods.append((op, attr, vals or None))
                    op = attr = None
                    vals = []
                elif op is None:
                    op = ops[name.lower()]
                    attr = value
                elif name.lower() == attr.lower():
                    vals.append(value.encode('utf-8'))
                else:
                    raise ValueError("unexpected attribute %s in %s"
                                     % (name, path))
        else:
            raise ValueError("unsupported changetype %s in %s"
                             % (changetype, path))
        if mods:
            yield mods


@functools.lru_cache(maxsize=16)
def _golden_records_cached(name):
    path = os.path.normpath(os.path.join(GOLDEN_DIR, name))
    if not path.startswith(GOLDEN_DIR + os.sep):
        raise ValueError("golden name escapes the data dir: %r" % name)
    if not os.path.exists(path):
        return None
    with open(path, 'rb') as f:
        return tuple(parse_ldif(f.read()))


def golden_records(name, object_class=None):
    """Return the records of a golden LDIF file (cached per session).

    :param object_class: keep only records with this objectClass
    :returns: list of ``(dn, {attr: [bytes]})``; skips the test when the
        file was not captured
    """
    records = _golden_records_cached(name)
    if records is None:
        pytest.skip('golden file %s not captured yet' % name)
    if object_class is None:
        return list(records)
    wanted = object_class.lower()
    return [(dn, attrs) for dn, attrs in records
            if wanted in {v.decode('utf-8').lower()
                          for v in attrs.get('objectClass', ())}]


def golden_attr(attrs, name):
    """Values of *name* in a golden record (case-insensitive, options
    kept), ``[]`` when absent."""
    for key, values in attrs.items():
        if key.lower() == name.lower():
            return values
    return []


def record_zone(attrs):
    """Time zone a Dogtag JVM used for a golden record (DateMapper).

    Compares ``dateOfCreate`` (JVM wall time) with the 389-ds
    ``createTimestamp`` (real UTC). The oracle wrote in UTC except during
    the Europe/Zurich probe (MANIFEST section 6.1).
    """
    stored = golden_attr(attrs, 'dateOfCreate')
    created = golden_attr(attrs, 'createTimestamp')
    if not stored or not created:
        return datetime.timezone.utc
    try:
        stored = datetime.datetime.strptime(stored[0].decode(),
                                            '%Y%m%d%H%M%SZ')
    except ValueError:
        # not a DateMapper value (securityDomainSessionEntry: epoch ms)
        return datetime.timezone.utc
    created = datetime.datetime.strptime(created[0].decode()[:14],
                                         '%Y%m%d%H%M%S')
    skew = abs((stored - created).total_seconds())
    if skew < 300:
        return datetime.timezone.utc
    zurich = zoneinfo.ZoneInfo('Europe/Zurich')
    if abs(skew - 7200) < 300:
        return zurich
    raise AssertionError("unexpected DateMapper skew %ss" % skew)


def strip_operational(attrs):
    """Return *attrs* without operational attributes or empty values."""
    result = {}
    for name, values in attrs.items():
        if name.split(';')[0].lower() in OPERATIONAL_ATTRS:
            continue
        values = [v for v in values if v]
        if values:
            result[name] = values
    return result


class _SlapdReaper(threading.Thread):
    """Reap ``ns-slapd`` zombies whose parent is this process.

    ``ns-slapd`` daemonizes; when the test runner is PID 1 of the
    container (``podman run ... pytest``) the daemon is re-parented to it.
    Without reaping, a stopped server stays a zombie, lib389 believes it
    still runs and neither restarts nor removes it. Only zombies named
    ``ns-slapd`` with this process as parent are reaped, so the exit
    status of other subprocesses is never stolen.
    """

    def __init__(self):
        super().__init__(name='slapd-reaper', daemon=True)
        self._stop_event = threading.Event()

    def stop(self):
        """Stop the reaper thread."""
        self._stop_event.set()

    def run(self):
        me = os.getpid()
        while not self._stop_event.wait(0.05):
            try:
                pids = [e.name for e in os.scandir('/proc')
                        if e.name.isdigit()]
            except OSError:
                continue
            for pid in pids:
                try:
                    with open('/proc/%s/stat' % pid, 'rb') as f:
                        data = f.read()
                except OSError:
                    continue
                end = data.rfind(b')')
                comm = data[data.find(b'(') + 1:end]
                fields = data[end + 2:].split()
                if len(fields) < 2 or fields[0] != b'Z' or \
                        int(fields[1]) != me or \
                        not comm.startswith(b'ns-slapd'):
                    continue
                try:
                    os.waitpid(int(pid), os.WNOHANG)
                except ChildProcessError:
                    pass


class LDAPServer:
    """A private 389-ds instance (one per test session).

    :param name: instance name suffix (several instances in one process)
    :param port: TCP port on localhost (0: LDAPI only); replication
        agreements need one
    """

    def __init__(self, basedn=BASEDN, name='', port=0):
        self.instance = 'ipacatest%s%d' % (name, os.getpid())
        self.port = port
        self.workdir = tempfile.mkdtemp(prefix='ipa-ca-389ds-')
        os.chmod(self.workdir, 0o755)
        self.socket_dir = os.path.join(self.workdir, 'run')
        os.mkdir(self.socket_dir, 0o755)
        self.ldapi_path = os.path.join(self.socket_dir,
                                       'slapd-%s.socket' % self.instance)
        self.uri = ldapi_uri(self.ldapi_path)
        self.root_dn = ROOT_DN
        self.root_password = ROOT_PASSWORD
        self.suffix = str(constants.IPACA_SUFFIX)
        self.basedn = basedn
        self._started = False
        self._base_dit = None
        self._reaper = None

    def __repr__(self):
        return '<LDAPServer %s %s>' % (self.instance, self.uri)

    # -- life cycle ---------------------------------------------------------

    def _run(self, args, timeout=300):
        """Run a 389-ds tool.

        Output goes to a log file, not to pipes: ``ns-slapd`` started by
        ``dscreate``/``dsctl`` inherits the descriptors and shuts down
        when a pipe it writes to is closed. A new session keeps it out of
        the test runner's process group.
        """
        logger.debug("running %s", args)
        log_path = os.path.join(self.workdir, 'tools.log')
        with open(log_path, 'ab') as log:
            start = log.tell()
            result = subprocess.run(args, stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=subprocess.STDOUT,
                                    timeout=timeout, start_new_session=True)
        with open(log_path, 'rb') as log:
            log.seek(start)
            output = log.read().decode('utf-8', 'replace')
        if result.returncode != 0:
            raise RuntimeError('%s failed (%d): %s' % (
                args[0], result.returncode, output[-4000:]))
        return output

    @property
    def config_dir(self):
        """``/etc/dirsrv/slapd-<instance>`` of the container."""
        return '/etc/dirsrv/slapd-%s' % self.instance

    def start(self):
        """Create, configure and start the instance."""
        self._reaper = _SlapdReaper()
        self._reaper.start()
        inf = os.path.join(self.workdir, 'ds.inf')
        with open(inf, 'w', encoding='utf-8') as f:
            f.write('\n'.join((
                '[general]',
                'start = True',
                'strict_host_checking = False',
                '[slapd]',
                'instance_name = %s' % self.instance,
                'root_dn = %s' % self.root_dn,
                'root_password = %s' % self.root_password,
                'port = %d' % self.port,
                'secure_port = 0',
                'self_sign_cert = False',
                'ldapi = %s' % self.ldapi_path,
                'db_lib = mdb',
                'mdb_max_size = 1 GB',
                '[backend-ipaca]',
                'suffix = %s' % self.suffix,
                'create_suffix_entry = True',
                '[backend-userroot]',
                'suffix = %s' % self.basedn,
                'create_suffix_entry = True',
                '',
            )))
        os.chmod(inf, 0o600)
        # ns-slapd runs as dirsrv and creates the LDAPI socket itself
        account = pwd.getpwnam('dirsrv')
        os.chown(self.socket_dir, account.pw_uid, account.pw_gid)
        self._run(['dscreate', 'from-file', inf])
        self._started = True
        schema_dir = os.path.join(self.config_dir, 'schema')
        for name in IPA_SCHEMA_FILES:
            target = os.path.join(schema_dir, name)
            shutil.copyfile(os.path.join(IPA_SHARE_DIR, name), target)
            os.chmod(target, 0o644)
        with self.admin() as conn:
            # entryusn.ldif of IPA
            conn.modify_s('cn=config', [
                (ldap.MOD_REPLACE, 'nsslapd-entryusn-global', [b'on']),
                (ldap.MOD_REPLACE, 'nsslapd-entryusn-import-initval',
                 [b'next'])])
            conn.modify_s('cn=USN,cn=plugins,cn=config', [
                (ldap.MOD_REPLACE, 'nsslapd-pluginEnabled', [b'on'])])
            conn.modify_s('cn=config', [
                (ldap.MOD_REPLACE, 'nsslapd-accesslog-logging-enabled',
                 [b'off'])])
        self._run(['dsctl', 'slapd-%s' % self.instance, 'stop'])
        self._disable_durable_transactions()
        self._run(['dsctl', 'slapd-%s' % self.instance, 'start'])
        self.wait()
        self._load_dogtag_schema()
        self._base_dit = self._golden_base_dit()
        self.reset()

    def _disable_durable_transactions(self):
        """A throwaway instance needs no fsync per operation (offline
        edit: the setting cannot change while the server runs)."""
        path = os.path.join(self.config_dir, 'dse.ldif')
        with open(path, encoding='utf-8') as f:
            text = f.read()
        text = text.replace('nsslapd-db-durable-transaction: on',
                            'nsslapd-db-durable-transaction: off')
        with open(path, 'w', encoding='utf-8') as f:
            f.write(text)

    def restart(self):
        """Restart the instance and wait for the socket."""
        self._run(['dsctl', 'slapd-%s' % self.instance, 'restart'])
        self.wait()

    def wait(self, timeout=60):
        """Wait until the LDAPI socket answers."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                with self.admin() as conn:
                    conn.search_s('', ldap.SCOPE_BASE, '(objectClass=*)',
                                  ['1.1'])
                return
            except ldap.LDAPError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)

    def destroy(self):
        """Remove the instance and its files (idempotent)."""
        if self._started:
            try:
                self._run(['dsctl', 'slapd-%s' % self.instance, 'remove',
                           '--do-it'], timeout=120)
            except (RuntimeError, OSError, subprocess.SubprocessError) as e:
                logger.warning("cannot remove instance %s: %s",
                               self.instance, e)
            self._started = False
        if self._reaper is not None:
            self._reaper.stop()
            self._reaper = None
        shutil.rmtree(self.workdir, ignore_errors=True)

    # -- connections --------------------------------------------------------

    def admin(self):
        """Return a python-ldap connection bound as Directory Manager
        (root autobind over LDAPI); usable as a context manager."""
        return _AdminConnection(self.uri)

    def make_pool(self, size=4, timeout=10, bind_method=BIND_EXTERNAL):
        """Return an :class:`LDAPConnectionPool` for this instance."""
        if bind_method == BIND_SIMPLE:
            return LDAPConnectionPool(self.uri, size=size, timeout=timeout,
                                      bind_method=BIND_SIMPLE,
                                      bind_dn=self.root_dn,
                                      bind_password=self.root_password)
        return LDAPConnectionPool(self.uri, size=size, timeout=timeout,
                                  bind_method=BIND_EXTERNAL)

    # -- data ---------------------------------------------------------------

    def _load_dogtag_schema(self):
        with self.admin() as conn:
            for name in DOGTAG_SCHEMA_FILES:
                path = os.path.join(SCHEMA_DIR, name)
                for mods in _schema_modifications(path):
                    for op, attr, values in mods:
                        # one value per modify: an element that 389-ds
                        # already defines must not hide the others
                        for value in values or ():
                            try:
                                conn.modify_s('cn=schema',
                                              [(op, attr, [value])])
                            except ldap.TYPE_OR_VALUE_EXISTS:
                                logger.debug("schema element exists: %s",
                                             value[:80])

    def _golden_base_dit(self):
        """Container entries of the oracle's ``o=ipaca`` (no records)."""
        path = os.path.join(GOLDEN_DIR, 'ldif', 'o=ipaca.ldif')
        with open(path, 'rb') as f:
            records = parse_ldif(f.read())
        base = []
        suffix = DN(self.suffix)
        for dn, attrs in records:
            if DN(dn) == suffix:
                continue
            classes = {v.decode('utf-8').lower()
                       for v in attrs.get('objectClass', ())}
            if not classes or not classes <= _CONTAINER_CLASSES:
                continue
            if 'extensibleobject' in classes and \
                    not dn.lower().startswith('ou=config,ou=acme'):
                continue
            attrs = {k: v for k, v in strip_operational(attrs).items()
                     if k.lower() not in _CONTAINER_STATE_ATTRS}
            base.append((dn, attrs))
        return base

    def _main_containers(self):
        records = []
        for rdn, classes in _MAIN_CONTAINERS:
            cn = rdn.split(',')[0].split('=', 1)[1]
            records.append(('%s,%s' % (rdn, self.basedn), {
                'objectClass': [c.encode() for c in classes],
                'cn': [cn.encode()]}))
        return records

    @staticmethod
    def _normalized(attrs):
        return {name.lower(): frozenset(values)
                for name, values in strip_operational(attrs).items()}

    def reset(self, ipaca_base=True):
        """Bring both suffixes back to the base DIT.

        Entries that are not part of it are deleted, changed base entries
        are repaired and missing ones added (only the differences are
        written, so a reset after a small test is cheap).

        :param ipaca_base: keep the ``o=ipaca`` containers (False leaves
            only the suffix entries, for loading a full golden LDIF)
        """
        expected = {}
        records = self._main_containers()
        if ipaca_base:
            records += self._base_dit
        for dn, attrs in records:
            expected[DN(dn)] = (dn, attrs)
        suffixes = {DN(self.suffix), DN(self.basedn)}
        with self.admin() as conn:
            current = {}
            for base in (self.suffix, self.basedn):
                try:
                    result = conn.search_s(
                        base, ldap.SCOPE_SUBTREE,
                        '(|(objectClass=*)(objectClass=ldapsubentry))',
                        ['*'])
                except ldap.NO_SUCH_OBJECT:
                    continue
                for dn, attrs in result:
                    if dn is not None and DN(dn) not in suffixes:
                        current[DN(dn)] = (dn, attrs)
            stale = sorted((key for key in current if key not in expected),
                           key=len, reverse=True)
            for key in stale:
                try:
                    conn.delete_s(current[key][0])
                except ldap.NO_SUCH_OBJECT:
                    pass
            missing = []
            for key, (dn, attrs) in expected.items():
                if key not in current:
                    missing.append((dn, attrs))
                    continue
                have = self._normalized(current[key][1])
                want = self._normalized(attrs)
                modlist = []
                for name, values in want.items():
                    if have.get(name) != values:
                        modlist.append((ldap.MOD_REPLACE, name,
                                        list(values)))
                for name in have:
                    if name not in want:
                        modlist.append((ldap.MOD_REPLACE, name, None))
                if modlist:
                    conn.modify_s(dn, modlist)
            self._add_records(conn, missing)

    @staticmethod
    def _add_records(conn, records, skip_existing=False):
        records = sorted(records, key=lambda r: len(DN(r[0])))
        added = 0
        for dn, attrs in records:
            try:
                conn.add_s(dn, ldap.modlist.addModlist(attrs))
                added += 1
            except ldap.ALREADY_EXISTS:
                if not skip_existing:
                    raise
        return added

    def load_ldif(self, data, skip_existing=True, keep=None):
        """Add the entries of LDIF *data* (bytes or records).

        Operational attributes are stripped; entries that already exist
        are skipped when *skip_existing*.

        :param keep: optional ``callable(dn, attrs) -> bool`` filter
        :returns: number of entries added
        """
        if isinstance(data, (bytes, bytearray)):
            records = parse_ldif(bytes(data))
        else:
            records = list(data)
        suffixes = (DN(self.suffix), DN(self.basedn))
        prepared = []
        for dn, attrs in records:
            if DN(dn) in suffixes:
                continue
            if keep is not None and not keep(dn, attrs):
                continue
            prepared.append((dn, strip_operational(attrs)))
        with self.admin() as conn:
            return self._add_records(conn, prepared,
                                     skip_existing=skip_existing)

    def load_golden(self, name, **kwargs):
        """Load ``data/golden/<name>`` (an LDIF file)."""
        path = os.path.normpath(os.path.join(GOLDEN_DIR, name))
        if not path.startswith(GOLDEN_DIR + os.sep):
            raise ValueError("golden name escapes the data dir: %r" % name)
        with open(path, 'rb') as f:
            return self.load_ldif(f.read(), **kwargs)

    def entry(self, dn, attrs=None):
        """Return ``{attr: [bytes]}`` of *dn* (as Directory Manager) or
        None."""
        with self.admin() as conn:
            try:
                result = conn.search_s(str(dn), ldap.SCOPE_BASE,
                                       '(objectClass=*)', attrs)
            except ldap.NO_SUCH_OBJECT:
                return None
        return result[0][1] if result else None


class _AdminConnection:
    """python-ldap connection bound with SASL EXTERNAL as root."""

    def __init__(self, uri):
        self._conn = ldap.initialize(uri)
        self._conn.set_option(ldap.OPT_NETWORK_TIMEOUT, 30)
        self._conn.set_option(ldap.OPT_TIMEOUT, 60)
        try:
            self._conn.sasl_external_bind_s()
        except ldap.LDAPError:
            self._conn.unbind_s()
            raise

    def __enter__(self):
        return self._conn

    def __exit__(self, *exc_info):
        try:
            self._conn.unbind_s()
        except ldap.LDAPError:
            pass


@pytest.fixture
def ldap_modifies(monkeypatch):
    """Record every python-ldap ``modify_ext_s`` of the test.

    Returns the list of ``(dn, [(op, attr, values)])``; the modifies are
    still sent to the server.
    """
    calls = []
    original = ldap.ldapobject.SimpleLDAPObject.modify_ext_s

    def modify_ext_s(self, dn, modlist, *args, **kwargs):
        calls.append((str(dn), [tuple(mod) for mod in modlist]))
        return original(self, dn, modlist, *args, **kwargs)

    monkeypatch.setattr(ldap.ldapobject.SimpleLDAPObject, 'modify_ext_s',
                        modify_ext_s)
    return calls


@pytest.fixture(scope='session')
def ldap_server():
    """Session-wide throwaway 389-ds with the Dogtag schema and DIT."""
    reason = unavailable_reason()
    if reason:
        pytest.skip(reason)
    server = LDAPServer()
    try:
        server.start()
    except Exception:
        server.destroy()
        raise
    try:
        yield server
    finally:
        server.destroy()


@pytest.fixture
def ipaca_conn(ldap_server):
    """Fresh base DIT and an :class:`LDAPConnectionPool` bound to it.

    The pool binds with SASL EXTERNAL; inside the test container this is
    root autobind, i.e. Directory Manager.
    """
    ldap_server.reset()
    pool = ldap_server.make_pool()
    try:
        yield pool
    finally:
        pool.close()


def make_leaf_certificate(issuer, subject='CN=host1.ipa.test,O=IPA.TEST',
                          serial=None, not_before=None, days=731, key=None,
                          extensions=()):
    """Return the DER of a certificate signed by the test CA *issuer*.

    :param issuer: ``conftest.TestKeyPair`` of the issuing CA
    :param extensions: iterable of ``(ExtensionType, critical)``
    """
    if key is None:
        key = _leaf_key()
    if not_before is None:
        not_before = datetime.datetime(2026, 10, 23, 1, 0, 0,
                                       tzinfo=datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name.from_rfc4514_string(subject))
        .issuer_name(issuer.certificate.subject)
        .public_key(key.public_key())
        .serial_number(serial if serial is not None else random_id())
        .not_valid_before(not_before)
        .not_valid_after(not_before + datetime.timedelta(days=days))
    )
    for ext, critical in extensions:
        builder = builder.add_extension(ext, critical=critical)
    cert = builder.sign(issuer.private_key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


@functools.lru_cache(maxsize=1)
def _leaf_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def ipaca_config_factory(ca_config_factory, ldap_server):
    """Return ``make(timezone='UTC', sections=None, **ca_overrides)``
    building a CAConfig whose ``ldap_uri`` points to :func:`ldap_server`.

    Keyword arguments go to ``[ca]``; *sections* maps other section names
    to ``{key: value}``.
    """
    def make(timezone='UTC', sections=None, **ca_overrides):
        overrides = {'global': {'ldap_uri': ldap_server.uri,
                                'dogtag_timezone': timezone}}
        if ca_overrides:
            overrides['ca'] = {k: str(v) for k, v in ca_overrides.items()}
        for name, values in (sections or {}).items():
            overrides.setdefault(name, {}).update(
                {k: str(v) for k, v in values.items()})
        return ca_config_factory(overrides=overrides)
    return make


@pytest.fixture(scope='module')
def golden_ipaca(ldap_server):
    """The oracle's ``o=ipaca`` and main-suffix captures loaded once per
    test module (read-only use); the base DIT is restored afterwards."""
    ldap_server.reset(ipaca_base=False)
    for name in ('ldif/o=ipaca.ldif', 'ldif/cn=masters-ca-kra.ldif',
                 'ldif/cn=ca.ldif', 'ldif/cn=ipaConfig.ldif',
                 'ldif/cn=ca_renewal.ldif'):
        ldap_server.load_golden(name)
    try:
        yield ldap_server
    finally:
        ldap_server.reset()
