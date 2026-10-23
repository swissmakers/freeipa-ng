#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``o=ipaca`` database of the CA (``dsinstance.ensure_ipaca_backend``).

The backend and mapping tree carry the attributes Dogtag's pkispawn
writes (compared with the capture of the 4.13.4/Dogtag 11.9 oracle,
``test_ca/data/golden/ldif/cn=config-ipaca-backend.ldif``) and nothing
implementation-specific, so the same modlist works on bdb and mdb
instances. A throwaway 389-ds instance (inside the test container only)
checks both implementations for real.
"""

import io
import os
import pwd
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse

import ldif
import pytest

from ipalib import errors
from ipapython import ipaldap
from ipapython.dn import DN
from ipaserver.install import dsinstance

HERE = os.path.dirname(os.path.abspath(__file__))
GOLDEN = os.path.join(HERE, '..', 'test_ca', 'data', 'golden', 'ldif',
                      'cn=config-ipaca-backend.ldif')
BACKEND_DN = DN('cn=ipaca,cn=ldbm database,cn=plugins,cn=config')
MAPPING_DN = DN(('cn', 'o=ipaca'), ('cn', 'mapping tree'), ('cn', 'config'))
LDBM_CONFIG_DN = DN('cn=config,cn=ldbm database,cn=plugins,cn=config')

#: what pkispawn and ensure_ipaca_backend() write (other attributes of
#: the captured entries are server defaults or Dogtag ACIs)
WRITTEN = {
    BACKEND_DN: ('objectclass', 'cn', 'nsslapd-suffix'),
    MAPPING_DN: ('objectclass', 'cn', 'nsslapd-state', 'nsslapd-backend'),
}


class FakeEntry(dict):
    """Minimal LDAPEntry: lower-case attribute names, list values."""

    def __init__(self, dn, attrs=None):
        super().__init__()
        self.dn = DN(dn)
        for name, values in (attrs or {}).items():
            self[name] = values

    def __setitem__(self, name, values):
        if not isinstance(values, (list, tuple)):
            values = [values]
        super().__setitem__(name.lower(), [str(v) for v in values])

    @property
    def single_value(self):
        return {name: values[0] for name, values in self.items() if values}


class FakeConn:
    """In-memory ``cn=config`` with the LDAPClient calls the helper uses."""

    def __init__(self, implementation=None, entries=()):
        self.entries = {}
        self.added = []
        self.race = set()
        if implementation is not None:
            self.entries[LDBM_CONFIG_DN] = FakeEntry(
                LDBM_CONFIG_DN,
                {'nsslapd-backend-implement': [implementation]})
        for entry in entries:
            self.entries[entry.dn] = entry

    def make_entry(self, dn, attrs=None, **kwargs):
        entry = FakeEntry(dn, attrs)
        for name, values in kwargs.items():
            entry[name] = values
        return entry

    def get_entry(self, dn, attrs_list=None):
        dn = DN(dn)
        if dn in self.race:
            # another process creates the entry between get and add
            self.race.discard(dn)
            raise errors.NotFound(reason=str(dn))
        try:
            return self.entries[dn]
        except KeyError:
            raise errors.NotFound(reason=str(dn)) from None

    def add_entry(self, entry):
        if entry.dn in self.entries:
            raise errors.DuplicateEntry()
        self.entries[entry.dn] = entry
        self.added.append(entry)


def golden_entries():
    with open(GOLDEN, 'rb') as f:
        parser = ldif.LDIFRecordList(f)
        parser.parse()
    result = {}
    for dn, attrs in parser.all_records:
        result[DN(dn)] = {name.lower(): sorted(v.decode() for v in values)
                          for name, values in attrs.items()}
    return result


@pytest.mark.parametrize('implementation', ['bdb', 'mdb', 'MDB', None])
def test_entries_are_independent_of_the_implementation(implementation):
    conn = FakeConn(implementation)
    assert dsinstance.ensure_ipaca_backend(conn) is True
    assert [e.dn for e in conn.added] == [BACKEND_DN, MAPPING_DN]
    backend, mapping = conn.added
    assert dict(backend) == {
        'objectclass': ['top', 'extensibleObject', 'nsBackendInstance'],
        'cn': ['ipaca'],
        'nsslapd-suffix': ['o=ipaca'],
    }
    assert dict(mapping) == {
        'objectclass': ['top', 'extensibleObject', 'nsMappingTree'],
        'cn': ['o=ipaca'],
        'nsslapd-state': ['Backend'],
        'nsslapd-backend': ['ipaca'],
    }


def test_entries_equal_the_oracle():
    golden = golden_entries()
    conn = FakeConn('mdb')
    dsinstance.ensure_ipaca_backend(conn)
    for entry in conn.added:
        want = golden[entry.dn]
        for name in WRITTEN[entry.dn]:
            assert sorted(entry[name]) == want[name], (entry.dn, name)
        assert set(entry) == set(WRITTEN[entry.dn])


@pytest.mark.parametrize('value, expected', [
    ('bdb', 'bdb'), ('mdb', 'mdb'), ('MDB', 'mdb'), (None, 'bdb')])
def test_backend_implementation(value, expected):
    assert dsinstance.get_backend_implementation(FakeConn(value)) == expected


def test_idempotent():
    conn = FakeConn('mdb')
    assert dsinstance.ensure_ipaca_backend(conn)
    added = len(conn.added)
    assert dsinstance.ensure_ipaca_backend(conn) is False
    assert len(conn.added) == added


def test_missing_mapping_tree_only():
    backend = FakeEntry(BACKEND_DN, {'cn': ['ipaca'],
                                     'nsslapd-suffix': ['O=IPACA']})
    conn = FakeConn('bdb', [backend])
    assert dsinstance.ensure_ipaca_backend(conn) is True
    assert [e.dn for e in conn.added] == [MAPPING_DN]


def test_missing_backend_only():
    mapping = FakeEntry(MAPPING_DN, {'nsslapd-backend': ['IPACA']})
    conn = FakeConn('mdb', [mapping])
    assert dsinstance.ensure_ipaca_backend(conn) is True
    assert [e.dn for e in conn.added] == [BACKEND_DN]


def test_backend_of_another_suffix():
    backend = FakeEntry(BACKEND_DN, {'nsslapd-suffix': ['o=other']})
    conn = FakeConn('mdb', [backend])
    with pytest.raises(RuntimeError, match='serves o=other'):
        dsinstance.ensure_ipaca_backend(conn)
    assert conn.added == []


def test_mapping_tree_of_another_backend():
    mapping = FakeEntry(MAPPING_DN, {'nsslapd-backend': ['userRoot']})
    conn = FakeConn('mdb', [mapping])
    with pytest.raises(RuntimeError, match='points to backend userRoot'):
        dsinstance.ensure_ipaca_backend(conn)


def test_concurrent_creation():
    backend = FakeEntry(BACKEND_DN, {'nsslapd-suffix': ['o=ipaca']})
    mapping = FakeEntry(MAPPING_DN, {'nsslapd-backend': ['ipaca']})
    conn = FakeConn('mdb', [backend, mapping])
    conn.race = {BACKEND_DN, MAPPING_DN}
    assert dsinstance.ensure_ipaca_backend(conn) is False
    assert conn.added == []


# -- a real 389-ds instance (bdb and mdb) --------------------------------------

def _in_container():
    return (os.path.exists('/run/.containerenv') or
            os.path.exists('/.dockerenv') or
            os.environ.get('container') in ('podman', 'docker', 'oci'))


def _unavailable():
    if os.environ.get('IPA_NG_NO_LDAPSERVER') == '1':
        return 'IPA_NG_NO_LDAPSERVER=1'
    if not _in_container():
        return ('throwaway 389-ds instances are only created inside the '
                'test container (contrib/ng/run-tests.sh)')
    if os.geteuid() != 0:
        return 'needs root inside the container'
    for tool in ('dscreate', 'dsctl'):
        if shutil.which(tool) is None:
            return '%s is not installed' % tool
    return None


class _Reaper(threading.Thread):
    """Reap ns-slapd zombies when pytest is PID 1 of the container."""

    def __init__(self):
        super().__init__(daemon=True)
        self.stopped = threading.Event()

    def run(self):
        me = os.getpid()
        while not self.stopped.wait(0.05):
            for pid in (p for p in os.listdir('/proc') if p.isdigit()):
                try:
                    with open('/proc/%s/stat' % pid, 'rb') as f:
                        data = f.read()
                except OSError:
                    continue
                end = data.rfind(b')')
                fields = data[end + 2:].split()
                if len(fields) > 1 and fields[0] == b'Z' and \
                        int(fields[1]) == me and \
                        data[data.find(b'(') + 1:end].startswith(b'ns-slapd'):
                    try:
                        os.waitpid(int(pid), os.WNOHANG)
                    except ChildProcessError:
                        pass


class Instance:
    """Throwaway instance with only userRoot, LDAPI only."""

    def __init__(self, db_lib):
        self.db_lib = db_lib
        self.name = 'ngds%s%d' % (db_lib, os.getpid())
        self.workdir = tempfile.mkdtemp(prefix='ng-dsinstance-')
        os.chmod(self.workdir, 0o755)
        run_dir = os.path.join(self.workdir, 'run')
        os.mkdir(run_dir, 0o755)
        account = pwd.getpwnam('dirsrv')
        os.chown(run_dir, account.pw_uid, account.pw_gid)
        self.uri = 'ldapi://' + urllib.parse.quote(
            os.path.join(run_dir, 'slapd.socket'), safe='')
        self.created = False

    def tool(self, args, timeout=300):
        log_path = os.path.join(self.workdir, 'tools.log')
        with open(log_path, 'ab') as log:
            result = subprocess.run(args, stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=subprocess.STDOUT,
                                    timeout=timeout, start_new_session=True)
        if result.returncode != 0:
            with open(log_path, 'rb') as log:
                raise RuntimeError(log.read().decode('utf-8', 'replace')
                                   [-3000:])

    def create(self):
        inf = os.path.join(self.workdir, 'ds.inf')
        with io.open(inf, 'w') as f:
            f.write('\n'.join((
                '[general]', 'start = True', 'strict_host_checking = False',
                '[slapd]', 'instance_name = %s' % self.name,
                'root_password = Throwaway.DM.Secret.1', 'port = 0',
                'secure_port = 0', 'self_sign_cert = False',
                'ldapi = %s' % urllib.parse.unquote(
                    self.uri[len('ldapi://'):]),
                'db_lib = %s' % self.db_lib,
                '[backend-userroot]', 'suffix = dc=ipa,dc=test',
                'create_suffix_entry = True', '')))
        os.chmod(inf, 0o600)
        self.tool(['dscreate', 'from-file', inf])
        self.created = True
        deadline = time.monotonic() + 60
        while True:
            try:
                with self.connect():
                    return
            except errors.NetworkError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)

    def connect(self):
        conn = ipaldap.LDAPClient(self.uri)
        conn.external_bind()
        return conn

    def destroy(self):
        if self.created:
            try:
                self.tool(['dsctl', 'slapd-%s' % self.name, 'remove',
                           '--do-it'], timeout=120)
            except (RuntimeError, OSError, subprocess.SubprocessError):
                pass
        shutil.rmtree(self.workdir, ignore_errors=True)


@pytest.fixture(scope='module', params=['mdb', 'bdb'])
def instance(request):
    reason = _unavailable()
    if reason:
        pytest.skip(reason)
    reaper = _Reaper()
    reaper.start()
    server = Instance(request.param)
    try:
        try:
            server.create()
        except RuntimeError as e:
            if request.param == 'bdb':
                pytest.skip('389-ds cannot create a bdb instance: %s'
                            % str(e).strip().splitlines()[-1:])
            raise
        yield server
    finally:
        server.destroy()
        reaper.stopped.set()


def test_live_backend(instance):
    with instance.connect() as conn:
        assert dsinstance.get_backend_implementation(conn) == \
            instance.db_lib
        assert dsinstance.ensure_ipaca_backend(conn) is True
        backend = conn.get_entry(BACKEND_DN)
        assert DN(backend.single_value['nsslapd-suffix']) == DN('o=ipaca')
        mapping = conn.get_entry(MAPPING_DN)
        assert mapping.single_value['nsslapd-backend'] == 'ipaca'
        assert mapping.single_value['nsslapd-state'] == 'Backend'
        # the backend serves the suffix: create_dit() adds o=ipaca next
        conn.add_entry(conn.make_entry(
            DN('o=ipaca'), objectclass=['top', 'organization'], o=['ipaca']))
        root = conn.get_entry(DN('o=ipaca'), ['o'])
        assert root.single_value['o'] == 'ipaca'
        assert dsinstance.ensure_ipaca_backend(conn) is False
        # userRoot still serves its suffix
        assert conn.get_entry(DN('dc=ipa,dc=test'), ['dc'])
        with pytest.raises(errors.NotFound):
            conn.get_entry(DN('cn=x,o=ipaca'), ['cn'])
