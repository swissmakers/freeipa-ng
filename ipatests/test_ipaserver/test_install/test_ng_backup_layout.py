#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ipa-backup and ipa-restore on hosts with relocation links.

The container images link their configuration and state into the /data
volume (``/var/lib/ipa -> /data/var/lib/ipa``). ipa-backup stored such a
path as the link only (no CA token, keys or PIN in the full backup) and
ipa-restore failed with EXDEV: tar does not extract through a link to an
absolute path (T8-R3-F1). A full restore onto a reinstalled server kept
the KRA tracking requests of the new installation next to the restored
ones (T8-R3-F3).
"""

import io
import os
import subprocess
import tarfile
import types

import pytest

from ipaplatform.paths import paths
from ipapython import admintool
from ipaserver.install import ipa_backup
from ipaserver.install import ipa_restore


def make_tool(cls, *argv):
    cls.make_parser()
    options, args = cls.option_parser.parse_args(list(argv))
    return cls(options, args)


def write(path, text='x'):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def relocate(path, volume):
    """Move the directory or file ``path`` to ``volume`` + ``path`` and
    link it back, as the container image does."""
    target = volume + str(path)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    if os.path.lexists(str(path)):
        os.rename(str(path), target)
    else:
        os.makedirs(target)
    os.symlink(target, str(path))
    return target


class Layout:
    """A container-like file system below ``tmp_path``.

    ``root`` holds the logical paths, ``data`` and ``tmpvol`` the volumes.
    """

    def __init__(self, tmp_path):
        self.root = tmp_path / 'root'
        self.data = str(tmp_path / 'data')
        self.tmpvol = str(tmp_path / 'tmpvol')
        r = self.root

        write(r / 'var/lib/ipa/ca/alias/cert9.db', 'token')
        write(r / 'var/lib/ipa/ca/password.conf', 'pin')
        write(r / 'var/lib/ipa/ca/ipa-ca.keytab', 'keytab')
        write(r / 'var/lib/ipa/sysrestore/sysrestore.state', 'state')
        write(r / 'var/lib/ipa/backup/ipa-full-old/ipa-full.tar', 'old')
        write(r / 'var/lib/ipa/ng-migration/1/key4.db', 'dogtag')
        self.var_lib_ipa = relocate(r / 'var/lib/ipa', self.data)

        write(r / 'etc/ipa/default.conf', '[global]\nrealm = U.TEST\n')
        write(r / 'etc/ipa/ca/ipa-ca.conf', 'conf')
        relocate(r / 'etc/ipa', self.data)

        write(r / 'var/log/ipa-ca/audit.log', 'audit')
        relocate(r / 'var/log/ipa-ca', self.data)

        # /etc/systemd/system on the volume; multi-user.target.wants is a
        # link to container-ipa.target.wants (not a relocation), the wants
        # entries are links to the units
        write(r / 'usr/lib/systemd/system/ipa.service', '[Unit]')
        wants = r / 'etc/systemd/system/container-ipa.target.wants'
        wants.mkdir(parents=True)
        os.symlink(str(r / 'usr/lib/systemd/system/ipa.service'),
                   str(wants / 'ipa.service'))
        os.symlink(str(wants),
                   str(r / 'etc/systemd/system/multi-user.target.wants'))
        relocate(r / 'etc/systemd/system', self.data)
        self.wants_service = str(
            r / 'etc/systemd/system/multi-user.target.wants/ipa.service')

        # /var/lib/certmonger on the tmp volume, its requests on /data
        write(r / 'var/lib/certmonger/requests/20261024', 'request')
        relocate(r / 'var/lib/certmonger/requests', self.data)
        relocate(r / 'var/lib/certmonger', self.tmpvol)

        # a Dogtag link of the image on a volume without Dogtag
        (r / 'var/lib').mkdir(parents=True, exist_ok=True)
        os.symlink(self.data + str(r / 'var/lib/pki'), str(r / 'var/lib/pki'))

        # a host path without links
        write(r / 'etc/hosts', '127.0.0.1 localhost')

    def logical(self, rel):
        return str(self.root / rel)

    def physical(self, rel):
        return self.data + str(self.root / rel)


@pytest.fixture
def layout(tmp_path):
    return Layout(tmp_path)


def run_cmd(args, raiseonerr=True, cwd=None, **kwargs):
    """ipautil.run() stand-in that runs tar and gzip for real."""
    proc = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    if raiseonerr and proc.returncode:
        raise subprocess.CalledProcessError(proc.returncode, args)
    return types.SimpleNamespace(returncode=proc.returncode,
                                 error_log=proc.stderr)


def member_names(files_tar):
    with tarfile.open(files_tar, 'r:*') as archive:
        return {m.name.rstrip('/'): m for m in archive.getmembers()}


# ---------------------------------------------------------------------------
# relocation links
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('path, target, expected', [
    ('/var/lib/ipa', '/data/var/lib/ipa', '/data/var/lib/ipa'),
    ('/var/lib/ipa', '/data/var/lib/ipa/', '/data/var/lib/ipa'),
    ('/var/lib/certmonger', '/tmp/var/lib/certmonger',
     '/tmp/var/lib/certmonger'),
    ('/etc/named.conf', '/data/etc/named.conf', '/data/etc/named.conf'),
    # data links stay links
    ('/etc/systemd/system/multi-user.target.wants/ipa.service',
     '/usr/lib/systemd/system/ipa.service', None),
    ('/etc/systemd/system/multi-user.target.wants',
     '/etc/systemd/system/container-ipa.target.wants', None),
    ('/usr/share/ipa/html/ssbrowser.html',
     '../../../../etc/ipa/html/ssbrowser.html', None),
    ('/var/lib/ipa', '/var/lib/ipa', None),
])
def test_relocation_link_target(path, target, expected):
    assert ipa_backup.relocation_link_target(path, target) == expected


def test_relocation_target_needs_whole_path():
    assert ipa_backup.relocation_link_target(
        '/var/lib/ipa', '/data/myvar/lib/ipa') is None


def test_physical_path_without_links(tmp_path):
    write(tmp_path / 'etc/hosts')
    path = str(tmp_path / 'etc/hosts')
    assert ipa_backup.physical_path(path) == path
    missing = str(tmp_path / 'etc/missing')
    assert ipa_backup.physical_path(missing) == missing


def test_physical_path(layout):
    assert ipa_backup.physical_path(layout.logical('var/lib/ipa')) == \
        layout.var_lib_ipa
    assert ipa_backup.physical_path(layout.logical('var/lib/ipa/ca')) == \
        layout.physical('var/lib/ipa/ca')
    # the parent is resolved, the wants link itself stays a link
    service = ipa_backup.physical_path(layout.wants_service)
    assert service == layout.physical(
        'etc/systemd/system/container-ipa.target.wants/ipa.service')
    assert os.path.islink(service)
    assert ipa_backup.physical_path(layout.logical('var/lib/certmonger')) \
        == layout.tmpvol + layout.logical('var/lib/certmonger')


def test_physical_paths_follow_inner_relocation_links(layout):
    links = []
    result = ipa_backup.physical_paths(
        layout.logical('var/lib/certmonger'), links=links)
    certmonger = layout.tmpvol + layout.logical('var/lib/certmonger')
    assert result == [certmonger,
                      layout.physical('var/lib/certmonger/requests')]
    assert links == [os.path.join(certmonger, 'requests')]


def test_physical_paths_skip_dangling_links(layout):
    assert ipa_backup.physical_paths(layout.logical('var/lib/pki')) == []


def test_physical_paths_do_not_walk_excludes(layout):
    for name in ('var/lib/ipa/backup/inner', 'var/lib/ipa/ca/inner'):
        logical = layout.logical(name)
        os.makedirs(layout.tmpvol + logical)
        os.symlink(layout.tmpvol + logical, logical)
    links = []
    result = ipa_backup.physical_paths(
        layout.logical('var/lib/ipa'),
        excludes=[layout.physical('var/lib/ipa/backup')], links=links)
    assert links == [layout.physical('var/lib/ipa/ca/inner')]
    assert result == [layout.var_lib_ipa,
                      layout.tmpvol + layout.logical('var/lib/ipa/ca/inner')]


# ---------------------------------------------------------------------------
# ipa-backup
# ---------------------------------------------------------------------------

def make_backup(layout, tmp_path, monkeypatch, logs=False):
    monkeypatch.setattr(paths, 'IPA_BACKUP_DIR',
                        layout.logical('var/lib/ipa/backup'))
    monkeypatch.setattr(paths, 'IPA_NG_MIGRATION_DIR',
                        layout.logical('var/lib/ipa/ng-migration'))
    monkeypatch.setattr(ipa_backup, 'run', run_cmd)
    backup = make_tool(ipa_backup.Backup)
    backup.dir = str(tmp_path / 'work')
    os.makedirs(backup.dir)
    backup.dirs = [layout.logical('var/lib/ipa'),
                   layout.logical('var/lib/ipa/sysrestore'),
                   layout.logical('etc/ipa/ca'),
                   layout.logical('var/log/ipa-ca'),
                   layout.logical('var/lib/certmonger'),
                   layout.logical('var/lib/pki')]
    backup.files = [layout.logical('etc/ipa/default.conf'),
                    layout.wants_service,
                    layout.logical('etc/hosts')]
    backup.logs = []
    backup.required_dirs = [layout.logical('var/log/ipa-ca')]
    backup.file_backup(types.SimpleNamespace(logs=logs))
    return backup


def rel(path):
    return path.lstrip('/')


def test_backup_stores_content_behind_relocation_links(
        layout, tmp_path, monkeypatch):
    backup = make_backup(layout, tmp_path, monkeypatch)
    members = member_names(backup.tarfile)

    # the CA token, PIN and keytab, the CA configuration and audit log
    for name in ('var/lib/ipa/ca/alias/cert9.db',
                 'var/lib/ipa/ca/password.conf',
                 'var/lib/ipa/ca/ipa-ca.keytab',
                 'var/lib/ipa/sysrestore/sysrestore.state',
                 'etc/ipa/ca/ipa-ca.conf',
                 'etc/ipa/default.conf',
                 'var/log/ipa-ca/audit.log',
                 'var/lib/certmonger/requests/20261024'):
        assert rel(layout.physical(name)) in members, name
        member = members[rel(layout.physical(name))]
        # a path listed twice (sysrestore) is stored again as a hard link
        assert member.isfile() or member.islnk(), name
    # no member is stored as (or below) a relocation link
    assert ipa_restore.missing_relocated_members(members) == []
    for name, member in members.items():
        if member.issym():
            assert ipa_backup.relocation_link_target(
                '/' + name, member.linkname) is None, name
    certmonger_link = layout.tmpvol + layout.logical(
        'var/lib/certmonger/requests')
    assert rel(certmonger_link) not in members
    # data links stay links
    service = members[rel(layout.physical(
        'etc/systemd/system/container-ipa.target.wants/ipa.service'))]
    assert service.issym()
    assert service.linkname == layout.logical(
        'usr/lib/systemd/system/ipa.service')
    # paths without links keep their names
    assert rel(layout.logical('etc/hosts')) in members
    # the excludes apply to the physical paths
    assert not any('/backup/' in name or '/ng-migration' in name
                   for name in members)


def test_backup_without_links_keeps_arguments(tmp_path, monkeypatch):
    """On hosts without relocation links the tar command is unchanged."""
    write(tmp_path / 'var/lib/ipa/ca/alias/cert9.db')
    write(tmp_path / 'etc/ipa/default.conf')
    write(tmp_path / 'usr/lib/systemd/system/ipa.service')
    (tmp_path / 'wants').mkdir()
    service = str(tmp_path / 'wants/ipa.service')
    os.symlink(str(tmp_path / 'usr/lib/systemd/system/ipa.service'), service)
    calls = []

    def fake_run(args, raiseonerr=True):
        calls.append(args)
        return types.SimpleNamespace(returncode=0, error_log='')

    monkeypatch.setattr(ipa_backup, 'run', fake_run)
    backup = make_tool(ipa_backup.Backup)
    backup.dir = str(tmp_path)
    backup.dirs = [str(tmp_path / 'var/lib/ipa'), str(tmp_path / 'missing')]
    backup.files = [str(tmp_path / 'etc/ipa/default.conf'), service]
    backup.logs = []
    backup.required_dirs = [str(tmp_path / 'var/lib/ipa')]
    backup.file_backup(types.SimpleNamespace(logs=False))
    excludes = ['--exclude=%s' % paths.IPA_BACKUP_DIR,
                '--exclude=%s' % paths.IPA_NG_MIGRATION_DIR,
                '--xattrs', '--selinux']
    assert calls == [
        ['tar'] + excludes + ['-cf', backup.tarfile]
        + backup.dirs[:1] + backup.files,
        ['tar'] + excludes + ['--no-recursion', '-rf', backup.tarfile]
        + backup.required_dirs,
    ]


# ---------------------------------------------------------------------------
# ipa-restore
# ---------------------------------------------------------------------------

def make_restore(backup, tmp_path, monkeypatch):
    monkeypatch.setattr(ipa_backup, 'run', run_cmd)
    monkeypatch.setattr(ipa_restore, 'run', run_cmd)
    monkeypatch.setattr(paths, 'GZIP', 'gzip')
    backup.compress_file_backup()
    restore = make_tool(ipa_restore.Restore, '/backup')
    restore.dir = backup.dir
    return restore


def test_restore_recreates_content_behind_links(
        layout, tmp_path, monkeypatch, caplog):
    backup = make_backup(layout, tmp_path, monkeypatch)
    restore = make_restore(backup, tmp_path, monkeypatch)

    # the reinstalled server: another token, the links of the image
    token = layout.physical('var/lib/ipa/ca/alias/cert9.db')
    write(type(tmp_path)(token), 'other token')
    os.unlink(layout.physical('var/lib/ipa/ca/password.conf'))
    os.unlink(layout.physical('var/log/ipa-ca/audit.log'))
    os.unlink(layout.physical('var/lib/certmonger/requests/20261024'))

    restore.check_files_archive()
    restore.file_restore()

    assert 'Restoring files failed' not in caplog.text
    assert 'cross-device' not in caplog.text
    with open(token) as f:
        assert f.read() == 'token'
    with open(layout.logical('var/lib/ipa/ca/password.conf')) as f:
        assert f.read() == 'pin'
    with open(layout.logical('var/log/ipa-ca/audit.log')) as f:
        assert f.read() == 'audit'
    with open(layout.logical('var/lib/certmonger/requests/20261024')) as f:
        assert f.read() == 'request'
    # the links of the layout are still there
    for path in ('var/lib/ipa', 'etc/ipa', 'var/log/ipa-ca',
                 'etc/systemd/system', 'var/lib/certmonger'):
        assert os.path.islink(layout.logical(path)), path
    assert os.path.islink(layout.tmpvol + layout.logical(
        'var/lib/certmonger/requests'))
    assert os.path.islink(layout.wants_service)


@pytest.mark.parametrize('runtime', ['podman', None])
def test_restore_network_mounts(tmp_path, monkeypatch, runtime):
    restore = make_tool(ipa_restore.Restore, '/backup')
    restore.dir = str(tmp_path)
    with tarfile.open(tmp_path / 'files.tar', 'w:gz') as archive:
        for name in ('etc/hosts', 'etc/resolv.conf', 'data/etc/hosts'):
            archive.addfile(tarfile.TarInfo(name))
    monkeypatch.setattr(ipa_restore.tasks, 'detect_container', lambda: runtime)
    mounts = '1 2 3:4 /hosts /etc/hosts rw - tmpfs tmpfs rw\n'
    monkeypatch.setattr(ipa_restore, 'open',
                        lambda *a, **kw: io.StringIO(mounts), raising=False)
    monkeypatch.setattr(ipa_restore, 'run',
                        lambda args, **kw: run_cmd(args, cwd=tmp_path))
    restore.file_restore()
    assert (tmp_path / 'etc/hosts').exists() == (runtime is None)
    assert (tmp_path / 'etc/resolv.conf').exists()
    assert (tmp_path / 'data/etc/hosts').exists()


def test_restore_without_logs(layout, tmp_path, monkeypatch):
    backup = make_backup(layout, tmp_path, monkeypatch)
    restore = make_restore(backup, tmp_path, monkeypatch)
    # the ``var/log`` exclude matches the physical names too
    os.unlink(layout.physical('var/log/ipa-ca/audit.log'))
    os.unlink(layout.physical('var/lib/ipa/ca/password.conf'))
    restore.file_restore(nologs=True)
    assert not os.path.exists(layout.physical('var/log/ipa-ca/audit.log'))
    assert os.path.exists(layout.physical('var/lib/ipa/ca/password.conf'))


def test_restore_default_conf_physical(layout, tmp_path, monkeypatch):
    backup = make_backup(layout, tmp_path, monkeypatch)
    restore = make_restore(backup, tmp_path, monkeypatch)
    monkeypatch.setattr(paths, 'IPA_DEFAULT_CONF',
                        layout.logical('etc/ipa/default.conf'))
    restore.check_files_archive()
    confdir = restore.restore_default_conf()
    assert confdir == os.path.join(
        restore.dir, rel(layout.physical('etc/ipa')))
    with open(os.path.join(confdir, 'default.conf')) as f:
        assert 'U.TEST' in f.read()


def test_restore_default_conf_logical(tmp_path, monkeypatch):
    """Archives of hosts without links keep etc/ipa/default.conf."""
    root = tmp_path / 'root'
    write(root / 'etc/ipa/default.conf', '[global]\n')
    work = tmp_path / 'work'
    work.mkdir()
    subprocess.run(['tar', '-czf', str(work / 'files.tar'), '-C',
                    str(root), 'etc'], check=True)
    monkeypatch.setattr(ipa_restore, 'run', run_cmd)
    restore = make_tool(ipa_restore.Restore, '/backup')
    restore.dir = str(work)
    restore.check_files_archive()
    assert restore.restore_default_conf() == os.path.join(
        str(work), 'etc/ipa')
    assert (work / 'etc/ipa/default.conf').exists()
    assert restore.archive_member('/etc/ipa/default.conf') == \
        'etc/ipa/default.conf'


def link_archive(tmp_path, links, files=(), dirs=()):
    """files.tar with symbolic links {name: target}, regular files and
    directories."""
    files_tar = tmp_path / 'files.tar'
    with tarfile.open(str(files_tar), 'w:gz') as archive:
        for name in dirs:
            info = tarfile.TarInfo(name)
            info.type = tarfile.DIRTYPE
            archive.addfile(info)
        for name, target in links.items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            archive.addfile(info)
        for name in files:
            info = tarfile.TarInfo(name)
            info.size = 1
            archive.addfile(info, io.BytesIO(b'x'))
    return str(files_tar)


def test_missing_relocated_members(tmp_path):
    volume = str(tmp_path / 'data')
    ipa = str(tmp_path / 'var/lib/ipa')
    os.makedirs(volume + ipa)
    named = str(tmp_path / 'etc/named.conf')
    os.makedirs(volume + os.path.dirname(named))
    open(volume + named, 'w').close()
    links = {
        # the content behind the link is not in the archive
        rel(ipa): volume + ipa,
        # the content is in the archive
        rel(named): volume + named,
        # dangles on this host (Dogtag link of the image)
        rel(str(tmp_path / 'var/lib/pki')): volume + str(
            tmp_path / 'var/lib/pki'),
        # not a relocation
        'etc/systemd/system/multi-user.target.wants/ipa.service':
            '/usr/lib/systemd/system/ipa.service',
    }
    members = ipa_restore.read_files_archive(
        link_archive(tmp_path, links, [rel(volume + named)]))
    assert ipa_restore.missing_relocated_members(members) == ['/' + rel(ipa)]

    # a single file below the target, backed up by its physical path
    # (HTTPD_PASSWD_FILE_FMT of the container platform), is not the
    # directory
    members = ipa_restore.read_files_archive(link_archive(
        tmp_path, links, [rel(volume + named),
                          rel(volume + ipa + '/passwds/host-443-RSA')]))
    assert ipa_restore.missing_relocated_members(members) == ['/' + rel(ipa)]

    members = ipa_restore.read_files_archive(link_archive(
        tmp_path, links, [rel(volume + named),
                          rel(volume + ipa + '/ca/alias/cert9.db')],
        dirs=[rel(volume + ipa)]))
    assert ipa_restore.missing_relocated_members(members) == []


def test_restore_refuses_link_only_backup(tmp_path):
    """A backup of an older ipa-backup in the container (the links only)."""
    volume = str(tmp_path / 'data')
    ipa = str(tmp_path / 'var/lib/ipa')
    os.makedirs(volume + ipa)
    work = tmp_path / 'work'
    work.mkdir()
    link_archive(work, {rel(ipa): volume + ipa},
                 [rel(ipa + '/sysrestore/sysrestore.state')])
    restore = make_tool(ipa_restore.Restore, '/backup')
    restore.dir = str(work)
    with pytest.raises(admintool.ScriptError) as e:
        restore.check_files_archive()
    assert ipa in str(e.value)
    assert 'snapshot' in str(e.value)
    assert '--data' in str(e.value)


def test_run_checks_archive_before_files_are_touched():
    """run() reads files.tar (and refuses an incomplete one) right after
    the extraction, before services are stopped or files removed."""
    import inspect
    source = inspect.getsource(ipa_restore.Restore.run)
    check = source.index('self.check_files_archive()')
    assert check < source.index('self.restore_default_conf()')
    assert check < source.index("run([paths.IPACTL, 'stop']")
    assert check < source.index('self.remove_old_files()')


# ---------------------------------------------------------------------------
# T8-R3-F3: tracking requests of the reinstalled server
# ---------------------------------------------------------------------------

def test_cert_restore_prepare_stops_kra_tracking(monkeypatch):
    calls = []

    def instance(name):
        return types.SimpleNamespace(
            stop_tracking_certificates=lambda *a: calls.append(name),
            stop_tracking_certs=lambda *a: calls.append(name))

    monkeypatch.setattr(ipa_restore, 'api', types.SimpleNamespace(
        env=types.SimpleNamespace(realm='U.TEST')))
    monkeypatch.setattr(ipa_restore.cainstance, 'CAInstance',
                        lambda: instance('ca'))

    def kra(realm):
        assert realm == 'U.TEST'
        return instance('kra')

    monkeypatch.setattr(ipa_restore.krainstance, 'KRAInstance', kra)
    monkeypatch.setattr(ipa_restore.httpinstance, 'HTTPInstance',
                        lambda: instance('http'))
    monkeypatch.setattr(ipa_restore.dsinstance, 'DsInstance',
                        lambda: instance('ds'))
    monkeypatch.setattr(ipa_restore.krbinstance, 'KrbInstance',
                        lambda: instance('krb'))
    monkeypatch.setattr(ipa_restore.ipautil, 'backup_file', lambda f: None)
    monkeypatch.setattr(ipa_restore.tasks,
                        'remove_ca_certs_from_systemwide_ca_store',
                        lambda: calls.append('trust'))
    restore = make_tool(ipa_restore.Restore, '/backup')
    restore.cert_restore_prepare()
    assert calls == ['ca', 'kra', 'http', 'ds', 'krb', 'trust']
