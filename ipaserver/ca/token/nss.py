#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""NSS softoken specifics: init string, password.conf, CKA_ID convention.

``doc/ng/ca-design.md`` 14.4 and 8.15. The softoken library is driven
directly through PKCS#11 with the NSS ``LibraryParameters`` init string
(``configdir='sql:<dir>' ...``); in FIPS mode the FIPS entry point
``FC_GetFunctionList`` is used, as NSS does. ``certutil``/``pk12util``
helpers write the token password to a private temporary file in the
``token:password`` format NSS tools accept and remove it in all cases.
Owner: W1-token.
"""

import contextlib
import grp
import logging
import os
import pwd
import shutil
import stat
import sys
import tempfile

from ipaplatform.paths import paths
from ipapython import ipautil

from ipaserver.ca import constants, errors
from ipaserver.ca.token.token import PKCS11Token
from ipaserver.ca.token.token import \
    key_id_for_public_key as _key_id_for_public_key

logger = logging.getLogger(__name__)

NSS_SOFTOKEN_LIBRARY = ('/usr/lib64/libsoftokn3.so' if sys.maxsize > 2 ** 32
                        else '/usr/lib/libsoftokn3.so')
NSS_INTERNAL_TOKEN_LABELS = ('NSS Certificate DB',
                             'NSS FIPS 140-2 Certificate DB')
#: names that designate the internal NSS key storage token
INTERNAL_TOKEN_NAMES = frozenset(('internal', 'Internal Key Storage Token')
                                 + NSS_INTERNAL_TOKEN_LABELS)
INTERNAL_TOKEN = 'internal'
HARDWARE_PREFIX = 'hardware-'
FIPS_ENABLED_FILE = '/proc/sys/crypto/fips_enabled'
MAX_SECRET_FILE = 65536
_FORBIDDEN_PATH_CHARS = frozenset("'\"\\\x00\n\r")


def _fips_enabled():
    try:
        with open(FIPS_ENABLED_FILE, 'r', encoding='ascii') as f:
            return f.read(8).strip() == '1'
    except OSError:
        return False


def nss_init_parameters(dbdir, read_only=False):
    """Return the softoken ``LibraryParameters`` for an sql: database.

    :raises CAValueError: for relative paths or paths with quotes,
        backslashes, blanks or control characters
    """
    if not isinstance(dbdir, str) or not os.path.isabs(dbdir) or \
            any(c in _FORBIDDEN_PATH_CHARS or ord(c) < 0x20 for c in dbdir):
        raise errors.CAValueError("unsupported NSS database path %r"
                                  % (dbdir,))
    flags = 'readOnly' if read_only else ''
    return ("configdir='sql:%s' certPrefix='' keyPrefix='' "
            "secmod='secmod.db' flags=%s" % (dbdir, flags)).encode('utf-8')


def _ipaca_ids():
    """Return ``(uid, gid)`` of the ipaca account or ``(None, None)``."""
    try:
        uid = pwd.getpwnam(constants.IPA_CA_UNIX_USER).pw_uid
    except KeyError:
        uid = None
    try:
        gid = grp.getgrnam(constants.IPA_CA_UNIX_GROUP).gr_gid
    except KeyError:
        gid = None
    return uid, gid


def _check_stat(path, st):
    if not stat.S_ISREG(st.st_mode):
        raise errors.TokenLoginError("secret file %s is not a regular file"
                                     % path)
    uid, gid = _ipaca_ids()
    owners = {0}
    if uid is not None:
        owners.add(uid)
    if st.st_uid not in owners:
        raise errors.TokenLoginError("secret file %s must be owned by root "
                                     "or ipaca" % path)
    mode = stat.S_IMODE(st.st_mode)
    if mode & (stat.S_IWGRP | stat.S_IRWXO):
        raise errors.TokenLoginError("secret file %s has unsafe mode %04o"
                                     % (path, mode))
    if mode & stat.S_IRGRP and (gid is None or st.st_gid != gid):
        raise errors.TokenLoginError("secret file %s is group readable by a "
                                     "group other than ipaca" % path)


def check_secret_file_permissions(path):
    """Reject unsafe secret files (``os.lstat``, design 8.15).

    Regular file, not a symlink, owned by root or ipaca, no group write,
    no other access, group read only for group ipaca.

    :raises TokenLoginError:
    """
    try:
        st = os.lstat(path)
    except OSError as e:
        raise errors.TokenLoginError("cannot access secret file %s: %s"
                                     % (path, e.strerror))
    if stat.S_ISLNK(st.st_mode):
        raise errors.TokenLoginError("secret file %s is a symbolic link"
                                     % path)
    _check_stat(path, st)


def read_secret_file(path, max_size=MAX_SECRET_FILE):
    """Read a secret file without a check-then-open race.

    Opens with ``O_RDONLY | O_NOFOLLOW | O_CLOEXEC`` and applies the
    checks of :func:`check_secret_file_permissions` to ``os.fstat`` of
    the same descriptor.

    :raises TokenLoginError:
    """
    if isinstance(max_size, bool) or not isinstance(max_size, int) or \
            max_size <= 0:
        raise errors.CAValueError("invalid max_size")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOCTTY
    try:
        fd = os.open(path, flags)
    except OSError as e:
        raise errors.TokenLoginError("cannot open secret file %s: %s"
                                     % (path, e.strerror))
    try:
        _check_stat(path, os.fstat(fd))
        chunks = []
        size = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            size += len(chunk)
            if size > max_size:
                raise errors.TokenLoginError("secret file %s is too large"
                                             % path)
            chunks.append(chunk)
        return b''.join(chunks)
    finally:
        os.close(fd)


def parse_password_conf(data):
    """Parse Dogtag ``password.conf`` content (``name=value`` lines).

    Values are stripped like ``ipaserver/install/dogtaginstance.py``
    does; empty lines and ``#`` comments are ignored; the first value of
    a duplicated name wins.
    """
    if isinstance(data, bytes):
        try:
            data = data.decode('utf-8')
        except UnicodeDecodeError:
            raise errors.TokenLoginError("password file is not UTF-8")
    result = {}
    for line in data.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if '=' not in line:
            raise errors.TokenLoginError("malformed line in password file")
        name, value = line.split('=', 1)
        name = name.strip()
        if name and name not in result:
            result[name] = value.strip()
    return result


def read_password_conf(path):
    """Parse a Dogtag ``password.conf`` (``name=value`` per line).

    :raises TokenLoginError: when missing, unreadable or too permissive
    """
    return parse_password_conf(read_secret_file(path))


def _token_entry(token_name):
    if token_name in INTERNAL_TOKEN_NAMES:
        return INTERNAL_TOKEN
    return HARDWARE_PREFIX + token_name


def token_pin(passwords, token_name):
    """Return the PIN bytes for ``internal`` or ``hardware-<token>``.

    :raises TokenLoginError: when the password file has no entry
    """
    if not isinstance(token_name, str) or not token_name:
        raise errors.CAValueError("invalid token name")
    entry = _token_entry(token_name)
    value = passwords.get(entry)
    if value is None:
        raise errors.TokenLoginError("no PIN for token %s (%s) in the "
                                     "password file" % (token_name, entry))
    return value.encode('utf-8')


def write_password_conf(path, passwords):
    """Write a Dogtag ``password.conf`` atomically with mode 0600.

    :param passwords: ``{name: value}`` (``internal``,
        ``hardware-<token>``)
    """
    lines = []
    for name in sorted(passwords):
        value = passwords[name]
        if not isinstance(name, str) or not name or '=' in name or \
                any(c in name for c in '\r\n#'):
            raise errors.CAValueError("invalid password entry name")
        if not isinstance(value, str) or any(c in value for c in '\r\n'):
            raise errors.CAValueError("invalid password value for %s"
                                      % name)
        lines.append('%s=%s\n' % (name, value))
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix='.password.', dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            fd = None
            f.write(''.join(lines))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        tmp = None
    finally:
        if fd is not None:
            os.close(fd)
        if tmp is not None:
            os.unlink(tmp)


def key_id_for_public_key(public_key):
    """NSS CKA_ID: SHA-1 of the RSA modulus or the EC public point."""
    return _key_id_for_public_key(public_key)


@contextlib.contextmanager
def tool_password_file(passwords, fips=None):
    """Yield a temporary password file for ``certutil``/``pk12util -k``.

    The file holds ``<token label>:<pin>`` lines (NSS tools match the
    token by label) in a private ``mkdtemp`` directory (0700, file 0600)
    that is removed when the block exits, also on errors.

    :param passwords: parsed ``password.conf``
    """
    if fips is None:
        fips = _fips_enabled()
    internal = NSS_INTERNAL_TOKEN_LABELS[1 if fips else 0]
    lines = []
    for name, value in sorted(passwords.items()):
        if name == INTERNAL_TOKEN:
            lines.append('%s:%s\n' % (internal, value))
        elif name.startswith(HARDWARE_PREFIX):
            lines.append('%s:%s\n' % (name[len(HARDWARE_PREFIX):], value))
    tmpdir = tempfile.mkdtemp(prefix='ipa-ca-nss-')
    try:
        os.chmod(tmpdir, 0o700)
        path = os.path.join(tmpdir, 'pwdfile.txt')
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(''.join(lines))
        yield path
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _plain_password_file(path, tmpdir):
    """Return a certutil ``-f`` file for *path* (password.conf or plain)."""
    text = read_secret_file(path).decode('utf-8', 'replace')
    lines = text.splitlines()
    if not any(line.split('=', 1)[0].strip() == INTERNAL_TOKEN
               for line in lines if '=' in line):
        return path
    pin = parse_password_conf(text).get(INTERNAL_TOKEN)
    target = os.path.join(tmpdir, 'pwdfile.txt')
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(pin + '\n')
    return target


def create_nss_database(dbdir, password_file):
    """Create an sql: NSS database with ``certutil -N`` (installer).

    :param password_file: Dogtag ``password.conf`` (the ``internal``
        entry is used) or a plain certutil password file
    :raises TokenError: when certutil fails or the database exists
    """
    nss_init_parameters(dbdir)
    if os.path.exists(os.path.join(dbdir, 'cert9.db')) or \
            os.path.exists(os.path.join(dbdir, 'key4.db')):
        raise errors.TokenError("NSS database %s already exists" % dbdir)
    os.makedirs(dbdir, mode=0o750, exist_ok=True)
    os.chmod(dbdir, 0o750)
    tmpdir = tempfile.mkdtemp(prefix='ipa-ca-nss-')
    try:
        os.chmod(tmpdir, 0o700)
        pwfile = _plain_password_file(password_file, tmpdir)
        result = ipautil.run([paths.CERTUTIL, '-N', '-d', 'sql:' + dbdir,
                              '-f', pwfile, '-@', pwfile],
                             raiseonerr=False, capture_output=True,
                             capture_error=True, cwd=tmpdir)
        if result.returncode != 0:
            raise errors.TokenError("certutil -N failed for %s: %s"
                                    % (dbdir, result.error_output.strip()))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    for name in ('cert9.db', 'key4.db', 'pkcs11.txt'):
        path = os.path.join(dbdir, name)
        if os.path.exists(path):
            os.chmod(path, 0o600)


def _run_tool(args, what):
    result = ipautil.run(args, raiseonerr=False, capture_output=True,
                         capture_error=True)
    if result.returncode != 0:
        raise errors.TokenError("%s failed: %s"
                                % (what, (result.error_output or
                                          result.output or '').strip()[:512]))
    return result


def set_trust(dbdir, nickname, trust_flags, password_file):
    """Set NSS trust flags (``certutil -M -t``), e.g. ``CT,C,C``."""
    nss_init_parameters(dbdir)
    if not isinstance(trust_flags, str) or \
            not all(c in 'pPcCTuw,' for c in trust_flags):
        raise errors.CAValueError("invalid trust flags %r" % (trust_flags,))
    with tool_password_file(read_password_conf(password_file)) as pwfile:
        _run_tool([paths.CERTUTIL, '-M', '-d', 'sql:' + dbdir, '-n',
                   nickname, '-t', trust_flags, '-f', pwfile],
                  'certutil -M')


def import_pkcs12(dbdir, pkcs12_data, pkcs12_password, password_file,
                  nickname=None):
    """Import a PKCS#12 blob into the NSS database with ``pk12util``.

    The blob and its password are written to a private temporary
    directory (0700/0600) that is removed afterwards, also on failure.

    :param nickname: optional new nickname of the imported certificate
    """
    nss_init_parameters(dbdir)
    if not isinstance(pkcs12_data, bytes) or not pkcs12_data:
        raise errors.CAValueError("PKCS#12 data must be bytes")
    if not isinstance(pkcs12_password, str):
        raise errors.CAValueError("PKCS#12 password must be str")
    with tool_password_file(read_password_conf(password_file)) as pwfile:
        tmpdir = os.path.dirname(pwfile)
        p12 = os.path.join(tmpdir, 'import.p12')
        p12pw = os.path.join(tmpdir, 'import.pwd')
        for path, data in ((p12, pkcs12_data),
                           (p12pw, pkcs12_password.encode('utf-8'))):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
        args = [paths.PK12UTIL, '-i', p12, '-d', 'sql:' + dbdir,
                '-k', pwfile, '-w', p12pw]
        if nickname is not None:
            args.extend(['-n', nickname])
        _run_tool(args, 'pk12util -i')


class NSSSoftToken(PKCS11Token):
    """Internal key storage token of the NSS softoken.

    :param config: :class:`ipaserver.ca.config.CAConfig`
    :raises TokenNotReady: when the database does not exist
    :raises TokenLoginError: for an unreadable password file or wrong PIN
    """

    def __init__(self, config, clock=None):
        token = config.token
        if token.token_name not in INTERNAL_TOKEN_NAMES:
            raise errors.ConfigError("[token] type nss needs token_name "
                                     "internal", section='token',
                                     key='token_name')
        self.dbdir = config.paths.token_dir
        for name in ('cert9.db', 'key4.db'):
            if not os.path.isfile(os.path.join(self.dbdir, name)):
                raise errors.TokenNotReady("NSS database %s does not exist"
                                           % self.dbdir)
        password_file = config.paths.password_file
        self.password_file = password_file

        def pin_provider():
            return token_pin(read_password_conf(password_file), INTERNAL_TOKEN)

        fips = _fips_enabled()
        super().__init__(
            token.module or NSS_SOFTOKEN_LIBRARY,
            NSS_INTERNAL_TOKEN_LABELS[::-1] if fips
            else NSS_INTERNAL_TOKEN_LABELS,
            pin_provider,
            init_parameters=nss_init_parameters(self.dbdir),
            session_pool_size=token.session_pool_size,
            generation_file=config.paths.token_generation_file,
            reload_check_interval=token.reload_check_interval,
            clock=clock,
            function_list_symbol='FC_GetFunctionList' if fips
            else 'C_GetFunctionList')

    def _token_aliases(self):
        return INTERNAL_TOKEN_NAMES | frozenset((self.label,))

    def set_trust(self, nickname, trust_flags):
        """Set NSS trust flags of a certificate (``certutil -M``)."""
        label = self._nickname(nickname)
        set_trust(self.dbdir, label, trust_flags, self.password_file)
        self._forget(label)
