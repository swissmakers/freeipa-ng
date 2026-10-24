#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``ipa-ca`` administration tool (``python3 -m ipaserver.ca.cli``).

Subcommands (``doc/ng/ca-design.md`` 19.3): ``status``,
``crl-generate`` (``--wait``/``--no-wait``, ``--takeover``, ``--force``),
``crl-status``, ``crl-release``, ``crl-verify``, ``offline-sign``,
``cert-fix``, ``timezone-check``, ``token`` (``list``, ``show``,
``import-cert``, ``delete-cert``, ``generation-bump``,
``export-for-replica``), ``export-key``, ``lwca-sync``, ``lwca``
(``key-status``, ``sync``), ``audit-verify``, ``config-check``, ``acme``
(``enable``, ``disable``, ``status``), ``pruning`` (``show``, ``set``,
``run``).

``offline-sign`` and ``cert-fix`` are equivalent to CA key access: they
need root (``cert-fix``) or root/ipaca (``offline-sign``), refuse to run
while ``ipa-ca.service`` runs unless ``--force`` and audit every
certificate with severity ``high`` and subject ``offline:<login>``
(design 10.7). Commands that only need the CA identity drop root
privileges to the ``ipaca`` account before they open the token or LDAP,
so files and LDAPI autobind behave as for the service. Exit codes: 0 ok,
1 error, 2 usage.

Owner: W3-ops.
"""

import argparse
import contextlib
import datetime
import getpass
import grp
import json
import logging
import os
import pwd
import re
import sys
import tempfile

from ipapython.dn import DN

from ipaserver.ca import clock as clock_mod
from ipaserver.ca import config as config_mod
from ipaserver.ca import constants
from ipaserver.ca import errors

logger = logging.getLogger(__name__)

__all__ = ['Command', 'Output', 'UsageError', 'COMMANDS', 'build_parser',
           'main']

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2

#: largest certificate, CSR or password file read (bytes)
MAX_INPUT_FILE = 1024 * 1024
#: ``--backdate`` upper bound
MAX_BACKDATE = 30 * 86400
_LOGIN_RE = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}$')
_UTC = clock_mod.UTC


class UsageError(errors.CAError):
    """Invalid combination of arguments (exit code 2)."""


# ---------------------------------------------------------------------------
# Output and helpers
# ---------------------------------------------------------------------------

def _json_default(value):
    if isinstance(value, datetime.datetime):
        return clock_mod.ensure_aware_utc(value).strftime(
            '%Y-%m-%dT%H:%M:%SZ')
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    if isinstance(value, (tuple, list)):
        return list(value)
    if isinstance(value, bytes):
        return value.hex()
    return str(value)


class Output:
    """The single place that writes to stdout/stderr (design 4.1)."""

    def __init__(self, stdout=None, stderr=None):
        self.stdout = stdout or sys.stdout
        self.stderr = stderr or sys.stderr

    def write(self, text=''):
        """Write one line to stdout."""
        self.stdout.write('%s\n' % text)

    def error(self, text):
        """Write an error line to stderr."""
        self.stderr.write('ipa-ca: error: %s\n' % text)

    def warning(self, text):
        """Write a warning line to stderr."""
        self.stderr.write('ipa-ca: warning: %s\n' % text)

    def json(self, value):
        """Write *value* as indented JSON."""
        self.write(json.dumps(value, indent=2, sort_keys=True,
                              default=_json_default))

    def fields(self, items, indent=''):
        """Write ``key: value`` lines (nested dicts indented)."""
        for key, value in items:
            if isinstance(value, dict):
                self.write('%s%s:' % (indent, key))
                self.fields(sorted(value.items()), indent + '  ')
                continue
            if isinstance(value, (list, tuple, set, frozenset)):
                value = ', '.join(_json_default(v) if not isinstance(v, str)
                                  else v for v in value) or '-'
            elif isinstance(value, datetime.datetime):
                value = _json_default(value)
            elif value is None:
                value = '-'
            self.write('%s%s: %s' % (indent, key, value))


def _service_ids():
    """``(uid, gid)`` of the ipaca account or ``(None, None)``."""
    try:
        uid = pwd.getpwnam(constants.IPA_CA_UNIX_USER).pw_uid
        gid = grp.getgrnam(constants.IPA_CA_UNIX_GROUP).gr_gid
    except KeyError:
        return None, None
    return uid, gid


def _require_root():
    if os.geteuid() != 0:
        raise errors.CAError("this command must be run as root")


def _require_privileged():
    euid = os.geteuid()
    uid, _gid = _service_ids()
    if euid != 0 and euid != uid:
        raise errors.CAError("this command must be run as root or %s"
                             % constants.IPA_CA_UNIX_USER)


def _drop_privileges():
    """root -> ipaca (irreversible); no-op for other users or without the
    account."""
    if os.geteuid() != 0:
        return False
    uid, gid = _service_ids()
    if uid is None:
        logger.debug("no %s account; keeping root privileges",
                     constants.IPA_CA_UNIX_USER)
        return False
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)
    logger.debug("dropped privileges to %s", constants.IPA_CA_UNIX_USER)
    return True


@contextlib.contextmanager
def _as_service_identity():
    """Act with the ipaca account's effective ids inside the block.

    Unlike :func:`_drop_privileges` this is reversible: root keeps its
    real and saved uid, so a command can do one step as root again
    (:func:`_as_root_again`). LDAPI autobind takes the peer credentials
    at ``connect()``, so connections opened inside the block bind as the
    CA service (``ipa-ca/<host>``) and files created inside it belong to
    ipaca. Yields False (and changes nothing) when not running as root or
    without the account.
    """
    if os.geteuid() != 0:
        yield False
        return
    uid, gid = _service_ids()
    if uid is None:
        yield False
        return
    egid = os.getegid()
    groups = os.getgroups()
    try:
        members = os.getgrouplist(constants.IPA_CA_UNIX_USER, gid)
    except (KeyError, OSError):
        members = [gid]
    os.setgroups(members)
    os.setegid(gid)
    try:
        os.seteuid(uid)
        try:
            yield True
        finally:
            os.seteuid(0)
    finally:
        os.setegid(egid)
        os.setgroups(groups)


@contextlib.contextmanager
def _as_root_again():
    """Root's effective ids for one step inside
    :func:`_as_service_identity` (no-op elsewhere)."""
    euid, egid = os.geteuid(), os.getegid()
    if euid == 0 or os.getuid() != 0:
        yield
        return
    os.seteuid(0)
    try:
        os.setegid(os.getgid())
        try:
            yield
        finally:
            os.setegid(egid)
    finally:
        os.seteuid(euid)


def login_name():
    """Login of the operator for audit subjects (``SUDO_USER`` when root
    runs through sudo)."""
    sudo = os.environ.get('SUDO_USER')
    if os.getuid() == 0 and sudo and _LOGIN_RE.match(sudo):
        return sudo
    try:
        name = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return 'uid%d' % os.getuid()
    return name if _LOGIN_RE.match(name) else 'uid%d' % os.getuid()


def _read_input(path):
    """Read a bounded input file (``-`` reads stdin)."""
    if path == '-':
        data = sys.stdin.buffer.read(MAX_INPUT_FILE + 1)
    else:
        with open(path, 'rb') as f:
            data = f.read(MAX_INPUT_FILE + 1)
    if len(data) > MAX_INPUT_FILE:
        raise errors.CAValueError("%s is too large" % path)
    return data


def load_certificate(data):
    """DER of the first certificate in PEM or DER *data*."""
    from cryptography import x509 as crypto_x509
    from cryptography.hazmat.primitives import serialization
    try:
        if data.lstrip().startswith(b'-----'):
            cert = crypto_x509.load_pem_x509_certificate(data)
        else:
            cert = crypto_x509.load_der_x509_certificate(data)
    except ValueError as e:
        raise errors.CAValueError("not a certificate: %s" % e)
    return cert.public_bytes(serialization.Encoding.DER)


def _cert_pem(cert_der):
    from cryptography import x509 as crypto_x509
    from cryptography.hazmat.primitives import serialization
    return crypto_x509.load_der_x509_certificate(cert_der).public_bytes(
        serialization.Encoding.PEM)


def _cert_summary(cert_der):
    from cryptography import x509 as crypto_x509
    from ipaserver.ca import codec
    cert = crypto_x509.load_der_x509_certificate(cert_der)
    issuer, subject = codec.cert_name_ders(cert_der)
    not_before, not_after = codec.cert_validity(cert)
    return {'serial': '0x%x' % cert.serial_number,
            'subject': codec.dn_string(subject),
            'issuer': codec.dn_string(issuer),
            'not_before': not_before, 'not_after': not_after}


def _write_private(path, data, mode=0o600):
    """Write *data* to *path* atomically with *mode* (O_EXCL temp file)."""
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix='.ipa-ca.', dir=directory)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb') as f:
            fd = None
            f.write(data)
        os.replace(tmp, path)
        tmp = None
    finally:
        if fd is not None:
            os.close(fd)
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


def _read_password(args, confirm=True):
    """Export password from ``--password-file`` (first line) or a
    prompt."""
    if getattr(args, 'password_file', None):
        data = _read_input(args.password_file)
        password = data.decode('utf-8').splitlines()[0] if data else ''
    else:
        if not sys.stdin.isatty():
            raise UsageError("no terminal: pass --password-file")
        password = getpass.getpass('PKCS#12 export password: ')
        if confirm and getpass.getpass('Repeat the password: ') != \
                password:
            raise errors.CAValueError("the passwords do not match")
    if len(password) < 8 or any(c in password for c in '\r\n\x00'):
        raise errors.CAValueError("the export password must have at least "
                                  "8 characters and no line breaks")
    return password


def _audit(runtime, event, subject, outcome, severity=None, **attrs):
    """Write an audit record; failures raise (key-equivalent operations
    fail closed)."""
    try:
        runtime.audit.log(event, subject, outcome, severity=severity,
                          **attrs)
    except errors.CAValueError:
        raise
    except Exception as e:
        logger.debug("audit failure", exc_info=True)
        raise errors.CAError("cannot write the audit record: %s" % e)


def _refuse_if_service_runs(runtime, args):
    from ipaserver.ca import worker
    if worker.worker_running(runtime.config) and not args.force:
        raise errors.CAError("ipa-ca.service is running; stop it first or "
                             "pass --force")


# ---------------------------------------------------------------------------
# Command framework
# ---------------------------------------------------------------------------

class Command:
    """One subcommand.

    :cvar root_only: needs root (and keeps root privileges)
    :cvar privileged: needs root or ipaca
    :cvar keep_root: do not drop root privileges to ipaca
    :cvar needs_runtime: build a :class:`~ipaserver.ca.runtime.Runtime`
    """

    name = None
    help = None
    aliases = ()
    root_only = False
    privileged = True
    keep_root = False
    needs_runtime = True

    def __init__(self):
        self.out = Output()
        #: ``callable(config) -> Runtime`` (set by :func:`main`)
        self.runtime_factory = _default_runtime

    def add_arguments(self, parser):
        """Register arguments on an argparse sub-parser."""

    def requires_root(self, args):
        """True when this invocation must run as root."""
        return self.root_only

    def keeps_root(self, args):
        """True when this invocation keeps root privileges."""
        return self.keep_root or self.requires_root(args)

    def prepare(self, config, args):
        """Read input files while the caller's privileges are still in
        effect (before the drop to ipaca): an operator's file below
        ``/root`` must not fail with EACCES."""

    def run(self, runtime, args):
        """Execute; returns the exit code."""
        raise NotImplementedError


def _add_json(parser):
    parser.add_argument('--json', action='store_true',
                        help='machine-readable output')


class StatusCommand(Command):
    """Configuration, token, host CA, roles, CRL, LDAP and worker."""

    name = 'status'
    help = 'show the state of the CA on this server'
    privileged = False

    def add_arguments(self, parser):
        _add_json(parser)

    def prepare(self, config, args):
        # /var/lib/ipa/ra-agent.pem is root:ipaapi 0440
        args.ra_agent_der = None
        try:
            args.ra_agent_der = load_certificate(_read_input(
                config.paths.ra_agent_cert))
        except (OSError, errors.CAError) as e:
            logger.debug("RA certificate not readable: %s", e)

    def run(self, runtime, args):
        report = collect_status(runtime,
                                ra_cert=getattr(args, 'ra_agent_der', None))
        if args.json:
            self.out.json(report)
        else:
            self.out.fields(sorted(report.items()))
        return EXIT_OK if report['healthy'] else EXIT_ERROR


def _host_nickname(config):
    """Nickname of the host CA key (``token:`` prefix on an HSM)."""
    if config.token.type == 'pkcs11':
        return '%s:%s' % (config.token.token_name,
                          constants.CA_SIGNING_NICKNAME)
    return constants.CA_SIGNING_NICKNAME


def _format_cron(schedule):
    if schedule is None:
        return '-'
    return ' '.join('*' if field is None else ','.join(str(n) for n in field)
                    for field in schedule)


def _probe(report, key, func):
    try:
        report[key] = func()
        return True
    except Exception as e:
        logger.debug("status probe %s failed", key, exc_info=True)
        report[key] = {'error': str(e) or type(e).__name__}
        return False


def _bundle_certificates(path):
    """DER certificates of a PEM bundle, or None when unreadable."""
    from cryptography import x509 as crypto_x509
    from cryptography.hazmat.primitives import serialization
    try:
        with open(path, 'rb') as f:
            data = f.read(4 * MAX_INPUT_FILE)
        return [c.public_bytes(serialization.Encoding.DER)
                for c in crypto_x509.load_pem_x509_certificates(data)]
    except (OSError, ValueError) as e:
        logger.debug("CA bundle %s not readable: %s", path, e)
        return None


def _host_ca_consistency(runtime, cert_der, info):
    """Compare the token's host CA certificate with ``cn=ca_renewal`` and
    ``[paths] ca_bundle``; returns the problems found (T8-F5)."""
    problems = []
    serial = info['serial']
    info['ldap_match'] = None
    stored = None
    try:
        stored = runtime.repositories.mirror.renewal_certificate(
            constants.CA_SIGNING_NICKNAME)
    except errors.CAError as e:
        logger.debug("cn=ca_renewal not readable: %s", e)
    if stored is not None:
        info['ldap_match'] = stored == cert_der
        if not info['ldap_match']:
            problems.append(
                'the token holds CA certificate %s, cn=%s,%s holds %s '
                '(import the current certificate: ipa-certupdate)'
                % (serial, constants.CA_SIGNING_NICKNAME,
                   constants.CA_RENEWAL_CONTAINER,
                   _cert_summary(stored)['serial']))
    bundle = _bundle_certificates(runtime.config.paths.ca_bundle)
    info['bundle_match'] = None if bundle is None else cert_der in bundle
    if info['bundle_match'] is False:
        problems.append('%s does not contain the token\'s CA certificate %s'
                        % (runtime.config.paths.ca_bundle, serial))
    return problems


def _ra_agent_state(runtime, ra_cert):
    """The RA certificate must map to an agent in ``ou=people,o=ipaca``
    (the framework's ``certUserDBAuthMgr`` login)."""
    if ra_cert is None:
        return {'checked': False}
    summary = _cert_summary(ra_cert)
    user = runtime.repositories.users.find_by_certificate(ra_cert)
    state = {'checked': True, 'serial': summary['serial'],
             'not_after': summary['not_after'],
             'user': user.uid if user is not None else None}
    if user is None:
        state['problem'] = (
            'no agent in %s holds the RA certificate %s (%s): the '
            'framework cannot log in to the CA; run ipa-cert-fix'
            % (constants.PEOPLE_DN, summary['serial'],
               runtime.config.paths.ra_agent_cert))
    return state


def collect_status(runtime, ra_cert=None):
    """Return the ``ipa-ca status`` report; ``healthy`` is False when
    LDAP, the token, the host CA certificate (also when it differs from
    ``cn=ca_renewal`` or the CA bundle), the RA agent mapping or R-T1 is
    not fine.

    :param ra_cert: DER of the RA certificate (read by the caller while
        it may still read ``ra-agent.pem``) or None to skip that check
    """
    from ipaserver.ca import worker
    config = runtime.config
    general = config.general
    report = {'config': {
        'path': config.source_path, 'host': general.host,
        'realm': general.realm, 'token': config.token.type,
        'dogtag_timezone': _json_default(
            getattr(config.timezone, 'key', None) or str(config.timezone)),
    }}
    healthy = True

    def ldap_state():
        roles = runtime.repositories.roles
        servers = roles.ca_servers()
        return {
            'reachable': True,
            'ca_servers': sorted(servers),
            'ng_ca_servers': roles.ng_ca_servers(),
            'dogtag_ca_servers': roles.dogtag_ca_servers(),
        }
    ldap_ok = _probe(report, 'ldap', ldap_state)
    healthy &= ldap_ok

    def host_ca():
        token = runtime.token
        nickname = _host_nickname(config)
        cert_der = token.get_certificate(nickname)
        info = _cert_summary(cert_der)
        now = runtime.clock.now()
        info['nickname'] = nickname
        info['key_present'] = token.has_private_key(nickname)
        info['days_left'] = (info['not_after'] - now).days
        info['valid'] = info['not_before'] <= now < info['not_after']
        info['problems'] = _host_ca_consistency(runtime, cert_der, info) \
            if ldap_ok else []
        return info
    if _probe(report, 'host_ca', host_ca):
        healthy &= bool(report['host_ca']['valid'] and
                        report['host_ca']['key_present'] and
                        not report['host_ca']['problems'])
    else:
        healthy = False
    if ldap_ok and ra_cert is not None:
        if _probe(report, 'ra_agent',
                  lambda: _ra_agent_state(runtime, ra_cert)):
            healthy &= 'problem' not in report['ra_agent']
        else:
            healthy = False
    if ldap_ok:
        def roles():
            repos = runtime.repositories.roles
            host = general.host.lower()
            return {
                'crl_generation_master': runtime.crl.is_generation_master(),
                'renewal_master': repos.renewal_master(),
                'lwca_renewer': repos.lwca_renewer(),
                'ng_marker': host in repos.ng_ca_servers(),
            }
        _probe(report, 'roles', roles)
        if _probe(report, 'crl', runtime.crl.status):
            this_update = report['crl'].get('this_update')
            if this_update is not None:
                report['crl']['age_seconds'] = int(
                    (runtime.clock.now() - this_update).total_seconds())
        if _probe(report, 'timezone',
                  lambda: runtime.ca.check_timezone()):
            healthy &= bool(report['timezone'].get('ok'))
        else:
            healthy = False
        _probe(report, 'acme', lambda: {
            'enabled': runtime.acme.is_enabled()})
    health = worker.read_health(config)
    report['worker'] = {
        'running': worker.worker_running(config),
        'pid': health.get('pid') if health else None,
        'updated': health.get('updated') if health else None,
        'timezone_ok': health.get('timezone_ok') if health else None,
        'failing_jobs': sorted(
            name for name, job in (health or {}).get('jobs', {}).items()
            if isinstance(job, dict) and job.get('failures')),
    }
    report['healthy'] = bool(healthy)
    return report


#: status attributes that hold one value unless a replication conflict
#: left more (design 13.4): (report key, repository, attribute)
REPLICATED_STATUS_ATTRIBUTES = (
    ('certificates', 'certs', 'certStatus'),
    ('requests', 'requests', 'requestState'),
    ('crl', 'crl', 'crlNumber'),
)
#: what a read of the record does about the conflict
_CONFLICT_HANDLING = {
    'certificates': 'repaired by a read of the record (--repair)',
    'requests': 'repaired by a read of the record (--repair)',
    'crl': 'read as the highest number, collapsed by the next CRL',
}


def _conflicts(runtime, limit):
    repos = runtime.repositories
    report = {}
    for key, repo_name, attr in REPLICATED_STATUS_ATTRIBUTES:
        found = getattr(repos, repo_name).find_multi_valued(attr,
                                                            limit=limit)
        report[key] = [
            {'dn': str(dn),
             'values': sorted(v.decode('utf-8', 'replace') for v in values)}
            for dn, values in found]
    return report


def _repair_conflicts(runtime, report):
    """Read every conflicting certificate and request record; ``get``
    replaces the values with the resolved one (design 13.4)."""
    repos = runtime.repositories
    for key, repo in (('certificates', repos.certs),
                      ('requests', repos.requests)):
        for item in report[key]:
            try:
                repo.get(int(DN(item['dn'])[0].value))
            except (ValueError, errors.EntryNotFound) as e:
                logger.info("%s: not repaired: %s", item['dn'], e)


def collect_replication_conflicts(runtime, limit=100, repair=False):
    """Return the ``ipa-ca replication-check`` report.

    ``certStatus``, ``requestState`` and ``crlNumber`` are not
    SINGLE-VALUE; two servers that change one within the replication
    delay can leave several values (``Repository.find_multi_valued``).
    With *repair* the certificate and request records found are read,
    which collapses their values, and the search runs again.

    :returns: ``{'certificates': [...], 'requests': [...], 'crl': [...],
        'conflicts': int, 'handling': {...}}``; every item is ``{'dn',
        'values'}``
    """
    report = _conflicts(runtime, limit)
    if repair and (report['certificates'] or report['requests']):
        _repair_conflicts(runtime, report)
        report = dict(_conflicts(runtime, limit),
                      repaired_from=sum(len(report[key]) for key in
                                        ('certificates', 'requests')))
    report['conflicts'] = sum(len(report[key]) for key, _repo, _attr in
                              REPLICATED_STATUS_ATTRIBUTES)
    report['handling'] = dict(_CONFLICT_HANDLING)
    return report


class ReplicationCheckCommand(Command):
    """Records with several status values (replication conflicts)."""

    name = 'replication-check'
    help = ('find certificate, request and CRL records that replication '
            'left with several status values')

    def add_arguments(self, parser):
        _add_json(parser)
        parser.add_argument('--limit', type=int, default=100,
                            help='report at most LIMIT records of each '
                                 'kind (default 100)')
        parser.add_argument('--repair', action='store_true',
                            help='read the certificate and request records '
                                 'found, which keeps the resolved value')

    def run(self, runtime, args):
        if args.limit < 1:
            raise errors.CAValueError("--limit must be positive")
        report = collect_replication_conflicts(runtime, limit=args.limit,
                                               repair=args.repair)
        if args.json:
            self.out.json(report)
        else:
            for key, _repo, attr in REPLICATED_STATUS_ATTRIBUTES:
                self.out.write('%s (%s): %d' % (key, attr,
                                                len(report[key])))
                for item in report[key]:
                    self.out.write('  %s: %s' % (item['dn'],
                                                 ', '.join(item['values'])))
                if report[key]:
                    self.out.write('  %s' % _CONFLICT_HANDLING[key])
        return EXIT_ERROR if report['conflicts'] else EXIT_OK


class CRLGenerateCommand(Command):
    """Generate MasterCRL now (``updateCRL`` equivalent)."""

    name = 'crl-generate'
    help = 'generate the CRL now (CRL generation master)'

    def add_arguments(self, parser):
        wait = parser.add_mutually_exclusive_group()
        wait.add_argument('--wait', dest='wait', action='store_true',
                          default=True,
                          help='generate synchronously (default)')
        wait.add_argument('--no-wait', dest='wait', action='store_false',
                          help='let the worker generate within '
                               '[crl] check_interval')
        parser.add_argument('--takeover', action='store_true',
                            help='acknowledge a CRL written by a disabled '
                                 'Dogtag generator (R-C2)')
        parser.add_argument('--force', action='store_true',
                            help='generate although this server is not '
                                 'the CRL generation master')

    def run(self, runtime, args):
        from ipaserver.ca import crl as crl_mod
        generator = runtime.crl
        if args.takeover:
            generator.take_over()
            self.out.write('Foreign CRL acknowledged')
        if not args.wait:
            if args.force:
                raise UsageError("--force needs --wait")
            outcome = generator.update(wait=False, subject=login_name())
            self.out.write('CRL update: %s' % outcome.status)
            if outcome.error:
                self.out.error(outcome.error)
            return EXIT_OK if outcome.status == crl_mod.CRL_UPDATE_SCHEDULED \
                else EXIT_ERROR
        try:
            result = generator.generate(reason='manual',
                                        subject=login_name(),
                                        force=args.force)
        except crl_mod.ForeignCRLWriter as e:
            self.out.error('%s (acknowledge with --takeover after the '
                           'Dogtag generator was disabled)' % e)
            return EXIT_ERROR
        except crl_mod.CRLUpdateInProgress as e:
            self.out.error(str(e))
            return EXIT_ERROR
        except crl_mod.CRLGenerationRefused as e:
            self.out.error(str(e))
            return EXIT_ERROR
        self.out.fields([('CRL number', result.crl_number),
                         ('entries', result.entries),
                         ('thisUpdate', result.this_update),
                         ('nextUpdate', result.next_update),
                         ('published', result.published_path)])
        if result.publish_error:
            self.out.warning('publishing failed: %s' % result.publish_error)
            return EXIT_ERROR
        return EXIT_OK


class CRLStatusCommand(Command):
    """``CRLGenerator.status()``."""

    name = 'crl-status'
    help = 'show the CRL state (number, dates, writer, guards)'
    privileged = False

    def add_arguments(self, parser):
        _add_json(parser)

    def run(self, runtime, args):
        status = runtime.crl.status()
        if args.json:
            self.out.json(status)
        else:
            self.out.fields(sorted(status.items()))
        bad = status.get('foreign_writer') or status.get('stale')
        return EXIT_ERROR if bad else EXIT_OK


class CRLReleaseCommand(Command):
    """Hand the CRL role over to a Dogtag server (R-C1 steps 1-3)."""

    name = 'crl-release'
    help = 'final CRL, remove this server\'s CRL generation flag'
    root_only = True
    keep_root = True

    def add_arguments(self, parser):
        parser.add_argument('--mark-new', action='store_true',
                            help='only rewrite firstUnsaved: -2 (repair)')
        _add_json(parser)

    def run(self, runtime, args):
        # The final CRL and the cache marker are written as the CA service
        # (modifiersName ipa-ca/<host>, files and the crl.lock owned by
        # ipaca); only the removal of the crlGenerationMaster flag needs
        # root's LDAPI identity (cn=Directory Manager). A final CRL written
        # as Directory Manager made the next ng master's foreign-writer
        # guard report a Dogtag writer (T2-F3), and a crl.lock created as
        # root locked the service out of CRL generation (T8-F4).
        from ipaserver.ca import crl as crl_mod
        subject = login_name()

        def remove_flag(host):
            with _as_root_again():
                runtime.repositories.roles.set_crl_generation_master(
                    host, False)

        with _as_service_identity() as switched:
            service = self.runtime_factory(runtime.config) if switched \
                else runtime
            try:
                result = service.crl.release(
                    mark_new_only=args.mark_new, subject=subject,
                    remove_flag=remove_flag if switched else None)
            except crl_mod.CRLGenerationRefused as e:
                self.out.error(str(e))
                return EXIT_ERROR
            finally:
                if service is not runtime:
                    service.close()
        _chown_state(runtime.config, (crl_mod.STATE_FILE_NAME,))
        if args.json:
            self.out.json(result)
        else:
            self.out.fields(sorted(result.items()))
            if result.get('flag_removed'):
                self.out.write('Restart the Dogtag CRL generator now and '
                               'run "ipa-ca crl-verify" against its CRL.')
        return EXIT_OK


def _chown_state(config, names_):
    """Give state files written as root back to ipaca."""
    if os.geteuid() != 0:
        return
    uid, gid = _service_ids()
    if uid is None:
        return
    for name in names_:
        path = os.path.join(config.paths.state_dir, name)
        with contextlib.suppress(FileNotFoundError):
            os.chown(path, uid, gid, follow_symlinks=False)


class CRLVerifyCommand(Command):
    """R-C1 step 5: every revoked certificate is on the CRL."""

    name = 'crl-verify'
    help = 'check the current MasterCRL against the revoked records'

    def add_arguments(self, parser):
        _add_json(parser)

    def run(self, runtime, args):
        report = runtime.crl.verify_published()
        if args.json:
            self.out.json(report)
        else:
            shown = dict(report)
            for key in ('missing', 'reason_mismatch', 'unexpected',
                        'other_issuer', 'pending', 'expired', 'unknown'):
                shown[key] = ['0x%x' % s for s in report.get(key, ())]
            self.out.fields(sorted(shown.items()))
        return EXIT_OK if report.get('ok') else EXIT_ERROR


# -- offline signing ---------------------------------------------------------

class _TokenAuthority:
    """Issuing CA taken from the token only (no LDAP needed)."""

    def __init__(self, runtime, authority_id=None):
        config = runtime.config
        self.config = config
        self.token = runtime.token
        if authority_id is None:
            label = constants.CA_SIGNING_NICKNAME
        else:
            try:
                authority_id = constants.normalize_authority_id(
                    authority_id)
            except ValueError:
                raise UsageError("invalid authority id %r"
                                 % (authority_id,))
            label = constants.lwca_nickname(authority_id)
        if config.token.type == 'pkcs11':
            label = '%s:%s' % (config.token.token_name, label)
        self.authority_id = authority_id
        self.nickname = label
        try:
            self.certificate = self.token.get_certificate(label)
        except errors.KeyNotFound:
            raise errors.CAError("the certificate %r is not on the token"
                                 % label)
        if not self.token.has_private_key(label):
            raise errors.CAError("the signing key %r is not on the token"
                                 % label)
        from ipaserver.ca import codec
        self.subject = codec.cert_name_ders(self.certificate)[1]

    def signer(self):
        from ipaserver.ca.x509 import algorithms
        key = self.token.get_private_key(self.nickname)
        algorithm = algorithms.select_signing_algorithm(
            key.public_key, None, self.config.ca.signing_algorithm)
        return self.token.signer(self.nickname, algorithm)


def renew_from_certificate(runtime, old_der, authority, now,
                           backdate=0, validity_days=None):
    """Re-issue *old_der* (same subject, key and extensions) with a new
    RSNv3 serial and validity, signed by *authority* (offline renewal,
    ``ipa-cert-fix``).

    The validity keeps the old duration (or *validity_days*), starts
    *backdate* seconds before *now* and is clamped to the issuing CA's
    ``notAfter``. An AuthorityKeyIdentifier is refreshed to the current
    CA key. CA certificates are refused (``ipa-cacert-manage``).

    :returns: DER certificate
    """
    from cryptography import x509 as crypto_x509
    from ipaserver.ca import codec
    from ipaserver.ca.engine import new_serial_number
    from ipaserver.ca.x509 import names
    from ipaserver.ca.x509 import verify as x509_verify
    from ipaserver.ca.x509.cert import (
        CertificateAssembler, Extension, certinfo_from_certificate)
    try:
        old = crypto_x509.load_der_x509_certificate(old_der)
    except ValueError as e:
        raise errors.CAValueError("invalid certificate: %s" % e)
    issuer, _subject = codec.cert_name_ders(old_der)
    if not names.names_equal(issuer, authority.subject):
        raise errors.CAError("the certificate was not issued by %s"
                             % codec.dn_string(authority.subject))
    try:
        basic = old.extensions.get_extension_for_class(
            crypto_x509.BasicConstraints).value
    except crypto_x509.ExtensionNotFound:
        basic = None
    if basic is not None and basic.ca:
        raise errors.CAError("CA certificates are renewed with "
                             "ipa-cacert-manage, not offline")
    info = certinfo_from_certificate(old_der)
    info.serial_number = new_serial_number()
    info.issuer = authority.subject
    info.signature_algorithm = None
    now = clock_mod.ensure_aware_utc(now).replace(microsecond=0)
    old_before, old_after = codec.cert_validity(old)
    if validity_days is not None:
        duration = datetime.timedelta(days=validity_days)
    else:
        duration = old_after - old_before
    not_before = now - datetime.timedelta(seconds=backdate)
    not_after = not_before + duration
    ca_after = codec.cert_validity(crypto_x509.load_der_x509_certificate(
        authority.certificate))[1]
    if not_after > ca_after:
        logger.warning("validity clamped to the CA notAfter %s", ca_after)
        not_after = ca_after
    if not_after <= now:
        raise errors.CAError("the issuing CA certificate expires before "
                             "the renewed certificate would be valid")
    info.not_before = not_before
    info.not_after = not_after
    ski = x509_verify.subject_key_identifier(authority.certificate)
    if ski:
        aki = Extension.from_extension_type(
            crypto_x509.AuthorityKeyIdentifier(ski, None, None))
        info.extensions = [aki if e.oid == aki.oid else e
                           for e in info.extensions]
    return CertificateAssembler().assemble(info, authority.signer())


def _record_or_ldif(runtime, out, cert_der, profile_id, old_serial=None,
                    ldif_path=None, now=None):
    """Store the certificate record; with LDAP down write a replay LDIF.

    :returns: True when stored in LDAP
    """
    from cryptography import x509 as crypto_x509
    from ipaserver.ca import codec
    certs = runtime.repositories.certs
    serial = crypto_x509.load_der_x509_certificate(cert_der).serial_number
    try:
        certs.add(cert_der, constants.SYSTEM_UID, None, profile_id)
    except errors.StorageUnavailable as e:
        out.warning('LDAP is not reachable (%s); the certificate record '
                    'must be replayed from LDIF' % e)
    else:
        if old_serial is not None:
            try:
                certs.link_renewal(old_serial, serial)
            except errors.EntryNotFound:
                logger.info("no record of 0x%x to link", old_serial)
            except errors.StorageError as e:
                out.warning('cannot link the renewal of 0x%x: %s'
                            % (old_serial, e))
        return True
    import io
    import ldif
    from ipapython.dn import DN
    attrs = codec.cert_record_attributes(
        cert_der, runtime.config.timezone, now or runtime.clock.now(),
        constants.SYSTEM_UID, None, profile_id)
    dn = DN(('cn', str(serial)), constants.CERT_REPOSITORY_DN)
    buf = io.StringIO()
    writer = ldif.LDIFWriter(buf, cols=76)
    writer.unparse(str(dn), {k: [v if isinstance(v, bytes) else
                                 str(v).encode('utf-8') for v in values]
                             for k, values in attrs.items()})
    if ldif_path:
        _write_private(ldif_path, buf.getvalue().encode('utf-8'), 0o600)
        out.warning('replay LDIF written to %s' % ldif_path)
    else:
        out.write(buf.getvalue().rstrip('\n'))
    return False


def _parse_backdate(text):
    try:
        value = config_mod.parse_duration(text)
    except ValueError as e:
        raise UsageError("invalid --backdate: %s" % e)
    if not 0 <= value <= MAX_BACKDATE:
        raise UsageError("--backdate must be at most %d seconds"
                         % MAX_BACKDATE)
    return int(value)


class OfflineSignCommand(Command):
    """Sign with the token while the service may be stopped."""

    name = 'offline-sign'
    help = 'sign a CSR or renew a certificate directly with the token'
    # recovery tool of root (ipa-cert-fix): writes wherever --out points
    keep_root = True

    def add_arguments(self, parser):
        source = parser.add_mutually_exclusive_group(required=True)
        source.add_argument('--csr', metavar='FILE',
                            help='PKCS#10 request (PEM or DER) processed '
                                 'by --profile (needs LDAP)')
        source.add_argument('--serial-from', metavar='FILE',
                            help='certificate to renew: same subject, key '
                                 'and extensions, new serial and validity '
                                 '(works without LDAP)')
        parser.add_argument('--profile', metavar='ID',
                            help='profile id (required with --csr; '
                                 'recorded with --serial-from)')
        parser.add_argument('--out', metavar='FILE', required=True,
                            help='PEM output file')
        parser.add_argument('--backdate', metavar='DURATION', default='0',
                            help='start the validity this long before now '
                                 '(--serial-from only)')
        parser.add_argument('--validity-days', metavar='DAYS', type=int,
                            help='validity of the renewed certificate '
                                 '(default: the old duration)')
        parser.add_argument('--authority', metavar='AID',
                            help='issuing lightweight CA (default: the '
                                 'host CA)')
        parser.add_argument('--ldif-out', metavar='FILE',
                            help='write the record LDIF here when LDAP is '
                                 'not reachable (default: stdout)')
        parser.add_argument('--force', action='store_true',
                            help='run although ipa-ca.service runs')

    def run(self, runtime, args):
        from cryptography import x509 as crypto_x509
        backdate = _parse_backdate(args.backdate)
        if args.validity_days is not None and \
                not 1 <= args.validity_days <= 36525:
            raise UsageError("--validity-days must be 1..36525")
        if args.csr:
            if not args.profile:
                raise UsageError("--csr needs --profile")
            if backdate or args.validity_days is not None:
                raise UsageError("--backdate and --validity-days need "
                                 "--serial-from")
        _refuse_if_service_runs(runtime, args)
        subject = 'offline:%s' % login_name()
        now = runtime.clock.now()
        old_serial = None
        if args.csr:
            from ipaserver.ca.profile.context import AuthToken
            token = AuthToken(constants.AUTH_SYSTEM, subject)
            csr = _read_input(args.csr)
            record = runtime.ca.issue_direct(
                args.profile, csr, authority_id=args.authority,
                auth_token=token)
            cert_der = record.certificate
            stored = True
        else:
            old_der = load_certificate(_read_input(args.serial_from))
            old_serial = crypto_x509.load_der_x509_certificate(
                old_der).serial_number
            authority = _TokenAuthority(runtime, args.authority)
            cert_der = renew_from_certificate(
                runtime, old_der, authority, now, backdate=backdate,
                validity_days=args.validity_days)
            stored = None
        info = _cert_summary(cert_der)
        _audit(runtime, 'CERT_REQUEST_PROCESSED', subject, 'Success',
               severity='high', CertSerialNum=info['serial'],
               ProfileID=args.profile or '', SubjectDN=info['subject'],
               AuthorityID=args.authority or '', Offline=True)
        if stored is None:
            stored = _record_or_ldif(runtime, self.out, cert_der,
                                     args.profile, old_serial,
                                     args.ldif_out, now)
        _write_private(args.out, _cert_pem(cert_der), 0o644)
        self.out.fields([('serial', info['serial']),
                         ('subject', info['subject']),
                         ('not_after', info['not_after']),
                         ('record stored', stored),
                         ('written to', args.out)])
        return EXIT_OK


class CertFixCommand(Command):
    """Renew expired system certificates offline (ng ``ipa-cert-fix``)."""

    name = 'cert-fix'
    help = 'renew expired system certificates with the token'
    root_only = True
    keep_root = True

    #: certificate of the RA agent (file, not on the token)
    RA_NICKNAME = constants.RA_AGENT_NICKNAME

    def add_arguments(self, parser):
        parser.add_argument('--renew', metavar='NICK', action='append',
                            default=[],
                            help='renew this certificate even if it is '
                                 'valid (token nickname or %s for the RA '
                                 'certificate); repeatable'
                                 % self.RA_NICKNAME)
        parser.add_argument('--dry-run', action='store_true',
                            help='only show what would be renewed')
        parser.add_argument('--backdate', metavar='DURATION', default='0',
                            help='start the new validity this long before '
                                 'now')
        parser.add_argument('--ldif-out', metavar='FILE',
                            help='replay LDIF when LDAP is not reachable')
        parser.add_argument('--force', action='store_true',
                            help='run although ipa-ca.service runs')
        _add_json(parser)

    @staticmethod
    def _profiles():
        from ipalib import constants as ipa_constants
        profiles = dict(ipa_constants.CA_TRACKING_REQS)
        profiles.update(ipa_constants.KRA_TRACKING_REQS)
        profiles.pop(constants.CA_SIGNING_NICKNAME, None)
        profiles.pop(constants.SERVER_CERT_NICKNAME, None)
        profiles[CertFixCommand.RA_NICKNAME] = \
            ipa_constants.RA_AGENT_PROFILE
        return profiles

    def _candidates(self, runtime, args, now):
        profiles = self._profiles()
        token = runtime.token
        wanted = list(dict.fromkeys(args.renew))
        for nickname in wanted:
            if nickname not in profiles:
                raise UsageError("%r is not a renewable system certificate "
                                 "(%s)" % (nickname,
                                           ', '.join(sorted(profiles))))
        result = []
        for nickname in sorted(profiles):
            if nickname == self.RA_NICKNAME:
                path = runtime.config.paths.ra_agent_cert
                if not os.path.exists(path):
                    continue
                cert_der = load_certificate(_read_input(path))
            else:
                try:
                    cert_der = token.get_certificate(nickname)
                except errors.KeyNotFound:
                    continue
            info = _cert_summary(cert_der)
            expired = info['not_after'] <= now
            if nickname in wanted or (not wanted and expired):
                result.append((nickname, profiles[nickname], cert_der,
                               info, expired))
        missing = set(wanted) - {c[0] for c in result}
        if missing:
            raise errors.CAError("not found: %s" % ', '.join(sorted(missing)))
        return result

    def run(self, runtime, args):
        from cryptography import x509 as crypto_x509
        from ipaserver.ca import install
        backdate = _parse_backdate(args.backdate)
        now = runtime.clock.now()
        candidates = self._candidates(runtime, args, now)
        plan = [{'nickname': n, 'profile': p, 'serial': i['serial'],
                 'not_after': i['not_after'], 'expired': e}
                for n, p, _d, i, e in candidates]
        if args.dry_run or not candidates:
            if args.json:
                self.out.json({'renew': plan, 'dry_run': args.dry_run})
            elif not candidates:
                self.out.write('Nothing to renew')
            else:
                for item in plan:
                    self.out.write('would renew %(nickname)s (%(serial)s, '
                                   'notAfter %(not_after)s)' % item)
            return EXIT_OK
        _refuse_if_service_runs(runtime, args)
        subject = 'offline:%s' % login_name()
        authority = _TokenAuthority(runtime)
        token = runtime.token
        basedn = runtime.config.general.basedn
        results = []
        failed = False
        for nickname, profile_id, old_der, info, _expired in candidates:
            entry = {'nickname': nickname, 'old_serial': info['serial']}
            try:
                new_der = renew_from_certificate(runtime, old_der, authority,
                                                 now, backdate=backdate)
                new_info = _cert_summary(new_der)
                _audit(runtime, 'CERT_REQUEST_PROCESSED', subject,
                       'Success', severity='high',
                       CertSerialNum=new_info['serial'],
                       ProfileID=profile_id, SubjectDN=new_info['subject'],
                       Offline=True)
                if nickname == self.RA_NICKNAME:
                    self._replace_ra_certificate(runtime, new_der)
                else:
                    self._replace_token_certificate(token, nickname,
                                                    old_der, new_der)
                old_serial = crypto_x509.load_der_x509_certificate(
                    old_der).serial_number
                entry['stored'] = _record_or_ldif(
                    runtime, self.out, new_der, profile_id, old_serial,
                    args.ldif_out, now)
                if entry['stored']:
                    pool = runtime.ldap_pool
                    install.store_renewal_certificate(pool, basedn,
                                                      nickname, new_der)
                    people = install.update_people_certificates(
                        pool, old_der, new_der)
                    entry['people'] = [str(d) for d in people]
                    if nickname == self.RA_NICKNAME:
                        self._check_ra_agents(pool, people)
                entry['new_serial'] = new_info['serial']
                entry['not_after'] = new_info['not_after']
            except (errors.CAError, OSError, ValueError) as e:
                logger.debug("renewal of %s failed", nickname,
                             exc_info=True)
                entry['error'] = str(e)
                failed = True
            results.append(entry)
        install.bump_token_generation(runtime.config)
        if args.json:
            self.out.json({'renewed': results})
        else:
            for entry in results:
                if 'error' in entry:
                    self.out.error('%s: %s' % (entry['nickname'],
                                               entry['error']))
                else:
                    self.out.write('renewed %s: %s -> %s (notAfter %s)'
                                   % (entry['nickname'], entry['old_serial'],
                                      entry['new_serial'],
                                      _json_default(entry['not_after'])))
        return EXIT_ERROR if failed else EXIT_OK

    @staticmethod
    def _replace_token_certificate(token, nickname, old_der, new_der):
        _replace_token_certificate(token, nickname, old_der, new_der)

    @staticmethod
    def _check_ra_agents(pool, updated):
        """The renewed RA certificate must reach the agent entry of every
        people container (``uid=ipara``; ``uid=ipakra`` with a KRA),
        otherwise the framework can no longer log in to the CA."""
        from ipaserver.ca import install
        reached = {DN(dn)[1:] for dn in updated}
        missing = [str(people) for people in install.people_containers(pool)
                   if DN(people) not in reached]
        if missing:
            raise errors.CAError(
                "the RA certificate was renewed, but no agent entry in %s "
                "holds the RA certificate's issuer and subject; add the new "
                "certificate to the RA agent (uid=ipara) there"
                % ', '.join(missing))

    @staticmethod
    def _replace_ra_certificate(runtime, new_der):
        from ipalib import constants as ipa_constants
        path = runtime.config.paths.ra_agent_cert
        _write_private(path, _cert_pem(new_der), 0o440)
        if os.geteuid() == 0:
            group = ipa_constants.IPAAPI_GROUP
            try:
                gid = grp.getgrnam(getattr(group, 'name', group)).gr_gid
            except KeyError:
                gid = None
            if gid is not None:
                os.chown(path, 0, gid, follow_symlinks=False)


class TimezoneCheckCommand(Command):
    """R-T1 now."""

    name = 'timezone-check'
    help = 'check the stored Dogtag dates against dogtag_timezone (R-T1)'
    privileged = False

    def add_arguments(self, parser):
        _add_json(parser)

    def run(self, runtime, args):
        result = runtime.ca.check_timezone(force=True)
        if args.json:
            self.out.json(result)
        else:
            self.out.fields(sorted(result.items()))
        return EXIT_OK if result.get('ok') else EXIT_ERROR


# -- token -----------------------------------------------------------------

def _export_pkcs12(config, nickname, out_path, password):
    """``pk12util -o`` of one token key into *out_path* (0600); the
    temporary files live in a private directory removed afterwards
    (design 10.7)."""
    from ipaplatform.paths import paths
    from ipapython import ipautil
    from ipaserver.ca.token import nss
    if config.token.type != 'nss':
        raise errors.NotSupported("PKCS#12 export needs the NSS softoken "
                                  "(HSM keys never leave the HSM)")
    dbdir = config.paths.token_dir
    passwords = nss.read_password_conf(config.paths.password_file)
    with nss.tool_password_file(passwords) as pwfile:
        tmpdir = os.path.dirname(pwfile)
        p12 = os.path.join(tmpdir, 'export.p12')
        p12pw = os.path.join(tmpdir, 'export.pwd')
        try:
            fd = os.open(p12pw, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(password.encode('utf-8'))
            result = ipautil.run(
                [paths.PK12UTIL, '-o', p12, '-n', nickname,
                 '-d', 'sql:' + dbdir, '-k', pwfile, '-w', p12pw],
                raiseonerr=False, capture_output=True, capture_error=True)
            if result.returncode != 0:
                raise errors.TokenError(
                    "pk12util -o failed for %s: %s"
                    % (nickname, (result.error_output or '').strip()[:256]))
            with open(p12, 'rb') as f:
                data = f.read()
            _write_private(out_path, data, 0o600)
        finally:
            for path in (p12, p12pw):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(path)


def _audited_export(runtime, nickname, out_path, password, subject):
    """Export one key; the audit record (severity high) is written after
    the export and a failure to write it removes the file (fail
    closed)."""
    attrs = {'Nickname': nickname, 'Format': 'pkcs12', 'Peer': 'file'}
    try:
        _export_pkcs12(runtime.config, nickname, out_path, password)
    except Exception:
        with contextlib.suppress(Exception):
            runtime.audit.log('SECURITY_DATA_EXPORT_KEY', subject,
                              'Failure', severity='high', **attrs)
        raise
    try:
        _audit(runtime, 'SECURITY_DATA_EXPORT_KEY', subject, 'Success',
               severity='high', **attrs)
    except errors.CAError:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(out_path)
        raise


def _safe_filename(nickname):
    return re.sub(r'[^A-Za-z0-9_.-]+', '_', nickname).strip('_') or 'key'


class TokenCommand(Command):
    """Token administration."""

    name = 'token'
    help = 'list, show, import or delete token certificates'

    def add_arguments(self, parser):
        sub = parser.add_subparsers(dest='token_action', metavar='ACTION')
        sub.required = True
        listing = sub.add_parser('list', help='list certificates and keys')
        _add_json(listing)
        show = sub.add_parser('show', help='show one certificate')
        show.add_argument('nickname')
        show.add_argument('--pem', action='store_true',
                          help='print the PEM certificate')
        _add_json(show)
        imp = sub.add_parser('import-cert',
                             help='import a certificate (e.g. renewed)')
        imp.add_argument('nickname')
        imp.add_argument('file', help='PEM or DER certificate')
        imp.add_argument('--force', action='store_true',
                         help='import although it does not match the '
                              'key of that nickname')
        imp.add_argument('--replace', action='store_true',
                         help='replace the certificate(s) of that nickname '
                              '(restored when the import fails)')
        delete = sub.add_parser('delete-cert', help='delete a certificate')
        delete.add_argument('nickname')
        delete.add_argument('--force', action='store_true',
                            help='also a system certificate (CA signing, '
                                 'OCSP, subsystem, audit, KRA); use '
                                 '"import-cert --replace" to exchange one')
        sub.add_parser('generation-bump',
                       help='make running processes reload the token')
        export = sub.add_parser(
            'export-for-replica',
            help='export the shared system keys as PKCS#12 files')
        export.add_argument('--out-dir', required=True, metavar='DIR',
                            help='new directory for the files (0700)')
        export.add_argument('--password-file', metavar='FILE')
        export.add_argument('--kra', action='store_true',
                            help='include the KRA keys')

    def keeps_root(self, args):
        # the export writes wherever --out-dir points
        return args.token_action == 'export-for-replica'

    def prepare(self, config, args):
        if args.token_action == 'import-cert':
            args.cert_data = _read_input(args.file)

    def run(self, runtime, args):
        action = args.token_action.replace('-', '_')
        return getattr(self, '_' + action)(runtime, args)

    def _list(self, runtime, args):
        token = runtime.token
        keys = set(token.list_private_keys())
        rows = []
        for nickname, cert_der in token.list_certificates():
            info = _cert_summary(cert_der)
            info['nickname'] = nickname
            info['key'] = nickname in keys or token.has_private_key(nickname)
            rows.append(info)
        listed = {r['nickname'] for r in rows}
        orphans = sorted(k for k in keys if k not in listed)
        if args.json:
            self.out.json({'certificates': rows, 'keys_without_cert':
                           orphans})
            return EXIT_OK
        for row in rows:
            self.out.write('%s  [%s]  %s  %s  notAfter %s' % (
                row['nickname'], 'key' if row['key'] else 'no key',
                row['serial'], row['subject'],
                _json_default(row['not_after'])))
        for label in orphans:
            self.out.write('%s  [key, no certificate]' % label)
        return EXIT_OK

    def _show(self, runtime, args):
        token = runtime.token
        cert_der = token.get_certificate(args.nickname)
        info = _cert_summary(cert_der)
        info['nickname'] = args.nickname
        info['key'] = token.has_private_key(args.nickname)
        if args.json:
            if args.pem:
                info['pem'] = _cert_pem(cert_der).decode('ascii')
            self.out.json(info)
            return EXIT_OK
        self.out.fields(sorted(info.items()))
        if args.pem:
            self.out.write(_cert_pem(cert_der).decode('ascii').rstrip())
        return EXIT_OK

    def _import_cert(self, runtime, args):
        from cryptography import x509 as crypto_x509
        from cryptography.hazmat.primitives import serialization
        from ipaserver.ca import install
        token = runtime.token
        data = getattr(args, 'cert_data', None)
        if data is None:
            data = _read_input(args.file)
        cert_der = load_certificate(data)
        if token.has_private_key(args.nickname):
            key = token.get_private_key(args.nickname)
            fmt = (serialization.Encoding.DER,
                   serialization.PublicFormat.SubjectPublicKeyInfo)
            cert_key = crypto_x509.load_der_x509_certificate(
                cert_der).public_key().public_bytes(*fmt)
            if key.public_key.public_bytes(*fmt) != cert_key and \
                    not args.force:
                raise errors.CAError("the certificate does not match the "
                                     "key %r (use --force)" % args.nickname)
        label = constants.split_token_nickname(args.nickname)[1]
        if args.replace:
            try:
                old_der = token.get_certificate(args.nickname)
            except errors.KeyNotFound:
                old_der = None
            _replace_token_certificate(token, args.nickname, old_der,
                                       cert_der,
                                       system=label in _system_nicknames())
        else:
            token.import_certificate(args.nickname, cert_der)
            if label in _system_nicknames():
                install.set_system_trust(token, args.nickname)
        install.bump_token_generation(runtime.config)
        self.out.write('Imported %s as %r' % (_cert_summary(cert_der)
                                              ['serial'], args.nickname))
        return EXIT_OK

    def _delete_cert(self, runtime, args):
        from ipaserver.ca import install
        label = constants.split_token_nickname(args.nickname)[1]
        if label in _system_nicknames() and not args.force:
            # the services cannot sign (CA, OCSP, audit) or talk to LDAP
            # until a certificate is imported again (T8-F6)
            raise errors.CAError(
                "refusing to delete the system certificate %r without "
                "--force; use 'ipa-ca token import-cert --replace \"%s\" "
                "FILE' to exchange it" % (args.nickname, args.nickname))
        removed = runtime.token.delete_certificate(args.nickname)
        install.bump_token_generation(runtime.config)
        self.out.write('Deleted %d certificate object(s)' % removed)
        return EXIT_OK if removed else EXIT_ERROR

    def _generation_bump(self, runtime, args):
        from ipaserver.ca import install
        install.bump_token_generation(runtime.config)
        self.out.write('Token generation updated')
        return EXIT_OK

    def _export_for_replica(self, runtime, args):
        from ipaserver.ca import install
        password = _read_password(args)
        directory = args.out_dir
        os.makedirs(directory, mode=0o700, exist_ok=False)
        nicknames = install.shared_nicknames(args.kra)
        token = runtime.token
        subject = login_name()
        written = []
        for nickname in nicknames:
            if not token.has_private_key(nickname):
                self.out.warning('no key %r on the token' % nickname)
                continue
            path = os.path.join(directory,
                                _safe_filename(nickname) + '.p12')
            _audited_export(runtime, nickname, path, password, subject)
            written.append(path)
        for path in written:
            self.out.write(path)
        return EXIT_OK if written else EXIT_ERROR


def _replace_token_certificate(token, nickname, old_der, new_der,
                               system=True):
    """Exchange the certificate(s) of *nickname* for *new_der* in one
    step; *old_der* is imported again when the import fails."""
    from ipaserver.ca import install
    token.delete_certificate(nickname)
    try:
        token.import_certificate(nickname, new_der)
    except Exception:
        if old_der is not None:
            token.import_certificate(nickname, old_der)
            if system:
                install.set_system_trust(token, nickname)
        raise
    if system:
        install.set_system_trust(token, nickname)


def _system_nicknames():
    return {constants.CA_SIGNING_NICKNAME, constants.OCSP_SIGNING_NICKNAME,
            constants.SUBSYSTEM_NICKNAME, constants.CA_AUDIT_SIGNING_NICKNAME,
            constants.KRA_TRANSPORT_NICKNAME, constants.KRA_STORAGE_NICKNAME,
            constants.KRA_AUDIT_SIGNING_NICKNAME}


class ExportKeyCommand(Command):
    """PKCS#12 backup of one token key (NSS softoken only)."""

    name = 'export-key'
    help = 'export a key and its certificate as PKCS#12'
    keep_root = True

    def add_arguments(self, parser):
        parser.add_argument('nickname')
        parser.add_argument('--out', required=True, metavar='FILE.p12')
        parser.add_argument('--password-file', metavar='FILE')

    def run(self, runtime, args):
        if not runtime.token.has_private_key(args.nickname):
            raise errors.CAError("no key %r on the token" % args.nickname)
        password = _read_password(args)
        _audited_export(runtime, args.nickname, args.out, password,
                        login_name())
        self.out.write('Exported %r to %s' % (args.nickname, args.out))
        return EXIT_OK


# -- LWCA, audit, configuration, ACME, pruning -------------------------------

def _print_sync(out, result, as_json):
    if as_json:
        out.json(result)
    else:
        out.fields(sorted(result.items()))
    return EXIT_ERROR if result.get('failed') else EXIT_OK


class LWCASyncCommand(Command):
    """Run the LWCA key sync once."""

    name = 'lwca-sync'
    help = 'import missing lightweight CA keys and renewed certificates'

    def add_arguments(self, parser):
        _add_json(parser)

    def run(self, runtime, args):
        return _print_sync(self.out, runtime.authorities.sync_keys(),
                           args.json)


class LWCACommand(Command):
    """Lightweight CA keys."""

    name = 'lwca'
    help = 'lightweight CA key status and sync'

    def add_arguments(self, parser):
        sub = parser.add_subparsers(dest='lwca_action', metavar='ACTION')
        sub.required = True
        _add_json(sub.add_parser('key-status',
                                 help='where the LWCA keys are'))
        _add_json(sub.add_parser('sync', help='run the key sync once'))

    def run(self, runtime, args):
        authorities = runtime.authorities
        if args.lwca_action == 'sync':
            return _print_sync(self.out, authorities.sync_keys(), args.json)
        now = runtime.clock.now()
        threshold = runtime.config.worker.lwca_renewal_threshold
        host = runtime.config.general.host.lower()
        rows = []
        missing = False
        for authority in authorities.list():
            not_after = authority.not_after
            row = {
                'id': authority.authority_id, 'dn': authority.dn,
                'host_ca': authority.is_host, 'enabled': authority.enabled,
                'key_present': authority.ready,
                'key_hosts': list(authority.key_hosts),
                'serial': ('0x%x' % authority.serial)
                if authority.serial is not None else None,
                'not_after': not_after,
                'renewal_due': bool(
                    not authority.is_host and not_after is not None and
                    (not_after - now).total_seconds() < threshold),
            }
            if not authority.is_host and not authority.ready:
                missing = True
            if authority.ready and not authority.is_host and \
                    host not in [h.rsplit(':', 1)[0].lower()
                                 for h in authority.key_hosts]:
                row['note'] = 'key present but this host is not listed'
            rows.append(row)
        report = {'authorities': rows,
                  'lwca_renewer': authorities.is_lwca_renewer()}
        if args.json:
            self.out.json(report)
        else:
            for row in rows:
                self.out.write('%s %s' % (row['id'] or '-', row['dn']))
                self.out.fields(sorted((k, v) for k, v in row.items()
                                       if k not in ('id', 'dn')), '  ')
            self.out.write('this host renews LWCAs: %s'
                           % report['lwca_renewer'])
        return EXIT_ERROR if missing else EXIT_OK


class AuditVerifyCommand(Command):
    """Verify the signed audit log."""

    name = 'audit-verify'
    help = 'verify the audit log signature chains'

    def add_arguments(self, parser):
        parser.add_argument('file', nargs='?',
                            help='audit log (default: [paths] audit_log)')
        parser.add_argument('--cert', metavar='FILE',
                            help='audit signing certificate (default: the '
                                 'token\'s [audit] signing_nickname)')
        _add_json(parser)

    def run(self, runtime, args):
        from ipaserver.ca import audit
        config = runtime.config
        path = args.file or config.paths.audit_log
        if args.cert:
            cert_der = load_certificate(_read_input(args.cert))
        else:
            cert_der = runtime.token.get_certificate(
                config.audit.signing_nickname)
        state = os.path.join(config.paths.state_dir, 'audit.state')
        report = audit.verify_log(path, cert_der, state_path=state)
        if args.json:
            self.out.json(report)
        else:
            self.out.fields(sorted(report.items()))
        ok = not report.get('errors') and not report.get('gseq_gaps')
        return EXIT_OK if ok else EXIT_ERROR


class ConfigCheckCommand(Command):
    """Parse and validate ``ipa-ca.conf``."""

    name = 'config-check'
    help = 'validate ipa-ca.conf'
    privileged = False
    needs_runtime = False

    def run(self, runtime, args):
        config = config_mod.load_config(args.config)
        self.out.write('%s: OK (host %s, realm %s, token %s)'
                       % (config.source_path, config.general.host,
                          config.general.realm, config.token.type))
        return EXIT_OK


class ACMECommand(Command):
    """``acmeEnabled`` (ng ``ipa-acme-manage``)."""

    name = 'acme'
    help = 'enable, disable or show the ACME service'

    def add_arguments(self, parser):
        sub = parser.add_subparsers(dest='acme_action', metavar='ACTION')
        sub.required = True
        sub.add_parser('enable', help='enable ACME (topology wide)')
        sub.add_parser('disable', help='disable ACME (topology wide)')
        sub.add_parser('status', help='show whether ACME is enabled')

    def run(self, runtime, args):
        acme = runtime.acme
        if args.acme_action == 'status':
            enabled = acme.is_enabled()
            self.out.write('ACME is %s' % ('enabled' if enabled
                                           else 'disabled'))
            return EXIT_OK
        from ipaserver.ca.profile.context import AuthToken
        agent = AuthToken(constants.AUTH_SYSTEM, login_name())
        enable = args.acme_action == 'enable'
        acme.set_enabled(enable, agent)
        self.out.write('ACME %s' % ('enabled' if enable else 'disabled'))
        return EXIT_OK


#: ``pruning set`` options -> ``[pruning]`` keys
_PRUNING_OPTIONS = (
    ('schedule', 'schedule'),
    ('cert_retention', 'cert_retention'),
    ('request_retention', 'request_retention'),
    ('cert_search_size_limit', 'cert_search_size_limit'),
    ('cert_search_time_limit', 'cert_search_time_limit'),
    ('request_search_size_limit', 'request_search_size_limit'),
    ('request_search_time_limit', 'request_search_time_limit'),
)


def _read_config_values(path):
    """``{section: {key: text}}`` of an existing ``ipa-ca.conf``."""
    import configparser
    parser = configparser.RawConfigParser(
        interpolation=None, strict=True,
        default_section='__ipa_ca_no_default__')
    parser.optionxform = str.lower
    with open(path, encoding='utf-8') as f:
        parser.read_string(f.read(), source=path)
    return {section: dict(parser.items(section))
            for section in parser.sections()}


class PruningCommand(Command):
    """``[pruning]`` settings and a one-shot run."""

    name = 'pruning'
    help = 'show or change certificate/request pruning, or run it once'

    def add_arguments(self, parser):
        sub = parser.add_subparsers(dest='pruning_action', metavar='ACTION')
        sub.required = True
        _add_json(sub.add_parser('show', help='show the [pruning] settings'))
        change = sub.add_parser('set', help='change [pruning] in '
                                            'ipa-ca.conf (root)')
        state = change.add_mutually_exclusive_group()
        state.add_argument('--enable', dest='enabled', action='store_true',
                           default=None)
        state.add_argument('--disable', dest='enabled',
                           action='store_false')
        change.add_argument('--schedule', metavar='CRON',
                            help='5-field cron, "" for manual runs only')
        for option, _key in _PRUNING_OPTIONS[1:]:
            change.add_argument('--%s' % option.replace('_', '-'),
                                dest=option, metavar='VALUE')
        _add_json(sub.add_parser('run', help='prune once now'))

    def requires_root(self, args):
        return args.pruning_action == 'set'

    def run(self, runtime, args):
        action = args.pruning_action
        if action == 'show':
            values = runtime.config.pruning.as_dict()
            if args.json:
                self.out.json(values)
            else:
                values = dict(values)
                values['schedule'] = _format_cron(values.get('schedule'))
                self.out.fields(sorted(values.items()))
            return EXIT_OK
        if action == 'run':
            result = runtime.ca.prune()
            if args.json:
                self.out.json(result)
            else:
                self.out.fields(sorted(result.items()))
            return EXIT_ERROR if result.get('skipped') else EXIT_OK
        return self._set(runtime, args)

    def _set(self, runtime, args):
        from ipaserver.ca import install
        path = runtime.config.source_path or args.config
        values = _read_config_values(path)
        pruning = values.setdefault('pruning', {})
        changed = False
        if args.enabled is not None:
            pruning['enabled'] = 'true' if args.enabled else 'false'
            changed = True
        for option, key in _PRUNING_OPTIONS:
            value = getattr(args, option, None)
            if value is not None:
                pruning[key] = value
                changed = True
        if not changed:
            raise UsageError("nothing to change")
        install.write_config(values, path)
        self.out.write('Updated [pruning] in %s; reload ipa-ca.service '
                       '(SIGHUP) to apply it' % path)
        return EXIT_OK


COMMANDS = (StatusCommand, ReplicationCheckCommand, CRLGenerateCommand,
            CRLStatusCommand, CRLReleaseCommand, CRLVerifyCommand,
            OfflineSignCommand, CertFixCommand, TimezoneCheckCommand,
            TokenCommand, ExportKeyCommand, LWCASyncCommand, LWCACommand,
            AuditVerifyCommand, ConfigCheckCommand, ACMECommand,
            PruningCommand)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    """argparse with usage errors raised instead of exiting."""

    def error(self, message):
        raise UsageError(message)


def build_parser():
    """Return ``(parser, {name: Command})``."""
    parser = _Parser(prog='ipa-ca',
                     description='Administration of the freeipa-ng native '
                                 'CA.')
    parser.add_argument('--config', default=config_mod.DEFAULT_CONFIG_PATH,
                        help='ipa-ca.conf (default: %(default)s)')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='informational messages')
    parser.add_argument('-d', '--debug', action='store_true',
                        help='debug messages')
    sub = parser.add_subparsers(dest='command', metavar='COMMAND',
                                parser_class=_Parser)
    sub.required = True
    commands = {}
    for cls in COMMANDS:
        command = cls()
        sub_parser = sub.add_parser(command.name, help=command.help,
                                    description=cls.__doc__)
        command.add_arguments(sub_parser)
        commands[command.name] = command
    return parser, commands


def _default_runtime(config):
    from ipaserver.ca.runtime import Runtime

    def pool_factory(conf):
        from ipaserver.ca.storage.connection import LDAPConnectionPool
        return LDAPConnectionPool.from_config(
            conf, size=min(2, conf.general.ldap_pool_size))

    return Runtime(config, pool_factory=pool_factory)


def _setup_logging(verbose, debug):
    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter('ipa-ca: %(levelname)s: '
                                               '%(message)s'))
        root.addHandler(handler)
    level = logging.DEBUG if debug else (
        logging.INFO if verbose else logging.WARNING)
    logging.getLogger('ipaserver.ca').setLevel(level)
    root.setLevel(min(root.level or logging.WARNING, level))


def main(argv=None, runtime_factory=None, stdout=None, stderr=None):
    """Tool entry point; returns the exit code.

    :param runtime_factory: ``callable(config) -> Runtime`` (tests)
    :param stdout: stream for normal output (default ``sys.stdout``)
    :param stderr: stream for errors (default ``sys.stderr``)
    """
    out = Output(stdout, stderr)
    parser, commands = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    if not argv:
        out.stderr.write(parser.format_usage())
        return EXIT_USAGE
    try:
        args = parser.parse_args(argv)
    except UsageError as e:
        out.stderr.write(parser.format_usage())
        out.error(str(e))
        return EXIT_USAGE
    except SystemExit as e:
        # --help
        return e.code if isinstance(e.code, int) else EXIT_OK
    _setup_logging(args.verbose, args.debug)
    command = commands[args.command]
    command.out = out
    command.runtime_factory = runtime_factory or _default_runtime
    runtime = None
    try:
        if command.requires_root(args):
            _require_root()
        elif command.privileged:
            _require_privileged()
        if command.needs_runtime:
            config = config_mod.load_config(args.config)
            command.prepare(config, args)
            if not command.keeps_root(args):
                _drop_privileges()
            runtime = (runtime_factory or _default_runtime)(config)
        return command.run(runtime, args)
    except UsageError as e:
        out.error(str(e))
        return EXIT_USAGE
    except errors.ConfigError as e:
        out.error('invalid configuration: %s' % e)
        return EXIT_ERROR
    except errors.PKIException as e:
        out.error(e.message)
        return EXIT_ERROR
    except (errors.CAError, OSError, ValueError) as e:
        logger.debug("command %s failed", args.command, exc_info=True)
        out.error(str(e) or type(e).__name__)
        return EXIT_ERROR
    except KeyboardInterrupt:
        out.error('interrupted')
        return EXIT_ERROR
    finally:
        if runtime is not None:
            try:
                runtime.close()
            except Exception as e:
                logger.debug("closing the runtime failed: %s", e)


if __name__ == '__main__':
    sys.exit(main())
