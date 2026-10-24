#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Service, token, configuration, role markers, time zone, audit log and
HSM checks of the native CA (integration plan 3.11)."""

from datetime import datetime, timedelta, timezone
import logging
import os

from cryptography import x509 as crypto_x509

from ipahealthcheck.ca.plugin import (
    CAPlugin, dogtag_ca_configured, find_issuer, load_ca_chain,
    parse_tool_datetime, registry, TOOL_OK)
from ipahealthcheck.core.plugin import Result, duration
from ipahealthcheck.core import constants

from ipalib import api, errors, x509
from ipaplatform.paths import paths
from ipapython import dogtag
from ipapython.dn import DN
from ipaserver import masters
from ipaserver.ca import constants as ca_constants
from ipaserver.install import krainstance

logger = logging.getLogger()

#: the worker writes its health file after every scheduler iteration (at
#: least once a minute while no job runs)
WORKER_HEALTH_WARNING_AGE = timedelta(minutes=20)
#: a job may run up to one hour before the watchdog restarts the worker
#: (ipaserver.ca.worker.MAX_JOB_RUNTIME); older health means a hung worker
WORKER_HEALTH_CRITICAL_AGE = timedelta(minutes=70)

#: system certificates expiring within this delay are CRITICAL
CRITICAL_EXPIRATION = timedelta(hours=24)

#: ``getStatus`` of the CA, served on port 80 and 443
CA_STATUS_URL = 'http://{host}/ca/admin/ca/getStatus'


def now_utc():
    """The current time, split out to make it easier to mock"""
    return datetime.now(tz=timezone.utc)


def read_worker_health(config):
    """The health report of the worker of this server

       :returns: (running, health dict or None)
    """
    # deferred import for mock
    # pylint: disable=import-outside-toplevel
    from ipaserver.ca import worker
    # pylint: enable=import-outside-toplevel
    return worker.worker_running(config), worker.read_health(config)


def expected_system_nicknames(realm):
    """Nicknames of the system certificates of the CA (and KRA) token"""
    nicknames = list(ca_constants.CA_SYSTEM_NICKNAMES)
    if krainstance.KRAInstance(realm).is_installed():
        nicknames.extend(ca_constants.KRA_SYSTEM_NICKNAMES)
    return nicknames


#: problem text when ipa-ca status reports healthy=false without saying why
UNHEALTHY_FALLBACK = ('ipa-ca status reports healthy=false; run ipa-ca '
                      'status for details')


def _texts(value):
    """A problem value (text or list of texts) as a list of texts"""
    if value is None or value == '' or value == []:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v]
    return [str(value)]


def tool_status_problems(report):
    """The problems an unhealthy ``ipa-ca status --json`` report names.

       Every top-level probe (a dict) may carry ``error`` (the probe
       failed), ``problem`` (one text, e.g. ``ra_agent``) or ``problems``
       (a list, e.g. the host CA consistency of ``host_ca``); all of them
       are reported as ``<probe>: <text>``, so later probes are covered
       too. The host CA validity, key presence and the R-T1 time zone
       state have no text of their own and are described here.
    """
    problems = []
    # in the order of the report (ldap, host_ca, ra_agent, ...)
    for probe, value in report.items():
        if not isinstance(value, dict):
            continue
        for key in ('error', 'problem', 'problems'):
            for text in _texts(value.get(key)):
                problems.append('%s: %s' % (probe, text))
    host_ca = report.get('host_ca')
    if isinstance(host_ca, dict) and 'error' not in host_ca:
        if not host_ca.get('valid'):
            problems.append('host_ca: the CA certificate is not valid')
        if not host_ca.get('key_present'):
            problems.append('host_ca: the CA signing key is missing')
    timezone_report = report.get('timezone')
    if isinstance(timezone_report, dict) and \
            'error' not in timezone_report and \
            not timezone_report.get('ok'):
        problems.append('timezone: the stored Dogtag dates do not '
                        'match dogtag_timezone (see TimezoneCheck)')
    return problems


@registry
class CAServiceStatusCheck(CAPlugin):
    """The native CA answers and its worker runs.

       * getStatus over HTTP (port 80) reports running
       * the worker of ipa-ca.service holds its lock and its health file
         is fresh; failing jobs are reported
       * ipa-ca status reports a healthy CA (LDAP, token, host CA
         certificate, time zone)
    """
    requires = ('dirsrv',)

    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            return

        url = CA_STATUS_URL.format(host=api.env.host)
        try:
            status = dogtag.ca_status(api.env.host)
        except Exception as e:
            yield Result(self, constants.CRITICAL,
                         key='ca_status',
                         url=url,
                         error=str(e),
                         msg='Unable to read the CA status {url}: {error}')
        else:
            if status == 'running':
                yield Result(self, constants.SUCCESS,
                             key='ca_status',
                             url=url,
                             status=status)
            else:
                yield Result(self, constants.CRITICAL,
                             key='ca_status',
                             url=url,
                             status=str(status),
                             msg='The CA status {url} reports {status} '
                                 'instead of running')

        yield from self.check_worker()
        yield from self.check_tool_status()

    def check_worker(self):
        try:
            config = self.ca_config()
            running, health = read_worker_health(config)
        except Exception as e:
            yield Result(self, constants.CRITICAL,
                         key='worker',
                         error=str(e),
                         msg='Unable to read the state of the CA worker: '
                             '{error}')
            return
        if not running:
            yield Result(self, constants.CRITICAL,
                         key='worker',
                         service=ca_constants.IPA_CA_SERVICE_NAME,
                         msg='The CA worker is not running. Start '
                             '{service}.service.')
            return
        if health is None:
            yield Result(self, constants.CRITICAL,
                         key='worker',
                         path=os.path.join(config.paths.run_dir,
                                           'worker.health'),
                         msg='The CA worker runs but has written no health '
                             'report {path}')
            return

        updated = parse_tool_datetime(health.get('updated'))
        if updated is None:
            yield Result(self, constants.CRITICAL,
                         key='worker',
                         msg='The health report of the CA worker has no '
                             'valid update time')
            return
        age = now_utc() - updated
        minutes = int(age.total_seconds() // 60)
        current = health.get('current_job')
        if age > WORKER_HEALTH_CRITICAL_AGE:
            yield Result(self, constants.CRITICAL,
                         key='worker',
                         minutes=minutes,
                         current_job=current,
                         msg='The CA worker has not reported for {minutes} '
                             'minutes (current job {current_job}); it hangs')
        elif age > WORKER_HEALTH_WARNING_AGE:
            yield Result(self, constants.WARNING,
                         key='worker',
                         minutes=minutes,
                         current_job=current,
                         msg='The CA worker has not reported for {minutes} '
                             'minutes (current job {current_job})')
        else:
            yield Result(self, constants.SUCCESS,
                         key='worker',
                         pid=health.get('pid'),
                         updated=health.get('updated'))

        jobs = health.get('jobs')
        if not isinstance(jobs, dict):
            return
        for name in sorted(jobs):
            job = jobs[name]
            if not isinstance(job, dict) or not job.get('failures'):
                continue
            yield Result(self, constants.WARNING,
                         key='worker_job_%s' % name,
                         job=name,
                         failures=job.get('failures'),
                         error=job.get('last_error'),
                         last_success=job.get('last_success'),
                         msg='The CA worker job {job} failed {failures} '
                             'time(s): {error}')

    def check_tool_status(self):
        result = self.ipa_ca('status', '--json')
        report = result.data
        if not isinstance(report, dict):
            yield Result(self, constants.CRITICAL,
                         key='ipa_ca_status',
                         error=result.message,
                         msg='ipa-ca status failed: {error}')
            return
        if report.get('healthy'):
            yield Result(self, constants.SUCCESS,
                         key='ipa_ca_status')
            return
        problems = tool_status_problems(report)
        if not problems:
            # never the last stdout line: with --json that is just '}'
            problems.append(UNHEALTHY_FALLBACK)
        yield Result(self, constants.CRITICAL,
                     key='ipa_ca_status',
                     problems=problems,
                     msg='ipa-ca status reports an unhealthy CA: '
                         '{problems}')


@registry
class CASystemCertCheck(CAPlugin):
    """Every system certificate of the CA token is usable.

       For the CA (and KRA) system certificates: the certificate is in
       the token, its private key is present, it chains to
       /etc/ipa/ca.crt and it does not expire soon (within 24 hours or
       expired: CRITICAL, within cert_expiration_days: WARNING).
    """

    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            return

        listing = self.ipa_ca('token', 'list', '--json')
        if not isinstance(listing.data, dict):
            yield Result(self, constants.CRITICAL,
                         key='token',
                         error=listing.message,
                         msg='Unable to list the certificates of the CA '
                             'token: {error}')
            return
        rows = {}
        for row in listing.data.get('certificates') or ():
            if isinstance(row, dict) and row.get('nickname'):
                rows[self.nickname_label(row['nickname'])] = row

        try:
            chain = load_ca_chain()
        except Exception as e:
            chain = None
            yield Result(self, constants.ERROR,
                         key=paths.IPA_CA_CRT,
                         path=paths.IPA_CA_CRT,
                         error=str(e),
                         msg='Unable to load the CA chain {path}: {error}')

        host_cert = None
        for nickname in expected_system_nicknames(api.env.realm):
            row = rows.get(nickname)
            critical = nickname == ca_constants.CA_SIGNING_NICKNAME
            severity = constants.CRITICAL if critical else constants.ERROR
            if row is None:
                yield Result(self, severity,
                             key=nickname,
                             msg='Certificate {key} is missing from the CA '
                                 'token')
                continue
            if not row.get('key'):
                yield Result(self, severity,
                             key=nickname,
                             msg='The private key of {key} is missing from '
                                 'the CA token')
                continue
            failed = yield from self.check_validity(nickname, row)
            if chain is not None:
                cert = None
                try:
                    cert = self.load_certificate(nickname)
                except Exception as e:
                    failed = True
                    yield Result(self, constants.ERROR,
                                 key=nickname,
                                 error=str(e),
                                 msg='Unable to read {key} from the CA '
                                     'token: {error}')
                if cert is not None:
                    if critical:
                        host_cert = cert
                    failed |= yield from self.check_chain(nickname, cert,
                                                          chain, host_cert)
            if not failed:
                yield Result(self, constants.SUCCESS,
                             key=nickname,
                             serial=row.get('serial'),
                             not_after=row.get('not_after'))

    def load_certificate(self, nickname):
        cert = self.token_certificate(nickname)
        return crypto_x509.load_der_x509_certificate(
            cert.public_bytes(x509.Encoding.DER))

    def check_validity(self, nickname, row):
        """Yield the expiration results; returns True on a failure"""
        not_before = parse_tool_datetime(row.get('not_before'))
        not_after = parse_tool_datetime(row.get('not_after'))
        if not_after is None:
            yield Result(self, constants.ERROR,
                         key=nickname,
                         msg='The validity of {key} cannot be determined')
            return True
        now = now_utc()
        if not_before is not None and not_before > now:
            yield Result(self, constants.ERROR,
                         key=nickname,
                         not_before=row.get('not_before'),
                         msg='Certificate {key} is not valid before '
                             '{not_before}')
            return True
        if not_after <= now:
            yield Result(self, constants.CRITICAL,
                         key=nickname,
                         expiration_date=row.get('not_after'),
                         msg='Certificate {key} expired on '
                             '{expiration_date}. Run ipa-cert-fix.')
            return True
        remaining = not_after - now
        if remaining < CRITICAL_EXPIRATION:
            yield Result(self, constants.CRITICAL,
                         key=nickname,
                         expiration_date=row.get('not_after'),
                         msg='Certificate {key} expires within 24 hours on '
                             '{expiration_date}')
            return True
        days = remaining.days
        if days < int(self.config.cert_expiration_days):
            yield Result(self, constants.WARNING,
                         key=nickname,
                         expiration_date=row.get('not_after'),
                         days=days,
                         msg='Certificate {key} expires in {days} days. '
                             'certmonger should renew it automatically, '
                             'check getcert list.')
            return True
        return False

    def check_chain(self, nickname, cert, chain, host_cert):
        """Yield the chain results; returns True on a failure"""
        if nickname == ca_constants.CA_SIGNING_NICKNAME:
            if cert not in chain:
                yield Result(self, constants.ERROR,
                             key=nickname,
                             path=paths.IPA_CA_CRT,
                             serial=cert.serial_number,
                             msg='The CA certificate {key} (serial '
                                 '{serial}) of the token is not in {path}')
                return True
            if find_issuer(cert, chain) is None:
                yield Result(self, constants.ERROR,
                             key=nickname,
                             path=paths.IPA_CA_CRT,
                             issuer=cert.issuer.rfc4514_string(),
                             msg='The issuer {issuer} of the CA certificate '
                                 '{key} is not in {path}')
                return True
            return False
        issuers = [host_cert] if host_cert is not None else chain
        if find_issuer(cert, issuers) is None:
            yield Result(self, constants.ERROR,
                         key=nickname,
                         path=paths.IPA_CA_CRT,
                         issuer=cert.issuer.rfc4514_string(),
                         msg='Certificate {key} is not issued by the CA '
                             'certificate of the token (issuer {issuer})')
            return True
        return False


@registry
class CAConfigCheck(CAPlugin):
    """ipa-ca.conf parses and validates (ipa-ca config-check)."""

    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            return

        result = self.ipa_ca('config-check')
        if result.returncode == TOOL_OK:
            yield Result(self, constants.SUCCESS,
                         key='ipa_ca_conf',
                         path=paths.IPA_CA_CONF)
        else:
            yield Result(self, constants.ERROR,
                         key='ipa_ca_conf',
                         path=paths.IPA_CA_CONF,
                         error=result.message,
                         msg='The CA configuration {path} is invalid: '
                             '{error}')


@registry
class NGCAMarkerCheck(CAPlugin):
    """The CA and KRA role entries of this server carry the ngCA marker.

       Also reports a local Dogtag CA that ipa-server-upgrade did not
       convert, and the Dogtag CA servers (without ngCA) that remain in
       the topology.
    """
    requires = ('dirsrv',)

    def role_entry(self, role):
        dn = DN(('cn', role), ('cn', api.env.host), api.env.container_masters,
                api.env.basedn)
        return dn, self.conn.get_entry(dn, ['ipaConfigString'])

    @duration
    def check(self):
        if dogtag_ca_configured():
            yield Result(self, constants.ERROR,
                         key='dogtag_not_converted',
                         msg='The Dogtag CA of this server was not converted '
                             'to the native CA. Run ipa-server-upgrade '
                             '--check-dogtag-conversion to see why, then '
                             'ipa-server-upgrade.')

        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            return

        roles = [ca_constants.SERVICE_CA]
        if krainstance.KRAInstance(api.env.realm).is_installed():
            roles.append(ca_constants.SERVICE_KRA)
        for role in roles:
            key = 'ngca_marker_%s' % role
            try:
                dn, entry = self.role_entry(role)
            except errors.NotFound:
                yield Result(self, constants.ERROR,
                             key=key,
                             role=role,
                             host=api.env.host,
                             msg='The {role} role entry of {host} does not '
                                 'exist in cn=masters')
                continue
            values = [v.lower() for v in entry.get('ipaConfigString', [])]
            if masters.NG_CA.lower() not in values:
                yield Result(self, constants.ERROR,
                             key=key,
                             dn=str(dn),
                             marker=masters.NG_CA,
                             msg='{dn} lacks the {marker} marker. Run '
                                 'ipa-server-upgrade.')
            else:
                yield Result(self, constants.SUCCESS,
                             key=key,
                             dn=str(dn))

        own = api.env.host.lower()
        dogtag_servers = [
            fqdn for fqdn in masters.find_dogtag_ca_servers(conn=self.conn)
            if fqdn != own
        ]
        if dogtag_servers:
            yield Result(self, constants.WARNING,
                         key='dogtag_ca_servers',
                         servers=dogtag_servers,
                         msg='Dogtag CA servers remain in the topology: '
                             '{servers}. Never run ipa-ca-install or '
                             'ipa-kra-install on a 4.x server; replace them '
                             'with freeipa-ng CA servers.')
        else:
            yield Result(self, constants.SUCCESS,
                         key='dogtag_ca_servers',
                         servers=[])


@registry
class TimezoneCheck(CAPlugin):
    """The stored Dogtag dates use the configured time zone (R-T1).

       A mismatch makes the CA refuse requests (timezone_check =
       enforce) and corrupts dates in mixed topologies.
    """
    requires = ('dirsrv',)

    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            return

        try:
            tz = self.ca_config().timezone
            zone = getattr(tz, 'key', None) or str(tz)
        except Exception as e:
            logger.debug('Unable to read the configured time zone: %s', e)
            zone = None

        result = self.ipa_ca('timezone-check', '--json')
        report = result.data
        if not isinstance(report, dict):
            yield Result(self, constants.ERROR,
                         key='timezone',
                         error=result.message,
                         msg='Unable to run the time zone check: {error}')
            return

        mode = report.get('mode')
        if mode == 'off':
            yield Result(self, constants.WARNING,
                         key='timezone',
                         zone=zone,
                         msg='The time zone check of the CA is disabled '
                             '(timezone_check = off in ipa-ca.conf)')
            return
        if not report.get('ok'):
            yield Result(self, constants.CRITICAL,
                         key='timezone',
                         zone=zone,
                         mode=mode,
                         offsets=report.get('offsets'),
                         checked=report.get('checked'),
                         evidence=report.get('evidence'),
                         msg='The certificate records of the other CA '
                             'servers use another time zone than '
                             'dogtag_timezone {zone} (offsets {offsets} '
                             'seconds). Set the time zone of the stored '
                             'dates in ipa-ca.conf.')
            return
        for warning in report.get('warnings') or ():
            yield Result(self, constants.WARNING,
                         key='timezone_warning',
                         zone=zone,
                         warning=warning,
                         msg='Time zone check: {warning}')
        yield Result(self, constants.SUCCESS,
                     key='timezone',
                     zone=zone,
                     mode=mode,
                     checked=report.get('checked'),
                     evidence=report.get('evidence'))


@registry
class AuditLogSigningCheck(CAPlugin):
    """The signed audit log of the CA verifies without errors or gaps."""

    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            return

        try:
            config = self.ca_config()
            enabled = config.audit.enabled
            signed = config.audit.signed
            path = config.paths.audit_log
        except Exception as e:
            yield Result(self, constants.ERROR,
                         key='audit_log',
                         error=str(e),
                         msg='Unable to read the audit configuration: '
                             '{error}')
            return
        if not (enabled and signed):
            yield Result(self, constants.SUCCESS,
                         key='audit_log',
                         enabled=enabled,
                         signed=signed)
            return
        if not os.path.exists(path):
            yield Result(self, constants.WARNING,
                         key='audit_log',
                         path=path,
                         msg='The audit log {path} does not exist')
            return

        result = self.ipa_ca('audit-verify', '--json')
        report = result.data
        if not isinstance(report, dict):
            yield Result(self, constants.ERROR,
                         key='audit_log',
                         path=path,
                         error=result.message,
                         msg='Unable to verify the audit log {path}: '
                             '{error}')
            return
        problems = list(report.get('errors') or ())
        gaps = report.get('gseq_gaps') or ()
        if gaps:
            problems.append('%d gap(s) in the record sequence' % len(gaps))
        if problems:
            yield Result(self, constants.ERROR,
                         key='audit_log',
                         path=path,
                         errors=problems[:10],
                         count=len(problems),
                         msg='The signed audit log {path} does not verify: '
                             '{errors}')
        else:
            yield Result(self, constants.SUCCESS,
                         key='audit_log',
                         path=path,
                         records=report.get('records'))


@registry
class HSMTokenCheck(CAPlugin):
    """The HSM of the CA is usable: the PKCS#11 module exists, the token
       is reachable and holds the CA signing key."""

    @duration
    def check(self):
        if not self.ca.is_configured():
            logger.debug('CA is not configured, skipping')
            return
        if not self.ca.hsm_enabled:
            logger.debug('The CA does not use an HSM, skipping')
            return

        try:
            token = self.ca_config().token
            module = token.module
            token_name = token.token_name
        except Exception as e:
            yield Result(self, constants.CRITICAL,
                         key='hsm_token',
                         error=str(e),
                         msg='Unable to read the token configuration: '
                             '{error}')
            return
        if not module or not os.path.exists(module):
            yield Result(self, constants.CRITICAL,
                         key='hsm_module',
                         module=module,
                         msg='The PKCS#11 module {module} of the HSM does '
                             'not exist')
            return

        result = self.ipa_ca('status', '--json')
        report = result.data
        host_ca = report.get('host_ca') if isinstance(report, dict) \
            else None
        if not isinstance(host_ca, dict):
            yield Result(self, constants.CRITICAL,
                         key='hsm_token',
                         token=token_name,
                         error=result.message,
                         msg='Unable to check the HSM token {token}: '
                             '{error}')
            return
        if host_ca.get('error'):
            yield Result(self, constants.CRITICAL,
                         key='hsm_token',
                         token=token_name,
                         module=module,
                         error=host_ca['error'],
                         msg='The HSM token {token} is not usable: {error}')
            return
        if not host_ca.get('key_present'):
            yield Result(self, constants.CRITICAL,
                         key='hsm_ca_key',
                         token=token_name,
                         nickname=host_ca.get('nickname'),
                         msg='The CA signing key {nickname} is missing from '
                             'the HSM token {token}')
            return
        yield Result(self, constants.SUCCESS,
                     key='hsm_token',
                     token=token_name,
                     module=module)
