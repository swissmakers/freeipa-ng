#
# Copyright (C) 2020  FreeIPA Contributors see COPYING for license
#
"""ipa-acme-manage: the ACME service and certificate pruning of the CA.

``enable``/``disable``/``status`` drive the topology-wide ``acmeEnabled``
flag through ``ipa-ca acme``; ``pruning`` edits the ``[pruning]`` section of
``/etc/ipa/ca/ipa-ca.conf`` of this server through ``ipa-ca pruning``.
"""

import enum
import json
import logging

from ipalib import api, x509
from ipalib.facts import is_ipa_configured
from ipaplatform import services
from ipaplatform.paths import paths
from ipapython.admintool import AdminTool, ScriptError
from ipapython import config
from ipapython.ipautil import run
from ipaserver.install import cainstance
from ipaserver.install.ca import lookup_random_serial_number_version

logger = logging.getLogger(__name__)

default_pruning_options = {
    'certRetentionTime': '30',
    'certRetentionUnit': 'day',
    'certSearchSizeLimit': '1000',
    'certSearchTimeLimit': '0',
    'requestRetentionTime': '30',
    'requestRetentionUnit': 'day',
    'requestSearchSizeLimit': '1000',
    'requestSearchTimeLimit': '0',
    'cron': ''
}

pruning_labels = {
    'certRetentionTime': 'Certificate Retention Time',
    'certRetentionUnit': 'Certificate Retention Unit',
    'certSearchSizeLimit': 'Certificate Search Size Limit',
    'certSearchTimeLimit': 'Certificate Search Time Limit',
    'requestRetentionTime': 'Request Retention Time',
    'requestRetentionUnit': 'Request Retention Unit',
    'requestSearchSizeLimit': 'Request Search Size Limit',
    'requestSearchTimeLimit': 'Request Search Time Limit',
    'cron': 'cron Schedule'
}

#: retention units of the command line, largest first (seconds)
RETENTION_UNITS = (
    ('year', 365 * 86400),
    ('day', 86400),
    ('hour', 3600),
    ('minute', 60),
)
_UNIT_SECONDS = dict(RETENTION_UNITS)

_CRON_RANGES = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 6))


def validate_range(val, min, max):
    """The cron subset of the CA scheduler accepts ``*`` or numbers.

    It is left as an exercise for the user to do month/day validation so
    requesting Feb 31 will be accepted.
    """
    if val == '*':
        return

    if '-' in val or '/' in val:
        raise ValueError(f"{val} ranges are not supported")

    try:
        int(val)
    except ValueError:
        # raise a clearer error
        raise ValueError(f"{val} is not a valid integer")

    if int(val) < min or int(val) > max:
        raise ValueError(f"{val} not within the range {min}-{max}")


def validate_cron(cron):
    """Validate a 5-field cron expression; raises ValueError."""
    fields = cron.split()
    if len(fields) != 5:
        raise ValueError("Invalid format for --cron")
    for field, (low, high) in zip(fields, _CRON_RANGES):
        for value in field.split(','):
            validate_range(value, low, high)


def split_duration(seconds):
    """Return ``(time, unit)`` for a retention of *seconds*, using the
    largest unit that divides it."""
    seconds = int(seconds)
    for unit, factor in RETENTION_UNITS:
        if seconds % factor == 0:
            return seconds // factor, unit
    return seconds, 'second'


def retention_seconds(time_value, unit, current_seconds):
    """Retention in seconds after ``--*retention``/``--*retentionunit``.

    A missing time keeps the current time in the new unit, a missing unit
    keeps the current unit (4.x semantics of separate time and unit).
    """
    current_time, current_unit = split_duration(current_seconds)
    if time_value is None:
        time_value = current_time
    if unit is None:
        unit = current_unit if current_unit in _UNIT_SECONDS else 'day'
    return int(time_value) * _UNIT_SECONDS[unit]


def run_ca_tool(args):
    """Run ``ipa-ca`` (it drops root privileges itself)."""
    return run([paths.IPA_CA_TOOL] + list(args), raiseonerr=False,
               capture_output=True, capture_error=True)


def _check(result, what):
    if result.returncode != 0:
        error = (result.error_output or result.output or '').strip()
        raise RuntimeError("%s failed: %s" % (
            what, error or 'exit code %d' % result.returncode))
    return result


def _json(result, what):
    try:
        return json.loads(result.output)
    except (TypeError, ValueError) as e:
        raise RuntimeError("%s returned no JSON: %s" % (what, e))


def acme_set_enabled(enabled):
    """Set the topology-wide ``acmeEnabled`` flag."""
    action = 'enable' if enabled else 'disable'
    _check(run_ca_tool(['acme', action]), 'ipa-ca acme %s' % action)


def acme_status_line():
    """``ACME is enabled`` or ``ACME is disabled``."""
    result = _check(run_ca_tool(['acme', 'status']), 'ipa-ca acme status')
    for line in result.output.splitlines():
        if line.startswith('ACME is '):
            return line.strip()
    raise RuntimeError("unexpected 'ipa-ca acme status' output: %r"
                       % result.output)


def pruning_config():
    """``[pruning]`` of ``ipa-ca.conf`` (``ipa-ca pruning show --json``)."""
    result = _check(run_ca_tool(['pruning', 'show', '--json']),
                    'ipa-ca pruning show')
    return _json(result, 'ipa-ca pruning show')


def _format_schedule(schedule):
    if not schedule:
        return ''
    if isinstance(schedule, str):
        return schedule
    return ' '.join('*' if field is None else
                    ','.join(str(n) for n in field) for field in schedule)


def pruning_display(values):
    """``(enabled, {4.x option: text})`` of ``pruning show`` values."""
    cert_time, cert_unit = split_duration(values['cert_retention'])
    request_time, request_unit = split_duration(values['request_retention'])
    shown = {
        'certRetentionTime': str(cert_time),
        'certRetentionUnit': cert_unit,
        'certSearchSizeLimit': str(values['cert_search_size_limit']),
        'certSearchTimeLimit': str(values['cert_search_time_limit']),
        'requestRetentionTime': str(request_time),
        'requestRetentionUnit': request_unit,
        'requestSearchSizeLimit': str(values['request_search_size_limit']),
        'requestSearchTimeLimit': str(values['request_search_time_limit']),
        'cron': _format_schedule(values.get('schedule')),
    }
    return bool(values.get('enabled')), shown


def pruning_set_args(options, current):
    """``ipa-ca pruning set`` arguments for the command line *options*.

    :param current: current ``pruning show --json`` values
    """
    args = []
    if options.enable:
        args.append('--enable')
    elif options.disable:
        args.append('--disable')
    if (options.certretention is not None or
            options.certretentionunit is not None):
        args.extend(['--cert-retention', '%ds' % retention_seconds(
            options.certretention, options.certretentionunit,
            current['cert_retention'])])
    if (options.requestretention is not None or
            options.requestretentionunit is not None):
        args.extend(['--request-retention', '%ds' % retention_seconds(
            options.requestretention, options.requestretentionunit,
            current['request_retention'])])
    for option, flag in (
            ('certsearchsizelimit', '--cert-search-size-limit'),
            ('certsearchtimelimit', '--cert-search-time-limit'),
            ('requestsearchsizelimit', '--request-search-size-limit'),
            ('requestsearchtimelimit', '--request-search-time-limit')):
        value = getattr(options, option)
        if value is not None:
            args.extend([flag, str(value)])
    if options.cron:
        args.extend(['--schedule', options.cron])
    return args


class Command(enum.Enum):
    ENABLE = 'enable'
    DISABLE = 'disable'
    STATUS = 'status'
    PRUNE = 'pruning'


class IPAACMEManage(AdminTool):
    command_name = "ipa-acme-manage"
    usage = "%prog [enable|disable|status|pruning]"
    description = "Manage the IPA ACME service"

    @classmethod
    def add_options(cls, parser):

        group = config.OptionGroup(parser, 'Pruning')
        group.add_option(
            "--enable", dest="enable", action="store_true",
            default=False, help="Enable certificate pruning")
        group.add_option(
            "--disable", dest="disable", action="store_true",
            default=False, help="Disable certificate pruning")
        group.add_option(
            "--cron", dest="cron", action="store",
            default=None, help="Configure the pruning cron job")
        group.add_option(
            "--certretention", dest="certretention", action="store",
            default=None, help="Certificate retention time", type=int)
        group.add_option(
            "--certretentionunit", dest="certretentionunit", action="store",
            choices=['minute', 'hour', 'day', 'year'],
            default=None, help="Certificate retention units")
        group.add_option(
            "--certsearchsizelimit", dest="certsearchsizelimit",
            action="store",
            default=None, help="LDAP search size limit", type=int)
        group.add_option(
            "--certsearchtimelimit", dest="certsearchtimelimit", action="store",
            default=None, help="LDAP search time limit", type=int)
        group.add_option(
            "--requestretention", dest="requestretention", action="store",
            default=None, help="Request retention time", type=int)
        group.add_option(
            "--requestretentionunit", dest="requestretentionunit",
            choices=['minute', 'hour', 'day', 'year'],
            action="store", default=None, help="Request retention units")
        group.add_option(
            "--requestsearchsizelimit", dest="requestsearchsizelimit",
            action="store",
            default=None, help="LDAP search size limit", type=int)
        group.add_option(
            "--requestsearchtimelimit", dest="requestsearchtimelimit",
            action="store",
            default=None, help="LDAP search time limit", type=int)
        group.add_option(
            "--config-show", dest="config_show", action="store_true",
            default=False, help="Show the current pruning configuration")
        group.add_option(
            "--run", dest="run", action="store_true",
            default=False, help="Run the pruning job now")
        parser.add_option_group(group)
        super(IPAACMEManage, cls).add_options(parser, debug_option=True)

    def validate_options(self):
        super(IPAACMEManage, self).validate_options(needs_root=True)

        if len(self.args) < 1:
            self.option_parser.error('missing command argument')

        if self.args[0] == "pruning":
            if self.options.enable and self.options.disable:
                self.option_parser.error("Cannot both enable and disable")
            elif (
                any(
                    [
                        self.options.enable,
                        self.options.disable,
                        self.options.cron,
                        self.options.certretention is not None,
                        self.options.certretentionunit,
                        self.options.requestretention is not None,
                        self.options.requestretentionunit,
                        self.options.certsearchsizelimit is not None,
                        self.options.certsearchtimelimit is not None,
                        self.options.requestsearchsizelimit is not None,
                        self.options.requestsearchtimelimit is not None,
                    ]
                )
                and (self.options.config_show or self.options.run)
            ):

                self.option_parser.error(
                    "Cannot change and show config or run at the same time"
                )
            elif self.options.cron:
                try:
                    validate_cron(self.options.cron)
                except ValueError as e:
                    self.option_parser.error(str(e))

        try:
            self.command = Command(self.args[0])
        except ValueError:
            self.option_parser.error(f'unknown command "{self.args[0]}"')

    def check_san_status(self):
        """
        Require the Apache cert to have ipa-ca.$DOMAIN SAN
        """
        cert = x509.load_certificate_from_file(paths.HTTPD_CERT_FILE)
        cainstance.check_ipa_ca_san(cert)

    def config_show(self):
        enabled, shown = pruning_display(pruning_config())
        print("Status: {}".format('enabled' if enabled else 'disabled'))
        for option in (
            'certRetentionTime', 'certRetentionUnit',
            'certSearchSizeLimit', 'certSearchTimeLimit',
            'requestRetentionTime', 'requestRetentionUnit',
            'requestSearchSizeLimit', 'requestSearchTimeLimit',
            'cron',
        ):
            value = shown[option] or default_pruning_options[option]
            print("{}: {}".format(pruning_labels[option], value))

    def run_pruning(self):
        """Run the pruning job once on this server."""
        result = run_ca_tool(['pruning', 'run', '--json'])
        report = None
        if result.output:
            try:
                report = json.loads(result.output)
            except ValueError:
                report = None
        if report is None:
            _check(result, 'ipa-ca pruning run')
            raise RuntimeError("ipa-ca pruning run returned no JSON")
        if report.get('skipped'):
            raise ScriptError(
                "Pruning was not run: {}".format(report['skipped']))
        _check(result, 'ipa-ca pruning run')
        for key in sorted(report):
            print("{}: {}".format(key, report[key]))

    def pruning(self):
        # Pruning needs random serial numbers (no serial ranges).
        if lookup_random_serial_number_version(api) == 0:
            raise RuntimeError(
                'Certificate pruning requires random serial numbers'
            )

        if self.options.config_show:
            self.config_show()
            return

        if self.options.run:
            self.run_pruning()
            return

        args = pruning_set_args(self.options, pruning_config())
        if args:
            _check(run_ca_tool(['pruning', 'set'] + args),
                   'ipa-ca pruning set')
            ca_service = services.knownservices.ipa_ca
            if ca_service.is_running():
                ca_service.reload_or_restart()

        self.config_show()

    def run(self):
        if not is_ipa_configured():
            print("IPA is not configured.")
            return 2

        if not cainstance.is_ca_installed_locally():
            print("CA is not installed on this server.")
            return 3

        api.bootstrap(in_server=True, confdir=paths.ETC_IPA)
        api.finalize()
        api.Backend.ldap2.connect()

        try:
            if self.command == Command.ENABLE:
                self.check_san_status()
                acme_set_enabled(True)
            elif self.command == Command.DISABLE:
                acme_set_enabled(False)
            elif self.command == Command.STATUS:
                print(acme_status_line())
            elif self.command == Command.PRUNE:
                self.pruning()
            else:
                raise RuntimeError('programmer error: unhandled enum case')
        finally:
            api.Backend.ldap2.disconnect()

        return 0
