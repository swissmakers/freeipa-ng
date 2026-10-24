#
# Copyright (C) 2015  FreeIPA Contributors see COPYING for license
#

import logging
import os

from ipalib import api
from ipaplatform.paths import paths
from ipapython import admintool
from ipaserver.install import installutils
from ipaserver.install import server

logger = logging.getLogger(__name__)


class DogtagConversionBlocked(admintool.ScriptError):
    """``--check-dogtag-conversion`` found blocking errors (T4R2-F1).

    The plan with the findings is on stdout; the command fails with the
    exit code of the check instead of reporting success.
    """
    def __init__(self, rval=1):
        super(DogtagConversionBlocked, self).__init__(
            'The Dogtag conversion is blocked by the errors listed above',
            rval=rval)


class ServerUpgrade(admintool.AdminTool):
    log_file_name = paths.IPAUPGRADE_LOG
    command_name = 'ipa-server-upgrade'

    usage = "%prog [options]"

    @classmethod
    def add_options(cls, parser):
        super(ServerUpgrade, cls).add_options(parser)
        parser.add_option("--force", action="store_true",
                          dest="force", default=False,
                          help="force upgrade (alias for "
                               "--skip-version-check)")
        parser.add_option("--skip-version-check", action="store_true",
                          dest="skip_version_check", default=False,
                          help="skip version check. WARNING: this may break "
                               "your system")
        parser.add_option("--check-dogtag-conversion", action="store_true",
                          dest="check_dogtag_conversion", default=False,
                          help="print the plan of the conversion of the "
                               "local Dogtag CA to the native CA and exit "
                               "without changing anything")
        parser.add_option("--dogtag-timezone", dest="dogtag_timezone",
                          metavar="ZONE", default=None,
                          help="IANA time zone in which the Dogtag CA "
                               "stored its dates (default: detected; "
                               "environment IPA_NG_DOGTAG_TIMEZONE)")

    def validate_options(self):
        super(ServerUpgrade, self).validate_options(needs_root=True)

        installutils.check_server_configuration()

        if self.options.force:
            self.options.skip_version_check = True

        from ipaserver.ca import errors as ca_errors
        from ipaserver.ca import migrate
        zone = self.options.dogtag_timezone
        source = '--dogtag-timezone'
        if zone is None and os.environ.get(migrate.TIMEZONE_ENV):
            zone = os.environ[migrate.TIMEZONE_ENV]
            source = migrate.TIMEZONE_ENV
        if zone is not None:
            try:
                migrate.validate_timezone(zone)
            except ca_errors.CAValueError as e:
                self.option_parser.error("%s: %s" % (source, e))

    def setup_logging(self):
        super(ServerUpgrade, self).setup_logging(log_file_mode='a')

    def run(self):
        super(ServerUpgrade, self).run()

        api.bootstrap(in_server=True, context='updates', confdir=paths.ETC_IPA)
        api.finalize()

        if self.options.check_dogtag_conversion:
            from ipaserver.install.server.upgrade import (
                check_dogtag_conversion)
            rc = check_dogtag_conversion(self.options)
            if rc:
                # AdminTool logs success for every return value; a blocked
                # conversion must end with an error and the exit code 1
                raise DogtagConversionBlocked(rval=rc)
            return rc

        self.keep_dogtag_startable()
        try:
            server.upgrade_check(self.options)
            server.upgrade(self.options)
        except RuntimeError as e:
            raise admintool.ScriptError(str(e))

        return None

    @staticmethod
    def keep_dogtag_startable():
        """Repair the pki-tomcatd drop-in of a Dogtag CA that is not
        converted yet before anything else of the upgrade runs (T4-F5):
        the conversion repairs it as well, but an upgrade that fails
        before its CA step must not leave a Dogtag CA that cannot start.
        """
        from ipaserver.ca import migrate
        try:
            migrate.repair_dogtag_dropin()
        except Exception as e:
            logger.warning("Cannot check the pki-tomcatd drop-in: %s", e)

    def handle_error(self, exception):
        # do not log this message when ipa is not installed, nor for the
        # dry run of the conversion: it changed nothing
        if not isinstance(exception, (SystemExit, DogtagConversionBlocked)):
            logger.error("IPA server upgrade failed: Inspect "
                         "/var/log/ipaupgrade.log and run command "
                         "ipa-server-upgrade manually.")
        return installutils.handle_error(exception, self.log_file_name)
