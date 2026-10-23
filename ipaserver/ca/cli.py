#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``ipa-ca`` administration tool (``python3 -m ipaserver.ca.cli``).

Subcommands: status, crl-generate (``--takeover``), crl-status,
crl-release, crl-verify, offline-sign, cert-fix, token, export-key,
lwca-sync, audit-verify, config-check, timezone-check, acme, pruning
(``doc/ng/ca-design.md`` 19.3). ``offline-sign`` and ``cert-fix`` are
equivalent to CA key access: root/ipaca only, audited with severity
``high``. Exit codes: 0 ok, 1 error, 2 usage. Owner: W3-ops.
"""

import logging
import sys

logger = logging.getLogger(__name__)


class Command:
    """One subcommand."""

    name = None
    help = None

    def add_arguments(self, parser):
        """Register arguments on an argparse sub-parser."""
        raise NotImplementedError

    def run(self, runtime, args):
        """Execute; returns the exit code."""
        raise NotImplementedError


def main(argv=None):
    """Tool entry point; returns the exit code."""
    raise NotImplementedError


if __name__ == '__main__':
    sys.exit(main())
