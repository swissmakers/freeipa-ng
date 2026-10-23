#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Host-local ACME nonce store (sqlite3 under ``[paths] run_dir``).

Nonces are valid only on the host that issued them, like Dogtag 11.9 in
IPA (in-memory nonces). The database ``<run_dir>/acme-nonces.sqlite`` is
shared by the mod_wsgi processes of one host; consumption is one atomic
``DELETE`` that succeeds for exactly one caller (``doc/ng/ca-design.md``
8.12, 13.12, D-CA-27). Owner: W1-acme.

Importing this module opens nothing; the database is created on first use.
"""

import logging

logger = logging.getLogger(__name__)

#: file name below ``[paths] run_dir``
NONCE_DB_NAME = 'acme-nonces.sqlite'
#: sqlite busy timeout in seconds
BUSY_TIMEOUT = 5


class HostNonceStore:
    """Bounded, multi-process safe nonce store.

    One sqlite3 connection per thread, opened lazily and re-opened after
    fork; WAL mode; the file is created with mode 0600. Database errors
    are raised as :class:`ipaserver.ca.errors.StorageUnavailable`.

    :param path: database file
    :param max_entries: bound; the oldest rows are evicted on insert
    :param clock: :class:`ipaserver.ca.clock.Clock`
    """

    def __init__(self, path, max_entries=100000, clock=None):
        self.path = path
        self.max_entries = max_entries
        self.clock = clock

    def add(self, nonce, expires):
        """Store *nonce* (str) valid until *expires* (aware datetime)."""
        raise NotImplementedError

    def consume(self, nonce, now):
        """Delete *nonce* if it exists and is unexpired.

        :returns: True for exactly one caller, False for unknown, expired
            or already consumed nonces
        """
        raise NotImplementedError

    def purge(self, now):
        """Delete expired rows; returns the number removed."""
        raise NotImplementedError

    def close(self):
        """Close the connections of this process (idempotent)."""
        raise NotImplementedError
