#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Agent authentication by exact DER certificate mapping.

Implements ``doc/ng/ca-design.md`` 10.2 (no subject-DN matching, revoked
agent certificates rejected, bounded cache). Owner: W3-web.
"""

import logging

logger = logging.getLogger(__name__)


class AgentAuthenticator:
    """Maps verified client certificates to ``o=ipaca`` users.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`
    """

    def __init__(self, runtime):
        self.runtime = runtime

    def authenticate(self, request, subsystem='ca'):
        """Return an :class:`~ipaserver.ca.profile.context.AuthToken`.

        The certificate record status is read on every call (never
        cached); the DER -> user/groups mapping is cached for
        ``[ca] agent_cache_ttl`` (design 10.2).

        :param subsystem: ``'ca'`` (o=ipaca) or ``'kra'`` (o=kra,o=ipaca)
        :raises UnauthorizedException: no, unverified or unmapped
            certificate; the web layer answers it with the 401 non-JSON
            response of D-CA-23
        :raises ForbiddenException: revoked, held or unknown agent
            certificate, disabled user (403 ``Authorization Error``)
        """
        raise NotImplementedError

    def require(self, token, groups):
        """Require membership in one of *groups*.

        :raises ForbiddenException: 403 ``Authorization Error``
        """
        raise NotImplementedError
