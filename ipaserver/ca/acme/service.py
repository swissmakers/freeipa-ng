#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ACME accounts, orders, authorizations, challenges, finalize, revoke.

Lifecycle of Dogtag ``ACMEEngine`` and ``ACME*Servlet``
(``AN/dogtag-data-and-semantics.md`` 5; ``doc/ng/ca-design.md`` 10.6,
17.4). Binding rules: every POST runs size bound, ``parse_jws``,
``check_request_url``, nonce consumption, key lookup, ``verify_jws`` and
then the **ownership check**: an order, authorization, challenge or
certificate is used only when its ``account_id`` equals the
JWS-authenticated account (else ``unauthorized``). Owner: W2-acme.
"""

import logging

logger = logging.getLogger(__name__)


class ACMEResponse:
    """HTTP-level result of an ACME operation."""

    __slots__ = ('status', 'body', 'headers', 'content_type')

    def __init__(self, status, body=None, headers=(), content_type=None):
        self.status = status
        self.body = body
        self.headers = list(headers)
        self.content_type = content_type


class ACMEService:
    """Thread-safe ACME service.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`
    """

    def __init__(self, runtime):
        self.runtime = runtime

    def is_enabled(self):
        """True when ``acmeEnabled`` is TRUE."""
        raise NotImplementedError

    def set_enabled(self, enabled, agent):
        """Write ``acmeEnabled``; audited."""
        raise NotImplementedError

    def directory(self):
        """Directory resource."""
        raise NotImplementedError

    def new_nonce(self, method='HEAD'):
        """``new-nonce`` resource."""
        raise NotImplementedError

    def new_account(self, jws):
        """``new-account`` (incl. ``onlyReturnExisting``)."""
        raise NotImplementedError

    def update_account(self, jws, account_id):
        """``acct/<id>`` (contact update, deactivation, POST-as-GET)."""
        raise NotImplementedError

    def new_order(self, jws):
        """``new-order``."""
        raise NotImplementedError

    def get_order(self, jws, order_id):
        """``order/<id>`` (POST-as-GET); owner only."""
        raise NotImplementedError

    def finalize_order(self, jws, order_id):
        """``order/<id>/finalize``: owner only; validate CSR names, issue."""
        raise NotImplementedError

    def get_authorization(self, jws, authz_id):
        """``authz/<id>``; owner only."""
        raise NotImplementedError

    def respond_challenge(self, jws, challenge_id):
        """``chall/<id>``: owner only; run the validator, update state."""
        raise NotImplementedError

    def get_certificate(self, jws, certificate_id):
        """``cert/<id>``: owner only; PEM certificate chain."""
        raise NotImplementedError

    def revoke_certificate(self, jws):
        """``revoke-cert`` (account or certificate key authorization)."""
        raise NotImplementedError

    def maintenance(self, now=None):
        """Purge the host nonce store; remove expired orders,
        authorizations and challenges (worker)."""
        raise NotImplementedError
