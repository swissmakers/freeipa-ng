#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Agent authentication by exact DER certificate mapping.

Implements ``doc/ng/ca-design.md`` 10.2 (no subject-DN matching, revoked
agent certificates rejected, bounded cache):

1. the client certificate comes from ``SSL_CLIENT_CERT`` with
   ``SSL_CLIENT_VERIFY == SUCCESS`` only (:meth:`Request.
   client_certificate`);
2. ``description`` lookup below ``ou=people`` of ``o=ipaca`` (CA) or
   ``o=kra,o=ipaca`` (KRA) and a constant-time comparison of the
   presented DER with every ``userCertificate`` value; zero or several
   users holding the certificate fail (``UserRepository.
   find_by_certificate``);
3. ``userstate`` absent or ``1``;
4. the certificate's own record must exist in this CA's repository with
   status ``VALID``, its issuer must be one of this CA's authorities and
   it must be inside its validity period -- read on **every** request;
5. group memberships build the
   :class:`~ipaserver.ca.profile.context.AuthToken`.

Steps 2, 3 and 5 are read on every request by default, like Dogtag's
``CertUserDBAuthentication``: mod_wsgi runs several processes and the
user entry and groups change in any of them or on another server
(``userstate``, group removal, a user added by an installer after a
failed mapping). An operator may cache them per process for
``[ca] agent_cache_ttl`` seconds keyed by SHA-256 of the DER (positive
and negative results); such changes then apply after that delay.
Every outcome is written to the signed audit log (``AUTH``/``AUTHZ``).
Owner: W3-web.
"""

import hashlib
import hmac
import logging

from cryptography import x509 as crypto_x509

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.profile.context import AuthToken
from ipaserver.ca.storage.cache import TTLCache
from ipaserver.ca.web.request import log_text
from ipaserver.ca.x509 import verify as x509_verify

logger = logging.getLogger(__name__)

__all__ = ['AgentAuthenticator', 'AgentIdentity', 'AuthenticationRequired',
           'MSG_AUTHORIZATION_ERROR', 'SUBSYSTEM_CA', 'SUBSYSTEM_KRA']

SUBSYSTEM_CA = 'ca'
SUBSYSTEM_KRA = 'kra'
MSG_AUTHORIZATION_ERROR = 'Authorization Error'
MSG_UNAUTHORIZED = 'Unauthorized'
#: bound of the per-process mapping cache
CACHE_SIZE = 1024
_ANONYMOUS = 'anonymous'
_NEGATIVE = object()


class AuthenticationRequired(errors.UnauthorizedException):
    """No, unverified or unmapped client certificate (HTTP 401).

    The application answers it with the plain-text 401 of D-CA-23 (or the
    route specific form: JSON on ``POST /certrequests``, XML on
    ``updateCRL``); the reason is only logged and audited.
    """

    def __init__(self, reason):
        super().__init__(MSG_UNAUTHORIZED)
        self.reason = reason


class AgentIdentity:
    """Mapped ``cmsuser`` (cached part of an authentication)."""

    __slots__ = ('uid', 'user_dn', 'groups', 'full_name', 'email')

    def __init__(self, uid, user_dn, groups, full_name=None, email=None):
        self.uid = uid
        self.user_dn = user_dn
        self.groups = frozenset(groups)
        self.full_name = full_name
        self.email = email

    def __repr__(self):
        return '<AgentIdentity %s>' % self.uid


def _serial_text(cert):
    return '0x%x' % cert.serial_number


class AgentAuthenticator:
    """Maps verified client certificates to ``o=ipaca`` users.

    :param runtime: :class:`ipaserver.ca.runtime.Runtime`
    """

    def __init__(self, runtime):
        self.runtime = runtime
        ttl = runtime.config.ca.agent_cache_ttl
        self._cache = TTLCache(maxsize=CACHE_SIZE, ttl=ttl)

    # -- audit ---------------------------------------------------------------

    def _audit(self, event, subject, outcome, request, **attrs):
        """Write an audit record; failures are logged, never raised."""
        route = getattr(request, 'route', None)
        if route is not None and route.name:
            attrs['Route'] = route.name
        if request is not None and request.remote_addr:
            attrs['ClientAddress'] = request.remote_addr
        try:
            self.runtime.audit.log(event, subject, outcome, **attrs)
        except errors.CAValueError:
            raise
        except Exception as e:
            logger.error("Unable to write audit event %s: %s", event, e)

    def _fail(self, request, reason, subject=_ANONYMOUS, cert=None,
              forbidden=False):
        attrs = {'AuthMgr': constants.AUTHMGR_CERT_USERDB,
                 'Reason': reason[:256]}
        if cert is not None:
            attrs['CertSerialNum'] = _serial_text(cert)
            attrs['AttemptedCred'] = codec.dn_string(cert.subject)[:256]
        logger.info("agent authentication failed (%s %s): %s",
                    log_text(request.method), request.log_path, reason)
        self._audit('AUTH', subject, 'Failure', request, **attrs)
        if forbidden:
            return errors.ForbiddenException(MSG_AUTHORIZATION_ERROR)
        return AuthenticationRequired(reason)

    # -- mapping -------------------------------------------------------------

    def _users(self, subsystem):
        repos = self.runtime.repositories
        if subsystem == SUBSYSTEM_CA:
            return repos.users
        if subsystem == SUBSYSTEM_KRA:
            return repos.kra_users
        raise errors.CAValueError("unknown subsystem %r" % (subsystem,))

    def _map(self, cert_der, subsystem):
        """DER -> :class:`AgentIdentity` or None (cached)."""
        key = (subsystem, hashlib.sha256(cert_der).digest())
        cached = self._cache.get(key)
        if cached is not None:
            return None if cached is _NEGATIVE else cached
        user = self._users(subsystem).find_by_certificate(cert_der)
        if user is None:
            self._cache.set(key, _NEGATIVE)
            return None
        identity = AgentIdentity(user.uid, str(user.dn), user.groups,
                                 full_name=user.full_name, email=user.email)
        self._cache.set(key, identity)
        return identity

    def invalidate(self):
        """Drop the mapping cache (tests, configuration changes)."""
        self._cache.invalidate()

    # -- certificate status (never cached) -----------------------------------

    def _certificate_problem(self, cert_der, cert):
        """Reason why an agent certificate is unacceptable, or None.

        One base read of the certificate record per request (design 10.2
        step 5, D-CA-14); LDAP outages propagate (503).
        """
        issuer_der, _subject = codec.cert_name_ders(cert_der)
        authority = self.runtime.authorities.find_by_subject(issuer_der)
        if authority is None or authority.certificate is None:
            return 'issuer is not an authority of this CA'
        try:
            x509_verify.verify_certificate(
                cert_der, x509_verify.load_public_key(
                    authority.info().public_key))
        except errors.CAError:
            return 'certificate is not signed by its issuing authority'
        now = self.runtime.clock.now()
        if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
            return 'certificate is outside its validity period'
        try:
            record = self.runtime.repositories.certs.get(cert.serial_number)
        except errors.EntryNotFound:
            return 'certificate is unknown to this CA'
        stored = record.certificate
        if len(stored) != len(cert_der) or \
                not hmac.compare_digest(stored, cert_der):
            return 'certificate differs from the stored record'
        if record.status != constants.CERT_STATUS_VALID:
            return 'certificate status is %s' % (record.status,)
        return None

    # -- public API -----------------------------------------------------------

    def authenticate(self, request, subsystem=SUBSYSTEM_CA):
        """Return an :class:`~ipaserver.ca.profile.context.AuthToken`.

        The certificate record status is read on every call (never
        cached); the DER -> user/groups mapping only when
        ``[ca] agent_cache_ttl`` is set (default 0, design 10.2). The
        mapped identity is stored as ``request.agent``.

        :param subsystem: ``'ca'`` (o=ipaca) or ``'kra'`` (o=kra,o=ipaca)
        :raises AuthenticationRequired: no, unverified or unmapped
            certificate; the web layer answers it with the 401 non-JSON
            response of D-CA-23
        :raises ForbiddenException: revoked, held or unknown agent
            certificate, disabled user (403 ``Authorization Error``)
        """
        cert_der = request.client_certificate()
        if cert_der is None:
            raise self._fail(request, 'no verified client certificate')
        cert = crypto_x509.load_der_x509_certificate(cert_der)
        identity = self._map(cert_der, subsystem)
        if identity is None:
            raise self._fail(request, 'certificate maps to no %s user'
                             % subsystem, cert=cert)
        problem = self._certificate_problem(cert_der, cert)
        if problem is not None:
            raise self._fail(request, problem, subject=identity.uid,
                             cert=cert, forbidden=True)
        token = AuthToken(constants.AUTHMGR_CERT_USERDB, identity.uid,
                          user_dn=identity.user_dn, groups=identity.groups,
                          cert_der=cert_der,
                          auth_time=self.runtime.clock.now_ms())
        request.agent = identity
        request.auth_token = token
        self._audit('AUTH', identity.uid, 'Success', request,
                    AuthMgr=constants.AUTHMGR_CERT_USERDB,
                    CertSerialNum=_serial_text(cert))
        return token

    def require(self, token, groups, request=None):
        """Require membership in one of *groups*.

        :raises ForbiddenException: 403 ``Authorization Error``
        """
        groups = frozenset(groups)
        if token is not None and token.groups & groups:
            return
        uid = token.uid if token is not None else _ANONYMOUS
        logger.info("agent %s lacks one of the groups %s", uid,
                    ', '.join(sorted(groups)))
        self._audit('AUTHZ', uid, 'Failure', request,
                    RequiredGroups=', '.join(sorted(groups))[:512])
        raise errors.ForbiddenException(MSG_AUTHORIZATION_ERROR)
