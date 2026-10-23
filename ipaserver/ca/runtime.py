#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Per-process composition root of the native CA.

A :class:`Runtime` lazily builds and owns the LDAP pool, the key token, the
repositories and every service (``doc/ng/ca-design.md`` section 5). It is
thread-safe and fork-aware: a runtime created in a parent process is never
used in a child; :func:`get_runtime` transparently builds a new one after
``fork()`` (mod_wsgi daemon processes, the worker).

Service modules are imported lazily inside the properties so that
importing this module is cheap and free of import cycles.
"""

import logging
import os
import threading

from ipaserver.ca import clock as clock_mod
from ipaserver.ca.errors import CAError

logger = logging.getLogger(__name__)

__all__ = ['Runtime', 'get_runtime', 'set_runtime', 'reset_runtime']


def _default_token_factory(config, clock):
    from ipaserver.ca.token import open_token
    return open_token(config, clock=clock)


def _default_pool_factory(config):
    from ipaserver.ca.storage.connection import LDAPConnectionPool
    return LDAPConnectionPool.from_config(config)


def _build_repositories(runtime):
    from ipaserver.ca.storage import Repositories
    return Repositories(runtime.ldap_pool, runtime.config,
                        clock=runtime.clock)


def _build_profiles(runtime):
    from ipaserver.ca.profile.engine import ProfileEngine
    return ProfileEngine(runtime)


def _build_authorities(runtime):
    from ipaserver.ca.lwca import AuthorityManager
    return AuthorityManager(runtime)


def _build_ca(runtime):
    from ipaserver.ca.engine import CertificateAuthority
    return CertificateAuthority(runtime)


def _build_crl(runtime):
    from ipaserver.ca.crl import CRLGenerator
    return CRLGenerator(runtime)


def _build_ocsp(runtime):
    from ipaserver.ca.ocsp import OCSPResponder
    return OCSPResponder(runtime)


def _build_kra(runtime):
    from ipaserver.ca.kra import KeyRecoveryAuthority
    return KeyRecoveryAuthority(runtime)


def _build_acme(runtime):
    from ipaserver.ca.acme.service import ACMEService
    return ACMEService(runtime)


def _build_audit(runtime):
    from ipaserver.ca.audit import AuditLog
    # the token is opened on the first signature, not when the first
    # record is written (agent authentication failures are audited
    # before anything else needs the token)
    return AuditLog(runtime.config, token=lambda: runtime.token,
                    clock=runtime.clock)


class Runtime:
    """Lazily built, thread-safe container of the CA services.

    :param config: :class:`ipaserver.ca.config.CAConfig`
    :param clock: :class:`ipaserver.ca.clock.Clock` (default system clock)
    :param token_factory: ``callable(config, clock) -> Token``
    :param pool_factory: ``callable(config) -> LDAPConnectionPool``
    :param builders: optional ``{name: callable(runtime)}`` overriding the
        service builders (tests)
    """

    _BUILDERS = {
        'repositories': _build_repositories,
        'profiles': _build_profiles,
        'authorities': _build_authorities,
        'ca': _build_ca,
        'crl': _build_crl,
        'ocsp': _build_ocsp,
        'kra': _build_kra,
        'acme': _build_acme,
        'audit': _build_audit,
    }

    def __init__(self, config, clock=None, token_factory=None,
                 pool_factory=None, builders=None):
        if config is None:
            raise CAError("Runtime requires a configuration")
        self.config = config
        self.clock = clock or clock_mod.DEFAULT_CLOCK
        self.pid = os.getpid()
        self._token_factory = token_factory or _default_token_factory
        self._pool_factory = pool_factory or _default_pool_factory
        self._builders = dict(self._BUILDERS)
        if builders:
            unknown = set(builders) - set(self._BUILDERS)
            if unknown:
                raise CAError("unknown runtime components: %s"
                              % ', '.join(sorted(unknown)))
            self._builders.update(builders)
        self._lock = threading.RLock()
        self._components = {}
        self._closed = False

    # -- generic machinery -------------------------------------------------

    def check_fork(self):
        """Raise :class:`CAError` if used in another process or closed."""
        if self._closed:
            raise CAError("runtime is closed")
        if os.getpid() != self.pid:
            raise CAError("runtime created in pid %d used in pid %d"
                          % (self.pid, os.getpid()))

    def _get(self, name, factory):
        self.check_fork()
        try:
            return self._components[name]
        except KeyError:
            pass
        with self._lock:
            self.check_fork()
            if name not in self._components:
                logger.debug("runtime: building %s", name)
                self._components[name] = factory()
            return self._components[name]

    def _service(self, name):
        return self._get(name, lambda: self._builders[name](self))

    # -- infrastructure ----------------------------------------------------

    @property
    def ldap_pool(self):
        """Per-process LDAPI connection pool."""
        return self._get('ldap_pool',
                         lambda: self._pool_factory(self.config))

    @property
    def token(self):
        """The key token (PKCS#11, or SoftToken in tests)."""
        return self._get('token',
                         lambda: self._token_factory(self.config,
                                                     self.clock))

    def token_if_open(self):
        """Return the token if it was already opened, else None."""
        return self._components.get('token')

    # -- services ------------------------------------------------------------

    @property
    def repositories(self):
        """:class:`ipaserver.ca.storage.Repositories`."""
        return self._service('repositories')

    @property
    def profiles(self):
        """:class:`ipaserver.ca.profile.engine.ProfileEngine`."""
        return self._service('profiles')

    @property
    def authorities(self):
        """:class:`ipaserver.ca.lwca.AuthorityManager`."""
        return self._service('authorities')

    @property
    def ca(self):
        """:class:`ipaserver.ca.engine.CertificateAuthority`."""
        return self._service('ca')

    @property
    def crl(self):
        """:class:`ipaserver.ca.crl.CRLGenerator`."""
        return self._service('crl')

    @property
    def ocsp(self):
        """:class:`ipaserver.ca.ocsp.OCSPResponder`."""
        return self._service('ocsp')

    @property
    def kra(self):
        """:class:`ipaserver.ca.kra.KeyRecoveryAuthority`."""
        return self._service('kra')

    @property
    def acme(self):
        """:class:`ipaserver.ca.acme.service.ACMEService`."""
        return self._service('acme')

    @property
    def audit(self):
        """:class:`ipaserver.ca.audit.AuditLog`."""
        return self._service('audit')

    # -- lifecycle -----------------------------------------------------------

    def close(self):
        """Close audit log, token and LDAP pool; idempotent.

        In a process other than the creating one nothing is closed: the
        parent owns sockets and PKCS#11 sessions. The audit log is closed
        first, while the token is still available for its final signing
        record.
        """
        with self._lock:
            if self._closed:
                return
            audit = self._components.get('audit')
        if audit is not None and os.getpid() == self.pid:
            try:
                audit.close()
            except Exception as e:
                logger.error("runtime: closing audit failed: %s", e)
        with self._lock:
            if self._closed:
                return
            self._closed = True
            components = self._components
            self._components = {}
        if os.getpid() != self.pid:
            return
        for name in ('token', 'ldap_pool'):
            component = components.get(name)
            if component is None:
                continue
            try:
                component.close()
            except Exception as e:
                logger.error("runtime: closing %s failed: %s", name, e)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    def __repr__(self):
        return 'Runtime(pid=%d, components=%s)' % (
            self.pid, sorted(self._components))


# ---------------------------------------------------------------------------
# Process-wide singleton
# ---------------------------------------------------------------------------

_runtime = None
_runtime_lock = threading.Lock()


def _after_fork_in_child():
    global _runtime, _runtime_lock
    # never close: the parent owns the inherited resources
    _runtime = None
    _runtime_lock = threading.Lock()


if hasattr(os, 'register_at_fork'):
    os.register_at_fork(after_in_child=_after_fork_in_child)


def get_runtime(config_path=None):
    """Return the process-wide runtime, building it on first use.

    :param config_path: ``ipa-ca.conf`` path for the first call (default
        :data:`ipaserver.ca.config.DEFAULT_CONFIG_PATH`)
    """
    global _runtime
    current = _runtime
    if current is not None and current.pid == os.getpid() and \
            not current._closed:
        return current
    with _runtime_lock:
        current = _runtime
        if current is None or current.pid != os.getpid() or \
                current._closed:
            from ipaserver.ca import config as config_mod
            path = config_path or config_mod.DEFAULT_CONFIG_PATH
            _runtime = Runtime(config_mod.load_config(path))
        return _runtime


def set_runtime(runtime):
    """Install *runtime* as the process-wide runtime (tests, CLI)."""
    global _runtime
    if runtime is not None and not isinstance(runtime, Runtime):
        raise CAError("set_runtime() expects a Runtime")
    with _runtime_lock:
        _runtime = runtime


def reset_runtime():
    """Close and forget the process-wide runtime (tests)."""
    global _runtime
    with _runtime_lock:
        current, _runtime = _runtime, None
    if current is not None:
        current.close()
