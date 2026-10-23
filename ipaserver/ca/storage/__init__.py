#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""LDAP repositories of the native CA (``o=ipaca`` and main suffix).

Owner: W1-storage. See ``doc/ng/ca-design.md`` section 13.
"""

import importlib
import logging
import threading

from ipaserver.ca import constants

logger = logging.getLogger(__name__)

__all__ = ['Repositories']

#: repository name -> (module, class, constructor keyword arguments).
#: Submodules are imported on first use so that importing a light module
#: of this package (``storage.cache``, ``storage.filters``) does not load
#: the LDAP connection code (``test_imports.py``).
_FACTORIES = {
    'certs': ('certs', 'CertificateRepository', {}),
    'requests': ('requests', 'RequestRepository', {}),
    'crl': ('crl', 'CRLRepository', {}),
    'authorities': ('authorities', 'AuthorityRepository', {}),
    'profiles': ('profiles', 'ProfileRepository', {}),
    'users': ('users', 'UserRepository',
              {'suffix': constants.IPACA_SUFFIX}),
    'kra_users': ('users', 'UserRepository',
                  {'suffix': constants.KRA_SUFFIX}),
    'kra_keys': ('kra', 'KeyRepository', {}),
    'acme': ('acme', 'ACMERepository', {}),
    'security_domain': ('securitydomain', 'SecurityDomainRepository', {}),
    'roles': ('ngconfig', 'ServerRoles', {}),
    'mirror': ('ngconfig', 'CAMirror', {}),
}


def _build(name, pool, config, clock):
    module_name, class_name, kwargs = _FACTORIES[name]
    module = importlib.import_module('%s.%s' % (__name__, module_name))
    return getattr(module, class_name)(pool, config, clock=clock, **kwargs)


class Repositories:
    """Container of every repository, created lazily and thread-safe.

    Attributes: ``certs``, ``requests``, ``crl``, ``authorities``,
    ``profiles``, ``users``, ``kra_users``, ``kra_keys``, ``acme``,
    ``security_domain``, ``roles``, ``mirror``.

    :param pool: :class:`ipaserver.ca.storage.connection.LDAPConnectionPool`
    :param config: :class:`ipaserver.ca.config.CAConfig`
    :param clock: :class:`ipaserver.ca.clock.Clock` for record timestamps
        (default: the system clock)
    """

    NAMES = tuple(_FACTORIES)

    def __init__(self, pool, config, clock=None):
        self.pool = pool
        self.config = config
        self.clock = clock
        self._lock = threading.Lock()
        self._repos = {}

    def _get(self, name):
        repo = self._repos.get(name)
        if repo is not None:
            return repo
        with self._lock:
            repo = self._repos.get(name)
            if repo is None:
                repo = _build(name, self.pool, self.config, self.clock)
                self._repos[name] = repo
        return repo

    @property
    def certs(self):
        """:class:`ipaserver.ca.storage.certs.CertificateRepository`."""
        return self._get('certs')

    @property
    def requests(self):
        """:class:`requests.RequestRepository` (CA requests)."""
        return self._get('requests')

    @property
    def crl(self):
        """:class:`ipaserver.ca.storage.crl.CRLRepository`."""
        return self._get('crl')

    @property
    def authorities(self):
        """:class:`ipaserver.ca.storage.authorities.AuthorityRepository`."""
        return self._get('authorities')

    @property
    def profiles(self):
        """:class:`ipaserver.ca.storage.profiles.ProfileRepository`."""
        return self._get('profiles')

    @property
    def users(self):
        """:class:`ipaserver.ca.storage.users.UserRepository` for o=ipaca."""
        return self._get('users')

    @property
    def kra_users(self):
        """:class:`users.UserRepository` for o=kra,o=ipaca."""
        return self._get('kra_users')

    @property
    def kra_keys(self):
        """:class:`ipaserver.ca.storage.kra.KeyRepository`."""
        return self._get('kra_keys')

    @property
    def acme(self):
        """:class:`ipaserver.ca.storage.acme.ACMERepository`."""
        return self._get('acme')

    @property
    def security_domain(self):
        """:class:`securitydomain.SecurityDomainRepository`."""
        return self._get('security_domain')

    @property
    def roles(self):
        """:class:`ipaserver.ca.storage.ngconfig.ServerRoles`."""
        return self._get('roles')

    @property
    def mirror(self):
        """:class:`ipaserver.ca.storage.ngconfig.CAMirror`."""
        return self._get('mirror')
