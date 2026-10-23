#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Dogtag security domain entries (``ou=Security Domain,o=ipaca``).

ng registers itself and removes deleted servers; it does not implement
the clone protocol (ADR-0001 4.8, ``doc/ng/ca-design.md`` 8.9, 13.13).
Owner: W1-storage.
"""

import logging
import re

import ldap

from ipapython.dn import DN

from ipaserver.ca import codec
from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage import filters
from ipaserver.ca.storage.base import Repository, raw_text

logger = logging.getLogger(__name__)

__all__ = ['SecurityDomainHost', 'SecurityDomainRepository']

_HOST_RE = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})', re.ASCII)
_LIST_SUFFIX = 'List'


def _check_type(subsystem_type):
    if not isinstance(subsystem_type, str):
        raise errors.CAValueError("subsystem type must be a string")
    value = subsystem_type.strip().upper()
    if value not in constants.SECURITY_DOMAIN_TYPES:
        raise errors.CAValueError("unknown subsystem type %r"
                                  % (subsystem_type,))
    return value


def _check_host(hostname):
    if not isinstance(hostname, str) or not _HOST_RE.fullmatch(hostname):
        raise errors.CAValueError("invalid host name %r" % (hostname,))
    return hostname


def _check_port(port):
    if isinstance(port, str) and port.isdigit() and len(port) <= 5:
        port = int(port)
    if isinstance(port, bool) or not isinstance(port, int) or \
            not 0 < port < 65536:
        raise errors.CAValueError("invalid port %r" % (port,))
    return port


def _int_attr(entry, name):
    value = raw_text(entry, name)
    if value is None:
        return None
    try:
        return int(value.strip())
    except ValueError:
        raise errors.CodecError("%s: malformed %s" % (entry.dn, name))


def _bool_attr(entry, name):
    value = raw_text(entry, name)
    if value is None:
        return False
    return value.strip().upper() == 'TRUE'


class SecurityDomainHost:
    """One ``pkiSubsystem`` entry."""

    __slots__ = ('subsystem_type', 'host', 'secure_port', 'unsecure_port',
                 'agent_port', 'admin_port', 'ee_client_auth_port',
                 'domain_manager', 'clone', 'subsystem_name', 'dn')

    def __init__(self, subsystem_type, host, secure_port=443,
                 unsecure_port=80, agent_port=443, admin_port=443,
                 ee_client_auth_port=443, domain_manager=False, clone=True,
                 subsystem_name=None, dn=None):
        self.subsystem_type = subsystem_type
        self.host = host
        self.secure_port = secure_port
        self.unsecure_port = unsecure_port
        self.agent_port = agent_port
        self.admin_port = admin_port
        self.ee_client_auth_port = ee_client_auth_port
        self.domain_manager = domain_manager
        self.clone = clone
        self.subsystem_name = subsystem_name
        self.dn = dn

    def __repr__(self):
        return '<SecurityDomainHost %s>' % self.host_id

    @property
    def host_id(self):
        """Dogtag host id ``'<TYPE> <host> <securePort>'``."""
        port = self.secure_port
        if port is None:
            port = self.ee_client_auth_port
        return '%s %s %s' % (self.subsystem_type, self.host, port)

    @classmethod
    def from_entry(cls, entry, subsystem_type):
        """Decode an LDAP entry of the ``cn=<TYPE>List`` group."""
        host = raw_text(entry, 'host')
        if not host:
            raise errors.CodecError("%s has no host" % entry.dn)
        return cls(
            subsystem_type=subsystem_type,
            host=host,
            secure_port=_int_attr(entry, 'SecurePort'),
            unsecure_port=_int_attr(entry, 'UnSecurePort'),
            agent_port=_int_attr(entry, 'SecureAgentPort'),
            admin_port=_int_attr(entry, 'SecureAdminPort'),
            ee_client_auth_port=_int_attr(entry, 'SecureEEClientAuthPort'),
            domain_manager=_bool_attr(entry, 'DomainManager'),
            clone=_bool_attr(entry, 'Clone'),
            subsystem_name=raw_text(entry, 'SubsystemName'),
            dn=entry.dn,
        )


class SecurityDomainRepository(Repository):
    """Read and write the security domain. Thread-safe."""

    base_dn = constants.SECURITY_DOMAIN_DN

    @staticmethod
    def _host_dn(subsystem_type, hostname, port):
        return DN(('cn', '%s:%d' % (_check_host(hostname),
                                    _check_port(port))),
                  constants.security_domain_list_dn(
                      _check_type(subsystem_type)))

    @staticmethod
    def _type_of(dn):
        """``cn=CAList,...`` parent of a host entry -> ``CA``."""
        try:
            name = dn[1].value
        except IndexError:
            return None
        if not name.endswith(_LIST_SUFFIX):
            return None
        return name[:-len(_LIST_SUFFIX)].upper()

    def get_domain(self):
        """Return ``{'name': ..., 'subsystems': {type: [hosts]}}``.

        Every ``cn=<TYPE>List`` group appears, also when empty.

        :raises EntryNotFound: when the security domain does not exist
        """
        entry = self._get_entry(self.base_dn, attrs=['name'])
        subsystems = {}
        for group in self._search(self.base_dn,
                                  filters.f_eq('objectClass',
                                               'pkiSecurityGroup'),
                                  attrs=['cn']):
            name = raw_text(group, 'cn') or group.dn[0].value
            if name.endswith(_LIST_SUFFIX):
                subsystems[name[:-len(_LIST_SUFFIX)].upper()] = []
        for host in self.list_hosts():
            subsystems.setdefault(host.subsystem_type, []).append(host)
        return {'name': raw_text(entry, 'name'), 'subsystems': subsystems}

    def list_hosts(self, subsystem_type=None):
        """Return :class:`SecurityDomainHost` objects (sorted by id)."""
        if subsystem_type is not None:
            base = constants.security_domain_list_dn(
                _check_type(subsystem_type))
            scope = ldap.SCOPE_ONELEVEL
        else:
            base = self.base_dn
            scope = ldap.SCOPE_SUBTREE
        result = []
        for entry in self._search(base, filters.f_eq('objectClass',
                                                     'pkiSubsystem'),
                                  scope=scope):
            kind = self._type_of(entry.dn)
            if kind is None:
                continue
            try:
                result.append(SecurityDomainHost.from_entry(entry, kind))
            except errors.CodecError as e:
                logger.error("skipping security domain entry %s: %s",
                             entry.dn, e)
        return sorted(result, key=lambda h: h.host_id)

    def get_host(self, host_id):
        """Return one host by Dogtag host id.

        :raises EntryNotFound:
        """
        if not isinstance(host_id, str):
            raise errors.CAValueError("host id must be a string")
        parts = host_id.split()
        if len(parts) != 3:
            raise errors.CAValueError("invalid host id %r" % host_id[:128])
        kind, hostname, port = parts
        dn = self._host_dn(kind, hostname, port)
        return SecurityDomainHost.from_entry(self._get_entry(dn),
                                             _check_type(kind))

    def add_host(self, host):
        """Register a host (idempotent).

        ``SubsystemName`` defaults to ``'<TYPE> <host> <securePort>'``
        (``443`` on ng servers, D-CA-34). An existing entry gets its
        attributes replaced.
        """
        if not isinstance(host, SecurityDomainHost):
            raise errors.CAValueError("host must be a SecurityDomainHost")
        kind = _check_type(host.subsystem_type)
        hostname = _check_host(host.host)
        secure_port = _check_port(host.secure_port)
        name = host.subsystem_name or '%s %s %d' % (kind, hostname,
                                                     secure_port)
        if not isinstance(name, str) or len(name) > 512:
            raise errors.CAValueError("invalid subsystem name")
        values = [
            ('Host', hostname),
            ('SecurePort', str(secure_port)),
            ('SecureAgentPort', str(_check_port(host.agent_port))),
            ('SecureAdminPort', str(_check_port(host.admin_port))),
            ('UnSecurePort', str(_check_port(host.unsecure_port))),
            ('SecureEEClientAuthPort',
             str(_check_port(host.ee_client_auth_port))),
            ('DomainManager', codec.bool_to_db(bool(host.domain_manager))),
            ('Clone', codec.bool_to_db(bool(host.clone))),
            ('SubsystemName', name),
        ]
        dn = self._host_dn(kind, hostname, secure_port)
        attrs = {'objectClass': list(constants.OC_SUBSYSTEM),
                 'cn': ['%s:%d' % (hostname, secure_port)]}
        attrs.update((k, [v]) for k, v in values)
        try:
            self._add_entry(dn, attrs)
        except errors.EntryExists:
            self._modify(dn, [(ldap.MOD_REPLACE, k, [v])
                              for k, v in values])

    def remove_host(self, subsystem_type, hostname, port):
        """Remove a host; returns False when it was not registered.

        *subsystem_type* is matched case-insensitively (4.x sends
        ``kra <host> 443``). Like ``SecurityDomainProcessor.removeHost``
        the subsystem user ``uid=<TYPE>-<host>-<port>`` and its
        ``Subsystem Group`` membership are removed too when present.
        """
        kind = _check_type(subsystem_type)
        port = _check_port(port)
        dn = self._host_dn(kind, hostname, port)
        try:
            self._delete(dn)
        except errors.EntryNotFound:
            return False
        user_dn = DN(('uid', '%s-%s-%d' % (kind, hostname, port)),
                     constants.PEOPLE_DN)
        try:
            self._delete(user_dn)
        except errors.EntryNotFound:
            pass
        else:
            logger.info("removed security domain user %s", user_dn)
        self._modify_ignore(
            DN(('cn', constants.GROUP_SUBSYSTEM), constants.GROUPS_DN),
            [(ldap.MOD_DELETE, 'uniqueMember', [str(user_dn)])],
            (ldap.NO_SUCH_ATTRIBUTE, ldap.NO_SUCH_OBJECT))
        return True
