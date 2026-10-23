#
# Copyright (C) 2018  FreeIPA Contributors see COPYING for license
#
"""Helpers services in for cn=masters,cn=ipa,cn=etc
"""

import collections
import logging
import random

from ipapython.dn import DN
from ipalib import api
from ipalib import errors

logger = logging.getLogger(__name__)

# constants for ipaConfigString
CONFIGURED_SERVICE = 'configuredService'
ENABLED_SERVICE = 'enabledService'
HIDDEN_SERVICE = 'hiddenService'
PAC_TKT_SIGN_SUPPORTED = 'pacTktSignSupported'
PKINIT_ENABLED = 'pkinitEnabled'
CA_RENEWAL_MASTER = 'caRenewalMaster'
# ng-only flags on cn=CA,cn=<fqdn>,cn=masters (doc/ng/ca-design.md 8.13),
# equal to ipaserver.ca.constants.CONFIG_CRL_GENERATION_MASTER/CONFIG_NG_CA;
# 4.x servers ignore them
CRL_GENERATION_MASTER = 'crlGenerationMaster'
NG_CA = 'ngCA'

# The service name as stored in cn=masters,cn=ipa,cn=etc. The values are:
# 0: systemd service name
# 1: start order for system service
# 2: LDAP server entry CN, also used as SERVICE_LIST key
service_definition = collections.namedtuple(
    "service_definition",
    "systemd_name startorder service_entry"
)

SERVICES = [
    service_definition('krb5kdc', 10, 'KDC'),
    service_definition('kadmin', 20, 'KPASSWD'),
    service_definition('named', 30, 'DNS'),
    service_definition('httpd', 40, 'HTTP'),
    service_definition('ipa-custodia', 41, 'KEYS'),
    # the native CA (ipaserver.ca) serves the CA and the KRA role
    service_definition('ipa-ca', 50, 'CA'),
    service_definition('ipa-ca', 51, 'KRA'),
    service_definition('smb', 60, 'ADTRUST'),
    service_definition('winbind', 70, 'EXTID'),
    service_definition('ipa-otpd', 80, 'OTPD'),
    service_definition('ipa-ods-exporter', 90, 'DNSKeyExporter'),
    service_definition('ods-enforcerd', 100, 'DNSSEC'),
    service_definition('ipa-dnskeysyncd', 110, 'DNSKeySync'),
]

SERVICE_LIST = {s.service_entry: s for s in SERVICES}


def find_providing_servers(svcname, conn=None, preferred_hosts=(), api=api):
    """Find servers that provide the given service.

    :param svcname: The service to find
    :param preferred_hosts: preferred servers
    :param conn: a connection to the LDAP server
    :param api: ipalib.API instance
    :return: list of host names in randomized order (possibly empty)

    Preferred servers are moved to the front of the list if and only if they
    are found as providing servers.
    """
    assert isinstance(preferred_hosts, (tuple, list))
    if svcname not in SERVICE_LIST:
        raise ValueError("Unknown service '{}'.".format(svcname))
    if conn is None:
        conn = api.Backend.ldap2

    dn = DN(api.env.container_masters, api.env.basedn)

    query_filter = conn.combine_filters(
        [
            conn.make_filter(
                {
                    'objectClass': 'ipaConfigObject',
                    'cn': svcname
                },
                rules=conn.MATCH_ALL,
            ),
            conn.make_filter(
                {
                    'ipaConfigString': [ENABLED_SERVICE, HIDDEN_SERVICE]
                },
                rules=conn.MATCH_ANY
            ),
        ],
        rules=conn.MATCH_ALL
    )

    try:
        entries, _trunc = conn.find_entries(
            filter=query_filter,
            attrs_list=['ipaConfigString'],
            base_dn=dn
        )
    except errors.NotFound:
        return []

    # DNS is case insensitive
    preferred_hosts = list(host_name.lower() for host_name in preferred_hosts)
    servers = []
    for entry in entries:
        servername = entry.dn[1].value.lower()
        cfgstrings = entry.get('ipaConfigString', [])
        # always consider enabled services
        if ENABLED_SERVICE in cfgstrings:
            servers.append(servername)
        # use hidden services on preferred hosts
        elif HIDDEN_SERVICE in cfgstrings and servername in preferred_hosts:
            servers.append(servername)
    # unique list of host names
    servers = list(set(servers))
    # shuffle the list like DNS SRV would randomize it
    random.shuffle(servers)
    # Move preferred hosts to front
    for host_name in reversed(preferred_hosts):
        try:
            servers.remove(host_name)
        except ValueError:
            # preferred server not found, log and ignore
            logger.warning(
                "Lookup failed: Preferred host %s does not provide %s.",
                host_name, svcname
            )
        else:
            servers.insert(0, host_name)
    logger.debug("Discovery: available servers for service '%s' are %s",
                 svcname, ', '.join(servers))
    return servers


def find_providing_server(svcname, conn=None, preferred_hosts=(), api=api):
    """Find a server that provides the given service.

    :param svcname: The service to find
    :param conn: a connection to the LDAP server
    :param host_name: the preferred server
    :param api: ipalib.API instance
    :return: the selected host name or None
    """
    servers = find_providing_servers(
        svcname, conn=conn, preferred_hosts=preferred_hosts, api=api
    )
    if not servers:
        logger.debug("Discovery: no '%s' service found.", svcname)
        return None
    else:
        logger.debug("Discovery: using %s for '%s' service",
                     servers[0], svcname)
        return servers[0]


def get_masters(conn=None, api=api):
    """Get all master hostnames

    :param conn: a connection to the LDAP server
    :param api: ipalib.API instance
    :return: list of hostnames
    """
    if conn is None:
        conn = api.Backend.ldap2

    dn = DN(api.env.container_masters, api.env.basedn)
    entries = conn.get_entries(dn, conn.SCOPE_ONELEVEL, None, ['cn'])
    return list(e['cn'][0] for e in entries)


def is_service_enabled(svcname, conn=None, api=api):
    """Check if service is enabled on any master

    The check function only looks for presence of service entries. It
    ignores enabled/hidden flags.

    :param svcname: The service to find
    :param conn: a connection to the LDAP server
    :param api: ipalib.API instance
    :return: True/False
    """
    if svcname not in SERVICE_LIST:
        raise ValueError("Unknown service '{}'.".format(svcname))
    if conn is None:
        conn = api.Backend.ldap2

    dn = DN(api.env.container_masters, api.env.basedn)
    query_filter = conn.make_filter(
        {
            'objectClass': 'ipaConfigObject',
            'cn': svcname
        },
        rules='&'
    )
    try:
        conn.find_entries(
            filter=query_filter,
            attrs_list=[],
            base_dn=dn
        )
    except errors.NotFound:
        return False
    else:
        return True


def _has_flag(values, flag):
    """Case-insensitive ``ipaConfigString`` membership test."""
    flag = flag.lower()
    return any(value.lower() == flag for value in values or ())


def _ca_role_flags(conn=None, api=api):
    """Return ``{fqdn: [ipaConfigString]}`` of every ``cn=CA`` role entry.

    Every state counts (configured, enabled, hidden), like
    ``ipaserver.ca.storage.ngconfig.ServerRoles.ca_servers()``; host names
    are lower case.
    """
    if conn is None:
        conn = api.Backend.ldap2
    base_dn = DN(api.env.container_masters, api.env.basedn)
    try:
        entries = conn.get_entries(
            base_dn, conn.SCOPE_SUBTREE,
            conn.make_filter({'cn': 'CA'}, rules=conn.MATCH_ALL),
            ['ipaConfigString'])
    except errors.NotFound:
        return {}
    result = {}
    for entry in entries:
        # cn=CA,cn=<fqdn>,cn=masters,cn=ipa,cn=etc,<suffix>
        dn = entry.dn
        if len(dn) != len(base_dn) + 2 or dn[0].value.lower() != 'ca':
            continue
        result[dn[1].value.lower()] = list(entry.get('ipaConfigString', []))
    return result


def find_crl_generation_masters(conn=None, api=api):
    """Return the sorted CA servers flagged as CRL generation master.

    Exactly one server should carry the flag (ADR-0001 4.10); zero while a
    Dogtag server still generates the CRL (its CS.cfg decides).
    """
    return sorted(
        fqdn for fqdn, values in _ca_role_flags(conn, api).items()
        if _has_flag(values, CRL_GENERATION_MASTER))


def is_crl_generation_master(fqdn, conn=None, api=api):
    """True if ``cn=CA,cn=<fqdn>`` carries ``crlGenerationMaster``."""
    return fqdn.lower() in find_crl_generation_masters(conn=conn, api=api)


def set_crl_generation_master(fqdn, enabled, conn=None, api=api):
    """Add (*enabled*) or remove the CRL generation master flag of *fqdn*.

    *conn* must be able to write ``cn=masters`` (LDAPI root autobind or an
    administrator).

    :returns: True when the entry changed
    :raises errors.NotFound: when *fqdn* has no CA role entry
    """
    if conn is None:
        conn = api.Backend.ldap2
    dn = DN(('cn', 'CA'), ('cn', fqdn), api.env.container_masters,
            api.env.basedn)
    entry = conn.get_entry(dn, ['ipaConfigString'])
    values = list(entry.get('ipaConfigString', []))
    present = _has_flag(values, CRL_GENERATION_MASTER)
    if bool(enabled) == present:
        return False
    if enabled:
        values.append(CRL_GENERATION_MASTER)
    else:
        values = [v for v in values
                  if v.lower() != CRL_GENERATION_MASTER.lower()]
    entry['ipaConfigString'] = values
    conn.update_entry(entry)
    logger.debug("%s CRL generation master flag on %s",
                 "Set" if enabled else "Removed", fqdn)
    return True


def find_ng_ca_servers(conn=None, api=api):
    """Return the sorted CA servers that carry ``ngCA`` (native CA), in
    any service state."""
    return sorted(
        fqdn for fqdn, values in _ca_role_flags(conn, api).items()
        if _has_flag(values, NG_CA))


def find_dogtag_ca_servers(conn=None, api=api):
    """Return the sorted CA servers without ``ngCA`` (Dogtag peers), in
    any service state."""
    return sorted(
        fqdn for fqdn, values in _ca_role_flags(conn, api).items()
        if not _has_flag(values, NG_CA))


def is_ng_ca_server(fqdn, conn=None, api=api):
    """True if ``cn=CA,cn=<fqdn>`` exists and carries ``ngCA``."""
    return fqdn.lower() in find_ng_ca_servers(conn=conn, api=api)
