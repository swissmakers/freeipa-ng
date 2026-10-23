#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Main-suffix data the CA reads: server roles and the IPA CA mirror.

* :class:`ServerRoles`: ``cn=CA|KRA,cn=<fqdn>,cn=masters,cn=ipa,cn=etc``
  flags including the ng-only ``crlGenerationMaster`` (ADR-0001 4.10) and
  the ng server marker ``ngCA`` (design 8.13).
* :class:`CAMirror`: ``cn=cas,cn=ca``, ``cn=ipaConfig`` subject base and
  ``cn=ca_renewal`` certificates.

``doc/ng/ca-design.md`` 8.13, 8.14, 13.14. Owner: W1-storage.
"""

import logging
import re

import ldap

from ipapython.dn import DN

from ipaserver.ca import constants
from ipaserver.ca import errors
from ipaserver.ca.storage import filters
from ipaserver.ca.storage.base import (
    Repository, raw_first, raw_text, raw_texts)

logger = logging.getLogger(__name__)

__all__ = ['ServerRoles', 'CAMirror']

_FQDN_RE = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})', re.ASCII)
_NICKNAME_RE = re.compile(r'[^\x00-\x1f,+=<>#;"\\]{1,256}')
_SERVICES = (constants.SERVICE_CA, constants.SERVICE_KRA)
_ROLE_ACTIVE = (constants.CONFIG_ENABLED_SERVICE.lower(),
                constants.CONFIG_HIDDEN_SERVICE.lower())
_CA_ATTRS = ['cn', 'ipaCaId', 'ipaCaSubjectDN', 'ipaCaIssuerDN',
             'ipaCaRandomSerialNumberVersion', 'ipaCaHSMConfiguration',
             'description']


def _check_fqdn(fqdn):
    if not isinstance(fqdn, str) or not _FQDN_RE.fullmatch(fqdn):
        raise errors.CAValueError("invalid host name %r" % (fqdn,))
    return fqdn


def _lower_set(values):
    return frozenset(v.lower() for v in values)


class ServerRoles(Repository):
    """Server role flags. Read-only for the ``ipa-ca`` service identity."""

    @property
    def masters_dn(self):
        """``cn=masters,cn=ipa,cn=etc,<basedn>``."""
        return DN(constants.MASTERS_CONTAINER, self.basedn)

    def _servers(self, service):
        result = {}
        for entry in self._search(self.masters_dn,
                                  filters.f_eq('cn', service),
                                  scope=ldap.SCOPE_SUBTREE,
                                  attrs=['cn', 'ipaConfigString']):
            dn = entry.dn
            # cn=<service>,cn=<fqdn>,cn=masters,...
            if len(dn) != len(self.masters_dn) + 2 or \
                    dn[0].value.lower() != service.lower():
                continue
            fqdn = dn[1].value.lower()
            result[fqdn] = frozenset(raw_texts(entry, 'ipaConfigString'))
        return result

    def ca_servers(self):
        """Return ``{fqdn: frozenset(ipaConfigString values)}``."""
        return self._servers(constants.SERVICE_CA)

    def kra_servers(self):
        """Return ``{fqdn: frozenset(ipaConfigString values)}`` for KRA."""
        return self._servers(constants.SERVICE_KRA)

    def _has(self, fqdn, flag, service=constants.SERVICE_CA):
        dn = constants.master_service_dn(_check_fqdn(fqdn), service,
                                         self.basedn)
        try:
            entry = self._get_entry(dn, attrs=['ipaConfigString'])
        except errors.EntryNotFound:
            return False
        return flag.lower() in _lower_set(raw_texts(entry,
                                                    'ipaConfigString'))

    def is_crl_generation_master(self, fqdn):
        """True if ``cn=CA,cn=<fqdn>`` carries ``crlGenerationMaster``."""
        return self._has(fqdn, constants.CONFIG_CRL_GENERATION_MASTER)

    def crl_generation_masters(self):
        """Return the sorted list of flagged servers."""
        flag = constants.CONFIG_CRL_GENERATION_MASTER.lower()
        return sorted(fqdn for fqdn, values in self.ca_servers().items()
                      if flag in _lower_set(values))

    def renewal_master(self):
        """Return the server carrying ``caRenewalMaster`` or None.

        Several flagged servers (an inconsistent topology) are logged and
        the smallest name is returned, so every server agrees.
        """
        flag = constants.CONFIG_CA_RENEWAL_MASTER.lower()
        masters = sorted(fqdn for fqdn, values in self.ca_servers().items()
                         if flag in _lower_set(values))
        if len(masters) > 1:
            logger.warning("several CA renewal masters: %s",
                           ', '.join(masters))
        return masters[0] if masters else None

    def is_renewal_master(self, fqdn):
        """True if *fqdn* is the CA renewal master."""
        return self._has(fqdn, constants.CONFIG_CA_RENEWAL_MASTER)

    def _set_flag(self, fqdn, service, flag, present):
        if not isinstance(present, bool):
            raise errors.CAValueError("flag state must be a bool")
        dn = constants.master_service_dn(_check_fqdn(fqdn), service,
                                         self.basedn)
        entry = self._get_entry(dn, attrs=['ipaConfigString'])
        current = [v for v in raw_texts(entry, 'ipaConfigString')
                   if v.lower() == flag.lower()]
        if present and not current:
            self._modify_ignore(dn, [(ldap.MOD_ADD, 'ipaConfigString',
                                      [flag])],
                                (ldap.TYPE_OR_VALUE_EXISTS,))
        elif not present and current:
            self._modify_ignore(dn, [(ldap.MOD_DELETE, 'ipaConfigString',
                                      current)],
                                (ldap.NO_SUCH_ATTRIBUTE,))

    def set_crl_generation_master(self, fqdn, enabled):
        """Add or remove the flag (privileged connections only).

        :raises EntryNotFound: if *fqdn* has no CA role entry
        """
        self._set_flag(fqdn, constants.SERVICE_CA,
                       constants.CONFIG_CRL_GENERATION_MASTER, enabled)

    def ng_ca_servers(self):
        """Return the sorted CA servers carrying ``ngCA``."""
        flag = constants.CONFIG_NG_CA.lower()
        return sorted(fqdn for fqdn, values in self.ca_servers().items()
                      if flag in _lower_set(values))

    def dogtag_ca_servers(self):
        """Return the sorted CA servers without ``ngCA`` (Dogtag peers)."""
        flag = constants.CONFIG_NG_CA.lower()
        return sorted(fqdn for fqdn, values in self.ca_servers().items()
                      if flag not in _lower_set(values))

    def lwca_renewer(self):
        """Return the host that renews LWCA certificates (design 18.2).

        The CA renewal master when it carries ``ngCA``, else the smallest
        ng CA fqdn whose CA role is enabled or hidden; None without ng CA
        servers.
        """
        servers = self.ca_servers()
        ng_flag = constants.CONFIG_NG_CA.lower()
        renewal_flag = constants.CONFIG_CA_RENEWAL_MASTER.lower()
        ng = {fqdn: _lower_set(values) for fqdn, values in servers.items()
              if ng_flag in _lower_set(values)}
        masters = sorted(fqdn for fqdn, values in ng.items()
                         if renewal_flag in values)
        if masters:
            return masters[0]
        active = sorted(fqdn for fqdn, values in ng.items()
                        if values & frozenset(_ROLE_ACTIVE))
        return active[0] if active else None

    def set_ng_marker(self, fqdn, service, present):
        """Add or remove ``ngCA`` on ``cn=<service>,cn=<fqdn>``.

        Privileged connections only (installer).

        :raises EntryNotFound: if the role entry does not exist
        """
        if service not in _SERVICES:
            raise errors.CAValueError("service must be CA or KRA")
        self._set_flag(fqdn, service, constants.CONFIG_NG_CA, present)


class CAMirror(Repository):
    """IPA-side CA data (read-only)."""

    @property
    def cas_dn(self):
        """``cn=cas,cn=ca,<basedn>``."""
        return DN(constants.CAS_CONTAINER, self.basedn)

    @staticmethod
    def _ca_dict(entry):
        rsn = raw_text(entry, 'ipaCaRandomSerialNumberVersion')
        try:
            rsn = int(rsn) if rsn is not None else None
        except ValueError:
            raise errors.CodecError("%s: malformed "
                                    "ipaCaRandomSerialNumberVersion"
                                    % entry.dn)
        return {
            'cn': raw_text(entry, 'cn') or entry.dn[0].value,
            'ipacaid': raw_text(entry, 'ipaCaId'),
            'ipacasubjectdn': raw_text(entry, 'ipaCaSubjectDN'),
            'ipacaissuerdn': raw_text(entry, 'ipaCaIssuerDN'),
            'description': raw_text(entry, 'description'),
            'rsn_version': rsn,
            'hsm_configuration': raw_text(entry, 'ipaCaHSMConfiguration'),
        }

    def ipa_ca(self):
        """Return the ``cn=ipa,cn=cas,cn=ca`` values as a dict.

        Keys: ``cn``, ``ipacaid``, ``ipacasubjectdn``, ``ipacaissuerdn``,
        ``description``, ``rsn_version`` (int or None),
        ``hsm_configuration``.

        :raises EntryNotFound:
        """
        dn = DN(('cn', constants.IPA_CA_CN), self.cas_dn)
        return self._ca_dict(self._get_entry(dn, attrs=_CA_ATTRS))

    def list_cas(self):
        """Return every ``ipaca`` entry as a dict (sorted by cn)."""
        result = []
        for entry in self._search(self.cas_dn,
                                  filters.f_eq('objectClass', 'ipaca'),
                                  attrs=_CA_ATTRS):
            try:
                result.append(self._ca_dict(entry))
            except errors.CodecError as e:
                logger.error("skipping %s: %s", entry.dn, e)
        return sorted(result, key=lambda ca: ca['cn'].lower())

    def subject_base(self):
        """Return the certificate subject base as a DN.

        ``[global] subject_base`` when configured, else
        ``ipaCertificateSubjectBase`` of ``cn=ipaConfig,cn=etc``.

        :raises EntryNotFound: when neither is available
        """
        configured = self.config.general.subject_base
        if configured:
            return DN(configured)
        entry = self._get_entry(DN(constants.IPA_CONFIG_DN, self.basedn),
                                attrs=['ipaCertificateSubjectBase'])
        value = raw_text(entry, 'ipaCertificateSubjectBase')
        if not value:
            raise errors.EntryNotFound("ipaCertificateSubjectBase is not "
                                       "set")
        return DN(value)

    def renewal_certificate(self, nickname):
        """Return the DER in ``cn=<nickname>,cn=ca_renewal`` or None."""
        if not isinstance(nickname, str) or \
                not _NICKNAME_RE.fullmatch(nickname):
            raise errors.CAValueError("invalid nickname %r" % (nickname,))
        dn = DN(('cn', nickname), constants.CA_RENEWAL_CONTAINER,
                self.basedn)
        try:
            entry = self._get_entry(dn, attrs=['userCertificate;binary',
                                               'userCertificate'])
        except errors.EntryNotFound:
            return None
        value = raw_first(entry, 'userCertificate;binary', 'userCertificate')
        return bytes(value) if value else None
