#
# Copyright (C) 2019 FreeIPA Contributors see COPYING for license
#

from ipaclustercheck.ipa.plugin import ClusterPlugin, registry, find_checks
from ipahealthcheck.core.plugin import Result, duration
from ipahealthcheck.core import constants


@registry
class ClusterCRLManagerCheck(ClusterPlugin):
    """Exactly one server of the topology generates the CRL.

       Reads kw crlgen_enabled of ipahealthcheck.ipa.roles:
       IPACRLManagerCheck from every server's JSON output. freeipa-ng
       servers report the LDAP flag crlGenerationMaster, 4.x Dogtag
       servers their CS.cfg, so mixed topologies are counted correctly.
    """

    @duration
    def check(self):
        data = self.registry.json
        crlmanagers = []

        for fqdn in data.keys():
            # A server without a CA (or with the check excluded) has no
            # result with crlgen_enabled; it is not a CRL manager.
            output = find_checks(data[fqdn], 'ipahealthcheck.ipa.roles',
                                 'IPACRLManagerCheck')
            enabled = any(
                (result.get('kw') or {}).get('crlgen_enabled')
                for result in output
            )
            if enabled:
                crlmanagers.append(fqdn)
        if len(crlmanagers) == 0:
            yield Result(self, constants.ERROR,
                         name='crlmanager',
                         error='No CRL Manager defined')
        elif len(crlmanagers) == 1:
            yield Result(self, constants.SUCCESS,
                         name='crlmanager',
                         value=crlmanagers[0])
        else:
            yield Result(self, constants.ERROR,
                         name='crlmanager',
                         value=','.join(crlmanagers),
                         error='Multiple CRL Managers defined')
