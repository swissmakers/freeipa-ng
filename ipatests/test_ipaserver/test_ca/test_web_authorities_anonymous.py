#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Anonymous authority reads (T7-R2-F1, design 9.3 rows 25, 27, 30, 31).

Dogtag 11.9 serves ``GET /ca/{v2,rest}/authorities[/{id}[/cert|/chain]]``
to EE clients without a client certificate (``GOLD/rest/authorities/02``);
the data is public, so third-party tools rely on it.  Every write stays
``Certificate Manager Agents``.
"""

import pytest

from ipaserver.ca.asn1 import pkcs7

from ipatests.test_ipaserver.test_ca import test_engine_support as sup
from ipatests.test_ipaserver.test_ca import test_web_support as web
from ipatests.test_ipaserver.test_ca.ldapserver import (  # noqa: F401
    ipaca_config_factory)

pytestmark = pytest.mark.ldapserver


@pytest.fixture
def env(ldap_server, ipaca_conn, ipaca_config_factory, ca_keypair):
    config = sup.make_config(ipaca_config_factory)
    return web.make_web_env(ldap_server, ipaca_conn, config, ca_keypair)


@pytest.mark.parametrize('segment', ['v2', 'rest'])
def test_authority_reads_without_certificate(env, segment):
    host = env.runtime.authorities.host_authority()
    base = '/ca/%s/authorities' % segment
    golden = web.golden_exchange('authorities/02-list-anonymous.json')
    assert golden['response']['status'] == 200

    listing = env.call('GET', base, cert=None)
    assert listing.status == 200
    assert [web.shape(a) for a in listing.json()] == [
        web.shape(golden['response']['body'][0])]
    assert listing.json()[0]['id'] == host.authority_id

    for aid in ('host-authority', host.authority_id):
        response = env.call('GET', '%s/%s' % (base, aid), cert=None)
        assert response.status == 200
        assert response.json()['isHostAuthority'] is True

    cert = env.call('GET', base + '/host-authority/cert', cert=None)
    assert cert.status == 200
    assert cert.content_type == 'application/pkix-cert'
    assert cert.body == env.keypair.der

    chain = env.call('GET', base + '/host-authority/chain', cert=None)
    assert chain.status == 200
    assert chain.content_type == 'application/pkcs7-mime'
    assert pkcs7.parse_certs_only(chain.body) == [env.keypair.der]

    # public data: none of the agent-only response headers
    assert listing.header('Cache-Control') != 'no-store'


@pytest.mark.parametrize('segment', ['v2', 'rest'])
def test_authority_writes_need_agent(env, segment):
    host = env.runtime.authorities.host_authority()
    base = '/ca/%s/authorities' % segment
    for method, path in (
            ('POST', base),
            ('PUT', '%s/%s' % (base, host.authority_id)),
            ('DELETE', '%s/%s' % (base, host.authority_id)),
            ('POST', '%s/%s/disable' % (base, host.authority_id)),
            ('POST', '%s/%s/enable' % (base, host.authority_id)),
            ('POST', '%s/%s/renew' % (base, host.authority_id))):
        response = env.call(method, path, cert=None, body=b'{}',
                            content_type='application/json')
        assert response.status == 401, (method, path, response)
    assert env.runtime.authorities.host_authority().enabled
