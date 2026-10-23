#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Test freeipa-ng LAPS / BitLocker escrow (design 10): envelopes are made
with the realm escrow public key (as fng-agent does), escrowed by the host
through wincheckin, and revealed by authorized callers with audit.
Skipped when no server is configured.
"""

import datetime
import json

import pytest
from jwcrypto import jwe, jwk
from jwcrypto.common import json_encode

from ipalib import api, errors

if not hasattr(api, 'Backend'):
    pytest.skip('no IPA client configuration (~/.ipa/default.conf)',
                allow_module_level=True)

from ipatests.test_xmlrpc.xmlrpc_test import XMLRPC_test  # noqa: E402
from ipatests.util import (  # noqa: E402
    change_principal, unlock_principal_password)

pytestmark = pytest.mark.tier1

FQDN = 'ws-escrow1.%s' % api.env.domain
PASSWORD = 'E' * 120
HELPDESK = 'tuser-escrow-helpdesk'
NOBODY = 'tuser-escrow-nobody'
USER_PASSWORD = 'Secret123'
PID = '{4E1F2A3B-5C6D-4E7F-8A9B-0C1D2E3F4A5B}'
RECOVERY = '-'.join(['123456'] * 8)


def now():
    return datetime.datetime.now(tz=datetime.timezone.utc).strftime(
        '%Y-%m-%dT%H:%M:%SZ')


def envelope(fng, plaintext):
    cfg = api.Command.winconfig_show()['result']
    pub = jwk.JWK(**json.loads(cfg['escrow_key']))
    header = {'alg': 'ECDH-ES', 'enc': 'A256GCM', 'kid': pub.thumbprint(),
              'cty': 'application/vnd.freeipa-ng.escrow+json', 'fng': fng}
    token = jwe.JWE(json.dumps(plaintext).encode(),
                    protected=json_encode(header))
    token.add_recipient(pub)
    return token.serialize(compact=True)


@pytest.fixture(scope='class')
def escrowed_host(request, xmlrpc_setup):
    for uid in (HELPDESK, NOBODY):
        try:
            api.Command.user_del(uid)
        except errors.NotFound:
            pass
        api.Command.user_add(uid, givenname='T', sn='User',
                             userpassword=USER_PASSWORD)
        unlock_principal_password(uid, USER_PASSWORD, USER_PASSWORD)
    api.Command.role_add_member('Windows Helpdesk', user=HELPDESK)
    try:
        api.Command.winhost_del(FQDN, purge_escrow=True)
    except errors.NotFound:
        pass
    api.Command.winjoin(FQDN, machine_password=PASSWORD, device_id='x')
    huid = api.Command.winhost_show(FQDN, all=True)['result'][
        'ipauniqueid'][0]
    laps = envelope({'v': 1, 'typ': 'laps', 'host': FQDN, 'huid': huid,
                     'ts': now(), 'acct': 'fngadmin', 'seq': 1},
                    {'acct': 'fngadmin', 'password': 'Laps-Secret-1'})
    bl = envelope({'v': 1, 'typ': 'bitlocker', 'host': FQDN, 'huid': huid,
                   'ts': now(), 'vol': '\\\\?\\Volume{1}\\', 'drive': 'C:',
                   'pid': PID}, {'pid': PID, 'recovery_password': RECOVERY})
    with change_principal('host/%s' % FQDN, PASSWORD):
        result = api.Command.wincheckin(state='operational',
                                        laps_envelope=laps,
                                        bitlocker_envelopes=[bl])['result']
        assert result['laps']['max_seq'] == 1
        api.Command.wincheckin(state='operational',
                               report={'laps': {'applied_seq': 1}})

    def cleanup():
        for uid in (HELPDESK, NOBODY):
            try:
                api.Command.user_del(uid)
            except errors.NotFound:
                pass
        try:
            api.Command.winhost_del(FQDN, purge_escrow=True)
        except errors.NotFound:
            pass
    request.addfinalizer(cleanup)
    return huid


@pytest.mark.usefixtures('escrowed_host')
class TestWinEscrow(XMLRPC_test):
    def test_unauthorized_reveal(self):
        with change_principal(NOBODY, USER_PASSWORD):
            with pytest.raises(errors.ACIError):
                api.Command.winlaps_show(FQDN)
            with pytest.raises(errors.ACIError):
                api.Command.winbitlocker_show(FQDN)

    def test_host_cannot_read_own_escrow(self):
        with change_principal('host/%s' % FQDN, PASSWORD):
            with pytest.raises(errors.ACIError):
                api.Command.winlaps_show(FQDN)

    def test_laps_reveal_and_audit(self):
        with change_principal(HELPDESK, USER_PASSWORD):
            result = api.Command.winlaps_show(FQDN,
                                              reason='ticket 1')['result']
        assert result['password'] == 'Laps-Secret-1'
        assert result['applied'] is True
        entry = api.Command.winhost_show(FQDN, all=True)['result']
        records = [json.loads(r) for r in entry['fngwinescrowaudit']]
        assert records[-1]['event'] == 'laps-reveal'
        assert records[-1]['by'].startswith(HELPDESK)
        assert entry['fngwinlapsrotaterequested']

    def test_envelope_export(self):
        result = api.Command.winlaps_show(FQDN, envelope=True)['result']
        assert result['envelope'].count('.') == 4
        assert 'password' not in result

    def test_bitlocker_reveal(self):
        with change_principal(HELPDESK, USER_PASSWORD):
            result = api.Command.winbitlocker_show(
                FQDN, key_id=PID[1:9])['result']
        assert result['keys'][0]['recovery_password'] == RECOVERY
        with pytest.raises(errors.NotFound):
            api.Command.winbitlocker_show(FQDN, key_id='DEADBEEF')

    def test_rotate_request(self):
        with change_principal(HELPDESK, USER_PASSWORD):
            result = api.Command.winlaps_rotate(FQDN)['result']
        assert result['rotate_requested_at']

    def test_delete_requires_purge(self):
        with pytest.raises(errors.ValidationError, match='purge'):
            api.Command.winhost_del(FQDN)
