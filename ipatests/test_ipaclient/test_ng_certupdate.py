#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``ipa-certupdate`` on a server with the native CA.

The server branch pulls a renewed CA certificate from ``cn=ca_renewal``
through the ``dogtag-ipa-ca-renew-agent-reuse`` certmonger CA, imports the
CA chain into the CA token (``/var/lib/ipa/ca/alias``) and never adds
lightweight CA tracking requests; ``update_server_ra_config`` registers the
renewal helpers when a CA-less deployment becomes CA-ful.
"""

import types

import pytest

from ipaclient.install import ipa_certupdate
from ipalib.constants import (
    IPA_CA_NICKNAME, RENEWAL_CA_NAME, RENEWAL_REUSE_CA_NAME)
from ipaplatform.paths import paths
from ipapython.certdb import TrustFlags


TOKEN_DIR = '/var/lib/ipa/ca/alias'


@pytest.fixture(autouse=True)
def ng_paths(monkeypatch):
    monkeypatch.setattr(paths, 'IPA_CA_TOKEN_DIR', TOKEN_DIR, raising=False)


@pytest.fixture
def fake_api(monkeypatch):
    api = types.SimpleNamespace(env=types.SimpleNamespace(
        realm='IPA.TEST', startup_timeout=10, host='ng1.ipa.test'))
    monkeypatch.setattr(ipa_certupdate, 'api', api)
    return api


class FakeCertmonger:
    def __init__(self, request_id='20261023', state='MONITORING',
                 ca_error=None):
        self.request_id = request_id
        self.state = state
        self.ca_error = ca_error
        self.calls = []

    def get_request_id(self, criteria):
        self.calls.append(('get_request_id', criteria))
        return self.request_id

    def resubmit_request(self, request_id, ca=None):
        self.calls.append(('resubmit', request_id, ca))

    def wait_for_request(self, request_id, timeout):
        self.calls.append(('wait', request_id, timeout))
        return self.state

    def get_request_value(self, request_id, name):
        return self.ca_error

    def modify(self, request_id, ca=None):
        self.calls.append(('modify', request_id, ca))


class TestResubmitCACertRequest:
    def test_resubmit_with_reuse_ca(self, monkeypatch, fake_api):
        cm = FakeCertmonger()
        monkeypatch.setattr(ipa_certupdate, 'certmonger', cm)
        assert ipa_certupdate.resubmit_ca_cert_request() is True
        assert cm.calls == [
            ('get_request_id', {'cert-database': TOKEN_DIR,
                                'cert-nickname': IPA_CA_NICKNAME,
                                'ca-name': RENEWAL_CA_NAME}),
            ('resubmit', '20261023', RENEWAL_REUSE_CA_NAME),
            ('wait', '20261023', 70),
            ('modify', '20261023', RENEWAL_CA_NAME),
        ]

    def test_not_tracked(self, monkeypatch, fake_api):
        cm = FakeCertmonger(request_id=None)
        monkeypatch.setattr(ipa_certupdate, 'certmonger', cm)
        assert ipa_certupdate.resubmit_ca_cert_request() is False
        assert len(cm.calls) == 1

    def test_failed_request(self, monkeypatch, fake_api):
        cm = FakeCertmonger(state='CA_UNREACHABLE')
        monkeypatch.setattr(ipa_certupdate, 'certmonger', cm)
        with pytest.raises(ipa_certupdate.admintool.ScriptError):
            ipa_certupdate.resubmit_ca_cert_request()


class TestUpdateServer:
    def _fakes(self, monkeypatch, ca_local):
        calls = []
        monkeypatch.setattr(ipa_certupdate, 'update_db',
                            lambda path, certs: calls.append(('db', path)))
        monkeypatch.setattr(ipa_certupdate, 'update_file',
                            lambda path, certs: calls.append(('file', path)))
        monkeypatch.setattr(ipa_certupdate, 'update_ca_token',
                            lambda certs: calls.append(('token',)))
        dirsrv = types.SimpleNamespace(is_running=lambda: False)
        monkeypatch.setattr(ipa_certupdate.services, 'knownservices',
                            types.SimpleNamespace(dirsrv=dirsrv))
        from ipaserver.install import cainstance
        monkeypatch.setattr(cainstance, 'is_ca_installed_locally',
                            lambda: ca_local)
        return calls

    def test_ca_server(self, monkeypatch, fake_api):
        calls = self._fakes(monkeypatch, True)
        ipa_certupdate.update_server([])
        assert ('token',) in calls
        assert ('file', paths.CA_CRT) in calls
        assert ('file', paths.CACERT_PEM) in calls

    def test_server_without_ca(self, monkeypatch, fake_api):
        calls = self._fakes(monkeypatch, False)
        ipa_certupdate.update_server([])
        assert ('token',) not in calls


class FakeDB:
    def __init__(self, nssdir=None, pwd_file=None):
        self.secdir = nssdir
        self.pwd_file = pwd_file


class TestUpdateCAToken:
    def test_chain_import(self, monkeypatch, fake_api):
        from ipaserver.install import ca_renewal
        events = []
        monkeypatch.setattr(ipa_certupdate, 'resubmit_ca_cert_request',
                            lambda: events.append('resubmit'))
        monkeypatch.setattr(ca_renewal, 'hsm_token_name', lambda: None)
        monkeypatch.setattr(
            ca_renewal, 'write_token_password_file',
            lambda directory, token_name=None: directory + '/pwdfile.txt')
        monkeypatch.setattr(ipa_certupdate.certdb, 'NSSDatabase', FakeDB)

        def update_chain(db, ca_certs, realm):
            events.append(('chain', db.secdir, realm,
                           [(nick, flags) for _c, nick, flags in ca_certs]))
            return len(ca_certs)

        monkeypatch.setattr(ca_renewal, 'update_token_ca_chain',
                            update_chain)
        monkeypatch.setattr(
            ca_renewal, 'set_token_trust',
            lambda db, nickname, token_name=None, flags=None:
            events.append(('trust', nickname)))
        monkeypatch.setattr(ca_renewal, 'bump_token_generation',
                            lambda: events.append('bump'))
        certs = [
            ('ipa-ca', 'IPA.TEST IPA CA', True, None, 1),
            ('root', 'CN=Root', True, None, 2),
            ('bad', 'CN=Distrusted', False, None, 3),
        ]
        ipa_certupdate.update_ca_token(certs)
        assert events == [
            'resubmit',
            ('chain', TOKEN_DIR, 'IPA.TEST', [
                ('IPA.TEST IPA CA', TrustFlags(False, True, True, None)),
                ('CN=Root', TrustFlags(False, True, True, None))]),
            ('trust', IPA_CA_NICKNAME),
            'bump',
        ]


class TestUpdateServerRAConfig:
    def _cainstance(self):
        calls = []
        cainstance = types.SimpleNamespace(
            configure_certmonger_renewal_helpers=lambda: calls.append(
                'helpers'),
            import_ra_key=lambda custodia: calls.append(
                ('ra_key', custodia.custodia_peer)),
            update_ipa_conf=lambda ca_host=None: calls.append(
                ('ipa_conf', ca_host)),
        )
        return cainstance, calls

    def test_ca_less_to_ca_ful(self, fake_api):
        cainstance, calls = self._cainstance()
        custodiainstance = types.SimpleNamespace(
            CustodiaInstance=lambda host_name, realm, custodia_peer:
            types.SimpleNamespace(custodia_peer=custodia_peer))
        ipa_certupdate.update_server_ra_config(
            cainstance, custodiainstance, False, 'ng1.ipa.test',
            ['ng2.ipa.test'])
        assert calls == ['helpers', ('ra_key', 'ng2.ipa.test'),
                         ('ipa_conf', 'ng2.ipa.test')]

    def test_stale_ca_host(self, fake_api):
        cainstance, calls = self._cainstance()
        ipa_certupdate.update_server_ra_config(
            cainstance, None, True, 'gone.ipa.test', ['ng2.ipa.test'])
        assert calls == [('ipa_conf', 'ng2.ipa.test')]

    def test_no_ca_servers(self, fake_api):
        cainstance, calls = self._cainstance()
        ipa_certupdate.update_server_ra_config(
            cainstance, None, False, 'ng1.ipa.test', [])
        assert calls == []


def test_no_lightweight_ca_tracking():
    with open(ipa_certupdate.__file__) as f:
        source = f.read()
    assert 'add_lightweight_ca_tracking_requests' not in source
    assert 'PKI_TOMCAT' not in source
