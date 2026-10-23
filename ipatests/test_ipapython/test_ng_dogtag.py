#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""``ipapython.dogtag``: the CA endpoints served by httpd.

``getStatus`` and ``getCertChain`` are read over plain HTTP on
``api.env.ca_port`` (80), ACME status on 443; nothing connects to the
Tomcat ports 8080/8443 any more.
"""

import ast
import json
import types

import pytest

from ipalib import errors
from ipapython import dogtag


class FakeResponse:
    def __init__(self, status, body, headers=None):
        self.status = status
        self._body = body
        self.msg = headers or {}

    def read(self):
        return self._body

    def getheader(self, name):
        return self.msg.get(name)


class FakeHTTPConnection:
    """Records connections; answers from ``responses[(port, path)]``."""

    calls = []
    responses = {}

    def __init__(self, host, port, **kwargs):
        self.host = host
        self.port = port
        self.kwargs = kwargs

    def request(self, method, path, body=None, headers=None):
        FakeHTTPConnection.calls.append(
            (self.host, self.port, method, path, self.kwargs))
        self.path = path

    def getresponse(self):
        return FakeHTTPConnection.responses[(self.port, self.path)]

    def close(self):
        pass


@pytest.fixture
def fake_http(monkeypatch):
    FakeHTTPConnection.calls = []
    FakeHTTPConnection.responses = {}
    monkeypatch.setattr(dogtag.httplib, 'HTTPConnection',
                        FakeHTTPConnection)
    env = types.SimpleNamespace(
        ca_host='ca1.ipa.test', ca_port=80, ca_agent_port=443,
        http_timeout=17, tls_ca_cert='/etc/ipa/ca.crt',
        tls_version_min='tls1.2', tls_version_max='tls1.3')
    monkeypatch.setattr(dogtag, 'api', types.SimpleNamespace(env=env))
    return FakeHTTPConnection


STATUS_JSON = json.dumps({'Response': {
    'State': '1', 'Type': 'CA', 'Status': 'running',
    'Version': '11.9.0'}}).encode()


class TestCAStatus:
    def test_port_80(self, fake_http):
        fake_http.responses[(80, '/ca/admin/ca/getStatus')] = FakeResponse(
            200, STATUS_JSON)
        assert dogtag.ca_status('ng1.ipa.test') == 'running'
        host, port, method, path, kwargs = fake_http.calls[0]
        assert (host, port, path) == ('ng1.ipa.test', 80,
                                      '/ca/admin/ca/getStatus')
        assert kwargs == {'timeout': 17}

    def test_default_ca_host(self, fake_http):
        fake_http.responses[(80, '/ca/admin/ca/getStatus')] = FakeResponse(
            200, STATUS_JSON)
        dogtag.ca_status()
        assert fake_http.calls[0][0] == 'ca1.ipa.test'

    def test_starting(self, fake_http):
        body = json.dumps({'Response': {'Status': 'starting'}}).encode()
        fake_http.responses[(80, '/ca/admin/ca/getStatus')] = FakeResponse(
            200, body)
        assert dogtag.ca_status('ng1.ipa.test') == 'starting'

    def test_xml_from_dogtag_peer(self, fake_http):
        body = (b'<?xml version="1.0" encoding="UTF-8"?><XMLResponse>'
                b'<State>1</State><Type>CA</Type><Status>running</Status>'
                b'</XMLResponse>')
        fake_http.responses[(80, '/ca/admin/ca/getStatus')] = FakeResponse(
            200, body)
        assert dogtag.ca_status('dogtag1.ipa.test') == 'running'

    def test_unavailable(self, fake_http):
        fake_http.responses[(80, '/ca/admin/ca/getStatus')] = FakeResponse(
            503, b'')
        assert dogtag.ca_status('ng1.ipa.test') == 503

    def test_error(self, fake_http):
        fake_http.responses[(80, '/ca/admin/ca/getStatus')] = FakeResponse(
            500, b'')
        with pytest.raises(errors.RemoteRetrieveError):
            dogtag.ca_status('ng1.ipa.test')

    def test_custom_ca_port(self, fake_http):
        dogtag.api.env.ca_port = 8000
        fake_http.responses[(8000, '/ca/admin/ca/getStatus')] = \
            FakeResponse(200, STATUS_JSON)
        assert dogtag.ca_status('ng1.ipa.test') == 'running'


class TestCertChain:
    def test_json(self, fake_http):
        body = json.dumps({'Response': {'Status': '0',
                                        'ChainBase64': 'MIIB'}}).encode()
        fake_http.responses[(80, '/ca/ee/ca/getCertChain')] = FakeResponse(
            200, body)
        assert dogtag.get_ca_certchain('ng1.ipa.test') == 'MIIB'
        host, port, method, path, kwargs = fake_http.calls[0]
        assert (host, port, method) == ('ng1.ipa.test', 80, 'GET')
        assert kwargs == {'timeout': 17}

    def test_xml(self, fake_http):
        body = (b'<?xml version="1.0"?><XMLResponse><Status>0</Status>'
                b'<ChainBase64>MIIC</ChainBase64></XMLResponse>')
        fake_http.responses[(80, '/ca/ee/ca/getCertChain')] = FakeResponse(
            200, body)
        assert dogtag.get_ca_certchain() == 'MIIC'

    def test_http_error(self, fake_http):
        fake_http.responses[(80, '/ca/ee/ca/getCertChain')] = FakeResponse(
            404, b'')
        with pytest.raises(errors.RemoteRetrieveError):
            dogtag.get_ca_certchain('ng1.ipa.test')

    def test_connection_error(self, monkeypatch, fake_http):
        def refuse(self, method, path, body=None, headers=None):
            raise ConnectionRefusedError('refused')

        monkeypatch.setattr(FakeHTTPConnection, 'request', refuse)
        with pytest.raises(errors.NetworkError):
            dogtag.get_ca_certchain('ng1.ipa.test')


class TestACMEStatus:
    def _https(self, monkeypatch, status):
        calls = []

        def fake_https_request(host, port, url, cafile, client_certfile,
                               client_keyfile, method='POST', **kw):
            calls.append((host, port, url, method, client_certfile))
            return status, {}, b''

        monkeypatch.setattr(dogtag, 'https_request', fake_https_request)
        return calls

    def test_enabled(self, monkeypatch, fake_http):
        calls = self._https(monkeypatch, 200)
        assert dogtag.acme_status() is True
        assert calls == [('ca1.ipa.test', 443, '/acme/directory', 'GET',
                          None)]

    def test_disabled(self, monkeypatch, fake_http):
        self._https(monkeypatch, 503)
        assert dogtag.acme_status('ng1.ipa.test') is False

    def test_unexpected(self, monkeypatch, fake_http):
        self._https(monkeypatch, 500)
        assert dogtag.acme_status('ng1.ipa.test') is False


def test_no_tomcat_ports():
    with open(dogtag.__file__) as f:
        source = f.read()
    numbers = {node.value for node in ast.walk(ast.parse(source))
               if isinstance(node, ast.Constant) and
               isinstance(node.value, int)}
    assert not numbers & {8080, 8443}
    assert 'import six' not in source
    assert 'ca_install_port' not in source


def test_profile_constants_kept():
    assert dogtag.DEFAULT_PROFILE == 'caIPAserviceCert'
    assert dogtag.KDC_PROFILE == 'KDCs_PKINIT_Certs'
    assert {p.profile_id for p in dogtag.INCLUDED_PROFILES} == {
        'caIPAserviceCert', 'IECUserRoles', 'KDCs_PKINIT_Certs',
        'acmeIPAServerCert'}
