#
# Copyright (C) 2021 FreeIPA Contributors see COPYING for license
#

import os

from base import BaseTest
from unittest.mock import Mock, patch
from util import capture_results, CAInstance
import pytest

from ipahealthcheck.core import config, constants
from ipahealthcheck.ipa.plugin import registry
from ipahealthcheck.ipa.proxy import IPAProxySecretCheck, parse_directives

from ipalib.constants import MOD_SSL_VERIFY_DEPTH
from ipaplatform.paths import paths
from ipapython import ipautil

# the httpd template of the freeipa-ng tree (install/share/ng)
TEMPLATE = os.path.join(os.path.dirname(__file__), os.pardir, os.pardir,
                        'install', 'share', 'ng',
                        'ipa-ca-httpd.conf.template')

WSGI = "from ipaserver.ca.web import application\n"

# a hand-written configuration with the directives the check requires
GOOD_CONF = """# VERSION 1 - DO NOT REMOVE THIS LINE
WSGIDaemonProcess ipa-ca user=ipaca group=ipaca processes=2 threads=16 \\
  display-name=%{{GROUP}} lang=C.UTF-8 locale=C.UTF-8
WSGIScriptAlias /ca {wsgi}
WSGIScriptAlias /kra {wsgi}
WSGIScriptAlias /pki {wsgi}
WSGIScriptAlias /acme {wsgi}
<LocationMatch "^/(ca|kra|pki|acme)(/|$)">
    WSGIProcessGroup ipa-ca
    WSGIApplicationGroup %{{GLOBAL}}
</LocationMatch>
<LocationMatch "^/(ca|kra|pki)/(rest|v1|v2)/">
    SSLVerifyClient optional
    SSLOptions +StdEnvVars +ExportCertData +StrictRequire
</LocationMatch>
""".format(wsgi=paths.IPA_CA_WSGI)


def render_template(crl_generator):
    """Render the shipped template like configure_ipa_ca_httpd() does"""
    with open(TEMPLATE) as f:
        text = f.read()
    return ipautil.template_str(text, dict(
        FQDN='server.ipa.example',
        IPA_CA_WSGI=paths.IPA_CA_WSGI,
        CRL_REDIRECT='#' if crl_generator else '',
        MOD_SSL_VERIFY_DEPTH=MOD_SSL_VERIFY_DEPTH,
    ))


class TestIPAProxySecretCheck(BaseTest):
    """IPAProxySecretCheck verifies the httpd wiring of the native CA"""
    patches = {
        'ipaserver.install.cainstance.CAInstance':
        Mock(return_value=CAInstance()),
        'ipahealthcheck.ipa.proxy.pki_proxy_conf_exists':
        Mock(return_value=False),
        'ipahealthcheck.ipa.proxy.read_ipa_ca_wsgi':
        Mock(return_value=WSGI),
    }

    def run_check(self, conf):
        framework = object()
        registry.initialize(framework, config.Config)
        f = IPAProxySecretCheck(registry)
        with patch('ipahealthcheck.ipa.proxy.read_ipa_ca_httpd_conf',
                   Mock(return_value=conf)):
            self.results = capture_results(f)
        return self.results.results

    def assert_single(self, results, level, text):
        assert len(results) == 1
        result = results[0]
        assert result.result == level
        assert result.source == 'ipahealthcheck.ipa.proxy'
        assert result.check == 'IPAProxySecretCheck'
        assert result.kw.get('key') == 'ipa_ca_httpd'
        assert text in result.kw.get('msg')
        # the message must render with the result's keywords
        result.kw.get('msg').format(**result.kw)

    def test_good_configuration(self):
        results = self.run_check(GOOD_CONF)
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS
        assert results[0].kw.get('key') == 'ipa_ca_httpd'

    @pytest.mark.skipif(not os.path.exists(TEMPLATE),
                        reason='install/share/ng template not available')
    def test_shipped_template_generator(self):
        """The template of the tree passes (CRL generation master)"""
        results = self.run_check(render_template(True))
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS

    @pytest.mark.skipif(not os.path.exists(TEMPLATE),
                        reason='install/share/ng template not available')
    def test_shipped_template_redirect(self):
        """The template of the tree passes (other CA servers)"""
        results = self.run_check(render_template(False))
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS

    def test_missing_configuration(self):
        results = self.run_check(None)
        self.assert_single(results, constants.CRITICAL, 'is missing')

    def test_pki_proxy_present(self):
        with patch('ipahealthcheck.ipa.proxy.pki_proxy_conf_exists',
                   Mock(return_value=True)):
            results = self.run_check(GOOD_CONF)
        self.assert_single(results, constants.CRITICAL,
                           'Dogtag proxy configuration')
        assert results[0].kw.get('proxy_conf') == \
            paths.HTTPD_IPA_PKI_PROXY_CONF

    def test_no_daemon(self):
        conf = GOOD_CONF.replace('WSGIDaemonProcess ipa-ca',
                                 'WSGIDaemonProcess other')
        results = self.run_check(conf)
        self.assert_single(results, constants.CRITICAL,
                           'No WSGIDaemonProcess')

    def test_daemon_wrong_user(self):
        conf = GOOD_CONF.replace('user=ipaca', 'user=apache')
        results = self.run_check(conf)
        self.assert_single(results, constants.CRITICAL, 'runs as')
        assert results[0].kw.get('got') == 'apache:ipaca'
        assert results[0].kw.get('expected') == 'ipaca:ipaca'

    def test_location_not_mapped(self):
        conf = GOOD_CONF.replace(
            'WSGIScriptAlias /acme %s\n' % paths.IPA_CA_WSGI, '')
        results = self.run_check(conf)
        self.assert_single(results, constants.CRITICAL, 'is not mapped')
        assert results[0].kw.get('location') == '/acme'

    def test_no_process_group(self):
        conf = GOOD_CONF.replace('WSGIProcessGroup ipa-ca',
                                 'WSGIProcessGroup ipa')
        results = self.run_check(conf)
        self.assert_single(results, constants.CRITICAL, 'WSGIProcessGroup')

    def test_import_script(self):
        conf = GOOD_CONF + 'WSGIImportScript %s process-group=ipa-ca\n' % \
            paths.IPA_CA_WSGI
        results = self.run_check(conf)
        self.assert_single(results, constants.ERROR, 'WSGIImportScript')

    def test_commented_import_script(self):
        """Commented directives are ignored"""
        conf = GOOD_CONF + '#WSGIImportScript %s\n' % paths.IPA_CA_WSGI
        results = self.run_check(conf)
        assert len(results) == 1
        assert results[0].result == constants.SUCCESS

    def test_no_export_cert_data(self):
        conf = GOOD_CONF.replace(' +ExportCertData', '')
        results = self.run_check(conf)
        self.assert_single(results, constants.CRITICAL, 'ExportCertData')

    def test_proxy_directive(self):
        conf = GOOD_CONF + 'ProxyPassMatch ajp://localhost:8009\n'
        results = self.run_check(conf)
        self.assert_single(results, constants.ERROR, 'proxy directives')

    def test_wsgi_missing(self):
        with patch('ipahealthcheck.ipa.proxy.read_ipa_ca_wsgi',
                   Mock(return_value=None)):
            results = self.run_check(GOOD_CONF)
        self.assert_single(results, constants.CRITICAL, 'is missing')
        assert results[0].kw.get('wsgi') == paths.IPA_CA_WSGI

    def test_wsgi_wrong_application(self):
        with patch('ipahealthcheck.ipa.proxy.read_ipa_ca_wsgi',
                   Mock(return_value='from ipaserver.wsgi import app\n')):
            results = self.run_check(GOOD_CONF)
        self.assert_single(results, constants.CRITICAL, 'does not load')

    @patch('ipaserver.install.cainstance.CAInstance')
    def test_ca_not_configured(self, mock_cainstance):
        mock_cainstance.return_value = CAInstance(False)
        results = self.run_check(GOOD_CONF)
        assert len(results) == 0


def test_parse_directives():
    """Continuation lines are joined, comments dropped"""
    directives = parse_directives(
        "# comment\n"
        "WSGIDaemonProcess ipa-ca user=ipaca \\\n  group=ipaca\n"
        "\n"
        "<LocationMatch \"^/ca\">\n"
        "    SSLOptions +ExportCertData\n"
        "</LocationMatch>\n"
    )
    assert directives == [
        ('wsgidaemonprocess', ['ipa-ca', 'user=ipaca', 'group=ipaca']),
        ('locationmatch', ['"^/ca"']),
        ('ssloptions', ['+ExportCertData']),
        ('/locationmatch', []),
    ]
