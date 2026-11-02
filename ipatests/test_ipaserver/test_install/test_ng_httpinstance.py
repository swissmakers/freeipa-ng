#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""httpd configuration of the native CA (``ipaserver.install.httpinstance``).

* ``install/share/ng/ipa-ca-httpd.conf.template`` rendered by
  :func:`httpinstance.render_ipa_ca_httpd` (generator and redirect modes)
  and checked against the httpd contract of ``doc/ng/ca-design.md`` 9.9 /
  ``doc/ng/integration-plan.md`` 3.7;
* the ``LocationMatch`` sections evaluated for every route of the CA
  WSGI application (``ipaserver.ca.web.routing``): authenticated routes
  get the client certificate, plain HTTP reaches only the public
  endpoints, the body limits are not below the application's;
* :func:`configure_ipa_ca_httpd`, :func:`unconfigure_ipa_ca_httpd`,
  :func:`ipa_ca_httpd_mode` on a temporary directory;
* ``ipa.conf.template``: ``WSGIRestrictEmbedded On`` and no WSGI script
  outside a daemon process group;
* ``ipa-ca.wsgi`` and the ``install/share`` file lists.

The template tests read the source tree and skip without it.
"""

import os
import re
from unittest import mock

import pytest

from ipalib.constants import MOD_SSL_VERIFY_DEPTH
from ipaplatform.paths import paths
from ipaserver.install import httpinstance
from ipaserver.ca.web import routing

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.normpath(os.path.join(HERE, '..', '..', '..'))
SHARE = os.path.join(TREE, 'install', 'share')
TEMPLATE = os.path.join(SHARE, 'ng', 'ipa-ca-httpd.conf.template')
WSGI_SCRIPT = os.path.join(SHARE, 'ng', 'ipa-ca.wsgi')
IPA_CONF_TEMPLATE = os.path.join(SHARE, 'ipa.conf.template')
FQDN = 'ngweb1.ipa.test'
TEST_WSGI = '/usr/share/ipa/ng/ipa-ca.wsgi'

#: the plain-HTTP endpoints of the contract (integration plan 3.7) plus the
#: KRA status and the admin chain alias the application also serves
PLAIN_HTTP = (
    '/ca/ocsp',
    '/ca/ocsp/MEUwQzBBMD8wPTAJBgUrDgMCGgUABBQ/x+y/z==',
    '/ca/ee/ca/getCRL',
    '/ca/ee/ca/getCertChain',
    '/ca/admin/ca/getCertChain',
    '/ca/admin/ca/getStatus',
    '/kra/admin/kra/getStatus',
)
TLS_ONLY = (
    '/ca', '/ca/', '/kra', '/pki', '/acme',
    '/ca/rest/certs/search', '/ca/v2/certs/0x1', '/ca/v1/certs',
    '/kra/rest/agent/keys', '/kra/v2/config/cert/transport',
    '/pki/v2/info', '/pki/rest/info',
    '/acme/directory', '/acme/new-order', '/acme/login',
    '/ca/agent/ca/updateCRL',
    '/ca/ee/ca/profileSubmit', '/ca/eeca/ca/profileSubmitSSLClient',
    '/ca/admin/ca/getConfigEntries', '/ca/admin/ca/getStatusX',
    '/ca/ee/ca/getCRL/x', '/ca/ocspx', '/kra/admin/kra/getStatus/x',
)
CLIENT_CERT = (
    '/ca/rest/certs/search', '/ca/v1/agent/certs/0x1', '/ca/v2/profiles',
    '/kra/rest/agent/keys/retrieve', '/kra/v2/agent/keyrequests',
    '/pki/v2/info', '/pki/rest/info',
    '/ca/agent/ca/updateCRL', '/ca/agent/ca/doRevoke',
    '/acme/enable', '/acme/disable', '/acme/login', '/acme/logout',
)
NO_CLIENT_CERT = (
    '/acme/directory', '/acme/new-nonce', '/acme/new-account',
    '/acme/acct/x/orders', '/acme/loginx', '/acme/login/x',
    '/ca/ocsp', '/ca/ocsp/abc', '/ca/ee/ca/getCertChain',
    '/ca/ee/ca/getCRL', '/ca/ee/ca/profileSubmit',
    '/ca/admin/ca/getStatus', '/kra/admin/kra/getStatus',
    '/ca/restx/certs', '/ca/agentx',
)


def require_tree():
    if not os.path.isfile(TEMPLATE):
        pytest.skip('source tree with install/share/ng not available')


@pytest.fixture
def tree():
    require_tree()


@pytest.fixture
def ca_httpd(tmp_path, monkeypatch):
    """httpd files below *tmp_path*, the template of the tree."""
    require_tree()
    conf = tmp_path / 'ipa-ca.conf'
    proxy = tmp_path / 'ipa-pki-proxy.conf'
    monkeypatch.setattr(paths, 'HTTPD_IPA_CA_CONF', str(conf),
                        raising=False)
    monkeypatch.setattr(paths, 'HTTPD_IPA_PKI_PROXY_CONF', str(proxy))
    monkeypatch.setattr(paths, 'IPA_CA_WSGI', TEST_WSGI, raising=False)
    monkeypatch.setattr(httpinstance, 'IPA_CA_HTTPD_TEMPLATE', TEMPLATE)
    restore = mock.Mock()
    monkeypatch.setattr(httpinstance.tasks, 'restore_context', restore)
    return conf, proxy, restore


def render(crl_generator, monkeypatch):
    monkeypatch.setattr(paths, 'IPA_CA_WSGI', TEST_WSGI, raising=False)
    monkeypatch.setattr(httpinstance, 'IPA_CA_HTTPD_TEMPLATE', TEMPLATE)
    return httpinstance.render_ipa_ca_httpd(FQDN, crl_generator)


@pytest.fixture
def generator(tree, monkeypatch):
    return render(True, monkeypatch)


@pytest.fixture
def redirect(tree, monkeypatch):
    return render(False, monkeypatch)


def directives(text):
    """Logical lines (continuations joined, comments dropped)."""
    text = text.replace('\\\n', ' ')
    lines = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            lines.append(re.sub(r'\s+', ' ', line))
    return lines


def location_sections(text):
    """``[(compiled regex, [(directive, args)])]`` of the LocationMatch
    sections in file order."""
    sections = []
    current = None
    for line in directives(text):
        match = re.match(r'<LocationMatch "(.*)">$', line)
        if match:
            assert current is None, 'nested LocationMatch'
            current = (re.compile(match.group(1)), [])
            continue
        if line == '</LocationMatch>':
            sections.append(current)
            current = None
            continue
        if current is not None:
            name, _sep, args = line.partition(' ')
            current[1].append((name, args))
    assert current is None
    return sections


class Effective:
    """Per-directory configuration httpd computes for a request path
    (LocationMatch sections merged in file order, later wins; the
    SSLRequireSSL flag cannot be cleared; SSLOptions accumulate)."""

    def __init__(self, text, path):
        self.verify_client = 'none'
        self.require_ssl = False
        self.limit_body = 0     # httpd default: unlimited
        self.reneg_buffer = 131072  # mod_ssl default
        self.process_group = None
        self.application_group = None
        self.pass_authorization = None
        self.ssl_options = set()
        self.require = None
        self.matched = False
        for regex, section in location_sections(text):
            if not regex.search(path):
                continue
            self.matched = True
            for name, args in section:
                if name == 'SSLVerifyClient':
                    self.verify_client = args
                elif name == 'SSLRequireSSL':
                    self.require_ssl = True
                elif name == 'LimitRequestBody':
                    self.limit_body = int(args)
                elif name == 'SSLRenegBufferSize':
                    self.reneg_buffer = int(args)
                elif name == 'WSGIProcessGroup':
                    self.process_group = args
                elif name == 'WSGIApplicationGroup':
                    self.application_group = args
                elif name == 'WSGIPassAuthorization':
                    self.pass_authorization = args
                elif name == 'SSLOptions':
                    for option in args.split():
                        if option.startswith('-'):
                            self.ssl_options.discard(option[1:])
                        else:
                            self.ssl_options.add(option.lstrip('+'))
                elif name == 'Require':
                    self.require = args


def script_aliases(text):
    return {m.group(1): m.group(2) for m in (
        re.match(r'WSGIScriptAlias (\S+) (\S+)$', line)
        for line in directives(text)) if m}


def aliased(text, path):
    """True when one of the WSGIScriptAlias of the file serves *path*
    (mod_wsgi matches whole path segments)."""
    for prefix in script_aliases(text):
        if path == prefix or path.startswith(prefix + '/'):
            return True
    return False


def sample_path(pattern):
    """A concrete path for a route pattern of the CA application."""
    path = re.sub(r'\{[a-z_]+\*\}', 'a/b', pattern)
    return re.sub(r'\{[a-z_]+\}', '0x1', path)


def ca_routes():
    return [r for r in routing.build_routes()
            if not r.pattern.startswith('/ipa/')]


# -- rendering --------------------------------------------------------------

def test_first_line_is_the_version(generator):
    assert generator.splitlines()[0] == '# VERSION 1 - DO NOT REMOVE THIS LINE'
    with open(TEMPLATE) as f:
        assert f.readline() == '# VERSION 1 - DO NOT REMOVE THIS LINE\n'


def test_generator_mode_comments_the_crl_redirect(generator):
    rule = ('RewriteRule ^/ipa/crl/MasterCRL.bin http://%s/ca/ee/ca/getCRL'
            '?op=getCRL&crlIssuingPoint=MasterCRL [L,R=301,NC]' % FQDN)
    assert '#' + rule in generator.splitlines()
    assert rule not in directives(generator)
    assert httpinstance._crl_mode(generator) == \
        httpinstance.IPA_CA_HTTPD_GENERATOR


def test_redirect_mode_activates_the_crl_redirect(redirect):
    rule = ('RewriteRule ^/ipa/crl/MasterCRL.bin http://%s/ca/ee/ca/getCRL'
            '?op=getCRL&crlIssuingPoint=MasterCRL [L,R=301,NC]' % FQDN)
    assert rule in redirect.splitlines()
    assert 'RewriteEngine on' in directives(redirect)
    assert httpinstance._crl_mode(redirect) == \
        httpinstance.IPA_CA_HTTPD_REDIRECT


def test_modes_differ_only_in_the_crl_line(generator, redirect):
    diff = [(a, b) for a, b in zip(generator.splitlines(),
                                   redirect.splitlines()) if a != b]
    assert len(generator.splitlines()) == len(redirect.splitlines())
    assert len(diff) == 1
    assert diff[0][0] == '#' + diff[0][1]


def test_nothing_left_unsubstituted(generator):
    # "$" remains only as the regular expression anchor
    assert re.search(r'\$[{A-Za-z_]', generator) is None
    assert FQDN in generator
    assert TEST_WSGI in generator


@pytest.mark.parametrize('fqdn', [
    '', 'ngweb1.ipa.test\nWSGIImportScript /tmp/x', 'a b', '-ng.ipa.test',
    'ng.ipa.test.', 'ng/ipa', None, b'ng.ipa.test'])
def test_invalid_host_name_is_refused(fqdn, tree):
    with pytest.raises(ValueError):
        httpinstance.render_ipa_ca_httpd(fqdn, True)


def test_daemon_process(generator):
    daemons = [line for line in directives(generator)
               if line.startswith('WSGIDaemonProcess ')]
    assert len(daemons) == 1
    words = daemons[0].split()
    assert words[1] == 'ipa-ca'
    assert sorted(words[2:]) == sorted([
        'user=ipaca', 'group=ipaca', 'processes=2', 'threads=16',
        'display-name=%{GROUP}', 'lang=C.UTF-8', 'locale=C.UTF-8',
        'socket-timeout=60', 'request-timeout=120'])


def test_script_aliases(generator):
    assert script_aliases(generator) == {
        '/ca': TEST_WSGI, '/kra': TEST_WSGI, '/pki': TEST_WSGI,
        '/acme': TEST_WSGI}


def test_forbidden_directives_absent(generator):
    lines = directives(generator)
    for line in lines:
        name = line.split()[0]
        # no preloading (the runtime is built on the first request), no
        # proxy to a Java CA, no embedded interpreter
        assert name not in ('WSGIImportScript', 'ProxyPass',
                            'ProxyPassMatch', 'ProxyPassReverse',
                            'WSGIScriptReloading', 'WSGIRestrictEmbedded')
        assert 'ajp://' not in line
        assert 'process-group=' not in line
        assert 'application-group=' not in line


def test_every_ca_url_runs_in_the_daemon(generator):
    for path in TLS_ONLY + PLAIN_HTTP + CLIENT_CERT:
        effective = Effective(generator, path)
        assert effective.process_group == 'ipa-ca', path
        assert effective.application_group == '%{GLOBAL}', path
        assert effective.pass_authorization == 'Off', path
        assert effective.require == 'all granted', path


def test_other_urls_untouched(generator):
    for path in ('/ipa', '/ipa/json', '/ipa/crl/MasterCRL.bin', '/',
                 '/cafoo', '/kraken', '/pkix', '/acmex', '/KdcProxy'):
        assert not aliased(generator, path), path
        assert not Effective(generator, path).matched, path


# -- per-path behaviour -----------------------------------------------------

@pytest.mark.parametrize('path', PLAIN_HTTP)
def test_plain_http_endpoints(generator, path):
    assert aliased(generator, path)
    assert not Effective(generator, path).require_ssl


@pytest.mark.parametrize('path', TLS_ONLY)
def test_tls_only_endpoints(generator, path):
    assert aliased(generator, path)
    assert Effective(generator, path).require_ssl


@pytest.mark.parametrize('path', CLIENT_CERT)
def test_client_certificate_locations(generator, path):
    effective = Effective(generator, path)
    assert effective.verify_client == 'optional'
    assert {'StdEnvVars', 'ExportCertData'} <= effective.ssl_options
    assert effective.require_ssl


@pytest.mark.parametrize('path', NO_CLIENT_CERT)
def test_no_client_certificate_locations(generator, path):
    effective = Effective(generator, path)
    assert effective.verify_client == 'none'
    assert 'ExportCertData' not in effective.ssl_options


def test_verify_depth(generator):
    for regex, section in location_sections(generator):
        names = dict(section)
        if names.get('SSLVerifyClient') == 'optional':
            assert names['SSLVerifyDepth'] == MOD_SSL_VERIFY_DEPTH == '5'


def test_body_limits(generator):
    assert Effective(generator, '/ca/rest/certrequests').limit_body == \
        262144
    assert Effective(generator, '/acme/new-order').limit_body == 262144
    assert Effective(generator, '/pki/v2/info').limit_body == 262144
    assert Effective(generator, '/ca/ocsp').limit_body == 262144
    for path in ('/kra', '/kra/rest/agent/keyrequests',
                 '/kra/v2/agent/keys/retrieve'):
        assert Effective(generator, path).limit_body == 4194304


def test_renegotiation_buffer_covers_the_body_limit(generator):
    """A request body is buffered while mod_ssl renegotiates (TLS 1.2) or
    runs the TLS 1.3 post-handshake authentication; a buffer smaller than
    the body limit answers 413 (verified with httpd 2.4.63 on EL10)."""
    for path in CLIENT_CERT:
        effective = Effective(generator, path)
        assert effective.reneg_buffer >= effective.limit_body, path


# -- consistency with the CA application --------------------------------------

def test_authenticated_routes_receive_the_client_certificate(generator):
    routes = [r for r in ca_routes() if r.auth != routing.AUTH_NONE]
    assert routes
    for route in routes:
        path = sample_path(route.pattern)
        effective = Effective(generator, path)
        assert aliased(generator, path), route.pattern
        assert effective.verify_client == 'optional', route.pattern
        assert {'StdEnvVars', 'ExportCertData'} <= \
            effective.ssl_options, route.pattern


def test_plain_http_only_for_application_plain_routes(generator):
    plain = {sample_path(r.pattern) for r in ca_routes()
             if not r.tls_only}
    for route in ca_routes():
        path = sample_path(route.pattern)
        if not Effective(generator, path).require_ssl:
            assert path in plain, route.pattern


def test_contract_plain_routes_exist_in_the_application(generator):
    plain = {sample_path(r.pattern) for r in ca_routes()
             if not r.tls_only}
    for path in ('/ca/ocsp', '/ca/ocsp/a/b', '/ca/ee/ca/getCRL',
                 '/ca/ee/ca/getCertChain', '/ca/admin/ca/getStatus'):
        assert path in plain, path
        assert not Effective(generator, path).require_ssl


def test_every_application_route_is_served(generator):
    for route in ca_routes():
        assert aliased(generator, sample_path(route.pattern)), \
            route.pattern


def test_body_limit_not_below_the_application(generator):
    for route in ca_routes():
        path = sample_path(route.pattern)
        app_limit = route.max_body if route.max_body is not None \
            else routing.DEFAULT_MAX_BODY
        assert Effective(generator, path).limit_body >= app_limit, \
            route.pattern


def test_no_unauthenticated_enrollment_route():
    patterns = {r.pattern for r in routing.build_routes()}
    assert '/ca/ee/ca/profileSubmit' not in patterns
    assert '/ca/eeca/ca/profileSubmitSSLClient' not in patterns


# -- configure / unconfigure / mode -------------------------------------------

def test_mode_without_file(ca_httpd):
    assert httpinstance.ipa_ca_httpd_mode() is None


def test_configure_generator(ca_httpd):
    conf, proxy, restore = ca_httpd
    proxy.write_text('ProxyPassMatch ajp://localhost:8009\n')
    assert httpinstance.configure_ipa_ca_httpd(FQDN, True) is True
    assert not proxy.exists()
    assert conf.read_text() == httpinstance.render_ipa_ca_httpd(FQDN, True)
    assert conf.stat().st_mode & 0o777 == 0o640
    restore.assert_called_once_with(str(conf))
    assert httpinstance.ipa_ca_httpd_mode() == \
        httpinstance.IPA_CA_HTTPD_GENERATOR
    # no temporary file left behind (httpd would not load it, but still)
    assert sorted(os.listdir(conf.parent)) == ['ipa-ca.conf']


def test_configure_is_idempotent(ca_httpd):
    conf, _proxy, restore = ca_httpd
    assert httpinstance.configure_ipa_ca_httpd(FQDN, False)
    mtime = conf.stat().st_mtime_ns
    assert httpinstance.configure_ipa_ca_httpd(FQDN, False) is False
    assert httpinstance.configure_ipa_ca_httpd(FQDN, False,
                                               force=True) is False
    assert conf.stat().st_mtime_ns == mtime
    assert restore.call_count == 1
    assert httpinstance.ipa_ca_httpd_mode() == \
        httpinstance.IPA_CA_HTTPD_REDIRECT


def test_configure_switches_the_crl_mode(ca_httpd):
    assert httpinstance.configure_ipa_ca_httpd(FQDN, True)
    assert httpinstance.configure_ipa_ca_httpd(FQDN, False)
    assert httpinstance.ipa_ca_httpd_mode() == \
        httpinstance.IPA_CA_HTTPD_REDIRECT
    assert httpinstance.configure_ipa_ca_httpd(FQDN, True)
    assert httpinstance.ipa_ca_httpd_mode() == \
        httpinstance.IPA_CA_HTTPD_GENERATOR


def test_local_change_kept_unless_forced(ca_httpd):
    conf, _proxy, _restore = ca_httpd
    httpinstance.configure_ipa_ca_httpd(FQDN, True)
    modified = conf.read_text() + '# local change\n'
    conf.write_text(modified)
    assert httpinstance.configure_ipa_ca_httpd(FQDN, True) is False
    assert conf.read_text() == modified
    assert httpinstance.configure_ipa_ca_httpd(FQDN, True, force=True)
    assert conf.read_text() == httpinstance.render_ipa_ca_httpd(FQDN, True)


def test_older_version_is_replaced(ca_httpd):
    conf, _proxy, _restore = ca_httpd
    conf.write_text('# VERSION 0 - DO NOT REMOVE THIS LINE\n#RewriteRule '
                    '^/ipa/crl/MasterCRL.bin http://x/ [L]\n')
    assert httpinstance.configure_ipa_ca_httpd(FQDN, True)
    assert conf.read_text() == httpinstance.render_ipa_ca_httpd(FQDN, True)


def test_removing_the_dogtag_proxy_is_a_change(ca_httpd):
    conf, proxy, _restore = ca_httpd
    httpinstance.configure_ipa_ca_httpd(FQDN, True)
    proxy.write_text('dogtag\n')
    assert httpinstance.configure_ipa_ca_httpd(FQDN, True) is True
    assert not proxy.exists()
    assert conf.exists()


def test_configure_refuses_a_bad_host_name(ca_httpd):
    conf, proxy, _restore = ca_httpd
    proxy.write_text('dogtag\n')
    with pytest.raises(ValueError):
        httpinstance.configure_ipa_ca_httpd('bad host', True)
    assert not conf.exists()
    assert proxy.exists()


def test_write_failure_leaves_no_file(ca_httpd, monkeypatch):
    conf, _proxy, _restore = ca_httpd

    def fail(src, dst):
        raise OSError('rename failed')

    monkeypatch.setattr(httpinstance.os, 'rename', fail)
    with pytest.raises(OSError):
        httpinstance.configure_ipa_ca_httpd(FQDN, True)
    assert os.listdir(conf.parent) == []


@pytest.mark.parametrize('line, mode', [
    ('RewriteRule ^/ipa/crl/MasterCRL.bin http://h/x [L]',
     httpinstance.IPA_CA_HTTPD_REDIRECT),
    ('  RewriteRule  ^/ipa/crl/MasterCRL.bin http://h/x [L]',
     httpinstance.IPA_CA_HTTPD_REDIRECT),
    ('#RewriteRule ^/ipa/crl/MasterCRL.bin http://h/x [L]',
     httpinstance.IPA_CA_HTTPD_GENERATOR),
    ('# RewriteRule ^/ipa/crl/MasterCRL.bin http://h/x [L]',
     httpinstance.IPA_CA_HTTPD_GENERATOR),
    ('RewriteRule ^/ipa/crl/Other.bin http://h/x [L]',
     httpinstance.IPA_CA_HTTPD_GENERATOR),
    ('', httpinstance.IPA_CA_HTTPD_GENERATOR),
])
def test_mode_detection(ca_httpd, line, mode):
    conf, _proxy, _restore = ca_httpd
    conf.write_text('# VERSION 1 - DO NOT REMOVE THIS LINE\n%s\n' % line)
    assert httpinstance.ipa_ca_httpd_mode() == mode


def test_unconfigure(ca_httpd):
    conf, proxy, _restore = ca_httpd
    assert httpinstance.unconfigure_ipa_ca_httpd() is False
    httpinstance.configure_ipa_ca_httpd(FQDN, True)
    proxy.write_text('dogtag\n')
    assert httpinstance.unconfigure_ipa_ca_httpd() is True
    assert not conf.exists()
    assert not proxy.exists()
    assert httpinstance.ipa_ca_httpd_mode() is None


def test_http_uninstall_removes_the_ca_configuration(monkeypatch,
                                                     tmp_path):
    """HTTPInstance.uninstall() removes ipa-ca.conf and a leftover
    ipa-pki-proxy.conf, and no mod_nss leftovers any more."""
    unconfigure = mock.Mock(return_value=True)
    removed = []
    monkeypatch.setattr(httpinstance, 'unconfigure_ipa_ca_httpd',
                        unconfigure)
    monkeypatch.setattr(httpinstance.ipautil, 'remove_file', removed.append)
    monkeypatch.setattr(httpinstance.ipautil, 'remove_keytab', mock.Mock())
    monkeypatch.setattr(httpinstance.ipautil, 'remove_directory',
                        mock.Mock())
    monkeypatch.setattr(httpinstance.ipautil, 'run', mock.Mock())
    monkeypatch.setattr(httpinstance.tasks, 'set_selinux_booleans',
                        mock.Mock())
    monkeypatch.setattr(httpinstance.services, 'service', mock.Mock())
    monkeypatch.setattr(paths, 'IPA_CCACHES', str(tmp_path))
    http = httpinstance.HTTPInstance(fstore=mock.Mock())
    http.sstore = mock.Mock()
    for name in ('is_configured', 'restore_state',
                 'stop_tracking_certificates', 'restart', 'enable',
                 'print_msg'):
        monkeypatch.setattr(http, name, mock.Mock(return_value=None))
    http.uninstall()
    unconfigure.assert_called_once_with()
    assert paths.HTTPD_IPA_CONF in removed
    assert paths.HTTPD_PASSWORD_CONF not in removed
    assert not [f for f in removed if f.endswith('.ipasave')]


# -- ipa.conf, ipa-ca.wsgi, file lists ------------------------------------

def test_ipa_conf_restricts_embedded_mode(tree):
    with open(IPA_CONF_TEMPLATE) as f:
        text = f.read()
    assert text.splitlines()[1] == '# VERSION 44 - DO NOT REMOVE THIS LINE'
    lines = directives(text)
    assert 'WSGIRestrictEmbedded On' in lines
    # the Windows enrollment location of windows-design 7.3 stays
    assert '<Location "/ipa/session/winjoin">' in lines


def test_ipa_conf_wsgi_scripts_run_in_daemon_mode(tree):
    """With WSGIRestrictEmbedded On a WSGI script outside a daemon process
    group answers 500: every AddHandler wsgi-script section names one."""
    with open(IPA_CONF_TEMPLATE) as f:
        text = f.read()
    sections = re.findall(r'<Directory "([^"]+)">(.*?)</Directory>', text,
                          re.S)
    handlers = [(d, body) for d, body in sections
                if 'AddHandler wsgi-script' in body]
    assert {d for d, _b in handlers} == {'/usr/share/ipa/wsgi',
                                         '/usr/share/ipa/migration'}
    for _d, body in handlers:
        assert 'WSGIProcessGroup ipa\n' in body
        assert 'WSGIApplicationGroup %{GLOBAL}\n' in body
    for line in directives(text):
        if line.startswith('WSGIScriptAlias '):
            assert 'process-group=ipa' in line


def test_ipa_ca_wsgi_script(tree):
    with open(WSGI_SCRIPT) as f:
        text = f.read()
    code = [line for line in text.splitlines()
            if line and not line.startswith('#')]
    assert code == ['from ipaserver.ca.web import application']
    namespace = {}
    exec(compile(text, WSGI_SCRIPT, 'exec'), namespace)
    from ipaserver.ca import web
    assert namespace['application'] is web.application


def test_share_file_lists(tree):
    def listed(path, variable):
        with open(path) as f:
            text = f.read()
        match = re.search(r'^%s\s*=\s*((?:.*\\\n)*.*)$' % variable, text,
                          re.M)
        return match.group(1).replace('\\\n', ' ').split()

    ng = listed(os.path.join(SHARE, 'ng', 'Makefile.am'), 'dist_ng_DATA')
    assert 'ipa-ca-httpd.conf.template' in ng
    assert 'ipa-ca.wsgi' in ng
    share = listed(os.path.join(SHARE, 'Makefile.am'), 'dist_app_DATA')
    profiles = listed(os.path.join(SHARE, 'profiles', 'Makefile.am'),
                      'app_DATA')
    removed = ('ipaca_default.ini', 'ipaca_customize.ini',
               'ipaca_softhsm2.ini', 'pki-acme-configsources.conf.template',
               'pki-acme-database.conf.template',
               'pki-acme-engine.conf.template',
               'pki-acme-issuer.conf.template',
               'pki-acme-realm.conf.template', 'ipa-pki-proxy.conf.template',
               'memcache-remove.uldif', 'ds-nfiles.ldif')
    for name in removed:
        assert name not in share
        assert not os.path.exists(os.path.join(SHARE, name)), name
    assert 'caIPAserviceCert.UPGRADE.cfg' not in profiles
    assert not os.path.exists(
        os.path.join(SHARE, 'profiles', 'caIPAserviceCert.UPGRADE.cfg'))
    for name in share + ng:
        if name != '$(NULL)':
            assert os.path.exists(os.path.join(SHARE, name)) or \
                os.path.exists(os.path.join(SHARE, 'ng', name)), name
