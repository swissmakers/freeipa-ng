#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Packaging and build files of freeipa-ng (doc/ng/integration-plan.md 4.7)

* ``freeipa.spec.in``: no Dogtag/Java dependency, the native CA
  dependencies, attributes, scriptlets and file lists;
* ``VERSION.m4``: 5.0.0, compared greater than every FreeIPA 4.x
  release, unchanged data version;
* ``configure.ac``/``server.m4`` and the C Makefiles (cleanup IR-2..IR-12);
* ``init/``: the ``ipa-ca`` unit and logrotate file;
* ``ipaserver/setup.py`` and ``ipatests/setup.py`` package lists;
* the SELinux policy of the native CA.

The tests read the source tree and skip when it is not available (an
installed ``ipatests`` package).
"""

import ast
import glob
import os
import re
import shlex

import pytest

from packaging.version import Version

from ipaplatform.tasks import tasks

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.normpath(os.path.join(HERE, '..', '..'))

#: the last FreeIPA 4.x release in production
LAST_4X = '4.13.4'

#: Requires/BuildRequires that must not appear (D-INT-13); "pkinit" is the
#: Kerberos PKINIT plugin, not Dogtag
FORBIDDEN_DEPENDENCY = re.compile(
    r'(^|[\s(,])(idm-)?pki-|python3-(idm-)?pki\b|\bjava\b|tomcat|\bjss\b|'
    r'resteasy|ldapjdk|pki_version', re.IGNORECASE)


@pytest.fixture(autouse=True)
def _tree():
    if not os.path.isfile(os.path.join(TREE, 'freeipa.spec.in')):
        pytest.skip('source tree not available')


def read(*parts):
    with open(os.path.join(TREE, *parts), encoding='utf-8') as f:
        return f.read()


def automake_list(text, variable):
    """Values of an automake ``VAR = a b \\`` list."""
    match = re.search(r'^%s\s*\+?=\s*((?:.*\\\n)*.*)$' % re.escape(variable),
                      text, re.MULTILINE)
    assert match, variable
    return [v for v in match.group(1).replace('\\\n', ' ').split()
            if v != '$(NULL)']


# -- spec --------------------------------------------------------------------

def spec_lines():
    return read('freeipa.spec.in').splitlines()


def spec_sections():
    """{section header: [lines]}; the preamble is ``'%package'``"""
    sections = {}
    current = '%package'
    sections[current] = []
    header = re.compile(
        r'^%(package|description|prep|build|check|install|files|pre|post|'
        r'preun|postun|posttrans|pretrans|triggerin|changelog)\b')
    for line in spec_lines():
        if header.match(line):
            current = line.strip()
            sections.setdefault(current, [])
            continue
        sections[current].append(line)
    return sections


def package_requires(section):
    return [line.split(':', 1)[1].strip()
            for line in spec_sections()[section]
            if re.match(r'^Requires(\([a-z,]+\))?:', line)]


def test_spec_has_no_dogtag_or_java_dependency():
    for line in spec_lines():
        if re.match(r'^(Build)?Requires(\([a-z,]+\))?:|^Obsoletes:|'
                    r'^Conflicts:|^%global', line):
            assert not FORBIDDEN_DEPENDENCY.search(line), line
    assert '%{pki_version}' not in read('freeipa.spec.in')


@pytest.mark.parametrize('section, requirement', [
    ('%package server', 'nss-softokn'),
    ('%package server', 'nss-tools >= %{nss_version}'),
    ('%package server', 'python3-mod_wsgi'),
    ('%package -n python3-ipaserver', 'python3-cryptography >= 43'),
    ('%package -n python3-ipaserver', 'python3-dns >= 2.6'),
    ('%package -n python3-ipaserver', 'python3-jwcrypto >= 1.5'),
    ('%package -n python3-ipaserver', 'python3-pyasn1 >= 0.3.2-2'),
    ('%package -n python3-ipaserver', 'python3-pyasn1-modules >= 0.3.2-2'),
    ('%package -n python3-ipaserver', 'python3-requests'),
    ('%package -n python3-ipalib', 'python3-cryptography >= 43'),
    ('%package -n python3-ipalib', 'python3-jwcrypto >= 1.5'),
])
def test_spec_native_ca_requirements(section, requirement):
    assert requirement in package_requires(section)


def test_spec_dependency_floors():
    """cleanup IR-21: the floors of ipasetup.py.in"""
    floors = {
        'python3-cryptography': '43',
        'python3-dns': '2.6',
        'python3-gssapi': '1.7',
        'python3-jwcrypto': '1.5',
        'python3-qrcode-core': '7.4',
    }
    seen = set()
    for line in spec_lines():
        match = re.match(r'^(?:Build)?Requires:\s*(\S+)\s*>=\s*(\S+)', line)
        if match and match.group(1) in floors:
            seen.add(match.group(1))
            assert Version(match.group(2)) >= Version(
                floors[match.group(1)]), line
    assert seen == set(floors)
    ldap = [line for line in spec_lines()
            if line.startswith('%global python_ldap_version')]
    assert ldap and all(line.split()[2] == '3.4.0' for line in ldap)


def test_spec_rhel_samba_version():
    """EL10.2 ships samba 4.23.5 without epoch"""
    lines = spec_lines()
    rhel = lines.index('%if 0%{?rhel}')
    fedora = lines.index('# Fedora', rhel)
    samba = [line for line in lines[rhel:fedora]
             if line.startswith('%global samba_version')]
    assert samba == ['%global samba_version 4.23.5']


@pytest.mark.parametrize('macros, name', [
    ({'rhel': '10'}, 'pkcs11-provider'),
    ({'rhel': '9'}, 'openssl-pkcs11'),
    ({'fedora': '39'}, 'openssl-pkcs11'),
    ({'fedora': '43'}, 'pkcs11-provider'),
])
def test_spec_bind_pkcs11_package(macros, name, tmp_path):
    """EL10 has no openssl-pkcs11 (BIND uses the pkcs11 provider); the
    condition of the engine branch was also true on RHEL 10, where
    ``0%{?fedora}`` is 0 (IR-P7-1)."""
    import shutil
    import subprocess
    rpmspec = shutil.which('rpmspec')
    if rpmspec is None:
        pytest.skip('rpmspec is not available')
    lines = spec_lines()
    start = lines.index('# Howevever, Fedora 40+ and RHEL10+ use OpenSSL '
                        'provider')
    end = start + lines[start:].index('# The native CA (ipaserver.ca) '
                                      'replaces Dogtag PKI: no pki, Java or '
                                      'Tomcat')
    spec = tmp_path / 'pkcs11.spec'
    spec.write_text('\n'.join(lines[start:end] + [
        'Name: pkcs11-test', 'Version: 1', 'Release: 1',
        'Summary: test', 'License: GPL-3.0-or-later',
        'Requires: %{openssl_pkcs11_name}',
        '%description', 'test', '%files', '']))
    defines = []
    for macro in ('rhel', 'fedora'):
        if macro in macros:
            defines += ['--define', '%s %s' % (macro, macros[macro])]
        else:
            defines += ['--undefine', macro]
    result = subprocess.run(
        [rpmspec, '-q', '--requires'] + defines + [str(spec)],
        capture_output=True, text=True, check=True)
    assert result.stdout.split() == [name]


@pytest.mark.parametrize('line', [
    '%dir %attr(0750,root,ipaca) %{_sysconfdir}/ipa/ca',
    '%dir %attr(0750,ipaca,ipaca) %{_localstatedir}/lib/ipa/ca',
    '%dir %attr(0750,ipaca,ipaca) %{_localstatedir}/log/ipa-ca',
    '%ghost %dir %attr(0775,root,ipaca) '
    '%{_localstatedir}/lib/ipa/pki-ca/publish',
    '%attr(700,root,root) %dir %{_localstatedir}/lib/ipa/ng-migration',
    '%config(noreplace) %{_sysconfdir}/logrotate.d/ipa-ca',
    '%ghost %attr(0640,root,root) %config(noreplace) '
    '%{_sysconfdir}/httpd/conf.d/ipa-ca.conf',
    # migration-only: the RPM upgrade must not delete it before the
    # conversion backs it up
    '%ghost %attr(0640,root,root) %config(noreplace) '
    '%{_sysconfdir}/httpd/conf.d/ipa-pki-proxy.conf',
    '%{_usr}/share/ipa/ng/ipa-ca-httpd.conf.template',
    '%{_usr}/share/ipa/ng/ipa-ca.wsgi',
    '%{_libexecdir}/certmonger/ipa-ca-renew-agent-submit',
    '%{_libexecdir}/certmonger/dogtag-ipa-ca-renew-agent-submit',
    '%attr(755,root,root) %{_libexecdir}/ipa/certmonger/*',
    '%attr(644,root,root) %{_unitdir}/ipa-ca.service',
])
def test_spec_native_ca_files(line):
    assert line in spec_lines()


@pytest.mark.parametrize('fragment', [
    'ipa-pki-retrieve-key', 'ipa-pki-wait-running', 'ipa-custodia-pki-tomcat',
    'ipaca*.ini', 'pkiuser', 'remote_plugins/2_',
])
def test_spec_removed_files(fragment):
    for line in spec_lines():
        assert fragment not in line, line


def test_spec_files_are_in_the_ghost_install():
    """every %ghost file below conf.d is created in %install"""
    install = '\n'.join(spec_sections()['%install'])
    for line in spec_lines():
        match = re.match(r'^%ghost .*(%\{_sysconfdir\}/httpd/conf\.d/\S+)$',
                         line)
        if match:
            touched = '/bin/touch %{buildroot}' + match.group(1)
            assert touched in install, match.group(1)


def test_spec_ipa_ca_service_scriptlets():
    sections = spec_sections()
    assert '%systemd_post ipa-ca.service' in sections['%post server']
    assert '%systemd_preun ipa-ca.service' in sections['%preun server']
    assert '%systemd_postun ipa-ca.service' in sections['%postun server']
    post = sections['%post server']
    # the ipaca account exists before the run directory is created
    assert post.index('%sysusers_create %{_sysusersdir}/ipa.conf') < \
        post.index('%tmpfiles_create ipa-ca.conf')
    # the RPM upgrade runs ipa-server-upgrade (ipactl start): the Dogtag
    # conversion is automatic (D-INT-16)
    posttrans = '\n'.join(sections['%posttrans server'])
    assert '/bin/systemctl restart ipa.service' in posttrans


def test_spec_creates_ipaca_before_its_files():
    """%pre server-common creates the account with the sysusers line"""
    pre = [line for line in spec_sections()['%pre server-common']
           if line.startswith('%sysusers_create_inline')]
    assert len(pre) == 1
    inline = shlex.split(pre[0])[1:]
    sysusers = [shlex.split(line) for line in
                read('init', 'sysusersd', 'ipa.conf.in').splitlines()
                if line.startswith('u') and 'ipaca' in line]
    assert sysusers == [inline]
    assert 'Requires(pre): systemd-units >= %{systemd_version}' in \
        spec_sections()['%package server-common']
    files = '\n'.join(spec_sections()['%files server-common'])
    for path in ('%{_sysconfdir}/ipa/ca', '%{_localstatedir}/lib/ipa/ca',
                 '%{_localstatedir}/log/ipa-ca'):
        assert path in files


def _spec_files():
    return '\n'.join(line for line in spec_lines()
                     if not line.startswith('#'))


@pytest.mark.parametrize('makefile, variable, prefix', [
    (('install', 'certmonger', 'Makefile.am'), 'nodist_app_SCRIPTS',
     '%{_libexecdir}/certmonger/'),
    (('install', 'custodia', 'Makefile.am'), 'nodist_app_SCRIPTS',
     '%{_libexecdir}/ipa/custodia/'),
    (('install', 'tools', 'Makefile.am'), 'nodist_app_SCRIPTS',
     '%{_libexecdir}/ipa/'),
    (('install', 'share', 'ng', 'Makefile.am'), 'dist_ng_DATA',
     '%{_usr}/share/ipa/ng/'),
])
def test_spec_lists_the_installed_files(makefile, variable, prefix):
    files = _spec_files()
    for name in automake_list(read(*makefile), variable):
        assert prefix + name in files, name


def test_spec_lists_the_server_tools():
    files = _spec_files()
    sbin = automake_list(read('install', 'tools', 'Makefile.am'),
                         'nodist_sbin_SCRIPTS')
    assert 'ipa-ca' in sbin
    for name in sbin:
        assert '%{_sbindir}/' + name in files, name


# -- version -----------------------------------------------------------------

def version_m4():
    defines = dict(re.findall(r'^define\((\w+), *([^)]*)\)', read(
        'VERSION.m4'), re.MULTILINE))
    return {k: v.strip() for k, v in defines.items()}


def test_version_m4():
    defines = version_m4()
    assert (defines['IPA_VERSION_MAJOR'], defines['IPA_VERSION_MINOR'],
            defines['IPA_VERSION_RELEASE']) == ('5', '0', '2')
    assert defines['IPA_VERSION_PRE_RELEASE'] == ''
    # replication compatibility with FreeIPA 4.x
    assert defines['IPA_DATA_VERSION'] == '20100614120000'
    assert defines['IPA_API_VERSION_MAJOR'] == '2'
    assert defines['IPA_API_VERSION_MINOR'] == '260'
    num = '%d%02d%02d' % tuple(int(defines[k]) for k in (
        'IPA_VERSION_MAJOR', 'IPA_VERSION_MINOR', 'IPA_VERSION_RELEASE'))
    assert num == '50002'
    assert int(num) > 41304


def test_healthcheck_has_the_version_of_the_release():
    # the package repository refuses changed packages with the same version
    release = configured_versions()[0]
    spec = read('healthcheck', 'freeipa-healthcheck.spec')
    assert re.findall(r'^(?:Version:|%global ipa_version) *(\S+)$', spec,
                      re.MULTILINE) == [release, release]
    assert "version='%s'," % release in read('healthcheck', 'setup.py')


def configured_versions():
    """The release, snapshot and RPM spellings of the VERSION.m4 version"""
    d = version_m4()
    release = '.'.join(d[k] for k in ('IPA_VERSION_MAJOR',
                                      'IPA_VERSION_MINOR',
                                      'IPA_VERSION_RELEASE'))
    return (
        release,
        # IPA_VERSION_IS_GIT_SNAPSHOT=yes, and the bake-in of make dist
        release + '.dev202610231200+git51c85c227',
        release + '.dev202610231200+git',
        # vendor version of the RPM build
        release + '-0.el10',
    )


@pytest.mark.parametrize('version', configured_versions())
def test_version_is_newer_than_4x(version):
    """check_remote_version and ipactl compare with parse_ipa_version"""
    assert tasks.parse_ipa_version(version) > \
        tasks.parse_ipa_version(LAST_4X)
    assert tasks.parse_ipa_version(version) > \
        tasks.parse_ipa_version(LAST_4X + '-1.el10_2')
    assert tasks.parse_ipa_version(version) > \
        tasks.parse_ipa_version('4.99.0')


@pytest.mark.parametrize('version', configured_versions()[:3])
def test_version_is_pep440(version):
    assert Version(version) > Version(LAST_4X)
    assert Version(version).release[0] == 5


# -- configure, server.m4, C Makefiles (cleanup IR-2..IR-12) ----------------

def test_configure_ac():
    text = read('configure.ac')
    assert 'AM_PATH_PYTHON(3.12)' in text
    assert 'AC_SEARCH_LIBS([ldap_search], [ldap],' in text
    for gone in ('ldap_r', 'HAVE_KDB_FREEPRINCIPAL', 'BUILD_IPA_ISSUE_PAC',
                 'USE_SSS_NSS_TIMEOUT', 'krb5/krb5/pull/596'):
        assert gone not in text, gone
    assert 'init/logrotate/Makefile' in text.split()


def test_server_m4():
    text = read('server.m4')
    assert re.search(r'PKG_CHECK_MODULES\(\[DIRSRV\], \[dirsrv\s+>= 3\.1\]\)',
                     text)
    for gone in ('AC_CHECK_DECL([SLAPI_OP_NOTE_MFA_AUTH]',
                 'USE_OP_NOTE_MFA_AUTH',
                 'krb5_pac_full_sign_compat', 'LIBPDB_NAME', 'LIB_PDB_NAME',
                 'pdb_enum_upn_suffixes', 'smbldap_get_ldap',
                 'smbldap_set_bind_callback', 'HAVE_PAC_',
                 'HAVE_STRUCT_PAC_', 'have_kdb_issue_pac',
                 'USE_SSS_NSS_TIMEOUT'):
        assert gone not in text, gone
    # mandatory features fail configure
    for check in ('kdb_vftabl.issue_pac', 'sss_nss_getpwnam_timeout',
                  'make_pdb_method'):
        block = text[text.index(check):]
        block = block[:block.index(')\n')]
        assert 'AC_MSG_ERROR' in block, check


def test_configure_macros_are_not_used_by_c_code():
    macros = re.compile(r'\b(HAVE_KDB_FREEPRINCIPAL|HAVE_PAC_|'
                        r'HAVE_STRUCT_PAC_|USE_OP_NOTE_MFA_AUTH|'
                        r'USE_SSS_NSS_TIMEOUT|HAVE_PDB_ENUM_UPN_SUFFIXES|'
                        r'HAVE_SMBLDAP_|HAVE_KRB5_PAC_FULL_SIGN_COMPAT)')
    for pattern in ('daemons/**/*.[ch]', 'util/*.[ch]', 'client/*.[ch]'):
        for filename in glob.glob(os.path.join(TREE, pattern),
                                  recursive=True):
            with open(filename, errors='replace') as f:
                assert not macros.search(f.read()), filename


def test_ipa_kdb_uses_dal9_only():
    assert not os.path.exists(os.path.join(
        TREE, 'daemons', 'ipa-kdb', 'ipa_kdb_mspac_v6.c'))
    text = read('daemons', 'ipa-kdb', 'Makefile.am')
    assert 'ipa_kdb_mspac_v6.c' not in text
    assert 'BUILD_IPA_ISSUE_PAC' not in text
    for target in ('ipadb_la_SOURCES', 'ipa_kdb_tests_SOURCES',
                   'ipa_kdb_winhbac_tests_SOURCES'):
        assert 'ipa_kdb_mspac_v9.c' in automake_list(text, target), target


def test_extdom_uses_the_sss_idmap_backend():
    text = read('daemons', 'ipa-slapi-plugins', 'ipa-extdom-extop',
                'Makefile.am')
    assert 'USE_SSS_NSS_TIMEOUT' not in text
    assert 'libipa_extdom_extop_la_SOURCES += back_extdom_sss_idmap.c' in \
        text
    assert 'back_extdom_nss_sss.c' in automake_list(
        text, 'extdom_cmocka_tests_SOURCES')


def test_ipa_sam_links_samba_passdb():
    text = read('daemons', 'ipa-sam', 'Makefile.am')
    assert '-lsamba-passdb' in text
    assert 'LIBPDB_NAME' not in text


def test_po_hack_has_no_remote_plugins_filter():
    assert 'remote_plugins' not in read('po', 'Makefile.hack.in')


def test_webui_dist_hook_keeps_a_prebuilt_ui():
    text = read('install', 'freeipa-webui', 'Makefile.am')
    hook = text[text.index('dist-hook:'):text.index('clean-local:')]
    npm = [line.strip() for line in hook.splitlines() if 'npm' in line
           and not line.strip().startswith('##')]
    assert npm and all(line.startswith('test -d "dist" ||') for line in npm)


# -- init --------------------------------------------------------------------

def unit_lines():
    return read('init', 'systemd', 'ipa-ca.service.in').splitlines()


def test_ipa_ca_unit_selinux_and_ordering():
    lines = unit_lines()
    assert 'SELinuxContext=-system_u:system_r:ipa_ca_t:s0' in lines
    after = [line for line in lines if line.startswith('After=')]
    assert after and {'dirsrv.target', 'httpd.service'} <= set(
        after[0][len('After='):].split())
    assert 'NoNewPrivileges=yes' in lines


def test_ipa_ca_selinux_domain_exists():
    """the domain named by SELinuxContext= is declared by the policy"""
    te = read('selinux', 'ipa.te')
    assert re.search(r'^type ipa_ca_t\b', te, re.MULTILINE)
    # NoNewPrivileges=yes: the transition needs nnp_transition
    assert 'init_nnp_daemon_domain(ipa_ca_t)' in te
    assert 'corecmd_bin_entry_type(ipa_ca_t)' in te


def test_logrotate():
    text = read('init', 'logrotate', 'ipa-ca')
    directives = [line.strip() for line in text.splitlines()
                  if line.strip() and not line.lstrip().startswith('#')]
    assert directives[0] == '/var/log/ipa-ca/*.log {'
    assert directives[-1] == '}'
    assert 'create 0640 ipaca ipaca' in directives
    # copytruncate breaks the signed audit chain; the writers detect the
    # rotation themselves
    for forbidden in ('copytruncate', 'postrotate', 'prerotate'):
        assert not any(d.startswith(forbidden) for d in directives)
    assert automake_list(read('init', 'logrotate', 'Makefile.am'),
                         'dist_logrotate_DATA') == ['ipa-ca']
    assert 'logrotatedir = $(sysconfdir)/logrotate.d' in read(
        'init', 'logrotate', 'Makefile.am')
    assert 'logrotate' in read('init', 'Makefile.am').split()


def test_install_creates_the_ca_directories():
    text = read('install', 'Makefile.am')
    for path in ('$(IPA_SYSCONF_DIR)/ca', '$(localstatedir)/lib/ipa/ca',
                 '$(localstatedir)/log/ipa-ca',
                 '$(localstatedir)/lib/ipa/ng-migration'):
        assert '$(DESTDIR)' + path in text, path


# -- setup.py ----------------------------------------------------------------

def setup_kwargs(*parts):
    tree = ast.parse(read(*parts))
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and getattr(node.func, 'id', None)
                == 'ipasetup'):
            return {kw.arg: ast.literal_eval(kw.value)
                    for kw in node.keywords if kw.arg != 'doc'}
    raise AssertionError('no ipasetup() call')


def tree_packages(top):
    result = set()
    for dirpath, dirnames, filenames in os.walk(os.path.join(TREE, top)):
        # setuptools build products are not source packages.
        dirnames[:] = [name for name in dirnames
                       if name not in {'build', 'dist', '__pycache__'}]
        if '__init__.py' in filenames:
            result.add(os.path.relpath(dirpath, TREE).replace(os.sep, '.'))
    return result


def test_ipaserver_packages():
    kwargs = setup_kwargs('ipaserver', 'setup.py')
    packages = set(kwargs['packages'])
    assert tree_packages('ipaserver') <= packages, \
        tree_packages('ipaserver') - packages
    for name in ('ipaserver.ca', 'ipaserver.ca.storage', 'ipaserver.ca.token',
                 'ipaserver.ca.x509', 'ipaserver.ca.profile',
                 'ipaserver.ca.asn1', 'ipaserver.ca.acme',
                 'ipaserver.ca.web'):
        assert name in packages
    consumers = kwargs['entry_points']['ipaserver.custodia.consumers']
    assert consumers == ['Secrets = ipaserver.custodia.secrets:Secrets']
    for requirement in ('cryptography', 'jwcrypto', 'pyasn1',
                        'pyasn1-modules', 'requests', 'dnspython'):
        assert requirement in kwargs['install_requires']
    assert not any('pki' in r for r in kwargs['install_requires'])


def test_ipatests_packages_and_data():
    kwargs = setup_kwargs('ipatests', 'setup.py')
    packages = set(kwargs['packages'])
    assert tree_packages('ipatests') <= packages, \
        tree_packages('ipatests') - packages
    patterns = kwargs['package_data']['ipatests.test_ipaserver.test_ca']
    base = os.path.join(TREE, 'ipatests', 'test_ipaserver', 'test_ca')
    shipped = set()
    for pattern in patterns:
        shipped.update(path for path in glob.glob(os.path.join(base, pattern))
                       if os.path.isfile(path))
    data = set()
    for dirpath, _dirnames, filenames in os.walk(os.path.join(base, 'data')):
        data.update(os.path.join(dirpath, name) for name in filenames)
    assert data, 'no test_ca data'
    assert data <= shipped, sorted(data - shipped)[:5]


# -- SELinux -----------------------------------------------------------------

def test_selinux_has_no_dogtag_rules():
    te = read('selinux', 'ipa.te')
    for gone in ('pki_manage_', 'pki_read_', 'pki_rw_', 'tomcat_t',
                 'java_exec', 'ipa_custodia_pki_tomcat', 'ipa_pki_retrieve',
                 'pki_tomcat_etc_rw_t'):
        assert gone not in te, gone
    assert 'ipa_pki_retrieve_key' not in read('selinux', 'ipa.if')
    fc = read('selinux', 'ipa.fc')
    assert 'pki-tomcat' not in fc
    assert 'ipa-pki-retrieve-key' not in fc


@pytest.mark.parametrize('spec, context', [
    ('/etc/ipa/ca(/.*)?', 'ipa_ca_etc_t'),
    ('/var/lib/ipa/ca(/.*)?', 'ipa_ca_var_lib_t'),
    ('/var/log/ipa-ca(/.*)?', 'ipa_ca_log_t'),
    ('/run/ipa-ca(/.*)?', 'ipa_ca_var_run_t'),
    ('/usr/libexec/ipa/custodia/ipa-custodia-ipa-ca',
     'ipa_custodia_ipa_ca_exec_t'),
    ('/usr/libexec/ipa/custodia/ipa-custodia-ipa-ca-wrapped',
     'ipa_custodia_ipa_ca_exec_t'),
])
def test_selinux_file_contexts(spec, context):
    entries = {}
    for line in read('selinux', 'ipa.fc').splitlines():
        if line.strip() and not line.startswith('#'):
            fields = line.split()
            entries[fields[0]] = fields[-1]
    assert entries[spec] == \
        'gen_context(system_u:object_r:%s,s0)' % context
    assert re.search(r'^type %s;' % context, read('selinux', 'ipa.te'),
                     re.MULTILINE)


def test_selinux_publish_dir_keeps_the_system_label():
    fc = read('selinux', 'ipa.fc')
    assert not re.search(r'^/var/lib/ipa/pki-ca', fc, re.MULTILINE)
    assert 'pki_tomcat_cert_t' in read('selinux', 'ipa.if')


@pytest.mark.parametrize('domain', ('ipa_ca_t', 'httpd_t', 'certmonger_t',
                                    'ipa_custodia_t'))
def test_selinux_token_access(domain):
    te = read('selinux', 'ipa.te')
    assert 'ipa_ca_manage_lib(%s)' % domain in te
    assert 'ipa_ca_read_config(%s)' % domain in te


@pytest.mark.parametrize('module', (('nfast', 'ipa-nfast.te'),
                                    ('luna', 'ipa-luna.te')))
def test_selinux_hsm_modules_cover_the_ca(module):
    te = read('selinux', *module)
    for domain in ('certmonger_t', 'ipa_ca_t', 'httpd_t', 'ipa_custodia_t'):
        assert re.search(r'^\s*allow %s ' % domain, te, re.MULTILINE), domain


# -- .gitignore --------------------------------------------------------------

def test_gitignore_generated_files():
    lines = read('.gitignore').splitlines()
    for name in ('install/certmonger/ipa-ca-renew-agent-submit',
                 'install/restart_scripts/stop_ipaca',
                 'install/tools/ipa-*', '!install/tools/ipa-*.in'):
        assert name in lines, name
    for stale in ('install/certmonger/dogtag-ipa-ca-renew-agent-submit',
                  'install/restart_scripts/stop_pkicad',
                  'install/custodia/ipa-custodia-pki-tomcat',
                  'install/tools/ipa-pki-retrieve-key',
                  'install/tools/ipa-pki-wait-running'):
        assert stale not in lines, stale
