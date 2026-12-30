# Health check tool of freeipa-ng (doc/ng/integration-plan.md 4.8).
#
# The package names are those of the distributions (ipa-healthcheck,
# ipa-healthcheck-core); version 5.0.1 belongs to freeipa-ng 5.0.1 and is
# newer than every freeipa-healthcheck 0.x, so an RPM upgrade of a FreeIPA
# 4.x server replaces the Dogtag based checks. idm-pki-server requires
# ipa-healthcheck-core, which this package provides.
#
# Build from the freeipa-ng tree:
#
#   version=5.0.1
#   tar -czf ~/rpmbuild/SOURCES/ipa-healthcheck-$version.tar.gz \
#       --transform "s,^healthcheck,ipa-healthcheck-$version," healthcheck
#   rpmbuild -ba healthcheck/freeipa-healthcheck.spec
#
# The unit tests need the freeipa-ng server packages and run with
# "--with tests" (or contrib/ng/run-tests.sh -c healthcheck/setup.cfg
# healthcheck/tests in the source tree).

%bcond_with tests

%global ipa_version 5.0.1

Name:           ipa-healthcheck
Version:        5.0.1
Release:        1%{?dist}
Summary:        Health check tool for freeipa-ng
BuildArch:      noarch
License:        GPL-3.0-or-later
URL:            https://www.freeipa.org/
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  python3-devel
BuildRequires:  python3-setuptools
BuildRequires:  systemd-rpm-macros
%if %{with tests}
BuildRequires:  python3-pytest
BuildRequires:  python3-ipaserver >= %{ipa_version}
BuildRequires:  python3-lib389
%endif

Requires:       %{name}-core = %{version}-%{release}
Requires:       ipa-server >= %{ipa_version}
Requires:       python3-ipalib >= %{ipa_version}
Requires:       python3-ipaserver >= %{ipa_version}
Requires:       python3-lib389 >= 1.4.2.14
Requires:       python3-cryptography
Requires:       logrotate
%{?systemd_requires}

Provides:       freeipa-healthcheck = %{version}-%{release}
Obsoletes:      freeipa-healthcheck < %{version}-%{release}

%description
The ipa-healthcheck tool checks a freeipa-ng server: certificates and
their tracking, the native certificate authority (service, key token,
CRL generation, time zone of the stored dates, OCSP, ACME, KRA),
replication, topology, services, DNS, AD trust, Windows integration, file
permissions and file system space.

%package -n %{name}-core
Summary:        Core plugin system for ipa-healthcheck
Provides:       freeipa-healthcheck-core = %{version}-%{release}
Obsoletes:      freeipa-healthcheck-core < %{version}-%{release}

%description -n %{name}-core
Core components of ipa-healthcheck: the plugin framework, the runner and
the output formats (JSON, human, Prometheus).

%prep
%autosetup -p1

%build
%py3_build

%install
%py3_install

mkdir -p %{buildroot}%{_sysconfdir}/ipahealthcheck
printf '[default]\n' > %{buildroot}%{_sysconfdir}/ipahealthcheck/ipahealthcheck.conf

mkdir -p %{buildroot}%{_unitdir}
install -p -m 0644 systemd/ipa-healthcheck.service %{buildroot}%{_unitdir}/
install -p -m 0644 systemd/ipa-healthcheck.timer %{buildroot}%{_unitdir}/

mkdir -p %{buildroot}%{_libexecdir}/ipa
install -p -m 0755 systemd/ipa-healthcheck.sh %{buildroot}%{_libexecdir}/ipa/

mkdir -p %{buildroot}%{_sysconfdir}/logrotate.d
install -p -m 0644 logrotate/ipahealthcheck %{buildroot}%{_sysconfdir}/logrotate.d/

mkdir -p %{buildroot}%{_localstatedir}/log/ipa/healthcheck

mkdir -p %{buildroot}%{_mandir}/man8 %{buildroot}%{_mandir}/man5
install -p -m 0644 man/man8/ipa-healthcheck.8 %{buildroot}%{_mandir}/man8/
install -p -m 0644 man/man5/ipahealthcheck.conf.5 %{buildroot}%{_mandir}/man5/

%check
%if %{with tests}
%{__python3} -m pytest -c setup.cfg tests -q
%endif

%post
%systemd_post ipa-healthcheck.timer

%preun
%systemd_preun ipa-healthcheck.timer

%postun
%systemd_postun_with_restart ipa-healthcheck.timer

%files
%license COPYING
%doc README.md
%{_bindir}/ipa-healthcheck
%{_bindir}/ipa-clustercheck
%dir %{_sysconfdir}/ipahealthcheck
%config(noreplace) %{_sysconfdir}/ipahealthcheck/ipahealthcheck.conf
%config(noreplace) %{_sysconfdir}/logrotate.d/ipahealthcheck
%{python3_sitelib}/ipahealthcheck-%{version}-py%{python3_version}.egg-info/
%{python3_sitelib}/ipahealthcheck/ca/
%{python3_sitelib}/ipahealthcheck/dogtag/
%{python3_sitelib}/ipahealthcheck/ds/
%{python3_sitelib}/ipahealthcheck/ipa/
%{python3_sitelib}/ipahealthcheck/meta/
%{python3_sitelib}/ipahealthcheck/system/
%{python3_sitelib}/ipaclustercheck/
%{_unitdir}/ipa-healthcheck.service
%{_unitdir}/ipa-healthcheck.timer
%dir %{_libexecdir}/ipa
%{_libexecdir}/ipa/ipa-healthcheck.sh
%dir %{_localstatedir}/log/ipa
%dir %{_localstatedir}/log/ipa/healthcheck
%{_mandir}/man8/ipa-healthcheck.8*
%{_mandir}/man5/ipahealthcheck.conf.5*

%files -n %{name}-core
%license COPYING
%doc README.md
%dir %{python3_sitelib}/ipahealthcheck
%{python3_sitelib}/ipahealthcheck/core/

%changelog
* Wed Dec 30 2026 FreeIPA Contributors - 5.0.1-1
- freeipa-ng 5.0.1

* Fri Oct 23 2026 FreeIPA Contributors - 5.0.0-1
- freeipa-ng 5.0.0: checks of the native CA (source ipahealthcheck.ca),
  Windows integration checks, Dogtag checks adapted to the native CA,
  DogtagCertsConfigCheck removed
