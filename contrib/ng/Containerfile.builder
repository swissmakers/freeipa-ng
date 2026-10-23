FROM quay.io/rockylinux/rockylinux:10
RUN dnf -y install dnf-plugins-core rpm-build && dnf config-manager --set-enabled crb devel \
 && dnf -y install epel-release && dnf config-manager --set-enabled crb devel \
 && true
COPY freeipa.spec /tmp/freeipa.spec
# defining with_lint (even to 0) turns the lint bcond on: its BuildRequires
# are the Python modules of the framework that the unit tests import
RUN dnf -y builddep /tmp/freeipa.spec --define "with_lint 1" --define "with_doc 0" \
 && dnf -y install git make nodejs npm rpmdevtools python3-pip python3-pytest openssl \
      389-ds-base krb5-server krb5-pkinit-openssl httpd mod_ssl mod_auth_gssapi mod_session python3-mod_wsgi \
      certmonger sssd sssd-dbus bind bind-dyndb-ldap opendnssec softhsm gssproxy oddjob oddjob-mkhomedir chrony python3-jwcrypto \
 && dnf clean all
RUN pip3 install --no-cache-dir rjsmin polib && /usr/libexec/platform-python -c "import rjsmin, polib"
RUN pip3 install --no-cache-dir pytest-multihost pytest-sourceorder pytest-timeout pexpect && dnf -y install nss-tools softhsm openssl python3-pyasn1-modules python3-jwcrypto python3-requests python3-dns && dnf clean all
# makeapi (make apilint / make api) sets the en_US.UTF-8 locale
RUN dnf -y install glibc-langpack-en && dnf clean all
# test dependencies of the wave-4 packages: paramiko (ipatests/test_integration
# test_otp, test_krbtpolicy collect), static checks of ipatests and the
# acceptance scripts (pyflakes, pycodestyle, shellcheck), faketime for clock
# dependent unit tests where a package uses it
RUN dnf -y --setopt=strict=0 install ShellCheck libfaketime && dnf clean all \
 && pip3 install --no-cache-dir paramiko pyflakes pycodestyle \
 && python3 -c "import paramiko, pyflakes, pycodestyle"
# everyday shell tools test scripts and agents expect
RUN dnf -y install which procps-ng vim-common jq bc file less && dnf clean all
