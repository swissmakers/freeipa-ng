#!/bin/bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# Installs the freeipa-ng RPMs of a dnf repository in a fresh Enterprise Linux 10
# container, sets up a realm with DNS and works with it:
#
#   sudo contrib/ng/test-rpms.sh DIR      (DIR from container/build-ng.sh --rpm-repo)
#
# Only podman runs on the host. This does not replace a test on a host with
# SELinux in enforcing mode, see doc/ng/STATUS.md.

set -euo pipefail

repo=$(cd "${1:?dnf repository with the RPMs}" && pwd)
image=quay.io/rockylinux/rockylinux:10-ubi-init
name=freeipa-ng-rpm-test
trap 'podman rm -f "$name" > /dev/null 2>&1 || :' EXIT
podman rm -f "$name" > /dev/null 2>&1 || :
podman run -d --name "$name" --hostname ipa.ng.test --privileged --systemd=always \
	--tmpfs /tmp --dns 127.0.0.1 --dns 1.1.1.1 -v "$repo:/rpms:ro" "$image" /usr/sbin/init > /dev/null
for _ in $(seq 60) ; do
	case "$(podman exec "$name" systemctl is-system-running 2> /dev/null || :)" in running|degraded) break ;; esac
	sleep 1
done

podman exec -i "$name" bash -euo pipefail << 'TEST' || { podman exec "$name" tail -n 60 /var/log/ipaserver-install.log >&2 ; exit 1 ; }
systemctl stop dnf-makecache.timer dnf-makecache.service
printf '[freeipa-ng]\nname=freeipa-ng\nbaseurl=file:///rpms\ngpgcheck=0\nmodule_hotfixes=1\n' > /etc/yum.repos.d/freeipa-ng.repo
dnf -y -q install epel-release
dnf -y -q install ipa-server ipa-server-dns
echo "PASS installed $(rpm -q ipa-server)"
password=$(tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 20 || :)
address=$(hostname -I | cut -d' ' -f1)
echo "$address ipa.ng.test ipa" >> /etc/hosts
ipa-server-install --unattended --realm NG.TEST --domain ng.test --hostname ipa.ng.test --ip-address "$address" \
	--ds-password "$password" --admin-password "$password" --setup-dns --no-forwarders --no-reverse --no-ntp > /dev/null
echo "PASS realm installed"
echo "$password" | kinit admin > /dev/null
ipa user-add rpmtest --first Rpm --last Test > /dev/null
ipa user-show rpmtest > /dev/null
ipa cert-find --sizelimit 1 > /dev/null
ipactl status
echo "PASS user, certificate search and services"
TEST
