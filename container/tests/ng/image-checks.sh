#!/bin/bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# Checks of a built freeipa-ng server image that need no running server:
# metadata (labels, HEALTHCHECK, entrypoint, ports) and the file system
# (build guard, static ids, volume templates, timers, drop-ins, logrotate,
# the Dogtag migration links). The image runs with bash as entrypoint, so
# neither the entrypoint nor systemd start. Only podman runs on the host.
#
#   container/tests/ng/image-checks.sh [IMAGE]   (default the wave4 image)

# shellcheck disable=SC2016 # the single-quoted scripts run in the image

set -uo pipefail

image=${1:-localhost/freeipa-ng-server:wave4}
status=0

check() {  # DESC CMD...
	local desc=$1
	shift
	if "$@" ; then
		echo "  ok   $desc"
	else
		echo "  FAIL $desc"
		status=1
	fi
}

inspect() {
	podman image inspect --format "$1" "$image"
}

in_image() {
	podman run --rm --security-opt label=disable --entrypoint /bin/bash "$image" -c "$1"
}

echo "== metadata of $image"
version=$(inspect '{{index .Config.Labels "org.opencontainers.image.version"}}')
check "version label $version is PEP 440 and greater than 4.13.4" \
	in_image "python3 -I -c 'import sys; from packaging.version import Version; sys.exit(0 if Version(sys.argv[1]) > Version(\"4.13.4\") else 1)' '$version'"
check "the version label is the ipa-server version" \
	test "$(in_image "rpm -q --qf '%{VERSION}' ipa-server")" = "$version"
check "volume-version label 3.0" test "$(inspect '{{index .Config.Labels "io.freeipa-ng.volume-version"}}')" = 3.0
check "HEALTHCHECK runs the ready probe" \
	grep -qF '"/usr/libexec/ipa-ng/container/healthcheck","ready"' <<< "$(inspect '{{json .Config.Healthcheck}}')"
check "entrypoint /usr/local/sbin/init" test "$(inspect '{{json .Config.Entrypoint}}')" = '["/usr/local/sbin/init"]'
check "stop signal RTMIN+3" grep -q 'RTMIN+3' <<< "$(inspect '{{.Config.StopSignal}}')"
ports=$(inspect '{{json .Config.ExposedPorts}}')
check "no NTP or Dogtag port exposed" bash -c "! grep -qE '\"(123/udp|8005|8009|8080|8443)' <<< '$ports'"
check "volumes /data /run /tmp" test "$(inspect '{{json .Config.Volumes}}' | tr -cd 'a-z/,')" = '/data,/run,/tmp'

echo "== file system"
check "build guard: no Java, Tomcat or Dogtag PKI" in_image /usr/libexec/ipa-ng/container/build-guard
check "static ids, ipaca 290:290, no pkiuser" in_image '
	for id in kdcproxy:288 ipaapi:289 sssd:285 ods:225 unbound:325 ipaca:290 dirsrv:389 named:25 ; do
		[ "$(getent passwd ${id%%:*} | cut -d: -f3)" = "${id#*:}" ] || exit 1
	done
	[ "$(getent group ipaca | cut -d: -f3)" = 290 ] && ! getent passwd pkiuser > /dev/null'
check "volume version 3.0 and a build-id" in_image '[ "$(cat /etc/volume-version)" = 3.0 ] && [ -s /data-template/build-id ]'
check "the template machine-id is empty" in_image '[ -f /data-template/etc/machine-id ] && ! [ -s /data-template/etc/machine-id ]'
check "the default target is container-ipa.target" in_image '[ "$(readlink /data-template/etc/systemd/system/default.target)" = /usr/lib/systemd/system/container-ipa.target ]'
check "container-ipa.target wants timers.target" in_image 'grep -qx "Wants=timers.target" /usr/lib/systemd/system/container-ipa.target'
check "logrotate and ipa-ccache-sweep timers enabled" in_image '
	[ -L /data-template/etc/systemd/system/timers.target.wants/logrotate.timer ] &&
	[ -L /data-template/etc/systemd/system/timers.target.wants/ipa-ccache-sweep.timer ]'
check "ipa-healthcheck timer enabled" in_image '[ -L /data-template/etc/systemd/system/container-ipa.target.wants/ipa-healthcheck.timer ] || [ -L /data-template/etc/systemd/system/timers.target.wants/ipa-healthcheck.timer ]'
check "dnf-makecache, fstrim and systemd-tmpfiles-clean timers masked" in_image '
	for t in dnf-makecache fstrim systemd-tmpfiles-clean ; do
		[ "$(readlink /data-template/etc/systemd/system/$t.timer)" = /dev/null ] || exit 1
	done'
check "ipa-server-configure-first enabled for the first start" in_image '[ -L /data-template/etc/systemd/system/container-ipa.target.wants/ipa-server-configure-first.service ]'
check "ipa-ca.service container drop-in" in_image 'grep -q "^ReadWritePaths=-/data/var/lib/ipa/ca" /usr/lib/systemd/system/ipa-ca.service.d/container.conf'
check "ipa-healthcheck.service container drop-in" in_image 'grep -q "^SuccessExitStatus=1" /usr/lib/systemd/system/ipa-healthcheck.service.d/container.conf'
check "/var/log/ipa-ca and /var/lib/logrotate live on /data" in_image '
	[ "$(readlink /var/log/ipa-ca)" = /data/var/log/ipa-ca ] && [ "$(readlink /var/lib/logrotate)" = /data/var/lib/logrotate ] &&
	[ -d /data-template/var/log/ipa-ca ] && [ "$(stat -c %U:%G /data-template/var/log/ipa-ca)" = ipaca:ipaca ]'
check "Dogtag paths link into /data without a template" in_image '
	while read -r p ; do
		p=${p%/}
		[ "$(readlink "$p")" = "/data$p" ] || exit 1
		! [ -e "/data-template$p" ] || exit 1
	done < /etc/volume-migrate-dogtag-list'
check "logrotate rotates no symbolic link" in_image '/usr/local/bin/fix-logrotate-paths /etc/volume-data-list /data > /dev/null && grep -q "^/data/var/log/krb5kdc.log" /etc/logrotate.d/krb5kdc'
check "no log files on the read-only root, logrotate would fail on them" in_image '[ -z "$(find /var/log -type f)" ]'
check "the distribution repositories exclude IPA and Dogtag" in_image 'grep -q "^excludepkgs=ipa-\*,python3-ipa\*,ipa-healthcheck\*,idm-pki-\*" /etc/yum.repos.d/rocky.repo'
check "freeipa-ng packages installed" in_image 'rpm -q ipa-server ipa-server-dns ipa-server-trust-ad ipa-server-encrypted-dns ipa-client-epn ipa-healthcheck > /dev/null'
check "the native CA imports" in_image 'python3 -I -c "import ipaserver.ca.worker, ipaserver.ca.web" && [ -f /usr/share/ipa/ng/ipa-ca.wsgi ] && [ -x /usr/sbin/ipa-ca ]'
check "the modern web UI is installed at the default path" in_image '[ -f /usr/share/ipa/ui/index.html ] && [ -d /usr/share/ipa/ui/assets ]'
check "the legacy web UI is available separately" in_image '[ -f /usr/share/ipa/legacy-ui/index.html ] && [ -d /usr/share/ipa/legacy-ui/js ]'
check "the modern and legacy branding files are present" in_image '
	for dir in /usr/share/ipa/ui/assets/images /usr/share/ipa/legacy-ui/images; do
		for name in header-logo.png product-name.png login-screen-background.jpg; do
			test -s "$dir/$name" || exit 1
		done
	done
	test -s /usr/share/ipa/ui/assets/images/avatarImg.svg &&
	test -s /usr/share/ipa/legacy-ui/images/login-screen-logo.png'
check "entrypoint scripts" in_image '
	[ -x /usr/local/sbin/init ] && [ -x /usr/sbin/ipa-server-configure-first ] &&
	[ -x /usr/sbin/ipa-volume-upgrade-2.0-3.0 ] && [ -x /usr/libexec/ipa-ng/container/healthcheck ] &&
	[ -f /usr/libexec/ipa-ng/container/lib.sh ] && [ ! -e /usr/sbin/ipa-volume-upgrade-3.0-2.0 ]'
check "rhel_container platform" in_image '[ "$IPAPLATFORM_OVERRIDE" = rhel_container ] && grep -q rhel_container /usr/lib/systemd/system.conf.d/ipaplatform-override.conf'

exit $status
