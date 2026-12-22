#!/bin/bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# P10 acceptance: the freeipa-ng server image (doc/ng/integration-plan.md
# 4.10, container/README-ng.md).
#
#   contrib/ng/acceptance/p10-container.sh [a] [b] [c]   (default: a b c)
#
#   a  ngc1 (10.89.150.47): first master from the image with --read-only
#      and PASSWORD: ready probe and image HEALTHCHECK, the three timers,
#      nothing written outside the volumes, PASSWORD neither in
#      /proc/1/environ nor in a file on /data, the option files removed,
#      the CA reachable over the FQDN, a restart with PASSWORD still set
#   b  ngc2 (10.89.150.48): CA replica of ngc1 (read-write root file
#      system, so that "podman diff" means something)
#   c  convc1 (10.89.150.49): a 4.13.4 first master (almalinux-10 image),
#      then the freeipa-ng image on its volume (--read-only): automatic
#      conversion, volume version 3.0, certificates kept, and the 4.13.4
#      image refuses the converted volume (exit code 2)
#
# Environment: NG_OLD_IMAGE (default quay.io/freeipa/freeipa-server:almalinux-10).
# Uses contrib/ng/acceptance/lib.sh (ng_lock, ng_require_memory, ng_exec,
# ng_kinit, ng_assert, ng_rm, ng_image); the containers are started here
# because the scenarios need their own podman options (--read-only,
# PASSWORD, exit codes). Runs only podman on the host, holds the global
# test lock, never touches dogtag1 or webui1, starts at most two server
# containers and removes its containers and volumes on exit.

# shellcheck disable=SC2016 # the single-quoted scripts run in the containers
# shellcheck disable=SC2317 # the assertion helpers run through check/ng_assert

set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "${NG_ACCEPTANCE_LIB:-$here/lib.sh}" || {
	echo "FAIL setup: cannot load ${NG_ACCEPTANCE_LIB:-$here/lib.sh}"
	exit 1
}

OLD_IMAGE=${NG_OLD_IMAGE:-quay.io/freeipa/freeipa-server:almalinux-10}
NETWORK=ipang-test
DOMAIN=ipa.test
REALM=IPA.TEST
ADMIN_PASSWORD='AdminSecret123!'
DM_PASSWORD='DMSecret123!'
NGC1=ngc1
NGC1_IP=10.89.150.47
NGC2=ngc2
NGC2_IP=10.89.150.48
CONV=convc1
CONV_IP=10.89.150.49
INSTALL_TIMEOUT=${NG_INSTALL_TIMEOUT:-3600}
# static uids and gids of the image (container/README-ng.md); 17 is the
# Dogtag pkiuser of files on converted volumes
ALLOWED_UIDS='0|65534|389|289|288|290|17|285|25|225|59|325'
ALLOWED_GIDS='0|65534|389|289|288|290|17|285|25|22|88|190|225|207|59|325'

IMAGE=$(ng_image)
FAILED=0
started=()

scenarios=("$@")
[ ${#scenarios[@]} -eq 0 ] && scenarios=(a b c)

cleanup() {
	local status=$? name
	for name in "${started[@]}" ; do
		ng_rm "$name" > /dev/null 2>&1
	done
	exit "$status"
}
trap cleanup EXIT

scenario_failed=0
scenario_reason=
check() {
	# check DESC CMD...: one assertion of the current scenario
	if ! ng_assert "$@" ; then
		scenario_failed=1
	fi
}

begin_scenario() {
	scenario_failed=0
	scenario_reason=
}

end_scenario() {
	if [ "$scenario_failed" = 0 ] ; then
		echo "PASS $1"
	else
		echo "FAIL $1: ${scenario_reason:-an assertion failed (see above)}"
		FAILED=1
	fi
}

abort_scenario() {
	scenario_failed=1
	scenario_reason=$2
	end_scenario "$1"
}

in_ct() {
	# in_ct NAME SCRIPT: run a bash script inside NAME
	local name=$1
	shift
	ng_exec "$name" bash -c "$*"
}

# p10_run NAME IP IMAGE [PODMAN-OPTION...] -- [ARG...]: start a server
# container on the test network with the volume NAME-data
p10_run() {
	local name=$1 ip=$2 image=$3
	local -a opts=()
	shift 3
	while [ $# -gt 0 ] && [ "$1" != -- ] ; do
		opts+=("$1")
		shift
	done
	[ $# -gt 0 ] && shift
	ng_require_memory 2500 || return 1
	podman volume exists "$name-data" || podman volume create "$name-data" > /dev/null || return 1
	case " ${started[*]} " in
		*" $name "*) ;;
		*) started+=("$name") ;;
	esac
	podman run -d --name "$name" --hostname "$name.$DOMAIN" \
		--network "$NETWORK" --ip "$ip" --add-host "$name.$DOMAIN:$ip" \
		--stop-timeout 300 -v "$name-data:/data:Z" "${opts[@]}" \
		"$image" "$@" > /dev/null
}

# p10_wait NAME [SECONDS]: 0 when systemd in NAME reports running, 1 when
# it is degraded or the time is up, 2 when the container exited
# (P10_EXIT has its exit code)
p10_wait() {
	local name=$1 deadline=$((SECONDS + ${2:-$INSTALL_TIMEOUT})) status state
	P10_EXIT=
	while [ "$SECONDS" -lt "$deadline" ] ; do
		status=$(podman inspect -f '{{.State.Status}}' "$name" 2> /dev/null)
		case "$status" in
			exited|stopped)
				P10_EXIT=$(podman inspect -f '{{.State.ExitCode}}' "$name")
				echo "$name exited with $P10_EXIT" >&2
				podman logs --tail 40 "$name" >&2
				return 2
				;;
		esac
		state=$(podman exec "$name" systemctl is-system-running 2> /dev/null)
		case "$state" in
			running)
				return 0
				;;
			degraded)
				echo "$name is degraded:" >&2
				podman exec "$name" systemctl list-units --state=failed --no-legend >&2
				return 1
				;;
		esac
		sleep 10
	done
	echo "$name: no running system after the timeout" >&2
	return 1
}

stop_server() {
	podman stop -t 300 "$1" > /dev/null 2>&1
	podman rm -v "$1" > /dev/null 2>&1
}

# -- shared assertions ----------------------------------------------------------

no_password_in_environ() {
	in_ct "$1" "! tr '\\0' '\\n' < /proc/1/environ | grep -qE '^(PASSWORD|PASSWORD_FILE|IPA_SERVER_INSTALL_OPTS)='"
}

password_nowhere_on_data() {
	in_ct "$1" "! grep -rlaF -e '$ADMIN_PASSWORD' -e '$DM_PASSWORD' /data"
}

no_dogtag() {
	in_ct "$1" '! ss -ltnH | awk "{print \$4}" | grep -qE ":(8005|8009|8080|8443)\$" && ! pgrep -x java > /dev/null && /usr/libexec/ipa-ng/container/build-guard > /dev/null'
}

uids_gids_static() {
	in_ct "$1" "! find /data -xdev \\( -uid +0 -o -gid +0 \\) -printf '%U %G %p\\n' 2> /dev/null | grep -vE '^($ALLOWED_UIDS) ($ALLOWED_GIDS) '"
}

ca_healthy() {
	in_ct "$1" 'ipa-ca status --json > /dev/null && curl -sf "http://$(hostname -f)/ca/admin/ca/getStatus" | grep -q running'
}

rootfs_unchanged() {
	local changes line expected actual
	local paths=()
	changes=$(podman diff "$1") || return 1
	[ -z "$changes" ] && return 0
	# Rootless overlay can copy up mount parents without changing files.
	while IFS= read -r line; do
		case "$line" in
			'C /etc'|'C /var'|'C /var/lib'|'C /var/lib/sss') paths+=("${line#C }") ;;
			*) echo "$line"; return 1 ;;
		esac
	done <<< "$changes"
	local fmt='%F %u:%g %a'
	expected=$(podman run --rm --network none --pull never --entrypoint /usr/bin/stat \
		-e LC_ALL=C "$IMAGE" -c "$fmt" "${paths[@]}") || return 1
	actual=$(ng_exec "$1" env LC_ALL=C stat -c "$fmt" "${paths[@]}") || return 1
	[ "$actual" = "$expected" ]
}

# -- scenario a ---------------------------------------------------------------

scenario_a() {
	begin_scenario
	echo "== a) $NGC1 ($NGC1_IP): first master, --read-only, PASSWORD"
	if ! p10_run "$NGC1" "$NGC1_IP" "$IMAGE" --read-only --dns 127.0.0.1 \
			-e "PASSWORD=$ADMIN_PASSWORD" \
			-e "IPA_SERVER_INSTALL_OPTS=--ds-password=$DM_PASSWORD" -- \
			-U -r "$REALM" -n "$DOMAIN" --setup-dns --no-forwarders --no-ntp \
		|| ! p10_wait "$NGC1" ; then
		abort_scenario "a) $NGC1" "the first master did not install"
		return 1
	fi
	check "$NGC1: healthcheck ready" ng_exec "$NGC1" /usr/libexec/ipa-ng/container/healthcheck ready
	check "$NGC1: CA backup persisted on the volume" in_ct "$NGC1" \
		'test -L /root/cacert.p12 && test -s /data/root/cacert.p12 && test "$(stat -c %a /data/root/cacert.p12)" = 600'
	check "$NGC1: healthcheck startup and live" in_ct "$NGC1" '/usr/libexec/ipa-ng/container/healthcheck startup && /usr/libexec/ipa-ng/container/healthcheck live'
	check "$NGC1: the image HEALTHCHECK passes" podman healthcheck run "$NGC1"
	check "$NGC1: the logrotate, ipa-ccache-sweep and ipa-healthcheck timers are active" \
		in_ct "$NGC1" 'systemctl -q is-active logrotate.timer ipa-ccache-sweep.timer ipa-healthcheck.timer && systemctl list-timers --all --no-legend | grep -c -E "(logrotate|ipa-ccache-sweep|ipa-healthcheck)\.timer" | grep -qx 3'
	check "$NGC1: root files and mount parent permissions unchanged" rootfs_unchanged "$NGC1"
	check "$NGC1: no PASSWORD in /proc/1/environ" no_password_in_environ "$NGC1"
	check "$NGC1: the passwords are in no file on /data" password_nowhere_on_data "$NGC1"
	check "$NGC1: the option files in /run/ipa are removed" \
		in_ct "$NGC1" '! ls /run/ipa/ipa-server-install-options* > /dev/null 2>&1'
	check "$NGC1: volume version 3.0" in_ct "$NGC1" '[ "$(cat /data/volume-version)" = 3.0 ]'
	check "$NGC1: the CA answers over the FQDN (getStatus, ipa-ca status)" ca_healthy "$NGC1"
	check "$NGC1: ipa-ca.service runs with the container drop-in" \
		in_ct "$NGC1" 'systemctl -q is-active ipa-ca.service && systemctl show -p DropInPaths --value ipa-ca.service | grep -q container.conf'
	check "$NGC1: no Dogtag port, no Java, build guard clean" no_dogtag "$NGC1"
	check "$NGC1: every file on /data has a static uid and gid" uids_gids_static "$NGC1"
	ng_kinit "$NGC1" > /dev/null 2>&1
	check "$NGC1: admin works and SSSD resolves a new user" \
		in_ct "$NGC1" 'ipa user-add p10user --first P10 --last User > /dev/null && for i in $(seq 1 30); do id p10user > /dev/null 2>&1 && exit 0; sleep 2; done; exit 1'
	check "$NGC1: the healthcheck deep probe prints JSON" \
		in_ct "$NGC1" '/usr/libexec/ipa-ng/container/healthcheck deep | python3 -c "import json, sys; json.load(sys.stdin)"'

	echo "   restart with PASSWORD still set"
	podman restart -t 300 "$NGC1" > /dev/null
	if ! p10_wait "$NGC1" 900 ; then
		abort_scenario "a) $NGC1" "the server did not come back after a restart"
		return 1
	fi
	check "$NGC1: the entrypoint warns about PASSWORD after the installation" \
		bash -c "podman logs '$NGC1' 2>&1 | grep -q 'already configured, PASSWORD'"
	check "$NGC1: no PASSWORD in /proc/1/environ after the restart" no_password_in_environ "$NGC1"
	check "$NGC1: ready after the restart" ng_exec "$NGC1" /usr/libexec/ipa-ng/container/healthcheck ready
	end_scenario "a) $NGC1"
}

# -- scenario b ---------------------------------------------------------------

scenario_b() {
	begin_scenario
	echo "== b) $NGC2 ($NGC2_IP): CA replica of $NGC1"
	if [ "$(podman inspect -f '{{.State.Status}}' "$NGC1" 2> /dev/null)" != running ] ; then
		abort_scenario "b) $NGC2" "$NGC1 (scenario a) does not run"
		return 1
	fi
	if ! p10_run "$NGC2" "$NGC2_IP" "$IMAGE" --dns "$NGC1_IP" -e "PASSWORD=$ADMIN_PASSWORD" -- \
			ipa-replica-install -U --principal admin --setup-ca --no-ntp \
			--server "$NGC1.$DOMAIN" --domain "$DOMAIN" --realm "$REALM" \
			--ip-address "$NGC2_IP" \
		|| ! p10_wait "$NGC2" ; then
		abort_scenario "b) $NGC2" "the replica did not install"
		return 1
	fi
	check "$NGC2: healthcheck ready" ng_exec "$NGC2" /usr/libexec/ipa-ng/container/healthcheck ready
	check "$NGC2: the CA answers over the FQDN (getStatus, ipa-ca status)" ca_healthy "$NGC2"
	check "$NGC2: root files and mount parent permissions unchanged (read-write root file system)" rootfs_unchanged "$NGC2"
	check "$NGC1: root files and mount parent permissions still unchanged" rootfs_unchanged "$NGC1"
	check "$NGC2: no PASSWORD in /proc/1/environ" no_password_in_environ "$NGC2"
	check "$NGC2: the admin password is in no file on /data" \
		in_ct "$NGC2" "! grep -rlaF -e '$ADMIN_PASSWORD' /data"
	check "$NGC2: no Dogtag port, no Java, build guard clean" no_dogtag "$NGC2"
	check "$NGC2: every file on /data has a static uid and gid" uids_gids_static "$NGC2"
	check "$NGC2: the CA system certificates are tracked in the native token" \
		in_ct "$NGC2" "getcert list -d /var/lib/ipa/ca/alias | grep -c 'status: MONITORING' | grep -qx 4"
	ng_kinit "$NGC2" > /dev/null 2>&1
	ng_kinit "$NGC1" > /dev/null 2>&1
	local serial
	serial=$(in_ct "$NGC2" "
ipa service-add HTTP/$NGC2.$DOMAIN --force > /dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -keyout /tmp/p10.key -out /tmp/p10.csr -subj '/O=$REALM/CN=$NGC2.$DOMAIN' 2> /dev/null
ipa cert-request /tmp/p10.csr --principal HTTP/$NGC2.$DOMAIN | sed -n 's/^ *Serial number: //p'")
	check "$NGC2: issues a certificate" test -n "$serial"
	check "$NGC1: shows the certificate issued on $NGC2" ng_exec "$NGC1" ipa cert-show "$serial"
	end_scenario "b) $NGC2"
}

# -- scenario c ---------------------------------------------------------------

cert_states() {
	# cert_states NAME SERIAL...: "<serial> <revocation reason or ->" per line
	# (the serials stay on the host: /root and /tmp of a container do not
	# survive the image swap, only /data does)
	local name=$1 serial
	shift
	for serial in "$@" ; do
		in_ct "$name" "ipa cert-show $serial --raw | awk -v s=$serial '
			/revocation_reason:/ {why=\$2}
			END {print s, (why == \"\" ? \"-\" : why)}'"
	done
}

issue_cert() {
	# issue_cert NAME: a caIPAserviceCert for HTTP/p10-h1, prints the serial
	in_ct "$1" "
mkdir -p /tmp/p10
openssl req -new -newkey rsa:2048 -nodes -keyout /tmp/p10/c.key -out /tmp/p10/c.csr -subj '/O=$REALM/CN=p10-h1.$DOMAIN' 2> /dev/null
ipa cert-request /tmp/p10/c.csr --principal HTTP/p10-h1.$DOMAIN | sed -n 's/^ *Serial number: //p'"
}

scenario_c() {
	begin_scenario
	echo "== c) $CONV ($CONV_IP): 4.13.4 first master converted by the image"
	if ! p10_run "$CONV" "$CONV_IP" "$OLD_IMAGE" --dns 127.0.0.1 -e "PASSWORD=$ADMIN_PASSWORD" -- \
			-U -r "$REALM" -n "$DOMAIN" --setup-dns --no-forwarders --no-ntp \
			--ds-password "$DM_PASSWORD" \
		|| ! p10_wait "$CONV" ; then
		abort_scenario "c) $CONV" "the 4.13.4 first master did not install"
		return 1
	fi
	ng_kinit "$CONV" > /dev/null 2>&1
	in_ct "$CONV" "ipa host-add p10-h1.$DOMAIN --force > /dev/null && ipa service-add HTTP/p10-h1.$DOMAIN --force > /dev/null"
	local serials=() serial states
	for serial in 1 2 ; do
		serial=$(issue_cert "$CONV")
		[ -n "$serial" ] && serials+=("$serial")
	done
	[ ${#serials[@]} -gt 0 ] && in_ct "$CONV" "ipa cert-revoke ${serials[0]} --revocation-reason=1 > /dev/null"
	states=$(cert_states "$CONV" "${serials[@]}")
	check "$CONV: two certificates were issued, one revoked" \
		test "${#serials[@]}:$(awk '$2 != "-"' <<< "$states" | wc -l)" = 2:1

	echo "   image swap to $IMAGE (--read-only)"
	stop_server "$CONV"
	if ! p10_run "$CONV" "$CONV_IP" "$IMAGE" --read-only --dns 127.0.0.1 -e "PASSWORD=$ADMIN_PASSWORD" -- \
		|| ! p10_wait "$CONV" ; then
		abort_scenario "c) $CONV" "the freeipa-ng image did not start on the 4.13.4 volume"
		return 1
	fi
	check "$CONV: volume version 3.0" in_ct "$CONV" '[ "$(cat /data/volume-version)" = 3.0 ]'
	check "$CONV: the Dogtag files are reached at their standard paths" \
		in_ct "$CONV" '[ "$(readlink /etc/pki/pki-tomcat)" = /data/etc/pki/pki-tomcat ] && [ -f /var/lib/pki/pki-tomcat/conf/ca/CS.cfg ]'
	check "$CONV: the conversion committed" \
		in_ct "$CONV" 'grep -A4 "^\[ng_ca\]" /var/lib/ipa/sysupgrade/sysupgrade.state | grep -q "dogtag_converted = True"'
	check "$CONV: conversion backup and report" in_ct "$CONV" 'ls -d /var/lib/ipa/ng-migration/*/report.txt > /dev/null'
	check "$CONV: the CA answers over the FQDN (getStatus, ipa-ca status)" ca_healthy "$CONV"
	check "$CONV: pki-tomcatd is masked and stopped, ipa-ca.service runs" \
		in_ct "$CONV" '[ "$(systemctl is-enabled pki-tomcatd@pki-tomcat.service 2>&1)" = masked ] && ! systemctl -q is-active pki-tomcatd@pki-tomcat.service && systemctl -q is-active ipa-ca.service'
	check "$CONV: no Dogtag port, no Java, build guard clean" no_dogtag "$CONV"
	check "$CONV: every certmonger request is MONITORING, none of the Dogtag database" \
		in_ct "$CONV" '[ "$(getcert list | grep -c "Request ID")" = "$(getcert list | grep -c "status: MONITORING")" ] && ! getcert list | grep -qE "pki-tomcat/alias|Server-Cert cert-pki-ca"'
	check "$CONV: httpd serves the native CA (ipa-ca.conf, no ipa-pki-proxy.conf)" \
		in_ct "$CONV" '[ -f /etc/httpd/conf.d/ipa-ca.conf ] && [ ! -e /etc/httpd/conf.d/ipa-pki-proxy.conf ]'
	check "$CONV: healthcheck ready" ng_exec "$CONV" /usr/libexec/ipa-ng/container/healthcheck ready
	ng_kinit "$CONV" > /dev/null 2>&1
	check "$CONV: every pre-existing certificate keeps its status" \
		test "$(cert_states "$CONV" "${serials[@]}")" = "$states"
	check "$CONV: the converted CA issues" test -n "$(issue_cert "$CONV")"

	echo "   the 4.13.4 image on the converted volume"
	stop_server "$CONV"
	local rc
	if ! p10_run "$CONV" "$CONV_IP" "$OLD_IMAGE" --dns 127.0.0.1 -- ; then
		abort_scenario "c) $CONV" "the 4.13.4 image did not start"
		return 1
	fi
	rc=$(timeout 1200 podman wait "$CONV" 2> /dev/null)
	check "$CONV: the 4.13.4 image refuses the converted volume (exit code 2)" test "$rc" = 2
	end_scenario "c) $CONV"
	ng_rm "$CONV" > /dev/null 2>&1
}

ng_lock

for scenario in "${scenarios[@]}" ; do
	case "$scenario" in
		a) scenario_a ;;
		b) scenario_b ;;
		c)
			# at most two server containers: c runs alone
			ng_rm "$NGC2" > /dev/null 2>&1
			ng_rm "$NGC1" > /dev/null 2>&1
			scenario_c
			;;
		*) echo "FAIL $scenario: unknown scenario" ; FAILED=1 ;;
	esac
done

exit $FAILED
