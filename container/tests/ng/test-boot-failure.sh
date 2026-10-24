#!/bin/bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# Boot tests of ipa-server-upgrade.service: systemd boots a throwaway
# container (no network) into the unit of this source tree, whose
# ExecStart= is replaced by a stub.
#
#   * dbus starts: the unit succeeds, the container exits 0
#   * dbus-broker fails (as it does when the host user has no inotify
#     instance left): the unit fails, FailureAction=poweroff stops the
#     container with exit code 16 and the reason is in
#     /var/log/ipa-server-configure-first.log. With Requires=dbus.service
#     the start job failed with result 'dependency' and the container
#     hung in 'starting' (e2e round 1, T4-F3).
#
# Only podman runs on the host; the containers are removed afterwards.
#
#   container/tests/ng/test-boot-failure.sh [IMAGE]
#     IMAGE: the base image of container/Containerfile (default) or a
#     built freeipa-ng server image

# shellcheck source-path=SCRIPTDIR

set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
container_dir=$(cd "$here/../.." && pwd)
image=${1:-$(sed -n 's/^ARG BASE=//p' "$container_dir/Containerfile")}
timeout=${BOOT_TEST_TIMEOUT:-180}
# shellcheck source=assert.sh
. "$here/assert.sh"

# The image layout for the test, in /run (tmpfs of the podman systemd
# mode) and /usr/sbin of the throwaway container. $1: fail-dbus or ok.
# shellcheck disable=SC2016 # runs in the container
prelude='
set -e
if [ -d /data-template ] ; then
	# a freeipa-ng image: the /data and /tmp volumes as init-data
	# prepares them (dbus needs the machine-id of the volume)
	/usr/local/bin/populate-volume-from-template /tmp
	/usr/local/bin/populate-volume-from-template /data
	rm -f /data/etc/machine-id
	dbus-uuidgen --ensure=/data/etc/machine-id
fi
units=/run/systemd/system
mkdir -p $units/ipa-server-upgrade.service.d $units/systemd-poweroff.service.d /run/ipa
install -m 0644 /src/ipa-server-upgrade.service $units/
install -m 0644 /src/exit-status.conf $units/systemd-poweroff.service.d/
install -m 0755 /src/systemctl-exit-with-status /usr/sbin/
if ! [ -e /usr/lib/systemd/system/dbus.service ] && ! [ -e /etc/systemd/system/dbus.service ] ; then
	ln -s /usr/lib/systemd/system/dbus-broker.service $units/dbus.service
fi
rm -f /var/log/ipa-server-configure-first.log
printf "[Unit]\nSuccessAction=poweroff\n[Service]\nExecStart=\nExecStart=/bin/sh -c \"echo 0 > /run/ipa/exit_code\"\n" \
	> $units/ipa-server-upgrade.service.d/50-test.conf
if [ "$1" = fail-dbus ] ; then
	mkdir -p $units/dbus-broker.service.d
	printf "[Service]\nExecStart=\nExecStart=/bin/false\n" > $units/dbus-broker.service.d/50-test.conf
fi
exec /usr/sbin/init --show-status=false --unit=ipa-server-upgrade.service
'

# boot MODE: prints the exit code of the container, "timeout" when it
# did not stop within $timeout seconds
boot() {
	local name="ipa-ng-boot-test-$$-$1" state='' i
	podman rm -f -t 0 "$name" > /dev/null 2>&1
	if ! podman run -d --name "$name" --network none --systemd=always \
		--security-opt label=disable -v "$container_dir:/src:ro" \
		--entrypoint /bin/bash "$image" -c "$prelude" boot "$1" > /dev/null ; then
		echo "run-failed"
		return
	fi
	for (( i = 0 ; i < timeout ; i++ )) ; do
		state=$(podman inspect --format '{{.State.Status}}' "$name" 2> /dev/null)
		[ "$state" = exited ] && break
		sleep 1
	done
	if [ "$state" = exited ] ; then
		podman inspect --format '{{.State.ExitCode}}' "$name"
		podman cp "$name:/var/log/ipa-server-configure-first.log" "$workdir/$1.log" > /dev/null 2>&1 || :
	else
		echo timeout
	fi
	podman logs "$name" > "$workdir/$1.console" 2>&1 || :
	podman rm -f -t 0 "$name" > /dev/null 2>&1
}

workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT

echo "### test-boot-failure.sh ($image)"
assert_eq "dbus starts: the upgrade unit succeeds, exit code 0" 0 "$(boot ok)"
assert_eq "dbus fails: the upgrade unit fails, the container stops with exit code 16" 16 "$(boot fail-dbus)"
assert_true "dbus fails: the reason is in ipa-server-configure-first.log" \
	grep -q 'dbus.service did not start.*fs.inotify.max_user_instances' "$workdir/fail-dbus.log"
t_summary test-boot-failure.sh
