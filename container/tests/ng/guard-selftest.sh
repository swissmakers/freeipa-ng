#!/bin/bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# Self-test of the build guard (container/build-guard) as the image build
# uses it: a throwaway image of the base image with the guard must build,
# the same image with a dummy Java archive or JVM library must fail to
# build. Only podman runs on the host; the throwaway images are removed.
#
#   container/tests/ng/guard-selftest.sh [BASE-IMAGE]

set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
container_dir=$(cd "$here/../.." && pwd)
base=${1:-$(sed -n 's/^ARG BASE=//p' "$container_dir/Containerfile")}
tag=localhost/freeipa-ng-guard-selftest
context=$(mktemp -d)
trap 'rm -rf "$context"; podman rmi -f "$tag:clean" > /dev/null 2>&1 || :' EXIT
cp "$container_dir/build-guard" "$context/build-guard"
status=0

# build_case NAME RUN-COMMAND: build a throwaway image, return the status
build_case() {
	cat > "$context/Containerfile" <<EOF
FROM $base
COPY build-guard /usr/libexec/ipa-ng/container/build-guard
RUN $2
RUN /usr/libexec/ipa-ng/container/build-guard
EOF
	podman build -q --layers=false --force-rm -t "$tag:$1" "$context" > "$context/$1.log" 2>&1
}

check() {  # NAME EXPECTED(pass|fail) RUN-COMMAND
	local rc=0
	build_case "$1" "$3" || rc=$?
	podman rmi -f "$tag:$1" > /dev/null 2>&1 || :
	if { [ "$2" = pass ] && [ "$rc" = 0 ]; } || { [ "$2" = fail ] && [ "$rc" != 0 ]; } ; then
		echo "PASS guard-$1"
	else
		echo "FAIL guard-$1: expected the build to $2 (podman build exited $rc)"
		sed 's/^/    /' "$context/$1.log"
		status=1
	fi
}

check clean pass true
check jar fail 'mkdir -p /usr/share/java && touch /usr/share/java/dummy.jar'
check jvm fail 'mkdir -p /usr/lib/jvm/jre/lib/server && touch /usr/lib/jvm/jre/lib/server/libjvm.so'
exit $status
