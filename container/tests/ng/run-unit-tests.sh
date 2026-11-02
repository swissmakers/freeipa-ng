#!/bin/bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# Runs the unit tests of the container scripts (test-lib.sh, test-configure-first.sh,
# test-entrypoint.sh), each in a throwaway container of the base image of
# container/Containerfile (they create users and links and run the
# entrypoint). Only podman runs on the host.
#
#   container/tests/ng/run-unit-tests.sh [IMAGE]

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
container_dir=$(cd "$here/../.." && pwd)
image=${1:-$(sed -n 's/^ARG BASE=//p' "$container_dir/Containerfile")}

status=0
for test in test-lib.sh test-entrypoint.sh test-configure-first.sh test-healthcheck.sh ; do
	echo "### $test ($image)"
	if ! podman run --rm --security-opt label=disable --hostname ipa.example.test \
		-v "$container_dir:/src:ro" --entrypoint /bin/bash "$image" \
		"/src/tests/ng/$test" /src ; then
		status=1
	fi
done
exit $status
