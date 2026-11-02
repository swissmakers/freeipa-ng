#!/bin/bash
# Run pytest inside the freeipa-ng EL10 builder image against this source tree.
#
#   contrib/ng/run-tests.sh ipatests/test_ipaserver/test_ca -x
#
# The tree is bind-mounted read-write (no SELinux relabel); bytecode and the
# pytest cache are disabled so the tree stays clean. Never run IPA test suites
# on the host itself: the development host is enrolled in a production realm.
set -euo pipefail
top=$(cd "$(dirname "$0")/../.." && pwd)
image=${BUILDER_IMAGE:-localhost/freeipa-ng-builder:el10}
# Regenerate from the current checkout every time. Existence alone is not
# enough after a branch switch or a VERSION.m4 / platform change.
podman run --rm --security-opt label=disable -v "$top:/src" -w /src "$image" bash -ec \
    './autogen.sh --disable-pylint --without-jslint --disable-rpmlint >/dev/null
     rm -f ipapython/version.py ipaplatform/override.py
     make -C ipapython version.py >/dev/null
     make -C ipaplatform override.py >/dev/null'
# ipatests/ipa-run-tests on PATH (test_ipatests_plugins/test_ipa_run_tests)
exec podman run --rm --security-opt label=disable ${RUN_TESTS_PODMAN_ARGS:-} \
    -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=/src \
    -e PATH=/src/ipatests:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    -v "$top:/src" -w /src "$image" \
    python3 -m pytest -p no:cacheprovider "$@"
