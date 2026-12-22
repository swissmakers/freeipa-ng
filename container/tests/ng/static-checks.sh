#!/bin/bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# Static checks of the container/ directory:
#
#   * shellcheck: every script of the image and of the ng tests at all
#     severities, the generic test harness of freeipa-container
#     (tests/*.sh, the volume template utilities) at warning severity
#   * bash -n of every shell script
#   * Containerfile: every source of COPY and RUN --mount exists
#   * the volume lists: absolute, no duplicates, the Dogtag migration list
#     and the data list are disjoint
#   * YAML (deploy/k8s, tests) parses; quadlet and systemd files have the
#     expected sections
#
# Only podman runs on the host (shellcheck image, builder image).
#
#   container/tests/ng/static-checks.sh

set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
container_dir=$(cd "$here/../.." && pwd)
top=$(cd "$container_dir/.." && pwd)
shellcheck_image=${SHELLCHECK_IMAGE:-docker.io/koalaman/shellcheck:v0.10.0}
python_image=${BUILDER_IMAGE:-localhost/freeipa-ng-builder:el10}
status=0

result() {  # NAME RC
	if [ "$2" = 0 ] ; then
		echo "PASS $1"
	else
		echo "FAIL $1"
		status=1
	fi
}

strict_scripts=(
	init-data ipa-server-configure-first ipa-ng-lib.sh ipa-ng-healthcheck
	build-guard build-ng.sh hostnamectl-wrapper systemctl-exit-with-status
	ipa-volume-upgrade-1.0-1.1 ipa-volume-upgrade-1.1-2.0 ipa-volume-upgrade-2.0-3.0
	image-build/build-rpms.sh image-build/exclude-distribution-packages
	utils/extract-rpm-upgrade-scriptlets utils/fix-logrotate-paths
	utils/prepare-migration-links
	tests/ng/assert.sh tests/ng/test-lib.sh tests/ng/test-entrypoint.sh tests/ng/test-configure-first.sh
	tests/ng/test-healthcheck.sh
	tests/ng/run-unit-tests.sh tests/ng/guard-selftest.sh tests/ng/test-boot-failure.sh
	tests/ng/static-checks.sh tests/ng/image-checks.sh
)
harness_scripts=(
	utils/prepare-volume-template utils/populate-volume-from-template
	tests/run-master-and-replica.sh tests/run-in-k8s.sh
	tests/pack-data-as-image.sh tests/generate-external-ca.sh
)

# -- shellcheck ---------------------------------------------------------------
shellcheck() {  # WORKDIR ARGS...
	local workdir=$1
	shift
	podman run --rm --security-opt label=disable -v "$top:/mnt:ro" -w "/mnt/$workdir" \
		"$shellcheck_image" -s bash -f gcc "$@"
}
shellcheck container -x "${strict_scripts[@]}"
result shellcheck-image-scripts $?
shellcheck container -S warning "${harness_scripts[@]}"
result shellcheck-test-harness $?
shellcheck contrib/ng/acceptance -x -e SC1091 p10-container.sh privacy.sh
result shellcheck-acceptance $?

# -- bash -n ----------------------------------------------------------------
rc=0
for script in "${strict_scripts[@]}" "${harness_scripts[@]}" ; do
	bash -n "$container_dir/$script" || rc=1
done
bash -n "$top/contrib/ng/acceptance/p10-container.sh" || rc=1
bash -n "$top/contrib/ng/acceptance/privacy.sh" || rc=1
result bash-syntax $rc

# -- Containerfile sources ---------------------------------------------------
rc=0
while read -r source ; do
	if ! [ -e "$top/$source" ] ; then
		echo "Containerfile: $source does not exist" >&2
		rc=1
	fi
done < <(
	sed -e ':a' -e '/\\$/N; s/\\\n//; ta' "$container_dir/Containerfile" \
		| awk '$1 == "COPY" && $2 !~ /^--from=/ { for (i = 2; i < NF; i++) if ($i !~ /^--/) print $i }
		       { for (i = 1; i <= NF; i++) if ($i ~ /^--mount=type=bind,source=/ && $i !~ /from=/) {
			   s = $i; sub(/.*source=/, "", s); sub(/,.*/, "", s); print s } }' \
		| sed 's#/$##' | grep -v '^\.$' | sort -u
)
result containerfile-sources $rc

# -- volume lists ----------------------------------------------------------------
rc=0
for list in volume-data-list volume-tmp-list volume-migrate-dogtag-list ; do
	if grep -v '^/' "$container_dir/$list" | grep . ; then
		echo "$list: relative or empty entries" >&2
		rc=1
	fi
	if [ -n "$(sort "$container_dir/$list" | uniq -d)" ] ; then
		echo "$list: duplicate entries" >&2
		rc=1
	fi
done
overlap=$(comm -12 <(sed 's#/$##' "$container_dir/volume-data-list" | sort -u) \
	<(sed 's#/$##' "$container_dir/volume-migrate-dogtag-list" | sort -u))
if [ -n "$overlap" ] ; then
	echo "volume-data-list and volume-migrate-dogtag-list share $overlap" >&2
	rc=1
fi
for entry in /var/log/ipa-ca/ /etc/named/ipa-logging-ext.conf /var/lib/logrotate/ /root/cacert.p12 /root/kracert.p12 ; do
	grep -qxF "$entry" "$container_dir/volume-data-list" || { echo "volume-data-list lacks $entry" >&2 ; rc=1 ; }
done
for entry in /etc/pki/pki-tomcat /var/lib/pki/ /var/log/pki/ /root/ca-agent.p12 /root/.dogtag/ /etc/ntp.conf /etc/yp.conf ; do
	if grep -qxF "$entry" "$container_dir/volume-data-list" ; then
		echo "volume-data-list still has $entry" >&2
		rc=1
	fi
done
result volume-lists $rc

# -- YAML, quadlet and systemd files (python in the builder image) ------------
podman run --rm -i --security-opt label=disable -v "$container_dir:/src:ro" "$python_image" \
	python3 -I - <<'EOF'
import configparser
import glob
import sys

import yaml

failed = False


def fail(message):
    global failed
    print(message, file=sys.stderr)
    failed = True


for path in sorted(glob.glob('/src/deploy/k8s/*.yaml') + glob.glob('/src/tests/*.yaml')):
    try:
        documents = [d for d in yaml.safe_load_all(open(path)) if d is not None]
    except yaml.YAMLError as e:
        fail('%s: %s' % (path, e))
        continue
    if path.startswith('/src/deploy/'):
        for document in documents:
            if not {'apiVersion', 'kind', 'metadata'} <= set(document):
                fail('%s: a document without apiVersion, kind or metadata' % path)
            if document.get('kind') == 'StatefulSet':
                pod = document['spec']['template']['spec']
                if pod.get('hostUsers') is not False:
                    fail('%s: the pod must set hostUsers: false' % path)
                for container in pod['containers']:
                    for probe in ('startupProbe', 'readinessProbe', 'livenessProbe'):
                        if probe not in container:
                            fail('%s: %s missing' % (path, probe))
                    security = container.get('securityContext', {})
                    if security.get('readOnlyRootFilesystem') is not True:
                        fail('%s: readOnlyRootFilesystem must be true' % path)


def ini(path):
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str
    with open(path) as f:
        parser.read_file(f)
    return parser


for path in sorted(glob.glob('/src/deploy/quadlet/*.container')):
    parser = ini(path)
    for key in ('Image', 'HostName', 'Volume', 'HealthCmd'):
        if not parser.has_option('Container', key):
            fail('%s: [Container] %s missing' % (path, key))

for path in sorted(glob.glob('/src/*.service') + glob.glob('/src/*.target')
                   + [p for p in glob.glob('/src/*.conf')
                      if not p.startswith('/src/tmpfiles-')]):
    try:
        parser = ini(path)
    except configparser.Error as e:
        fail('%s: %s' % (path, e))
        continue
    if not parser.sections():
        fail('%s: no section' % path)

sys.exit(1 if failed else 0)
EOF
result yaml-quadlet-systemd $?

exit $status
