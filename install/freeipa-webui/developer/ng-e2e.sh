#!/bin/bash -eu
#
# freeipa-ng web UI end-to-end runner.
#
# Builds the UI, deploys it into the isolated IPA test server container
# (default: webui1 on podman network ipang-test, realm IPA.TEST) at
# /usr/share/ipa/modern-ui, and runs the repository's Cypress/cucumber suite
# in a container. Nothing is installed on the host.
#
# SAFETY: the development host may be enrolled in a production realm. This
# script only ever talks to the container named by NG_E2E_SERVER_CONTAINER and
# refuses to run unless that container is on the expected podman network with
# the expected IP, host name and realm. The Cypress runner resolves names only
# through the test server's DNS and its `podman` client is restricted to
# `podman exec <server> ipa|kinit ...` (see ng-e2e/podman-guard.sh).
#
# See developer/README-ng.md for details.

SCRIPT_DIR="$(realpath "$(dirname "$0")")"
REPO_DIR="$(realpath "${SCRIPT_DIR}/..")"

SERVER_CONTAINER="${NG_E2E_SERVER_CONTAINER:-webui1}"
SERVER_HOST="${NG_E2E_SERVER_HOST:-webui1.ipa.test}"
SERVER_IP="${NG_E2E_SERVER_IP:-10.89.150.20}"
SERVER_REALM="${NG_E2E_SERVER_REALM:-IPA.TEST}"
NETWORK="${NG_E2E_NETWORK:-ipang-test}"
ADMIN_LOGIN="${NG_E2E_ADMIN_LOGIN:-admin}"
ADMIN_PASSWORD="${NG_E2E_ADMIN_PASSWORD:-AdminSecret123!}"
# Containers that must never be used as the server under test.
FORBIDDEN_CONTAINERS="${NG_E2E_FORBIDDEN_CONTAINERS:-dogtag1}"

CYPRESS_VERSION="$(node -p "require('${REPO_DIR}/node_modules/cypress/package.json').version" 2>/dev/null || true)"
IMAGE="${NG_E2E_IMAGE:-localhost/freeipa-ng-e2e:${CYPRESS_VERSION:-unknown}}"
RESULTS_ROOT="${REPO_DIR}/cypress/results-ng"
MODERN_UI_DIR="/usr/share/ipa/modern-ui"

BUILD_IMAGE=0
DEPLOY=1
BUILD_UI=1
RUN_TESTS=1
VIDEO=false
TAGS="${NG_E2E_TAGS:-not @ignore}"
LOCK_TIMEOUT="${NG_E2E_LOCK_TIMEOUT:-7200}"
# Default Cypress command timeout (upstream: 4 s). The test server is shared
# and lazily loaded pages can take longer on a loaded host.
COMMAND_TIMEOUT="${NG_E2E_COMMAND_TIMEOUT:-10000}"
KEEP=0
SPECS=()

log() { echo -e "\033[37;1m[ng-e2e] $*\033[0m"; }
warn() { echo -e "\033[33;1m[ng-e2e] WARNING: $*\033[0m" >&2; }
die() { echo -e "\033[31;1m[ng-e2e] FATAL: $*\033[0m" >&2; exit 1; }

usage() {
    cat <<EOF
usage: $(basename "$0") [options] [FEATURE ...]

Build and deploy the web UI into the IPA test container and run Cypress.

FEATURE is a .feature file or a directory below cypress/e2e (relative to
install/freeipa-webui or absolute). Without FEATURE the whole suite runs.

Options:
  -h, --help          Show this message and exit
  -b, --build-image   Rebuild the runner image even if it exists
  -n, --no-deploy     Do not build or deploy the UI (test what is deployed)
  -s, --skip-build    Deploy the last build (cypress/results-ng/dist) as is
  -d, --deploy-only   Build and deploy the UI, do not run Cypress
  -t, --tags EXPR     Cucumber tag expression (default: "${TAGS}")
  -v, --video         Record videos (off by default)
  -k, --keep          Keep the runner container after the run

Environment (defaults in brackets):
  NG_E2E_SERVER_CONTAINER [${SERVER_CONTAINER}]  NG_E2E_SERVER_HOST [${SERVER_HOST}]
  NG_E2E_SERVER_IP [${SERVER_IP}]  NG_E2E_NETWORK [${NETWORK}]
  NG_E2E_SERVER_REALM [${SERVER_REALM}]  NG_E2E_ADMIN_PASSWORD [***]
  NG_E2E_LOCK_TIMEOUT [${LOCK_TIMEOUT}] seconds to wait for another run
  NG_E2E_COMMAND_TIMEOUT [${COMMAND_TIMEOUT}] Cypress defaultCommandTimeout (ms)

Runs against the same server are serialized (lock file
cypress/results-ng/.ng-e2e-<server>.lock): a deploy never replaces the UI
under a running Cypress session.

Results: cypress/results-ng/<timestamp>/ (cypress.log, junit/, screenshots/,
videos/, downloads/); cypress/results-ng/latest points to the last run.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        -b|--build-image) BUILD_IMAGE=1 ;;
        -n|--no-deploy) DEPLOY=0; BUILD_UI=0 ;;
        -s|--skip-build) BUILD_UI=0 ;;
        -d|--deploy-only) RUN_TESTS=0 ;;
        -t|--tags) shift; TAGS="${1:?--tags needs an argument}" ;;
        -v|--video) VIDEO=true ;;
        -k|--keep) KEEP=1 ;;
        --) shift; SPECS+=("$@"); break ;;
        -*) usage; die "unknown option $1" ;;
        *) SPECS+=("$1") ;;
    esac
    shift
done

command -v podman >/dev/null || die "podman is required"
[ -n "${CYPRESS_VERSION}" ] || die "node_modules/cypress missing: run 'npm ci' (CYPRESS_INSTALL_BINARY=0 is fine)"

# ---------------------------------------------------------------------------
# Safety checks: the server must be the isolated test container.
# ---------------------------------------------------------------------------
check_server() {
    local name
    for name in ${FORBIDDEN_CONTAINERS}; do
        [ "${SERVER_CONTAINER}" != "${name}" ] || die "container '${name}' must not be used as the server under test"
    done
    podman container exists "${SERVER_CONTAINER}" || die "container '${SERVER_CONTAINER}' does not exist (see README-ng.md)"
    [ "$(podman inspect -f '{{.State.Running}}' "${SERVER_CONTAINER}")" = "true" ] || die "container '${SERVER_CONTAINER}' is not running"

    local ip
    ip="$(podman inspect -f "{{(index .NetworkSettings.Networks \"${NETWORK}\").IPAddress}}" "${SERVER_CONTAINER}" 2>/dev/null || true)"
    [ "${ip}" = "${SERVER_IP}" ] || die "container '${SERVER_CONTAINER}' is not on network ${NETWORK} with IP ${SERVER_IP} (got '${ip}')"

    local host realm
    host="$(podman exec "${SERVER_CONTAINER}" hostname -f 2>/dev/null || true)"
    [ "${host}" = "${SERVER_HOST}" ] || die "container host name is '${host}', expected ${SERVER_HOST}"
    realm="$(podman exec "${SERVER_CONTAINER}" sed -n 's/^realm *= *//p' /etc/ipa/default.conf 2>/dev/null || true)"
    [ "${realm}" = "${SERVER_REALM}" ] || die "container realm is '${realm}', expected ${SERVER_REALM}"
    podman exec "${SERVER_CONTAINER}" test -d "${MODERN_UI_DIR}" || die "${MODERN_UI_DIR} missing in ${SERVER_CONTAINER}"
}

# ---------------------------------------------------------------------------
# Runner image
# ---------------------------------------------------------------------------
build_image() {
    if [ "${BUILD_IMAGE}" -eq 0 ] && podman image exists "${IMAGE}"; then
        return 0
    fi
    local old_id new_id
    old_id="$(podman image inspect -f '{{.Id}}' "${IMAGE}" 2>/dev/null || true)"
    log "Building runner image ${IMAGE} (Cypress ${CYPRESS_VERSION})"
    podman build --pull=missing --layers=false \
        --label org.freeipa-ng.e2e-runner=1 \
        --build-arg "CYPRESS_VERSION=${CYPRESS_VERSION}" \
        -t "${IMAGE}" -f "${SCRIPT_DIR}/ng-e2e/Containerfile" "${SCRIPT_DIR}/ng-e2e"
    new_id="$(podman image inspect -f '{{.Id}}' "${IMAGE}")"
    # Remove the image this build replaced (only ours, never other images).
    if [ -n "${old_id}" ] && [ "${old_id}" != "${new_id}" ]; then
        podman image rm "${old_id}" >/dev/null 2>&1 || true
    fi
}

# ---------------------------------------------------------------------------
# UI build and deployment
# ---------------------------------------------------------------------------
DIST_DIR="${RESULTS_ROOT}/dist"
# Files of a build (relative paths), kept next to the deployed UI so that the
# next deploy can keep the previous build's hashed chunks: a browser that
# still runs the previous index.html can then load its lazy pages.
BUILD_MANIFEST=".ng-build-files"

build_ui() {
    log "Building the UI (vite build -> ${DIST_DIR})"
    (cd "${REPO_DIR}" && VITE_OUT_DIR="${DIST_DIR}" npx vite build --outDir "${DIST_DIR}" --emptyOutDir --logLevel warn)
}

deploy_ui() {
    [ -f "${DIST_DIR}/index.html" ] || die "no build in ${DIST_DIR}; run without --skip-build"
    log "Deploying ${DIST_DIR} to ${SERVER_CONTAINER}:${MODERN_UI_DIR}"
    podman exec "${SERVER_CONTAINER}" bash -c "
        set -e
        # keep the UI shipped with the image once, for reference
        [ -e ${MODERN_UI_DIR}.orig ] || cp -a ${MODERN_UI_DIR} ${MODERN_UI_DIR}.orig
        rm -rf ${MODERN_UI_DIR}.ng-new && mkdir -p ${MODERN_UI_DIR}.ng-new"
    podman cp "${DIST_DIR}/." "${SERVER_CONTAINER}:${MODERN_UI_DIR}.ng-new"
    podman exec "${SERVER_CONTAINER}" bash -c "
        set -e
        rm -f ${MODERN_UI_DIR}.ng-new/COPYING
        cd ${MODERN_UI_DIR}.ng-new
        find assets -type f > ${BUILD_MANIFEST} 2>/dev/null || true
        # keep the hashed assets of the previous build (only its own files,
        # so at most two builds are on the server)
        if [ -f ${MODERN_UI_DIR}/${BUILD_MANIFEST} ]; then
            (cd ${MODERN_UI_DIR} && cat ${BUILD_MANIFEST} | while read -r f; do
                [ -f \"\$f\" ] && [ ! -e \"${MODERN_UI_DIR}.ng-new/\$f\" ] &&
                    cp -p \"\$f\" \"${MODERN_UI_DIR}.ng-new/\$f\"; true
            done)
        fi
        cd /
        chown -R root:root ${MODERN_UI_DIR}.ng-new
        chmod -R u=rwX,go=rX ${MODERN_UI_DIR}.ng-new
        rm -rf ${MODERN_UI_DIR}.ng-old
        mv ${MODERN_UI_DIR} ${MODERN_UI_DIR}.ng-old
        mv ${MODERN_UI_DIR}.ng-new ${MODERN_UI_DIR}
        rm -rf ${MODERN_UI_DIR}.ng-old"
    local code
    code="$(podman exec "${SERVER_CONTAINER}" curl -sk -o /dev/null -w '%{http_code}' "https://${SERVER_HOST}/ipa/modern-ui/")"
    [ "${code}" = "200" ] || die "https://${SERVER_HOST}/ipa/modern-ui/ returned HTTP ${code}"
    log "UI deployed: https://${SERVER_HOST}/ipa/modern-ui/"
}

# ---------------------------------------------------------------------------
# Cypress run
# ---------------------------------------------------------------------------
SERVICE_PID=""
RUN_DIR=""
# Unix socket paths are limited to 108 bytes: keep it in the runtime dir.
SOCKET="${XDG_RUNTIME_DIR:-/tmp}/ng-e2e.$$.sock"
cleanup() {
    if [ -n "${SERVICE_PID}" ]; then
        kill "${SERVICE_PID}" 2>/dev/null || true
        wait "${SERVICE_PID}" 2>/dev/null || true
    fi
    rm -f "${SOCKET}"
}
trap cleanup EXIT

spec_args() {
    local spec rel list=()
    for spec in "${SPECS[@]}"; do
        rel="$(realpath --relative-to="${REPO_DIR}" "${spec}" 2>/dev/null || echo "${spec}")"
        [ -e "${REPO_DIR}/${rel}" ] || die "spec '${spec}' not found below ${REPO_DIR}"
        case "${rel}" in
            cypress/e2e/*) ;;
            *) die "spec '${spec}' is not below cypress/e2e" ;;
        esac
        if [ -d "${REPO_DIR}/${rel}" ]; then
            list+=("${rel%/}/**/*.feature")
        else
            list+=("${rel}")
        fi
    done
    local IFS=,
    echo "${list[*]}"
}

run_cypress() {
    local stamp spec
    stamp="$(date +%Y%m%d-%H%M%S)"
    RUN_DIR="${RESULTS_ROOT}/${stamp}"
    mkdir -p "${RUN_DIR}/screenshots" "${RUN_DIR}/videos" "${RUN_DIR}/downloads" "${RUN_DIR}/junit"
    ln -sfn "${stamp}" "${RESULTS_ROOT}/latest"
    spec=""
    [ "${#SPECS[@]}" -eq 0 ] || spec="$(spec_args)"

    # Private podman API socket for the restricted client in the runner.
    rm -f "${SOCKET}"
    # (9>&-: the background service must not keep the run lock)
    podman system service --time=0 "unix://${SOCKET}" 9>&- &
    SERVICE_PID=$!
    for _ in $(seq 50); do [ -S "${SOCKET}" ] && break; sleep 0.2; done
    [ -S "${SOCKET}" ] || die "podman API service did not start"

    local rm_flag="--rm"
    [ "${KEEP}" -eq 0 ] || rm_flag=""

    log "Running Cypress against https://${SERVER_HOST}/ (tags: ${TAGS}${spec:+, specs: ${spec}})"
    log "Results: ${RUN_DIR}"
    set +e
    # shellcheck disable=SC2086
    podman run ${rm_flag} --name "ng-e2e-${stamp}" \
        --network "${NETWORK}" \
        --add-host "${SERVER_HOST}:${SERVER_IP}" \
        --dns "${SERVER_IP}" \
        --security-opt label=disable \
        --shm-size 1g \
        -v "${REPO_DIR}:/src:ro" \
        -v "${RUN_DIR}:/results" \
        -v "${SOCKET}:/run/podman/podman.sock" \
        -e HOME=/tmp/home \
        -e NG_E2E_SERVER_CONTAINER="${SERVER_CONTAINER}" \
        -e CYPRESS_baseUrl="https://${SERVER_HOST}/" \
        -e CYPRESS_ADMIN_LOGIN="${ADMIN_LOGIN}" \
        -e CYPRESS_ADMIN_PASSWORD="${ADMIN_PASSWORD}" \
        -e CYPRESS_SERVER_NAME="${SERVER_HOST}" \
        -e CYPRESS_IPA_CONTAINER="${SERVER_CONTAINER}" \
        -e CYPRESS_TAGS="${TAGS}" \
        -e NG_SPEC="${spec}" \
        -e NG_VIDEO="${VIDEO}" \
        -e NG_COMMAND_TIMEOUT="${COMMAND_TIMEOUT}" \
        -e NG_SERVER_HOST="${SERVER_HOST}" \
        -e NG_SERVER_REALM="${SERVER_REALM}" \
        "${IMAGE}" bash -c '
            set -eu
            mkdir -p /tmp/home /work
            # Writable copy of the test sources; node_modules from the mount.
            cp -a /src/cypress /src/cypress.config.ts /src/package.json /src/tsconfig.json /work/
            rm -rf /work/cypress/results-ng
            ln -s /src/node_modules /work/node_modules
            node /src/developer/ng-e2e/rewrite-features.mjs \
                /work/cypress/e2e "$NG_SERVER_HOST" "$CYPRESS_ADMIN_PASSWORD" \
                "$NG_SERVER_REALM"
            cd /work
            args=(run --browser electron --reporter junit
                  --reporter-options "mochaFile=/results/junit/[hash].xml"
                  --config "video=${NG_VIDEO},defaultCommandTimeout=${NG_COMMAND_TIMEOUT},screenshotsFolder=/results/screenshots,videosFolder=/results/videos,downloadsFolder=/results/downloads,trashAssetsBeforeRuns=false")
            [ -z "$NG_SPEC" ] || args+=(--spec "$NG_SPEC")
            npx cypress "${args[@]}"
        ' 2>&1 | tee "${RUN_DIR}/cypress.log"
    local rc=${PIPESTATUS[0]}
    set -e
    summarize "${RUN_DIR}" "${rc}"
    return "${rc}"
}

summarize() {
    local dir="$1" rc="$2" tests=0 failures=0 f t x
    for f in "${dir}"/junit/*.xml; do
        [ -e "${f}" ] || continue
        t="$(sed -n 's/.*<testsuites[^>]* tests="\([0-9]*\)".*/\1/p' "${f}" | head -1)"
        x="$(sed -n 's/.*<testsuites[^>]* failures="\([0-9]*\)".*/\1/p' "${f}" | head -1)"
        tests=$((tests + ${t:-0}))
        failures=$((failures + ${x:-0}))
    done
    log "Summary: ${tests} scenarios, ${failures} failed (exit code ${rc}); details in ${dir}"
}

# ---------------------------------------------------------------------------
# One run at a time per server: concurrent deploys replaced the UI (and its
# lazily loaded chunks) under running Cypress sessions, and shared
# cypress/results-ng/dist.
lock_server() {
    mkdir -p "${RESULTS_ROOT}"
    local lock="${RESULTS_ROOT}/.ng-e2e-${SERVER_CONTAINER}.lock"
    exec 9>"${lock}"
    if ! flock -n 9; then
        log "Waiting for another ng-e2e run against ${SERVER_CONTAINER} (up to ${LOCK_TIMEOUT}s)"
        flock -w "${LOCK_TIMEOUT}" 9 || die "timed out waiting for ${lock}"
    fi
}

check_server
lock_server
if [ "${DEPLOY}" -eq 1 ]; then
    [ "${BUILD_UI}" -eq 0 ] || build_ui
    deploy_ui
fi
if [ "${RUN_TESTS}" -eq 1 ]; then
    build_image
    run_cypress
fi
