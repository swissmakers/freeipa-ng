# shellcheck shell=bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# Helper library of the freeipa-ng container acceptance scripts
# (doc/ng/integration-plan.md 1.3, 1.4 and 3.13). Source it, do not run it:
#
#     here=$(cd "$(dirname "$0")" && pwd)
#     . "$here/lib.sh"
#
# Only podman commands run on the host (which is enrolled in a production
# realm): every IPA, Kerberos or systemctl command runs inside a test
# container through ng_exec. Containers live on the podman network
# ipang-test (10.89.150.0/24, realm IPA.TEST, domain ipa.test); dogtag1
# (10.89.150.10) is the FreeIPA 4.13.4 reference server and webui1
# (10.89.150.20) belongs to another team: the library refuses to create or
# remove either of them.
#
# Functions (plan 3.13):
#   ng_lock                      take the global test lock for the whole run
#   ng_require_memory MB         wait (NG_MEMORY_WAIT s) for MB MiB available
#   ng_image                     print the freeipa-ng image name
#   ng_start_server NAME IP IMAGE [install args...]
#                                start a server container and wait until it
#                                is installed, upgraded or (external CA step
#                                1) has written its CSR; the first argument
#                                may be ipa-server-install (default) or
#                                ipa-replica-install, no argument starts an
#                                existing NAME-data volume (image swap)
#   ng_exec NAME CMD...          run CMD inside NAME (stdin not forwarded)
#   ng_kinit NAME [PRINC [PASS]] kinit (default admin) inside NAME
#   ng_join_dogtag1_cleanup NAME remove the replica NAME from dogtag1
#                                (server-del --force, host-del,
#                                clean-dangling-ruv), plan 1.3
#   ng_rm NAME...                remove containers and their volumes
#   ng_assert DESC CMD...        run CMD, print "  PASS DESC" or "  FAIL DESC"
# Additional helpers of this library:
#   ng_exec_stdin NAME CMD...    ng_exec with stdin forwarded
#   ng_start_client NAME IP IMAGE DNS_IP
#                                start an (unconfigured) client container from
#                                a freeipa-container server image
#   ng_logs NAME                 print the container and install log tails
#   ng_mask ARGS...              print ARGS with password values masked
#
# Environment:
#   NG_IMAGE           image (default localhost/freeipa-ng-server:wave4)
#   NG_PODMAN_OPTS     extra podman run options of the next start, e.g.
#                      NG_PODMAN_OPTS="--dns 10.89.150.30" ng_start_server ...
#                      (without --dns the container uses itself as DNS
#                      server)
#   NG_ADD_HOSTS       extra "name:ip" entries for /etc/hosts
#   NG_START_TIMEOUT   seconds to wait for an install (default 3600)
#   NG_MEMORY_WAIT     seconds ng_require_memory waits (default 300)
#   NG_MAX_SERVERS     server containers of this library at a time (2)
#   NG_LOCK_FILE       lock file (default /tmp/
#                      .ipang-test.lock), NG_LOCK_TIMEOUT seconds (14400)
#   NG_KEEP=1          ng_rm keeps containers and volumes (debugging only)
#   NG_POLL_INTERVAL   seconds between the readiness polls (default 5-15)

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    echo "lib.sh is a library: source it from an acceptance script" >&2
    exit 2
fi

NG_NETWORK=${NG_NETWORK:-ipang-test}
NG_SUBNET_PREFIX=10.89.150.
NG_DOMAIN=${NG_DOMAIN:-ipa.test}
NG_REALM=${NG_REALM:-IPA.TEST}
NG_ADMIN_PASSWORD=${NG_ADMIN_PASSWORD:-AdminSecret123!}
NG_DM_PASSWORD=${NG_DM_PASSWORD:-DMSecret123!}
NG_DOGTAG=dogtag1
NG_DOGTAG_IP=10.89.150.10
NG_LOCK_FILE=${NG_LOCK_FILE:-/tmp/.ipang-test.lock}
# containers this library never creates, stops or removes
NG_PROTECTED="dogtag1 webui1 ${NG_PROTECTED:-}"
NG_LABEL=ipang-test.lib

_ng_log() {
    echo "== $*" >&2
}

# -- safety checks --------------------------------------------------------------

_ng_protected() {  # name
    local protected
    for protected in $NG_PROTECTED; do
        [ "$1" = "$protected" ] && return 0
    done
    return 1
}

_ng_check_name() {  # name
    if [ -z "$1" ] || ! [[ "$1" =~ ^[a-z][a-z0-9-]*$ ]]; then
        echo "ng: invalid container name '$1'" >&2
        return 1
    fi
    if _ng_protected "$1"; then
        echo "ng: refusing to manage the protected container $1" >&2
        return 1
    fi
}

_ng_check_ip() {  # ip: only 10.89.150.30-49 belong to the wave-4 packages
    local last=${1#"$NG_SUBNET_PREFIX"}
    if [ "$last" = "$1" ] || ! [[ "$last" =~ ^[0-9]+$ ]] ||
            [ "$last" -lt 30 ] || [ "$last" -gt 49 ]; then
        echo "ng: address $1 is outside ${NG_SUBNET_PREFIX}30-49" >&2
        return 1
    fi
}

# -- lock and resources ---------------------------------------------------------

ng_lock() {
    # held by the parent script (exported) or already by this one
    if [ -n "${NG_LOCK_HELD:-}" ]; then
        return 0
    fi
    exec {NG_LOCK_FD}>>"$NG_LOCK_FILE" || {
        echo "FAIL lock: cannot open $NG_LOCK_FILE"
        exit 1
    }
    if ! flock -n "$NG_LOCK_FD"; then
        _ng_log "waiting for the test lock $NG_LOCK_FILE"
        if ! flock -w "${NG_LOCK_TIMEOUT:-14400}" "$NG_LOCK_FD"; then
            echo "FAIL lock: $NG_LOCK_FILE still held after" \
                 "${NG_LOCK_TIMEOUT:-14400} s"
            exit 1
        fi
    fi
    export NG_LOCK_HELD=$$
}

ng_available_mb() {
    awk '/^MemAvailable:/ { print int($2 / 1024) }' /proc/meminfo
}

ng_require_memory() {  # MB
    local need=${1:-2500} waited=0 limit=${NG_MEMORY_WAIT:-300} avail
    while :; do
        avail=$(ng_available_mb)
        if [ "$avail" -ge "$need" ]; then
            return 0
        fi
        if [ "$waited" -ge "$limit" ]; then
            echo "ng_require_memory: ${avail} MB available, ${need} MB" \
                 "needed" >&2
            return 1
        fi
        _ng_log "waiting for memory: ${avail} MB available, ${need} MB needed"
        sleep "${NG_POLL_INTERVAL:-15}"
        waited=$((waited + ${NG_POLL_INTERVAL:-15}))
    done
}

_ng_running_servers() {
    podman ps -q --filter "label=$NG_LABEL=1" \
        --filter "label=ipang-test.kind=server" | wc -l
}

ng_image() {
    local image=${NG_IMAGE:-localhost/freeipa-ng-server:wave4}
    echo "$image"
    if ! podman image exists "$image"; then
        echo "ng_image: $image does not exist (container/build-ng.sh)" >&2
        return 1
    fi
}

# -- output helpers -------------------------------------------------------------

ng_mask() {  # args...: print them with the values of password options masked
    local out=() mask=0 arg
    for arg in "$@"; do
        if [ "$mask" = 1 ]; then
            out+=('***')
            mask=0
            continue
        fi
        case "$arg" in
            -a|-p|-w|--admin-password|--ds-password|--password|\
            --dirman-password|--token-password|--pin)
                out+=("$arg")
                mask=1 ;;
            --admin-password=*|--ds-password=*|--password=*|\
            --dirman-password=*|--token-password=*|--pin=*)
                out+=("${arg%%=*}=***") ;;
            *)
                out+=("$arg") ;;
        esac
    done
    echo "${out[*]}"
}

ng_logs() {  # name
    local name=$1 mountpoint log
    echo "--- podman logs $name (tail)"
    podman logs --tail "${NG_LOG_LINES:-60}" "$name" 2>&1
    mountpoint=$(podman volume inspect -f '{{.Mountpoint}}' "$name-data" \
                 2>/dev/null) || return 0
    for log in ipaserver-install.log ipareplica-install.log ipaupgrade.log \
               ipaclient-install.log ipa-server-configure-first.log; do
        if podman unshare test -f "$mountpoint/var/log/$log"; then
            echo "--- $name:/var/log/$log (tail)"
            podman unshare tail -n "${NG_LOG_LINES:-60}" \
                "$mountpoint/var/log/$log"
        fi
    done
}

ng_assert() {  # description command...
    local description=$1 out rc
    shift
    out=$("$@" 2>&1)
    rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "  PASS $description"
        return 0
    fi
    echo "  FAIL $description (exit $rc)"
    printf '%s\n' "$out" | tail -n "${NG_ASSERT_LINES:-15}" | sed 's/^/       /'
    return 1
}

# -- containers -----------------------------------------------------------------

_ng_run_options() {  # name ip kind -> fills the array _NG_OPTS
    local name=$1 ip=$2 kind=$3 fqdn=$1.$NG_DOMAIN entry
    _NG_OPTS=(--name "$name" --hostname "$fqdn" --network "$NG_NETWORK"
              --ip "$ip" --sysctl net.ipv6.conf.all.disable_ipv6=0
              -v "$name-data:/data:Z"
              --label "$NG_LABEL=1" --label "ipang-test.kind=$kind"
              --label "ipang-test.script=$(basename "$0")"
              --add-host "$fqdn:$ip"
              --add-host "$NG_DOGTAG.$NG_DOMAIN:$NG_DOGTAG_IP")
    for entry in ${NG_ADD_HOSTS:-}; do
        _NG_OPTS+=(--add-host "$entry")
    done
    _NG_EXTRA=()
    if [ -n "${NG_PODMAN_OPTS:-}" ]; then
        read -r -a _NG_EXTRA <<< "$NG_PODMAN_OPTS"
    fi
}

_ng_has_dns_option() {
    case " ${NG_PODMAN_OPTS:-} " in
        *" --dns "*|*" --dns="*) return 0 ;;
    esac
    return 1
}

_ng_wait_server() {  # name
    local name=$1 timeout=${NG_START_TIMEOUT:-3600} start=$SECONDS state code
    local system
    while :; do
        sleep "${NG_POLL_INTERVAL:-10}"
        state=$(podman inspect -f '{{.State.Status}}' "$name" 2>/dev/null) || {
            echo "ng_start_server: container $name disappeared" >&2
            return 1
        }
        case "$state" in
            exited|stopped)
                code=$(podman inspect -f '{{.State.ExitCode}}' "$name")
                if [ "$code" = 0 ] && podman logs "$name" 2>&1 |
                        grep -q 'FreeIPA CA CSR stored'; then
                    _ng_log "$name: external CA step 1 done (/data/ipa.csr)"
                    return 0
                fi
                if [ "$code" = 0 ] && podman logs "$name" 2>&1 |
                        grep -qE 'FreeIPA server (configured|upgraded)\.'; then
                    _ng_log "$name finished and exited"
                    return 0
                fi
                echo "ng_start_server: $name exited with code $code" >&2
                ng_logs "$name" >&2
                return 1 ;;
        esac
        system=$(podman exec "$name" systemctl is-system-running \
                 2>/dev/null) || true
        case "$system" in
            running)
                _ng_log "$name is up after $((SECONDS - start)) s"
                return 0 ;;
            degraded)
                echo "ng_start_server: $name is degraded" >&2
                podman exec "$name" systemctl --failed --no-legend >&2
                ng_logs "$name" >&2
                return 1 ;;
        esac
        if [ $((SECONDS - start)) -ge "$timeout" ]; then
            echo "ng_start_server: $name not ready after $timeout s" \
                 "(state $state, system $system)" >&2
            ng_logs "$name" >&2
            return 1
        fi
    done
}

ng_start_server() {  # name ip image [install args...]
    if [ $# -lt 3 ]; then
        echo "usage: ng_start_server NAME IP IMAGE [install args...]" >&2
        return 2
    fi
    local name=$1 ip=$2 image=$3 arg
    shift 3
    _ng_check_name "$name" || return 1
    _ng_check_ip "$ip" || return 1
    if ! podman image exists "$image"; then
        echo "ng_start_server: image $image does not exist" >&2
        return 1
    fi
    if podman container exists "$name"; then
        echo "ng_start_server: container $name exists (ng_rm it first)" >&2
        return 1
    fi
    if [ "$(_ng_running_servers)" -ge "${NG_MAX_SERVERS:-2}" ]; then
        echo "ng_start_server: ${NG_MAX_SERVERS:-2} server containers run" \
             "already (memory budget, plan 1.3)" >&2
        return 1
    fi
    ng_require_memory "${NG_START_MEMORY_MB:-2500}" || return 1
    if [ $# -gt 0 ] && podman volume exists "$name-data"; then
        _ng_log "$name: reusing the existing volume $name-data"
    fi
    _ng_run_options "$name" "$ip" server
    if ! _ng_has_dns_option; then
        _NG_OPTS+=(--dns "$ip")
    fi
    for arg in "$@"; do
        if [ "$arg" = --setup-dns ]; then
            _NG_OPTS+=(-e "IPA_SERVER_IP=$ip")
            break
        fi
    done
    _ng_log "starting $name ($ip) from $image${*:+: $(ng_mask "$@")}"
    if ! podman run -d "${_NG_OPTS[@]}" "${_NG_EXTRA[@]}" "$image" "$@" \
            >/dev/null; then
        echo "ng_start_server: podman run of $name failed" >&2
        return 1
    fi
    _ng_wait_server "$name"
}

ng_start_client() {  # name ip image dns-ip
    if [ $# -ne 4 ]; then
        echo "usage: ng_start_client NAME IP IMAGE DNS_IP" >&2
        return 2
    fi
    local name=$1 ip=$2 image=$3 dns=$4 start=$SECONDS system
    _ng_check_name "$name" || return 1
    _ng_check_ip "$ip" || return 1
    if podman container exists "$name"; then
        echo "ng_start_client: container $name exists (ng_rm it first)" >&2
        return 1
    fi
    ng_require_memory "${NG_CLIENT_MEMORY_MB:-800}" || return 1
    _ng_run_options "$name" "$ip" client
    # a freeipa-container server image booted as plain systemd host: the
    # volume template is populated, the server install unit dropped
    _ng_log "starting client $name ($ip) from $image"
    # shellcheck disable=SC2016  # expanded in the container
    if ! podman run -d "${_NG_OPTS[@]}" --dns "$dns" "${_NG_EXTRA[@]}" \
            "$image" bash -c '
                /usr/local/bin/populate-volume-from-template /tmp /data &&
                { dbus-uuidgen --ensure=/data/etc/machine-id || :; } &&
                rm -f /data/etc/systemd/system/container-ipa.target.wants/ipa-server-configure-first.service &&
                mkdir -p /run/log /data/var/log/journal &&
                ln -sfn /data/var/log/journal /run/log/journal &&
                exec /usr/sbin/init --show-status=false' >/dev/null; then
        echo "ng_start_client: podman run of $name failed" >&2
        return 1
    fi
    while [ $((SECONDS - start)) -lt 300 ]; do
        sleep "${NG_POLL_INTERVAL:-5}"
        system=$(podman exec "$name" systemctl is-system-running \
                 2>/dev/null) || true
        case "$system" in
            running|degraded)
                _ng_log "client $name is up ($system)"
                return 0 ;;
        esac
    done
    echo "ng_start_client: $name did not boot" >&2
    ng_logs "$name" >&2
    return 1
}

ng_exec() {  # name command...
    local name=$1
    shift
    podman exec "$name" "$@"
}

ng_exec_stdin() {  # name command...  (stdin forwarded)
    local name=$1
    shift
    podman exec -i "$name" "$@"
}

ng_kinit() {  # name [principal [password]]
    local name=$1 principal=${2:-admin} password=${3:-$NG_ADMIN_PASSWORD}
    local attempt
    for attempt in 1 2 3 4 5 6; do
        if podman exec -i "$name" kinit "$principal" <<< "$password" \
                >/dev/null 2>&1; then
            return 0
        fi
        [ "$attempt" -lt 6 ] && sleep "${NG_POLL_INTERVAL:-5}"
    done
    echo "ng_kinit: kinit $principal failed in $name" >&2
    return 1
}

ng_rm() {  # name...
    local name
    for name in "$@"; do
        _ng_check_name "$name" || continue
        if [ "${NG_KEEP:-}" = 1 ]; then
            _ng_log "NG_KEEP=1: keeping $name and $name-data"
            continue
        fi
        if podman container exists "$name"; then
            podman rm -f -v -t 30 "$name" >/dev/null 2>&1
        fi
        if podman volume exists "$name-data"; then
            podman volume rm -f "$name-data" >/dev/null 2>&1
        fi
    done
    return 0
}

ng_join_dogtag1_cleanup() {  # replica name
    local name=$1 fqdn=$1.$NG_DOMAIN rc=0
    _ng_check_name "$name" || return 1
    if [ "$(podman inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" \
            = true ]; then
        # no replication from the removed replica any more
        podman stop -t 120 "$name" >/dev/null 2>&1
    fi
    ng_kinit "$NG_DOGTAG" || return 1
    if podman exec "$NG_DOGTAG" ipa server-show "$fqdn" >/dev/null 2>&1; then
        if ! podman exec "$NG_DOGTAG" ipa server-del "$fqdn" --force \
                >/dev/null 2>&1; then
            _ng_log "server-del $fqdn failed, retrying without the" \
                    "topology and last-of-role checks"
            podman exec "$NG_DOGTAG" ipa server-del "$fqdn" --force \
                --ignore-topology-disconnect --ignore-last-of-role \
                >/dev/null 2>&1 || rc=1
        fi
    fi
    if podman exec "$NG_DOGTAG" ipa host-show "$fqdn" >/dev/null 2>&1; then
        podman exec "$NG_DOGTAG" ipa host-del "$fqdn" --updatedns \
            >/dev/null 2>&1 ||
            podman exec "$NG_DOGTAG" ipa host-del "$fqdn" >/dev/null 2>&1 ||
            rc=1
    fi
    podman exec "$NG_DOGTAG" ipa-replica-manage clean-dangling-ruv \
        -p "$NG_DM_PASSWORD" --force >/dev/null 2>&1 || rc=1
    if podman exec "$NG_DOGTAG" ipa server-find --pkey-only 2>/dev/null |
            grep -q "Server name: $fqdn\$"; then
        echo "ng_join_dogtag1_cleanup: $fqdn is still a server of" \
             "$NG_DOGTAG" >&2
        rc=1
    fi
    podman exec "$NG_DOGTAG" kdestroy -A >/dev/null 2>&1
    return $rc
}
