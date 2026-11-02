#!/bin/bash
# Creates a disposable, isolated realm; never runs IPA programs on the host.
set -euo pipefail
image=${1:-localhost/freeipa-ng-server:wave4}
here=$(cd "$(dirname "$0")" && pwd)
name="ipa-ng-privacy-${RANDOM}-$$"
network="$name-net"
# shellcheck disable=SC2317 # Called indirectly by the EXIT trap.
cleanup() {
    podman rm -fv "$name" >/dev/null 2>&1 || true
    podman network rm "$network" >/dev/null 2>&1 || true
}
trap cleanup EXIT
podman network create --internal "$network" >/dev/null
podman run -d --name "$name" --hostname privacy.review.test \
    --network "$network" --systemd=always --security-opt label=disable \
    --dns 127.0.0.1 --tmpfs /run --tmpfs /tmp \
    -v "$here/privacy.py:/acceptance/privacy.py:ro" \
    -e PASSWORD=ReviewOnly-2026-Test -e IPA_SERVER_IP=no-update \
    "$image" -U -r REVIEW.TEST -n review.test --setup-dns --setup-kra \
    --setup-adtrust --no-forwarders --no-ntp >/dev/null
for ((attempt=0; attempt<300; attempt++)); do
    if podman logs "$name" 2>&1 | grep -q 'FreeIPA server configured'; then
        podman exec "$name" python3 /acceptance/privacy.py
        # New realms start with the mode; smbd (ipasam) must still start.
        podman exec "$name" ipa-directory-privacy-manage status \
            | grep -x 'Directory privacy: enabled' >/dev/null
        podman exec "$name" systemctl -q is-active smb
        echo 'PASS new realm has the directory privacy mode; Samba runs'
        for ((ready=0; ready<30; ready++)); do
            if podman exec "$name" /usr/libexec/ipa-ng/container/healthcheck ready; then
                echo 'PASS fresh server readiness with restricted anonymous LDAP'
                exit 0
            fi
            sleep 2
        done
        echo 'Fresh server did not become ready' >&2
        exit 1
    fi
    if [ "$(podman inspect -f '{{.State.Running}}' "$name")" != true ]; then
        podman logs "$name"
        exit 1
    fi
    sleep 2
done
podman logs "$name"
echo 'Privacy realm installation timed out' >&2
exit 1
