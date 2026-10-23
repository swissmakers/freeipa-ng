#!/bin/sh
# Restricted podman client for the freeipa-ng e2e runner.
#
# The Cypress step definitions seed and clean up data with
#   podman exec [-i] <container> ipa|kinit ...
# This wrapper forwards exactly that form to the host podman service
# (socket mounted at /run/podman/podman.sock) and refuses everything else,
# including exec into any container other than $NG_E2E_SERVER_CONTAINER.
set -eu

: "${NG_E2E_SERVER_CONTAINER:?NG_E2E_SERVER_CONTAINER is not set}"
SOCK="${NG_E2E_PODMAN_SOCKET:-unix:///run/podman/podman.sock}"

refuse() {
    echo "podman-guard: refused: podman $*" >&2
    exit 126
}

[ "${1:-}" = "exec" ] || refuse "$@"
shift

interactive=""
if [ "${1:-}" = "-i" ]; then
    interactive="-i"
    shift
fi

container="${1:-}"
[ "$container" = "$NG_E2E_SERVER_CONTAINER" ] || refuse exec "$@"
shift

case "${1:-}" in
    ipa|kinit|kdestroy|klist) ;;
    *) refuse exec "$container" "$@" ;;
esac

exec /usr/local/libexec/podman-remote --url "$SOCK" exec $interactive "$container" "$@"
