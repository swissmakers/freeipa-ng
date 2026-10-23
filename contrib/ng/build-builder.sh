#!/bin/bash
# Build the freeipa-ng EL10 builder/test image (localhost/freeipa-ng-builder:el10).
# The image carries the build dependencies of freeipa.spec (minus Dogtag/Java
# and lint-only tools) plus the runtime services needed by unit and component
# tests (389-ds, krb5, httpd/mod_wsgi, NSS tools, SoftHSM).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
sed -e 's/@VERSION@/5.0.0/g' -e 's/@VENDOR_SUFFIX@/ng/g' \
    -e 's/^%global samba_version 4.24.3-1/%global samba_version 4.23.5/' \
    -e '/python3-pki\|pki-ca\|pki-kra\|pki-acme/d' \
    -e '/^BuildRequires:.*\(jsl\|plantuml\|python3-docker\|python3-polib\|python3-pycodestyle\|python3-pylint\|pytest-multihost\|pytest-sourceorder\|python3-rjsmin\|rpmlint\)/d' \
    "$top/freeipa.spec.in" > "$ctx/freeipa.spec"
cp "$here/Containerfile.builder" "$ctx/Containerfile"
podman build -t "${BUILDER_IMAGE:-localhost/freeipa-ng-builder:el10}" "$ctx"
