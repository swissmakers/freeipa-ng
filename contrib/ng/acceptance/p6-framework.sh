#!/bin/bash
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# P6 framework acceptance (integration plan 4.6): ngapi1 (first master) and
# ngapi2 (CA replica) in their own realm on the ipang-test network.
#
#   contrib/ng/acceptance/p6-framework.sh
#
# Scenarios (one PASS/FAIL line each):
#   crlgen-server-del    server-del of the CRL generation master is refused
#   crlgen-server-state  server-state --state=hidden of it is refused
#   lwca-cacert          cert-request --profile-id caCACert with a lightweight
#                        CA CSR by the host principal of an IPA server
#   bundle-not-logged    winpolicy-import-bundle leaves no bundle bytes in the
#                        journal or the httpd error_log
#   token-once           winenrolltoken-add shows the token exactly once
#   userclass-right      --userclass needs write access to userClass of
#                        Windows hosts (ACIError for a Windows Enrollment
#                        Administrator, success with Host Administrators)
#
# Never run anything here on the host: everything runs in the containers.
# Requires contrib/ng/acceptance/lib.sh (integration plan 3.13).
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=contrib/ng/acceptance/lib.sh
. "$here/lib.sh"

ADMIN_PASSWORD='AdminSecret123!'
DM_PASSWORD='DMSecret123!'
DOMAIN=ipa.test
REALM=IPA.TEST
API1=ngapi1
API1_IP=10.89.150.41
API2=ngapi2
API2_IP=10.89.150.35
FAILURES=0

check() {
    # check SCENARIO CMD...: one PASS/FAIL line, counts failures
    if ! ng_assert "$@"; then
        FAILURES=$((FAILURES + 1))
    fi
}

cleanup() {
    ng_rm "$API2"
    ng_rm "$API1"
}

# run CMD in a container with an admin ticket
on() {
    local name=$1
    shift
    ng_exec "$name" bash -c "$*"
}

ng_lock
trap cleanup EXIT

image=$(ng_image)

ng_require_memory 2500 || exit 1
ng_start_server "$API1" "$API1_IP" "$image" \
    ipa-server-install -U -r "$REALM" -n "$DOMAIN" --setup-dns \
    --no-forwarders --no-ntp -a "$ADMIN_PASSWORD" -p "$DM_PASSWORD" || exit 1

ng_require_memory 2500 || exit 1
# the replica resolves the master through the master's DNS server
NG_PODMAN_OPTS="--dns $API1_IP" ng_start_server "$API2" "$API2_IP" "$image" \
    ipa-replica-install -U --setup-ca --no-ntp --server "$API1.$DOMAIN" \
    --domain "$DOMAIN" --realm "$REALM" --principal admin \
    --admin-password "$ADMIN_PASSWORD" || exit 1

ng_kinit "$API1"
ng_kinit "$API2"

# CRL generation moves to the replica (R-C1/R-C2 between ng servers)
on "$API1" "ipa-crlgen-manage disable </dev/null"
on "$API2" "ipa-crlgen-manage enable --force </dev/null"

check crlgen-server-del on "$API1" \
    "out=\$(ipa server-del $API2.$DOMAIN 2>&1); rc=\$?;
     [ \$rc -ne 0 ] && grep -q 'CRL generation master' <<<\"\$out\" &&
     grep -q 'ipa-crlgen-manage enable' <<<\"\$out\" &&
     ipa server-show $API2.$DOMAIN >/dev/null"

check crlgen-server-state on "$API1" \
    "out=\$(ipa server-state $API2.$DOMAIN --state=hidden 2>&1); rc=\$?;
     [ \$rc -ne 0 ] && grep -q 'Cannot hide CRL generation master.' <<<\"\$out\""

# lightweight CA renewal path of cert_request (critic P0-2)
on "$API1" "ipa ca-add wave4-lwca1 --subject='CN=wave4-lwca1,O=$REALM' >/dev/null"
check lwca-cacert on "$API1" \
    "set -e; d=\$(mktemp -d);
     openssl req -new -newkey rsa:2048 -nodes -keyout \$d/key.pem \
         -subj '/O=$REALM/CN=wave4-lwca1' -out \$d/req.csr 2>/dev/null;
     KRB5CCNAME=FILE:\$d/ccache kinit -k host/$API1.$DOMAIN;
     KRB5CCNAME=FILE:\$d/ccache ipa cert-request --profile-id=caCACert \
         --principal=host/$API1.$DOMAIN \$d/req.csr > \$d/out;
     serial=\$(sed -n 's/^ *Serial number: *//p' \$d/out);
     [ -n \"\$serial\" ];
     ipa cert-revoke \"\$serial\" --revocation-reason=5 >/dev/null;
     rm -rf \$d"
on "$API1" "ipa ca-disable wave4-lwca1 >/dev/null; ipa ca-del wave4-lwca1 >/dev/null"

# winpolicy-import-bundle never logs the bundle (windows-design 19.6)
check bundle-not-logged on "$API1" \
    "set -e; since=\$(date +%s); f=\$(mktemp --suffix=.pol);
     python3 - \"\$f\" <<'EOF'
import struct
import sys


def u(text):
    return text.encode('utf-16-le')


value = struct.pack('<I', 1)
entry = (u('[') + u('Software\\\\Policies\\\\Wave4BundleMarker\\0') + u(';') +
         u('Enabled\\0') + u(';') + struct.pack('<I', 4) + u(';') +
         struct.pack('<I', len(value)) + u(';') + value + u(']'))
with open(sys.argv[1], 'wb') as f:
    f.write(b'PReg' + struct.pack('<I', 1) + entry)
EOF
     digest=\$(sha256sum \"\$f\" | cut -d' ' -f1);
     ipa winpolicy-add wave4-pol1 >/dev/null;
     ipa winpolicy-import-bundle wave4-pol1 --in=\"\$f\" --scope=machine \
         --ignore-unsupported >/dev/null;
     sleep 2;
     logs=\$(journalctl --since=@\$since -o cat; cat /var/log/httpd/error_log);
     grep -q \"sha256:\$digest\" <<<\"\$logs\";
     for leak in UFJlZw PReg Wave4BundleMarker \
             \"\$(base64 -w0 \"\$f\" | cut -c1-24)\"; do
         grep -q -F \"\$leak\" <<<\"\$logs\" && exit 1;
     done;
     ipa winpolicy-del wave4-pol1 >/dev/null; rm -f \"\$f\""

# the token is returned once; msiexec_command names the token file
check token-once on "$API1" \
    "set -e; out=\$(ipa winenrolltoken-add --fqdn=wave4-ws1.$DOMAIN);
     token=\$(sed -n 's/^ *Token: *//p' <<<\"\$out\");
     [ -n \"\$token\" ];
     [ \"\$(grep -o -F \"\$token\" <<<\"\$out\" | wc -l)\" -eq 1 ];
     grep -q 'ENROLL_TOKEN_FILE=' <<<\"\$out\";
     grep -q 'ENROLL_TOKEN=' <<<\"\$out\" && exit 1;
     jti=\$(sed -n 's/^ *Token ID: *//p' <<<\"\$out\");
     ipa winenrolltoken-del \"\$jti\" >/dev/null"

# --userclass requires userClass write on Windows hosts
on "$API1" "set -e;
    ipa host-add wave4-h1.$DOMAIN --force >/dev/null;
    echo 'Wave4Temp123!' | ipa user-add wave4-wea --first=Wave4 --last=WEA \
        --password >/dev/null;
    ipa role-add wave4-role >/dev/null;
    ipa role-add-privilege wave4-role \
        --privileges='Windows Enrollment Administrators' >/dev/null;
    ipa role-add-member wave4-role --users=wave4-wea >/dev/null;
    printf 'Wave4Temp123!\nWave4User123!\nWave4User123!\n' |
        KRB5CCNAME=FILE:/tmp/wave4-wea.ccache kinit wave4-wea >/dev/null"
check userclass-right on "$API1" \
    "set -e; export KRB5CCNAME=FILE:/tmp/wave4-wea.ccache;
     out=\$(ipa winenrolltoken-add --fqdn=wave4-ws2.$DOMAIN \
         --userclass=wave4-class 2>&1) && exit 1;
     grep -qi 'insufficient access' <<<\"\$out\";
     grep -q 'userClass' <<<\"\$out\";
     ipa winenrolltoken-add --fqdn=wave4-ws3.$DOMAIN >/dev/null;
     env -u KRB5CCNAME ipa role-add-privilege wave4-role \
         --privileges='Host Administrators' >/dev/null;
     ipa winenrolltoken-add --fqdn=wave4-ws4.$DOMAIN \
         --userclass=wave4-class >/dev/null"

if [ "$FAILURES" -ne 0 ]; then
    echo "p6-framework: $FAILURES scenario(s) failed"
    exit 1
fi
echo "p6-framework: all scenarios passed"
