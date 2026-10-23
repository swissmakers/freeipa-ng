#!/bin/bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# P9 tests acceptance (doc/ng/integration-plan.md 4.9, test strategy 9.4
# and 9.7):
#
#   l2       ngtest1 (10.89.150.43): freeipa-ng first master with DNS and
#            KRA, started from a test layer of the ng image
#            (Containerfile.ngtest: pytest and the ipatests of this tree);
#            the L2 API subset runs inside the server container
#   replica  ngtest2 (10.89.150.44): CA replica of ngtest1; the CA suites
#            run against the replica, a certificate issued on the replica
#            is revoked on the master and OCSP of both servers says so,
#            only ngtest1 is the CRL generation master
#   client   ngcli1 (10.89.150.46): FreeIPA 4.13.4 client (the 4.13.4
#            image booted as plain host) enrolled to ngtest1:
#            ipa-getcert request, getcert resubmit renews (new serial),
#            SSSD lookup, PAM authentication (sssctl) and kinit of a user
#   mixed    ngmix1 (10.89.150.45, joins dogtag1): ng CA replica of the
#            4.13.4 server, the TestMixedTopology assertions of
#            ipatests/test_integration/test_ng_migration.py as shell checks
#
# usage: p9-suites.sh [l2] [replica] [client] [mixed]   (default: all)
#
# replica and client need ngtest1 and install it without running the L2
# suites when l2 is not selected. Environment: NG_IMAGE (ng image, see
# lib.sh), NG_OLD_IMAGE (4.13.4 image, default
# quay.io/freeipa/freeipa-server:almalinux-10), NG_P9_SUITES (L2 suites
# instead of the default list), NG_RESULTS_DIR (JUnit XML, default: a new
# directory under /tmp, printed at the end), NG_KEEP_TEST_IMAGE=1 (keep the
# test layer image).
#
# Runs only podman commands on the host and holds the global test lock.
# At most two server containers run at a time (ngtest1 + ngtest2, then
# ngtest1 + the ngcli1 client, then ngmix1 next to dogtag1); every
# container and volume is removed on exit. The mixed scenario creates only
# wave4-* objects on dogtag1 (user wave4-user1, service
# wave4-svc/dogtag1.ipa.test and two certificates, which it revokes),
# deletes them and ends with the dogtag1 cleanup of plan 1.3.

# the helper functions run indirectly through check and wait_until
# shellcheck disable=SC2317

set -u
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../../.." && pwd)
# shellcheck source=lib.sh
. "${NG_ACCEPTANCE_LIB:-$here/lib.sh}" || {
    echo "FAIL setup: cannot load ${NG_ACCEPTANCE_LIB:-$here/lib.sh}"
    exit 1
}

REALM=$NG_REALM
DOMAIN=$NG_DOMAIN
ADMIN_PASSWORD=$NG_ADMIN_PASSWORD
DM_PASSWORD=$NG_DM_PASSWORD
OLD_IMAGE=${NG_OLD_IMAGE:-quay.io/freeipa/freeipa-server:almalinux-10}
TEST_IMAGE=localhost/freeipa-ng-server-test:p9-$$
MASTER=ngtest1
MASTER_IP=10.89.150.43
REPLICA=ngtest2
REPLICA_IP=10.89.150.44
MIX=ngmix1
MIX_IP=10.89.150.45
CLIENT=ngcli1
CLIENT_IP=10.89.150.46
LDAPI='ldapi://%2Frun%2Fslapd-IPA-TEST.socket'
BASEDN='dc=ipa,dc=test'
USER=wave4-user1
USER_PASSWORD='Wave4User123!'
SERVICE=wave4-svc/$NG_DOGTAG.$DOMAIN
L2_SUITES=${NG_P9_SUITES:-ipatests/test_xmlrpc/test_cert_plugin.py
ipatests/test_xmlrpc/test_ca_plugin.py
ipatests/test_xmlrpc/test_caacl_plugin.py
ipatests/test_xmlrpc/test_caacl_profile_enforcement.py
ipatests/test_xmlrpc/test_certprofile_plugin.py
ipatests/test_xmlrpc/test_vault_plugin.py
ipatests/test_cmdline/test_cli.py}
REPLICA_SUITES="ipatests/test_xmlrpc/test_cert_plugin.py
ipatests/test_xmlrpc/test_ca_plugin.py
ipatests/test_xmlrpc/test_certprofile_plugin.py"

scenarios=("$@")
[ ${#scenarios[@]} -eq 0 ] && scenarios=(l2 replica client mixed)
for scenario in "${scenarios[@]}"; do
    case "$scenario" in
        l2|replica|client|mixed) ;;
        *) echo "usage: $0 [l2] [replica] [client] [mixed]"; exit 2 ;;
    esac
done
selected() {
    local s
    for s in "${scenarios[@]}"; do
        [ "$s" = "$1" ] && return 0
    done
    return 1
}

RESULTS=${NG_RESULTS_DIR:-$(mktemp -d /tmp/p9-suites.XXXXXX)}
mkdir -p "$RESULTS"
status=0
started=()
test_image_built=0
mix_joined=0
mix_objects=0
mix_serials=()

failures=()
not() {  # command...: succeeds when the command fails
    ! "$@"
}

check() {  # description command...
    if ! ng_assert "$@"; then
        failures+=("$1")
    fi
}

scenario_result() {  # name [detail]
    if [ ${#failures[@]} -eq 0 ]; then
        echo "PASS $1${2:+ ($2)}"
    else
        echo "FAIL $1: ${failures[*]}"
        status=1
    fi
    failures=()
}

abort_scenario() {  # name reason
    echo "FAIL $1: $2"
    status=1
    failures=()
}

on() {  # container shell-command
    local name=$1
    shift
    ng_exec "$name" bash -c "$*"
}

start_server() {  # name ip image args...
    ng_require_memory 2500 || return 1
    started+=("$1")
    ng_start_server "$@"
}

remove() {  # name
    local name=$1 kept=() n
    ng_rm "$name"
    for n in "${started[@]}"; do
        [ "$n" = "$name" ] || kept+=("$n")
    done
    started=("${kept[@]}")
}

mix_cleanup_objects() {
    local serial
    ng_kinit "$NG_DOGTAG" >/dev/null 2>&1
    for serial in "${mix_serials[@]}"; do
        ng_exec "$NG_DOGTAG" ipa cert-revoke "$serial" \
            --revocation-reason=4 >/dev/null 2>&1
    done
    ng_exec "$NG_DOGTAG" ipa service-del "$SERVICE" >/dev/null 2>&1
    ng_exec "$NG_DOGTAG" ipa user-del "$USER" >/dev/null 2>&1
    ng_exec "$NG_DOGTAG" kdestroy -A >/dev/null 2>&1
    mix_objects=0
}

cleanup() {  # trap handler
    if [ "$mix_objects" = 1 ]; then
        mix_cleanup_objects
    fi
    if [ "$mix_joined" = 1 ]; then
        ng_join_dogtag1_cleanup "$MIX" >/dev/null 2>&1 ||
            echo "WARNING: dogtag1 cleanup of $MIX failed" >&2
    fi
    local name
    for name in "${started[@]}"; do
        ng_rm "$name"
    done
    if [ "$test_image_built" = 1 ] && [ "${NG_KEEP_TEST_IMAGE:-}" != 1 ]; then
        podman rmi -f "$TEST_IMAGE" >/dev/null 2>&1
    fi
}
trap cleanup EXIT

# -- shared steps -----------------------------------------------------------------

build_test_image() {  # ng image
    local context
    context=$(mktemp -d /tmp/p9-ngtest.XXXXXX)
    cp -a "$top/ipatests" "$context/"
    find "$context/ipatests" -name __pycache__ -prune -exec rm -rf {} +
    cp "$here/Containerfile.ngtest" "$context/Containerfile"
    _ng_log "building the test layer $TEST_IMAGE"
    if podman build --pull=never --layers=false --build-arg "NG_IMAGE=$1" \
            -t "$TEST_IMAGE" "$context" >"$RESULTS/test-image-build.log" 2>&1
    then
        test_image_built=1
    fi
    rm -rf "$context"
    [ "$test_image_built" = 1 ]
}

prepare_tests() {  # container: ipatests configuration of the server
    podman exec -e "NG_DM=$DM_PASSWORD" "$1" bash -c '
        set -e
        sed -ri "s/^mode = production/mode = developer/" /etc/ipa/default.conf
        systemctl restart httpd
        mkdir -p /root/.ipa
        cp /etc/ipa/default.conf /etc/ipa/ca.crt /root/.ipa/
        printf "%s\n" "$NG_DM" > /root/.ipa/.dmpw
        chmod 600 /root/.ipa/.dmpw
        echo "wait_for_dns=5" >> /root/.ipa/default.conf' &&
        ng_kinit "$1"
}

run_suites() {  # container scenario suites
    local name=$1 scenario=$2 suites out rc summary
    suites=$(echo "$3" | tr '\n' ' ')
    out=$(ng_exec "$name" bash -c "cd /root/ipatests-src &&
        PYTHONPATH=/root/ipatests-src PYTHONDONTWRITEBYTECODE=1 \
        python3 -m pytest -p no:cacheprovider -ra -q \
        --junitxml=/root/p9-$scenario.xml $suites" 2>&1)
    rc=$?
    printf '%s\n' "$out" > "$RESULTS/$scenario.log"
    podman cp "$name:/root/p9-$scenario.xml" "$RESULTS/$scenario.xml" \
        >/dev/null 2>&1
    summary=$(printf '%s\n' "$out" |
              grep -E '^=+ .*(passed|failed|error|skipped).* in .*=+$' |
              tail -1 | tr -d '=' | sed 's/^ *//; s/ *$//')
    if [ "$rc" -ne 0 ]; then
        printf '%s\n' "$out" | grep -E '^(FAILED|ERROR) ' | head -40 |
            sed 's/^/  /'
        failures+=("pytest exit $rc: ${summary:-no summary}")
    fi
    scenario_result "$scenario" "$summary"
}

issue_cert() {  # container principal subject-cn -> prints the serial
    on "$1" "set -e; d=\$(mktemp -d)
        openssl req -new -newkey rsa:2048 -nodes -keyout \$d/key \
            -out \$d/csr -subj '/CN=$3' >/dev/null 2>&1
        ipa cert-request \$d/csr --principal '$2' |
            sed -n 's/^ *Serial number: //p'
        rm -rf \$d"
}

cert_revoked() {  # container serial
    on "$1" "ipa cert-show $2 | grep -q 'Revoked: True'"
}

ocsp_revoked() {  # container responder-fqdn serial
    on "$1" "openssl ocsp -issuer /etc/ipa/ca.crt -CAfile /etc/ipa/ca.crt \
        -serial $3 -url http://$2/ca/ocsp -no_nonce 2>&1 |
        grep -q ': revoked'"
}

config_strings() {  # container server service
    on "$1" "ldapsearch -LLL -o ldif-wrap=no -Y EXTERNAL -H '$LDAPI' \
        -b 'cn=$3,cn=$2,cn=masters,cn=ipa,cn=etc,$BASEDN' -s base \
        ipaConfigString 2>/dev/null | sed -n 's/^ipaConfigString: //p'"
}

has_config() {  # container server service value
    config_strings "$1" "$2" "$3" | grep -qix "$4"
}

wait_until() {  # timeout command...
    local timeout=$1 start=$SECONDS
    shift
    until "$@"; do
        [ $((SECONDS - start)) -ge "$timeout" ] && return 1
        sleep 5
    done
}

crlgen_status() {  # container -> enabled|disabled
    on "$1" "ipa-crlgen-manage status 2>/dev/null" |
        sed -n 's/^CRL generation: //p'
}

# -- scenario l2 and the ng master --------------------------------------------------

install_master() {
    echo "== $MASTER ($MASTER_IP): ng first master with DNS and KRA"
    if ! start_server "$MASTER" "$MASTER_IP" "$TEST_IMAGE" \
            ipa-server-install -U -r "$REALM" -n "$DOMAIN" --setup-dns \
            --no-forwarders --no-ntp --setup-kra -a "$ADMIN_PASSWORD" \
            -p "$DM_PASSWORD"; then
        return 1
    fi
    prepare_tests "$MASTER"
}

run_l2() {
    echo "== l2: API suites in $MASTER"
    run_suites "$MASTER" l2 "$L2_SUITES"
}

# -- scenario replica ---------------------------------------------------------------

run_replica() {
    echo "== $REPLICA ($REPLICA_IP): CA replica of $MASTER"
    if ! NG_PODMAN_OPTS="--dns $MASTER_IP" start_server "$REPLICA" \
            "$REPLICA_IP" "$TEST_IMAGE" ipa-replica-install -U --setup-ca \
            --no-ntp --server "$MASTER.$DOMAIN" --domain "$DOMAIN" \
            --realm "$REALM" --principal admin \
            --admin-password "$ADMIN_PASSWORD"; then
        abort_scenario replica "ipa-replica-install --setup-ca failed"
        return
    fi
    prepare_tests "$REPLICA"
    local principal serial
    principal="HTTP/$REPLICA.$DOMAIN@$REALM"
    serial=$(issue_cert "$REPLICA" "$principal" "$REPLICA.$DOMAIN")
    check "certificate issued on $REPLICA" test -n "$serial"
    check "revoked on $MASTER" on "$MASTER" \
        "ipa cert-revoke $serial --revocation-reason=4 >/dev/null"
    check "$REPLICA shows the revocation" \
        wait_until 60 cert_revoked "$REPLICA" "$serial"
    check "OCSP of $MASTER: revoked" \
        wait_until 60 ocsp_revoked "$REPLICA" "$MASTER.$DOMAIN" "$serial"
    check "OCSP of $REPLICA: revoked" \
        wait_until 60 ocsp_revoked "$MASTER" "$REPLICA.$DOMAIN" "$serial"
    check "$MASTER is the CRL generation master" \
        has_config "$MASTER" "$MASTER.$DOMAIN" CA crlGenerationMaster
    check "$REPLICA is not the CRL generation master" \
        not has_config "$MASTER" "$REPLICA.$DOMAIN" CA crlGenerationMaster
    check "$REPLICA carries ngCA" \
        has_config "$MASTER" "$REPLICA.$DOMAIN" CA ngCA
    check "$REPLICA CA is enabled (no Dogtag peer)" \
        has_config "$MASTER" "$REPLICA.$DOMAIN" CA enabledService
    check "ipa-ca status of $REPLICA healthy" on "$REPLICA" \
        "ipa-ca status --json | python3 -c 'import json,sys; \
        sys.exit(0 if json.load(sys.stdin)[\"healthy\"] else 1)'"
    run_suites "$REPLICA" replica "$REPLICA_SUITES"
    on "$MASTER" "ipa server-del $REPLICA.$DOMAIN --force \
        --ignore-topology-disconnect --ignore-last-of-role" >/dev/null 2>&1
    remove "$REPLICA"
}

# -- scenario client ----------------------------------------------------------------

client_cert_serial() {
    on "$CLIENT" "openssl x509 -noout -serial -in /etc/pki/tls/certs/wave4.crt \
        2>/dev/null" | sed -n 's/^serial=//p'
}

client_renewed() {  # old serial
    local serial
    serial=$(client_cert_serial)
    [ -n "$serial" ] && [ "$serial" != "$1" ] && on "$CLIENT" \
        "getcert list -f /etc/pki/tls/certs/wave4.crt | grep -q 'status: MONITORING'"
}

run_client() {
    echo "== $CLIENT ($CLIENT_IP): FreeIPA 4.13.4 client of $MASTER"
    if ! podman image exists "$OLD_IMAGE"; then
        abort_scenario client "image $OLD_IMAGE is missing"
        return
    fi
    started+=("$CLIENT")
    if ! ng_start_client "$CLIENT" "$CLIENT_IP" "$OLD_IMAGE" "$MASTER_IP"; then
        abort_scenario client "the client container did not boot"
        return
    fi
    local version serial
    version=$(ng_exec "$CLIENT" rpm -q --qf '%{VERSION}' ipa-client)
    check "client is FreeIPA 4.x ($version)" test "${version%%.*}" = 4
    # the user: the admin password expires on first use, set the final one
    ng_kinit "$MASTER" >/dev/null
    on "$MASTER" "ipa user-add $USER --first Wave --last Four \
        --password >/dev/null <<< \$'Temp123!\nTemp123!'"
    on "$MASTER" "kinit $USER >/dev/null <<< \
        \$'Temp123!\n$USER_PASSWORD\n$USER_PASSWORD'; kdestroy"
    ng_kinit "$MASTER" >/dev/null
    check "ipa-client-install" on "$CLIENT" \
        "ipa-client-install -U --domain $DOMAIN --realm $REALM \
        --server $MASTER.$DOMAIN --principal admin \
        --password '$ADMIN_PASSWORD' --no-ntp >/tmp/client-install.log 2>&1"
    check "host keytab works" on "$CLIENT" "kinit -k && kdestroy"
    check "ipa-getcert request" on "$CLIENT" \
        "ipa-getcert request -w -v -f /etc/pki/tls/certs/wave4.crt \
        -k /etc/pki/tls/private/wave4.key -K host/$CLIENT.$DOMAIN \
        -D $CLIENT.$DOMAIN && \
        getcert list -f /etc/pki/tls/certs/wave4.crt | \
        grep -q 'status: MONITORING'"
    serial=$(client_cert_serial)
    check "certificate known to $MASTER" on "$MASTER" \
        "ipa cert-show 0x$serial >/dev/null"
    check "getcert resubmit renews" on "$CLIENT" \
        "getcert resubmit -f /etc/pki/tls/certs/wave4.crt >/dev/null"
    check "renewed certificate has a new serial" \
        wait_until 300 client_renewed "$serial"
    check "certmonger uses the IPA JSON-RPC responder" on "$CLIENT" \
        "journalctl -u certmonger | grep -q 'Submitting request to \"https://$MASTER.$DOMAIN/ipa/json\"'"
    check "SSSD resolves $USER" on "$CLIENT" "getent passwd $USER"
    check "SSSD groups of $USER" on "$CLIENT" "id $USER | grep -q ipausers"
    check "PAM authentication through SSSD" on "$CLIENT" \
        "sssctl user-checks $USER -a auth -s system-auth \
        <<< '$USER_PASSWORD' 2>&1 | grep -q 'pam_authenticate for user \[$USER\]: Success'"
    check "kinit $USER on the client" on "$CLIENT" \
        "kinit $USER <<< '$USER_PASSWORD' >/dev/null && kdestroy"
    scenario_result client "ipa-client $version"
    remove "$CLIENT"
}

# -- scenario mixed (joins dogtag1) -------------------------------------------------

run_mixed() {
    echo "== $MIX ($MIX_IP): ng CA replica of $NG_DOGTAG (joins $NG_DOGTAG)"
    if ! podman container exists "$NG_DOGTAG"; then
        abort_scenario mixed "$NG_DOGTAG is not running"
        return
    fi
    mix_joined=1
    if ! NG_PODMAN_OPTS="--dns $NG_DOGTAG_IP" start_server "$MIX" "$MIX_IP" \
            "$(ng_image)" ipa-replica-install -U --setup-ca --no-ntp \
            --server "$NG_DOGTAG.$DOMAIN" --domain "$DOMAIN" \
            --realm "$REALM" --ip-address "$MIX_IP" --principal admin \
            --admin-password "$ADMIN_PASSWORD"; then
        abort_scenario mixed "ipa-replica-install --setup-ca failed"
        return
    fi
    ng_kinit "$MIX" >/dev/null
    ng_kinit "$NG_DOGTAG" >/dev/null
    local fqdn=$MIX.$DOMAIN on_mix on_dogtag count_dogtag count_mix
    check "cn=CA of $MIX is hidden (phase-in)" \
        has_config "$NG_DOGTAG" "$fqdn" CA hiddenService
    check "cn=CA of $MIX carries ngCA" has_config "$NG_DOGTAG" "$fqdn" CA ngCA
    check "$NG_DOGTAG has no ngCA marker" \
        not has_config "$NG_DOGTAG" "$NG_DOGTAG.$DOMAIN" CA ngCA
    check "ipa-ca.$DOMAIN lists $NG_DOGTAG only" on "$NG_DOGTAG" \
        "out=\$(dig +short ipa-ca.$DOMAIN @127.0.0.1); \
        grep -qx '$NG_DOGTAG_IP' <<< \"\$out\" && \
        ! grep -qx '$MIX_IP' <<< \"\$out\""
    check "CRL generation stays on $NG_DOGTAG" \
        test "$(crlgen_status "$NG_DOGTAG")/$(crlgen_status "$MIX")" = \
        enabled/disabled
    mix_objects=1
    check "user added on $NG_DOGTAG" on "$NG_DOGTAG" \
        "ipa user-add $USER --first Wave --last Four >/dev/null"
    check "user replicated to $MIX" \
        wait_until 120 on "$MIX" "ipa user-show $USER >/dev/null 2>&1"
    check "user modified on $MIX" on "$MIX" \
        "ipa user-mod $USER --title=ng >/dev/null"
    check "change replicated to $NG_DOGTAG" wait_until 120 on "$NG_DOGTAG" \
        "ipa user-show $USER | grep -q 'Job Title: ng'"
    count_dogtag=$(on "$NG_DOGTAG" "ipa certprofile-find --sizelimit=0 \
        --pkey-only | grep -c 'Profile ID:'; ipa caacl-find --sizelimit=0 \
        --pkey-only | grep -c 'ACL name:'" | tr '\n' ' ')
    count_mix=$(on "$MIX" "ipa certprofile-find --sizelimit=0 --pkey-only \
        | grep -c 'Profile ID:'; ipa caacl-find --sizelimit=0 --pkey-only \
        | grep -c 'ACL name:'" | tr '\n' ' ')
    check "profiles and CA ACLs are the same ($count_dogtag)" \
        test "$count_dogtag" = "$count_mix"
    on "$NG_DOGTAG" "ipa service-add $SERVICE >/dev/null"
    wait_until 120 on "$MIX" "ipa service-show $SERVICE >/dev/null 2>&1"
    on_mix=$(issue_cert "$MIX" "$SERVICE@$REALM" "$NG_DOGTAG.$DOMAIN")
    on_dogtag=$(issue_cert "$NG_DOGTAG" "$SERVICE@$REALM" \
                "$NG_DOGTAG.$DOMAIN")
    mix_serials=("$on_mix" "$on_dogtag")
    check "certificate issued on $MIX" test -n "$on_mix"
    check "certificate issued on $NG_DOGTAG" test -n "$on_dogtag"
    check "$NG_DOGTAG shows the ng certificate" on "$NG_DOGTAG" \
        "ipa cert-show $on_mix >/dev/null"
    check "$MIX shows the Dogtag certificate" on "$MIX" \
        "ipa cert-show $on_dogtag >/dev/null"
    check "ng certificate revoked on $NG_DOGTAG" on "$NG_DOGTAG" \
        "ipa cert-revoke $on_mix --revocation-reason=4 >/dev/null"
    check "Dogtag certificate revoked on $MIX" on "$MIX" \
        "ipa cert-revoke $on_dogtag --revocation-reason=4 >/dev/null"
    local serial host
    for serial in "$on_mix" "$on_dogtag"; do
        for host in "$NG_DOGTAG" "$MIX"; do
            check "$host shows $serial revoked" \
                wait_until 120 cert_revoked "$host" "$serial"
            check "OCSP of $host: $serial revoked" \
                wait_until 120 ocsp_revoked "$MIX" "$host.$DOMAIN" "$serial"
        done
    done
    check "ipa-ca status of $MIX healthy" on "$MIX" \
        "ipa-ca status --json | python3 -c 'import json,sys; \
        sys.exit(0 if json.load(sys.stdin)[\"healthy\"] else 1)'"
    mix_cleanup_objects
    if ng_join_dogtag1_cleanup "$MIX"; then
        mix_joined=0
    else
        failures+=("dogtag1 cleanup")
    fi
    check "$NG_DOGTAG is alone again" on "$NG_DOGTAG" \
        "kinit admin >/dev/null <<< '$ADMIN_PASSWORD'; \
        test \"\$(ipa server-find --pkey-only | grep -c 'Server name:')\" = 1; \
        rc=\$?; kdestroy -A; exit \$rc"
    scenario_result mixed
    remove "$MIX"
}

# -- main ---------------------------------------------------------------------------

ng_lock
image=$(ng_image) || { echo "FAIL setup: the ng image $image is missing"; exit 1; }

if selected l2 || selected replica || selected client; then
    if ! build_test_image "$image"; then
        echo "FAIL setup: test layer build failed (see" \
             "$RESULTS/test-image-build.log)"
        status=1
    elif ! install_master; then
        for scenario in l2 replica client; do
            selected "$scenario" &&
                abort_scenario "$scenario" "$MASTER did not install"
        done
    else
        selected l2 && run_l2
        selected replica && run_replica
        selected client && run_client
    fi
    remove "$MASTER"
fi
selected mixed && run_mixed

echo "== results: $RESULTS"
exit $status
