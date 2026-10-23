#!/bin/bash
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# P2 install-kra-acme-custodia acceptance (doc/ng/integration-plan.md 4.2):
#
#   ngkra1   ng first master with --setup-kra (10.89.150.37): vault
#            archive/retrieve round trip, certmonger rows 6-8 of the
#            tracking table, cn=KRA with ngCA, sysrestore kra_installed,
#            /root/kracert.p12 opens with the DM password and holds the
#            three KRA keys
#   mixkra1  ng CA+KRA replica of dogtag1 (10.89.150.38, joins dogtag1):
#            hidden cn=KRA with ngCA; vaults archived on one server are
#            retrieved on the other; an LWCA created on dogtag1 reaches the
#            ng token (worker key sync), an LWCA created on the ng replica
#            issues on dogtag1 (Dogtag's ipa-pki-retrieve-key fetches the
#            key from the ng Custodia handler)
#
# usage: p2-kra.sh [ngkra1|mixkra1|all]   (default: all)
#
# Runs only podman commands on the host and takes the global test lock.
# Uses contrib/ng/acceptance/lib.sh (ng_lock, ng_require_memory,
# ng_start_server, ng_exec, ng_kinit, ng_join_dogtag1_cleanup, ng_rm,
# ng_image). The mixkra1 scenario creates only wave4-* objects on dogtag1
# (vaults wave4-v1/v2, LWCAs wave4-lwca1/2, the service
# wave4-svc/dogtag1.ipa.test and the CA ACL wave4-acl that allows it the
# LWCA), revokes the certificate it issued, deletes them again and ends
# with the dogtag1 cleanup of integration plan 1.3.

set -u
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "${NG_ACCEPTANCE_LIB:-$here/lib.sh}" || {
    echo "FAIL setup: cannot load ${NG_ACCEPTANCE_LIB:-$here/lib.sh}"
    exit 1
}

REALM=IPA.TEST
DOMAIN=ipa.test
ADMIN_PASSWORD='AdminSecret123!'
DM_PASSWORD='DMSecret123!'
DOGTAG=dogtag1
DOGTAG_IP=10.89.150.10
KRA1=ngkra1
KRA1_IP=10.89.150.37
MIX=mixkra1
MIX_IP=10.89.150.38
TOKEN_DIR=/var/lib/ipa/ca/alias
LWCA_WAIT=600
what=${1:-all}
status=0
started=()
mix_joined=0
mix_objects=0
issued_serial=""

failures=()
check() {  # description expected actual
    if [ "$2" == "$3" ]; then
        echo "  ok   $1"
    else
        echo "  FAIL $1: expected [$2] got [$3]"
        failures+=("$1")
    fi
}

scenario_result() {  # name
    if [ ${#failures[@]} -eq 0 ]; then
        echo "PASS $1"
    else
        echo "FAIL $1: ${failures[*]}"
        status=1
    fi
    failures=()
}

on() {  # container shell-command
    local name=$1
    shift
    ng_exec "$name" bash -c "$*"
}

start() {  # name ip image args...
    ng_require_memory 2500 || return 1
    started+=("$1")
    ng_start_server "$@"
}

mix_cleanup_objects() {
    # wave4-* objects; every step tolerates objects that do not exist
    ng_kinit "$DOGTAG" >/dev/null 2>&1
    if [ -n "$issued_serial" ]; then
        on "$DOGTAG" "ipa cert-revoke $issued_serial --revocation-reason=4 \
            --ca wave4-lwca2" >/dev/null 2>&1
    fi
    # shellcheck disable=SC2016  # expanded in the container
    on "$DOGTAG" 'for v in wave4-v1 wave4-v2; do
            ipa vault-del "$v" >/dev/null 2>&1; done
        ipa caacl-del wave4-acl >/dev/null 2>&1
        ipa service-del wave4-svc/dogtag1.ipa.test >/dev/null 2>&1
        for c in wave4-lwca1 wave4-lwca2; do
            ipa ca-disable "$c" >/dev/null 2>&1
            ipa ca-del "$c" >/dev/null 2>&1
        done
        rm -f /tmp/wave4-*; kdestroy -A >/dev/null 2>&1; true'
}

# shellcheck disable=SC2329  # trap handler
cleanup() {
    if [ "$mix_objects" = 1 ]; then
        mix_cleanup_objects
    fi
    if [ "$mix_joined" = 1 ]; then
        ng_join_dogtag1_cleanup "$MIX" >/dev/null 2>&1
    fi
    for name in "${started[@]}"; do
        ng_rm "$name" >/dev/null 2>&1
    done
}
trap cleanup EXIT

# -- shared assertions ----------------------------------------------------------

getcert_field() {  # getcert-output field
    sed -n "s/^[[:space:]]*$2: //p" <<< "$1" | head -1
}

check_kra_tracking() {  # container
    local name=$1 nick out pre post
    for nick in 'auditSigningCert cert-pki-kra' 'transportCert cert-pki-kra' \
            'storageCert cert-pki-kra'; do
        out=$(on "$name" "getcert list -d $TOKEN_DIR -n '$nick' 2>/dev/null")
        pre=$(getcert_field "$out" 'pre-save command')
        post=$(getcert_field "$out" 'post-save command')
        post=${post##*/}
        check "$name tracks '$nick'" \
            "MONITORING|dogtag-ipa-ca-renew-agent|stop_ipaca|renew_ca_cert" \
            "$(getcert_field "$out" status)|$(getcert_field "$out" CA)|${pre##*/}|${post%% *}"
    done
}

ldap_config_strings() {  # container server service
    on "$1" "ldapsearch -LLL -o ldif-wrap=no -Y EXTERNAL \
        -H ldapi://%2Frun%2Fslapd-IPA-TEST.socket \
        -b 'cn=$3,cn=$2,cn=masters,cn=ipa,cn=etc,dc=ipa,dc=test' -s base \
        ipaConfigString 2>/dev/null | sed -n 's/^ipaConfigString: //p' \
        | sort | tr '\n' ' '"
}

vault_roundtrip() {  # archive-on retrieve-on vault -> "same" or a reason
    local data got
    data=$(head -c 48 /dev/urandom | base64 -w0)
    on "$1" "ipa vault-add $3 --type standard" >/dev/null 2>&1 || {
        echo "vault-add on $1 failed"; return; }
    on "$1" "ipa vault-archive $3 --data '$data'" >/dev/null 2>&1 || {
        echo "vault-archive on $1 failed"; return; }
    got=$(on "$2" "ipa vault-retrieve $3 --out /tmp/wave4-$3.out \
        >/dev/null 2>&1 && base64 -w0 /tmp/wave4-$3.out; \
        rm -f /tmp/wave4-$3.out")
    if [ "$got" = "$data" ]; then
        echo same
    else
        echo "vault-retrieve on $2 returned other data"
    fi
}

# -- ngkra1: first master with a KRA ------------------------------------------

run_ngkra1() {
    echo "== $KRA1 ($KRA1_IP): first master with --setup-kra"
    if ! start "$KRA1" "$KRA1_IP" "$(ng_image)" ipa-server-install -U \
            -r "$REALM" -n "$DOMAIN" --no-ntp -a "$ADMIN_PASSWORD" \
            -p "$DM_PASSWORD" --setup-kra; then
        failures+=("ipa-server-install --setup-kra failed")
        scenario_result "$KRA1"
        return
    fi
    ng_kinit "$KRA1" >/dev/null 2>&1

    check "vault archive/retrieve round trip" same \
        "$(vault_roundtrip "$KRA1" "$KRA1" wave4-k1)"
    check "vaultconfig-show returns the token's transport certificate" \
        "$(on "$KRA1" "certutil -L -d $TOKEN_DIR -r \
            -n 'transportCert cert-pki-kra' | sha256sum")" \
        "$(on "$KRA1" "ipa vaultconfig-show --transport-out=/tmp/t.pem \
            >/dev/null 2>&1; openssl x509 -in /tmp/t.pem -outform DER \
            | sha256sum; rm -f /tmp/t.pem")"
    check_kra_tracking "$KRA1"
    check "cn=KRA is enabled and carries ngCA" "enabledService ngCA " \
        "$(ldap_config_strings "$KRA1" "$KRA1.$DOMAIN" KRA \
            | tr ' ' '\n' | grep -E '^(enabledService|ngCA)$' | sort \
            | tr '\n' ' ')"
    check "sysrestore ipa-ca kra_installed" "kra_installed = True" \
        "$(on "$KRA1" "sed -n '/^\[ipa-ca\]/,/^\[/p' \
            /var/lib/ipa/sysrestore/sysrestore.state \
            | grep -m1 '^kra_installed'")"
    check "/root/kracert.p12 is 0600 root" "600 root" \
        "$(on "$KRA1" 'stat -c "%a %U" /root/kracert.p12')"
    check "/root/kracert.p12 holds the three KRA keys" 3 \
        "$(on "$KRA1" "openssl pkcs12 -in /root/kracert.p12 \
            -passin pass:'$DM_PASSWORD' -nocerts -nodes -info 2>&1 \
            | grep -c -E 'friendlyName: (transport|storage|auditSigning)Cert \
cert-pki-kra'")"
    check "no Dogtag services" "" \
        "$(on "$KRA1" "ss -ltnH | awk '{print \$4}' \
            | grep -E ':(8005|8009|8080|8443)\$'")"
    on "$KRA1" "ipa vault-del wave4-k1 >/dev/null 2>&1"
    scenario_result "$KRA1"
}

# -- mixkra1: ng CA+KRA replica of dogtag1 -------------------------------------

lwca_id() {  # container name
    on "$1" "ipa ca-show $2 --raw 2>/dev/null | sed -n 's/^ *ipacaid: //p'"
}

run_mixkra1() {
    echo "== $MIX ($MIX_IP): CA+KRA replica of $DOGTAG"
    mix_joined=1
    mix_objects=1
    if ! NG_PODMAN_OPTS="--dns $DOGTAG_IP" start "$MIX" "$MIX_IP" \
            "$(ng_image)" ipa-replica-install -U --setup-ca --setup-kra \
            --no-ntp --server "$DOGTAG.$DOMAIN" --domain "$DOMAIN" \
            --realm "$REALM" --ip-address "$MIX_IP" --principal admin \
            --admin-password "$ADMIN_PASSWORD"; then
        failures+=("ipa-replica-install --setup-ca --setup-kra failed")
        scenario_result "$MIX"
        return
    fi
    ng_kinit "$MIX" >/dev/null 2>&1
    ng_kinit "$DOGTAG" >/dev/null 2>&1

    check "cn=KRA of $MIX is hidden and carries ngCA" "hiddenService ngCA " \
        "$(ldap_config_strings "$MIX" "$MIX.$DOMAIN" KRA | tr ' ' '\n' \
            | grep -E '^(enabledService|hiddenService|ngCA)$' | sort \
            | tr '\n' ' ')"
    check "cn=CA of $MIX is hidden" yes \
        "$(ldap_config_strings "$MIX" "$MIX.$DOMAIN" CA \
            | grep -q hiddenService && echo yes || echo no)"
    check "$DOGTAG sees the hidden ng KRA" yes \
        "$(ldap_config_strings "$DOGTAG" "$MIX.$DOMAIN" KRA \
            | grep -q hiddenService && echo yes || echo no)"
    check_kra_tracking "$MIX"
    check "$MIX has the KRA transport certificate of $DOGTAG" \
        "$(on "$DOGTAG" "certutil -L -d /etc/pki/pki-tomcat/alias -r \
            -n 'transportCert cert-pki-kra' | sha256sum")" \
        "$(on "$MIX" "certutil -L -d $TOKEN_DIR -r \
            -n 'transportCert cert-pki-kra' | sha256sum")"

    check "vault archived on $DOGTAG is retrieved on $MIX" same \
        "$(vault_roundtrip "$DOGTAG" "$MIX" wave4-v1)"
    check "vault archived on $MIX is retrieved on $DOGTAG" same \
        "$(vault_roundtrip "$MIX" "$DOGTAG" wave4-v2)"

    # LWCA created on the Dogtag master reaches the ng token
    on "$DOGTAG" "ipa ca-add wave4-lwca1 --subject 'CN=wave4-lwca1,O=$REALM' \
        >/dev/null 2>&1"
    local id1 present=no waited=0 status_json
    id1=$(lwca_id "$DOGTAG" wave4-lwca1)
    while [ -n "$id1" ] && [ $waited -lt $LWCA_WAIT ]; do
        status_json=$(on "$MIX" "ipa-ca lwca key-status --json 2>/dev/null")
        present=$(python3 -c '
import json, sys
try:
    rows = json.loads(sys.stdin.read())["authorities"]
except ValueError:
    rows = []
print("yes" if any(r["id"] == sys.argv[1] and r["key_present"]
                   for r in rows) else "no")' "$id1" <<< "$status_json")
        [ "$present" = yes ] && break
        sleep 20
        waited=$((waited + 20))
    done
    check "LWCA wave4-lwca1 ($id1) key synced to $MIX" yes "$present"

    # LWCA created on the ng replica issues on the Dogtag master
    on "$MIX" "ipa ca-add wave4-lwca2 --subject 'CN=wave4-lwca2,O=$REALM' \
        >/dev/null 2>&1"
    on "$DOGTAG" "ipa service-add wave4-svc/$DOGTAG.$DOMAIN --force \
            >/dev/null 2>&1
        ipa caacl-add wave4-acl >/dev/null 2>&1
        ipa caacl-add-ca wave4-acl --cas wave4-lwca2 >/dev/null 2>&1
        ipa caacl-add-profile wave4-acl --certprofiles caIPAserviceCert \
            >/dev/null 2>&1
        ipa caacl-add-service wave4-acl \
            --services wave4-svc/$DOGTAG.$DOMAIN >/dev/null 2>&1
        openssl req -new -newkey rsa:2048 -nodes \
            -keyout /tmp/wave4-svc.key -out /tmp/wave4-svc.csr \
            -subj '/O=$REALM/CN=$DOGTAG.$DOMAIN' >/dev/null 2>&1"
    local issued="" waited2=0
    while [ $waited2 -lt $LWCA_WAIT ]; do
        issued=$(on "$DOGTAG" "ipa cert-request /tmp/wave4-svc.csr \
            --principal wave4-svc/$DOGTAG.$DOMAIN --ca wave4-lwca2 \
            2>/dev/null | sed -n 's/^ *Serial number (hex): //p'")
        [ -n "$issued" ] && break
        sleep 20
        waited2=$((waited2 + 20))
    done
    issued_serial=$issued
    check "$DOGTAG issues with the LWCA created on $MIX" yes \
        "$([ -n "$issued" ] && echo yes || echo no)"
    if [ -n "$issued" ]; then
        check "$MIX shows the certificate issued by $DOGTAG" yes \
            "$(on "$MIX" "ipa cert-show $issued --ca wave4-lwca2 \
                >/dev/null 2>&1 && echo yes || echo no")"
    fi

    mix_cleanup_objects
    mix_objects=0
    issued_serial=""
    scenario_result "$MIX"
}

ng_lock
case "$what" in
    ngkra1) run_ngkra1 ;;
    mixkra1) run_mixkra1 ;;
    all)
        run_ngkra1
        for name in "${started[@]}"; do ng_rm "$name" >/dev/null 2>&1; done
        started=()
        run_mixkra1
        ;;
    *) echo "usage: $0 [ngkra1|mixkra1|all]"; exit 2 ;;
esac
exit $status
