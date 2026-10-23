#!/bin/bash
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# P1 install-ca acceptance (doc/ng/integration-plan.md 4.1):
#
#   a) ng1   first master with DNS (10.89.150.30): ipa-ca status, no Dogtag
#            ports, the certmonger tracking table, certificate issuance,
#            OCSP and CRL over HTTP, sysrestore ipa-ca, /root/cacert.p12
#   b) ng2   CA replica of ng1 (10.89.150.31): a certificate issued on ng2
#            is revoked on ng1, OCSP of both servers says revoked, only ng1
#            is CRL generation master
#   e)       ipa-server-install --uninstall on ng2 leaves no CA tracking
#            request and no /etc/ipa/ca
#   c) ngx1  externally signed CA, two steps with a throwaway OpenSSL root
#            (10.89.150.36), then certificate issuance
#   d) mix1  CA replica of dogtag1 (10.89.150.34, joins dogtag1): hidden
#            cn=CA with ngCA, ipa-ca DNS of dogtag1 lists dogtag1 only,
#            certificates issued on either server are shown and revoked on
#            the other; ends with the dogtag1 cleanup of plan 1.3
#
# usage: p1-install.sh [ng1|ng2|ngx1|mix1|all]   (default: all; ng2 runs
# a, b and e)
#
# Runs only podman commands on the host and takes the global test lock.
# Uses contrib/ng/acceptance/lib.sh (ng_lock, ng_require_memory,
# ng_start_server, ng_exec, ng_kinit, ng_join_dogtag1_cleanup, ng_rm,
# ng_image). On dogtag1 only the service wave4-p1/dogtag1.ipa.test and the
# certificates issued for it are created; they are revoked and deleted
# again before the cleanup.

set -u
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "${NG_ACCEPTANCE_LIB:-$here/lib.sh}" || {
    echo "FAIL setup: cannot load ${NG_ACCEPTANCE_LIB:-$here/lib.sh}"
    exit 1
}

REALM=IPA.TEST
DOMAIN=ipa.test
SUFFIX=dc=ipa,dc=test
ADMIN_PASSWORD='AdminSecret123!'
DM_PASSWORD='DMSecret123!'
DOGTAG=dogtag1
DOGTAG_IP=10.89.150.10
NG1=ng1
NG1_IP=10.89.150.30
NG2=ng2
NG2_IP=10.89.150.31
MIX=mix1
MIX_IP=10.89.150.34
NGX=ngx1
NGX_IP=10.89.150.36
TOKEN_DIR=/var/lib/ipa/ca/alias
LDAPI=ldapi://%2Frun%2Fslapd-IPA-TEST.socket
WAIT=300
what=${1:-all}
status=0
started=()
mix_joined=0
mix_objects=0
mix_serials=()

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

remove_started() {
    local name
    for name in "${started[@]}"; do
        ng_rm "$name" >/dev/null 2>&1
    done
    started=()
}

mix_cleanup_objects() {
    # wave4-* objects on dogtag1; every step tolerates missing objects
    local serial
    ng_kinit "$DOGTAG" >/dev/null 2>&1
    for serial in "${mix_serials[@]}"; do
        on "$DOGTAG" "ipa cert-revoke $serial --revocation-reason=4" \
            >/dev/null 2>&1
    done
    on "$DOGTAG" "ipa service-del wave4-p1/$DOGTAG.$DOMAIN >/dev/null 2>&1
        rm -f /tmp/wave4-*; kdestroy -A >/dev/null 2>&1; true"
    mix_serials=()
}

# shellcheck disable=SC2329  # trap handler
cleanup() {
    if [ "$mix_objects" = 1 ]; then
        mix_cleanup_objects
    fi
    if [ "$mix_joined" = 1 ]; then
        ng_join_dogtag1_cleanup "$MIX" >/dev/null 2>&1
    fi
    remove_started
}
trap cleanup EXIT

# -- shared helpers -------------------------------------------------------------

getcert_field() {  # getcert-output field
    sed -n "s/^[[:space:]]*$2: //p" <<< "$1" | head -1
}

config_strings() {  # container server service
    on "$1" "ldapsearch -LLL -o ldif-wrap=no -Y EXTERNAL -H '$LDAPI' \
        -b 'cn=$3,cn=$2,cn=masters,cn=ipa,cn=etc,$SUFFIX' -s base \
        ipaConfigString 2>/dev/null | sed -n 's/^ipaConfigString: //p' \
        | sort | tr '\n' ' '"
}

crl_generation_masters() {  # container
    on "$1" "ldapsearch -LLL -o ldif-wrap=no -Y EXTERNAL -H '$LDAPI' \
        -b 'cn=masters,cn=ipa,cn=etc,$SUFFIX' \
        '(&(cn=CA)(ipaConfigString=crlGenerationMaster))' dn 2>/dev/null \
        | sed -n 's/^dn: cn=CA,cn=\([^,]*\),.*/\1/p' | sort | tr '\n' ' '"
}

request_cert() {  # container principal subject-cn tag -> serial (hex)
    # the service is added on the server the request is made on
    on "$1" "ipa service-add $2 --force >/dev/null 2>&1
        openssl req -new -newkey rsa:2048 -nodes \
            -keyout /tmp/wave4-$4.key -out /tmp/wave4-$4.csr \
            -subj '/O=$REALM/CN=$3' >/dev/null 2>&1
        ipa cert-request /tmp/wave4-$4.csr --principal '$2' \
            --certificate-out /tmp/wave4-$4.pem 2>/dev/null \
            | sed -n 's/^ *Serial number (hex): //p'"
}

ocsp_status() {  # container cert-tag responder-url -> good|revoked|...
    on "$1" "openssl ocsp -issuer /etc/ipa/ca.crt -cert /tmp/wave4-$2.pem \
        -url '$3' -no_nonce 2>/dev/null \
        | sed -n 's/^\/tmp\/wave4-$2.pem: //p'"
}

wait_for() {  # seconds container shell-test
    local waited=0
    while [ $waited -lt "$1" ]; do
        if on "$2" "$3" >/dev/null 2>&1; then
            return 0
        fi
        sleep 10
        waited=$((waited + 10))
    done
    return 1
}

check_no_dogtag() {  # container
    check "$1: nothing listens on 8005/8009/8080/8443" "" \
        "$(on "$1" "ss -ltnH | awk '{print \$4}' \
            | grep -E ':(8005|8009|8080|8443)\$'")"
    check "$1: no Java process" "" \
        "$(on "$1" "pgrep -a java")"
}

check_ca_status() {  # container
    check "$1: ipa-ca status --json is healthy" "0 True" \
        "$(on "$1" "ipa-ca status --json > /tmp/status.json; echo \$? \
            \$(python3 -c 'import json; \
print(json.load(open(\"/tmp/status.json\"))[\"healthy\"])')")"
}

check_tracking() {  # container
    local name=$1 nick out pre post expected all
    for nick in 'auditSigningCert cert-pki-ca' 'ocspSigningCert cert-pki-ca' \
            'subsystemCert cert-pki-ca' 'caSigningCert cert-pki-ca'; do
        out=$(on "$name" "getcert list -d $TOKEN_DIR -n '$nick' 2>/dev/null")
        pre=$(getcert_field "$out" 'pre-save command')
        post=$(getcert_field "$out" 'post-save command')
        post=${post##*/}
        check "$name tracks '$nick'" \
            "MONITORING|dogtag-ipa-ca-renew-agent|stop_ipaca|renew_ca_cert" \
            "$(getcert_field "$out" status)|$(getcert_field "$out" CA)|${pre##*/}|${post%% *}"
    done
    out=$(on "$name" "getcert list -f /var/lib/ipa/ra-agent.pem 2>/dev/null")
    pre=$(getcert_field "$out" 'pre-save command')
    post=$(getcert_field "$out" 'post-save command')
    check "$name tracks the RA certificate" \
        "MONITORING|dogtag-ipa-ca-renew-agent|renew_ra_cert_pre|renew_ra_cert" \
        "$(getcert_field "$out" status)|$(getcert_field "$out" CA)|${pre##*/}|${post##*/}"
    # rows 1-5 plus HTTP, DS and KDC (plan 3.4); no Server-Cert cert-pki-ca
    # and no lightweight CA request
    expected=8
    all=$(on "$name" "getcert list 2>/dev/null")
    check "$name: 8 tracking requests" "$expected" \
        "$(grep -c '^Request ID' <<< "$all")"
    check "$name: no Server-Cert cert-pki-ca request" 0 \
        "$(grep -c "nickname='Server-Cert cert-pki-ca'" <<< "$all")"
    check "$name: no request on the Dogtag NSS database" 0 \
        "$(grep -c '/etc/pki/pki-tomcat/alias' <<< "$all")"
}

# -- a) ng1: first master ---------------------------------------------------------

run_ng1() {
    echo "== $NG1 ($NG1_IP): first master"
    if ! start "$NG1" "$NG1_IP" "$(ng_image)" ipa-server-install -U \
            -r "$REALM" -n "$DOMAIN" --setup-dns --no-forwarders --no-ntp \
            -a "$ADMIN_PASSWORD" -p "$DM_PASSWORD"; then
        failures+=("ipa-server-install failed")
        scenario_result "a) $NG1"
        return 1
    fi
    ng_kinit "$NG1" >/dev/null 2>&1
    check_ca_status "$NG1"
    check_no_dogtag "$NG1"
    check_tracking "$NG1"
    check "cn=CA carries ngCA, caRenewalMaster and crlGenerationMaster" \
        "caRenewalMaster crlGenerationMaster enabledService ngCA " \
        "$(config_strings "$NG1" "$NG1.$DOMAIN" CA | tr ' ' '\n' \
            | grep -v '^startOrder\|^$' | sort | tr '\n' ' ')"
    check "sysrestore ipa-ca installed" "installed = True" \
        "$(on "$NG1" "sed -n '/^\[ipa-ca\]/,/^\[/p' \
            /var/lib/ipa/sysrestore/sysrestore.state \
            | grep -m1 '^installed'")"
    check "/root/cacert.p12 is 0600 root" "600 root" \
        "$(on "$NG1" 'stat -c "%a %U" /root/cacert.p12')"
    check "/root/cacert.p12 opens with the DM password, 4 CA keys" 4 \
        "$(on "$NG1" "openssl pkcs12 -in /root/cacert.p12 \
            -passin pass:'$DM_PASSWORD' -nocerts -nodes 2>/dev/null \
            | grep -c 'BEGIN PRIVATE KEY'")"
    check "no Dogtag httpd proxy configuration" no \
        "$(on "$NG1" "test -e /etc/httpd/conf.d/ipa-pki-proxy.conf \
            && echo yes || echo no")"

    on "$NG1" "ipa host-add test.$DOMAIN --force >/dev/null 2>&1"
    local serial
    serial=$(request_cert "$NG1" "HTTP/test.$DOMAIN" "test.$DOMAIN" a)
    check "ipa cert-request for HTTP/test.$DOMAIN issues" yes \
        "$([ -n "$serial" ] && echo yes || echo no)"
    check "OCSP over http://ipa-ca.$DOMAIN/ca/ocsp" good \
        "$(ocsp_status "$NG1" a "http://ipa-ca.$DOMAIN/ca/ocsp")"
    wait_for $WAIT "$NG1" "curl -sf -o /tmp/crl.bin \
        http://ipa-ca.$DOMAIN/ipa/crl/MasterCRL.bin" || true
    check "MasterCRL.bin over HTTP is a CRL of the IPA CA" yes \
        "$(on "$NG1" "openssl crl -inform DER -in /tmp/crl.bin -noout \
            -CAfile /etc/ipa/ca.crt >/dev/null 2>&1 && echo yes || echo no")"
    scenario_result "a) $NG1"
}

# -- b) ng2: CA replica of ng1, e) uninstall ----------------------------------

run_ng2() {
    echo "== $NG2 ($NG2_IP): CA replica of $NG1"
    if ! NG_PODMAN_OPTS="--dns $NG1_IP" start "$NG2" "$NG2_IP" \
            "$(ng_image)" ipa-replica-install -U --setup-ca --no-ntp \
            --server "$NG1.$DOMAIN" --domain "$DOMAIN" --realm "$REALM" \
            --ip-address "$NG2_IP" --principal admin \
            --admin-password "$ADMIN_PASSWORD"; then
        failures+=("ipa-replica-install --setup-ca failed")
        scenario_result "b) $NG2"
        return 1
    fi
    ng_kinit "$NG1" >/dev/null 2>&1
    ng_kinit "$NG2" >/dev/null 2>&1
    check_ca_status "$NG2"
    check_no_dogtag "$NG2"
    check_tracking "$NG2"
    check "cn=CA of $NG2 is enabled with ngCA" "enabledService ngCA " \
        "$(config_strings "$NG2" "$NG2.$DOMAIN" CA | tr ' ' '\n' \
            | grep -E '^(enabledService|hiddenService|ngCA)$' | sort \
            | tr '\n' ' ')"
    check "only $NG1 is CRL generation master" "$NG1.$DOMAIN " \
        "$(crl_generation_masters "$NG2")"

    local serial
    on "$NG2" "ipa host-add test2.$DOMAIN --force >/dev/null 2>&1"
    serial=$(request_cert "$NG2" "HTTP/test2.$DOMAIN" "test2.$DOMAIN" b)
    check "$NG2 issues a certificate" yes \
        "$([ -n "$serial" ] && echo yes || echo no)"
    check "$NG1 revokes the certificate issued on $NG2" yes \
        "$(on "$NG1" "ipa cert-revoke $serial --revocation-reason=1 \
            >/dev/null 2>&1 && echo yes || echo no")"
    check "OCSP of $NG1 says revoked" revoked \
        "$(ocsp_status "$NG2" b "http://$NG1.$DOMAIN/ca/ocsp")"
    check "OCSP of $NG2 says revoked" revoked \
        "$(ocsp_status "$NG2" b "http://$NG2.$DOMAIN/ca/ocsp")"
    scenario_result "b) $NG2"

    echo "== $NG2: ipa-server-install --uninstall"
    check "uninstall succeeded" 0 \
        "$(on "$NG2" "ipa-server-install --uninstall -U \
            >/tmp/uninstall.log 2>&1; echo \$?")"
    check "no tracking request on the CA token or the RA files" 0 \
        "$(on "$NG2" "getcert list 2>/dev/null | grep -c \
            -e '$TOKEN_DIR' -e '/var/lib/ipa/ra-agent'")"
    check "/etc/ipa/ca is gone" no \
        "$(on "$NG2" "test -e /etc/ipa/ca && echo yes || echo no")"
    check "/var/lib/ipa/ca is gone" no \
        "$(on "$NG2" "test -e /var/lib/ipa/ca && echo yes || echo no")"
    check "$NG2 is no longer a CA server" "" \
        "$(on "$NG1" "ipa server-role-find --role 'CA server' \
            --status enabled 2>/dev/null \
            | sed -n 's/^ *Server name: //p' | grep -x '$NG2.$DOMAIN'")"
    scenario_result "e) $NG2 uninstall"
}

# -- c) ngx1: externally signed CA ---------------------------------------------

run_ngx1() {
    echo "== $NGX ($NGX_IP): externally signed CA"
    if ! start "$NGX" "$NGX_IP" "$(ng_image)" ipa-server-install -U \
            -r "$REALM" -n "$DOMAIN" --no-ntp -a "$ADMIN_PASSWORD" \
            -p "$DM_PASSWORD" --external-ca; then
        failures+=("ipa-server-install --external-ca (step 1) failed")
        scenario_result "c) $NGX"
        return 1
    fi
    check "step 1 wrote /root/ipa.csr" yes \
        "$(on "$NGX" "openssl req -in /root/ipa.csr -noout -verify \
            >/dev/null 2>&1 && echo yes || echo no")"
    check "step 1 left the sysrestore marker" "external_ca_step = 1" \
        "$(on "$NGX" "sed -n '/^\[ipa-ca\]/,/^\[/p' \
            /var/lib/ipa/sysrestore/sysrestore.state \
            | grep -m1 '^external_ca_step'")"
    # a throwaway root signs the CSR (container/tests/generate-external-ca.sh)
    on "$NGX" "cd /tmp && openssl req -x509 -newkey rsa:2048 -nodes \
            -keyout wave4-root.key -out wave4-root.crt -days 3650 \
            -subj '/CN=wave4 External Root' \
            -addext 'basicConstraints=critical,CA:TRUE' \
            -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1
        printf '%s\n' 'basicConstraints=critical,CA:TRUE' \
            'keyUsage=critical,digitalSignature,nonRepudiation,keyCertSign,cRLSign' \
            'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid' \
            > wave4-ext.cnf
        openssl x509 -req -in /root/ipa.csr -CA wave4-root.crt \
            -CAkey wave4-root.key -CAcreateserial -days 3000 \
            -extfile wave4-ext.cnf -out wave4-ipa.crt >/dev/null 2>&1"
    check "step 2 succeeded" 0 \
        "$(on "$NGX" "ipa-server-install -U -r $REALM -n $DOMAIN --no-ntp \
            -a '$ADMIN_PASSWORD' -p '$DM_PASSWORD' \
            --external-cert-file=/tmp/wave4-ipa.crt \
            --external-cert-file=/tmp/wave4-root.crt >/tmp/step2.log 2>&1; \
            echo \$?")"
    ng_kinit "$NGX" >/dev/null 2>&1
    check_ca_status "$NGX"
    check "the IPA CA is signed by the external root" \
        "issuer=CN=wave4 External Root" \
        "$(on "$NGX" "certutil -L -d $TOKEN_DIR -a \
            -n 'caSigningCert cert-pki-ca' | openssl x509 -noout -issuer \
            | sed 's/ = /=/g'")"
    check "/etc/ipa/ca.crt holds the CA and the external root" 2 \
        "$(on "$NGX" "grep -c 'BEGIN CERTIFICATE' /etc/ipa/ca.crt")"
    on "$NGX" "ipa host-add test.$DOMAIN --force >/dev/null 2>&1"
    local serial
    serial=$(request_cert "$NGX" "HTTP/test.$DOMAIN" "test.$DOMAIN" c)
    check "ipa cert-request issues under the externally signed CA" yes \
        "$([ -n "$serial" ] && echo yes || echo no)"
    check "the issued certificate chains to the external root" yes \
        "$(on "$NGX" "openssl verify -CAfile /etc/ipa/ca.crt \
            /tmp/wave4-c.pem >/dev/null 2>&1 && echo yes || echo no")"
    scenario_result "c) $NGX"
}

# -- d) mix1: CA replica of dogtag1 ---------------------------------------------

run_mix1() {
    echo "== $MIX ($MIX_IP): CA replica of $DOGTAG"
    mix_joined=1
    mix_objects=1
    if ! NG_PODMAN_OPTS="--dns $DOGTAG_IP" start "$MIX" "$MIX_IP" \
            "$(ng_image)" ipa-replica-install -U --setup-ca --no-ntp \
            --server "$DOGTAG.$DOMAIN" --domain "$DOMAIN" --realm "$REALM" \
            --ip-address "$MIX_IP" --principal admin \
            --admin-password "$ADMIN_PASSWORD"; then
        failures+=("ipa-replica-install --setup-ca against $DOGTAG failed")
        scenario_result "d) $MIX"
        return 1
    fi
    ng_kinit "$MIX" >/dev/null 2>&1
    ng_kinit "$DOGTAG" >/dev/null 2>&1
    check_ca_status "$MIX"
    check_no_dogtag "$MIX"
    check "cn=CA of $MIX is hidden and carries ngCA" "hiddenService ngCA " \
        "$(config_strings "$MIX" "$MIX.$DOMAIN" CA | tr ' ' '\n' \
            | grep -E '^(enabledService|hiddenService|ngCA)$' | sort \
            | tr '\n' ' ')"
    check "$DOGTAG sees the hidden ng CA" yes \
        "$(config_strings "$DOGTAG" "$MIX.$DOMAIN" CA \
            | grep -q hiddenService && echo yes || echo no)"
    check "$MIX is not CRL generation master" "" \
        "$(crl_generation_masters "$MIX")"
    check "ipa-ca.$DOMAIN of $DOGTAG lists $DOGTAG only" "$DOGTAG_IP" \
        "$(on "$MIX" "dig +short ipa-ca.$DOMAIN A @$DOGTAG_IP" \
            | sort | tr '\n' ' ' | sed 's/ $//')"
    check_tracking "$MIX"

    local principal=wave4-p1/$DOGTAG.$DOMAIN serial_mix serial_dogtag
    # issued on the ng replica, shown and revoked on dogtag1
    serial_mix=$(request_cert "$MIX" "$principal" "$DOGTAG.$DOMAIN" d1)
    [ -n "$serial_mix" ] && mix_serials+=("$serial_mix")
    check "$MIX issues a certificate" yes \
        "$([ -n "$serial_mix" ] && echo yes || echo no)"
    check "$DOGTAG shows the certificate issued on $MIX" yes \
        "$(on "$DOGTAG" "ipa cert-show $serial_mix >/dev/null 2>&1 \
            && echo yes || echo no")"
    check "$DOGTAG revokes the certificate issued on $MIX" yes \
        "$(on "$DOGTAG" "ipa cert-revoke $serial_mix --revocation-reason=4 \
            >/dev/null 2>&1 && echo yes || echo no")"
    check "OCSP of $MIX says revoked" revoked \
        "$(ocsp_status "$MIX" d1 "http://$MIX.$DOMAIN/ca/ocsp")"
    # issued on dogtag1, shown and revoked on the ng replica
    serial_dogtag=$(request_cert "$DOGTAG" "$principal" "$DOGTAG.$DOMAIN" d2)
    [ -n "$serial_dogtag" ] && mix_serials+=("$serial_dogtag")
    check "$DOGTAG issues a certificate" yes \
        "$([ -n "$serial_dogtag" ] && echo yes || echo no)"
    check "$MIX shows the certificate issued on $DOGTAG" yes \
        "$(on "$MIX" "ipa cert-show $serial_dogtag >/dev/null 2>&1 \
            && echo yes || echo no")"
    check "$MIX revokes the certificate issued on $DOGTAG" yes \
        "$(on "$MIX" "ipa cert-revoke $serial_dogtag --revocation-reason=4 \
            >/dev/null 2>&1 && echo yes || echo no")"
    check "OCSP of $DOGTAG says revoked" revoked \
        "$(ocsp_status "$DOGTAG" d2 "http://$DOGTAG.$DOMAIN/ca/ocsp")"

    mix_cleanup_objects
    mix_objects=0
    scenario_result "d) $MIX"
}

ng_lock
case "$what" in
    ng1) run_ng1 ;;
    ng2) run_ng1 && run_ng2 ;;
    ngx1) run_ngx1 ;;
    mix1) run_mix1 ;;
    all)
        run_ng1 && run_ng2
        remove_started
        run_ngx1
        remove_started
        run_mix1
        ;;
    *) echo "usage: $0 [ng1|ng2|ngx1|mix1|all]"; exit 2 ;;
esac
exit $status
