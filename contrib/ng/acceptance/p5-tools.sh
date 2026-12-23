#!/bin/bash
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# P5 tools-renewal acceptance (doc/ng/integration-plan.md 4.5):
#
#   renewal   (a) ngtool1 (ng first master with KRA, 10.89.150.39): renewal
#             of every system certificate (tracking table 3.4):
#             MONITORING, new serial, cn=ca_renewal updated for the shared
#             certificates
#   cacert    (b) ipa-cacert-manage renew --self-signed: new notAfter > old
#             (C-P0-3); renew --external-ca in two steps with an OpenSSL root
#   certfix   (c) ipa-cert-fix after the system and RA certificates were
#             re-issued with ipa-ca offline-sign --backdate so that they
#             expire within ipa-cert-fix's two-week window (offline-sign
#             never writes an already expired certificate; no clock travel):
#             renewed, services run again
#   acme      (d) ipa-acme-manage enable|status|disable, pruning --enable
#             --cron reflected in ipa-ca pruning show
#   backup    (f) ipa-backup + ipa-restore with a vault and a revoked
#             certificate intact
#   crlgen    (e) ngtool2 (10.89.150.40) FreeIPA 4.13.4 first master (Dogtag
#             CRL generator) + ngtool1 ng CA replica of it: R-C2 (Dogtag ->
#             ng, the CRL number continues) and R-C1 (ng -> Dogtag, a
#             revocation made on ngtool1 is on the next Dogtag CRL,
#             ipa-ca crl-verify ok)
#
# usage: p5-tools.sh [renewal|cacert|certfix|acme|backup|crlgen|all]
#        (default: all; renewal..backup share one ngtool1 master, crlgen
#        runs in its own topology after ngtool1 was removed)
#
# Runs only podman commands on the host and never touches dogtag1 or
# webui1. Uses contrib/ng/acceptance/lib.sh (ng_lock, ng_require_memory,
# ng_start_server, ng_exec, ng_kinit, ng_rm, ng_image; NG_PODMAN_OPTS for the
# replica's DNS server); removes its containers and volumes on exit.

set -u
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "${NG_ACCEPTANCE_LIB:-$here/lib.sh}" || {
    echo "FAIL setup: cannot load ${NG_ACCEPTANCE_LIB:-$here/lib.sh}"
    exit 1
}

LEGACY_IMAGE=${LEGACY_IMAGE:-quay.io/freeipa/freeipa-server:almalinux-10}
TOOL1=ngtool1
TOOL1_IP=10.89.150.39
TOOL2=ngtool2
TOOL2_IP=10.89.150.40
REALM=IPA.TEST
DOMAIN=ipa.test
SUFFIX=dc=ipa,dc=test
ADMIN_PASSWORD='AdminSecret123!'
DM_PASSWORD='DMSecret123!'
TOKEN=/var/lib/ipa/ca/alias
LDAPI="ldapi://%2Frun%2Fslapd-IPA-TEST.socket"
what=${1:-all}
status=0
started=()

cleanup() {
    local name
    for name in "${started[@]}"; do
        ng_rm "$name" >/dev/null 2>&1
    done
}
trap cleanup EXIT

failures=()
check() {  # description expected actual
    if [ "$2" == "$3" ]; then
        echo "  ok   $1"
    else
        echo "  FAIL $1: expected [$2] got [$3]"
        failures+=("$1")
    fi
}

check_true() {  # description command (run on the host shell)
    if eval "$2"; then
        echo "  ok   $1"
    else
        echo "  FAIL $1"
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

start() {  # name ip image install-args...
    ng_require_memory 2500 || return 1
    started+=("$1")
    ng_start_server "$@"
}

remove() {  # name
    local name=$1 kept=() n
    ng_rm "$name" >/dev/null 2>&1
    for n in "${started[@]}"; do
        [ "$n" = "$name" ] || kept+=("$n")
    done
    started=("${kept[@]}")
}

# -- helpers running inside a container ---------------------------------------

token_field() {  # container nickname field
    on "$1" "ipa-ca token show '$2' --json" | python3 -c \
        "import json,sys; print(json.load(sys.stdin)['$3'])"
}

file_serial() {  # container path
    on "$1" "openssl x509 -in '$2' -noout -serial | cut -d= -f2"
}

ds_serial() {  # container
    on "$1" "certutil -L -d /etc/dirsrv/slapd-IPA-TEST -n Server-Cert -a \
        | openssl x509 -noout -serial | cut -d= -f2"
}

request_id() {  # container getcert-selection-arguments
    on "$1" "getcert list $2" | sed -n "s/^Request ID '\(.*\)':$/\1/p" \
        | head -1
}

request_status() {  # container request-id
    on "$1" "getcert list -i '$2'" | sed -n 's/^\tstatus: //p'
}

wait_monitoring() {  # container request-id
    local i state
    for i in $(seq 1 60); do
        state=$(request_status "$1" "$2")
        case "$state" in
            MONITORING|CA_REJECTED|CA_UNREACHABLE|CA_UNCONFIGURED|NEED_GUIDANCE)
                echo "$state"
                return 0;;
        esac
        sleep 5
    done
    echo "${state:-unknown}"
}

renewal_entry_serial() {  # container nickname
    on "$1" "ldapsearch -LLL -o ldif-wrap=no -Y EXTERNAL -H '$LDAPI' \
        -b 'cn=$2,cn=ca_renewal,cn=ipa,cn=etc,$SUFFIX' -s base \
        userCertificate 2>/dev/null" | python3 -c '
import base64, sys
from cryptography import x509
for line in sys.stdin:
    if line.lower().startswith("usercertificate"):
        der = base64.b64decode(line.split("::", 1)[1].strip())
        print("%X" % x509.load_der_x509_certificate(der).serial_number)
        break
'
}

hex_upper() {  # value: 0x1f or 1F -> 1F
    python3 -c "import sys; v=sys.argv[1]; print('%X' % int(v, 16))" "$1"
}

# -- (a) getcert resubmit of every tracked system certificate -----------------

resubmit_one() {  # label selection serial-command shared-nickname
    local label=$1 selection=$2 serial_cmd=$3 shared=$4
    local id old new state
    id=$(request_id "$TOOL1" "$selection")
    if [ -z "$id" ]; then
        check "$label tracked" yes no
        return
    fi
    old=$(hex_upper "$(eval "$serial_cmd")")
    if [ "$label" = "caSigningCert cert-pki-ca" ]; then
        check "renew IPA CA with existing signing key" 0 \
            "$(on "$TOOL1" 'ipa-cacert-manage renew --self-signed >/root/p5-ca.log 2>&1; echo $?')"
        check "refresh local CA trust" 0 \
            "$(on "$TOOL1" 'ipa-certupdate >/root/p5-trust.log 2>&1; echo $?')"
        check "previous RA still verifies" 0 \
            "$(on "$TOOL1" 'openssl verify -CAfile /etc/ipa/ca.crt /var/lib/ipa/ra-agent.pem >/dev/null; echo $?')"
        check "CA tracking profile preserved" caCACert \
            "$(on "$TOOL1" "getcert list -i '$id'" | awk '/profile:/ {print $2}')"
    else
        on "$TOOL1" "getcert resubmit -i '$id'" >/dev/null
    fi
    sleep 5
    state=$(wait_monitoring "$TOOL1" "$id")
    check "$label: resubmit reaches MONITORING" MONITORING "$state"
    new=$(hex_upper "$(eval "$serial_cmd")")
    check_true "$label: new serial ($old -> $new)" "[ '$old' != '$new' ]"
    if [ -n "$shared" ]; then
        check "$label: cn=ca_renewal holds the new certificate" "$new" \
            "$(renewal_entry_serial "$TOOL1" "$shared")"
    fi
}

run_renewal() {
    echo "== (a) renewal on $TOOL1"
    local nick
    for nick in 'auditSigningCert cert-pki-ca' 'ocspSigningCert cert-pki-ca' \
            'subsystemCert cert-pki-ca' 'caSigningCert cert-pki-ca' \
            'auditSigningCert cert-pki-kra' 'transportCert cert-pki-kra' \
            'storageCert cert-pki-kra'; do
        resubmit_one "$nick" "-d $TOKEN -n '$nick'" \
            "token_field $TOOL1 '$nick' serial" "$nick"
    done
    resubmit_one "IPA RA" "-f /var/lib/ipa/ra-agent.pem" \
        "file_serial $TOOL1 /var/lib/ipa/ra-agent.pem" ipaCert
    resubmit_one "HTTP" "-f /var/lib/ipa/certs/httpd.crt" \
        "file_serial $TOOL1 /var/lib/ipa/certs/httpd.crt" ""
    resubmit_one "LDAP" "-d /etc/dirsrv/slapd-IPA-TEST -n Server-Cert" \
        "ds_serial $TOOL1" ""
    resubmit_one "KDC" "-f /var/kerberos/krb5kdc/kdc.crt" \
        "file_serial $TOOL1 /var/kerberos/krb5kdc/kdc.crt" ""
    check "no Server-Cert cert-pki-ca tracking" "" \
        "$(request_id "$TOOL1" "-d $TOKEN -n 'Server-Cert cert-pki-ca'")"
    check "ipa-ca status healthy" 0 \
        "$(on "$TOOL1" 'ipa-ca status --json >/dev/null; echo $?')"
    scenario_result "renewal"
}

# -- (b) ipa-cacert-manage renew ---------------------------------------------

write_external_root() {  # container: root CA in /root/p5root
    on "$TOOL1" 'set -e; mkdir -p /root/p5root; cd /root/p5root
        openssl req -x509 -newkey rsa:3072 -nodes -keyout root.key \
            -out root.pem -days 3650 -subj "/O=P5 Test/CN=P5 External Root" \
            -addext basicConstraints=critical,CA:true \
            -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
        cat > ext.cnf <<EOF
[ v3_ca ]
basicConstraints = critical, CA:true
keyUsage = critical, digitalSignature, nonRepudiation, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF'
}

run_cacert() {
    echo "== (b) ipa-cacert-manage on $TOOL1"
    local old new issuer
    old=$(token_field "$TOOL1" 'caSigningCert cert-pki-ca' not_after)
    check "renew --self-signed" 0 \
        "$(on "$TOOL1" "ipa-cacert-manage renew --self-signed \
            >/root/p5-renew.log 2>&1; echo \$?")"
    new=$(token_field "$TOOL1" 'caSigningCert cert-pki-ca' not_after)
    # C-P0-3: the renewed CA certificate is not clamped to the old notAfter
    check_true "self-signed notAfter grows ($old -> $new)" \
        "[[ '$new' > '$old' ]]"

    write_external_root
    check "renew --external-ca step 1" 0 \
        "$(on "$TOOL1" "ipa-cacert-manage renew --external-ca \
            >/root/p5-ext1.log 2>&1; echo \$?")"
    check "CSR written" yes \
        "$(on "$TOOL1" 'test -s /var/lib/ipa/ca.csr && echo yes')"
    on "$TOOL1" 'cd /root/p5root && openssl x509 -req -in /var/lib/ipa/ca.csr \
        -CA root.pem -CAkey root.key -CAcreateserial -days 1825 \
        -extfile ext.cnf -extensions v3_ca -out ipa.pem 2>/dev/null'
    check "renew --external-ca step 2" 0 \
        "$(on "$TOOL1" "ipa-cacert-manage renew \
            --external-cert-file=/root/p5root/ipa.pem \
            --external-cert-file=/root/p5root/root.pem \
            >/root/p5-ext2.log 2>&1; echo \$?")"
    check "ipa-certupdate" 0 \
        "$(on "$TOOL1" 'ipa-certupdate >/root/p5-certupdate.log 2>&1; echo $?')"
    issuer=$(token_field "$TOOL1" 'caSigningCert cert-pki-ca' issuer)
    check "CA certificate signed by the external root" \
        "CN=P5 External Root,O=P5 Test" "$issuer"
    check "external root in the CA token" yes \
        "$(on "$TOOL1" "certutil -L -d $TOKEN | grep -q 'P5 External Root' \
            && echo yes")"
    ng_kinit "$TOOL1" >/dev/null 2>&1
    check "framework serves the renewed chain" 0 \
        "$(on "$TOOL1" 'ipa ca-show ipa --chain >/dev/null 2>&1; echo $?')"
    scenario_result "cacert"
}

# -- (c) ipa-cert-fix ---------------------------------------------------------

# offline-sign --serial-from re-issues a certificate with the same key;
# 30 days back-dated with 31 days validity it expires tomorrow
SHORT_VALIDITY="--backdate 30d --validity-days 31"

shorten_cert() {  # nickname profile (token certificates)
    on "$TOOL1" "set -e
        ipa-ca token show '$1' --pem --json | python3 -c \
            'import json,sys; print(json.load(sys.stdin)[\"pem\"])' \
            > /root/p5-old.pem
        ipa-ca offline-sign --serial-from /root/p5-old.pem --profile '$2' \
            $SHORT_VALIDITY --out /root/p5-short.pem >/dev/null
        ipa-ca token import-cert --replace '$1' /root/p5-short.pem \
            >/dev/null"
}

run_certfix() {
    echo "== (c) ipa-cert-fix on $TOOL1"
    local nick now
    local soon
    # certmonger would renew the short certificates itself
    on "$TOOL1" 'systemctl stop certmonger ipa-ca'
    for nick in 'auditSigningCert cert-pki-ca:caSignedLogCert' \
            'ocspSigningCert cert-pki-ca:caOCSPCert' \
            'subsystemCert cert-pki-ca:caSubsystemCert'; do
        shorten_cert "${nick%%:*}" "${nick##*:}"
    done
    on "$TOOL1" "set -e
        ipa-ca offline-sign --serial-from /var/lib/ipa/ra-agent.pem \
            --profile caSubsystemCert $SHORT_VALIDITY \
            --out /root/p5-ra.pem >/dev/null
        cat /root/p5-ra.pem > /var/lib/ipa/ra-agent.pem"
    soon=$(date -u -d '+14 days' +%Y-%m-%dT%H:%M:%SZ)
    check_true "subsystemCert expires within two weeks" \
        "[[ '$(token_field "$TOOL1" 'subsystemCert cert-pki-ca' not_after)' < '$soon' ]]"
    check "ipa-cert-fix" 0 \
        "$(on "$TOOL1" "echo yes | ipa-cert-fix >/root/p5-certfix.log 2>&1; \
            echo \$?")"
    on "$TOOL1" 'systemctl start certmonger'
    soon=$(date -u -d '+14 days' +%Y-%m-%dT%H:%M:%SZ)
    for nick in 'auditSigningCert cert-pki-ca' 'ocspSigningCert cert-pki-ca' \
            'subsystemCert cert-pki-ca'; do
        check_true "$nick renewed" \
            "[[ '$(token_field "$TOOL1" "$nick" not_after)' > '$soon' ]]"
    done
    check "RA certificate renewed" 0 \
        "$(on "$TOOL1" 'openssl x509 -in /var/lib/ipa/ra-agent.pem -noout \
            -checkend 1209600 >/dev/null; echo $?')"
    check "ipactl status" 0 \
        "$(on "$TOOL1" 'ipactl status >/dev/null 2>&1; echo $?')"
    check "ipa-ca status healthy" 0 \
        "$(on "$TOOL1" 'ipa-ca status --json >/dev/null; echo $?')"
    ng_kinit "$TOOL1" >/dev/null 2>&1
    check "framework reaches the CA with the renewed RA certificate" 0 \
        "$(on "$TOOL1" 'ipa ca-show ipa >/dev/null 2>&1; echo $?')"
    check "renewal master" "$TOOL1.$DOMAIN" \
        "$(on "$TOOL1" "ipa config-show | sed -n \
            's/^ *IPA CA renewal master: //p'")"
    scenario_result "certfix"
}

# -- (d) ipa-acme-manage -----------------------------------------------------

acme_http_status() {
    on "$TOOL1" "curl -s -o /dev/null -w '%{http_code}' \
        --resolve ipa-ca.$DOMAIN:443:$TOOL1_IP --cacert /etc/ipa/ca.crt \
        https://ipa-ca.$DOMAIN/acme/directory"
}

run_acme() {
    echo "== (d) ipa-acme-manage on $TOOL1"
    check "enable" 0 "$(on "$TOOL1" 'ipa-acme-manage enable >/dev/null 2>&1; echo $?')"
    check "status enabled" "ACME is enabled" \
        "$(on "$TOOL1" 'ipa-acme-manage status 2>/dev/null')"
    check "directory served" 200 "$(acme_http_status)"
    check "disable" 0 "$(on "$TOOL1" 'ipa-acme-manage disable >/dev/null 2>&1; echo $?')"
    check "status disabled" "ACME is disabled" \
        "$(on "$TOOL1" 'ipa-acme-manage status 2>/dev/null')"
    check "directory unavailable" 503 "$(acme_http_status)"
    check "pruning --enable --cron" 0 \
        "$(on "$TOOL1" "ipa-acme-manage pruning --enable --cron '0 0 1 * *' \
            --certretention 60 >/dev/null 2>&1; echo \$?")"
    check "ipa-ca pruning show" "True [[0], [0], [1], None, None] 5184000" \
        "$(on "$TOOL1" "ipa-ca pruning show --json" | python3 -c '
import json, sys
p = json.load(sys.stdin)
print(p["enabled"], p["schedule"], p["cert_retention"])')"
    check "pruning --config-show" "Status: enabled" \
        "$(on "$TOOL1" 'ipa-acme-manage pruning --config-show 2>/dev/null \
            | head -1')"
    check "pruning --disable" 0 \
        "$(on "$TOOL1" 'ipa-acme-manage pruning --disable >/dev/null 2>&1; echo $?')"
    scenario_result "acme"
}

# -- (f) ipa-backup / ipa-restore ---------------------------------------------

run_backup() {
    echo "== (f) ipa-backup / ipa-restore on $TOOL1"
    local serial backup
    ng_kinit "$TOOL1" >/dev/null 2>&1
    on "$TOOL1" "set -e
        ipa vault-add wave4-v1 --type standard >/dev/null
        echo -n wave4-secret | base64 > /root/p5-vault.b64
        ipa vault-archive wave4-v1 --data \$(cat /root/p5-vault.b64) >/dev/null
        ipa host-add wave4-host.$DOMAIN --force >/dev/null
        ipa service-add HTTP/wave4-host.$DOMAIN --force >/dev/null
        openssl req -new -newkey rsa:2048 -nodes -keyout /root/p5-svc.key \
            -subj '/O=$REALM/CN=wave4-host.$DOMAIN' -out /root/p5-svc.csr \
            2>/dev/null
        ipa cert-request /root/p5-svc.csr \
            --principal HTTP/wave4-host.$DOMAIN > /root/p5-svc.out"
    serial=$(on "$TOOL1" "sed -n 's/^ *Serial number: //p' /root/p5-svc.out")
    on "$TOOL1" "ipa cert-revoke '$serial' --revocation-reason=1 >/dev/null"
    check "ipa-backup" 0 \
        "$(on "$TOOL1" 'ipa-backup >/root/p5-backup.log 2>&1; echo $?')"
    backup=$(on "$TOOL1" 'ls -1t /var/lib/ipa/backup | head -1')
    check "backup has no Dogtag files" 0 \
        "$(on "$TOOL1" "tar -xOf /var/lib/ipa/backup/$backup/ipa-full.tar \
            ./files.tar | tar -tz | grep -Ec '^(data/)?etc/pki/pki-tomcat(/|$)'")"
    check "backup has the CA configuration" yes \
        "$(on "$TOOL1" "tar -xOf /var/lib/ipa/backup/$backup/ipa-full.tar \
            ./files.tar | tar -tz | grep -Eq '^(data/)?etc/ipa/ca/ipa-ca[.]conf$' \
            && echo yes")"
    # change the data after the backup
    on "$TOOL1" 'ipa vault-del wave4-v1 >/dev/null'
    check "ipa-restore" 0 \
        "$(on "$TOOL1" "ipa-restore -U -p '$DM_PASSWORD' $backup \
            >/root/p5-restore.log 2>&1; echo \$?")"
    ng_kinit "$TOOL1" >/dev/null 2>&1
    check "ready immediately after restore" 0 \
        "$(on "$TOOL1" '/usr/libexec/ipa-ng/container/healthcheck ready >/dev/null; echo $?')"
    check "vault restored" wave4-secret \
        "$(on "$TOOL1" 'ipa vault-retrieve wave4-v1 --out /root/p5-vault.out \
            >/dev/null 2>&1; cat /root/p5-vault.out')"
    check "revocation reason restored" 1 \
        "$(on "$TOOL1" "ipa cert-show '$serial' --all --raw 2>/dev/null \
            | sed -n 's/^ *revocation_reason: //p'")"
    check "ipa-ca status healthy" 0 \
        "$(on "$TOOL1" 'ipa-ca status --json >/dev/null; echo $?')"
    # clean up the wave4 test objects
    on "$TOOL1" "ipa vault-del wave4-v1 >/dev/null 2>&1
        ipa host-del wave4-host.$DOMAIN >/dev/null 2>&1" || true
    scenario_result "backup"
}

# -- (e) CRL handover between a 4.13.4 Dogtag master and an ng replica -------

crl_number_url() {  # container url -> decimal CRL number
    on "$1" "curl -sL '$2' -o /root/p5-crl.der && python3 -c '
from cryptography import x509
crl = x509.load_der_x509_crl(open(\"/root/p5-crl.der\", \"rb\").read())
print(crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number)
'"
}

crl_lists_serial() {  # container url decimal-serial -> yes/no
    on "$1" "curl -sL '$2' -o /root/p5-crl.der && python3 -c '
import sys
from cryptography import x509
crl = x509.load_der_x509_crl(open(\"/root/p5-crl.der\", \"rb\").read())
found = crl.get_revoked_certificate_by_serial_number(int(sys.argv[1], 0))
print(\"yes\" if found is not None else \"no\")
' '$3'"
}

run_crlgen() {
    echo "== (e) CRL handover $TOOL2 (4.13.4) <-> $TOOL1 (ng)"
    local before after serial
    if ! start "$TOOL2" "$TOOL2_IP" "$LEGACY_IMAGE" \
            ipa-server-install -U -r "$REALM" -n "$DOMAIN" --setup-dns \
            --no-forwarders --no-ntp -a "$ADMIN_PASSWORD" \
            -p "$DM_PASSWORD"; then
        failures+=("4.13.4 master install failed")
        scenario_result "crlgen"
        return
    fi
    if ! NG_PODMAN_OPTS="--dns $TOOL2_IP" start "$TOOL1" "$TOOL1_IP" \
            "$(ng_image)" ipa-replica-install -U --setup-ca --no-ntp \
            --server "$TOOL2.$DOMAIN" --domain "$DOMAIN" --realm "$REALM" \
            --principal admin --admin-password "$ADMIN_PASSWORD"; then
        failures+=("ng CA replica install failed")
        scenario_result "crlgen"
        return
    fi
    ng_kinit "$TOOL1" >/dev/null 2>&1
    ng_kinit "$TOOL2" >/dev/null 2>&1

    # R-C2: Dogtag -> ng
    before=$(crl_number_url "$TOOL2" "http://$TOOL2.$DOMAIN/ipa/crl/MasterCRL.bin")
    check "4.x disable on $TOOL2" 0 \
        "$(on "$TOOL2" 'ipa-crlgen-manage disable >/dev/null 2>&1; echo $?')"
    check "enable on $TOOL1 refuses without confirmation" 1 \
        "$(on "$TOOL1" 'ipa-crlgen-manage enable </dev/null >/dev/null 2>&1; \
            echo $?')"
    check "enable --force on $TOOL1" 0 \
        "$(on "$TOOL1" 'ipa-crlgen-manage enable --force >/dev/null 2>&1; \
            echo $?')"
    check "status on $TOOL1" "CRL generation: enabled" \
        "$(on "$TOOL1" 'ipa-crlgen-manage status 2>/dev/null | head -1')"
    after=$(on "$TOOL1" "ipa-crlgen-manage status 2>/dev/null \
        | sed -n 's/^Last CRL Number: //p'")
    check_true "CRL number continues ($before -> $after)" \
        "[ -n '$before' ] && [ -n '$after' ] && [ '$before' -lt '$after' ]"

    # R-C1: ng -> Dogtag
    check "disable on $TOOL1" 0 \
        "$(on "$TOOL1" 'ipa-crlgen-manage disable >/dev/null 2>&1; echo $?')"
    check "4.x enable on $TOOL2" 0 \
        "$(on "$TOOL2" 'ipa-crlgen-manage enable >/dev/null 2>&1; echo $?')"
    on "$TOOL1" "set -e
        ipa host-add wave4-crl.$DOMAIN --force >/dev/null
        ipa service-add HTTP/wave4-crl.$DOMAIN --force >/dev/null
        openssl req -new -newkey rsa:2048 -nodes -keyout /root/p5-crl.key \
            -subj '/O=$REALM/CN=wave4-crl.$DOMAIN' -out /root/p5-crl.csr \
            2>/dev/null
        ipa cert-request /root/p5-crl.csr \
            --principal HTTP/wave4-crl.$DOMAIN > /root/p5-crl.out"
    serial=$(on "$TOOL1" "sed -n 's/^ *Serial number: //p' /root/p5-crl.out")
    on "$TOOL1" "ipa cert-revoke '$serial' --revocation-reason=4 >/dev/null"
    sleep 20
    on "$TOOL2" "curl -s --cacert /etc/ipa/ca.crt \
        --cert /var/lib/ipa/ra-agent.pem --key /var/lib/ipa/ra-agent.key \
        -d 'crlIssuingPoint=MasterCRL&waitForUpdate=true&xml=true' \
        https://$TOOL2.$DOMAIN/ca/agent/ca/updateCRL >/dev/null"
    check "revocation on the Dogtag CRL" yes \
        "$(crl_lists_serial "$TOOL2" \
            "http://$TOOL2.$DOMAIN/ipa/crl/MasterCRL.bin" "$serial")"
    check "ipa-ca crl-verify" 0 \
        "$(on "$TOOL1" 'ipa-ca crl-verify --json >/dev/null; echo $?')"
    on "$TOOL1" "ipa host-del wave4-crl.$DOMAIN >/dev/null 2>&1" || true
    scenario_result "crlgen"
}

ng_lock

case "$what" in
    renewal|cacert|certfix|acme|backup|all)
        echo "== $TOOL1 ($TOOL1_IP): ng first master with KRA"
        if ! start "$TOOL1" "$TOOL1_IP" "$(ng_image)" \
                ipa-server-install -U -r "$REALM" -n "$DOMAIN" --setup-dns \
                --no-forwarders --no-ntp --setup-kra -a "$ADMIN_PASSWORD" \
                -p "$DM_PASSWORD"; then
            echo "FAIL setup: ng first master install failed"
            exit 1
        fi
        ng_kinit "$TOOL1" >/dev/null 2>&1
        case "$what" in
            all)
                run_renewal
                run_cacert
                run_certfix
                run_acme
                run_backup
                remove "$TOOL1"
                run_crlgen
                ;;
            *) "run_$what";;
        esac
        ;;
    crlgen) run_crlgen;;
    *) echo "usage: $0 [renewal|cacert|certfix|acme|backup|crlgen|all]"
       exit 2;;
esac

exit $status
