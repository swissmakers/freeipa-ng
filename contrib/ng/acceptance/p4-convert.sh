#!/bin/bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# P4 acceptance: in-place conversion of a FreeIPA 4.13.4 Dogtag CA to the
# freeipa-ng native CA (doc/ng/integration-plan.md 4.4, doc/ng/migration.md).
#
#   contrib/ng/acceptance/p4-convert.sh [a] [b] [c]
#
#   a  conv1: 4.13.4 first master (CA, KRA, ACME, LWCA, issued and revoked
#      certificates, a vault); image swap to the ng image on the same /data
#      volume; the conversion runs unattended
#   b  conv1: the RPM path. b1: dnf upgrade with scriptlets (%posttrans runs
#      ipa-server-upgrade); b2: dnf upgrade without scriptlets, then the dry
#      run (--check-dogtag-conversion changes nothing), an injected failure
#      (ipa-ca.service masked: rollback to the exact Dogtag state) and the
#      real conversion
#   c  conv2: 4.13.4 CA replica of dogtag1 (joins dogtag1), converted by
#      image swap; mixed topology both ways; dogtag1 keeps the CRL
#
# Environment: NG_OLD_IMAGE (4.13.4 image, default
# quay.io/freeipa/freeipa-server:almalinux-10), NG_RPM_REPO (directory with
# the wave-4 RPMs and repodata, required by b). Containers: conv1
# 10.89.150.32, conv2 10.89.150.33 (doc/ng/integration-plan.md 1.3). The
# script holds the global lock, starts one server container at a time and
# removes its containers and volumes on exit.
#
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "$here/lib.sh"

OLD_IMAGE=${NG_OLD_IMAGE:-quay.io/freeipa/freeipa-server:almalinux-10}
RPM_REPO=${NG_RPM_REPO:-}
ADMIN_PASSWORD='AdminSecret123!'
DM_PASSWORD='DMSecret123!'
CONV1_IP=10.89.150.32
CONV2_IP=10.89.150.33
DOMAIN=ipa.test
REALM=IPA.TEST
LDAPI='ldapi://%2Frun%2Fslapd-IPA-TEST.socket'
INSTALL_ARGS=(-U -r "$REALM" -n "$DOMAIN" --setup-dns --no-forwarders
              --no-ntp -a "$ADMIN_PASSWORD" -p "$DM_PASSWORD" --setup-kra)
WORK=$(mktemp -d)
FAILED=0
JOINED_DOGTAG1=0

scenarios=("$@")
[ ${#scenarios[@]} -eq 0 ] && scenarios=(a b c)

cleanup() {
    local status=$?
    if [ "$JOINED_DOGTAG1" = 1 ]; then
        cleanup_wave4_objects dogtag1
        ng_join_dogtag1_cleanup conv2
    fi
    ng_rm conv1 >/dev/null 2>&1
    ng_rm conv2 >/dev/null 2>&1
    rm -rf "$WORK"
    exit "$status"
}
trap cleanup EXIT

scenario_failed=0
check() {
    # check DESC CMD...: one assertion of the current scenario
    if ! ng_assert "$@"; then
        scenario_failed=1
    fi
}

begin_scenario() {
    scenario_failed=0
    scenario_reason=
}

end_scenario() {
    if [ "$scenario_failed" = 0 ]; then
        echo "PASS $1"
    else
        echo "FAIL $1: ${scenario_reason:-an assertion failed (see above)}"
        FAILED=1
    fi
}

abort_scenario() {
    scenario_failed=1
    scenario_reason=$2
    end_scenario "$1"
}

# -- helpers running inside a container --------------------------------------

in_ct() {
    # in_ct NAME SCRIPT: run a bash script inside NAME
    local name=$1
    shift
    ng_exec "$name" bash -c "$*"
}

swap_image() {
    # swap_image NAME IP IMAGE: stop NAME, keep its /data volume, start
    # IMAGE on it (the entrypoint runs ipa-server-upgrade)
    local name=$1 ip=$2 image=$3
    podman stop -t 300 "$name" >/dev/null
    podman rm -v "$name" >/dev/null
    ng_require_memory 2500 || return 1
    ng_start_server "$name" "$ip" "$image"
}

enrich() {
    # enrich NAME: ACME, LWCA, certificates (two revoked) and a vault
    local name=$1
    ng_kinit "$name"
    in_ct "$name" '
set -e
ipa-acme-manage enable
ipa ca-add wave4-lwca1 --subject "CN=Wave4 LWCA 1,O=IPA.TEST" >/dev/null
ipa caacl-add-ca hosts_services_caIPAserviceCert --ca wave4-lwca1 >/dev/null
ipa host-add wave4-h1.ipa.test --force >/dev/null
ipa service-add HTTP/wave4-h1.ipa.test --force >/dev/null
mkdir -p /data/ng-test-w4
for i in 1 2 3; do
    openssl req -new -newkey rsa:2048 -nodes -keyout /data/ng-test-w4/c$i.key \
        -out /data/ng-test-w4/c$i.csr -subj "/O=IPA.TEST/CN=wave4-h1.ipa.test" \
        2>/dev/null
    ipa cert-request /data/ng-test-w4/c$i.csr --principal HTTP/wave4-h1.ipa.test \
        | awk "/Serial number:/ {print \$3}" >> /data/ng-test-w4/serials
done
ipa cert-revoke "$(sed -n 1p /data/ng-test-w4/serials)" --revocation-reason=1 >/dev/null
ipa cert-revoke "$(sed -n 2p /data/ng-test-w4/serials)" --revocation-reason=6 >/dev/null
head -c 4096 /dev/urandom > /data/ng-test-w4/vault.bin
ipa vault-add wave4-v1 --type standard >/dev/null
ipa vault-archive wave4-v1 --in /data/ng-test-w4/vault.bin >/dev/null
'
}

cert_states() {
    # cert_states NAME: "<serial> <revoked> <reason>" of the enrich certs
    in_ct "$1" '
for s in $(cat /data/ng-test-w4/serials); do
    ipa cert-show "$s" --raw | awk -v s="$s" "
        /revoked:/ {r=\$2} /revocation_reason:/ {why=\$2}
        END {print s, r, why}"
done'
}

crl_number() {
    in_ct "$1" 'openssl crl -inform DER -noout -crlnumber \
        -in /var/lib/ipa/pki-ca/publish/MasterCRL.bin | cut -d= -f2'
}

getcert_summary() {
    # nickname or file, storage, CA and status of every tracking request
    in_ct "$1" 'getcert list | awk "
        /^Request ID/ {if (n) print n; n=\"\"}
        /certificate: type=/ {n=n \$0}
        /CA:/ {n=n \" \" \$0}
        /status:/ {n=n \" \" \$0}
        END {if (n) print n}" | sed "s/  */ /g" | sort'
}

data_snapshot() {
    # hashes of the persistent files the conversion may touch, plus the
    # LDAP entries outside o=ipaca it may write, plus o=ipaca
    in_ct "$1" "
find /data -xdev \\( -type f -o -type l \\) \\
    ! -path '/data/var/log/*' ! -path '/data/var/lib/dirsrv/*' \\
    ! -path '/data/var/lib/sss/*' ! -path '/data/var/lib/systemd/*' \\
    ! -path '/data/var/named/*' ! -path '*/journal/*' \\
    ! -path '/data/var/lib/ipa/ng-migration/*' ! -name '*.failed-*' \\
    -print0 | sort -z | xargs -0 sha256sum
for base in cn=masters,cn=ipa,cn=etc,dc=ipa,dc=test \\
            cn=custodia,cn=ipa,cn=etc,dc=ipa,dc=test \\
            cn=services,cn=accounts,dc=ipa,dc=test cn=auto_bind,cn=config \\
            o=ipaca; do
    ldapsearch -LLL -o ldif-wrap=no -Q -Y EXTERNAL -H '$LDAPI' -b \"\$base\" \\
        '(|(objectClass=*)(objectClass=ldapsubentry))' '*' aci 2>/dev/null \\
        | sha256sum | sed \"s|-\$|\$base|\"
done"
}

dogtag_state() {
    # the state an injected failure must leave unchanged
    in_ct "$1" "
sha256sum /etc/pki/pki-tomcat/ca/CS.cfg /etc/pki/pki-tomcat/password.conf \\
    /etc/pki/pki-tomcat/alias/cert9.db /etc/pki/pki-tomcat/alias/key4.db \\
    /etc/httpd/conf.d/ipa-pki-proxy.conf
ls /etc/httpd/conf.d/ | sort
python3 -c 'import configparser,json; p=configparser.ConfigParser(interpolation=None); p.optionxform=str; p.read(\"/var/lib/ipa/sysrestore/sysrestore.state\"); print(json.dumps({s: dict(p[s]) for s in sorted(p.sections())}, sort_keys=True))'
systemctl is-enabled pki-tomcatd@pki-tomcat.service
systemctl is-active pki-tomcatd@pki-tomcat.service"
    getcert_summary "$1"
}

healthy_ca() {
    in_ct "$1" 'ipa-ca status --json | python3 -c "import json,sys; sys.exit(0 if json.load(sys.stdin)[\"healthy\"] else 1)"'
}

health_failures() {
    # health_failures NAME SEVERITIES: no ipa-healthcheck result with one of
    # the given severities (all failures when empty)
    in_ct "$1" "ipa-healthcheck --failures-only --output-type json | python3 -c 'import json,sys; wanted=\"$2\".split(); bad=[r for r in json.load(sys.stdin) if not wanted or r[\"result\"] in wanted]; print(json.dumps(bad, indent=1)); sys.exit(1 if bad else 0)'"
}

assert_converted() {
    # assert_converted NAME KRA SEVERITIES: the converted server works
    # natively; SEVERITIES limits the healthcheck assertion (mixed topology)
    local name=$1 kra=$2 severities=${3:-} expected=8
    [ "$kra" = 1 ] && expected=11
    check "$name: ipa-ca status is healthy" healthy_ca "$name"
    check "$name: getStatus over port 80 says running" \
        in_ct "$name" 'curl -sf http://$(hostname -f)/ca/admin/ca/getStatus | grep -q running'
    check "$name: pki-tomcatd is masked and stopped" \
        in_ct "$name" '[ "$(systemctl is-enabled pki-tomcatd@pki-tomcat.service 2>&1)" = masked ] && ! systemctl -q is-active pki-tomcatd@pki-tomcat.service'
    check "$name: no CA port 8005/8009/8080/8443 is open" \
        in_ct "$name" '! ss -ltnH | awk "{print \$4}" | grep -qE ":(8005|8009|8080|8443)\$"'
    check "$name: ipa-ca.service is active" \
        in_ct "$name" 'systemctl -q is-active ipa-ca.service'
    check "$name: $expected certmonger requests, all MONITORING" \
        in_ct "$name" "[ \"\$(getcert list | grep -c 'status: MONITORING')\" = $expected ] && [ \"\$(getcert list | grep -c 'Request ID')\" = $expected ]"
    check "$name: no request of the Dogtag NSS database or Server-Cert cert-pki-ca" \
        in_ct "$name" '! getcert list | grep -qE "pki-tomcat/alias|Server-Cert cert-pki-ca"'
    check "$name: system certificates tracked in the native token" \
        in_ct "$name" "[ \"\$(getcert list | grep -c \"certificate: type=NSSDB,location='/var/lib/ipa/ca/alias'\")\" = $((expected - 4)) ]"
    check "$name: sysrestore module ipa-ca replaces pki-tomcatd" \
        in_ct "$name" 'grep -q "^\[ipa-ca\]" /var/lib/ipa/sysrestore/sysrestore.state && ! grep -qE "^\[(pki-tomcatd|pki_hsm)\]" /var/lib/ipa/sysrestore/sysrestore.state'
    check "$name: ngCA marker on cn=CA" \
        in_ct "$name" "ldapsearch -LLL -Q -Y EXTERNAL -H '$LDAPI' -b cn=CA,cn=\$(hostname -f),cn=masters,cn=ipa,cn=etc,dc=ipa,dc=test ipaConfigString | grep -qi 'ipaConfigString: ngCA'"
    check "$name: httpd serves the native CA (ipa-ca.conf, no ipa-pki-proxy.conf)" \
        in_ct "$name" '[ -f /etc/httpd/conf.d/ipa-ca.conf ] && [ ! -e /etc/httpd/conf.d/ipa-pki-proxy.conf ]'
    check "$name: conversion backup and report exist" \
        in_ct "$name" 'ls -d /var/lib/ipa/ng-migration/*/report.txt >/dev/null'
    check "$name: ipa-healthcheck reports no failure${severities:+ ($severities)}" \
        health_failures "$name" "$severities"
}

crl_continues() {
    # crl_continues NAME NUMBER: a new CRL has a higher number
    local now
    ng_exec "$1" ipa-ca crl-generate >/dev/null || return 1
    now=$(crl_number "$1")
    [ $((16#$now)) -gt $((16#$2)) ]
}

crl_grew() {
    local now
    now=$(crl_number "$1")
    [ $((16#$now)) -gt $((16#$2)) ]
}

assert_data_kept() {
    # assert_data_kept NAME STATES CRL: certificates, CRL, vault, LWCA
    local name=$1 states=$2 crl=$3
    ng_kinit "$name"
    check "$name: every pre-existing certificate keeps its status" \
        test "$(cert_states "$name")" = "$states"
    check "$name: the CRL number continues" crl_continues "$name" "$crl"
    check "$name: the vault returns the archived bytes" \
        in_ct "$name" 'ipa vault-retrieve wave4-v1 --out /data/ng-test-w4/vault.out >/dev/null && cmp -s /data/ng-test-w4/vault.bin /data/ng-test-w4/vault.out'
    check "$name: the lightweight CA issues" \
        in_ct "$name" 'openssl req -new -newkey rsa:2048 -nodes -keyout /data/ng-test-w4/l.key -out /data/ng-test-w4/l.csr -subj "/O=IPA.TEST/CN=wave4-h1.ipa.test" 2>/dev/null && ipa cert-request /data/ng-test-w4/l.csr --principal HTTP/wave4-h1.ipa.test --ca wave4-lwca1 >/dev/null'
    check "$name: OCSP answers revoked for the key-compromised certificate" \
        in_ct "$name" 'ipa cert-show "$(sed -n 1p /data/ng-test-w4/serials)" --out /data/ng-test-w4/r.pem >/dev/null && openssl ocsp -issuer /etc/ipa/ca.crt -cert /data/ng-test-w4/r.pem -url http://ipa-ca.ipa.test/ca/ocsp -noverify 2>/dev/null | grep -q ": revoked"'
}

fresh_master() {
    # fresh_master: 4.13.4 first master conv1 with the enrich data
    ng_require_memory 2500 || return 1
    ng_start_server conv1 "$CONV1_IP" "$OLD_IMAGE" "${INSTALL_ARGS[@]}" ||
        return 1
    enrich conv1
}

# -- scenario a ---------------------------------------------------------------

scenario_a() {
    begin_scenario
    if ! fresh_master; then
        abort_scenario image-swap "the 4.13.4 first master did not install"
        return
    fi
    local states crl
    states=$(cert_states conv1)
    crl=$(crl_number conv1)
    if ! swap_image conv1 "$CONV1_IP" "$(ng_image)"; then
        abort_scenario image-swap "the ng image did not start on the volume"
        return
    fi
    check "conv1: the conversion committed" \
        in_ct conv1 'grep -A3 "^\[ng_ca\]" /var/lib/ipa/sysupgrade/sysupgrade.state | grep -q "dogtag_converted = True"'
    assert_converted conv1 1
    assert_data_kept conv1 "$states" "$crl"
    end_scenario image-swap
    ng_rm conv1
}

# -- scenario b ---------------------------------------------------------------

install_repo() {
    # install_repo NAME: the wave-4 RPMs as a local dnf repository
    podman cp "$RPM_REPO" "$1:/root/ng-repo" || return 1
    in_ct "$1" 'cat > /etc/yum.repos.d/freeipa-ng.repo <<EOF
[freeipa-ng]
name=freeipa-ng wave 4
baseurl=file:///root/ng-repo
enabled=1
gpgcheck=0
priority=1
EOF'
}

scenario_b1() {
    begin_scenario
    if [ -z "$RPM_REPO" ] || [ ! -d "$RPM_REPO/repodata" ]; then
        abort_scenario rpm-posttrans "NG_RPM_REPO does not point to an RPM repository"
        return
    fi
    if ! fresh_master; then
        abort_scenario rpm-posttrans "the 4.13.4 first master did not install"
        return
    fi
    local states crl
    states=$(cert_states conv1)
    crl=$(crl_number conv1)
    install_repo conv1
    check "conv1: dnf upgrade to freeipa-ng runs the conversion in %posttrans" \
        in_ct conv1 'dnf -y upgrade --refresh >/data/ng-test-w4/dnf.log 2>&1 && grep -q "dogtag_converted = True" /var/lib/ipa/sysupgrade/sysupgrade.state'
    in_ct conv1 'systemctl daemon-reload'
    assert_converted conv1 1
    assert_data_kept conv1 "$states" "$crl"
    end_scenario rpm-posttrans
    ng_rm conv1
}

scenario_b2() {
    begin_scenario
    if [ -z "$RPM_REPO" ] || [ ! -d "$RPM_REPO/repodata" ]; then
        abort_scenario rpm-dry-run-rollback "NG_RPM_REPO does not point to an RPM repository"
        return
    fi
    if ! fresh_master; then
        abort_scenario rpm-dry-run-rollback "the 4.13.4 first master did not install"
        return
    fi
    install_repo conv1
    # the packages without scriptlets: %post/%posttrans are run by hand so
    # that the dry run sees the untouched 4.13.4 state
    if ! in_ct conv1 'dnf -y --setopt=tsflags=noscripts upgrade --refresh >/data/ng-test-w4/dnf.log 2>&1 && systemd-sysusers && systemd-tmpfiles --create && systemctl daemon-reload'; then
        abort_scenario rpm-dry-run-rollback "dnf upgrade failed"
        return
    fi
    # Dogtag and certmonger write their own state; keep them quiet while
    # the snapshots are taken
    in_ct conv1 'systemctl stop pki-tomcatd@pki-tomcat.service certmonger.service'
    data_snapshot conv1 > "$WORK/dry-before"
    check "conv1: ipa-server-upgrade --check-dogtag-conversion prints the plan" \
        in_ct conv1 'ipa-server-upgrade --check-dogtag-conversion > /data/ng-test-w4/plan.txt 2>&1; grep -q "Dogtag to native CA conversion plan" /data/ng-test-w4/plan.txt'
    data_snapshot conv1 > "$WORK/dry-after"
    check "conv1: the dry run changed no file and no LDAP entry" \
        diff -u "$WORK/dry-before" "$WORK/dry-after"
    in_ct conv1 'systemctl start certmonger.service pki-tomcatd@pki-tomcat.service'
    # injected failure: ipa-ca.service masked
    dogtag_state conv1 > "$WORK/failure-before"
    in_ct conv1 'systemctl mask ipa-ca.service'
    check "conv1: ipa-server-upgrade fails with NGMIG-020 when ipa-ca.service is masked" \
        in_ct conv1 '! ipa-server-upgrade > /data/ng-test-w4/failed.txt 2>&1 && grep -q NGMIG-020 /data/ng-test-w4/failed.txt /var/log/ipaupgrade.log'
    dogtag_state conv1 > "$WORK/failure-after"
    check "conv1: the rollback restored Dogtag files, sysrestore, httpd and certmonger" \
        diff -u "$WORK/failure-before" "$WORK/failure-after"
    check "conv1: pki-tomcatd runs again after the rollback" \
        in_ct conv1 'systemctl -q is-active pki-tomcatd@pki-tomcat.service'
    in_ct conv1 'systemctl unmask ipa-ca.service'
    check "conv1: ipa-server-upgrade converts after the repair" \
        in_ct conv1 'ipa-server-upgrade > /data/ng-test-w4/upgrade.txt 2>&1'
    assert_converted conv1 1
    end_scenario rpm-dry-run-rollback
    ng_rm conv1
}

# -- scenario c ---------------------------------------------------------------

cleanup_wave4_objects() {
    # revoke and delete the wave4-* objects of scenario c (through NAME)
    local serial
    ng_kinit "$1" >/dev/null 2>&1
    for serial in $(cat "$WORK/c-serials" 2>/dev/null); do
        ng_exec "$1" ipa cert-revoke "$serial" --revocation-reason=5 \
            >/dev/null 2>&1
    done
    in_ct "$1" 'ipa host-del wave4-conv2-a.ipa.test >/dev/null 2>&1
ipa host-del wave4-conv2-b.ipa.test >/dev/null 2>&1
rm -rf /tmp/w4c' >/dev/null 2>&1
    rm -f "$WORK/c-serials"
    return 0
}

request_cert() {
    # request_cert NAME HOST: issue a caIPAserviceCert for HTTP/HOST on NAME,
    # print the serial
    local serial
    serial=$(in_ct "$1" "
set -e
mkdir -p /tmp/w4c
ipa host-show $2 >/dev/null 2>&1 || ipa host-add $2 --force >/dev/null
ipa service-show HTTP/$2 >/dev/null 2>&1 || ipa service-add HTTP/$2 --force >/dev/null
openssl req -new -newkey rsa:2048 -nodes -keyout /tmp/w4c/$2.key -out /tmp/w4c/$2.csr -subj '/O=IPA.TEST/CN=$2' 2>/dev/null
ipa cert-request /tmp/w4c/$2.csr --principal HTTP/$2 | awk '/Serial number:/ {print \$3}'")
    [ -n "$serial" ] && echo "$serial" >> "$WORK/c-serials"
    echo "$serial"
}

ocsp_revoked() {
    # ocsp_revoked NAME URL SERIAL...: OCSP through URL says revoked
    local name=$1 url=$2 serial
    shift 2
    for serial in "$@"; do
        [ "$(ocsp_status "$name" "$serial" "$url")" = revoked ] || return 1
    done
}

ocsp_status() {
    # ocsp_status NAME SERIAL URL: good|revoked|unknown as seen through URL
    in_ct "$1" "mkdir -p /tmp/w4c && ipa cert-show $2 --out /tmp/w4c/ocsp.pem >/dev/null && openssl ocsp -issuer /etc/ipa/ca.crt -cert /tmp/w4c/ocsp.pem -url $3 -noverify 2>/dev/null | awk -F': ' '/ocsp.pem:/ {print \$2}'"
}

dogtag1_update_crl() {
    # a regular CRL update of dogtag1 (no configuration change)
    in_ct dogtag1 "curl -sf --cacert /etc/ipa/ca.crt --cert /var/lib/ipa/ra-agent.pem --key /var/lib/ipa/ra-agent.key -d 'crlIssuingPoint=MasterCRL&waitForUpdate=true&xml=true' https://dogtag1.ipa.test/ca/agent/ca/updateCRL >/dev/null"
}

scenario_c() {
    begin_scenario
    ng_require_memory 2500 || { abort_scenario mixed-replica "not enough memory"; return; }
    JOINED_DOGTAG1=1
    if ! ng_start_server conv2 "$CONV2_IP" "$OLD_IMAGE" ipa-replica-install \
            -U --setup-ca --no-ntp --server dogtag1.ipa.test \
            --domain "$DOMAIN" --realm "$REALM" --principal admin \
            --admin-password "$ADMIN_PASSWORD"; then
        abort_scenario mixed-replica "the 4.13.4 replica of dogtag1 did not install"
        return
    fi
    local crl_before
    crl_before=$(crl_number dogtag1)
    if ! swap_image conv2 "$CONV2_IP" "$(ng_image)"; then
        abort_scenario mixed-replica "the ng image did not start on the replica volume"
        return
    fi
    # Dogtag peers remain: healthcheck warns (NGCAMarkerCheck,
    # CRLGenerationMasterCheck), but reports no error
    assert_converted conv2 0 "ERROR CRITICAL"
    check "conv2: no crlGenerationMaster (the Dogtag generator keeps the role)" \
        in_ct conv2 "! ldapsearch -LLL -Q -Y EXTERNAL -H '$LDAPI' -b 'cn=masters,cn=ipa,cn=etc,dc=ipa,dc=test' '(cn=CA)' ipaConfigString | grep -qi crlGenerationMaster"
    check "conv2: httpd redirects MasterCRL.bin to getCRL" \
        in_ct conv2 '[ "$(curl -s -o /dev/null -w "%{http_code}" http://conv2.ipa.test/ipa/crl/MasterCRL.bin)" = 301 ]'
    check "dogtag1: still the CRL generator" \
        in_ct dogtag1 'ipa-crlgen-manage status | grep -q "CRL generation: enabled"'
    ng_kinit conv2
    ng_kinit dogtag1
    local s1 s2
    s1=$(request_cert conv2 wave4-conv2-a.ipa.test)
    s2=$(request_cert dogtag1 wave4-conv2-b.ipa.test)
    check "a certificate issued on conv2 is visible on dogtag1" \
        in_ct dogtag1 "ipa cert-show $s1 >/dev/null"
    check "dogtag1 revokes the certificate issued on conv2" \
        in_ct dogtag1 "ipa cert-revoke $s1 --revocation-reason=1 >/dev/null"
    check "conv2 revokes the certificate issued on dogtag1" \
        in_ct conv2 "ipa cert-revoke $s2 --revocation-reason=4 >/dev/null"
    check "OCSP of conv2 says revoked for both" \
        ocsp_revoked conv2 http://conv2.ipa.test/ca/ocsp "$s1" "$s2"
    check "OCSP of dogtag1 says revoked for both" \
        ocsp_revoked dogtag1 http://dogtag1.ipa.test/ca/ocsp "$s1" "$s2"
    dogtag1_update_crl
    check "dogtag1 keeps generating CRLs (the number grew)" \
        crl_grew dogtag1 "$crl_before"
    check "conv2 sees the CRL of dogtag1 and no foreign-writer problem" \
        in_ct conv2 'ipa-ca crl-status --json | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if not d.get(\"stale\") else 1)"'
    cleanup_wave4_objects dogtag1
    end_scenario mixed-replica
    ng_join_dogtag1_cleanup conv2
    JOINED_DOGTAG1=0
    ng_rm conv2
}

ng_lock

for scenario in "${scenarios[@]}"; do
    case "$scenario" in
        a) scenario_a ;;
        b) scenario_b1; scenario_b2 ;;
        c) scenario_c ;;
        *) echo "FAIL $scenario: unknown scenario"; FAILED=1 ;;
    esac
done

exit $FAILED
