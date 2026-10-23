#!/bin/bash
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# P8 healthcheck acceptance (doc/ng/integration-plan.md 4.8):
#
#   nghc1  ng first master (10.89.150.42) with integrated DNS:
#          * ipa-healthcheck --failures-only reports nothing on a fresh
#            master, and every run of the scenario is free of tracebacks
#            (no "traceback" keyword, no CRITICAL PluginLoadCheck)
#          * the sources ipahealthcheck.ca.* and ipahealthcheck.ipa.windows
#            run and report SUCCESS
#          * --output-type prometheus reports service="pki_tomcatd" (the
#            CA role, now ipa-ca.service) as running
#          * removing crlGenerationMaster by hand makes
#            ipahealthcheck.ca.crl report ERROR, ipa-crlgen-manage enable
#            makes it SUCCESS again; ipa-clustercheck on the output finds
#            exactly one CRL manager
#
# usage: p8-healthcheck.sh [nghc1|all]   (default: all)
#
# Runs only podman commands on the host. Uses contrib/ng/acceptance/lib.sh
# (ng_lock, ng_require_memory, ng_start_server, ng_exec, ng_rm, ng_image);
# removes its container and volume on exit.

set -u
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "${NG_ACCEPTANCE_LIB:-$here/lib.sh}" || {
    echo "FAIL setup: cannot load ${NG_ACCEPTANCE_LIB:-$here/lib.sh}"
    exit 1
}

NAME=nghc1
IP=10.89.150.42
FQDN=$NAME.ipa.test
SUFFIX=dc=ipa,dc=test
ADMIN_PASSWORD='AdminSecret123!'
DM_PASSWORD='DMSecret123!'
what=${1:-all}
status=0
server_started=0

cleanup() {
    if [ "$server_started" = 1 ]; then
        ng_rm "$NAME" >/dev/null 2>&1
    fi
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

scenario_result() {  # name
    if [ ${#failures[@]} -eq 0 ]; then
        echo "PASS $1"
    else
        echo "FAIL $1: ${failures[*]}"
        status=1
    fi
    failures=()
}

x() {  # command inside the server container
    ng_exec "$NAME" bash -c "$1"
}

run=0
hc() {  # ipa-healthcheck arguments...; prints the output file in the container
    run=$((run + 1))
    local out=/tmp/p8-hc-$run.out
    x "ipa-healthcheck $* --output-file $out >/dev/null 2>/tmp/p8-hc-$run.err; true"
    echo "$out"
}

# python3 inside the container over a JSON result file
jq_py() {  # file python-expression-over-results
    x "python3 -c 'import json,sys; r=json.load(open(\"$1\")); print($2)'"
}

no_traceback() {  # file
    check "no traceback in $(basename "$1")" "0 0" \
        "$(jq_py "$1" "sum(\"traceback\" in x[\"kw\"] for x in r), sum(x[\"check\"] == \"PluginLoadCheck\" for x in r)" | tr -d '(),')"
    check "no traceback on stderr of $(basename "$1")" 0 \
        "$(x "grep -c Traceback ${1%.out}.err")"
}

wait_ca() {
    local _
    for _ in $(seq 60); do
        if x 'ipa-ca status --json >/dev/null 2>&1'; then
            return 0
        fi
        sleep 5
    done
    return 1
}

wait_crl() {  # the worker generates the first CRL; force it after 2 min
    local _
    for _ in $(seq 24); do
        if [ "$(x "ipa-ca crl-status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get(\"crl_number\") is not None)'")" = True ]; then
            return 0
        fi
        sleep 5
    done
    x 'ipa-ca crl-generate >/dev/null 2>&1'
}

run_nghc1() {
    echo "== $NAME ($IP)"
    ng_require_memory 2500 || { failures+=("not enough memory"); scenario_result "$NAME"; return; }
    server_started=1
    if ! ng_start_server "$NAME" "$IP" "$(ng_image)" \
            -U -r IPA.TEST -n ipa.test --setup-dns --no-forwarders --no-ntp \
            -a "$ADMIN_PASSWORD" -p "$DM_PASSWORD"; then
        failures+=("ipa-server-install failed")
        scenario_result "$NAME"
        return
    fi
    wait_ca || failures+=("ipa-ca status never became healthy")
    wait_crl

    local out
    # 1. a fresh master has no findings
    out=$(hc --failures-only --output-type json)
    check "ipa-healthcheck --failures-only is empty" 0 "$(jq_py "$out" 'len(r)')"
    if [ "$(jq_py "$out" 'len(r)')" != 0 ]; then
        x "python3 -c 'import json; [print(\"   \", x[\"result\"], x[\"source\"], x[\"check\"], x[\"kw\"].get(\"key\"), x[\"kw\"].get(\"msg\", x[\"kw\"].get(\"exception\", \"\"))) for x in json.load(open(\"$out\"))]'"
    fi
    no_traceback "$out"

    # 2. the native CA and Windows sources run
    out=$(hc --source ipahealthcheck.ca --output-type json)
    check "ipahealthcheck.ca: 15 checks ran" 15 \
        "$(jq_py "$out" 'len(set(x["check"] for x in r))')"
    check "ipahealthcheck.ca: only SUCCESS" SUCCESS \
        "$(jq_py "$out" '",".join(sorted(set(x["result"] for x in r)))')"
    no_traceback "$out"
    out=$(hc --source ipahealthcheck.ipa.windows --output-type json)
    check "ipahealthcheck.ipa.windows: only SUCCESS" SUCCESS \
        "$(jq_py "$out" '",".join(sorted(set(x["result"] for x in r)))')"
    no_traceback "$out"
    out=$(hc --source ipahealthcheck.dogtag.ca --output-type json)
    check "DogtagCertsConnectivityCheck still runs" "DogtagCertsConnectivityCheck SUCCESS" \
        "$(jq_py "$out" '" ".join(x["check"] + " " + x["result"] for x in r)')"

    # 3. Prometheus: the CA role service keeps its label
    out=$(hc --source ipahealthcheck.meta.services --output-type prometheus)
    check 'prometheus: ipa_service_state{service="pki_tomcatd"} 1.0' 1 \
        "$(x "grep -c '^ipa_service_state{service=\"pki_tomcatd\"} 1.0$' $out")"
    check "pki_tomcatd checks ipa-ca.service" active \
        "$(x 'systemctl is-active ipa-ca.service')"

    # 4. CRL generation master flag removed by hand, then restored
    local dn="cn=CA,cn=$FQDN,cn=masters,cn=ipa,cn=etc,$SUFFIX"
    x "ldapmodify -Q -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-IPA-TEST.socket >/dev/null <<EOF
dn: $dn
changetype: modify
delete: ipaConfigString
ipaConfigString: crlGenerationMaster
EOF"
    out=$(hc --source ipahealthcheck.ca.crl --output-type json)
    check "flag removed: CRLGenerationMasterCheck ERROR" ERROR \
        "$(jq_py "$out" '",".join(x["result"] for x in r if x["check"] == "CRLGenerationMasterCheck")')"
    no_traceback "$out"
    out=$(hc --source ipahealthcheck.ipa.roles --check IPACRLManagerCheck --output-type json)
    check "flag removed: IPACRLManagerCheck reports the httpd mismatch" "ERROR False" \
        "$(jq_py "$out" '" ".join("%s %s" % (x["result"], x["kw"].get("crlgen_enabled")) for x in r)')"

    x 'ipa-crlgen-manage enable >/tmp/p8-crlgen.log 2>&1'
    check "ipa-crlgen-manage enable" 0 "$(x 'grep -c Traceback /tmp/p8-crlgen.log')"
    check "ipa-crlgen-manage status" 1 \
        "$(x 'ipa-crlgen-manage status 2>&1 | grep -c "CRL generation: enabled"')"
    out=$(hc --source ipahealthcheck.ca.crl --output-type json)
    check "flag restored: ipahealthcheck.ca.crl only SUCCESS" SUCCESS \
        "$(jq_py "$out" '",".join(sorted(set(x["result"] for x in r)))')"
    no_traceback "$out"

    # 5. ipa-clustercheck over the full output of this server
    x 'rm -rf /tmp/p8-cluster && mkdir /tmp/p8-cluster'
    x 'ipa-healthcheck --output-type json --output-file /tmp/p8-cluster/nghc1.json >/dev/null 2>&1; true'
    # the ansible output is a list of {name: value}
    check "ipa-clustercheck: one CRL manager ($FQDN)" "$FQDN" \
        "$(x "ipa-clustercheck --directory /tmp/p8-cluster 2>/dev/null | python3 -c 'import json,sys; print(\",\".join(str(v) for x in json.load(sys.stdin) for k, v in x.items() if k == \"crlmanager\"))'")"

    out=$(hc --failures-only --output-type json)
    check "ipa-healthcheck --failures-only is empty at the end" 0 \
        "$(jq_py "$out" 'len(r)')"

    ng_rm "$NAME" >/dev/null 2>&1
    server_started=0
    scenario_result "$NAME"
}

ng_lock
case "$what" in
    nghc1|all) run_nghc1 ;;
    *) echo "usage: $0 [nghc1|all]"; exit 2 ;;
esac
exit $status
