#!/bin/bash
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# P7 platform-packaging acceptance (doc/ng/integration-plan.md 4.7):
#
#   cbuild    ./autogen.sh, the C build and the cmocka tests of daemons/
#             (cleanup IR-3..IR-12: DAL 9 only, mandatory SSSD timeout API,
#             samba-passdb, no optional PAC probes)
#   selinux   make -C selinux; the ipa, ipa-nfast and ipa-luna modules link
#             into the targeted policy store; the native CA rules and file
#             contexts are present and the Dogtag types are gone
#   rpms      make rpms; no pki/Java/Tomcat requirement; every new file of
#             the native CA is packaged and none of the removed ones; the
#             server RPMs install without any pki/Java package and create
#             the ipaca account before the directories it owns
#
# usage: p7-rpms.sh [cbuild|selinux|rpms|all]   (default: all)
#
#   P7_KEEP_RPMS=DIR   copy the built RPMs to DIR (input for
#                      container/build-ng.sh); default: discard them
#   BUILDER_IMAGE      default localhost/freeipa-ng-builder:el10
#   P7_MEMORY, P7_JOBS memory limit (2500m) and make jobs (2) of the
#                      builder containers
#   NG_LOCK_FILE       the global lock (used when lib.sh is not available)
#
# Everything runs in throwaway builder containers on a copy of the tree
# (git ls-files of the work tree, without ignored files), never in the
# shared tree. Runs only podman commands on the host. Takes the global
# container lock (contrib/ng/acceptance/lib.sh ng_lock, or the same flock
# when lib.sh is not available).

set -u
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../../.." && pwd)
BUILDER_IMAGE=${BUILDER_IMAGE:-localhost/freeipa-ng-builder:el10}
LOCK_FILE=${NG_LOCK_FILE:-/tmp/.ipang-test.lock}
what=${1:-all}
status=0
workdir=$(mktemp -d)
containers=()

# shellcheck disable=SC2329
cleanup() {
    local c
    for c in "${containers[@]}"; do
        podman rm -f "$c" >/dev/null 2>&1
    done
    rm -rf "$workdir"
}
trap cleanup EXIT

lock() {
    # shellcheck source=lib.sh
    if [ -r "$here/lib.sh" ] && . "$here/lib.sh" 2>/dev/null &&
            declare -F ng_lock >/dev/null; then
        ng_lock
    else
        exec 9>"$LOCK_FILE"
        flock 9
    fi
}

# copy of the work tree: tracked and untracked files that exist and are
# not ignored (the integrated tree is not committed yet)
make_source_tar() {
    (cd "$top" && git ls-files -z --cached --others --exclude-standard |
        while IFS= read -r -d '' f; do
            if [ -e "$f" ] || [ -L "$f" ]; then
                printf '%s\0' "$f"
            fi
        done | tar --null -T - --owner=0 --group=0 --numeric-owner \
            -cf "$workdir/src.tar") || return 1
}

# run_in_builder NAME SCRIPT: run SCRIPT (bash) in a throwaway builder
# container with the source tar at /work/src.tar
run_in_builder() {
    local name=$1 script=$2 extra=()
    containers+=("$name")
    printf '%s\n' "$script" > "$workdir/$name.sh"
    if [ -n "${P7_KEEP_RPMS:-}" ]; then
        mkdir -p "$P7_KEEP_RPMS"
        extra=(-v "$P7_KEEP_RPMS:/out:Z")
    fi
    podman run --name "$name" --rm --security-opt label=disable \
        --memory "${P7_MEMORY:-2500m}" -e MAKEFLAGS="-j${P7_JOBS:-2}" \
        -v "$workdir:/work:ro" "${extra[@]}" "$BUILDER_IMAGE" \
        bash /work/"$name".sh
}

report() {  # scenario rc log
    local reason
    if [ "$2" = 0 ]; then
        echo "PASS $1"
    else
        reason=$(grep -m1 '^  FAIL' "$3" | sed 's/^  FAIL //')
        echo "  | last lines of the build log:"
        tail -25 "$3" | sed 's/^/  | /'
        echo "FAIL $1: ${reason:-exit code $2}"
        status=1
    fi
}

# shell helpers for the in-container scripts
read -r -d '' PRELUDE <<'EOF'
set -u
failed=0
ok() { echo "  ok   $1"; }
fail() { echo "  FAIL $1"; failed=1; }
check() {  # description command...
    local desc=$1; shift
    if "$@" >/tmp/check.out 2>&1; then
        ok "$desc"
    else
        fail "$desc: $(tail -3 /tmp/check.out | tr '\n' ' ')"
    fi
}
check_empty() {  # description command... (output must be empty)
    local desc=$1 out; shift
    out=$("$@" 2>&1)
    if [ -z "$out" ]; then
        ok "$desc"
    else
        fail "$desc: $(echo "$out" | head -5 | tr '\n' ' ')"
    fi
}
unpack() {
    mkdir -p /build && tar --no-same-owner -xf /work/src.tar -C /build &&
        cd /build || exit 1
    # IPA_VERSION_IS_GIT_SNAPSHOT needs a git repository
    git init -q && git add -A &&
        git -c user.email=p7@ipa.test -c user.name=p7 commit -qm p7 || exit 1
}
EOF

scenario_cbuild() {
    local log=$workdir/cbuild.log rc
    # shellcheck disable=SC2016
    run_in_builder p7-cbuild "$PRELUDE"'
unpack
check "autogen/configure" ./autogen.sh --disable-pylint --without-jslint \
    --disable-rpmlint
grep -E "^(#define (HAVE_KDB_FREEPRINCIPAL|USE_SSS_NSS_TIMEOUT|USE_OP_NOTE_MFA_AUTH|HAVE_PAC_|HAVE_STRUCT_PAC_|HAVE_KRB5_PAC_FULL_SIGN_COMPAT|HAVE_PDB_ENUM_UPN_SUFFIXES|HAVE_SMBLDAP))" \
    config.h >/tmp/macros 2>&1
check_empty "config.h has none of the removed probes" cat /tmp/macros
check "make asn1 util" sh -c "make -C asn1 && make -C util"
check "make daemons (C build)" make -C daemons
check "ipadb built from the DAL 9 sources only" \
    test ! -e daemons/ipa-kdb/ipa_kdb_mspac_v6.o
check "make -C daemons check (cmocka)" make -C daemons check
exit $failed
' >"$log" 2>&1
    rc=$?
    sed -n 's/^  \(ok\|FAIL\) /  \1 /p' "$log"
    report "p7-rpms/cbuild" "$rc" "$log"
}

scenario_selinux() {
    local log=$workdir/selinux.log rc
    # shellcheck disable=SC2016
    run_in_builder p7-selinux "$PRELUDE"'
unpack
check "autogen/configure" ./autogen.sh --disable-pylint --without-jslint \
    --disable-rpmlint
check "make -C selinux (ipa, ipa-nfast, ipa-luna)" sh -c \
    "make -C selinux && make -C selinux/nfast && make -C selinux/luna"
dnf -y -q install setools-console >/dev/null 2>&1
semodule -n -d ipa_custodia >/dev/null 2>&1
for pp in selinux/ipa.pp.bz2 selinux/nfast/ipa-nfast.pp.bz2 \
        selinux/luna/ipa-luna.pp.bz2; do
    check "semodule links $pp" semodule -n -X 200 -i "$pp"
done
P=$(ls /etc/selinux/targeted/policy/policy.* | sort -V | tail -1)
rule() {  # description sesearch-args...
    local desc=$1; shift
    if sesearch -A "$@" "$P" 2>/dev/null | grep -q allow; then
        ok "$desc"
    else
        fail "$desc: no rule for $*"
    fi
}
rule "systemd may enter ipa_ca_t (NoNewPrivileges)" \
    -s init_t -t ipa_ca_t -c process2 -p nnp_transition
rule "init_t transitions to ipa_ca_t" -s init_t -t ipa_ca_t -c process \
    -p transition
rule "python3 (bin_t) is an entry point of ipa_ca_t" -s ipa_ca_t -t bin_t \
    -c file -p entrypoint
for dom in ipa_ca_t httpd_t certmonger_t ipa_custodia_t; do
    rule "$dom manages the CA token" -s "$dom" -t ipa_ca_var_lib_t \
        -c file -p write
    rule "$dom reads ipa-ca.conf" -s "$dom" -t ipa_ca_etc_t -c file -p read
done
for dom in ipa_ca_t httpd_t; do
    rule "$dom writes the audit log" -s "$dom" -t ipa_ca_log_t -c file \
        -p append
    rule "$dom manages /run/ipa-ca" -s "$dom" -t ipa_ca_var_run_t \
        -c file -p create
    rule "$dom publishes CRLs" -s "$dom" -t pki_tomcat_cert_t -c file \
        -p create
    rule "$dom links MasterCRL.bin" -s "$dom" -t pki_tomcat_cert_t \
        -c lnk_file -p create
    rule "$dom reaches a Luna HSM" -s "$dom" -t ibm_dt_2_port_t \
        -c tcp_socket -p name_connect
    rule "$dom reads nShield kmdata" -s "$dom" -t pki_common_t -c file \
        -p read
done
rule "ipa_ca_t uses LDAPI" -s ipa_ca_t -t dirsrv_t -c unix_stream_socket \
    -p connectto
rule "ipa_ca_t notifies systemd" -s ipa_ca_t -t init_t \
    -c unix_dgram_socket -p sendto
rule "ipa-custodia runs the ipa-ca handlers" -s ipa_custodia_t \
    -t ipa_custodia_ipa_ca_exec_t -c file -p execute
for t in ipa_custodia_pki_tomcat_t ipa_custodia_pki_tomcat_exec_t \
        ipa_pki_retrieve_key_t ipa_pki_retrieve_key_exec_t; do
    check_empty "type $t is gone" sh -c \
        "seinfo -t $t $P 2>/dev/null | grep -v \"^Types: 0\" | grep $t"
done
expect_label() {  # path type
    local got
    got=$(matchpathcon -n "$1" 2>&1 | cut -d: -f3)
    if [ "$got" = "$2" ]; then
        ok "$1 is $2"
    else
        fail "$1 is $2: got $got"
    fi
}
expect_label /etc/ipa/ca/ipa-ca.conf ipa_ca_etc_t
expect_label /var/lib/ipa/ca/alias/cert9.db ipa_ca_var_lib_t
expect_label /var/lib/ipa/ca/password.conf ipa_ca_var_lib_t
expect_label /var/log/ipa-ca/audit.log ipa_ca_log_t
expect_label /run/ipa-ca/worker.lock ipa_ca_var_run_t
expect_label /var/lib/ipa/pki-ca/publish/MasterCRL.bin pki_tomcat_cert_t
expect_label /usr/libexec/ipa/custodia/ipa-custodia-ipa-ca \
    ipa_custodia_ipa_ca_exec_t
expect_label /var/lib/ipa/ca.csr ipa_var_lib_t
expect_label /etc/ipa/ca.crt etc_t
exit $failed
' >"$log" 2>&1
    rc=$?
    sed -n 's/^  \(ok\|FAIL\) /  \1 /p' "$log"
    report "p7-rpms/selinux" "$rc" "$log"
}

scenario_rpms() {
    local log=$workdir/rpms.log rc
    # shellcheck disable=SC2016
    run_in_builder p7-rpms "$PRELUDE"'
unpack
check "autogen/configure" ./autogen.sh --disable-pylint --without-jslint \
    --disable-rpmlint
check "make freeipa.spec" make freeipa.spec
# lint and doc stay off (bcond defaults); a defined with_lint would
# switch the lint BuildRequires on
check "dnf builddep freeipa.spec" dnf -y -q builddep ./freeipa.spec
# the modern UI bundle is built once here (vite only: the TypeScript type
# check of "npm run build" belongs to the UI tests and needs more memory);
# install/freeipa-webui/Makefile.am then ships dist/ as it is (dist-hook
# and install-exec-local)
check "build the modern UI" sh -c "cd install/freeipa-webui && \
    npm ci --no-audit --no-fund >/tmp/npm.log 2>&1 && \
    NODE_OPTIONS=--max-old-space-size=2048 npx vite build >>/tmp/npm.log 2>&1 && \
    rm -rf node_modules"
if ! make rpms >/tmp/rpms.log 2>&1; then
    fail "make rpms: $(grep -E "error|Error|File not found" /tmp/rpms.log | tail -5 | tr "\n" " ")"
    tail -40 /tmp/rpms.log
    exit 1
fi
ok "make rpms"
cd dist/rpms || exit 1
ls *.rpm
if [ -d /out ]; then cp -p *.rpm /out/; fi
rpms=$(ls *.rpm | grep -v -e debuginfo -e debugsource)

# D-INT-13: no Dogtag, Java or Tomcat dependency ("pkinit" is Kerberos)
for r in $rpms; do rpm -qp --requires "$r"; done | sort -u >/tmp/requires
check_empty "no pki/java/tomcat/jss/resteasy requirement" sh -c \
    "grep -Ei \"pki|java|tomcat|jss|resteasy|ldapjdk\" /tmp/requires | grep -vi pkinit"
for r in $rpms; do rpm -qp --obsoletes --conflicts "$r"; done >/tmp/oc
check_empty "no Obsoletes/Conflicts on pki" grep -i pki /tmp/oc

check "server requires nss-softokn and python3-mod_wsgi" sh -c \
    "rpm -qp --requires ipa-server-5*.rpm | grep -qx nss-softokn && \
     rpm -qp --requires ipa-server-5*.rpm | grep -q \"^python3-mod_wsgi\""
check "python3-ipaserver requires the native CA libraries" sh -c \
    "rpm -qp --requires python3-ipaserver-5*.rpm | grep -q \"python3-cryptography >= 43\" && \
     rpm -qp --requires python3-ipaserver-5*.rpm | grep -q \"python3-jwcrypto >= 1.5\" && \
     rpm -qp --requires python3-ipaserver-5*.rpm | grep -q python3-pyasn1-modules"
check "version 5.0.0" sh -c \
    "rpm -qp --qf \"%{version}\n\" ipa-server-5*.rpm | grep -q \"^5\.0\.0\""

for r in $rpms; do rpm -qlp "$r"; done | sort -u >/tmp/files
for f in /usr/sbin/ipa-ca \
        /usr/libexec/certmonger/ipa-ca-renew-agent-submit \
        /usr/libexec/certmonger/dogtag-ipa-ca-renew-agent-submit \
        /usr/libexec/ipa/certmonger/stop_ipaca \
        /usr/libexec/ipa/certmonger/stop_pkicad \
        /usr/libexec/ipa/custodia/ipa-custodia-ipa-ca \
        /usr/libexec/ipa/custodia/ipa-custodia-ipa-ca-wrapped \
        /usr/share/ipa/ng/ipa-ca-httpd.conf.template \
        /usr/share/ipa/ng/ipa-ca.wsgi \
        /etc/httpd/conf.d/ipa-ca.conf \
        /etc/httpd/conf.d/ipa-pki-proxy.conf \
        /etc/logrotate.d/ipa-ca \
        /usr/lib/systemd/system/ipa-ca.service \
        /usr/lib/tmpfiles.d/ipa-ca.conf \
        /etc/ipa/ca /var/lib/ipa/ca /var/log/ipa-ca \
        /var/lib/ipa/ng-migration /var/lib/ipa/pki-ca/publish; do
    check "packaged: $f" grep -qx "$f" /tmp/files
done
check "packaged: ipaserver.ca and its subpackages" sh -c \
    "for p in ca ca/acme ca/asn1 ca/profile ca/storage ca/token ca/web ca/x509; do \
       grep -q \"/site-packages/ipaserver/\$p/__init__.py\$\" /tmp/files || exit 1; done"
check "packaged: ipaserver/ca/migrate.py" grep -q \
    "/site-packages/ipaserver/ca/migrate.py$" /tmp/files
check "packaged: test_ca golden and migration data" sh -c \
    "grep -q \"/ipatests/test_ipaserver/test_ca/data/golden/\" /tmp/files && \
     grep -q \"/ipatests/test_ipaserver/test_ca/data/migrate/\" /tmp/files"
check_empty "removed files are not packaged" grep -E \
    "^/usr/libexec/ipa/ipa-pki-(retrieve-key|wait-running)$|^/usr/libexec/ipa/custodia/ipa-custodia-pki-tomcat|^/usr/share/ipa/(ipaca_[a-z0-9]+\.ini|ipa-pki-proxy\.conf\.template|pki-acme-[a-z]+\.conf\.template|ds-nfiles\.ldif|memcache-remove\.uldif)$|^/usr/share/ipa/profiles/caIPAserviceCert\.UPGRADE\.cfg$|/site-packages/ipaserver/custodia/root\.py$" \
    /tmp/files

rpm -qlvp ipa-server-common-5*.rpm >/tmp/common
check "/var/lib/ipa/ca is ipaca:ipaca 0750" grep -Eq \
    "^drwxr-x--- .* ipaca +ipaca .* /var/lib/ipa/ca$" /tmp/common
check "/var/log/ipa-ca is ipaca:ipaca 0750" grep -Eq \
    "^drwxr-x--- .* ipaca +ipaca .* /var/log/ipa-ca$" /tmp/common
check "/etc/ipa/ca is root:ipaca 0750" grep -Eq \
    "^drwxr-x--- .* root +ipaca .* /etc/ipa/ca$" /tmp/common
check "publish dir is root:ipaca 0775" grep -Eq \
    "^drwxrwxr-x .* root +ipaca .* /var/lib/ipa/pki-ca/publish$" /tmp/common
check "%pre server-common creates ipaca" sh -c \
    "rpm -qp --qf %{PREIN} ipa-server-common-5*.rpm | grep -q systemd-sysusers && \
     rpm -qp --qf %{PREIN} ipa-server-common-5*.rpm | grep -q \"^u! ipaca \""
check "ipa-ca.service in the systemd scriptlets" sh -c \
    "rpm -qp --scripts ipa-server-5*.rpm | grep -q \"install-system-units ipa-ca.service\" && \
     rpm -qp --scripts ipa-server-5*.rpm | grep -q \"remove-system-units ipa-ca.service\""
check "renewal helper symlink" sh -c \
    "rpm -qlvp ipa-server-5*.rpm | grep -q \"dogtag-ipa-ca-renew-agent-submit -> ipa-ca-renew-agent-submit\""
check "stop_pkicad symlink" sh -c \
    "rpm -qlvp ipa-server-5*.rpm | grep -q \"stop_pkicad -> stop_ipaca\""

# install the server RPMs: no pki/Java package, ipaca created first
install=$(echo "$rpms" | grep -E "^(ipa-(server|server-common|client|client-common|common|selinux|selinux-nfast|selinux-luna)|python3-ipa(lib|client|server))-5" )
check "dnf install the server RPMs" dnf -y -q install $install logrotate
check_empty "no pki/Java package installed" sh -c \
    "rpm -qa | grep -Ei \"^(java-|tomcat|idm-pki|pki-|python3-idm-pki|idm-jss|jss|idm-ldapjdk|ldapjdk|resteasy|javapackages)\""
check "ipaca account" getent passwd ipaca
expect_owner() {  # path owner:group mode
    local got
    got=$(stat -c "%U:%G %a" "$1" 2>&1)
    if [ "$got" = "$2 $3" ]; then
        ok "$1 is $2 $3"
    else
        fail "$1 is $2 $3: got $got"
    fi
}
expect_owner /etc/ipa/ca root:ipaca 750
expect_owner /var/lib/ipa/ca ipaca:ipaca 750
expect_owner /var/log/ipa-ca ipaca:ipaca 750
expect_owner /var/lib/ipa/ng-migration root:root 700
check "ipaserver.ca imports from the RPMs" sh -c \
    "cd / && python3 -I -c \"import ipaserver.ca.worker, ipaserver.ca.cli, ipaserver.ca.web, ipaserver.ca.migrate\""
check "installed version 5.0.0 (NUM_VERSION 50000)" sh -c \
    "cd / && python3 -I -c \"from ipapython import version; assert version.VERSION.startswith(\\\"5.0.0\\\"), version.VERSION; assert version.NUM_VERSION == 50000\""
check "platform paths of the native CA" sh -c \
    "cd / && python3 -I -c \"from ipaplatform.paths import paths; assert paths.IPA_CA_CONF == \\\"/etc/ipa/ca/ipa-ca.conf\\\"; assert paths.HTTPD_IPA_CA_CONF == \\\"/etc/httpd/conf.d/ipa-ca.conf\\\"\""
check "ipa-ca --help" /usr/sbin/ipa-ca --help
check "logrotate accepts /etc/logrotate.d/ipa-ca" logrotate -d \
    /etc/logrotate.d/ipa-ca
check_empty "ipa-ca.service parses" sh -c \
    "systemd-analyze verify /usr/lib/systemd/system/ipa-ca.service 2>&1 | grep -i \"ipa-ca.service:\" | grep -Ei \"unknown|invalid|failed to parse|ignoring\""
exit $failed
' >"$log" 2>&1
    rc=$?
    sed -n 's/^  \(ok\|FAIL\) /  \1 /p' "$log"
    report "p7-rpms/rpms" "$rc" "$log"
}

lock
if ! make_source_tar; then
    echo "FAIL p7-rpms: cannot copy the source tree"
    exit 1
fi
case "$what" in
    cbuild) scenario_cbuild ;;
    selinux) scenario_selinux ;;
    rpms) scenario_rpms ;;
    all) scenario_cbuild; scenario_selinux; scenario_rpms ;;
    *) echo "usage: $0 [cbuild|selinux|rpms|all]"; exit 2 ;;
esac
exit $status
