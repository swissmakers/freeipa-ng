#!/bin/bash
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# P3 install-services acceptance (doc/ng/integration-plan.md 4.3):
#
#   template  httpd 2.4 + mod_ssl + mod_wsgi of the EL10 builder image serve
#             the rendered ipa-ca.conf, ipa.conf and ipa-rewrite.conf with a
#             test WSGI application (no IPA server needed): process group,
#             user, plain-HTTP allow list, optional client certificates
#             (TLS 1.3 post-handshake and TLS 1.2 renegotiation), body
#             limits, WSGIRestrictEmbedded, WSGISocketPrefix, CRL modes
#   ngweb1    ng first master (10.89.150.35): getStatus, REST with and
#             without the RA certificate, no profileSubmit, OCSP and CRL
#             over plain HTTP, CRL redirect mode, PKINIT (anonymous kinit),
#             WebUI password login, daemon-mode IPA scripts
#
# usage: p3-services.sh [template|ngweb1|all]   (default: all)
#
# Runs only podman commands on the host. Uses contrib/ng/acceptance/lib.sh
# (ng_lock, ng_require_memory, ng_start_server, ng_exec, ng_kinit, ng_rm,
# ng_image); removes its containers on exit.

set -u
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../../.." && pwd)
# shellcheck source=lib.sh
. "${NG_ACCEPTANCE_LIB:-$here/lib.sh}" || {
    echo "FAIL setup: cannot load ${NG_ACCEPTANCE_LIB:-$here/lib.sh}"
    exit 1
}

BUILDER_IMAGE=${BUILDER_IMAGE:-localhost/freeipa-ng-builder:el10}
NAME=ngweb1
IP=10.89.150.35
FQDN=$NAME.ipa.test
CA_HOST=ipa-ca.ipa.test
ADMIN_PASSWORD='AdminSecret123!'
DM_PASSWORD='DMSecret123!'
what=${1:-all}
status=0
workdir=$(mktemp -d)
server_started=0

template_container=p3-template-$$

cleanup() {
    podman rm -f "$template_container" >/dev/null 2>&1
    if [ "$server_started" = 1 ]; then
        ng_rm "$NAME" >/dev/null 2>&1
    fi
    rm -rf "$workdir"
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

# -- template: httpd configuration in the builder image ----------------------

write_template_fixtures() {
    cat > "$workdir/echo.wsgi" <<'EOF'
import json
import os
import pwd


def application(environ, start_response):
    data = environ['wsgi.input'].read()
    body = {k: environ.get(k) for k in (
        'SCRIPT_NAME', 'PATH_INFO', 'REQUEST_URI', 'SSL_CLIENT_VERIFY',
        'wsgi.url_scheme', 'mod_wsgi.process_group',
        'mod_wsgi.application_group', 'HTTP_AUTHORIZATION')}
    body['SSL_CLIENT_CERT'] = bool(environ.get('SSL_CLIENT_CERT'))
    body['user'] = pwd.getpwuid(os.getuid()).pw_name
    body['read'] = len(data)
    out = json.dumps(body, sort_keys=True).encode()
    start_response('200 OK', [('Content-Type', 'application/json'),
                              ('Content-Length', str(len(out)))])
    return [out]
EOF
    cat > "$workdir/render.py" <<'EOF'
import sys
from ipaplatform.paths import paths
from ipaplatform.constants import constants
from ipapython import ipautil
from ipaserver.install import httpinstance

mode, out = sys.argv[1], sys.argv[2]
paths.IPA_CA_WSGI = '/srv/t/echo.wsgi'
paths.HTTPD_IPA_CA_CONF = out
paths.HTTPD_IPA_PKI_PROXY_CONF = '/etc/httpd/conf.d/ipa-pki-proxy.conf'
httpinstance.IPA_CA_HTTPD_TEMPLATE = (
    '/src/install/share/ng/ipa-ca-httpd.conf.template')
if mode in ('generator', 'redirect'):
    changed = httpinstance.configure_ipa_ca_httpd(
        'ngweb1.ipa.test', mode == 'generator', force=True)
    print('changed', changed, 'mode', httpinstance.ipa_ca_httpd_mode())
else:
    sub = dict(REALM='IPA.TEST', FQDN='ngweb1.ipa.test', DOMAIN='ipa.test',
               AUTOREDIR='', CRL_PUBLISH_PATH=paths.PKI_CA_PUBLISH_DIR,
               FONTS_DIR=paths.FONTS_DIR,
               FONTS_OPENSANS_DIR=paths.FONTS_OPENSANS_DIR,
               FONTS_FONTAWESOME_DIR=paths.FONTS_FONTAWESOME_DIR,
               GSSAPI_SESSION_KEY=paths.GSSAPI_SESSION_KEY,
               IPA_CUSTODIA_SOCKET=paths.IPA_CUSTODIA_SOCKET,
               IPA_CCACHES=paths.IPA_CCACHES,
               WSGI_PREFIX_DIR=paths.WSGI_PREFIX_DIR,
               WSGI_PROCESSES=constants.WSGI_PROCESSES)
    text = ipautil.template_file('/src/install/share/%s.template' % mode, sub)
    if mode == 'ipa.conf':
        # mod_lookup_identity is not installed in the builder image
        lines = []
        skip = False
        for line in text.splitlines():
            if line.startswith('<IfModule !lookup_identity_module>'):
                skip = True
            if not skip and 'LookupUserByCertificate' not in line:
                lines.append(line)
            if skip and line.startswith('</IfModule>'):
                skip = False
        text = '\n'.join(lines) + '\n'
    with open(out, 'w') as f:
        f.write(text)
EOF
    cat > "$workdir/zz-test.conf" <<'EOF'
# test only: reach the /ipa/wsgi handler without Kerberos
<Location "/ipa/wsgi">
  AuthType None
  Require all granted
</Location>
# a WSGI script outside any daemon process group (must fail)
Alias /embedded /srv/t/embedded
<Directory "/srv/t/embedded">
  Require all granted
  Options ExecCGI
  AddHandler wsgi-script .py
</Directory>
EOF
    cat > "$workdir/run.sh" <<'EOF'
#!/bin/bash
set -u
check() {
    if [ "$2" == "$3" ]; then echo "  ok   $1"; else echo "  FAIL $1: expected [$2] got [$3]"; fi
}
contains() {
    if [[ "$3" == *"$2"* ]]; then echo "  ok   $1"; else echo "  FAIL $1: [$2] not in [$3]"; fi
}
export PYTHONPATH=/src PYTHONDONTWRITEBYTECODE=1
# accounts as init/sysusersd/ipa.conf.in: ipaca home /var/lib/ipa/ca
groupadd -r ipaca; useradd -r -g ipaca -d /var/lib/ipa/ca -s /sbin/nologin ipaca
groupadd -r ipaapi; useradd -r -g ipaapi -d / -s /sbin/nologin ipaapi
mkdir -p /var/lib/ipa/ca /srv/t/embedded /usr/share/ipa/wsgi \
    /var/lib/ipa/pki-ca/publish /run/httpd/wsgi /etc/httpd/alias
chown ipaca:ipaca /var/lib/ipa/ca; chmod 0750 /var/lib/ipa/ca
cp /t/echo.wsgi /srv/t/echo.wsgi; cp /t/echo.wsgi /srv/t/embedded/e.py
cp /t/echo.wsgi /usr/share/ipa/wsgi/plugins.py; cp /t/echo.wsgi /usr/share/ipa/wsgi.py
echo CRLDATA > /var/lib/ipa/pki-ca/publish/MasterCRL.bin
cd /tmp
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -subj /CN=TestCA -days 2 \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj /CN=ngweb1.ipa.test 2>/dev/null
printf "subjectAltName=DNS:ngweb1.ipa.test,DNS:ipa-ca.ipa.test\nextendedKeyUsage=serverAuth\n" > srv.ext
openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out srv.crt -days 2 -extfile srv.ext 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout cli.key -out cli.csr -subj "/O=IPA.TEST/CN=IPA RA" 2>/dev/null
printf "extendedKeyUsage=clientAuth\n" > cli.ext
openssl x509 -req -in cli.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out cli.crt -days 2 -extfile cli.ext 2>/dev/null
cp srv.crt /etc/pki/tls/certs/localhost.crt; cp srv.key /etc/pki/tls/private/localhost.key
# what httpinstance.configure_mod_ssl_certs() and __add_include() do
sed -i -e 's|^</VirtualHost>|SSLCACertificateFile /tmp/ca.crt\nSSLVerifyDepth 5\nInclude /etc/httpd/conf.d/ipa-rewrite.conf\n</VirtualHost>|' \
    /etc/httpd/conf.d/ssl.conf
echo 'ServerName ngweb1.ipa.test' > /etc/httpd/conf.d/00-servername.conf
python3 /t/render.py ipa.conf /etc/httpd/conf.d/ipa.conf
python3 /t/render.py ipa-rewrite.conf /etc/httpd/conf.d/ipa-rewrite.conf
cp /t/zz-test.conf /etc/httpd/conf.d/zz-test.conf
echo "Dogtag AJP proxy" > /etc/httpd/conf.d/ipa-pki-proxy.conf
check "configure_ipa_ca_httpd (generator)" "changed True mode generator" \
    "$(python3 /t/render.py generator /etc/httpd/conf.d/ipa-ca.conf)"
check "ipa-pki-proxy.conf removed" absent \
    "$(test -e /etc/httpd/conf.d/ipa-pki-proxy.conf && echo present || echo absent)"
check "ipa-ca.conf 0640 root:root" "640 root root" "$(stat -c '%a %U %G' /etc/httpd/conf.d/ipa-ca.conf)"
check "second configure is no change" "changed False mode generator" \
    "$(python3 /t/render.py generator /etc/httpd/conf.d/ipa-ca.conf)"
check "apachectl -t" "Syntax OK" "$(apachectl -t 2>&1 | tail -1)"
/usr/sbin/httpd -DFOREGROUND > /tmp/httpd.out 2>&1 &
for i in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1/ && break; sleep 0.5; done
H="--resolve ngweb1.ipa.test:443:127.0.0.1 --resolve ngweb1.ipa.test:80:127.0.0.1"
H="$H --resolve ipa-ca.ipa.test:80:127.0.0.1 --resolve ipa-ca.ipa.test:443:127.0.0.1 --cacert /tmp/ca.crt"
C="--cert /tmp/cli.crt --key /tmp/cli.key"
get() { curl -s $H "$@"; }
code() { curl -s -o /dev/null -w '%{http_code}' $H "$@"; }
for p in /ca/admin/ca/getStatus /kra/admin/kra/getStatus /ca/ee/ca/getCRL /ca/ee/ca/getCertChain \
         /ca/admin/ca/getCertChain /ca/ocsp /ca/ocsp/MEUwQzBBMD8wPTAJBgUrDgMCGgUABBQ//abc; do
    for h in ngweb1.ipa.test ipa-ca.ipa.test; do
        check "http://$h$p reaches the CA" 200 "$(code "http://$h$p")"
    done
done
for p in /ca/rest/certs/search /ca/v2/certs/0x1 /kra/rest/agent/keys /pki/v2/info /acme/directory \
         /ca/agent/ca/updateCRL /ca/ee/ca/profileSubmit /ca/admin/ca/getConfigEntries /ca/ocspx /ca; do
    for h in ngweb1.ipa.test ipa-ca.ipa.test; do
        check "http://$h$p needs TLS" 403 "$(code "http://$h$p")"
    done
done
check "/cafoo is not a CA URL" 404 "$(code http://ngweb1.ipa.test/cafoo)"
out=$(get http://ngweb1.ipa.test/ca/admin/ca/getStatus)
contains "daemon process group ipa-ca" '"mod_wsgi.process_group": "ipa-ca"' "$out"
contains "application group %{GLOBAL}" '"mod_wsgi.application_group": ""' "$out"
contains "daemon user ipaca" '"user": "ipaca"' "$out"
contains "SCRIPT_NAME /ca" '"SCRIPT_NAME": "/ca"' "$out"
contains "raw REQUEST_URI (OCSP GET)" '"REQUEST_URI": "/ca/ocsp/MEUw//QzBB"' \
    "$(get http://ngweb1.ipa.test/ca/ocsp/MEUw//QzBB)"
contains "REST without certificate: NONE" '"SSL_CLIENT_CERT": false, "SSL_CLIENT_VERIFY": "NONE"' \
    "$(get https://ngweb1.ipa.test/ca/rest/certs/search)"
for p in /ca/rest/certs/search /ca/v1/certs /ca/v2/certs/0x1 /kra/rest/agent/keys /kra/v2/config/cert/transport \
         /pki/v2/info /ca/agent/ca/updateCRL /acme/login /acme/enable /acme/disable /acme/logout; do
    contains "https $p: client certificate exported" '"SSL_CLIENT_CERT": true, "SSL_CLIENT_VERIFY": "SUCCESS"' \
        "$(get $C "https://ngweb1.ipa.test$p")"
done
contains "TLS 1.2 renegotiation" '"SSL_CLIENT_VERIFY": "SUCCESS"' \
    "$(get $C --tls-max 1.2 https://ngweb1.ipa.test/ca/rest/certs/search)"
for p in /acme/directory /acme/new-account /ca/ocsp /ca/ee/ca/getCertChain /ca/ee/ca/profileSubmit /acme/loginx; do
    contains "https $p: no client certificate" '"SSL_CLIENT_CERT": false, "SSL_CLIENT_VERIFY": null' \
        "$(get $C "https://ngweb1.ipa.test$p")"
done
contains "forged SSL_CLIENT_* headers ignored" '"SSL_CLIENT_CERT": false, "SSL_CLIENT_VERIFY": "NONE"' \
    "$(get -H 'SSL_CLIENT_CERT: x' -H 'SSL-CLIENT-VERIFY: SUCCESS' https://ngweb1.ipa.test/ca/rest/certs/search)"
contains "WSGIPassAuthorization Off" '"HTTP_AUTHORIZATION": null' \
    "$(get $C -H 'Authorization: Basic eDp5' https://ngweb1.ipa.test/ca/rest/certs/search)"
head -c 200000 /dev/zero > b200k; head -c 300000 /dev/zero > b300k
head -c 4000000 /dev/zero > b4m; head -c 5000000 /dev/zero > b5m
check "200 KiB to /ca with certificate" 200 "$(code $C --data-binary @b200k https://ngweb1.ipa.test/ca/rest/certrequests)"
check "200 KiB to /ca with certificate (TLS 1.2)" 200 \
    "$(code $C --tls-max 1.2 --data-binary @b200k https://ngweb1.ipa.test/ca/rest/certrequests)"
check "300 KiB to /ca refused" 413 "$(code $C --data-binary @b300k https://ngweb1.ipa.test/ca/rest/certrequests)"
check "300 KiB to /acme refused" 413 "$(code --data-binary @b300k https://ngweb1.ipa.test/acme/new-order)"
check "4 MB to /kra with certificate" 200 "$(code $C --data-binary @b4m https://ngweb1.ipa.test/kra/rest/agent/keyrequests)"
check "5 MB to /kra refused" 413 "$(code $C --data-binary @b5m https://ngweb1.ipa.test/kra/rest/agent/keyrequests)"
check "generator: MasterCRL.bin from the publish directory" CRLDATA "$(get http://ipa-ca.ipa.test/ipa/crl/MasterCRL.bin)"
contains "/ipa/wsgi runs in daemon ipa as ipaapi" '"user": "ipaapi"' "$(get https://ngweb1.ipa.test/ipa/wsgi/plugins.py)"
check "embedded mode refused" 500 "$(code http://ngweb1.ipa.test/embedded/e.py)"
check "both daemon sockets below WSGISocketPrefix" 2 "$(ls /run/httpd/wsgi.*.sock 2>/dev/null | wc -l)"
n=0
for pd in /proc/[0-9]*; do
    if tr '\0' ' ' < "$pd/cmdline" 2>/dev/null | grep -q '^(wsgi:ipa-ca)'; then
        [ "$(stat -c %U "$pd")" == ipaca ] && n=$((n+1))
    fi
done
check "two (wsgi:ipa-ca) processes as ipaca" 2 "$n"
check "configure_ipa_ca_httpd (redirect)" "changed True mode redirect" \
    "$(python3 /t/render.py redirect /etc/httpd/conf.d/ipa-ca.conf)"
kill -USR1 "$(cat /run/httpd/httpd.pid)"; sleep 2
for i in $(seq 1 40); do curl -s -o /dev/null http://127.0.0.1/ && break; sleep 0.5; done
check "redirect: MasterCRL.bin 301 to getCRL" \
    "301 http://ngweb1.ipa.test/ca/ee/ca/getCRL?op=getCRL&crlIssuingPoint=MasterCRL" \
    "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' $H http://ipa-ca.ipa.test/ipa/crl/MasterCRL.bin)"
kill "$(cat /run/httpd/httpd.pid)" 2>/dev/null
EOF
}

run_template() {
    echo "== template (httpd in $BUILDER_IMAGE)"
    write_template_fixtures
    local out
    out=$(timeout 600 podman run --rm --name "$template_container" \
        --network none \
        --security-opt label=disable \
        -v "$top:/src:ro" -v "$workdir:/t:ro" "$BUILDER_IMAGE" \
        bash /t/run.sh 2>&1)
    echo "$out" | grep -E '^  (ok|FAIL) '
    while IFS= read -r line; do
        failures+=("${line#  FAIL }")
    done < <(echo "$out" | grep '^  FAIL ')
    if ! echo "$out" | grep -q '^  ok   apachectl -t'; then
        echo "$out" | tail -20
        failures+=("httpd did not start")
    fi
    scenario_result template
}

# -- ngweb1: ng first master -------------------------------------------------

x() {  # command inside the server container
    ng_exec "$NAME" bash -c "$1"
}

run_ngweb1() {
    echo "== $NAME ($IP)"
    ng_require_memory 2500 || { failures+=("not enough memory"); scenario_result "$NAME"; return; }
    server_started=1
    if ! ng_start_server "$NAME" "$IP" "$(ng_image)" \
            -U -r IPA.TEST -n ipa.test -a "$ADMIN_PASSWORD" \
            -p "$DM_PASSWORD" --no-ntp; then
        failures+=("ipa-server-install failed")
        scenario_result "$NAME"
        return
    fi
    local R="--resolve $FQDN:80:$IP --resolve $FQDN:443:$IP"
    R="$R --resolve $CA_HOST:80:$IP --resolve $CA_HOST:443:$IP --cacert /etc/ipa/ca.crt"
    local RA="--cert /var/lib/ipa/ra-agent.pem --key /var/lib/ipa/ra-agent.key"

    check "apachectl -t" "Syntax OK" "$(x 'apachectl -t 2>&1 | tail -1')"
    check "ipa-ca.conf present, 0640 root:root" "640 root root" \
        "$(x 'stat -c "%a %U %G" /etc/httpd/conf.d/ipa-ca.conf')"
    check "no ipa-pki-proxy.conf" absent \
        "$(x 'test -e /etc/httpd/conf.d/ipa-pki-proxy.conf && echo present || echo absent')"
    check "WSGIRestrictEmbedded On in ipa.conf" 1 \
        "$(x 'grep -c "^WSGIRestrictEmbedded On" /etc/httpd/conf.d/ipa.conf')"
    check "CRL mode of the first master" generator \
        "$(x 'python3 -c "from ipaserver.install import httpinstance as h; print(h.ipa_ca_httpd_mode())"')"
    check "no Dogtag listeners (8005/8009/8080/8443)" 0 \
        "$(x "ss -Hltn | grep -cE ':(8005|8009|8080|8443)\b'")"
    check "three WSGI daemon sockets below /run/httpd/wsgi" 3 \
        "$(x 'ls /run/httpd/wsgi.*.sock | wc -l')"
    check "(wsgi:ipa-ca) processes run as ipaca" 2 \
        "$(x 'ps -eo user:20,args | grep "^ipaca .*(wsgi:ipa-ca)" | grep -vc grep')"

    check "getStatus over HTTP: 200" 200 \
        "$(x "curl -s -o /dev/null -w '%{http_code}' $R http://$FQDN/ca/admin/ca/getStatus")"
    check "getStatus says running" 1 \
        "$(x "curl -s $R http://$FQDN/ca/admin/ca/getStatus | grep -c '<Status>running</Status>'")"
    check "REST without client certificate: 401" 401 \
        "$(x "curl -s -o /dev/null -w '%{http_code}' $R -H 'Content-Type: application/json' -d '{}' https://$FQDN/ca/rest/certs/search")"
    check "REST with the RA certificate: 200" 200 \
        "$(x "curl -s -o /dev/null -w '%{http_code}' $R $RA -H 'Content-Type: application/json' -d '{}' https://$FQDN/ca/rest/certs/search")"
    check "REST over plain HTTP refused" 403 \
        "$(x "curl -s -o /dev/null -w '%{http_code}' $R $RA -H 'Content-Type: application/json' -d '{}' http://$CA_HOST/ca/rest/certs/search")"
    local code
    code=$(x "curl -s -o /dev/null -w '%{http_code}' $R -d 'profileId=caServerCert' https://$FQDN/ca/ee/ca/profileSubmit")
    if [ "$code" != 200 ]; then check "profileSubmit not served ($code)" ok ok; else check "profileSubmit not served" "!200" "$code"; fi
    check "OCSP over http://$CA_HOST: RA certificate good" 1 \
        "$(x "openssl ocsp -issuer /etc/ipa/ca.crt -cert /var/lib/ipa/ra-agent.pem -CAfile /etc/ipa/ca.crt -url http://$IP/ca/ocsp -header host=$CA_HOST 2>&1 | grep -c ': good$'")"
    x 'ipa-ca crl-generate >/dev/null 2>&1'
    check "generator: MasterCRL.bin is a DER CRL" 0 \
        "$(x "curl -sf $R http://$CA_HOST/ipa/crl/MasterCRL.bin -o /tmp/crl.der && openssl crl -inform DER -in /tmp/crl.der -noout; echo \$?")"

    x 'python3 -c "from ipaserver.install import httpinstance as h; h.configure_ipa_ca_httpd(\"'"$FQDN"'\", False)" && systemctl restart httpd'
    check "redirect mode: MasterCRL.bin 301 to getCRL" \
        "301 http://$FQDN/ca/ee/ca/getCRL?op=getCRL&crlIssuingPoint=MasterCRL" \
        "$(x "curl -s -o /dev/null -w '%{http_code} %{redirect_url}' $R http://$CA_HOST/ipa/crl/MasterCRL.bin")"
    check "redirect mode: getCRL returns a DER CRL" 0 \
        "$(x "curl -sfL $R http://$CA_HOST/ipa/crl/MasterCRL.bin -o /tmp/crl2.der && openssl crl -inform DER -in /tmp/crl2.der -noout; echo \$?")"
    x 'python3 -c "from ipaserver.install import httpinstance as h; h.configure_ipa_ca_httpd(\"'"$FQDN"'\", True)" && systemctl restart httpd'
    check "back in generator mode" generator \
        "$(x 'python3 -c "from ipaserver.install import httpinstance as h; print(h.ipa_ca_httpd_mode())"')"

    check "anonymous PKINIT (kinit -n)" 0 \
        "$(x 'KRB5CCNAME=FILE:/tmp/anon.cc kinit -n >/dev/null 2>&1; echo $?')"
    check "KDC certificate is RSA" 1 \
        "$(x 'openssl x509 -in /var/kerberos/krb5kdc/kdc.crt -noout -text | grep -c "Public Key Algorithm: rsaEncryption"')"
    check "WebUI password login" 200 \
        "$(x "curl -s -o /dev/null -w '%{http_code}' $R -H 'Referer: https://$FQDN/ipa' -H 'Accept: text/plain' --data-urlencode user=admin --data-urlencode 'password=$ADMIN_PASSWORD' https://$FQDN/ipa/session/login_password")"
    ng_kinit "$NAME" >/dev/null 2>&1
    check "plugins.js (daemon ipa, WSGIRestrictEmbedded)" 1 \
        "$(x "curl -s --negotiate -u : $R https://$FQDN/ipa/ui/js/freeipa/plugins.js | grep -c '^define('")"
    check "migration page runs (daemon ipa)" 1 \
        "$(x "curl -s -D - -o /dev/null --negotiate -u : $R -H 'Referer: https://$FQDN/ipa' --data 'username=nobody&password=x' https://$FQDN/ipa/migration/migration.py | grep -ci '^X-IPA-Migrate-Result:'")"
    check "no embedded-mode errors in the httpd log" 0 \
        "$(x 'grep -c "Embedded mode of mod_wsgi disabled" /var/log/httpd/error_log')"

    ng_rm "$NAME" >/dev/null 2>&1
    server_started=0
    scenario_result "$NAME"
}

ng_lock
case "$what" in
    template) run_template ;;
    ngweb1) run_ngweb1 ;;
    all) run_template; run_ngweb1 ;;
    *) echo "usage: $0 [template|ngweb1|all]"; exit 2 ;;
esac
exit $status
