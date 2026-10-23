#!/bin/bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# Reproduce the Dogtag 11.9 golden-data capture (best effort).
#
# Every step runs INSIDE a throwaway FreeIPA 4.13.4 / Dogtag 11.9 oracle
# container (default "dogtag1", realm IPA.TEST, network ipang-test) through
# "podman exec"; the result is copied to
# ipatests/test_ipaserver/test_ca/data/golden/ (MANIFEST.md is kept).
#
# NEVER point this at anything but a disposable lab container: it installs
# a KRA, enables ACME, issues and revokes certificates, creates and deletes
# sub-CAs, restarts pki-tomcatd with TZ=Europe/Zurich and exports CA/KRA
# private keys.  Nothing is executed on the host except podman.
#
# Usage: contrib/ng/capture-golden.sh [phase ...]
#   phases (default: all of them, in this order):
#     wait enrich acme ipa-wire rest ocsp custodia tzprobe keys files export
# Environment:
#   GOLDEN_CONTAINER  oracle container name (default: dogtag1)
#   GOLDEN_OUT        output directory (default: the golden/ dir in the tree)
#   GOLDEN_WAIT_MIN   minutes to wait for ipa-server-install (default: 45)
#
# The embedded helper programs are written to /root/golden/bin inside the
# container; all intermediate data lives in /root/golden there.

set -euo pipefail

TOP=$(cd "$(dirname "$0")/../.." && pwd)
C=${GOLDEN_CONTAINER:-dogtag1}
OUT=${GOLDEN_OUT:-$TOP/ipatests/test_ipaserver/test_ca/data/golden}
WAIT_MIN=${GOLDEN_WAIT_MIN:-45}
W=/root/golden
ALL_PHASES="wait enrich acme ipa-wire rest ocsp custodia tzprobe keys files
export"

die() { echo "capture-golden: $*" >&2; exit 1; }
log() { echo "== capture-golden: $*"; }
inc() { podman exec "$C" bash -c "$1"; }

check_container() {
    podman container exists "$C" || die "container $C does not exist"
}

check_realm() {
    inc 'grep -q "^realm = IPA.TEST$" /etc/ipa/default.conf' 2>/dev/null \
        || die "$C is not the IPA.TEST lab oracle; refusing to run"
}

phase_wait() {
    local i
    for i in $(seq 1 "$WAIT_MIN"); do
        if inc 'grep -q "The ipa-server-install command was successful" \
                /var/log/ipaserver-install.log' 2>/dev/null; then
            log "ipa-server-install finished"
            return 0
        fi
        if podman logs "$C" 2>&1 | grep -q 'ipa-server-install command failed'
        then
            die "ipa-server-install failed in $C (see podman logs $C)"
        fi
        sleep 60
    done
    die "ipa-server-install did not finish within $WAIT_MIN minutes"
}

install_payload() {
    local tmp
    tmp=$(mktemp -d)
    # shellcheck disable=SC2064
    trap "rm -rf '$tmp'" RETURN
    write_payload "$tmp"
    inc "mkdir -p $W/bin"
    podman cp "$tmp/." "$C:$W/bin/"
}

kinit_admin() {
    printf '%s' "echo 'AdminSecret123!' | kinit admin >/dev/null"
}

phase_enrich() { inc "bash $W/bin/enrich.sh"; }

phase_acme() {
    inc "$(kinit_admin); cd $W/bin && python3 acme_client.py $W/acme"
}

phase_ipa_wire() {
    inc "cd $W/bin && rm -rf $W/ipa-wire && \
         python3 ipa_wire.py $W/ipa-wire $W/state && \
         python3 make_index.py $W/ipa-wire"
}

phase_rest() {
    inc "$(kinit_admin); cd $W/bin && rm -rf $W/rest && \
         python3 rest_capture.py $W/rest $W"
}

phase_ocsp() { inc "rm -rf $W/ocsp; bash $W/bin/ocsp_capture.sh $W/ocsp"; }

phase_custodia() {
    inc "set -e; $(kinit_admin); mkdir -p $W/custodia; cd $W/custodia
        AID=\$(ipa ca-show sub1 --raw | sed -n 's/ *ipacaid: //p')
        echo \$AID > sub1.aid
        NICK=\"caSigningCert cert-pki-ca \$AID\"
        H=/usr/libexec/ipa/custodia/ipa-custodia-pki-tomcat-wrapped
        certutil -L -d /etc/pki/pki-tomcat/alias > nssdb-certs.txt
        \$H --nickname \"\$NICK\" --algorithm 2.16.840.1.101.3.4.1.2 \
            --export ca_wrapped-sub1-aes128cbc.json
        \$H --nickname \"\$NICK\" --algorithm 1.2.840.113549.3.7 \
            --export ca_wrapped-sub1-des3cbc.json
        pki -d /etc/pki/pki-tomcat/alias \
            -C /etc/pki/pki-tomcat/alias/pwdfile.txt \
            ca-authority-key-export \
            --wrap-nickname 'caSigningCert cert-pki-ca' \
            --target-nickname \"\$NICK\" \
            --algorithm 2.16.840.1.101.3.4.1.2 \
            -o sub1-wrapped-key-aes128cbc.der
        R=ca_wrapped-sub1-ipa-pki-retrieve-key
        runuser -u pkiuser -- /usr/libexec/ipa/ipa-pki-retrieve-key \
            \"\$NICK\" dogtag1.ipa.test > \$R.json 2> \$R.err"
}

phase_tzprobe() { inc "bash $W/bin/tzprobe.sh"; }

phase_keys() {
    inc "set -e; P=$W/private-TEST-ONLY; mkdir -p \$P; cd \$P
        printf Secret123 > /tmp/golden-p12pw
        for pair in 'ca-signing:caSigningCert cert-pki-ca' \
                    'kra-storage:storageCert cert-pki-kra' \
                    'kra-transport:transportCert cert-pki-kra'; do
            pk12util -o \${pair%%:*}.p12 -n \"\${pair#*:}\" \
                -d /etc/pki/pki-tomcat/alias \
                -k /etc/pki/pki-tomcat/alias/pwdfile.txt -w /tmp/golden-p12pw
        done
        rm -f /tmp/golden-p12pw
        cp $W/bin/README-private-TEST-ONLY.md README.md"
}

phase_files() {
    inc "rm -rf $W/out; bash $W/bin/capture_files.sh $W/out"
}

phase_export() {
    local E=$W/export d
    inc "set -e; rm -rf $E; mkdir -p $E; cp -a $W/out/. $E/
        for d in rest ipa-wire ocsp custodia tzprobe private-TEST-ONLY; do
            [ -d $W/\$d ] && cp -a $W/\$d $E/\$d
        done
        mkdir -p $E/acme; cp -a $W/acme/. $E/acme/
        mkdir -p $E/vault
        for f in $W/vault/*; do
            case \$f in *private*) ;; *) cp -a \$f $E/vault/ ;; esac
        done
        find $E -type l -delete
        if grep -rlE 'BEGIN (RSA |EC |ENCRYPTED )?PRIVATE KEY' $E; then
            echo 'refusing to export PEM private keys' >&2; exit 1
        fi"
    mkdir -p "$OUT"
    for d in $(inc "ls $E"); do
        rm -rf "${OUT:?}/$d"
    done
    podman cp "$C:$E/." "$OUT/"
    chmod -R u=rwX,go=rX "$OUT"
    (cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z \
        | xargs -0 sha256sum > SHA256SUMS)
    log "golden data exported to $OUT"
}

main() {
    local phases="${*:-$ALL_PHASES}" p ready=
    check_container
    for p in $phases; do
        log "phase $p"
        if [ "$p" != wait ] && [ -z "$ready" ]; then
            check_realm
            install_payload
            ready=1
        fi
        case $p in
            wait) phase_wait ;;
            enrich) phase_enrich ;;
            acme) phase_acme ;;
            ipa-wire) phase_ipa_wire ;;
            rest) phase_rest ;;
            ocsp) phase_ocsp ;;
            custodia) phase_custodia ;;
            tzprobe) phase_tzprobe ;;
            keys) phase_keys ;;
            files) phase_files ;;
            export) phase_export ;;
            *) die "unknown phase $p" ;;
        esac
    done
}

# ------------------------------------------------------------------------
# Embedded helper programs (written verbatim to /root/golden/bin)
# ------------------------------------------------------------------------
write_payload() {
    local dir=$1
    cat > "$dir/golden_http.py" <<'__GOLDEN_PAYLOAD__'
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""HTTP exchange recorder shared by the golden-data capture scripts.

Runs inside the Dogtag oracle container.  Every exchange is stored as
{"request": {...}, "response": {...}} with the raw header list (order and
duplicates preserved) and the body decoded according to its content type.
"""

import base64
import json
import os
import urllib.parse

import requests

from pki.client import SSLContextAdapter

RA_CERT = '/var/lib/ipa/ra-agent.pem'
RA_KEY = '/var/lib/ipa/ra-agent.key'
CA_BUNDLE = '/etc/ipa/ca.crt'


def _as_text(content):
    """Return content as str if it is printable UTF-8 text, else None."""
    try:
        text = content.decode('utf-8')
    except UnicodeDecodeError:
        return None
    # text = valid UTF-8 without C0/C1 control characters (other than
    # TAB/CR/LF); Java's CLDR dates contain U+202F, which is still text
    if any((ord(c) < 32 and c not in '\r\n\t') or 127 <= ord(c) < 160
           for c in text):
        return None
    return text


def decode_body(content, ctype):
    """Return (encoding, value) for a request or response body."""
    if content is None or content == b'' or content == '':
        return 'empty', None
    if isinstance(content, str):
        content = content.encode('utf-8')
    text = _as_text(content)
    if text is None:
        return 'base64', base64.b64encode(content).decode('ascii')
    if 'json' in (ctype or '').lower() or text.lstrip()[:1] in ('{', '['):
        try:
            return 'json', json.loads(text)
        except ValueError:
            pass
    return 'text', text


def raw_headers(resp):
    """Response headers exactly as received (order + duplicates)."""
    orig = getattr(resp.raw, '_original_response', None)
    if orig is not None and getattr(orig, 'msg', None) is not None:
        return [[k, v] for k, v in orig.msg.items()]
    return [[k, v] for k, v in resp.headers.items()]


def exchange(prep, resp, note=None):
    """Build the JSON record for one prepared request and its response."""
    url = urllib.parse.urlsplit(prep.url)
    path = url.path + ('?' + url.query if url.query else '')
    req_ctype = prep.headers.get('Content-Type', '')
    req_enc, req_body = decode_body(prep.body, req_ctype)
    if req_enc == 'json' and isinstance(prep.body, (bytes, str)) and \
            'json' not in req_ctype.lower():
        # keep non-JSON-typed bodies (e.g. raw profiles) verbatim
        req_enc, req_body = 'text', (prep.body.decode('utf-8')
                                     if isinstance(prep.body, bytes)
                                     else prep.body)
    resp_ctype = resp.headers.get('Content-Type', '')
    resp_enc, resp_body = decode_body(resp.content, resp_ctype)
    rec = {
        'request': {
            'method': prep.method,
            'scheme': url.scheme,
            'host': url.hostname,
            'port': url.port or (443 if url.scheme == 'https' else 80),
            'path': path,
            'headers': [[k, v] for k, v in prep.headers.items()],
            'body_encoding': req_enc,
            'body': req_body,
        },
        'response': {
            'status': resp.status_code,
            'reason': resp.reason,
            'headers': raw_headers(resp),
            'body_encoding': resp_enc,
            'body': resp_body,
        },
    }
    if note:
        rec['note'] = note
    return rec


def ra_session(client_cert=True):
    """requests.Session configured like the pki library (TLS 1.3 PHA)."""
    s = requests.Session()
    adapter = SSLContextAdapter()
    s.mount('https://', adapter)
    s.verify = CA_BUNDLE
    if client_cert:
        s.cert = (RA_CERT, RA_KEY)
    return s


class Recorder:
    """Wraps requests.Session.send to record every exchange."""

    def __init__(self):
        self.records = []
        self._orig = None
        self.note = None

    def __enter__(self):
        self._orig = requests.Session.send
        recorder = self

        def send(session, request, **kwargs):
            resp = recorder._orig(session, request, **kwargs)
            recorder.records.append(exchange(request, resp, recorder.note))
            return resp

        requests.Session.send = send
        return self

    def __exit__(self, *exc):
        requests.Session.send = self._orig
        return False


def dump(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as f:
        json.dump(data, f, indent=2, sort_keys=False)
        f.write('\n')
__GOLDEN_PAYLOAD__
    cat > "$dir/enrich.sh" <<'__GOLDEN_PAYLOAD__'
#!/bin/bash
# Enrich the throwaway IPA.TEST oracle realm (runs INSIDE the container).
# Idempotent: every step checks whether it already ran.
set -euo pipefail

G=/root/golden
C=$G/certs
S=$G/state
mkdir -p "$C" "$S" "$G/vault" "$G/logs"
cd "$G"

echo 'AdminSecret123!' | kinit admin >/dev/null

log() { echo "== $*"; }

exists() { "$@" >/dev/null 2>&1; }

# ---------------------------------------------------------------- KRA, ACME
if ! exists ipa vaultconfig-show; then
    log "ipa-kra-install"
    ipa-kra-install -U -p 'DMSecret123!'
fi
if ! ipa-acme-manage status 2>/dev/null | grep -q 'ACME is enabled'; then
    log "ipa-acme-manage enable"
    ipa-acme-manage enable
fi

# ---------------------------------------------------------------- identities
exists ipa user-show alice || ipa user-add alice --first Alice \
    --last Wonder --email alice@ipa.test
exists ipa user-show bob || ipa user-add bob --first Bob \
    --last Builder --email bob@ipa.test
exists ipa host-show web1.ipa.test || \
    ipa host-add web1.ipa.test --ip-address 10.89.150.21
exists ipa host-show web2.ipa.test || \
    ipa host-add web2.ipa.test --ip-address 10.89.150.22
exists ipa host-show web3.ipa.test || ipa host-add web3.ipa.test --force
exists ipa service-show HTTP/web1.ipa.test || \
    ipa service-add HTTP/web1.ipa.test
exists ipa service-show HTTP/web2.ipa.test || \
    ipa service-add HTTP/web2.ipa.test
exists ipa service-show HTTP/web3.ipa.test || \
    ipa service-add HTTP/web3.ipa.test --force
if ! ipa service-show HTTP/web1.ipa.test | grep -q www1.ipa.test; then
    ipa service-add-principal HTTP/web1.ipa.test HTTP/www1.ipa.test
fi

# ---------------------------------------------------------------- sub-CAs
exists ipa ca-show sub1 || ipa ca-add sub1 \
    --subject "CN=Sub One,O=IPA.TEST" --desc "Golden sub-CA one"
exists ipa ca-show sub3 || ipa ca-add sub3 \
    --subject "CN=Sub Three,O=IPA.TEST" --desc "Golden sub-CA three"
# sub2 is created and deleted again (Dogtag revokes its signing cert and
# removes the authority entry); remember its id/serial first.
if [ ! -f "$S/sub2.deleted" ]; then
    exists ipa ca-show sub2 || ipa ca-add sub2 \
        --subject "CN=Sub Two,O=IPA.TEST" --desc "Golden sub-CA two"
    ipa ca-show sub2 --all --raw > "$S/sub2.show.txt"
    ipa ca-show sub2 --certificate-out "$C/sub2-ca.pem" >/dev/null
    ipa ca-disable sub2
    ipa ca-del sub2
    touch "$S/sub2.deleted"
fi
# sub3 stays disabled (enrollment against it must fail with 409)
if [ ! -f "$S/sub3.disabled" ]; then
    ipa ca-disable sub3
    touch "$S/sub3.disabled"
fi
for ca in ipa sub1 sub3; do
    ipa ca-show "$ca" --certificate-out "$C/$ca-ca.pem" >/dev/null
    ipa ca-show "$ca" --chain --certificate-out "$C/$ca-chain.pem" >/dev/null
done

# ---------------------------------------------------------------- profiles
if ! exists ipa certprofile-show IPAuserCert; then
    log "import custom profile IPAuserCert"
    ipa certprofile-show caIPAserviceCert --out "$G/caIPAserviceCert.cfg"
    python3 - "$G/caIPAserviceCert.cfg" "$G/IPAuserCert.cfg" <<'EOF'
import sys
src, dst = sys.argv[1:]
out = []
for line in open(src).read().splitlines():
    k, _, v = line.partition('=')
    if k in ('enable', 'enableBy'):
        continue
    if k == 'profileId':
        v = 'IPAuserCert'
    elif k == 'name':
        v = 'Golden user certificate profile'
    elif k == 'desc':
        v = 'Custom user profile with policies and a generic extension'
    elif k.startswith('policyset.serverCertSet.12.'):
        continue        # no CN-to-SAN copy for user certificates
    elif k == 'policyset.serverCertSet.2.default.params.range':
        v = '365'
    elif k == 'policyset.serverCertSet.7.default.params.exKeyUsageOIDs':
        v = '1.3.6.1.5.5.7.3.2,1.3.6.1.5.5.7.3.4,1.3.6.1.4.1.311.20.2.2'
    elif k == 'policyset.serverCertSet.list':
        v = '1,2,3,4,5,6,7,8,9,10,11,13,14'
    out.append(f'{k}={v}')
p = 'policyset.serverCertSet'
out += [
    f'{p}.13.constraint.class_id=noConstraintImpl',
    f'{p}.13.constraint.name=No Constraint',
    f'{p}.13.default.class_id=certificatePoliciesExtDefaultImpl',
    f'{p}.13.default.name=Certificate Policies Extension Default',
    f'{p}.13.default.params.PoliciesExt.num=1',
    f'{p}.13.default.params.PoliciesExt.certPolicy0.enable=true',
    f'{p}.13.default.params.PoliciesExt.certPolicy0.policyId='
    '1.3.6.1.4.1.32473.1.1',
    f'{p}.13.default.params.PoliciesExt.certPolicy0.PolicyQualifiers0.'
    'CPSURI.enable=true',
    f'{p}.13.default.params.PoliciesExt.certPolicy0.PolicyQualifiers0.'
    'CPSURI.value=http://ipa-ca.ipa.test/cps.html',
    f'{p}.13.default.params.PoliciesExt.certPolicy0.PolicyQualifiers0.'
    'usernotice.enable=false',
    f'{p}.13.default.params.PoliciesExt.certPolicy0.PolicyQualifiers0.'
    'usernotice.explicitText.value=',
    f'{p}.13.default.params.PoliciesExt.certPolicy0.PolicyQualifiers0.'
    'usernotice.noticeReference.noticeNumbers=',
    f'{p}.13.default.params.PoliciesExt.certPolicy0.PolicyQualifiers0.'
    'usernotice.noticeReference.organization=',
    f'{p}.14.constraint.class_id=noConstraintImpl',
    f'{p}.14.constraint.name=No Constraint',
    f'{p}.14.default.class_id=genericExtDefaultImpl',
    f'{p}.14.default.name=Generic Extension (MS template name)',
    f'{p}.14.default.params.genericExtCritical=false',
    f'{p}.14.default.params.genericExtOID=1.3.6.1.4.1.311.20.2',
    # BMPString "User"
    f'{p}.14.default.params.genericExtData=1e080055007300650072',
]
open(dst, 'w').write('\n'.join(sorted(out)) + '\n')
EOF
    ipa certprofile-import IPAuserCert --file "$G/IPAuserCert.cfg" \
        --desc "Golden user certificate profile" --store true
fi

# ---------------------------------------------------------------- CA ACLs
if ! exists ipa caacl-show users_IPAuserCert; then
    ipa caacl-add users_IPAuserCert --usercat all \
        --desc "users may use IPAuserCert"
    ipa caacl-add-profile users_IPAuserCert --certprofiles IPAuserCert
    ipa caacl-add-ca users_IPAuserCert --cas ipa
fi
if ! exists ipa caacl-show subcas_services; then
    ipa caacl-add subcas_services --hostcat all --servicecat all \
        --desc "hosts and services may use the golden sub-CAs"
    ipa caacl-add-profile subcas_services --certprofiles caIPAserviceCert
    ipa caacl-add-ca subcas_services --cas sub1 --cas sub3
fi

# ---------------------------------------------------------------- CSRs
cat > "$G/krb5pn.cnf" <<'EOF'
[ req ]
distinguished_name = dn
prompt = no
req_extensions = ext
[ dn ]
O = IPA.TEST
CN = bob
[ ext ]
subjectAltName = @san
[ san ]
otherName.1 = 1.3.6.1.5.2.2;SEQUENCE:kpn
email.1 = bob@ipa.test
[ kpn ]
realm = EXP:0,GeneralString:IPA.TEST
principalname = EXP:1,SEQUENCE:pn
[ pn ]
nametype = EXP:0,INTEGER:1
namestring = EXP:1,SEQUENCE:ns
[ ns ]
n1 = GeneralString:bob
EOF

mkcsr() {
    # mkcsr <name> <subject> [<subjectAltName>]
    local n=$1 subj=$2 san=${3:-}
    [ -f "$C/$n.csr" ] && return 0
    if [ -n "$san" ]; then
        openssl req -new -newkey rsa:2048 -nodes -keyout "$C/$n.key" \
            -subj "$subj" -addext "subjectAltName=$san" -out "$C/$n.csr" \
            2>/dev/null
    else
        openssl req -new -newkey rsa:2048 -nodes -keyout "$C/$n.key" \
            -subj "$subj" -out "$C/$n.csr" 2>/dev/null
    fi
}

issue() {
    # issue <name> <principal> <profile> <ca>
    local n=$1 p=$2 prof=$3 ca=$4
    [ -f "$C/$n.pem" ] && return 0
    log "cert-request $n ($p, $prof, $ca)"
    ipa cert-request "$C/$n.csr" --principal "$p" --profile-id "$prof" \
        --ca "$ca" --certificate-out "$C/$n.pem" > "$C/$n.request.txt"
    local serial rid
    serial=$(openssl x509 -in "$C/$n.pem" -noout -serial | cut -d= -f2)
    serial=$(python3 -c "print(hex(int('$serial', 16)))")
    printf '%s\t%s\t%s\t%s\t%s\n' "$n" "$serial" "$p" "$prof" "$ca" \
        >> "$S/certs.tsv"
}

mkcsr svc-web1 "/O=IPA.TEST/CN=web1.ipa.test" \
    "DNS:web1.ipa.test,DNS:www1.ipa.test,IP:10.89.150.21"
mkcsr host-web1 "/O=IPA.TEST/CN=web1.ipa.test"
mkcsr user-alice "/O=IPA.TEST/CN=alice" \
    "otherName:1.3.6.1.4.1.311.20.2.3;UTF8:alice@IPA.TEST,email:alice@ipa.test"
if [ ! -f "$C/user-bob.csr" ]; then
    openssl req -new -newkey rsa:2048 -nodes -keyout "$C/user-bob.key" \
        -config "$G/krb5pn.cnf" -out "$C/user-bob.csr" 2>/dev/null
fi
mkcsr sub1-web2 "/O=IPA.TEST/CN=web2.ipa.test" "DNS:web2.ipa.test"
for r in unspecified keycompromise affiliation superseded hold \
         holdremoved privwithdrawn; do
    mkcsr "rev-$r" "/O=IPA.TEST/CN=web2.ipa.test" "DNS:web2.ipa.test"
done
mkcsr sub1-rev-cessation "/O=IPA.TEST/CN=web2.ipa.test" "DNS:web2.ipa.test"
mkcsr web3-nodns "/O=IPA.TEST/CN=web3.ipa.test"

issue svc-web1 HTTP/web1.ipa.test caIPAserviceCert ipa
issue host-web1 host/web1.ipa.test caIPAserviceCert ipa
issue user-alice alice IPAuserCert ipa
issue user-bob bob IPAuserCert ipa
issue sub1-web2 HTTP/web2.ipa.test caIPAserviceCert sub1
for r in unspecified keycompromise affiliation superseded hold \
         holdremoved privwithdrawn; do
    issue "rev-$r" HTTP/web2.ipa.test caIPAserviceCert ipa
done
issue sub1-rev-cessation HTTP/web2.ipa.test caIPAserviceCert sub1
issue web3-nodns HTTP/web3.ipa.test caIPAserviceCert ipa

# ---------------------------------------------------------------- revocation
serial_of() { awk -F'\t' -v n="$1" '$1 == n {print $2}' "$S/certs.tsv"; }
ca_of() { awk -F'\t' -v n="$1" '$1 == n {print $5}' "$S/certs.tsv"; }
revoke() {
    # revoke <name> <reason>
    local n=$1 reason=$2
    [ -f "$S/$n.revoked" ] && return 0
    log "cert-revoke $n reason $reason"
    ipa cert-revoke "$(serial_of "$n")" --ca "$(ca_of "$n")" \
        --revocation-reason "$reason"
    date -u +%Y-%m-%dT%H:%M:%SZ > "$S/$n.revoked"
}
revoke rev-unspecified 0
revoke rev-keycompromise 1
revoke rev-affiliation 3
revoke rev-superseded 4
revoke rev-hold 6
revoke rev-holdremoved 6
revoke rev-privwithdrawn 9
revoke sub1-rev-cessation 5
if [ ! -f "$S/rev-holdremoved.unrevoked" ]; then
    ipa cert-remove-hold "$(serial_of rev-holdremoved)" \
        --ca "$(ca_of rev-holdremoved)"
    date -u +%Y-%m-%dT%H:%M:%SZ > "$S/rev-holdremoved.unrevoked"
fi

# ---------------------------------------------------------------- vaults
V=$G/vault
if [ ! -f "$V/vasym-private.pem" ]; then
    openssl genrsa -out "$V/vasym-private.pem" 2048 2>/dev/null
    openssl rsa -in "$V/vasym-private.pem" -pubout \
        -out "$V/vasym-public.pem" 2>/dev/null
fi
printf 'golden standard vault payload v1\n' > "$V/vstd-v1.txt"
printf 'golden standard vault payload v2\n' > "$V/vstd-v2.txt"
printf 'golden symmetric vault payload\n' > "$V/vsym.txt"
printf 'golden asymmetric vault payload\n' > "$V/vasym.txt"
printf 'golden shared vault payload\n' > "$V/vshared.txt"
printf 'golden service vault payload\n' > "$V/vsvc.txt"
printf 'golden alice vault payload\n' > "$V/valice.txt"


if ! exists ipa vault-show vstd; then
    ipa -vv vault-add vstd --type standard --desc "golden standard" \
        > "$V/vstd.add.out" 2> "$V/vstd.add.vv"
    ipa -vv vault-archive vstd --in "$V/vstd-v1.txt" \
        > "$V/vstd.archive1.out" 2> "$V/vstd.archive1.vv"
    ipa -vv vault-archive vstd --in "$V/vstd-v2.txt" \
        > "$V/vstd.archive2.out" 2> "$V/vstd.archive2.vv"
    ipa -vv vault-retrieve vstd --out "$V/vstd.retrieved" \
        > "$V/vstd.retrieve.out" 2> "$V/vstd.retrieve.vv"
fi
if ! exists ipa vault-show vsym; then
    ipa -vv vault-add vsym --type symmetric --password Secret123 \
        --desc "golden symmetric" > "$V/vsym.add.out" 2> "$V/vsym.add.vv"
    ipa -vv vault-archive vsym --in "$V/vsym.txt" --password Secret123 \
        > "$V/vsym.archive.out" 2> "$V/vsym.archive.vv"
    ipa -vv vault-retrieve vsym --out "$V/vsym.retrieved" \
        --password Secret123 \
        > "$V/vsym.retrieve.out" 2> "$V/vsym.retrieve.vv"
fi
if ! exists ipa vault-show vasym; then
    ipa -vv vault-add vasym --type asymmetric \
        --public-key-file "$V/vasym-public.pem" --desc "golden asymmetric" \
        > "$V/vasym.add.out" 2> "$V/vasym.add.vv"
    ipa -vv vault-archive vasym --in "$V/vasym.txt" \
        > "$V/vasym.archive.out" 2> "$V/vasym.archive.vv"
    ipa -vv vault-retrieve vasym --out "$V/vasym.retrieved" \
        --private-key-file "$V/vasym-private.pem" \
        > "$V/vasym.retrieve.out" 2> "$V/vasym.retrieve.vv"
fi
if ! exists ipa vault-show vshared --shared; then
    ipa vault-add vshared --shared --type standard --desc "golden shared"
    ipa vault-archive vshared --shared --in "$V/vshared.txt"
fi
if ! exists ipa vault-show vsvc --service HTTP/web1.ipa.test; then
    ipa vault-add vsvc --service HTTP/web1.ipa.test --type standard \
        --desc "golden service vault"
    ipa vault-archive vsvc --service HTTP/web1.ipa.test --in "$V/vsvc.txt"
fi
if ! exists ipa vault-show valice --user alice; then
    ipa vault-add valice --user alice --type standard \
        --desc "golden alice vault"
    ipa vault-archive valice --user alice --in "$V/valice.txt"
fi
if [ ! -f "$S/vdel.deleted" ]; then
    exists ipa vault-show vdel || ipa vault-add vdel --type standard
    ipa vault-archive vdel --in "$V/vstd-v1.txt"
    ipa vault-del vdel
    touch "$S/vdel.deleted"
fi
for v in vstd vsym vasym; do
    ipa vault-show "$v" --all --raw > "$V/$v.show.txt"
done
ipa vault-show vshared --shared --all --raw > "$V/vshared.show.txt"
ipa vault-show vsvc --service HTTP/web1.ipa.test --all --raw \
    > "$V/vsvc.show.txt"
ipa vault-show valice --user alice --all --raw > "$V/valice.show.txt"
ipa vaultconfig-show --all --raw > "$V/vaultconfig.show.txt"
ipa vaultconfig-show --transport-out "$V/transport.pem" >/dev/null

log "enrichment complete"
__GOLDEN_PAYLOAD__
    cat > "$dir/acme_client.py" <<'__GOLDEN_PAYLOAD__'
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Minimal RFC 8555 client that records every exchange with Dogtag ACME.

Runs inside the oracle container.  Usage: acme_client.py <outdir>
Writes one JSON file per flow into <outdir> (list of exchanges, each with
the decoded JWS protected header and payload next to the raw body) and the
issued certificates as PEM.
"""

import base64
import hashlib
import json
import os
import subprocess
import sys
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from jwcrypto import jwk, jws
from jwcrypto.common import json_encode

import golden_http

DIRECTORY = 'https://ipa-ca.ipa.test/acme/directory'
WELL_KNOWN = '/var/www/html/.well-known/acme-challenge'


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def b64u_decode(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


class Client:
    def __init__(self, recorder):
        self.rec = recorder
        self.session = golden_http.ra_session(client_cert=False)
        self.key = jwk.JWK.generate(kty='EC', crv='P-256')
        self.kid = None
        self.nonce = None
        self.directory = None

    def _keep_nonce(self, resp):
        if 'Replay-Nonce' in resp.headers:
            self.nonce = resp.headers['Replay-Nonce']

    def get(self, url, note):
        self.rec.note = note
        resp = self.session.get(url)
        self._keep_nonce(resp)
        return resp

    def head(self, url, note):
        self.rec.note = note
        resp = self.session.head(url)
        self._keep_nonce(resp)
        return resp

    def post(self, url, payload, note, use_jwk=False, nonce=None,
             key=None, expect_error=False):
        resp = self._post(url, payload, note, use_jwk, nonce, key)
        if resp.status_code == 500 and not expect_error:
            # Dogtag 11.9 rejects ES256 signatures whose r or s starts with
            # 0xff followed by a byte >= 0x80 ("Invalid JWS", HTTP 500);
            # keep the failed exchange as evidence and retry once.
            self.rec.records[-1]['note'] += ' [spurious 500, retried]'
            resp = self._post(url, payload, note + ' (retry)', use_jwk,
                              None, key)
        return resp

    def _post(self, url, payload, note, use_jwk=False, nonce=None,
              key=None):
        key = key or self.key
        if self.nonce is None and nonce is None:
            self.head(self.directory['newNonce'], 'new-nonce (HEAD)')
        protected = {'alg': 'ES256', 'nonce': nonce or self.nonce,
                     'url': url}
        if use_jwk or self.kid is None:
            protected['jwk'] = json.loads(key.export_public())
        else:
            protected['kid'] = self.kid
        body = b'' if payload is None else json_encode(payload).encode()
        token = jws.JWS(body)
        token.add_signature(key, alg='ES256',
                            protected=json_encode(protected))
        data = token.serialize()
        self.nonce = None
        self.rec.note = note
        resp = self.session.post(
            url, data=data,
            headers={'Content-Type': 'application/jose+json'})
        self._keep_nonce(resp)
        rec = self.rec.records[-1]
        rec['request']['jws'] = {
            'protected': protected,
            'payload': None if payload is None else payload,
            'post_as_get': payload is None,
        }
        return resp

    def thumbprint(self):
        return self.key.thumbprint()

    def key_authorization(self, token):
        return f'{token}.{self.thumbprint()}'


def make_csr(names, key_type='rsa'):
    if key_type == 'rsa':
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        key = ec.generate_private_key(ec.SECP256R1())
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
    builder = builder.add_extension(
        x509.SubjectAlternativeName([x509.DNSName(n) for n in names]),
        critical=False)
    csr = builder.sign(key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.DER)


def dns_txt(name, value, add=True):
    rel = name[:-len('.ipa.test')]
    op = 'dnsrecord-add' if add else 'dnsrecord-del'
    subprocess.run(['ipa', op, 'ipa.test', f'_acme-challenge.{rel}',
                    f'--txt-rec={value}'], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def poll(client, url, want, note, tries=30):
    for _ in range(tries):
        resp = client.post(url, None, note)
        try:
            status = resp.json().get('status')
        except ValueError:
            status = None
        if status in want or status == 'invalid':
            return resp
        time.sleep(2)
    return resp


def order_flow(client, name, challenge_type, outdir, tag, csr_key='rsa'):
    resp = client.post(client.directory['newOrder'],
                       {'identifiers': [{'type': 'dns', 'value': name}]},
                       f'{tag}: new-order')
    order_url = resp.headers.get('Location')
    order = resp.json()
    authz_url = order['authorizations'][0]
    authz = client.post(authz_url, None, f'{tag}: authz (POST-as-GET)')
    chall = [c for c in authz.json()['challenges']
             if c['type'] == challenge_type][0]
    keyauth = client.key_authorization(chall['token'])
    if challenge_type == 'dns-01':
        txt = b64u(hashlib.sha256(keyauth.encode()).digest())
        dns_txt(name, txt)
        time.sleep(3)
    else:
        os.makedirs(WELL_KNOWN, exist_ok=True)
        with open(os.path.join(WELL_KNOWN, chall['token']), 'w') as f:
            f.write(keyauth)
    client.post(chall['url'], {}, f'{tag}: respond to {challenge_type}')
    poll(client, authz_url, ('valid',), f'{tag}: poll authz')
    client.post(chall['url'], None, f'{tag}: challenge (POST-as-GET)')
    poll(client, order_url, ('ready', 'valid'), f'{tag}: poll order (ready)')
    csr = make_csr([name], csr_key)
    resp = client.post(order['finalize'], {'csr': b64u(csr)},
                       f'{tag}: finalize ({csr_key} CSR)',
                       expect_error=(csr_key != 'rsa'))
    result = {'order_url': order_url, 'name': name,
              'challenge': challenge_type, 'csr_der_b64': b64u(csr)}
    if resp.status_code >= 400:
        try:
            result['finalize_error'] = resp.json()
        except ValueError:
            result['finalize_error'] = {'status': resp.status_code,
                                        'text': resp.text[:2000]}
    else:
        resp = poll(client, order_url, ('valid',), f'{tag}: poll order')
        cert_url = resp.json().get('certificate')
        if cert_url:
            cert = client.post(cert_url, None,
                               f'{tag}: download certificate')
            with open(os.path.join(outdir, f'{tag}-chain.pem'), 'w') as f:
                f.write(cert.text)
            result['certificate_url'] = cert_url
            result['chain_pem'] = cert.text
    if challenge_type == 'dns-01':
        dns_txt(name, txt, add=False)
    else:
        os.unlink(os.path.join(WELL_KNOWN, chall['token']))
    return result


def main(outdir):
    os.makedirs(outdir, exist_ok=True)
    flows = {}
    rec = golden_http.Recorder()
    try:
        rec.__enter__()
        run_flows(rec, outdir, flows)
    finally:
        rec.__exit__(None, None, None)
        golden_http.dump(os.path.join(outdir, 'acme-exchanges.json'),
                         rec.records)
        golden_http.dump(os.path.join(outdir, 'acme-flows.json'), flows)


def run_flows(rec, outdir, flows):
    if True:
        client = Client(rec)
        client.directory = client.get(DIRECTORY, 'directory').json()
        client.head(client.directory['newNonce'], 'new-nonce (HEAD)')
        client.get(client.directory['newNonce'], 'new-nonce (GET)')
        # error: bad nonce
        client.post(client.directory['newAccount'],
                    {'termsOfServiceAgreed': True}, 'new-account bad nonce',
                    use_jwk=True, nonce='AAAAbadnonceAAAA',
                    expect_error=True)
        resp = client.post(client.directory['newAccount'],
                           {'termsOfServiceAgreed': True,
                            'contact': ['mailto:acme@ipa.test']},
                           'new-account', use_jwk=True)
        client.kid = resp.headers['Location']
        client.post(client.directory['newAccount'],
                    {'onlyReturnExisting': True},
                    'new-account onlyReturnExisting (existing)',
                    use_jwk=True)
        client.post(client.kid, None, 'account (POST-as-GET)')
        client.post(client.kid, {'contact': ['mailto:acme2@ipa.test']},
                    'account update contact')
        flows['account'] = {'kid': client.kid,
                            'jwk': json.loads(client.key.export_public()),
                            'thumbprint': client.thumbprint()}
        flows['dns01'] = order_flow(client, 'acme1.ipa.test', 'dns-01',
                                    outdir, 'dns01')
        flows['http01'] = order_flow(client, 'dogtag1.ipa.test', 'http-01',
                                     outdir, 'http01')
        flows['ec_csr'] = order_flow(client, 'acme2.ipa.test', 'dns-01',
                                     outdir, 'ec-csr', csr_key='ec')
        # error: finalize an order whose authorization is still pending
        resp = client.post(client.directory['newOrder'],
                           {'identifiers': [{'type': 'dns',
                                             'value': 'acme4.ipa.test'}]},
                           'not-ready: new-order')
        client.post(resp.json()['finalize'],
                    {'csr': b64u(make_csr(['acme4.ipa.test']))},
                    'not-ready: finalize while pending (orderNotReady)',
                    expect_error=True)
        # error: unknown order / authz (POST-as-GET)
        base = client.directory['newOrder'].rsplit('/', 1)[0]
        client.post(base + '/order/doesnotexist', None,
                    'unknown order (POST-as-GET)', expect_error=True)
        client.post(base + '/authz/doesnotexist', None,
                    'unknown authz (POST-as-GET)', expect_error=True)
        # error: wildcard identifier (policy.wildcard=false)
        client.post(client.directory['newOrder'],
                    {'identifiers': [{'type': 'dns',
                                      'value': '*.ipa.test'}]},
                    'new-order wildcard (rejected)', expect_error=True)
        # error: unsupported identifier type
        client.post(client.directory['newOrder'],
                    {'identifiers': [{'type': 'ip',
                                      'value': '10.89.150.10'}]},
                    'new-order ip identifier (rejected)',
                    expect_error=True)
        # revoke the http-01 certificate with the account key
        chain = flows['http01'].get('chain_pem')
        if chain:
            leaf = x509.load_pem_x509_certificates(chain.encode())[0]
            der = leaf.public_bytes(serialization.Encoding.DER)
            client.post(client.directory['revokeCert'],
                        {'certificate': b64u(der), 'reason': 4},
                        'revoke-cert reason 4 (account key)')
            client.post(client.directory['revokeCert'],
                        {'certificate': b64u(der), 'reason': 4},
                        'revoke-cert again (already revoked)',
                        expect_error=True)
            flows['http01']['revoked_serial'] = hex(leaf.serial_number)
        # second account, deactivated
        other = Client(rec)
        other.directory = client.directory
        resp = other.post(other.directory['newAccount'],
                          {'termsOfServiceAgreed': True},
                          'second new-account', use_jwk=True)
        other.kid = resp.headers['Location']
        other.post(other.kid, {'status': 'deactivated'},
                   'second account deactivate')
        other.post(other.directory['newOrder'],
                   {'identifiers': [{'type': 'dns',
                                     'value': 'acme3.ipa.test'}]},
                   'new-order by deactivated account (rejected)',
                   expect_error=True)
        flows['deactivated_account'] = {'kid': other.kid}


if __name__ == '__main__':
    main(sys.argv[1])
__GOLDEN_PAYLOAD__
    cat > "$dir/ipa_wire.py" <<'__GOLDEN_PAYLOAD__'
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Record the exact CA/KRA wire traffic of real FreeIPA 4.13.4 commands.

Runs INSIDE the oracle container as root.  The IPA framework is bootstrapped
in server context (ldapi autobind), the operator principal is set to admin,
and every HTTP exchange made by the pki client library on behalf of a
command is recorded (requests.Session.send is wrapped).

Usage: ipa_wire.py <outdir> <state-dir>
Writes <outdir>/<nn>-<operation>.json, each:
  {"operation", "call", "result" | "error", "exchanges": [...], "secrets"?}
"""

import base64
import datetime
import json
import os
import re
import sys
import traceback

from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives import padding as sympad
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.x509.oid import NameOID

from ipalib import api, errors
from ipalib.request import context
from ipapython.dn import DN

import golden_http

OUT = sys.argv[1]
STATE = sys.argv[2]
ONLY = re.compile(sys.argv[3]) if len(sys.argv) > 3 else None
SEQ = [0]


def jsonable(obj):
    if isinstance(obj, bytes):
        return {'__base64__': base64.b64encode(obj).decode('ascii')}
    if isinstance(obj, (DN, datetime.datetime)):
        return str(obj)
    if isinstance(obj, (list, tuple)):
        return [jsonable(o) for o in obj]
    if isinstance(obj, dict):
        return {str(k): jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)


def run(name, call, func, secrets=None):
    """Run func() while recording; store result or error."""
    SEQ[0] += 1
    if ONLY is not None and not ONLY.search(name):
        return {}
    rec = golden_http.Recorder()
    data = {'operation': name, 'call': call}
    with rec:
        try:
            data['result'] = jsonable(func())
        except errors.PublicError as e:
            data['error'] = {'class': type(e).__name__, 'errno': e.errno,
                             'message': str(e)}
        except Exception as e:
            data['error'] = {'class': type(e).__name__, 'message': str(e),
                             'traceback': traceback.format_exc()}
    data['exchanges'] = rec.records
    if secrets:
        data['secrets_TEST_ONLY'] = jsonable(secrets)
    golden_http.dump(os.path.join(OUT, f'{SEQ[0]:02d}-{name}.json'), data)
    print(f'{SEQ[0]:02d} {name}: '
          f'{"ERROR " + data["error"]["class"] if "error" in data else "ok"}'
          f' ({len(rec.records)} exchanges)')
    return data


def state_serial(name):
    with open(os.path.join(STATE, 'certs.tsv')) as f:
        for line in f:
            cols = line.rstrip('\n').split('\t')
            if cols[0] == name:
                return int(cols[1], 16)
    raise KeyError(name)


def make_csr(cn, sans=(), key='rsa'):
    if key == 'rsa':
        pkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        pkey = ec.generate_private_key(ec.SECP256R1())
    b = cx509.CertificateSigningRequestBuilder().subject_name(cx509.Name([
        cx509.NameAttribute(NameOID.ORGANIZATION_NAME, 'IPA.TEST'),
        cx509.NameAttribute(NameOID.COMMON_NAME, cn)]))
    if sans:
        b = b.add_extension(cx509.SubjectAlternativeName(
            [cx509.DNSName(s) for s in sans]), critical=False)
    csr = b.sign(pkey, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM).decode('ascii')


def wrap_for_kra(transport_der, plaintext, algo='aes-128-cbc', oaep=False):
    """Client-side vault wrapping exactly like ipaclient/plugins/vault.py."""
    if algo == 'aes-128-cbc':
        session_key = os.urandom(16)
        alg = algorithms.AES(session_key)
    else:
        session_key = os.urandom(24)
        alg = algorithms.TripleDES(session_key)
    cert = cx509.load_der_x509_certificate(transport_der)
    if oaep:
        pad = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                           algorithm=hashes.SHA256(), label=None)
    else:
        pad = padding.PKCS1v15()
    wrapped_session_key = cert.public_key().encrypt(session_key, pad)
    json_vault_data = json.dumps(
        {'data': base64.b64encode(plaintext).decode('utf-8')}
    ).encode('utf-8')
    nonce = os.urandom(alg.block_size // 8)
    padder = sympad.PKCS7(alg.block_size).padder()
    padded = padder.update(json_vault_data) + padder.finalize()
    enc = Cipher(alg, modes.CBC(nonce)).encryptor()
    vault_data = enc.update(padded) + enc.finalize()
    return {
        'session_key': session_key,
        'wrapped_session_key': wrapped_session_key,
        'nonce': nonce,
        'json_vault_data': json_vault_data,
        'vault_data': vault_data,
        'algorithm': algo,
        'session_key_padding': 'OAEP-SHA256' if oaep else 'PKCS1v15',
    }


def unwrap_response(session_key, algo, nonce, vault_data):
    if algo == 'aes-128-cbc':
        alg = algorithms.AES(session_key)
    else:
        alg = algorithms.TripleDES(session_key)
    dec = Cipher(alg, modes.CBC(nonce)).decryptor()
    padded = dec.update(vault_data) + dec.finalize()
    unpadder = sympad.PKCS7(alg.block_size).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def session_key_only(transport_der, algo='aes-128-cbc', oaep=False):
    w = wrap_for_kra(transport_der, b'', algo, oaep)
    return {k: w[k] for k in ('session_key', 'wrapped_session_key',
                              'algorithm', 'session_key_padding')}


def main():
    os.makedirs(OUT, exist_ok=True)
    api.bootstrap(in_server=True, context='server', confdir='/etc/ipa',
                  log=None)
    api.finalize()
    api.Backend.ldap2.connect()
    context.principal = 'admin@IPA.TEST'
    cmd = api.Command

    # make the script re-runnable
    try:
        cmd.ca_disable('sub4')
    except errors.PublicError:
        pass
    for clean in (lambda: cmd.ca_del('sub4'),
                  lambda: cmd.certprofile_del('goldenWire')):
        try:
            clean()
        except errors.PublicError:
            pass

    svc = state_serial('svc-web1')
    kc = state_serial('rev-keycompromise')
    hold = state_serial('rev-hold')
    sub1cert = state_serial('sub1-web2')

    # ------------------------------------------------------------ certs
    run('cert_show', f'cert_show({svc})', lambda: cmd.cert_show(svc))
    run('cert_show-all', f'cert_show({svc}, all=True)',
        lambda: cmd.cert_show(svc, all=True))
    run('cert_show-revoked-keycompromise', f'cert_show({kc}, all=True)',
        lambda: cmd.cert_show(kc, all=True))
    run('cert_show-on-hold', f'cert_show({hold}, all=True)',
        lambda: cmd.cert_show(hold, all=True))
    run('cert_show-subca', f"cert_show({sub1cert}, cacn='sub1', all=True)",
        lambda: cmd.cert_show(sub1cert, cacn='sub1', all=True))
    run('cert_show-wrong-ca', f"cert_show({svc}, cacn='sub1')",
        lambda: cmd.cert_show(svc, cacn='sub1'))
    run('cert_show-unknown', 'cert_show(0x1f)', lambda: cmd.cert_show(31))

    finds = [
        ('cert_find-all', {'all': True, 'sizelimit': 3}),
        ('cert_find-revocation_reason', {'revocation_reason': 1}),
        ('cert_find-subject', {'subject': 'web1.ipa.test'}),
        ('cert_find-subject-exactly', {'subject': 'web1.ipa.test',
                                       'exactly': True}),
        ('cert_find-cacn-sub1', {'cacn': 'sub1'}),
        ('cert_find-issuer', {'issuer': 'CN=Sub One,O=IPA.TEST'}),
        ('cert_find-status-revoked', {'status': 'REVOKED'}),
        ('cert_find-serial-range', {'min_serial_number': kc,
                                    'max_serial_number': svc}),
        ('cert_find-validnotafter', {'validnotafter_from':
                                     datetime.datetime(2027, 1, 1),
                                     'validnotafter_to':
                                     datetime.datetime(2030, 1, 1)}),
        ('cert_find-issuedon', {'issuedon_from':
                                datetime.datetime(2026, 10, 1)}),
        ('cert_find-revokedon', {'revokedon_from':
                                 datetime.datetime(2026, 10, 1),
                                 'revokedon_to':
                                 datetime.datetime(2026, 12, 31)}),
        ('cert_find-sizelimit', {'sizelimit': 2}),
    ]
    for name, opts in finds:
        run(name, f'cert_find(**{opts!r})',
            lambda opts=opts: cmd.cert_find(**opts))

    csr = make_csr('web3.ipa.test')
    issued = run('cert_request',
                 "cert_request(csr, principal='HTTP/web3.ipa.test', "
                 "profile_id='caIPAserviceCert')",
                 lambda: cmd.cert_request(
                     csr, principal='HTTP/web3.ipa.test',
                     profile_id='caIPAserviceCert', all=True),
                 secrets={'csr_pem': csr})
    run('cert_request-subca-chain',
        "cert_request(csr, principal='HTTP/web3.ipa.test', cacn='sub1', "
        "chain=True)",
        lambda: cmd.cert_request(
            make_csr('web3.ipa.test'), principal='HTTP/web3.ipa.test',
            profile_id='caIPAserviceCert', cacn='sub1', chain=True))
    run('cert_request-disabled-ca',
        "cert_request(csr, principal='HTTP/web3.ipa.test', cacn='sub3')",
        lambda: cmd.cert_request(
            make_csr('web3.ipa.test'), principal='HTTP/web3.ipa.test',
            profile_id='caIPAserviceCert', cacn='sub3'))
    run('cert_request-ec-key-rejected',
        "cert_request(<EC P-256 csr>, principal='HTTP/web3.ipa.test')",
        lambda: cmd.cert_request(
            make_csr('web3.ipa.test', key='ec'),
            principal='HTTP/web3.ipa.test', profile_id='caIPAserviceCert'))
    if 'result' in issued:
        res = issued['result']['result']
        serial = int(res['serial_number'])
        rid = res.get('request_id')
        if rid:
            run('cert_status', f'cert_status({rid!r})',
                lambda: cmd.cert_status(rid))
            rid_dec = str(int(rid, 0))
            run('cert_status-decimal', f'cert_status({rid_dec!r})',
                lambda: cmd.cert_status(rid_dec))
        run('cert_revoke-superseded',
            f'cert_revoke({serial}, revocation_reason=4)',
            lambda: cmd.cert_revoke(serial, revocation_reason=4))
        run('cert_revoke-already-revoked',
            f'cert_revoke({serial}, revocation_reason=1)',
            lambda: cmd.cert_revoke(serial, revocation_reason=1))
        run('cert_remove_hold-not-on-hold', f'cert_remove_hold({serial})',
            lambda: cmd.cert_remove_hold(serial))
    run('cert_status-unknown', 'cert_status(0x7fffffff)',
        lambda: cmd.cert_status('0x7fffffff'))
    issued2 = run('cert_request-for-hold',
                  "cert_request(csr, principal='HTTP/web3.ipa.test')",
                  lambda: cmd.cert_request(
                      make_csr('web3.ipa.test'),
                      principal='HTTP/web3.ipa.test',
                      profile_id='caIPAserviceCert'))
    if 'result' in issued2:
        s2 = int(issued2['result']['result']['serial_number'])
        run('cert_revoke-hold', f'cert_revoke({s2}, revocation_reason=6)',
            lambda: cmd.cert_revoke(s2, revocation_reason=6))
        run('cert_revoke-hold-change-reason',
            f'cert_revoke({s2}, revocation_reason=1)',
            lambda: cmd.cert_revoke(s2, revocation_reason=1))
        run('cert_remove_hold', f'cert_remove_hold({s2})',
            lambda: cmd.cert_remove_hold(s2))
    run('cert_remove_hold-unknown', 'cert_remove_hold(0x1f)',
        lambda: cmd.cert_remove_hold(31))

    # ------------------------------------------------------------ CAs
    run('ca_find', 'ca_find(all=True)', lambda: cmd.ca_find(all=True))
    run('ca_show-ipa', "ca_show('ipa', all=True, chain=True)",
        lambda: cmd.ca_show('ipa', all=True, chain=True))
    run('ca_show-sub1', "ca_show('sub1', all=True, chain=True)",
        lambda: cmd.ca_show('sub1', all=True, chain=True))
    run('ca_show-sub3-disabled', "ca_show('sub3', all=True)",
        lambda: cmd.ca_show('sub3', all=True))
    run('ca_add', "ca_add('sub4', ipacasubjectdn='CN=Sub Four,O=IPA.TEST')",
        lambda: cmd.ca_add('sub4', ipacasubjectdn=DN(
            'CN=Sub Four,O=IPA.TEST'), description='Golden wire sub-CA'))
    run('ca_add-duplicate-subject',
        "ca_add('sub5', ipacasubjectdn='CN=Sub Four,O=IPA.TEST')",
        lambda: cmd.ca_add('sub5', ipacasubjectdn=DN(
            'CN=Sub Four,O=IPA.TEST')))
    run('ca_disable', "ca_disable('sub4')", lambda: cmd.ca_disable('sub4'))
    run('ca_disable-again', "ca_disable('sub4')",
        lambda: cmd.ca_disable('sub4'))
    run('ca_enable', "ca_enable('sub4')", lambda: cmd.ca_enable('sub4'))
    run('ca_del-enabled', "ca_del('sub4')", lambda: cmd.ca_del('sub4'))
    try:
        cmd.ca_disable('sub4')
    except errors.PublicError:
        pass
    run('ca_del', "ca_disable('sub4'); ca_del('sub4')",
        lambda: cmd.ca_del('sub4'))

    # nested 'with ra_lightweight_ca' blocks share one session and the
    # inner exit logs it out, so resolve the ids first
    host_aid = cmd.ca_show('ipa')['result']['ipacaid'][0]
    sub1_aid = cmd.ca_show('sub1')['result']['ipacaid'][0]
    with api.Backend.ra_lightweight_ca as lwca:
        run('backend-read_ca-host-authority', "read_ca('host-authority')",
            lambda: lwca.read_ca('host-authority'))
        run('backend-read_ca-unknown',
            "read_ca('00000000-0000-0000-0000-000000000000')",
            lambda: lwca.read_ca('00000000-0000-0000-0000-000000000000'))
        run('backend-read_ca-bad-id', "read_ca('not-a-uuid')",
            lambda: lwca.read_ca('not-a-uuid'))
        run('backend-disable_ca-host', f'disable_ca({host_aid!r})',
            lambda: lwca.disable_ca(host_aid))
        run('backend-delete_ca-enabled', f'delete_ca({sub1_aid!r})',
            lambda: lwca.delete_ca(sub1_aid))
        run('backend-read_ca_chain-sub1', f'read_ca_chain({sub1_aid!r})',
            lambda: lwca.read_ca_chain(sub1_aid))

    # ------------------------------------------------------------ profiles
    with open('/root/golden/IPAuserCert.cfg') as f:
        raw = f.read().replace('profileId=IPAuserCert',
                               'profileId=goldenWire')
    raw2 = raw.replace('Golden user certificate profile',
                       'Golden wire profile (modified)')
    run('certprofile_import',
        "certprofile_import('goldenWire', file=<IPAuserCert copy>)",
        lambda: cmd.certprofile_import(
            'goldenWire', file=raw, description='golden wire profile',
            ipacertprofilestoreissued=False))
    run('certprofile_show-out', "certprofile_show('goldenWire', out=...)",
        lambda: cmd.certprofile_show('goldenWire', out='/tmp/gw.cfg'))
    run('certprofile_mod-file', "certprofile_mod('goldenWire', file=...)",
        lambda: cmd.certprofile_mod('goldenWire', file=raw2))
    run('certprofile_import-xml-rejected',
        "certprofile_import('goldenXml', file=<xml>)",
        lambda: cmd.certprofile_import(
            'goldenXml', file='<?xml version="1.0"?><Profile id="x"/>',
            description='xml', ipacertprofilestoreissued=False))
    run('certprofile_del', "certprofile_del('goldenWire')",
        lambda: cmd.certprofile_del('goldenWire'))
    with api.Backend.ra_certprofile as prof:
        run('backend-list_profiles', 'list_profiles()',
            lambda: prof.list_profiles())
        run('backend-create_profile-existing',
            'create_profile(<caIPAserviceCert>)',
            lambda: prof.create_profile(
                prof.read_profile('caIPAserviceCert')))
        run('backend-enable_profile-already-enabled',
            "enable_profile('caIPAserviceCert')",
            lambda: prof.enable_profile('caIPAserviceCert'))
        run('backend-read_profile-unknown', "read_profile('noSuchProfile')",
            lambda: prof.read_profile('noSuchProfile'))
        run('backend-delete_profile-unknown',
            "delete_profile('noSuchProfile')",
            lambda: prof.delete_profile('noSuchProfile'))
        run('backend-disable_profile-unknown',
            "disable_profile('noSuchProfile')",
            lambda: prof.disable_profile('noSuchProfile'))

    # ------------------------------------------------------------ vault
    cfg = run('vaultconfig_show', 'vaultconfig_show(all=True)',
              lambda: cmd.vaultconfig_show(all=True))
    transport = cmd.vaultconfig_show()['result']['transport_cert']
    if 'result' in cfg:
        transport = base64.b64decode(
            cfg['result']['result']['transport_cert']['__base64__'])
    for v in ('vwire', 'vempty'):
        try:
            cmd.vault_del(v)
        except errors.NotFound:
            pass
    run('vault_add_internal', "vault_add_internal('vwire', standard)",
        lambda: cmd.vault_add_internal('vwire', ipavaulttype='standard',
                                       description='golden wire vault'))
    cmd.vault_add_internal('vempty', ipavaulttype='standard')
    run('vault_retrieve_internal-no-data',
        "vault_retrieve_internal('vempty', ...)",
        lambda: cmd.vault_retrieve_internal(
            'vempty', session_key=session_key_only(transport)[
                'wrapped_session_key'], wrapping_algo='aes-128-cbc'))

    plain = b'golden wire vault payload\n'
    for tag, algo, oaep in (('aes-pkcs1', 'aes-128-cbc', False),
                            ('aes-oaep', 'aes-128-cbc', True),
                            ('3des-pkcs1', 'des-ede3-cbc', False)):
        w = wrap_for_kra(transport, plain, algo, oaep)
        opts = {'session_key': w['wrapped_session_key'],
                'vault_data': w['vault_data'], 'nonce': w['nonce']}
        if algo != 'des-ede3-cbc':
            opts['wrapping_algo'] = algo
        a = run(f'vault_archive_internal-{tag}',
                f"vault_archive_internal('vwire', <{tag}>)",
                lambda opts=opts: cmd.vault_archive_internal('vwire',
                                                             **opts),
                secrets=dict(w, plaintext=plain))
        r = session_key_only(transport, algo, oaep)
        ropts = {'session_key': r['wrapped_session_key']}
        if algo != 'des-ede3-cbc':
            ropts['wrapping_algo'] = algo
        out = run(f'vault_retrieve_internal-{tag}',
                  f"vault_retrieve_internal('vwire', <{tag}>)",
                  lambda ropts=ropts: cmd.vault_retrieve_internal(
                      'vwire', **ropts),
                  secrets=r)
        if 'result' in out and 'error' not in a:
            res = out['result']['result']
            got = unwrap_response(
                r['session_key'], algo,
                base64.b64decode(res['nonce']['__base64__']),
                base64.b64decode(res['vault_data']['__base64__']))
            print('   retrieved:', got)
    run('vault_del', "vault_del('vwire')", lambda: cmd.vault_del('vwire'))
    cmd.vault_del('vempty')

    # ------------------------------------------------------------ secdomain
    with api.Backend.ra_securitydomain as sd:
        run('backend-delete_domain-unknown-host',
            "delete_domain('web9.ipa.test', 'KRA')",
            lambda: sd.delete_domain('web9.ipa.test', 'KRA'))


if __name__ == '__main__':
    main()
__GOLDEN_PAYLOAD__
    cat > "$dir/make_index.py" <<'__GOLDEN_PAYLOAD__'
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Write INDEX.tsv for an ipa-wire capture directory."""

import glob
import json
import os
import sys


def main(outdir):
    rows = ['file\toperation\toutcome\twire sequence (method path status)']
    for f in sorted(glob.glob(os.path.join(outdir, '[0-9]*.json'))):
        with open(f) as fh:
            d = json.load(fh)
        if 'result' in d:
            outcome = 'ok'
        else:
            outcome = (f"{d['error']['class']}: "
                       f"{d['error']['message'][:120]}")
        seq = []
        for e in d['exchanges']:
            path = e['request']['path']
            if 'search' not in path:
                path = path.split('?')[0]
            seq.append(f"{e['request']['method']} {path} "
                       f"{e['response']['status']}")
        rows.append(f"{os.path.basename(f)}\t{d['call']}\t{outcome}\t"
                    f"{'; '.join(seq)}")
    with open(os.path.join(outdir, 'INDEX.tsv'), 'w') as fh:
        fh.write('\n'.join(rows) + '\n')


if __name__ == '__main__':
    main(sys.argv[1])
__GOLDEN_PAYLOAD__
    cat > "$dir/rest_capture.py" <<'__GOLDEN_PAYLOAD__'
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Capture every Dogtag REST endpoint of the 4.13.4 contract, incl. errors.

Runs INSIDE the oracle container as root (needs the RA agent cert and an
admin ticket for the few `ipa` calls used for set-up).

Usage: rest_capture.py <outdir> <golden-dir>
One JSON file per exchange: <outdir>/<group>/<nn>-<name>.json with
{"request": {...}, "response": {...}, "note"?}.  Binary bodies are also
written next to it as <nn>-<name>.<ext>.
"""

import base64
import json
import os
import re
import subprocess
import sys
import urllib.parse

from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives import padding as sympad
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.x509.oid import NameOID

import golden_http

OUT = sys.argv[1]
G = sys.argv[2]
HOST = 'dogtag1.ipa.test'
B443 = f'https://{HOST}'
B8443 = f'https://{HOST}:8443'
B8080 = f'http://{HOST}:8080'
HTTP_CA = 'http://ipa-ca.ipa.test'
JSON_HDRS = {'Accept': 'application/json',
             'Content-Type': 'application/json'}
AES_OID = '{2 16 840 1 101 3 4 1 2}'

ra = golden_http.ra_session()
anon = golden_http.ra_session(client_cert=False)
nonagent = golden_http.ra_session(client_cert=False)
nonagent.cert = (f'{G}/certs/svc-web1.pem', f'{G}/certs/svc-web1.key')
COUNTERS = {}
INDEX = []


def call(group, name, method, url, session=ra, headers=None, body=None,
         note=None, params=None):
    """Perform one request and store it."""
    hdrs = dict(JSON_HDRS)
    if headers is not None:
        hdrs.update(headers)
        for k in [k for k, v in hdrs.items() if v is None]:
            del hdrs[k]
    if isinstance(body, (dict, list)):
        body = json.dumps(body, sort_keys=True)
    req = __import__('requests').Request(method, url, headers=hdrs,
                                         data=body, params=params)
    prep = session.prepare_request(req)
    resp = session.send(prep, allow_redirects=False, timeout=120)
    rec = golden_http.exchange(prep, resp, note)
    n = COUNTERS.get(group, 0) + 1
    COUNTERS[group] = n
    base = os.path.join(OUT, group, f'{n:02d}-{name}')
    if rec['response']['body_encoding'] == 'base64':
        ext = {'application/pkix-crl': 'crl', 'application/pkix-cert': 'der',
               'application/pkcs7-mime': 'p7b',
               'application/ocsp-response': 'ocsp'}.get(
            resp.headers.get('Content-Type', '').split(';')[0], 'bin')
        os.makedirs(os.path.dirname(base), exist_ok=True)
        with open(f'{base}.{ext}', 'wb') as f:
            f.write(resp.content)
        rec['response']['body_file'] = os.path.basename(f'{base}.{ext}')
    golden_http.dump(base + '.json', rec)
    INDEX.append(f'{group}/{n:02d}-{name}.json\t{method}\t'
                 f'{rec["request"]["path"]}\t{resp.status_code}')
    print(f'{group}/{n:02d}-{name}: {method} {rec["request"]["path"]} -> '
          f'{resp.status_code}')
    return resp


def certs_tsv():
    rows = {}
    with open(f'{G}/state/certs.tsv') as f:
        for line in f:
            c = line.rstrip('\n').split('\t')
            rows[c[0]] = int(c[1], 16)
    return rows


def ipa(*args):
    return subprocess.run(('ipa',) + args, capture_output=True, text=True)


def authority_ids():
    out = ra.get(f'{B443}/ca/v2/authorities', headers=JSON_HDRS).json()
    ids = {}
    for a in out:
        ids[a['dn']] = a
    return ids


def make_csr(cn, key='rsa'):
    if key == 'rsa':
        pkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        pkey = ec.generate_private_key(ec.SECP256R1())
    csr = cx509.CertificateSigningRequestBuilder().subject_name(cx509.Name([
        cx509.NameAttribute(NameOID.ORGANIZATION_NAME, 'IPA.TEST'),
        cx509.NameAttribute(NameOID.COMMON_NAME, cn)])).add_extension(
            cx509.SubjectAlternativeName([cx509.DNSName(cn)]),
            critical=False).sign(pkey, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM).decode('ascii')


def fill_template(template, csr, profile=None):
    t = json.loads(json.dumps(template))
    if profile:
        t['ProfileID'] = profile
    for inp in t.get('Input', []):
        for attr in inp.get('Attribute', []):
            if attr['name'] == 'cert_request_type':
                attr['Value'] = 'pkcs10'
            elif attr['name'] == 'cert_request':
                attr['Value'] = csr
    return t


def kra_wrap(transport_pem, plaintext):
    cert = cx509.load_pem_x509_certificate(transport_pem.encode())
    session_key = os.urandom(16)
    wrapped = cert.public_key().encrypt(session_key, padding.PKCS1v15())
    iv = os.urandom(16)
    data = json.dumps(
        {'data': base64.b64encode(plaintext).decode()}).encode()
    padder = sympad.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    enc = Cipher(algorithms.AES(session_key), modes.CBC(iv)).encryptor()
    return session_key, wrapped, iv, enc.update(padded) + enc.finalize()


def archival_body(client_key_id, wrapped_sk, iv, ct):
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return {'Attributes': {'Attribute': [
        {'name': 'clientKeyID', 'value': client_key_id},
        {'name': 'dataType', 'value': 'passPhrase'},
        {'name': 'wrappedPrivateData', 'value': b64(ct)},
        {'name': 'transWrappedSessionKey', 'value': b64(wrapped_sk)},
        {'name': 'algorithmOID', 'value': AES_OID},
        {'name': 'symmetricAlgorithmParams', 'value': b64(iv)}]},
        'ClassName': 'com.netscape.certsrv.key.KeyArchivalRequest'}


def recovery_body(key_id, wrapped_sk):
    return {'Attributes': {'Attribute': [
        {'name': 'transWrappedSessionKey',
         'value': base64.b64encode(wrapped_sk).decode()},
        {'name': 'keyId', 'value': key_id},
        {'name': 'payloadWrappingName', 'value': 'AES/CBC/PKCS5Padding'},
        {'name': 'payloadEncryptionOID', 'value': AES_OID}]},
        'ClassName': 'com.netscape.certsrv.key.KeyRecoveryRequest'}


def main():
    os.makedirs(OUT, exist_ok=True)
    certs = certs_tsv()
    svc, kc = certs['svc-web1'], certs['rev-keycompromise']
    hold, sub1c = certs['rev-hold'], certs['sub1-web2']
    auth = authority_ids()
    host = [a for a in auth.values() if a['isHostAuthority']][0]
    sub1 = auth['CN=Sub One,O=IPA.TEST']
    sub3 = auth['CN=Sub Three,O=IPA.TEST']
    with open(f'{G}/state/sub2.show.txt') as f:
        sub2_id = re.search(r'ipacaid: (\S+)', f.read()).group(1)
    secrets = {}

    # ------------------------------------------------------------ info
    g = 'info'
    call(g, 'pki-v2-info', 'GET', f'{B443}/pki/v2/info')
    call(g, 'pki-v2-info-anonymous', 'GET', f'{B443}/pki/v2/info',
         session=anon)
    call(g, 'pki-rest-info', 'GET', f'{B443}/pki/rest/info')
    call(g, 'pki-v1-info', 'GET', f'{B443}/pki/v1/info')
    call(g, 'pki-v2-info-8443', 'GET', f'{B8443}/pki/v2/info')

    # ------------------------------------------------------------ account
    g = 'account'
    for sub in ('ca', 'kra'):
        for api in ('v2', 'rest'):
            call(g, f'{sub}-{api}-login', 'GET',
                 f'{B443}/{sub}/{api}/account/login')
            call(g, f'{sub}-{api}-logout', 'GET',
                 f'{B443}/{sub}/{api}/account/logout')
    call(g, 'ca-v2-login-anonymous', 'GET', f'{B443}/ca/v2/account/login',
         session=anon)
    call(g, 'ca-v2-login-nonagent-cert', 'GET',
         f'{B443}/ca/v2/account/login', session=nonagent,
         note='client cert of HTTP/web1 (not mapped to any Dogtag user)')
    call(g, 'kra-v2-login-anonymous', 'GET',
         f'{B443}/kra/v2/account/login', session=anon)

    # ------------------------------------------------------------ certs
    g = 'certs'
    call(g, 'get-decimal', 'GET', f'{B443}/ca/v2/certs/{svc}')
    call(g, 'get-hex', 'GET', f'{B443}/ca/v2/certs/{hex(svc)}')
    call(g, 'get-revoked-keycompromise', 'GET', f'{B443}/ca/v2/certs/{kc}')
    call(g, 'get-on-hold', 'GET', f'{B443}/ca/v2/certs/{hold}')
    call(g, 'get-subca-issued', 'GET', f'{B443}/ca/v2/certs/{sub1c}')
    call(g, 'get-hold-removed', 'GET',
         f'{B443}/ca/v2/certs/{certs["rev-holdremoved"]}')
    call(g, 'get-unknown', 'GET', f'{B443}/ca/v2/certs/31')
    call(g, 'get-bad-id', 'GET', f'{B443}/ca/v2/certs/notanumber')
    call(g, 'get-anonymous', 'GET', f'{B443}/ca/v2/certs/{svc}',
         session=anon)
    call(g, 'v1-get', 'GET', f'{B443}/ca/rest/certs/{svc}')
    call(g, 'v1-get-xml', 'GET', f'{B443}/ca/rest/certs/{svc}',
         headers={'Accept': 'application/xml'})
    call(g, 'v1-get-unknown', 'GET', f'{B443}/ca/rest/certs/31')
    searches = [
        ('search-empty', {}),
        ('search-all-statuses', {'serialNumberRangeInUse': True}),
        ('search-revocation-reason', {'revocationReason': '1',
                                      'revocationReasonInUse': True}),
        ('search-revocation-reason-list', {'revocationReason': '1,4,6',
                                           'revocationReasonInUse': True}),
        ('search-issued-by', {'issuedBy': 'CN=Sub One,O=IPA.TEST',
                              'issuedByInUse': True}),
        ('search-issuer-dn', {'issuerDN': 'CN=Sub One,O=IPA.TEST',
                              'issuerInUse': True}),
        ('search-common-name', {'commonName': 'web1.ipa.test',
                                'subjectInUse': True}),
        ('search-status-revoked', {'status': 'REVOKED'}),
        ('search-serial-range', {'serialFrom': str(kc), 'serialTo': str(svc),
                                 'serialNumberRangeInUse': True}),
        ('search-valid-not-after', {'validNotAfterFrom': '1798761600000',
                                    'validNotAfterInUse': True}),
    ]
    for name, body in searches:
        call(g, name, 'POST', f'{B443}/ca/v2/certs/search?size=5', body=body)
    call(g, 'search-start-size', 'POST',
         f'{B443}/ca/v2/certs/search?start=2&size=2', body={})
    call(g, 'v1-search', 'POST', f'{B443}/ca/rest/certs/search?size=3',
         body={})
    call(g, 'agent-get', 'GET', f'{B443}/ca/v2/agent/certs/{svc}')
    call(g, 'agent-get-anonymous', 'GET', f'{B443}/ca/v2/agent/certs/{svc}',
         session=anon)
    call(g, 'agent-get-unknown', 'GET', f'{B443}/ca/v2/agent/certs/31')
    call(g, 'v1-agent-get', 'GET', f'{B443}/ca/rest/agent/certs/{svc}')
    call(g, 'revoke-already-revoked', 'POST',
         f'{B443}/ca/v2/agent/certs/{kc}/revoke',
         body={'Reason': 'Key_Compromise'})
    call(g, 'revoke-unknown', 'POST', f'{B443}/ca/v2/agent/certs/31/revoke',
         body={'Reason': 'Key_Compromise'})
    call(g, 'revoke-ca-signing-cert', 'POST',
         f'{B443}/ca/v2/agent/certs/{sub3["serial"]}/revoke',
         body={'Reason': 'Superseded'},
         note='target is the (disabled) sub3 signing certificate')
    call(g, 'unrevoke-not-on-hold', 'POST',
         f'{B443}/ca/v2/agent/certs/{svc}/unrevoke')
    call(g, 'unrevoke-unknown', 'POST',
         f'{B443}/ca/v2/agent/certs/31/unrevoke')
    call(g, 'revoke-anonymous', 'POST',
         f'{B443}/ca/v2/agent/certs/{svc}/revoke', session=anon,
         body={'Reason': 'Superseded'})

    # ------------------------------------------------------------ requests
    g = 'certrequests'
    tmpl = call(g, 'enrollment-template', 'GET',
                f'{B443}/ca/v2/certrequests/profiles/caIPAserviceCert').json()
    call(g, 'enrollment-template-unknown-profile', 'GET',
         f'{B443}/ca/v2/certrequests/profiles/noSuchProfile')
    call(g, 'v1-enrollment-template', 'GET',
         f'{B443}/ca/rest/certrequests/profiles/caIPAserviceCert')
    hid = host['id']
    fresh = {}
    for tag in ('revoke-superseded', 'revoke-hold', 'revoke-bogus-reason',
                'revoke-remove-from-crl', 'revoke-no-nonce-v1'):
        r = call(g, f'enroll-{tag}', 'POST',
                 f'{B443}/ca/v2/certrequests?issuer-id={hid}',
                 body=fill_template(tmpl, make_csr('web3.ipa.test')))
        fresh[tag] = r.json()['entries'][0]
    rid = fresh['revoke-superseded']['requestID']
    call(g, 'enroll-disabled-ca', 'POST',
         f'{B443}/ca/v2/certrequests?issuer-id={sub3["id"]}',
         body=fill_template(tmpl, make_csr('web3.ipa.test')))
    call(g, 'enroll-unknown-ca', 'POST',
         f'{B443}/ca/v2/certrequests?'
         'issuer-id=00000000-0000-0000-0000-000000000000',
         body=fill_template(tmpl, make_csr('web3.ipa.test')))
    call(g, 'enroll-bad-ca-id', 'POST',
         f'{B443}/ca/v2/certrequests?issuer-id=not-a-uuid',
         body=fill_template(tmpl, make_csr('web3.ipa.test')))
    call(g, 'enroll-unknown-profile', 'POST',
         f'{B443}/ca/v2/certrequests?issuer-id={hid}',
         body=fill_template(tmpl, make_csr('web3.ipa.test'),
                            profile='noSuchProfile'))
    call(g, 'enroll-garbage-csr', 'POST',
         f'{B443}/ca/v2/certrequests?issuer-id={hid}',
         body=fill_template(tmpl, '-----BEGIN CERTIFICATE REQUEST-----\n'
                            'AAAA\n-----END CERTIFICATE REQUEST-----\n'))
    call(g, 'enroll-ec-key-rejected', 'POST',
         f'{B443}/ca/v2/certrequests?issuer-id={hid}',
         body=fill_template(tmpl, make_csr('web3.ipa.test', 'ec')))
    call(g, 'enroll-subca', 'POST',
         f'{B443}/ca/v2/certrequests?issuer-id={sub1["id"]}',
         body=fill_template(tmpl, make_csr('web3.ipa.test')))
    call(g, 'enroll-no-issuer-id', 'POST', f'{B443}/ca/v2/certrequests',
         body=fill_template(tmpl, make_csr('web3.ipa.test')))
    call(g, 'enroll-anonymous', 'POST',
         f'{B443}/ca/v2/certrequests?issuer-id={hid}', session=anon,
         body=fill_template(tmpl, make_csr('web3.ipa.test')))
    # pending flow: a Dogtag profile without auth.instance_id
    stmpl = call(g, 'enrollment-template-caServerCert', 'GET',
                 f'{B443}/ca/v2/certrequests/profiles/caServerCert').json()
    pend = call(g, 'enroll-pending-caServerCert', 'POST',
                f'{B443}/ca/v2/certrequests?issuer-id={hid}',
                body=fill_template(stmpl, make_csr('web3.ipa.test'))).json()
    prid = pend['entries'][0]['requestID']
    prid_dec = int(prid, 16)
    call(g, 'status-pending', 'GET', f'{B443}/ca/v2/certrequests/{prid_dec}')
    review = call(g, 'agent-review-pending', 'GET',
                  f'{B443}/ca/v2/agent/certrequests/{prid_dec}').json()
    call(g, 'agent-approve', 'POST',
         f'{B443}/ca/v2/agent/certrequests/{prid_dec}/approve', body=review)
    call(g, 'status-approved', 'GET', f'{B443}/ca/v2/certrequests/{prid}')
    call(g, 'agent-approve-again', 'POST',
         f'{B443}/ca/v2/agent/certrequests/{prid_dec}/approve', body=review)
    call(g, 'agent-review-completed', 'GET',
         f'{B443}/ca/v2/agent/certrequests/{int(rid, 16)}')
    call(g, 'agent-review-unknown', 'GET',
         f'{B443}/ca/v2/agent/certrequests/31')
    call(g, 'status-decimal', 'GET',
         f'{B443}/ca/v2/certrequests/{int(rid, 16)}')
    call(g, 'status-hex', 'GET', f'{B443}/ca/v2/certrequests/{rid}')
    call(g, 'status-unknown', 'GET', f'{B443}/ca/v2/certrequests/31')
    call(g, 'status-bad-id', 'GET', f'{B443}/ca/v2/certrequests/xyz')
    call(g, 'v1-status', 'GET', f'{B443}/ca/rest/certrequests/{int(rid, 16)}')
    call(g, 'v1-enroll', 'POST',
         f'{B443}/ca/rest/certrequests?issuer-id={hid}',
         body=fill_template(tmpl, make_csr('web3.ipa.test')))
    call(g, 'v1-agent-review', 'GET',
         f'{B443}/ca/rest/agent/certrequests/{int(rid, 16)}')

    # ------------------------------------------------------------ revoke
    g = 'revocation'
    s = fresh['revoke-superseded']['certId']
    call(g, 'revoke-superseded', 'POST',
         f'{B443}/ca/v2/agent/certs/{s}/revoke',
         body={'Reason': 'Superseded'})
    call(g, 'get-after-revoke', 'GET', f'{B443}/ca/v2/certs/{s}')
    call(g, 'unrevoke-revoked-not-hold', 'POST',
         f'{B443}/ca/v2/agent/certs/{s}/unrevoke')
    s = fresh['revoke-hold']['certId']
    call(g, 'revoke-hold', 'POST', f'{B443}/ca/v2/agent/certs/{s}/revoke',
         body={'Reason': 'Certificate_Hold'})
    call(g, 'revoke-hold-again-other-reason', 'POST',
         f'{B443}/ca/v2/agent/certs/{s}/revoke',
         body={'Reason': 'Key_Compromise'})
    call(g, 'unrevoke-hold', 'POST', f'{B443}/ca/v2/agent/certs/{s}/unrevoke')
    call(g, 'get-after-unrevoke', 'GET', f'{B443}/ca/v2/certs/{s}')
    call(g, 'unrevoke-again', 'POST', f'{B443}/ca/v2/agent/certs/{s}/unrevoke')
    s = fresh['revoke-bogus-reason']['certId']
    call(g, 'revoke-bogus-reason-label', 'POST',
         f'{B443}/ca/v2/agent/certs/{s}/revoke', body={'Reason': 'Bogus'})
    call(g, 'get-after-bogus-reason', 'GET', f'{B443}/ca/v2/certs/{s}')
    s = fresh['revoke-remove-from-crl']['certId']
    call(g, 'revoke-hold-for-remove', 'POST',
         f'{B443}/ca/v2/agent/certs/{s}/revoke',
         body={'Reason': 'Certificate_Hold'})
    call(g, 'revoke-remove-from-crl', 'POST',
         f'{B443}/ca/v2/agent/certs/{s}/revoke',
         body={'Reason': 'Remove_from_CRL'})
    call(g, 'get-after-remove-from-crl', 'GET', f'{B443}/ca/v2/certs/{s}')
    s = fresh['revoke-no-nonce-v1']['certId']
    call(g, 'v1-revoke-with-invalidity-date-and-comment', 'POST',
         f'{B443}/ca/rest/agent/certs/{s}/revoke',
         body={'Reason': 'Affiliation_Changed', 'Comments': 'golden',
               'InvalidityDate': 1792713600000})
    call(g, 'v1-get-after-revoke', 'GET', f'{B443}/ca/rest/certs/{s}')
    call(g, 'v1-unrevoke-not-on-hold', 'POST',
         f'{B443}/ca/rest/agent/certs/{s}/unrevoke')

    # ------------------------------------------------------------ profiles
    g = 'profiles'
    call(g, 'list-default', 'GET', f'{B443}/ca/v2/profiles')
    call(g, 'list-start0-size100', 'GET',
         f'{B443}/ca/v2/profiles?start=0&size=100')
    call(g, 'list-start20-size20', 'GET',
         f'{B443}/ca/v2/profiles?start=20&size=20')
    call(g, 'get-json', 'GET', f'{B443}/ca/v2/profiles/caIPAserviceCert')
    raw = call(g, 'get-raw', 'GET',
               f'{B443}/ca/v2/profiles/caIPAserviceCert/raw').text
    call(g, 'get-raw-custom', 'GET', f'{B443}/ca/v2/profiles/IPAuserCert/raw')
    call(g, 'get-raw-unknown', 'GET', f'{B443}/ca/v2/profiles/noSuch/raw')
    call(g, 'get-json-unknown', 'GET', f'{B443}/ca/v2/profiles/noSuch')
    new = '\n'.join(
        ln for ln in raw.splitlines()
        if not ln.startswith(('enable=', 'enableBy=', 'profileId=')))
    new = 'profileId=goldenRest\n' + new.replace(
        'IPA-RA Agent-Authenticated Server Certificate Enrollment',
        'Golden REST profile') + '\n'
    call(g, 'create-raw', 'POST', f'{B443}/ca/v2/profiles/raw', body=new)
    call(g, 'create-raw-existing', 'POST', f'{B443}/ca/v2/profiles/raw',
         body=new)
    call(g, 'create-raw-no-profileid', 'POST', f'{B443}/ca/v2/profiles/raw',
         body=new.replace('profileId=goldenRest\n', ''))
    call(g, 'create-raw-no-classid', 'POST', f'{B443}/ca/v2/profiles/raw',
         body=new.replace('profileId=goldenRest', 'profileId=goldenRest2')
         .replace('classId=caEnrollImpl\n', ''))
    call(g, 'create-raw-xml', 'POST', f'{B443}/ca/v2/profiles/raw',
         body='<?xml version="1.0"?><Profile id="goldenXml"/>')
    call(g, 'create-raw-bad-class', 'POST', f'{B443}/ca/v2/profiles/raw',
         body=new.replace('profileId=goldenRest', 'profileId=goldenRest3')
         .replace('classId=caEnrollImpl', 'classId=noSuchImpl'))
    call(g, 'get-raw-created-disabled', 'GET',
         f'{B443}/ca/v2/profiles/goldenRest/raw')
    call(g, 'update-raw-disabled', 'PUT',
         f'{B443}/ca/v2/profiles/goldenRest/raw',
         body=new.replace('Golden REST profile', 'Golden REST profile v2'))
    call(g, 'enable', 'POST',
         f'{B443}/ca/v2/profiles/goldenRest?action=enable')
    call(g, 'enable-again', 'POST',
         f'{B443}/ca/v2/profiles/goldenRest?action=enable')
    call(g, 'get-raw-enabled', 'GET', f'{B443}/ca/v2/profiles/goldenRest/raw')
    call(g, 'update-raw-enabled', 'PUT',
         f'{B443}/ca/v2/profiles/goldenRest/raw', body=new)
    call(g, 'delete-enabled', 'DELETE', f'{B443}/ca/v2/profiles/goldenRest')
    call(g, 'action-bogus', 'POST',
         f'{B443}/ca/v2/profiles/goldenRest?action=bogus')
    call(g, 'disable', 'POST',
         f'{B443}/ca/v2/profiles/goldenRest?action=disable')
    call(g, 'disable-again', 'POST',
         f'{B443}/ca/v2/profiles/goldenRest?action=disable')
    call(g, 'delete', 'DELETE', f'{B443}/ca/v2/profiles/goldenRest')
    call(g, 'delete-again', 'DELETE', f'{B443}/ca/v2/profiles/goldenRest')
    call(g, 'enable-unknown', 'POST',
         f'{B443}/ca/v2/profiles/noSuch?action=enable')
    call(g, 'update-raw-unknown', 'PUT', f'{B443}/ca/v2/profiles/noSuch/raw',
         body=new.replace('goldenRest', 'noSuch'))
    call(g, 'list-anonymous', 'GET', f'{B443}/ca/v2/profiles', session=anon)
    call(g, 'v1-list', 'GET', f'{B443}/ca/rest/profiles')
    call(g, 'v1-get-raw', 'GET',
         f'{B443}/ca/rest/profiles/caIPAserviceCert/raw')

    # ------------------------------------------------------------ LWCAs
    g = 'authorities'
    call(g, 'list', 'GET', f'{B443}/ca/v2/authorities')
    call(g, 'list-anonymous', 'GET', f'{B443}/ca/v2/authorities',
         session=anon)
    call(g, 'get-host-authority', 'GET',
         f'{B443}/ca/v2/authorities/host-authority')
    call(g, 'get-host-by-id', 'GET', f'{B443}/ca/v2/authorities/{hid}')
    call(g, 'get-sub1', 'GET', f'{B443}/ca/v2/authorities/{sub1["id"]}')
    call(g, 'get-sub3-disabled', 'GET',
         f'{B443}/ca/v2/authorities/{sub3["id"]}')
    call(g, 'get-deleted-sub2', 'GET', f'{B443}/ca/v2/authorities/{sub2_id}')
    call(g, 'get-bad-id', 'GET', f'{B443}/ca/v2/authorities/not-a-uuid')
    for aid, tag in ((sub1['id'], 'sub1'), ('host-authority', 'host')):
        base = f'{B443}/ca/v2/authorities/{aid}'
        call(g, f'cert-pem-{tag}', 'GET', f'{base}/cert',
             headers={'Accept': 'application/x-pem-file'})
        call(g, f'cert-der-{tag}', 'GET', f'{base}/cert',
             headers={'Accept': 'application/pkix-cert'})
        call(g, f'chain-pem-{tag}', 'GET', f'{base}/chain',
             headers={'Accept': 'application/x-pem-file'})
        call(g, f'chain-der-{tag}', 'GET', f'{base}/chain',
             headers={'Accept': 'application/pkcs7-mime'})
    call(g, 'cert-json-accept-sub1', 'GET',
         f'{B443}/ca/v2/authorities/{sub1["id"]}/cert')
    call(g, 'cert-deleted-sub2', 'GET',
         f'{B443}/ca/v2/authorities/{sub2_id}/cert',
         headers={'Accept': 'application/x-pem-file'})
    call(g, 'create-unknown-parent', 'POST', f'{B443}/ca/v2/authorities',
         body={'dn': 'CN=Sub Rest,O=IPA.TEST', 'description': 'x',
               'parentID': '00000000-0000-0000-0000-000000000000',
               'id': None, 'enabled': False, 'isHostAuthority': False,
               'link': None})
    call(g, 'create-bad-parent', 'POST', f'{B443}/ca/v2/authorities',
         body={'dn': 'CN=Sub Rest,O=IPA.TEST', 'description': 'x',
               'parentID': 'not-a-uuid', 'id': None, 'enabled': False,
               'isHostAuthority': False, 'link': None})
    call(g, 'create-disabled-parent', 'POST', f'{B443}/ca/v2/authorities',
         body={'dn': 'CN=Sub Rest,O=IPA.TEST', 'description': 'x',
               'parentID': sub3['id'], 'id': None, 'enabled': False,
               'isHostAuthority': False, 'link': None})
    call(g, 'create-duplicate-dn', 'POST', f'{B443}/ca/v2/authorities',
         body={'dn': 'CN=Sub One,O=IPA.TEST', 'description': 'dup',
               'parentID': hid, 'id': None, 'enabled': False,
               'isHostAuthority': False, 'link': None})
    created = call(g, 'create', 'POST', f'{B443}/ca/v2/authorities',
                   body={'dn': 'CN=Sub Rest,O=IPA.TEST',
                         'description': 'CN=Sub Rest,O=IPA.TEST',
                         'parentID': hid, 'id': None, 'enabled': False,
                         'isHostAuthority': False, 'link': None},
                   note='exact body the pki library sends for ca-add')
    if created.status_code < 300:
        cid = created.json()['id']
        base = f'{B443}/ca/v2/authorities/{cid}'
        call(g, 'get-created', 'GET', base)
        call(g, 'delete-enabled', 'DELETE', base)
        call(g, 'disable', 'POST', f'{base}/disable')
        call(g, 'disable-again', 'POST', f'{base}/disable')
        call(g, 'enroll-from-disabled', 'POST',
             f'{B443}/ca/v2/certrequests?issuer-id={cid}',
             body=fill_template(tmpl, make_csr('web3.ipa.test')))
        call(g, 'enable', 'POST', f'{base}/enable')
        call(g, 'enable-again', 'POST', f'{base}/enable')
        call(g, 'disable-before-delete', 'POST', f'{base}/disable')
        call(g, 'delete', 'DELETE', base)
        call(g, 'get-after-delete', 'GET', base)
        call(g, 'delete-again', 'DELETE', base)
    call(g, 'disable-host', 'POST',
         f'{B443}/ca/v2/authorities/host-authority/disable')
    call(g, 'delete-host', 'DELETE', f'{B443}/ca/v2/authorities/{hid}')
    call(g, 'delete-sub1-enabled', 'DELETE',
         f'{B443}/ca/v2/authorities/{sub1["id"]}')
    call(g, 'v1-list', 'GET', f'{B443}/ca/rest/authorities')
    call(g, 'v1-get', 'GET', f'{B443}/ca/rest/authorities/{sub1["id"]}')
    call(g, 'v1-cert-pem', 'GET',
         f'{B443}/ca/rest/authorities/{sub1["id"]}/cert',
         headers={'Accept': 'application/x-pem-file'})
    call(g, 'v1-chain-pem', 'GET',
         f'{B443}/ca/rest/authorities/{sub1["id"]}/chain',
         headers={'Accept': 'application/x-pem-file'})

    # ------------------------------------------------------------ secdomain
    g = 'securitydomain'
    call(g, 'domaininfo-8443', 'GET',
         f'{B8443}/ca/v2/securityDomain/domainInfo')
    call(g, 'domaininfo-443', 'GET', f'{B443}/ca/v2/securityDomain/domainInfo')
    call(g, 'v1-domaininfo', 'GET',
         f'{B443}/ca/rest/securityDomain/domainInfo')
    call(g, 'delete-unknown-host', 'DELETE',
         f'{B443}/ca/v2/securityDomain/hosts/'
         f'{urllib.parse.quote("kra web9.ipa.test 443")}',
         note='host not in the security domain (never delete a real one)')
    call(g, 'delete-unknown-host-anonymous', 'DELETE',
         f'{B443}/ca/v2/securityDomain/hosts/'
         f'{urllib.parse.quote("kra web9.ipa.test 443")}', session=anon)

    # ------------------------------------------------------------ KRA
    g = 'kra'
    t = call(g, 'transport-v2', 'GET',
             f'{B443}/kra/v2/config/cert/transport').json()
    call(g, 'transport-rest', 'GET',
         f'{B443}/kra/rest/config/cert/transport')
    call(g, 'transport-anonymous', 'GET',
         f'{B443}/kra/v2/config/cert/transport', session=anon)
    for api in ('v2', 'rest'):
        call(g, f'keys-{api}-vstd-active', 'GET',
             f'{B443}/kra/{api}/agent/keys',
             params={'clientKeyID': 'ipa:/users/admin/vstd',
                     'status': 'active'})
    call(g, 'keys-v2-vstd-inactive', 'GET', f'{B443}/kra/v2/agent/keys',
         params={'clientKeyID': 'ipa:/users/admin/vstd',
                 'status': 'inactive'})
    call(g, 'keys-v2-service-vault', 'GET', f'{B443}/kra/v2/agent/keys',
         params={'clientKeyID': 'ipa:/services/HTTP/web1.ipa.test@IPA.TEST/'
                                'vsvc', 'status': 'active'})
    call(g, 'keys-v2-unknown-client-id', 'GET', f'{B443}/kra/v2/agent/keys',
         params={'clientKeyID': 'ipa:/shared/nosuch', 'status': 'active'})
    call(g, 'keys-v2-all', 'GET', f'{B443}/kra/v2/agent/keys')
    call(g, 'keys-v2-anonymous', 'GET', f'{B443}/kra/v2/agent/keys',
         session=anon)
    ipa('vault-add', 'vrest', '--shared', '--type', 'standard',
        '--desc', 'golden REST vault')
    ckid = 'ipa:/shared/vrest'
    lst = call(g, 'keys-v2-vrest-active-before', 'GET',
               f'{B443}/kra/v2/agent/keys',
               params={'clientKeyID': ckid, 'status': 'active'}).json()
    for i, e in enumerate(lst.get('entries', [])):
        kid = e['keyURL'].rsplit('/', 1)[-1]
        call(g, f'key-info-{i}', 'GET', f'{B443}/kra/v2/agent/keys/{kid}')
        call(g, f'key-set-inactive-{i}', 'POST',
             f'{B443}/kra/v2/agent/keys/{kid}', params={'status': 'inactive'})
    plain = b'golden REST vault payload\n'
    sk, wsk, iv, ct = kra_wrap(t['Encoded'], plain)
    secrets['archive_v2'] = {'session_key': sk.hex(), 'iv': iv.hex(),
                             'plaintext': plain.decode()}
    arch = call(g, 'archive-v2', 'POST', f'{B443}/kra/v2/agent/keyrequests',
                body=archival_body(ckid, wsk, iv, ct)).json()
    call(g, 'archive-v2-duplicate-active', 'POST',
         f'{B443}/kra/v2/agent/keyrequests',
         body=archival_body(ckid, wsk, iv, ct))
    sk_r, wsk_r, _, _ = kra_wrap(t['Encoded'], b'')
    secrets['retrieve_v2'] = {'session_key': sk_r.hex()}
    key_id = arch.get('keyId') or arch.get('requestInfo', {}).get('keyId')
    call(g, 'key-info-archived', 'GET', f'{B443}/kra/v2/agent/keys/{key_id}')
    call(g, 'retrieve-v2', 'POST', f'{B443}/kra/v2/agent/keys/retrieve',
         body=recovery_body(key_id, wsk_r))
    call(g, 'retrieve-rest', 'POST', f'{B443}/kra/rest/agent/keys/retrieve',
         body=recovery_body(key_id, wsk_r))
    call(g, 'retrieve-unknown-key', 'POST',
         f'{B443}/kra/v2/agent/keys/retrieve',
         body=recovery_body('0x7fffffff', wsk_r))
    call(g, 'retrieve-bad-session-key', 'POST',
         f'{B443}/kra/v2/agent/keys/retrieve',
         body=recovery_body(key_id, os.urandom(256)))
    call(g, 'key-info-unknown', 'GET', f'{B443}/kra/v2/agent/keys/0x7fffffff')
    call(g, 'key-set-inactive', 'POST', f'{B443}/kra/v2/agent/keys/{key_id}',
         params={'status': 'inactive'})
    call(g, 'key-set-inactive-again', 'POST',
         f'{B443}/kra/v2/agent/keys/{key_id}', params={'status': 'inactive'})
    call(g, 'key-set-bogus-status', 'POST',
         f'{B443}/kra/v2/agent/keys/{key_id}', params={'status': 'bogus'})
    call(g, 'key-set-unknown', 'POST', f'{B443}/kra/v2/agent/keys/0x7fffffff',
         params={'status': 'inactive'})
    sk2, wsk2, iv2, ct2 = kra_wrap(t['Encoded'], plain)
    secrets['archive_rest'] = {'session_key': sk2.hex(), 'iv': iv2.hex(),
                               'plaintext': plain.decode()}
    arch2 = call(g, 'archive-rest', 'POST',
                 f'{B443}/kra/rest/agent/keyrequests',
                 body=archival_body(ckid, wsk2, iv2, ct2)).json()
    call(g, 'keys-rest-vrest-after', 'GET', f'{B443}/kra/rest/agent/keys',
         params={'clientKeyID': ckid, 'status': 'active'})
    rid2 = arch2.get('requestId') or arch2.get('requestInfo', {}).get(
        'requestId')
    if rid2:
        call(g, 'keyrequest-info', 'GET',
             f'{B443}/kra/v2/agent/keyrequests/{rid2}')
    call(g, 'archive-anonymous', 'POST', f'{B443}/kra/v2/agent/keyrequests',
         session=anon, body=archival_body(ckid, wsk2, iv2, ct2))
    golden_http.dump(os.path.join(OUT, 'kra', 'secrets-TEST-ONLY.json'),
                     secrets)
    out = ipa('vault-retrieve', 'vrest', '--shared')
    print('vault-retrieve vrest:', out.stdout.strip(), out.stderr.strip())

    # ------------------------------------------------------------ legacy
    g = 'legacy'
    form = {'Content-Type': 'application/x-www-form-urlencoded',
            'Accept': None}
    call(g, 'getStatus-post-8080', 'POST', f'{B8080}/ca/admin/ca/getStatus',
         session=anon, headers=form, body='',
         note='exactly what ipapython.dogtag.ca_status() sends')
    call(g, 'getStatus-get-8080', 'GET', f'{B8080}/ca/admin/ca/getStatus',
         session=anon, headers={'Accept': None, 'Content-Type': None})
    call(g, 'getStatus-xml-8080', 'GET',
         f'{B8080}/ca/admin/ca/getStatus?xml=true', session=anon,
         headers={'Accept': None, 'Content-Type': None})
    call(g, 'getStatus-json-accept-8080', 'GET',
         f'{B8080}/ca/admin/ca/getStatus', session=anon,
         headers={'Accept': 'application/json', 'Content-Type': None},
         note='what pki.system.SystemStatusClient (ipa-pki-wait-running) '
              'sends')
    call(g, 'kra-getStatus-8080', 'GET', f'{B8080}/kra/admin/kra/getStatus',
         session=anon, headers={'Accept': 'application/json',
                                'Content-Type': None})
    call(g, 'getStatus-443', 'GET', f'{B443}/ca/admin/ca/getStatus',
         session=anon, headers={'Accept': None, 'Content-Type': None})
    call(g, 'getCertChain-8080', 'GET', f'{B8080}/ca/ee/ca/getCertChain',
         session=anon, headers={'Accept': None, 'Content-Type': None},
         note='exactly what ipapython.dogtag.get_ca_certchain() sends')
    call(g, 'getCertChain-xml-8080', 'GET',
         f'{B8080}/ca/ee/ca/getCertChain?xml=true', session=anon,
         headers={'Accept': None, 'Content-Type': None})
    call(g, 'getCertChain-443', 'GET', f'{B443}/ca/ee/ca/getCertChain',
         session=anon, headers={'Accept': None, 'Content-Type': None})
    call(g, 'getCertChain-admin-443', 'GET',
         f'{B443}/ca/admin/ca/getCertChain', session=anon,
         headers={'Accept': None, 'Content-Type': None})
    call(g, 'updateCRL-8443', 'POST', f'{B8443}/ca/agent/ca/updateCRL',
         headers=form,
         body='crlIssuingPoint=MasterCRL&waitForUpdate=true&xml=true',
         note='exactly what ra.updateCRL(wait=true) sends (override 8443)')
    call(g, 'updateCRL-nowait-8443', 'POST', f'{B8443}/ca/agent/ca/updateCRL',
         headers=form,
         body='crlIssuingPoint=MasterCRL&waitForUpdate=false&xml=true')
    call(g, 'updateCRL-bad-ip-8443', 'POST', f'{B8443}/ca/agent/ca/updateCRL',
         headers=form, body='crlIssuingPoint=NoSuchCRL&waitForUpdate=true'
                            '&xml=true')
    call(g, 'updateCRL-anonymous-8443', 'POST',
         f'{B8443}/ca/agent/ca/updateCRL', session=anon, headers=form,
         body='crlIssuingPoint=MasterCRL&waitForUpdate=true&xml=true')
    call(g, 'updateCRL-443-not-proxied', 'POST',
         f'{B443}/ca/agent/ca/updateCRL', headers=form,
         body='crlIssuingPoint=MasterCRL&waitForUpdate=true&xml=true')
    call(g, 'getCRL-http', 'GET',
         f'{HTTP_CA}/ca/ee/ca/getCRL?op=getCRL&crlIssuingPoint=MasterCRL',
         session=anon, headers={'Accept': None, 'Content-Type': None})
    call(g, 'MasterCRL.bin-http', 'GET', f'{HTTP_CA}/ipa/crl/MasterCRL.bin',
         session=anon, headers={'Accept': None, 'Content-Type': None})
    call(g, 'getCRL-https', 'GET',
         f'{B443}/ca/ee/ca/getCRL?op=getCRL&crlIssuingPoint=MasterCRL',
         session=anon, headers={'Accept': None, 'Content-Type': None})
    call(g, 'getCRL-display-cached', 'GET',
         f'{HTTP_CA}/ca/ee/ca/getCRL?op=displayCRL&crlIssuingPoint='
         'MasterCRL&crlDisplayType=cachedCRL', session=anon,
         headers={'Accept': None, 'Content-Type': None})
    call(g, 'getCRL-unknown-ip', 'GET',
         f'{HTTP_CA}/ca/ee/ca/getCRL?op=getCRL&crlIssuingPoint=NoSuch',
         session=anon, headers={'Accept': None, 'Content-Type': None})

    # ------------------------------------------------------------ ACME
    g = 'acme-admin'
    call(g, 'directory-https', 'GET', f'{B443}/acme/directory',
         session=anon, headers={'Accept': None, 'Content-Type': None})
    call(g, 'directory-http-ipa-ca', 'GET', f'{HTTP_CA}/acme/directory',
         session=anon, headers={'Accept': None, 'Content-Type': None})
    call(g, 'disable-anonymous', 'POST', f'{B8443}/acme/disable',
         session=anon, body='')
    call(g, 'disable', 'POST', f'{B8443}/acme/disable', body='',
         note='exactly what ipa-acme-manage disable sends (after login)')
    call(g, 'directory-while-disabled', 'GET', f'{B443}/acme/directory',
         session=anon, headers={'Accept': None, 'Content-Type': None})
    call(g, 'new-nonce-while-disabled', 'HEAD', f'{B443}/acme/new-nonce',
         session=anon, headers={'Accept': None, 'Content-Type': None})
    call(g, 'enable', 'POST', f'{B8443}/acme/enable', body='')
    call(g, 'enable-again', 'POST', f'{B8443}/acme/enable', body='')
    call(g, 'directory-after-enable', 'GET', f'{B443}/acme/directory',
         session=anon, headers={'Accept': None, 'Content-Type': None})
    call(g, 'enable-443', 'POST', f'{B443}/acme/enable', body='')
    call(g, 'login', 'GET', f'{B8443}/acme/login')
    call(g, 'logout', 'GET', f'{B8443}/acme/logout')

    # safety net: the oracle must keep ACME enabled
    if anon.get(f'{B443}/acme/directory').status_code != 200:
        subprocess.run(['ipa-acme-manage', 'enable'], check=False)

    with open(os.path.join(OUT, 'INDEX.tsv'), 'w') as f:
        f.write('file\tmethod\tpath\tstatus\n')
        f.write('\n'.join(INDEX) + '\n')


if __name__ == '__main__':
    main()
__GOLDEN_PAYLOAD__
    cat > "$dir/ocsp_capture.sh" <<'__GOLDEN_PAYLOAD__'
#!/bin/bash
# OCSP request/response pairs against the Dogtag built-in responder.
# Runs INSIDE the oracle container.  Usage: ocsp_capture.sh <outdir>
set -uo pipefail
G=/root/golden
C=$G/certs
O=${1:-$G/ocsp}
mkdir -p "$O"
URL=http://ipa-ca.ipa.test/ca/ocsp

ocsp() {
    # ocsp <name> <issuer.pem> <openssl ocsp args...>
    local n=$1 issuer=$2
    shift 2
    openssl ocsp -issuer "$issuer" "$@" -url "$URL" \
        -reqout "$O/$n.req.der" -respout "$O/$n.resp.der" \
        -CAfile "$C/ipa-ca.pem" -resp_text > "$O/$n.txt" 2>&1
    echo "exit=$?" >> "$O/$n.txt"
    echo "$n: $(grep -m1 -E ': (good|revoked|unknown)' "$O/$n.txt" | xargs)"
}

ocsp good-svc-web1 "$C/ipa-ca.pem" -cert "$C/svc-web1.pem"
ocsp good-svc-web1-no-nonce "$C/ipa-ca.pem" -cert "$C/svc-web1.pem" -no_nonce
ocsp good-svc-web1-sha256-certid "$C/ipa-ca.pem" -sha256 \
    -cert "$C/svc-web1.pem"
ocsp revoked-keycompromise "$C/ipa-ca.pem" -cert "$C/rev-keycompromise.pem"
ocsp revoked-superseded "$C/ipa-ca.pem" -cert "$C/rev-superseded.pem"
ocsp revoked-unspecified "$C/ipa-ca.pem" -cert "$C/rev-unspecified.pem"
ocsp revoked-on-hold "$C/ipa-ca.pem" -cert "$C/rev-hold.pem"
ocsp good-hold-removed "$C/ipa-ca.pem" -cert "$C/rev-holdremoved.pem"
ocsp revoked-privwithdrawn "$C/ipa-ca.pem" -cert "$C/rev-privwithdrawn.pem"
ocsp unknown-serial "$C/ipa-ca.pem" \
    -serial 0x7fffffffffffffffffffffffffffffff
ocsp multi-good-revoked "$C/ipa-ca.pem" -cert "$C/svc-web1.pem" \
    -cert "$C/rev-keycompromise.pem"
ocsp subca-good "$C/sub1-ca.pem" -cert "$C/sub1-web2.pem"
ocsp subca-revoked-cessation "$C/sub1-ca.pem" -cert "$C/sub1-rev-cessation.pem"
ocsp lwca-signing-cert-sub1 "$C/ipa-ca.pem" -cert "$C/sub1-ca.pem"
ocsp lwca-signing-cert-sub3-revoked "$C/ipa-ca.pem" -cert "$C/sub3-ca.pem"
ocsp lwca-signing-cert-sub2-deleted "$C/ipa-ca.pem" -cert "$C/sub2-ca.pem"
ocsp unknown-issuer "$C/svc-web1.pem" -cert "$C/svc-web1.pem"
ocsp acme-dns01 "$C/ipa-ca.pem" -cert "$G/acme/dns01-chain.pem"

# HTTP GET form (RFC 6960 A.1): raw base64 works, the URL-encoded form
# (%2F for '/') is rejected by httpd (AllowEncodedSlashes off) with 404.
req64=$(base64 -w0 < "$O/good-svc-web1.req.der")
enc=$(python3 -c 'import sys, urllib.parse
print(urllib.parse.quote(sys.argv[1], safe=""))' "$req64")
curl -s -D "$O/get-good-svc-web1.headers" -o "$O/get-good-svc-web1.resp.der" \
    "$URL/$req64"
echo "GET $URL/$req64" > "$O/get-good-svc-web1.request"
curl -s -D "$O/get-urlencoded-good-svc-web1.headers" \
    -o "$O/get-urlencoded-good-svc-web1.body" "$URL/$enc"
echo "GET $URL/$enc" > "$O/get-urlencoded-good-svc-web1.request"
curl -s -D "$O/post-https-good-svc-web1.headers" \
    -o "$O/post-https-good-svc-web1.resp.der" --cacert "$C/ipa-ca.pem" \
    -H 'Content-Type: application/ocsp-request' \
    --data-binary @"$O/good-svc-web1.req.der" https://dogtag1.ipa.test/ca/ocsp
curl -s -D "$O/post-http-good-svc-web1.headers" \
    -o "$O/post-http-good-svc-web1.resp.der" \
    -H 'Content-Type: application/ocsp-request' \
    --data-binary @"$O/good-svc-web1.req.der" "$URL"
printf 'garbage' > "$O/malformed.req.der"
curl -s -D "$O/post-malformed.headers" -o "$O/post-malformed.resp.der" \
    -H 'Content-Type: application/ocsp-request' \
    --data-binary @"$O/malformed.req.der" "$URL"
for f in get-good-svc-web1 post-https-good-svc-web1 post-http-good-svc-web1 \
         post-malformed; do
    openssl ocsp -respin "$O/$f.resp.der" -resp_text -noverify \
        > "$O/$f.txt" 2>&1 || true
done
exit 0
__GOLDEN_PAYLOAD__
    cat > "$dir/tzprobe.sh" <<'__GOLDEN_PAYLOAD__'
#!/bin/bash
# DateMapper time-zone probe (runs INSIDE the oracle container).
# Restarts pki-tomcatd once with TZ=Europe/Zurich, issues/revokes/archives
# one object of each kind, regenerates the CRL, then restores the default
# (UTC) time zone.  The objects are named "tzprobe*" so they can be found
# in the LDIF dumps.  A 7-day profile is used in both time zones to expose
# local-time calendar arithmetic across the 2026-10-25 DST change.
set -euo pipefail
G=/root/golden
C=$G/certs
S=$G/state
T=$G/tzprobe
D=/etc/systemd/system/pki-tomcatd@pki-tomcat.service.d
mkdir -p "$T"
echo 'AdminSecret123!' | kinit admin >/dev/null

wait_ca() {
    for _ in $(seq 1 60); do
        if curl -sf http://dogtag1.ipa.test:8080/ca/admin/ca/getStatus \
                | grep -q running; then
            return 0
        fi
        sleep 5
    done
    echo "CA did not come back" >&2
    return 1
}

restart_ca() {
    systemctl daemon-reload
    systemctl restart pki-tomcatd@pki-tomcat.service
    wait_ca
    # /proc/<pid>/environ is not readable in a rootless container, so
    # record the unit environment (the CRL file names prove the JVM TZ)
    systemctl show -p Environment -p MainPID pki-tomcatd@pki-tomcat.service \
        > "$T/jvm-env-$1.txt"
}

if ! ipa certprofile-show tzProbe7d >/dev/null 2>&1; then
    ipa certprofile-show caIPAserviceCert --out "$T/caIPAserviceCert.cfg"
    sed -e 's/^profileId=.*/profileId=tzProbe7d/' \
        -e 's/^\(policyset.serverCertSet.2.default.params.range\)=.*/\1=7/' \
        -e 's/^name=.*/name=Golden 7-day TZ probe profile/' \
        -e '/^enable=/d' -e '/^enableBy=/d' \
        "$T/caIPAserviceCert.cfg" > "$T/tzProbe7d.cfg"
    ipa certprofile-import tzProbe7d --file "$T/tzProbe7d.cfg" \
        --desc "7-day profile for the TZ probe" --store false
    ipa caacl-add-profile hosts_services_caIPAserviceCert \
        --certprofiles tzProbe7d
fi

probe() {
    # probe <tag>   (tag = utc | zurich)
    local tag=$1 n
    for n in "tzprobe-$tag" "tzprobe7d-$tag"; do
        [ -f "$C/$n.csr" ] || openssl req -new -newkey rsa:2048 -nodes \
            -keyout "$C/$n.key" -subj "/O=IPA.TEST/CN=web3.ipa.test" \
            -out "$C/$n.csr" 2>/dev/null
    done
    date -u +%Y-%m-%dT%H:%M:%SZ > "$T/issued-at-$tag.txt"
    ipa cert-request "$C/tzprobe-$tag.csr" --principal HTTP/web3.ipa.test \
        --profile-id caIPAserviceCert --certificate-out "$C/tzprobe-$tag.pem"
    ipa cert-request "$C/tzprobe7d-$tag.csr" \
        --principal HTTP/web3.ipa.test --profile-id tzProbe7d \
        --certificate-out "$C/tzprobe7d-$tag.pem"
    for n in "tzprobe-$tag" "tzprobe7d-$tag"; do
        s=$(openssl x509 -in "$C/$n.pem" -noout -serial | cut -d= -f2)
        s=$(python3 -c "print(hex(int('$s', 16)))")
        printf '%s\t%s\t%s\t%s\t%s\n' "$n" "$s" HTTP/web3.ipa.test \
            "$( [ "${n#tzprobe7d}" != "$n" ] && echo tzProbe7d \
                || echo caIPAserviceCert)" ipa >> "$S/certs.tsv"
    done
    s=$(openssl x509 -in "$C/tzprobe-$tag.pem" -noout -serial | cut -d= -f2)
    ipa cert-revoke "0x$s" --revocation-reason 1
    date -u +%Y-%m-%dT%H:%M:%SZ > "$T/revoked-at-$tag.txt"
    ipa vault-show "vtz-$tag" >/dev/null 2>&1 || \
        ipa vault-add "vtz-$tag" --type standard --desc "TZ probe $tag"
    printf 'tz probe %s\n' "$tag" > "$T/vtz-$tag.txt"
    ipa vault-archive "vtz-$tag" --in "$T/vtz-$tag.txt"
    curl -s --cert /var/lib/ipa/ra-agent.pem --key /var/lib/ipa/ra-agent.key \
        --cacert /etc/ipa/ca.crt \
        -d 'crlIssuingPoint=MasterCRL&waitForUpdate=true&xml=true' \
        https://dogtag1.ipa.test:8443/ca/agent/ca/updateCRL \
        > "$T/updateCRL-$tag.xml"
    date -u +%Y-%m-%dT%H:%M:%SZ > "$T/crl-at-$tag.txt"
    ls -la --time-style=full-iso /var/lib/ipa/pki-ca/publish \
        > "$T/publish-$tag.txt"
}

repair_crl() {
    # After going back to UTC, Dogtag refuses to update the CRL ("Future
    # thisUpdate already set") because cn=MasterCRL holds Zurich local
    # time with a literal Z.  Save the evidence, rewrite thisUpdate and
    # nextUpdate as real UTC, restart and regenerate.
    local L="ldapsearch -LLL -o ldif-wrap=no -Y EXTERNAL"
    L="$L -H ldapi://%2Frun%2Fslapd-IPA-TEST.socket"
    $L -b cn=MasterCRL,ou=crlIssuingPoints,ou=ca,o=ipaca -s base '*' '+' \
        > "$T/cn=MasterCRL-after-zurich-crl.ldif" 2>/dev/null
    curl -s --cert /var/lib/ipa/ra-agent.pem --key /var/lib/ipa/ra-agent.key \
        --cacert /etc/ipa/ca.crt \
        -d 'crlIssuingPoint=MasterCRL&waitForUpdate=true&xml=true' \
        https://dogtag1.ipa.test:8443/ca/agent/ca/updateCRL \
        > "$T/updateCRL-restored-utc.xml"
    grep -q 'Future thisUpdate' "$T/updateCRL-restored-utc.xml" || return 0
    python3 - "$T/cn=MasterCRL-after-zurich-crl.ldif" \
        > "$T/fix-MasterCRL-utc.ldif" <<'PYEOF'
import datetime, sys, zoneinfo
zh = zoneinfo.ZoneInfo('Europe/Zurich')
lines = open(sys.argv[1]).read().split('\n')
vals = dict(line.split(': ', 1) for line in lines
            if line.startswith(('thisUpdate: ', 'nextUpdate: ')))
print('dn: cn=MasterCRL,ou=crlIssuingPoints,ou=ca,o=ipaca')
print('changetype: modify')
for attr in ('thisUpdate', 'nextUpdate'):
    local = datetime.datetime.strptime(vals[attr], '%Y%m%d%H%M%SZ')
    utc = local.replace(tzinfo=zh).astimezone(datetime.timezone.utc)
    print(f'replace: {attr}')
    print(f'{attr}: {utc:%Y%m%d%H%M%SZ}')
    print('-')
PYEOF
    ldapmodify -H ldapi://%2Frun%2Fslapd-IPA-TEST.socket -Y EXTERNAL \
        -f "$T/fix-MasterCRL-utc.ldif" >/dev/null 2>&1
    restart_ca after-fix
    curl -s --cert /var/lib/ipa/ra-agent.pem --key /var/lib/ipa/ra-agent.key \
        --cacert /etc/ipa/ca.crt \
        -d 'crlIssuingPoint=MasterCRL&waitForUpdate=true&xml=true' \
        https://dogtag1.ipa.test:8443/ca/agent/ca/updateCRL \
        > "$T/updateCRL-after-fix-utc.xml"
    ls -la --time-style=full-iso /var/lib/ipa/pki-ca/publish \
        > "$T/publish-after-fix-utc.txt"
}

[ -f "$S/tzprobe-utc.done" ] || { restart_ca utc; probe utc;
                                  touch "$S/tzprobe-utc.done"; }
if [ ! -f "$S/tzprobe-zurich.done" ]; then
    printf '[Service]\nEnvironment=TZ=Europe/Zurich\n' > "$D/zz-golden-tz.conf"
    restore() {
        rm -f "$D/zz-golden-tz.conf"
        restart_ca restored
    }
    trap restore EXIT
    restart_ca zurich
    probe zurich
    touch "$S/tzprobe-zurich.done"
    trap - EXIT
    restore
    repair_crl
fi
__GOLDEN_PAYLOAD__
    cat > "$dir/capture_files.sh" <<'__GOLDEN_PAYLOAD__'
#!/bin/bash
# Static capture: LDIF, schema, configuration, certificates, CRLs, versions.
# Runs INSIDE the oracle container.  Usage: capture_files.sh <outdir>
set -euo pipefail
G=/root/golden
O=${1:-$G/out}
SUFFIX=dc=ipa,dc=test
LDAPI=ldapi://%2Frun%2Fslapd-IPA-TEST.socket
mkdir -p "$O"/{ldif,schema,config,certs,crl,misc}
echo 'AdminSecret123!' | kinit admin >/dev/null

ls_() {
    ldapsearch -LLL -o ldif-wrap=no -H "$LDAPI" -Y EXTERNAL "$@" 2>/dev/null
}

# ------------------------------------------------------------------ LDIF
ls_ -b o=ipaca '(objectClass=*)' '*' '+' > "$O/ldif/o=ipaca.ldif"
ls_ -b "cn=ca,$SUFFIX" '(objectClass=*)' '*' '+' > "$O/ldif/cn=ca.ldif"
ls_ -b "cn=kra,$SUFFIX" '(objectClass=*)' '*' '+' > "$O/ldif/cn=kra.ldif"
ls_ -b "cn=ca_renewal,cn=ipa,cn=etc,$SUFFIX" '(objectClass=*)' '*' '+' \
    > "$O/ldif/cn=ca_renewal.ldif"
ls_ -b "cn=certificates,cn=ipa,cn=etc,$SUFFIX" '(objectClass=*)' '*' '+' \
    > "$O/ldif/cn=certificates.ldif"
ls_ -b "cn=CAcert,cn=ipa,cn=etc,$SUFFIX" -s base '*' '+' \
    > "$O/ldif/cn=CAcert.ldif"
ls_ -b "cn=custodia,cn=ipa,cn=etc,$SUFFIX" '(objectClass=*)' '*' '+' \
    > "$O/ldif/cn=custodia.ldif"
ls_ -b "cn=masters,cn=ipa,cn=etc,$SUFFIX" \
    '(|(cn=CA)(cn=KRA)(cn=ACME)(objectClass=nsContainer))' '*' '+' \
    > "$O/ldif/cn=masters-ca-kra.ldif"
ls_ -b "cn=ipaConfig,cn=etc,$SUFFIX" -s base '*' '+' \
    > "$O/ldif/cn=ipaConfig.ldif"
F='(|(uid=alice)(uid=bob)(fqdn=web*.ipa.test)(krbprincipalname=HTTP/web*)'
F="$F(krbprincipalname=dogtag/*)(krbprincipalname=ipa-ca/*))"
ls_ -b "$SUFFIX" "$F" '*' '+' > "$O/ldif/ipa-principals-with-certs.ldif"
F='(|(idnsname=ipa-ca)(idnsname=_acme-challenge*)(idnsname=web*))'
ls_ -b "cn=dns,$SUFFIX" "$F" '*' > "$O/ldif/dns-ipa-ca.ldif"
ls_ -b cn=config '(|(cn=ipaca)(nsslapd-suffix=o=ipaca)(cn=o\3Dipaca))' '*' \
    > "$O/ldif/cn=config-ipaca-backend.ldif"
ls_ -b 'cn=index,cn=ipaca,cn=ldbm database,cn=plugins,cn=config' \
    '(objectClass=*)' '*' > "$O/ldif/cn=config-ipaca-indexes.ldif"
ls_ -b cn=schema -s base attributeTypes objectClasses \
    > "$O/schema/cn=schema-live.ldif"
# one file per representative request record (enrollment/revocation/...)
python3 "$G/bin/extract_records.py" "$O/ldif/o=ipaca.ldif" \
    "$G/state/certs.tsv" "$O/requests"

# ------------------------------------------------------------------ schema
for f in /usr/share/pki/server/database/ds/*.ldif \
         /usr/share/pki/server/conf/schema-*.ldif \
         /usr/share/pki/ca/database/ds/*.ldif \
         /usr/share/pki/ca/auth/ds/schema.ldif \
         /usr/share/pki/kra/database/ds/*.ldif \
         /usr/share/pki/acme/database/ds/*.ldif \
         /usr/share/pki/acme/realm/ds/create.ldif; do
    rel=${f#/usr/share/pki/}
    cp "$f" "$O/schema/pki-${rel//\//_}"
done
cp /etc/dirsrv/slapd-IPA-TEST/schema/99user.ldif "$O/schema/99user.ldif"

# ------------------------------------------------------------------ config
redact() {
    # replace secret values (key's last component is a secret name), keep
    # keys and structure; XML attributes holding secrets as well
    local keys='([Pp]assword|bindPassword|[Pp]in|[Ss]ecret)'
    local xml='(secret|certificateKeystorePassword|keystorePass'
    xml="$xml|truststorePass|password)"
    sed -E \
        -e "s/^(([A-Za-z0-9_]+\.)*$keys)=.*\$/\1=REDACTED/" \
        -e "s/$xml=\"[^\"]*\"/\1=\"REDACTED\"/g" \
        -e 's/(secret|password)=[^" ]+/\1=REDACTED/g'
}
redact < /etc/pki/pki-tomcat/ca/CS.cfg > "$O/config/ca-CS.cfg"
redact < /etc/pki/pki-tomcat/kra/CS.cfg > "$O/config/kra-CS.cfg"
for f in /etc/pki/pki-tomcat/acme/*.conf; do
    redact < "$f" > "$O/config/acme-$(basename "$f")"
done
redact < /etc/pki/pki-tomcat/server.xml > "$O/config/server.xml"
for f in /etc/httpd/conf.d/ipa-pki-proxy.conf \
         /etc/httpd/conf.d/ipa-rewrite.conf \
         /etc/ipa/default.conf /etc/pki/pki.conf \
         /etc/pki/pki-tomcat/tomcat.conf \
         /etc/pki/pki-tomcat/ca/registry.cfg; do
    [ -f "$f" ] && redact < "$f" > "$O/config/$(basename "$f")"
done
getcert list > "$O/config/certmonger-getcert-list.txt" 2>&1 || true
ipa-crlgen-manage status > "$O/config/ipa-crlgen-manage-status.txt" 2>&1 \
    || true
ipa-acme-manage status > "$O/config/ipa-acme-manage-status.txt" 2>&1 || true

# ------------------------------------------------------------------ certs
NSS=/etc/pki/pki-tomcat/alias
certutil -L -d "$NSS" > "$O/certs/pki-tomcat-nssdb-list.txt"
certutil -L -d "$NSS" | awk 'NR>4 {NF--; print}' | sed 's/ *$//' | \
while read -r nick; do
    [ -n "$nick" ] || continue
    f=$(echo "$nick" | tr ' ' '_')
    certutil -L -d "$NSS" -n "$nick" -a > "$O/certs/nssdb-$f.pem"
done
cp /var/lib/ipa/ra-agent.pem "$O/certs/ra-agent.pem"
cp /etc/ipa/ca.crt "$O/certs/etc-ipa-ca.crt"
cp "$G"/certs/*.pem "$G"/certs/*.csr "$O/certs/"
cp "$G"/certs/*.request.txt "$O/certs/" 2>/dev/null || true
cp "$G/state/certs.tsv" "$O/certs/certs.tsv"
cp "$G/state/sub2.show.txt" "$O/certs/sub2.ca-show.txt"
for ca in ipa sub1 sub3; do
    ipa ca-show "$ca" --all --raw > "$O/certs/$ca.ca-show.txt"
done
ipa certprofile-show IPAuserCert --out "$O/certs/IPAuserCert.cfg" >/dev/null
cp "$G/IPAuserCert.cfg" "$O/certs/IPAuserCert.imported.cfg"
cp "$G/krb5pn.cnf" "$O/certs/krb5pn.cnf"

# ------------------------------------------------------------------ CRL
cp /var/lib/ipa/pki-ca/publish/MasterCRL-*.der "$O/crl/"
ls -la --time-style=full-iso /var/lib/ipa/pki-ca/publish \
    > "$O/crl/publish-ls.txt"
for f in /var/lib/ipa/pki-ca/publish/MasterCRL-*.der; do
    openssl crl -inform DER -in "$f" -noout -text \
        > "$O/crl/$(basename "$f" .der).txt"
done

# ------------------------------------------------------------------ misc
rpm -qa | grep -E 'pki|ipa|389|certmonger|cryptography|jss|tomcat|java|nss' \
    | sort > "$O/misc/rpm-versions.txt"
{ date -u; date; ls -la /etc/localtime; timedatectl 2>/dev/null || true;
  java -version 2>&1; } > "$O/misc/time-and-java.txt"
__GOLDEN_PAYLOAD__
    cat > "$dir/extract_records.py" <<'__GOLDEN_PAYLOAD__'
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Split representative request records out of o=ipaca.ldif.

Usage: extract_records.py <o=ipaca.ldif> <certs.tsv> <outdir>

Writes one LDIF file per record (entry text copied verbatim, operational
attributes included):
  enrollment-<cert name>.ldif    request that issued a named certificate
  revocation-<cert name>.ldif    revocation request of a named certificate
  unrevocation-<cert name>.ldif  hold removal of a named certificate
  enrollment-<kind>.ldif         rejected, agent-approved, ACME, LWCA,
                                 install-time requests (first match)
"""

import base64
import os
import sys

from pyasn1.codec.der import decoder


def parse(path):
    """Return a list of (dn, {attr: [values]}, raw_text) per entry."""
    with open(path, encoding='utf-8') as f:
        blocks = f.read().split('\n\n')
    out = []
    for blk in blocks:
        blk = blk.strip('\n')
        if not blk.startswith('dn: '):
            continue
        attrs = {}
        for line in blk.split('\n')[1:]:
            name, _, value = line.partition(':')
            if value.startswith(':'):
                value = base64.b64decode(value[1:].strip())
            else:
                value = value.strip()
            attrs.setdefault(name, []).append(value)
        out.append((blk.split('\n')[0][4:], attrs, blk + '\n'))
    return out


def first(attrs, name, default=None):
    vals = attrs.get(name)
    if not vals:
        return default
    v = vals[0]
    return v.decode('utf-8', 'replace') if isinstance(v, bytes) else v


def revoked_serial(attrs):
    """Serial of the RevokedCertificate in extdata-cert--005finfo;0."""
    raw = first(attrs, 'extdata-cert--005finfo;0')
    if raw is None:
        return None
    seq, _ = decoder.decode(base64.b64decode(raw))
    return int(seq[0])


def main(ldif, tsv, outdir):
    os.makedirs(outdir, exist_ok=True)
    entries = parse(ldif)
    certs = {}
    requests = {}
    for dn, attrs, raw in entries:
        if dn.endswith(',ou=certificateRepository,ou=ca,o=ipaca'):
            certs[int(first(attrs, 'cn'))] = attrs
        elif dn.endswith(',ou=ca,ou=requests,o=ipaca'):
            requests[first(attrs, 'cn')] = (attrs, raw)
    names = {}
    with open(tsv) as f:
        for line in f:
            cols = line.rstrip('\n').split('\t')
            names[int(cols[1], 16)] = cols[0]

    def write(fname, raw, note):
        with open(os.path.join(outdir, fname), 'w') as f:
            f.write(f'# {note}\n{raw}')

    for serial, name in names.items():
        rec = certs.get(serial)
        if rec is None:
            continue
        for mi in rec.get('metaInfo', []):
            if mi.startswith('requestId:'):
                rid = mi.split(':', 1)[1]
                if rid in requests:
                    write(f'enrollment-{name}.ldif', requests[rid][1],
                          f'enrollment request of {name} ({hex(serial)})')
    kinds = {}
    for rid, (attrs, raw) in requests.items():
        rtype = first(attrs, 'requestType')
        if rtype == 'revocation':
            s = revoked_serial(attrs)
            if s in names:
                write(f'revocation-{names[s]}.ldif', raw,
                      f'revocation request of {names[s]} ({hex(s)})')
        elif rtype == 'unrevocation':
            s = first(attrs, 'extdata-old--005fserials;0')
            if s is not None and int(s) in names:
                n = names[int(s)]
                write(f'unrevocation-{n}.ldif', raw,
                      f'unrevocation (remove hold) of {n} ({hex(int(s))})')
        elif rtype == 'enrollment':
            profile = first(attrs, 'extdata-profileid', '-')
            state = first(attrs, 'requestState')
            if state == 'rejected':
                kind = 'rejected-' + profile
            elif 'extdata-auth--005ftoken;uid' in attrs:
                kind = 'agent-approved-' + profile
            elif profile == 'acmeIPAServerCert':
                kind = 'acme'
            elif 'extdata-req--005fauthority--005fid' in attrs and \
                    profile == 'caCACert':
                kind = 'lwca-caCACert'
            elif 'extdata-auth--005ftoken--002euid' not in attrs:
                kind = 'install-' + profile
            else:
                continue
            kinds.setdefault(kind, raw)
    for kind, raw in sorted(kinds.items()):
        write(f'enrollment-{kind}.ldif', raw, f'first {kind} request')


if __name__ == '__main__':
    main(*sys.argv[1:4])
__GOLDEN_PAYLOAD__
    cat > "$dir/README-private-TEST-ONLY.md" <<'__GOLDEN_PAYLOAD__'
# THROWAWAY TEST KEYS. DO NOT TRUST, DO NOT REUSE

These PKCS#12 files hold private keys of the **isolated lab realm
`IPA.TEST`**. That realm ran in the disposable podman container `dogtag1`
(FreeIPA 4.13.4 + Dogtag 11.9, network `ipang-test`) and exists only to
produce golden test data for freeipa-ng. The keys protect nothing. They
are published on purpose, so that tests can check the decryption and
unwrapping formats Dogtag produces.

Never import them into a trust store, and never use them anywhere else.
Any certificate chaining to `CN=Certificate Authority,O=IPA.TEST` is a
lab artefact.

| File | NSS nickname in `/etc/pki/pki-tomcat/alias` | Use in tests |
|---|---|---|
| `ca-signing.p12` | `caSigningCert cert-pki-ca` (RSA 3072, serial `0x2e0ccd547e01aaef262fcbedb9e38d34`) | unwrap the Custodia/LWCA `PKIArchiveOptions` in `../custodia/`; verify CRL, OCSP and issued-certificate signatures |
| `kra-storage.p12` | `storageCert cert-pki-kra` (RSA 2048) | decrypt `privateKeyData` of the `keyRecord` entries in `../ldif/o=ipaca.ldif` |
| `kra-transport.p12` | `transportCert cert-pki-kra` (RSA 2048) | unwrap `transWrappedSessionKey` in the archival/recovery requests in `../ipa-wire/` and `../rest/kra/` |

- Password for all three files: `Secret123`.
- Export command (run inside the container):
  `pk12util -o <file>.p12 -n '<nickname>' -d /etc/pki/pki-tomcat/alias
  -k /etc/pki/pki-tomcat/alias/pwdfile.txt -w <file containing Secret123>`.
  The script is `contrib/ng/capture-golden.sh keys`.
- All three files load with `cryptography`
  `pkcs12.load_key_and_certificates(data, b'Secret123')`. This was checked
  with python3-cryptography 43.0.0.
- No other private keys are shipped. End-entity keys, the asymmetric vault
  key and the ACME account keys stayed in the container.
__GOLDEN_PAYLOAD__
}

main "$@"
