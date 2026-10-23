# Golden data from a real Dogtag 11.9 (FreeIPA 4.13.4) CA/KRA/ACME

This directory is the ground truth for the freeipa-ng codec, wire and
behaviour golden tests (ADR-0001 §4.5). Every file comes from the
isolated, throwaway lab realm **`IPA.TEST`**. That realm ran in the podman
container `dogtag1` (`quay.io/freeipa/freeipa-server:almalinux-10`,
network `ipang-test`, IP `10.89.150.10`, host `dogtag1.ipa.test`).
Nothing here touches a production realm.

- Captured on 2026-10-23, between 00:45 and 01:40 UTC.
- The container time zone is **UTC** (`/etc/localtime -> UTC`).
- The JVM ran with `TZ=Europe/Zurich` for a single phase only (§6.1,
  `tzprobe/`).
- Reproduce with `contrib/ng/capture-golden.sh` (§2). Re-running it
  produces new serials, IDs and timestamps. Tests must therefore read IDs
  from these files and never hard-code them elsewhere.
- `SHA256SUMS` lists every file in this directory with its checksum.
- Private keys: only the three files in `private-TEST-ONLY/` (read its
  README).
- Password hashes of the lab-only Dogtag users are present in the LDIF
  (`uid=admin`, `uid=acme-dogtag1.ipa.test`, ...).

## Table of contents

1. Versions
2. How the data was produced
3. What is in the lab realm
4. File inventory (per directory, with the producing command)
5. JSON exchange format
6. Observations (encodings, semantics, errors, corrections)
7. Known gaps

---

## 1. Versions

From `misc/rpm-versions.txt` and `misc/time-and-java.txt`:

| Component | Version |
|---|---|
| FreeIPA | `ipa-server-4.13.4-1.el10_2` |
| Dogtag | `idm-pki-{ca,kra,acme,server,base,java,tools}-11.9.0-6.el10_2.alma.1`; client library `python3-idm-pki-11.9.0-6` |
| JSS / Tomcat / Java | `idm-jss-5.9.0-3`, `tomcat9-9.0.120-1`, OpenJDK `21.0.12.1` |
| 389-ds | `389-ds-base-3.2.0-10.el10_2`, backend **mdb** (lmdb, so RSN is forced: `ipaCaRandomSerialNumberVersion: 3`) |
| certmonger | `0.79.21-1.el10` |
| NSS / OpenSSL | `nss-3.124.0-5`, `openssl-3.5.8-1` |
| python3-cryptography | `43.0.0-4.el10_2.5` |

`/pki/v2/info` answers `{"Version": "11.9.0"}`.

## 2. How the data was produced

Everything ran inside the container (`podman exec dogtag1 ...`). The
results were copied out with `podman cp`. The script
`contrib/ng/capture-golden.sh` embeds every helper verbatim and runs these
phases:

| Phase | Helper (in `/root/golden/bin`) | What it does |
|---|---|---|
| `wait` | – | Polls `/var/log/ipaserver-install.log` for `The ipa-server-install command was successful` (60 s steps, 45 min max) |
| `enrich` | `enrich.sh` | `ipa-kra-install -U -p DMSecret123!`; `ipa-acme-manage enable`; adds users, hosts, services, sub-CAs, the custom profile, CA ACLs; issues certificates from openssl CSRs; revokes them; creates and fills vaults (`ipa -vv` traces) |
| `acme` | `acme_client.py` + `golden_http.py` | Minimal RFC 8555 client (jwcrypto, ES256 account key). Records every exchange. Uses dns-01 through `ipa dnsrecord-add` and http-01 through `/var/www/html/.well-known/acme-challenge` |
| `ipa-wire` | `ipa_wire.py`, `make_index.py` | Bootstraps the real IPA 4.13.4 framework in server context (`api.bootstrap(in_server=True, context='server')`, ldapi autobind, `context.principal='admin@IPA.TEST'`). Runs IPA commands and backend methods while it wraps `requests.Session.send`. This captures **exactly** what IPA sends and what Dogtag answers |
| `rest` | `rest_capture.py` | One request per endpoint and error case of `dogtag-api-contract.md` §12.2, plus the v1 (`/rest/`) aliases. Uses the RA agent cert (`/var/lib/ipa/ra-agent.{pem,key}`), the same TLS 1.3 post-handshake-auth adapter as the pki library, and `https://dogtag1.ipa.test:443` unless the endpoint needs 8443 or 8080 |
| `ocsp` | `ocsp_capture.sh` | `openssl ocsp -reqout/-respout` against `http://ipa-ca.ipa.test/ca/ocsp`, plus GET and HTTPS variants with curl |
| `custodia` | inline | Exports the sub-CA key exactly as ipa-custodia and `ipa-pki-retrieve-key` do |
| `tzprobe` | `tzprobe.sh` | Restarts pki-tomcatd once with `TZ=Europe/Zurich` and issues, revokes, archives and regenerates the CRL under both time zones. Then restores UTC and repairs the CRL record (§6.1) |
| `keys` | inline | `pk12util` export of three test keys (`private-TEST-ONLY/`) |
| `files` | `capture_files.sh` | LDIF, schema, configuration, certificates, CRLs, versions |
| `export` | inline | Stages everything, refuses PEM private keys, copies, writes `SHA256SUMS` |

Run order used for this capture: enrich → acme (twice, see `acme/run1/`)
→ ipa-wire (the full run, then `ipa_wire.py ... delete_domain` for the
last file) → rest → ocsp → custodia → keys → tzprobe → CRL repair → files
→ export.

## 3. What is in the lab realm

- Subject base `O=IPA.TEST`.
- Host CA: `CN=Certificate Authority,O=IPA.TEST`, self-signed, RSA 3072,
  serial `0x2e0ccd547e01aaef262fcbedb9e38d34`, authority ID
  `8f3d9fa3-6364-40ba-bc42-d0e7e5aef3a5`.
- RA agent: `CN=IPA RA,O=IPA.TEST`.

| Kind | Objects |
|---|---|
| Users | `alice` (`alice@ipa.test`), `bob` (`bob@ipa.test`), `admin` |
| Hosts | `web1.ipa.test` (A/PTR `10.89.150.21`), `web2.ipa.test` (`10.89.150.22`), `web3.ipa.test` (`--force`, no DNS) |
| Services | `HTTP/web1.ipa.test` (alias `HTTP/www1.ipa.test`), `HTTP/web2.ipa.test`, `HTTP/web3.ipa.test` |
| Sub-CAs | `sub1` `CN=Sub One,O=IPA.TEST` `6aff87d0-0743-4dce-8e34-a0985fe8b468`, enabled. `sub3` `CN=Sub Three,O=IPA.TEST` `59c87fd5-a119-4cf7-bbba-6bda611c9f59`, **disabled**, and its signing cert was **revoked** through REST (§6.10). `sub2` `CN=Sub Two,O=IPA.TEST` `e31c12f7-b3ec-42fb-9db0-1467151aef1b`, **deleted** with `ipa ca-del`. Also created and deleted: `sub4` (ipa-wire, twice) and `CN=Sub Rest` (REST only, `fab6a189-...`) |
| Profiles | Stock IPA profiles. `IPAuserCert`: a copy of caIPAserviceCert without CN-to-SAN, 365 days, EKU clientAuth+emailProtection+smartcardLogon, certificatePolicies `1.3.6.1.4.1.32473.1.1` with a CPS URI (configured, but Dogtag does not encode it; §6.11), and a generic MS-template-name extension `1.3.6.1.4.1.311.20.2` = BMPString "User". `tzProbe7d`: caIPAserviceCert with a 7-day validity |
| CA ACLs | `hosts_services_caIPAserviceCert` (+ `tzProbe7d`), `users_IPAuserCert` (all users, ipa CA), `subcas_services` (all hosts/services, sub1 + sub3, caIPAserviceCert) |
| Vaults | `vstd` standard (archived twice, so one inactive record), `vsym` symmetric (password `Secret123`), `vasym` asymmetric (`vault/vasym-public.pem`; the private key was not exported), `vshared` shared, `vsvc` service `HTTP/web1.ipa.test`, `valice` user alice, `vdel` (deleted), `vrest` shared (REST capture), `vtz-utc`/`vtz-zurich` (TZ probe), `vwire`/`vempty` (ipa-wire, deleted) |
| ACME | enabled. Accounts, orders, authorizations and challenges for `acme1.ipa.test` (dns-01), `dogtag1.ipa.test` (http-01, certificate revoked through ACME), `acme2` (EC CSR, rejected), `acme4` (never validated); one deactivated account |

Certificates issued by `enrich.sh` and `tzprobe.sh` (`certs/certs.tsv`:
name, serial, principal, profile, CA):

| Name | Principal | Profile / CA | CSR SANs | Fate |
|---|---|---|---|---|
| `svc-web1` | HTTP/web1.ipa.test | caIPAserviceCert / ipa | DNS web1, www1, IP 10.89.150.21 | valid |
| `host-web1` | host/web1.ipa.test | caIPAserviceCert / ipa | none (CN copied to SAN by the profile) | valid |
| `user-alice` | alice | IPAuserCert / ipa | UPN `alice@IPA.TEST`, email | valid |
| `user-bob` | bob | IPAuserCert / ipa | KRB5PrincipalName `bob@IPA.TEST` (`certs/krb5pn.cnf`), email | valid |
| `sub1-web2` | HTTP/web2.ipa.test | caIPAserviceCert / sub1 | DNS web2 | valid |
| `rev-unspecified` / `rev-keycompromise` / `rev-affiliation` / `rev-superseded` / `rev-privwithdrawn` | HTTP/web2 | caIPAserviceCert / ipa | DNS web2 | revoked 0 / 1 / 3 / 4 / 9 |
| `rev-hold` | HTTP/web2 | caIPAserviceCert / ipa | DNS web2 | on hold (6) |
| `rev-holdremoved` | HTTP/web2 | caIPAserviceCert / ipa | DNS web2 | hold 6, then `cert-remove-hold` |
| `sub1-rev-cessation` | HTTP/web2 | caIPAserviceCert / sub1 | DNS web2 | revoked 5 |
| `web3-nodns` | HTTP/web3 | caIPAserviceCert / ipa | none | valid |
| `tzprobe-utc` / `tzprobe-zurich` | HTTP/web3 | caIPAserviceCert / ipa | none | revoked 1 (UTC JVM / Zurich JVM) |
| `tzprobe7d-utc` / `tzprobe7d-zurich` | HTTP/web3 | tzProbe7d / ipa | none | valid, 7 days (DST probe) |

More certificates were issued and revoked by `ipa-wire/` and `rest/`.
Their PEM is inside those JSON files.

## 4. File inventory

`SHA256SUMS` is the authoritative per-file list (668 files besides
itself). By directory:

### `ldif/` (`capture_files.sh`)

All files are written with `ldapsearch -LLL -o ldif-wrap=no -H
ldapi://%2Frun%2Fslapd-IPA-TEST.socket -Y EXTERNAL -b <base> <filter> '*'
'+'` (autobind as root, so Directory Manager). Operational attributes are
included.

| File | Base / filter |
|---|---|
| `o=ipaca.ldif` | `o=ipaca`, whole subtree. This includes `o=kra,o=ipaca` and `ou=acme,o=ipaca` (397 entries) |
| `cn=ca.ldif` | `cn=ca,dc=ipa,dc=test`: `cn=cas`, `cn=certprofiles`, `cn=caacls` |
| `cn=kra.ldif` | `cn=kra,dc=ipa,dc=test`: vault containers and vault entries (`ipaVaultSalt`, `ipaVaultPublicKey`) |
| `cn=ca_renewal.ldif` | `cn=ca_renewal,cn=ipa,cn=etc,...`. Only the container exists, because nothing has been renewed yet |
| `cn=certificates.ldif` | `cn=certificates,cn=ipa,cn=etc,...` (IPA CA certificate store) |
| `cn=CAcert.ldif` | `cn=CAcert,cn=ipa,cn=etc,...` (legacy CA certificate entry). There is no `cn=ca,cn=ipa,cn=etc` entry in 4.13.4 |
| `cn=custodia.ldif` | `cn=custodia,cn=ipa,cn=etc,...`: Custodia `sig`/`enc` public keys of the host and of `dogtag/<fqdn>`, which LWCA key replication uses |
| `cn=masters-ca-kra.ldif` | `cn=masters,...`, filter `(|(cn=CA)(cn=KRA)(cn=ACME)(objectClass=nsContainer))`. This matches every service entry of the server |
| `cn=ipaConfig.ldif` | `cn=ipaConfig,cn=etc,...` |
| `ipa-principals-with-certs.ldif` | alice, bob, web*, HTTP/web*, `dogtag/*`, `ipa-ca/*` (`userCertificate` values) |
| `dns-ipa-ca.ldif` | DNS records `ipa-ca`, `_acme-challenge*`, `web*` |
| `cn=config-ipaca-backend.ldif`, `cn=config-ipaca-indexes.ldif` | 389-ds backend, mapping tree, replica and index configuration for `o=ipaca` (no `'+'`) |

### `requests/` (`extract_records.py`, run by `capture_files.sh`)

One LDIF file per representative request record, copied verbatim from
`ldif/o=ipaca.ldif` with operational attributes. The first line is a
`#` comment naming the record.

- `enrollment-<cert name>.ldif`: the enrollment request of each
  certificate in `certs/certs.tsv`, found through the certificate
  record's `metaInfo: requestId:`.
- `revocation-<cert name>.ldif`: matched through the serial in
  `extdata-cert--005finfo;0`.
- `unrevocation-<cert name>.ldif`: matched through
  `extdata-old--005fserials;0`. `unrevocation-svc-web1` is the failed
  unrevoke of a valid cert (`rest/certs/32`).
- `enrollment-{acme,lwca-caCACert,agent-approved-caServerCert,
  agent-approved-caSubsystemCert,rejected-caIPAserviceCert,
  rejected-acmeIPAServerCert,install-<profile>}.ldif`: the first request
  of each authentication path or kind.

### `schema/` (`capture_files.sh`)

- `cn=schema-live.ldif`: `ldapsearch -s base -b cn=schema attributeTypes
  objectClasses` (the live schema).
- `99user.ldif`: copy of `/etc/dirsrv/slapd-IPA-TEST/schema/99user.ldif`.
- `pki-<path>.ldif`: byte copies of `/usr/share/pki/<path>`. Sources:
  `server/database/ds/*.ldif`, `server/conf/schema-*.ldif`,
  `ca/database/ds/*.ldif`, `ca/auth/ds/schema.ldif`,
  `kra/database/ds/*.ldif`, `acme/database/ds/*.ldif`,
  `acme/realm/ds/create.ldif`. In the file name, `/` becomes `_`. Dogtag
  schema must be shipped byte-identical (ADR §4.5).

### `config/` (`capture_files.sh`, secrets redacted)

- `ca-CS.cfg`, `kra-CS.cfg`.
- `acme-{configsources,database,engine,issuer,realm}.conf`. `password=`
  is redacted.
- `server.xml`. The AJP `secret` and the keystore password are redacted.
- `ipa-pki-proxy.conf` (AJP `secret=` redacted), `ipa-rewrite.conf`,
  `default.conf`, `pki.conf`, `tomcat.conf`, `registry.cfg`.
- `certmonger-getcert-list.txt`, `ipa-crlgen-manage-status.txt`,
  `ipa-acme-manage-status.txt`.

Redaction rule: a key whose last dot component is `password`,
`bindPassword`, `pin` or `secret` gets the value `REDACTED`, as do the XML
attributes `secret|password|...="..."`. CS.cfg holds no plaintext secrets
(they live in `password.conf`, which was not copied).

### `certs/` (`enrich.sh`, `tzprobe.sh`, `capture_files.sh`)

- `<name>.csr`, `<name>.pem`: the openssl CSR and the issued certificate
  of every row in `certs.tsv`. `<name>.request.txt` is the `ipa
  cert-request` output. The CSR command was `openssl req -new -newkey
  rsa:2048 -nodes -subj "/O=IPA.TEST/CN=<cn>" -addext
  "subjectAltName=..."`. `user-bob` used `-config krb5pn.cnf`.
- `ipa-ca.pem`, `ipa-chain.pem`, `sub{1,2,3}-ca.pem`,
  `sub{1,3}-chain.pem`: `ipa ca-show <ca> [--chain] --certificate-out`.
  sub2 was captured before deletion. `<ca>.ca-show.txt` and
  `sub2.ca-show.txt` hold `ipa ca-show --all --raw`.
- `nssdb-<nickname>.pem`: `certutil -L -a` of every certificate in
  `/etc/pki/pki-tomcat/alias`: system certs, KRA transport/storage/audit,
  and all LWCA signing certs, including the orphan of deleted sub2 (§6.8).
  The list is in `pki-tomcat-nssdb-list.txt`.
- `ra-agent.pem`, `etc-ipa-ca.crt`.
- `IPAuserCert.imported.cfg` (what was imported) and `IPAuserCert.cfg`
  (what `certprofile-show --out` returns, i.e. with `enable=` and
  `enableBy=`).

### `crl/`

- `MasterCRL-<yyyyMMdd-HHmmss>.der`: copies of
  `/var/lib/ipa/pki-ca/publish/`. `<same>.txt` is `openssl crl -text`.
- `publish-ls.txt` lists the directory. `MasterCRL.bin` is a symlink to
  the newest file and was not copied.
- `MasterCRL-20261023-032052.der` is the CRL generated while the JVM ran
  in Europe/Zurich. Its file name is local time; it was written at
  01:20:52 UTC.

### `rest/` (`rest_capture.py`)

- `INDEX.tsv`: file, method, path, status for all 237 exchanges.
- Groups: `info`, `account`, `certs`, `certrequests`, `revocation`,
  `profiles`, `authorities`, `securitydomain`, `kra`, `legacy`,
  `acme-admin`.
- Binary bodies are also stored next to the JSON: `.der`, `.p7b`, `.bin`.
  `body_file` names the file.
- `kra/secrets-TEST-ONLY.json` holds the session keys and IVs the
  capture used, so the archival and retrieval payloads can be decrypted.

### `ipa-wire/` (`ipa_wire.py`)

- `NN-<operation>.json`:
  `{"operation","call","result"|"error","exchanges":[...],
  "secrets_TEST_ONLY"?}`.
  - `result` is the IPA command result, JSON-ified: bytes become
    `{"__base64__":..}`, DN and datetime become strings.
  - `error` is `{class, errno, message}` of the IPA exception.
- `INDEX.tsv`: operation, outcome and the full wire sequence of each
  operation (the request fan-out per IPA command).
- Covered:
  - cert_show (valid, revoked, on hold, sub-CA, wrong CA, unknown)
  - 12 cert_find variants
  - cert_request: ipa, sub-CA with chain, disabled CA, EC key
  - cert_status
  - cert_revoke and cert_remove_hold, including errors
  - ca_find, ca_show, ca_add, ca_disable, ca_enable, ca_del
  - backend `ra_lightweight_ca` read/disable/delete errors
  - certprofile import/show/mod/del, XML rejection
  - backend `ra_certprofile` list and errors
  - vaultconfig_show; `vault_archive_internal` and `vault_retrieve_internal`
    with AES + PKCS#1 v1.5, AES + OAEP and 3DES session keys; vault_del
  - `ra_securitydomain.delete_domain`

### `acme/` (`acme_client.py`)

- `acme-exchanges.json` lists the exchanges. Each POST also carries
  `request.jws` (decoded protected header and payload, `post_as_get`).
- `acme-flows.json` holds the account JWK and kid, plus per-flow order
  URL, CSR (base64url DER), certificate URL and chain.
- `dns01-chain.pem` and `http01-chain.pem` are the certificate chains
  delivered by Dogtag ACME. The http-01 certificate was then revoked
  through `revoke-cert`.
- `run1/` is the first run. It shows the intermittent ES256 failure
  (§6.11). The script cannot reproduce it on demand.

### `ocsp/` (`ocsp_capture.sh`)

- `<case>.req.der`, `<case>.resp.der`, `<case>.txt`. The `.txt` file is
  `openssl ocsp -resp_text` output plus the exit code.
- Cases:
  - `good-svc-web1`, also `-no-nonce` and `-sha256-certid`
  - `revoked-{keycompromise,superseded,unspecified,on-hold,privwithdrawn}`
  - `good-hold-removed`
  - `unknown-serial`
  - `multi-good-revoked` (two CertIDs in one request)
  - `subca-good`, `subca-revoked-cessation` (issuer sub1)
  - `lwca-signing-cert-{sub1,sub3-revoked,sub2-deleted}` (issuer host CA)
  - `unknown-issuer`
  - `acme-dns01`
- Raw HTTP variants (`.headers`, `.request`, response DER and text):
  - `get-good-svc-web1`: GET with raw base64 in the path.
  - `get-urlencoded-good-svc-web1`: GET with URL-encoded base64, which
    returns httpd 404.
  - `post-http-*` and `post-https-*`: POST over HTTP and HTTPS.
  - `post-malformed`: garbage body.

### `custodia/` (phase `custodia`)

- `ca_wrapped-sub1-aes128cbc.json` and `ca_wrapped-sub1-des3cbc.json`:
  output of
  `/usr/libexec/ipa/custodia/ipa-custodia-pki-tomcat-wrapped --nickname
  'caSigningCert cert-pki-ca <sub1-aid>' --algorithm <OID> --export ...`.
  The OIDs are 2.16.840.1.101.3.4.1.2 and 1.2.840.113549.3.7. The output
  is `{"certificate": PEM, "wrapped_key": b64 PKIArchiveOptions}`.
- `sub1-wrapped-key-aes128cbc.der`: raw `pki -d
  /etc/pki/pki-tomcat/alias -C .../pwdfile.txt ca-authority-key-export
  --wrap-nickname 'caSigningCert cert-pki-ca' --target-nickname ...
  --algorithm 2.16.840.1.101.3.4.1.2 -o ...`.
- `ca_wrapped-sub1-ipa-pki-retrieve-key.json` (with `.err`): the
  end-to-end Custodia fetch.
  Command: `runuser -u pkiuser -- /usr/libexec/ipa/ipa-pki-retrieve-key
  '<nick>' dogtag1.ipa.test`. This is the JSON Dogtag's
  ExternalProcessKeyRetriever consumes.
- `sub1.aid`, `nssdb-certs.txt`.

### `vault/` (`enrich.sh`)

- `<vault>.{add,archive*,retrieve}.vv`: `ipa -vv vault-*` traces. They
  contain the client↔IPA JSON-RPC payloads: `vault_archive_internal`
  with `session_key`, `vault_data`, `nonce`, `wrapping_algo`, and the
  `vault_retrieve_internal` responses. `.out` holds stdout.
- `<vault>.show.txt` (`vault-show --all --raw`), `vaultconfig.show.txt`,
  `transport.pem`.
- Plaintexts `*.txt` and `*.retrieved`; `vasym-public.pem`.

### `tzprobe/` (`tzprobe.sh`)

- `issued-at-*`, `revoked-at-*`, `crl-at-*`: UTC wall-clock time of each
  step.
- `publish-*.txt`: listings of the CRL directory.
- `updateCRL-*.xml`: the updateCRL responses.
- `tzprobe-records.ldif`: certificate, request and KRA records of the
  probe objects.
- `cn=MasterCRL-after-zurich-crl.ldif`: the CRL record left by the Zurich
  JVM. `fix-MasterCRL-utc.ldif` is the repair that was applied.
- `jvm-env-restored.txt` and `jvm-env-NOTE.txt`. `/proc/<pid>/environ`
  is not readable in the rootless container; the CRL file names prove the
  JVM time zone.
- `tzProbe7d.cfg`, `caIPAserviceCert.cfg`.

### `misc/`

`rpm-versions.txt`; `time-and-java.txt` (date, `/etc/localtime`,
timedatectl, `java -version`).

### `private-TEST-ONLY/`

`ca-signing.p12`, `kra-storage.p12`, `kra-transport.p12` (password
`Secret123`), and `README.md`.

## 5. JSON exchange format

```json
{"request":  {"method", "scheme", "host", "port", "path" (with query),
              "headers": [[name, value], ...],
              "body_encoding": "empty|json|text|base64", "body"},
 "response": {"status", "reason", "headers": [[name, value], ...] (raw,
              order and duplicates kept), "body_encoding", "body",
              "body_file"?},
 "note"?}
```

- `json` bodies are stored parsed. Dogtag pretty-prints (`"key" :
  value`); that whitespace is not part of the contract and was not kept.
- `text` is valid UTF-8 without control characters. The v1 `PrettyPrint`
  field contains U+202F from the JDK CLDR date format.
- `base64` is everything else (DER).
- Request headers are those requests/the pki library sent.
- The HTTP reason phrase through the AJP proxy is the number itself
  (`HTTP/1.1 200 200`).

## 6. Observations

### 6.1 Time and date encodings (the DateMapper TZ quirk is CONFIRMED)

The container and JVM normally run in UTC. Under UTC, every Dogtag LDAP
date looks like real UTC, so the quirk is invisible in the main LDIF.
`tzprobe/` was captured with the JVM in **Europe/Zurich** (CEST, +02:00),
and `tzprobe/tzprobe-records.ldif` shows:

| Object | Certificate / real time (UTC) | LDAP value written by Dogtag | 389-ds `createTimestamp` |
|---|---|---|---|
| `tzprobe-zurich` notBefore | `2026-10-23 01:20:42` | `notBefore: 20261023032042Z` | `20261023012042Z` |
| `tzprobe-zurich` notAfter | `2028-10-23 01:20:42` | `notAfter: 20281023032042Z` | |
| `tzprobe-zurich` revocation | 01:20:45 | `revokedOn: 20261023032045Z`, `revInfo: 20261023032045Z;CRLReasonExtension=1` | |
| `tzprobe7d-zurich` notAfter | **`2026-10-30 02:20:43`** (7 d **+ 1 h**) | `notAfter: 20261030032043Z` (CET, +01:00) | |
| `tzprobe7d-utc` notAfter | `2026-10-30 01:20:12` (exactly 7 d) | `20261030012012Z` | |
| `vtz-zurich` KRA record | 01:20:49 | `dateOfCreate: 20261023032049Z` | `20261023012049Z` |
| CRL issued at 01:20:52 UTC | `thisUpdate` in the DER = 01:20:52 UTC | `thisUpdate: 20261023032052Z`, `nextUpdate: 20261023050000Z` (05:00 local = 03:00 UTC) | |
| CRL file | | `MasterCRL-20261023-032052.der` (local time) | |

Consequences:

- `DateMapper` (`SimpleDateFormat("yyyyMMddHHmmss'Z'")`, JVM default TZ)
  writes **local wall-clock time with a literal `Z`**: `notBefore`,
  `notAfter`, `dateOfCreate`, `dateOfModify`, `revokedOn`, the `revInfo`
  date, the CRL `thisUpdate`/`nextUpdate`, KRA `dateOfCreate`/
  `dateOfModify`. 389-ds operational timestamps stay real UTC.
- Validity arithmetic is **local calendar arithmetic**. A 7-day
  certificate issued in CEST that ends in CET lasts 7 d + 1 h in real
  time. In UTC it lasts exactly 7 d. 731-day IPA certificates issued on
  2026-10-23 did not cross a DST change.
- **A time-zone change breaks CRL generation.** After the JVM went back
  to UTC, `updateCRL` failed with `<errorDetails>Unable to update CRL:
  Future thisUpdate already set</errorDetails><requestStatus>6`
  (`tzprobe/updateCRL-restored-utc.xml`). The stored local `thisUpdate`
  (03:20:52 "Z") was 2 h in the future. CRL updates stay blocked until
  the clock passes it. The same happens in a mixed topology whose CA
  servers have different time zones. ng must write and read these values
  with the **same TZ convention as its Dogtag peers**.
- Repair: `fix-MasterCRL-utc.ldif` (converted Zurich→UTC), then a
  pki-tomcatd restart. The next CRL was crlNumber 8,
  `MasterCRL-20261023-012649.der`.
- The CRL entry for `tzprobe-zurich` in that UTC-generated CRL carries
  the **correct** revocation date 01:20:45 UTC, although LDAP `revInfo`
  says 03:20:45Z. The date came from the recovered CRL cache (the
  previous CRL DER), not from `revInfo`. A native CA that rebuilds CRLs
  from `revInfo` must apply the TZ convention to get the same result.
- Other date encodings seen:
  - ACME LDAP: real UTC with explicit offset, `acmeCreated:
    20261023010519+0000`.
  - JSON `CertData.NotBefore`/`NotAfter`: `"2026-10-23 01:01:00 +0000"`.
  - KRA `/config/cert/transport` `CertData.NotBefore`: Java
    `Date.toString()`, `"Fri Oct 23 00:48:53 UTC 2026"`. This is a
    different format from the CA's.
  - `RevokedOn`, `NotValidBefore`, `IssuedOn`: epoch milliseconds
    truncated to seconds (`...000`).
  - `creationTime`/`modificationTime` in a POST enrollment response:
    full ms (`1792718202911`). After GET (from LDAP): seconds
    (`1792718202000`).
  - ACME JSON `expires`: `"2026-10-23T01:35:35Z"`.
- The CRL schedule is `dailyUpdates=1:00`, `autoUpdateInterval=240`. A
  CRL appeared at 01:00:00 (`MasterCRL-20261023-010000.der`) and
  `nextUpdate` is 05:00 (JVM local time).

### 6.2 Serial numbers and IDs

- LDAP numbers use a **2-digit length prefix**:
  - `serialno: 39178176232527011324646062943920681584691` (39 digits).
  - `requestId: 39...`.
  - `crlNumber: 018` (= 8).
  - `deltaNumber: 010` (= 0).
  - `crlSize: 0219` (= 19).
  - `deltaSize: 02-1` (= -1: the sign counts as a digit).
  - Repository `serialno: 011` / `010`.
  - `duration: 1163158400000` (= 63158400000 ms = 731 d).
  - `firstUnsaved: -1` is not prefixed.
- RDNs and `metaInfo: requestId:<decimal>`, `authoritySerial`, `cn`:
  plain decimal.
- RSNv3 everywhere (`dbs.cert.id.generator=random`, `length=128`):
  certificate, request and KRA key IDs are random 128-bit values. They
  are not always 39 digits (e.g. `38`, `37` prefixes).
- CA JSON (`CertId`, `RequestId`): `"0x"` + lowercase hex **without**
  leading zeros, e.g. `"0xc45b24d44eb9016e869bf4bbdacafd7"` (31 digits).
  The URL path accepts decimal or `0x` hex. IPA sends decimal for certs
  and **hex** for `GET /ca/v2/certrequests/0x...` (pki 11.9).
- KRA JSON `keyId` keeps the **sign byte** of `BigInteger.toByteArray()`:
  `"0x009eceb574abc833be24ebd321e0c8e3d2"` when the high bit is set,
  otherwise `"0x7618c1..."`.
  - `keyURL` in lists ends with the same hex form
    (`.../kra/v2/agent/keys/0x009e...`; `/kra/v1/...` for the rest API).
    IPA takes the key ID from the `keyURL`.
  - The archival response `requestInfo.keyURL` uses **decimal**
    (`.../kra/v2/agent/keys/260858554844588052513655549268873232011`).
- KRA request IDs are ephemeral and time-based (`requestID:
  "0x3fb0ad5909bf3d"` = 17927182102413117 = creationTime ms × 10⁴ + n).
  `GET /kra/v2/agent/keyrequests/<id>` → 404 RequestNotFoundException.
- `AuthorityData.serial` is a JSON **number** of up to 128 bits. The
  authority list comes in LDAP order (here: host CA first).
- `cert_request` returns `request_id` as the `"0x..."` hex string.

### 6.3 objectClass sets per record type (`o=ipaca.ldif`)

| Container | objectClass set | Count |
|---|---|---|
| `ou=certificateRepository,ou=ca` | `top certificateRecord` | 57 |
| `ou=ca,ou=requests` | `top request extensibleObject` | 98 |
| `ou=keyRepository,ou=kra,o=kra` | `top keyRecord` | 26 |
| `ou=authorities,ou=ca` | `authority top` | 3 (+4 tombstones) |
| `ou=certificateProfiles,ou=ca` | `top certProfile` | 103 |
| `cn=MasterCRL,ou=crlIssuingPoints,ou=ca` | `top crlIssuingPointRecord` | 1 |
| `ou=People,o=ipaca` / `o=kra` | `top person organizationalPerson inetOrgPerson cmsuser` | 5 / 2 |
| `ou=groups` | `top groupOfUniqueNames` | 16 (+8 KRA) |
| repositories (`ou=certificateRepository`, `ou=ca,ou=requests`, `ou=keyRepository`, `ou=crlIssuingPoints`) | `top repository` | |
| ACME accounts / orders / authorizations | `acmeAccount` / `acmeOrder` / `acmeAuthorization`, **no `top`** | 4 / 8 / 8 |
| ACME challenges | `acmeChallenge acmeChallengeDns01` or `acmeChallenge acmeChallengeHttp01` | 9 |
| `ou=config,ou=acme` | `top organizationalUnit extensibleObject` with `acmeEnabled` | 1 |

`ou=ranges` and `ou=replica,ou=ranges` exist but are empty: RSN, and
`dbs.enableSerialManagement=false`.

### 6.4 Certificate records

- Attributes: `serialno`, `metaInfo` (`requestId:<dec>`,
  `profileId:<id>`; no `challengePhrase`), `notBefore`, `notAfter`,
  `duration`, `subjectName`, `issuerName`, `publicKeyData`,
  `extension` (one OID per value), `version: 2`, `algorithmId`,
  `signingAlgorithmId`, `dateOfCreate`, `dateOfModify`, `certStatus`,
  `autoRenew: ENABLED`, `issuedBy`, `userCertificate;binary`. Seen
  `issuedBy` values: `ipara` 43, `system` 6, `admin` 4,
  `acme-dogtag1.ipa.test` 4.
- Revoked: `revInfo: <date>;CRLReasonExtension=<n>` (also for 0),
  `revokedBy: ipara`, `revokedOn`, `certStatus: REVOKED` (also on hold).
- After hold removal the record has `certStatus: VALID` and the
  `revInfo`/`revokedOn`/`revokedBy` attributes are **deleted**
  (`rev-holdremoved`).
- `subjectName`/`issuerName` use RFC 2253 order (`CN=web1.ipa.test,
  O=IPA.TEST`). Issued DER subjects and issuers are **UTF8String** for
  CN and O.
- The `RevocationReason` JSON field is present whenever revInfo has a
  reason, including 0 (`Bogus` label → 0).

### 6.5 Request records

- RSN IDs; `requestType` is `enrollment`, `revocation` or
  `unrevocation`; `requestState` is `complete` or `rejected`.
- `extdata-*` keys use the `--005f` (`_`) and `--002e` (`.`) escapes.
- Auth-token fields appear in three spellings, depending on the
  authentication path:
  - `extdata-auth--005ftoken--002e<k>` for requests authenticated at
    submission (raCertAuth, SessionAuthentication).
  - Pending requests approved by an agent (`certUserDBAuthMgr`; here
    caServerCert from `rest/certrequests/22` and the install-time
    caSubsystemCert) carry **both** `extdata-auth--005ftoken;<k>` and
    `extdata-auth--005ftoken-<k>`.
- Rejected requests have `extdata-errorcode: 3` and `extdata-error: Key
  Type RSA Not Matched`.
- Revocation requests carry `extdata-cert--005finfo;0` (DER
  RevokedCertificate), `extdata-old--005fcerts;0`,
  `extdata-revocationreason`, `extdata-requestortype: Agent`,
  `extdata-updatedby: ipara`.
- Unrevocation requests carry `extdata-old--005fserials;0` (decimal).

### 6.6 CRL record and CRL content

- `cn=MasterCRL` attributes: `crlNumber`, `deltaNumber`, `crlSize`,
  `deltaSize`, `firstUnsaved`, `thisUpdate`, `nextUpdate`,
  `certificateRevocationList` (DER), `revokedCerts`, `unrevokedCerts`,
  `expiredCerts`. The last three are **Java-serialized
  `java.util.Hashtable`** values, empty after a CRL is issued.
- `MasterCRL` holds only certificates issued by the host CA (19 entries
  in `MasterCRL-20261023-012649.der`). Certificates issued by `sub1`
  (`sub1-rev-cessation`) are **not** listed, and LWCAs have **no** CRL.
  The revoked LWCA signing certs (sub2 after `ca-del`, sub3 via REST)
  are listed.
- Reason 0 entries have **no** reasonCode extension. Others have
  reasonCode, including `certificateHold`.
- An `invalidityDate` entry extension appears only for the v1 revoke that
  sent `InvalidityDate` (serial `0x847d7750...`, 2026-10-23 00:00:00 UTC,
  which is the epoch-ms value sent).
- CRL extensions: AKI and CRL Number only (no IDP, no delta).
- `nextUpdate` follows the 4-hourly schedule from 01:00.
- CS.cfg `ca.crl.MasterCRL.*`: see `config/ca-CS.cfg`
  (`enableCRLCache=true`, `enableCacheRecovery=true`,
  `includeExpiredCerts=false`, `extendedNextUpdate=true`).

### 6.7 KRA records and formats (VERIFIED with `private-TEST-ONLY/`)

- `keyRecord` attributes: `serialno`, `clientId` (`ipa:/users/admin/vstd`,
  `ipa:/shared/vshared`, `ipa:/services/HTTP/web1.ipa.test@IPA.TEST/vsvc`,
  `ipa:/users/alice/valice`), `status` (`active`/`inactive`), `dataType:
  passPhrase`, `ownerName: ipakra`, `archivedBy: ipakra`, `keyState:
  VALID`, `dateOfCreate`, `dateOfModify`, `privateKeyData`, `metaInfo`.
  There is no `realm`, `algorithm`, `keySize` or `publicKeyData`.
- `metaInfo`: `sessionKeyWrapAlgorithm:RSA`, `payloadEncrypted:true`,
  `sessionKeyKeyGenAlgorithm:AES`, `sessionKeyType:AES`,
  `sessionKeyLength:128`, `payloadEncryptionOID:2.16.840.1.101.3.4.1.2`,
  `payloadEncryptionIV:<b64>`, `payloadWrapAlgorithm:AES KeyWrap/Padding`.
- Storage recipe, verified:
  `privateKeyData = SEQUENCE { OCTET STRING RSA-PKCS#1v1.5(storage pub,
  16-byte AES key), OCTET STRING AES-128-CBC/PKCS#7(key, IV =
  payloadEncryptionIV, plaintext) }`. The plaintext is IPA's JSON, e.g.
  `{"data": "Z29sZGVu..."}`.
- Recovery responses (`wrappedPrivateData`, `nonceData`,
  `encryptAlgorithmOID: "AES/CBC/PKCS5Padding/128"`, `type: passPhrase`)
  decrypt with the recorded session keys (`rest/kra/secrets-TEST-ONLY.json`,
  `ipa-wire/*secrets_TEST_ONLY`).
- The 3DES path (`wrapping_algo` omitted, 24-byte key,
  `{1 2 840 113549 3 7}`) still works on 11.9 (`ipa-wire/70`, `/71`).
- **OAEP-wrapped session keys are not accepted**
  (`keyWrap.useOAEP` is unset). Archival fails with `EncodingError:
  Unable to archive key: Unable to decrypt passphrase: Cipher context
  finalization failed: (-8190) security library: received bad data.`
  (`ipa-wire/68`).
- Because IPA deactivates the active record **before** archiving, a
  failed archival leaves the vault with no active data
  (`ipa-wire/69`: `No archived data.`).
- A random, garbage `transWrappedSessionKey` on retrieve is **not**
  rejected: 200 with data under an unknown key (`rest/kra/20`). NSS
  PKCS#1 implicit rejection.
- `POST /agent/keys/{id}?status=bogus` → 204 and stores `status: bogus`
  (`rest/kra/24`; record in the LDIF). Setting inactive twice → 204.
- A duplicate active `clientKeyID` → 400 `BadRequestException: Can not
  archive already active existing key!`.

### 6.8 Lightweight CAs and Custodia key export (VERIFIED)

- `wrapped_key` is a DER `PKIArchiveOptions` →
  `encryptedPrivKey [0] EncryptedKey` → `EncryptedValue` holding only
  `symmAlg` (AES-128-CBC with a 16-byte IV, or DES-EDE3-CBC with an
  8-byte IV), `encSymmKey` (RSA PKCS#1 v1.5 with the host CA signing
  cert) and `encValue` (CBC + PKCS#7 padding of a PKCS#8
  `PrivateKeyInfo`). With `private-TEST-ONLY/ca-signing.p12` both
  variants unwrap to the sub1 key that matches the certificate.
- Authority records:
  - `authorityKeyHost: dogtag1.ipa.test:443` (host:port).
  - The host authority has **no** `authoritySerial`, `authorityKeyHost`
    or parent attributes.
  - `description` defaults to the DN when created through IPA.
  - `ready: false` right after a REST create (key retrieval is
    asynchronous).
- The sub-CA validity is clamped to the host CA `notAfter`
  (2046-10-23 00:35:41, 7304 d 23:35 instead of 20 y). LWCA certs have
  AIA and **no** CRL DP.
- **Race on fast delete:** sub2 was deleted about 5 s after creation.
  The KeyRetriever (which also runs on the creating host) re-imported
  the key after `CertificateAuthority: Removing cert`, so
  `caSigningCert cert-pki-ca e31c12f7-...` is still in the NSS DB
  (`certs/nssdb-*e31c12f7*.pem`, `custodia/nssdb-certs.txt`). The NSS
  entries of sub4 and `Sub Rest` (deleted later) are gone.
- `ca-del` revokes the LWCA signing cert with reason 0 (revocation
  request with `extdata-revocationreason: 0`).
- IPA's `ca_del` refuses an enabled CA (`ProtectedEntryError ... Must be
  disabled first`, `ipa-wire/44`). It does not auto-disable.
- `ca_disable` on an already disabled CA succeeds (`ipa-wire/42`;
  Dogtag `/disable` twice → 200). `ca_add` with an existing subject →
  `DuplicateEntry` before any wire call.

### 6.9 OCSP responder

- The host CA is answered by the delegated `CN=OCSP Subsystem,O=IPA.TEST`
  (responderID byKey). The response includes the OCSP cert and the CA
  cert.
- Sub-CA requests are signed directly by the sub-CA key (responderID =
  sub1 key hash). The response includes the sub1 and host CA certs.
- **Revoked responses carry no `revocationReason`** for any reason,
  including certificateHold (`revoked-*.txt`). There is no `nextUpdate`.
  The nonce is echoed when present.
- SHA-256 CertIDs work. Two CertIDs in one request get two
  SingleResponses.
- An unknown serial or an unknown issuer → `unknown`.
- The deleted sub2 signing cert → `revoked`.
- GET with raw base64 in the path → 200. URL-encoded (`%2F`) → **404
  from httpd**.
- POST over HTTP and HTTPS → 200.
- A malformed request → **HTTP 200 with an empty body** (no
  `malformedRequest` OCSPResponse).

### 6.10 REST behaviour and errors (`rest/`, `ipa-wire/`)

General:

- Error body: `{"Attributes":{"Attribute":[]},"ClassName":
  "com.netscape.certsrv...","Code":N,"Message":"..."}` with
  `Content-Type: application/json;charset=ISO-8859-1`.
- 401 for missing or unmapped client certs is a Tomcat **HTML** page
  with `WWW-Authenticate: Basic realm="Certificate Authority"`. It is
  not JSON.
- JSON responses are gzip-encoded by httpd when the client offers gzip.
- `Set-Cookie: JSESSIONID=...; Path=/ca|/kra|/pki; Secure; HttpOnly`.
- logout → 204.
- PEM framing:
  - `CertData.Encoded`: `-----BEGIN CERTIFICATE-----\n` + 76-column
    base64 lines ending in **`\r\n`** + `-----END CERTIFICATE-----\n`.
  - `/authorities/{id}/cert|chain` with `Accept: application/x-pem-file`:
    the same, plus a trailing extra `\n` (`-----BEGIN PKCS7-----` for the
    chain).
- `Accept: application/json` on `/cert` → **406**
  `RequestNotAcceptable: Certificate format not supported`. That class is
  not in the pki client mapping.

| Request | Status | ClassName: Message (abridged) |
|---|---|---|
| `GET /ca/v2/certs/31` | 404 | CertNotFoundException: Certificate ID 0x1f not found |
| `GET /ca/v2/certs/notanumber` | 400 | BadRequestException: Id not valid: notanumber |
| `POST .../agent/certs/{revoked}/revoke` | 400 | BadRequestException: certificate #6f6a... has already been revoked (`#` + hex, IPA replaces `#` with `0x`) |
| revoke of an on-hold cert with another reason | 400 | already revoked (the reason cannot change while on hold) |
| `POST .../agent/certs/{valid}/unrevoke` | **200** | `operationResult: error`, `errorMessage: One or more certificates could not be unrevoked` |
| `GET /ca/v2/certrequests/profiles/noSuchProfile` | 400 | BadRequestException: Unable to get enrollment template for noSuchProfile: Profile not found |
| enroll, disabled CA | 409 | ConflictingOperationException: CA not enabled: <aid> |
| enroll, unknown CA / bad CA ID | 404 / 400 | ResourceNotFoundException: CA not found / BadRequestException: Invalid authority ID |
| enroll, unknown ProfileID | 400 | BadRequestException: Bad request data: Profile noSuchProfile Not Found |
| enroll, garbage CSR | **500** | PKIException: Unable to create enrollment request: Invalid Request |
| enroll, EC key on caIPAserviceCert | 200 | `requestStatus: rejected`, `errorMessage: Key Type RSA Not Matched` |
| enroll without `issuer-id` | 200 | issued by the host CA |
| approve a non-pending request | 400 | BadRequestException: Bad request data: Request Not In Pending State |
| `GET /ca/v2/agent/certrequests/31` | **500** | PKIException: Unable to review cert request: error retrieving the request (not 404) |
| `GET /ca/v2/certrequests/31` / `xyz` | 404 / 400 | RequestNotFoundException: Request ID 0x1f not found / BadRequestException: Id not valid |
| profile raw create, existing / no profileId / no classId / XML | 409 / 400 / 400 / 400 | Profile already exists / Missing profile ID / Missing class ID / **Missing profile ID** (XML) |
| profile raw create with an unknown classId; PUT raw of an unknown profile | **500** | Tomcat HTML |
| enable twice / disable twice | 409 | Profile already enabled / disabled |
| PUT raw while enabled / DELETE while enabled | 409 | Cannot change profile data. Profile must be disabled / Cannot delete profile \`x\`.  Profile must be disabled first. |
| `?action=bogus` | 400 | BadRequestException: Invalid operation |
| `GET /ca/v2/profiles` anonymous | 403 | ForbiddenException: No user principal provided. |
| authority unknown / bad ID | 404 / 400 | ResourceNotFoundException: CA "<aid>" not found / BadRequestException: Bad AuthorityID: not-a-uuid |
| `POST /authorities/host-authority/disable` | 400 | BadRequestException: Bad AuthorityID: host-authority (the alias works for GET only) |
| disable host CA by UUID (IPA backend) | 403 | `Cannot disable the host CA` (`ipa-wire/49`) |
| `DELETE` host CA / enabled LWCA | 403 / 409 | ForbiddenException: Cannot delete the host CA / ConflictingOperationException: Must disable CA before deletion |
| create authority: unknown / bad / disabled parent, duplicate DN | 404 / 400 / 409 / 409 | Parent CA ... does not exist / Bad Authority ID / Authority is disabled / DN '...' is used by an existing authority |
| `DELETE /ca/v2/securityDomain/hosts/kra%20web9.ipa.test%20443` (RA, logged in) | **403** | ForbiddenException: Authorization Error (§6.11) |
| KRA retrieve unknown key / key info unknown / modify unknown | 404 | KeyNotFoundException: key not found to recover / key not found / key not found to modify |
| updateCRL anonymous (8443) | 200 | XML `<unexpectedError>You did not provide a valid certificate for this operation</unexpectedError><requestStatus>7` |
| updateCRL on 443 | 404 | httpd (not proxied) |
| `getCRL ... crlIssuingPoint=NoSuch` | 200 | HTML page |
| `GET http://ipa-ca.ipa.test/acme/directory` | 403 | httpd `SSLRequireSSL` |
| ACME while disabled | 503 | `ACME service is disabled` (text) |

The full list is in `rest/INDEX.tsv`. IPA's mapping of these errors is
in `ipa-wire/INDEX.tsv`.

### 6.11 Corrections to and confirmations of the analysis reports

These items correct `dogtag-api-contract.md` (which was based on the pki
11.10 client) or add new findings.

1. **KRA calls use `/kra/rest/...` (v1), not `/kra/v2/...`.** With
   python3-idm-pki 11.9, every IPA vault operation goes to
   `/kra/rest/account/login`, `/kra/rest/agent/keys?...`,
   `/kra/rest/agent/keys/{id}?status=inactive`,
   `/kra/rest/agent/keyrequests` and `/kra/rest/agent/keys/retrieve`
   (`ipa-wire/63..72`). Only `/pki/v2/info` and `GET
   /kra/v2/config/cert/transport` use v2. A native KRA must serve the
   `/kra/rest` paths. The CA side uses v2 as documented.
2. `total` **is present** in several v2 collections: certrequest
   enrollment results, KRA key lists, profile lists (`"total": 102`).
   It is absent only in `POST /ca/v2/certs/search`.
3. `GET /ca/v2/profiles` without paging returns 20 of 102 entries. This
   confirms the `certprofile-find` truncation.
4. **IPA bug, 4.13.4 + pki 11.9: `ipa cert-status` always fails** with
   an internal error. `check_request_status()` does
   `int(request.request_id)` on the hex `"0x..."` value
   (`ipa-wire/24`, `/25`; also reproduced with the CLI). `cert_request`
   returns `request_id` in hex.
5. **IPA bug, confirmed: `cert-find --ca/--issuer` finds nothing.** It
   sends `issuedBy` (`ipa-wire/12`, `/13`, 0 results). The 4.12-style
   body `{"issuerDN": ..., "issuerInUse": true}` works on 11.9 v2
   (`rest/certs/18`: 4 results). `revocationReason` is sent as an int by
   the library. The server accepts a string list `"1,4,6"`.
6. **Security-domain host removal is always refused for the RA**: 403
   `Authorization Error`. The ACL
   `certServer.securitydomain.domainxml:modify` admits only `Subsystem
   Group` and `Enterprise * Administrators`. `ipara` is only in
   `Security Domain Administrators`. So `server-del` always produces a
   `ServerRemovalWarning` on 4.13.4. A native implementation can return
   204.
7. **LWCA signing certificates can be revoked through
   `POST /ca/v2/agent/certs/{id}/revoke`** (`rest/certs/31` revoked
   sub3's cert). `RevocationProcessor.isSystemCertificate()` protects
   only the self-signed host CA cert.
8. `updateCRL` with `waitForUpdate=true` answers
   `<crlPublished>Success</crlPublished><time>N</time>` and **no
   `crlUpdate`**. With `waitForUpdate=false` it answers
   `<crlUpdate>Scheduled</crlUpdate>`. So `setup_crlgen()` never logs
   success. An unknown `crlIssuingPoint` silently updates MasterCRL.
9. `getStatus` and `getCertChain` (8080 and 443) **always answer JSON**,
   for GET, POST and `?xml=true` (in `rest/legacy/`), and for `Accept:
   application/xml` and a POST `xml=true` form (checked by hand with
   curl). IPA's XML fallback is dead code on 11.9.
10. `CertData.Nonce` is absent (`ca.enableNonces=false`). Revoke without
    `Nonce` works. v1 revoke accepts `Comments` and `InvalidityDate`
    (epoch ms). The latter becomes the CRL entry's `invalidityDate`.
11. `Remove_from_CRL` on a held cert acts as unrevoke: `VALID`,
    attributes deleted. An unknown label `Bogus` is stored as reason 0.
    `Certificate_Hold` → `REVOKED` with `RevocationReason: 6`.
12. Dogtag ACME 11.9 deviations from RFC 8555 (`acme/`):
    - A bad nonce, an unknown order, an unknown authz (an NPE), a
      wildcard identifier and a CSR rejected by the profile all return
      **HTTP 500 Tomcat HTML**, not problem documents. Causes from the
      ACME debug log: `Invalid nonce`, `Order not found`,
      `NullPointerException`, `... disallowed by ACME Policy because it
      contains a wildcard`, `Unable to generate certificate: Key Type RSA
      Not Matched`.
    - **ES256 JWS bug:** Dogtag converts r‖s to DER with `new
      INTEGER(byte[])` (signed). When r or s starts with `0xff` followed
      by a byte ≥ `0x80`, DER minimisation strips a byte, verification
      fails ("Invalid JWS") and the server returns 500. Evidence:
      `acme/run1/acme-exchanges.json`, the "ec-csr: respond to dns-01"
      exchange with s = `fff4...`. This happens to about 1 in 256
      requests. The capture client retries such 500s once and marks them
      `[spurious 500, retried]`.
    - **POST-as-GET on a pending challenge starts the validation**: the
      payload is ignored (`ACMEChallengeServlet`). Validation runs in a
      background thread and the status is `processing` at once.
    - `revoke-cert` of an already revoked cert returns the **PKI error
      format** (400 BadRequestException), not an ACME problem.
    - A successful revoke → 200 with an empty body.
    - Correct problem documents are returned for `orderNotReady` (403),
      `unsupportedIdentifier` (400, ip) and `unauthorized` (401,
      deactivated account).
    - `HEAD new-nonce` → 200, `GET new-nonce` → 204.
    - `GET /acme/logout` → 405.
    - ACME enable/disable with the RA cert → 200 on 8443 and on 443,
      repeatable. While disabled, the directory and new-nonce → 503.
    - ACME certificates: 90 days, subject `CN=<identifier>` (the CSR
      also had that CN), RSA only (EC → rejected).
13. Custom profile `IPAuserCert` (`certs/user-alice.pem`):
    - The generic extension is encoded verbatim (`1E080055007300650072`).
    - `certificatePolicies` contains **only the policy OID**. The
      configured CPS qualifier (`PolicyQualifiers0.CPSURI.enable=true`)
      was **not** encoded.
    - `certProfileConfig` in LDAP keeps `enable=true`/`enableBy=ipara`
      inside the properties text.
14. ID-format confirmations: request IDs `0x` hex in JSON, the path
    accepts either form, and v1 duplicates `requestId`. v1 adds
    `requestURL`/`certURL` with **decimal** IDs, but **without the
    resource segment** (`https://dogtag1.ipa.test/ca/v1/<decimal>`, not
    `.../certrequests/<id>`). The last path segment is still the ID.
15. The `ipa -vv` traces confirm the client contract of §5.4: AES-128-CBC
    session key, PKCS#1 v1.5 wrapped with the transport cert,
    `wrapping_algo: "aes-128-cbc"`, JSON vault data `{"data": ...}`
    (`encrypted_key` for asymmetric).

## 7. Known gaps

- **Not exercised:**
  - certificate renewal (`cn=ca_renewal` is empty, no certmonger
    resubmit)
  - replica or clone protocol
  - ECC or ML-DSA keys (the 4.13.4 profiles are RSA-only; the EC
    rejections are captured)
  - LWCA renewal (critic lab item 2)
  - `ipa-cacert-manage renew` (critic P0-3; skipped because it would
    replace the oracle CA certificate)
  - delta CRLs
  - an HSM
- `cert_find` with local-time date filters cannot show the TZ bug,
  because the container is UTC.
- JSON `CertData.NotBefore` under a non-UTC JVM was not captured; it is
  presumably also JVM-local.
- KRA request records are ephemeral (`ou=requests,o=kra` is empty).
- Not reproducible on demand: the `acme/run1` ES256 failure, and the sub2
  NSS orphan (timing-dependent).
- ACME orders, authorizations and challenges expire after 30 minutes
  and Dogtag then deletes them. The LDIF in `ldif/` was taken about 20
  minutes after the ACME phase, so they are still present. A re-capture
  must run `files` soon after `acme`.
- `ldif/` was dumped before the last `ipa_wire.py ... delete_domain` run.
  That run added and deleted vault `vempty` again: one more tombstone,
  no other change.
- Tests must compare JSON semantically. Original whitespace, `Date`
  headers, `JSESSIONID` values and all random IDs differ between
  captures.
- The oracle keeps running with all the objects above: revoked sub3 cert,
  orphan sub2 key, `vrest` record with `status: bogus`, Zurich-local
  dates on the `tzprobe-zurich*`/`vtz-zurich` records. The CRL record
  was repaired, CRL generation works, and ACME is enabled.
