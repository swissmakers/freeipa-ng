# ADR-0001: freeipa-ng architecture and binding decisions

Status: accepted (2026-10-23)
Scope: every freeipa-ng work stream (CA, framework, installers, web UI,
containers, healthcheck, Windows, docs). Implementers must follow these
decisions; changing one requires a new ADR.

Inputs: the analysis set in `_reference/analysis/` (dogtag-api-contract,
dogtag-lifecycle, dogtag-data-and-semantics, ca-options, container,
cleanup-deprecations, core-architecture, test-infrastructure,
healthcheck-ansible-tuura, webui-parity, windows-integration, critic).
Where a report and the critic disagree, the critic's correction applies.

## 1. Goals and non-goals

Goals:

1. No feature regression versus FreeIPA 4.13.4 (the production baseline).
2. No Java, no Dogtag, no Tomcat, no `python3-pki` at runtime.
3. Wire and data compatibility with FreeIPA 4.13.4 servers running Dogtag
   11.9 so a production topology can be migrated without downtime
   (replica join and role move) and container volumes can be converted in
   place.
4. A modern React web UI with full parity, then default.
5. Production-grade tests, container images for clustered operation,
   current documentation.
6. Windows workstation/server integration without manual registry work.

Non-goals (for now): rewriting the IPA framework, LDAP schema changes that
4.x servers cannot replicate, emulating Dogtag's local file layout
(`CS.cfg`, `pkispawn`, `pki-tomcatd@`, AJP).

## 2. Baseline and versioning

- Base: upstream `master` @ `746e35bf0` (wire-identical to 4.13.4:
  API.txt, schema and `IPA_DATA_VERSION` unchanged).
- freeipa-ng version: **5.0.0** (PEP 440 and RPM comparable, sorts above
  every 4.x so ng replicas can join 4.13.4 masters). Distribution tags go
  into the RPM release field only. Consequence: migration is one way; a
  4.x replica can never be installed from an ng master.
- `IPA_DATA_VERSION` (20100614120000) never changes.
- API version may only grow additively; existing command signatures and
  outputs stay compatible (certmonger, ansible-freeipa, SSSD, 4.x CLI).
- RPM package names stay `ipa-*` / `freeipa-*` so `dnf upgrade` from EL10
  `ipa-server-4.13.4` works.

## 3. Target platform

- Primary: Rocky Linux / RHEL / AlmaLinux **10.x** (CRB + devel repos at
  build time). Secondary CI target: Fedora 43/44.
- Python 3.12+ (test 3.12–3.14). System `python3-cryptography` 43 is the
  floor; newer features (ML-DSA, ML-KEM) are feature-detected, never
  required. No vendored crypto wheels (stay inside the system FIPS
  boundary).
- Samba floor on EL10.2 is 4.23.5 (spec pin adjusted).
- No EPEL dependency at runtime.

## 4. The native CA (D-1, D-3, D-4)

### 4.1 Decision

freeipa-ng ships its **own native CA** as the Python package
`ipaserver/ca/` ("ipa-ca"). It is written fresh for freeipa-ng, reuses
freeipa's own libraries (`ipapython.dn`, `ipapython.ipaldap`,
`ipalib.x509`), and treats Dogtag (`_reference/pki-11.9`, the production
version) and ipacta (`_reference/ipacta`, GPL-3.0-or-later) as references.
Code may be ported from ipacta with attribution where it is correct; its
defects G1–G15 (ca-options §4.2, critic P0-8) must not be imported.

It is wire compatible (Dogtag REST v2/v1 subset, legacy servlets, ACME,
OCSP, CRL, Custodia key formats) and data compatible (exact Dogtag
encodings in `o=ipaca`), but has none of Dogtag's local shape.

### 4.2 Process model

```
 clients / 4.x peers / ACME clients
   | :80  /ca/ocsp, /ca/ee/ca/getCRL, /ipa/crl/MasterCRL.bin
   | :443 /ca/*, /kra/*, /pki/*, /acme/*   (+ /ipa/* framework)
 httpd (mod_ssl: TLS, client-cert verification, SSL_CLIENT_CERT export)
   |-- mod_wsgi daemon "ipa"    user ipaapi  -> IPA framework
   `-- mod_wsgi daemon "ipa-ca" user ipaca   -> ipaserver.ca.web (requests)
 ipa-ca.service (user ipaca)  -> ipaserver.ca.worker (scheduled jobs:
     CRL generation on the CRL master, LWCA renewal, LWCA key sync,
     certificate/ACME pruning, OCSP cache maintenance)
 both open the key token via PKCS#11 and 389-ds via LDAPI autobind
```

- Request serving runs in httpd/mod_wsgi (production-grade server already
  present; no new ports, no AJP, no custom HTTP server). The client
  certificate comes from mod_ssl (`SSL_CLIENT_CERT`), never from headers.
- `ipa-ca.service` is the CA role's service for `ipactl`
  (`cn=CA,cn=<fqdn>,cn=masters` maps to it) and runs background jobs.
- Unix user/group: `ipaca` (sysusers.d). Paths:
  `/etc/ipa/ca/` (config `ipa-ca.conf`), `/var/lib/ipa/ca/` (token
  `alias/`, `password.conf`), `/var/log/ipa-ca/` (signed audit log),
  `/var/lib/ipa/pki-ca/publish/` (CRL files; path kept for URL and
  migration compatibility).
- LDAP: LDAPI SASL/EXTERNAL autobind (doc/designs/ldapi-autobind-services.md
  DN rewriter) maps the local `ipaca` uid/gid to the per-host service
  principal `krbprincipalname=ipa-ca/<fqdn>@REALM,cn=services,cn=accounts,$SUFFIX`.
  ACIs grant the `ipa-ca/<fqdn>` principals of the CA servers (members of
  `cn=ipa-ca servers,cn=sysaccounts,cn=etc,$SUFFIX`, maintained by the
  installer and `server-del`) the rights Dogtag's
  `uid=pkidbuser,ou=people,o=ipaca` has in `o=ipaca` (plus read of
  `cn=masters`, `cn=ca_renewal`, `cn=cas,cn=ca`). No passwords on disk;
  only the local 389-ds is used. The `ipa-ca/<fqdn>` principal is
  protected like `dogtag/<fqdn>` (`check_required_principal`).
- Legacy local callers that used `:8080`/`:8443` are changed in ng to go
  through httpd `:443` (or call the library directly during install);
  nothing listens on 8080/8443/8009.

### 4.3 Keys (D-4)

- All CA, sub-CA, OCSP, audit and KRA keys live in a **PKCS#11 token**:
  NSS softoken DB `sql:/var/lib/ipa/ca/alias` by default, or an HSM module
  when `ipaCaHSMConfiguration` is set. Keys are never exported to disk at
  runtime and never loaded into Python memory as key objects.
- PKCS#11 is accessed through a small ctypes binding in
  `ipaserver/ca/token/` (no extra Python dependency).
- Signing uses the TBS technique: build the structure with
  python-cryptography and an ephemeral key, take the TBS bytes, sign them
  with `C_Sign`, re-assemble DER, then verify with the real public key.
- Dogtag nicknames are kept (`caSigningCert cert-pki-ca`,
  `caSigningCert cert-pki-ca <aid>`, `ocspSigningCert cert-pki-ca`,
  `auditSigningCert cert-pki-ca`, `subsystemCert cert-pki-ca`,
  `transportCert cert-pki-kra`, `storageCert cert-pki-kra`,
  `auditSigningCert cert-pki-kra`) so Custodia key names, certmonger
  tracking, healthcheck and in-place conversion keep working.
- A software token exists only for unit tests.

### 4.4 Serial numbers (D-5)

- ng issues RSNv3 serials only: 128-bit random, top bit set; collisions
  are handled by add-entry retry. No counters, no Dogtag ranges.
- Realms with sequential Dogtag serials are supported in a mixed topology
  (disjoint value spaces) but documented as discouraged; pruning stays
  off until the last Dogtag server is gone. The migration pre-flight
  reports the RSN mode.

### 4.5 Data compatibility rules

- Every attribute ng writes in `o=ipaca` uses Dogtag's exact encoding
  (length-prefixed decimals, `DateMapper` local-time-with-literal-`Z`
  quirk, `revInfo`, `metaInfo`, CRL record fields, objectClass sets).
  One codec module with golden tests built from a real Dogtag 11.9.
- Dogtag schema is shipped byte-identical; never modified (critic P1-7).
- Profile text written to LDAP must be parseable by Dogtag 11.9 while
  any Dogtag peer exists.
- The CRL number is seeded from `cn=MasterCRL` and is monotonic across
  CRL-master moves (G3).

### 4.6 Authorization

- IPA stays the authority (CSR checks, CA ACLs). The CA trusts only
  mapped agents: the presented TLS client certificate must be
  DER-identical to `userCertificate` of `uid=ipara,ou=people,o=ipaca`
  (CA, member of `Certificate Manager Agents`), `uid=ipakra,ou=people,
  o=kra,o=ipaca` (KRA, `Data Recovery Manager Agents`) or an ACME admin,
  and must not be revoked. Subject-DN matching is forbidden (G2/G15).
- Unauthenticated endpoints: OCSP, CRL, cert chain, status, ACME (RFC
  8555 JWS). No unauthenticated enrollment endpoint
  (`/ca/ee/ca/profileSubmit` is not served).

### 4.7 Framework integration (Strategy A first, B inside)

- The framework keeps the backends `ra`, `ra_certprofile`,
  `ra_lightweight_ca`, `kra`, `ra_securitydomain` with unchanged method
  signatures/return dicts. They are reimplemented on a small
  `requests`-based Dogtag REST v2 client (`ipaserver/ca/client.py`)
  that works against **both** Dogtag peers and ng CAs. `vault.py` no
  longer imports `pki`.
- `ra_plugin` accepts `dogtag` (written by 4.x) and `ipaca` as aliases.
- A CI check asserts the server API finalizes with `pki` unimportable.

### 4.8 Mixed topology and migration (D-6)

- ng CA/KRA replicas join a 4.13.4 topology via the normal replica
  install (`--setup-ca/--setup-kra`): keys via Custodia (`ca/*`, `ra`),
  data via `o=ipaca` replication. They register in the security domain
  but implement no Dogtag clone servlets (explicit errors).
- Phase-in uses **hidden** servers (`server-state --state=hidden`) so
  4.x peers never route RA or clone traffic to ng until validated; after
  unhiding, `ipa-ca-install`/`ipa-kra-install` on 4.x servers is frozen
  (documented hard rule).
- LWCA keys flow both ways through Custodia `ca_wrapped` in Dogtag's
  `PKIArchiveOptions` format.
- In-place conversion of an existing Dogtag server (the primary path for
  container volumes) runs from `ipa-server-upgrade`: keep the NSS DB as
  the token, translate CS.cfg state to LDAP/`ipa-ca.conf`, rewrite
  sysrestore, httpd and certmonger configuration, disable
  `pki-tomcatd`. `o=ipaca` is not touched.

### 4.9 Renewal (D-7)

- System certificates stay on certmonger + `cn=ca_renewal`
  (renewal-master model), using the 4.13 JSON-RPC helper path. Helper and
  post-save scripts are rewritten for ng (no Tomcat); old names remain as
  aliases for upgraded tracking requests.
- Host-CA self-renewal must not clamp `notAfter` (critic P0-3).
- LWCA certificates are renewed inside the CA by the worker on the
  renewal master (critic P0-2); `cert.py` is fixed to accept LWCA
  subjects.
- `ipa-cert-fix` is reimplemented on top of the token (offline signing,
  no running CA needed).

### 4.10 CRL generator (D-9)

- The CRL-generation master is recorded in LDAP:
  `ipaConfigString: crlGenerationMaster` on `cn=CA,cn=<fqdn>,cn=masters`.
  `ipa-crlgen-manage`, `server_del` and `server_state` handle it; a
  missing or duplicate generator is a healthcheck error.
- In a mixed topology the Dogtag CRL master keeps generating until the
  role is moved explicitly.

## 5. Web UI

- `install/freeipa-webui` (vendored, no submodule) is the new UI, served
  at `/ipa/modern-ui` until parity, then at `/ipa/ui` with the legacy UI
  at `/ipa/legacy-ui` for one release, then removed.
- Parity list: `_reference/analysis/webui-parity.md` §C. Production
  blockers (self-service mode, AD-user login, session expiry, i18n) come
  first.
- The JSON-RPC API is the only backend; no UI-only server endpoints
  unless added to the API.

## 6. Containers

- Image built from freeipa-ng RPMs (multi-stage: webui build, RPM build
  on Rocky 10, runtime on `rockylinux:10-ubi-init`). The `/data` volume
  model and entrypoint contract of freeipa-container are kept so existing
  volumes are drop-in; image build fails if any Java/PKI package exists.
- Health checks, timers working inside the container, cluster bootstrap
  examples (podman quadlet, Kubernetes).

## 7. Cleanup policy

- Remove only what `cleanup-deprecations.md` classes (A) "safe now" or
  (B) "safe after Dogtag removal", one topic per commit, each with tests.
- Keep: old API version handling, `/ipa/xml`, certmonger compat, the
  functions/signatures ansible-freeipa imports (contract tests added),
  the legacy UI until §5 parity.

## 8. Windows integration

- Phase 0 (server: Windows host type, policy/local-group objects, KDC
  HBAC for Windows hosts) and Phase 1 (enrollment agent driving the
  supported `ksetup` MIT-realm join, machine password rotation, local
  account/group mapping) per `windows-integration.md`. Samba-AD
  emulation is out of scope until a spike proves it.

## 9. Testing and safety

- The development host is enrolled in the production realm: no tests,
  `ipa`, `kinit`, LDAP writes or service changes on the host. All server
  tests run in podman on the isolated `ipang-test` network (realm
  `IPA.TEST`).
- Reference oracle: `dogtag1.ipa.test` (upstream image, FreeIPA 4.13.4 +
  Dogtag 11.9) provides golden LDAP/REST data and the mixed-topology peer.
- Every module ships unit tests; integration suites run in containers
  (see `test-infrastructure.md` §9 for the layer model and exit
  criteria).

## 10. Repository layout

```
freeipa-ng/
  ipalib ipaclient ipaserver ipapython ipaplatform ipatests  (framework)
  ipaserver/ca/            native CA (new)
  install/freeipa-webui/   modern web UI (vendored)
  container/               container images (from freeipa-container)
  healthcheck/             freeipa-healthcheck (vendored)
  windows/                 Windows agent and tooling (new)
  doc/ng/                  freeipa-ng documentation and ADRs
```
