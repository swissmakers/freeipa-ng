# Migrating a FreeIPA 4.13 topology with Dogtag to freeipa-ng

Operator guide for freeipa-ng 5.0. See [release status](STATUS.md) for
the tested scope and remaining deployment checks.

freeipa-ng replaces the Dogtag (Java/Tomcat) certificate system with a
native CA (`ipa-ca.service`, served by httpd). The replicated CA database
`o=ipaca`, the certificates, the CA keys, the RA agent, the CRL, OCSP,
ACME and the KRA vaults are kept: they are wire and data compatible with
Dogtag 11.9. This guide describes the three ways to move an existing
FreeIPA 4.13.4 deployment to freeipa-ng.

| Path | What happens | Use it for |
|---|---|---|
| **A** replica join and role move | add freeipa-ng servers to the 4.13 topology, move the CA roles, remove the 4.x servers | production clusters (no downtime) |
| **B** in-place conversion | `ipa-server-upgrade` converts the Dogtag CA of an upgraded server (RPM upgrade or container image swap on the same `/data` volume) | single servers, labs, disaster recovery, container volumes |
| **C** `ipa-migrate` | copy the IPA data into a new freeipa-ng realm | rebuilds; least compatible |

Both A and B can be combined: convert some servers in place and add
others as freeipa-ng replicas.

## Compatibility and privacy defaults

The compatibility baseline is FreeIPA 4.13.4 with Dogtag 11.9. Existing
enrolled clients can keep their identities, credentials and enrollment.
Validate other source versions and custom profiles in an isolated rehearsal.
Use the exact image or RPM set intended for deployment.

Migration does not change who can read the directory: converted servers
and replicas keep the realm's upstream access rules. New realms start with
the directory privacy mode, which restricts ordinary users to their own
profile entry and anonymous LDAP access to RootDSE-only. To switch a migrated
realm, run `ipa-directory-privacy-manage enable` on every server; hosts,
system accounts and services keep reading, applications that search
anonymously or as an ordinary user need a system account or the `LDAP
Reader` role first. See
[privacy defaults](privacy-defaults.md).

The modern UI moves to `/ipa/ui`; the legacy UI is available at
`/ipa/legacy-ui`. Move any locally installed legacy UI plugins to the legacy
plugin directory. Those extensions are not automatically React extensions.


### CA renewal after migration

Use `ipa-cacert-manage renew` on the CA renewal master. For an externally
signed CA, complete the external signing steps before distributing the
new chain. Run `ipa-certupdate` on the IPA servers and enrolled clients,
then verify the existing RA certificate and a service certificate issued
before renewal. Check `ipa-ca status --json` on every CA server.

A renewal must retain the CA signing key. A bare `getcert resubmit` can
generate a request with a different key. The renewal helper rejects such
a request before publishing it. Investigate any rejected CA request and
verify the current trust chain before retrying. Key rotation needs a
separate migration plan.

## 1. Rules that always apply

1. **The migration is one way.** freeipa-ng reports version 5.0.0, which
   sorts above every 4.x release (PEP 440 and RPM). A freeipa-ng replica
   can be installed from a 4.13.4 master, but **no 4.x replica can ever
   be installed from a freeipa-ng master** (`check_remote_version`
   refuses a higher master version). Keep at least one 4.x CA (and KRA)
   server until the cut-over is complete if you need a way back.
2. **A 4.x backup cannot be restored on freeipa-ng.** `ipa-restore`
   refuses a backup that contains `/etc/pki/pki-tomcat`. Restore it on
   4.13.4 and upgrade or convert afterwards.
3. **Freeze rule (mixed topology).** As soon as a freeipa-ng CA or KRA
   is visible to the topology (not hidden), never run `ipa-ca-install` or
   `ipa-kra-install` on a 4.x server again: the 4.x installer could pick
   the freeipa-ng server as its clone source, which does not implement
   the Dogtag clone protocol.
4. **One certificate time zone per topology (R-T1).** The time zone used
   to store Dogtag certificate dates can differ from the host clock, even
   when all hosts use the same zone. The conversion compares LDAP dates
   with the validity times encoded in certificates. Check its findings
   on an isolated copy before setting `[global] dogtag_timezone` in
   `/etc/ipa/ca/ipa-ca.conf`. Use the verified storage zone on all CA
   servers. A conflicting explicit override can pass preflight with
   NGMIG-107 and then fail CA startup verification in step 9.
5. **Serial numbers.** freeipa-ng issues random serial numbers (RSNv3)
   only. A realm with sequential Dogtag serials works as a mixed topology
   (disjoint value spaces) but is discouraged; certificate pruning stays
   off while any Dogtag CA server exists (ADR-0001 §4.4).
6. **CRL generation master.** Exactly one server generates the CRL. On
   freeipa-ng the role is the LDAP flag `ipaConfigString:
   crlGenerationMaster` on `cn=CA,cn=<fqdn>,cn=masters,cn=ipa,cn=etc`. A
   Dogtag CRL generator keeps generating until the role is moved
   explicitly with `ipa-crlgen-manage` (R-C1, R-C2).
7. **ACME http-01 against IPA servers.** As with Dogtag, the native ACME
   service validates http-01 challenges whose identifier resolves to an
   IPA server, so an ACME client (for example certbot) on an IPA server
   keeps working after a conversion (path B) and on a freeipa-ng server
   in a mixed topology (path A). Only loopback, link-local and
   unspecified addresses are refused (`[acme] validation_deny_networks`,
   [native CA design](ca-design.md)). The opt-in `[acme] validation_deny_self
   = true` in `/etc/ipa/ca/ipa-ca.conf` additionally refuses this
   server's own addresses (the locally assigned ones and those that
   `[global] host` resolves to) unless they are listed in
   `validation_allow_networks`. The check applies to the addresses, not
   to names: every address an identifier resolves to is checked, and one
   refused address fails the challenge. Identifiers that resolve only to
   other servers (for example another IPA server's host name) stay
   allowed. An identifier that also resolves to this server is refused.
   This includes `ipa-ca.<domain>` (and any other name with a record for
   every CA server) whenever this server is one of its records
   (T3-R3-F1). To validate such names, leave the setting at its default
   (false), or list this server's addresses in
   `validation_allow_networks`. That second option turns the protection
   off for those addresses. The ACME
   service (the http-01 validator included) runs in the httpd mod_wsgi
   daemon `ipa-ca`, which reads `[acme]` only when its processes start:
   restart `httpd` after changing it (`systemctl restart httpd ipa-ca`
   also restarts the background worker). Restarting only `ipa-ca` leaves
   the old value in effect (T3-F7). When it is enabled, NGMIG-104 says
   so.

### Check CA addresses after each upgrade

After DNS starts, compare the A and AAAA responses for `ipa-ca.<domain>`
with the addresses of the enabled, visible CA servers. With integrated
DNS, run `ipa dns-update-system-records --dry-run` to review the intended
records. If host resolution fails during startup, freeipa-ng also checks
the managed host records directly in the active IPA zone. If any CA is
still unresolved, the update keeps the previous shared CA record. Resolve
the missing host first, then run `ipa dns-update-system-records` and check
the authoritative answers again. For external DNS, apply reviewed changes
through the DNS provider.

## 2. Production inventory (before any migration)

Collect these values read-only on a 4.x server (`kinit admin` first).
They decide which warnings the conversion will print and which manual
steps are needed.

| Item | Command | Why |
|---|---|---|
| RSN mode | `ldapsearch -Y GSSAPI -b cn=ipa,cn=cas,cn=ca,$SUFFIX ipaCaRandomSerialNumberVersion` | `3` = random serials (recommended); anything else: rule 5 |
| DS backend | `ldapsearch -Y EXTERNAL -H ldapi://%2Frun%2Fslapd-REALM.socket -b "cn=config,cn=ldbm database,cn=plugins,cn=config" nsslapd-backend-implement` | lmdb realms are RSNv3 already |
| subject base | `ipa config-show \| grep -i "subject base"` | custom bases are supported, check the RA DN |
| HSM | `ldapsearch ... -b cn=ipa,cn=cas,cn=ca,$SUFFIX ipaCaHSMConfiguration` | HSM servers need the PKCS#11 module readable by `ipaca` |
| custom profiles | `ipa certprofile-find --all` | profiles stay in LDAP; only Dogtag-11.9 syntax is accepted |
| sub-CAs | `ipa ca-find` | LWCA keys are kept; their renewal moves into `ipa-ca.service` |
| KRA | `ipa server-role-find --role "KRA server"` | vaults stay; the KRA is converted with the CA |
| ACME | `ipa-acme-manage status` | the switch is topology wide (LDAP) |
| renewal master | `ipa config-show \| grep "CA renewal master"` | |
| CRL generator | `ipa-crlgen-manage status` on every CA server | exactly one must say enabled |
| certificate time zone | Review NGMIG-203 and any NGMIG-007 or NGMIG-107 on a test copy, then run `ipa-ca timezone-check --json` after conversion | The host time zone alone cannot establish how Dogtag stored the dates (rule 4). |
| versions | `rpm -q ipa-server idm-pki-ca python3-idm-pki certmonger 389-ds-base` | baseline is 4.13.4 / Dogtag 11.9 |

## 3. Path A: replica join and role move

1. **Install freeipa-ng replicas.** Install a freeipa-ng server as a
   replica of a 4.13.4 master, with or without the CA:

        ipa-replica-install -U --setup-ca [--setup-kra] [--setup-dns] \
            --principal admin --admin-password ...

   While the topology contains a Dogtag CA server, the installer leaves
   the new `cn=CA` and `cn=KRA` service entries **hidden** (D-INT-8): 4.x
   servers never route RA, clone or `ipa-ca` DNS traffic to the new
   server, while it already serves its own framework and OCSP/CRL. The
   installer prints the unhide command and the freeze rule.

   The replica takes the shared keys (`caSigningCert`, `ocspSigningCert`,
   `subsystemCert`, `auditSigningCert` and the KRA keys) from the master
   through Custodia, exactly like a Dogtag clone, and reads the
   replicated `o=ipaca`. The Dogtag time zone is detected from the stored
   dates (rule 4).

   `--setup-kra` needs a KRA server in the topology (`ipa
   server-role-find --role "KRA server"`); without one, leave it out and run `ipa-kra-install` on the freeipa-ng server
   later. In containers the replica is created with `--dns <4.x server
   address>` for the installation (`container/README-ng.md`, "Cluster
   bootstrap"); with `--setup-dns` it becomes its own DNS server, but
   podman rewrites `/etc/resolv.conf` from `--dns` on every start, so the
   container must be recreated with `--dns <own address>` (or
   `127.0.0.1`) before the 4.x server is retired (step 7).
2. **Validate the hidden replica.**

        ipa-healthcheck --failures-only
        ipa-ca status
        ipa cert-request ... --profile-id caIPAserviceCert   # on the replica
        ipa cert-show <serial>                                # on a 4.x server
        openssl ocsp -issuer /etc/ipa/ca.crt -url http://<replica>/ca/ocsp ...

3. **Unhide.** `ipa server-state <fqdn> --state=enabled`. From now on the
   freeze rule applies.
4. **Move the CA renewal master.**

        ipa config-mod --ca-renewal-master-server=<ng-fqdn>

5. **Move CRL generation (R-C2).** On the Dogtag generator (4.x tool):

        ipa-crlgen-manage disable

   then on the freeipa-ng server:

        ipa-crlgen-manage enable --force

   While Dogtag CA servers are in the topology the freeipa-ng tool needs
   a confirmation that CRL generation was disabled on every one of them:
   interactively it asks (`Is CRL generation disabled on every Dogtag CA
   server?`), without a terminal (scripts, `podman exec` without `-t`) it
   fails with `Confirm the takeover with --force once CRL generation is
   disabled on the Dogtag CA servers.` `--force` is that confirmation;
   give it only after the `disable` above succeeded. The tool then takes
   the CRL over (`ipa-ca crl-generate --takeover`); the CRL number
   continues. Until the takeover, `ipa-crlgen-manage status` on the
   freeipa-ng server reports the last CRL as written by a foreign writer
   (`uid=pkidbuser,...`); that is expected. After the takeover MasterCRL
   lists revoked host-CA certificates only: a Dogtag 11.9 CRL master can
   also have listed revoked certificates of lightweight sub-CAs (its
   `RetrieveModificationsTask` adds replicated revocations whatever their
   issuer, not consistently), the native generator does not. Clients
   cannot use MasterCRL for sub-CA certificates anyway (it is signed by
   the host CA and their CRL distribution point does not match); OCSP
   (`/ca/ocsp`) still answers for them. `ipa-ca crl-verify` reports such
   entries of a Dogtag-signed CRL as `other_issuer` (not an error,
   T3-F6). Moving the role back to a
   Dogtag server (R-C1) is `ipa-crlgen-manage disable` on freeipa-ng (it writes a final CRL and
   releases the role) followed by `ipa-crlgen-manage enable` on the 4.x
   server.
6. **KRA.** Install `--setup-kra` on at least two freeipa-ng servers. Vaults
   archived through any server are readable on all of them.
7. **Decommission the 4.x servers** one by one.

   Before the first one: every freeipa-ng server must resolve through an
   IPA DNS server that stays. In containers, recreate each freeipa-ng
   container that was created with `--dns <4.x server address>` with
   `--dns <own address>` (or `127.0.0.1`) on the same volume, with the
   same options (`container/README-ng.md`, "Cluster bootstrap" step 2);
   otherwise the next restart leaves it without DNS and
   `ipa-server-update-self-ip-address.service` fails. On RPM hosts, check
   `/etc/resolv.conf` and the NetworkManager DNS settings the same way.
   Then:

        ipa server-del <4x-fqdn>
        ipa-replica-manage clean-dangling-ruv

   `server_del` refuses to delete the CRL generation master without
   `--ignore-last-of-role`; move the role first.

   With integrated DNS, repair the records that still name the removed
   server (when it was the first server, it is the SOA primary of every
   zone it created):

        ipa dns-update-system-records
        ipa dnszone-find | grep -iE 'zone name|authoritative nameserver'
        ipa dnszone-mod <zone> --name-server=<ng-fqdn>.   # every zone naming the 4.x server, reverse zones too
        ipa dnsrecord-show <zone> @                       # NS records
        ipa dnsrecord-del <zone> @ --ns-rec=<4x-fqdn>.    # when still listed
        ipa dns-update-system-records --dry-run           # must name only remaining servers

   `dns-update-system-records` rewrites the `_kerberos`, `_kpasswd`,
   `_ldap` SRV/URI records and `ipa-ca`; `--name-server` only sets the
   SOA MNAME (the warning about its changed semantic is expected). Remove
   the A/AAAA and PTR records of the 4.x host if `server-del` left them.
8. When no Dogtag server is left, the `dogtag/<fqdn>` principals, the
   `cn=dogtag,cn=custodia` keys and the Dogtag ACLs in `o=ipaca` are no
   longer used (freeipa-ng 5.1 removes them).

## 4. Path B: in-place conversion

### 4.1 When it runs

The conversion runs **automatically** inside `ipa-server-upgrade`
whenever a local Dogtag CA exists (`/var/lib/pki/pki-tomcat/conf/ca/CS.cfg`
and the sysrestore module `pki-tomcatd`) and it was not converted before
(sysupgrade `ng_ca/dogtag_converted`):

* RPM installations: `dnf upgrade` to freeipa-ng runs `ipa-server-upgrade`
  from `%posttrans`;
* containers: starting the freeipa-ng image on the `/data` volume of a
  4.13.4 container runs `ipa-server-upgrade` from the upgrade unit;
* `ipactl start` runs `ipa-server-upgrade` when the installed version is
  newer than the data.

**RPM path: Dogtag between the package upgrade and the conversion.** The
freeipa-ng packages remove `/usr/libexec/ipa/ipa-pki-wait-running`, which
the 4.13 drop-in of `pki-tomcatd@pki-tomcat` (`ipa.conf` in
`/etc/systemd/system/pki-tomcatd@pki-tomcat.service.d/`) runs as
`ExecStartPost`. Between the package installation and the first
`ipa-server-upgrade` run, `pki-tomcatd@pki-tomcat` therefore cannot be
(re)started (`Unable to locate executable ... 203/EXEC`): avoid
restarting Dogtag in that window. `ipa-server-upgrade` repairs the
drop-in first, before any upgrade step, and the conversion and its dry run
do it again before the preflight (finding NGMIG-210), so a conversion
that is blocked by an error still leaves a Dogtag CA that starts. If
`%posttrans` did not run (`dnf --setopt=tsflags=noscripts`, an
interrupted transaction) or `ipa-server-upgrade` failed before its CA
step, run `ipa-server-upgrade --check-dogtag-conversion` (or
`ipa-server-upgrade`) before restarting Dogtag. Without scriptlets the
`ipaca` account is missing too (`systemd-sysusers`, then NGMIG-010
clears) and the directories `/var/lib/ipa/ca` and `/var/log/ipa-ca`
keep the owner root; reinstall the package with scriptlets instead of
repairing that by hand.

It is the first CA step of the configuration upgrade and runs after the
LDAP data updates (which add the ACIs of the `ipa-ca/*` principals and
`cn=ipa-ca,cn=custodia`).

### 4.2 Dry run

    ipa-server-upgrade --check-dogtag-conversion [--dogtag-timezone=ZONE]

prints the preflight findings and the plan (backup content, the
`ipa-ca.conf` values, the certmonger requests that are replaced, the LDAP
changes) on standard output, once (the log file
`/var/log/ipaupgrade.log` keeps a copy at debug level). It changes
nothing, with one exception: the dead `ExecStartPost` of the Dogtag
drop-in is removed (§4.1, NGMIG-210), which keeps Dogtag startable and
is harmless while the 4.x program is installed (then nothing is
removed). The exit status is 1 when a blocking finding prevents the
conversion. On an RPM server, install the freeipa-ng
packages on a test copy first; in containers start the image on a copy
(snapshot) of the volume.

### 4.3 What the conversion does

| Step | Action |
|---|---|
| 1 | repair the Dogtag drop-in (§4.1, NGMIG-210); preflight (findings, §4.5); stop on errors or in the dry run |
| 2 | backup to `/var/lib/ipa/ng-migration/<UTC yyyymmddTHHMMSSZ>/` (0700 root): CS.cfg of CA and KRA, `password.conf`, the NSS database, `server.xml`, the ACME configuration, `ipa-pki-proxy.conf`, the systemd drop-in, the certmonger requests and CA definitions, `sysrestore.state`; `plan.txt` |
| 3 | stop `pki-tomcatd@pki-tomcat`; stop the certmonger requests of `/etc/pki/pki-tomcat/alias` (system certificates, `Server-Cert cert-pki-ca`, LWCA certificates) |
| 4 | copy the NSS database to `/var/lib/ipa/ca/alias` and the PINs (`internal=`, `hardware-<token>=`) to `/var/lib/ipa/ca/password.conf`; delete `Server-Cert cert-pki-ca` from the copy; set the system certificate trust flags |
| 5 | write `/etc/ipa/ca/ipa-ca.conf` from CS.cfg (§4.4) with an explicit IANA time zone |
| 6 | LDAP (main suffix and `cn=config` only): principal `ipa-ca/<fqdn>` with keytab `/var/lib/ipa/ca/ipa-ca.keytab`, Custodia KEM keys `/var/lib/ipa/ca/ipa-ca.keys`, LDAPI autobind of `ipaca`, service ACIs, Dogtag indexes, `ipaConfigString: ngCA` on `cn=CA` (and `cn=KRA`) |
| 7 | httpd: `/etc/httpd/conf.d/ipa-ca.conf` (generator or redirect mode), remove `ipa-pki-proxy.conf`; CRL publish directory `root:ipaca 0775` |
| 8 | Migrate sysrestore from `pki-tomcatd` to `ipa-ca`, remove `pki_hsm`, disable and mask Dogtag, and remove its drop-in and wants link. Leave `ipa-ca.service` disabled at boot so `ipactl` starts it after Directory Server. |
| 9 | register the renewal helpers, track the system certificates (`dogtag-ipa-ca-renew-agent`, `stop_ipaca`, `renew_ca_cert`), restart httpd, start `ipa-ca.service`, verify `ipa-ca status`, `getStatus` over port 80, the RA certificate through the framework and R-T1 |
| 10 | commit: sysupgrade `ng_ca/dogtag_converted`; a Dogtag CRL generator becomes the LDAP CRL generation master and takes the CRL over (`ipa-ca crl-generate --takeover`); `report.txt` |

The conversion **never modifies** the Dogtag files (it copies them) and
**writes nothing into `o=ipaca`**. `/etc/ipa/default.conf` keeps
`ra_plugin=dogtag` and `dogtag_version=10` (4.x tools read them).

### 4.4 CS.cfg translation

| CS.cfg | `ipa-ca.conf` |
|---|---|
| `ca.signing.defaultSigningAlgorithm` | `[ca] signing_algorithm` |
| `ca.defaultOcspUri` | `[ca] default_ocsp_uri` (empty when it is the IPA default) |
| `ca.enablePastCATime`, `ca.enablePastCATime_caCert` | `[ca] enable_past_ca_time`, `enable_past_ca_time_ca_cert` |
| `ca.certStatusUpdateInterval` | `[ca] cert_status_update_interval` (`0`, the clone marker, is not carried over) |
| `ca.crl.MasterCRL.enableCRLCache/enableCRLUpdates`, `ca.listenToCloneModifications`, the `MasterCRL.bin` RewriteRule | CRL generation master yes/no (LDAP flag at the commit) |
| `ca.crl.MasterCRL.enableDailyUpdates`, `dailyUpdates` | `[crl] daily_updates` |
| `ca.crl.MasterCRL.enableUpdateInterval`, `autoUpdateInterval` (minutes) | `[crl] update_interval` |
| `ca.crl.MasterCRL.nextUpdateGracePeriod`, `includeExpiredCerts`, `signingAlgorithm`, `extension.*.enable` | `[crl] next_update_grace_period`, `include_expired_certs`, `signing_algorithm`, `ext_*` |
| `ca.crl.pageSize` | `[crl] page_size` |
| `ca.publish.enable` + `FileCrlRule.enable`, `FileBaseCRLPublisher.{latestCrlLink,crlLinkExt,timeStamp}` | `[crl] publish`, `latest_link`, `link_extension`, `timestamp` |
| `ca.byName`, `ca.ocspRejectAlgorithms`, `ca.ocsp_signing.defaultSigningAlgorithm` | `[ocsp] responder_id`, `reject_algorithms`, `signing_algorithm` |
| `jobsScheduler.job.pruning.*` | `[pruning] *` (`enabled` only with RSNv3; ranges in `cron` are expanded; month/year retention units are approximated) |
| ACME `engine.conf` `policy.wildcard`, `baseURL`, `policy.retention.*`; `issuer.conf` `profile` | `[acme] wildcard`, `base_url`, retention keys, `profile`; `acmeEnabled` stays in LDAP |
| `log.instance.SignedAudit.enable`, `logSigning` | `[audit] enabled`, `signed` |
| KRA `kra.ephemeralRequests`, `keyWrap.useOAEP` | must be true; `[kra] storage_session_key_wrap = rsa-oaep` |
| `ca.signing.tokenname`, `password.conf hardware-<token>=`, LDAP `ipaCaHSMConfiguration` | `[token] type = pkcs11`, `module`, `token_name` |

A setting the native CA does not reproduce (for example
`ca.crl.MasterCRL.alwaysUpdate=true`, an enabled LDAP publishing rule, a
second CRL issuing point, SCEP, notifications, other scheduler jobs) is a
warning NGMIG-103 that names the key and its value.

### 4.5 Findings

Errors block the conversion (nothing is changed except the drop-in
repair of NGMIG-210); fix them and run `ipa-server-upgrade` again.

| Code | Severity | Meaning and remedy |
|---|---|---|
| NGMIG-001 | error | the directory server is not reachable through its LDAPI socket; check `systemctl status dirsrv@<REALM>` (`ipa-server-upgrade` starts it, the dry run does not) |
| NGMIG-002 | error | the CA `CS.cfg` cannot be read or parsed |
| NGMIG-003 | error | a shared system certificate or its private key is missing in `/etc/pki/pki-tomcat/alias` |
| NGMIG-004 | error | the HSM token cannot be listed, or `ipaCaHSMConfiguration` does not name the token and library |
| NGMIG-005 | error | inconsistent CRL generation configuration (CS.cfg and `ipa-pki-proxy.conf` disagree); run `ipa-crlgen-manage enable` or `disable` with the 4.x tools first |
| NGMIG-006 | error | `kra.ephemeralRequests` is not true; run the 4.13 `ipa-server-upgrade` first |
| NGMIG-007 | error | R-T1: the stored Dogtag dates use another time zone than the host, the dates are ambiguous, or an invalid zone was given; check the zone of every Dogtag server and pass `--dogtag-timezone=ZONE` (or `IPA_NG_DOGTAG_TIMEZONE=ZONE`) |
| NGMIG-008 | error | `password.conf` cannot be read, has no `internal=` PIN or no `hardware-<token>=` PIN for the HSM |
| NGMIG-009 | error | the KRA `CS.cfg` cannot be read |
| NGMIG-010 | error | the `ipaca` account does not exist (the freeipa-ng package creates it with systemd-sysusers) |
| NGMIG-011 | error | the NSS database cannot be listed (wrong PIN, damaged database) |
| NGMIG-012 | error | `cn=CA,cn=<fqdn>,cn=masters` does not exist |
| NGMIG-013 | error | the certmonger tracking table cannot be computed (installation problem of freeipa-ng) |
| NGMIG-020 | error | a conversion step failed and was rolled back; the message names the step and the backup |
| NGMIG-101 | warning | sequential serial numbers (rule 5) |
| NGMIG-102 | warning | Dogtag CA servers remain; the freeze rule applies |
| NGMIG-103 | warning | a CS.cfg setting differs from the IPA default and is not carried over |
| NGMIG-104 | warning | ACME is enabled; the native ACME service takes over accounts and orders. http-01 for IPA server names behaves as on Dogtag unless `validation_deny_self` is enabled (rule 7) |
| NGMIG-105 | warning | the Dogtag pruning job is enabled without RSNv3; native pruning stays off |
| NGMIG-106 | warning | Dogtag published CRLs to another directory than `/var/lib/ipa/pki-ca/publish` |
| NGMIG-107 | warning | the explicit time zone does not match the stored dates; `ipa-ca` refuses to serve while R-T1 fails |
| NGMIG-108 | warning | a value could not be translated exactly (the message says what is used) |
| NGMIG-110 | warning | the KRA is configured locally but `cn=KRA,cn=<fqdn>,cn=masters` is missing |
| NGMIG-111 | warning | `ra_plugin` in `default.conf` is neither `dogtag` nor `ipaca` |
| NGMIG-112 | warning | HSM in use: the PKCS#11 module must be readable by `ipaca` |
| NGMIG-113 | warning | native CA files of an interrupted conversion are moved into the backup |
| NGMIG-114 | warning | an interrupted conversion is rolled back before the new attempt |
| NGMIG-210 | info | the `ExecStartPost` of the removed `ipa-pki-wait-running` was dropped from the `pki-tomcatd` drop-in and systemd reloaded (§4.1) |
| NGMIG-2xx | info | RSN mode, CRL role, time zone, `Server-Cert`, request count, LWCA keys, audit signing, renewal master, KRA |

### 4.6 Rollback

A failure in steps 2-9 rolls the conversion back automatically from the
backup: the httpd file, sysrestore, the certmonger requests and CA helper
definitions are restored, the `ngCA` markers and the `ipa-ca/<fqdn>`
identity created by the conversion are removed, `ipa-ca.conf` is kept as
`ipa-ca.conf.failed-<timestamp>`, the token copy is removed, and
`pki-tomcatd@pki-tomcat` is unmasked, enabled and started as before.
`ipa-server-upgrade` then fails with finding NGMIG-020. A conversion that
was interrupted (power loss, killed process) is rolled back at the start
of the next `ipa-server-upgrade`.

A failure in step 10 (the CRL takeover) does not roll back: the native
CA runs and the report prints the remedy (`ipa-ca crl-status`,
`ipa-crlgen-manage enable`).

In containers, the operator rollback after a committed conversion is the
snapshot of `/data` taken before the image swap; the 4.13.4 image refuses
a converted volume.

### 4.7 After the conversion

    ipa-healthcheck --failures-only
    ipa-ca status
    getcert list

then, on RPM installations, remove the Dogtag packages (freeipa-ng does
not obsolete them, D-INT-13):

    dnf remove 'idm-pki-*' python3-idm-pki

and remove the backup directory once the CA was validated: it contains a
copy of the CA keys and the NSS PIN. When Dogtag CA servers remain in the
topology, the freeze rule applies and the CRL generator role stays where
it is until it is moved (§3 step 5). ACME clients on the server itself
keep renewing (rule 7).

## 5. Path C: `ipa-migrate`

`ipa-migrate` copies users, groups, hosts, services and policies into a
new freeipa-ng realm. Its limits (critic P2-4): it skips `o=ipaca`, so the
new realm has a new CA and every certificate must be reissued; it removes
IPA-issued `userCertificate` values only when they were issued by the
default CA subject `CN=Certificate Authority,O=<realm>` (deployments with
`--ca-subject` keep stale certificates); it does not migrate vaults;
keytabs and client enrolments must be renewed.

## 6. Not supported

* installing a 4.x replica from a freeipa-ng master (rule 1);
* restoring a 4.x backup on freeipa-ng (rule 2);
* `ipa-ca-install` or `ipa-kra-install` on a 4.x server after a
  freeipa-ng CA was unhidden (rule 3);
* converting a server whose Dogtag files were removed before the
  conversion (restore them from a backup first).

## 7. References

* upstream design documents: `doc/designs/random-serial-numbers.md`,
  `hsm.md`, `expired_certificate_pruning.md`, `hidden-replicas.md`,
  `ipa_to_ipa_migration.md`, `ldapi-autobind-services.md`;
* `ipa-server-upgrade(1)`, `ipa-crlgen-manage(1)`, `ipa-ca --help`;
* acceptance scenarios: `contrib/ng/acceptance/p4-convert.sh`.
