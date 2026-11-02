# Windows integration design

Protocol and implementation reference for freeipa-ng 5.0 and the optional
Windows agent. See [administrator guide](windows.md) and
[release status](STATUS.md) for deployment limits.

## 0. Decision summary

| ID | Decision |
|---|---|
| DW-1 | Windows machines join as **Kerberos realm members** (`ksetup`), driven by a signed agent `fng-agent`. No AD, no Samba, no NETLOGON, no NTLM, no RC4, no NT hashes anywhere in this design. |
| DW-2 | Schema is a new file `install/share/75fngwindows.ldif` under the registration-free UUID arc `2.25.216450661349850501280253600227221358143` (X.667). It is purely additive and replicates to FreeIPA 4.13.4. The arc may be replaced by an IANA PEN arc **only before the first production deployment**; afterwards OIDs are frozen forever. |
| DW-3 | Windows hosts are ordinary IPA host entries plus the auxiliary class `fngWindowsHost`. A separate `winhost` object plugin (a subclass of `host`) exposes them; `host.py` is not modified. |
| DW-4 | Windows access control is ordinary **HBAC** with five new HBAC services (`windows-logon`, `windows-rdp`, `windows-smb`, `windows-http`, `windows-winrm`) and the service group `windows`. freeipa-ng KDCs enforce it on every ticket request (TGS, AS, S4U2Proxy) whose target is a Windows host, gated by `fngWinHbacEnforce` (TRUE = enforce, FALSE = audit only). |
| DW-5 | The KDC uses its **own small HBAC evaluator** (no `libipa_hbac` link). The server-side computation of allowed users uses `pyhbac`. Both are pinned to the same normative test vectors (Appendix A). |
| DW-6 | Enrollment (`winjoin`) has three authentication paths: (a) host OTP via LDAP simple bind as the host (the `ipa-join` mechanism); (b) a single-use, server-signed **JWS enrollment token** (ES256) whose `jti` is an LDAP entry, consumed by compare-and-swap on the token's home server; (c) the admin's Kerberos identity on `/ipa/json`. Paths (a) and (b) use the new unauthenticated httpd location `/ipa/session/winjoin`. |
| DW-7 | Operations that no caller identity can perform (token redemption, signing, escrow decryption, escrow audit) run as the dedicated LDAP identity `uid=fng-winenroll,cn=sysaccounts,cn=etc,$SUFFIX`. The `ipaapi` WSGI process reaches it **only** through LDAPI SASL/EXTERNAL autobind (a per-server `nsLDAPIFixedAuthMap` entry). There is no password and no keytab. |
| DW-8 | Host-authenticated calls (`wincheckin`, `winhost_rotate_password`) use JSON-RPC on `/ipa/json` with `Authorization: Negotiate` from the agent's own Kerberos client (Kerberos.NET), a forwardable service ticket for `HTTP/<server>`, and a `Referer` header. |
| DW-9 | Windows host keys are **always and only** `aes256-cts-hmac-sha1-96` and `aes128-cts-hmac-sha1-96` (normal salt). The API passes these explicitly to the getkeytab extop. The KDB driver additionally ignores any other key of a `fngWindowsHost` entry. |
| DW-10 | The server does **not** keep the previous kvno after a machine password rotation (the extop replaces keys; old keys are useless at the KDC for a host principal). Crash safety is achieved by the agent's persisted two-phase protocol with password probing (§13.6). Windows-side acceptance of tickets under the previous key is **[VERIFY T-11]**. |
| DW-11 | No `ksetup /mapuser * *`. The agent maps **each provisioned user explicitly** (`uid@REALM` → local name). Unmapped realm principals cannot log on, and an IPA user can never land in an unmanaged local account such as `Administrator`. |
| DW-12 | Local accounts are provisioned only for users that an enabled HBAC rule for `windows-logon` or `windows-rdp` names **explicitly** (users or groups) for the host. `userCategory=all` rules grant KDC access but do not provision accounts. There is a per-realm cap (`fngWinMaxLocalAccounts`, default 500). |
| DW-13 | LAPS and BitLocker secrets are escrowed as **JWE** (RFC 7516 compact; `alg=ECDH-ES`, `enc=A256GCM`, curve P-384; FIPS-approved primitives) to a realm escrow key. In the default `server` mode the private key lives in LDAP under a deny-ACI that only `fng-winenroll` passes. In `offline` mode the server holds only the public key. Every reveal is ACI-authorized as the caller, audited in LDAP and logged. |
| DW-14 | Policy (2A) is computed **server-side** (`winpolicy-resultant`; lower `fngWinPolicyPriority` wins per setting). Items are normalized JSON. Registry.pol, GptTmpl.inf and audit.csv are parsed **only on the server** at import time, with strict size limits. The agent applies normalized items: machine registry through the local GPO (`IGroupPolicyObject`), user registry into `HKU\<SID>`, security templates through `secedit`, audit through `auditpol`, firewall through `INetFwPolicy2`, and services through the SCM. |
| DW-15 | Change detection uses **content digests** (SHA-256 over canonical JSON), not global revision counters. Counters cannot be made atomic across replicas. |
| DW-16 | The agent is C#/.NET 10 LTS, self-contained (not trimmed in 5.0), with all logic behind interfaces in a platform-neutral `Core` assembly that is unit-tested on Linux in the .NET SDK container. Windows assemblies are compiled on Linux (`EnableWindowsTargeting`) but run only in the lab. The MSI is authored in WiX v5. It must be **built** on a Windows runner (WiX needs `msi.dll`). |
| DW-17 | API additions are additive: one API minor bump `2.257 → 2.258`. 4.x servers in a mixed topology do not enforce Windows HBAC at their KDC and do not serve the `win*` API. Each freeipa-ng server advertises capability markers in `cn=masters` so that agents use only freeipa-ng servers. |

Corrections to the research report (binding):

1. R§6.2.2 `ksetup /mapuser * *` is replaced by explicit mappings (DW-11).
2. R§6.2.4/§8 "server keeps previous kvno 24 h" is dropped (DW-10).
3. R§6.1.4 HBAC branch: the trigger is the **requested server entry**, not the header ticket. MIT passes the header ticket (the TGT) to `check_tgs`, so the existing `!is_tgs` early return must not bypass the branch. The AS path and S4U2Proxy also need the check (§11).
4. R§6.1.4 `libipa_hbac` in the KDC is replaced by a built-in evaluator (DW-5). The EL10 builder has no `libipa_hbac-devel`, and the KDB should not depend on SSSD.
5. R§6.2.6 X25519 is replaced by ECDH-ES P-384, because X25519 is not FIPS-approved for key agreement.
6. R§6.1.1 `fngWinPolicyScope` and `config_revision` are dropped (scope is per item; DW-15).
7. R§6.1.3 `winhost-enroll` becomes `winhost-add`; `winagent-package` is folded into `winenrolltoken-add`. Converting an existing non-Windows host is **not** supported in 5.0.
8. R§6.3 item types `script`, `package`, `printer`, `admx` and `csp` are reserved and rejected in 5.0 (§8.3).
9. R§6.2.1 trimming is disabled; WiX builds need Windows (DW-16).

---

## 1. Scope

In scope for this workflow:

* **Phase 0 (server).** Schema, DIT, ACIs, managed permissions, privileges and roles; HBAC services; API plugins; the WSGI enrollment endpoint; the KDC HBAC branch and enctype hygiene; LDAP update files and an update plugin; unit, xmlrpc and cmocka tests.
* **Phase 1 (`fng-agent`).** Enrollment state machine; ksetup automation; account and group sync; machine password rotation; LAPS; BitLocker escrow; check-in; Event Log; DPAPI state; update channel; WiX v5 source; PowerShell bootstrap.
* **Phase 2A.** Agent-applied policies; server-side resultant computation; bundle import and export of Registry.pol, GptTmpl.inf and audit.csv.

Out of scope (future work only, §18): Phase 2B (self-hosted MDM: MS-MDE2, XCEP, WSTEP, OMA-DM), Phase 3 (credential provider: MFA, JIT accounts, offline logon), Phase 4 (Samba AD / ODJ), Web UI pages, freeipa-healthcheck checks, ansible-freeipa modules, server-side PTR records, script and package items.

Supported Windows: Windows 10 22H2, Windows 11 23H2 or later (Pro, Enterprise, Education, IoT Enterprise), and Windows Server 2019, 2022 and 2025 (Standard, Datacenter); x64 and ARM64. Home editions, AD-joined machines and Entra-joined machines are refused.

---

## 2. Architecture overview

```
 Windows host (realm member)                     freeipa-ng server(s)
 +--------------------------------------+        +------------------------------------------+
 | LSA / Kerberos SSP  --AS/TGS 88----->|------->| krb5kdc + ipadb.so                       |
 |   (ksetup realm, $MACHINE.ACC)       |        |   kdcpolicy: Windows HBAC branch (§11)   |
 |                                      |        |   KDB: aes-sha1 key filter for Windows   |
 | fng-agent (LocalSystem service)      |        |                                          |
 |  Core logic (net10.0, tested on Linux)|        | httpd                                    |
 |  Kerberos.NET client --AS/TGS------->|------->|  /ipa/session/winjoin  (OTP | JWS token) |
 |  JSON-RPC over TLS (pinned IPA CA) ->|------->|  /ipa/json  (Negotiate: admin | host)    |
 |  Platform.Windows: ksetup, NetApi,   |        |    winjoin, wincheckin,                  |
 |   LGPO COM, secedit, auditpol,       |        |    winhost_rotate_password, win* CRUD    |
 |   firewall COM, SCM, WMI, DPAPI,     |        |  ipaapi --LDAPI EXTERNAL--> uid=fng-     |
 |   Event Log "FreeIPA-ng"             |        |           winenroll (only via winbase)   |
 +--------------------------------------+        | 389-ds: cn=windows,cn=etc + host entries |
                                                 +------------------------------------------+
```

Data flow per check-in (default every 900 s):

1. The agent obtains a TGT for `host/<fqdn>` with its machine password.
2. It calls `wincheckin` with an inventory report, escrow envelopes and the digests it already has.
3. The server computes, for this host only, the allowed and provisioned accounts, local group memberships, the resultant policy and the realm configuration.
4. The agent reconciles local state and reports the result at the next check-in.

The KDC enforces HBAC independently of agent health.

---

## 3. OID arc and naming

* Base arc: `P = 2.25.216450661349850501280253600227221358143` (ITU-T X.667 UUID-derived; no registration required).
* Attribute types: `P.1.1.N`. Object classes: `P.1.2.N`. LDAP controls, extended operations and other identifiers: `P.1.3.N`.
  * In 5.0 no control or extended operation is defined; `P.1.3.1`-`P.1.3.9` are reserved.
* Number ranges: `N` = 1-64 are assigned below. 65-199 are reserved for later Phase 0-2A additions, 200-299 for Phase 2B (MDM), 300-399 for Phase 3 (CP) and 400-499 for Phase 4. Numbers are never reused.
* Name prefix `fng` (attributes `fngWin…`; classes `fngWindows…` and `fngWin…`).
* `X-ORIGIN 'freeipa-ng 5.0'`.
* **PEN replacement rule.** Before the first production deployment of freeipa-ng 5.0 the whole arc MAY be replaced 1:1 by `1.3.6.1.4.1.<PEN>.1.{1,2,3}.N`, keeping names and numbers. After any production realm has loaded the schema, the OIDs are frozen. A second arc would create duplicate definitions that 389-ds rejects on replication.

---

## 4. Schema (`install/share/75fngwindows.ldif`)

Syntax abbreviations: DS = DirectoryString `1.3.6.1.4.1.1466.115.121.1.15`; IA5 = `…121.1.26`; INT = INTEGER `…121.1.27`; BOOL = Boolean `…121.1.7`; GT = GeneralizedTime `…121.1.24`; OS = OctetString `…121.1.40`; DN = `…121.1.12`.

Matching rules per syntax:

| Syntax | Matching rules |
|---|---|
| DS | `EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch`, unless the table says "exact". "Exact" means `EQUALITY caseExactMatch`; it is used for JSON so that individual values can be deleted. |
| IA5 | `EQUALITY caseIgnoreIA5Match`, or "exact" = `caseExactIA5Match` |
| INT | `EQUALITY integerMatch ORDERING integerOrderingMatch` |
| BOOL | `EQUALITY booleanMatch` |
| GT | `EQUALITY generalizedTimeMatch ORDERING generalizedTimeOrderingMatch` |
| OS | `EQUALITY octetStringMatch` |
| DN | `EQUALITY distinguishedNameMatch` |

SV = SINGLE-VALUE, MV = multi-valued. "Idx" lists 389-ds indexes created by the update file (§5.6).

### 4.1 Attribute types

| N | Name | Syntax | SV/MV | Idx | Purpose / constraints |
|---|---|---|---|---|---|
| 1 | fngWinDeviceId | DS | SV | eq | SMBIOS system UUID (`Win32_ComputerSystemProduct.UUID`), canonical uppercase GUID without braces. Fallback: `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`. |
| 2 | fngWinNetbiosName | DS | SV | eq | Uppercase NetBIOS computer name, `^[A-Z0-9]([A-Z0-9-]{0,13}[A-Z0-9])?$`, not all digits. |
| 3 | fngWinJoinMode | IA5 | SV | - | `realm` (only value accepted in 5.0; reserved: `mdm`, `odj`, `sambaad`). |
| 4 | fngWinOSBuild | IA5 | SV | - | e.g. `10.0.26100.2314` |
| 5 | fngWinEdition | DS | SV | - | `EditionID`, e.g. `Enterprise`, `Professional`, `ServerDatacenter` |
| 6 | fngWinAgentVersion | IA5 | SV | - | SemVer of `fng-agent` |
| 7 | fngWinEnrolledVia | DS | SV | - | `otp`, `token:<jti>` or `admin:<principal>` |
| 8 | fngWinMachinePwdLastSet | GT | SV | - | Time of the last successful key set (join or rotation) |
| 9 | fngWinMachinePwdMaxAge | INT | SV | - | Days. Host override (host class) and realm default (config class). 1-365. |
| 10 | fngWinLastCheckin | GT | SV | - | Last check-in, written at most every 30 min unless data changed (§7.6) |
| 11 | fngWinCheckinData | DS exact | SV | - | JSON report, ≤ 32 KiB (§7.6) |
| 12 | fngWinAgentAction | IA5 | MV | - | Pending agent actions: `resync`, `unjoin`, `rotate-password`, `rotate-laps` |
| 13 | fngWinLapsAccount | DS | SV | - | Local account currently managed by LAPS |
| 14 | fngWinLapsLastRotation | GT | SV | - | `ts` of the newest *applied* LAPS envelope |
| 15 | fngWinLapsAppliedSeq | INT | SV | - | Sequence number of the LAPS envelope the agent confirmed as applied |
| 16 | fngWinLapsRotateRequested | GT | SV | - | Rotate when `now ≥` this value (explicit request or post-reveal) |
| 17 | fngWinLapsBlob | IA5 exact | MV | - | JWE compact, ≤ 8 KiB each, at most 4 values (newest `seq`) |
| 18 | fngWinBitLockerBlob | IA5 exact | MV | - | JWE compact, ≤ 8 KiB each, at most 64 values (one per protector) |
| 19 | fngWinEscrowAudit | DS exact | MV | - | JSON audit records, newest 100 kept (§10.6) |
| 20 | fngWinLocalGroupSid | IA5 | SV | - | BUILTIN alias SID from the allow-list (§12.3) |
| 21 | fngWinLocalGroupName | DS | SV | - | Custom local group name (≤ 256 characters, Windows-valid) |
| 22 | fngWinLocalGroupAuthoritative | BOOL | SV | - | TRUE: remove unlisted members (§12.3) |
| 23 | fngWinPolicyPriority | INT | SV | - | 0-65535. Lower wins. Default 1000. |
| 24 | fngWinPolicyItem | DS exact | MV | - | Canonical JSON item (§8.2), ≤ 64 KiB each, ≤ 2000 per policy |
| 25 | fngWinPolicyBundle | OS | SV | - | Imported original ZIP, ≤ 1 MiB |
| 26 | fngWinPolicyBundleDigest | IA5 | SV | - | `sha256:<hex>` of the bundle |
| 27 | fngWinPolicyRevision | INT | SV | - | Incremented by the server on every content change (informational, like GPT.INI `Version`) |
| 28 | fngWinPolicyUnrestricted | BOOL | SV | - | TRUE allows unrestricted item types (§8.4) |
| 29 | fngWinEnrollTokenSubject | IA5 | SV | - | Exact FQDN, or `*` |
| 30 | fngWinEnrollTokenExpiry | GT | SV | - | Token `exp` |
| 31 | fngWinEnrollTokenMaxUses | INT | SV | - | 1-1000 |
| 32 | fngWinEnrollTokenUsesLeft | INT | SV | - | Compare-and-swap counter (§7.3.4) |
| 33 | fngWinEnrollTokenServer | IA5 | SV | - | FQDN of the home (minting) server |
| 34 | fngWinEnrollTokenDigest | IA5 | SV | - | `sha256:<hex>` of the compact JWS |
| 35 | fngWinEnrollTokenRedeemed | DS exact | MV | - | `<fqdn> <GeneralizedTime> <server>` per use |
| 36 | fngWinEnrollTokenCreator | DS | SV | - | Principal that minted the token |
| 37 | fngWinEnrollTokenHostgroup | DN | MV | eq, pres | Hostgroups the redeemed host is added to. Indexed because it is a referential-integrity attribute (`25-referint.update` requires an index for every such attribute; §19.1 S-2). |
| 38 | fngWinKeyPurpose | IA5 | SV | - | `escrow` or `enroll-signing` |
| 39 | fngWinKeyPublic | DS exact | SV | - | Public JWK (JSON) including `kid` |
| 40 | fngWinKeyPrivate | OS | SV | - | PKCS#8 DER (unencrypted; protected by ACI A1, §5.7) |
| 41 | fngWinKeyCreated | GT | SV | - | Creation time |
| 42 | fngWinKdcList | IA5 | MV | - | Explicit KDC FQDNs. Empty means automatic (§7.6.3). |
| 43 | fngWinKdcProxyUrl | IA5 exact | SV | - | `https://…/KdcProxy` or absent |
| 44 | fngWinNtpServers | IA5 | MV | - | NTP peers for w32time. Empty means w32time is not configured. |
| 45 | fngWinEnctypes | IA5 | MV | - | Subset of {`aes256-cts-hmac-sha1-96`, `aes128-cts-hmac-sha1-96`}. Never empty. |
| 46 | fngWinCheckinInterval | INT | SV | - | Seconds, 300-86400, default 900 |
| 47 | fngWinHbacEnforce | BOOL | SV | - | TRUE enforces; FALSE is audit-only (§11.6) |
| 48 | fngWinDefaultLogonDomain | DS | SV | - | Value for `DefaultLogonDomain`. Absent means it is not set. |
| 49 | fngWinMaxLocalAccounts | INT | SV | - | 1-5000, default 500 |
| 50 | fngWinAccountGraceDays | INT | SV | - | Days a disabled managed account is kept before deletion. 0 = never delete. Default 30. |
| 51 | fngWinLapsEnabled | BOOL | SV | - | Default TRUE |
| 52 | fngWinLapsAccountName | DS | SV | - | Managed LAPS account. Absent means the built-in RID-500 account. |
| 53 | fngWinLapsMaxAge | INT | SV | - | Days, 1-365, default 30 |
| 54 | fngWinLapsPostRevealRotation | INT | SV | - | Hours after a reveal until rotation. 0 = off. Default 8. |
| 55 | fngWinBitLockerEscrow | BOOL | SV | - | Default TRUE |
| 56 | fngWinEscrowMode | IA5 | SV | - | `server` (default) or `offline` |
| 57 | fngWinEscrowKeyId | IA5 exact | SV | - | `kid` of the current escrow key |
| 58 | fngWinEnrollKeyId | IA5 exact | SV | - | `kid` of the current token signing key |
| 59 | fngWinTokenMaxLifetime | INT | SV | - | Hours, 1-2160, default 720 |
| 60 | fngWinUpdateDns | BOOL | SV | - | Default FALSE (§7.6.5) |
| 61 | fngWinAgentMinVersion | IA5 | SV | - | Minimum supported agent version |
| 62 | fngWinAgentUpdateVersion | IA5 | SV | - | Offered agent version |
| 63 | fngWinAgentUpdateUrl | IA5 exact | SV | - | HTTPS URL of the MSI. `{arch}` is replaced with `x64` or `arm64`. |
| 64 | fngWinAgentUpdateSha256 | IA5 | MV | - | `<arch>:<hex>` per architecture |

Existing attributes reused (definitions are **not** changed):

* `cn`, `description`, `ipaUniqueID`, `ipaEnabledFlag`, `memberUser`, `memberHost`, `userCategory`, `hostCategory` (through `ipaAssociation`)
* `associatedDomain`, `userClass` (token entries)
* `nsOsVersion`, `nsHardwarePlatform`, `macAddress`, `userClass` (host entries)

### 4.2 Object classes

| N | Name | Kind | Definition |
|---|---|---|---|
| 1 | fngWindowsHost | AUXILIARY | MAY (fngWinDeviceId $ fngWinNetbiosName $ fngWinJoinMode $ fngWinOSBuild $ fngWinEdition $ fngWinAgentVersion $ fngWinEnrolledVia $ fngWinMachinePwdLastSet $ fngWinMachinePwdMaxAge $ fngWinLastCheckin $ fngWinCheckinData $ fngWinAgentAction $ fngWinLapsAccount $ fngWinLapsLastRotation $ fngWinLapsAppliedSeq $ fngWinLapsRotateRequested $ fngWinLapsBlob $ fngWinBitLockerBlob $ fngWinEscrowAudit) |
| 2 | fngWindowsConfig | AUXILIARY | MAY (fngWinMachinePwdMaxAge $ fngWinKdcList $ fngWinKdcProxyUrl $ fngWinNtpServers $ fngWinEnctypes $ fngWinCheckinInterval $ fngWinHbacEnforce $ fngWinDefaultLogonDomain $ fngWinMaxLocalAccounts $ fngWinAccountGraceDays $ fngWinLapsEnabled $ fngWinLapsAccountName $ fngWinLapsMaxAge $ fngWinLapsPostRevealRotation $ fngWinBitLockerEscrow $ fngWinEscrowMode $ fngWinEscrowKeyId $ fngWinEnrollKeyId $ fngWinTokenMaxLifetime $ fngWinUpdateDns $ fngWinAgentMinVersion $ fngWinAgentUpdateVersion $ fngWinAgentUpdateUrl $ fngWinAgentUpdateSha256) |
| 3 | fngWinLocalGroupMap | STRUCTURAL, SUP ipaAssociation | MAY (fngWinLocalGroupSid $ fngWinLocalGroupName $ fngWinLocalGroupAuthoritative) |
| 4 | fngWinPolicy | STRUCTURAL, SUP ipaAssociation | MAY (fngWinPolicyPriority $ fngWinPolicyItem $ fngWinPolicyBundle $ fngWinPolicyBundleDigest $ fngWinPolicyRevision $ fngWinPolicyUnrestricted) |
| 5 | fngWinEnrollToken | STRUCTURAL, SUP top | MUST cn MAY (description $ associatedDomain $ userClass $ fngWinEnrollTokenSubject $ fngWinEnrollTokenExpiry $ fngWinEnrollTokenMaxUses $ fngWinEnrollTokenUsesLeft $ fngWinEnrollTokenServer $ fngWinEnrollTokenDigest $ fngWinEnrollTokenRedeemed $ fngWinEnrollTokenCreator $ fngWinEnrollTokenHostgroup) |
| 6 | fngWinKey | STRUCTURAL, SUP top | MUST (cn $ fngWinKeyPurpose) MAY (description $ fngWinKeyPublic $ fngWinKeyPrivate $ fngWinKeyCreated) |

Example lines (format follows `73certmap.ldif`):

```
dn: cn=schema
attributeTypes: ( 2.25.216450661349850501280253600227221358143.1.1.1 NAME 'fngWinDeviceId' DESC 'Windows device identifier (SMBIOS UUID)' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE X-ORIGIN 'freeipa-ng 5.0' )
objectClasses: ( 2.25.216450661349850501280253600227221358143.1.2.1 NAME 'fngWindowsHost' DESC 'freeipa-ng Windows host' SUP top AUXILIARY MAY ( fngWinDeviceId $ ... ) X-ORIGIN 'freeipa-ng 5.0' )
```

Compatibility rules (tested by the `schema` owner, §16.1):

* There are no `SUP` chains to new attributes and no redefinition of any existing name or OID.
* Every name starts with `fng` and is case-insensitively unique against all `install/share/*.ldif` files.
* Every OID lies inside `P`.
* The file loads into 389-ds 3.x (EL10) and into FreeIPA 4.13.4 servers (389-ds 2.x or 3.x) through schema replication. Only matching rules and syntaxes that 389-ds 1.4 already supports are used. `nsMemberOf` and `nsLDAPIFixedAuthMap` are 389-ds classes and are present.

---

## 5. DIT and LDAP updates (`install/updates/76-fng-windows.update`)

### 5.1 Containers and the configuration singleton

```
cn=windows,cn=etc,$SUFFIX                      objectClass: top, nsContainer, fngWindowsConfig
  cn=policies,cn=windows,cn=etc,$SUFFIX        nsContainer   (fngWinPolicy entries, RDN ipaUniqueID)
  cn=localgroupmaps,cn=windows,cn=etc,$SUFFIX  nsContainer   (fngWinLocalGroupMap, RDN ipaUniqueID)
  cn=enrolltokens,cn=windows,cn=etc,$SUFFIX    nsContainer   (fngWinEnrollToken, RDN cn=<jti>)
  cn=keys,cn=windows,cn=etc,$SUFFIX            nsContainer   (fngWinKey, RDN cn=<kid>)
fqdn=<host>,cn=computers,cn=accounts,$SUFFIX   + objectClass fngWindowsHost (Windows hosts)
uid=fng-winenroll,cn=sysaccounts,cn=etc,$SUFFIX  objectClass: top, account, nsMemberOf (no password)
```

`ipalib/constants.py` gains these entries (the `schema` owner adds them):

* `container_windows = DN(('cn','windows'),('cn','etc'))`
* `container_winpolicy = DN(('cn','policies'),('cn','windows'),('cn','etc'))`
* `container_winlocalgroupmap = DN(('cn','localgroupmaps'),('cn','windows'),('cn','etc'))`
* `container_winenrolltoken = DN(('cn','enrolltokens'),('cn','windows'),('cn','etc'))`
* `container_winkeys = DN(('cn','keys'),('cn','windows'),('cn','etc'))`

Default configuration (written with `default:`, so admin values survive upgrades):

```
fngWinHbacEnforce: TRUE            fngWinMachinePwdMaxAge: 30     fngWinCheckinInterval: 900
fngWinEnctypes: aes256-cts-hmac-sha1-96   fngWinEnctypes: aes128-cts-hmac-sha1-96
fngWinDefaultLogonDomain: $REALM   fngWinMaxLocalAccounts: 500    fngWinAccountGraceDays: 30
fngWinLapsEnabled: TRUE            fngWinLapsMaxAge: 30           fngWinLapsPostRevealRotation: 8
fngWinBitLockerEscrow: TRUE        fngWinEscrowMode: server       fngWinTokenMaxLifetime: 720
fngWinUpdateDns: FALSE
```

### 5.2 HBAC services and service group

The format follows `50-hbacservice.update` (`objectclass: ipahbacservice, ipaobject`; `ipauniqueid: autogenerate`).

| HBAC service (cn) | description | Kerberos service classes mapped (§11.3) |
|---|---|---|
| windows-logon | Windows interactive logon | `host`, `RestrictedKrbHost` |
| windows-rdp | Windows Remote Desktop (CredSSP/NLA) | `TERMSRV` |
| windows-smb | Windows SMB server | `cifs` |
| windows-http | HTTP services on Windows (IIS, WinRM over the HTTP SPN) | `HTTP` |
| windows-winrm | WinRM with the WSMAN SPN | `WSMAN` |

The service group is `cn=windows,cn=hbacservicegroups,cn=hbac,$SUFFIX` (objectClasses `ipaobject, ipahbacservicegroup, nestedGroup, groupOfNames, top`; description "Windows integration services") and contains all five services. No HBAC rule is added: the existing `allow_all` covers Windows unless the admin disables it.

### 5.3 Enrollment service identity and LDAPI autobind

* The update file creates `uid=fng-winenroll,cn=sysaccounts,cn=etc,$SUFFIX` with `default:` lines. It has no `userPassword`, so no simple bind is possible.
* The update plugin `update_fng_windows` (`ipaserver/install/plugins/update_fng_windows.py`, run through `plugin: update_fng_windows` at the end of the update file) runs on every server on install, replica install and upgrade, with Directory Manager rights. It MUST:
  1. Create or update `cn=fng-winenroll,cn=auto_bind,cn=config` with `objectClass: top, nsLDAPIFixedAuthMap`, `uidNumber`/`gidNumber` = `constants.IPAAPI_USER.uid` / `IPAAPI_GROUP.gid`, and `nsslapd-authenticateAsDN: uid=fng-winenroll,cn=sysaccounts,cn=etc,$SUFFIX`. It then calls `ipaserver.install.ldapupdate.run_ldapi_reload_task(conn)`. The logic mirrors `service.add_autobind_entry`.
  2. Generate the initial keys if no `fngWinKey` with the given purpose exists:
     * an escrow key (EC P-384) when `fngWinEscrowMode` is `server`
     * an enrollment signing key (EC P-256)

     It stores them as `cn=<kid>,cn=keys,…` and sets `fngWinEscrowKeyId` / `fngWinEnrollKeyId` if they are absent. `kid` is the RFC 7638 JWK thumbprint (SHA-256, base64url).
  3. Be idempotent and never replace an existing key or kid.
* Concurrent first upgrades on two servers can create two keys of the same purpose. This is harmless: all keys stay valid for verification and decryption, and the single-valued kid attribute converges by replication.

### 5.4 Capability markers in `cn=masters`

These are written with `$FQDN` substitution, following the pattern of `kdcproxy-enable.uldif`. Every freeipa-ng ≥ 5.0 server gets them; 4.x servers never do.

```
dn: cn=KDC,cn=$FQDN,cn=masters,cn=ipa,cn=etc,$SUFFIX
addifexist:ipaConfigString: fngWindowsHbac

dn: cn=HTTP,cn=$FQDN,cn=masters,cn=ipa,cn=etc,$SUFFIX
addifexist:ipaConfigString: fngWindowsApi
```

`addifexist:` (not `default:` + `add:`) is used so that the update never creates a service entry without the `startOrder` that `ldap_configure()` writes only on creation. On install, replica install and upgrade the updates run after the KDC and HTTP service entries exist, so the result is the same (§19.1 S-3).

### 5.5 Privileges and roles (the `schema` owner creates the entries)

Privileges (`objectClass: top, groupofnames, nestedgroup`; names are exact and referenced by `default_privileges` in the plugins):

| Privilege | Purpose |
|---|---|
| Windows Host Administrators | Create, modify, delete and disable Windows hosts; read check-in data |
| Windows Policy Administrators | Manage restricted Windows policies |
| Windows Policy Administrators (Unrestricted) | Manage unrestricted policies and set `fngWinPolicyUnrestricted` |
| Windows Local Group Administrators | Manage local group maps |
| Windows Enrollment Administrators | Mint, read and revoke enrollment tokens; rotate the enrollment signing key |
| Windows Configuration Administrators | Modify `cn=windows,cn=etc`; rotate the escrow key; switch the escrow mode |
| Windows LAPS Readers | Reveal LAPS passwords; request LAPS rotation |
| Windows BitLocker Recovery Readers | Reveal BitLocker recovery passwords |
| Windows Enrollment Agent | Internal; granted only to `uid=fng-winenroll` |

Roles (`cn=…,cn=roles,cn=accounts,$SUFFIX`; membership is added to the privilege entries as in `45-roles.update`):

| Role | Privileges | Default members |
|---|---|---|
| Windows Administrator | Windows Host Administrators, Windows Policy Administrators, Windows Local Group Administrators, Windows Enrollment Administrators, Windows Configuration Administrators, **Host Administrators** (existing), **Host Group Administrators** (existing) | none |
| Windows Helpdesk | Windows LAPS Readers, Windows BitLocker Recovery Readers | none |
| Windows Enrollment Service | Windows Enrollment Agent | `uid=fng-winenroll,cn=sysaccounts,cn=etc,$SUFFIX` |

"Windows Policy Administrators (Unrestricted)" is deliberately in no role.

The separate update file `install/updates/91-fng-windows-post.update` adds `member: cn=Windows Enrollment Agent,cn=privileges,cn=pbac,$SUFFIX` to the existing permission `cn=System: Modify Hostgroup Membership,cn=permissions,cn=pbac,$SUFFIX`. This is used only for token hostgroups (§7.3.4). It cannot live in `76-fng-windows.update`, because on a fresh install that managed permission is created only by `update_managed_permissions` in `90-post_upgrade_plugins.update` (§19.1 S-1). The permission's target filter excludes `ipaservers`.

Following `91-admins-privileges.update` (`enforce_managed_permissions`), `cn=admins` is a direct member of every Windows privilege except Windows Enrollment Agent, including Windows Policy Administrators (Unrestricted). Admins already hold these rights through the root ACI; `admins` is put in no Windows role (§19.1 S-4).

### 5.6 Indexes, referential integrity and memberOf

* Indexes (`nsIndexType: eq`) on `fngWinDeviceId` and `fngWinNetbiosName`. The format follows `20-indices.update`.
* `referint-membership-attr: fngWinEnrollTokenHostgroup` is added to `cn=referential integrity postoperation,cn=plugins,cn=config`. This is additive and follows `25-referint.update`.
* `memberUser` and `memberHost` are already covered by memberOf, referint and indexes. Policies and maps live under `$SUFFIX`, which is within `memberofentryscope`.

### 5.7 Raw ACIs (in the update file, `dn: $SUFFIX`, `add:aci:`)

Managed permissions cannot express deny rules or bind rules on a fixed DN. These four raw ACIs are therefore part of the update file:

```
A1 (targetattr = "fngWinKeyPrivate")(version 3.0; acl "Only the Windows enrollment service can access Windows private keys"; deny (read, search, compare, write) userdn != "ldap:///uid=fng-winenroll,cn=sysaccounts,cn=etc,$SUFFIX";)
A2 (target = "ldap:///cn=*,cn=keys,cn=windows,cn=etc,$SUFFIX")(version 3.0; acl "Only the Windows enrollment service can create or delete Windows keys"; deny (add, delete) userdn != "ldap:///uid=fng-winenroll,cn=sysaccounts,cn=etc,$SUFFIX";)
A3 (targetattr = "fngWinEscrowAudit")(version 3.0; acl "Only the Windows enrollment service can write the Windows escrow audit trail"; deny (write) userdn != "ldap:///uid=fng-winenroll,cn=sysaccounts,cn=etc,$SUFFIX";)
A4 (targetattr = "fngWinCheckinData || fngWinLapsBlob || fngWinBitLockerBlob || fngWinEscrowAudit || fngWinEnrollTokenDigest || fngWinKeyPrivate || fngWinPolicyItem || fngWinPolicyBundle")(version 3.0; acl "Deny read of Windows integration data for anonymous binds"; deny absolute (read, search, compare) userdn != "ldap:///all";)
```

Deny rules take precedence over the root ACI "Admin can manage any entry". These ACIs are not modified by any 4.x update, so they survive mixed-topology upgrades. Members of `admins` can still change ACIs; §15 explains why this is acceptable and how `offline` escrow mode covers that threat.

---

## 6. Authorization model

### 6.1 Identities

| Identity | How it authenticates | Used for |
|---|---|---|
| Admin or delegated user | Kerberos (Negotiate, S4U2Proxy to LDAP) | All CRUD and reveal commands; admin `winjoin` |
| Windows host `host/<fqdn>` | Kerberos from the agent (Negotiate) | `wincheckin`, `winhost_rotate_password`; self-service attribute writes |
| Windows host before join | LDAP simple bind as `fqdn=<fqdn>,cn=computers,…` with the OTP (inside the `/ipa/session/winjoin` handler) | OTP `winjoin` (key set and self attributes) |
| `uid=fng-winenroll` | LDAPI SASL/EXTERNAL autobind of the `ipaapi` uid/gid (§5.3) | Token redemption (host creation, keys, hostgroups, token consumption), token signing, escrow decryption, escrow audit, post-reveal rotation requests, reads for check-in computation, optional DNS updates |

**Invariant P1.** Only `ipaserver/plugins/winbase.py` may open the privileged connection (`winbase.privileged_ldap()` / `winbase.privileged_context()`). A unit test greps `ipaserver/` for `external_bind` and `privileged_ldap` and fails outside the allow-listed call sites:

* `winjoin.py` (token path; the `fngWinEnrolledVia` record and the realm data on every path)
* `winenrolltoken.py` (sign)
* `winescrow.py` (decrypt, audit)
* `wincheckin.py` (reads, DNS)
* `winconfig.py` (key rotation)

**Rationale (DW-7).** The `ipaapi` process can already read the RA agent key, which is realm-equivalent power. A scoped autobind identity therefore adds no new trust boundary. Compared with making enrollment tokens LDAP-bindable credentials, it keeps raw-LDAP bypass impossible: the token is validated only by server code, and every LDAP write is made by an identity that only that code can reach.

### 6.2 Managed permissions (in the plugin classes; the `api` owner)

Bind type `permission` unless noted. The location and target filter come from the object unless noted.

| Object / permission name | Rights | Attributes | Filter / location | Default privileges |
|---|---|---|---|---|
| winhost: System: Read Windows Host Inventory | read, search, compare; bindtype **all** | objectclass, fngwindeviceid, fngwinnetbiosname, fngwinjoinmode, fngwinosbuild, fngwinedition, fngwinagentversion, fngwinenrolledvia, fngwinmachinepwdlastset, fngwinmachinepwdmaxage, fngwinlastcheckin, fngwinagentaction | `(objectclass=fngwindowshost)`, cn=computers | - |
| winhost: System: Read Windows Host Check-in Data | read, search, compare | fngwincheckindata, fngwinlapsaccount, fngwinlapslastrotation, fngwinlapsappliedseq, fngwinlapsrotaterequested, fngwinescrowaudit | same | Windows Host Administrators, Windows LAPS Readers, Windows BitLocker Recovery Readers, Windows Enrollment Agent |
| winhost: System: Read Windows LAPS Password | read, search, compare | fngwinlapsblob | same | Windows LAPS Readers, Windows Enrollment Agent (the agent identity reads values for intake checks and pruning; it already holds the decryption key) |
| winhost: System: Read Windows BitLocker Recovery | read, search, compare | fngwinbitlockerblob | same | Windows BitLocker Recovery Readers, Windows Enrollment Agent |
| winhost: System: Request Windows LAPS Rotation | write | fngwinlapsrotaterequested | same | Windows LAPS Readers, Windows Host Administrators, Windows Enrollment Agent |
| winhost: System: Add Windows Hosts | add | - | same | Windows Host Administrators, Windows Enrollment Agent |
| winhost: System: Remove Windows Hosts | delete | - | same | Windows Host Administrators |
| winhost: System: Modify Windows Hosts | write | fngwinnetbiosname, fngwinmachinepwdmaxage, fngwinagentaction, krbprincipalname | same | Windows Host Administrators |
| winhost: System: Manage Windows Host Keytab | write | krbprincipalkey, krblastpwdchange, ipaprotectedoperation;write_keys | `(objectclass=fngwindowshost)` + `NOT_MEMBEROF_IPASERVERS` | Windows Host Administrators, Windows Enrollment Agent |
| winhost: System: Manage Windows Host Enrollment Password | write | userpassword | same as above | Windows Host Administrators |
| winhost: System: Windows Host Self-Service | write; bindtype **self** | fngwindeviceid, fngwinosbuild, fngwinedition, fngwinagentversion, fngwinmachinepwdlastset, fngwinlastcheckin, fngwincheckindata, fngwinagentaction, fngwinlapsaccount, fngwinlapslastrotation, fngwinlapsappliedseq, fngwinlapsrotaterequested, fngwinlapsblob, fngwinbitlockerblob, macaddress | `(objectclass=fngwindowshost)` | - |
| winhost: System: Modify Windows Hosts (Enrollment Agent) | write | fngwindeviceid, fngwinnetbiosname, fngwinjoinmode, fngwinosbuild, fngwinedition, fngwinagentversion, fngwinenrolledvia, fngwinmachinepwdlastset, nsosversion, nshardwareplatform, macaddress, userclass | same | Windows Enrollment Agent |
| winhost: System: Manage Windows Escrow Audit | write | fngwinescrowaudit | same | Windows Enrollment Agent |
| winhost: System: Read User SMB Attributes for Windows | read, search, compare | ipanthomedirectory, ipanthomedirectorydrive, ipantlogonscript, ipantprofilepath | location cn=users,cn=accounts; `(objectclass=ipantuserattrs)` | Windows Enrollment Agent |
| winhost: System: Update Windows Host Address Records | read, search, compare, write, add | arecord, aaaarecord, idnsname, objectclass | location cn=dns; `(objectclass=idnsrecord)` | Windows Enrollment Agent (only if §7.6.5 is implemented) |
| winhost: System: Read DNS Zones for Windows Host Address Records | read, search, compare | idnsname, idnszoneactive, idnsallowdynupdate, objectclass | target idnsname=*,cn=dns; `(objectclass=idnszone)` | Windows Enrollment Agent (zone lookup of §7.6.5; without it the address update is skipped) |
| winhost: System: Remove Unenrolled Windows Hosts | delete | - | `(objectclass=fngwindowshost)`, `(!(krblastpwdchange=*))` + `NOT_MEMBEROF_IPASERVERS` | Windows Enrollment Agent (cleanup of a half-created host after a failed token enrollment, §7.3.4 step 8; §19.2 A-3) |
| winconfig: System: Read Windows Configuration | read, search, compare; bindtype **all** | all `fngWindowsConfig` attributes, cn, objectclass | `(objectclass=fngwindowsconfig)`, cn=windows,cn=etc | - |
| winconfig: System: Modify Windows Configuration | write | all `fngWindowsConfig` attributes except fngwinescrowkeyid, fngwinenrollkeyid | same | Windows Configuration Administrators |
| winconfig: System: Manage Windows Key Selection | write | fngwinescrowkeyid, fngwinenrollkeyid | same | Windows Enrollment Agent |
| winconfig (non-object): System: Read IPA Masters for Windows Enrollment | read, search, compare | cn, objectclass, ipaconfigstring | `(objectclass=nscontainer)`, cn=masters,cn=ipa,cn=etc | Windows Enrollment Agent (computes servers and KDCs, §7.6.3; §19.2 A-3) |
| winconfig (non-object): System: Read Kerberos Realm Enctypes for Windows | read, search, compare | krbsupportedencsalttypes, krbdefaultencsalttypes | `(objectclass=krbrealmcontainer)`, cn=kerberos | Windows Enrollment Agent, Windows Configuration Administrators, Windows Host Administrators (realm check of §7.3.6; §19.2 A-3) |
| winkey (internal object, no commands): System: Read Windows Public Keys | read, search, compare; bindtype **all** | cn, objectclass, fngwinkeypurpose, fngwinkeypublic, fngwinkeycreated | `(objectclass=fngwinkey)`, cn=keys,cn=windows,cn=etc | - |
| winkey: System: Manage Windows Keys | read, search, compare, write, add, delete | cn, objectclass, description, fngwinkeypurpose, fngwinkeypublic, fngwinkeyprivate, fngwinkeycreated | same | Windows Enrollment Agent |
| winlocalgroupmap: System: Read Windows Local Group Maps | read, search, compare; bindtype **all** | all attributes of the class plus `ipaAssociation` | `(objectclass=fngwinlocalgroupmap)` | - |
| winlocalgroupmap: System: Add / Delete / Modify Windows Local Group Maps, System: Manage Windows Local Group Map Membership | add / delete / write (cn, description, ipaenabledflag, fngwinlocalgroupsid, fngwinlocalgroupname, fngwinlocalgroupauthoritative, usercategory, hostcategory) / write (memberuser, memberhost) | | same | Windows Local Group Administrators |
| winpolicy: System: Read Windows Policies | read, search, compare; bindtype **all** | all attributes (policies are readable by authenticated principals, like SYSVOL) | `(objectclass=fngwinpolicy)` | - |
| winpolicy: System: Add Windows Policies | add | - | `(&(objectclass=fngwinpolicy)(!(fngwinpolicyunrestricted=TRUE)))` | Windows Policy Administrators, Windows Policy Administrators (Unrestricted) |
| winpolicy: System: Delete Windows Policies | delete | - | same restricted filter | Windows Policy Administrators |
| winpolicy: System: Modify Windows Policies | write | cn, description, ipaenabledflag, fngwinpolicypriority, fngwinpolicyitem, fngwinpolicybundle, fngwinpolicybundledigest, fngwinpolicyrevision, usercategory, hostcategory, memberuser, memberhost | same restricted filter | Windows Policy Administrators |
| winpolicy: System: Manage Unrestricted Windows Policies | write, delete | the attributes above plus fngwinpolicyunrestricted | `(objectclass=fngwinpolicy)` | Windows Policy Administrators (Unrestricted) |
| winenrolltoken: System: Read Windows Enrollment Tokens | read, search, compare | all class attributes | `(objectclass=fngwinenrolltoken)` | Windows Enrollment Administrators, Windows Enrollment Agent |
| winenrolltoken: System: Add Windows Enrollment Tokens | add | - | same | Windows Enrollment Administrators |
| winenrolltoken: System: Remove Windows Enrollment Tokens | delete | - | same | Windows Enrollment Administrators |
| winenrolltoken: System: Consume Windows Enrollment Tokens | write | fngwinenrolltokenusesleft, fngwinenrolltokenredeemed | same | Windows Enrollment Agent |

Notes:

* The 389-ds target filter on **add** is evaluated against the new entry. A restricted policy admin therefore cannot add a policy with `fngWinPolicyUnrestricted=TRUE`, and the enrollment agent cannot add a non-Windows host.
* `winpolicy-add` never accepts the flag. It is set only with `winpolicy-mod --unrestricted=TRUE`, which needs the unrestricted permission.
* `ACI.txt` is regenerated (`makeaci`) by the `api` owner.
* Reads of users, groups, hostgroups, HBAC rules and services by `fng-winenroll` work through the existing bindtype-`all` permissions, because autobind sessions are authenticated.

---

## 7. API

### 7.1 Conventions

* **Plugin modules.** `ipaserver/plugins/windows.py` is the topic module (`__doc__` "Windows integration"); every other module sets `topic = 'windows'`. Helper modules without a `register` are allowed: the loader skips them with a debug message, like `baseldap.py`.
* **API version.** `IPA_API_VERSION_MINOR` in `VERSION.m4` goes from 257 to 258. `API.txt` and `ACI.txt` are regenerated.
  * Existing commands do not change.
  * The agent sends `"version": "2.258"`.
  * The server accepts newer minor versions from the agent with the usual warning.
* **Naming.** Attribute names in outputs are lowercase LDAP names, as elsewhere in IPA. CLI names are hyphenated (`--netbios-name`).
* **Agent-only commands.** `winjoin`, `wincheckin` and `winhost_rotate_password` set `NO_CLI = True` and use `Output('result', dict)` (no `summary` or `value`).
* **Logging.** No command or endpoint ever logs a password, OTP, token, recovery password, key or JWE plaintext. Only identifiers (`jti`, `kid`, `seq`, protector id prefix) may appear.
* **Time.** Timestamps on the wire are RFC 3339 UTC (`2026-10-23T10:00:00Z`). LDAP stores GeneralizedTime.
* **Canonical JSON.** `json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')`. Digests are `sha256:<lowercase hex>`.

### 7.2 Command catalogue

| Command (CLI) | Arguments / options | Output | Authorization |
|---|---|---|---|
| `winconfig-show` | `--all --raw --rights` | Config entry plus computed fields: `effective_kdcs`, `api_servers`, `realm_aes_sha1_supported`, `realm_aes_sha1_default` (from `cn=<REALM>,cn=kerberos`: `krbSupportedEncSaltTypes` / `krbDefaultEncSaltTypes`), `escrow_key` (public JWK), `enroll_key_kid` | read: all authenticated |
| `winconfig-mod` | `--kdc=FQDN*`, `--kdc-proxy-url=URL`, `--ntp-server=FQDN*`, `--enctypes={aes256-cts-hmac-sha1-96,aes128-cts-hmac-sha1-96}*`, `--machine-password-max-age=INT`, `--checkin-interval=INT`, `--hbac-enforce=BOOL`, `--default-logon-domain=STR`, `--max-local-accounts=INT`, `--account-grace-days=INT`, `--laps-enabled=BOOL`, `--laps-account=STR`, `--laps-max-age=INT`, `--laps-post-reveal-rotation=INT`, `--bitlocker-escrow=BOOL`, `--escrow-mode={server,offline}`, `--escrow-public-key=STR` (PEM SPKI P-384 or JWK; offline mode only), `--rotate-escrow-key` (Flag), `--rotate-enrollment-key` (Flag), `--token-max-lifetime=INT`, `--update-dns=BOOL`, `--agent-min-version=STR`, `--agent-update-version=STR`, `--agent-update-url=URL`, `--agent-update-sha256=ARCH:HEX*`, plus `--setattr/--addattr/--delattr` | Updated entry | Windows Configuration Administrators. The rotate flags also require Windows Enrollment Administrators (enrollment key). Key creation is done by `fng-winenroll`. |
| `winhost-add FQDN` | All `host-add` options (inherited), plus `--netbios-name=STR` and `--machine-password-max-age=INT` | As `host-add`, plus `randompassword` if `--random` | Host Administrators or Windows Host Administrators |
| `winhost-mod FQDN` | All `host-mod` options, plus `--netbios-name` (only while the host has no keytab; rewrites the short aliases), `--machine-password-max-age`, `--agent-action={resync,unjoin,rotate-password,rotate-laps}*` | Entry | Windows Host Administrators (and Host Administrators for host attributes) |
| `winhost-del FQDN...` | `--updatedns`, `--continue`, `--purge-escrow` (required when LAPS/BitLocker values exist) | Deleted list | Windows Host Administrators |
| `winhost-show FQDN` | `--all --raw --rights`, `--policy-status` | Entry plus computed: `has_keytab`, `has_password`, `enrollment_state` (`pending`, `joined`, `disabled`, `unjoined`), `laps_escrowed`, `bitlocker_protectors`, `checkin_state`, `checkin_ips`, `checkin_users`, `applied_policy_digest`, `policy_failures`. With `--policy-status`: `expected_policy_digest` and `policy_in_sync`. Secrets are never output. | read permissions §6.2 |
| `winhost-find [CRITERIA]` | `host-find` options, plus `--netbios-name`, `--device-id`, `--stale-checkin=HOURS`, `--stale-password=DAYS` | List | all authenticated (inventory) |
| `winhost-disable FQDN` | - | Like `host-disable`: keys removed, certificates revoked, services disabled. Escrow is kept. | Windows Host Administrators; certificate revocation additionally needs the rights `host-disable` needs today (Host Administrators) |
| `winenrolltoken-add` | `--desc`, `--fqdn=FQDN` **or** `--domain=DOMAIN*`, `--max-uses=INT` (1-1000, default 1), `--lifetime=HOURS` (default 24, ≤ `fngWinTokenMaxLifetime`), `--userclass=STR*`, `--hostgroup=HG*` | Entry (pk `cn` = jti) plus `token` (**returned once**), `expires`, `server`, `enroll_url`, `ca_sha256`, `msiexec_command` | Windows Enrollment Administrators. For each `--hostgroup` the caller must also have write access to `member` on that hostgroup (checked with effective rights; otherwise ACIError). |
| `winenrolltoken-find` | `--fqdn`, `--domain`, `--expired=BOOL`, `--exhausted=BOOL` | List (never the token) | Windows Enrollment Administrators |
| `winenrolltoken-show JTI` / `winenrolltoken-del JTI...` | - | Entry / deleted | same |
| `winlocalgroupmap-add NAME` | `--sid=SID` **or** `--group-name=STR`, `--desc`, `--usercat=all`, `--hostcat=all`, `--authoritative=BOOL` | Entry | Windows Local Group Administrators |
| `winlocalgroupmap-{mod,del,find,show,enable,disable}` | `mod`: the add options and `--rename`; the rest as hbacrule | Entry / list | same (read: all) |
| `winlocalgroupmap-{add,remove}-{user,host}` | `--users --groups` / `--hosts --hostgroups` | Entry plus `failed`, `completed` | same |
| `winpolicy-add NAME` | `--desc`, `--priority=INT` (0-65535, default 1000), `--usercat=all`, `--hostcat=all` | Entry | Windows Policy Administrators |
| `winpolicy-mod NAME` | `--desc`, `--priority`, `--usercat`, `--hostcat`, `--unrestricted=BOOL`, `--rename` | Entry | Restricted or unrestricted admin per §6.2 |
| `winpolicy-{del,find,show,enable,disable}` | `show`: `--items` (all items, expanded presets marked); `find`: `--priority`, `--unrestricted` | Entry / list | same (read: all) |
| `winpolicy-{add,remove}-{user,host}` | as hbacrule | Entry plus `failed`, `completed` | same |
| `winpolicy-add-item NAME` | `--item=JSON*` | Entry plus `item_ids` | same; the item class decides whether the policy must be unrestricted (§8.4) |
| `winpolicy-remove-item NAME` | `--item-id=ID*` | Entry | same |
| `winpolicy-import-bundle NAME` | `bundle` (Bytes; CLI `--in=FILE` through `ipaclient/plugins/winpolicy.py`), `--replace` (drop items whose `origin` is a bundle first), `--ignore-unsupported`, `--scope={machine,user}` (only for a bare `Registry.pol`) | Entry plus `items_added`, `warnings`, `bundle_digest` | same |
| `winpolicy-export-bundle NAME` | `--original` (return the stored ZIP; default: a ZIP generated from the items), CLI `--out=FILE` | `bundle` (Bytes), `bundle_digest` | read |
| `winpolicy-resultant HOST` | `--user=UID`, `--all` | §8.6 result | read (policies are readable by all authenticated principals) |
| `winlaps-show HOST` | `--all` (history), `--reason=STR`, `--envelope` (return the JWE; required in offline mode) | `account`, `password` (server mode), `seq`, `escrowed_at`, `applied`, and `history[]` with `--all` | Windows LAPS Readers (ACI read of `fngWinLapsBlob` as the caller) |
| `winlaps-rotate HOST` | - | `rotate_requested_at` | Windows LAPS Readers / Windows Host Administrators |
| `winbitlocker-show HOST` | `--key-id=HEX` (prefix, at least 8 hex digits), `--volume=GUID`, `--reason`, `--envelope` | `keys[]`: `volume`, `drive`, `protector_id`, `recovery_password`, `escrowed_at` | Windows BitLocker Recovery Readers |
| `winjoin FQDN` (NO_CLI) | §7.3 | §7.3.6 | §7.3 |
| `wincheckin` (NO_CLI) | §7.6 | §7.6 | caller is `host/<fqdn>` of a `fngWindowsHost` entry |
| `winhost_rotate_password` (NO_CLI) | `machine_password` (Password) | `kvno`, `enctypes`, `machine_password_last_set` | same as `wincheckin` |

`winhost` is an `LDAPObject` subclass of `host`:

* `object_class = host.object_class + ['fngwindowshost']`, so `winhost-find` only finds Windows hosts.
* `permission_filter_objectclasses = ['fngwindowshost']`.
* Its own `managed_permissions` (never inherited from `host`).
* `default_attributes` extended with the non-secret Windows attributes.

`winhost_add` is a single LDAP add: it subclasses `host_add` (or composes its pre-callback) so that the object class is present at add time. Implementing it as a two-step "add, then modify the objectClass" is forbidden, because delegated admins lack `objectclass` write. `fngWinLapsBlob`, `fngWinBitLockerBlob` and `fngWinKeyPrivate` are `no_option`, `no_output` params (or excluded from all outputs).

**Windows SPN alias set** (constant `WINDOWS_SPN_CLASSES` in `winbase.py`; final set after **[VERIFY T-02/T-03/T-08]**):

* Canonical name: `host/<fqdn>`.
* FQDN aliases: `RestrictedKrbHost/<fqdn>`, `TERMSRV/<fqdn>`, `cifs/<fqdn>`, `HTTP/<fqdn>`, `WSMAN/<fqdn>`.
* Short-name aliases, where `<short>` is the lowercase NetBIOS name: `host/<short>`, `RestrictedKrbHost/<short>`, `TERMSRV/<short>`, `cifs/<short>`, `WSMAN/<short>`.

All are `@REALM` and are added in the same add. A uniqueness violation on `krbPrincipalName` maps to `DuplicateEntry` with the message "NetBIOS name or service principal already in use".

NetBIOS defaulting: `upper(first label)` if it is valid, otherwise the request is an error and `--netbios-name` is required. No silent truncation.

### 7.3 `winjoin`: enrollment

#### 7.3.1 Transport

| Path | Endpoint | Credential |
|---|---|---|
| OTP | `POST https://<server>/ipa/session/winjoin` | `auth.type = "otp"`, `auth.otp` |
| Token | `POST https://<server>/ipa/session/winjoin` | `auth.type = "token"`, `auth.token` (compact JWS) |
| Admin | `POST https://<server>/ipa/json`, method `winjoin/1` | `Authorization: Negotiate` (admin's ticket) |

The session endpoint is a `Backend` plugin `winjoin_session` in `ipaserver/plugins/winjoin.py` with `key = '/session/winjoin'`, mounted through `api.Backend.wsgi_dispatch.mount()` (pattern: `rpcserver.change_password`).

* It accepts only `POST`, `Content-Type: application/json`, a body of at most 64 KiB, and a valid `Referer` (`check_referer`).
* `install/share/ipa.conf.template` gets this block, and its `VERSION` goes from 41 to 42 (`api` owner; shared file, §17.3):

  ```
  # freeipa-ng Windows agent enrollment (OTP / enrollment token)
  <Location "/ipa/session/winjoin">
    Satisfy Any
    Require all granted
  </Location>
  ```

Request body (session endpoint):

```json
{"auth": {"type": "token", "token": "<compact JWS>"},
 "params": {"fqdn": "ws042.corp.example", "netbios_name": "WS042",
            "device_id": "4C4C4544-0042-3510-8051-B4C04F4D3233",
            "os_version": "Windows 11 Enterprise 24H2", "os_build": "10.0.26100.2314",
            "edition": "Enterprise", "arch": "x64", "agent_version": "1.0.0",
            "macaddress": ["AA:BB:CC:DD:EE:FF"],
            "machine_password": "<120 chars [A-Za-z0-9]>"},
 "version": "2.258"}
```

The response envelope mirrors JSON-RPC: `{"result": {...}, "error": null|{"code": int, "name": str, "message": str, "data": {...}}, "id": null, "principal": null, "version": "<server version>"}`. HTTP status is 200 for both results and errors, 400 for a malformed request, and 403 for a bad `Referer`.

`winjoin` options (`API.txt`):

| Option | Type | Notes |
|---|---|---|
| `fqdn` | Str, argument | Lowercase; at least two labels |
| `netbios_name` | Str, optional | See the NetBIOS rule in §7.2 |
| `device_id` | Str | Required |
| `os_version` | Str | Written to `nsOsVersion` |
| `os_build` | Str | |
| `edition` | Str | |
| `arch` | StrEnum `x64`, `arm64` | Written to `nsHardwarePlatform` |
| `agent_version` | Str | |
| `macaddress` | Str, multi, ≤ 16 | |
| `machine_password` | Password, optional | 64-256 characters `[A-Za-z0-9]`. If omitted, the server generates 120 characters with `secrets.choice` and returns them once. |
| `rejoin` | Flag | Admin path only |

The `auth` object is **not** a command option. The endpoint authenticates, then executes `api.Command.winjoin(...)` in-process. It passes the authentication result through a thread-local `context.fng_winjoin_auth` (a `WinJoinAuth(kind, …)` instance), which the wire cannot set.

* Without that context attribute, `winjoin` requires a Kerberos-authenticated **user** caller (`context.principal` is a user principal). Host or service principals are refused with `ACIError`.

#### 7.3.2 OTP path

1. The endpoint looks up `fqdn=<fqdn>,cn=computers,…` and simple-binds as that DN with `auth.otp` on a fresh LDAPI connection (pattern: `change_password`). On failure it returns `InvalidCredentials`, with no distinction between an unknown host and a wrong OTP.
2. The entry MUST have `objectClass: fngWindowsHost` and no keys (`has_keytab` false). Otherwise it returns `HostNotEnrollable`.
3. The endpoint installs the host-bound connection as `context.ldap2` for the command (`winbase.bound_context(conn)`) and runs `winjoin` with `kind="otp"`.
4. The command performs the steps in §7.3.6 as the host identity:
   * key set through the getkeytab extop, allowed by "Entities are allowed to rekey managed entries" because `managedby` is the host itself
   * self-service attributes
   * the extop itself removes `userPassword` and sets `enrolledBy`, as `ipa-join` does
5. Aliases, the NetBIOS name and hostgroups come from `winhost-add` and are not changed. A `netbios_name` in the request MUST equal the stored `fngWinNetbiosName` (`ValidationError` otherwise).

#### 7.3.3 Enrollment token format

The token is a compact JWS (RFC 7515), signed with ES256 by the realm enrollment key (`fngWinEnrollKeyId`) using `python3-jwcrypto` (already a server dependency).

Protected header: `{"alg":"ES256","typ":"fng-enroll+jwt","kid":"<kid>"}`

Payload:

```json
{"iss": "https://ipa1.corp.example/ipa", "srv": "ipa1.corp.example", "aud": "fng-winjoin",
 "jti": "2f1c6c1e-6c55-4d6a-9d73-0b3c9c3f6a10", "iat": 1792749600, "nbf": 1792749600, "exp": 1792836000,
 "realm": "CORP.EXAMPLE", "sub": "*", "dom": ["corp.example"], "max": 25,
 "ucl": ["windows-std"], "hg": ["windows-workstations"], "ca": "sha256:<hex of IPA CA cert DER>"}
```

* `sub` is an exact FQDN or `*`. With `*`, the joined FQDN MUST be exactly one label below one of `dom`, and each `dom` MUST be an IPA realm domain (`realmdomains-show`).
* `hg` is informational: the LDAP entry is authoritative.
* `ca` is the pin the agent uses for trust bootstrap (§13.4).

Minting (`winenrolltoken-add`, admin-authenticated):

1. Through `fng-winenroll`, the server reads the private signing key and signs the payload.
2. The caller adds the token entry `cn=<jti>,cn=enrolltokens,…` **as itself**, in one LDAP add that already carries `fngWinEnrollTokenDigest = sha256(compact token)`; the ACI on add is the authorization, and nobody has write access to the digest afterwards (§19.2 A-1). The entry carries:
   * `fngWinEnrollTokenSubject`, `associatedDomain*`, `fngWinEnrollTokenExpiry`
   * `fngWinEnrollTokenMaxUses` = `fngWinEnrollTokenUsesLeft` = `max`
   * `fngWinEnrollTokenServer` = this server
   * `userClass*`, `fngWinEnrollTokenHostgroup*`, `fngWinEnrollTokenCreator`, `fngWinEnrollTokenDigest`
3. The token is returned once, together with `enroll_url` (the full `https://<server>/ipa/session/winjoin` URL; the agent uses only its host part), `ca_sha256` (plain hex; the token's `ca` claim carries the `sha256:` prefix) and `msiexec_command`.
4. Expired entries older than 7 days are deleted opportunistically, as the caller.

#### 7.3.4 Token redemption (strict single use)

The order is normative. Every failure before step 6 leaves the token unconsumed.

1. Decode the header. Reject unless `alg=ES256`, `typ=fng-enroll+jwt` and the `kid` exists.
2. Through `fng-winenroll`, fetch the public key and verify the signature. Check `aud`, `realm`, and `nbf ≤ now+120 s`, `exp > now−120 s`.
3. If `srv` ≠ this server's FQDN, return `TokenWrongServer` with `data.server = srv`. The agent retries against that server. Only the home server consumes tokens, so concurrent redemptions on two replicas cannot both succeed. If the home server is removed, its tokens become unusable; this is documented.
4. Read `cn=<jti>,…`. Missing → `InvalidCredentials`. Compare `fngWinEnrollTokenDigest` in constant time (mismatch → `InvalidCredentials`). Check that the entry's claims equal the token's claims; LDAP wins on any difference, and a difference is treated as `InvalidCredentials`.
5. Validate the request against the claims (everything the command would reject is checked here, before the token is consumed; §19.6 R-1, R-2):
   * a valid host name, not reserved (`ipa-ca.<domain>`; `NotAllowedByToken`), and the FQDN rule from §7.3.3
   * the NetBIOS name is `upper(first label)`; a different `netbios_name` is `NotAllowedByToken`, because the NetBIOS name decides the short-name SPNs (§7.2) and the token only authorizes its FQDN
   * printable-ASCII `os_build` and `agent_version` (IA5String attributes)
   * **the host entry does not exist** (tokens never re-key existing hosts; `HostExists`)
   * every hostgroup still exists
6. Consume with a compare-and-swap on the home server: `modify: delete fngWinEnrollTokenUsesLeft: <n>; add fngWinEnrollTokenUsesLeft: <n-1>`, with `n ≥ 1`. `NO_SUCH_ATTRIBUTE` means a concurrent use: re-read once, and if 0 is left return `TokenConsumed`. Append `fngWinEnrollTokenRedeemed: <fqdn> <now> <server>`.
7. Install the privileged connection as `context.ldap2` (`winbase.privileged_context()`, with `context.principal = 'fng-winenroll@<REALM>'`) and run `winjoin` with `kind="token"`.
   * The host is created (`host_add` semantics through `winhost_add` logic: `force=True` (no DNS check), `managedby` = self, `fngwindowshost`, aliases, `userClass` from the token).
   * Keys are set, then the host is added to the token's hostgroups.
8. If step 7 fails: delete the host entry only if **this request** created it and it has no keys. Refund (best effort, CAS `n-1 → n`) only if no keys were set; once the host is keyed the use is spent, otherwise one single-use token could enroll any number of hosts (§19.6 R-2).

#### 7.3.5 Admin path

The admin runs `fng-agent.exe enroll --admin <principal>` (§13.4), which calls `winjoin/1` on `/ipa/json` with the admin's ticket. The command runs as the admin:

* It creates the host if it is missing; this needs `System: Add Hosts` or `System: Add Windows Hosts`.
* If the host exists without `fngWindowsHost`, it returns `HostNotEnrollable`.
* If a Windows host exists with keys and `rejoin` is not set, it returns `DuplicateEntry`.

Admins with OTP or other non-password `ipaUserAuthType` cannot use this path: the agent's Kerberos client does not do FAST/OTP. They use `winhost-add --random` plus the OTP path.

#### 7.3.6 Common server actions and response

Performed by the `winjoin` command:

1. Set the keys of `host/<fqdn>` with `winbase.set_keys_from_password(conn, principal, password, enctypes)`. Enctypes are `fngWinEnctypes` (always ⊆ the aes-sha1 types; RC4 is never requested).
   * The helper encodes `GetKeytabControl.newkeys` (`asn1/asn1c/ipa.asn1`, explicit tags) with pyasn1, calls extended operation `2.16.840.1.113730.3.8.10.5`, and decodes `GKReply.newkvno`.
   * The returned key material MUST be discarded immediately and never logged.
   * A golden-bytes unit test pins the encoding against the asn1c encoder output.
   * If the realm's `krbSupportedEncSaltTypes` lacks `aes256-cts-hmac-sha1-96:normal` or `aes128-cts-hmac-sha1-96:normal`, fail with `ValidationError("realm does not allow AES-SHA1 keys required by Windows")`.
2. Write `fngWinDeviceId`, `fngWinOSBuild`, `fngWinEdition`, `fngWinAgentVersion`, `fngWinMachinePwdLastSet=now`, `nsOsVersion`, `nsHardwarePlatform` and `macAddress`. On the OTP path the host writes them (self-service); on the token **and admin** paths `fng-winenroll` writes them, because delegated Windows Host Administrators have no write access to the inventory attributes (§6.2; §19.2 A-2). `fngWinEnrolledVia` is always written by `fng-winenroll`, so a host cannot forge its enrollment record; hosts have no write access to it.
3. Return the following. The realm data (servers, KDCs, CA chain, configuration) is computed through the privileged read connection on every path, as in `wincheckin`, because a host or delegated admin may not be able to read `cn=masters`.

```json
{"fqdn": "ws042.corp.example", "netbios_name": "WS042", "realm": "CORP.EXAMPLE",
 "domain": "corp.example", "realm_domains": ["corp.example"],
 "host_principal": "host/ws042.corp.example@CORP.EXAMPLE", "aliases": ["…"],
 "kvno": 1, "enctypes": ["aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96"],
 "machine_password": "<only if server-generated>",
 "machine_password_last_set": "2026-10-23T10:00:00Z",
 "servers": ["ipa1.corp.example", "ipa2.corp.example"],
 "kdcs": ["ipa2.corp.example", "ipa1.corp.example"], "kpasswd": ["ipa2.corp.example", "ipa1.corp.example"],
 "kdc_proxy": null, "ntp": [], "ca_chain_pem": "-----BEGIN CERTIFICATE-----…",
 "checkin_interval": 900, "default_logon_domain": "CORP.EXAMPLE",
 "realm_flags": ["tcpsupported"], "api_version": "2.258", "enrolled_via": "token"}
```

Every field except `kvno`, `machine_password` and `enrolled_via` is also returned by `wincheckin` (`realm` section), so an agent that lost the response can recover after proving the password (§13.4).

#### 7.3.7 Errors

The session endpoint returns `error.name` from this list:

* `InvalidCredentials`, `TokenExpired`, `TokenConsumed`, `TokenWrongServer` (`data.server`)
* `HostExists`, `HostNotEnrollable`, `NotAllowedByToken`
* `ValidationError` (`data.name`, `data.error`), `RealmEnctypes`, `InternalError`

The `/ipa/json` admin path returns standard `ipalib.errors` (`ACIError`, `DuplicateEntry`, `ValidationError`, `NotFound`). New `ipalib/errors.py` classes MUST NOT be added. The endpoint logs `kind`, `jti`, `fqdn`, `REMOTE_ADDR` and the outcome at INFO.

### 7.4 `winhost_rotate_password` (NO_CLI, host-authenticated)

* The caller MUST be `host/<fqdn>@REALM` of a `fngWindowsHost` entry; the FQDN comes from `context.principal`, never from parameters.
* The command refuses if `fngWinMachinePwdLastSet` is less than 10 minutes ago (`ValidationError`, `data.name = "machine_password"`).
* It sets keys through §7.3.6 step 1 **on the caller's own connection**, allowed by "Entities are allowed to rekey themselves", and self-writes `fngWinMachinePwdLastSet`.
* Result: `{"kvno": int, "enctypes": [...], "machine_password_last_set": "..."}`.
* The server does not keep old keys (DW-10).

### 7.5 `winlaps-*`, `winbitlocker-show`: see §10.5.

### 7.6 `wincheckin` (NO_CLI, host-authenticated)

#### 7.6.1 Options

| Option | Type | Notes |
|---|---|---|
| `agent_version`, `os_version`, `os_build`, `edition` | Str | |
| `arch` | StrEnum | |
| `state` | StrEnum `enrolling`, `operational`, `degraded`, `unjoined` | |
| `report` | Dict, ≤ 32 KiB as canonical JSON | `{"uptime_s": int, "ip_addresses": [≤32], "logged_on_users": [≤64], "applied": {"policy_digest": str, "accounts_digest": str, "groups_digest": str, "applied_at": str, "failures": [≤100 {"key": str, "id": str, "error": str(≤512)}]}, "laps": {"applied_seq": int}, "machine_password_last_set": str, "errors": [≤20 str]}` |
| `have` | Dict | `{"accounts": digest, "local_groups": digest, "policy": digest, "realm": digest}` |
| `laps_envelope` | Str, optional | One JWE |
| `bitlocker_envelopes` | Str, multi, ≤ 64 | |

#### 7.6.2 Processing (caller = host H)

1. Resolve H from `context.principal`. It must have `fngWindowsHost` and must not be disabled.
2. Escrow intake (§10.3, §10.4): validate and store the envelopes as the host (self-service), and prune.
3. Compute (privileged read connection, deterministic):
   * the realm section (§7.6.3)
   * accounts (§12.1)
   * local groups (§12.3)
   * policy (§8.6, machine plus per-user for the provisioned users)
   * LAPS and BitLocker directives
   * agent update
   * actions (`fngWinAgentAction`)
4. Self-write inventory attributes and `fngWinCheckinData`. The report is stored as received plus `received_at` and `server`. To limit replication churn, write `fngWinLastCheckin` only if the stored value is older than 30 minutes or any other written value changed. Current values (stored report, escrow values, `seq`) are read through the privileged read connection, because the host cannot read its own check-in data or escrow attributes; writes still go through the host's own connection.
5. If the report says `applied` for an action, clear that action, as the host.
6. Optional DNS update (§7.6.5).

#### 7.6.3 Response

Sections whose digest equals `have.<section>` are returned as `{"digest": d, "unchanged": true}`.

```json
{"server_time": "2026-10-23T10:00:00Z", "server": "ipa1.corp.example",
 "realm": {"digest": "sha256:…", "realm": "CORP.EXAMPLE", "domain": "corp.example",
           "realm_domains": ["corp.example"], "servers": ["…"], "kdcs": ["…"], "kpasswd": ["…"],
           "kdc_proxy": null, "ntp": [], "enctypes": ["aes256-cts-hmac-sha1-96","aes128-cts-hmac-sha1-96"],
           "default_logon_domain": "CORP.EXAMPLE", "realm_flags": ["tcpsupported"],
           "ca_chain_pem": "…", "checkin_interval": 900, "netbios_name": "WS042"},
 "accounts": {"digest": "sha256:…", "truncated": false, "grace_days": 30,
              "users": [{"uid": "jdoe", "local_name": "jdoe", "principal": "jdoe@CORP.EXAMPLE",
                         "cn": "John Doe", "ipauniqueid": "…", "disabled": false,
                         "home_dir": "\\\\files.corp.example\\home\\jdoe", "home_drive": "H:",
                         "logon_script": null, "profile_path": null}]},
 "local_groups": {"digest": "sha256:…", "groups": [{"map": "rdp-users", "sid": "S-1-5-32-555", "name": null,
                  "authoritative": false, "members": ["jdoe"]}]},
 "policy": {"digest": "sha256:…", "machine": [ {"key": "…", "policy": "__baseline__", "item": {…}} ],
            "user_sets": {"sha256:…": [ {"key": "…", "policy": "…", "item": {…}} ]},
            "user_map": {"jdoe": "sha256:…"}},
 "machine_password": {"max_age_days": 30, "rotate_now": false},
 "laps": {"enabled": true, "account": null, "max_age_days": 30, "rotate_now": false,
          "escrow_kid": "…", "escrow_key": {"kty": "EC", "crv": "P-384", "x": "…", "y": "…", "kid": "…"},
          "max_seq": 17, "applied_seq": 17},
 "bitlocker": {"escrow": true, "escrow_kid": "…", "escrow_key": {…},
               "escrowed": [{"volume": "…", "protector_id": "{…}", "kid": "…", "ts": "…"}]},
 "agent": {"min_version": "1.0.0", "update": {"version": "1.0.3",
           "url": "https://repo.corp.example/fng-agent-1.0.3-x64.msi", "sha256": "…"}, "update_required": false},
 "actions": ["resync"]}
```

* `user_sets` deduplicates identical per-user resultants.
* Default `kdcs`:
  * Use `fngWinKdcList` if it is set.
  * Otherwise use every server whose `cn=KDC,cn=<fqdn>,cn=masters` entry has `ipaConfigString=enabledService` and `fngWindowsHbac`.
  * The order is rotated deterministically by `sha256(host fqdn)` to spread load.
* `kpasswd` is the first three KDCs. `servers` is every server whose `cn=HTTP,…` entry has `fngWindowsApi`.

#### 7.6.4 Size and performance bounds

* The response is at most 8 MiB.
* The server performs at most O(rules + groups) LDAP searches; group-member expansion is a single `memberOf` search.
* With 1,000 hosts and a 900 s interval, the expected load is about 1.1 requests per second.

#### 7.6.5 Optional DNS registration (SHOULD; off by default)

When `fngWinUpdateDns` is TRUE and the host's zone is IPA-managed with `idnsAllowDynUpdate` TRUE, `fng-winenroll` replaces the `aRecord` and `aAAARecord` values of the host's own owner name with the reported addresses. Constraints:

* only RFC 1918, ULA or global addresses (no link-local or loopback), at most 8 of each family
* only if the record entry holds no other record types
* an existing record entry is changed only if its `createTimestamp` is not older than the host entry's; a record that predates the host (for example `www`, enrollable with a wildcard token) belongs to something else and is never taken over (§19.6 R-4)
* PTR records are not managed in 5.0

---

## 8. Policy model and the effective-policy algorithm

### 8.1 Policy entry semantics

* A policy is a `fngWinPolicy` entry (RDN `ipaUniqueID`, `cn` is the name, renamable) with `ipaAssociation` membership:
  * `memberHost` (hosts or hostgroups) or `hostCategory=all`
  * `memberUser` (users or groups) or `userCategory=all`
* A policy is applicable to host H iff it is enabled and (`hostCategory=all` or `memberHost ∩ ({H.dn} ∪ H.memberOf) ≠ ∅`).
* Its **machine** items apply to H; the user dimension is irrelevant for machine items.
* Its **user** items apply to user U on H iff the policy is applicable to H and (`userCategory=all` or `memberUser ∩ ({U.dn} ∪ U.memberOf) ≠ ∅`).
* Nested hostgroups and groups are covered because the memberOf plugin flattens them.
* `fngWinPolicyRevision` is incremented by the server on every change to items, bundle or priority.

### 8.2 Item model (stored in `fngWinPolicyItem`, canonical JSON)

Common fields:

| Field | Rule |
|---|---|
| `id` | `^[a-z0-9][a-z0-9._-]{0,63}$`, unique in the policy. Assigned by the server (`i` + 8 hex) if absent. |
| `type` | Item type (§8.3) |
| `scope` | `machine` (default) or `user`, as allowed per type |
| `comment` | ≤ 256 characters |
| `origin` | Set by the server: `manual` or `bundle:<path>` |

Each item is at most 64 KiB, and a policy holds at most 2000 items (after preset expansion, at most 5000).

### 8.3 Item types (5.0)

| type | Fields | Scope | Class | Precedence key |
|---|---|---|---|---|
| `registry` | `key` (relative to the hive; no leading or trailing `\`; ≤ 512 characters; components 1-255; no NUL; `\\` collapsed), `name` (≤ 255; `""` is the default value), `action` ∈ {`set`, `set_if_absent`, `delete`, `delete_all_values`, `delete_key`, `create_key`}, `vtype` ∈ {`REG_SZ`, `REG_EXPAND_SZ`, `REG_MULTI_SZ`, `REG_DWORD`, `REG_QWORD`, `REG_BINARY`} (for `set` / `set_if_absent`), `data` (string; int 0..2^32-1 or 0..2^64-1; list of ≤ 256 strings; base64 ≤ 64 KiB) | machine (HKLM), user (HKCU) | restricted iff the key starts (case-insensitively) with `SOFTWARE\Policies\` or `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\`; otherwise unrestricted | `reg\|<scope>\|<lower key>\|<lower name>`. Key-level actions use name `*values` (`delete_all_values`) or `*key` (`delete_key`, `create_key`). |
| `secedit` | `section` ∈ {`System Access`, `Event Audit`, `Privilege Rights`, `Registry Values`}, `name`, `value` (string, raw INF value) | machine | `System Access` and `Event Audit`: restricted. `Privilege Rights` and `Registry Values`: unrestricted (except `Registry Values` under the two Policies prefixes). | `sec\|<section>\|<lower name>` |
| `audit` | `subcategory` (GUID `{0CCE92xx-69AE-11D9-BED3-505054503030}`, xx ∈ 10..4F), `name` (informational), `setting` ∈ {`none`, `success`, `failure`, `success_and_failure`} | machine | restricted | `aud\|<lower guid>` |
| `firewall` | `name` (`^[A-Za-z0-9 ._-]{1,128}$`), `direction` ∈ {`in`, `out`}, `action` ∈ {`allow`, `block`}, `protocol` ∈ {`tcp`, `udp`, `icmpv4`, `icmpv6`, `any`}, `local_ports` / `remote_ports` (`"80,443,5985-5986"`; tcp/udp only), `local_addresses` / `remote_addresses` (CIDR list or `LocalSubnet`, `DNS`, `DHCP`, `DefaultGateway`), `profiles` ⊆ {`private`, `public`, `domain`} (default all), `program` (optional absolute path), `service` (optional), `enabled` (default true), `description` | machine | restricted | `fw\|<lower name>` |
| `service` | `name` (`^[A-Za-z0-9_.-]{1,256}$`), `start` ∈ {`automatic`, `automatic_delayed`, `manual`, `disabled`}, `state` ∈ {`running`, `stopped`} (optional) | machine | unrestricted. Never allowed for `fng-agent`, `EventLog`, `RpcSs`, `RpcEptMapper`, `DcomLaunch`, `SamSs`, `LSM`, `Winmgmt`. | `svc\|<lower name>` |
| `certificate-trust` | `store` ∈ {`Root`, `CA`, `TrustedPublisher`, `TrustedPeople`}, `pem` (one certificate, ≤ 16 KiB; `Root` and `CA` require basicConstraints CA:TRUE) | machine | unrestricted | `crt\|<store>\|<sha256>` |
| `drive-map` | `letter` (`D:`-`Z:`), `unc` (`\\host\share[\path]`; host within the realm domains, otherwise unrestricted), `label` (optional), `persistent` (default false) | user | restricted (realm UNC) | `drv\|<upper letter>` |
| `browser-sso` (preset) | `domains` (default: realm domains as `*.d` and `d`), `delegate` (default false), `browsers` ⊆ {`edge`, `chrome`, `firefox`} (default all) | machine | restricted | expands to `registry` items |
| `ntlm-restrict` (preset) | `mode` ∈ {`audit`, `deny`}, `exceptions` (list of host patterns) | machine | restricted (curated) | expands to `registry` items |
| `inactivity-lock` (preset) | `seconds` (60-86400) | machine | restricted | expands to `registry` items |

Preset expansions (server-side, at resultant time, in `winpolicy.py`). Each expanded item gets the id `<preset-id>.<n>` and `origin: preset:<type>`.

* `browser-sso`:
  * `HKLM\SOFTWARE\Policies\Microsoft\Edge\AuthServerAllowlist` (REG_SZ, comma-joined); with `delegate`, also `AuthNegotiateDelegateAllowlist`
  * the same two values under `HKLM\SOFTWARE\Policies\Google\Chrome`
  * `HKLM\SOFTWARE\Policies\Mozilla\Firefox\Authentication\SPNEGO\<n>` (REG_SZ `1`..`n`) and `…\Authentication\Delegated\<n>`
* `ntlm-restrict`:
  * `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\RestrictSendingNTLMTraffic` (REG_DWORD 1 = audit, 2 = deny)
  * `…\MSV1_0\ClientAllowedNTLMServers` (REG_MULTI_SZ exceptions)
* `inactivity-lock`: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\InactivityTimeoutSecs` (REG_DWORD)

Reserved types `script`, `package`, `printer`, `admx` and `csp` are rejected with "not supported in freeipa-ng 5.0".

Hard blocklist: the server rejects these keys and the agent refuses them even if they arrive:

* `SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\` (owned by ksetup)
* `SOFTWARE\FreeIPA-ng\`
* `SYSTEM\CurrentControlSet\Services\fng-agent\`
* any key in the `SAM` or `SECURITY` hives

### 8.4 Restricted versus unrestricted policies

* A write (`winpolicy-add-item`, `winpolicy-import-bundle`) that results in at least one unrestricted item MUST fail with `ValidationError` unless the policy has `fngWinPolicyUnrestricted=TRUE`.
* Flagged policies are writable only through the unrestricted permission (ACI target filter, §6.2).
* The server re-validates the class of every stored item on every write.
* The class is enforced again on every read for a resultant (`winpolicy-resultant`, `wincheckin`): an unrestricted item in a policy without the flag is dropped with a warning. "System: Modify Windows Policies" lets restricted administrators write `fngWinPolicyItem` with plain LDAP, so write-time validation alone does not hold the boundary (§19.6 R-3).

### 8.5 Baseline virtual policy

The server synthesizes the policy `__baseline__` with priority −1 from `cn=windows,cn=etc` and the realm data, and includes it in the resultant:

* `registry` `HKLM SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters` `SupportedEncryptionTypes` REG_DWORD: 0x18 for both AES types, 0x10 for AES256 only, 0x08 for AES128 only.
* `registry` `HKLM SOFTWARE\Policies\Microsoft\Windows\System` `DefaultLogonDomain` REG_SZ, if configured.
* `registry` KDC proxy, if configured: `HKLM SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\KdcProxy\ProxyServers`, value name = the realm, data `<https <host>:443:KdcProxy />`. **[VERIFY T-07]**
* `registry` w32time, if `fngWinNtpServers` is set: `HKLM SOFTWARE\Policies\Microsoft\W32Time\Parameters` `NtpServer` = `"<s1>,0x8 <s2>,0x8"` and `Type` = `NTP`; and `…\W32Time\TimeProviders\NtpClient` `Enabled` = 1.
* `certificate-trust` `Root` for each IPA CA certificate (`cn=certificates,cn=ipa,cn=etc` with `ipaKeyTrust: trusted`).
* `secedit` `Registry Values` `MACHINE\System\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy` = `4,1`, whenever the resultant contains an `audit` item.

Baseline items cannot be overridden: they have the highest precedence. An admin item with the same precedence key as a baseline item is accepted, but it always loses: the resultant lists it under `overridden`, and the write that stores it returns a warning.

### 8.6 `winpolicy-resultant` algorithm (normative; shared with `wincheckin`)

```
resultant(H, U=None):
  A  = [p for p in enabled_policies() if applicable(p, H)]
  A.sort(key=(p.priority, casefold(p.cn)))               # lower priority number = higher precedence
  P  = [BASELINE(H)] + A
  machine, user, overridden, warnings = {}, {}, [], []
  for p in P:                                            # highest precedence first
    for it in expand_presets(p.items):
      if it.scope == 'machine':  tgt = machine
      elif U and user_applies(p, U):  tgt = user
      else: continue
      k = precedence_key(it)
      if k in tgt: overridden.append({key:k, policy:p.cn, winner:tgt[k].policy, item:it})
      else:        tgt[k] = {key:k, policy:p.cn, priority:p.priority, revision:p.revision, item:it}
  order = sorted by (path, op_rank, k) where op_rank: delete_key 0, create_key 1,
          delete_all_values 2, delete 3, set_if_absent 4, set 5; non-registry types by type then k
  digest(m) = sha256(canonical_json([[e.key, strip(e.item, {'id','origin','comment'})] for e in order(m)]))
```

`winpolicy-resultant` output:

```json
{"host": "ws042.corp.example", "user": "jdoe",
 "digest": {"machine": "sha256:…", "user": "sha256:…"},
 "policies": [{"cn": "__baseline__", "priority": -1, "revision": 0, "applies_machine": true, "applies_user": false},
              {"cn": "workstations", "ipauniqueid": "…", "priority": 100, "revision": 7, "applies_machine": true, "applies_user": true}],
 "machine": [{"key": "reg|machine|software\\policies\\microsoft\\edge|authserverallowlist", "policy": "workstations", "item": {…}}],
 "user": [], "overridden": [], "warnings": [],
 "agent": {"reported_digest": "sha256:…", "reported_at": "…", "failures": []}}
```

---

## 9. GPO bundle import and export (`ipaserver/plugins/winbundle.py`)

`winbundle.py` is pure Python with no LDAP or API access. The server is the only parser of these formats. All parsers are strict: any violation raises `ValueError` with the file and byte offset (or line), which the command maps to `ValidationError`. Unknown but harmless content produces warnings.

### 9.1 Container (ZIP) rules

| Limit | Value |
|---|---|
| Compressed size | ≤ 1 MiB |
| Entries | ≤ 64 |
| Uncompressed size per entry | ≤ 1 MiB |
| Uncompressed total | ≤ 4 MiB |
| Compression ratio per entry | ≤ 100:1 (checked while streaming; never trust the header sizes) |
| Methods | `stored`, `deflate` only |

* Rejected: encrypted entries, symlinks (Unix mode in `external_attr`), absolute paths, drive letters, `..` components, NUL in names, and duplicate paths after normalization (case-insensitive, `\` → `/`).
* Recognized prefixes, stripped in this order: `<{GUID}>/DomainSysvol/GPO/`, `DomainSysvol/GPO/`, `<{GUID}>/`, and none. This accepts the GPMC Backup and `LGPO.exe /b` layouts.
* Recognized files (case-insensitive):

  | File | Handling |
  |---|---|
  | `Machine/Registry.pol` | machine registry items |
  | `User/Registry.pol` | user registry items |
  | `Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf` | security template |
  | `Machine/Microsoft/Windows NT/Audit/audit.csv` | audit items |
  | `GPT.INI`, `Backup.xml`, `bkupInfo.xml`, `gpreport.xml`, `manifest.xml`, `comment.cmtx`, `Machine/comment.cmtx`, `User/comment.cmtx` | ignored |
  | Anything else (for example `Scripts/`, `Preferences/`, `Applications/`, `Adm/`, `User/Microsoft/…`) | unsupported: error unless `--ignore-unsupported`, then a warning |

* A bare file (not a ZIP) is accepted:
  * PReg magic → `Registry.pol` (needs `--scope`)
  * `[Unicode]` or `[Version]` header → `GptTmpl.inf`
  * CSV header → `audit.csv`
* The original ZIP is stored in `fngWinPolicyBundle` only if it is ≤ 1 MiB (always true after the checks).

### 9.2 Registry.pol (PReg)

* Size ≤ 1 MiB. Header: bytes `50 52 65 67` ("PReg") then uint32 LE version, which MUST be 1.
* Body: zero or more entries until EOF, each exactly `[` key `;` value `;` type `;` size `;` data `]`.
  * `[`, `;` and `]` are UTF-16LE code units (0x005B, 0x003B, 0x005D).
  * `key` and `value` are UTF-16LE strings terminated by U+0000.
  * `type` and `size` are uint32 LE.
  * `data` is `size` bytes.
  * Any other byte sequence, a truncated entry, or trailing garbage is an error with its offset.
* Limits: ≤ 10,000 entries; key ≤ 512 UTF-16 units; value name ≤ 255; `size` ≤ 64 KiB and ≤ the remaining bytes. Invalid surrogates are an error.
* Types:

  | Type | Rule |
  |---|---|
  | 0 REG_NONE | only for special names and key creation |
  | 1 REG_SZ, 2 REG_EXPAND_SZ | UTF-16LE; strip one trailing NUL; an interior NUL is an error |
  | 3 REG_BINARY | ≤ 64 KiB |
  | 4 REG_DWORD | size 4 |
  | 5 REG_DWORD_BIG_ENDIAN | size 4; converted to REG_DWORD |
  | 7 REG_MULTI_SZ | NUL-separated list, double-NUL terminated, ≤ 256 strings |
  | 11 REG_QWORD | size 8 |
  | 6, 8, 9, 10, other | error |

* Special value names (prefixes compared case-insensitively) map to item actions:

  | Value name | Item |
  |---|---|
  | `**del.<n>` | `delete` of `<n>` |
  | `**delvals.` | `delete_all_values` |
  | `**DeleteValues` | data is REG_SZ `"a;b;"`: one `delete` per name |
  | `**DeleteKeys` | data is REG_SZ `"k1;k2;"`: `delete_key` of `key\k` for each |
  | `**soft.<n>` | `set_if_absent` |
  | `**SecureKey` | ignored, with a warning |
  | empty name with REG_NONE and size 0 | `create_key` |
  | empty name with another type | `set` of the default value |
  | any other `**` name | error |

* Duplicate precedence keys within one file: the last one wins (Windows order) and a warning is issued.
* `Machine/` gives scope `machine`; `User/` gives scope `user`.

### 9.3 GptTmpl.inf

* Size ≤ 256 KiB. Encoding is detected by BOM: UTF-16LE (normal), UTF-8 with or without BOM, or ASCII. UTF-16BE is rejected. Line endings CRLF or LF. `;` starts a comment line.
* Syntax: `[Section]` headers; `name = value` with whitespace around `=` trimmed. Line continuation is not supported. Lines longer than 8 KiB and more than 5,000 lines are rejected.
* `[Version]` MUST contain `signature="$CHICAGO$"` (case-insensitive). `Revision` is ignored. `[Unicode]` is ignored.
* Sections:

  | Section | Handling |
  |---|---|
  | `System Access` | Allow-list: MinimumPasswordAge, MaximumPasswordAge, MinimumPasswordLength, PasswordComplexity, PasswordHistorySize, LockoutBadCount, ResetLockoutCount, LockoutDuration, AllowAdministratorLockout, RequireLogonToChangePassword, ForceLogoffWhenHourExpire, NewAdministratorName, NewGuestName, EnableAdminAccount, EnableGuestAccount, LSAAnonymousNameLookup. `ClearTextPassword` MUST be 0, otherwise error. Integer values or quoted strings. |
  | `Event Audit` | AuditSystemEvents, AuditLogonEvents, AuditObjectAccess, AuditPrivilegeUse, AuditPolicyChange, AuditAccountManage, AuditProcessTracking, AuditDSAccess, AuditAccountLogon; values 0-3 |
  | `Privilege Rights` | Name allow-list: every documented `Se*Privilege` and `Se*Right` constant. Value is a comma list of `*S-1-…` SIDs or local names without `,` `*`; empty is allowed. SIDs are recommended (a warning per name). |
  | `Registry Values` | `MACHINE\<path>\<value>=<type>,<data>`, type ∈ {1, 2, 3, 4, 7}; `<path>` follows the registry key rules |
  | `Service General Setting` | `"svc",<2\|3\|4>,"<SDDL>"` becomes a `service` item (start: 2 automatic, 3 manual, 4 disabled). The SDDL is ignored with a warning. |
  | `Kerberos Policy` | ignored with a warning (domain-controller only) |
  | `Group Membership`, `Registry Keys`, `File Security`, `Profile Description`, others | unsupported. Local group membership is owned by local group maps. |

* Duplicates: the last one wins, with a warning.

### 9.4 audit.csv

* Size ≤ 256 KiB, ≤ 1,000 data rows. Encoding UTF-8 (with or without BOM) or UTF-16LE with BOM. RFC 4180 quoting.
* Header (case-insensitive, exactly 7 columns): `Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value`.
* A row with `Policy Target` = `System`, a GUID in the allowed range and `Setting Value` 0-3 becomes an `audit` item: 0 `none`, 1 `success`, 2 `failure`, 3 `success_and_failure`.
  * A non-empty `Exclusion Setting` (per-user policy) is unsupported.
  * `Inclusion Setting` is informational.
* Rows whose `Subcategory` starts with `Option:`, and `Policy Target` `File` or `Registry` (global object-access SACLs), are unsupported.

### 9.5 Writers (export) and round trip

`winbundle.py` also writes all three formats:

* Registry.pol: header plus entries in resultant order. Delete actions are emitted with their `**` names.
* GptTmpl.inf: UTF-16LE with BOM, CRLF, `[Unicode]` and `[Version]` first.
* audit.csv: UTF-8 with BOM, CRLF.

Export is a ZIP with the `Machine/…` and `User/…` layout plus `GPT.INI` (`[General]\r\nVersion=<fngWinPolicyRevision>\r\n`). Unit tests require `parse(write(items)) == items` for every supported item and action, and golden-file tests use fixtures created with LGPO-compatible tooling (committed under `ipatests/test_ipaserver/data/winbundle/`).

---

## 10. LAPS and BitLocker escrow

### 10.1 Keys

| Purpose | Algorithm | Storage | Selected by |
|---|---|---|---|
| `escrow` | EC P-384, ECDH-ES (JWE) | `cn=<kid>,cn=keys,cn=windows,cn=etc`: public JWK in `fngWinKeyPublic`; in `server` mode also the PKCS#8 DER private key in `fngWinKeyPrivate` (ACI A1) | `fngWinEscrowKeyId` |
| `enroll-signing` | EC P-256, ES256 (JWS) | same container; always has a private key | `fngWinEnrollKeyId` |

* `kid` is the RFC 7638 thumbprint.
* Private keys are only ever loaded into server process memory, by code holding the privileged connection (P1).
* `ipa-backup` contains them. Backups are already realm-secret and this is documented.
* Rotation:
  * `winconfig-mod --rotate-escrow-key` makes `fng-winenroll` create a new key and switch the kid. Old escrow keys are **kept** so that old envelopes can still be decrypted. Agents re-escrow BitLocker passwords whose `kid` is not current (§10.4), and LAPS uses the new key at its next rotation.
  * `--rotate-enrollment-key` creates a new signing key and deletes signing keys that are not current and are older than `fngWinTokenMaxLifetime` + 1 day.
* `offline` mode:
  * `winconfig-mod --escrow-mode=offline --escrow-public-key=<PEM|JWK>` creates a public-only key entry and selects it.
  * Switching back to `server` creates a new server key; envelopes made under offline keys stay offline-only.

### 10.2 Envelope

The envelope is a JWE compact serialization (RFC 7516/7518).

Protected header:

```json
{"alg": "ECDH-ES", "enc": "A256GCM", "kid": "<escrow kid>", "epk": {"kty": "EC", "crv": "P-384", "x": "…", "y": "…"},
 "cty": "application/vnd.freeipa-ng.escrow+json",
 "fng": {"v": 1, "typ": "laps", "host": "ws042.corp.example", "huid": "<host ipaUniqueID>",
         "ts": "2026-10-23T10:00:00Z", "acct": "fngadmin", "seq": 18}}
```

* For BitLocker, `fng` instead carries `"typ": "bitlocker", "vol": "<volume GUID>", "drive": "C:", "pid": "{<protector GUID uppercase>}"`.
* Plaintext (canonical JSON):
  * LAPS: `{"acct": "fngadmin", "password": "…"}`
  * BitLocker: `{"pid": "{…}", "recovery_password": "123456-…-123456"}` (48 digits in 8 groups)
* The key-derivation function is Concat KDF with SHA-256 (RFC 7518 §4.6.2), `AlgorithmID` = `"A256GCM"`, empty `apu` and `apv`, `keydatalen` 256. The AAD is the ASCII of the base64url protected header, so the `fng` context is integrity-protected.
* At most 8 KiB per envelope.
* Implementations:
  * Server: jwcrypto.
  * Agent: an own minimal implementation in `Core` using `ECDiffieHellman.DeriveRawSecretAgreement`, the Concat KDF and `AesGcm`.
  * Cross-implementation vectors (§16.3) are mandatory.

### 10.3 LAPS protocol

The agent uses a two-phase protocol, as in Windows LAPS: escrow first, then set the password locally.

1. **Trigger.** Any of:
   * age of the applied password > `max_age_days`
   * `laps.rotate_now`, which is true when `fngWinLapsRotateRequested ≤ now` and newer than `fngWinLapsLastRotation`
   * action `rotate-laps`
   * the first run after join, when `laps.enabled`
2. **Generate.** 24 characters from `ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789`, with at least one uppercase, one lowercase and one digit, using `RandomNumberGenerator`.
   * `seq` = `max(state.seq, laps.max_seq) + 1`.
   * The agent persists `{seq, DPAPI(password), acked:false}` before sending.
3. **Escrow.** Send the envelope in `wincheckin.laps_envelope`. The server validates and stores it as the host:
   * `kid` must be known, and `host`/`huid` must be the caller
   * `typ` must be `laps`, and `seq` > the current maximum `seq` stored
   * `|ts − now| ≤ 24 h`, size ≤ 8 KiB

   The server keeps the newest 4 values by `seq` and returns `laps.max_seq = seq`. A re-sent identical `seq` is idempotent.
4. **Apply.** On the ack (`max_seq ≥ seq`), the agent sets the password locally (`NetUserSetInfo` level 1003 on the managed account), persists `applied_seq = seq` and wipes the pending secret.
5. **Report.** The next check-in reports `report.laps.applied_seq`. The server self-writes `fngWinLapsAppliedSeq`, sets `fngWinLapsLastRotation` to the applied envelope's `ts`, sets `fngWinLapsAccount`, and clears `fngWinLapsRotateRequested` if it is ≤ that `ts`.
6. **Crash cases.**
   * Pending and not acked → resend the same envelope.
   * Acked but not applied → apply.
   * Local set fails → retry. The previous applied password stays revealable: reveal shows the newest applied envelope as current and any newer one as `pending`.
7. **Account.**
   * If `fngWinLapsAccountName` is absent, the agent manages the RID-500 account. It does not change its enabled state.
   * Otherwise it creates the named local account if it is missing (comment `fng:laps`), puts it in Administrators (S-1-5-32-544), and keeps it enabled.

### 10.4 BitLocker protocol

1. On each check-in, when `bitlocker.escrow` is set, the agent enumerates `root\CIMV2\Security\MicrosoftVolumeEncryption:Win32_EncryptableVolume` with `ProtectionStatus` ≠ 0 or any key protector. For each numerical-password protector (`GetKeyProtectors(3)`, then `GetKeyProtectorNumericalPassword`) that is missing from `bitlocker.escrowed` with the current `kid`, it sends an envelope.
2. The server validates it like §10.3, with `typ: bitlocker`, and replaces any value with the same `pid`, keeping at most 64 values (oldest `ts` dropped, with a warning).
3. In 5.0 the agent never creates, removes or rotates protectors.
4. **[VERIFY T-17]**

### 10.5 Reveal (`winlaps-show`, `winbitlocker-show`)

1. **Authorize.** Read the blob attribute **as the caller**. If the caller's read returns no value while a privileged existence check says values exist, raise `ACIError`. The ACIs (§6.2) are therefore the only source of authorization.
2. **Select.**
   * LAPS: the newest envelope with `seq ≤ fngWinLapsAppliedSeq` is `current`; newer envelopes are `pending`. `--all` returns history.
   * BitLocker: filter by `--key-id` (case-insensitive prefix of the protector GUID without braces, at least 8 hex digits) and/or `--volume`.
3. **Decrypt.**
   * In `server` mode, `fng-winenroll` loads the private key by `kid` and decrypts. The `fng` header must match the entry (host, `huid`); the plaintext `acct`/`pid` must match the header.
   * In `offline` mode, or with `--envelope`, the command returns the JWE(s) and no plaintext. `ipaclient/plugins/winescrow.py` MAY decrypt locally with `--private-key-file` (SHOULD in this workflow).
4. **Audit.** Before returning, append `fngWinEscrowAudit` through `fng-winenroll` (§10.6). If the write fails, the reveal fails. Then log `FNG-AUDIT event=… host=… by=… seq|pid=… reason=…` at INFO through the `ipaserver.plugins.winescrow` logger.
5. **Post-reveal rotation.** For LAPS with `fngWinLapsPostRevealRotation` > 0, `fng-winenroll` sets `fngWinLapsRotateRequested = now + N hours` unless an earlier request is pending.
6. **Explicit rotation.** `winlaps-rotate` sets `fngWinLapsRotateRequested = now` as the caller and audits.

### 10.6 Audit record (`fngWinEscrowAudit` value)

```json
{"ts": "2026-10-23T10:05:00Z", "event": "laps-reveal", "by": "helpdesk1@CORP.EXAMPLE",
 "server": "ipa1.corp.example", "reason": "ticket 4711", "detail": {"seq": 18, "acct": "fngadmin"}}
```

Events are `laps-reveal`, `bitlocker-reveal`, `laps-rotate-request` and `envelope-export`. The newest 100 records are kept; pruning is done by `fng-winenroll`. A record is appended with `MOD_ADD` and old records are pruned with `MOD_DELETE` of their exact values (never `MOD_REPLACE` of the list), so concurrent reveals on one or several servers cannot drop each other's records (§19.6 R-5). Records are readable through "System: Read Windows Host Check-in Data" and writable only by `fng-winenroll` (A3).

---

## 11. KDC: Windows HBAC branch and enctype hygiene (`daemons/ipa-kdb`)

### 11.1 Where the check runs

| Hook | Condition | Client used | Requested name used |
|---|---|---|---|
| `ipa_kdcpolicy_check_tgs()` | `server` (the requested entry) is a Windows host. The check runs **before** the existing `is_tgs` early return, which looks at the header ticket. Skip when `request->kdc_options & KDC_OPT_CNAME_IN_ADDL_TKT` (S4U2Proxy, handled below), and skip S4U2Self, i.e. padata contains `KRB5_PADATA_FOR_USER` (129) or `KRB5_PADATA_S4U_X509_USER` (130); the resulting ticket is for the requester itself. | `ticket->enc_part2->client` | `request->server` |
| `ipa_kdcpolicy_check_as()` | `server` is a Windows host (a service ticket requested directly by AS-REQ, e.g. `kinit -S cifs/winsrv`). Without this hook the TGS check could be bypassed. | `request->client` (canonicalized through the client entry) | `request->server` |
| `ipadb_check_allowed_to_delegate()` (classic S4U2Proxy) | The target principal `proxy` resolves to a Windows host entry. The check runs after the existing ACL allows. | `client` (the impersonated user) | `proxy` |
| `ipadb_allowed_to_delegate_from()` (RBCD) | `proxy` (the target entry) is a Windows host. The check runs after the existing checks allow. | `client` | none: the hook does not see the requested SPN (`proxy->princ` is the canonical `host/` name), so in 5.0 only rules with `serviceCategory=all` can match and RBCD to a Windows host under per-service rules is refused (fail closed; §19.3 K-1, IR-KDC-1). |

Renewal and validation requests reach `check_tgs` with the service ticket as the header ticket, so they are re-evaluated. This is intended: removing a user from HBAC takes effect at the next renewal.

On denial the delegation hooks return `KRB5KDC_ERR_BADOPTION`, the code they already use for refusals. The policy hooks return `KRB5KDC_ERR_POLICY`.

### 11.2 Recognizing Windows hosts

`ipadb_parse_ldap_entry()` sets a new `bool is_windows_host` in `struct ipadb_e_data` when `objectClass` contains `fngWindowsHost` (case-insensitive). `objectClass` is already in `std_principal_attrs`. The flag is used by §11.1 and §11.8.

### 11.3 Service mapping

The first component of the requested principal is compared case-insensitively:

| Component | HBAC service |
|---|---|
| `host`, `RestrictedKrbHost` | `windows-logon` |
| `TERMSRV` | `windows-rdp` |
| `cifs` | `windows-smb` |
| `HTTP` | `windows-http` |
| `WSMAN` | `windows-winrm` |
| anything else | none; only rules with `serviceCategory=all` can match |

### 11.4 Client classification

1. **Client realm ≠ local realm (cross-realm).** Only rules with `userCategory=all` can match. There is no LDAP lookup. (A known limitation: external-group HBAC for trusted-realm users is future work.)
2. **Local client.**
   * `ipadb_get_principal(context, client, 0, &e)`. Not found → deny (`WINDOWS_HBAC_UNKNOWN_CLIENT`).
   * If the entry is not a user, i.e. it lacks `ipaUser`/`posixAccount` (host or service principals), allow without evaluation and log at `LOG_DEBUG`. HBAC subjects are users, as in SSSD, and a host or service principal cannot be mapped to an interactive Windows token (DW-11).
   * If it is a user, run a base search of `ied->entry_dn` for `memberOf` (one search).
3. **Host side.** Run a base search of the server entry DN for `memberOf` (hostgroups; one search).

DNs are compared case-insensitively after `ldap_dn_normalize()`.

### 11.5 Rule cache

* The cache lives in `struct ipadb_context`, is loaded lazily on the first evaluation, and is refreshed when older than `IPADB_WINHBAC_CACHE_TIME` = 60 s (the same cadence as `IPADB_GLOBAL_CONFIG_CACHE_TIME`). Each KDC worker process has its own cache. It is freed with the context.
* Load step 1, services: base searches of `cn=<svc>,cn=hbacservices,cn=hbac,<base>` for the five services, attribute `memberOf`. This gives the service DN and its service-group DNs.
* Load step 2, rules:
  * search base: `cn=hbac,<base>`, subtree
  * filter: `(&(objectClass=ipaHBACRule)(ipaEnabledFlag=TRUE)(accessRuleType=allow))`
  * attributes: `cn ipaUniqueID userCategory hostCategory serviceCategory memberUser memberHost memberService`
  * Keep only rules with `serviceCategory=all` or `memberService` ∩ (Windows service DNs ∪ their group DNs) ≠ ∅.
  * `sourceHost`, `externalHost` and `accessTime` are ignored, as in SSSD.
* On a load failure the previous cache is kept for at most 10 minutes. After that, evaluation returns an error (§11.7).
* Realms without Windows hosts never load the cache, so there is zero overhead.

### 11.6 Gating

`ipadb_get_global_config()` also reads `cn=windows,cn=etc,<base>` attribute `fngWinHbacEnforce` and stores `enum ipadb_winhbac_mode { IPADB_WINHBAC_ENFORCE, IPADB_WINHBAC_AUDIT }` in `struct ipadb_global_config`:

* `TRUE`, absent, or entry missing → ENFORCE (fail closed)
* `FALSE` → AUDIT

### 11.7 Evaluation, decision and audit logging

The evaluator is a pure function, unit-testable without LDAP:

```c
/* returns true if allowed; *matched = cn of the first matching rule or NULL */
bool ipadb_winhbac_eval(const struct ipadb_winhbac_rule *rules, size_t nrules,
                        bool foreign_client, const char *user_dn, char **user_memberof,
                        const char *host_dn, char **host_memberof,
                        const char *svc_dn, char **svc_memberof,
                        const char **matched);
```

A rule matches if all three hold:

* `(userCategory=all) ∨ (¬foreign ∧ memberUser ∩ ({user_dn} ∪ user_memberof) ≠ ∅)`
* `(hostCategory=all) ∨ (memberHost ∩ ({host_dn} ∪ host_memberof) ≠ ∅)`
* `(serviceCategory=all) ∨ (svc_dn ≠ NULL ∧ memberService ∩ ({svc_dn} ∪ svc_memberof) ≠ ∅)`

A request is allowed iff some rule matches. The vectors in Appendix A are normative.

| Outcome | Mode | Action | `krb5_klog_syslog` line |
|---|---|---|---|
| allow | any | continue | `LOG_INFO "IPA winhbac: allow client=%s server=%s host=%s service=%s rule=%s mode=%s"` |
| deny | ENFORCE | `*status = "WINDOWS_HBAC_DENIED"`, return `KRB5KDC_ERR_POLICY` (or `BADOPTION` in delegation hooks) | `LOG_NOTICE "IPA winhbac: deny …"` |
| deny | AUDIT | continue | `LOG_NOTICE "IPA winhbac: would-deny … mode=audit"` |
| LDAP or other error | ENFORCE | `*status = "WINDOWS_HBAC_ERROR"`, deny | `LOG_ERR "IPA winhbac: error … (%s)"` |
| LDAP or other error | AUDIT | continue | `LOG_ERR` |

The KDC's own `TGS_REQ` / `AS_REQ` log line carries the status string as well. Principals are printed with `krb5_unparse_name`. Nothing else is logged.

### 11.8 Enctype hygiene for Windows hosts

1. **API.** Keys are set only with explicit `aes256-cts-hmac-sha1-96` and `aes128-cts-hmac-sha1-96` with normal salt (DW-9; §7.3.6). The realm must permit them in `krbSupportedEncSaltTypes`.
2. **KDB.** When loading a `fngWindowsHost` entry, `ipa_kdb_principals.c` drops every `key_data` element whose enctype is not 17 or 18.
   * It logs `LOG_WARNING` naming the dropped enctypes.
   * If no key remains, it logs `LOG_ERR`. The entry then yields `KDC_ERR_ETYPE_NOSUPP` and does not crash.
   * Filtering MUST NOT set `KMASK_KEY_DATA`, so nothing is written back on a later `put_principal`.
   * The filter is a pure helper with cmocka tests.
3. **KDB, SHOULD.** If the entry has no `session_enctypes` string attribute, add `session_enctypes = "aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96"` to the in-memory `tl_data` (`KRB5_TL_STRING_ATTRS`), so that MIT's session-key selection never picks aes-sha2 for a Windows target.
4. **Users.** Windows logon needs the user's aes-sha1 keys. `winconfig-show` reports two computed flags from `cn=<REALM>,cn=kerberos`:
   * `realm_aes_sha1_supported` is true when both aes-sha1 types are in `krbSupportedEncSaltTypes` with the **normal** salt. winjoin and the check-in rotation set normal-salt machine keys, so they need this.
   * `realm_aes_sha1_default` is true when both aes-sha1 types are in `krbDefaultEncSaltTypes` with **any** salt, so new user keys include aes-sha1. The default realm list holds `aes256-cts:special` / `aes128-cts:special`. The KDC sends that salt in ETYPE-INFO2 and Windows logon accepts it, so a default realm reports true.
   * If an admin removed aes-sha1 from `krbDefaultEncSaltTypes`, users must change their password after it is re-added (documented).
5. **Windows side.** The baseline sets `SupportedEncryptionTypes` (0x18, 0x10 or 0x08), and the agent runs `ksetup /setenctypeattr REALM AES256-CTS-HMAC-SHA1-96 AES128-CTS-HMAC-SHA1-96`.
6. **Never** RC4, DES or NT hashes. Running `ipa-getkeytab` or `kadmin ktadd` on a Windows host is documented as unsupported. The supported way to re-key is `winhost-disable` → `winhost-mod --random` → re-enroll with the OTP.

---

## 12. Accounts and local groups (server-side computation)

### 12.1 Provisioned users P(H)

1. Take the enabled allow HBAC rules R that match host H (`hostCategory=all` or `memberHost` ∩ ({H} ∪ H.memberOf)) and service `windows-logon` or `windows-rdp` (`serviceCategory=all` or `memberService` ∩ (those services ∪ their groups)), and whose `userCategory` is not `all`.
2. Candidates: the user DNs directly in `R.memberUser`, plus the users whose `memberOf` contains a group DN in `R.memberUser`. This is one search under `cn=users,cn=accounts` with an OR filter, batched at 100 values.
3. Keep only active (`cn=users`) entries. `nsAccountLock=TRUE` is returned with `disabled: true`.
4. Verify each candidate with `pyhbac` (the `hbactest.py` conversion helpers) for `windows-logon` or `windows-rdp`; drop any candidate that does not pass. This is a parity guard with the KDC.
5. Sort by `uid`. If there are more than `fngWinMaxLocalAccounts`, truncate and set `truncated: true`.
6. Each user's fields are `uid`, `local_name` (§12.2), `principal` (`krbCanonicalName`, or the first `krbPrincipalName`), `cn`, `ipauniqueid`, `disabled`, and `home_dir` / `home_drive` / `logon_script` / `profile_path` from `ipaNT*`. All reads go through the privileged connection.

### 12.2 Local names

* Valid when: 1-20 characters; none of `" / \ [ ] : ; | = , + * ? < > @` or control characters; not ending in `.`; not only dots and spaces.
* Reserved (case-insensitive): `administrator`, `guest`, `defaultaccount`, `wdagutilityaccount`, `krbtgt`, `system`, the configured LAPS account name, and every BUILTIN group name.
* If the `uid` is valid and not reserved, `local_name = uid`.
* Otherwise `local_name = sanitize(uid)[:13] + "-" + base32lower(sha256(ipaUniqueID))[:6]`, where `sanitize` replaces invalid characters with `_`.
* The agent re-validates the name. A collision with an unmanaged local account or group is a conflict: the user is skipped, event 1303 is raised, and a failure is reported.

### 12.3 Local groups G(H)

* For each enabled `fngWinLocalGroupMap` M applicable to H (host semantics of §8.1), the members are the provisioned users of H that match M's user side (`userCategory=all` means all of P(H)).
* Exactly one of `fngWinLocalGroupSid` / `fngWinLocalGroupName` is set:
  * SID allow-list: `S-1-5-32-` {544, 545, 547, 551, 555, 556, 558, 559, 562, 569, 573, 578, 579, 580, 583}.
  * A custom name means the agent creates the group if it is missing (comment `fng:managed`); a collision with an existing unmanaged group is a conflict.
* Several maps targeting the same group: their members are united, and the group is authoritative if any map is.
* **Authoritative.** The agent removes members that are not in the desired set, except:
  * well-known SIDs (`S-1-5-18/19/20`, `S-1-5-4`, `S-1-5-11`, `S-1-1-0`, `S-1-5-32-*`)
  * the RID-500 account
  * the LAPS account

  Authoritative mode is rejected for 545 (Users).
* **Non-authoritative.** The agent removes only members it added itself (ledger).
* Provisioned users are always members of Users (545); this is implicit.

### 12.4 Deprovisioning

When a user leaves P(H) or is disabled, the agent at once:

1. disables the local account (`UF_ACCOUNTDISABLE`)
2. removes the explicit `ksetup /mapuser` mapping
3. removes the account from managed groups

The account is deleted after `grace_days` (0 = never). The profile is kept, and deleting it is future work. Unmanaged accounts are never touched.

---

## 13. Agent architecture (`windows/agent`)

### 13.1 Layout

```
windows/
  .gitignore                                  bin/ obj/ *.user TestResults/ artifacts/
  agent/
    FreeIpaNg.Agent.slnx
    global.json                                .NET SDK 10.0.1xx, rollForward latestFeature
    Directory.Build.props                      Nullable=enable, TreatWarningsAsErrors=true,
                                               AnalysisLevel=latest-recommended, EnforceCodeStyleInBuild=true,
                                               ImplicitUsings=enable, Deterministic=true, LangVersion=latest
    Directory.Packages.props                   central package versions, exact pins; RestorePackagesWithLockFile=true
    .editorconfig  BannedSymbols.txt  README.md  THIRD-PARTY-NOTICES.md
    eng/container-test.sh                      build + test inside mcr.microsoft.com/dotnet/sdk:10.0
    src/
      FreeIpaNg.Agent.Core/                    net10.0; all logic; no Windows APIs, no P/Invoke
      FreeIpaNg.Agent.Kerberos/                net10.0; Kerberos.NET wrapper (AS, TGS, SPNEGO token)
      FreeIpaNg.Agent.Platform.Windows/        net10.0-windows10.0.19041.0; implementations of Core interfaces
      FreeIpaNg.Agent.Service/                 net10.0-windows10.0.19041.0; host, DI, CLI; fng-agent.exe
    tests/
      FreeIpaNg.Agent.Core.Tests/              xUnit; runs on Linux
      FreeIpaNg.Agent.Kerberos.Tests/          xUnit; in-process Kerberos.NET KDC; runs on Linux
      FreeIpaNg.Agent.Platform.Windows.Tests/  compiled on Linux; executed only on Windows (lab)
      vectors/                                 cross-implementation vectors (§16.3)
    packaging/
      wix/FreeIpaNg.Agent.Installer.wixproj    WixToolset.Sdk 5.x; Package.wxs, Service.wxs, EventLog.wxs
      bootstrap/Install-FngAgent.ps1
```

* Packages: Kerberos.NET, Microsoft.Extensions.Hosting, Microsoft.Extensions.Hosting.WindowsServices, Microsoft.Extensions.Logging.EventLog, System.Management, System.Security.Cryptography.ProtectedData, Microsoft.CodeAnalysis.BannedApiAnalyzers, xunit, xunit.runner.visualstudio and Microsoft.NET.Test.Sdk.
  * Only MIT, Apache-2.0 or BSD licenses.
  * Exact versions are pinned, and lock files are committed.
  * Test doubles are hand-written fakes (no mocking frameworks).
* `BannedSymbols.txt` bans:
  * `System.Random` (use `RandomNumberGenerator`; jitter through `IJitter`)
  * `System.Net.WebClient`, `System.Net.ServicePointManager`, `System.Net.CredentialCache`
  * `HttpClientHandler.UseDefaultCredentials`, `HttpClientHandler.DangerousAcceptAnyServerCertificateValidator`
  * `Process.Start(string)` and `Process.Start(string,string)`; processes are started only through `IProcessRunner` with `ArgumentList` and `UseShellExecute=false`
* Publish: `dotnet publish src/FreeIpaNg.Agent.Service -c Release -r win-x64|win-arm64 --self-contained -p:PublishSingleFile=true -p:PublishTrimmed=false`. Trimming is disabled because of COM and WMI reflection; this is revisited after 5.0.

### 13.2 Module boundaries

Interfaces live in `Core`. Windows implementations live in `Platform.Windows`. Every Core service is constructed through DI and tested with fakes.

| Interface | Responsibility | Windows implementation |
|---|---|---|
| `IStateStore` | Load and save `state.json` and `ledger.json` atomically | Files under `%ProgramData%\FreeIPA-ng\Agent`, ACL SYSTEM + Administrators |
| `ISecretProtector` | Protect and unprotect bytes | DPAPI `LocalMachine` scope, entropy `FreeIPA-ng-Agent-v1` (§19.6 R-6) |
| `IClock`, `IJitter` | Time, jitter | system |
| `IProcessRunner` | Run a tool with an argument list; secret arguments are redacted in all logs | `System.Diagnostics.Process` |
| `IKsetup` | Typed ksetup operations and `/dumpstate` parsing | `ksetup.exe` through `IProcessRunner` |
| `ISystemInfo` | Edition, installation type, AD/Entra join state, NetBIOS, DNS hostname/suffix, device id, OS build, arch, IP addresses, logged-on users | `NetGetJoinInformation`, `NetGetAadJoinInformation`, `GetComputerNameExW`, registry, WMI |
| `IComputerIdentity` | Set the primary DNS suffix | `SetComputerNameExW(ComputerNamePhysicalDnsDomain)` |
| `ILocalAccounts`, `ILocalGroups` | User and local-group CRUD by SID | netapi32 (`NetUserAdd/SetInfo/Del/Enum`, `NetLocalGroup*`) through `LibraryImport` |
| `IRegistryPolicyStore` | Machine LGPO registry (§13.10) | COM `IGroupPolicyObject` (STA) |
| `IUserHiveWriter` | Per-user registry under `HKU\<SID>` | `Microsoft.Win32.Registry` |
| `ISecurityTemplate` | Export and configure INF | `secedit.exe` |
| `IAuditPolicy` | Backup and restore CSV | `auditpol.exe` |
| `IFirewall` | Rules in group `FreeIPA-ng` | COM `INetFwPolicy2` |
| `IServiceControl` | Start type and state | SCM |
| `ICertificateStore` | LocalMachine stores | `X509Store` |
| `IBitLocker` | Numerical-password protectors | WMI `Win32_EncryptableVolume` |
| `IEventSink` | Structured events (Appendix B) | Event Log `FreeIPA-ng` / source `fng-agent` |
| `IReboot` | Reboot request with policy | `InitiateShutdownW` |
| `IScheduledTasks` | User logon task | `schtasks.exe /Create /XML` |
| `IHttpTransport` | HTTPS with the pinned CA | `SocketsHttpHandler` |
| `IKerberosClient` | AS with password, TGS forwardable, SPNEGO header | Kerberos.NET (in `Kerberos`) |
| `IMsiInstaller`, `ICodeSignatureVerifier` | Self-update | `msiexec.exe`, `WinVerifyTrust` |

Core services:

* `EnrollmentStateMachine`, `CheckinService`, `RealmConfigurator` (ksetup plan)
* `AccountSyncPlanner` / `AccountSyncExecutor`, `GroupSyncPlanner`
* `MachinePasswordRotator`, `LapsManager`, `BitLockerEscrow`
* `PolicyEngine` (diff, plan, revert) with one `IPolicyModule` per item type family
* `JweEncryptor`, `JsonRpcClient`, `WinJoinClient`, `UpdateManager`
* `LocalNameValidator`, `InfWriter`/`InfReader`, `AuditCsvWriter`/`Reader`, `SecretString`

Planners are pure: (desired, current) → list of operations. Executors only execute.

### 13.3 Secrets and state

* **Paths.** `%ProgramData%\FreeIPA-ng\Agent\` contains `state.json`, `ledger.json`, `backups\`, `secedit\`, `users\<SID>.json`, `updates\` and `diag\`. The directory ACL is set by the service on every start and by every elevated CLI verb before it touches state: protected, SYSTEM Full, Administrators Full, no other ACEs. `users\<SID>.json` additionally grants Read to that SID.
* **DPAPI scope.** `LocalMachine` with the fixed entropy. The service (LocalSystem) and the elevated CLI (the interactive administrator) share `state.json`; with `CurrentUser` scope each could decrypt only what it wrote itself. Confidentiality comes from the directory ACL; offline, the `LocalMachine` key is protected by the same LSA secret (`DPAPI_SYSTEM`) as SYSTEM's user key (§19.6 R-6).
* **Secret fields** are stored only as DPAPI blobs (base64): the machine password, a pending machine password, the pending LAPS password, and the enrollment credential while enrolling. The secret wrapper type `SecretString` overrides `ToString()` to `"***"`, is not serializable by default, and zeroes its buffer on `Dispose`. A unit test asserts that redaction works.
* **Writes.** Write `*.tmp` in the same directory, flush (`FileStream.Flush(true)`), then atomically replace (`File.Replace`, or `File.Move(…, overwrite:true)`), keeping `*.bak`. The schema field `"schema": 1` supports forward migration.
* **Exclusion.** The global mutex `Global\FreeIPA-ng-Agent` is held during each work cycle and by elevated CLI commands.

### 13.4 Enrollment state machine (persisted; every step idempotent)

| State | Action | Next / recovery |
|---|---|---|
| `New` | Read bootstrap (MSI registry `HKLM\SOFTWARE\FreeIPA-ng\Agent\Bootstrap`, or CLI). Move token/OTP into DPAPI state and delete the bootstrap values. | `PreChecks` |
| `PreChecks` | Pre-checks (see the list below) | `Trust` / `Failed` |
| `Trust` | `GET https://<server>/ipa/config/ca.crt`. This one fetch does not validate the certificate. Parse the PEM bundle and require a certificate with SHA-256(DER) == pin (`CA_SHA256` or token `ca`). From then on, the pinned bundle is the **only** trust anchor for IPA URLs (custom root trust and hostname check). | `Identity` |
| `Identity` | If the primary DNS suffix ≠ domain: `SetComputerNameEx(ComputerNamePhysicalDnsDomain, domain)` and set `reboot_required`. FQDN = lower(DNS hostname) + "." + domain. | `Joining` |
| `Joining` | Generate a 120-character `[A-Za-z0-9]` password (unless server-generated mode) and **persist it** before the call, then call `winjoin` (OTP, token or admin). `TokenWrongServer` → switch to `data.server` and retry. | `Joined`. Recovery: if the state is `Joining` at start, probe AS-REQ `host/<fqdn>` with the persisted password against the enrollment server's KDC. Success → `Joined` (the realm data comes from `wincheckin`). `PREAUTH_FAILED` / `C_PRINCIPAL_UNKNOWN` → retry `winjoin` if the credential is reusable, otherwise `Failed` ("credential consumed; issue a new token/OTP"). |
| `Joined` | Persist the realm data and the machine password; wipe the credential | `RealmConfig` |
| `RealmConfig` | ksetup plan (§13.5), without user mappings | `FirstSync` |
| `FirstSync` | `wincheckin(state=enrolling)`; apply accounts (including the explicit `ksetup /mapuser` mappings), groups, baseline and policies; escrow | `RebootPending` |
| `RebootPending` | Event 1106; reboot per `REBOOT_POLICY` (`defer` (default): wait for an admin or user reboot; `auto`: `InitiateShutdown` with a 10-minute warning, reason `p:2:4`; `now`) | `Verifying` after boot |
| `Verifying` | After boot: AS-REQ with the machine password succeeds, `ksetup /dumpstate` shows the realm, and `wincheckin(state=operational)` succeeds | `Operational`. Transient failures are retried with backoff for 24 h. A definitive authentication failure → `RollingBack`. |
| `RollingBack` | `ksetup /removerealm REALM`, remove mappings, disable managed accounts, revert the ledger, event 1108 | `New` (re-enrollable) |
| `Failed(step, code)` | Event 1110 with the code; `fng-agent enroll` retries from the recorded step | - |

Pre-checks (`PreChecks` state):

* The edition is not Home (`EditionID` does not start with `Core`).
* The machine is not AD-joined (`NetGetJoinInformation` ≠ `NetSetupDomainName`).
* The machine is not Entra-joined (`NetGetAadJoinInformation` returns nothing).
* Clock skew against the HTTPS `Date` header is ≤ 120 s.
* The NetBIOS name equals upper(first DNS label) and has ≤ 15 characters.
* The domain comes from `DOMAIN`, the token `sub`/`dom`, or `--domain`.

Only one reboot is used: the suffix change and the ksetup changes both take effect at the next boot. **[VERIFY T-02]**

### 13.5 ksetup automation

All calls go through `IKsetup` (argument lists, no shell, exit code checked, stdout parsed). The desired state is diffed against `ksetup /dumpstate` before acting, so re-runs are no-ops.

```
ksetup /setrealm <REALM>
ksetup /addkdc <REALM> <kdc>            (each KDC in order; extra ones removed with /delkdc)
ksetup /addkpasswd <REALM> <kpasswd>    (each; extras removed with /delkpasswd)
ksetup /setcomputerpassword <password>  (secret argument: redacted; [VERIFY T-01])
ksetup /setenctypeattr <REALM> AES256-CTS-HMAC-SHA1-96 AES128-CTS-HMAC-SHA1-96   (per fngWinEnctypes)
ksetup /setrealmflags <REALM> tcpsupported
ksetup /addhosttorealmmap .<realm-domain> <REALM>   (each realm domain; extras removed)
ksetup /mapuser <principal> <local_name>            (each provisioned user; principal from accounts.users[].principal)
ksetup /mapuser <principal>                         (remove a mapping; exact syntax [VERIFY T-15])
ksetup /removerealm <REALM>                         (unjoin / rollback)
```

Rules:

* `delegate` and `ncsupported` are not set in 5.0 (`ncsupported` pending T-01).
* No `* *` mapping (DW-11).
* Registry keys under `…\Lsa\Kerberos\` are never written directly.

### 13.6 Machine password rotation (crash-safe)

Persisted states are `Idle`, `Pending{pw_new (DPAPI), server S, started}`, `ServerDone{kvno}` and `LocalDone`.

1. **Due.** Age ≥ `machine_password.max_age_days`, `rotate_now`, or action `rotate-password`, with jitter of up to 10 % of the interval.
2. **Pending.** Generate `pw_new` and persist the `Pending` state. Get a **fresh** TGT with `pw_cur` from the KDC on S and call `winhost_rotate_password` on S.
   * Success → `ServerDone`.
   * An ambiguous failure (timeout, 5xx) stays `Pending`.
3. **ServerDone.** Run `ksetup /setcomputerpassword pw_new` (idempotent) → `LocalDone`. Verify with an AS-REQ using `pw_new` against S's KDC → `Idle` with `current = pw_new`, and wipe the pending secret.
4. **Recovery when Pending.** Probe the KDC on S:
   * AS with `pw_new` succeeds → `ServerDone`.
   * Else AS with `pw_cur` succeeds → the server is unchanged; drop the pending password and retry later.
   * Both fail with an authentication error → `Broken` (event 1403): the host needs re-enrollment (`winhost-mod --random` plus `fng-agent enroll --otp`).
   * Network errors → retry later.
5. A TGT obtained before an ambiguous rotation is never reused.
6. The server's 10-minute guard (§7.4) prevents rotation loops.

### 13.7 Check-in loop

* **When.** At service start (after network availability), every `checkin_interval` ± 10 %, on `fng-agent checkin`, and after logon events (accounts only).
* **Steps.** Kerberos TGT (cached until 80 % of its lifetime) → `wincheckin` with the `have` digests. Then, in this order:
  1. realm (ksetup diff)
  2. accounts
  3. groups
  4. policy
  5. LAPS
  6. BitLocker
  7. actions
  8. update
* **Results.** Results go into the next report. A section is not applied when its digest is unchanged and no item failed last time; failed items are retried at every cycle.
* **Offline.** The last applied state stays in force. Server time skew > 300 s → event 1203 and `w32tm /resync` if NTP is configured.

### 13.8 Account and group sync (executor)

* **Create.**
  * `NetUserAdd` level 1: a random 32-character password that is never stored, `USER_PRIV_USER`, flags `UF_SCRIPT|UF_NORMAL_ACCOUNT|UF_DONT_EXPIRE_PASSWD|UF_PASSWD_CANT_CHANGE`, comment `fng:managed:<ipaUniqueID>`.
  * Full name through level 1011.
  * Add to S-1-5-32-545 by SID, then `ksetup /mapuser`.
* **Adopt.** An account with the marker and the same `ipaUniqueID` is adopted into the ledger.
* **Rename.** A changed `local_name` with the same `ipaUniqueID` uses level 0 rename (keeps SID and profile), then re-maps.
* **Disable and delete.** Per §12.4.
* **Groups.** Desired versus current members by SID (`NetLocalGroupGetMembers` level 0), with Add/Del per §12.3. Custom groups are created with `NetLocalGroupAdd` (comment `fng:managed`).

### 13.9 LAPS and BitLocker

These follow §10.3 and §10.4. `JweEncryptor` is in Core and is tested on Linux against the vectors in §16.3.

### 13.10 Policy engine (2A)

* **Ledger.** Each precedence key K maps to `{module, item_digest, previous (module snapshot or "absent"), scope_sid?, applied_at, status, error}`.
* **Algorithm.**
  1. Compute `desired` (machine items, plus the per-user sets for users with loaded hives) from the response.
  2. `removed = ledger − desired`: revert each in reverse application order.
  3. For each new or changed key: take a snapshot if it is not in the ledger, then apply.
  4. Modules run in this fixed order: registry → secedit → audit → firewall → services → certificates → (user) registry → drive maps (user logon task).
  5. One failed item never aborts the others. Its failure is reported (key, id, error).
* **Machine registry (LGPO).**
  * COM `IGroupPolicyObject` on a dedicated STA thread: `OpenLocalMachineGPO(GPO_OPEN_LOAD_REGISTRY)`, `GetRegistryKey(GPO_SECTION_MACHINE)`.
  * Set or delete values. Delete actions are written as the Registry.pol special values (`**del.<n>`, `**delvals.`, `**DeleteKeys`, …), because the registry client-side extension interprets them.
  * Then `Save(TRUE, TRUE, REGISTRY_EXTENSION_GUID, <machine snap-in CLSID>)` once per batch, and `RefreshPolicyEx(TRUE, RP_FORCE)`.
  * GUIDs to confirm against `gpedit.h`: `CLSID_GroupPolicyObject` {EA502722-A23D-11D1-A7D3-0000F87571E3}, `IID_IGroupPolicyObject` {EA502723-A23D-11D1-A7D3-0000F87571E3}, `REGISTRY_EXTENSION_GUID` {35378EAC-683F-11D2-A89A-00C04FBBCFA2}, machine Administrative Templates snap-in {0F6B957D-509E-11D1-A7CC-0000F87571E3}. **[VERIFY T-12]**
  * For keys outside the two Policies prefixes, the snapshot also records the live registry value, which is restored on revert (tattooing).
* **User registry.** Written directly into `HKU\<SID>\<key>` while the hive is loaded, at session logon (`SERVICE_CONTROL_SESSIONCHANGE`/`WTS_SESSION_LOGON`) and at each check-in. There is one ledger per SID. Multiple-local-GPO per user is future work. **[VERIFY T-13]**
* **secedit.**
  * Generate an INF (UTF-16LE with BOM, `[Unicode]`, `[Version] signature="$CHICAGO$"`).
  * Run `secedit.exe /configure /db %ProgramData%\FreeIPA-ng\Agent\secedit\fng.sdb /cfg <inf> /areas SECURITYPOLICY USER_RIGHTS /quiet /log <log>`, deleting `fng.sdb` before each run.
  * Snapshots come from `secedit /export /areas SECURITYPOLICY USER_RIGHTS`, parsed with `InfReader`. A right that was previously absent is reverted as `Name =`. **[VERIFY T-14]**
* **auditpol.**
  * Once, before the first apply: `auditpol.exe /backup /file:<backups>\auditpol-original.csv`.
  * Each apply: `auditpol /backup` to a temp file, override the desired subcategories, then `auditpol /restore /file:<csv>` with the **full** list (deterministic).
  * Revert restores the snapshot values. `SCENoApplyLegacyAuditPolicy` comes from the baseline (§8.5). **[VERIFY T-14]**
* **Firewall.** `INetFwPolicy2` rules named `FNG <name>` with `Grouping = "FreeIPA-ng"`. Reconcile only rules of that group. Domain-profile rules are inert on workgroup machines; the server warns about them.
* **Services.** `ChangeServiceConfig` / `ChangeServiceConfig2(SERVICE_CONFIG_DELAYED_AUTO_START_INFO)`, `StartService` / `ControlService(STOP)`. The snapshot records the previous start type. The blocklist of §8.3 is enforced again locally.
* **Certificates.** `X509Store(<store>, LocalMachine)`. Only certificates that fng added are removed on revert.

### 13.11 User logon task

* At start the service creates `\FreeIPA-ng\UserLogon` through `schtasks.exe /Create /XML /F`. The task has a logon trigger for any user, principal `GroupId S-1-5-32-545` with `LeastPrivilege`, and runs `"%ProgramFiles%\FreeIPA-ng\Agent\fng-agent.exe" user-logon`.
* The service writes `users\<SID>.json` with drive maps, the home drive and directory, and the logon script.
* `user-logon` performs `WNetAddConnection2W` for maps and the home drive. It runs the logon script only if the UNC host is within the realm domains:
  * `.ps1` with `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy AllSigned -File`
  * `.cmd` and `.bat` with `cmd.exe /d /c`
* Users without a file exit immediately.

### 13.12 Transport and Kerberos

* **HTTP.** `SocketsHttpHandler` with: TLS 1.2+; `RemoteCertificateValidationCallback` building an `X509Chain` with `TrustMode = CustomRootTrust` over the pinned IPA CA bundle and the hostname check; `AllowAutoRedirect=false`; no default credentials; a per-cycle `CookieContainer` (reuses `ipa_session`); 60 s timeout.
  * Revocation checking is `NoCheck` in 5.0. This is a known gap.
* **Requests.** `POST https://<server>/ipa/json` with `Content-Type: application/json`, `Accept: application/json`, `Referer: https://<server>/ipa`, `Authorization: Negotiate <base64 SPNEGO(krb5 AP-REQ)>`.
* **Kerberos.NET.**
  * Permitted enctypes: aes256/aes128-cts-hmac-sha1-96 and the RFC 8009 aes-sha2 types (for the ticket to `HTTP/<server>` only). Weak crypto is off (no RC4/DES).
  * TCP to KDCs, then the KDC proxy (MS-KKDCP) if configured.
  * The TGT is requested forwardable, and the service ticket for `HTTP/<server>` with `KdcOptions.Forwardable`. This is needed for IPA's S4U2Proxy to LDAP.
  * Preauthentication: PA-ENC-TIMESTAMP (the KDC also offers SPAKE).
  * Clock skew tolerance 5 min.
* **Server selection.** Order: the enrollment server, then `realm.servers` rotated by the host hash. Retries use exponential backoff with full jitter, at most 5 per server. Rotation is pinned to one server (§13.6).
* The agent never uses SSPI, NTLM or Windows default credentials.

### 13.13 Event Log

* Classic log `FreeIPA-ng`, source `fng-agent`, registered by the MSI with `EventMessageFile=%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\EventLogMessages.dll` (generic `%1` messages; present on x64 and ARM64, **[VERIFY T-16]**).
* Written through `Microsoft.Extensions.Logging.EventLog` with explicit event IDs (Appendix B).
* Messages contain identifiers only: never passwords, OTPs, tokens, recovery passwords, JWE contents or tickets.

### 13.14 Update channel

* **Trigger.** `agent.update` is present and its version is greater than the current one. Downgrades are refused.
* **Download.** HTTPS only. IPA-domain hosts are validated with the pinned CA; other hosts use the system roots plus the IPA CA. Files go to `updates\`.
* **Verification, all required.**
  1. SHA-256 equals `agent.update.sha256` for this architecture.
  2. `WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2)` succeeds.
  3. The signer leaf certificate's SHA-256 thumbprint is in the **local** publisher pin set: compiled-in defaults plus MSI property `PUBLISHER_SHA256`, stored in `HKLM\SOFTWARE\FreeIPA-ng\Agent\PublisherThumbprints`. The server can never add pins.
* **Install.** Start `msiexec.exe /i <msi> /qn /norestart /l*v <log>` detached; the MSI stops and restarts the service. Events 1800-1802.
* `update_required` (below `min_version`) only raises event severity. The agent keeps working.

### 13.15 MSI (WiX v5 source; built on a Windows runner)

* **Packages.** `Package` per machine, separate x64 and arm64 MSIs, a fixed `UpgradeCode` (generated once and committed), `MajorUpgrade` with downgrade blocked. Manufacturer and name: "freeipa-ng" / "FreeIPA-ng Windows Agent".
* **Install path.** `[ProgramFiles64Folder]FreeIPA-ng\Agent\` (the single-file `fng-agent.exe`; debug symbols are not shipped in release builds).
* **Service.** `ServiceInstall` `fng-agent` (LocalSystem, auto start with delayed auto-start, own process) with restart-on-failure (first, second, third: restart after 60 s) through the MSI-native `MsiServiceConfigFailureActions` table. `ServiceControl` starts on install and stops/removes on uninstall.
* **Event source.** Registry values for log `FreeIPA-ng`, source `fng-agent`, with the message file above. No WiX extension is used, so no MS-RL binary ships (§19.4 G-1).
* **Properties.**

  | Property | Meaning |
  |---|---|
  | `ENROLL_URL` | Enrollment server URL |
  | `ENROLL_TOKEN` | Enrollment token (hidden) |
  | `ENROLL_TOKEN_FILE` | File holding the token |
  | `ENROLL_OTP` | Host OTP (hidden) |
  | `CA_SHA256` | CA pin |
  | `DOMAIN` | Primary DNS suffix to set |
  | `REBOOT_POLICY` | `defer` (default), `auto` or `now` |
  | `PUBLISHER_SHA256` | `;`-separated signer pins |

  `MsiHiddenProperties = "ENROLL_TOKEN;ENROLL_OTP"`.
* **Bootstrap key.** Written to `HKLM\SOFTWARE\FreeIPA-ng\Agent\Bootstrap` with core `PermissionEx` and an exact descriptor (`D:P`, SYSTEM and Administrators only). The service consumes it and deletes the secret values (§13.4).
* **Uninstall.** A deferred, non-impersonated `ExeCommand` runs `"[INSTALLFOLDER]fng-agent.exe" unjoin --uninstall --quiet` with condition `REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE`, scheduled after `StopServices` and before `RemoveFiles`, `Return="ignore"` (an event is logged on failure).
* **Signing.** The Windows CI signs the exe and the MSI (Authenticode SHA-256 with an RFC 3161 timestamp). **[VERIFY T-16]**

### 13.16 PowerShell bootstrap (`Install-FngAgent.ps1`)

* **Parameters.** `-Server`, one of `-Token`, `-TokenFile` or `-Otp` (SecureString), `-CaSha256`, `-MsiPath` or `-MsiUrl` with `-MsiSha256`, `-Domain`, `-RebootPolicy`, `-PublisherSha256`.
* **Steps.**
  1. Require elevation, PowerShell 5.1 or later, and TLS 1.2+.
  2. Fetch `https://<server>/ipa/config/ca.crt` once without validation and accept it only if the pin matches.
  3. Download the MSI, validating TLS with the pinned CA for IPA hosts.
  4. Verify the SHA-256, `Get-AuthenticodeSignature` (`Valid`) and the signer pin.
  5. Write the token to a temporary file with an ACL of SYSTEM and Administrators, and pass `ENROLL_TOKEN_FILE`.
  6. Run `msiexec` with `/qn /norestart /l*v`.
  7. Return the `msiexec` exit code.
* **Hygiene.** No secret is ever echoed or put into a transcript. `Set-StrictMode -Version Latest`. The script must be clean under PSScriptAnalyzer (validated in the lab).

### 13.17 CLI (`fng-agent.exe`)

| Verb | Function |
|---|---|
| `service` | Run as the service (default when started by the SCM) |
| `enroll [--server URL] (--token T \| --token-file F \| --otp \| --admin PRINCIPAL) [--ca-sha256 H] [--domain D] [--reboot defer\|auto\|now] [--server-generated-password]` | Enroll (prompts without echo) |
| `status [--json]` | Show the state (no secrets) |
| `checkin` | Run a check-in now |
| `rotate-machine-password` | Rotate now |
| `rotate-laps` | Rotate the LAPS password now |
| `escrow-bitlocker` | Escrow BitLocker now |
| `apply-policy` | Apply policy now |
| `unjoin [--keep-accounts] [--uninstall] [--quiet]` | Unjoin |
| `diag` | Redacted diagnostic bundle under `diag\` |
| `user-logon` | User context, called by the task |
| `version` | Print the version |

Every verb except `status`, `version` and `user-logon` requires elevation.

### 13.18 Unjoin

Unjoin is triggered by CLI or MSI uninstall, or by server action `unjoin`:

1. Revert the whole ledger and remove the firewall group.
2. `ksetup /removerealm`, removing the mappings and host-to-realm maps.
3. Disable managed accounts, or delete them with `--uninstall` unless `--keep-accounts`.
4. Remove the logon task.
5. Report `state=unjoined` while credentials still work.
6. Wipe the secrets. The Event Log is kept.

The admin then runs `winhost-disable` or `winhost-del`. A reboot is recommended (event 1900).

---

## 14. Mixed topology and compatibility with FreeIPA 4.13.4

* **Schema.** Additive; replicated by 389-ds schema push. 4.x servers store it, never interpret it, and never remove it on their own upgrades.
* **Data.** Windows hosts are normal host entries. On 4.x, `host-show/find/del` work and `host-mod` works, but Windows attributes are invisible. The deny ACIs (§5.7) are independent of 4.x ACI updates.
* **API.** `win*` commands exist only on freeipa-ng ≥ 5.0. Agents use only servers with the `fngWindowsApi` marker. 4.x CLI and ansible-freeipa are unaffected (existing signatures unchanged).
* **KDC.** 4.x KDCs **do not enforce Windows HBAC** and do not filter Windows host keys.
  * Agents get only `fngWindowsHbac` KDCs by default.
  * Clients that reach a 4.x KDC (for example Linux users requesting `cifs/<winsrv>`) bypass Windows HBAC.
  * Windows HBAC is therefore fully effective only once every KDC that users can reach is freeipa-ng ≥ 5.0. This is documented in the admin guide, and `winconfig-show` lists non-capable KDC servers as a warning.
* **Keys.** Set by the extop on freeipa-ng servers, so 4.x KDCs see only aes-sha1 keys and can still serve Windows hosts correctly, just without HBAC.
* **Upgrades.** `IPA_DATA_VERSION` is unchanged. The update file and plugin are idempotent and run on every ng server. Removing an ng server removes its `cn=masters` markers automatically.

---

## 15. Security analysis

| Threat | Mitigation |
|---|---|
| Stolen enrollment token | Single use by default with compare-and-swap on the home server; short default lifetime (24 h); scoped (`sub` exact or one label below the allowed domains); never re-keys existing hosts; hostgroups only those the minting admin may manage; revocable (`winenrolltoken-del`); stored only as a digest; never logged |
| Forged token | ES256 signature *and* a pre-registered `jti` entry with a matching digest are both required |
| OTP brute force | High-entropy `--random` OTP; uniform `InvalidCredentials`; 389-ds bind failures are logged |
| Compromised `ipaapi` process | It could already use the RA agent key (realm-equivalent). `fng-winenroll` is scoped by managed permissions to Windows hosts (never IPA servers), tokens, keys and escrow audit. Invariant P1 limits code paths. |
| Delegated admin reads escrow keys | Deny ACI A1 (only `fng-winenroll`). Full `admins` can rewrite ACIs: realms that require protection against full admins use `offline` escrow mode, where the private key never reaches the server. |
| LAPS or BitLocker disclosure | Envelopes are encrypted at rest and bound to host, account, `seq` and protector through the authenticated JWE header; reveal is authorized as the caller and audited before the secret is returned; post-reveal rotation; hosts cannot read or tamper with the audit trail (A3) |
| Malicious or replayed envelopes from a host | The host can only write its own entry (self ACI). The server checks `host`, `huid`, `kid`, monotonic `seq` and `ts`. A rogue host can only damage its own escrow. |
| Agent tampering by a local admin | Cannot gain server-side rights (self-service attributes only). KDC HBAC is authoritative and independent of agent health. Explicit mappings prevent landing in unmanaged accounts. |
| Name collision (IPA `administrator` → local Administrator) | DW-11 explicit mappings, reserved names, conflict detection (§12.2) |
| Rogue server or TLS MITM | CA pin at bootstrap; custom root trust afterwards; no fallback to system trust for IPA URLs; signed updates pinned to local publisher thumbprints |
| Policy abuse by delegated policy admins | Restricted and unrestricted split enforced by ACI target filters and server validation; hard blocklist for ksetup, agent and SAM keys; script and package items absent in 5.0 |
| Parser attacks (Registry.pol, INF, CSV, ZIP) | Server-only parsing; strict grammars; size, entry and ratio limits; no path traversal; fuzz tests (§16.1) |
| Secrets on the endpoint | DPAPI (`LocalMachine` scope, fixed entropy) plus a SYSTEM/Administrators ACL that the service and every elevated CLI verb set before writing state; `SecretString`; banned APIs; no secrets in logs or events; the `ksetup /setcomputerpassword` argument is visible only to administrators (documented) |
| NTLM, RC4, FIPS | None in server or agent; the KDB filter enforces aes-sha1-only keys for Windows targets; the escrow and token crypto use FIPS-approved primitives (P-256/P-384 ECDH/ECDSA, AES-GCM, SHA-2) |
| Denial of service through check-in volume | Write throttle; response digests; bounded request and response sizes |

---

## 16. Testing

### 16.1 Python unit tests (no server; `contrib/ng/run-tests.sh <path> -q`)

The `api` owner writes:

| Test file | Coverage |
|---|---|
| `ipatests/test_ipaserver/test_winbundle.py` | Every Registry.pol rule (each type, special names, malformed headers and entries, limits, offsets), INF (encodings, sections, allow-lists, ClearTextPassword), audit.csv, ZIP (traversal, symlink, ratio, prefixes), writer round trip, golden fixtures, and a Hypothesis-style randomized fuzz (seeded; no extra dependency if Hypothesis is absent) |
| `ipatests/test_ipaserver/test_winresultant.py` | Precedence, baseline, presets, key derivation, op ordering, digest stability, user scope, the restricted classifier |
| `ipatests/test_ipaserver/test_wincrypto.py` | JWS mint and verify, the claims checks, JWE encrypt and decrypt, header binding, cross vectors (§16.3), kid thumbprint |
| `ipatests/test_ipaserver/test_winbase.py` | NetBIOS and local-name derivation, SPN alias set, getkeytab ASN.1 golden bytes, password generator, canonical JSON, invariant P1 (grep) |
| `ipatests/test_ipaserver/test_winhbac_vectors.py` | Appendix A through `pyhbac` and through the provisioning algorithm |

The `schema` owner writes `ipatests/test_ipaserver/test_fng_schema.py`:

* the LDIF parses
* OIDs are unique and inside `P`
* names have the `fng` prefix and do not collide with any `install/share/*.ldif`
* every MAY or MUST attribute is defined
* `IPA_SCHEMA_FILES` and the `Makefile.am` lists contain the file
* the update file parses with `ipaserver.install.ldapupdate` (`LDAPUpdate.read_file` / parser)
* the update plugin's mapping builder is unit-tested

### 16.2 xmlrpc tests (live server; skip cleanly through `XMLRPC_test`)

The `api` owner writes these files, with trackers in `ipatests/test_xmlrpc/tracker/win*_plugin.py`:

| Test file | Coverage |
|---|---|
| `test_winconfig_plugin.py` | show, mod, validation, rotate |
| `test_winhost_plugin.py` | add/mod/del/show/find/disable, aliases, NetBIOS collisions, `--purge-escrow`, permissions per privilege |
| `test_winlocalgroupmap_plugin.py` | CRUD, membership, SID/name validation, authoritative rule |
| `test_winpolicy_plugin.py` | CRUD, items, unrestricted enforcement through a restricted admin, import/export bundle, resultant |
| `test_winenrolltoken_plugin.py` | mint, find, del; hostgroup authorization |
| `test_winjoin_plugin.py` | admin path; session endpoint through `requests` for OTP and token (single use, wrong server, expired, consumed, refund) |
| `test_wincheckin_plugin.py` | host-authenticated through a host keytab obtained in the test; check-in sections, digests, escrow intake, rotation guard |
| `test_winescrow_plugin.py` | reveal authorization, audit, post-reveal rotation, offline mode |

They run later in the E2E workflow against a freeipa-ng server container, never against the host realm.

### 16.3 Cross-implementation vectors

The `agent` owner commits `windows/agent/tests/vectors/jwe-escrow-p384.json`, generated with `python3 -I` and `jwcrypto` in the EL10 builder container:

```json
{"cases": [{"private_jwk": {…}, "public_jwk": {…}, "fng": {…}, "plaintext": {…}, "jwe": "…"}]}
```

The agent tests decrypt the vector with the private key (a test-only helper) and check that their own encryption round-trips. The same cases are stored in `ipatests/test_ipaserver/data/winescrow/jwe-escrow-p384.json` and asserts that the server decrypts them. The two files must be byte-identical; this is checked by CI.

### 16.4 C tests (cmocka; `make -C daemons check` in the builder)

The `kdc` owner adds `daemons/ipa-kdb/tests/ipa_kdb_winhbac_tests.c`:

* the evaluator over every Appendix A vector
* service mapping
* the key filter (mixed, aes-sha1-only and none-left inputs)
* mode decision (enforce or audit × allow, deny or error)
* S4U detection helper
* DN normalization compare
* the config boolean parser

### 16.5 .NET tests (container only)

```
podman run --rm --security-opt label=disable -v ${PWD}/windows/agent:/src:ro \
  -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 mcr.microsoft.com/dotnet/sdk:10.0 \
  bash -c 'cp -a /src /b && cd /b && dotnet build FreeIpaNg.Agent.slnx -c Release -p:EnableWindowsTargeting=true \
           && dotnet test tests/FreeIpaNg.Agent.Core.Tests -c Release && dotnet test tests/FreeIpaNg.Agent.Kerberos.Tests -c Release'
```

`windows/agent/eng/container-test.sh` wraps this. Coverage:

* Core: state machines including every crash and recovery branch, planners, ksetup `/dumpstate` parsing (fixtures), INF and CSV writers and readers, JWE, local names, digest handling, update verification logic, redaction.
* Kerberos: an in-process Kerberos.NET KDC for AS with the machine password, a forwardable TGS, and the Negotiate header format.

### 16.6 Real-Windows lab matrix

T-01 to T-10 are from the research report; T-11 to T-18 are added by this design.

| ID | Question | Design element |
|---|---|---|
| T-01 | ksetup registry footprint; `/dumpstate` format; `ncsupported` need | §13.5 |
| T-02 | Salt and principal Windows uses; need for short-name aliases; single reboot after a suffix change | §7.2 alias set, §13.4 |
| T-03 | SPNs requested at logon (`host` vs `RestrictedKrbHost`) and RDP (`TERMSRV`); is a host ticket requested at logon | §11.3, DW-4 |
| T-04 | RDP NLA for mapped realm users | `windows-rdp` |
| T-05 | Offline logon behaviour | documented limitation (Phase 3) |
| T-06 | `KerbTicketLogon` from a CP | Phase 3 only |
| T-07 | KDC proxy policy honoured; value format | §8.5 baseline |
| T-08 | IIS and WinRM with `HTTP/` and `WSMAN/` aliases | §11.3 mapping, alias set |
| T-09 | `DefaultLogonDomain` and the password-change UI | baseline |
| T-10 | ARM64 parity | arm64 MSI |
| T-11 | Windows accepts tickets under the previous machine password after `/setcomputerpassword` (OldVal); kvno ignored | DW-10, §13.6 |
| T-12 | `IGroupPolicyObject` on a workgroup realm member: GUIDs, `Save`, `**` values, `gpresult` | §13.10 |
| T-13 | User-hive policy timing at logon | §13.10 |
| T-14 | `secedit /configure` and `/export` round trip; `auditpol /restore` full-list semantics | §13.10 |
| T-15 | Explicit `/mapuser` at scale (500), removal syntax, unmapped principal denied | DW-11, §13.5 |
| T-16 | WiX v5 build, signing, silent install with hidden properties, upgrade, uninstall custom action, EventMessageFile on x64 and ARM64 | §13.13, §13.15 |
| T-17 | BitLocker WMI under LocalSystem; key ID prefix | §10.4 |
| T-18 | End-to-end Windows HBAC deny and allow for logon, RDP and SMB, the user-visible error, KDC log lines, audit mode | §11 |

---

## 18. Future work (documented, not built in this workflow)

* **Phase 2B, MDM.** MS-MDE2 discovery and enrollment, XCEP/WSTEP on the native CA (profile `fngWindowsMdmDevice`), OMA-DM `MDM.svc`, `csp` items, `EnterpriseEnrollment` DNS, the agent-triggered `RegisterDeviceWithManagement`. OIDs `P.1.1.200+`.
* **Phase 3, credential provider.** JIT accounts, OTP/RADIUS/passkey/IdP logon through the agent's Kerberos client with FAST, offline verifier, LogonUI fail-safe. OIDs `P.1.1.300+`.
* **Phase 4, domain-grade.** Samba AD "Windows Domain Services" or ODJ emulation after spikes S1 and S2. Not FIPS-capable.
* **Smaller items.**
  * `script`, `package`, `printer` and `admx` items (need code signing and an ADMX parser)
  * multiple-local-GPO per user
  * BitLocker protector management
  * profile deletion
  * PTR records
  * revocation checking in the agent
  * mTLS host certificates
  * external-group HBAC for trusted-realm users
  * conversion of existing non-Windows hosts
  * ansible-freeipa modules `ipawinhost`, `ipawinpolicy`, `ipawinlocalgroupmap`, `ipawinconfig`

---

## Appendix A. HBAC evaluation vectors (normative for the KDC and the server)

Notation:

| Symbol | Meaning |
|---|---|
| `U` | user `uid=jdoe` |
| `UG` | `jdoe.memberOf` = {`cn=staff`, `cn=eng` (nested in `cn=staff`)} |
| `H` | host `fqdn=ws1` |
| `HG` | `ws1.memberOf` = {`cn=wks`} |
| `S(x)` | the HBAC service x |
| `SG` | service group `windows` |

All rules are enabled allow rules unless stated otherwise.

| # | Rules | Request (client / host / service) | Expected |
|---|---|---|---|
| A1 | none | U / H / logon | deny |
| A2 | {user: all, host: all, svc: all} | U / H / logon | allow |
| A3 | {users: [U], hosts: [H], svcs: [S(rdp)]} | U / H / rdp | allow |
| A4 | same as A3 | U / H / logon | deny |
| A5 | {users: [cn=staff], hosts: [cn=wks], svcs: [SG]} | U / H / smb | allow (nested group and hostgroup through memberOf; service through group) |
| A6 | same as A5, but the rule has `ipaEnabledFlag=FALSE` | U / H / smb | deny |
| A7 | {users: [cn=other], host: all, svc: all} | U / H / logon | deny |
| A8 | {user: all, hosts: [cn=servers], svc: all} | U / H / logon | deny |
| A9 | {users: [U], host: all, svcs: [S(logon)]} | U / H / `MSSQLSvc` (unmapped) | deny |
| A10 | {users: [U], host: all, svc: all} | U / H / `MSSQLSvc` | allow |
| A11 | {user: all, host: all, svc: all} | foreign `bob@AD.EXAMPLE` / H / smb | allow |
| A12 | {users: [U], host: all, svc: all} | foreign / H / smb | deny |
| A13 | none | `host/linux1` (non-user) / H / smb | allow (bypass) |
| A14 | {users: ["UID=JDOE,CN=USERS,…" (different case)], hosts: [H], svc: all} | U / H / logon | allow (normalized DN compare) |
| A15 | {users: [U], hosts: [H], svc: all} with `accessRuleType=deny` | U / H / logon | deny (rule ignored) |
| A16 | {users: [U], hosts: [H], svcs: [S(logon)], sourceHost: [x]} | U / H / logon | allow (sourceHost ignored) |
| A17 | unknown client (no LDAP entry) | ghost / H / logon | deny (`WINDOWS_HBAC_UNKNOWN_CLIENT`) |

For provisioning (§12.1), A2 and A11 provision no accounts (category all). A3 and A5 provision `jdoe`.

## Appendix B. Agent event IDs (log `FreeIPA-ng`, source `fng-agent`)

| Range | Events |
|---|---|
| 1000-1099 | 1000 service started, 1001 service stopped, 1002 configuration loaded, 1003 state migrated |
| 1100-1199 | enrollment: 1100 started, 1101 pre-check failed (reason), 1102 trust bootstrapped (pin ok), 1103 CA pin mismatch, 1104 joined (fqdn, kvno), 1105 realm configured, 1106 reboot required, 1107 verified/operational, 1108 rolled back, 1109 token redirected to home server, 1110 enrollment failed (step, code) |
| 1200-1299 | check-in: 1200 completed with changes, 1201 server unreachable, 1202 authentication failed (keys revoked?), 1203 clock skew |
| 1300-1399 | accounts: 1300 created, 1301 disabled, 1302 deleted, 1303 name conflict (unmanaged account), 1304 group membership changed, 1305 provisioning truncated |
| 1400-1499 | machine password: 1400 rotated (kvno), 1401 rotation failed, 1402 recovered pending rotation, 1403 needs re-enrollment |
| 1500-1599 | LAPS: 1500 rotated (seq), 1501 escrow failed, 1502 rotation requested |
| 1600-1699 | BitLocker: 1600 escrowed (protector id prefix), 1601 escrow failed |
| 1700-1799 | policy: 1700 applied (digest), 1701 item failed (key), 1702 item reverted (key) |
| 1800-1899 | update: 1800 available, 1801 installed, 1802 verification failed |
| 1900-1999 | unjoin: 1900 unjoined |
| 9000-9099 | internal errors (exception type and correlation id only) |
