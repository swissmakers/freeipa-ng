# freeipa-ng Windows integration: administrator guide

Applies to: freeipa-ng 5.0 (API 2.258) and `fng-agent` 1.0.
Design reference: `doc/ng/windows-design.md` (section numbers such as §7.3
below refer to it).

> **Status (2026-10-23).** The server side, the KDC branch and the agent
> are implemented and unit-tested, but nothing has yet run on real Windows,
> and the xmlrpc and end-to-end suites have not yet run against a live
> freeipa-ng server. The Windows-side assumptions in this guide are tracked
> as lab items T-01 to T-18 (§17 of this guide). Do not use this in
> production until those items are closed.

---

## 1. What you get

freeipa-ng manages Windows machines **without Active Directory, NTLM, RC4 or
NT hashes**. A machine joins as a *Kerberos realm member* (the supported
`ksetup` mechanism). The signed service `fng-agent` drives and maintains the
join.

| Area | Function |
|---|---|
| Enrollment | `fng-agent` joins the machine with a one-time password, a single-use enrollment token, or an administrator's credentials. It sets the primary DNS suffix and configures `ksetup` (realm, KDCs, kpasswd, AES-only enctypes, host-to-realm mapping). |
| Logon | IPA users log on as `user@REALM`, or as `user` when a default logon domain is set. Each permitted user is mapped explicitly to a local account that the agent creates. |
| Access control | Ordinary IPA **HBAC** with five services: `windows-logon`, `windows-rdp`, `windows-smb`, `windows-http`, `windows-winrm`. freeipa-ng KDCs enforce it on every ticket for a Windows host, independently of the agent. |
| Local groups | *Local group maps* put IPA users and groups into local groups (Administrators, Remote Desktop Users, custom groups). |
| Policy | GPO-like policies: registry, security template, audit, firewall, services, certificate trust, drive maps, plus presets for browser SSO, NTLM restriction and screen lock. Registry.pol, GptTmpl.inf and audit.csv from GPO backups can be imported. |
| Machine password | Rotated by the agent (default every 30 days). Keys are always AES-SHA1 only. |
| LAPS | The password of a local administrator account is rotated and escrowed. Reveals are authorized per privilege, audited, and followed by a rotation. |
| BitLocker | Existing recovery passwords are escrowed and can be revealed by authorized helpdesk staff. |

What it is **not**: there is no domain join, no Group Policy engine on the
server, no NETLOGON, no SMB-based SYSVOL and no PAC group SIDs on Windows. The
Windows token of a realm user is the token of its *local* account.

---

## 2. Requirements

### 2.1 Server side

* freeipa-ng 5.0 on every server that agents talk to. `ipa-server-upgrade`
  (or a fresh install) creates the schema, the `cn=windows,cn=etc`
  configuration, the HBAC services, the privileges and roles, the
  enrollment service identity and the initial keys.
* For HBAC to be fully enforced, **every KDC that users can reach must be
  freeipa-ng 5.0**. FreeIPA 4.x KDCs issue tickets for Windows hosts without
  checking Windows HBAC (§14 of this guide).
* The realm must allow AES-SHA1 keys: `aes256-cts-hmac-sha1-96:normal` and
  `aes128-cts-hmac-sha1-96:normal` in `krbSupportedEncSaltTypes`. This is
  the default. `ipa winconfig-show` reports it as *Realm supports AES-SHA1
  keys*.
* Users need AES-SHA1 keys too. If AES-SHA1 was ever removed from the realm
  default (`krbDefaultEncSaltTypes`; *Realm default includes AES-SHA1 keys*
  in `winconfig-show`), users must change their password after it is
  re-added before they can log on to Windows.
* Network: Windows hosts reach the IPA servers on 88 and 464 (TCP and UDP)
  and 443. Port 443 alone is enough for Kerberos if a KDC proxy is
  configured (§9.2), once T-07 confirms it.

### 2.2 Windows side

* Windows 10 22H2, Windows 11 23H2 or later (Pro, Enterprise, Education,
  IoT Enterprise), or Windows Server 2019, 2022 or 2025 (Standard,
  Datacenter); x64 or ARM64.
* Home editions are refused. Machines joined to Active Directory or Entra ID
  are refused; unjoin them first.
* The computer name is the IPA host name's first label: at most 15
  characters, letters, digits and `-`, not only digits. The NetBIOS name is
  that label in upper case. Rename the machine before enrollment if needed.
  Enrollment tokens enforce this: a token never accepts another NetBIOS name,
  because the NetBIOS name decides the short-name principals
  (`cifs/<name>`, `host/<name>`, ...) the host receives.
* The name `ipa-ca.<domain>` is reserved for the IPA CA service and can never
  be a Windows host.
* The clock is within 2 minutes of the IPA server (the agent refuses larger
  skew). Kerberos allows 5 minutes later on.
* DNS resolves the IPA servers. The agent sets the primary DNS suffix
  itself.
* The `fng-agent` MSI, signed by your organisation's code-signing
  certificate. The MSI is built and signed by the CI workflow
  `.github/workflows/fng-agent.yml` on a Windows runner (§16).

---

## 3. Server preparation

### 3.1 Check the configuration

```
$ kinit admin
$ ipa winconfig-show --all
```

Check these fields:

| Field | Expected |
|---|---|
| Effective KDCs | every freeipa-ng KDC (servers that carry the `fngWindowsHbac` marker) |
| Windows API servers | every freeipa-ng server (marker `fngWindowsApi`) |
| KDCs that do not enforce Windows HBAC | empty; otherwise see §14 |
| Realm supports AES-SHA1 keys | True |
| Escrow public key, Enrollment key ID | present. If missing, run `ipa-server-upgrade` on one server, or `ipa winconfig-mod --rotate-escrow-key` / `--rotate-enrollment-key`. |
| Windows HBAC enforcement (`fngWinHbacEnforce`) | TRUE (enforce) or FALSE (audit only) |

The defaults after installation are:

| Setting (`winconfig-mod` option) | Default | Meaning |
|---|---|---|
| `--hbac-enforce` | TRUE | FALSE = the KDC only logs `would-deny` |
| `--machine-password-max-age` | 30 days | machine password rotation (1–365) |
| `--checkin-interval` | 900 s | agent check-in (300–86400) |
| `--enctypes` | aes256 + aes128-cts-hmac-sha1-96 | never anything else |
| `--default-logon-domain` | the realm | lets users type `jdoe` instead of `jdoe@REALM` |
| `--max-local-accounts` | 500 | cap on provisioned accounts per host (1–5000) |
| `--account-grace-days` | 30 | days a deprovisioned local account is kept disabled before deletion (0 = never delete) |
| `--laps-enabled` | TRUE | |
| `--laps-account` | unset | unset = the built-in Administrator (RID 500); otherwise this account is created |
| `--laps-max-age` | 30 days | |
| `--laps-post-reveal-rotation` | 8 hours | rotation after a reveal (0 = off) |
| `--bitlocker-escrow` | TRUE | |
| `--escrow-mode` | server | `offline`: the server holds only the public key (§8.4) |
| `--token-max-lifetime` | 720 hours | upper bound for `winenrolltoken-add --lifetime` |
| `--update-dns` | FALSE | TRUE: A/AAAA records of Windows hosts are updated from check-ins. A record that already existed when the host entry was created is never changed (it belongs to something else); delete a stale record of a re-created host by hand |
| `--kdc`, `--kdc-proxy-url`, `--ntp-server` | unset | explicit KDC list, KDC proxy, NTP peers (§9) |
| `--agent-min-version`, `--agent-update-*` | unset | update channel (§10) |

### 3.2 Delegate administration

Two roles are created; add your administrators or groups to them:

```
$ ipa role-add-member "Windows Administrator" --groups=windows-admins
$ ipa role-add-member "Windows Helpdesk" --groups=helpdesk
```

| Role | Privileges |
|---|---|
| Windows Administrator | Windows Host Administrators, Windows Policy Administrators, Windows Local Group Administrators, Windows Enrollment Administrators, Windows Configuration Administrators, Host Administrators, Host Group Administrators |
| Windows Helpdesk | Windows LAPS Readers, Windows BitLocker Recovery Readers |
| Windows Enrollment Service | internal (`uid=fng-winenroll`); do not change |

The privilege **Windows Policy Administrators (Unrestricted)** is
deliberately in no role. Grant it only to people who may change arbitrary
registry keys, user rights, services and trusted certificates on Windows
hosts (§7.2).

Members of `admins` hold every Windows privilege except the internal
Windows Enrollment Agent.

### 3.3 Host groups

Policies, local group maps, enrollment tokens and HBAC rules all work best on
host groups:

```
$ ipa hostgroup-add windows-workstations --desc="Windows workstations"
$ ipa hostgroup-add windows-servers --desc="Windows servers"
```

### 3.4 HBAC for Windows

HBAC decides two things for Windows hosts:

1. **At the KDC:** whether a user gets a ticket for the host. This applies
   to every rule, including category `all` rules such as `allow_all`.
2. **On the host:** for which users the agent creates a local account and
   a `ksetup` mapping. Only enabled rules that name users or groups
   **explicitly** (not `--usercat=all`) for `windows-logon` or `windows-rdp`
   provision accounts. A user without a local account cannot log on
   interactively, even if the KDC would allow it.

| HBAC service | Used for (Kerberos service class) |
|---|---|
| `windows-logon` | interactive logon (`host/`, `RestrictedKrbHost/`) |
| `windows-rdp` | Remote Desktop with NLA (`TERMSRV/`) |
| `windows-smb` | SMB file shares on the host (`cifs/`) |
| `windows-http` | IIS and other HTTP services, WinRM over the HTTP SPN (`HTTP/`) |
| `windows-winrm` | WinRM with the WSMAN SPN (`WSMAN/`) |

The service group `windows` contains all five.

Example: staff may log on to workstations, the server team may log on to
servers through the console and RDP, and everybody may use SMB shares on
servers:

```
$ ipa hbacrule-add win-ws-logon
$ ipa hbacrule-add-user win-ws-logon --groups=staff
$ ipa hbacrule-add-host win-ws-logon --hostgroups=windows-workstations
$ ipa hbacrule-add-service win-ws-logon --hbacsvcs=windows-logon

$ ipa hbacrule-add win-srv-admin
$ ipa hbacrule-add-user win-srv-admin --groups=server-team
$ ipa hbacrule-add-host win-srv-admin --hostgroups=windows-servers
$ ipa hbacrule-add-service win-srv-admin --hbacsvcs=windows-logon --hbacsvcs=windows-rdp

$ ipa hbacrule-add win-srv-smb --usercat=all
$ ipa hbacrule-add-host win-srv-smb --hostgroups=windows-servers
$ ipa hbacrule-add-service win-srv-smb --hbacsvcs=windows-smb
```

Check a decision with the usual tool:

```
$ ipa hbactest --user=jdoe --host=ws042.example.com --service=windows-logon
```

**`allow_all`.** The default rule `allow_all` also covers Windows hosts at the
KDC, but it provisions no accounts. To make the KDC enforce your Windows rules,
`allow_all` must be disabled (`ipa hbacrule-disable allow_all`). Before you do
that, create rules for every other service that relies on it (SSH, sudo and so
on). This affects Linux hosts too.

**Roll out in audit mode first.** Run with `ipa winconfig-mod --hbac-enforce=FALSE`.
The KDC then logs `IPA winhbac: would-deny …` instead of refusing. When the
log is clean, switch back to `--hbac-enforce=TRUE`.

**Changes take effect** at every KDC within 60 seconds. Tickets that were already
issued stay valid until they expire or are renewed; renewals are checked again.

---

## 4. Enroll a Windows 11 or Windows Server host

There are three ways to enroll. All end in the same state.

| Method | Good for | Who acts on the server | Credential on the machine |
|---|---|---|---|
| A. Enrollment token | bulk roll-out, imaging, self-service | Windows Enrollment Administrators, once per batch | a signed token (single or multi-use) |
| B. One-time password | one machine, pre-staged host entry | Windows Host Administrators, per host | the host's OTP |
| C. Administrator | a technician at the machine | nobody beforehand | the administrator's own IPA password |

### 4.1 Prepare the machine (all methods)

1. Install Windows (a supported edition; not Home) and apply updates.
2. Leave it in a workgroup. Do not join AD or Entra ID.
3. Set the computer name to the first label of the IPA host name (for
   `ws042.example.com`, the name is `WS042`) and restart:
   ```
   PS> Rename-Computer -NewName WS042 -Restart
   ```
4. Check time and DNS:
   ```
   PS> w32tm /stripchart /computer:ipa1.example.com /samples:1
   PS> Resolve-DnsName ipa1.example.com
   ```
5. Copy the signed MSI (`fng-agent-<version>-x64.msi` or `-arm64.msi`) and
   `Install-FngAgent.ps1` to the machine, or host the MSI on an HTTPS server.
6. Write down the IPA CA pin: the SHA-256 of the IPA CA certificate in DER
   form. `winenrolltoken-add` prints it as `CA certificate SHA-256`. On any
   enrolled Linux client you can also compute it:
   ```
   $ openssl x509 -in /etc/ipa/ca.crt -outform DER | sha256sum
   ```
   (If the CA was renewed, `/etc/ipa/ca.crt` holds several certificates;
   pin the current one.)
7. Write down the SHA-256 of your code-signing certificate (the
   *publisher pin*). The CI workflow prints it as `signer sha256=…`.

### 4.2 Method A: enrollment token

On an IPA client, as a Windows Enrollment Administrator:

```
$ ipa winenrolltoken-add --fqdn=ws042.example.com --hostgroup=windows-workstations
```

or, for a batch of 25 machines named `<anything>.example.com`, valid for
3 days:

```
$ ipa winenrolltoken-add --domain=example.com --max-uses=25 --lifetime=72 \
      --hostgroup=windows-workstations --desc="Floor 3 refresh"
```

The output shows the token **once**:

| Field | Use |
|---|---|
| Token | the credential; treat it like a password |
| Expires | end of validity (default 24 h; at most `--token-max-lifetime`) |
| Server | the *home server*: only this server redeems the token. The agent follows the redirect automatically. |
| Enrollment URL | `https://<home server>/ipa/session/winjoin` |
| CA certificate SHA-256 | the CA pin |
| msiexec command | a ready-made command line. It contains the token in clear text; prefer the bootstrap script below. |

Rules: a token never re-keys an existing host; `--domain` tokens accept only
host names exactly one label below a realm domain; you can only give
`--hostgroup` values whose membership you may change yourself. Revoke a
token with `ipa winenrolltoken-del <jti>`; list tokens with
`ipa winenrolltoken-find --expired=FALSE --exhausted=FALSE`.

On the Windows machine, in an elevated PowerShell:

```
PS> $t = Read-Host -AsSecureString 'Enrollment token'
PS> .\Install-FngAgent.ps1 -Server ipa1.example.com -Token $t `
        -CaSha256 <CA pin> -MsiPath .\fng-agent-1.0.0-x64.msi `
        -PublisherSha256 <publisher pin> -RebootPolicy defer
```

Use `-TokenFile <path>` instead of `-Token` for unattended installs, and
`-MsiUrl <https url> -MsiSha256 <hex>` instead of `-MsiPath` to download the
MSI. `-Domain example.com` sets the primary DNS suffix explicitly; by default
it comes from the token.

The script:

1. fetches `https://<server>/ipa/config/ca.crt` once and accepts it only if a
   certificate in it matches the pin;
2. verifies the MSI hash, its Authenticode signature and the publisher pin;
3. passes the token to the MSI as a protected temporary file;
4. runs `msiexec /qn /norestart`.

The agent service then enrolls in the background.

### 4.3 Method B: one-time password

On an IPA client, as a Windows Host Administrator:

```
$ ipa winhost-add ws042.example.com --random
$ ipa hostgroup-add-member windows-workstations --hosts=ws042.example.com
```

`--random` prints the one-time password. Add `--netbios-name=NAME` if the
first label is not a valid NetBIOS name, and `--force` if the host has no DNS
record yet. The host entry automatically gets the Windows service principal
aliases (`RestrictedKrbHost`, `TERMSRV`, `cifs`, `HTTP`, `WSMAN`, and the
short-name forms).

On the Windows machine, elevated:

```
PS> $otp = Read-Host -AsSecureString 'One-time password'
PS> .\Install-FngAgent.ps1 -Server ipa1.example.com -Otp $otp `
        -CaSha256 <CA pin> -MsiPath .\fng-agent-1.0.0-x64.msi `
        -PublisherSha256 <publisher pin> -Domain example.com
```

If the agent is already installed, enroll from the command line instead:

```
PS> & "$env:ProgramFiles\FreeIPA-ng\Agent\fng-agent.exe" enroll `
        --server ipa1.example.com --otp --ca-sha256 <CA pin> --domain example.com
```

`--otp` prompts for the password without echo.

### 4.4 Method C: administrator

The technician installs the MSI without enrollment properties and runs, elevated:

```
PS> & "$env:ProgramFiles\FreeIPA-ng\Agent\fng-agent.exe" enroll `
        --server ipa1.example.com --admin tech1@EXAMPLE.COM --ca-sha256 <CA pin> --domain example.com
```

The agent prompts for the password and obtains its own Kerberos ticket (it
never uses Windows credentials). The administrator needs *System: Add Hosts*
or *System: Add Windows Hosts* (for example the Windows Administrator role).
Administrators whose IPA account requires OTP or another second factor
cannot use this method in 5.0; use method B.

To re-enroll a Windows host that still has keys, add `--rejoin`.

### 4.5 Reboot and verify

With the default `REBOOT_POLICY=defer`, the agent waits for a reboot (event
1106). Reboot once, either yourself or at the next maintenance window
(`-RebootPolicy auto` reboots after a 10-minute warning, `now` immediately).

After the reboot, on the machine (elevated):

```
PS> & "$env:ProgramFiles\FreeIPA-ng\Agent\fng-agent.exe" status
PS> ksetup
PS> Get-WinEvent -LogName FreeIPA-ng -MaxEvents 20
```

Expect the state `Operational`, the realm with the KDCs in `ksetup`, and the
events 1100, 1102, 1104 (joined), 1105 (realm configured), 1106 (reboot
required) and 1107 (verified).

On the server:

```
$ ipa winhost-show ws042.example.com --policy-status
```

Expect *Enrollment state: joined*, *Agent state: operational*, a recent last
check-in, and *Policy in sync: True* after the first policy run.

### 4.6 First logon

On the Windows logon screen choose **Other user** and enter `jdoe@EXAMPLE.COM`
(the realm in upper case) or, with the default logon domain set, just `jdoe`.
Local accounts remain available as `.\Administrator` or `WS042\name`.

The user must be provisioned first. That needs an explicit HBAC rule for
`windows-logon` or `windows-rdp` (§3.4) and a check-in after the rule
changed. Run `fng-agent checkin` on the machine to apply it at once.

If the IPA password has expired or must be changed, Windows prompts for a new
one and changes it through kpasswd [lab T-09].

### 4.7 Windows Server specifics

* **Remote Desktop.** Allow the users with `windows-rdp`. Put them into the
  local group *Remote Desktop Users* with a local group map (§5.3). RDP with
  NLA for mapped realm users is lab item T-04.
* **SMB shares.** Clients get `cifs/<host>` tickets, checked against
  `windows-smb`. The server maps the principal to its local account, so NTFS
  ACLs must reference local accounts or local groups (fed by local group
  maps), not IPA groups.
* **IIS and WinRM.** `HTTP/` and `WSMAN/` aliases are present on the host
  entry. Access is checked against `windows-http` and `windows-winrm`
  [lab T-08].
* **Server Core.** Everything works from the command line; use
  `Install-FngAgent.ps1` or `msiexec` with the properties from §16.2.

### 4.8 Renaming and re-keying

* `ipa winhost-mod --netbios-name` works only while the host has no keys.
* **Never** run `ipa-getkeytab` or `kadmin ktadd` for a Windows host. The keys
  must come from the machine password that Windows holds. To re-key a broken
  host:
  ```
  $ ipa winhost-disable ws042.example.com
  $ ipa winhost-mod ws042.example.com --random
  ```
  Then, on the machine (elevated), run `fng-agent unjoin --keep-accounts`,
  reboot, and enroll again with `fng-agent enroll --otp …` (§4.3). The agent
  refuses to enroll while it is still joined. `--rejoin` exists only for the
  administrator method (§4.4), where it re-keys a host that still has keys.

---

## 5. Accounts and local groups

### 5.1 Provisioned accounts

For each host, the server computes the users that explicit, enabled HBAC rules
allow for `windows-logon` or `windows-rdp`. The agent then:

* creates a local account for each (`NetUserAdd`; a random password that is
  never stored or used; comment `fng:managed:<ipaUniqueID>`);
* adds it to *Users* (S-1-5-32-545);
* maps `uid@REALM` to it with `ksetup /mapuser`. There is never a `* *`
  mapping, so an unmapped principal cannot log on, and nobody lands in an
  unmanaged account such as Administrator.

Local names: the IPA `uid` if it is a valid Windows name (at most 20
characters, none of `" / \ [ ] : ; | = , + * ? < > @`) and not reserved
(`administrator`, `guest`, `defaultaccount`, `wdagutilityaccount`, `krbtgt`,
`system`, the LAPS account, BUILTIN group names). Otherwise the name is the
first 13 sanitized characters plus `-` and a 6-character hash, for example
`a.very.long.n-k3m9qa`. If an unmanaged local account already has the name,
the user is skipped and event 1303 is logged.

At most `--max-local-accounts` (default 500) users are provisioned per host,
sorted by `uid`. Event 1305 reports truncation.

### 5.2 Deprovisioning

When a user is no longer allowed, or is disabled in IPA, the agent disables the
local account, removes the mapping and removes the account from managed groups
at the next check-in. The account is deleted after `--account-grace-days`
(default 30; 0 = never). User profiles are kept. Unmanaged local accounts are
never touched.

### 5.3 Local group maps

```
$ ipa winlocalgroupmap-add ws-local-admins --sid=S-1-5-32-544 --desc="Helpdesk is local admin"
$ ipa winlocalgroupmap-add-user ws-local-admins --groups=helpdesk
$ ipa winlocalgroupmap-add-host ws-local-admins --hostgroups=windows-workstations

$ ipa winlocalgroupmap-add srv-rdp --sid=S-1-5-32-555
$ ipa winlocalgroupmap-add-user srv-rdp --groups=server-team
$ ipa winlocalgroupmap-add-host srv-rdp --hostgroups=windows-servers

$ ipa winlocalgroupmap-add app-users --group-name="App Users" --usercat=all
$ ipa winlocalgroupmap-add-host app-users --hosts=srv01.example.com
```

* A map only affects users who are provisioned on the host (§5.1). A map
  cannot grant logon by itself.
* `--sid` accepts BUILTIN groups: 544 Administrators, 545 Users, 547 Power
  Users, 551 Backup Operators, 555 Remote Desktop Users, 556 Network
  Configuration Operators, 558 Performance Monitor Users, 559 Performance
  Log Users, 562 Distributed COM Users, 569 Cryptographic Operators,
  573 Event Log Readers, 578 Hyper-V Administrators, 579 Access Control
  Assistance Operators, 580 Remote Management Users, 583 Device Owners (all
  `S-1-5-32-…`).
* `--group-name` creates a custom local group (comment `fng:managed`). An
  existing unmanaged group with that name is a conflict.
* `--authoritative=TRUE` removes members that no map lists, except well-known
  SIDs, BUILTIN groups, the RID-500 Administrator and the LAPS account. It is
  refused for *Users* (545). Without it the agent removes only members it
  added itself.
* Several maps for the same group are merged.

---

## 6. Policies

### 6.1 Model

A policy (`winpolicy`) is an IPA object like an HBAC rule:

* it applies to hosts and host groups (or `--hostcat=all`);
* its **user** items apply to users and groups (or `--usercat=all`) on those
  hosts; machine items ignore the user side;
* it holds a list of items; each item has a precedence key (for example the
  registry key and value name);
* when several policies set the same key, the **lowest priority number wins**
  (default 1000; 0–65535; ties are broken by name).

A built-in baseline (priority −1, cannot be overridden) always applies:

* Kerberos `SupportedEncryptionTypes` (AES only)
* the default logon domain
* the KDC proxy, if configured
* NTP, if configured
* trust of the IPA CA certificates
* `SCENoApplyLegacyAuditPolicy` whenever audit items exist

The server computes the result per host and per user. The agent applies it and
reverts anything that is no longer wanted.

```
$ ipa winpolicy-add workstations --priority=100 --desc="All workstations"
$ ipa winpolicy-add-host workstations --hostgroups=windows-workstations
$ ipa winpolicy-add-user workstations --groups=staff     # only for user items
```

### 6.2 Items

Items are JSON objects passed with `--item` (repeatable):

```
$ ipa winpolicy-add-item workstations --item='{"type":"inactivity-lock","seconds":600}'
$ ipa winpolicy-show workstations --items
$ ipa winpolicy-remove-item workstations --item-id=i1a2b3c4d
```

| Type | Example | Scope | Class |
|---|---|---|---|
| `registry` | `{"type":"registry","key":"SOFTWARE\\Policies\\Microsoft\\Windows\\Personalization","name":"NoLockScreen","action":"set","vtype":"REG_DWORD","data":1}` | machine (HKLM, through the local GPO) or `"scope":"user"` (HKCU) | restricted below `SOFTWARE\Policies\` and `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\`, otherwise unrestricted |
| `secedit` | `{"type":"secedit","section":"System Access","name":"MinimumPasswordLength","value":"14"}` | machine | `System Access`, `Event Audit`: restricted; `Privilege Rights`, `Registry Values`: unrestricted |
| `audit` | `{"type":"audit","subcategory":"{0CCE9215-69AE-11D9-BED3-505054503030}","name":"Logon","setting":"success_and_failure"}` | machine | restricted |
| `firewall` | `{"type":"firewall","name":"Allow RDP from admin net","direction":"in","action":"allow","protocol":"tcp","local_ports":"3389","remote_addresses":["10.1.0.0/24"],"profiles":["private","public"]}` | machine | restricted |
| `service` | `{"type":"service","name":"RemoteRegistry","start":"disabled","state":"stopped"}` | machine | unrestricted |
| `certificate-trust` | `{"type":"certificate-trust","store":"Root","pem":"-----BEGIN CERTIFICATE-----\n…"}` | machine | unrestricted |
| `drive-map` | `{"type":"drive-map","letter":"S:","unc":"\\\\files.example.com\\shared","label":"Shared","persistent":true}` | user | restricted if the server is in a realm domain |
| `browser-sso` (preset) | `{"type":"browser-sso","browsers":["edge","chrome","firefox"]}` | machine | restricted |
| `ntlm-restrict` (preset) | `{"type":"ntlm-restrict","mode":"audit","exceptions":["legacy.example.com"]}` | machine | restricted |
| `inactivity-lock` (preset) | `{"type":"inactivity-lock","seconds":600}` | machine | restricted |

Registry actions are `set`, `set_if_absent`, `delete`, `delete_all_values`,
`delete_key` and `create_key`. Value types are `REG_SZ`, `REG_EXPAND_SZ`,
`REG_MULTI_SZ` (list), `REG_DWORD`, `REG_QWORD` and `REG_BINARY` (base64).

`browser-sso` configures Kerberos (Negotiate) for the realm domains in Edge,
Chrome and Firefox; add `"delegate":true` to also allow credential delegation.
`ntlm-restrict` sets `RestrictSendingNTLMTraffic` (1 = audit, 2 = deny) with
optional exceptions. Domain-profile firewall rules have no effect on
workgroup machines; the server warns about them.

Never accepted, by the server or by the agent:

* keys below `SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\` (owned by ksetup),
  `SOFTWARE\FreeIPA-ng\` and `SYSTEM\CurrentControlSet\Services\fng-agent\`;
* the `SAM` and `SECURITY` hives;
* services `fng-agent`, `EventLog`, `RpcSs`, `RpcEptMapper`, `DcomLaunch`,
  `SamSs`, `LSM` and `Winmgmt`;
* item types `script`, `package`, `printer`, `admx` and `csp` (not in 5.0).

### 6.3 Restricted and unrestricted policies

Windows Policy Administrators can only manage **restricted** content: the
Policies registry keys, password and lockout policy, audit, firewall, drive
maps to realm servers and the presets. Anything that can run code or change
trust is **unrestricted**: other registry keys, user rights, services,
trusted certificates and drive maps to foreign servers. Unrestricted items
need a policy flagged as unrestricted, which only Windows Policy
Administrators (Unrestricted) can set:

```
$ ipa winpolicy-add hardening --priority=50
$ ipa winpolicy-mod hardening --unrestricted=TRUE
$ ipa winpolicy-add-item hardening \
      --item='{"type":"service","name":"RemoteRegistry","start":"disabled","state":"stopped"}'
```

Once a policy is flagged, restricted policy administrators can no longer
change or delete it.

The class is enforced again whenever the effective policy is computed: an
unrestricted item stored in a policy without the flag (for example written
with plain LDAP by a restricted policy administrator) is ignored, and
`ipa winpolicy-resultant` lists it under *warnings*.

### 6.4 Import a GPO

Build the settings on a reference machine or in GPMC, then back them up:

* GPMC: *Back Up…* on the GPO gives a folder `{GUID}\DomainSysvol\GPO\…`;
* local policy: `LGPO.exe /b C:\backup` on the reference machine.

ZIP the backup folder and import it:

```
$ ipa winpolicy-add office-baseline --priority=200
$ ipa winpolicy-add-host office-baseline --hostgroups=windows-workstations
$ ipa winpolicy-import-bundle office-baseline --in=office-baseline.zip
```

Imported files:

| File | Becomes |
|---|---|
| `Machine/Registry.pol` | machine `registry` items |
| `User/Registry.pol` | user `registry` items |
| `Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf` | `secedit` items (System Access, Event Audit, Privilege Rights, Registry Values) and `service` items (Service General Setting) |
| `Machine/Microsoft/Windows NT/Audit/audit.csv` | `audit` items |

Options:

* `--replace` first removes items that came from an earlier bundle.
* `--ignore-unsupported` turns unsupported content (scripts, preferences,
  software installation, group membership, file security and so on) into
  warnings instead of errors.
* A single file can be imported without a ZIP. A bare `Registry.pol` needs
  `--scope=machine` or `--scope=user`.

Limits: 1 MiB compressed, 64 files, 4 MiB uncompressed, compression ratio
100:1, no encrypted entries, no symbolic links, no path traversal. If any
item is unrestricted, the import fails unless the policy is flagged
unrestricted.

Export:

```
$ ipa winpolicy-export-bundle office-baseline --out=office-baseline-export.zip
$ ipa winpolicy-export-bundle office-baseline --original --out=as-imported.zip
```

### 6.5 Check the effective policy

```
$ ipa winpolicy-resultant ws042.example.com
$ ipa winpolicy-resultant ws042.example.com --user=jdoe --all
$ ipa winhost-show ws042.example.com --policy-status
```

The resultant lists the policies that apply, the winning items, the items that
lost (`overridden`) and warnings. `--policy-status` compares the digest the
agent last applied with the current one and shows failing items.

### 6.6 How the agent applies policy

* Order: machine registry (local GPO), security template (`secedit`), audit
  (`auditpol`), firewall (rules named `FNG <name>` in group `FreeIPA-ng`),
  services, certificates, then user registry (into `HKU\<SID>` while the
  user's hive is loaded, and at logon) and drive maps (at logon).
* Before changing a setting for the first time, the agent records the
  previous value. When an item disappears, the previous value is restored.
* A failing item does not stop the others. It is reported to the server,
  logged as event 1701 and retried at every check-in.
* `fng-agent apply-policy` applies at once. Otherwise policy is applied at
  each check-in (default every 15 minutes) when it changed.

---

## 7. Machine password

The agent rotates the machine password when it is older than
`--machine-password-max-age` (default 30 days, per host with
`ipa winhost-mod --machine-password-max-age`). The rotation is crash-safe: the
new password is stored before the server call and probed against the KDC
after an interruption.

```
$ ipa winhost-mod ws042.example.com --agent-action=rotate-password
$ ipa winhost-find --stale-password=45
```

The server refuses rotations less than 10 minutes apart. If both the old and
the new password fail at the KDC, the agent logs event 1403: re-key the host
as in §4.8.

---

## 8. LAPS and BitLocker

### 8.1 LAPS

With `--laps-enabled=TRUE` (default) the agent manages the password of the
built-in Administrator (RID 500), or of the account named with
`--laps-account` (created and added to Administrators if missing). The
password is 24 random characters. It is escrowed to the server **before** it
is set locally, so the escrowed password is always the one in use.

```
$ ipa winlaps-show ws042.example.com --reason="ticket 4711"
$ ipa winlaps-show ws042.example.com --all --reason="audit"     # history
$ ipa winlaps-rotate ws042.example.com --reason="technician left"
```

* Only members of *Windows LAPS Readers* (role Windows Helpdesk) may reveal.
* Every reveal is written to the host's escrow audit trail **before** the
  password is returned, and logged as `FNG-AUDIT event=laps-reveal …` in the
  httpd error log. If the audit write fails, the reveal fails.
* After a reveal the password is rotated after `--laps-post-reveal-rotation`
  hours (default 8).
* The audit trail (newest 100 records) is shown by
  `ipa winhost-show ws042.example.com --all` (*Escrow audit*). Records are
  added one by one, so concurrent reveals, also on different servers, never
  remove each other's records; identical records written in the same second
  are stored once.

### 8.2 BitLocker

With `--bitlocker-escrow=TRUE` (default) the agent escrows every existing
numerical recovery password protector at each check-in. It never creates,
removes or rotates protectors. Use your usual tooling (`manage-bde`,
`Enable-BitLocker -RecoveryPasswordProtector`) for that [lab T-17].

```
$ ipa winbitlocker-show ws042.example.com --key-id=4E1F2A3B --reason="user locked out"
$ ipa winbitlocker-show ws042.example.com --volume=<volume GUID> --reason="disk recovery"
```

`--key-id` is the first 8 or more hex digits of the *Key ID* that the BitLocker
recovery screen shows. Only members of *Windows BitLocker Recovery Readers*
may reveal; reveals are audited like LAPS reveals.

### 8.3 Escrow keys

Secrets are stored as encrypted envelopes (JWE, ECDH-ES P-384 and AES-256-GCM)
for the realm escrow key. In the default `server` mode the private key is
stored in LDAP behind an access rule that only the internal enrollment
service passes. Not even `admins` can read it directly.

```
$ ipa winconfig-mod --rotate-escrow-key
```

creates a new escrow key. Old keys are kept, so old envelopes still decrypt.
Agents re-escrow BitLocker passwords under the new key, and LAPS uses it from
the next rotation.

### 8.4 Offline escrow mode

`admins` can change access rules, so a full administrator could in principle
reach the escrow private key. If your threat model includes that, keep the
private key off the servers:

```
$ openssl ecparam -name secp384r1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out escrow-private.pem
$ openssl ec -in escrow-private.pem -pubout -out escrow-public.pem
$ ipa winconfig-mod --escrow-mode=offline --escrow-public-key="$(cat escrow-public.pem)"
```

Store `escrow-private.pem` offline (for example on an encrypted medium in a
safe). The server then returns only envelopes, and the client decrypts them
locally:

```
$ ipa winlaps-show ws042.example.com --private-key-file=escrow-private.pem --reason="ticket 4711"
$ ipa winbitlocker-show ws042.example.com --key-id=4E1F2A3B --private-key-file=escrow-private.pem
```

Switching back to `server` mode creates a new server key. Envelopes made under
the offline key can still be decrypted only with the offline key.

### 8.5 Backups

`ipa-backup` contains the escrow private key (in `server` mode) and the
enrollment signing key. Protect backups like the realm itself.

---

## 9. Realm settings for Windows

### 9.1 KDCs

By default the agent uses every freeipa-ng KDC, in an order rotated per host.
To pin a list:

```
$ ipa winconfig-mod --kdc=ipa1.example.com --kdc=ipa2.example.com
```

The first three KDCs are also used as kpasswd servers.

### 9.2 KDC proxy

For laptops outside the network, publish the IPA KDC proxy (`ipa-server-install`
enables it on port 443 under `/KdcProxy`) and configure it:

```
$ ipa winconfig-mod --kdc-proxy-url=https://ipa1.example.com/KdcProxy
```

The baseline writes the Windows KDC proxy policy for the realm [lab T-07].

### 9.3 Time

```
$ ipa winconfig-mod --ntp-server=ipa1.example.com --ntp-server=ipa2.example.com
```

configures `w32time` through the baseline policy. Without it, Windows keeps its
own time source.

### 9.4 Default logon domain

`--default-logon-domain` defaults to the realm, so users can type `jdoe`. Set
it to an empty value to make users type `jdoe@EXAMPLE.COM` [lab T-09].

---

## 10. Agent updates

The server offers updates; the agent decides whether to install them:

```
$ ipa winconfig-mod --agent-update-version=1.0.3 \
      --agent-update-url='https://repo.example.com/fng-agent-1.0.3-{arch}.msi' \
      --agent-update-sha256=x64:<hex> --agent-update-sha256=arm64:<hex> \
      --agent-min-version=1.0.0
```

The agent installs only a newer version, and only if all of these hold:

* the SHA-256 matches;
* the Authenticode signature is valid;
* the signer certificate is in the agent's **local** publisher pin list.

The pin list is compiled into the agent and can be set by the MSI property
`PUBLISHER_SHA256`. The server cannot add pins. Hosts below `--agent-min-version`
log a warning but keep working.

---

## 11. Unjoin and decommission

From the server:

```
$ ipa winhost-mod ws042.example.com --agent-action=unjoin
```

The agent unjoins at its next check-in. On the machine you can also run
`fng-agent unjoin` (elevated), or uninstall the MSI, which unjoins
automatically. Unjoin does the following:

1. reverts all policy settings and removes the `FreeIPA-ng` firewall rules;
2. runs `ksetup /removerealm`, which removes the mappings;
3. disables the managed local accounts (`--uninstall` deletes them unless
   `--keep-accounts` is given);
4. removes the logon task, reports `unjoined` and wipes its secrets.

Reboot afterwards (event 1900). Then, on the server:

```
$ ipa winhost-disable ws042.example.com                 # keep the entry and escrow
$ ipa winhost-del ws042.example.com --purge-escrow      # or delete everything
```

`winhost-del` refuses to delete a host with escrowed LAPS or BitLocker secrets
unless `--purge-escrow` is given. Recover any BitLocker key you still need
first.

---

## 12. Monitoring

```
$ ipa winhost-find --stale-checkin=24          # no check-in for a day
$ ipa winhost-find --stale-password=45         # machine password too old
$ ipa winhost-show ws042.example.com --all     # inventory, last report, escrow audit
```

KDC decisions are logged by `krb5kdc` (`/var/log/krb5kdc.log` or the journal):

```
IPA winhbac: allow client=jdoe@EXAMPLE.COM server=TERMSRV/ws042.example.com@EXAMPLE.COM host=… service=windows-rdp rule=win-srv-admin mode=enforce
IPA winhbac: deny client=… service=windows-logon … mode=enforce
IPA winhbac: would-deny … mode=audit
```

A denied request carries the status `WINDOWS_HBAC_DENIED` (or
`WINDOWS_HBAC_UNKNOWN_CLIENT`, `WINDOWS_HBAC_ERROR`) in the KDC's `TGS_REQ` or
`AS_REQ` line.

Agent events (Windows log *FreeIPA-ng*, source `fng-agent`):

| Range | Topic |
|---|---|
| 1000–1003 | service start/stop, configuration, state migration |
| 1100–1110 | enrollment (1101 pre-check failed, 1103 CA pin mismatch, 1104 joined, 1106 reboot required, 1107 operational, 1108 rolled back, 1109 redirected to the token's home server, 1110 failed) |
| 1200–1203 | check-in (1201 server unreachable, 1202 authentication failed, 1203 clock skew) |
| 1300–1305 | accounts (1303 name conflict, 1305 provisioning truncated) |
| 1400–1403 | machine password (1403 needs re-enrollment) |
| 1500–1502, 1600–1601 | LAPS, BitLocker |
| 1700–1702 | policy (1701 item failed, 1702 item reverted) |
| 1800–1802 | update (1802 verification failed) |
| 1900 | unjoined |
| 9000–9099 | internal errors (exception type and correlation id only) |

Events contain identifiers only, never passwords, tokens or keys.

---

## 13. Troubleshooting

| Symptom | Likely cause | What to do |
|---|---|---|
| Event 1101 *pre-check failed* | Home edition, AD or Entra join, computer name ≠ first label of the FQDN, name longer than 15 characters, clock skew > 120 s | Fix the machine (§4.1), then `fng-agent enroll` (it resumes from the failed step) |
| Event 1103 *CA pin mismatch* | wrong `-CaSha256`, or a proxy intercepts TLS | Recompute the pin (§4.1 step 6). Never disable the pin. |
| `InvalidCredentials` at enrollment | wrong or used OTP; unknown, revoked or tampered token | Issue a new OTP (`winhost-mod --random`) or token |
| `TokenExpired`, `TokenConsumed` | token past `exp`, or no uses left | New token |
| Event 1109, `TokenWrongServer` | token redeemed on another server; the agent retries the home server | Ensure the home server is reachable. If it was removed, issue a new token. |
| `HostExists` | a token was used for an existing host; tokens never re-key | Use method B (OTP) or method C (with `--rejoin` if the host still has keys), or delete the stale host entry |
| `HostNotEnrollable` | OTP path on a host without `fngWindowsHost` or with keys; admin path on a non-Windows host | Create the host with `winhost-add`. Converting a Linux host entry is not supported. |
| `RealmEnctypes` / *realm does not allow AES-SHA1 keys* | `krbSupportedEncSaltTypes` lacks AES-SHA1 | Re-add `aes256-cts-hmac-sha1-96:normal` and `aes128-cts-hmac-sha1-96:normal` |
| Logon: *The user name or password is incorrect* for a valid IPA user | user not provisioned (no explicit HBAC rule, or no check-in yet), or the KDC denied | `ipa hbactest …`; `fng-agent checkin`; check `IPA winhbac:` in the KDC log |
| Logon: *the trust relationship … failed* / *no computer account* | machine keys on the server do not match the machine password | Event 1403? Re-key the host (§4.8) |
| `KDC_ERR_ETYPE_NOSUPP` for a user | the user has no AES-SHA1 keys | The user changes the password (§2.1) |
| KDC log `would-deny` but access works | audit mode | `ipa winconfig-mod --hbac-enforce=TRUE` when ready |
| Access works though a rule forbids it | a 4.x KDC answered, or `allow_all` is enabled | `winconfig-show` (*KDCs that do not enforce Windows HBAC*); disable `allow_all` (§3.4) |
| Event 1303 *name conflict* | an unmanaged local account or group already has the name | Rename or remove the local account, or change the IPA uid |
| `policy_failures` > 0 / event 1701 | an item cannot be applied (bad path, service missing) | `ipa winhost-show HOST --policy-status`, then fix or remove the item |
| Event 1201 / stale check-in | network, DNS or TLS to the servers | `Test-NetConnection ipa1.example.com -Port 443`; `fng-agent checkin` |
| Event 1202 | the host's keys were removed (`winhost-disable`) or the password is out of sync | Re-key (§4.8) |
| Event 1802 | the update failed hash, signature or pin checks | Check `--agent-update-sha256` and the publisher pins |

`fng-agent diag` (elevated) writes a redacted diagnostic bundle to
`%ProgramData%\FreeIPA-ng\Agent\diag\`. It never contains secrets. The agent's
state lives in `%ProgramData%\FreeIPA-ng\Agent\` (readable only by SYSTEM and
Administrators); do not edit it.

---

## 14. Mixed topology with FreeIPA 4.13.4

* The schema is additive and replicates to 4.13.4 servers. They store but
  ignore it, and Windows host entries look like normal hosts there.
* `win*` commands exist only on freeipa-ng servers. Agents talk only to
  servers that advertise the `fngWindowsApi` marker, and by default use only
  KDCs that advertise `fngWindowsHbac`.
* **4.x KDCs do not enforce Windows HBAC.** A client that reaches a 4.x KDC,
  for example a Linux user requesting `cifs/<winserver>`, bypasses Windows
  HBAC. Windows HBAC is complete only when every KDC that users can reach is
  freeipa-ng 5.0. `winconfig-show` lists the KDCs that do not enforce it.
* Windows hosts can still authenticate against 4.x KDCs, because their keys
  are AES-SHA1 only.

---

## 15. Security notes

* No NTLM, RC4, DES or NT hashes anywhere. The KDC ignores any key of a
  Windows host that is not AES-SHA1.
* Enrollment tokens are single-use by default, short-lived, scoped to a name or
  domain, redeemed only on their home server, stored only as a digest and
  revocable. Treat a token like a password. Prefer the bootstrap script or a
  token file to putting a token on a command line.
* The agent trusts only the pinned IPA CA for IPA URLs and installs only
  updates signed by pinned publishers.
* The agent passes the machine password to `ksetup /setcomputerpassword` as an
  argument. Local administrators can see process command lines; they are
  trusted on the machine anyway.
* Local administrators of a Windows host cannot gain rights on the server. The
  KDC enforces HBAC whatever the agent does.
* The escrow private key is reachable for `admins` who rewrite access rules;
  use offline mode if that matters (§8.4).

---

## 16. Reference

### 16.1 Agent command line (`fng-agent.exe`)

| Verb | Function |
|---|---|
| `enroll [--server S] (--token T \| --token-file F \| --otp \| --admin PRINCIPAL) [--ca-sha256 H] [--domain D] [--reboot defer\|auto\|now] [--server-generated-password] [--rejoin]` | enroll (`--rejoin` only with `--admin`), or resume a failed enrollment when no credential is given; refused while the machine is joined |
| `status [--json]` | state, without secrets |
| `checkin` | check in now |
| `apply-policy` | apply policy now |
| `rotate-machine-password`, `rotate-laps`, `escrow-bitlocker` | run that task now |
| `unjoin [--keep-accounts] [--uninstall] [--quiet]` | unjoin (§11) |
| `diag` | redacted diagnostic bundle |
| `version` | version |

All verbs except `status`, `version` and `user-logon` (used by the logon task)
need an elevated prompt.

### 16.2 MSI properties

| Property | Meaning |
|---|---|
| `ENROLL_URL` | enrollment server (host name or URL) |
| `ENROLL_TOKEN_FILE` | file with the token; deleted after use |
| `ENROLL_TOKEN`, `ENROLL_OTP` | the credential (hidden properties; prefer the file) |
| `CA_SHA256` | the CA pin |
| `DOMAIN` | primary DNS suffix |
| `REBOOT_POLICY` | `defer` (default), `auto`, `now` |
| `PUBLISHER_SHA256` | `;`-separated publisher pins for updates (kept across upgrades) |

Example (unattended, token file):

```
msiexec /i fng-agent-1.0.0-x64.msi /qn /norestart /l*v C:\Windows\Temp\fng-agent-install.log ^
    ENROLL_URL=https://ipa1.example.com ENROLL_TOKEN_FILE=C:\ProgramData\fng\enroll.jws ^
    CA_SHA256=<CA pin> DOMAIN=example.com
```

### 16.3 Building the agent

The agent builds and its tests run on Linux in the .NET SDK container
(`windows/agent/eng/container-test.sh`). Signed MSIs need a Windows runner:
see `.github/workflows/fng-agent.yml`. The workflow needs:

* a Windows runner label (variable `WINDOWS_RUNNER`);
* the variables `FNG_TIMESTAMP_URL` and `FNG_PUBLISHER_PINS`;
* the secrets `FNG_SIGNING_PFX_BASE64` and `FNG_SIGNING_PFX_PASSWORD`.

---

## 17. Limitations in 5.0 and open lab validation

### 17.1 Limitations

* No logon while the KDC is unreachable is assumed [lab T-05]. Use the KDC
  proxy for roaming machines, and keep the LAPS account for emergencies.
* No MFA at the Windows logon screen: users whose IPA authentication requires
  OTP, passkey, RADIUS or an external IdP cannot log on to Windows
  (credential provider, Phase 3).
* Windows tokens contain local SIDs only. File ACLs on Windows servers use
  local accounts and local groups.
* No scripts, software installation, printers, ADMX or MDM/CSP items.
* RBCD (resource-based constrained delegation) to a Windows host works only
  with HBAC rules whose service category is `all`. Classic constrained
  delegation is checked per service.
* Windows SPNs must be aliases of the `winhost` entry. A separate IPA service
  entry for, say, `cifs/ws042` is not covered by Windows HBAC.
* External (trusted-realm) users match only Windows HBAC rules with
  `--usercat=all` and are never provisioned.
* Converting an existing non-Windows host entry is not supported.
* User-scope registry policy for users who are not logged on waits until
  their next logon. Logon scripts must be UNC paths within the realm domains.
* Reverting a `delete_key` registry item does not restore the deleted keys.
* Revocation checking of the IPA CA in the agent is off.
* No Web UI pages, healthcheck checks or Ansible modules yet.

### 17.2 Lab validation still open

These items must pass on real Windows (Windows 11 24H2/25H2 and Server 2025;
x64 and ARM64) before production use:

| ID | What must be verified | Status |
|---|---|---|
| T-01 | `ksetup` registry footprint and `/dumpstate` output format; whether `ncsupported` is needed | open |
| T-02 | Which principal and salt Windows uses for its own key; whether short-name aliases are needed; one reboot after the DNS suffix change is enough | open |
| T-03 | SPNs requested at interactive logon (`host` vs `RestrictedKrbHost`) and RDP (`TERMSRV`) | open |
| T-04 | RDP with NLA (CredSSP) for mapped realm users | open |
| T-05 | Behaviour with the KDC unreachable (any cached logon?) | open (Phase 3 for a fix) |
| T-06 | `KerbTicketLogon` from a credential provider | Phase 3 only |
| T-07 | KDC proxy policy honoured for a non-AD realm; value format | open |
| T-08 | IIS and WinRM with the `HTTP/` and `WSMAN/` aliases | open |
| T-09 | `DefaultLogonDomain` and the password-change UI | open |
| T-10 | ARM64 parity (runtime) | open (arm64 build compiles) |
| T-11 | Windows accepts tickets under the previous machine password after rotation | open |
| T-12 | Local GPO through `IGroupPolicyObject` on a realm member (GUIDs, `Save`, `**del.` values); real GPMC and LGPO backups as import fixtures | open |
| T-13 | Timing of user-hive policy at logon | open |
| T-14 | `secedit` and `auditpol` round trip; real GptTmpl.inf/audit.csv fixtures | open |
| T-15 | 500 explicit `/mapuser` mappings; removal syntax; unmapped principal denied | open |
| T-16 | WiX v5 build, signing, silent install with hidden properties, upgrade, uninstall action, event message file on x64 and ARM64 | open |
| T-17 | BitLocker WMI under LocalSystem; key ID format | open |
| T-18 | End-to-end HBAC allow and deny for logon, RDP and SMB, the user-visible error, KDC log lines, audit mode; Windows accepting AES-SHA1-only session keys | open |

---

## 18. Future work

Planned, not part of 5.0:

* **Phase 2B, MDM:** a self-hosted MDM (MS-MDE2, XCEP/WSTEP on the IPA CA,
  OMA-DM) for CSP-based policy and Windows enrollment without the agent.
* **Phase 3, credential provider:** MFA (OTP, passkey, IdP) at logon,
  just-in-time accounts, offline logon and a fail-safe logon UI.
* **Phase 4, domain-grade semantics:** Samba AD "Windows Domain Services" or
  offline domain join emulation, only after research spikes. Not FIPS-capable.
* Smaller items: script, package, printer and ADMX policy items; per-user
  local GPO; BitLocker protector management; profile deletion; PTR records;
  agent revocation checking; mTLS host certificates; external-group HBAC for
  trusted-realm users; converting existing hosts; Web UI pages; healthcheck
  checks; Ansible modules.
