# fng-agent: FreeIPA-ng Windows agent

`fng-agent` joins a Windows machine to a freeipa-ng realm as a **Kerberos realm member** (`ksetup`), keeps local
accounts, local groups and policy in sync with the server, rotates the machine password, and escrows LAPS and
BitLocker secrets. It never uses Active Directory, NTLM, RC4, NT hashes, SSPI or Windows default credentials.

This source is part of the main freeipa-ng repository. Publish the signed
installer as a release artifact; no separate source repository is required.
See the [design](../../doc/ng/windows-design.md) and
[release status](../../doc/ng/STATUS.md) before deployment.

## Layout (§13.1)

| Path | Content |
|---|---|
| `src/FreeIpaNg.Agent.Core` | All logic, `net10.0`, no Windows APIs, no P/Invoke. Interfaces for every platform service (§13.2). |
| `src/FreeIpaNg.Agent.Kerberos` | Kerberos.NET wrapper: AS with password, forwardable TGS, SPNEGO `Negotiate` token. |
| `src/FreeIpaNg.Agent.Platform.Windows` | Windows implementations (netapi32, `IGroupPolicyObject`, `INetFwPolicy2`, SCM, WMI, DPAPI, WinVerifyTrust, Event Log). |
| `src/FreeIpaNg.Agent.Service` | `fng-agent.exe`: Windows service host, DI composition, CLI. |
| `tests/FreeIpaNg.Agent.Core.Tests` | xUnit, Linux. Fakes for every Windows adapter plus a fake freeipa-ng server. |
| `tests/FreeIpaNg.Agent.Kerberos.Tests` | xUnit, Linux, against an in-process Kerberos.NET KDC. |
| `tests/FreeIpaNg.Agent.Platform.Windows.Tests` | Compiled on Linux, executed on Windows only (read-only by default; destructive lab tests with `FNG_LAB_DESTRUCTIVE=1`). |
| `tests/vectors` | Cross-implementation vectors (§16.3) and their generator. |
| `packaging/wix` | WiX v5 MSI source (built on a Windows runner). |
| `packaging/bootstrap/Install-FngAgent.ps1` | PowerShell bootstrap (§13.16). |
| `eng/container-test.sh` | Build and test inside `mcr.microsoft.com/dotnet/sdk:10.0` (§16.5). |
| `../../.github/workflows/fng-agent.yml` | GitHub/Gitea Actions workflow (repository root): vector identity check, Linux tests, Windows publish, signing, MSI. |

## Build and test (Linux, container only)

```sh
eng/container-test.sh            # restore --locked-mode, build all 7 projects, run Core + Kerberos tests
eng/container-test.sh lock       # regenerate packages.lock.json after a package change
eng/container-test.sh vectors    # re-emit tests/vectors/jwe-agent-p384.json (agent -> server direction)
```

`NUGET_CACHE=<dir>` reuses a host directory as the NuGet cache. Nothing is installed on the host.

The vector files are copied byte-identically to `ipatests/test_ipaserver/data/winescrow/` (§16.3). Regenerating
them creates new keys and envelopes, so the server copy must be updated in the same change.

The JWE vectors are generated with the server's library (python3-jwcrypto) in the EL10 builder image:

```sh
podman run --rm --security-opt label=disable -v "$PWD/tests/vectors:/v" localhost/freeipa-ng-builder:el10 \
    python3 -I /v/generate_vectors.py /v                                   # jwe-escrow-p384.json, canonical-json.json
podman run --rm --security-opt label=disable -v "$PWD/tests/vectors:/v:ro" localhost/freeipa-ng-builder:el10 \
    python3 -I /v/generate_vectors.py --verify-agent /v/jwe-agent-p384.json  # jwcrypto decrypts agent envelopes
```

## Windows build (MSI)

WiX v5 needs `msi.dll`, so the MSI is built on a Windows runner (`.github/workflows/fng-agent.yml` at the repository root, job `windows`):

1. `dotnet restore --locked-mode`, then the read-only Windows adapter tests.
2. `dotnet publish src/FreeIpaNg.Agent.Service -c Release -r win-x64|win-arm64 --self-contained -p:PublishSingleFile=true -p:PublishTrimmed=false -p:FngPublisherPins=<sha256;...>`.
3. `signtool sign /fd SHA256 /td SHA256 /tr <RFC 3161 TSA>` on `fng-agent.exe`.
4. `dotnet build packaging/wix/FreeIpaNg.Agent.Installer.wixproj -p:InstallerPlatform=x64|arm64 -p:PublishDir=<publish dir>\`.
5. Sign the MSI, verify both signatures, write `SHA256SUMS`, upload artifacts.

The MSI uses no WiX custom actions or extensions (restart-on-failure via `MsiServiceConfigFailureActions`, the event
source via registry values), so no MS-RL binary ships in the package.
WiX warns about Windows Installer support for these service tables (WIX1149).
The project exempts that warning. Verify delayed start and all three 60-second
restart actions on each target OS after installation and repair.

## Installation

```text
msiexec /i fng-agent-1.0.0-x64.msi /qn /norestart ENROLL_URL=https://ipa1.corp.example
        ENROLL_TOKEN_FILE=C:\ProgramData\FreeIPA-ng\Bootstrap\enroll.jws CA_SHA256=<64 hex>
        [DOMAIN=corp.example] [REBOOT_POLICY=defer|auto|now] [PUBLISHER_SHA256=<hex>;<hex>]
```

`ENROLL_TOKEN` and `ENROLL_OTP` also exist (hidden properties). Prefer `Install-FngAgent.ps1`, which pins the IPA CA,
verifies the MSI digest, signature and publisher pin, and passes the token as a protected temporary file.

## CLI (§13.17)

`fng-agent service | enroll | status [--json] | checkin | rotate-machine-password | rotate-laps | escrow-bitlocker |
apply-policy | unjoin [--keep-accounts] [--uninstall] [--quiet] | diag | user-logon | version`.
Every verb except `status`, `version` and `user-logon` requires elevation. `enroll` without a credential resumes a
failed enrollment from its recorded step.

## State (§13.3)

`%ProgramData%\FreeIPA-ng\Agent\` (ACL: protected, SYSTEM and Administrators only):
`state.json` (enrollment, identity, DPAPI blobs, rotation, LAPS), `ledger.json` (managed accounts, group members,
policy snapshots), `cache.json` (last full sections), `users\<SID>.json` (readable by that SID), `backups\`,
`secedit\`, `updates\`, `diag\`. Writes are `*.tmp` + flush + atomic replace with `*.bak`.

## Contract notes for the server implementers

* The agent sends `"version": "2.258"`, `Referer: https://<server>/ipa` and `Authorization: Negotiate` on every
  `/ipa/json` call; `/ipa/session/winjoin` gets the `Referer` too.
* Command outputs are accepted both as `{"result": {...}}` (the `Output('result', dict)` dict) and as the inner dict.
* The escrow envelope header needs `huid` (the host `ipaUniqueID`). The agent reads it from the `winjoin` result or the
  `wincheckin` `realm` section, as `ipauniqueid` or `host_ipauniqueid` (interface request IR-AGENT-1).
* Completed server actions are reported as `report.applied.actions` (IR-AGENT-2).
* A `ValidationError` whose `data.name` is `laps_envelope` or `bitlocker_envelopes` makes the agent drop the envelope
  and retry the check-in without it (IR-AGENT-3).
* `tests/vectors/jwe-agent-p384.json` contains agent-made envelopes for the server's decrypt test (IR-AGENT-4).

## Real-Windows lab items

`[VERIFY T-nn]` in the code marks assumptions that need the lab (§16.6): ksetup output and flags (T-01),
suffix and reboot (T-02), `IGroupPolicyObject` GUIDs and `Save` (T-12), user-hive timing (T-13), secedit/auditpol
round trip and file encodings (T-14), `/mapuser` removal syntax and scale (T-15), MSI/signing/event message file
(T-16), BitLocker WMI (T-17). `tests/FreeIpaNg.Agent.Platform.Windows.Tests` holds the read-only probes and the
opt-in destructive lab tests.
