# freeipa-ng

**Developer preview.** Evaluate in an isolated environment. Read the
[release status](doc/ng/STATUS.md) before migrating an existing realm.

freeipa-ng is a modernized, hardened version of FreeIPA. Swissmakers GmbH,
a Swiss cybersecurity company known for precise engineering and IT system
hardening, develops and maintains the project.

The project builds on the work of the FreeIPA community. It keeps the LDAP,
Kerberos, DNS and FreeIPA management interfaces and replaces Dogtag with a
native Python certificate authority and key recovery service.

[Compare the classic FreeIPA and freeipa-ng interfaces in screenshots](comparision.md)

It is designed for existing FreeIPA deployments as well as new realms.
Existing enrolled clients, identities, certificates and vaults can be retained
through the documented migration paths. Compatibility is tested against
FreeIPA 4.13.4 with Dogtag 11.9. Other versions, custom profiles, hardware
security modules and platform combinations need their own migration rehearsal.
See [compatibility and migration](doc/ng/migration.md) before changing a server.

The fork is based on the October 21, 2026 snapshot of FreeIPA's development
branch at [746e35bf0](https://github.com/freeipa/freeipa/commit/746e35bf02b483d2207ec84a7d4381711318f6ef).

## What changes

| Area | freeipa-ng |
| --- | --- |
| Identity services | Retains 389 Directory Server, MIT Kerberos, BIND integration and the FreeIPA API/CLI. Existing clients do not need to re-enroll solely because the server changes to freeipa-ng. |
| CA and KRA | Native Python services replace Dogtag, Java and Tomcat. They retain the FreeIPA certificate/vault workflows and the supported Dogtag data and protocol contracts used during migration. |
| Key storage | Private CA/KRA keys use PKCS#11 tokens. NSS softoken is the default; hardware-token deployments need device-specific validation. |
| Web UI | React and PatternFly at `/ipa/ui`. The legacy UI remains at `/ipa/legacy-ui` during transition. |
| Self-service | Ordinary users manage their own profile, password, OTP tokens and vaults. With directory privacy, reading other user profiles requires delegated permissions. Group changes require explicit write permissions. |
| LDAP privacy | New installations: users see only their own entry, anonymous searches are disabled (RootDSE discovery remains), while admins, management roles, enrolled hosts, system accounts and services read as before. Upgraded deployments keep their access rules until `ipa-directory-privacy-manage enable`. |
| Operations | Container builds include RPMs, the UI and healthcheck. Readiness checks cover LDAP, Kerberos, HTTP, the native CA and configured DNS. |
| Windows | Optional Kerberos realm integration and the `fng-agent` source are included. This is not an Active Directory domain controller. Windows deployment and signing checks remain release requirements. |

Before enabling [directory privacy](doc/ng/privacy-defaults.md) on an
existing deployment, move applications that search anonymously or as an
ordinary user to a system account or the `LDAP Reader` role.

Enrolled Linux hosts intentionally keep [identity lookups through SSSD and
NSS](doc/ng/privacy-defaults.md#identity-lookups-on-enrolled-linux-hosts).
Local users can still resolve other accounts and groups with `getent` and
`id`, even when their personal LDAP and Web UI sessions can only read their
own profile.

## Build and try it

Signed RPM packages of every release for Enterprise Linux 10 are in the
[Swissmakers repository](https://repo.swissmakers.ch/freeipa-ng/). To build
from source instead:

The main repository contains all required source components. No sibling
checkout or Git submodule is required.

From a committed checkout on a machine with Podman:

```sh
container/build-ng.sh --no-prune --tag localhost/freeipa-ng:latest
container/tests/ng/image-checks.sh localhost/freeipa-ng:latest
contrib/ng/acceptance/privacy.sh localhost/freeipa-ng:latest
```

The last command creates and removes an isolated test realm. It does not
configure the host. Run development tests in containers, especially when the
host is enrolled in an existing FreeIPA realm.

For a persistent installation, DNS, volumes, secrets and replica setup, follow
the [container guide](container/README-ng.md). A [Gitea workflow](doc/ng/gitea.md)
builds and tags images for Harbor, Docker Hub and GHCR. For development builds and test
commands, see [BUILD.txt](BUILD.txt).

## Migrate an existing deployment

Two paths are implemented:

1. **Replica migration:** join a freeipa-ng replica to the existing topology,
   validate it, enable its roles, transfer CA renewal and CRL generation, then
   retire the old servers in a controlled order.
2. **In-place conversion:** back up and stop a supported existing server, then
   upgrade its packages or start the freeipa-ng image on a copy of its data
   volume. The upgrade converts the local CA/KRA service and preserves the
   replicated identity and certificate data.

Rehearse with a separate copy first. Keep a consistent backup and the old
image/packages. Rollback after conversion uses the pre-conversion backup;
starting an old image on the converted volume is not a rollback procedure.

The [migration guide](doc/ng/migration.md) covers prerequisites, mixed-topology
restrictions, key handling, validation and rollback. It also describes the
privacy changes that applications and administrators need to account for.

## Repository layout

| Path | Purpose |
| --- | --- |
| `ipaserver/`, `ipaclient/`, `ipalib/`, `ipapython/` | Server, client and shared Python code |
| `ipaserver/ca/` | Native CA, KRA, ACME, OCSP, CRL and migration implementation |
| `daemons/`, `client/` | Native server plugins and client tools |
| `install/freeipa-webui/` | Modern web UI, built with the server |
| `install/ui/` | Legacy web UI |
| `container/` | Container build, deployment examples and image checks |
| `healthcheck/` | Integrated healthcheck source and RPM packaging |
| `windows/agent/` | Optional Windows agent and installer source |
| `ipatests/` | Server/client tests and synthetic compatibility fixtures |
| `doc/ng/` | Architecture, migration, privacy and release documentation |

One public `freeipa-ng` repository is sufficient. Distribute container images,
RPMs and signed Windows installers as release artifacts. The
[publication guide](doc/ng/publication.md) covers the reviewed Git history
and optional source snapshots.

## Status and contributing

The current candidate builds and passes the recorded server, UI, container and
privacy checks. Remaining platform tests and known limitations are listed in
[release status](doc/ng/STATUS.md). A successful build does not certify every
migration topology or hardware configuration.

Use this repository's issue tracker for freeipa-ng changes. See
[CONTRIBUTING.md](CONTRIBUTING.md) for development and
[SECURITY.md](SECURITY.md) for private vulnerability reporting.

## License and attribution

freeipa-ng is based on FreeIPA and incorporates its UI, container and
healthcheck projects. Original copyright notices, contributor records and
component licenses are retained. See [COPYING](COPYING),
[COPYING.openssl](COPYING.openssl), [Contributors.txt](Contributors.txt) and the
license files in each component. The container tooling also retains its
[Apache 2.0 license](container/LICENSE-2.0).
