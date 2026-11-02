# Container acceptance tests

All IPA, LDAP, Kerberos and service commands run inside test containers.
Use isolated realms and disposable volumes. Never target a production server.

## Independent privacy check

```sh
contrib/ng/acceptance/privacy.sh localhost/freeipa-ng:latest
```

This creates a dedicated internal network and a fresh `REVIEW.TEST` realm with
DNS and KRA. It tests ordinary-user privacy, explicit readers, password/profile
changes, OTP, personal vaults, host lookups and readiness. The container,
volumes and network are removed on exit.

## Lifecycle scenarios

The `p1` through `p10` scripts use the shared `lib.sh` harness. Their synthetic
lab uses `IPA.TEST`, network `ipang-test`, and subnet `10.89.150.0/24`.
Create your own disposable test network before running them. Some scenarios
need a separate FreeIPA 4.13.4/Dogtag reference container; read the selected
script's requirements before starting it.

| Script | Coverage |
| --- | --- |
| `p1-install.sh` | Native CA installation |
| `p2-kra.sh` | KRA and vault interoperability |
| `p3-services.sh` | Framework services |
| `p4-convert.sh` | Existing-server conversion |
| `p5-tools.sh` | Certificate and lifecycle tools |
| `p6-framework.sh` | Framework integration |
| `p7-rpms.sh` | C build, SELinux modules and RPM packaging |
| `p8-healthcheck.sh` | Live healthcheck behavior |
| `p9-suites.sh` | API suites, replica, client and mixed topology |
| `p10-container.sh` | First master, CA replica and container conversion |

The default lock is `freeipa-ng-acceptance-${UID}.lock` under
`XDG_RUNTIME_DIR`, or `/tmp` when it is unset. Override `NG_LOCK_FILE` to use a
shared lab lock. Scripts honor `NG_IMAGE`; use an exact candidate image.
`NG_KEEP=1` retains test containers for debugging. Reference containers named
`dogtag1` and `webui1` are protected from the harness's cleanup operations.

Lab passwords and private keys in these fixtures are test-only material.
Never reuse them in a real realm. The golden-data capture helper exports
private test keys and must only run against a disposable oracle.

## CI

The root `ng-checks.yml` workflow runs the public-source check, UI, native CA,
installer, healthcheck, container, image and privacy checks. Manual dispatch
accepts `lifecycle_source`, a digest-pinned FreeIPA 4.13.4 image, to run the P10
first-master, CA-replica and conversion scenarios on the fresh CI runner.
Candidate image metadata and acceptance logs are uploaded as artifacts.

The systemd-dependent `test_installutils.py` module needs a separate systemd
container; the ordinary builder pytest process excludes it.
