# freeipa-ng container acceptance scripts

`doc/ng/integration-plan.md` 1.3, 1.4, 3.13 and section 7 (wave gates).

Every work package delivers `p<N>-<topic>.sh`; the scripts share
`lib.sh`. A script prints one `PASS <scenario>` or
`FAIL <scenario>: <reason>` line per scenario (assertions are indented:
`  PASS ...`/`  FAIL ...`), exits 0 only when every scenario passed, holds
the global lock `/tmp/.ipang-test.lock` for its whole
run and removes its containers and volumes on exit.

The development host is enrolled in a production realm: the scripts run
only `podman` on the host, every IPA, Kerberos and systemctl command runs
inside a test container. `dogtag1` (FreeIPA 4.13.4, 10.89.150.10) is the
reference server, `webui1` (10.89.150.20) belongs to another team; `lib.sh`
refuses to create, stop or remove either.

## Running

```
container/build-ng.sh                       # localhost/freeipa-ng-server:wave4
contrib/ng/acceptance/p9-suites.sh          # all P9 scenarios
contrib/ng/acceptance/p9-suites.sh client   # one scenario
NG_KEEP=1 contrib/ng/acceptance/p3-services.sh   # keep containers (debug)
```

Memory: start at most two server containers (`NG_MAX_SERVERS`), each start
waits for 2500 MB available (`ng_require_memory`). Run the gates serially.

## lib.sh

| Function | Purpose |
|---|---|
| `ng_lock` | global lock (`NG_LOCK_FILE`, `NG_LOCK_TIMEOUT`); child scripts inherit it |
| `ng_require_memory MB` | wait up to `NG_MEMORY_WAIT` s for MB MiB available |
| `ng_image` | prints `NG_IMAGE` (default `localhost/freeipa-ng-server:wave4`), fails when missing |
| `ng_start_server NAME IP IMAGE [args]` | systemd container on `ipang-test`, `--hostname NAME.ipa.test`, volume `NAME-data`, `--add-host` for itself and dogtag1, `--dns IP` unless `NG_PODMAN_OPTS` has `--dns`; args are `ipa-server-install` options, or `ipa-replica-install ...`; none: start the existing volume (image swap, upgrade); waits until installed/upgraded, or until external CA step 1 stored its CSR |
| `ng_start_client NAME IP IMAGE DNS_IP` | an unconfigured client host booted from a freeipa-container server image |
| `ng_exec NAME CMD...`, `ng_exec_stdin` | command in a container (without/with stdin) |
| `ng_kinit NAME [PRINCIPAL [PASSWORD]]` | kinit inside the container, with retries |
| `ng_join_dogtag1_cleanup NAME` | `server-del --force`, `host-del`, `clean-dangling-ruv` on dogtag1 (plan 1.3) |
| `ng_rm NAME...` | container (with anonymous volumes) and `NAME-data` |
| `ng_assert DESC CMD...` | `  PASS DESC` or `  FAIL DESC (exit N)` with the output tail |
| `ng_logs NAME`, `ng_mask ARGS` | log tails on failure; password-masked command lines |

Addresses: only 10.89.150.30-49 (the package table of plan 1.3).
`ipatests/test_ipatests_plugins/test_ng_acceptance_lib.py` tests the library
with a fake `podman`.

## p9-suites.sh

| Scenario | Containers | What |
|---|---|---|
| `l2` | `ngtest1` .43 | ng first master (DNS, KRA) from the test layer `Containerfile.ngtest`; runs `test_cert_plugin`, `test_ca_plugin`, `test_caacl_plugin`, `test_caacl_profile_enforcement`, `test_certprofile_plugin`, `test_vault_plugin`, `test_cmdline/test_cli` inside the server |
| `replica` | + `ngtest2` .44 | CA replica: revocation and OCSP across servers, single CRL generation master, `ngCA`, CA suites on the replica |
| `client` | + `ngcli1` .46 | FreeIPA 4.13.4 client: enrolment, `ipa-getcert request`, `getcert resubmit` renewal, SSSD lookup, PAM authentication, kinit |
| `mixed` | `ngmix1` .45, joins dogtag1 | hidden phase-in, `ngCA`, `ipa-ca` record, CRL generator stays on dogtag1, replication, issue/revoke/OCSP both ways, cleanup of plan 1.3 |

JUnit XML and logs land in `NG_RESULTS_DIR` (printed at the end).
