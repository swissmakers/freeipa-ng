# freeipa-ng web UI: test server and end-to-end runner

> **Safety.** The development host may be enrolled in a production FreeIPA
> realm. Never point the UI, Cypress, curl or anything else at a non-test
> server and never run `ipa` or `kinit` on the host. Everything below only
> talks to the isolated podman container `webui1` on the podman network
> `ipang-test` (realm `IPA.TEST`). `dogtag1` on the same network belongs to
> another team: never use it as the server under test.

## Test server `webui1`

|                       |                                                                         |
| --------------------- | ----------------------------------------------------------------------- |
| Container / host name | `webui1` / `webui1.ipa.test`                                            |
| Network / IP          | `ipang-test` / `10.89.150.20` (it is also the DNS server)               |
| Realm / domain        | `IPA.TEST` / `ipa.test` (a different instance than dogtag1)             |
| Admin                 | `admin` / `AdminSecret123!` (Directory Manager: `DMSecret123!`)         |
| Image                 | `quay.io/freeipa/freeipa-server:almalinux-10` (FreeIPA 4.13.4) with KRA |
| Data                  | podman volume `webui1-data`                                             |

Created once with:

```bash
podman volume create webui1-data
podman run -d --name webui1 --hostname webui1.ipa.test --network ipang-test \
  --ip 10.89.150.20 --dns 10.89.150.20 --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  -v webui1-data:/data:Z -e IPA_SERVER_IP=10.89.150.20 \
  quay.io/freeipa/freeipa-server:almalinux-10 ipa-server-install -U -r IPA.TEST \
  -n ipa.test -p 'DMSecret123!' -a 'AdminSecret123!' --no-ntp --setup-dns \
  --no-forwarders --no-dnssec-validation --auto-reverse --allow-zone-overlap \
  --random-serial-numbers
podman logs -f webui1          # wait for "FreeIPA server configured."
podman exec webui1 ipa-kra-install -U -p 'DMSecret123!'    # vaults need a KRA
```

After a host reboot: `podman start webui1`.

The server serves the modern UI at `https://webui1.ipa.test/ipa/modern-ui`
from `/usr/share/ipa/modern-ui` (Apache alias from `ipa.conf`; the UI that
came with the image is kept in `/usr/share/ipa/modern-ui.orig`).

## End-to-end runner: `developer/ng-e2e.sh`

```bash
cd install/freeipa-webui
developer/ng-e2e.sh                                   # build, deploy, whole suite
developer/ng-e2e.sh cypress/e2e/login                 # one folder
developer/ng-e2e.sh cypress/e2e/users/users.feature   # one feature
developer/ng-e2e.sh -s cypress/e2e/hosts              # deploy the last build again
developer/ng-e2e.sh -n cypress/e2e/hosts              # test what is deployed
developer/ng-e2e.sh -d                                # build + deploy only
developer/ng-e2e.sh -t "@test and not @ignore" ...    # cucumber tag expression
developer/ng-e2e.sh -v ...                            # record videos
developer/ng-e2e.sh -b                                # rebuild the runner image
```

What it does:

1. **Safety checks**: the server container exists, runs, has IP
   `10.89.150.20` on `ipang-test`, host name `webui1.ipa.test`, realm
   `IPA.TEST`, and is not `dogtag1`. Otherwise it aborts.
2. **Build** (on the host, `npx vite build`) into `cypress/results-ng/dist`
   and **deploy** it into the container with `podman cp`
   (`/usr/share/ipa/modern-ui`, swapped atomically).
3. **Runner image** `localhost/freeipa-ng-e2e:<cypress version>` (built on
   first use from `developer/ng-e2e/Containerfile`: Node 22, Xvfb, the
   Cypress binary matching `package-lock.json`, static `podman-remote`;
   about 1.4 GB, no intermediate images kept).
4. **Run** Cypress (Electron, headless) in a throw-away container on
   `ipang-test`:
   - `--add-host webui1.ipa.test:10.89.150.20` and `--dns 10.89.150.20`
     (names resolve only inside the test realm),
   - the working tree is mounted read-only (host `node_modules` are used, so
     run `npm ci` first; `CYPRESS_INSTALL_BINARY=0` is fine on the host),
   - a writable copy of `cypress/` is adapted to the server
     (`webui.ipa.test` → `webui1.ipa.test`, realm `IPA.TEST`, domain and
     base DN → those of `NG_E2E_SERVER_REALM`, upstream admin password →
     `AdminSecret123!`, see `ng-e2e/rewrite-features.mjs`; its usage is
     `<dir> <host> <password> [<realm> [<domain>]]`),
   - `cy.exec("podman exec webui1 ipa ...")` steps (seeding/cleanup) reach
     the server through a private podman API socket; inside the runner
     `podman` is a guard script that only allows
     `podman exec [-i] webui1 ipa|kinit|klist|kdestroy ...`.
5. **Results** in `cypress/results-ng/<timestamp>/` (`latest` links to the
   last run): `cypress.log`, `junit/*.xml`, `screenshots/`, `videos/`,
   `downloads/`. The directory is git-ignored. The summary line
   (`[ng-e2e] Summary: N scenarios, M failed`) counts junit test cases
   (cucumber scenarios incl. `@seed`/`@cleanup`).

Environment overrides: `NG_E2E_SERVER_CONTAINER`, `NG_E2E_SERVER_HOST`,
`NG_E2E_SERVER_IP`, `NG_E2E_NETWORK`, `NG_E2E_SERVER_REALM`,
`NG_E2E_ADMIN_PASSWORD`, `NG_E2E_TAGS`, `NG_E2E_IMAGE`.

Several agents share `webui1`. Runs against the same server are
serialized: the script takes the lock
`cypress/results-ng/.ng-e2e-<server>.lock` before it builds, deploys or runs
Cypress (`NG_E2E_LOCK_TIMEOUT`, default 7200 s), so a deploy never replaces
the UI under a running session. A deploy also keeps the hashed `assets/` of
the previous build (listed in `.ng-build-files`), so a browser that still
has the previous `index.html` can load its lazy pages. Cypress commands wait up to
`NG_E2E_COMMAND_TIMEOUT` (default 10000 ms instead of upstream's 4 s) for
the same reason: on a loaded host the first visit of a lazily loaded page is
slow. Test data of
different features can still collide. Prefer running only your own features and use
unique object names in `@seed` steps. The `cy.ipa()` steps use root's
Kerberos ticket inside `webui1` (`kinit admin` once per spec): never run
`kdestroy` in the container while a run is in progress.

Baseline of the upstream suite on `webui1` (FreeIPA 4.13.4, before the
freeipa-ng changes): 68 specs, 950 scenarios, 923 passed, 18 failed,
9 pending. The failures are environment specific: `id_ranges` (the
feature's base IDs collide with the ranges of this realm), the DNS
forwarder removal step of `dns_servers_settings`, and two flaky
"editors" member searches.

Disk: keep more than 10 GB free on `/home` (`df -h /home`); remove the
runner image with `podman rmi localhost/freeipa-ng-e2e:<version>` when done.
