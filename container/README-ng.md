# freeipa-ng server container

This directory builds the freeipa-ng server image: FreeIPA with the native
Python CA (`ipaserver.ca`, `ipa-ca.service`, served by httpd) on Rocky
Linux 10, built from the RPMs of this source tree. The image contains no
Java, Tomcat or Dogtag PKI package; the build fails when one sneaks in.

The image keeps the contract of the freeipa-container images: the same
entrypoint, command line, environment variables, option files, `/data`
volume layout, static uids and gids and exit codes. The `/data` volume of
a FreeIPA 4.13.4 container (EL10, volume version 2.0) is a drop-in: the
first start of the freeipa-ng image upgrades it, and converts its Dogtag
CA to the native CA (doc/ng/migration.md, path B).

* [Build](#build)
* [Run a server](#run-a-server)
* [Podman quadlets](#podman-quadlets)
* [Cluster bootstrap](#cluster-bootstrap)
* [Kubernetes](#kubernetes)
* [Health checks](#health-checks)
* [Upgrade and the Dogtag conversion](#upgrade-and-the-dogtag-conversion)
* [Backup and restore](#backup-and-restore)
* [Migration paths](#migration-paths)
* [Secrets](#secrets)
* [Reference: environment, arguments, files, exit codes](#reference)
* [Changes from freeipa-container](#changes-from-freeipa-container)
* [Tests](#tests)

## Build

    container/build-ng.sh [--rpm-repo DIR] [--tag TAG] [--keep-cache]

builds `localhost/freeipa-ng-server:<version>-<gitsha>` and
`localhost/freeipa-ng-server:wave4` with podman. Requirements: podman 4.4
or later, network access to the Rocky Linux mirrors, npmjs.org and PyPI
(`rjsmin`, a build tool of the legacy web UI), about 4 GB of memory for the
build containers (`--memory`) and 10 GB of disk.

`container/Containerfile` has three stages:

1. `webui`: `npm ci`, `npm run build` and the vitest unit tests of the
   modern web UI (`install/freeipa-webui`);
2. `build`: Rocky Linux 10 with CRB and the devel repository, `dnf
   builddep` of `freeipa.spec`, `make rpms` (with the pre-built web UI),
   the `ipa-healthcheck` RPMs of `healthcheck/freeipa-healthcheck.spec`,
   a check that no RPM requires Java or Dogtag PKI, and a dnf repository
   of the RPMs;
3. `runtime`: `quay.io/rockylinux/rockylinux:10-ubi-init` pinned by
   digest, the static ids, the RPMs from the build stage, the systemd and
   `/data` machinery, and the build guard: `rpm -qa` must list no
   `java-*`, `tomcat*`, `idm-pki-*`, `pki-*`, `python3-idm-pki`, `jss`,
   `ldapjdk`, `resteasy` or `javapackages` package and no `*.jar` or
   `libjvm.so` may exist.

The repositories of the distribution are configured with `excludepkgs`
for `ipa-*`, `python3-ipa*`, `ipa-healthcheck*`, `idm-pki-*`,
`python3-idm-pki`, `idm-jss*`, `idm-ldapjdk`, `java-*-openjdk*` and
`tomcat*`, so neither the build nor a later `dnf upgrade` inside a
container can replace freeipa-ng with FreeIPA 4.x or bring Dogtag back.

The build context is an export of the tracked and new files of the
working tree (no `.git`, no generated files). Use `container/build-ng.sh` to stage
the RPM sources under `source/` and the image helpers under `container/`.
This keeps the helpers out of the RPMs on Podman versions without
`COPY --exclude`. The version comes from
`VERSION.m4`; a git snapshot gets `.dev<date>+git<sha>` as `make dist`
would add it. The version is a PEP 440 version greater than 4.13.4, so
4.x servers accept freeipa-ng replicas and `ipa-server-upgrade` treats
4.13.4 data as older (the label `org.opencontainers.image.version`
carries it). Use a new directory for `--rpm-repo DIR` to export the RPM
repository for upgrade tests. Use `--rpms DIR` to rebuild the runtime from
an exported repository. Only a temporary copy is relabelled for SELinux.
The script removes its intermediate images and older images of
`localhost/freeipa-ng-server` that no container uses. Use `--keep-cache`
to retain intermediate layers. Use `--only-tag --tag NAME` to leave the
default tags and other images in place.

To move the base image to a newer Rocky Linux 10 build, replace the
digest of `ARG BASE`/`ARG BUILDER` with the one of `podman pull
quay.io/rockylinux/rockylinux:10-ubi-init` (the manifest list digest in
`podman image inspect --format '{{.RepoDigests}}'`) and run the tests
below; the systemd and data patches are applied with `--fuzz=0`, so a
changed distribution file fails the build instead of being patched
wrongly. Rocky Linux 10 needs an x86-64-v3 (or arm64) CPU.

## Run a server

First server of a new realm, with podman (rootful or rootless):

    mkdir -p /srv/ipa1/data
    podman run -d --name ipa1 -h ipa1.ipa.example.com --read-only \
        -v /srv/ipa1/data:/data:Z --dns 127.0.0.1 \
        --secret ipa-admin-password,target=/ipa-install-password,mode=0400 \
        -e PASSWORD_FILE=/ipa-install-password \
        -p 53:53/udp -p 53:53 -p 80:80 -p 443:443 -p 389:389 -p 636:636 \
        -p 88:88 -p 88:88/udp -p 464:464 -p 464:464/udp \
        localhost/freeipa-ng-server:wave4 \
        -U -r IPA.EXAMPLE.COM --setup-dns --no-forwarders --no-ntp
    podman logs -f ipa1

The arguments after the image are the options of `ipa-server-install`
(or `ipa-replica-install ...`, see the reference). The installation runs
from `ipa-server-configure-first.service` on the first start; later
starts only start the services, or upgrade the volume when the image
changed.

* `-h` must be the fully-qualified name of the server. Without it set
  `IPA_SERVER_HOSTNAME`; the entrypoint then maps the name in
  `/etc/hosts` (in place, also with `--read-only`).
* `--read-only` is supported and recommended: nothing outside the volumes
  (`/data`, and the tmpfs `/run` and `/tmp`) is written.
* Rootless podman: the volume directory must belong to the subuid that
  maps to root in the container; replicas need a common network (a
  podman network, or published ports on host addresses). See also the
  [host requirements](#host-requirements).
* Publishing ports on a host address: add `--ip-address=<host address>`
  to the installer options, `--add-host <fqdn>:<host address>` and
  `-e IPA_SERVER_IP=no-update` (the server keeps that address in DNS).
* Docker works with user namespace remapping (`userns-remap`) or rootless
  with `--cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw`; add
  `--sysctl net.ipv6.conf.all.disable_ipv6=0`. `--privileged` is not
  supported.
* Memory: the installer checks the available memory against the cgroup
  limit of the container (`--skip-mem-check` skips it); the native CA
  runs without a JVM.
* The container stops cleanly with `podman stop -t 300` (the directory
  server needs the time).
* `--dns`: podman writes `/etc/resolv.conf` from `--dns` on every start of
  the container, over what the installer configured. A server with DNS
  must point at itself (`--dns 127.0.0.1` or its own address); see
  [Cluster bootstrap](#cluster-bootstrap) for replicas. podman also
  copies the search domains of the host; `--dns-search <ipa domain>`
  keeps them out.

### Host requirements

* inotify instances: every server container takes up to about ten
  inotify instances (systemd, dbus-broker, sssd, ...) from the host user
  that runs it, in a user namespace too, and `fs.inotify.max_user_instances`
  (128 by default on EL and Fedora) limits them per user across all of
  its containers. When they run out, systemd fails with "Failed to
  create control group inotify object: Too many open files" (the
  container exits 255) or dbus-broker with "dirwatch_new ... Too many
  open files" (the container exits 16, or the installation fails). The
  entrypoint warns when the limit is below 512. For several servers
  (replicas, test setups) of one user raise it on the host, as root:

      echo 'fs.inotify.max_user_instances = 1024' > /etc/sysctl.d/90-ipa-containers.conf
      sysctl -p /etc/sysctl.d/90-ipa-containers.conf

* Rootless subordinate ids: a rootless container maps only the
  subordinate uid and gid range of the user (`/etc/subuid`, usually
  65536 ids). The server itself needs only the static ids of the image,
  but IPA users and groups get ids from the ID range of the realm (a
  random multiple of 200000), which a rootless client container cannot
  map: files of those users (a home directory from `mkhomedir`, `chown`)
  fail with "Invalid argument". For client containers with real IPA
  users run rootful, give the user a larger subordinate range, or create
  the test users with low `--uid`/`--gidnumber` inside the mapped range.

### Client containers

A FreeIPA client in a container (tests, jump hosts) needs a systemd
image (`quay.io/rockylinux/rockylinux:10-ubi-init` with `ipa-client`)
and:

    podman run -d --name cl1 -h cl1.ipa.example.com --network <ipa network> \
        --dns <ipa server address> --cap-add DAC_READ_SEARCH <client image>
    podman exec cl1 ipa-client-install -U --principal admin -W \
        --no-ntp --no-nisdomain [--mkhomedir]

* `--cap-add DAC_READ_SEARCH`: sssd runs its helpers (`ldap_child`,
  `krb5_child`) with this capability to read `/etc/krb5.keytab`; without
  it sssd fails with "krb5_kt_start_seq_get failed: Permission denied"
  and `ipa-client-install` reports "SSSD service restart was
  unsuccessful".
* `--no-nisdomain`: `nis-domainname.service` cannot set the NIS domain
  name without `CAP_SYS_ADMIN`, and the installation fails at "Configuring
  ... as NIS domain".
* `--no-ntp`: the clock of an unprivileged container cannot be set.
* IPA users with ids outside the subordinate range of a rootless user:
  see the [host requirements](#host-requirements).

## Podman quadlets

`deploy/quadlet/freeipa-ng-ipa1.container` (first server) and
`freeipa-ng-ipa2.container` (replica with CA) are systemd units for
`/etc/containers/systemd/` (rootful) or `~/.config/containers/systemd/`
(rootless): read-only root file system, published ports on a host
address, the password as a podman secret, `HealthCmd=` with the ready
probe, `TimeoutStartSec=3600` for the installation and `StopTimeout=300`.
Replace the names and addresses, create the secret and the data
directory, `systemctl daemon-reload` and start the unit.

## Cluster bootstrap

1. First server: CA, DNS (and AD trust if needed). It becomes the CA
   renewal master and the CRL generation master.
2. Replicas: `ipa-replica-install -U --principal admin --setup-ca
   --setup-dns ...` with `PASSWORD_FILE`, the container DNS pointing at
   an existing server for the installation (`--dns <ipa1 address>`).
   podman cannot change the DNS of a container, and it rewrites
   `/etc/resolv.conf` from `--dns` on every start: after the installation
   recreate the container on the same volume with `--dns 127.0.0.1` (or
   its own address) and otherwise the same options. Do this at the
   latest before the server it pointed at is removed (with migration
   path A: before `ipa server-del` of the last FreeIPA 4.x server);
   otherwise the next restart cannot resolve its own name,
   `ipa-server-update-self-ip-address.service` fails ("Unable to resolve
   ... Is --dns=127.0.0.1 set for the container?"), the system is
   `degraded` and the `ready` probe fails. Run the CA on at least two
   servers, and the KRA (`--setup-kra`, or `ipa-kra-install` later) on at
   least two when vaults are used.
3. Topology: `ipa topologysegment-find domain` and `... ca`; at most four
   replication agreements per server, every server reachable over two
   paths (`ipa topologysegment-add`).
4. Roles: one CA renewal master (`ipa config-show`, move it with `ipa
   config-mod --ca-renewal-master-server=<server>`) and exactly one CRL
   generation master (`ipa-crlgen-manage status`, move it with
   `ipa-crlgen-manage disable` on the old and `enable` on the new
   server). `ipa server-del` refuses to remove the CRL generation master
   (unless `--ignore-last-of-role`).
5. Check every server: `ipa-healthcheck --failures-only`,
   `/usr/libexec/ipa-ng/container/healthcheck ready`.

## Kubernetes

`deploy/k8s/` has a namespace, a headless service, a disruption budget
and the installation secret (`freeipa-ng-common.yaml`) and one
StatefulSet with one replica per server (`freeipa-ng-ipa1.yaml`,
`freeipa-ng-ipa2.yaml`): never scale a StatefulSet, every IPA server has
its own installation options and data, and a lost volume must not
install a second realm.

Requirements: user namespaces (`hostUsers: false`, Kubernetes 1.33 or
later) and writable cgroups (containerd 2.1 or later with
`cgroup_writable = true` and `SystemdCgroup = true`, or CRI-O 1.32 or
later), runc 1.2 or crun 1.9 or later. The manifests use
`readOnlyRootFilesystem: true`, a memory `emptyDir` on `/dev/shm`, a
Service with a fixed cluster IP per server (its address in IPA DNS,
`--ip-address` and `IPA_SERVER_IP=no-update`), `publishNotReadyAddresses`
(replicas reach a server before it is ready), `dnsPolicy: None` with the
server itself (or the first server while a replica installs),
`podAntiAffinity` across nodes, `persistentVolumeClaimRetentionPolicy:
Retain`, `terminationGracePeriodSeconds: 300` and the three probes.
The pod names are `<server>.ipa.<namespace>.svc.<cluster domain>`; for a
DNS domain outside of the cluster domain set `setHostnameAsFQDN: false`,
`IPA_SERVER_HOSTNAME=<fqdn>` and a `hostAliases` entry for the FQDN, and
forward the IPA zone from the cluster DNS.

Rolling image update: one server at a time, snapshot its volume, change
the image, wait until the pod is ready and `ipa-healthcheck --source
ipahealthcheck.ds.replication` is clean, then the next server.

## Health checks

`/usr/libexec/ipa-ng/container/healthcheck MODE` (exit 0 healthy, 1 not,
the failed checks on stderr):

| Mode | Checks | Use |
|---|---|---|
| `startup` | configured (`/etc/ipa/ca.crt`), the upgrade to this image finished, no install or upgrade unit running, `ipa.service` active | Kubernetes `startupProbe` (allow 60 minutes) |
| `ready` | `startup`, systemd `running`, `ipactl status`, LDAPI root DSE, `kinit -k` with the host keytab, `https://<fqdn>/ipa/session/json` answers, on CA servers `http://<fqdn>/ca/admin/ca/getStatus` reports `running` and `ipa-ca status` is healthy, with DNS the `_ldap._tcp` SRV record from `127.0.0.1` | image `HEALTHCHECK`, quadlet `HealthCmd=`, `readinessProbe` |
| `live` | PID 1 is systemd and the system is not stopping; a `degraded` system stays live, so a failed unit never restarts a directory server | `livenessProbe` |
| `deep` | `ipa-healthcheck --failures-only --output-type json` | monitoring |

Podman ignores `HEALTHCHECK` in OCI images; `build-ng.sh` builds the
docker format. `ipa-healthcheck.timer` also runs daily (results in
`/var/log/ipa/healthcheck/healthcheck.log`); its findings do not make the
container `degraded`.

The image starts `timers.target`: `logrotate.timer` (with the logs on
`/data`, `/etc/logrotate.d/ipa-container` and the stock configurations
pointed at the files on the volume), `ipa-ccache-sweep.timer` and
`ipa-healthcheck.timer`; `dnf-makecache`, `fstrim` and
`systemd-tmpfiles-clean` are masked. The journal is on
`/data/var/log/journal`.

## Upgrade and the Dogtag conversion

1. Snapshot the `/data` volume (stop the container first, or use a file
   system snapshot): it is the only way back.
2. Start the new image on the same volume with the same options. The
   entrypoint migrates the volume layout when needed (2.0, FreeIPA 4.x
   images, to 3.0, freeipa-ng: `ipa-volume-upgrade-2.0-3.0` creates the
   directories of the native CA), refreshes the volume from the image
   template and boots into `ipa-server-upgrade.service`, which runs
   `ipa-server-upgrade`, `update-ca-trust extract` and `systemctl
   daemon-reload`, then starts the services.
3. On a FreeIPA 4.13.4 volume `ipa-server-upgrade` converts the Dogtag CA
   automatically (doc/ng/migration.md section 4): it keeps the NSS
   database as the token, translates `CS.cfg`, rewrites sysrestore, httpd
   and certmonger, masks `pki-tomcatd@pki-tomcat` and does not touch
   `o=ipaca`; a copy of the Dogtag state goes to
   `/var/lib/ipa/ng-migration/<timestamp>/`. The Dogtag files stay on
   the volume. Check the storage time zone on an isolated copy. The host
   clock can show local time while the certificate dates match UTC. If the
   records match UTC and the host uses another zone, pass
   `-e IPA_NG_DOGTAG_TIMEZONE=UTC` during conversion. For other records use
   their verified zone. Resolve NGMIG-107 before cutover and verify the
   result with `ipa-ca timezone-check --json`.
4. Check: `healthcheck ready`, `ipa-ca status`, `getcert list`,
   `ipa-healthcheck --failures-only`.

A failed upgrade or conversion fails `ipa-server-upgrade.service`, the
container stops with the error (also when dbus or another unit it needs
did not start: exit code 16) and the next start retries (the build-id
of the volume is updated only after a successful upgrade). A failed
conversion is rolled back on the volume, but the freeipa-ng image has no
Dogtag to run it with: fix the reported finding (`/var/log/ipaupgrade.log`,
`NGMIG-...`) and start again, or restore the snapshot and go back to the
old image.

There is no way back without the snapshot. A converted volume has version
3.0, which FreeIPA 4.x images refuse (exit code 2), but they refresh the
volume from their own template before they refuse it: never start an old
image on a converted volume, restore the snapshot instead.

To rehearse the conversion, start the freeipa-ng image on a copy of the
volume in an isolated network (no route to the other IPA servers: a copy
of a replica must never replicate with the topology). On RPM test hosts
`ipa-server-upgrade --check-dogtag-conversion` prints the plan without
changing anything (doc/ng/migration.md section 4.2).

## Backup and restore

Two kinds of backup work for a freeipa-ng container, and production
servers should have both:

* **Volume snapshots** of `/data` (below), the simplest full backup and
  the only way back from an image change.
* **`ipa-backup` / `ipa-restore`** inside the container, full or
  `--data`. Since the fix for T8-R3-F1, `ipa-backup` follows the links of the image into the volume
  (`/var/lib/ipa -> /data/var/lib/ipa`, `/etc/ipa`, the certmonger
  requests, ...) and stores their content under its real path
  (`data/var/lib/ipa/ca/...`: the native CA token with the CA and sub-CA
  keys, its PIN and the CA keytab). `ipa-restore` puts the files back
  behind the links. On RPM hosts the archive is unchanged.

  Full backups that older images wrote in a container hold
  `/var/lib/ipa` and the other linked paths only as links, without the
  CA token. `ipa-restore` refuses them before it changes anything
  ("The backup is incomplete ..."); restore a volume snapshot instead,
  or only the data with `--data`. The FreeIPA 4.13.4 image has the same
  layout problem (`/etc/pki/pki-tomcat`).

  In a container, a full `ipa-restore` logs `CRITICAL: Restoring files
  failed` although it succeeded: tar cannot set SELinux contexts there
  and cannot replace the `/etc/hosts` and `/etc/resolv.conf` that podman
  bind-mounts. Check the result as for a snapshot restore (below). A
  server restored onto another IP address still publishes the old
  address in DNS until `ipa dns-update-system-records` runs.

* Snapshot every server's volume on a schedule and before every image
  change (also before the [upgrade](#upgrade-and-the-dogtag-conversion)
  and each step of a rolling update). Stop the container first, so the
  directory server and the CA files are consistent. A file system
  snapshot of a running container is only crash consistent.

      podman stop -t 300 ipa1
      podman volume export ipa1-data -o ipa1-data-<date>.tar    # named volume
      podman unshare tar --numeric-owner --xattrs --acls --selinux \
          -C /srv/ipa1/data -cpf ipa1-data-<date>.tar .        # bind mount, rootless
      podman start ipa1

  Run the `tar` with `podman unshare` for a rootless container (the
  files belong to subuids) and without it for a rootful one. LVM, ZFS,
  btrfs or a Kubernetes `VolumeSnapshot` of the stopped server's volume
  work as well.
* Keep the snapshots outside the volume and protect them like the
  server (see [Secrets](#secrets)). `/var/lib/ipa/backup` is on the
  volume itself.
* Data-only backups (`ipa-backup --data --online`, `ipa-restore --data
  --online`: users, DNS, the CA database `o=ipaca`) contain neither the
  CA keys nor the configuration. Use full backups or snapshots for
  those.
* Full `ipa-backup` archives are written to `/var/lib/ipa/backup` on the
  volume and hold the CA keys: copy them off the server and protect them
  like the snapshots. Restore one with `ipa-restore -U <dir>`, then run
  the checks below and `getcert list` (every request `MONITORING`).
* Restore of a snapshot: stop the container, replace the content of
  the volume with the snapshot (`podman volume import` into a new, empty
  volume, or extract the `tar` into an empty directory with the same
  options and `-x` in place of `-c`) and start the image the snapshot
  was taken with. A newer image upgrades the restored volume as usual.
  Then check `healthcheck ready`, `ipa-ca status` and `ipa-healthcheck
  --failures-only`.
* With more than one server, the restored server starts with the data
  of the snapshot. Changes that had not yet replicated from it to
  another server are lost. Everything else replicates back from the
  other servers as long as their changelogs still hold it. When the
  snapshot is older than that, re-initialize the restored server from
  a healthy one (`ipa topologysegment-reinitialize` for the `domain` and
  the `ca` suffix).
  When a server is lost and other CA servers remain, installing a new
  replica is usually simpler than a restore.
* Never start a copy of a volume next to the original in the same
  topology. A rehearsal copy belongs in an isolated network.

## Migration paths

| Path | What | Where |
|---|---|---|
| A | add freeipa-ng replicas to the 4.13.4 topology (hidden first), validate, unhide, move the renewal and CRL roles, remove the 4.x servers (recreate the freeipa-ng containers with `--dns` pointing at themselves first, see [Cluster bootstrap](#cluster-bootstrap)) | doc/ng/migration.md section 3 |
| B | in-place conversion of a 4.13.4 container by image swap (above) | doc/ng/migration.md section 4 |
| C | `ipa-migrate` into a new freeipa-ng realm (new CA, re-enrollment) | doc/ng/migration.md section 5 |

Not supported: restoring a 4.x `ipa-backup` on freeipa-ng (restore it on
4.13.4, then upgrade) and installing a 4.x replica from a freeipa-ng
server.

## Secrets

* Use `PASSWORD_FILE` with a mounted secret. The Podman examples use
  `target=/ipa-install-password,mode=0400` because a separate `/run` mount
  can hide the default secret path during container creation. Kubernetes
  can use the path of its mounted Secret. Setting `PASSWORD` directly
  leaves it visible in the container configuration.
* The entrypoint stages options in mode 0600 files on the `/run/ipa`
  tmpfs and clears the password variables before starting systemd. A
  private pipe passes the arguments to the Python installer. This keeps
  the arguments out of the process command line recorded by journald.
  The wrapper masks passwords in its log and removes the temporary
  option files after successful installation.
* After the installation remove `PASSWORD`/`PASSWORD_FILE` and the secret:
  the entrypoint ignores them and warns.
* `/data/ipa-server-install-options` (or `ipa-replica-install-options`)
  may also be a secret mount; a plain file there stays on the volume.
* The volume holds the CA keys (`/var/lib/ipa/ca/alias`,
  `/root/cacert.p12`), the Kerberos master key and keytabs: protect and
  encrypt its storage and snapshots like the server itself.

## Reference

Environment:

| Variable | Effect |
|---|---|
| `PASSWORD` | server: `--admin-password` and `--ds-password` (unless given); replica: `--admin-password` with `--principal`/`-P`, else the one-time `--password` |
| `PASSWORD_FILE` | the first line of this file is `PASSWORD` (wins over it) |
| `IPA_SERVER_INSTALL_OPTS` | more installer options, one line in xargs quoting |
| `IPA_SERVER_HOSTNAME` | FQDN when the container hostname is short (`/etc/hosts` mapping); `/data/hostname` wins |
| `IPA_SERVER_IP` | `no-update`: no update of the A record; an IPv4 address: the A record to keep |
| `IPA_NG_DOGTAG_TIMEZONE` | Verified certificate storage zone for a Dogtag conversion or a new CA replica whose local clock uses a different zone. |
| `DEBUG` | `--debug` for the installer |
| `DEBUG_TRACE` | `set -x` in the entrypoint and `ipa-server-configure-first` |
| `DEBUG_NO_EXIT` | the container does not stop when the install or upgrade fails |
| `SHOW_LOG` | `0`: no `tail -f` of the configure and run logs to the container log |

Arguments: `ipa-server-install` (default) or `ipa-replica-install`
followed by its options, or only options (`-...`); `no-exit` or
`exit-on-finished` before them; `bash` runs a shell instead.

Files on `/data`: `ipa-server-install-options` or
`ipa-replica-install-options` (one option per line, xargs quoting; the
replica file selects `ipa-replica-install`), `hostname`, `volume-version`
(3.0), `build-id`, `build-id-upgraded-*`, `ipa.csr` / `ipa.crt` /
`ca.crt` for the two-step external CA installation (step 1 stores the CSR
in `ipa.csr` and stops, step 2 runs with
`--external-cert-file=/data/ipa.crt --external-cert-file=/data/ca.crt`).

Exit codes:

| Code | Meaning |
|---|---|
| 1 | usage error: two option files, no fully-qualified hostname, unparsable option file |
| 2 | the `/data` volume was created by an incompatible (newer) image, or the own DNS name does not resolve |
| 7 | invalid environment: `IPA_SERVER_INSTALL_OPTS` with another command, unreadable `PASSWORD_FILE` |
| 8 | command not supported |
| 10 | exec of systemd failed |
| 11 | already configured |
| 13 | migration of the `/data` volume failed (also: a Dogtag file of the volume cannot be linked) |
| 15 | no fully-qualified hostname and no `IPA_SERVER_HOSTNAME` |
| 16 | a unit the IPA services need (dbus, journald, systemd-tmpfiles-setup) did not start before the upgrade or service start; with "Too many open files" in the journal see the [host requirements](#host-requirements) |
| 255 | systemd could not start (for example "Failed to allocate manager object": no inotify instance left) |
| other | exit code of the installer |

Troubleshooting: `podman logs`, `/data/var/log/ipa-server-configure-first.log`,
`/data/var/log/ipa-server-run.log`, the installer and upgrade logs in
`/data/var/log/`, `journalctl` inside the container, `no-exit` or
`DEBUG_NO_EXIT=1` to keep a failed container running.

## Changes from freeipa-container

* One image (Rocky Linux 10) built from source RPMs instead of the
  Dockerfile matrix of distribution packages; the CI of the matrix, the
  `ipa-join` and `authselect` wrappers (EL8/9), the DL0 `.gpg` replica
  files, `/bin/install.sh`, `setup-ds.pl`, the Dogtag `JAVA_OPTS` fix-up
  and the unused patches and fixtures are gone.
* uid/gid 290 `ipaca` (native CA); no `pkiuser`. Files of uid 17 on a
  converted volume are the Dogtag files kept for reference.
* Volume version 3.0; the volume migrations are chained, and a volume of
  an unknown or newer version is refused before anything on it changes.
* `volume-data-list`: `/var/log/ipa-ca/`, `/var/lib/logrotate/`,
  `/etc/named/ipa-logging-ext.conf` and the uninstall logs added; the
  dead entries (ntp, yp, authconfig, tpm2-tss, browser configuration
  files, the old custodia log) dropped; the Dogtag entries moved to
  `volume-migrate-dogtag-list`, whose paths the image links into `/data`
  (so the conversion finds them also with `--read-only`).
* Timers work (logrotate, ccache sweep, healthcheck), probes and an image
  `HEALTHCHECK` exist, `update-ca-trust extract` runs after upgrades.
* Installer options are stored NUL-separated (any character, also
  non-ASCII passwords, survives), `PASSWORD_FILE` is supported, the
  password leaves no trace on `/data` or in the systemd environment.
* `ipa-ca.service` gets a drop-in that names the `/data` directories in
  `ReadWritePaths=`.

## Tests

| What | How |
|---|---|
| shellcheck, syntax, Containerfile sources, volume lists, YAML, quadlets | `container/tests/ng/static-checks.sh` |
| entrypoint and library unit tests (in throwaway containers) | `container/tests/ng/run-unit-tests.sh` |
| boot of `ipa-server-upgrade.service`: the container stops (exit code 16) instead of hanging when dbus fails | `container/tests/ng/test-boot-failure.sh [IMAGE]` |
| build guard self-test | `container/tests/ng/guard-selftest.sh` |
| a built image (labels, guard, ids, templates, timers, links) | `container/tests/ng/image-checks.sh [IMAGE]` |
| servers: first master read-only, replica, conversion of a 4.13.4 volume | `contrib/ng/acceptance/p10-container.sh` |

`tests/run-master-and-replica.sh`, `tests/run-in-k8s.sh` and the
Kubernetes fixtures are the generic harness of freeipa-container; they
take the image as an argument.
