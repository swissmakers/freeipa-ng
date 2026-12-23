# Build images on Gitea

[The image workflow](../../.gitea/workflows/freeipa-ng.yml) runs on pushes
to main and manual dispatches on main. It publishes container tags.
Keep Git release tags on the authoritative GitHub repository. A Gitea pull
mirror stays read-only.

## Runner

Enable Actions on a trusted repository. Use a dedicated Linux AMD64 runner
labelled `linux_amd64` with one job slot, Git, Bash, Python 3, Node 22 for
checkout, Podman, systemd, cgroup v2, and enough space for two RPM builds.
Test the rootless Podman configuration with the [container guide](../../container/README-ng.md).
The runner needs access to the distribution mirrors, container registries,
npm and PyPI. Run only trusted main revisions on a host with registry access.

By default the job builds linux/amd64 and linux/arm64. Provision ARM64
binfmt and QEMU on the runner host before running the job. A smoke test
executes the pinned ARM64 base. The workflow never installs a privileged
emulator on the host. Set the repository variable `NG_PLATFORMS` to
`linux/amd64` for an AMD64-only build. Emulation can take several hours.
Allow for regular cleanup of the runner's local image cache.

## Registries

Set the following Actions secrets only for the destinations you use.
Omit a whole set to skip that registry. Incomplete sets stop publication.

| Destination | Secrets | Optional repository variables |
| --- | --- | --- |
| Harbor | HARBOR_REGISTRY, HARBOR_PROJECT, HARBOR_USERNAME, HARBOR_PASSWORD | None |
| Docker Hub | DOCKERHUB_USERNAME, DOCKERHUB_TOKEN | DOCKERHUB_NAMESPACE |
| GHCR | GHCR_USERNAME, GHCR_TOKEN | GHCR_NAMESPACE |

Use a registry hostname with optional port, without a URL scheme. Namespace
defaults to the lowercase login. Set the namespace variables for organization
repositories. Use push access limited to the intended image repositories.
Without registry settings the workflow builds and tests locally only.

The workflow checks the public files and container scripts, builds the UI,
runs the UI and native tests, builds the RPMs and checks both images.
The live privacy test runs on the AMD64 image. Each revision publishes
`freeipa-ng:<full-sha>`, the version from the image label prefixed with `v`
and `freeipa-ng:main`. A snapshot tag looks like
`v5.0.0.dev202612231200-git1234567`. The timestamp is the UTC commit time.
Stable versions also receive `latest`. Set `NG_PUBLISH_LATEST=true` to
move that alias on development builds. A deployment should pin a digest.
The job logs the registry digest for each pushed tag. Use Docker v2
manifest lists to preserve the image healthcheck.

## Synchronization

Run a manual build before adding secrets. If your Gitea mirror sync does
not emit push events, enable `NG_POLL_MIRROR=true` to check main hourly.
Polling uses local Podman storage as the record of completed revisions.
Use one persistent runner for this mode. A manual dispatch always rebuilds,
including after changing registries. If the mirror does not allow Actions,
mirror GitHub into a regular private Gitea repository via a trusted sync
job. Never expose registry credentials to pull requests.

See [Gitea Actions](https://docs.gitea.com/usage/actions/comparison/) and
[Podman manifest push](https://docs.podman.io/en/latest/markdown/podman-manifest-push.1.html).
