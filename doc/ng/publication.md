# Publishing freeipa-ng

## Source repository

Publish one main repository named `freeipa-ng`. It already includes:

- The server, client, native CA/KRA, schemas and tests.
- `install/freeipa-webui/` and `install/ui/`.
- `container/` and `healthcheck/`.
- `windows/agent/`, including its build workflow and installer source.

There are no Git submodules. The sibling upstream checkouts used during
local development are not required. Do not upload the parent workspace.
The sibling `ansible-freeipa` and `ipa-tuura` checkouts are external projects;
they are not required by this build and should not be uploaded as part of it.
No separate source upload is required for the UI, container, healthcheck or
Windows agent. Keep them together so API, schema and release versions match.

## Prepare a clean export

Do not push or mirror the existing local Git history. Earlier commits contain
private operational records. Moving a file or adding it to `.gitignore` does
not remove its history.

From the source checkout:

```sh
python3 contrib/ng/public-tree.py check
python3 contrib/ng/public-tree.py export --output /tmp/freeipa-ng-public
```

The destination must not exist. The exporter copies current public source,
including uncommitted work, without `.git`, private operations, local tool
settings or generated dependencies. It checks for private infrastructure
references, unsafe links and credential containers outside test fixtures.
Site-specific strings can be listed in `_internal/publication-deny.txt`;
that local list is also excluded. This is a focused check, not a substitute
for reviewing the release contents.

Inspect the export, then initialize it with your own identity:

```sh
cd /tmp/freeipa-ng-public
git init -b main
git add .
git diff --cached --stat
git commit -s -m "Initial freeipa-ng public source"
```

Create the new repository and add its remote only when the release is ready.
Do not copy `.git` from the development checkout. Use a credential/secret scan
on the export before the first push. Keep upstream license files, copyright
notices, contributor records and synthetic test fixtures.

## Build and test the exported source

Run the commands from [BUILD.txt](../../BUILD.txt) in the new checkout.
The root workflows run UI, server, installer, healthcheck and container tests.
Manual dispatch of `ng-checks.yml` accepts a digest-pinned FreeIPA 4.13.4 image
for replica/conversion acceptance. Those gates require sufficient disk and
memory for the build and isolated servers.

Before publication, confirm:

1. The exact exported revision builds and passes the applicable release gates.
2. Readme links and example commands work without local sibling repositories.
3. The [remaining release checks](STATUS.md) are closed or clearly scoped out
   of the release's support statement.
4. Repository owners, license attribution, issue handling and a maintenance
   policy are set.
5. Private vulnerability reporting is enabled and monitored.
6. Signing and publication credentials are repository secrets, never files in
   the source tree.

## Release artifacts

| Artifact | Destination |
| --- | --- |
| Server container image | A container registry, with version tags and recorded digests |
| RPMs and repository metadata | A signed package repository or release downloads |
| Windows agent and MSI | Release downloads, after Windows validation and Authenticode signing |
| Source archive and checksums | The source repository's release page |
| Test reports and software inventory | Release or CI artifacts after removing private data |

These are separate artifacts from the same source repository. A separate
Windows source repository is optional and would require keeping schema and
protocol versions synchronized; it is not needed for the current build.
