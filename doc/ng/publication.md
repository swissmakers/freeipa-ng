# Publishing freeipa-ng

## Source repository

Publish one main repository named `freeipa-ng`. It includes the following components.

- The server, client, native CA/KRA, schemas and tests.
- `install/freeipa-webui/` and `install/ui/`.
- `container/` and `healthcheck/`.
- `windows/agent/`, including its build workflow and installer source.

There are no Git submodules. The sibling upstream checkouts used during
local development are not required. Do not upload the parent workspace.
The sibling `ansible-freeipa` and `ipa-tuura` checkouts are external projects.
Leave them out of the upload.
No separate source upload is required for the UI, container, healthcheck or
Windows agent. Keep them together so API, schema and release versions match.

## Publish the reviewed history

Use the reviewed public checkout for the first push. Its `main` branch
retains the upstream commits and the fork's merge structure. Earlier
versions of private operations documents have been excluded. A commit
that changed only an excluded file can have the same tree as its parent.
The private development repository must stay separate. Copying its Git
directory or merging an unfiltered branch can bring those records back.

Before publishing, review the commit history and all reachable objects,
check the branch and remote, and compare the source tree ID with the
tested revision. The working tree check covers current files only.

```sh
git status --short --branch
git remote -v
git rev-parse 'HEAD^{tree}'
git fsck --full --strict
python3 contrib/ng/public-tree.py check
```

GitHub rejected 142 early FreeIPA commits that repeated the name and
email in the author and committer fields. The public import removed the
duplicate text. It preserved all 19,872 commits, 97 merges, file trees,
messages and timestamps. The repair changed 16,252 commit IDs, including
descendants. The original signatures of 557 affected commits apply only
to the original objects. Verify historical signatures against upstream.

The upstream FreeIPA snapshot `746e35bf0` corresponds to `c76e4ec61` in
this repository. Both commits have the same tree. When importing later
FreeIPA changes, compare against that snapshot and use
`git cherry-pick -x` for selected fixes. Do not merge the original
malformed objects back into the public history.

Publish only the reviewed `main` branch. Keep local tags, backups and
commit maps private. Verify both fresh installation and upgrade paths
before tagging a release.

## Optional source snapshot

To distribute a copy of the current files without history, run the following
from a clean checkout.

```sh
python3 contrib/ng/public-tree.py check
python3 contrib/ng/public-tree.py export --output /tmp/freeipa-ng-public
```

The destination must not exist. The exporter copies current public source,
including uncommitted work, without `.git`, private operations, local tool
settings or generated dependencies. It checks for private infrastructure
references, unsafe links and credential containers outside test fixtures.
List site-specific strings in `_internal/publication-deny.txt`. The exporter
excludes that list. Review the release contents separately.

Keep upstream license files, copyright notices, contributor records and
synthetic test fixtures in both formats.

## Build and test the exported source

Run the commands from [BUILD.txt](../../BUILD.txt) in the new checkout.
The root workflows run UI, server, installer, healthcheck and container tests.
Manual dispatch of `ng-checks.yml` accepts a digest-pinned FreeIPA 4.13.4 image
for replica/conversion acceptance. Those gates require sufficient disk and
memory for the build and isolated servers.

A manual run also reports the results of the four required jobs as commit
statuses. Start it on the pull request branch when GitHub did not start the
checks by itself. A failed, cancelled or skipped job is reported as failed.

Complete these checks before publication.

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

## First GitHub setup

After the initial push and first CI run, review and run
`contrib/ng/github-setup.sh --apply` from a GitHub CLI session with
administrator access. This enables private reports and requires pull
requests with four passing GitHub Actions checks. Main must be up to date
and review threads must be resolved. Force pushes and deletion are blocked
for everyone, including administrators. Existing branch rules are left
for manual review.

While there is only one maintainer, the required approval count is zero.
When a second maintainer can review changes, require one approval. Test
notifications for private reports and pull requests. The runtime job runs on main after merge.

## Signed files

Build from a clean checkout. Use a new directory for each invocation.

```sh
container/build-ng.sh --only-tag --tag localhost/freeipa-ng:candidate --rpm-repo /tmp/ng-rpms
NG_SIGNING_KEY="YOUR_KEY_FINGERPRINT" contrib/ng/release-files.sh /tmp/ng-release /tmp/ng-rpms
```

Replace the fingerprint with the authorized release key. Distribute its
public fingerprint independently. Verify the detached signature with
`gpg --verify SHA256SUMS.asc SHA256SUMS` and run `sha256sum -c SHA256SUMS`
from the release directory. Without a key the output is for testing only.
The detached signature covers the listed files. RPM package signing, image
signing and Windows Authenticode signing are separate distribution steps.
See [Gitea image builds](gitea.md) for registry settings.
