# Contributing to freeipa-ng

Report freeipa-ng bugs and propose changes in this repository. Include the
version, platform, reproduction steps, expected behavior and relevant test
results. Remove credentials, private hostnames and directory data from logs.
Use the private reporting process in [SECURITY.md](SECURITY.md) for security
issues.

## Changes

Describe the problem and resulting behavior. Keep changes focused and add
regression coverage for defects. Run the relevant checks from
[BUILD.txt](BUILD.txt). Changes to migration, permissions or certificate/key
handling need tests for failure and upgrade paths as well as fresh installs.

Write concise comments that explain constraints or non-obvious behavior.
Put operational instructions in documentation. Use plain punctuation in
project prose. Preserve copyright, license and third-party notices.

Follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Sign-off

Contributions use the Developer Certificate of Origin. Add your own
`Signed-off-by` trailer with `git commit -s` only after reviewing the change
and confirming your right to submit it under the applicable license.

Start the subject with a verb and describe the change in plain language.
Leave out component prefixes. A good subject is
`Keep owner filters when searching for certificates`.

Reference the relevant issue and describe how the change was tested. Do not
include local work logs, private data or development-tool instructions.

## Release checks

Run `python3 contrib/ng/public-tree.py check` before preparing a public
source export. The [release status](doc/ng/STATUS.md) records unverified
platforms and outstanding work. Update it when new evidence closes a check.
