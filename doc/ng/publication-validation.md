# Publication preparation validation

Validated on 2026-11-01. The public source was exported without Git history,
private operations, local tool settings or generated dependencies. Original
component licenses and synthetic test fixtures were retained. The local
private-string deny list was checked and excluded from the export.

## Export and build

A separate verification checkout was initialized from all 5,258 exported files.
Its initial commit retained every source file, including the legacy UI build
sources and healthcheck modules previously affected by inherited ignore rules.
The build used only that checkout and the container builder.

| Check | Result |
| --- | --- |
| Export boundary and fresh-repository regression tests | 7 passed |
| Private-content, credential-container and symlink checks | Passed |
| Packaging, review and acceptance-helper regressions | 139 passed from exported source |
| UI production build and tests | Passed; 930 tests in 129 files |
| Native Automake tests during RPM build | 8 passed |
| Container static checks | 7 groups passed |
| RPM and runtime container build | Passed |
| Runtime image contents | 30 checks passed |
| Fresh isolated DNS/KRA realm | 10 privacy, self-service and readiness checks passed |

The locally built image is `localhost/freeipa-ng:public-review`, version
`5.0.0.dev202611011327+git2c2be9c`, with image ID
`7f16a1fd4df71e1f8db31b6f6716427d2264ca7b7e9328a0243344c0148e2595`.
The Git suffix identifies the temporary verification checkout, not a public
release commit. This is a local image ID, not a registry manifest digest.

Documentation and source comments were finalized after the build. Comparison
of the edited CA modules confirmed identical executable Python syntax trees
with docstrings excluded. No runtime behavior changed after this build.

The live checks exercised anonymous LDAP restrictions, own-profile access,
direct LDAP and JSON-RPC group-change denial, explicit LDAP readers, password
changes, OTP tokens, own-vault operations and enrolled-host identity lookup.
The disposable realm and its network were removed after the test.

## Scope

The larger server and healthcheck suites and earlier migration rehearsals are
recorded separately in [release status](STATUS.md). They were not all rerun
for this documentation and export pass. GitHub workflows have been prepared
but have not yet run in the new repository.

A public production release still requires the environment-specific checks in
STATUS.md, repository security settings, signing and final maintainer review.
