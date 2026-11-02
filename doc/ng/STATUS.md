# Release status

Updated 2026-11-01. Version 5.0.0, API 2.259.

## Verified candidate

The review candidate built as RPMs and a container image. Validation covered:

| Check | Result |
| --- | --- |
| Server, native CA and installer suite | 5,441 passed, 21 skipped |
| Review regression suite | 33 passed |
| Web UI | 930 tests passed; production build passed |
| UI lint | No errors; 695 existing warnings |
| Native Automake tests | 8 programs passed |
| Healthcheck | 478 passed, 1 skipped |
| Container scripts | 154 assertions passed; 7 static-check groups passed |
| Runtime image | 30 checks passed, including the no-Java/no-Dogtag guard |
| Fresh DNS/KRA realm | Privacy, self-service and readiness acceptance passed |

Additional isolated checks covered upgraded directory permissions, client
SSSD/NSS enrollment, Apache authentication/redirects and repair of changed
host and shared CA DNS addresses. Historical rehearsals exercised both
replica migration and in-place conversion. Repeat lifecycle checks for the
exact public release artifact; earlier results are not a certification of a
later source export or image.

The publication preparation is checked separately in
[publication validation](publication-validation.md).

## Before a production release

- Run the replica/conversion gates against the final image and a pinned source
  image. Include backup, restore, restart and immediate readiness checks.
- Test CA renewal followed by upgrade and client `ipa-certupdate`, keeping
  certificates issued before renewal. Test address movement with multiple CAs.
- Rehearse each supported source version and custom profile set on isolated
  copies. Existing site-specific ACIs can retain broad read permissions.
- Validate HSM/FIPS deployments on the actual hardware and crypto policy.
  Synthetic legacy KRA fixtures do not establish hardware migration support.
- Run install, upgrade, issuance, renewal and restore on an SELinux-enforcing
  RPM host if that deployment type will be supported.
- Test two-server bootstrap and pod replacement on Kubernetes before claiming
  support for a specific Kubernetes runtime.
- Complete the Windows validation matrix and signed MSI tests before shipping
  the optional agent for production use.
- Run the root CI workflows on the new repository. Configure signing,
  publication credentials and private vulnerability reporting there.

## Remaining engineering work

- Translate the remaining pre-existing UI text. The new controls and shared
  modal/calendar labels are translated; some older pages and a PatternFly
  wizard label remain in English.
- Investigate the historical restore readiness delay and misleading tar/SELinux
  restore diagnostics. Preserve the documented restart step until resolved.
- Check the CA renewal template-profile behavior and initial worker retry
  timing in the final lifecycle run.
- Review inherited KDC timestamp comparisons for behavior after 2038.
- Measure issuance throughput on the intended storage and production-sized
  datasets. Existing measurements are workload-specific.

These items are open checks or known follow-ups, not claims that the current
candidate fails every affected scenario. Record evidence when closing them.
