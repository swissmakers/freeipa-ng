# Cypress features of the `self-service` area

Conventions: `cypress/README.md`, `doc/designs/ng/05-testing.md`.
Run: `developer/ng-e2e.sh cypress/e2e/self_service`.

| Feature                | Covers                                                                                                                                                                                                                                                    |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `self_service.feature` | Log in as a non-admin user: landing page and self-service menu, no admin routes, own fields per `attributelevelrights`, other users read-only, reduced OTP adder (user page and OTP tokens page) with QR code, own token details, own vault, own password |

Step definitions: `self_service.ts` (seeding/cleanup with the `ipa` CLI of
the test server as admin; test objects are `ss-user1`, `ss-user2`,
`ss-group`, `ss-token1` and `ss_vault`). The AD self-service profile needs an
AD trust, which the test server does not have; it is covered by the unit
tests in `src/test/areas/self-service/`.
