# Cypress features of the `vaults` area

| Feature                 | Covers                                                                                                                                                                                                             |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `vaults.feature`        | search pages (my, user, service, shared), add/delete, settings, members, owners, vault containers, vault configuration                                                                                             |
| `vault_secrets.feature` | browser-side archive/retrieve of standard, symmetric and asymmetric vaults, wrong password, password change; every result is cross-checked with `ipa vault-retrieve` / `ipa vault-archive` in the server container |

Step definitions: `vaults.ts`; `vault_test_keys.ts` holds the RSA test key
pair of the asymmetric scenarios (test only). Vault names start with `ngv_`;
`@cleanup` scenarios delete them with the CLI.

Run: `developer/ng-e2e.sh cypress/e2e/vaults` (conventions:
`cypress/README.md`, `doc/designs/ng/05-testing.md`).
