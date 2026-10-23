# Cypress features of the `cas-profiles` area

| Feature                           | Covers                                                                                                                                                                                                                                                                               |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `certificate_authorities.feature` | CA list/search, IPA CA protection, add (incl. server-side subject DN validation), certificate + chain view and PEM download, description change, enable/disable, rename, delete (disable first), bulk disable/enable/delete                                                          |
| `certificate_profiles.feature`    | profile list/search, export (download) of the raw configuration, import from a file (incl. server-side profile ID check), settings change, raw configuration edit, server validation of the configuration, predefined profile protection, delete from list and from the details page |

Step definitions: `cas_profiles.ts` (plus the shared steps in `cypress/e2e/common`).
Test objects are prefixed `ng_e2e_` (CAs) and `ngE2e` (profiles); the
`@cleanup` scenarios remove them.

Run: `developer/ng-e2e.sh cypress/e2e/cas_profiles`.
