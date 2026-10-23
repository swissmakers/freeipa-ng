# Cypress features of the `topology-servers` area

| Feature                | Pages                                                                                     |
| ---------------------- | ----------------------------------------------------------------------------------------- |
| `servers.feature`      | `servers`, `servers/:cn` (location, weight, roles, hide, connection check, delete dialog) |
| `server_roles.feature` | `server-roles`, `server-roles/:role`                                                      |
| `domain_level.feature` | `domain-level`                                                                            |
| `locations.feature`    | `locations`, `locations/:idnsname` (servers of a location)                                |

Step definitions: `topology_servers.ts` (loaded for every feature of this
folder). Conventions: `cypress/README.md`, `doc/designs/ng/05-testing.md`.
Run: `developer/ng-e2e.sh cypress/e2e/topology_servers`.

Safety: the test server `webui1` is the only IPA server of its realm.
`server_del` of the last server is not blocked by IPA and would destroy the
test server, so the features open the delete dialog but never confirm it;
hiding is only tried where IPA refuses it (CA renewal master). Test
locations are called `ngtest-*` and are removed by `@cleanup` scenarios;
the server is taken out of any location again.
