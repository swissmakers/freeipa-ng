# Cypress features of the `topology-replication` area

| Feature                     | Covers                                                                                    |
| --------------------------- | ----------------------------------------------------------------------------------------- |
| `topology_suffixes.feature` | suffix list and search, suffix settings (DN, revert, change with confirmation), verify    |
| `topology_segments.feature` | segments of a suffix, add (validation, replication attributes), delete, settings, re-init |
| `topology_graph.feature`    | graph of the servers, suffix filter, legend, select/add/delete segments, verify, refresh  |

Step definitions: `topology_replication.ts` (plus `cypress/e2e/common`).

The test realm (`webui1`) has a single IPA server, and a topology segment
needs two servers that manage the suffix. Scenarios marked
"(simulated topology)" therefore use the step
`Given a simulated topology with three servers`: it answers `server_find`,
`topologysuffix_*` and `topologysegment_*` in the browser (`cy.intercept`)
for three servers and records the commands, so the scenarios can check the
exact request (`the "topologysegment_add" command should have been sent
with ...`). All other requests, and every scenario without that step, use
the real server. Nothing in these features changes the test server.

Run: `developer/ng-e2e.sh cypress/e2e/topology_replication`.
