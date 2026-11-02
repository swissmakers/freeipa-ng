# Build and integration reference

The main repository contains the server, both web UIs, container tooling,
healthcheck and the optional Windows agent. The build does not require local
sibling checkouts.

- [Build commands](../../BUILD.txt)
- [Container installation and deployment](../../container/README-ng.md)
- [Migration contracts](migration.md)
- [Native certificate services](ca-design.md)
- [Privacy defaults](privacy-defaults.md)
- [Release checks](STATUS.md)
- [Container acceptance tests](../../contrib/ng/acceptance/README.md)

Changes to shared API, schema or wire formats must update the corresponding
server, UI and agent code together. Keep compatibility fixtures and migration
checks in the same revision. Use an isolated realm for integration tests.
