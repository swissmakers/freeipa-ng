# Browser tests against freeipa-ng

`ng-e2e.sh` builds and deploys the UI to a disposable server container, then
runs Cypress in a separate container. It verifies the expected network,
address, hostname and realm before deployment. Do not use a production realm.

Build the main freeipa-ng image first. Create a separate test network and
server using the [container guide](../../../container/README-ng.md).
The runner defaults describe a synthetic lab: `webui1`, `webui1.ipa.test`,
`IPA.TEST`, address `10.89.150.20`, network `ipang-test`. Configure these for
your disposable server with the `NG_E2E_SERVER_CONTAINER`,
`NG_E2E_SERVER_HOST`, `NG_E2E_SERVER_IP`, `NG_E2E_SERVER_REALM` and
`NG_E2E_NETWORK` environment variables. Set `NG_E2E_ADMIN_PASSWORD` to that
test realm's password. Install KRA if you will run vault scenarios.

From `install/freeipa-webui` after installing npm dependencies:

```sh
developer/ng-e2e.sh --help
developer/ng-e2e.sh --build-image
developer/ng-e2e.sh cypress/e2e/users/users.feature
```

Use `--no-deploy` to test an existing bundle or `--deploy-only` to update it
without running Cypress. Deployment replaces `/usr/share/ipa/ui` in the test
container; it keeps the image's original bundle in `/usr/share/ipa/ui.orig`.
Runs for the same server are serialized.

Results are written under `cypress/results-ng/`, which is excluded from source
exports. Logs and screenshots can contain directory data; review them before
sharing test artifacts.
