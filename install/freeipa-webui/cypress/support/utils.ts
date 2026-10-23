import { exec as cpExec } from "child_process";
import { promisify } from "util";

export const exec = promisify(cpExec);

// Name of the podman container that runs the IPA test server. The upstream
// dev environment calls it "webui"; the freeipa-ng runner
// (developer/ng-e2e.sh) sets CYPRESS_IPA_CONTAINER=webui1.
const IPA_CONTAINER: string = Cypress.env("IPA_CONTAINER") || "webui";

export const IPA_PREFIX = `podman exec ${IPA_CONTAINER} ipa`;
export const IPA_PREFIX_INTERACTIVE = `podman exec -i ${IPA_CONTAINER} ipa`;
export const KINIT_PREFIX_INTERACTIVE = `podman exec -i ${IPA_CONTAINER} kinit`;
