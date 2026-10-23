/**
 * Unit tests of the "vaults" area live in this folder.
 * Route smoke test: every vault menu entry has a real page now.
 */
import { describeAreaRoutes } from "src/test/areaRoutes";

describeAreaRoutes("vaults", {
  implemented: [
    "vaults",
    "user-vaults",
    "service-vaults",
    "shared-vaults",
    "vault-config",
  ],
});
describeAreaRoutes("vaults", {
  profile: "self-service",
  implemented: [
    "vaults",
    "user-vaults",
    "service-vaults",
    "shared-vaults",
    "vault-config",
  ],
});
