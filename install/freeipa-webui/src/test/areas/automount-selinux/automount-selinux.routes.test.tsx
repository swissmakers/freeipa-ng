/**
 * Unit tests of the "automount-selinux" area live in this folder.
 * Route/placeholder smoke test; extend `implemented` as pages replace
 * their placeholders and add page tests next to this file.
 */
import { describeAreaRoutes } from "src/test/areaRoutes";

describeAreaRoutes("automount-selinux", {
  implemented: ["automount-locations", "selinux-user-maps"],
});
