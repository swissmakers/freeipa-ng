/**
 * Route smoke test of the "cas-profiles" area: both pages are implemented
 * (page tests next to this file).
 */
import { describeAreaRoutes } from "src/test/areaRoutes";

describeAreaRoutes("cas-profiles", {
  implemented: ["certificate-profiles", "certificate-authorities"],
});
