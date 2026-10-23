/**
 * Unit tests of the "topology-servers" area live in this folder.
 * Route smoke test: every menu entry of the area has a real page now.
 */
import { describeAreaRoutes } from "src/test/areaRoutes";

describeAreaRoutes("topology-servers", {
  implemented: ["servers", "server-roles", "domain-level", "locations"],
});
