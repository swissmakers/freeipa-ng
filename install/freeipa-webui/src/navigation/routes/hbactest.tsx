/**
 * HBAC test wizard (legacy hbactest.js).
 *
 * Owned by the "hbactest" area. Replace the placeholder routes by the real
 * pages (lazyPage + nested routes) as they are implemented; see
 * doc/designs/ng/02-registries.md.
 */
import type { AreaRouteModule } from "../types";
import { placeholderRoute } from "./routeUtils";

const routes: AreaRouteModule = {
  area: "hbactest",
  routes: [
    placeholderRoute("hbac-test", "hbactest", {
      legacyHash: "#/e/hbactest/user",
    }),
  ],
};

export default routes;
