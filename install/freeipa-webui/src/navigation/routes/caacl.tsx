/**
 * CA ACLs (legacy plugins/caacl.js).
 *
 * Owned by the "caacl" area. Replace the placeholder routes by the real
 * pages (lazyPage + nested routes) as they are implemented; see
 * doc/designs/ng/02-registries.md.
 */
import type { AreaRouteModule } from "../types";
import { placeholderRoute } from "./routeUtils";

const routes: AreaRouteModule = {
  area: "caacl",
  routes: [
    placeholderRoute("ca-acls", "caacl", {
      feature: "ca",
      legacyHash: "#/e/caacl/search",
    }),
  ],
};

export default routes;
