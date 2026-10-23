/**
 * IPA servers, server roles, domain level and locations (legacy topology.js).
 *
 * Owned by the "topology-servers" area. Replace the placeholder routes by the real
 * pages (lazyPage + nested routes) as they are implemented; see
 * doc/designs/ng/02-registries.md.
 */
import type { AreaRouteModule } from "../types";
import { placeholderRoute } from "./routeUtils";

const routes: AreaRouteModule = {
  area: "topology-servers",
  routes: [
    placeholderRoute("servers", "topology-servers", {
      legacyHash: "#/e/server/search",
    }),
    placeholderRoute("server-roles", "topology-servers", {
      legacyHash: "#/e/server_role/search",
    }),
    placeholderRoute("domain-level", "topology-servers", {
      legacyHash: "#/e/domainlevel/details",
    }),
    placeholderRoute("locations", "topology-servers", {
      legacyHash: "#/e/location/search",
    }),
  ],
};

export default routes;
