/**
 * Certificate profiles and certificate authorities (legacy plugins/certprofile.js, plugins/ca.js).
 *
 * Owned by the "cas-profiles" area. Replace the placeholder routes by the real
 * pages (lazyPage + nested routes) as they are implemented; see
 * doc/designs/ng/02-registries.md.
 */
import type { AreaRouteModule } from "../types";
import { placeholderRoute } from "./routeUtils";

const routes: AreaRouteModule = {
  area: "cas-profiles",
  routes: [
    placeholderRoute("certificate-profiles", "cas-profiles", {
      feature: "ca",
      legacyHash: "#/e/certprofile/search",
    }),
    placeholderRoute("certificate-authorities", "cas-profiles", {
      feature: "ca",
      legacyHash: "#/e/ca/search",
    }),
  ],
};

export default routes;
