/**
 * Certificates: search (13 search options), details, revoke, remove hold, download, issue (legacy certificate.js).
 *
 * Owned by the "certificates" area. Replace the placeholder routes by the real
 * pages (lazyPage + nested routes) as they are implemented; see
 * doc/designs/ng/02-registries.md.
 */
import type { AreaRouteModule } from "../types";
import { placeholderRoute } from "./routeUtils";

const routes: AreaRouteModule = {
  area: "certificates",
  routes: [
    placeholderRoute("certificates", "certificates", {
      feature: "ca",
      legacyHash: "#/e/cert/search",
    }),
  ],
};

export default routes;
