/**
 * API browser (legacy plugins/api_browser.js).
 *
 * Owned by the "api-browser" area. Replace the placeholder routes by the real
 * pages (lazyPage + nested routes) as they are implemented; see
 * doc/designs/ng/02-registries.md.
 */
import type { AreaRouteModule } from "../types";
import { placeholderRoute } from "./routeUtils";

const routes: AreaRouteModule = {
  area: "api-browser",
  routes: [
    placeholderRoute("api-browser", "api-browser", {
      legacyHash: "#/p/apibrowser/type=command",
    }),
  ],
};

export default routes;
