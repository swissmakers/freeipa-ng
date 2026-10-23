/**
 * Realm domains and passkey configuration (legacy realmdomains.js, passkeyconfig.js). The other misc-config items (user passkeys, managed permission attributes, DNS forward zone permissions, automember default group) extend existing pages and need no route.
 *
 * Owned by the "misc-config" area. Replace the placeholder routes by the real
 * pages (lazyPage + nested routes) as they are implemented; see
 * doc/designs/ng/02-registries.md.
 */
import type { AreaRouteModule } from "../types";
import { placeholderRoute } from "./routeUtils";

const routes: AreaRouteModule = {
  area: "misc-config",
  routes: [
    placeholderRoute("realm-domains", "misc-config", {
      legacyHash: "#/e/realmdomains/details",
    }),
    placeholderRoute("passkey-configuration", "misc-config", {
      legacyHash: "#/e/passkeyconfig/details",
    }),
  ],
};

export default routes;
