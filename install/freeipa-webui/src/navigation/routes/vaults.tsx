/**
 * Vaults and vault configuration (legacy vault.js); also part of the self-service menu.
 *
 * Owned by the "vaults" area. Replace the placeholder routes by the real
 * pages (lazyPage + nested routes) as they are implemented; see
 * doc/designs/ng/02-registries.md.
 */
import type { AreaRouteModule } from "../types";
import { placeholderRoute } from "./routeUtils";

const routes: AreaRouteModule = {
  area: "vaults",
  defaultProfiles: ["admin", "self-service"],
  routes: [
    placeholderRoute("vaults", "vaults", {
      feature: "kra",
      legacyHash: "#/e/vault/search",
    }),
    placeholderRoute("user-vaults", "vaults", {
      feature: "kra",
      legacyHash: "#/e/vault/user_search",
    }),
    placeholderRoute("service-vaults", "vaults", {
      feature: "kra",
      legacyHash: "#/e/vault/service_search",
    }),
    placeholderRoute("shared-vaults", "vaults", {
      feature: "kra",
      legacyHash: "#/e/vault/shared_search",
    }),
    placeholderRoute("vault-config", "vaults", {
      feature: "kra",
      legacyHash: "#/e/vaultconfig/details",
    }),
  ],
};

export default routes;
