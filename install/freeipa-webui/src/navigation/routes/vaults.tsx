/**
 * Vaults and vault configuration (legacy vault.js); also part of the
 * self-service menu. Owned by the "vaults" area.
 *
 *   /vaults[/:cn[/<section>]]                         my vaults
 *   /user-vaults[/:username/:cn[/<section>]]          user vaults
 *   /service-vaults[/:service/:cn[/<section>]]        service vaults
 *   /shared-vaults[/:cn[/<section>]]                  shared vaults
 *   /vault-config                                     KRA servers, transport cert
 *   /vault-containers/(own|shared|user/:u|service/:s) container owners
 *
 * <section>: member_user, member_group, member_service, owner_user,
 * owner_group, owner_service, secret. Service principals are encoded twice
 * in URLs (see vaultUtils.vaultDetailsPath).
 */
import React from "react";
import { Navigate } from "react-router";
import type { AppRoute, AreaRouteModule } from "../types";
import { lazyPage } from "./routeUtils";
import type { VaultSection } from "src/pages/Vaults/VaultTabs";
import type { VaultScope } from "src/utils/vaultUtils";

const VaultsList = lazyPage(() => import("src/pages/Vaults/VaultsList"));
const VaultTabs = lazyPage(() => import("src/pages/Vaults/VaultTabs"));
const VaultConfig = lazyPage(() => import("src/pages/Vaults/VaultConfig"));
const VaultContainer = lazyPage(
  () => import("src/pages/Vaults/VaultContainer")
);

const SECTIONS: VaultSection[] = [
  "member_user",
  "member_group",
  "member_service",
  "owner_user",
  "owner_group",
  "owner_service",
  "secret",
];

const detailRoutes = (scope: VaultScope): AppRoute[] => [
  { path: "", element: <VaultTabs scope={scope} section="settings" /> },
  ...SECTIONS.map((section) => ({
    path: section,
    element: <VaultTabs scope={scope} section={section} />,
  })),
];

const searchRoute = (
  path: string,
  scope: VaultScope,
  detailPath: string
): AppRoute => ({
  path,
  feature: "kra",
  children: [
    { path: "", element: <VaultsList scope={scope} /> },
    { path: detailPath, children: detailRoutes(scope) },
  ],
});

const routes: AreaRouteModule = {
  area: "vaults",
  defaultProfiles: ["admin", "self-service"],
  routes: [
    searchRoute("vaults", "my", ":cn"),
    searchRoute("user-vaults", "user", ":username/:cn"),
    searchRoute("service-vaults", "service", ":service/:cn"),
    searchRoute("shared-vaults", "shared", ":cn"),
    {
      path: "vault-config",
      feature: "kra",
      children: [{ path: "", element: <VaultConfig /> }],
    },
    {
      path: "vault-containers",
      feature: "kra",
      children: [
        { path: "", element: <Navigate to="/vaults" replace /> },
        { path: "own", element: <VaultContainer kind="own" /> },
        { path: "shared", element: <VaultContainer kind="shared" /> },
        { path: "user/:username", element: <VaultContainer kind="user" /> },
        {
          path: "service/:service",
          element: <VaultContainer kind="service" />,
        },
      ],
    },
  ],
};

export default routes;
