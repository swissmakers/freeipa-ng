/**
 * IPA servers, server roles, domain level and locations (legacy topology.js).
 *
 * Owned by the "topology-servers" area; see doc/designs/ng/02-registries.md.
 */
import React from "react";
import type { AreaRouteModule } from "../types";
import { lazyPage } from "./routeUtils";

const Servers = lazyPage(() => import("src/pages/Servers/Servers"));
const ServerDetails = lazyPage(() => import("src/pages/Servers/ServerDetails"));
const ServerRoles = lazyPage(() => import("src/pages/ServerRoles/ServerRoles"));
const ServerRoleServers = lazyPage(
  () => import("src/pages/ServerRoles/ServerRoleServers")
);
const DomainLevel = lazyPage(() => import("src/pages/DomainLevel/DomainLevel"));
const Locations = lazyPage(() => import("src/pages/Locations/Locations"));
const LocationDetails = lazyPage(
  () => import("src/pages/Locations/LocationDetails")
);

const routes: AreaRouteModule = {
  area: "topology-servers",
  routes: [
    {
      path: "servers",
      children: [
        { path: "", element: <Servers /> },
        { path: ":cn", element: <ServerDetails /> },
      ],
    },
    {
      path: "server-roles",
      children: [
        { path: "", element: <ServerRoles /> },
        { path: ":role", element: <ServerRoleServers /> },
      ],
    },
    {
      path: "domain-level",
      children: [{ path: "", element: <DomainLevel /> }],
    },
    {
      path: "locations",
      children: [
        { path: "", element: <Locations /> },
        { path: ":idnsname", element: <LocationDetails /> },
      ],
    },
  ],
};

export default routes;
