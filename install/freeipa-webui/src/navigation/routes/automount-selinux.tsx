/**
 * Automount locations, maps and keys; SELinux user maps (legacy automount.js, selinux.js).
 *
 * Owned by the "automount-selinux" area. Replace the placeholder routes by the real
 * pages (lazyPage + nested routes) as they are implemented; see
 * doc/designs/ng/02-registries.md.
 */
import React from "react";
import type { AreaRouteModule } from "../types";

// Pages (lazy)
const SELinuxUserMaps = React.lazy(
  () => import("src/pages/SELinuxUserMaps/SELinuxUserMaps")
);
const AutomountLocations = React.lazy(
  () => import("src/pages/AutomountLocations/AutomountLocations")
);

const routes: AreaRouteModule = {
  area: "automount-selinux",
  routes: [
    {
      path: "selinux-user-maps",
      children: [{ path: "", element: <SELinuxUserMaps /> }],
    },
    {
      path: "automount-locations",
      children: [{ path: "", element: <AutomountLocations /> }],
    },
  ],
};

export default routes;
