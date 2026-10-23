/**
 * Automount locations, maps and keys; SELinux user maps (legacy automount.js,
 * selinux.js).
 *
 * Owned by the "automount-selinux" area; see doc/designs/ng/02-registries.md.
 *   /automount-locations                          search, add, delete
 *   /automount-locations/:cn                      maps of the location (nested search)
 *   /automount-locations/:cn/settings             location settings
 *   /automount-locations/:cn/export               automountlocation_tofiles
 *   /automount-locations/:cn/maps/:mapname        keys of the map (nested search)
 *   /automount-locations/:cn/maps/:mapname/settings  map settings
 *   /automount-locations/:cn/maps/:mapname/key?key=&info=  key details
 *   /selinux-user-maps                            search, add, delete, enable/disable
 *   /selinux-user-maps/:cn                        details: general, users, hosts
 */
import React from "react";
import { Navigate } from "react-router";
import type { AreaRouteModule } from "../types";
import { lazyPage } from "./routeUtils";

// Pages (lazy, one chunk each)
const SELinuxUserMaps = lazyPage(
  () => import("src/pages/SELinuxUserMaps/SELinuxUserMaps")
);
const SelinuxUserMapTabs = lazyPage(
  () => import("src/pages/SELinuxUserMaps/SelinuxUserMapTabs")
);
const AutomountLocations = lazyPage(
  () => import("src/pages/AutomountLocations/AutomountLocations")
);
const AutomountLocationTabs = lazyPage(
  () => import("src/pages/AutomountLocations/AutomountLocationTabs")
);
const AutomountMapTabs = lazyPage(
  () => import("src/pages/AutomountLocations/AutomountMapTabs")
);
const AutomountKeyDetails = lazyPage(
  () => import("src/pages/AutomountLocations/AutomountKeyDetails")
);

const routes: AreaRouteModule = {
  area: "automount-selinux",
  routes: [
    {
      path: "selinux-user-maps",
      children: [
        { path: "", element: <SELinuxUserMaps /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <SelinuxUserMapTabs section="settings" /> },
          ],
        },
      ],
    },
    {
      path: "automount-locations",
      children: [
        { path: "", element: <AutomountLocations /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <AutomountLocationTabs section="maps" /> },
            {
              path: "settings",
              element: <AutomountLocationTabs section="settings" />,
            },
            {
              path: "export",
              element: <AutomountLocationTabs section="export" />,
            },
            // the maps are the default tab of the location
            { path: "maps", element: <Navigate to=".." replace /> },
            {
              path: "maps/:mapname",
              children: [
                { path: "", element: <AutomountMapTabs section="keys" /> },
                {
                  path: "settings",
                  element: <AutomountMapTabs section="settings" />,
                },
                { path: "key", element: <AutomountKeyDetails /> },
              ],
            },
          ],
        },
      ],
    },
  ],
};

export default routes;
