/**
 * ID views and ID overrides, RADIUS servers, ID ranges (legacy idviews.js, radiusproxy.js, idrange.js).
 *
 * Owned by the "idoverrides-radius-idranges" area; see
 * doc/designs/ng/02-registries.md. The user group tab for ID override
 * members (`/user-groups/:cn/member_idoverrideuser`) is routed by core.tsx
 * and implemented in pages/UserGroups/UserGroupsMembers.tsx.
 */
import React from "react";
import type { AreaRouteModule } from "../types";
import { lazyPage } from "./routeUtils";

// Pages (lazy)
const IDViews = lazyPage(() => import("src/pages/IDViews/IDViews"));
const IDViewsTabs = lazyPage(() => import("src/pages/IDViews/IDViewsTabs"));
const IdOverrideDetails = lazyPage(
  () => import("src/pages/IdOverrides/IdOverrideDetails")
);
const RadiusServers = lazyPage(
  () => import("src/pages/RadiusServers/RadiusServers")
);
const RadiusServerDetails = lazyPage(
  () => import("src/pages/RadiusServers/RadiusServerDetails")
);
const IdRanges = lazyPage(() => import("src/pages/IdRanges/IdRanges"));
const IdRangesTabs = lazyPage(() => import("src/pages/IdRanges/IdRangesTabs"));

const routes: AreaRouteModule = {
  area: "idoverrides-radius-idranges",
  routes: [
    {
      path: "id-views",
      children: [
        { path: "", element: <IDViews /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <IDViewsTabs section="settings" /> },
            {
              path: "override-users",
              children: [
                {
                  path: "",
                  element: <IDViewsTabs section="override-users" />,
                },
                // idoverrideuser details facet (legacy idviews.js:249)
                {
                  path: ":anchor",
                  element: <IdOverrideDetails kind="user" />,
                },
              ],
            },
            {
              path: "override-groups",
              children: [
                {
                  path: "",
                  element: <IDViewsTabs section="override-groups" />,
                },
                // idoverridegroup details facet (legacy idviews.js:359)
                {
                  path: ":anchor",
                  element: <IdOverrideDetails kind="group" />,
                },
              ],
            },
            { path: "appliedto", element: <IDViewsTabs section="appliedto" /> },
          ],
        },
      ],
    },
    {
      path: "radius-servers",
      children: [
        { path: "", element: <RadiusServers /> },
        // radiusproxy details facet (legacy radiusproxy.js:58)
        { path: ":cn", element: <RadiusServerDetails /> },
      ],
    },
    {
      path: "id-ranges",
      children: [
        { path: "", element: <IdRanges /> },
        // idrange details facet (legacy idrange.js:49)
        { path: ":cn", element: <IdRangesTabs /> },
      ],
    },
  ],
};

export default routes;
