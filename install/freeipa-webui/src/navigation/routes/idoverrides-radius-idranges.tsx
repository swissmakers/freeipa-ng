/**
 * ID views and ID overrides, RADIUS servers, ID ranges (legacy idviews.js, radiusproxy.js, idrange.js).
 *
 * Owned by the "idoverrides-radius-idranges" area. Replace the placeholder routes by the real
 * pages (lazyPage + nested routes) as they are implemented; see
 * doc/designs/ng/02-registries.md.
 */
import React from "react";
import type { AreaRouteModule } from "../types";

// Pages (lazy)
const IDViews = React.lazy(() => import("src/pages/IDViews/IDViews"));
const IDViewsTabs = React.lazy(() => import("src/pages/IDViews/IDViewsTabs"));
const RadiusServers = React.lazy(
  () => import("src/pages/RadiusServers/RadiusServers")
);
const IdRanges = React.lazy(() => import("src/pages/IdRanges/IdRanges"));
const IdRangesTabs = React.lazy(
  () => import("src/pages/IdRanges/IdRangesTabs")
);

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
              element: <IDViewsTabs section="override-users" />,
            },
            {
              path: "override-groups",
              element: <IDViewsTabs section="override-groups" />,
            },
            { path: "appliedto", element: <IDViewsTabs section="appliedto" /> },
          ],
        },
      ],
    },
    {
      path: "radius-servers",
      children: [{ path: "", element: <RadiusServers /> }],
    },
    {
      path: "id-ranges",
      children: [
        { path: "", element: <IdRanges /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <IdRangesTabs section="settings" /> },
          ],
        },
      ],
    },
  ],
};

export default routes;
