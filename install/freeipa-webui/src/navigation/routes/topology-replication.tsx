/**
 * Topology suffixes, segments and the topology graph (legacy topology.js,
 * topology_graph.js). Owned by the "topology-replication" area.
 *
 *   /topology-suffixes                               suffix list
 *   /topology-suffixes/:topologysuffixcn             segments of the suffix
 *   /topology-suffixes/:topologysuffixcn/settings    suffix settings
 *   /topology-suffixes/:topologysuffixcn/segments/:cn  segment settings
 *   /topology-graph[?suffix=<cn>]                    topology graph
 */
import React from "react";
import type { AreaRouteModule } from "../types";
import { lazyPage } from "./routeUtils";

// Pages (lazy, one chunk per page)
const TopologySuffixes = lazyPage(
  () => import("src/pages/Topology/TopologySuffixes")
);
const TopologySuffixTabs = lazyPage(
  () => import("src/pages/Topology/TopologySuffixTabs")
);
const TopologySegmentTabs = lazyPage(
  () => import("src/pages/Topology/TopologySegmentTabs")
);
const TopologyGraph = lazyPage(
  () => import("src/pages/Topology/TopologyGraph")
);

const routes: AreaRouteModule = {
  area: "topology-replication",
  routes: [
    {
      path: "topology-suffixes",
      children: [
        { path: "", element: <TopologySuffixes /> },
        {
          path: ":topologysuffixcn",
          children: [
            { path: "", element: <TopologySuffixTabs section="segments" /> },
            {
              path: "settings",
              element: <TopologySuffixTabs section="settings" />,
            },
            {
              path: "segments",
              children: [
                {
                  path: "",
                  element: <TopologySuffixTabs section="segments" />,
                },
                { path: ":cn", element: <TopologySegmentTabs /> },
              ],
            },
          ],
        },
      ],
    },
    {
      path: "topology-graph",
      children: [{ path: "", element: <TopologyGraph /> }],
    },
  ],
};

export default routes;
