/**
 * Topology suffixes, segments and the topology graph (legacy topology.js, topology_graph.js).
 *
 * Owned by the "topology-replication" area. Replace the placeholder routes by the real
 * pages (lazyPage + nested routes) as they are implemented; see
 * doc/designs/ng/02-registries.md.
 */
import React from "react";
import type { AreaRouteModule } from "../types";
import { placeholderRoute } from "./routeUtils";

// Pages (lazy)
const TopologyGraph = React.lazy(
  () => import("src/pages/Topology/TopologyGraph")
);

const routes: AreaRouteModule = {
  area: "topology-replication",
  routes: [
    placeholderRoute("topology-suffixes", "topology-replication", {
      legacyHash: "#/e/topologysuffix/search",
    }),
    {
      path: "topology-graph",
      children: [{ path: "", element: <TopologyGraph /> }],
    },
  ],
};

export default routes;
