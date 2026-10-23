/**
 * Unit tests of the "topology-replication" area live in this folder.
 * Route/placeholder smoke test; the pages have their own tests next to it.
 */
import { describeAreaRoutes } from "src/test/areaRoutes";

describeAreaRoutes("topology-replication", {
  implemented: ["topology-graph", "topology-suffixes"],
});
