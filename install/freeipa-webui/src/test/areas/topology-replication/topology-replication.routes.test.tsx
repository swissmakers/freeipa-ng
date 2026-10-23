/**
 * Unit tests of the "topology-replication" area live in this folder.
 * Route/placeholder smoke test; extend `implemented` as pages replace
 * their placeholders and add page tests next to this file.
 */
import { describeAreaRoutes } from "src/test/areaRoutes";

describeAreaRoutes("topology-replication", { implemented: ["topology-graph"] });
