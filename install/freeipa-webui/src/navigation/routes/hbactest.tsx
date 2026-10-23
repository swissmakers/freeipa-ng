/**
 * HBAC test wizard (legacy hbactest.js).
 *
 * Owned by the "hbactest" area. One page with a wizard; each step has its
 * own URL (/hbac-test/user, /target-host, /service, /rules, /run-test, like
 * the legacy facets #/e/hbactest/<facet>), see doc/designs/ng/02-registries.md.
 */
import React from "react";
import type { AreaRouteModule } from "../types";
import { lazyPage } from "./routeUtils";

const HBACTest = lazyPage(() => import("src/pages/HBACTest/HBACTest"));

const routes: AreaRouteModule = {
  area: "hbactest",
  routes: [
    {
      path: "hbac-test",
      // optional step segment: one route object, so the wizard stays
      // mounted while the step changes
      children: [{ path: ":step?", element: <HBACTest /> }],
    },
  ],
};

export default routes;
