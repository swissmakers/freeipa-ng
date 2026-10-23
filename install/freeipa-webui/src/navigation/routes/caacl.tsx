/**
 * CA ACLs (legacy plugins/caacl.js).
 *
 * Owned by the "caacl" area; see doc/designs/ng/02-registries.md.
 *   /ca-acls       search, add, delete, enable/disable
 *   /ca-acls/:cn   details: description, categories and members
 */
import React from "react";
import type { AreaRouteModule } from "../types";
import { lazyPage } from "./routeUtils";

const CaAcls = lazyPage(() => import("src/pages/CAACLs/CaAcls"));
const CaAclsTabs = lazyPage(() => import("src/pages/CAACLs/CaAclsTabs"));

const routes: AreaRouteModule = {
  area: "caacl",
  routes: [
    {
      path: "ca-acls",
      feature: "ca",
      children: [
        { path: "", element: <CaAcls /> },
        {
          path: ":cn",
          children: [{ path: "", element: <CaAclsTabs section="settings" /> }],
        },
      ],
    },
  ],
};

export default routes;
