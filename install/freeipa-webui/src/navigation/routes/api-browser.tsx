/**
 * API browser (legacy plugins/api_browser.js).
 *
 * Owned by the "api-browser" area. One page; the shown item is part of the
 * URL (legacy #/p/apibrowser/type=<type>&name=<name>):
 *   /api-browser                          overview
 *   /api-browser/command/<command>        command
 *   /api-browser/object/<object>          object
 *   /api-browser/param/<object>/<param>   param of an object
 *   /api-browser/topic/<topic>            help topic
 * See doc/designs/ng/02-registries.md.
 */
import React from "react";
import type { AreaRouteModule } from "../types";
import { lazyPage } from "./routeUtils";

const ApiBrowser = lazyPage(() => import("src/pages/ApiBrowser/ApiBrowser"));

const routes: AreaRouteModule = {
  area: "api-browser",
  routes: [
    {
      path: "api-browser",
      // optional segments: one route object, so the page (and its filter)
      // stays mounted while the shown item changes
      children: [{ path: ":type?/:name?/:param?", element: <ApiBrowser /> }],
    },
  ],
};

export default routes;
