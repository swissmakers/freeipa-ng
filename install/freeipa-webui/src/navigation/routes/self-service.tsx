// Self-service redirects directory searches and other user links to the signed-in profile.
import React from "react";
import type { AreaRouteModule } from "../types";
import { ALL_PROFILES } from "../types";
import { lazyPage } from "./routeUtils";

const ProfilePage = lazyPage(() => import("src/pages/SelfService/ProfilePage"));

const routes: AreaRouteModule = {
  area: "self-service",
  defaultProfiles: ALL_PROFILES,
  routes: [
    {
      path: "profile",
      children: [{ path: "", element: <ProfilePage /> }],
    },
  ],
};

export default routes;
