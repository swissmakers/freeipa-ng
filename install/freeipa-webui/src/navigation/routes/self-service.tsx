/**
 * Self-service pages: the "Profile" page of every identity (own user, AD user override, host, service). The self-service menus are declared in menu/menuSpec.ts; self-service variants of user, OTP token and vault pages live in their areas.
 *
 * Owned by the "self-service" area. Replace the placeholder routes by the real
 * pages (lazyPage + nested routes) as they are implemented; see
 * doc/designs/ng/02-registries.md.
 */
import React from "react";
import type { AreaRouteModule } from "../types";
import { ALL_PROFILES } from "../types";

const ProfilePage = React.lazy(
  () => import("src/pages/SelfService/ProfilePage")
);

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
