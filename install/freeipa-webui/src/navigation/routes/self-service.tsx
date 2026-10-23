/**
 * Self-service pages (legacy Application_controller.js:181-275,
 * navigation/menu_spec.js:344-386). Owned by the "self-service" area.
 *
 *   /profile        profile of the logged-in identity: IPA users are sent
 *                   to their user page, AD users get their ID override in
 *                   the Default Trust View (the AD self-service menu),
 *                   hosts and services their own entry
 *
 * The self-service variants of the pages that admins and self-service users
 * share live behind the core routes and switch by menu profile
 * (components/SelfService/withSelfServiceVariant):
 *   /active-users             users search without admin actions
 *   /active-users/:uid/**     own user (editable as the ACIs allow, change
 *                             password, add OTP token, ...) or another user
 *                             (read-only), read-only memberships
 *   OTP token adder           type and description only, owner = self
 * The vault pages of the self-service menu belong to the vaults area.
 */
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
