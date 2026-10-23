/**
 * Pages of the "misc-config" area:
 *
 *   /realm-domains                          realm domains (legacy realmdomains.js)
 *   /passkey-configuration                  passkey configuration (passkeyconfig.js)
 *   /service-delegation-rules[/:cn]         service delegation rules (RBCD, new)
 *   /service-delegation-targets[/:cn]       service delegation targets (RBCD, new)
 *
 * The other misc-config items (user passkeys and fields, managed permission
 * attributes, DNS forward zone permissions, automember default group
 * removal, configuration fields) extend existing pages and need no route.
 * The service delegation pages have no legacy menu entry: they are added
 * to the Identity section after "Services".
 *
 * Owned by the "misc-config" area; see doc/designs/ng/02-registries.md.
 */
import React from "react";
import type { AreaRouteModule } from "../types";
import { lazyPage } from "./routeUtils";

const RealmDomains = lazyPage(
  () => import("src/pages/RealmDomains/RealmDomains")
);
const PasskeyConfig = lazyPage(
  () => import("src/pages/PasskeyConfig/PasskeyConfig")
);
const ServiceDelegationList = lazyPage(
  () => import("src/pages/ServiceDelegation/ServiceDelegationList")
);
const ServiceDelegationDetails = lazyPage(
  () => import("src/pages/ServiceDelegation/ServiceDelegationDetails")
);

const routes: AreaRouteModule = {
  area: "misc-config",
  routes: [
    {
      path: "realm-domains",
      children: [{ path: "", element: <RealmDomains /> }],
    },
    {
      path: "passkey-configuration",
      children: [{ path: "", element: <PasskeyConfig /> }],
    },
    {
      path: "service-delegation-rules",
      children: [
        { path: "", element: <ServiceDelegationList kind="rule" /> },
        { path: ":cn", element: <ServiceDelegationDetails kind="rule" /> },
      ],
    },
    {
      path: "service-delegation-targets",
      children: [
        { path: "", element: <ServiceDelegationList kind="target" /> },
        { path: ":cn", element: <ServiceDelegationDetails kind="target" /> },
      ],
    },
  ],
  menu: [
    {
      parentId: "identity",
      after: "services",
      node: {
        id: "service-delegation",
        labelKey: "misc-config:menu.serviceDelegation",
        area: "misc-config",
        children: [
          {
            id: "service-delegation-rules",
            labelKey: "misc-config:menu.serviceDelegationRules",
            path: "service-delegation-rules",
            area: "misc-config",
          },
          {
            id: "service-delegation-targets",
            labelKey: "misc-config:menu.serviceDelegationTargets",
            path: "service-delegation-targets",
            area: "misc-config",
          },
        ],
      },
    },
  ],
};

export default routes;
