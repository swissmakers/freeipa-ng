/**
 * Shared smoke test of an area route module (used by
 * src/test/areas/<area>/<area>.routes.test.tsx). It checks that
 *  - every menu entry the area owns (menuSpec `area`) has a route,
 *  - placeholder routes render the placeholder page.
 * When an area replaces a placeholder by a real page, list the path in
 * `implemented` (it is then only checked for existence) and add real page
 * tests next to it.
 */
import React from "react";
import { describe, expect, it } from "vitest";
import { cleanup, screen } from "@testing-library/react";
import { matchRoutes, RouteObject, useRoutes } from "react-router";
import {
  ADMIN_MENU,
  SELF_SERVICE_MENU,
  AD_SELF_SERVICE_MENU,
} from "src/navigation/menu/menuSpec";
import { flattenLinks } from "src/navigation/menu/menuRegistry";
import { AREA_ROUTE_MODULES } from "src/navigation/routes";
import { toRouteObjects } from "src/navigation/routes/routeUtils";
import type { AreaId, FeatureFlags } from "src/navigation/types";
import type { UiProfile } from "src/utils/identityUtils";
import { adminMetadata, renderWithProviders } from "./render";

const ALL_FEATURES: FeatureFlags = {
  dns: true,
  ca: true,
  kra: true,
  trust: true,
};

const routesOf = (area: AreaId, profile: UiProfile): RouteObject[] => {
  const module = AREA_ROUTE_MODULES.find((m) => m.area === area);
  if (!module) throw new Error(`area ${area} is not registered`);
  return toRouteObjects(
    module.routes ?? [],
    { profile, features: ALL_FEATURES },
    module.defaultProfiles ?? ["admin"]
  );
};

const ownedMenuPaths = (area: AreaId) =>
  Array.from(
    new Set(
      [...ADMIN_MENU, ...SELF_SERVICE_MENU, ...AD_SELF_SERVICE_MENU]
        .flatMap((n) => flattenLinks([n]))
        .filter((n) => n.area === area)
        .map((n) => n.path as string)
    )
  );

const Routes = ({ routes }: { routes: RouteObject[] }) => (
  <React.Suspense fallback={<div>loading</div>}>
    {useRoutes(routes)}
  </React.Suspense>
);

export const describeAreaRoutes = (
  area: AreaId,
  options: { implemented?: string[]; profile?: UiProfile } = {}
) => {
  const profile = options.profile ?? "admin";
  const implemented = new Set(options.implemented ?? []);

  describe(`${area} routes`, () => {
    const routes = routesOf(area, profile);

    it("has a route for every menu entry it owns", () => {
      for (const path of ownedMenuPaths(area)) {
        const found = matchRoutes(routes, `/${path}`);
        expect(found, path).not.toBeNull();
      }
    });

    for (const path of ownedMenuPaths(area).filter(
      (p) => !implemented.has(p)
    )) {
      it(`renders the placeholder for /${path}`, async () => {
        renderWithProviders(<Routes routes={routes} />, {
          route: `/${path}`,
          metadata: adminMetadata(),
        });
        // lazy chunks: allow time for the dynamic import under load
        expect(
          await screen.findByText(
            "This page is not available in the modern web UI yet.",
            undefined,
            { timeout: 15000 }
          )
        ).toBeInTheDocument();
        cleanup();
      }, 20000);
    }
  });
};
