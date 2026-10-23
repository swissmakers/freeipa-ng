/**
 * Unit tests of the "certificates" area live in this folder.
 * Route smoke test plus the feature toggle: the certificate pages only exist
 * when the server has a CA (`ca_is_enabled`, legacy cert entity
 * `enable_test` / `remove_menu_item`).
 */
import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, screen } from "@testing-library/react";
import { matchRoutes, RouteObject, useRoutes } from "react-router";
import { describeAreaRoutes } from "src/test/areaRoutes";
import { AREA_ROUTE_MODULES } from "src/navigation/routes";
import { toRouteObjects } from "src/navigation/routes/routeUtils";
import { getNavigationRoutes } from "src/navigation/NavRoutes";
import type { FeatureFlags } from "src/navigation/types";
import type { UiProfile } from "src/utils/identityUtils";
import { adminMetadata, renderWithProviders } from "src/test/render";
import { findOutput, MockIpaServer, mockIpaServer } from "src/test/rpcMock";

describeAreaRoutes("certificates", { implemented: ["certificates"] });

const module = AREA_ROUTE_MODULES.find((m) => m.area === "certificates");

const routesFor = (profile: UiProfile, ca: boolean): RouteObject[] =>
  toRouteObjects(
    module?.routes ?? [],
    {
      profile,
      features: { dns: true, ca, kra: true, trust: true } as FeatureFlags,
    },
    module?.defaultProfiles ?? ["admin"]
  );

const Routes = ({ routes }: { routes: RouteObject[] }) => (
  <React.Suspense fallback={<div>loading</div>}>
    {useRoutes(routes)}
  </React.Suspense>
);

let server: MockIpaServer | undefined;
afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

describe("certificates routes", () => {
  it("has the search and details routes when the CA is enabled", () => {
    const routes = routesFor("admin", true);
    expect(matchRoutes(routes, "/certificates")).not.toBeNull();
    expect(matchRoutes(routes, "/certificates/12345")).not.toBeNull();
  });

  it("has no routes without CA and none for self-service users", () => {
    expect(matchRoutes(routesFor("admin", false), "/certificates")).toBeNull();
    expect(
      matchRoutes(routesFor("self-service", true), "/certificates")
    ).toBeNull();
  });

  it("hides the menu entry without CA", () => {
    const labels = (ca: boolean) =>
      JSON.stringify(
        getNavigationRoutes({
          profile: "admin",
          features: { dns: true, ca, kra: true, trust: true },
        })
      );
    expect(labels(true)).toContain('"certificates"');
    expect(labels(false)).not.toContain('"certificates"');
  });

  it("renders the lazily loaded search page", async () => {
    server = mockIpaServer({
      handlers: {
        cert_find: () => findOutput([]),
        ca_find: () => findOutput([{ cn: ["ipa"] }]),
      },
    });
    renderWithProviders(<Routes routes={routesFor("admin", true)} />, {
      route: "/certificates",
      metadata: adminMetadata(),
    });
    expect(
      await screen.findByText("No certificates found", undefined, {
        timeout: 15000,
      })
    ).toBeInTheDocument();
  }, 20000);
});
