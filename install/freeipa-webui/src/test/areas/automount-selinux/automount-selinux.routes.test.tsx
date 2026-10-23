/**
 * Unit tests of the "automount-selinux" area live in this folder.
 * Route smoke test: every page of the area is implemented; the nested
 * details routes resolve to their pages.
 */
import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, screen } from "@testing-library/react";
import { matchRoutes, RouteObject, useRoutes } from "react-router";
import { describeAreaRoutes } from "src/test/areaRoutes";
import { adminMetadata, renderWithProviders } from "src/test/render";
import { mockIpaServer, MockIpaServer } from "src/test/rpcMock";
import { toRouteObjects } from "src/navigation/routes/routeUtils";
import routeModule from "src/navigation/routes/automount-selinux";
import { automountHandlers, defaultAutomount } from "./fakeAutomount";

describeAreaRoutes("automount-selinux", {
  implemented: ["automount-locations", "selinux-user-maps"],
});

const routes: RouteObject[] = toRouteObjects(
  routeModule.routes ?? [],
  {
    profile: "admin",
    features: { dns: true, ca: true, kra: true, trust: true },
  },
  ["admin"]
);

const Routes = () => (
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

describe("automount-selinux nested routes", () => {
  it.each([
    "/automount-locations/default",
    "/automount-locations/default/settings",
    "/automount-locations/default/export",
    "/automount-locations/default/maps",
    "/automount-locations/default/maps/auto.master",
    "/automount-locations/default/maps/auto.master/settings",
    "/automount-locations/default/maps/auto.master/key",
    "/selinux-user-maps/map1",
  ])("resolves %s", (path) => {
    expect(matchRoutes(routes, path)).not.toBeNull();
  });

  it("is admin only", () => {
    const selfService = toRouteObjects(
      routeModule.routes ?? [],
      {
        profile: "self-service",
        features: { dns: true, ca: true, kra: true, trust: true },
      },
      routeModule.defaultProfiles ?? ["admin"]
    );
    expect(selfService).toEqual([]);
  });

  it("renders the lazy key details page", async () => {
    server = mockIpaServer({
      handlers: automountHandlers(defaultAutomount()),
    });
    renderWithProviders(<Routes />, {
      route:
        "/automount-locations/default/maps/auto.direct/key?key=%2Fshare&info=nfs%3A%2Fa",
      metadata: adminMetadata(),
    });
    expect(
      await screen.findByText("Automount key:", undefined, { timeout: 15000 })
    ).toBeInTheDocument();
    expect(await screen.findByDisplayValue("nfs:/a")).toBeInTheDocument();
  }, 20000);
});
