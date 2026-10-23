/**
 * Unit tests of the "idoverrides-radius-idranges" area live in this folder.
 * Route smoke test plus the detail routes of the area.
 */
import { describe, expect, it } from "vitest";
import { matchRoutes } from "react-router";
import { describeAreaRoutes } from "src/test/areaRoutes";
import { AREA_ROUTE_MODULES } from "src/navigation/routes";
import { toRouteObjects } from "src/navigation/routes/routeUtils";

describeAreaRoutes("idoverrides-radius-idranges", {
  implemented: ["id-views", "radius-servers", "id-ranges"],
});

const routesOf = (area: string) => {
  const module = AREA_ROUTE_MODULES.find((m) => m.area === area);
  if (!module) throw new Error(area);
  return toRouteObjects(
    module.routes ?? [],
    {
      profile: "admin",
      features: { dns: true, ca: true, kra: true, trust: true },
    },
    module.defaultProfiles ?? ["admin"]
  );
};

describe("idoverrides-radius-idranges detail routes", () => {
  const routes = routesOf("idoverrides-radius-idranges");

  it.each([
    "/id-views/view1/override-users",
    "/id-views/view1/override-users/jdoe",
    "/id-views/Default%20Trust%20View/override-users/aduser%40ad.test",
    "/id-views/view1/override-groups",
    "/id-views/view1/override-groups/admins",
    "/radius-servers/radius1",
    "/id-ranges/IPA.TEST_id_range",
  ])("routes %s", (path) => {
    const found = matchRoutes(routes, path);
    expect(found).not.toBeNull();
    // a leaf route with a page, not only the parent
    expect(found?.[found.length - 1].route.element).toBeTruthy();
  });

  it("passes the anchor of an override as route parameter", () => {
    const found = matchRoutes(routes, "/id-views/view1/override-groups/admins");
    expect(found?.[found.length - 1].params).toEqual(
      expect.objectContaining({ cn: "view1", anchor: "admins" })
    );
  });

  it("has the user group tab for ID override members (core routes)", () => {
    const found = matchRoutes(
      routesOf("core"),
      "/user-groups/g1/member_idoverrideuser"
    );
    expect(found).not.toBeNull();
  });
});
