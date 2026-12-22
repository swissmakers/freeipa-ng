import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, screen } from "@testing-library/react";
import {
  matchRoutes,
  MemoryRouter,
  RouteObject,
  useLocation,
  useRoutes,
} from "react-router";
import { Provider } from "react-redux";
import { render } from "@testing-library/react";
import { buildMenu, findMenuChain, flattenLinks } from "./menu/menuRegistry";
import { ADMIN_MENU } from "./menu/menuSpec";
import { buildAppRoutes, landingPathOf } from "./AppRoutes";
import { AREA_ROUTE_MODULES } from "./routes";
import {
  AppRoute,
  AREAS,
  AreaRouteModule,
  FeatureFlags,
  MenuNode,
} from "./types";
import { isPlaceholderRoute, placeholderRoute } from "./routes/routeUtils";
import {
  getBreadCrumbByPath,
  getGroupByPath,
  getTitleByPath,
} from "./NavRoutes";
import {
  adminMetadata,
  adUserMetadata,
  renderWithProviders,
  selfServiceMetadata,
} from "src/test/render";
import { i18n } from "src/i18n";
import { setupStore } from "src/store/store";
import { setKerberosAutoLoginDisabled } from "src/services/session/login";

const ALL_FEATURES: FeatureFlags = {
  dns: true,
  ca: true,
  kra: true,
  trust: true,
};
const NO_FEATURES: FeatureFlags = {
  dns: false,
  ca: false,
  kra: false,
  trust: false,
};

afterEach(() => cleanup());

const ids = (nodes: MenuNode[]) => flattenLinks(nodes).map((n) => n.id);

/** Every entry of the legacy admin menu (menu_spec.js) in the new UI. */
const LEGACY_ADMIN_ENTRIES = [
  // Identity
  "active-users",
  "stage-users",
  "preserved-users",
  "hosts",
  "services",
  "user-groups",
  "host-groups",
  "netgroups",
  "id-views",
  "user-group-rules",
  "host-group-rules",
  "subordinate-ids",
  "subordinate-id-statistics",
  "system-accounts",
  // Policy
  "hbac-rules",
  "hbac-services",
  "hbac-service-groups",
  "hbac-test",
  "sudo-rules",
  "sudo-commands",
  "sudo-command-groups",
  "selinux-user-maps",
  "password-policies",
  "kerberos-ticket-policy",
  "passkey-configuration",
  // Authentication
  "certificates",
  "certificate-profiles",
  "ca-acls",
  "certificate-authorities",
  "otp-tokens",
  "radius-servers",
  "identity-provider-references",
  "cert-id-mapping-rules",
  "cert-id-mapping-global-config",
  "cert-id-mapping-match",
  // Network services
  "automount-locations",
  "dns-zones",
  "dns-forward-zones",
  "dns-servers",
  "dns-global-config",
  "vaults",
  "user-vaults",
  "service-vaults",
  "shared-vaults",
  "vault-config",
  // IPA server
  "roles",
  "privileges",
  "permissions",
  "selfservice-permissions",
  "delegations",
  "id-ranges",
  "realm-domains",
  "trusts",
  "trusts-config",
  "topology-suffixes",
  "servers",
  "server-roles",
  "domain-level",
  "locations",
  "topology-graph",
  "api-browser",
  "configuration",
];

describe("menu registry", () => {
  it("pre-declares every legacy admin menu entry", () => {
    expect(ids(buildMenu("admin", ALL_FEATURES)).sort()).toEqual(
      [...LEGACY_ADMIN_ENTRIES].sort()
    );
  });

  it("has unique ids and paths and translated labels", () => {
    const all: MenuNode[] = [];
    const walk = (nodes: MenuNode[]) =>
      nodes.forEach((n) => {
        all.push(n);
        if (n.children) walk(n.children);
      });
    walk(ADMIN_MENU);
    expect(new Set(all.map((n) => n.id)).size).toBe(all.length);
    const paths = all.filter((n) => n.path).map((n) => n.path);
    expect(new Set(paths).size).toBe(paths.length);
    for (const node of all) {
      expect(i18n.translate("nav", node.labelKey)).not.toBe(node.labelKey);
    }
  });

  it("hides DNS, certificates, vaults and trusts when disabled (legacy remove_menu_item)", () => {
    const links = ids(buildMenu("admin", NO_FEATURES));
    for (const id of [
      "dns-zones",
      "certificates",
      "ca-acls",
      "vaults",
      "trusts",
    ]) {
      expect(links).not.toContain(id);
    }
    expect(links).toContain("hosts");
  });

  it("has the legacy self-service and AD self-service menus", () => {
    expect(ids(buildMenu("self-service", ALL_FEATURES))).toEqual([
      "profile",
      "otp-tokens",
      "vaults",
      "user-vaults",
      "service-vaults",
      "shared-vaults",
    ]);
    expect(ids(buildMenu("self-service", NO_FEATURES))).toEqual([
      "profile",
      "otp-tokens",
    ]);
    expect(ids(buildMenu("ad-self-service", ALL_FEATURES))).toEqual([
      "profile",
    ]);
  });

  it("adds area contributions", () => {
    const menu = buildMenu("admin", ALL_FEATURES, [
      {
        parentId: "topology",
        after: "servers",
        node: { id: "x-new", labelKey: "items.servers", path: "x-new" },
      },
    ]);
    const chain = findMenuChain(menu, "x-new").map((n) => n.id);
    expect(chain).toEqual(["ipa-server", "topology", "x-new"]);
  });

  it("computes groups, breadcrumbs and titles by path", () => {
    expect(getGroupByPath("active-users")).toEqual([
      "identity",
      "users",
      "active-users",
    ]);
    expect(getBreadCrumbByPath("active-users")).toEqual([
      { name: "Users", url: "" },
      { name: "Active users", url: "active-users" },
    ]);
    expect(getBreadCrumbByPath("hosts")).toEqual([
      { name: "Hosts", url: "hosts" },
    ]);
    expect(getTitleByPath("certificates")).toBe(
      "Identity Management - Certificates"
    );
    expect(getTitleByPath("unknown")).toBe("Identity Management");
  });
});

const routesFor = (
  profile: "admin" | "self-service" | "ad-self-service",
  features = ALL_FEATURES,
  loggedIn = true
) => {
  const metadata =
    profile === "admin"
      ? adminMetadata()
      : profile === "self-service"
        ? selfServiceMetadata()
        : adUserMetadata();
  return buildAppRoutes({
    loggedIn,
    profile,
    features,
    identity: metadata.identity,
  });
};

const matches = (routes: RouteObject[], path: string) => {
  const found = matchRoutes(routes, path);
  const last = found?.[found.length - 1];
  return last && last.route.path !== "*" ? last : undefined;
};

describe("route registry", () => {
  it("registers one module per area", () => {
    expect(AREA_ROUTE_MODULES.map((m) => m.area).sort()).toEqual(
      [...AREAS].sort()
    );
  });

  it("has a route for every admin menu entry", () => {
    const routes = routesFor("admin");
    for (const path of flattenLinks(buildMenu("admin", ALL_FEATURES)).map(
      (n) => n.path
    )) {
      expect(matches(routes, `/${path}`), path).toBeDefined();
    }
  });

  it("has a route for every self-service menu entry", () => {
    for (const profile of ["self-service", "ad-self-service"] as const) {
      const routes = routesFor(profile);
      for (const node of flattenLinks(buildMenu(profile, ALL_FEATURES))) {
        expect(
          matches(routes, `/${node.path}`),
          `${profile} ${node.path}`
        ).toBeDefined();
      }
    }
  });

  it("guards admin routes in the self-service profiles", () => {
    const routes = routesFor("self-service");
    expect(matches(routes, "/hosts")).toBeUndefined();
    expect(matches(routes, "/configuration")).toBeUndefined();
    expect(matches(routes, "/active-users/jdoe")).toBeDefined();
    expect(matches(routes, "/otp-tokens")).toBeDefined();
    expect(matches(routes, "/profile")).toBeDefined();
    const ad = routesFor("ad-self-service");
    expect(matches(ad, "/active-users")).toBeUndefined();
    expect(matches(ad, "/profile")).toBeDefined();
  });

  it("gates feature routes (DNS sub-pages included)", () => {
    const routes = routesFor("admin", NO_FEATURES);
    for (const path of [
      "/dns-zones",
      "/dns-forward-zones",
      "/dns-servers",
      "/dns-global-config",
      "/certificates",
      "/vaults",
      "/trusts",
    ]) {
      expect(matches(routes, path), path).toBeUndefined();
    }
  });

  it("only exposes login pages when logged out", () => {
    const routes = routesFor("admin", ALL_FEATURES, false);
    expect(matches(routes, "/login")).toBeDefined();
    expect(matches(routes, "/reset-password")).toBeDefined();
    expect(matches(routes, "/reset-password/jdoe")).toBeDefined();
    expect(matches(routes, "/sync-otp")).toBeDefined();
    expect(matches(routes, "/hosts")).toBeUndefined();
  });

  it("lands admins on active users and self-service users on their profile", () => {
    expect(landingPathOf("admin", adminMetadata().identity)).toBe(
      "/active-users"
    );
    expect(landingPathOf("self-service", selfServiceMetadata().identity)).toBe(
      "/active-users/jdoe"
    );
    expect(landingPathOf("ad-self-service", adUserMetadata().identity)).toBe(
      "/profile"
    );
  });

  it("does not declare the same top-level path twice", () => {
    const paths = AREA_ROUTE_MODULES.flatMap((m: AreaRouteModule) =>
      [
        ...(m.routes ?? []),
        ...(m.anonymousRoutes ?? []),
        ...(m.publicRoutes ?? []),
      ].map((r) => r.path)
    );
    expect(new Set(paths).size).toBe(paths.length);
  });
});

const TestRoutes = ({ routes }: { routes: RouteObject[] }) => (
  <React.Suspense fallback={<div>loading</div>}>
    {useRoutes(routes)}
  </React.Suspense>
);

/** All routes of a module tree, depth first. */
const allRoutes = (routes: AppRoute[]): AppRoute[] =>
  routes.flatMap((route) => [route, ...allRoutes(route.children ?? [])]);

describe("placeholder pages", () => {
  it("leaves no page of the legacy menus on a placeholder", () => {
    const placeholders = AREA_ROUTE_MODULES.flatMap((m) =>
      allRoutes([
        ...(m.routes ?? []),
        ...(m.anonymousRoutes ?? []),
        ...(m.publicRoutes ?? []),
      ])
        .filter(isPlaceholderRoute)
        .map((route) => `${m.area}: ${route.path}`)
    );
    expect(placeholders).toEqual([]);
    expect(
      isPlaceholderRoute(
        placeholderRoute("certificates", "certificates", { feature: "ca" })
      )
    ).toBe(true);
  });

  it(
    "renders the placeholder of a pre-declared page",
    { timeout: 20000 },
    async () => {
      const metadata = adminMetadata();
      // every page is implemented now: declare one as in an area module
      const routes = buildAppRoutes({
        loggedIn: true,
        profile: "admin",
        features: ALL_FEATURES,
        identity: metadata.identity,
        modules: [
          {
            area: "certificates",
            routes: [
              placeholderRoute("certificates", "certificates", {
                feature: "ca",
              }),
            ],
          },
        ],
      }).flatMap((r) => r.children ?? []);
      renderWithProviders(<TestRoutes routes={routes} />, {
        route: "/certificates",
        metadata,
      });
      expect(
        await screen.findByText("This page is unavailable.", undefined, {
          timeout: 15000,
        })
      ).toBeInTheDocument();
      expect(
        screen.getByRole("heading", { level: 1, name: "Certificates" })
      ).toBeInTheDocument();
      expect(screen.queryByRole("link", { name: /classic/i })).toBeNull();
    }
  );
});

/** Shows where the router is and the router state. */
const LocationProbe = () => {
  const location = useLocation();
  return (
    <div data-testid="location">
      {location.pathname + " " + JSON.stringify(location.state ?? null)}
    </div>
  );
};

const PROBE_MODULE: AreaRouteModule = {
  area: "login-pages",
  routes: [
    { path: "hosts", element: <LocationProbe /> },
    { path: "active-users", element: <LocationProbe /> },
  ],
  anonymousRoutes: [{ path: "login", element: <LocationProbe /> }],
};

const renderRoutes = (
  loggedIn: boolean,
  entry: string | { pathname: string; state?: unknown }
) => {
  const metadata = adminMetadata();
  const routes = buildAppRoutes({
    loggedIn,
    profile: "admin",
    features: ALL_FEATURES,
    identity: metadata.identity,
    modules: [PROBE_MODULE],
  }).flatMap((r) => (r.path === "/" ? (r.children ?? []) : [r]));
  render(
    <Provider store={setupStore()}>
      <MemoryRouter initialEntries={[entry]}>
        <TestRoutes routes={routes} />
      </MemoryRouter>
    </Provider>
  );
  return screen.getByTestId("location").textContent;
};

describe("login redirects", () => {
  afterEach(() => setKerberosAutoLoginDisabled(false));

  it("keeps the requested page when it leads to the login page", () => {
    expect(renderRoutes(false, "/hosts?x=1")).toBe(
      '/login {"from":"/hosts?x=1"}'
    );
  });

  it("keeps the selected settings section through login", () => {
    expect(renderRoutes(false, "/active-users/admin#account-settings")).toBe(
      '/login {"from":"/active-users/admin#account-settings"}'
    );
  });

  it("does not keep the page after an explicit logout", () => {
    setKerberosAutoLoginDisabled(true);
    expect(renderRoutes(false, "/hosts")).toBe("/login null");
  });

  it("returns to the requested page after the login", () => {
    expect(
      renderRoutes(true, { pathname: "/login", state: { from: "/hosts" } })
    ).toBe("/hosts null");
  });

  it("never leaves the application for a foreign `from`", () => {
    // "//evil.example" would be a protocol-relative URL: the landing page
    expect(
      renderRoutes(true, {
        pathname: "/login",
        state: { from: "//evil.example/hosts" },
      })
    ).toBe("/active-users null");
  });
});
