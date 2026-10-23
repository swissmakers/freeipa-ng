/**
 * Helpers for the area route modules (src/navigation/routes/<area>.tsx).
 */
import React from "react";
import { Navigate, RouteObject } from "react-router";
import type { UiProfile } from "src/utils/identityUtils";
import type { KeyOf } from "src/i18n";
import type { AppRoute, AreaId, FeatureFlags } from "../types";

const PlaceholderPage = React.lazy(
  () => import("src/pages/Placeholder/PlaceholderPage")
);

/**
 * Lazily loaded page component (one chunk per page). Use it for every page
 * a route renders:
 *   const Vaults = lazyPage(() => import("src/pages/Vaults/Vaults"));
 */
/** @public */
export const lazyPage = React.lazy;

/**
 * Lazily loaded named export: lazyNamed(() => import("x"), "Foo").
 * @public
 */
export const lazyNamed = <
  M extends Record<string, unknown>,
  K extends keyof M & string,
>(
  loader: () => Promise<M>,
  name: K
) =>
  React.lazy(async () => ({
    default: (await loader())[name] as React.ComponentType<unknown>,
  }));

/**
 * Route of a page that is not implemented yet: renders the placeholder
 * with the menu label `nav:items.<menuId>`.
 */
export const placeholderRoute = (
  path: string,
  area: AreaId,
  options: {
    menuId?: string;
    legacyHash?: string;
    profiles?: UiProfile[];
    feature?: AppRoute["feature"];
  } = {}
): AppRoute => ({
  path,
  profiles: options.profiles,
  feature: options.feature,
  children: [
    {
      path: "",
      element: (
        <PlaceholderPage
          pathname={path}
          titleKey={`items.${options.menuId ?? path}` as KeyOf<"nav">}
          area={area}
          legacyHash={options.legacyHash}
        />
      ),
    },
    // keep deep links (bookmarks of future detail pages) on the placeholder
    { path: "*", element: <Navigate to={`/${path}`} replace /> },
  ],
});

/**
 * Whether a route is a placeholder (`placeholderRoute`) rather than a real
 * page. The navigation tests use it to check that no menu entry is left on
 * a placeholder.
 * @public
 */
export const isPlaceholderRoute = (route: AppRoute): boolean =>
  (route.children ?? []).some(
    (child) =>
      React.isValidElement(child.element) &&
      child.element.type === PlaceholderPage
  );

export interface RouteContext {
  profile: UiProfile;
  features: FeatureFlags;
}

/**
 * Filter by profile/feature and convert to react-router route objects.
 * `profiles` of a route applies to its children unless they override it.
 */
export const toRouteObjects = (
  routes: AppRoute[],
  ctx: RouteContext,
  inheritedProfiles: UiProfile[]
): RouteObject[] =>
  routes
    .filter((route) => !route.feature || ctx.features[route.feature])
    .filter((route) =>
      (route.profiles ?? inheritedProfiles).includes(ctx.profile)
    )
    .map((route) => {
      const profiles = route.profiles ?? inheritedProfiles;
      if (route.index) {
        return { index: true, element: route.element } as RouteObject;
      }
      return {
        path: route.path,
        element: route.element,
        children: route.children
          ? toRouteObjects(route.children, ctx, profiles)
          : undefined,
      } as RouteObject;
    });
