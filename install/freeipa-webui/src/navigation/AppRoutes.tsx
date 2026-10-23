import * as React from "react";
// React router
import { Navigate, RouteObject, useRoutes } from "react-router";
import { NotFound } from "src/components/errors/PageErrors";
// Redux
import { useAppSelector } from "src/store/hooks";
// Layout
import { AppLayout } from "src/AppLayout";
// Registries
import { AREA_ROUTE_MODULES } from "./routes";
import { RouteContext, toRouteObjects } from "./routes/routeUtils";
import { ALL_PROFILES, AreaRouteModule } from "./types";
import { useConfigurationSettings } from "src/utils/configurationSettings";
import {
  LoggedInIdentity,
  profilePathOf,
  UiProfile,
} from "src/utils/identityUtils";

/** Landing page of a profile ("/" and unknown routes of self-service). */
export const landingPathOf = (
  profile: UiProfile,
  identity: LoggedInIdentity | null
) => (profile === "admin" ? "/active-users" : profilePathOf(identity));

interface BuildRoutesOptions {
  loggedIn: boolean;
  profile: UiProfile;
  features: RouteContext["features"];
  identity: LoggedInIdentity | null;
  modules?: AreaRouteModule[];
}

/**
 * Route tree of the application, assembled from all area route modules
 * (src/navigation/routes/index.ts) and filtered by the menu profile and the
 * server features. Routes a profile may not use do not exist for it: their
 * URLs fall through to the landing page (self-service) or "not found".
 */
export const buildAppRoutes = ({
  loggedIn,
  profile,
  features,
  identity,
  modules = AREA_ROUTE_MODULES,
}: BuildRoutesOptions): RouteObject[] => {
  const ctx: RouteContext = { profile, features };
  const publicRoutes = modules.flatMap((m) =>
    toRouteObjects(m.publicRoutes ?? [], ctx, ALL_PROFILES)
  );

  if (!loggedIn) {
    const anonymousRoutes = modules.flatMap((m) =>
      toRouteObjects(m.anonymousRoutes ?? [], ctx, ALL_PROFILES)
    );
    return [
      ...anonymousRoutes,
      ...publicRoutes,
      { path: "*", element: <Navigate to="/login" replace /> },
    ];
  }

  const landing = landingPathOf(profile, identity);
  const layoutChildren = modules.flatMap((m) =>
    toRouteObjects(m.routes ?? [], ctx, m.defaultProfiles ?? ["admin"])
  );

  return [
    {
      path: "/",
      element: <AppLayout />,
      children: [
        ...layoutChildren,
        // Logged in: the login page leads to the landing page (directly, so
        // there is only one redirect after logging in)
        { path: "login", element: <Navigate to={landing} replace /> },
        { index: true, element: <Navigate to={landing} replace /> },
        {
          path: "*",
          element:
            profile === "admin" ? (
              <NotFound />
            ) : (
              <Navigate to={landing} replace />
            ),
        },
      ],
    },
    ...publicRoutes,
  ];
};

// Renders routes (React)
export const AppRoutes = (): React.ReactElement | null => {
  const loggedInUser = useAppSelector((state) => state.global.loggedInUser);
  const identity = useAppSelector((state) => state.global.identity);
  const { profile, features } = useConfigurationSettings();

  const routes = React.useMemo(
    () =>
      buildAppRoutes({
        loggedIn: loggedInUser !== "",
        profile,
        features,
        identity,
      }),
    [loggedInUser, profile, features, identity]
  );

  return useRoutes(routes);
};
