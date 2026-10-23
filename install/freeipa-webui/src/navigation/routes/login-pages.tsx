/**
 * Pages outside the application layout (legacy widgets/LoginScreen.js,
 * SyncOTPScreen.js, MigrateScreen.js, install/html/ssbrowser.html).
 *
 * Owned by the "login-pages" area; see doc/designs/ng/02-registries.md.
 *   /login                   password (+OTP), Kerberos and certificate login
 *   /reset-password[/:uid]   change an (expired) password, optionally log in
 *   /sync-otp                resynchronize an OTP token
 *   /migration               password migration of `ipa migrate-ds` users
 *   /browser-config          browser Kerberos setup
 *   /unauthorized            "Unable to verify your Kerberos credentials"
 *                            (install/html/unauthorized.html); Apache's
 *                            ErrorDocument 401 is the static shim
 *                            public/unauthorized.html, which forwards here
 */
import React from "react";
import type { AreaRouteModule } from "../types";
import { lazyPage } from "./routeUtils";

// Pages (lazy)
const LoginMainPage = lazyPage(() => import("src/pages/Login/LoginMainPage"));
const ResetPasswordPage = lazyPage(
  () => import("src/pages/Login/ResetPasswordPage")
);
const SyncOtpPage = lazyPage(() => import("src/pages/Login/SyncOtpPage"));
const MigrationPage = lazyPage(() => import("src/pages/Login/MigrationPage"));
const SetupBrowserConfig = lazyPage(
  () => import("src/pages/SetupBrowserConfig")
);
const UnauthorizedPage = lazyPage(
  () => import("src/pages/Login/UnauthorizedPage")
);

const routes: AreaRouteModule = {
  area: "login-pages",
  // Only while logged out
  anonymousRoutes: [
    { path: "login", element: <LoginMainPage /> },
    {
      path: "reset-password",
      children: [
        { path: "", element: <ResetPasswordPage /> },
        { path: ":uid", element: <ResetPasswordPage /> },
      ],
    },
  ],
  // Always available, logged in or not
  publicRoutes: [
    { path: "browser-config", element: <SetupBrowserConfig /> },
    { path: "sync-otp", element: <SyncOtpPage /> },
    { path: "migration", element: <MigrationPage /> },
    { path: "unauthorized", element: <UnauthorizedPage /> },
  ],
};

export default routes;
