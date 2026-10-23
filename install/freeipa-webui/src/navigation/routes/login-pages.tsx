/**
 * Pages outside the application layout: login, password reset, OTP sync, browser setup (legacy LoginScreen.js, SyncOTPScreen.js, ssbrowser.html, unauthorized.html, migration).
 *
 * Owned by the "login-pages" area. Replace the placeholder routes by the real
 * pages (lazyPage + nested routes) as they are implemented; see
 * doc/designs/ng/02-registries.md.
 */
import React from "react";
import type { AreaRouteModule } from "../types";

// Pages (lazy)
const LoginMainPage = React.lazy(() => import("src/pages/Login/LoginMainPage"));
const ResetPasswordPage = React.lazy(
  () => import("src/pages/Login/ResetPasswordPage")
);
const SyncOtpPage = React.lazy(() => import("src/pages/Login/SyncOtpPage"));
const SetupBrowserConfig = React.lazy(
  () => import("src/pages/SetupBrowserConfig")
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
  ],
};

export default routes;
