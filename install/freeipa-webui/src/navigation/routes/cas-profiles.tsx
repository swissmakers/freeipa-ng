/**
 * Certificate profiles and certificate authorities (legacy plugins/certprofile.js, plugins/ca.js).
 *
 * Owned by the "cas-profiles" area; see doc/designs/ng/02-registries.md.
 */
import React from "react";
import type { AreaRouteModule } from "../types";
import { lazyPage } from "./routeUtils";

const CertificateProfiles = lazyPage(
  () => import("src/pages/CertificateProfiles/CertificateProfiles")
);
const CertificateProfileTabs = lazyPage(
  () => import("src/pages/CertificateProfiles/CertificateProfileTabs")
);
const CertificateAuthorities = lazyPage(
  () => import("src/pages/CertificateAuthorities/CertificateAuthorities")
);
const CertificateAuthorityTabs = lazyPage(
  () => import("src/pages/CertificateAuthorities/CertificateAuthorityTabs")
);

const routes: AreaRouteModule = {
  area: "cas-profiles",
  routes: [
    {
      path: "certificate-profiles",
      feature: "ca",
      children: [
        { path: "", element: <CertificateProfiles /> },
        {
          path: ":cn",
          children: [
            {
              path: "",
              element: <CertificateProfileTabs section="settings" />,
            },
            {
              path: "configuration",
              element: <CertificateProfileTabs section="configuration" />,
            },
          ],
        },
      ],
    },
    {
      path: "certificate-authorities",
      feature: "ca",
      children: [
        { path: "", element: <CertificateAuthorities /> },
        {
          path: ":cn",
          children: [
            {
              path: "",
              element: <CertificateAuthorityTabs section="settings" />,
            },
            {
              path: "certificate",
              element: <CertificateAuthorityTabs section="certificate" />,
            },
          ],
        },
      ],
    },
  ],
};

export default routes;
