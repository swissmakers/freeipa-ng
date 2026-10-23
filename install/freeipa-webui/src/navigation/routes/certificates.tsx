/**
 * Certificates: search with all cert_find options, details (fields, chain,
 * PEM/DER download), revoke, remove hold, generic issue and request status
 * (legacy certificate.js:1597-1880).
 *
 * Owned by the "certificates" area; see doc/designs/ng/02-registries.md.
 * The routes only exist when the server has a CA (`ca_is_enabled`), like the
 * legacy entity's `enable_test` and menu removal.
 */
import React from "react";
import type { AreaRouteModule } from "../types";
import { lazyPage } from "./routeUtils";

const Certificates = lazyPage(
  () => import("src/pages/Certificates/Certificates")
);
const CertificateDetails = lazyPage(
  () => import("src/pages/Certificates/CertificateDetails")
);

const routes: AreaRouteModule = {
  area: "certificates",
  routes: [
    {
      path: "certificates",
      feature: "ca",
      children: [
        { path: "", element: <Certificates /> },
        { path: ":serial", element: <CertificateDetails /> },
      ],
    },
  ],
};

export default routes;
