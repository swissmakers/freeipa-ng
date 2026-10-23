# Route and menu registries

## Route registry

`src/navigation/AppRoutes.tsx` builds the route tree from the explicit list
of **area route modules** in `src/navigation/routes/index.ts`. Every area
(`src/navigation/types.ts` → `AREAS`) has exactly one module, already
registered with placeholder routes for all of its legacy pages:

```
src/navigation/routes/
  core.tsx                          pages that were complete before (users, hosts, ...)
  certificates.tsx                  cas-profiles.tsx      caacl.tsx
  vaults.tsx                        topology-servers.tsx  topology-replication.tsx
  hbactest.tsx                      automount-selinux.tsx idoverrides-radius-idranges.tsx
  misc-config.tsx                   api-browser.tsx       self-service.tsx
  login-pages.tsx
  index.ts                          the list (do not edit)
  routeUtils.tsx                    lazyPage, lazyNamed, placeholderRoute
```

A module exports an `AreaRouteModule` (see `types.ts`):

```tsx
import React from "react";
import type { AreaRouteModule } from "../types";
import { lazyPage, placeholderRoute } from "./routeUtils";

// one chunk per page
const Vaults = lazyPage(() => import("src/pages/Vaults/Vaults"));
const VaultsTabs = lazyPage(() => import("src/pages/Vaults/VaultsTabs"));

const routes: AreaRouteModule = {
  area: "vaults",
  defaultProfiles: ["admin", "self-service"],   // who may use these routes
  routes: [
    {
      path: "vaults",
      feature: "kra",                              // hidden without KRA
      children: [
        { path: "", element: <Vaults /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <VaultsTabs section="settings" /> },
            { path: "member_user", element: <VaultsTabs section="member_user" /> },
          ],
        },
      ],
    },
    // not implemented yet:
    placeholderRoute("vault-config", "vaults", {
      feature: "kra",
      legacyHash: "#/e/vaultconfig/details",
    }),
  ],
};

export default routes;
```

- `routes` are rendered inside the application layout (masthead, menu,
  Suspense for the lazy chunks). `anonymousRoutes` exist only while logged
  out, `publicRoutes` always (login-pages area).
- `profiles` on a route (inherited by its children) or `defaultProfiles` on
  the module restrict a route to menu profiles (`admin`, `self-service`,
  `ad-self-service`); default `["admin"]`. A route not allowed for the
  current profile does not exist: self-service users land on their profile
  page, admins see "404".
- `feature: "dns" | "ca" | "kra" | "trust"` removes a route when the server
  feature is disabled (same flags hide the menu entries).
- Keep the **top-level path equal to the menu path** (`vaults`), and pass the
  same string as `pathname` to `PageLayout` / `useUpdateRoute`: that is how
  the menu highlights the entry, builds the breadcrumb and the browser title.
- Paths are kebab-case; detail routes use the primary key name (`:cn`,
  `:uid`, `:serial`), membership tabs use the IPA attribute name
  (`member_user`, `memberof_group`) as in `core.tsx`.
- Top-level paths must be unique across all modules (unit test
  `src/navigation/navigation.test.tsx` checks it).
- `placeholderRoute(path, area, { legacyHash })` renders
  `src/pages/Placeholder/PlaceholderPage.tsx` ("not available yet" plus a
  link to the classic UI) and keeps deep links under the path on it.

## Menu registry

`src/navigation/menu/menuSpec.ts` declares the menu of each profile with
**all entries of the legacy menu** (`install/ui/src/freeipa/navigation/
menu_spec.js`), each tagged with the owning `area`. The foundation owns it;
page agents do not edit it.

| Section | Entries (menu id = path) |
|---|---|
| Identity | users: `active-users`, `stage-users`, `preserved-users`; `hosts`; `services`; groups: `user-groups`, `host-groups`, `netgroups`; `id-views`; automember: `user-group-rules`, `host-group-rules`; subordinate IDs: `subordinate-ids`, `subordinate-id-statistics`; `system-accounts` |
| Policy | hbac: `hbac-rules`, `hbac-services`, `hbac-service-groups`, `hbac-test`; sudo: `sudo-rules`, `sudo-commands`, `sudo-command-groups`; `selinux-user-maps`; `password-policies`; `kerberos-ticket-policy`; `passkey-configuration` |
| Authentication | certificates (CA): `certificates`, `certificate-profiles`, `ca-acls`, `certificate-authorities`; `otp-tokens`; `radius-servers`; `identity-provider-references`; certificate mapping: `cert-id-mapping-rules`, `cert-id-mapping-global-config`, `cert-id-mapping-match` |
| Network services | `automount-locations`; DNS (dns): `dns-zones`, `dns-forward-zones`, `dns-servers`, `dns-global-config`; vaults (kra): `vaults`, `user-vaults`, `service-vaults`, `shared-vaults`, `vault-config` |
| IPA Server | rbac: `roles`, `privileges`, `permissions`, `selfservice-permissions`, `delegations`; `id-ranges`; `realm-domains`; trusts (trust): `trusts`, `trusts-config`; topology: `topology-suffixes`, `servers`, `server-roles`, `domain-level`, `locations`, `topology-graph`; `api-browser`; `configuration` |
| self-service menu | `active-users` (label "Users"), `otp-tokens`, vaults group |
| AD self-service menu | `profile` |

Labels are `nav:items.<id>` / `nav:sections.<id>` (translated in `nav.json`).
`data-cy` of the menu: `nav-<group id>` and `nav-link-<id>`.

If an area really needs an additional entry (for example a new page that
has no legacy counterpart), add it from its route module instead of editing
the spec:

```ts
menu: [
  {
    parentId: "topology",            // group id, omit for top level
    after: "servers",                // optional position
    profiles: ["admin"],
    node: { id: "replication-agreements", labelKey: "items.servers", path: "replication-agreements" },
  },
],
```

`labelKey` is either a key of the shared `nav` namespace or a qualified key
of the area's own namespace (`"topology-servers:menu.replicationAgreements"`).
