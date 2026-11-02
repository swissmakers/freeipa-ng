# freeipa-ng web UI foundation (read this first)

The UI uses shared infrastructure for sessions, API versions, pagination,
translations, self-service and theming. The guides below describe the current
component and routing conventions.

| Topic | Document |
|---|---|
| RPC layer: baseQuery, API version, session expiry, errors, truncation, tags, `rpc<Area>.ts` | [01-rpc-layer.md](01-rpc-layer.md) |
| Route and menu registries, placeholders, lazy loading, area file names | [02-registries.md](02-registries.md) |
| i18n: namespaces, `useTranslation`, catalogs in en/de/fr/it | [03-i18n.md](03-i18n.md) |
| Identity, admin vs. self-service, route guard, user menu | [04-self-service.md](04-self-service.md) |
| Tests: vitest helpers, per-area folders, Cypress + `ng-e2e.sh` | [05-testing.md](05-testing.md) |
| Dark mode, design tokens, branding, preferences | [06-theming-branding.md](06-theming-branding.md) |

## Feature areas and files

| Area id | Route module | i18n namespace | Unit tests | Cypress features |
|---|---|---|---|---|
| `certificates` | `src/navigation/routes/certificates.tsx` | `src/i18n/locales/*/certificates.json` | `src/test/areas/certificates/` | `cypress/e2e/certificates/` |
| `cas-profiles` | `routes/cas-profiles.tsx` | `cas-profiles.json` | `src/test/areas/cas-profiles/` | `cypress/e2e/cas_profiles/` |
| `caacl` | `routes/caacl.tsx` | `caacl.json` | `src/test/areas/caacl/` | `cypress/e2e/caacl/` |
| `vaults` | `routes/vaults.tsx` | `vaults.json` | `src/test/areas/vaults/` | `cypress/e2e/vaults/` |
| `topology-servers` | `routes/topology-servers.tsx` | `topology-servers.json` | `src/test/areas/topology-servers/` | `cypress/e2e/topology_servers/` |
| `topology-replication` | `routes/topology-replication.tsx` | `topology-replication.json` | `src/test/areas/topology-replication/` | `cypress/e2e/topology_replication/` |
| `hbactest` | `routes/hbactest.tsx` | `hbactest.json` | `src/test/areas/hbactest/` | `cypress/e2e/hbactest/` |
| `automount-selinux` | `routes/automount-selinux.tsx` | `automount-selinux.json` | `src/test/areas/automount-selinux/` | `cypress/e2e/automount_selinux/` |
| `idoverrides-radius-idranges` | `routes/idoverrides-radius-idranges.tsx` | `idoverrides-radius-idranges.json` | `src/test/areas/idoverrides-radius-idranges/` | `cypress/e2e/idoverrides_radius_idranges/` |
| `misc-config` | `routes/misc-config.tsx` | `misc-config.json` | `src/test/areas/misc-config/` | `cypress/e2e/misc_config/` |
| `api-browser` | `routes/api-browser.tsx` | `api-browser.json` | `src/test/areas/api-browser/` | `cypress/e2e/api_browser/` |
| `self-service` | `routes/self-service.tsx` | `self-service.json` | `src/test/areas/self-service/` | `cypress/e2e/self_service/` |
| `login-pages` | `routes/login-pages.tsx` | `login-pages.json` | `src/test/areas/login-pages/` | `cypress/e2e/login_pages/` |

Plus, per area, the new files it creates: `src/pages/<Entity>/...`,
`src/services/rpc<Area>.ts` (or `rpc<Entity>.ts`), `src/components/...` and
`src/utils/<entity>Utils.ts`.

Shared files that **no area edits** (send an interface request instead):
`src/navigation/routes/index.ts`, `src/navigation/menu/menuSpec.ts`,
`src/i18n/resources.ts`, `src/services/rpc.ts`, `src/services/ipaBaseQuery.ts`,
`src/store/store.ts`, `src/AppLayout.tsx`, the shared catalogs
`common.json`, `nav.json`, `app.json`.

## Checklist for a new page

1. Endpoints in `src/services/rpc<Area>.ts` with `api.injectEndpoints`, no
   `version` handling, tags from `ipaObjectTag()` ([01](01-rpc-layer.md)).
2. Page component under `src/pages/<Entity>/`, all strings via
   `useTranslation("<area>")` ([03](03-i18n.md)).
3. Replace the `placeholderRoute(...)` of the page in your route module by
   `lazyPage` routes ([02](02-registries.md)); keep `pathname` passed to
   `PageLayout`/`useUpdateRoute` equal to the menu path.
4. Unit tests with `mockIpaServer` + `renderWithProviders`; update the
   area smoke test (`implemented: [...]`) ([05](05-testing.md)).
5. Cypress feature + step file under `cypress/e2e/<area_dir>/`, run with
   `developer/ng-e2e.sh cypress/e2e/<area_dir>` ([05](05-testing.md)).
6. `npx tsc -b`, `npx eslint <files>`, `npx vitest run <tests>`,
   `npx prettier --check <files>`.
