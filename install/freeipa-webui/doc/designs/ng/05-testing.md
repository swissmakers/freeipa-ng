# Tests

## Unit tests (vitest)

Run: `npx vitest run <files or folders>` (all: `npx vitest run`).

Put the tests of an area in `src/test/areas/<area>/` (or next to the
component, upstream style). Each area folder already has a route smoke test
(`<area>.routes.test.tsx`, helper `src/test/areaRoutes.tsx`): when a page
replaces its placeholder, add the path to `implemented` and write real page
tests.

Helpers:

- `src/test/rpcMock.ts` - `mockIpaServer({ handlers })` replaces `fetch`,
  answers JSON-RPC (including `batch`, `ping`) and the login endpoints and
  records every command (`server.callsOf("vault_find")[0].options`).
  `findOutput(entries, { truncated })`, `showOutput(entry)`,
  `rpcError(code, name, message)`; `setUnauthorized(true)` simulates an
  expired session. Always `server.restore()` in `afterEach`.
- `src/test/render.tsx` - `renderWithProviders(ui, { route, path, metadata })`
  renders with a fresh store (real RTK Query api), a MemoryRouter and the
  alert area. `adminMetadata()`, `selfServiceMetadata()`,
  `adUserMetadata()` give a logged-in identity.

```tsx
import { afterEach, describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { mockIpaServer, findOutput, MockIpaServer } from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import Vaults from "src/pages/Vaults/Vaults";

let server: MockIpaServer;
afterEach(() => server.restore());

describe("Vaults", () => {
  it("lists vaults with sizelimit 0", async () => {
    server = mockIpaServer({
      handlers: { vault_find: () => findOutput([{ cn: ["v1"] }]) },
    });
    renderWithProviders(<Vaults />, { route: "/vaults", metadata: adminMetadata() });
    expect(await screen.findByText("v1")).toBeInTheDocument();
    expect(server.callsOf("vault_find")[0].options.sizelimit).toBe(0);
  });
});
```

Lazy pages (`React.lazy`) need a `<React.Suspense>` around them in tests
and a larger `findBy*` timeout (`{ timeout: 15000 }`) when the suite runs in
parallel. Test request shapes against `API.txt`.

## End-to-end tests (Cypress + cucumber)

Conventions are those of `cypress/README.md` (`@seed` / `@test` /
`@cleanup` scenarios, `data-cy` naming). Area features go to
`cypress/e2e/<area_dir>/` (snake_case, e.g. `cypress/e2e/vaults/vaults.feature`)
with their step definitions in the same folder (`<name>.ts`); shared steps
live in `cypress/e2e/common/` (foundation).

Seeding/cleanup uses the `ipa` CLI in the server container via
`cy.ipa(...)` / `IPA_PREFIX` (`cypress/support/utils.ts`); the container
name comes from `Cypress.env("IPA_CONTAINER")`.

Run against the isolated test server with the containerized runner (nothing
is installed on the host, see `developer/README-ng.md`):

```bash
developer/ng-e2e.sh cypress/e2e/vaults            # build + deploy UI, run one folder
developer/ng-e2e.sh -s cypress/e2e/vaults/a.feature  # reuse the last build
developer/ng-e2e.sh                                # whole suite
```

Results: `cypress/results-ng/latest/` (`cypress.log`, `junit/*.xml`,
`screenshots/`). Never point Cypress at any other server.
