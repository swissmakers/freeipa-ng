/**
 * Render helpers for page/component tests: a fresh Redux store (with the
 * real RTK Query api, so combine with `mockIpaServer`), a MemoryRouter and
 * the alert area.
 *
 *   const server = mockIpaServer({ handlers: {...} });
 *   const { store } = renderWithProviders(<Vaults />, {
 *     route: "/vaults",
 *     metadata: adminMetadata(),
 *   });
 *   expect(await screen.findByText("v1")).toBeInTheDocument();
 */
import React from "react";
import { render, RenderOptions } from "@testing-library/react";
import { Provider } from "react-redux";
import { MemoryRouter, Route, Routes } from "react-router";
import { setupStore } from "src/store/store";
import { userMetadataLoaded } from "src/store/Global/global-slice";
import ManagedAlerts from "src/components/ManagedAlerts";
import type { UserMetadata } from "src/services/rpcAuth";
import { buildIdentity, profileOf } from "src/utils/identityUtils";
import { resetSessionStateForTests } from "src/services/session/sessionState";

type Store = ReturnType<typeof setupStore>;

const baseMetadata = (): UserMetadata => ({
  ipaServerConfiguration: { ipasearchrecordslimit: ["100"] },
  loggedInUser: "",
  environment: {
    api_version: "2.257",
    version: "4.13.4",
    realm: "IPA.TEST",
    domain: "ipa.test",
  },
  dnsIsEnabled: true,
  trustConfiguration: {},
  domainLevel: 1,
  caIsEnabled: true,
  vaultConfiguration: {},
  whoami: null,
  identity: null,
  profile: "admin",
  trustIsEnabled: false,
  kraIsEnabled: true,
});

/** Metadata of a logged-in identity (default: the admin user). */
export const metadataFor = (
  whoami: { object: string; arguments: string[] },
  entry: Record<string, unknown> = {},
  overrides: Partial<UserMetadata> = {}
): UserMetadata => {
  const info = {
    object: whoami.object,
    command: `${whoami.object}_show/1`,
    arguments: whoami.arguments,
  };
  const identity = buildIdentity(info, entry);
  return {
    ...baseMetadata(),
    loggedInUser: identity.pkey,
    whoami: info,
    identity,
    profile: profileOf(identity),
    ...overrides,
  };
};

export const adminMetadata = (overrides: Partial<UserMetadata> = {}) =>
  metadataFor(
    { object: "user", arguments: ["admin"] },
    { uid: ["admin"], cn: ["Administrator"], memberof_group: ["admins"] },
    overrides
  );

export const selfServiceMetadata = (overrides: Partial<UserMetadata> = {}) =>
  metadataFor(
    { object: "user", arguments: ["jdoe"] },
    { uid: ["jdoe"], cn: ["John Doe"], memberof_group: ["ipausers"] },
    overrides
  );

export const adUserMetadata = (overrides: Partial<UserMetadata> = {}) =>
  metadataFor(
    {
      object: "idoverrideuser",
      arguments: ["default trust view", "aduser@ad.test"],
    },
    { ipaoriginaluid: ["aduser@ad.test"] },
    overrides
  );

export const loggedOutMetadata = () => baseMetadata();

export interface RenderWithProvidersOptions extends RenderOptions {
  /** Initial URL (inside the app, without /ipa/modern-ui). */
  route?: string;
  /** Route pattern the element is mounted at (to get URL params). */
  path?: string;
  /** Logged-in identity and server info. */
  metadata?: UserMetadata;
  store?: Store;
}

export const renderWithProviders = (
  ui: React.ReactElement,
  {
    route = "/",
    path,
    metadata,
    store = setupStore(),
    ...renderOptions
  }: RenderWithProvidersOptions = {}
) => {
  resetSessionStateForTests();
  if (metadata) store.dispatch(userMetadataLoaded(metadata));
  const content = path ? (
    <Routes>
      <Route path={path} element={ui} />
    </Routes>
  ) : (
    ui
  );
  return {
    store,
    ...render(
      <Provider store={store}>
        <MemoryRouter initialEntries={[route]}>
          <ManagedAlerts />
          {content}
        </MemoryRouter>
      </Provider>,
      renderOptions
    ),
  };
};
