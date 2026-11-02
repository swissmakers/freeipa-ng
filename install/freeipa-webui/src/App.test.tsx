import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, screen, within } from "@testing-library/react";
import { Provider } from "react-redux";
import { MemoryRouter } from "react-router";
import { render } from "@testing-library/react";
import App from "./App";
import { setupStore } from "./store/store";
import {
  findOutput,
  mockIpaServer,
  MockIpaServer,
  rpcError,
  showOutput,
} from "./test/rpcMock";
import { resetSessionStateForTests } from "./services/session/sessionState";

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
  vi.restoreAllMocks();
});

const bootstrap = (
  uid: string,
  entry: Record<string, unknown>
): Record<string, () => unknown> => ({
  config_show: () => showOutput({ ipasearchrecordslimit: ["100"] }),
  whoami: () => ({ object: "user", command: "user_show/1", arguments: [uid] }),
  env: () => ({
    result: { api_version: "2.257", version: "4.13.4", realm: "IPA.TEST" },
  }),
  dns_is_enabled: () => ({ result: true }),
  trustconfig_show: () => rpcError(4001, "NotFound", "no trust"),
  domainlevel_get: () => ({ result: 1 }),
  ca_is_enabled: () => ({ result: true }),
  vaultconfig_show: () => showOutput({}),
  kra_is_enabled: () => ({ result: true }),
  user_show: () => showOutput(entry),
  user_find: () => findOutput([]),
  json_metadata: () => ({ objects: {}, methods: {}, commands: {} }),
});

const renderApp = (route: string) => {
  resetSessionStateForTests();
  const store = setupStore();
  render(
    <Provider store={store}>
      <MemoryRouter initialEntries={[route]}>
        <App />
      </MemoryRouter>
    </Provider>
  );
  return store;
};

describe("App", () => {
  it("shows the login page when not logged in", async () => {
    server = mockIpaServer({ unauthorized: true });
    renderApp("/hosts");
    expect(
      await screen.findByText("Log in to your account", undefined, {
        timeout: 15000,
      })
    ).toBeInTheDocument();
  }, 20000);

  it("renders the admin menu and the user name", async () => {
    server = mockIpaServer({
      handlers: bootstrap("admin", {
        uid: ["admin"],
        cn: ["Administrator"],
        memberof_group: ["admins"],
      }),
    });
    const store = renderApp("/active-users");
    expect(
      await screen.findByText("Administrator", undefined, { timeout: 15000 })
    ).toBeInTheDocument();
    const nav = screen.getByRole("navigation", {
      name: "Global navigation",
      hidden: true, // the sidebar starts collapsed at jsdom's window width
    });
    for (const section of [
      "Identity",
      "Policy",
      "Authentication",
      "Network services",
      "IPA Server",
    ]) {
      expect(within(nav).getByText(section)).toBeInTheDocument();
    }
    // the page of the route (lazily loaded inside the layout)
    expect(
      await screen.findByRole(
        "heading",
        { level: 1, name: "Active Users" },
        { timeout: 15000 }
      )
    ).toBeInTheDocument();
    expect(store.getState().global.profile).toBe("admin");
  }, 30000);

  it("renders the self-service menu for regular users", async () => {
    server = mockIpaServer({
      principal: "jdoe@IPA.TEST",
      handlers: bootstrap("jdoe", {
        uid: ["jdoe"],
        cn: ["John Doe"],
        memberof_group: ["ipausers"],
      }),
    });
    const store = renderApp("/hosts");
    expect(
      await screen.findByText("John Doe", undefined, { timeout: 15000 })
    ).toBeInTheDocument();
    const nav = screen.getByRole("navigation", {
      name: "Global navigation",
      hidden: true, // the sidebar starts collapsed at jsdom's window width
    });
    expect(within(nav).getByText("Profile")).toBeInTheDocument();
    expect(within(nav).queryByText("Users")).toBeNull();
    expect(within(nav).getByText("OTP tokens")).toBeInTheDocument();
    expect(within(nav).queryByText("Hosts")).not.toBeInTheDocument();
    expect(within(nav).queryByText("Identity")).not.toBeInTheDocument();
    expect(store.getState().global.profile).toBe("self-service");
  }, 30000);
});
