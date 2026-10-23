import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import {
  cleanup,
  fireEvent,
  screen,
  waitFor,
  configure,
} from "@testing-library/react";
import { Route, Routes } from "react-router";
import {
  findOutput,
  mockIpaServer,
  MockIpaServer,
  RpcHandler,
} from "src/test/rpcMock";
import { renderWithProviders } from "src/test/render";
import ServerRoles from "src/pages/ServerRoles/ServerRoles";
import ServerRoleServers from "src/pages/ServerRoles/ServerRoleServers";
import { configShow, LOCAL_HOST, metadata } from "./fixtures";

// The whole suite runs in parallel: allow slow renders and requests
configure({ asyncUtilTimeout: 10000 });

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

// Two servers: CA on ipa1 only, DNS hidden on ipa2, no AD trust
const ROLES = [
  ["AD trust agent", LOCAL_HOST, "absent"],
  ["AD trust agent", "ipa2.ipa.test", "absent"],
  ["CA server", LOCAL_HOST, "enabled"],
  ["CA server", "ipa2.ipa.test", "absent"],
  ["DNS server", LOCAL_HOST, "enabled"],
  ["DNS server", "ipa2.ipa.test", "hidden"],
].map(([role, srv, status]) => ({
  role_servrole: role,
  server_server: srv,
  status,
}));

const handlers: Record<string, RpcHandler> = {
  server_role_find: (_args, options) =>
    findOutput(
      ROLES.filter(
        (r) =>
          !options.role_servrole || r.role_servrole === options.role_servrole
      )
    ),
  config_show: () =>
    configShow({
      dnssec_key_master_server: LOCAL_HOST,
      dns_server_hidden_server: ["ipa2.ipa.test"],
    }),
};

const renderPage = (route: string) =>
  renderWithProviders(
    <Routes>
      <Route path="/server-roles" element={<ServerRoles />} />
      <Route path="/server-roles/:role" element={<ServerRoleServers />} />
      <Route path="/servers/:cn" element={<div>server page</div>} />
    </Routes>,
    { route, metadata: metadata() }
  );

describe("ServerRoles", { timeout: 30000 }, () => {
  it("lists each role once with its best status and servers", async () => {
    server = mockIpaServer({ handlers });
    renderPage("/server-roles");
    expect(await screen.findByText("CA server")).toBeInTheDocument();
    expect(
      document.querySelector("[data-cy='table-row-AD trust agent-status']")
    ).toHaveTextContent("Absent");
    expect(
      document.querySelector("[data-cy='table-row-DNS server-status']")
    ).toHaveTextContent("Enabled");
    expect(
      document.querySelector("[data-cy='server-roles-servers-DNS server']")
    ).toHaveTextContent("ipa1.ipa.test, ipa2.ipa.test");
    expect(
      document.querySelector("[data-cy='server-roles-servers-AD trust agent']")
    ).toHaveTextContent("None");
    // legacy: server_role_find without arguments (IPA master excluded)
    const call = server.callsOf("server_role_find")[0];
    expect(call.args).toEqual([]);
    expect(call.options.include_master).toBeUndefined();
  });

  it("shows the CA renewal master, DNSSec key master and hidden servers", async () => {
    server = mockIpaServer({ handlers });
    renderPage("/server-roles");
    await waitFor(() =>
      expect(
        document.querySelector("[data-cy='server-roles-ca-renewal-master']")
      ).toHaveTextContent(LOCAL_HOST)
    );
    expect(
      document.querySelector("[data-cy='server-roles-dnssec-key-master']")
    ).toHaveTextContent(LOCAL_HOST);
    expect(
      document.querySelector("[data-cy='server-roles-pkinit-servers']")
    ).toHaveTextContent(LOCAL_HOST);
    expect(
      document.querySelector("[data-cy='server-roles-hidden-servers']")
    ).toHaveTextContent("ipa2.ipa.test");
  });

  it("lists the servers of one role without absent ones", async () => {
    server = mockIpaServer({ handlers });
    renderPage("/server-roles/" + encodeURIComponent("DNS server"));
    expect(await screen.findByText("ipa2.ipa.test")).toBeInTheDocument();
    expect(
      document.querySelector("[data-cy='table-row-ipa2.ipa.test-status']")
    ).toHaveTextContent("Hidden");
    expect(server.callsOf("server_role_find")[0].options.role_servrole).toBe(
      "DNS server"
    );

    server.restore();
    cleanup();
    server = mockIpaServer({ handlers });
    renderPage("/server-roles/" + encodeURIComponent("CA server"));
    expect(await screen.findByText(LOCAL_HOST)).toBeInTheDocument();
    expect(document.querySelector("tr[id='ipa2.ipa.test']")).toBeNull();
    fireEvent.click(screen.getByText(LOCAL_HOST));
    expect(await screen.findByText("server page")).toBeInTheDocument();
  });

  it("shows not found for an unknown role", async () => {
    server = mockIpaServer({ handlers });
    renderPage("/server-roles/bogus");
    expect(
      await screen.findByText("Server role not found")
    ).toBeInTheDocument();
  });
});
