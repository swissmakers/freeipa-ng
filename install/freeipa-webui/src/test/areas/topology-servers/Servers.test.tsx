import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import {
  cleanup,
  fireEvent,
  screen,
  within,
  configure,
} from "@testing-library/react";
import { Route, Routes } from "react-router";
import {
  findOutput,
  mockIpaServer,
  MockIpaServer,
  rpcError,
} from "src/test/rpcMock";
import { renderWithProviders } from "src/test/render";
import Servers from "src/pages/Servers/Servers";
import { metadata, SERVERS, serverEntry } from "./fixtures";

// The whole suite runs in parallel: allow slow renders and requests
configure({ asyncUtilTimeout: 10000 });

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const renderPage = (route = "/servers") =>
  renderWithProviders(
    <Routes>
      <Route path="/servers" element={<Servers />} />
      <Route path="/servers/:cn" element={<div>details page</div>} />
    </Routes>,
    { route, metadata: metadata() }
  );

describe("Servers", { timeout: 30000 }, () => {
  it("lists all servers with domain levels, suffixes, location and roles", async () => {
    server = mockIpaServer({
      handlers: { server_find: () => findOutput(SERVERS) },
    });
    renderPage();

    expect(await screen.findByText("ipa1.ipa.test")).toBeInTheDocument();
    const row = document.querySelector("tr[id='ipa1.ipa.test']") as HTMLElement;
    expect(within(row).getByText("domain, ca")).toBeInTheDocument();
    expect(within(row).getByText("prague")).toBeInTheDocument();
    expect(
      within(row).getByText("CA server, DNS server, IPA master, KRA server")
    ).toBeInTheDocument();
    expect(
      document.querySelector(
        "[data-cy='table-row-ipa2.ipa.test-ipamaxdomainlevel']"
      )
    ).toHaveTextContent("1");

    // all entries (paginated client side) with the enabled roles
    const call = server.callsOf("server_find")[0];
    expect(call.args).toEqual([""]);
    expect(call.options.sizelimit).toBe(0);
    expect(call.options.no_members).toBe(false);
  });

  it("warns when the CA or KRA is installed on one server only", async () => {
    server = mockIpaServer({
      handlers: { server_find: () => findOutput(SERVERS) },
    });
    renderPage();
    const warning = await screen.findByText("Consider service replication");
    const alert = warning.closest(
      "[data-cy='servers-alert-service-replication']"
    );
    expect(alert).not.toBeNull();
    expect(alert).toHaveTextContent("CA");
    expect(alert).toHaveTextContent("KRA");
  });

  it("does not warn for a single server", async () => {
    server = mockIpaServer({
      handlers: {
        server_find: () =>
          findOutput([
            serverEntry("solo.ipa.test", {
              enabled_role_servrole: ["CA server"],
            }),
          ]),
      },
    });
    renderPage();
    expect(await screen.findByText("solo.ipa.test")).toBeInTheDocument();
    expect(screen.queryByText("Consider service replication")).toBeNull();
  });

  it("searches with the URL search value", async () => {
    server = mockIpaServer({
      handlers: { server_find: () => findOutput([SERVERS[1]]) },
    });
    renderPage("/servers?search=ipa2");
    expect(await screen.findByText("ipa2.ipa.test")).toBeInTheDocument();
    expect(server.callsOf("server_find")[0].args).toEqual(["ipa2"]);
  });

  it("links a server to its details page", async () => {
    server = mockIpaServer({
      handlers: { server_find: () => findOutput(SERVERS) },
    });
    renderPage();
    fireEvent.click(await screen.findByText("ipa2.ipa.test"));
    expect(await screen.findByText("details page")).toBeInTheDocument();
  });

  it("shows the server's error instead of reloading", async () => {
    server = mockIpaServer({
      handlers: {
        server_find: () => rpcError(2100, "ACIError", "Insufficient access"),
      },
    });
    renderPage();
    expect(
      await screen.findByText("Cannot load the IPA servers")
    ).toBeInTheDocument();
    expect(screen.getByText("Insufficient access")).toBeInTheDocument();
  });

  it("is translated", async () => {
    const { i18n } = await import("src/i18n");
    await i18n.setLanguage("de");
    try {
      server = mockIpaServer({
        handlers: { server_find: () => findOutput(SERVERS) },
      });
      renderPage();
      expect(await screen.findByText("ipa1.ipa.test")).toBeInTheDocument();
      expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
        "IPA-Server"
      );
      expect(screen.getByText("Verwaltete Suffixe")).toBeInTheDocument();
    } finally {
      await i18n.setLanguage("en");
    }
  });
});
