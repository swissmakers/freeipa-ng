import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import {
  cleanup,
  fireEvent,
  screen,
  within,
  configure,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import { mockIpaServer, MockIpaServer, rpcError } from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import TopologySuffixes from "src/pages/Topology/TopologySuffixes";
import TopologySuffixTabs from "src/pages/Topology/TopologySuffixTabs";
import { topologyHandlers } from "./fixtures";

// the suites run in parallel: allow slow first renders
configure({ asyncUtilTimeout: 15000 });

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const renderPage = (route = "/topology-suffixes") =>
  renderWithProviders(
    <Routes>
      <Route path="/topology-suffixes" element={<TopologySuffixes />} />
      <Route
        path="/topology-suffixes/:topologysuffixcn"
        element={<TopologySuffixTabs section="segments" />}
      />
      <Route
        path="/topology-suffixes/:topologysuffixcn/settings"
        element={<TopologySuffixTabs section="settings" />}
      />
    </Routes>,
    { route, metadata: adminMetadata() }
  );

describe("Topology suffixes", { timeout: 30000 }, () => {
  it("lists all suffixes with their managed LDAP suffix DN", async () => {
    server = mockIpaServer({ handlers: topologyHandlers() });
    renderPage();

    expect(await screen.findByText("o=ipaca")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Topology suffixes" }));
    const row = document.querySelector("tr[id='domain']") as HTMLElement;
    expect(within(row).getByText("dc=ipa,dc=test")).toBeInTheDocument();
    expect(within(row).getByRole("link", { name: "domain" })).toHaveAttribute(
      "href",
      "/topology-suffixes/domain"
    );

    // all entries, paginated client side (legacy search facet)
    const call = server.callsOf("topologysuffix_find")[0];
    expect(call.args).toEqual([""]);
    expect(call.options.sizelimit).toBe(0);
    // the API version is handled centrally, never the old hard-coded one
    expect(call.version).not.toBe("2.254");
  });

  it("searches with the criteria", async () => {
    server = mockIpaServer({ handlers: topologyHandlers() });
    renderPage("/topology-suffixes?search=dom");
    expect(await screen.findByText("dc=ipa,dc=test")).toBeInTheDocument();
    expect(screen.queryByText("o=ipaca")).not.toBeInTheDocument();
    expect(server.callsOf("topologysuffix_find")[0].args).toEqual(["dom"]);
  });

  it("shows server errors instead of reloading", async () => {
    server = mockIpaServer({
      handlers: {
        topologysuffix_find: () =>
          rpcError(2100, "ACIError", "Insufficient access"),
      },
    });
    renderPage();
    expect(await screen.findByText("Insufficient access")).toBeInTheDocument();
    expect(
      screen.getByText("Cannot load the topology suffixes")
    ).toBeInTheDocument();
  });
});

describe("Topology suffix settings", { timeout: 30000 }, () => {
  it("shows the suffix and changes the DN after a confirmation", async () => {
    server = mockIpaServer({ handlers: topologyHandlers() });
    renderPage("/topology-suffixes/ca/settings");

    const dn = (await screen.findByLabelText(
      /Managed LDAP suffix DN/
    )) as HTMLInputElement;
    expect(dn.value).toBe("o=ipaca");
    const save = screen.getByRole("button", { name: "Save" });
    expect(save).toBeDisabled();

    fireEvent.change(dn, { target: { value: "o=other" } });
    expect(save).toBeEnabled();
    fireEvent.click(save);

    const dialog = await screen.findByRole("dialog", {
      name: /Change the managed suffix DN\?/,
    });
    expect(dialog).toHaveTextContent('"o=other" instead of "o=ipaca"');
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));

    expect(
      await screen.findByText('Topology suffix "ca" modified')
    ).toBeInTheDocument();
    const call = server.callsOf("topologysuffix_mod")[0];
    expect(call.args).toEqual(["ca"]);
    expect(call.options).toMatchObject({ iparepltopoconfroot: "o=other" });

    const show = server.callsOf("topologysuffix_show")[0];
    expect(show.options).toMatchObject({ all: true, rights: true });
  });

  it("verifies the topology of the suffix", async () => {
    server = mockIpaServer({ handlers: topologyHandlers() });
    renderPage("/topology-suffixes/ca/settings");
    const user = userEvent.setup();

    await user.click(await screen.findByRole("button", { name: "Actions" }));
    await user.click(
      await screen.findByRole("menuitem", { name: "Verify topology" })
    );

    const dialog = await screen.findByRole("dialog", {
      name: "Verify replication topology",
    });
    expect(
      await within(dialog).findByText(
        'Replication topology of suffix "ca" contains errors.'
      )
    ).toBeInTheDocument();
    expect(dialog).toHaveTextContent("Topology is disconnected");
    expect(dialog).toHaveTextContent(
      "Server ipa3.ipa.test can't contact servers: ipa1.ipa.test"
    );
    expect(server.callsOf("topologysuffix_verify")[0].args).toEqual(["ca"]);
  });

  it("shows a not found page for an unknown suffix", async () => {
    server = mockIpaServer({ handlers: topologyHandlers() });
    renderPage("/topology-suffixes/nope");
    expect(
      await screen.findByText('Topology suffix "nope" not found')
    ).toBeInTheDocument();
  });
});
