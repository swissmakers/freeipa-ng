import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import {
  findOutput,
  MockIpaServer,
  mockIpaServer,
  rpcError,
} from "src/test/rpcMock";
import {
  adminMetadata,
  renderWithProviders,
  selfServiceMetadata,
} from "src/test/render";
import VaultsList from "src/pages/Vaults/VaultsList";

let server: MockIpaServer;
afterEach(() => {
  cleanup();
  server.restore();
});

const userVaults = [
  {
    cn: ["v1"],
    ipavaulttype: ["standard"],
    description: ["first"],
    username: "admin",
  },
  { cn: ["v1"], ipavaulttype: ["symmetric"], username: "jdoe" },
  { cn: ["v2"], ipavaulttype: ["asymmetric"], username: "jdoe" },
];

describe("Vault search pages", () => {
  it("lists my vaults with sizelimit 0 and no container option", async () => {
    server = mockIpaServer({
      handlers: {
        vault_find: () =>
          findOutput([
            { cn: ["mine"], ipavaulttype: ["symmetric"], username: "admin" },
          ]),
      },
    });
    renderWithProviders(<VaultsList scope="my" />, {
      route: "/vaults",
      metadata: adminMetadata(),
    });
    const link = await screen.findByRole("link", { name: "mine" });
    expect(link).toHaveAttribute("href", "/vaults/mine");
    expect(screen.getByText("Symmetric")).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "My user vaults" })
    ).toBeInTheDocument();
    const call = server.callsOf("vault_find")[0];
    expect(call.args).toEqual([""]);
    expect(call.options).toEqual({ sizelimit: 0, version: "2.257" });
  });

  it("passes the search criteria and the scope option", async () => {
    server = mockIpaServer({
      handlers: { vault_find: () => findOutput(userVaults) },
    });
    renderWithProviders(<VaultsList scope="user" />, {
      route: "/user-vaults?search=v",
      metadata: adminMetadata(),
    });
    await screen.findAllByRole("link", { name: "v1" });
    const call = server.callsOf("vault_find")[0];
    expect(call.args).toEqual(["v"]);
    expect(call.options).toMatchObject({ users: true, sizelimit: 0 });
  });

  it("keeps vaults of different users apart and links their containers", async () => {
    server = mockIpaServer({
      handlers: { vault_find: () => findOutput(userVaults) },
    });
    const { container } = renderWithProviders(<VaultsList scope="user" />, {
      route: "/user-vaults",
      metadata: adminMetadata(),
    });
    await screen.findAllByRole("link", { name: "v1" });
    const rowAdmin = container.querySelector("tr[id='admin/v1']")!;
    const rowJdoe = container.querySelector("tr[id='jdoe/v1']")!;
    expect(rowAdmin).not.toBeNull();
    expect(rowJdoe).not.toBeNull();
    expect(
      within(rowJdoe as HTMLElement).getByRole("link", { name: "v1" })
    ).toHaveAttribute("href", "/user-vaults/jdoe/v1");
    expect(
      within(rowJdoe as HTMLElement).getByRole("link", { name: "jdoe" })
    ).toHaveAttribute("href", "/vault-containers/user/jdoe");
  });

  it("encodes service principals twice in links", async () => {
    server = mockIpaServer({
      handlers: {
        vault_find: () =>
          findOutput([
            {
              cn: ["s1"],
              ipavaulttype: ["standard"],
              service: "HTTP/web.ipa.test@IPA.TEST",
            },
          ]),
      },
    });
    renderWithProviders(<VaultsList scope="service" />, {
      route: "/service-vaults",
      metadata: adminMetadata(),
    });
    expect(await screen.findByRole("link", { name: "s1" })).toHaveAttribute(
      "href",
      "/service-vaults/HTTP%252Fweb.ipa.test%2540IPA.TEST/s1"
    );
    expect(server.callsOf("vault_find")[0].options).toMatchObject({
      services: true,
    });
  });

  it("deletes the selected vaults with their container options", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        vault_find: () => findOutput(userVaults),
        vault_del: ([cns]) => ({
          result: { failed: [] },
          value: cns,
          summary: "Deleted",
        }),
      },
    });
    renderWithProviders(<VaultsList scope="user" />, {
      route: "/user-vaults",
      metadata: adminMetadata(),
    });
    await screen.findAllByRole("link", { name: "v1" });
    await user.click(screen.getByRole("checkbox", { name: "Select admin/v1" }));
    await user.click(screen.getByRole("checkbox", { name: "Select jdoe/v1" }));
    await user.click(screen.getByRole("button", { name: "Delete" }));
    const dialog = await screen.findByRole("dialog");
    expect(
      within(dialog).getByText(
        "Are you sure you want to delete these 2 vaults?"
      )
    ).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Delete" }));
    expect(await screen.findByText("2 vaults deleted")).toBeInTheDocument();
    const calls = server.callsOf("vault_del");
    expect(calls.map((c) => [c.args, c.options.username])).toEqual([
      [["v1"], "admin"],
      [["v1"], "jdoe"],
    ]);
    expect(calls.every((c) => c.inBatch)).toBe(true);
  });

  it("shows that vaults are unavailable when the KRA is disabled", async () => {
    server = mockIpaServer({
      handlers: {
        vault_find: () =>
          rpcError(3000, "InvocationError", "KRA service is not enabled"),
      },
    });
    renderWithProviders(<VaultsList scope="shared" />, {
      route: "/shared-vaults",
      metadata: adminMetadata(),
    });
    expect(
      await screen.findByText("Vaults are not available")
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "The Key Recovery Authority (KRA) is not enabled on any IPA server."
      )
    ).toBeInTheDocument();
  });

  it("is translated", async () => {
    server = mockIpaServer({
      handlers: { vault_find: () => findOutput([]) },
    });
    const { i18n } = await import("src/i18n");
    await i18n.setLanguage("de");
    try {
      renderWithProviders(<VaultsList scope="shared" />, {
        route: "/shared-vaults",
        metadata: adminMetadata(),
      });
      expect(
        await screen.findByText("Keine Tresore gefunden")
      ).toBeInTheDocument();
      expect(
        screen.getByRole("heading", { name: "Gemeinsame Tresore" })
      ).toBeInTheDocument();
    } finally {
      await i18n.setLanguage("en");
    }
  });

  it("lets self-service users add vaults only in the page's container", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: { vault_find: () => findOutput([]) },
    });
    renderWithProviders(<VaultsList scope="my" />, {
      route: "/vaults",
      metadata: selfServiceMetadata(),
    });
    await screen.findByText("No vaults found");
    await user.click(screen.getByRole("button", { name: "Add" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("radio", { name: "User" })).toBeChecked();
    expect(
      within(dialog).getByRole("radio", { name: "Shared" })
    ).toBeDisabled();
    // own container only: no user field
    expect(
      within(dialog).queryByLabelText("User", {
        selector: "input[role=combobox]",
      })
    ).toBeNull();
    await waitFor(() =>
      expect(within(dialog).getByRole("button", { name: "Add" })).toBeDisabled()
    );
  });
});
