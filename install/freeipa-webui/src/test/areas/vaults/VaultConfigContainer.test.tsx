import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import {
  findOutput,
  MockIpaServer,
  mockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import VaultConfig from "src/pages/Vaults/VaultConfig";
import VaultContainer from "src/pages/Vaults/VaultContainer";
import { createFakeKra } from "./fakeKra";

let server: MockIpaServer;
afterEach(() => {
  cleanup();
  server.restore();
});

describe("Vault configuration", { timeout: 30000 }, () => {
  it("shows the KRA servers, the KRA state and the transport certificate", async () => {
    const kra = createFakeKra();
    server = mockIpaServer({
      handlers: {
        vaultconfig_show: kra.handlers.vaultconfig_show,
        kra_is_enabled: () => ({ result: true, value: null, summary: null }),
      },
    });
    renderWithProviders(<VaultConfig />, {
      route: "/vault-config",
      metadata: adminMetadata(),
    });
    expect(await screen.findByText("webui1.ipa.test")).toBeInTheDocument();
    expect(await screen.findByText("Enabled")).toBeInTheDocument();
    expect(screen.getByText("aes-128-cbc (default)")).toBeInTheDocument();
    const pem = screen.getByRole("textbox", {
      name: "Transport certificate",
    }) as HTMLTextAreaElement;
    expect(pem.value).toMatch(
      /^-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/]{64}\n/
    );
    expect(pem.value.trimEnd().endsWith("-----END CERTIFICATE-----")).toBe(
      true
    );
    expect(screen.getByRole("button", { name: "Download" })).not.toBeDisabled();
    expect(server.callsOf("vaultconfig_show")[0].args).toEqual([]);
  });

  it("shows when the KRA is not enabled", async () => {
    server = mockIpaServer({
      handlers: {
        vaultconfig_show: () =>
          rpcError(3000, "InvocationError", "KRA service is not enabled"),
        kra_is_enabled: () => ({ result: false, value: null, summary: null }),
      },
    });
    renderWithProviders(<VaultConfig />, {
      route: "/vault-config",
      metadata: adminMetadata(),
    });
    expect(
      await screen.findByText("Vaults are not available")
    ).toBeInTheDocument();
  });
});

describe("Vault containers", { timeout: 30000 }, () => {
  const containerEntry = {
    cn: ["jdoe"],
    username: "jdoe",
    owner_user: ["jdoe"],
    owner_group: ["admins"],
    attributelevelrights: { owner: "rscwo" },
  };

  it("lists the vaults and owners of a user's container", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        vaultcontainer_show: () => showOutput(containerEntry),
        vault_find: () =>
          findOutput([
            { cn: ["v1"], ipavaulttype: ["standard"], username: "jdoe" },
          ]),
        vaultcontainer_remove_owner: () => ({
          result: { ...containerEntry, owner_group: [] },
          completed: 1,
          failed: { owner: { user: [], group: [], services: [] } },
        }),
      },
    });
    renderWithProviders(<VaultContainer kind="user" />, {
      route: "/vault-containers/user/jdoe",
      path: "/vault-containers/user/:username",
      metadata: adminMetadata(),
    });
    expect(await screen.findByRole("link", { name: "v1" })).toHaveAttribute(
      "href",
      "/user-vaults/jdoe/v1"
    );
    expect(server.callsOf("vaultcontainer_show")[0].options).toMatchObject({
      username: "jdoe",
      all: true,
      rights: true,
    });
    expect(server.callsOf("vault_find")[0].options).toMatchObject({
      username: "jdoe",
      sizelimit: 0,
    });

    await user.click(screen.getByRole("tab", { name: "Owners" }));
    await user.click(await screen.findByRole("tab", { name: /User groups/ }));
    await user.click(
      await screen.findByRole("checkbox", { name: "Select admins" })
    );
    await user.click(screen.getByRole("button", { name: "Delete" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Delete" }));
    expect(await screen.findByText("1 entry removed")).toBeInTheDocument();
    expect(
      server.callsOf("vaultcontainer_remove_owner")[0].options
    ).toMatchObject({ username: "jdoe", group: ["admins"] });
  });

  it("deletes the shared container", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        vaultcontainer_show: () =>
          showOutput({ cn: ["shared"], shared: true, owner_user: ["admin"] }),
        vault_find: () => findOutput([]),
        vaultcontainer_del: () => ({
          result: { failed: [] },
          value: [""],
          summary: "Deleted vault container",
        }),
      },
    });
    renderWithProviders(<VaultContainer kind="shared" />, {
      route: "/vault-containers/shared",
      metadata: adminMetadata(),
    });
    await screen.findByText("No vaults found");
    await user.click(screen.getByRole("button", { name: "More actions" }));
    await user.click(
      screen.getByRole("menuitem", { name: "Delete container" })
    );
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Delete" }));
    expect(
      await screen.findByText('Vault container "Shared vaults" deleted')
    ).toBeInTheDocument();
    expect(server.callsOf("vaultcontainer_del")[0].options).toMatchObject({
      shared: true,
    });
  });

  it("explains that a missing container is created with the first vault", async () => {
    server = mockIpaServer({
      handlers: {
        vaultcontainer_show: () =>
          rpcError(4001, "NotFound", "container not found"),
        vault_find: () => findOutput([]),
      },
    });
    renderWithProviders(<VaultContainer kind="own" />, {
      route: "/vault-containers/own",
      metadata: adminMetadata(),
    });
    expect(
      await screen.findByText("This container does not exist yet")
    ).toBeInTheDocument();
    expect(server.callsOf("vaultcontainer_show")[0].options).not.toHaveProperty(
      "username"
    );
  });
});
