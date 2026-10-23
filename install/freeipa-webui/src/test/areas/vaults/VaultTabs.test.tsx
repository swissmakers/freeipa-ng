import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import {
  MockIpaServer,
  mockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import VaultTabs, { VaultSection } from "src/pages/Vaults/VaultTabs";
import { createFakeKra } from "./fakeKra";
import fixtures from "./vaultCryptoFixtures.json";
import { VaultScope } from "src/utils/vaultUtils";

let server: MockIpaServer;
afterEach(() => {
  cleanup();
  server.restore();
});

const RIGHTS = {
  cn: "rscwo",
  description: "rscwo",
  ipavaultsalt: "rscwo",
  ipavaultpublickey: "rscwo",
  member: "rscwo",
  owner: "rscwo",
};

const vaultEntry = (overrides: Record<string, unknown> = {}) => ({
  cn: ["v1"],
  description: ["old"],
  ipavaulttype: ["standard"],
  username: "jdoe",
  owner_user: ["admin"],
  member_user: ["alice"],
  member_service: ["HTTP/web.ipa.test@IPA.TEST"],
  attributelevelrights: RIGHTS,
  ...overrides,
});

const PATHS: Record<VaultScope, string> = {
  my: "/vaults/:cn",
  user: "/user-vaults/:username/:cn",
  service: "/service-vaults/:service/:cn",
  shared: "/shared-vaults/:cn",
};

const renderTabs = (
  route: string,
  scope: VaultScope,
  section: VaultSection = "settings"
) =>
  renderWithProviders(<VaultTabs scope={scope} section={section} />, {
    route,
    path: PATHS[scope] + (section === "settings" ? "" : "/" + section),
    metadata: adminMetadata(),
  });

describe("Vault details", { timeout: 30000 }, () => {
  it("shows the settings of a user vault and saves the description", async () => {
    const user = userEvent.setup();
    let description = "old";
    server = mockIpaServer({
      handlers: {
        vault_show: () =>
          showOutput(vaultEntry({ description: [description] }), "v1"),
        vault_mod_internal: (_args, options) => {
          description = String(options.description);
          return showOutput(vaultEntry({ description: [description] }), "v1");
        },
      },
    });
    renderTabs("/user-vaults/jdoe/v1", "user");
    const textarea = await screen.findByRole("textbox", {
      name: "Description",
    });
    expect(server.callsOf("vault_show")[0].options).toMatchObject({
      username: "jdoe",
      all: true,
      rights: true,
    });
    expect(screen.getByRole("link", { name: "User jdoe" })).toHaveAttribute(
      "href",
      "/vault-containers/user/jdoe"
    );
    expect(screen.getByDisplayValue("Standard")).toBeInTheDocument();
    await user.clear(textarea);
    await user.type(textarea, "new text");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText('Vault "v1" modified')).toBeInTheDocument();
    expect(server.callsOf("vault_mod_internal")[0].options).toMatchObject({
      username: "jdoe",
      description: "new text",
    });
    await waitFor(() =>
      expect(screen.getByRole("textbox", { name: "Description" })).toHaveValue(
        "new text"
      )
    );
  });

  it("shows the salt of symmetric and the key of asymmetric vaults read-only", async () => {
    server = mockIpaServer({
      handlers: {
        vault_show: ([cn]) =>
          showOutput(
            cn === "sym"
              ? vaultEntry({
                  cn: ["sym"],
                  ipavaulttype: ["symmetric"],
                  ipavaultsalt: [{ __base64__: fixtures.pbkdf2.salt }],
                })
              : vaultEntry({
                  cn: ["asym"],
                  ipavaulttype: ["asymmetric"],
                  ipavaultpublickey: [
                    {
                      __base64__: btoa(fixtures.asymmetric.public_pem),
                    },
                  ],
                }),
            String(cn)
          ),
      },
    });
    renderTabs("/shared-vaults/sym", "shared");
    expect(
      await screen.findByDisplayValue(fixtures.pbkdf2.salt)
    ).toBeInTheDocument();
    cleanup();
    renderTabs("/shared-vaults/asym", "shared");
    expect(
      await screen.findByDisplayValue(/BEGIN PUBLIC KEY/)
    ).toBeInTheDocument();
  });

  it("removes service members with the 'services' option", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        vault_show: () => showOutput(vaultEntry(), "v1"),
        vault_remove_member: () => ({
          result: vaultEntry({ member_service: [] }),
          completed: 1,
          failed: { member: { user: [], group: [], services: [] } },
        }),
      },
    });
    renderTabs("/user-vaults/jdoe/v1/member_service", "user", "member_service");
    const row = await screen.findByRole("checkbox", {
      name: "Select HTTP/web.ipa.test@IPA.TEST",
    });
    await user.click(row);
    await user.click(screen.getByRole("button", { name: "Delete" }));
    const dialog = await screen.findByRole("dialog");
    expect(
      within(dialog).getByText("Remove services from the members of v1")
    ).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Delete" }));
    expect(await screen.findByText("1 entry removed")).toBeInTheDocument();
    const call = server.callsOf("vault_remove_member")[0];
    expect(call.args).toEqual(["v1"]);
    expect(call.options).toMatchObject({
      username: "jdoe",
      services: ["HTTP/web.ipa.test@IPA.TEST"],
    });
  });

  it("adds owners from the server search and reports failures", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        vault_show: () => showOutput(vaultEntry(), "v1"),
        group_find: () => ({
          result: [{ cn: ["admins"] }, { cn: ["editors"] }],
          count: 2,
          truncated: false,
        }),
        vault_add_owner: () => ({
          result: vaultEntry({ owner_group: ["admins"] }),
          completed: 1,
          failed: {
            owner: {
              user: [],
              group: [["editors", "no such entry"]],
              services: [],
            },
          },
        }),
      },
    });
    renderTabs("/vaults/v1/owner_group", "my", "owner_group");
    await screen.findByText("No user groups");
    await user.click(screen.getByRole("button", { name: "Add" }));
    const dialog = await screen.findByRole("dialog");
    expect(
      within(dialog).getByText("Add user groups to the owners of v1")
    ).toBeInTheDocument();
    await user.click(await within(dialog).findByText("admins"));
    await user.click(within(dialog).getByText("editors"));
    await user.click(
      within(dialog).getByRole("button", { name: "Add selected" })
    );
    await user.click(within(dialog).getByRole("button", { name: "Add" }));
    expect(await screen.findByText("1 entry added")).toBeInTheDocument();
    expect(
      screen.getByText("Not changed: editors: no such entry")
    ).toBeInTheDocument();
    const call = server.callsOf("vault_add_owner")[0];
    expect(call.options.group).toEqual(["admins", "editors"]);
    // own vault: no container option
    expect(call.options.username).toBeUndefined();
    expect(server.callsOf("group_find")[0].options).toMatchObject({
      pkey_only: true,
      sizelimit: 100,
    });
  });

  it("archives and retrieves a standard secret in the browser", async () => {
    const user = userEvent.setup();
    const kra = createFakeKra();
    server = mockIpaServer({
      handlers: {
        ...kra.handlers,
        vault_show: () => showOutput(vaultEntry(), "v1"),
      },
    });
    renderTabs("/user-vaults/jdoe/v1/secret", "user", "secret");
    const data = await screen.findByRole("textbox", { name: "Secret" });
    await user.type(data, "top secret");
    await user.click(screen.getByRole("button", { name: "Archive" }));
    const confirm = await screen.findByRole("dialog");
    await user.click(within(confirm).getByRole("button", { name: "Archive" }));
    expect(
      await screen.findByText('Secret stored in vault "v1"')
    ).toBeInTheDocument();
    expect(JSON.parse(kra.stored.get("user:jdoe/v1")!)).toEqual({
      data: btoa("top secret"),
    });

    await user.click(screen.getByRole("button", { name: "Retrieve" }));
    expect(await screen.findByDisplayValue("top secret")).toBeInTheDocument();
    expect(server.callsOf("vault_retrieve_internal")[0].options).toMatchObject({
      username: "jdoe",
      wrapping_algo: "aes-128-cbc",
    });
  });

  it("reads a symmetric secret archived by the CLI and rejects a wrong password", async () => {
    const user = userEvent.setup();
    const kra = createFakeKra("oaep");
    kra.stored.set("shared/sym", fixtures.symmetric_payload);
    server = mockIpaServer({
      handlers: {
        ...kra.handlers,
        vault_show: () =>
          showOutput(
            vaultEntry({
              cn: ["sym"],
              ipavaulttype: ["symmetric"],
              ipavaultsalt: [{ __base64__: fixtures.pbkdf2.salt }],
              shared: true,
              username: undefined,
            }),
            "sym"
          ),
      },
    });
    renderTabs("/shared-vaults/sym/secret", "shared", "secret");
    const retrieveCard = await screen.findByText("Retrieve the secret");
    const card = retrieveCard.closest(
      "[data-cy='vault-secret-retrieve-card']"
    )!;
    const password = within(card as HTMLElement).getByLabelText(
      /Vault password/
    );
    await user.type(password, "wrong");
    await user.click(screen.getByRole("button", { name: "Retrieve" }));
    expect(await screen.findByText(/Invalid credentials/)).toBeInTheDocument();
    await user.clear(password);
    await user.type(password, fixtures.pbkdf2.password);
    await user.click(screen.getByRole("button", { name: "Retrieve" }));
    expect(
      await screen.findByDisplayValue(fixtures.symmetric_plaintext)
    ).toBeInTheDocument();
    // FIPS-like KRA: PKCS#1 v1.5 refused, RSA-OAEP accepted
    expect(kra.paddings).toEqual(["rejected", "oaep", "rejected", "oaep"]);
    // the password field is cleared after use
    expect(password).toHaveValue("");
  });

  it("changes the password of a symmetric vault", async () => {
    const user = userEvent.setup();
    const kra = createFakeKra();
    kra.stored.set("shared/sym", fixtures.symmetric_payload);
    let salt = fixtures.pbkdf2.salt;
    server = mockIpaServer({
      handlers: {
        ...kra.handlers,
        vault_show: () =>
          showOutput(
            vaultEntry({
              cn: ["sym"],
              ipavaulttype: ["symmetric"],
              ipavaultsalt: [{ __base64__: salt }],
              shared: true,
            }),
            "sym"
          ),
        vault_mod_internal: (_args, options) => {
          salt = (options.ipavaultsalt as { __base64__: string }).__base64__;
          return showOutput(vaultEntry(), "sym");
        },
      },
    });
    renderTabs("/shared-vaults/sym", "shared");
    await screen.findByRole("textbox", { name: "Description" });
    await user.click(screen.getByRole("button", { name: "More actions" }));
    await user.click(screen.getByRole("menuitem", { name: "Change password" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(
      within(dialog).getByLabelText(/Current password/),
      fixtures.pbkdf2.password
    );
    await user.type(within(dialog).getByLabelText(/New password/), "fresh");
    await user.type(within(dialog).getByLabelText(/Verify password/), "fresh");
    await user.click(within(dialog).getByRole("button", { name: "Change" }));
    expect(
      await screen.findByText("Vault password changed")
    ).toBeInTheDocument();
    expect(salt).not.toBe(fixtures.pbkdf2.salt);
    expect(server.callsOf("vault_mod_internal")[0].options.shared).toBe(true);
  });

  it("shows a not found page", async () => {
    server = mockIpaServer({
      handlers: {
        vault_show: () => rpcError(4001, "NotFound", "v9: vault not found"),
      },
    });
    renderTabs("/vaults/v9", "my");
    expect(await screen.findByText('Vault "v9" not found')).toBeInTheDocument();
    expect(screen.getByText("v9: vault not found")).toBeInTheDocument();
  });
});
