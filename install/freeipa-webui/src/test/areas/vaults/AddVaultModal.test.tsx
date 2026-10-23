import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MockIpaServer, mockIpaServer, showOutput } from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import AddVaultModal from "src/components/modals/VaultModals/AddVaultModal";
import { createFakeKra } from "./fakeKra";
import fixtures from "./vaultCryptoFixtures.json";
import {
  base64Decode,
  decryptVaultPayload,
  utf8Encode,
} from "src/utils/vaultCrypto";

let server: MockIpaServer;
afterEach(() => {
  cleanup();
  server.restore();
});

const addHandler = vi.fn((args: unknown[], options: Record<string, unknown>) =>
  showOutput(
    {
      cn: args,
      ipavaulttype: [options.ipavaulttype],
      ...(options.shared ? { shared: true } : {}),
    },
    String(args[0])
  )
);

const setup = (scope: "my" | "user" | "service" | "shared" = "shared") => {
  const kra = createFakeKra();
  server = mockIpaServer({
    handlers: {
      ...kra.handlers,
      vault_add_internal: addHandler,
      user_find: () => ({ result: [], count: 0, truncated: false }),
      service_find: () => ({ result: [], count: 0, truncated: false }),
    },
  });
  const onRefresh = vi.fn();
  const onClose = vi.fn();
  renderWithProviders(
    <AddVaultModal
      isOpen
      onClose={onClose}
      title="Add vault"
      onRefresh={onRefresh}
      scope={scope}
      isSelfService={false}
    />,
    { route: "/shared-vaults", metadata: adminMetadata() }
  );
  return { kra, onRefresh, onClose, user: userEvent.setup() };
};

describe("Add vault dialog", { timeout: 30000 }, () => {
  it("adds a standard shared vault and archives an empty secret", async () => {
    const { kra, onRefresh, user } = setup("shared");
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("radio", { name: "Shared" })).toBeChecked();
    await user.type(
      within(dialog).getByRole("textbox", { name: /Vault name/ }),
      "s1"
    );
    await user.type(
      within(dialog).getByRole("textbox", { name: "Description" }),
      "team"
    );
    await user.click(within(dialog).getByRole("button", { name: "Add" }));

    expect(await screen.findByText('Vault "s1" added')).toBeInTheDocument();
    const add = server.callsOf("vault_add_internal")[0];
    expect(add.args).toEqual(["s1"]);
    expect(add.options).toEqual({
      shared: true,
      ipavaulttype: "standard",
      description: "team",
      version: "2.257",
    });
    // like `ipa vault-add`: empty secret archived (PKCS#1 v1.5 transport)
    const archive = server.callsOf("vault_archive_internal")[0];
    expect(archive.options).toMatchObject({
      shared: true,
      wrapping_algo: "aes-128-cbc",
    });
    expect(
      base64Decode(
        (archive.options.session_key as { __base64__: string }).__base64__
      ).length
    ).toBe(256);
    expect(kra.paddings).toEqual(["pkcs1v15"]);
    expect(JSON.parse(kra.stored.get("shared/s1")!)).toEqual({ data: "" });
    expect(onRefresh).toHaveBeenCalled();
  });

  it("adds a symmetric user vault with a random salt and the password", async () => {
    const { kra, user } = setup("user");
    const dialog = await screen.findByRole("dialog");
    await user.type(
      within(dialog).getByRole("combobox", { name: "User" }),
      "jdoe"
    );
    await user.type(
      within(dialog).getByRole("textbox", { name: /Vault name/ }),
      "sym"
    );
    await user.click(within(dialog).getByRole("radio", { name: "Symmetric" }));
    const add = within(dialog).getByRole("button", { name: "Add" });
    await user.type(within(dialog).getByLabelText(/Vault password/), "pw1");
    await user.type(within(dialog).getByLabelText(/Verify password/), "pw2");
    expect(
      within(dialog).getByText("The passwords do not match.")
    ).toBeInTheDocument();
    expect(add).toBeDisabled();
    await user.clear(within(dialog).getByLabelText(/Verify password/));
    await user.type(within(dialog).getByLabelText(/Verify password/), "pw1");
    await user.click(add);

    expect(await screen.findByText('Vault "sym" added')).toBeInTheDocument();
    const call = server.callsOf("vault_add_internal")[0];
    expect(call.options).toMatchObject({
      username: "jdoe",
      ipavaulttype: "symmetric",
    });
    const salt = base64Decode(
      (call.options.ipavaultsalt as { __base64__: string }).__base64__
    );
    expect(salt.length).toBe(16);
    // the stored empty secret opens with the password and the salt
    const stored = kra.stored.get("user:jdoe/sym")!;
    await expect(
      decryptVaultPayload({ type: "symmetric", salt }, utf8Encode(stored), {
        password: "pw1",
      })
    ).resolves.toEqual(new Uint8Array(0));
  });

  it("adds an asymmetric vault with a validated public key", async () => {
    const { kra, user } = setup("service");
    const dialog = await screen.findByRole("dialog");
    await user.type(
      within(dialog).getByRole("combobox", { name: "Service" }),
      "HTTP/web.ipa.test@IPA.TEST"
    );
    await user.type(
      within(dialog).getByRole("textbox", { name: /Vault name/ }),
      "asym"
    );
    await user.click(within(dialog).getByRole("radio", { name: "Asymmetric" }));
    const keyInput = within(dialog).getByRole("textbox", {
      name: "Public key",
    });

    // a private key is refused before anything is sent
    await user.click(keyInput);
    await user.paste(fixtures.asymmetric.private_pkcs8_pem);
    await user.click(within(dialog).getByRole("button", { name: "Add" }));
    expect(
      await within(dialog).findByText(/This is a private key/)
    ).toBeInTheDocument();
    expect(server.callsOf("vault_add_internal")).toHaveLength(0);

    await user.clear(keyInput);
    await user.click(keyInput);
    await user.paste(fixtures.asymmetric.public_pem);
    await user.click(within(dialog).getByRole("button", { name: "Add" }));
    expect(await screen.findByText('Vault "asym" added')).toBeInTheDocument();
    const call = server.callsOf("vault_add_internal")[0];
    expect(call.options).toMatchObject({
      service: "HTTP/web.ipa.test@IPA.TEST",
      ipavaulttype: "asymmetric",
    });
    const pem = new TextDecoder().decode(
      base64Decode(
        (call.options.ipavaultpublickey as { __base64__: string }).__base64__
      )
    );
    expect(pem).toBe(fixtures.asymmetric.public_pem);
    const stored = JSON.parse(
      kra.stored.get("service:HTTP/web.ipa.test@IPA.TEST/asym")!
    );
    expect(Object.keys(stored).sort()).toEqual(["data", "encrypted_key"]);
  });

  it("validates the vault name", async () => {
    const { user } = setup("shared");
    const dialog = await screen.findByRole("dialog");
    await user.type(
      within(dialog).getByRole("textbox", { name: /Vault name/ }),
      "bad name"
    );
    expect(
      within(dialog).getByText(/Use only letters, numbers/)
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(within(dialog).getByRole("button", { name: "Add" })).toBeDisabled()
    );
  });
});
