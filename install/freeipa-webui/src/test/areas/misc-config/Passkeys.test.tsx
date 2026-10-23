import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import {
  cleanup,
  configure,
  fireEvent,
  screen,
  waitFor,
} from "@testing-library/react";
import {
  mockIpaServer,
  MockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import PasskeyConfig from "src/pages/PasskeyConfig/PasskeyConfig";
import PasskeyMappings from "src/components/MiscConfig/PasskeyMappings";
import {
  PASSKEY_DISCOVERABLE,
  PASSKEY_KEY,
  PASSKEY_SERVER_SIDE,
} from "./fixtures";

configure({ asyncUtilTimeout: 10000 });

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const byCy = (value: string) =>
  document.querySelector(`[data-cy='${value}']`) as HTMLElement;

describe("PasskeyConfig", { timeout: 30000 }, () => {
  it("shows and saves iparequireuserverification", async () => {
    let required = true;
    server = mockIpaServer({
      handlers: {
        passkeyconfig_show: () =>
          showOutput({
            iparequireuserverification: [required],
            attributelevelrights: { iparequireuserverification: "rscwo" },
          }),
        passkeyconfig_mod: (_args, options) => {
          required = options.iparequireuserverification as boolean;
          return showOutput({ iparequireuserverification: [required] });
        },
      },
    });
    renderWithProviders(<PasskeyConfig />, {
      route: "/passkey-configuration",
      metadata: adminMetadata(),
    });

    const checkbox = await screen.findByRole("checkbox", {
      name: "Require user verification",
    });
    await waitFor(() => expect(checkbox).toBeChecked());
    expect(byCy("passkey-configuration-button-save")).toBeDisabled();

    fireEvent.click(checkbox);
    expect(checkbox).not.toBeChecked();
    expect(byCy("passkey-configuration-button-save")).toBeEnabled();
    fireEvent.click(byCy("passkey-configuration-button-save"));

    await waitFor(() =>
      expect(server!.callsOf("passkeyconfig_mod")).toHaveLength(1)
    );
    expect(server.callsOf("passkeyconfig_mod")[0].options).toMatchObject({
      iparequireuserverification: false,
    });
    expect(
      await screen.findByText("Passkey configuration updated")
    ).toBeInTheDocument();
    // reloaded from the server (tag invalidation)
    await waitFor(() =>
      expect(server!.callsOf("passkeyconfig_show").length).toBeGreaterThan(1)
    );
    await waitFor(() => expect(checkbox).not.toBeChecked());
  });

  it("reverts the local change", async () => {
    server = mockIpaServer({
      handlers: {
        passkeyconfig_show: () =>
          showOutput({ iparequireuserverification: ["FALSE"] }),
      },
    });
    renderWithProviders(<PasskeyConfig />, {
      route: "/passkey-configuration",
      metadata: adminMetadata(),
    });
    const checkbox = await screen.findByRole("checkbox", {
      name: "Require user verification",
    });
    fireEvent.click(checkbox);
    expect(checkbox).toBeChecked();
    fireEvent.click(byCy("passkey-configuration-button-revert"));
    expect(checkbox).not.toBeChecked();
    expect(
      await screen.findByText("Passkey configuration reverted")
    ).toBeInTheDocument();
  });

  it("is read-only without write rights", async () => {
    server = mockIpaServer({
      handlers: {
        passkeyconfig_show: () =>
          showOutput({
            iparequireuserverification: [true],
            attributelevelrights: { iparequireuserverification: "rsc" },
          }),
      },
    });
    renderWithProviders(<PasskeyConfig />, {
      route: "/passkey-configuration",
      metadata: adminMetadata(),
    });
    const checkbox = await screen.findByRole("checkbox", {
      name: "Require user verification",
    });
    await waitFor(() => expect(checkbox).toBeDisabled());
  });
});

describe("PasskeyMappings", { timeout: 30000 }, () => {
  it("lists mappings by credential ID and type", () => {
    server = mockIpaServer();
    renderWithProviders(
      <PasskeyMappings
        uid="jdoe"
        passkeys={[PASSKEY_SERVER_SIDE, PASSKEY_DISCOVERABLE]}
        from="active-users"
        dataCy="passkeys"
      />,
      { metadata: adminMetadata() }
    );
    expect(
      screen.getByText(
        "(server-side) ETK9zhIQE3urwRxDNmPQR6kSzSRbrv3Qs4tQAjVigNk="
      )
    ).toBeInTheDocument();
    expect(screen.getByText("(discoverable) AAECAwQ=")).toBeInTheDocument();
  });

  it("adds a mapping with user_add_passkey", async () => {
    server = mockIpaServer({
      handlers: {
        user_add_passkey: ([uid, keys]) =>
          showOutput({ uid: [uid], ipapasskey: keys }),
      },
    });
    renderWithProviders(
      <PasskeyMappings
        uid="jdoe"
        passkeys={[]}
        from="active-users"
        dataCy="passkeys"
      />,
      { metadata: adminMetadata() }
    );
    expect(screen.getByText("No passkeys")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Add passkey" }));
    const textarea = await screen.findByLabelText(/Passkey mapping/);

    fireEvent.change(textarea, { target: { value: "passkey:abc" } });
    expect(
      screen.getByText("This is not a valid passkey mapping.")
    ).toBeInTheDocument();
    expect(byCy("modal-button-add")).toBeDisabled();

    fireEvent.change(textarea, { target: { value: PASSKEY_SERVER_SIDE } });
    fireEvent.click(byCy("modal-button-add"));
    await waitFor(() =>
      expect(server!.callsOf("user_add_passkey")).toHaveLength(1)
    );
    expect(server.callsOf("user_add_passkey")[0].args).toEqual([
      "jdoe",
      [PASSKEY_SERVER_SIDE],
    ]);
    expect(
      await screen.findByText("Passkey added to jdoe")
    ).toBeInTheDocument();
  });

  it("keeps the dialog open with the server error", async () => {
    server = mockIpaServer({
      handlers: {
        stageuser_add_passkey: () =>
          rpcError(
            3009,
            "ValidationError",
            "invalid 'passkey': not a valid passkey mapping, invalid key"
          ),
      },
    });
    renderWithProviders(
      <PasskeyMappings
        uid="stage1"
        passkeys={[]}
        from="stage-users"
        dataCy="passkeys"
      />,
      { metadata: adminMetadata() }
    );
    fireEvent.click(screen.getByRole("button", { name: "Add passkey" }));
    fireEvent.change(await screen.findByLabelText(/Passkey mapping/), {
      target: { value: "passkey:AAAA," + PASSKEY_KEY.slice(4) },
    });
    fireEvent.click(byCy("modal-button-add"));
    expect(await screen.findByText(/invalid key/)).toBeInTheDocument();
    expect(server.callsOf("stageuser_add_passkey")).toHaveLength(1);
    expect(byCy("add-passkey-modal")).toBeInTheDocument();
  });

  it("removes a mapping after confirmation (stage user)", async () => {
    server = mockIpaServer({
      handlers: {
        stageuser_remove_passkey: ([uid]) =>
          showOutput({ uid: [uid], ipapasskey: [] }),
      },
    });
    renderWithProviders(
      <PasskeyMappings
        uid="stage1"
        passkeys={[PASSKEY_SERVER_SIDE]}
        from="stage-users"
        dataCy="passkeys"
      />,
      { metadata: adminMetadata() }
    );
    fireEvent.click(
      screen.getByRole("button", {
        name: "Remove passkey ETK9zhIQE3urwRxDNmPQR6kSzSRbrv3Qs4tQAjVigNk=",
      })
    );
    expect(
      await screen.findByText(
        "Do you want to remove passkey (server-side) ETK9zhIQE3urwRxDNmPQR6kSzSRbrv3Qs4tQAjVigNk=?"
      )
    ).toBeInTheDocument();
    fireEvent.click(byCy("modal-button-remove"));
    await waitFor(() =>
      expect(server!.callsOf("stageuser_remove_passkey")).toHaveLength(1)
    );
    expect(server.callsOf("stageuser_remove_passkey")[0].args).toEqual([
      "stage1",
      [PASSKEY_SERVER_SIDE],
    ]);
  });

  it("is read-only for preserved users", () => {
    server = mockIpaServer();
    renderWithProviders(
      <PasskeyMappings
        uid="old"
        passkeys={[PASSKEY_SERVER_SIDE]}
        from="preserved-users"
        dataCy="passkeys"
      />,
      { metadata: adminMetadata() }
    );
    expect(
      screen.queryByRole("button", { name: "Add passkey" })
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /Remove passkey/ })
    ).not.toBeInTheDocument();
  });
});
