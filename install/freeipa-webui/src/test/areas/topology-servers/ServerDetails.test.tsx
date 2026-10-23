import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import {
  cleanup,
  fireEvent,
  screen,
  waitFor,
  within,
  configure,
} from "@testing-library/react";
import { Route, Routes } from "react-router";
import {
  findOutput,
  mockIpaServer,
  MockIpaServer,
  RpcHandler,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { renderWithProviders } from "src/test/render";
import ServerDetails from "src/pages/Servers/ServerDetails";
import {
  configShow,
  LOCAL_HOST,
  locationFind,
  metadata,
  roleEntries,
  SERVERS,
} from "./fixtures";

// The whole suite runs in parallel: allow slow renders and requests
configure({ asyncUtilTimeout: 10000 });

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const handlers = (
  overrides: Record<string, RpcHandler> = {}
): Record<string, RpcHandler> => ({
  server_show: ([cn]) =>
    cn === LOCAL_HOST
      ? showOutput(SERVERS[0], LOCAL_HOST)
      : rpcError(4001, "NotFound", `${cn}: server not found`),
  server_role_find: (_args, options) =>
    findOutput(roleEntries(options.server_server as string)),
  config_show: () => configShow(),
  location_find: () => locationFind([["prague"], ["berlin"]]),
  server_find: () => findOutput(SERVERS),
  ...overrides,
});

const renderPage = (cn = LOCAL_HOST) =>
  renderWithProviders(
    <Routes>
      <Route path="/servers/:cn" element={<ServerDetails />} />
      <Route path="/servers" element={<div>servers list</div>} />
    </Routes>,
    { route: "/servers/" + cn, metadata: metadata() }
  );

const openKebabItem = async (dataCy: string) => {
  // the toolbar appears once the server is loaded
  const kebab = await waitFor(() => {
    const el = document.querySelector("[data-cy='server-kebab']");
    expect(el).not.toBeNull();
    return el as HTMLButtonElement;
  });
  fireEvent.click(kebab);
  const item = await waitFor(() => {
    const el = document.querySelector(`[data-cy='${dataCy}'] button`);
    expect(el).not.toBeNull();
    return el as HTMLButtonElement;
  });
  fireEvent.click(item);
};

describe("ServerDetails", { timeout: 30000 }, () => {
  it("shows details, state, role attributes and the roles of the server", async () => {
    server = mockIpaServer({ handlers: handlers() });
    renderPage();

    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      LOCAL_HOST
    );
    await waitFor(() =>
      expect(
        document.querySelector("[data-cy='server-details-suffixes']")
      ).toHaveTextContent("domain, ca")
    );
    await waitFor(() =>
      expect(
        document.querySelector("[data-cy='server-details-ca-renewal-master']")
      ).toHaveTextContent("Yes")
    );
    expect(
      document.querySelector("[data-cy='server-details-dnssec-key-master']")
    ).toHaveTextContent("No");
    expect(
      document.querySelector("[data-cy='server-details-state']")
    ).toHaveTextContent("Enabled");

    // location select and weight start from the server
    const select = screen.getByLabelText("Location") as HTMLSelectElement;
    await waitFor(() => expect(select.value).toBe("prague"));
    expect(
      (screen.getByLabelText("Service weight") as HTMLInputElement).value
    ).toBe("50");

    // all roles incl. IPA master with their status
    const roles = document.querySelector(
      "[data-cy='server-roles-table']"
    ) as HTMLElement;
    await waitFor(() =>
      expect(within(roles).getByText("IPA master")).toBeInTheDocument()
    );
    expect(
      document.querySelector("[data-cy='table-row-AD trust agent-status']")
    ).toHaveTextContent("Absent");
    const roleCall = server.callsOf("server_role_find")[0];
    expect(roleCall.options).toEqual(
      expect.objectContaining({
        server_server: LOCAL_HOST,
        include_master: true,
      })
    );
    // location selector uses the configured search size limit
    expect(server.callsOf("location_find")[0].options.sizelimit).toBe(100);
  });

  it("saves location and weight with server_mod and shows the server's messages", async () => {
    server = mockIpaServer({
      handlers: handlers({
        server_mod: ([cn]) => ({
          ...showOutput(SERVERS[0], cn as string),
          messages: [
            {
              type: "warning",
              name: "ServiceRestartRequired",
              message:
                "Service named.service requires restart on IPA server ipa1.ipa.test to apply configuration changes.",
              code: 13025,
            },
          ],
        }),
      }),
    });
    renderPage();

    const select = (await screen.findByLabelText(
      "Location"
    )) as HTMLSelectElement;
    await waitFor(() => expect(select.value).toBe("prague"));
    const save = document.querySelector(
      "[data-cy='server-button-save']"
    ) as HTMLButtonElement;
    expect(save).toBeDisabled();

    fireEvent.change(select, { target: { value: "berlin" } });
    fireEvent.change(screen.getByLabelText("Service weight"), {
      target: { value: "200" },
    });
    expect(save).toBeEnabled();
    fireEvent.click(save);

    await waitFor(() => expect(server!.callsOf("server_mod")).toHaveLength(1));
    const call = server.callsOf("server_mod")[0];
    expect(call.args).toEqual([LOCAL_HOST]);
    expect(call.options).toEqual({
      ipalocation_location: "berlin",
      ipaserviceweight: 200,
      version: "2.257",
    });
    expect(
      await screen.findByText(/Service named.service requires restart/)
    ).toBeInTheDocument();
    expect(
      await screen.findByText("IPA server ipa1.ipa.test modified")
    ).toBeInTheDocument();
  });

  it("removes the location and resets the weight with empty values", async () => {
    server = mockIpaServer({
      handlers: handlers({
        server_mod: ([cn]) => showOutput(SERVERS[1], cn as string),
      }),
    });
    renderPage();
    const select = (await screen.findByLabelText(
      "Location"
    )) as HTMLSelectElement;
    await waitFor(() => expect(select.value).toBe("prague"));
    fireEvent.change(select, { target: { value: "" } });
    fireEvent.change(screen.getByLabelText("Service weight"), {
      target: { value: "" },
    });
    fireEvent.click(document.querySelector("[data-cy='server-button-save']")!);
    await waitFor(() => expect(server!.callsOf("server_mod")).toHaveLength(1));
    expect(server.callsOf("server_mod")[0].options).toEqual(
      expect.objectContaining({
        ipalocation_location: "",
        ipaserviceweight: "",
      })
    );
  });

  it("rejects an invalid weight and reverts changes", async () => {
    server = mockIpaServer({ handlers: handlers() });
    renderPage();
    const weight = (await screen.findByLabelText(
      "Service weight"
    )) as HTMLInputElement;
    await waitFor(() => expect(weight.value).toBe("50"));
    fireEvent.change(weight, { target: { value: "70000" } });
    expect(
      screen.getByText("Enter a whole number from 0 to 65535.")
    ).toBeInTheDocument();
    expect(
      document.querySelector("[data-cy='server-button-save']")
    ).toBeDisabled();
    fireEvent.click(
      document.querySelector("[data-cy='server-button-revert']")!
    );
    expect(weight.value).toBe("50");
  });

  it("deletes the server with the selected server_del flags", async () => {
    server = mockIpaServer({
      handlers: handlers({
        server_del: () => ({
          result: { failed: [] },
          value: ["ipa1.ipa.test"],
          summary: 'Deleted IPA server "ipa1.ipa.test"',
          messages: [
            {
              type: "warning",
              name: "ServerRemovalWarning",
              message: "Ignoring topology connectivity errors.",
            },
          ],
        }),
      }),
    });
    renderPage();
    await screen.findByRole("heading", { level: 1 });
    await openKebabItem("server-kebab-delete");
    const modal = await screen.findByRole("dialog");
    expect(
      within(modal).getByText("Delete the IPA server ipa1.ipa.test?")
    ).toBeInTheDocument();
    fireEvent.click(within(modal).getByLabelText("Ignore topology errors"));
    fireEvent.click(within(modal).getByLabelText("Force server removal"));
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));

    await waitFor(() => expect(server!.callsOf("server_del")).toHaveLength(1));
    const call = server.callsOf("server_del")[0];
    expect(call.args).toEqual([LOCAL_HOST]);
    expect(call.options).toEqual({
      ignore_topology_disconnect: true,
      force: true,
      version: "2.257",
    });
    expect(await screen.findByText("servers list")).toBeInTheDocument();
    expect(
      await screen.findByText("Ignoring topology connectivity errors.")
    ).toBeInTheDocument();
  });

  it("keeps the delete dialog open with the server's reason when server_del fails", async () => {
    server = mockIpaServer({
      handlers: handlers({
        server_del: () =>
          rpcError(
            4033,
            "ServerRemovalError",
            "Server removal aborted: Deleting this server is not allowed as it would leave your installation without a CA."
          ),
      }),
    });
    renderPage();
    await screen.findByRole("heading", { level: 1 });
    await openKebabItem("server-kebab-delete");
    const modal = await screen.findByRole("dialog");
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));
    expect(await within(modal).findByText(/without a CA/)).toBeInTheDocument();
    expect(server.callsOf("server_del")[0].options).toEqual({
      version: "2.257",
    });
  });

  it("hides an enabled server with server_state", async () => {
    server = mockIpaServer({
      handlers: handlers({
        server_state: ([cn]) => ({ result: true, value: cn, summary: "ok" }),
      }),
    });
    renderPage();
    await waitFor(() =>
      expect(
        document.querySelector("[data-cy='server-details-state']")
      ).toHaveTextContent("Enabled")
    );
    await openKebabItem("server-kebab-hide");
    const modal = await screen.findByRole("dialog");
    fireEvent.click(within(modal).getByRole("button", { name: "Hide" }));
    await waitFor(() =>
      expect(server!.callsOf("server_state")).toHaveLength(1)
    );
    expect(server.callsOf("server_state")[0].args).toEqual([LOCAL_HOST]);
    expect(server.callsOf("server_state")[0].options.state).toBe("hidden");
    expect(
      await screen.findByText("IPA server ipa1.ipa.test is now hidden")
    ).toBeInTheDocument();
  });

  it("unhides a hidden server; the server's refusal is shown", async () => {
    server = mockIpaServer({
      handlers: handlers({
        server_role_find: (_args, options) =>
          findOutput(roleEntries(options.server_server as string, true)),
        server_state: () =>
          rpcError(
            3009,
            "ValidationError",
            "invalid 'ipa1.ipa.test': Cannot hide CA renewal master."
          ),
      }),
    });
    renderPage();
    await waitFor(() =>
      expect(
        document.querySelector("[data-cy='server-details-state']")
      ).toHaveTextContent("Hidden")
    );
    fireEvent.click(document.querySelector("[data-cy='server-kebab']")!);
    await waitFor(() =>
      expect(
        document.querySelector("[data-cy='server-kebab-hide'] button")
      ).toBeDisabled()
    );
    fireEvent.click(
      document.querySelector("[data-cy='server-kebab-unhide'] button")!
    );
    const modal = await screen.findByRole("dialog");
    fireEvent.click(within(modal).getByRole("button", { name: "Unhide" }));
    await waitFor(() =>
      expect(server!.callsOf("server_state")).toHaveLength(1)
    );
    expect(server.callsOf("server_state")[0].options.state).toBe("enabled");
    expect(
      await within(modal).findByText(/Cannot hide CA renewal master/)
    ).toBeInTheDocument();
  });

  it("runs server_conncheck from the local server and shows the output", async () => {
    server = mockIpaServer({
      handlers: handlers({
        server_conncheck: ([cn]) => ({
          result: true,
          value: cn,
          messages: [
            {
              type: "info",
              name: "ExternalCommandOutput",
              message:
                "Check connection from master to remote replica 'ipa2.ipa.test':",
            },
            {
              type: "info",
              name: "ExternalCommandOutput",
              message: "   Directory Service: Unsecure port (389): OK",
            },
          ],
        }),
      }),
    });
    renderPage();
    await screen.findByRole("heading", { level: 1 });
    await openKebabItem("server-kebab-conncheck");
    const modal = await screen.findByRole("dialog");
    expect(
      (within(modal).getByLabelText("From") as HTMLInputElement).value
    ).toBe(LOCAL_HOST);
    const to = within(modal).getByLabelText(/To server/) as HTMLSelectElement;
    await waitFor(() =>
      expect(within(to).getByText("ipa2.ipa.test")).toBeInTheDocument()
    );
    fireEvent.change(to, { target: { value: "ipa2.ipa.test" } });
    fireEvent.click(within(modal).getByRole("button", { name: "Check" }));

    expect(
      await within(modal).findByText("Connection to ipa2.ipa.test succeeded")
    ).toBeInTheDocument();
    expect(
      document.querySelector("[data-cy='conncheck-modal-output']")
    ).toHaveTextContent("Unsecure port (389): OK");
    expect(server.callsOf("server_conncheck")[0].args).toEqual([
      LOCAL_HOST,
      "ipa2.ipa.test",
    ]);
  });

  it("shows a not-found page for an unknown server", async () => {
    server = mockIpaServer({ handlers: handlers() });
    renderPage("gone.ipa.test");
    expect(await screen.findByText("IPA server not found")).toBeInTheDocument();
    expect(
      screen.getByText("The IPA server gone.ipa.test does not exist.")
    ).toBeInTheDocument();
  });
});
