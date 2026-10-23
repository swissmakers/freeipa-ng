/**
 * RADIUS server details (legacy radiusproxy.js details facet with the
 * "change secret" action).
 */
import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import {
  cleanup,
  configure,
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { Route, Routes } from "react-router";
import {
  mockIpaServer,
  MockIpaServer,
  RecordedCall,
  rpcError,
  RpcHandler,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import RadiusServerDetails from "src/pages/RadiusServers/RadiusServerDetails";
import { RADIUS_SERVER } from "./fixtures";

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
  radiusproxy_show: ([cn]) => showOutput(RADIUS_SERVER, cn as string),
  radiusproxy_mod: ([cn]) => showOutput(RADIUS_SERVER, cn as string),
  ...overrides,
});

const renderPage = (cn = "radius1") =>
  renderWithProviders(
    <Routes>
      <Route path="/radius-servers/:cn" element={<RadiusServerDetails />} />
      <Route path="/radius-servers" element={<div>radius list</div>} />
    </Routes>,
    { route: "/radius-servers/" + cn, metadata: adminMetadata() }
  );

const sentOptions = (call: RecordedCall) => {
  const options = { ...call.options };
  delete options.version;
  return options;
};

const input = (label: string) =>
  screen.getByLabelText(new RegExp("^" + label), {
    selector: "input,textarea",
  }) as HTMLInputElement | HTMLTextAreaElement;

const waitForForm = () =>
  waitFor(() => expect(input("Server").value).toBe("radius.example.test"));

describe("RadiusServerDetails", { timeout: 40000 }, () => {
  it("shows the settings without the secret", async () => {
    server = mockIpaServer({ handlers: handlers() });
    renderPage();

    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "RADIUS server:radius1"
    );
    await waitForForm();
    expect(input("RADIUS proxy server name").value).toBe("radius1");
    expect(input("RADIUS proxy server name")).toHaveAttribute("readonly");
    expect(input("Description").value).toBe("Main");
    expect(input("Timeout").value).toBe("5");
    expect(input("Retries").value).toBe("");
    expect(document.body.innerHTML).not.toContain("U2VjcmV0MTIz");
    expect(document.body.innerHTML).not.toContain("Secret123");

    const show = server.callsOf("radiusproxy_show")[0];
    expect(show.args).toEqual(["radius1"]);
    expect(show.options).toEqual(
      expect.objectContaining({ all: true, rights: true })
    );
    expect(
      screen.getByRole("link", { name: "RADIUS servers" })
    ).toHaveAttribute("href", "/radius-servers");
  });

  it("saves the changed attributes with radiusproxy_mod", async () => {
    server = mockIpaServer({ handlers: handlers() });
    renderPage();
    await waitForForm();

    fireEvent.change(input("Retries"), { target: { value: "3" } });
    fireEvent.change(input("User attribute"), { target: { value: "mail" } });
    fireEvent.change(input("Timeout"), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() =>
      expect(server!.callsOf("radiusproxy_mod")).toHaveLength(1)
    );
    const mod = server.callsOf("radiusproxy_mod")[0];
    expect(mod.args).toEqual(["radius1"]);
    expect(sentOptions(mod)).toEqual({
      ipatokenradiusretries: "3",
      ipatokenusermapattribute: "mail",
      ipatokenradiustimeout: "",
    });
    expect(
      await screen.findByText('RADIUS server "radius1" modified')
    ).toBeInTheDocument();
  });

  it("requires the server and whole numbers", async () => {
    server = mockIpaServer({ handlers: handlers() });
    renderPage();
    await waitForForm();

    fireEvent.change(input("Server"), { target: { value: " " } });
    expect(screen.getByText("This field is required.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();

    fireEvent.change(input("Server"), { target: { value: "r2.example.test" } });
    fireEvent.change(input("Timeout"), { target: { value: "five" } });
    expect(
      screen.getByText("Enter a whole number (0 or greater).")
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("changes the secret after confirmation", async () => {
    server = mockIpaServer({ handlers: handlers() });
    renderPage();
    await waitForForm();

    fireEvent.click(screen.getByRole("button", { name: "More actions" }));
    fireEvent.click(
      await screen.findByRole("menuitem", { name: "Change secret" })
    );
    const modal = await screen.findByRole("dialog");
    const save = within(modal).getByRole("button", { name: "Save" });
    expect(save).toBeDisabled();

    fireEvent.change(within(modal).getByLabelText(/^New secret/), {
      target: { value: "NewSecret1" },
    });
    fireEvent.change(within(modal).getByLabelText(/^Verify secret/), {
      target: { value: "NewSecret2" },
    });
    expect(
      within(modal).getByText("The secrets do not match.")
    ).toBeInTheDocument();
    expect(save).toBeDisabled();

    fireEvent.change(within(modal).getByLabelText(/^Verify secret/), {
      target: { value: "NewSecret1" },
    });
    fireEvent.click(save);

    await waitFor(() =>
      expect(server!.callsOf("radiusproxy_mod")).toHaveLength(1)
    );
    expect(sentOptions(server.callsOf("radiusproxy_mod")[0])).toEqual({
      ipatokenradiussecret: "NewSecret1",
    });
    expect(
      await screen.findByText('Secret of RADIUS server "radius1" changed')
    ).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("keeps the secret dialog open on a server error", async () => {
    server = mockIpaServer({
      handlers: handlers({
        radiusproxy_mod: () =>
          rpcError(2100, "ACIError", "Insufficient access: no write access"),
      }),
    });
    renderPage();
    await waitForForm();

    fireEvent.click(screen.getByRole("button", { name: "More actions" }));
    fireEvent.click(
      await screen.findByRole("menuitem", { name: "Change secret" })
    );
    const modal = await screen.findByRole("dialog");
    fireEvent.change(within(modal).getByLabelText(/^New secret/), {
      target: { value: "x" },
    });
    fireEvent.change(within(modal).getByLabelText(/^Verify secret/), {
      target: { value: "x" },
    });
    fireEvent.click(within(modal).getByRole("button", { name: "Save" }));
    expect(
      await within(modal).findByText("Insufficient access: no write access")
    ).toBeInTheDocument();
  });

  it("deletes the server and returns to the list", async () => {
    server = mockIpaServer({
      handlers: handlers({
        radiusproxy_del: () => ({
          result: { failed: [] },
          value: ["radius1"],
          summary: "Deleted",
        }),
      }),
    });
    renderPage();
    await waitForForm();

    fireEvent.click(screen.getByRole("button", { name: "More actions" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Delete" }));
    const modal = await screen.findByRole("dialog");
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));

    expect(await screen.findByText("radius list")).toBeInTheDocument();
    expect(server.callsOf("radiusproxy_del")[0].args).toEqual(["radius1"]);
    expect(
      await screen.findByText('RADIUS server "radius1" deleted')
    ).toBeInTheDocument();
  });

  it("shows a not-found state", async () => {
    server = mockIpaServer({
      handlers: handlers({
        radiusproxy_show: () =>
          rpcError(4001, "NotFound", "nope: RADIUS proxy server not found"),
      }),
    });
    renderPage("nope");
    expect(
      await screen.findByText("RADIUS server not found")
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Back to RADIUS servers" })
    ).toHaveAttribute("href", "/radius-servers");
  });
});
