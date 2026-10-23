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
import Locations from "src/pages/Locations/Locations";
import LocationDetails from "src/pages/Locations/LocationDetails";
import { LOCAL_HOST, locationFind, metadata, serverEntry } from "./fixtures";

// The whole suite runs in parallel: allow slow renders and requests
configure({ asyncUtilTimeout: 10000 });

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const renderPage = (route: string) =>
  renderWithProviders(
    <Routes>
      <Route path="/locations" element={<Locations />} />
      <Route path="/locations/:idnsname" element={<LocationDetails />} />
    </Routes>,
    { route, metadata: metadata() }
  );

// location_show of "prague" (two servers, ipa1 is a DNS server)
const pragueShow = (extra: Record<string, unknown> = {}) => ({
  ...showOutput(
    {
      idnsname: [{ __dns_name__: "prague" }],
      description: ["Prague office"],
      servers_server: [LOCAL_HOST, "ipa2.ipa.test"],
      dns_server: [LOCAL_HOST],
      dn: "idnsname=prague,cn=locations,cn=etc,dc=ipa,dc=test",
    },
    "prague"
  ),
  servers: {
    [LOCAL_HOST]: {
      cn: [LOCAL_HOST],
      ipaserviceweight: ["300"],
      enabled_role_servrole: ["DNS server", "IPA master"],
      service_relative_weight: ["75.0%"],
    },
    "ipa2.ipa.test": {
      cn: ["ipa2.ipa.test"],
      ipaserviceweight: ["100"],
      service_relative_weight: ["25.0%"],
    },
  },
  ...extra,
});

describe("Locations", { timeout: 30000 }, () => {
  it("lists locations with all entries (sizelimit 0)", async () => {
    server = mockIpaServer({
      handlers: {
        location_find: () =>
          locationFind([["prague", "Prague office"], ["berlin"]]),
      },
    });
    renderPage("/locations");
    expect(await screen.findByText("prague")).toBeInTheDocument();
    expect(screen.getByText("Prague office")).toBeInTheDocument();
    expect(server.callsOf("location_find")[0].options.sizelimit).toBe(0);
    expect(server.callsOf("location_find")[0].args).toEqual([""]);
  });

  it("adds a location with description", async () => {
    let names: [string, string?][] = [["berlin"]];
    server = mockIpaServer({
      handlers: {
        location_find: () => locationFind(names),
        location_add: ([name], options) => {
          names = [...names, [name as string, options.description as string]];
          return showOutput(
            { idnsname: [{ __dns_name__: name }] },
            name as string
          );
        },
      },
    });
    renderPage("/locations");
    await screen.findByText("berlin");
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    const modal = await screen.findByRole("dialog");
    fireEvent.change(within(modal).getByLabelText(/Location name/), {
      target: { value: "zurich" },
    });
    fireEvent.change(within(modal).getByLabelText("Description"), {
      target: { value: "Zurich office" },
    });
    fireEvent.click(within(modal).getByRole("button", { name: "Add" }));

    await waitFor(() =>
      expect(server!.callsOf("location_add")).toHaveLength(1)
    );
    const call = server.callsOf("location_add")[0];
    expect(call.args).toEqual(["zurich"]);
    expect(call.options.description).toBe("Zurich office");
    expect(
      await screen.findByText("IPA location zurich added")
    ).toBeInTheDocument();
    // the list is refreshed through the cache tags
    expect(await screen.findByText("Zurich office")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("shows why a location cannot be added and keeps the dialog", async () => {
    server = mockIpaServer({
      handlers: {
        location_find: () => locationFind([]),
        location_add: () =>
          rpcError(
            4002,
            "DuplicateEntry",
            'IPA location with name "x" already exists'
          ),
      },
    });
    renderPage("/locations");
    expect(
      await screen.findByText("No IPA locations found")
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    const modal = await screen.findByRole("dialog");
    const name = within(modal).getByLabelText(/Location name/);
    fireEvent.change(name, { target: { value: "bad name" } });
    expect(within(modal).getByRole("button", { name: "Add" })).toBeDisabled();
    fireEvent.change(name, { target: { value: "x" } });
    fireEvent.click(within(modal).getByRole("button", { name: "Add" }));
    expect(
      await within(modal).findByText(/already exists/)
    ).toBeInTheDocument();
  });

  it("deletes the selected locations in one batch and reports failures", async () => {
    server = mockIpaServer({
      handlers: {
        location_find: () => locationFind([["prague"], ["berlin"]]),
        location_del: ([name]) =>
          name === "prague"
            ? rpcError(
                4307,
                "DependentEntry",
                "prague cannot be deleted because IPA Server ipa1.ipa.test requires it"
              )
            : { result: { failed: [] }, value: [name], summary: "deleted" },
      },
    });
    renderPage("/locations");
    await screen.findByText("prague");
    const deleteButton = screen.getByRole("button", { name: "Delete" });
    expect(deleteButton).toBeDisabled();
    fireEvent.click(screen.getByLabelText("Select prague"));
    fireEvent.click(screen.getByLabelText("Select berlin"));
    fireEvent.click(deleteButton);

    const modal = await screen.findByRole("dialog");
    expect(
      within(modal).getByText("Delete these 2 IPA locations?")
    ).toBeInTheDocument();
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));
    expect(
      await within(modal).findByText(/IPA Server ipa1.ipa.test requires it/)
    ).toBeInTheDocument();
    expect(await screen.findByText("IPA location deleted")).toBeInTheDocument();

    const batch = server.callsOf("batch")[0];
    expect(batch).toBeDefined();
    expect(server.callsOf("location_del").map((c) => c.args)).toEqual([
      ["prague"],
      ["berlin"],
    ]);
    expect(server.callsOf("location_del").every((c) => c.inBatch)).toBe(true);
  });
});

describe("LocationDetails", { timeout: 30000 }, () => {
  const detailHandlers = (
    overrides: Record<string, RpcHandler> = {}
  ): Record<string, RpcHandler> => ({
    location_show: ([name]) =>
      name === "prague"
        ? pragueShow()
        : rpcError(4001, "NotFound", `${name}: IPA location not found`),
    ...overrides,
  });

  it("shows the servers with weight and relative weight, and DNS servers", async () => {
    server = mockIpaServer({ handlers: detailHandlers() });
    renderPage("/locations/prague");
    expect(await screen.findByText("ipa2.ipa.test")).toBeInTheDocument();
    expect(
      document.querySelector(
        `[data-cy='table-row-${LOCAL_HOST}-ipaserviceweight']`
      )
    ).toHaveTextContent("300");
    expect(
      document.querySelector(
        `[data-cy='table-row-${LOCAL_HOST}-service_relative_weight']`
      )
    ).toHaveTextContent("75.0%");
    expect(
      document.querySelector("[data-cy='location-dns-servers']")
    ).toHaveTextContent(LOCAL_HOST);
    expect(
      (screen.getByLabelText("Description") as HTMLTextAreaElement).value
    ).toBe("Prague office");
  });

  it("shows the location warning of the server (no DNS server)", async () => {
    server = mockIpaServer({
      handlers: detailHandlers({
        location_show: () =>
          pragueShow({
            messages: [
              {
                type: "warning",
                name: "LocationWithoutDNSServer",
                message:
                  "No DNS servers in IPA location prague. Without DNS servers location is not working as expected.",
              },
            ],
          }),
      }),
    });
    renderPage("/locations/prague");
    expect(
      await screen.findByText(/No DNS servers in IPA location prague/)
    ).toBeInTheDocument();
  });

  it("saves the description with location_mod", async () => {
    server = mockIpaServer({
      handlers: detailHandlers({
        location_mod: ([name]) =>
          showOutput({ idnsname: [{ __dns_name__: name }] }, name as string),
      }),
    });
    renderPage("/locations/prague");
    const description = (await screen.findByLabelText(
      "Description"
    )) as HTMLTextAreaElement;
    await waitFor(() => expect(description.value).toBe("Prague office"));
    fireEvent.change(description, { target: { value: "" } });
    fireEvent.click(
      document.querySelector("[data-cy='location-button-save']")!
    );
    await waitFor(() =>
      expect(server!.callsOf("location_mod")).toHaveLength(1)
    );
    expect(server.callsOf("location_mod")[0].args).toEqual(["prague"]);
    expect(server.callsOf("location_mod")[0].options.description).toBe("");
    expect(
      await screen.findByText("IPA location prague modified")
    ).toBeInTheDocument();
  });

  it("adds a server to the location with server_mod --location", async () => {
    server = mockIpaServer({
      handlers: detailHandlers({
        server_find: () => findOutput([serverEntry("ipa3.ipa.test")]),
        server_mod: ([cn]) =>
          showOutput(serverEntry(cn as string), cn as string),
      }),
    });
    renderPage("/locations/prague");
    await screen.findByText("ipa2.ipa.test");
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    const modal = await screen.findByRole("dialog");
    const select = within(modal).getByLabelText(
      /IPA server/
    ) as HTMLSelectElement;
    await waitFor(() =>
      expect(within(select).getByText("ipa3.ipa.test")).toBeInTheDocument()
    );
    const find = server.callsOf("server_find")[0];
    expect(find.options.not_in_location).toEqual(["prague"]);
    expect(find.options.sizelimit).toBe(100);

    fireEvent.change(select, { target: { value: "ipa3.ipa.test" } });
    fireEvent.change(within(modal).getByLabelText("Service weight"), {
      target: { value: "10" },
    });
    fireEvent.click(within(modal).getByRole("button", { name: "Add" }));
    await waitFor(() => expect(server!.callsOf("server_mod")).toHaveLength(1));
    expect(server.callsOf("server_mod")[0].args).toEqual(["ipa3.ipa.test"]);
    expect(server.callsOf("server_mod")[0].options).toEqual(
      expect.objectContaining({
        ipalocation_location: "prague",
        ipaserviceweight: 10,
      })
    );
    expect(
      await screen.findByText("IPA server ipa3.ipa.test added to prague")
    ).toBeInTheDocument();
  });

  it("removes servers from the location (server_mod --location='')", async () => {
    server = mockIpaServer({
      handlers: detailHandlers({
        server_mod: ([cn]) =>
          showOutput(serverEntry(cn as string), cn as string),
      }),
    });
    renderPage("/locations/prague");
    await screen.findByText("ipa2.ipa.test");
    fireEvent.click(screen.getByLabelText("Select ipa2.ipa.test"));
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    const modal = await screen.findByRole("dialog");
    fireEvent.click(within(modal).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(server!.callsOf("server_mod")).toHaveLength(1));
    const call = server.callsOf("server_mod")[0];
    expect(call.inBatch).toBe(true);
    expect(call.args).toEqual(["ipa2.ipa.test"]);
    expect(call.options.ipalocation_location).toBe("");
    expect(
      await screen.findByText("IPA server removed from the location")
    ).toBeInTheDocument();
  });

  it("shows not found for an unknown location", async () => {
    server = mockIpaServer({ handlers: detailHandlers() });
    renderPage("/locations/nowhere");
    expect(
      await screen.findByText("IPA location not found")
    ).toBeInTheDocument();
  });
});
