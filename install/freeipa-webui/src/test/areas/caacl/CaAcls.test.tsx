import React from "react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  cleanup,
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { Route, Routes } from "react-router";
import CaAcls from "src/pages/CAACLs/CaAcls";
import { adminMetadata, renderWithProviders } from "src/test/render";
import {
  findOutput,
  MockIpaServer,
  mockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { i18n } from "src/i18n";

let server: MockIpaServer;

const ACLS = [
  {
    cn: ["acl-enabled"],
    description: ["first"],
    ipaenabledflag: [true],
  },
  {
    cn: ["acl-disabled"],
    description: ["second"],
    ipaenabledflag: [false],
  },
  {
    cn: ["hosts_services_caIPAserviceCert"],
    ipaenabledflag: ["TRUE"],
    hostcategory: ["all"],
  },
];

const defaultHandlers = {
  caacl_find: (args: unknown[]) => {
    const criteria = String(args[0] ?? "");
    return findOutput(
      ACLS.filter((acl) => acl.cn[0].includes(criteria)) as Record<
        string,
        unknown
      >[]
    );
  },
};

const renderPage = (route = "/ca-acls") =>
  renderWithProviders(
    <Routes>
      <Route path="/ca-acls" element={<CaAcls />} />
      <Route path="/ca-acls/:cn" element={<div>details page</div>} />
    </Routes>,
    { route, metadata: adminMetadata() }
  );

const row = (cn: string) => document.getElementById(cn) as HTMLElement;
const button = (dataCy: string) =>
  document.querySelector(`[data-cy='${dataCy}']`) as HTMLButtonElement;
const selectRow = (cn: string) =>
  fireEvent.click(within(row(cn)).getByRole("checkbox"));

beforeEach(async () => {
  await i18n.setLanguage("en");
});

afterEach(async () => {
  cleanup();
  server?.restore();
  await i18n.setLanguage("en");
});

describe("CA ACLs page", () => {
  it("lists all CA ACLs (sizelimit 0) with status and description", async () => {
    server = mockIpaServer({ handlers: defaultHandlers });
    renderPage();
    expect(await screen.findByText("acl-enabled")).toBeInTheDocument();
    const find = server.callsOf("caacl_find")[0];
    expect(find.args).toEqual([""]);
    expect(find.options.sizelimit).toBe(0);
    expect(find.options.version).toBe("2.257");
    expect(
      within(row("acl-enabled")).getByText("Enabled").closest("td")
    ).toHaveAttribute("data-label", "Status");
    expect(within(row("acl-disabled")).getByText("Disabled")).toBeVisible();
    expect(within(row("acl-disabled")).getByText("second")).toBeVisible();
    expect(screen.getByRole("link", { name: "acl-enabled" })).toHaveAttribute(
      "href",
      "/ca-acls/acl-enabled"
    );
  });

  it("searches with the criteria and searches again on resubmit", async () => {
    server = mockIpaServer({ handlers: defaultHandlers });
    renderPage();
    await screen.findByText("acl-enabled");
    const input = screen.getByRole("textbox", { name: "Search CA ACLs" });
    fireEvent.change(input, { target: { value: "disabled" } });
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() =>
      expect(server.callsOf("caacl_find").at(-1)?.args).toEqual(["disabled"])
    );
    expect(await screen.findByText("acl-disabled")).toBeInTheDocument();
    expect(screen.queryByText("acl-enabled")).not.toBeInTheDocument();
    expect(server.callsOf("caacl_find").at(-1)?.args).toEqual(["disabled"]);

    const count = server.callsOf("caacl_find").length;
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() =>
      expect(server.callsOf("caacl_find").length).toBe(count + 1)
    );
  });

  it("enables only the matching batch action for the selection", async () => {
    server = mockIpaServer({
      handlers: {
        ...defaultHandlers,
        caacl_disable: () => ({ result: true, value: "acl-enabled" }),
      },
    });
    const { store } = renderPage();
    await screen.findByText("acl-enabled");
    expect(button("ca-acls-button-delete")).toBeDisabled();

    selectRow("acl-enabled");
    expect(button("ca-acls-button-disable")).toBeEnabled();
    expect(button("ca-acls-button-enable")).toBeDisabled();
    expect(button("ca-acls-button-delete")).toBeEnabled();

    fireEvent.click(button("ca-acls-button-disable"));
    const modal = await screen.findByRole("dialog");
    expect(within(modal).getByText("Disable CA ACLs")).toBeInTheDocument();
    expect(within(modal).getByText("acl-enabled")).toBeInTheDocument();
    fireEvent.click(within(modal).getByRole("button", { name: "Disable" }));

    await waitFor(() =>
      expect(store.getState().alerts.map((a) => a.name)).toContain(
        "disable-caacls-success"
      )
    );
    const calls = server.callsOf("caacl_disable");
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({ args: ["acl-enabled"], inBatch: true });
    // list refreshed (tag invalidation)
    await waitFor(() =>
      expect(server.callsOf("caacl_find").length).toBeGreaterThan(1)
    );
  });

  it("deletes the selected entries one by one and reports failures", async () => {
    server = mockIpaServer({
      handlers: {
        ...defaultHandlers,
        caacl_del: (args) =>
          String(args[0]) === "hosts_services_caIPAserviceCert"
            ? rpcError(
                4309,
                "ProtectedEntryError",
                "CA ACL hosts_services_caIPAserviceCert cannot be deleted/modified: default CA ACL can be only disabled"
              )
            : { result: { failed: [] }, value: args[0], summary: null },
      },
    });
    const { store } = renderPage();
    await screen.findByText("acl-enabled");
    // select the whole page
    fireEvent.click(
      screen.getByRole("checkbox", { name: "Select all CA ACLs on this page" })
    );
    expect(screen.getByText("3 selected")).toBeInTheDocument();
    fireEvent.click(button("ca-acls-button-delete"));
    const modal = await screen.findByRole("dialog");
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));

    await waitFor(() => expect(server.callsOf("caacl_del")).toHaveLength(3));
    await waitFor(() => {
      const alerts = store.getState().alerts;
      expect(
        alerts.find((a) => a.name === "remove-caacls-success")?.title
      ).toBe("2 CA ACLs deleted");
      expect(
        alerts.find((a) => a.name === "delete-caacls-error-0")?.title
      ).toMatch(/default CA ACL can be only disabled/);
    });
  });

  it("adds a CA ACL with CA category all and description", async () => {
    server = mockIpaServer({
      handlers: {
        ...defaultHandlers,
        caacl_add: (args, options) =>
          showOutput({ cn: [args[0]], ...options }, String(args[0])),
      },
    });
    const { store } = renderPage();
    await screen.findByText("acl-enabled");
    fireEvent.click(button("ca-acls-button-add"));
    const modal = await screen.findByRole("dialog");

    // the name is required
    fireEvent.click(within(modal).getByRole("button", { name: "Add" }));
    expect(
      await within(modal).findByText("Enter a name for the CA ACL.")
    ).toBeInTheDocument();
    expect(server.callsOf("caacl_add")).toHaveLength(0);

    fireEvent.change(within(modal).getByLabelText(/ACL name/), {
      target: { value: "new-acl" },
    });
    fireEvent.click(within(modal).getByLabelText("All"));
    fireEvent.change(within(modal).getByLabelText("Description"), {
      target: { value: "issued by any CA" },
    });
    fireEvent.click(
      within(modal).getByRole("button", { name: "Add and add another" })
    );
    await waitFor(() => expect(server.callsOf("caacl_add")).toHaveLength(1));
    expect(server.callsOf("caacl_add")[0]).toMatchObject({
      args: ["new-acl"],
      options: { ipacacategory: "all", description: "issued by any CA" },
    });
    // the dialog stays open with empty fields
    await waitFor(() =>
      expect(within(modal).getByLabelText(/ACL name/)).toHaveValue("")
    );
    expect(store.getState().alerts.map((a) => a.title)).toContain(
      'CA ACL "new-acl" added'
    );
  });

  it("shows server errors of the adder in the dialog", async () => {
    server = mockIpaServer({
      handlers: {
        ...defaultHandlers,
        caacl_add: () =>
          rpcError(
            4002,
            "DuplicateEntry",
            'CA ACL with name "x" already exists'
          ),
      },
    });
    renderPage();
    await screen.findByText("acl-enabled");
    fireEvent.click(button("ca-acls-button-add"));
    const modal = await screen.findByRole("dialog");
    fireEvent.change(within(modal).getByLabelText(/ACL name/), {
      target: { value: "x" },
    });
    fireEvent.click(within(modal).getByRole("button", { name: "Add" }));
    expect(
      await within(modal).findByText('CA ACL with name "x" already exists')
    ).toBeInTheDocument();
    expect(server.callsOf("caacl_add")[0].options).toEqual(
      expect.not.objectContaining({ ipacacategory: expect.anything() })
    );
  });

  it("'Add and edit' opens the details page of the new entry", async () => {
    server = mockIpaServer({
      handlers: {
        ...defaultHandlers,
        caacl_add: (args) => showOutput({ cn: [args[0]] }, String(args[0])),
      },
    });
    renderPage();
    await screen.findByText("acl-enabled");
    fireEvent.click(button("ca-acls-button-add"));
    const modal = await screen.findByRole("dialog");
    fireEvent.change(within(modal).getByLabelText(/ACL name/), {
      target: { value: "edit-me" },
    });
    fireEvent.click(
      within(modal).getByRole("button", { name: "Add and edit" })
    );
    expect(await screen.findByText("details page")).toBeInTheDocument();
  });

  it("shows a load error instead of reloading the page", async () => {
    server = mockIpaServer({
      handlers: {
        caacl_find: () => rpcError(2100, "ACIError", "Insufficient access"),
      },
    });
    renderPage();
    expect(await screen.findByText("Insufficient access")).toBeInTheDocument();
    expect(screen.getByText("Cannot load the CA ACLs")).toBeInTheDocument();
  });

  it("is translated", async () => {
    await i18n.setLanguage("de");
    server = mockIpaServer({ handlers: defaultHandlers });
    renderPage();
    expect(await screen.findByText("acl-enabled")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "CA-ACLs" })).toBeVisible();
    expect(within(row("acl-disabled")).getByText("Deaktiviert")).toBeVisible();
    expect(button("ca-acls-button-add")).toHaveTextContent("Hinzufügen");
  });
});
