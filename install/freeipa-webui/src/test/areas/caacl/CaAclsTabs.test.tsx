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
import CaAclsTabs from "src/pages/CAACLs/CaAclsTabs";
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
type Entry = Record<string, unknown>;

const RIGHTS = {
  cn: "rscwo",
  description: "rscwo",
  ipaenabledflag: "rscwo",
  usercategory: "rscwo",
  hostcategory: "rscwo",
  servicecategory: "rscwo",
  ipacacategory: "rscwo",
  ipacertprofilecategory: "rscwo",
  memberuser: "rscwo",
  memberhost: "rscwo",
  memberservice: "rscwo",
  ipamemberca: "rscwo",
  ipamembercertprofile: "rscwo",
};

const baseEntry = (): Entry => ({
  cn: ["test-acl"],
  description: ["Issue user certificates"],
  ipaenabledflag: [true],
  hostcategory: ["all"],
  memberuser_user: ["alice"],
  memberuser_group: ["admins"],
  ipamembercertprofile_certprofile: ["caIPAserviceCert"],
  memberservice_service: ["HTTP/web.ipa.test@IPA.TEST"],
  attributelevelrights: RIGHTS,
});

/** A tiny in-memory caacl object behind the mock server. */
const serveAcl = (entry: Entry, extra: Record<string, unknown> = {}) =>
  mockIpaServer({
    handlers: {
      caacl_show: (args) =>
        String(args[0]) === entry.cn?.[0]
          ? showOutput(entry, String(args[0]))
          : rpcError(4001, "NotFound", `${args[0]}: CA ACL not found`),
      caacl_mod: (_args, options) => {
        for (const [key, value] of Object.entries(options)) {
          if (key === "version") continue;
          if (value === "" || value === null) {
            delete entry[key];
          } else {
            entry[key] = [value];
          }
        }
        return showOutput(entry, "test-acl");
      },
      caacl_add_host: (_args, options) => {
        entry.memberhost_host = [
          ...((entry.memberhost_host as string[]) ?? []),
          ...(options.host as string[]),
        ];
        return {
          completed: (options.host as string[]).length,
          failed: { memberhost: { host: [], hostgroup: [] } },
          result: entry,
        };
      },
      caacl_remove_user: (_args, options) => {
        const users = (options.user as string[]) ?? [];
        const groups = (options.group as string[]) ?? [];
        entry.memberuser_user = (entry.memberuser_user as string[]).filter(
          (u) => !users.includes(u)
        );
        entry.memberuser_group = (
          (entry.memberuser_group as string[]) ?? []
        ).filter((g) => !groups.includes(g));
        return {
          completed: users.length + groups.length,
          failed: { memberuser: { user: [], group: [] } },
          result: entry,
        };
      },
      host_find: () =>
        findOutput([{ fqdn: ["web.ipa.test"] }, { fqdn: ["db.ipa.test"] }]),
      caacl_disable: () => {
        entry.ipaenabledflag = [false];
        return { result: true, value: "test-acl", summary: null };
      },
      caacl_del: () => ({ result: { failed: [] }, value: ["test-acl"] }),
      ...extra,
    },
  });

const renderDetails = (cn = "test-acl") =>
  renderWithProviders(
    <Routes>
      <Route path="/ca-acls" element={<div>CA ACL list</div>} />
      <Route path="/ca-acls/:cn" element={<CaAclsTabs section="settings" />} />
    </Routes>,
    { route: "/ca-acls/" + cn, metadata: adminMetadata() }
  );

const byCy = (dataCy: string) =>
  document.querySelector(`[data-cy='${dataCy}']`) as HTMLElement;
const section = (category: string) =>
  within(byCy("ca-acls-section-" + category));
const alertNames = (store: {
  getState: () => { alerts: { name: string }[] };
}) => store.getState().alerts.map((a) => a.name);

beforeEach(async () => {
  await i18n.setLanguage("en");
});

afterEach(async () => {
  cleanup();
  server?.restore();
  await i18n.setLanguage("en");
});

describe("CA ACL details", () => {
  it("shows general data, categories and members", async () => {
    server = serveAcl(baseEntry());
    renderDetails();
    expect(await screen.findByText("CA ACL:")).toBeInTheDocument();
    expect(server.callsOf("caacl_show")[0]).toMatchObject({
      args: ["test-acl"],
      options: { all: true, rights: true },
    });
    expect(byCy("ca-acls-status")).toHaveTextContent("Enabled");
    expect(byCy("ca-acls-tab-settings-textbox-description")).toHaveValue(
      "Issue user certificates"
    );
    // profiles: specified, one member with a link
    expect(
      section("ipacertprofilecategory").getByRole("link", {
        name: "caIPAserviceCert",
      })
    ).toHaveAttribute("href", "/certificate-profiles/caIPAserviceCert");
    // users: tabs with counters, users tab first
    expect(
      section("usercategory").getByRole("tab", { name: /Users 1/ })
    ).toBeInTheDocument();
    expect(section("usercategory").getByText("alice")).toBeInTheDocument();
    // hosts: any host
    expect(
      section("hostcategory").getByRole("button", { name: "Any host" })
    ).toHaveAttribute("aria-pressed", "true");
    expect(
      section("hostcategory").getByText(
        "Applies to all entries; no members need to be specified."
      )
    ).toBeInTheDocument();
    // services: principal links use the services page encoding
    expect(
      section("servicecategory").getByRole("link", {
        name: "HTTP/web.ipa.test@IPA.TEST",
      })
    ).toHaveAttribute("href", "/services/HTTP%252Fweb.ipa.test%2540IPA.TEST");
    // CAs: none specified -> default CA note
    expect(
      section("ipacacategory").getByText(
        "If no CAs are specified, requests to the default CA are allowed."
      )
    ).toBeInTheDocument();
  });

  it("saves only the modified description", async () => {
    server = serveAcl(baseEntry());
    const { store } = renderDetails();
    await screen.findByText("alice");
    const description = byCy("ca-acls-tab-settings-textbox-description");
    const save = byCy("ca-acls-tab-settings-button-save");
    expect(save).toBeDisabled();
    fireEvent.change(description, { target: { value: "changed" } });
    expect(save).toBeEnabled();
    fireEvent.click(save);
    await waitFor(() =>
      expect(alertNames(store)).toContain("caacl-save-success")
    );
    const mod = server.callsOf("caacl_mod");
    expect(mod).toHaveLength(1);
    expect(mod[0].args).toEqual(["test-acl"]);
    expect(mod[0].options).toEqual(
      expect.objectContaining({ description: "changed" })
    );
    expect(Object.keys(mod[0].options)).not.toContain("usercategory");
    await waitFor(() => expect(save).toBeDisabled());
  });

  it("removes the members before setting a category to all", async () => {
    server = serveAcl(baseEntry());
    renderDetails();
    await screen.findByText("alice");
    fireEvent.click(
      section("usercategory").getByRole("button", { name: "Anyone" })
    );
    expect(
      await screen.findByText("Saving removes the 2 specified members.")
    ).toBeInTheDocument();
    fireEvent.click(byCy("ca-acls-tab-settings-button-save"));
    await waitFor(() => expect(server.callsOf("caacl_mod")).toHaveLength(1));
    const batch = server.calls.filter((c) => c.inBatch);
    const removeIdx = batch.findIndex((c) => c.method === "caacl_remove_user");
    const modIdx = batch.findIndex((c) => c.method === "caacl_mod");
    expect(removeIdx).toBeGreaterThanOrEqual(0);
    expect(removeIdx).toBeLessThan(modIdx);
    expect(batch[removeIdx].options).toMatchObject({
      user: ["alice"],
      group: ["admins"],
    });
    expect(batch[modIdx].options).toMatchObject({ usercategory: "all" });
    // after the refresh the users section shows "Anyone"
    await waitFor(() =>
      expect(
        section("usercategory").getByRole("button", { name: "Anyone" })
      ).toHaveAttribute("aria-pressed", "true")
    );
    expect(screen.queryByText("alice")).not.toBeInTheDocument();
  });

  it("unsets the category and adds members chosen in the adder", async () => {
    server = serveAcl(baseEntry());
    const { store } = renderDetails();
    await screen.findByText("alice");
    // keep an unsaved description change across the member update
    fireEvent.change(byCy("ca-acls-tab-settings-textbox-description"), {
      target: { value: "unsaved" },
    });
    fireEvent.click(
      section("hostcategory").getByRole("button", {
        name: "Specified hosts and groups",
      })
    );
    fireEvent.click(byCy("settings-button-add-host"));
    const modal = await screen.findByRole("dialog");
    expect(
      within(modal).getByText('Add hosts into CA ACL "test-acl"')
    ).toBeInTheDocument();
    const item = await within(modal).findByText("web.ipa.test");
    expect(server.callsOf("host_find")[0].options).toMatchObject({
      pkey_only: true,
      sizelimit: 100,
    });
    fireEvent.click(item);
    fireEvent.click(
      within(modal).getByRole("button", { name: "Add selected" })
    );
    fireEvent.click(within(modal).getByRole("button", { name: "Add" }));

    await waitFor(() =>
      expect(alertNames(store)).toContain("add-member-success")
    );
    const batch = server.calls.filter((c) => c.inBatch);
    expect(batch.map((c) => c.method)).toEqual(["caacl_mod", "caacl_add_host"]);
    expect(batch[0].options).toMatchObject({ hostcategory: "" });
    expect(batch[1].options).toMatchObject({ host: ["web.ipa.test"] });
    expect(
      await section("hostcategory").findByRole("link", { name: "web.ipa.test" })
    ).toBeInTheDocument();
    // the category is saved now, the description edit is still pending
    expect(byCy("ca-acls-tab-settings-textbox-description")).toHaveValue(
      "unsaved"
    );
    expect(byCy("ca-acls-tab-settings-button-save")).toBeEnabled();
    fireEvent.click(byCy("ca-acls-tab-settings-button-revert"));
    expect(byCy("ca-acls-tab-settings-textbox-description")).toHaveValue(
      "Issue user certificates"
    );
  });

  it("reports members the server did not add", async () => {
    const entry = baseEntry();
    server = serveAcl(entry, {
      caacl_add_host: () => ({
        completed: 0,
        failed: {
          memberhost: {
            host: [["db.ipa.test", "This entry is already a member"]],
            hostgroup: [],
          },
        },
        result: entry,
      }),
    });
    const { store } = renderDetails();
    await screen.findByText("alice");
    fireEvent.click(
      section("hostcategory").getByRole("button", {
        name: "Specified hosts and groups",
      })
    );
    fireEvent.click(byCy("settings-button-add-host"));
    const modal = await screen.findByRole("dialog");
    fireEvent.click(await within(modal).findByText("db.ipa.test"));
    fireEvent.click(
      within(modal).getByRole("button", { name: "Add selected" })
    );
    fireEvent.click(within(modal).getByRole("button", { name: "Add" }));
    await waitFor(() =>
      expect(
        store.getState().alerts.find((a) => a.name === "add-member-failure")
          ?.title
      ).toBe("Not added: db.ipa.test (This entry is already a member)")
    );
    expect(alertNames(store)).not.toContain("add-member-success");
  });

  it("removes selected members after confirmation", async () => {
    server = serveAcl(baseEntry());
    const { store } = renderDetails();
    await screen.findByText("alice");
    const deleteButton = byCy("settings-button-delete-user");
    expect(deleteButton).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox", { name: "Select alice" }));
    fireEvent.click(deleteButton);
    const modal = await screen.findByRole("dialog");
    expect(
      within(modal).getByText('Remove users from CA ACL "test-acl"')
    ).toBeInTheDocument();
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(alertNames(store)).toContain("remove-member-success")
    );
    expect(server.callsOf("caacl_remove_user")[0].options).toMatchObject({
      user: ["alice"],
    });
    await waitFor(() =>
      expect(screen.queryByText("alice")).not.toBeInTheDocument()
    );
  });

  it("disables and deletes from the actions menu", async () => {
    server = serveAcl(baseEntry());
    renderDetails();
    await screen.findByText("alice");
    fireEvent.click(byCy("ca-acls-tab-settings-kebab"));
    expect(screen.getByRole("menuitem", { name: "Enable" })).toBeDisabled();
    fireEvent.click(screen.getByRole("menuitem", { name: "Disable" }));
    let modal = await screen.findByRole("dialog");
    expect(
      within(modal).getByText('Are you sure you want to disable "test-acl"?')
    ).toBeInTheDocument();
    fireEvent.click(within(modal).getByRole("button", { name: "Disable" }));
    await waitFor(() =>
      expect(byCy("ca-acls-status")).toHaveTextContent("Disabled")
    );
    expect(server.callsOf("caacl_disable")[0].args).toEqual(["test-acl"]);

    fireEvent.click(byCy("ca-acls-tab-settings-kebab"));
    fireEvent.click(screen.getByRole("menuitem", { name: "Delete" }));
    modal = await screen.findByRole("dialog");
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));
    expect(
      await screen.findByText("CA ACL list", undefined, { timeout: 5000 })
    ).toBeInTheDocument();
    expect(server.callsOf("caacl_del")[0].args).toEqual(["test-acl"]);
  });

  it("does not offer deleting the default CA ACL", async () => {
    server = serveAcl({
      ...baseEntry(),
      cn: ["hosts_services_caIPAserviceCert"],
    });
    renderDetails("hosts_services_caIPAserviceCert");
    await screen.findByText("alice");
    fireEvent.click(byCy("ca-acls-tab-settings-kebab"));
    expect(screen.getByRole("menuitem", { name: /Delete/ })).toBeDisabled();
  });

  it("is read-only without write rights", async () => {
    server = serveAcl({
      ...baseEntry(),
      attributelevelrights: {
        ...RIGHTS,
        description: "rsc",
        memberuser: "rsc",
        usercategory: "rsc",
      },
    });
    renderDetails();
    await screen.findByText("alice");
    expect(byCy("ca-acls-tab-settings-textbox-description")).toHaveAttribute(
      "readonly"
    );
    expect(byCy("settings-button-add-user")).toBeDisabled();
    expect(
      section("usercategory").getByRole("button", { name: "Anyone" })
    ).toBeDisabled();
    expect(byCy("settings-button-add-host")).toBeNull();
  });

  it("shows that a CA ACL does not exist", async () => {
    server = serveAcl(baseEntry());
    renderDetails("missing");
    expect(
      await screen.findByText('CA ACL "missing" does not exist.')
    ).toBeInTheDocument();
  });

  it("is translated", async () => {
    await i18n.setLanguage("fr");
    server = serveAcl(baseEntry());
    renderDetails();
    expect(await screen.findByText("ACL d'AC :")).toBeInTheDocument();
    expect(
      section("hostcategory").getByRole("button", { name: "Tout hôte" })
    ).toHaveAttribute("aria-pressed", "true");
    expect(byCy("ca-acls-status")).toHaveTextContent("Activée");
  });
});
