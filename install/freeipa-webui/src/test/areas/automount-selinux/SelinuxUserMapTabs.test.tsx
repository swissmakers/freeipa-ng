import React from "react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  cleanup,
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { Route, Routes, useLocation } from "react-router";
import {
  holdableHandler,
  MockIpaServer,
  mockIpaServer,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import { i18n } from "src/i18n";
import SELinuxUserMaps from "src/pages/SELinuxUserMaps/SELinuxUserMaps";
import SelinuxUserMapTabs from "src/pages/SELinuxUserMaps/SelinuxUserMapTabs";
import { defaultSelinux, FakeSelinux, selinuxHandlers } from "./fakeSelinux";
import { alertNames, byCy } from "./renderAutomount";

let server: MockIpaServer;
let state: FakeSelinux;

const CurrentUrl = () => {
  const location = useLocation();
  return <div data-testid="current-url">{location.pathname}</div>;
};

const render = (route: string, metadata = adminMetadata()) =>
  renderWithProviders(
    <>
      <CurrentUrl />
      <Routes>
        <Route path="/selinux-user-maps" element={<SELinuxUserMaps />} />
        <Route
          path="/selinux-user-maps/:cn"
          element={<SelinuxUserMapTabs section="settings" />}
        />
      </Routes>
    </>,
    { route, metadata }
  );

const currentUrl = () => screen.getByTestId("current-url").textContent;
const section = (name: "user" | "host") =>
  within(
    document
      .getElementById(`selinux-user-map-section-${name}`)
      ?.closest("section") as HTMLElement
  );
const batchCalls = () => server.calls.filter((c) => c.inBatch);
// batch sub-commands carry the API version set by the baseQuery
const optionsOf = (call: { options: Record<string, unknown> }) => {
  const options = { ...call.options };
  delete options.version;
  return options;
};
// data-cy is on the wrapper of the control button
const addSelected = () =>
  within(byCy("dual-list-add-selected")).getByRole("button");

beforeEach(async () => {
  await i18n.setLanguage("en");
  state = defaultSelinux();
  server = mockIpaServer({ handlers: selinuxHandlers(state) });
});

afterEach(() => {
  cleanup();
  server.restore();
});

describe("SELinux user map details", { timeout: 20000 }, () => {
  it("shows general settings, categories and members", async () => {
    render("/selinux-user-maps/map1");
    expect(await screen.findByText("SELinux user map:")).toBeInTheDocument();
    expect(server.callsOf("selinuxusermap_show")[0]).toMatchObject({
      args: ["map1"],
      options: { all: true, rights: true },
    });
    expect(byCy("selinux-user-map-status")).toHaveTextContent("Enabled");
    expect(byCy("selinux-user-map-tab-settings-textbox-cn")).toHaveValue(
      "map1"
    );
    expect(
      byCy("selinux-user-map-tab-settings-textarea-description")
    ).toHaveValue("staff mapping");
    expect(
      byCy("selinux-user-map-tab-settings-textbox-ipaselinuxuser")
    ).toHaveValue("staff_u:s0-s0:c0.c1023");
    expect(
      byCy("selinux-user-map-tab-settings-select-seealso")
    ).toHaveTextContent("No HBAC rule");
    // users: specified, with members linked to their pages
    expect(
      byCy("selinux-user-map-tab-settings-radio-usercategory-specified")
    ).toBeChecked();
    expect(
      section("user").getByRole("tab", { name: /Users 1/ })
    ).toBeInTheDocument();
    expect(
      section("user").getByRole("link", { name: "alice" })
    ).toHaveAttribute("href", "/active-users/alice");
    expect(byCy("selinux-user-map-user-button-add")).toBeEnabled();
    // hosts: any host, tables read-only
    expect(
      byCy("selinux-user-map-tab-settings-radio-hostcategory-all")
    ).toBeChecked();
    expect(byCy("selinux-user-map-host-button-add")).toBeDisabled();
  });

  it("saves only the modified attributes", async () => {
    const { store } = render("/selinux-user-maps/map1");
    const description = await screen.findByDisplayValue("staff mapping");
    const save = byCy("selinux-user-map-tab-settings-button-save");
    expect(save).toBeDisabled();
    fireEvent.change(description, { target: { value: "changed" } });
    fireEvent.change(
      byCy("selinux-user-map-tab-settings-textbox-ipaselinuxuser"),
      {
        target: { value: "user_u:s0" },
      }
    );
    expect(save).toBeEnabled();
    fireEvent.click(save);
    await waitFor(() =>
      expect(alertNames(store)).toContain("save-selinux-user-map-success")
    );
    const mod = server.callsOf("selinuxusermap_mod");
    expect(mod).toHaveLength(1);
    expect(mod[0].args).toEqual(["map1"]);
    expect(optionsOf(mod[0])).toEqual({
      description: "changed",
      ipaselinuxuser: "user_u:s0",
    });
    expect(server.callsOf("selinuxusermap_remove_user")).toHaveLength(0);
    await waitFor(() => expect(save).toBeDisabled());
    expect(description).toHaveValue("changed");
  });

  it("shows the SELinux users allowed by the map order", async () => {
    render(
      "/selinux-user-maps/map1",
      adminMetadata({
        ipaServerConfiguration: {
          ipasearchrecordslimit: ["100"],
          ipaselinuxusermaporder: [
            "guest_u:s0$xguest_u:s0$staff_u:s0-s0:c0.c1023",
          ],
        },
      })
    );
    await screen.findByDisplayValue("staff mapping");
    expect(byCy("selinux-user-allowed")).toHaveTextContent(
      "Allowed by the SELinux user map order: guest_u:s0, xguest_u:s0, staff_u:s0-s0:c0.c1023"
    );
  });

  it("does not save an invalid SELinux user", async () => {
    render("/selinux-user-maps/map1");
    await screen.findByDisplayValue("staff mapping");
    fireEvent.change(
      byCy("selinux-user-map-tab-settings-textbox-ipaselinuxuser"),
      {
        target: { value: "bad$user" },
      }
    );
    expect(byCy("selinux-user-map-tab-settings-button-save")).toBeDisabled();
    expect(screen.getByText("Must not contain $, % or &")).toBeInTheDocument();
  });

  it("removes the members after setting the user category to all", async () => {
    render("/selinux-user-maps/map1");
    await screen.findByDisplayValue("staff mapping");
    fireEvent.click(
      byCy("selinux-user-map-tab-settings-radio-usercategory-all")
    );
    expect(
      await screen.findByText("Saving removes the 2 members of this category.")
    ).toBeInTheDocument();
    // members cannot be changed while the category is "all"
    expect(byCy("selinux-user-map-user-button-add")).toBeDisabled();
    fireEvent.click(byCy("selinux-user-map-tab-settings-button-save"));
    await waitFor(() =>
      expect(server.callsOf("selinuxusermap_mod")).toHaveLength(1)
    );
    await waitFor(() =>
      expect(server.callsOf("selinuxusermap_remove_user")).toHaveLength(1)
    );
    // mod first (single command), then the removals (batch)
    const order = server.calls.map((c) => c.method);
    expect(order.indexOf("selinuxusermap_mod")).toBeLessThan(
      order.indexOf("selinuxusermap_remove_user")
    );
    expect(optionsOf(server.callsOf("selinuxusermap_mod")[0])).toEqual({
      usercategory: "all",
    });
    expect(server.callsOf("selinuxusermap_remove_user")[0]).toMatchObject({
      inBatch: true,
      options: { user: ["alice"], group: ["admins"] },
    });
    await waitFor(() =>
      expect(section("user").queryByRole("link", { name: "alice" })).toBeNull()
    );
    expect(state.maps.map1.usercategory).toEqual(["all"]);
  });

  it("keeps the members when the modification fails", async () => {
    state.maps.map1.seealso = "allow_all";
    const { store } = render("/selinux-user-maps/map1");
    await screen.findByDisplayValue("staff mapping");
    fireEvent.click(
      byCy("selinux-user-map-tab-settings-radio-usercategory-all")
    );
    fireEvent.click(byCy("selinux-user-map-tab-settings-button-save"));
    await waitFor(() =>
      expect(alertNames(store)).toContain("save-selinux-user-map-error")
    );
    expect(server.callsOf("selinuxusermap_remove_user")).toHaveLength(0);
    expect(state.maps.map1.memberuser_user).toEqual(["alice"]);
  });

  it("unsets the host category and adds hosts chosen in the adder", async () => {
    const { store } = render("/selinux-user-maps/map1");
    await screen.findByDisplayValue("staff mapping");
    // an unsaved edit survives the member update
    fireEvent.change(
      byCy("selinux-user-map-tab-settings-textarea-description"),
      {
        target: { value: "unsaved" },
      }
    );
    fireEvent.click(
      byCy("selinux-user-map-tab-settings-radio-hostcategory-specified")
    );
    fireEvent.click(byCy("selinux-user-map-host-button-add"));
    const modal = await screen.findByRole("dialog");
    expect(
      within(modal).getByText("Add hosts into SELinux user map map1")
    ).toBeInTheDocument();
    fireEvent.click(byCy("dual-list-search-link"));
    const item = await within(modal).findByText("web.ipa.test");
    expect(server.callsOf("host_find")[0].options).toMatchObject({
      pkey_only: true,
      sizelimit: 100,
    });
    fireEvent.click(item);
    fireEvent.click(addSelected());
    expect(
      within(byCy("dual-list-right")).getByText("web.ipa.test")
    ).toBeInTheDocument();
    fireEvent.click(within(modal).getByRole("button", { name: "Add" }));
    await waitFor(() =>
      expect(alertNames(store)).toContain("selinux-user-map-host-add-success")
    );
    const batch = batchCalls();
    const modIdx = batch.findIndex((c) => c.method === "selinuxusermap_mod");
    const addIdx = batch.findIndex(
      (c) => c.method === "selinuxusermap_add_host"
    );
    expect(optionsOf(batch[modIdx])).toEqual({ hostcategory: "" });
    expect(modIdx).toBeLessThan(addIdx);
    expect(optionsOf(batch[addIdx])).toEqual({ host: ["web.ipa.test"] });
    expect(
      await section("host").findByRole("link", { name: "web.ipa.test" })
    ).toHaveAttribute("href", "/hosts/web.ipa.test");
    expect(
      byCy("selinux-user-map-tab-settings-textarea-description")
    ).toHaveValue("unsaved");
  });

  // T5-R3-F2: the page dropped its edits on success and showed the details
  // from before the save until the refetch answered, so switching the host
  // category back to "specified" and adding a host sent add_host without
  // unsetting the category (MutuallyExclusiveError) or left Add disabled.
  it("adds a host after saving host category all and switching back", async () => {
    delete state.maps.map1.hostcategory;
    const handlers = selinuxHandlers(state);
    const show = holdableHandler(handlers.selinuxusermap_show);
    server.restore();
    server = mockIpaServer({
      handlers: { ...handlers, selinuxusermap_show: show.handler },
    });
    const { store } = render("/selinux-user-maps/map1");
    await screen.findByDisplayValue("staff mapping");
    expect(
      byCy("selinux-user-map-tab-settings-radio-hostcategory-specified")
    ).toBeChecked();

    fireEvent.click(
      byCy("selinux-user-map-tab-settings-radio-hostcategory-all")
    );
    show.hold();
    fireEvent.click(byCy("selinux-user-map-tab-settings-button-save"));
    await waitFor(() =>
      expect(alertNames(store)).toContain("save-selinux-user-map-success")
    );
    await waitFor(() => expect(show.held()).toBe(1));
    // the refetch is still running: the page shows what was saved
    expect(
      byCy("selinux-user-map-tab-settings-radio-hostcategory-all")
    ).toBeChecked();
    expect(byCy("selinux-user-map-host-button-add")).toBeDisabled();

    fireEvent.click(
      byCy("selinux-user-map-tab-settings-radio-hostcategory-specified")
    );
    expect(byCy("selinux-user-map-host-button-add")).toBeEnabled();
    fireEvent.click(byCy("selinux-user-map-host-button-add"));
    const modal = await screen.findByRole("dialog");
    fireEvent.click(byCy("dual-list-search-link"));
    fireEvent.click(await within(modal).findByText("web.ipa.test"));
    fireEvent.click(addSelected());
    // the refetch of the save answers while the adder is open
    show.release();
    await waitFor(() => expect(show.held()).toBe(0));
    fireEvent.click(within(modal).getByRole("button", { name: "Add" }));
    await waitFor(() =>
      expect(alertNames(store)).toContain("selinux-user-map-host-add-success")
    );
    expect(alertNames(store)).not.toContain("selinux-user-map-host-add-error");
    const batch = batchCalls();
    const modIdx = batch.findIndex(
      (c) =>
        c.method === "selinuxusermap_mod" && optionsOf(c).hostcategory === ""
    );
    const addIdx = batch.findIndex(
      (c) => c.method === "selinuxusermap_add_host"
    );
    expect(modIdx).toBeGreaterThanOrEqual(0);
    expect(modIdx).toBeLessThan(addIdx);
    expect(
      await section("host").findByRole("link", { name: "web.ipa.test" })
    ).toBeInTheDocument();
    expect(
      byCy("selinux-user-map-tab-settings-radio-hostcategory-specified")
    ).toBeChecked();
    expect(state.maps.map1.hostcategory).toBeUndefined();
    expect(state.maps.map1.memberhost_host).toEqual(["web.ipa.test"]);
  });

  it("shows the saved category and removed members before the refetch", async () => {
    const handlers = selinuxHandlers(state);
    const show = holdableHandler(handlers.selinuxusermap_show);
    server.restore();
    server = mockIpaServer({
      handlers: { ...handlers, selinuxusermap_show: show.handler },
    });
    const { store } = render("/selinux-user-maps/map1");
    await screen.findByDisplayValue("staff mapping");
    expect(section("user").getByRole("link", { name: "alice" })).toBeVisible();

    fireEvent.click(
      byCy("selinux-user-map-tab-settings-radio-usercategory-all")
    );
    show.hold();
    fireEvent.click(byCy("selinux-user-map-tab-settings-button-save"));
    await waitFor(() =>
      expect(alertNames(store)).toContain("save-selinux-user-map-success")
    );
    await waitFor(() => expect(show.held()).toBe(1));
    expect(
      byCy("selinux-user-map-tab-settings-radio-usercategory-all")
    ).toBeChecked();
    expect(section("user").queryByRole("link", { name: "alice" })).toBeNull();
    expect(
      screen.queryByText("Saving removes the 2 members of this category.")
    ).toBeNull();
    // nothing left to save, the rights are kept
    expect(byCy("selinux-user-map-tab-settings-button-save")).toBeDisabled();
    expect(
      byCy("selinux-user-map-tab-settings-radio-usercategory-specified")
    ).toBeEnabled();
    show.release();
    await waitFor(() => expect(show.held()).toBe(0));
    expect(
      byCy("selinux-user-map-tab-settings-radio-usercategory-all")
    ).toBeChecked();
  });

  it("removes selected members", async () => {
    const { store } = render("/selinux-user-maps/map1");
    await screen.findByDisplayValue("staff mapping");
    const table = document.getElementById(
      "selinux-user-map-user-table"
    ) as HTMLElement;
    expect(byCy("selinux-user-map-user-button-delete")).toBeDisabled();
    fireEvent.click(
      within(table).getByRole("checkbox", { name: "Select alice" })
    );
    fireEvent.click(byCy("selinux-user-map-user-button-delete"));
    const modal = await screen.findByRole("dialog");
    expect(
      within(modal).getByText("Remove users from SELinux user map map1")
    ).toBeInTheDocument();
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(alertNames(store)).toContain(
        "selinux-user-map-user-remove-success"
      )
    );
    expect(server.callsOf("selinuxusermap_remove_user")[0].options).toEqual(
      expect.objectContaining({ user: ["alice"] })
    );
    await waitFor(() =>
      expect(section("user").queryByRole("link", { name: "alice" })).toBeNull()
    );
  });

  it("shows the server error when an HBAC rule is set", async () => {
    const { store } = render("/selinux-user-maps/map2");
    await screen.findByDisplayValue("xguest_u:s0");
    expect(
      byCy("selinux-user-map-tab-settings-select-seealso")
    ).toHaveTextContent("allow_all");
    expect(byCy("selinux-user-map-tab-settings-link-seealso")).toHaveAttribute(
      "href",
      "/hbac-rules/allow_all"
    );
    fireEvent.click(byCy("selinux-user-map-user-button-add"));
    const modal = await screen.findByRole("dialog");
    fireEvent.click(byCy("dual-list-search-link"));
    fireEvent.click(await within(modal).findByText("bob"));
    fireEvent.click(addSelected());
    fireEvent.click(within(modal).getByRole("button", { name: "Add" }));
    await waitFor(() =>
      expect(alertNames(store)).toContain("selinux-user-map-user-add-error")
    );
    expect(
      store
        .getState()
        .alerts.find((a) => a.name === "selinux-user-map-user-add-error")?.title
    ).toBe("HBAC rule and local members cannot both be set");
  });

  it("changes and clears the HBAC rule", async () => {
    render("/selinux-user-maps/map2");
    await screen.findByDisplayValue("xguest_u:s0");
    fireEvent.click(byCy("selinux-user-map-tab-settings-select-seealso"));
    const option = await screen.findByText("allow_systemd-user", undefined, {
      timeout: 3000,
    });
    expect(server.callsOf("hbacrule_find")[0].options).toMatchObject({
      pkey_only: true,
      sizelimit: 100,
    });
    fireEvent.click(option);
    expect(
      byCy("selinux-user-map-tab-settings-select-seealso")
    ).toHaveTextContent("allow_systemd-user");
    fireEvent.click(byCy("selinux-user-map-tab-settings-button-save"));
    await waitFor(() =>
      expect(server.callsOf("selinuxusermap_mod")).toHaveLength(1)
    );
    expect(optionsOf(server.callsOf("selinuxusermap_mod")[0])).toEqual({
      seealso: "allow_systemd-user",
    });
    await waitFor(() =>
      expect(
        byCy("selinux-user-map-tab-settings-link-seealso")
      ).toHaveAttribute("href", "/hbac-rules/allow_systemd-user")
    );
    // clear it again
    fireEvent.click(byCy("selinux-user-map-tab-settings-select-seealso"));
    fireEvent.click(
      await screen.findByRole("option", { name: "No HBAC rule" })
    );
    fireEvent.click(byCy("selinux-user-map-tab-settings-button-save"));
    await waitFor(() =>
      expect(server.callsOf("selinuxusermap_mod")).toHaveLength(2)
    );
    expect(optionsOf(server.callsOf("selinuxusermap_mod")[1])).toEqual({
      seealso: "",
    });
  });

  it("enables, disables and deletes from the actions menu", async () => {
    render("/selinux-user-maps/map2");
    await screen.findByDisplayValue("xguest_u:s0");
    expect(byCy("selinux-user-map-status")).toHaveTextContent("Disabled");
    fireEvent.click(byCy("selinux-user-map-tab-settings-kebab"));
    expect(
      await screen.findByRole("menuitem", { name: "Disable" })
    ).toBeDisabled();
    fireEvent.click(screen.getByRole("menuitem", { name: "Enable" }));
    let modal = await screen.findByRole("dialog");
    fireEvent.click(within(modal).getByRole("button", { name: "Enable" }));
    await waitFor(() =>
      expect(byCy("selinux-user-map-status")).toHaveTextContent("Enabled")
    );
    expect(server.callsOf("selinuxusermap_enable")[0].args).toEqual(["map2"]);

    fireEvent.click(byCy("selinux-user-map-tab-settings-kebab"));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Delete" }));
    modal = await screen.findByRole("dialog");
    expect(
      within(modal).getByText(
        'Are you sure you want to delete SELinux user map "map2"?'
      )
    ).toBeInTheDocument();
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(currentUrl()).toBe("/selinux-user-maps"));
    expect(state.maps.map2).toBeUndefined();
  });

  it("shows 'not found' for an unknown map", async () => {
    render("/selinux-user-maps/nosuch");
    expect(
      await screen.findByText(/"nosuch" does not exist/)
    ).toBeInTheDocument();
  });
});

describe("SELinux user maps list", { timeout: 20000 }, () => {
  it("links the maps to their details", async () => {
    render("/selinux-user-maps");
    const link = await screen.findByRole("link", { name: "map1" });
    expect(link).toHaveAttribute("href", "/selinux-user-maps/map1");
    expect(server.callsOf("selinuxusermap_find")[0].options).toMatchObject({
      pkey_only: true,
      sizelimit: 0,
    });
    expect(screen.getByText("SELinux user maps")).toBeInTheDocument();
  });

  it("adds a map and opens it (Add and edit)", async () => {
    const { store } = render("/selinux-user-maps");
    await screen.findByRole("link", { name: "map1" });
    fireEvent.click(byCy("selinux-user-maps-button-add"));
    const modal = await screen.findByRole("dialog");
    fireEvent.change(byCy("modal-textbox-cn"), { target: { value: "map3" } });
    fireEvent.change(byCy("modal-textbox-ipaselinuxuser"), {
      target: { value: "bad%" },
    });
    expect(byCy("modal-button-add")).toBeDisabled();
    fireEvent.change(byCy("modal-textbox-ipaselinuxuser"), {
      target: { value: "user_u:s0" },
    });
    fireEvent.click(within(modal).getByText("Add and edit"));
    await waitFor(() => expect(currentUrl()).toBe("/selinux-user-maps/map3"));
    expect(server.callsOf("selinuxusermap_add")[0]).toMatchObject({
      args: ["map3"],
      options: { ipaselinuxuser: "user_u:s0" },
    });
    expect(alertNames(store)).toContain("add-selinux-user-map-success");
    expect(await screen.findByDisplayValue("user_u:s0")).toBeInTheDocument();
  });

  it("shows a duplicate name error in the add dialog", async () => {
    render("/selinux-user-maps");
    await screen.findByRole("link", { name: "map1" });
    fireEvent.click(byCy("selinux-user-maps-button-add"));
    await screen.findByRole("dialog");
    fireEvent.change(byCy("modal-textbox-cn"), { target: { value: "map1" } });
    fireEvent.change(byCy("modal-textbox-ipaselinuxuser"), {
      target: { value: "user_u:s0" },
    });
    fireEvent.click(byCy("modal-button-add"));
    expect(
      await screen.findByText(
        'SELinux User Map rule with name "map1" already exists'
      )
    ).toBeInTheDocument();
  });

  it("disables and deletes the selected maps", async () => {
    const { store } = render("/selinux-user-maps");
    await screen.findByRole("link", { name: "map1" });
    const row = () => document.querySelector("tr[id='map1']") as HTMLElement;
    fireEvent.click(within(row()).getByRole("checkbox"));
    await waitFor(() =>
      expect(byCy("selinux-user-maps-button-disable")).toBeEnabled()
    );
    fireEvent.click(byCy("selinux-user-maps-button-disable"));
    let modal = await screen.findByRole("dialog");
    fireEvent.click(within(modal).getByRole("button", { name: "Disable" }));
    await waitFor(() =>
      expect(alertNames(store)).toContain("selinux-user-maps-status-success")
    );
    expect(server.callsOf("selinuxusermap_disable")[0]).toMatchObject({
      args: ["map1"],
      inBatch: true,
    });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    await screen.findByRole("link", { name: "map1" });
    fireEvent.click(within(row()).getByRole("checkbox"));
    await waitFor(() =>
      expect(byCy("selinux-user-maps-button-delete")).toBeEnabled()
    );
    fireEvent.click(byCy("selinux-user-maps-button-delete"));
    modal = await screen.findByRole("dialog");
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(alertNames(store)).toContain("remove-selinux-user-maps-success")
    );
    expect(state.maps.map1).toBeUndefined();
  });
});
