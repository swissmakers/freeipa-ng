import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  cleanup,
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MockIpaServer, mockIpaServer } from "src/test/rpcMock";
import { i18n } from "src/i18n";
import {
  automountHandlers,
  defaultAutomount,
  FakeAutomount,
} from "./fakeAutomount";
import { alertNames, byCy, renderAutomount } from "./renderAutomount";

let server: MockIpaServer;
let state: FakeAutomount;

const currentUrl = () => screen.getByTestId("current-url").textContent;
const row = (id: string) =>
  document.querySelector(`tr[id='${id}']`) as HTMLElement | null;

beforeEach(async () => {
  await i18n.setLanguage("en");
  state = defaultAutomount();
  server = mockIpaServer({ handlers: automountHandlers(state) });
});

afterEach(() => {
  cleanup();
  server.restore();
});

describe("Automount map: keys", { timeout: 20000 }, () => {
  it("lists the keys with links to the key details", async () => {
    renderAutomount("/automount-locations/default/maps/auto.master");
    expect(await screen.findByText("Automount map:")).toBeInTheDocument();
    const link = await screen.findByRole("link", { name: "/home" });
    expect(link).toHaveAttribute(
      "href",
      "/automount-locations/default/maps/auto.master/key?key=%2Fhome&info=auto.home"
    );
    expect(server.callsOf("automountkey_find")[0].args).toEqual([
      "default",
      "auto.master",
      "",
    ]);
    expect(server.callsOf("automountkey_find")[0].options).toMatchObject({
      sizelimit: 0,
    });
    // "/-" keys are identified by key and mount information
    expect(row("/- auto.direct")).not.toBeNull();
    // breadcrumb: locations > location > map
    expect(screen.getByRole("link", { name: "default" })).toHaveAttribute(
      "href",
      "/automount-locations/default"
    );
  });

  it("adds a key", async () => {
    const { store } = renderAutomount(
      "/automount-locations/default/maps/auto.direct"
    );
    await screen.findByRole("link", { name: "/share" });
    fireEvent.click(byCy("automount-keys-button-add"));
    await screen.findByRole("dialog");
    expect(byCy("modal-button-add")).toBeDisabled();
    fireEvent.change(byCy("modal-textbox-automountkey"), {
      target: { value: "/data" },
    });
    fireEvent.change(byCy("modal-textbox-automountinformation"), {
      target: { value: "-ro nfs:/data" },
    });
    fireEvent.click(byCy("modal-button-add"));
    await waitFor(() =>
      expect(alertNames(store)).toContain("add-automount-key-success")
    );
    const add = server.callsOf("automountkey_add")[0];
    expect(add.args).toEqual(["default", "auto.direct"]);
    expect(add.options).toEqual(
      expect.objectContaining({
        automountkey: "/data",
        automountinformation: "-ro nfs:/data",
      })
    );
    expect(
      await screen.findByRole("link", { name: "/data" })
    ).toBeInTheDocument();
  });

  it("adds another key without closing the dialog", async () => {
    renderAutomount("/automount-locations/default/maps/auto.direct");
    await screen.findByRole("link", { name: "/share" });
    fireEvent.click(byCy("automount-keys-button-add"));
    const modal = await screen.findByRole("dialog");
    fireEvent.change(byCy("modal-textbox-automountkey"), {
      target: { value: "/one" },
    });
    fireEvent.change(byCy("modal-textbox-automountinformation"), {
      target: { value: "nfs:/one" },
    });
    fireEvent.click(within(modal).getByText("Add and add another"));
    await waitFor(() =>
      expect(server.callsOf("automountkey_add")).toHaveLength(1)
    );
    await waitFor(() =>
      expect(byCy("modal-textbox-automountkey")).toHaveValue("")
    );
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("shows a duplicate key error in the dialog", async () => {
    renderAutomount("/automount-locations/default/maps/auto.direct");
    await screen.findByRole("link", { name: "/share" });
    fireEvent.click(byCy("automount-keys-button-add"));
    await screen.findByRole("dialog");
    fireEvent.change(byCy("modal-textbox-automountkey"), {
      target: { value: "/share" },
    });
    fireEvent.change(byCy("modal-textbox-automountinformation"), {
      target: { value: "nfs:/b" },
    });
    fireEvent.click(byCy("modal-button-add"));
    expect(
      await screen.findByText("key named /share already exists")
    ).toBeInTheDocument();
  });

  it("deletes keys by key and mount information", async () => {
    const { store } = renderAutomount(
      "/automount-locations/default/maps/auto.master"
    );
    await screen.findByRole("link", { name: "/home" });
    fireEvent.click(
      within(row("/- auto.direct") as HTMLElement).getByRole("checkbox")
    );
    fireEvent.click(byCy("automount-keys-button-delete"));
    const modal = await screen.findByRole("dialog");
    expect(within(modal).getByText("/- auto.direct")).toBeInTheDocument();
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(alertNames(store)).toContain("remove-automount-keys-success")
    );
    const del = server.callsOf("automountkey_del")[0];
    expect(del.args).toEqual(["default", "auto.master"]);
    expect(del.options).toEqual(
      expect.objectContaining({
        automountkey: "/-",
        automountinformation: "auto.direct",
      })
    );
    await waitFor(() => expect(row("/- auto.direct")).toBeNull());
  });
});

describe("Automount map: settings", { timeout: 20000 }, () => {
  it("modifies and reverts the description", async () => {
    const { store } = renderAutomount(
      "/automount-locations/default/maps/auto.home/settings"
    );
    const description = await screen.findByDisplayValue("homes");
    const save = byCy("automount-map-tab-settings-button-save");
    expect(save).toBeDisabled();
    fireEvent.change(description, { target: { value: "other" } });
    expect(save).toBeEnabled();
    fireEvent.click(byCy("automount-map-tab-settings-button-revert"));
    expect(description).toHaveValue("homes");
    fireEvent.change(description, { target: { value: "home directories" } });
    fireEvent.click(save);
    await waitFor(() =>
      expect(alertNames(store)).toContain("save-automount-map-success")
    );
    const mod = server.callsOf("automountmap_mod")[0];
    expect(mod.args).toEqual(["default", "auto.home"]);
    expect(mod.options).toMatchObject({ description: "home directories" });
    await waitFor(() => expect(save).toBeDisabled());
    expect(description).toHaveValue("home directories");
  });

  it("deletes the map and returns to the location", async () => {
    renderAutomount("/automount-locations/default/maps/auto.misc/settings");
    await screen.findByDisplayValue("auto.misc");
    fireEvent.click(byCy("automount-map-tab-settings-kebab"));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Delete" }));
    const modal = await screen.findByRole("dialog");
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(currentUrl()).toBe("/automount-locations/default")
    );
    expect(server.callsOf("automountmap_del")[0].args).toEqual([
      "default",
      ["auto.misc"],
    ]);
  });

  it("shows 'not found' for an unknown map", async () => {
    renderAutomount("/automount-locations/default/maps/auto.nosuch");
    expect(
      await screen.findByText(/"auto.nosuch" does not exist/)
    ).toBeInTheDocument();
    expect(byCy("not-found-page-button-back")).toHaveAttribute(
      "href",
      "/automount-locations/default"
    );
  });
});

describe("Automount key details", { timeout: 20000 }, () => {
  const keyRoute =
    "/automount-locations/default/maps/auto.direct/key?key=%2Fshare&info=nfs%3A%2Fa";

  it("changes the mount information (key is read-only)", async () => {
    const { store } = renderAutomount(keyRoute);
    expect(await screen.findByText("Automount key:")).toBeInTheDocument();
    const show = server.callsOf("automountkey_show")[0];
    expect(show.args).toEqual(["default", "auto.direct"]);
    expect(show.options).toMatchObject({
      automountkey: "/share",
      automountinformation: "nfs:/a",
      all: true,
      rights: true,
    });
    const key = byCy("automount-key-settings-textbox-automountkey");
    expect(key).toHaveValue("/share");
    expect(key).toHaveAttribute("readonly");
    const info = byCy("automount-key-settings-textbox-automountinformation");
    await waitFor(() => expect(info).toHaveValue("nfs:/a"));
    const save = byCy("automount-key-settings-button-save");
    expect(save).toBeDisabled();
    fireEvent.change(info, { target: { value: "" } });
    expect(save).toBeDisabled();
    fireEvent.change(info, { target: { value: "nfs:/b" } });
    fireEvent.click(save);
    await waitFor(() =>
      expect(alertNames(store)).toContain("save-automount-key-success")
    );
    expect(server.callsOf("automountkey_mod")[0].options).toEqual(
      expect.objectContaining({
        automountkey: "/share",
        automountinformation: "nfs:/a",
        newautomountinformation: "nfs:/b",
      })
    );
    // the URL follows the new mount information
    await waitFor(() =>
      expect(currentUrl()).toBe(
        "/automount-locations/default/maps/auto.direct/key?key=%2Fshare&info=nfs%3A%2Fb"
      )
    );
    await waitFor(() => expect(info).toHaveValue("nfs:/b"));
  });

  it("deletes the key and returns to the map", async () => {
    renderAutomount(keyRoute);
    await screen.findByText("Automount key:");
    fireEvent.click(byCy("automount-key-settings-kebab"));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Delete" }));
    const modal = await screen.findByRole("dialog");
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(currentUrl()).toBe("/automount-locations/default/maps/auto.direct")
    );
    expect(server.callsOf("automountkey_del")[0].options).toEqual(
      expect.objectContaining({
        automountkey: "/share",
        automountinformation: "nfs:/a",
      })
    );
    expect(state.locations.default["auto.direct"].keys).toEqual([]);
  });

  it("shows 'not found' for an unknown key", async () => {
    renderAutomount(
      "/automount-locations/default/maps/auto.direct/key?key=%2Fnosuch&info=x"
    );
    expect(
      await screen.findByText(/"\/nosuch" does not exist/)
    ).toBeInTheDocument();
    expect(byCy("not-found-page-button-back")).toHaveAttribute(
      "href",
      "/automount-locations/default/maps/auto.direct"
    );
  });
});
