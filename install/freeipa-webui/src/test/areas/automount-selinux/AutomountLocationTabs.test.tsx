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

const serve = () => {
  state = defaultAutomount();
  server = mockIpaServer({ handlers: automountHandlers(state) });
};

const currentUrl = () => screen.getByTestId("current-url").textContent;

const row = (id: string) =>
  document.querySelector(`tr[id='${id}']`) as HTMLElement | null;

beforeEach(async () => {
  await i18n.setLanguage("en");
  serve();
});

afterEach(() => {
  cleanup();
  server.restore();
});

describe("Automount location: maps", { timeout: 20000 }, () => {
  it("lists all maps of the location with links", async () => {
    renderAutomount("/automount-locations/default");
    expect(await screen.findByText("Automount location:")).toBeInTheDocument();
    expect(
      await screen.findByRole("link", { name: "auto.home" })
    ).toHaveAttribute("href", "/automount-locations/default/maps/auto.home");
    const find = server.callsOf("automountmap_find")[0];
    expect(find.args).toEqual(["default", ""]);
    expect(find.options).toMatchObject({ sizelimit: 0 });
    // the server's API version, learned by the baseQuery
    expect(find.version).toBe("2.257");
    // sorted by name, description column
    const names = Array.from(
      document.querySelectorAll("#automount-maps-table tbody tr")
    ).map((tr) => tr.id);
    expect(names).toEqual([
      "auto.direct",
      "auto.home",
      "auto.master",
      "auto.misc",
    ]);
    expect(
      within(row("auto.home") as HTMLElement).getByText("homes")
    ).toBeInTheDocument();
    expect(byCy("automount-location-tab-maps")).toHaveAttribute(
      "aria-selected",
      "true"
    );
  });

  it("searches the maps on the server", async () => {
    renderAutomount("/automount-locations/default?search=home");
    expect(
      await screen.findByRole("link", { name: "auto.home" })
    ).toBeInTheDocument();
    expect(server.callsOf("automountmap_find")[0].args).toEqual([
      "default",
      "home",
    ]);
    expect(row("auto.master")).toBeNull();
  });

  it("adds a direct map and opens it (Add and edit)", async () => {
    renderAutomount("/automount-locations/default");
    await screen.findByRole("link", { name: "auto.home" });
    fireEvent.click(byCy("automount-maps-button-add"));
    const modal = await screen.findByRole("dialog");
    const add = byCy("modal-button-add");
    expect(add).toBeDisabled();
    expect(byCy("modal-radio-direct")).toBeChecked();
    expect(byCy("modal-textbox-key")).toBeNull();
    fireEvent.change(byCy("modal-textbox-automountmapname"), {
      target: { value: "auto.test" },
    });
    fireEvent.change(byCy("modal-textarea-description"), {
      target: { value: "test map" },
    });
    expect(add).toBeEnabled();
    fireEvent.click(within(modal).getByText("Add and edit"));
    await waitFor(() =>
      expect(currentUrl()).toBe("/automount-locations/default/maps/auto.test")
    );
    const call = server.callsOf("automountmap_add")[0];
    expect(call.args).toEqual(["default", "auto.test"]);
    expect(call.options).toEqual(
      expect.objectContaining({ description: "test map" })
    );
    expect(state.locations.default["auto.test"]).toBeDefined();
  });

  it("adds an indirect map with mount point and parent map", async () => {
    const { store } = renderAutomount("/automount-locations/default");
    await screen.findByRole("link", { name: "auto.home" });
    fireEvent.click(byCy("automount-maps-button-add"));
    await screen.findByRole("dialog");
    fireEvent.click(byCy("modal-radio-indirect"));
    fireEvent.change(byCy("modal-textbox-automountmapname"), {
      target: { value: "auto.sub" },
    });
    // the mount point is required for indirect maps
    expect(byCy("modal-button-add")).toBeDisabled();
    fireEvent.change(byCy("modal-textbox-key"), { target: { value: "sub" } });
    fireEvent.change(byCy("modal-textbox-parentmap"), {
      target: { value: "auto.home" },
    });
    fireEvent.click(byCy("modal-button-add"));
    await waitFor(() =>
      expect(alertNames(store)).toContain("add-automount-map-success")
    );
    const call = server.callsOf("automountmap_add_indirect")[0];
    expect(call.args).toEqual(["default", "auto.sub"]);
    expect(call.options).toEqual(
      expect.objectContaining({ key: "sub", parentmap: "auto.home" })
    );
    expect(server.callsOf("automountmap_add")).toHaveLength(0);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    // the list is refreshed through the cache tags
    expect(
      await screen.findByRole("link", { name: "auto.sub" })
    ).toBeInTheDocument();
  });

  it("keeps the dialog open and shows the server error", async () => {
    renderAutomount("/automount-locations/default");
    await screen.findByRole("link", { name: "auto.home" });
    fireEvent.click(byCy("automount-maps-button-add"));
    await screen.findByRole("dialog");
    fireEvent.click(byCy("modal-radio-indirect"));
    fireEvent.change(byCy("modal-textbox-automountmapname"), {
      target: { value: "auto.sub" },
    });
    fireEvent.change(byCy("modal-textbox-key"), { target: { value: "sub" } });
    fireEvent.change(byCy("modal-textbox-parentmap"), {
      target: { value: "nosuch" },
    });
    fireEvent.click(byCy("modal-button-add"));
    expect(
      await screen.findByText("nosuch: automount map not found")
    ).toBeInTheDocument();
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("deletes the selected maps", async () => {
    const { store } = renderAutomount("/automount-locations/default");
    await screen.findByRole("link", { name: "auto.misc" });
    expect(byCy("automount-maps-button-delete")).toBeDisabled();
    fireEvent.click(
      within(row("auto.misc") as HTMLElement).getByRole("checkbox")
    );
    fireEvent.click(byCy("automount-maps-button-delete"));
    const modal = await screen.findByRole("dialog");
    expect(within(modal).getByText("auto.misc")).toBeInTheDocument();
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(alertNames(store)).toContain("remove-automount-maps-success")
    );
    const del = server.callsOf("automountmap_del");
    expect(del).toHaveLength(1);
    expect(del[0].inBatch).toBe(true);
    expect(del[0].args).toEqual(["default", ["auto.misc"]]);
    await waitFor(() => expect(row("auto.misc")).toBeNull());
  });
});

describe("Automount location: settings and export", { timeout: 20000 }, () => {
  it("shows the location name and switches tabs by URL", async () => {
    renderAutomount("/automount-locations/default/settings");
    expect(
      await screen.findByDisplayValue("default", undefined, { timeout: 5000 })
    ).toBeInTheDocument();
    expect(byCy("automount-location-tab-settings")).toHaveAttribute(
      "aria-selected",
      "true"
    );
    expect(server.callsOf("automountlocation_show")[0].options).toMatchObject({
      all: true,
      rights: true,
    });
    fireEvent.click(byCy("automount-location-tab-export"));
    await waitFor(() =>
      expect(currentUrl()).toBe("/automount-locations/default/export")
    );
    fireEvent.click(byCy("automount-location-tab-maps"));
    await waitFor(() =>
      expect(currentUrl()).toBe("/automount-locations/default")
    );
  });

  it("deletes the location from the settings tab", async () => {
    const { store } = renderAutomount("/automount-locations/default/settings");
    await screen.findByDisplayValue("default");
    fireEvent.click(byCy("automount-location-tab-settings-kebab"));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Delete" }));
    const modal = await screen.findByRole("dialog");
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(currentUrl()).toBe("/automount-locations"));
    expect(server.callsOf("automountlocation_del")[0].args).toEqual([
      "default",
    ]);
    expect(alertNames(store)).toContain("remove-automount-location-success");
  });

  it("shows the files of automountlocation_tofiles", async () => {
    renderAutomount("/automount-locations/default/export");
    await screen.findByRole("heading", { name: "/etc/auto.master" });
    // tab separated like the CLI output
    expect(
      byCy("automount-export-file-/etc/auto.master").textContent
    ).toContain("/home\t/etc/auto.home");
    expect(server.callsOf("automountlocation_tofiles")[0].args).toEqual([
      "default",
    ]);
    expect(byCy("automount-export-file-/etc/auto.direct")).toHaveTextContent(
      "/share"
    );
    expect(
      screen.getByText("Maps not connected to /etc/auto.master")
    ).toBeInTheDocument();
    expect(byCy("automount-export-file-/etc/auto.misc")).toHaveTextContent(
      "-fstype=iso9660 :/dev/cdrom"
    );
  });

  it("shows 'not found' for an unknown location", async () => {
    renderAutomount("/automount-locations/nosuch");
    expect(
      await screen.findByText(/"nosuch" does not exist/)
    ).toBeInTheDocument();
    expect(byCy("not-found-page-button-back")).toHaveAttribute(
      "href",
      "/automount-locations"
    );
  });
});
