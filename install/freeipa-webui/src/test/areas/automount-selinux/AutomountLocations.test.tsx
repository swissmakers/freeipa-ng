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

beforeEach(async () => {
  await i18n.setLanguage("en");
  state = defaultAutomount();
  state.locations.branch = { "auto.master": { keys: [] } };
  server = mockIpaServer({ handlers: automountHandlers(state) });
});

afterEach(async () => {
  cleanup();
  server.restore();
  await i18n.setLanguage("en");
});

describe("Automount locations", { timeout: 20000 }, () => {
  it("lists the locations with links to their maps", async () => {
    renderAutomount("/automount-locations");
    const link = await screen.findByRole("link", { name: "default" });
    expect(link).toHaveAttribute("href", "/automount-locations/default");
    expect(server.callsOf("automountlocation_find")[0].options).toMatchObject({
      pkey_only: true,
      sizelimit: 0,
    });
  });

  it("adds a location and opens it (Add and edit)", async () => {
    const { store } = renderAutomount("/automount-locations");
    await screen.findByRole("link", { name: "default" });
    fireEvent.click(byCy("automount-locations-button-add"));
    const modal = await screen.findByRole("dialog");
    fireEvent.change(byCy("modal-textbox-automount-location-name"), {
      target: { value: "remote" },
    });
    fireEvent.click(within(modal).getByText("Add and edit"));
    await waitFor(() =>
      expect(currentUrl()).toBe("/automount-locations/remote")
    );
    expect(server.callsOf("automountlocation_add")[0].args).toEqual(["remote"]);
    expect(alertNames(store)).toContain("add-automount-location-success");
    // the new location's maps (auto.master, auto.direct)
    expect(
      await screen.findByRole("link", { name: "auto.master" })
    ).toBeInTheDocument();
  });

  it("shows a duplicate location in the add dialog", async () => {
    renderAutomount("/automount-locations");
    await screen.findByRole("link", { name: "default" });
    fireEvent.click(byCy("automount-locations-button-add"));
    await screen.findByRole("dialog");
    fireEvent.change(byCy("modal-textbox-automount-location-name"), {
      target: { value: "default" },
    });
    fireEvent.click(byCy("modal-button-add"));
    expect(
      await screen.findByText(
        'automount location with name "default" already exists'
      )
    ).toBeInTheDocument();
  });

  it("deletes the selected locations", async () => {
    const { store } = renderAutomount("/automount-locations");
    await screen.findByRole("link", { name: "branch" });
    const row = document.querySelector("tr[id='branch']") as HTMLElement;
    fireEvent.click(within(row).getByRole("checkbox"));
    await waitFor(() =>
      expect(byCy("automount-locations-button-delete")).toBeEnabled()
    );
    fireEvent.click(byCy("automount-locations-button-delete"));
    const modal = await screen.findByRole("dialog");
    expect(within(modal).getByText("branch")).toBeInTheDocument();
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(alertNames(store)).toContain("remove-automount-locations-success")
    );
    expect(server.callsOf("automountlocation_del")[0]).toMatchObject({
      args: ["branch"],
      inBatch: true,
    });
    expect(state.locations.branch).toBeUndefined();
  });

  it("is translated (German)", async () => {
    await i18n.setLanguage("de");
    renderAutomount("/automount-locations/default");
    expect(await screen.findByText("Automount-Standort:")).toBeInTheDocument();
    expect(byCy("automount-location-tab-maps").textContent).toBe(
      "Automount-Maps"
    );
    expect(
      await screen.findByRole("columnheader", { name: "Beschreibung" })
    ).toBeInTheDocument();
    expect(byCy("automount-maps-button-add")).toHaveTextContent("Hinzufügen");
  });
});
