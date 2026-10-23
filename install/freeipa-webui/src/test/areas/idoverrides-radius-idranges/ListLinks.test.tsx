/**
 * The list pages of the area link to the new details pages: overrides of an
 * ID view (user and group) and RADIUS servers.
 */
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
  findOutput,
  mockIpaServer,
  MockIpaServer,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import IDViewsOverrideUsers from "src/pages/IDViews/IDViewsOverrideUsers";
import IDViewsOverrideGroups from "src/pages/IDViews/IDViewsOverrideGroups";
import RadiusServers from "src/pages/RadiusServers/RadiusServers";
import { GROUP_OVERRIDE, RADIUS_SERVER, USER_OVERRIDE } from "./fixtures";

configure({ asyncUtilTimeout: 10000 });

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

describe("links to the details pages", { timeout: 40000 }, () => {
  it("links user overrides of a view", async () => {
    server = mockIpaServer({
      handlers: {
        idoverrideuser_find: () => findOutput([USER_OVERRIDE]),
        idoverrideuser_show: ([, anchor]) =>
          showOutput(USER_OVERRIDE, anchor as string),
      },
    });
    renderWithProviders(
      <IDViewsOverrideUsers
        idview="Default Trust View"
        users={["jdoe"]}
        onRefresh={() => {}}
      />,
      {
        route: "/id-views/Default Trust View/override-users",
        metadata: adminMetadata(),
      }
    );
    expect(await screen.findByRole("link", { name: "jdoe" })).toHaveAttribute(
      "href",
      "/id-views/Default%20Trust%20View/override-users/jdoe"
    );
  });

  it("links group overrides of a view", async () => {
    server = mockIpaServer({
      handlers: {
        idoverridegroup_find: () => findOutput([GROUP_OVERRIDE]),
        idoverridegroup_show: ([, anchor]) =>
          showOutput(GROUP_OVERRIDE, anchor as string),
      },
    });
    renderWithProviders(
      <IDViewsOverrideGroups
        idview="view1"
        groups={["admins"]}
        onRefresh={() => {}}
      />,
      { route: "/id-views/view1/override-groups", metadata: adminMetadata() }
    );
    expect(await screen.findByRole("link", { name: "admins" })).toHaveAttribute(
      "href",
      "/id-views/view1/override-groups/admins"
    );
  });

  it("links RADIUS servers and selects them by full name", async () => {
    const other = { ...RADIUS_SERVER, cn: ["radius2"] };
    server = mockIpaServer({
      handlers: {
        radiusproxy_find: () =>
          findOutput([{ cn: ["radius1"] }, { cn: ["radius2"] }]),
        radiusproxy_show: ([cn]) =>
          showOutput(cn === "radius1" ? RADIUS_SERVER : other, cn as string),
      },
    });
    renderWithProviders(<RadiusServers />, {
      route: "/radius-servers",
      metadata: adminMetadata(),
    });
    expect(
      await screen.findByRole("link", { name: "radius1" })
    ).toHaveAttribute("href", "/radius-servers/radius1");

    // radius1 and radius2 share the first letter: selecting one must not
    // select or deselect the other
    const checkboxes = () =>
      screen.getAllByRole("checkbox", { name: /Select row/ });
    fireEvent.click(checkboxes()[0]);
    fireEvent.click(checkboxes()[1]);
    await waitFor(() =>
      expect(
        checkboxes().filter((c) => (c as HTMLInputElement).checked)
      ).toHaveLength(2)
    );
  });
});
