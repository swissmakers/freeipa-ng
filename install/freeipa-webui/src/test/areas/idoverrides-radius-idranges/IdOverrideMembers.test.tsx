/**
 * User group members of type "user ID override" (legacy group.js
 * `member_idoverrideuser`) and the same component on roles.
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
import {
  findOutput,
  mockIpaServer,
  MockIpaServer,
  RecordedCall,
  rpcError,
  RpcHandler,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import UserGroupsMembers from "src/pages/UserGroups/UserGroupsMembers";
import MembersUserIdOverride from "src/components/Members/MembersUserIdOverride";
import { UserGroup } from "src/utils/datatypes/globalDataTypes";

configure({ asyncUtilTimeout: 10000 });

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const GROUP = {
  cn: ["adgroup"],
  gidnumber: ["19800300"],
  member_idoverrideuser: ["aduser1@ad.test"],
  dn: "cn=adgroup,cn=groups,cn=accounts,dc=ipa,dc=test",
};

const TRUST_VIEW_OVERRIDES = [
  {
    ipaanchoruuid: ["aduser1@ad.test"],
    ipaoriginaluid: ["aduser1@ad.test"],
    uid: ["ad1"],
  },
  {
    ipaanchoruuid: ["aduser2@ad.test"],
    ipaoriginaluid: ["aduser2@ad.test"],
    uid: ["ad2"],
    description: ["Second"],
  },
];

const memberResult = (failed: [string, string][] = []) => ({
  result: GROUP,
  failed: {
    member: { user: [], group: [], service: [], idoverrideuser: failed },
  },
  completed: failed.length === 0 ? 1 : 0,
});

const handlers = (
  overrides: Record<string, RpcHandler> = {}
): Record<string, RpcHandler> => ({
  group_show: ([cn]) => showOutput(GROUP, cn as string),
  idoverrideuser_find: () => findOutput(TRUST_VIEW_OVERRIDES),
  ...overrides,
});

const sentOptions = (call: RecordedCall) => {
  const options = { ...call.options };
  delete options.version;
  return options;
};

const renderGroupTab = () =>
  renderWithProviders(
    <UserGroupsMembers
      userGroup={{ cn: "adgroup" } as UserGroup}
      tabSection="member_idoverrideuser"
    />,
    {
      route: "/user-groups/adgroup/member_idoverrideuser",
      metadata: adminMetadata(),
    }
  );

const addFromAdder = async (name: string) => {
  fireEvent.click(
    document.querySelector("[data-cy='member-of-button-add']") as HTMLElement
  );
  const modal = await screen.findByRole("dialog");
  const item = await waitFor(() => {
    const el = modal.querySelector(
      `[data-cy='dual-list-left'] [data-cy='item-${name}'] .pf-v6-c-dual-list-selector__list-item-row`
    );
    expect(el).not.toBeNull();
    return el as HTMLElement;
  });
  fireEvent.click(item);
  fireEvent.click(within(modal).getByRole("button", { name: "Add selected" }));
  fireEvent.click(within(modal).getByRole("button", { name: "Add" }));
};

describe("user group ID override members", { timeout: 40000 }, () => {
  it("lists the members and adds AD user overrides with group_add_member", async () => {
    server = mockIpaServer({
      handlers: handlers({
        group_add_member: () => memberResult(),
      }),
    });
    renderGroupTab();

    expect(await screen.findByText("aduser1@ad.test")).toBeInTheDocument();
    expect(screen.getByText("User ID overrides")).toBeInTheDocument();
    await waitFor(() =>
      expect(document.querySelector("#override_count")).toHaveTextContent("1")
    );

    await addFromAdder("aduser2@ad.test");

    await waitFor(() =>
      expect(server!.callsOf("group_add_member")).toHaveLength(1)
    );
    const add = server.callsOf("group_add_member")[0];
    expect(add.args).toEqual(["adgroup"]);
    expect(sentOptions(add)).toEqual(
      expect.objectContaining({ idoverrideuser: ["aduser2@ad.test"] })
    );
    // adder lists the overrides of the Default Trust View, with the
    // configured search size limit
    const find = server.callsOf("idoverrideuser_find")[0];
    expect(find.args).toEqual(["Default Trust View", ""]);
    expect(find.options.sizelimit).toBe(100);
    expect(
      await screen.findByText('User ID overrides added to user group "adgroup"')
    ).toBeInTheDocument();
  });

  it("reports members the server refused", async () => {
    server = mockIpaServer({
      handlers: handlers({
        group_add_member: () =>
          memberResult([["aduser2@ad.test", "no such entry"]]),
      }),
    });
    renderGroupTab();
    await screen.findByText("aduser1@ad.test");

    await addFromAdder("aduser2@ad.test");
    expect(
      await screen.findByText("aduser2@ad.test: no such entry")
    ).toBeInTheDocument();
    expect(
      screen.queryByText('User ID overrides added to user group "adgroup"')
    ).toBeNull();
  });

  it("removes members with group_remove_member", async () => {
    server = mockIpaServer({
      handlers: handlers({
        group_remove_member: () => memberResult(),
      }),
    });
    renderGroupTab();
    await screen.findByText("aduser1@ad.test");

    const row = screen
      .getByText("aduser1@ad.test")
      .closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("checkbox"));
    fireEvent.click(
      document.querySelector(
        "[data-cy='member-of-button-delete']"
      ) as HTMLElement
    );
    const modal = await screen.findByRole("dialog");
    expect(modal).toHaveTextContent(
      "Remove user ID overrides from user group adgroup"
    );
    fireEvent.click(
      modal.querySelector("[data-cy='modal-button-delete']") as HTMLElement
    );

    await waitFor(() =>
      expect(server!.callsOf("group_remove_member")).toHaveLength(1)
    );
    expect(sentOptions(server.callsOf("group_remove_member")[0])).toEqual(
      expect.objectContaining({ idoverrideuser: ["aduser1@ad.test"] })
    );
  });

  it("explains an empty adder when there is no Default Trust View", async () => {
    server = mockIpaServer({
      handlers: handlers({
        idoverrideuser_find: () =>
          rpcError(4001, "NotFound", "Default Trust View: ID View not found"),
      }),
    });
    renderGroupTab();
    await screen.findByText("aduser1@ad.test");

    fireEvent.click(
      document.querySelector("[data-cy='member-of-button-add']") as HTMLElement
    );
    await screen.findByRole("dialog");
    expect(
      await screen.findByText(
        'Only overrides of Active Directory users in "Default Trust View" can be members. That view does not exist: set up Active Directory trust support first.'
      )
    ).toBeInTheDocument();
    // reported once, not on every render
    expect(
      screen.getAllByText(/Only overrides of Active Directory users/)
    ).toHaveLength(1);
  });

  it("uses role_add_member for roles", async () => {
    server = mockIpaServer({
      handlers: handlers({
        role_add_member: () => memberResult(),
      }),
    });
    renderWithProviders(
      <MembersUserIdOverride
        entity={{}}
        id="adrole"
        from="roles"
        isDataLoading={false}
        onRefreshData={() => {}}
        member_idoverrideuser={[]}
      />,
      {
        route: "/roles/adrole/member_idoverrideuser",
        metadata: adminMetadata(),
      }
    );

    await addFromAdder("aduser1@ad.test");
    await waitFor(() =>
      expect(server!.callsOf("role_add_member")).toHaveLength(1)
    );
    expect(server.callsOf("role_add_member")[0].args).toEqual(["adrole"]);
    expect(sentOptions(server.callsOf("role_add_member")[0])).toEqual(
      expect.objectContaining({ idoverrideuser: ["aduser1@ad.test"] })
    );
    expect(
      await screen.findByText('User ID overrides assigned to role "adrole"')
    ).toBeInTheDocument();
    expect(server.callsOf("group_add_member")).toHaveLength(0);
  });
});
